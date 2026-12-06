//! Regression tests for the upstream-conformance and security fixes:
//! bound-token revocation, impersonation, routing, RBAC escalation,
//! create-on-update authorization, DELETE admission + namespace lifecycle,
//! LimitRanger, eviction, unconditional updates, PATCH engines, watch
//! semantics, `/scale`, status validation, graceful deletion, pagination and
//! the per-kind strategies (Secret, PVC, Deployment, Service, PriorityClass).

use core::sync::atomic::{AtomicI64, Ordering};
use core::task::{Context, Poll};
use std::sync::Arc;

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_api_meta::Time;
use rk_apiserver::auth::{BoundFuture, BoundObjectSource, peek_bound_claims};
use rk_apiserver::rest::RestReply;
use rk_apiserver::{
    ApiError, ApiPipeline, Authenticator, Authorizer, AuthzAttributes, ChainAuthenticator, Clock,
    Credentials, Decision, PipelineConfig, WriteOpts,
};
use rk_authn::{
    AuthenticatorChain, IssueTokenParams, KubernetesClaims, ObjectRef,
    ServiceAccountTokenAuthenticator, SigningKey, SigningKeyRing,
};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_as, call_raw, drain, json_of};

type Api = ApiPipeline<MvccCacher>;

fn api() -> Api {
    ApiPipeline::new(MvccCacher::new())
}

fn with_plugins(plugins: &[BuiltinPlugin]) -> Api {
    let mut cfg = AdmissionConfig::none();
    for p in plugins {
        cfg = cfg.with_plugin(*p, true);
    }
    api().with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(cfg)),
    })
}

fn req(a: &Api, m: Method, p: &str, body: Value) -> (u16, Value) {
    json_of(call(a, m, p, &body))
}

fn req_as(a: &Api, id: &Identity, m: Method, p: &str, body: &Value, ct: &str) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    json_of(call_as(a, id, m, p, &raw, ct))
}

fn patch(a: &Api, p: &str, ct: &str, body: &str) -> (u16, Value) {
    json_of(call_raw(
        a,
        Method::Patch,
        p,
        body.as_bytes(),
        ct,
        "application/json",
    ))
}

const JSON: &str = "application/json";
const CMS: &str = "/api/v1/namespaces/ns/configmaps";
const PODS: &str = "/api/v1/namespaces/ns/pods";
const PDBS: &str = "/apis/policy/v1/namespaces/ns/poddisruptionbudgets";

fn cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}, "data": {"k": name}})
}

fn ns_obj(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}})
}

fn pod(name: &str, node: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": name, "labels": {"app": "x"}},
           "spec": {"nodeName": node, "containers": [{"name": "c", "image": "busybox"}]}})
}

fn rv(o: &Value) -> String {
    o["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn msg(o: &Value) -> &str {
    o["message"].as_str().unwrap_or("")
}

/// Allow-list authorizer over `(user, verb, resource, name)` tuples
/// (`"*"` matches anything).
struct Rules(Vec<(&'static str, &'static str, &'static str, &'static str)>);

impl Authorizer for Rules {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        let m = |p: &str, v: &str| p == "*" || p == v;
        if self.0.iter().any(|(u, verb, res, name)| {
            m(u, &a.identity.username) && m(verb, a.verb) && m(res, a.resource) && m(name, a.name)
        }) {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

// ---------------------------------------------------------------------------
// P1.1 impersonation (REST level; HTTP headers in `http.rs`)
// ---------------------------------------------------------------------------

#[test]
fn impersonation_is_authorized_before_identity_switch() {
    let a = api().with_authorizer(Rules(vec![
        ("alice", "*", "*", "*"),
        ("admin", "impersonate", "users", "alice"),
        ("admin", "impersonate", "groups", "devs"),
    ]));
    let admin = Identity::new("admin");
    let mut r = rk_apiserver::ImpersonationRequest::default();
    r.add_header("impersonate-user", "alice").unwrap();
    r.add_header("impersonate-group", "devs").unwrap();
    let id = a.impersonate(&admin, &r).unwrap();
    assert_eq!(id.username, "alice");
    assert_eq!(id.groups, ["devs", "system:authenticated"]);
    r.add_header("impersonate-group", "system:masters").unwrap();
    assert_eq!(a.impersonate(&admin, &r).unwrap_err().code(), 403);
    let bob = Identity::new("bob");
    let r = rk_apiserver::ImpersonationRequest {
        user: "alice".into(),
        ..Default::default()
    };
    let e = a.impersonate(&bob, &r).unwrap_err();
    assert_eq!(e.code(), 403);
    assert!(
        e.message().contains("users \"alice\" is forbidden"),
        "{}",
        e.message()
    );
    let r = rk_apiserver::ImpersonationRequest {
        uid: Some("u".into()),
        ..Default::default()
    };
    assert_eq!(a.impersonate(&admin, &r).unwrap_err().code(), 400);
}

// ---------------------------------------------------------------------------
// P1.2 live, UID-aware bound-object lookup
// ---------------------------------------------------------------------------

fn sa_authenticator(api: &Arc<Api>) -> (ChainAuthenticator, Arc<ServiceAccountTokenAuthenticator>) {
    let ring = SigningKeyRing::new(SigningKey::generate().unwrap());
    let sa = Arc::new(
        ServiceAccountTokenAuthenticator::new("https://kubernetes.default.svc", Arc::new(ring))
            .unwrap(),
    );
    let chain = AuthenticatorChain::new().with_service_account(Arc::clone(&sa));
    let source: Arc<dyn BoundObjectSource> = Arc::<Api>::clone(api);
    (ChainAuthenticator::new(chain, source), sa)
}

fn authn(a: &ChainAuthenticator, token: &str) -> Result<Identity, ApiError> {
    let hdr = format!("Bearer {token}");
    let creds = Credentials {
        client_cert_chain: &[],
        authorization: Some(&hdr),
    };
    block_on(a.authenticate(&creds))
}

#[test]
fn deleting_or_recreating_bound_objects_revokes_tokens() {
    let a = Arc::new(api());
    let (c, sa) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/ns/serviceaccounts",
        json!({"metadata": {"name": "sa"}}),
    );
    assert_eq!(c, 201, "{sa}");
    let sa_uid = sa["metadata"]["uid"].as_str().unwrap().to_owned();
    let mut p = pod("p", "");
    p["spec"]["serviceAccountName"] = json!("sa");
    let (c, po) = req(&a, Method::Post, PODS, p.clone());
    assert_eq!(c, 201, "{po}");
    let pod_uid = po["metadata"]["uid"].as_str().unwrap().to_owned();
    let (auth, issuer) = sa_authenticator(&a);
    let clock = rk_authn::SystemClock;
    let pod_token = issuer
        .issue_token(
            &IssueTokenParams::new("ns", "sa", &sa_uid).with_pod(ObjectRef::new("p", &pod_uid)),
            &clock,
        )
        .unwrap()
        .token;
    let sa_token = issuer
        .issue_token(&IssueTokenParams::new("ns", "sa", &sa_uid), &clock)
        .unwrap()
        .token;
    assert_eq!(
        authn(&auth, &pod_token).unwrap().username,
        "system:serviceaccount:ns:sa"
    );
    assert!(peek_bound_claims(Some(&format!("Bearer {pod_token}"))).is_some());

    // Pod deleted → pod-bound token revoked; recreated (new UID) → still revoked.
    assert_eq!(
        req(&a, Method::Delete, &format!("{PODS}/p"), Value::Null).0,
        200
    );
    assert_eq!(authn(&auth, &pod_token).unwrap_err().code(), 401);
    assert_eq!(req(&a, Method::Post, PODS, p).0, 201);
    assert_eq!(authn(&auth, &pod_token).unwrap_err().code(), 401);
    // The SA-only token is unaffected ...
    authn(&auth, &sa_token).unwrap();
    // ... until the ServiceAccount is recreated with a new UID.
    let sas = "/api/v1/namespaces/ns/serviceaccounts";
    assert_eq!(
        req(&a, Method::Delete, &format!("{sas}/sa"), Value::Null).0,
        200
    );
    assert_eq!(authn(&auth, &sa_token).unwrap_err().code(), 401);
    assert_eq!(
        req(&a, Method::Post, sas, json!({"metadata": {"name": "sa"}})).0,
        201
    );
    assert_eq!(authn(&auth, &sa_token).unwrap_err().code(), 401);
}

/// A source whose storage is unavailable.
struct Broken;

impl BoundObjectSource for Broken {
    fn prefetch<'a>(&'a self, _c: &'a KubernetesClaims) -> BoundFuture<'a> {
        Box::pin(async { Err(ApiError::internal("etcd unavailable")) })
    }
}

#[test]
fn bound_object_lookup_errors_fail_closed() {
    let a = Arc::new(api());
    let (_, issuer) = sa_authenticator(&a);
    let token = issuer
        .issue_token(
            &IssueTokenParams::new("ns", "sa", "uid-1"),
            &rk_authn::SystemClock,
        )
        .unwrap()
        .token;
    let chain = AuthenticatorChain::new().with_service_account(issuer);
    let broken = ChainAuthenticator::new(chain, Arc::new(Broken));
    let e = authn(&broken, &token).unwrap_err();
    assert_eq!(e.code(), 500);
    assert!(e.message().contains("etcd unavailable"));
}

// ---------------------------------------------------------------------------
// P1.3 routing: named POST, cross-namespace DELETECOLLECTION, named watch
// ---------------------------------------------------------------------------

#[test]
fn named_post_and_cross_namespace_deletecollection_are_405() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    let (c, o) = req(&a, Method::Post, &format!("{CMS}/a"), cm("a"));
    assert_eq!(c, 405, "{o}");
    assert_eq!(o["reason"], "MethodNotAllowed");
    let (c, o) = req(&a, Method::Delete, "/api/v1/configmaps", Value::Null);
    assert_eq!(c, 405, "{o}");
    // Still present; namespaced DELETECOLLECTION works.
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/a"), Value::Null).0,
        200
    );
    assert_eq!(req(&a, Method::Delete, CMS, Value::Null).0, 200);
    // Subresource POSTs keep working.
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "")).0, 201);
    let b = json!({"apiVersion": "v1", "kind": "Binding", "metadata": {"name": "p"},
                   "target": {"kind": "Node", "name": "n1"}});
    assert_eq!(
        req(&a, Method::Post, &format!("{PODS}/p/binding"), b).0,
        201
    );
}

#[test]
fn named_watch_is_restricted_to_the_name() {
    // `watcher` may only watch configmap `a` (resourceNames).
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("watcher", "watch", "configmaps", "a"),
        ("getter", "get", "configmaps", "a"),
    ]));
    let w = Identity::new("watcher");
    let g = Identity::new("getter");
    // Upstream single-object watches: legacy `/watch/.../a` and collection
    // `?watch=true&fieldSelector=metadata.name=a` (`requestinfo.go:221-251`).
    for path in [
        "/api/v1/watch/namespaces/ns/configmaps/a".to_owned(),
        format!("{CMS}?watch=true&fieldSelector=metadata.name%3Da"),
    ] {
        let reply = call_as(&a, &w, Method::Get, &path, &[], "");
        let RestReply::Watch(_) = reply else {
            panic!("{path}: {:?}", json_of(reply));
        };
    }
    // Named GET with `?watch=true` stays verb `get` (upstream `requestinfo.go:222`):
    // denied for watch-only user, allowed for get-only user.
    let (c, _) = json_of(call_as(
        &a,
        &w,
        Method::Get,
        &format!("{CMS}/a?watch=true"),
        &[],
        "",
    ));
    assert_eq!(c, 403);
    // Unnamed watch is denied.
    let (c, _) = json_of(call_as(
        &a,
        &w,
        Method::Get,
        &format!("{CMS}?watch=true"),
        &[],
        "",
    ));
    assert_eq!(c, 403);
    let reply = call_as(
        &a,
        &w,
        Method::Get,
        "/api/v1/watch/namespaces/ns/configmaps/a",
        &[],
        "",
    );
    let reply2 = call_as(
        &a,
        &w,
        Method::Get,
        &format!("{CMS}?watch=true&fieldSelector=metadata.name%3Da"),
        &[],
        "",
    );
    assert_eq!(req(&a, Method::Post, CMS, cm("b")).0, 201);
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    assert_eq!(req(&a, Method::Post, CMS, cm("c")).0, 201);
    // Named GET with `?watch=true` returns the ConfigMap (verb `get`).
    let (c, got) = json_of(call_as(
        &a,
        &g,
        Method::Get,
        &format!("{CMS}/a?watch=true"),
        &[],
        "",
    ));
    assert_eq!(c, 200, "{got}");
    assert_eq!(got["kind"], "ConfigMap");
    assert_eq!(got["metadata"]["name"], "a");
    for r in [reply, reply2] {
        let evs = drain(r).unwrap();
        let names: Vec<&str> = evs
            .iter()
            .map(|e| e.object["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["a"], "{evs:?}");
    }
    // A conflicting field selector is a 400.
    let (c, o) = json_of(call_as(
        &a,
        &w,
        Method::Get,
        "/api/v1/watch/namespaces/ns/configmaps/a?fieldSelector=metadata.name%3Db",
        &[],
        "",
    ));
    assert_eq!(c, 400, "{o}");
    assert_eq!(
        msg(&o),
        "fieldSelector metadata.name doesn't match requested name"
    );
}

// ---------------------------------------------------------------------------
// P1.4 RBAC escalate / bind
// ---------------------------------------------------------------------------

const ROLES: &str = "/apis/rbac.authorization.k8s.io/v1/namespaces/ns/roles";
const RBS: &str = "/apis/rbac.authorization.k8s.io/v1/namespaces/ns/rolebindings";
const CROLES: &str = "/apis/rbac.authorization.k8s.io/v1/clusterroles";
const CRBS: &str = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";

fn role(name: &str, resource: &str) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
           "metadata": {"name": name},
           "rules": [{"apiGroups": [""], "resources": [resource], "verbs": ["get"]}]})
}

fn binding(kind: &str, name: &str, role_kind: &str, role: &str, user: &str) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind,
           "metadata": {"name": name},
           "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": role},
           "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": user}]})
}

#[test]
fn rbac_writes_cannot_escalate() {
    // Everyone may write RBAC objects; only `carol` holds explicit `bind`
    // and `escalate` permissions.
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("carol", "*", "*", "*"),
        ("*", "create", "*", "*"),
        ("*", "update", "*", "*"),
        ("*", "patch", "*", "*"),
        ("*", "get", "*", "*"),
    ]));
    // Admin (system:masters) sets up alice's real authority: get configmaps.
    assert_eq!(
        req(&a, Method::Post, ROLES, role("cm-reader", "configmaps")).0,
        201
    );
    assert_eq!(
        req(
            &a,
            Method::Post,
            RBS,
            binding("RoleBinding", "alice-cm", "Role", "cm-reader", "alice")
        )
        .0,
        201
    );
    let alice = Identity::new("alice");
    // Within her authority: allowed.
    let (c, o) = req_as(
        &a,
        &alice,
        Method::Post,
        ROLES,
        &role("mine", "configmaps"),
        JSON,
    );
    assert_eq!(c, 201, "{o}");
    // Granting secrets she does not hold: forbidden (create and update).
    let (c, o) = req_as(
        &a,
        &alice,
        Method::Post,
        ROLES,
        &role("esc", "secrets"),
        JSON,
    );
    assert_eq!(c, 403, "{o}");
    assert!(
        msg(&o).starts_with("roles.rbac.authorization.k8s.io \"esc\" is forbidden"),
        "{o}"
    );
    let mut upd = role("mine", "secrets");
    upd["metadata"]["resourceVersion"] = o_rv(&a, &format!("{ROLES}/mine"));
    let (c, o) = req_as(
        &a,
        &alice,
        Method::Put,
        &format!("{ROLES}/mine"),
        &upd,
        JSON,
    );
    assert_eq!(c, 403, "{o}");
    let (c, o) = req_as(
        &a,
        &alice,
        Method::Post,
        CROLES,
        &json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "esc"},
                "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}),
        JSON,
    );
    assert_eq!(c, 403, "{o}");
    // Binding a role she does not fully hold needs `bind`.
    assert_eq!(
        req(&a, Method::Post, ROLES, role("secret-reader", "secrets")).0,
        201
    );
    assert_eq!(
        req(
            &a,
            Method::Post,
            CROLES,
            json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                   "metadata": {"name": "cluster-admin"},
                   "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]})
        )
        .0,
        201
    );
    let b = binding("RoleBinding", "esc", "Role", "secret-reader", "alice");
    let (c, o) = req_as(&a, &alice, Method::Post, RBS, &b, JSON);
    assert_eq!(c, 403, "{o}");
    let crb = binding(
        "ClusterRoleBinding",
        "esc",
        "ClusterRole",
        "cluster-admin",
        "alice",
    );
    let (c, o) = req_as(&a, &alice, Method::Post, CRBS, &crb, JSON);
    assert_eq!(c, 403, "{o}");
    // carol holds `bind` / `escalate` through the configured authorizer.
    let carol = Identity::new("carol");
    assert_eq!(req_as(&a, &carol, Method::Post, RBS, &b, JSON).0, 201);
    assert_eq!(
        req_as(
            &a,
            &carol,
            Method::Post,
            ROLES,
            &role("esc", "secrets"),
            JSON
        )
        .0,
        201
    );
}

/// RB3 regression: invalid `roleRef` on RoleBinding / ClusterRoleBinding
/// create returns `422 Invalid` with `details.causes` (even for
/// `system:masters`), and binding a missing Role / ClusterRole as a non-admin
/// returns `404 NotFound` matching upstream `policybased/storage.go`.
#[test]
fn rb3_invalid_role_ref_returns_422_and_missing_role_returns_404() {
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("alice", "create", "rolebindings", "*"),
        ("alice", "create", "clusterrolebindings", "*"),
        ("alice", "update", "rolebindings", "*"),
        ("alice", "get", "rolebindings", "*"),
    ]));
    // Admin invalid roleRef cases (O3, O4, O5, O5b, O17) -> 422 Invalid with causes.
    let invalid_cases = [
        (
            RBS,
            "RoleBinding",
            "rb-k",
            "rbac.authorization.k8s.io",
            "Foo",
            "view",
            "roleRef.kind",
            "FieldValueNotSupported",
        ),
        (
            RBS,
            "RoleBinding",
            "rb-g",
            "rbac",
            "ClusterRole",
            "view",
            "roleRef.apiGroup",
            "FieldValueNotSupported",
        ),
        (
            RBS,
            "RoleBinding",
            "rb-n",
            "rbac.authorization.k8s.io",
            "ClusterRole",
            "",
            "roleRef.name",
            "FieldValueRequired",
        ),
        (
            RBS,
            "RoleBinding",
            "rb-n2",
            "rbac.authorization.k8s.io",
            "ClusterRole",
            "view/x",
            "roleRef.name",
            "FieldValueInvalid",
        ),
        (
            CRBS,
            "ClusterRoleBinding",
            "crb-r",
            "rbac.authorization.k8s.io",
            "Role",
            "view",
            "roleRef.kind",
            "FieldValueNotSupported",
        ),
    ];
    for (path, kind, name, group, role_kind, role_name, field, cause_reason) in invalid_cases {
        let body = json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": name},
            "roleRef": {"apiGroup": group, "kind": role_kind, "name": role_name},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "u"}]
        });
        let (code, o) = req(&a, Method::Post, path, body);
        assert_eq!(code, 422, "{name}: {o}");
        assert_eq!(o["reason"], "Invalid", "{name}: {o}");
        assert_eq!(o["details"]["kind"], kind, "{name}: {o}");
        let causes = o["details"]["causes"].as_array().expect("causes");
        assert!(
            causes
                .iter()
                .any(|c| c["field"] == field && c["reason"] == cause_reason),
            "{name}: expected ({field}, {cause_reason}) in {o}"
        );
    }

    // O4b: empty roleRef.apiGroup defaults to rbac.authorization.k8s.io -> 201.
    let (code, o) = req(
        &a,
        Method::Post,
        RBS,
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "rb-g2"},
            "roleRef": {"apiGroup": "", "kind": "ClusterRole", "name": "view"},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "u"}]
        }),
    );
    assert_eq!(code, 201, "{o}");
    assert_eq!(o["roleRef"]["apiGroup"], "rbac.authorization.k8s.io");

    // E6b: system:masters binding a non-existent Role succeeds (201).
    let (code, o) = req(
        &a,
        Method::Post,
        RBS,
        binding("RoleBinding", "b-nope-admin", "Role", "nope", "eve"),
    );
    assert_eq!(code, 201, "{o}");

    // E6: non-admin binding a non-existent Role returns 404 NotFound with
    // upstream's binding GroupResource and referenced role name.
    let alice = Identity::new("alice");
    let (code, o) = req_as(
        &a,
        &alice,
        Method::Post,
        RBS,
        &binding("RoleBinding", "b-nope", "Role", "nope", "eve"),
        JSON,
    );
    assert_eq!(code, 404, "{o}");
    assert_eq!(o["reason"], "NotFound", "{o}");
    assert_eq!(
        o["message"], "rolebindings.rbac.authorization.k8s.io \"nope\" not found",
        "{o}"
    );
    assert_eq!(o["details"]["name"], "nope", "{o}");
    assert_eq!(o["details"]["group"], "rbac.authorization.k8s.io", "{o}");
    assert_eq!(o["details"]["kind"], "rolebindings", "{o}");

    // Non-admin ClusterRoleBinding to a missing ClusterRole -> 404 NotFound.
    let (code, o) = req_as(
        &a,
        &alice,
        Method::Post,
        CRBS,
        &binding(
            "ClusterRoleBinding",
            "crb-nope",
            "ClusterRole",
            "nope-cr",
            "eve",
        ),
        JSON,
    );
    assert_eq!(code, 404, "{o}");
    assert_eq!(o["reason"], "NotFound", "{o}");
    assert_eq!(
        o["message"], "clusterrolebindings.rbac.authorization.k8s.io \"nope-cr\" not found",
        "{o}"
    );

    // P2-1 / RB3: non-privileged caller with unsupported `roleRef.kind` gets 500
    // from upstream's rule resolver (`policybased/storage.go:82-98`,
    // `validation/rule.go:239-258`, `responsewriters/status.go:72`): bare
    // message, empty reason, no details.
    let (code, o) = req_as(
        &a,
        &alice,
        Method::Post,
        RBS,
        &json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "alice-bad-kind"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Foo", "name": "view"},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "u"}]
        }),
        JSON,
    );
    assert_eq!(code, 500, "{o}");
    assert_eq!(
        o,
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": "unsupported role reference kind: \"Foo\"",
            "code": 500,
        }),
        "RB3 500 body must match upstream responsewriters/status.go:72 verbatim: {o}"
    );

    // P1-2: RoleBinding with wrong `roleRef.apiGroup` and missing Role, from a
    // caller without `bind`, resolves the Role by kind & name FIRST -> 404
    // (policybased/storage.go:82, rule.go:240).
    let (code, o) = req_as(
        &a,
        &alice,
        Method::Post,
        RBS,
        &json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "wrong-group-missing-role"},
            "roleRef": {"apiGroup": "wrong.example", "kind": "Role", "name": "missing"},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "u"}]
        }),
        JSON,
    );
    assert_eq!(code, 404, "wrong apiGroup + missing Role must 404: {o}");
    assert_eq!(o["reason"], "NotFound", "{o}");
    assert_eq!(
        o["message"], "rolebindings.rbac.authorization.k8s.io \"missing\" not found",
        "{o}"
    );

    // P1-2b: RoleBinding with wrong `roleRef.apiGroup` and an existing Role
    // whose permissions alice does NOT hold must run coverage check -> 403
    // (never skip coverage straight to 422).
    let (code, o) = req(
        &a,
        Method::Post,
        ROLES,
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "secret-reader"},
            "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]
        }),
    );
    assert_eq!(code, 201, "{o}");
    let (code, o) = req_as(
        &a,
        &alice,
        Method::Post,
        RBS,
        &json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "wrong-group-uncovered-role"},
            "roleRef": {"apiGroup": "wrong.example", "kind": "Role", "name": "secret-reader"},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "u"}]
        }),
        JSON,
    );
    assert_eq!(
        code, 403,
        "wrong apiGroup + uncovered existing Role must 403: {o}"
    );
    assert_eq!(o["reason"], "Forbidden", "{o}");

    // P1-2c: Once the caller holds the referenced Role's rules, coverage passes
    // and strategy validation rejects the wrong `apiGroup` with 422.
    let (code, o) = req(
        &a,
        Method::Post,
        ROLES,
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "empty-role"},
            "rules": []
        }),
    );
    assert_eq!(code, 201, "{o}");
    let (code, o) = req_as(
        &a,
        &alice,
        Method::Post,
        RBS,
        &json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "wrong-group-covered-role"},
            "roleRef": {"apiGroup": "wrong.example", "kind": "Role", "name": "empty-role"},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "u"}]
        }),
        JSON,
    );
    assert_eq!(
        code, 422,
        "wrong apiGroup + covered Role must reach 422: {o}"
    );
    assert_eq!(o["reason"], "Invalid", "{o}");
}

/// P1-3: Server-side apply to a missing Role checks `escalate` with the URL
/// name (`reporter`, upstream `escalation_check.go:79`), not collection-create
/// scope (`""`), AND P0-2: dot names & dot namespaces authorize as resource
/// requests before storage validation (`400 Name parameter invalid` / `500 invalid key`).
#[test]
fn r4_ssa_role_create_uses_url_name_and_dot_paths_authorize_as_resources() {
    struct ScopedAuthz;
    impl Authorizer for ScopedAuthz {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            if a.identity.username == "system:admin" {
                return Decision::Allow;
            }
            if a.identity.username == "ssa-escalator"
                && a.resource_request
                && a.api_group == "rbac.authorization.k8s.io"
                && a.resource == "roles"
                && a.namespace == "default"
            {
                let allowed = matches!(a.verb, "create" | "patch")
                    || (a.verb == "escalate" && a.name == "reporter");
                return if allowed {
                    Decision::Allow
                } else {
                    Decision::Deny("not granted".to_owned())
                };
            }
            if a.identity.username == "cm-reader"
                && a.resource_request
                && a.api_group.is_empty()
                && a.resource == "configmaps"
                && a.verb == "get"
            {
                return Decision::Allow;
            }
            Decision::Deny("denied".to_owned())
        }
    }

    let a = api().with_authorizer(ScopedAuthz);
    let _ = req(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
    );

    // P1-3: SSA create of missing Role `reporter` with rules outside caller's
    // own coverage succeeds (201) via `escalate` scoped to name `reporter`.
    let escalator = Identity::new("ssa-escalator");
    let role_body = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "reporter"},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]
    });
    let (code, o) = req_as(
        &a,
        &escalator,
        Method::Patch,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles/reporter?fieldManager=review",
        &role_body,
        "application/apply-patch+yaml",
    );
    assert_eq!(
        code, 201,
        "SSA create of missing Role must check escalate with URL name: {o}"
    );

    // Same SSA create for a different name `other` is denied (403).
    let other_body = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "other"},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]
    });
    let (code, o) = req_as(
        &a,
        &escalator,
        Method::Patch,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles/other?fieldManager=review",
        &other_body,
        "application/apply-patch+yaml",
    );
    assert_eq!(code, 403, "unscoped role name must still be denied: {o}");

    // P0-2: resource-only `get configmaps` reader (NO non-resource grant!)
    // reaches 400 `Name parameter invalid` on `%2e%2e` (with and without `?watch=true`)
    // and 500 `invalid key` on namespace `%2e%2e`.
    let reader = Identity::new("cm-reader");
    for path in [
        "/api/v1/namespaces/default/configmaps/%2e%2e",
        "/api/v1/namespaces/default/configmaps/%2e%2e?watch=true",
    ] {
        assert!(
            block_on(a.authorize_request(Method::Get, path, &reader)).is_ok(),
            "pre-body authz must classify {path} as resource get configmaps"
        );
        let (code, o) = req_as(&a, &reader, Method::Get, path, &Value::Null, JSON);
        assert_eq!(code, 400, "{path}: {o}");
        assert_eq!(o["reason"], "BadRequest", "{path}: {o}");
        assert!(
            o["message"]
                .as_str()
                .unwrap_or("")
                .contains("Name parameter invalid"),
            "{path}: {o}"
        );
    }

    let dot_ns_path = "/api/v1/namespaces/%2e%2e/configmaps/c";
    assert!(
        block_on(a.authorize_request(Method::Get, dot_ns_path, &reader)).is_ok(),
        "pre-body authz must classify dot namespace as resource get configmaps"
    );
    let (code, o) = req_as(&a, &reader, Method::Get, dot_ns_path, &Value::Null, JSON);
    assert_eq!(code, 500, "{dot_ns_path}: {o}");
    assert!(
        o["message"].as_str().unwrap_or("").contains("invalid key"),
        "{dot_ns_path}: {o}"
    );
    assert!(o.get("reason").is_none() || o["reason"] == "", "{o}");
    assert!(o.get("details").is_none(), "{o}");

    // Unauthorized caller gets 403 resource Forbidden (not 400 / 500 / non-resource).
    let nobody = Identity::new("nobody");
    let e = block_on(a.authorize_request(
        Method::Get,
        "/api/v1/namespaces/default/configmaps/%2e%2e",
        &nobody,
    ))
    .unwrap_err();
    assert_eq!(e.code(), 403);
    assert!(
        e.message().contains(
            "cannot get resource \"configmaps\" in API group \"\" in the namespace \"default\""
        ),
        "{}",
        e.message()
    );
}

/// P1-1 general authz parity + P1-2 binding write-path escalation coverage
/// (create, update, merge/json patch, SSA create & update, dry-run).
#[test]
fn p1_1_namespace_authz_and_p1_2_all_binding_write_paths_enforce_escalation() {
    // 1. P1-1: general authz receives `namespace = "team-a"` on `GET /api/v1/namespaces/team-a`.
    struct NsScopedGet;
    impl Authorizer for NsScopedGet {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            if a.identity.username == "system:admin" {
                return Decision::Allow;
            }
            if a.identity.username == "team-reader"
                && a.resource_request
                && a.api_group.is_empty()
                && a.resource == "namespaces"
                && a.verb == "get"
                && a.namespace == "team-a"
                && a.name == "team-a"
            {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        }
    }
    let ns_api = api().with_authorizer(NsScopedGet);
    assert_eq!(
        req(
            &ns_api,
            Method::Post,
            "/api/v1/namespaces",
            json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a"}})
        )
        .0,
        201
    );
    let reader = Identity::new("team-reader");
    let (c, o) = json_of(call_as(
        &ns_api,
        &reader,
        Method::Get,
        "/api/v1/namespaces/team-a",
        &[],
        "",
    ));
    assert_eq!(
        c, 200,
        "namespace-scoped grant must authorize GET Namespace: {o}"
    );
    assert_eq!(o["metadata"]["name"], "team-a");
    // Pre-body `authorize_request` must agree (one source of truth).
    block_on(async {
        assert!(
            ns_api
                .authorize_request(Method::Get, "/api/v1/namespaces/team-a", &reader)
                .await
                .is_ok()
        );
    });

    // 2. P1-2: no RoleBinding write path may reach storage without escalation/bind checks:
    // create, update, merge-patch, json-patch, SSA create, SSA update, dry-run.
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("alice", "create", "rolebindings", "*"),
        ("alice", "update", "rolebindings", "*"),
        ("alice", "patch", "rolebindings", "*"),
        ("alice", "get", "rolebindings", "*"),
    ]));
    // Seed an escalating Role `secret-admin` and a held Role `pod-reader`.
    assert_eq!(
        req(
            &a,
            Method::Post,
            "/apis/rbac.authorization.k8s.io/v1/namespaces/ns/roles",
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "secret-admin"},
                "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]
            })
        )
        .0,
        201
    );
    assert_eq!(
        req(
            &a,
            Method::Post,
            "/apis/rbac.authorization.k8s.io/v1/namespaces/ns/roles",
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "pod-reader"},
                "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]
            })
        )
        .0,
        201
    );
    // Admin creates an existing RoleBinding referencing `secret-admin`.
    assert_eq!(
        req(
            &a,
            Method::Post,
            RBS,
            binding("RoleBinding", "existing-rb", "Role", "secret-admin", "bob")
        )
        .0,
        201
    );
    let alice = Identity::new("alice");
    let esc_rb = binding("RoleBinding", "esc-create", "Role", "secret-admin", "alice");

    // Create + dry-run create -> 403.
    for q in ["", "?dryRun=All"] {
        let (c, o) = req_as(
            &a,
            &alice,
            Method::Post,
            &format!("{RBS}{q}"),
            &esc_rb,
            JSON,
        );
        assert_eq!(c, 403, "create{q}: {o}");
    }
    // Update + dry-run update (adding alice as subject on existing escalating binding) -> 403.
    let (_, mut existing) = req(&a, Method::Get, &format!("{RBS}/existing-rb"), Value::Null);
    existing["subjects"] = json!([
        {"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "bob"},
        {"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}
    ]);
    for q in ["", "?dryRun=All"] {
        let (c, o) = req_as(
            &a,
            &alice,
            Method::Put,
            &format!("{RBS}/existing-rb{q}"),
            &existing,
            JSON,
        );
        assert_eq!(c, 403, "update{q}: {o}");
    }
    // Merge-patch + dry-run merge-patch -> 403.
    let merge_body =
        r#"{"subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"alice"}]}"#;
    for q in ["", "?dryRun=All"] {
        let (c, o) = json_of(call_as(
            &a,
            &alice,
            Method::Patch,
            &format!("{RBS}/existing-rb{q}"),
            merge_body.as_bytes(),
            "application/merge-patch+json",
        ));
        assert_eq!(c, 403, "merge-patch{q}: {o}");
    }
    // JSON-patch + dry-run JSON-patch -> 403.
    let jp_body = r#"[{"op":"add","path":"/subjects/-","value":{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"alice"}}]"#;
    for q in ["", "?dryRun=All"] {
        let (c, o) = json_of(call_as(
            &a,
            &alice,
            Method::Patch,
            &format!("{RBS}/existing-rb{q}"),
            jp_body.as_bytes(),
            "application/json-patch+json",
        ));
        assert_eq!(c, 403, "json-patch{q}: {o}");
    }
    // SSA create + dry-run SSA create -> 403.
    let ssa_create = "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: esc-ssa-create\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: secret-admin\nsubjects:\n- kind: User\n  apiGroup: rbac.authorization.k8s.io\n  name: alice\n";
    for q in ["", "&dryRun=All"] {
        let (c, o) = json_of(call_as(
            &a,
            &alice,
            Method::Patch,
            &format!("{RBS}/esc-ssa-create?fieldManager=test{q}"),
            ssa_create.as_bytes(),
            "application/apply-patch+yaml",
        ));
        assert_eq!(c, 403, "ssa-create{q}: {o}");
    }
    // SSA update + dry-run SSA update -> 403.
    let ssa_upd = "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: existing-rb\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: secret-admin\nsubjects:\n- kind: User\n  apiGroup: rbac.authorization.k8s.io\n  name: alice\n";
    for q in ["", "&dryRun=All"] {
        let (c, o) = json_of(call_as(
            &a,
            &alice,
            Method::Patch,
            &format!("{RBS}/existing-rb?fieldManager=test&force=true{q}"),
            ssa_upd.as_bytes(),
            "application/apply-patch+yaml",
        ));
        assert_eq!(c, 403, "ssa-update{q}: {o}");
    }
    // Direct create path (used by create-on-update once DL3 enables cou=true):
    // calling `ApiPipeline::create` directly for a non-admin escalating binding -> 403.
    block_on(async {
        let mut rb_obj = rk_api_rbac::RoleBinding::default();
        rb_obj.metadata.name = "esc-cou".into();
        rb_obj.role_ref = rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".into(),
            kind: "Role".into(),
            name: "secret-admin".into(),
        };
        let err = a
            .create("ns", rb_obj, &WriteOpts::new(&alice, false))
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            403,
            "create-on-update create path must enforce escalation"
        );
    });
    // Confirm nothing leaked to storage.
    assert_eq!(
        req(&a, Method::Get, &format!("{RBS}/esc-create"), Value::Null).0,
        404
    );
    assert_eq!(
        req(
            &a,
            Method::Get,
            &format!("{RBS}/esc-ssa-create"),
            Value::Null
        )
        .0,
        404
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{RBS}/esc-cou"), Value::Null).0,
        404
    );
}

fn o_rv(a: &Api, path: &str) -> Value {
    let (c, o) = req(a, Method::Get, path, Value::Null);
    assert_eq!(c, 200, "{o}");
    json!(rv(&o))
}

// ---------------------------------------------------------------------------
// P1.5 create-on-update authorization, P1.9 unconditional updates
// ---------------------------------------------------------------------------

const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/ns/leases";

fn lease(name: &str) -> Value {
    json!({"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
           "metadata": {"name": name}, "spec": {"holderIdentity": "x"}})
}

#[test]
fn create_on_update_requires_create_permission() {
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("updater", "update", "leases", "*"),
        ("creator", "update", "leases", "*"),
        ("creator", "create", "leases", "*"),
    ]));
    let up = Identity::new("updater");
    for q in ["", "?dryRun=All"] {
        let (c, o) = req_as(
            &a,
            &up,
            Method::Put,
            &format!("{LEASES}/l{q}"),
            &lease("l"),
            JSON,
        );
        assert_eq!(c, 403, "{o}");
        assert!(msg(&o).contains("cannot create resource \"leases\""), "{o}");
    }
    let cr = Identity::new("creator");
    let (c, o) = req_as(
        &a,
        &cr,
        Method::Put,
        &format!("{LEASES}/l"),
        &lease("l"),
        JSON,
    );
    assert_eq!(c, 201, "{o}");
}

#[test]
fn lease_and_pdb_reject_unconditional_updates() {
    let a = api();
    // Lease: create-on-update allowed, unconditional update not.
    assert_eq!(
        req(&a, Method::Put, &format!("{LEASES}/l"), lease("l")).0,
        201
    );
    let (c, o) = req(&a, Method::Put, &format!("{LEASES}/l"), lease("l"));
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        msg(&o),
        "leases.coordination.k8s.io \"l\" is invalid: metadata.resourceVersion: Invalid value: 0: must be specified for an update"
    );
    let mut l = lease("l");
    l["metadata"]["resourceVersion"] = o_rv(&a, &format!("{LEASES}/l"));
    assert_eq!(req(&a, Method::Put, &format!("{LEASES}/l"), l).0, 200);
    let pdb = json!({"apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
                     "metadata": {"name": "b"}, "spec": {"minAvailable": 1}});
    assert_eq!(req(&a, Method::Post, PDBS, pdb.clone()).0, 201);
    let (c, o) = req(&a, Method::Put, &format!("{PDBS}/b"), pdb);
    assert_eq!(c, 422, "{o}");
    // ConfigMaps still allow unconditional updates.
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    assert_eq!(req(&a, Method::Put, &format!("{CMS}/a"), cm("a")).0, 200);
}

// ---------------------------------------------------------------------------
// P1.6 DELETE admission, namespace lifecycle, binding / eviction admission
// ---------------------------------------------------------------------------

#[test]
fn namespace_deletion_goes_through_admission_and_finalization() {
    let a = with_plugins(&[BuiltinPlugin::NamespaceLifecycle]);
    let nss = "/api/v1/namespaces";
    for n in ["default", "x", "y", "t"] {
        assert_eq!(req(&a, Method::Post, nss, ns_obj(n)).0, 201);
    }
    let (c, o) = req(&a, Method::Delete, &format!("{nss}/default"), Value::Null);
    assert_eq!(c, 403, "{o}");
    // Single delete: Terminating, never physically removed while finalizers remain.
    let (c, o) = req(&a, Method::Delete, &format!("{nss}/x"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["phase"], "Terminating");
    assert!(o["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(
        req(&a, Method::Delete, &format!("{nss}/x"), Value::Null).0,
        200
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{nss}/x"), Value::Null).0,
        200
    );
    // DeleteCollection uses the same lifecycle.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{nss}?labelSelector=kubernetes.io%2Fmetadata.name%3Dy"),
        Value::Null,
    );
    assert_eq!(c, 200, "{o}");
    let (c, o) = req(&a, Method::Get, &format!("{nss}/y"), Value::Null);
    assert_eq!(c, 200);
    assert_eq!(o["status"]["phase"], "Terminating");
    // Binding / eviction run CREATE admission: no new content in a
    // terminating namespace.
    assert_eq!(
        req(&a, Method::Post, "/api/v1/namespaces/t/pods", pod("p", "")).0,
        201
    );
    assert_eq!(
        req(&a, Method::Delete, &format!("{nss}/t"), Value::Null).0,
        200
    );
    let b = json!({"apiVersion": "v1", "kind": "Binding", "metadata": {"name": "p"},
                   "target": {"kind": "Node", "name": "n1"}});
    let (c, o) = req(&a, Method::Post, "/api/v1/namespaces/t/pods/p/binding", b);
    assert_eq!(c, 403, "{o}");
    let ev = json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "p"}});
    let (c, o) = req(&a, Method::Post, "/api/v1/namespaces/t/pods/p/eviction", ev);
    assert_eq!(c, 403, "{o}");
    // Finalizing x (spec.finalizers emptied) removes it.
    let (_, mut x) = req(&a, Method::Get, &format!("{nss}/x"), Value::Null);
    x["spec"]["finalizers"] = json!([]);
    let (c, o) = req(&a, Method::Put, &format!("{nss}/x/finalize"), x);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{nss}/x"), Value::Null).0,
        404
    );
}

#[test]
fn metadata_finalizers_keep_terminating_namespace() {
    let a = api();
    let nss = "/api/v1/namespaces";
    let mut n = ns_obj("z");
    n["metadata"]["finalizers"] = json!(["example.com/hold"]);
    assert_eq!(req(&a, Method::Post, nss, n).0, 201);
    assert_eq!(
        req(&a, Method::Delete, &format!("{nss}/z"), Value::Null).0,
        200
    );
    let (_, mut z) = req(&a, Method::Get, &format!("{nss}/z"), Value::Null);
    z["spec"]["finalizers"] = json!([]);
    assert_eq!(req(&a, Method::Put, &format!("{nss}/z/finalize"), z).0, 200);
    // metadata.finalizers still pending: DELETE keeps it.
    assert_eq!(
        req(&a, Method::Delete, &format!("{nss}/z"), Value::Null).0,
        200
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{nss}/z"), Value::Null).0,
        200
    );
}

// ---------------------------------------------------------------------------
// P1.7 LimitRanger for PVCs
// ---------------------------------------------------------------------------

#[test]
fn limit_ranges_apply_to_persistent_volume_claims() {
    let a = with_plugins(&[BuiltinPlugin::LimitRanger]);
    let lr = json!({"apiVersion": "v1", "kind": "LimitRange", "metadata": {"name": "storage"},
                    "spec": {"limits": [{"type": "PersistentVolumeClaim",
                                          "max": {"storage": "1Gi"}}]}});
    assert_eq!(
        req(&a, Method::Post, "/api/v1/namespaces/ns/limitranges", lr).0,
        201
    );
    let pvcs = "/api/v1/namespaces/ns/persistentvolumeclaims";
    let (c, o) = req(&a, Method::Post, pvcs, pvc("big", "2Gi"));
    assert_eq!(c, 403, "{o}");
    assert_eq!(req(&a, Method::Post, pvcs, pvc("ok", "500Mi")).0, 201);
}

fn pvc(name: &str, size: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name},
           "spec": {"accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": size}}}})
}

// ---------------------------------------------------------------------------
// P1.8 eviction
// ---------------------------------------------------------------------------

fn set_pod_status(a: &Api, name: &str, ready: bool) {
    let (_, mut p) = req(a, Method::Get, &format!("{PODS}/{name}"), Value::Null);
    p["status"] = json!({"phase": "Running", "conditions": [
        {"type": "Ready", "status": if ready { "True" } else { "False" }}]});
    let (c, o) = req(a, Method::Put, &format!("{PODS}/{name}/status"), p);
    assert_eq!(c, 200, "{o}");
}

fn make_pdb(a: &Api, name: &str, policy: Option<&str>, allowed: i32, cur: i32, desired: i32) {
    let mut pdb = json!({"apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
                         "metadata": {"name": name},
                         "spec": {"minAvailable": 1,
                                  "selector": {"matchLabels": {"app": "x"}}}});
    if let Some(p) = policy {
        pdb["spec"]["unhealthyPodEvictionPolicy"] = json!(p);
    }
    let (c, mut o) = req(a, Method::Post, PDBS, pdb);
    assert_eq!(c, 201, "{o}");
    o["status"] = json!({"observedGeneration": 1, "disruptionsAllowed": allowed,
                         "currentHealthy": cur, "desiredHealthy": desired, "expectedPods": 2});
    let (c, o) = req(a, Method::Put, &format!("{PDBS}/{name}/status"), o);
    assert_eq!(c, 200, "{o}");
}

fn evict(a: &Api, name: &str, opts: Value) -> (u16, Value) {
    let mut ev = json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": name}});
    if !opts.is_null() {
        ev["deleteOptions"] = opts;
    }
    req(a, Method::Post, &format!("{PODS}/{name}/eviction"), ev)
}

fn disruptions_allowed(a: &Api, pdb: &str) -> i64 {
    let (_, o) = req(a, Method::Get, &format!("{PDBS}/{pdb}"), Value::Null);
    o["status"]["disruptionsAllowed"].as_i64().unwrap()
}

#[test]
fn eviction_checks_preconditions_before_decrementing() {
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "n1")).0, 201);
    set_pod_status(&a, "p", true);
    make_pdb(&a, "b", None, 1, 2, 1);
    let (c, o) = evict(&a, "p", json!({"preconditions": {"uid": "wrong"}}));
    assert_eq!(c, 409, "{o}");
    let (c, o) = evict(&a, "p", json!({"preconditions": {"resourceVersion": "1"}}));
    assert_eq!(c, 409, "{o}");
    assert_eq!(disruptions_allowed(&a, "b"), 1, "no disruption consumed");
    let (c, o) = evict(&a, "p", Value::Null);
    assert_eq!(c, 201, "{o}");
    assert_eq!(disruptions_allowed(&a, "b"), 0);
}

#[test]
fn unhealthy_pod_eviction_policy() {
    // IfHealthyBudget (default) with an unhealthy budget: guarded (429).
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "n1")).0, 201);
    set_pod_status(&a, "p", false);
    make_pdb(&a, "b", None, 0, 0, 1);
    let (c, o) = evict(&a, "p", Value::Null);
    assert_eq!(c, 429, "{o}");
    // IfHealthyBudget with a healthy budget: unready pod evicted, no decrement.
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "n1")).0, 201);
    set_pod_status(&a, "p", false);
    make_pdb(&a, "b", Some("IfHealthyBudget"), 0, 2, 1);
    let (c, o) = evict(&a, "p", Value::Null);
    assert_eq!(c, 201, "{o}");
    assert_eq!(disruptions_allowed(&a, "b"), 0);
    // AlwaysAllow: unready pod evicted even with an unhealthy budget.
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "n1")).0, 201);
    set_pod_status(&a, "p", false);
    make_pdb(&a, "b", Some("AlwaysAllow"), 0, 0, 1);
    let (c, o) = evict(&a, "p", Value::Null);
    assert_eq!(c, 201, "{o}");
    let (_, o) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(o["metadata"]["deletionTimestamp"].is_string(), "{o}");
    // Pending pods ignore the budget (deleted with a pinned resourceVersion).
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "")).0, 201);
    make_pdb(&a, "b", None, 0, 0, 1);
    let (c, o) = evict(&a, "p", Value::Null);
    assert_eq!(c, 201, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{PODS}/p"), Value::Null).0,
        404
    );
}

// ---------------------------------------------------------------------------
// P1.10 PATCH engines (REST level)
// ---------------------------------------------------------------------------

#[test]
fn rest_patch_uses_strategic_merge_and_json_patch_budgets() {
    let a = api();
    let deps = "/apis/apps/v1/namespaces/ns/deployments";
    let d = json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d"},
        "spec": {"selector": {"matchLabels": {"app": "d"}},
                 "template": {"metadata": {"labels": {"app": "d"}},
                              "spec": {"containers": [{"name": "app", "image": "app:1"},
                                                      {"name": "side", "image": "side:1"}]}}}});
    assert_eq!(req(&a, Method::Post, deps, d).0, 201);
    let (c, o) = patch(
        &a,
        &format!("{deps}/d"),
        "application/strategic-merge-patch+json",
        r#"{"spec":{"template":{"spec":{"containers":[{"name":"app","image":"app:2"}]}}}}"#,
    );
    assert_eq!(c, 200, "{o}");
    let cs = o["spec"]["template"]["spec"]["containers"]
        .as_array()
        .unwrap();
    assert_eq!(cs.len(), 2, "{o}");
    assert_eq!(cs[0]["image"], "app:2");
    assert_eq!(cs[1]["name"], "side");
    // JSON-patch copy bomb.
    assert_eq!(req(&a, Method::Post, CMS, cm("bomb")).0, 201);
    let mut ops = vec![
        r#"{"op":"add","path":"/metadata/annotations","value":{"a":""}}"#.to_owned(),
        format!(
            r#"{{"op":"add","path":"/data/x","value":"{}"}}"#,
            "y".repeat(64 * 1024)
        ),
    ];
    for i in 0..64 {
        ops.push(format!(
            r#"{{"op":"copy","from":"/data/x","path":"/data/c{i}"}}"#
        ));
    }
    let (c, o) = patch(
        &a,
        &format!("{CMS}/bomb"),
        "application/json-patch+json",
        &format!("[{}]", ops.join(",")),
    );
    assert_eq!(c, 422, "{o}");
    // fieldValidation=Strict rejects duplicate patch members.
    let (c, o) = patch(
        &a,
        &format!("{CMS}/bomb?fieldValidation=Strict"),
        "application/merge-patch+json",
        r#"{"data":{"a":"1"},"data":{"a":"2"}}"#,
    );
    assert_eq!(c, 422, "{o}");
}

// ---------------------------------------------------------------------------
// P2.1 watch semantics
// ---------------------------------------------------------------------------

#[test]
fn send_initial_events_false_skips_snapshot_without_bookmarks() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("old")).0, 201);
    let reply = call(
        &a,
        Method::Get,
        &format!(
            "{CMS}?watch=true&sendInitialEvents=false&resourceVersion=0&resourceVersionMatch=NotOlderThan"
        ),
        &Value::Null,
    );
    assert!(matches!(reply, RestReply::Watch(_)));
    assert_eq!(req(&a, Method::Post, CMS, cm("new")).0, 201);
    let evs = drain(reply).unwrap();
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(evs[0].kind, "ADDED");
    assert_eq!(evs[0].object["metadata"]["name"], "new");
    // sendInitialEvents=true without allowWatchBookmarks=true is allowed (upstream
    // KEP-3157 / watcher_tests.go): streams initial ADDED events without a bookmark.
    let reply = call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan"),
        &Value::Null,
    );
    assert!(matches!(reply, RestReply::Watch(_)));
    let evs = drain(reply).unwrap();
    assert!(evs.iter().any(|e| e.kind == "ADDED"), "{evs:?}");
    assert!(evs.iter().all(|e| e.kind != "BOOKMARK"), "{evs:?}");
}

#[test]
fn progress_bookmarks_wait_for_the_initial_snapshot() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    let RestReply::Watch(mut w) = call(
        &a,
        Method::Get,
        &format!(
            "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan"
        ),
        &Value::Null,
    ) else {
        panic!("not a watch");
    };
    assert!(w.stream.progress_bookmark().is_none(), "snapshot pending");
    let mut cx = Context::from_waker(core::task::Waker::noop());
    let mut end_rv = String::new();
    while let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) {
        if ev.initial_events_end {
            end_rv = ev.resource_version;
        }
    }
    assert!(!end_rv.is_empty());
    let b = w.stream.progress_bookmark().expect("snapshot delivered");
    assert_eq!(b.resource_version, end_rv);
}

#[test]
fn watch_honours_table_and_partial_metadata_negotiation() {
    let a = api();
    for (accept, kind) in [
        ("application/json;as=Table;v=v1;g=meta.k8s.io", "Table"),
        (
            "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io",
            "PartialObjectMetadata",
        ),
    ] {
        let reply = call_raw(
            &a,
            Method::Get,
            &format!("{CMS}?watch=true"),
            &[],
            "",
            accept,
        );
        assert!(matches!(reply, RestReply::Watch(_)), "{accept}");
        assert_eq!(
            req(&a, Method::Post, CMS, cm(&format!("t-{}", kind.len()))).0,
            201
        );
        let evs = drain(reply).unwrap();
        assert!(!evs.is_empty());
        for e in evs {
            assert_eq!(e.object["kind"], kind, "{:?}", e.object);
        }
    }
}

// ---------------------------------------------------------------------------
// P2.2 readiness during drain
// ---------------------------------------------------------------------------

#[test]
fn readyz_fails_while_livez_stays_ok_during_drain() {
    let a = api();
    a.begin_shutdown();
    let get = |p: &str| match call(&a, Method::Get, p, &Value::Null) {
        RestReply::Response(r) => (r.code, String::from_utf8(r.body).unwrap()),
        _ => panic!(),
    };
    let (c, b) = get("/readyz");
    assert_eq!(c, 500);
    assert!(b.contains("[-]shutdown failed: reason withheld"), "{b}");
    assert!(b.ends_with("readyz check failed\n"), "{b}");
    assert_eq!(get("/readyz/shutdown").0, 500);
    assert_eq!(get("/livez"), (200, "ok".to_owned()));
    assert_eq!(get("/healthz"), (200, "ok".to_owned()));
}

/// `SHUTTING_DOWN` is absorbing: neither `mark_ready` nor `mark_not_ready`
/// can leave it, so a late startup task can never re-open `/readyz`.
#[test]
fn readiness_shutdown_is_terminal() {
    use rk_apiserver::Readiness;
    let r = Readiness::new_not_ready();
    assert!(!r.is_ready() && r.state() == Readiness::NOT_READY);
    assert!(
        !r.mark_not_ready(),
        "NOT_READY -> NOT_READY is no transition"
    );
    assert!(r.mark_ready() && r.is_ready());
    assert!(!r.mark_ready(), "READY -> READY is no transition");
    assert!(r.mark_not_ready() && !r.is_ready());
    r.begin_shutdown();
    assert!(r.is_shutting_down() && !r.is_ready());
    assert!(!r.mark_ready(), "mark_ready must never leave SHUTTING_DOWN");
    assert!(
        !r.mark_not_ready(),
        "mark_not_ready must never leave SHUTTING_DOWN"
    );
    assert_eq!(r.state(), Readiness::SHUTTING_DOWN);

    let a = api();
    assert!(a.is_ready());
    a.begin_shutdown();
    assert!(!a.mark_ready());
    match call(&a, Method::Get, "/readyz", &Value::Null) {
        RestReply::Response(resp) => assert_eq!(resp.code, 500),
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// P2.3 status / finalize validation, /scale
// ---------------------------------------------------------------------------

const DEPS: &str = "/apis/apps/v1/namespaces/ns/deployments";

fn deployment(name: &str) -> Value {
    json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name},
        "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
                 "template": {"metadata": {"labels": {"app": name}},
                              "spec": {"containers": [{"name": "c", "image": "i"}]}}}})
}

#[test]
fn status_and_finalize_updates_are_validated() {
    let a = api();
    assert_eq!(req(&a, Method::Post, DEPS, deployment("d")).0, 201);
    let (_, mut d) = req(&a, Method::Get, &format!("{DEPS}/d"), Value::Null);
    d["status"] = json!({"replicas": -1});
    let (c, o) = req(&a, Method::Put, &format!("{DEPS}/d/status"), d.clone());
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("status.replicas"), "{o}");
    d["status"] = json!({"replicas": 1, "readyReplicas": 2});
    let (c, o) = req(&a, Method::Put, &format!("{DEPS}/d/status"), d.clone());
    assert_eq!(c, 422, "{o}");
    d["status"] = json!({"replicas": 1, "readyReplicas": 1, "availableReplicas": 1});
    assert_eq!(req(&a, Method::Put, &format!("{DEPS}/d/status"), d).0, 200);

    let nss = "/api/v1/namespaces";
    assert_eq!(req(&a, Method::Post, nss, ns_obj("f")).0, 201);
    for (fins, code) in [
        (json!(["Bad Name!"]), 422),
        (json!(["custom"]), 422),
        (json!(["kubernetes", "example.com/x"]), 200),
    ] {
        let (_, mut n) = req(&a, Method::Get, &format!("{nss}/f"), Value::Null);
        n["spec"]["finalizers"] = fins;
        let (c, o) = req(&a, Method::Put, &format!("{nss}/f/finalize"), n);
        assert_eq!(c, code, "{o}");
    }
}

#[test]
fn scale_preconditions_admission_and_patch() {
    let a = api();
    assert_eq!(req(&a, Method::Post, DEPS, deployment("d")).0, 201);
    let (c, mut s) = req(&a, Method::Get, &format!("{DEPS}/d/scale"), Value::Null);
    assert_eq!(c, 200);
    s["metadata"]["uid"] = json!("not-the-uid");
    s["spec"]["replicas"] = json!(5);
    let (c, o) = req(&a, Method::Put, &format!("{DEPS}/d/scale"), s.clone());
    assert_eq!(c, 409, "{o}");
    assert!(
        msg(&o).contains("Precondition failed: UID in precondition"),
        "{o}"
    );
    s["metadata"]["uid"] = json!("");
    s["spec"]["replicas"] = json!(-1);
    assert_eq!(req(&a, Method::Put, &format!("{DEPS}/d/scale"), s).0, 422);
    let (c, o) = patch(
        &a,
        &format!("{DEPS}/d/scale"),
        "application/merge-patch+json",
        r#"{"spec":{"replicas":3}}"#,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["kind"], "Scale");
    assert_eq!(o["spec"]["replicas"], 3);
    let (_, d) = req(&a, Method::Get, &format!("{DEPS}/d"), Value::Null);
    assert_eq!(d["spec"]["replicas"], 3);
    // Unknown fields in a /scale body surface as warnings.
    let (_, mut s) = req(&a, Method::Get, &format!("{DEPS}/d/scale"), Value::Null);
    s["bogus"] = json!(1);
    match call(&a, Method::Put, &format!("{DEPS}/d/scale"), &s) {
        RestReply::Response(r) => {
            assert_eq!(r.code, 200);
            assert!(!r.warnings.is_empty());
        }
        _ => panic!(),
    }
    // Scale admission runs on the `scale` subresource.
    let a = with_plugins(&[BuiltinPlugin::NamespaceLifecycle]);
    let (c, o) = req(&a, Method::Get, &format!("{DEPS}/d/scale"), Value::Null);
    assert_eq!(c, 404, "{o}");
}

// ---------------------------------------------------------------------------
// P2.4 graceful deletion
// ---------------------------------------------------------------------------

struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> Time {
        Time::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

#[test]
fn negative_grace_shortens_to_one_second_clamped_to_now() {
    let t0 = 1_800_000_000;
    let now = Arc::new(AtomicI64::new(t0));
    let a = api().with_clock(TestClock(Arc::clone(&now)));
    let mut p = pod("p", "n1");
    p["spec"]["terminationGracePeriodSeconds"] = json!(30);
    assert_eq!(req(&a, Method::Post, PODS, p).0, 201);
    let (c, o) = req(&a, Method::Delete, &format!("{PODS}/p"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["deletionGracePeriodSeconds"], 30);
    assert_eq!(
        o["metadata"]["deletionTimestamp"],
        Time::from_unix_seconds(t0 + 30).to_string()
    );
    // 10 s later a negative grace period shortens to 1 s: t0 + 30 - 30 + 1
    // would be in the past, so the timestamp is clamped to now.
    now.store(t0 + 10, Ordering::SeqCst);
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{PODS}/p?gracePeriodSeconds=-5"),
        Value::Null,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["deletionGracePeriodSeconds"], 1);
    assert_eq!(
        o["metadata"]["deletionTimestamp"],
        Time::from_unix_seconds(t0 + 10).to_string()
    );
}

// ---------------------------------------------------------------------------
// P2.5 pagination
// ---------------------------------------------------------------------------

#[test]
fn list_options_validation_and_bounded_remaining_count() {
    let a = api();
    for (q, why) in [
        (
            "resourceVersionMatch=NotOlderThan",
            "resourceVersionMatch is forbidden unless resourceVersion is provided",
        ),
        (
            "resourceVersionMatch=Exact&resourceVersion=0",
            "resourceVersionMatch \"exact\" is forbidden for resourceVersion \"0\"",
        ),
        (
            "resourceVersionMatch=NotOlderThan&resourceVersion=0&continue=abc",
            "resourceVersionMatch is forbidden when continue is provided",
        ),
    ] {
        let (c, o) = req(&a, Method::Get, &format!("{CMS}?{q}"), Value::Null);
        assert_eq!(c, 422, "{q}: {o}");
        assert!(msg(&o).contains(why), "{q}: {o}");
        assert_eq!(o["details"]["kind"], "ListOptions");
    }
    let n = rk_apiserver::pipeline::REMAINING_COUNT_BUDGET + 2;
    for i in 0..n {
        assert_eq!(req(&a, Method::Post, CMS, cm(&format!("c{i:05}"))).0, 201);
    }
    let (c, o) = req(&a, Method::Get, &format!("{CMS}?limit=1"), Value::Null);
    assert_eq!(c, 200);
    assert!(o["metadata"]["continue"].is_string());
    assert!(
        o["metadata"].get("remainingItemCount").is_none(),
        "{}",
        o["metadata"]
    );
    let (_, o) = req(
        &a,
        Method::Get,
        &format!("{CMS}?limit={}", n - 3),
        Value::Null,
    );
    assert_eq!(o["metadata"]["remainingItemCount"], 3);
}

// ---------------------------------------------------------------------------
// P2.6 strategies: Secret, PVC, Deployment, Service, PriorityClass
// ---------------------------------------------------------------------------

#[test]
fn secret_string_data_is_merged_and_cleared() {
    let a = api();
    let secrets = "/api/v1/namespaces/ns/secrets";
    let s = json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s"},
                   "data": {"a": "b2xk"}, "stringData": {"a": "new", "b": "two"}});
    let (c, o) = req(&a, Method::Post, secrets, s);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["data"]["a"], "bmV3");
    assert_eq!(o["data"]["b"], "dHdv");
    assert!(o.get("stringData").is_none(), "{o}");
    let (_, o) = req(&a, Method::Get, &format!("{secrets}/s"), Value::Null);
    assert!(o.get("stringData").is_none());
    let mut u = o.clone();
    u["stringData"] = json!({"c": "x"});
    let (c, o) = req(&a, Method::Put, &format!("{secrets}/s"), u);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["data"]["c"], "eA==");
    assert_eq!(o["data"]["a"], "bmV3");
}

#[test]
fn pvc_spec_is_immutable_except_expansion() {
    let a = api();
    let pvcs = "/api/v1/namespaces/ns/persistentvolumeclaims";
    assert_eq!(req(&a, Method::Post, pvcs, pvc("c", "1Gi")).0, 201);
    let get = || req(&a, Method::Get, &format!("{pvcs}/c"), Value::Null).1;
    let mut o = get();
    o["spec"]["accessModes"] = json!(["ReadWriteMany"]);
    let (c, e) = req(&a, Method::Put, &format!("{pvcs}/c"), o);
    assert_eq!(c, 422, "{e}");
    assert!(msg(&e).contains("spec is immutable after creation"), "{e}");
    let mut o = get();
    o["spec"]["volumeName"] = json!("pv-1");
    assert_eq!(req(&a, Method::Put, &format!("{pvcs}/c"), o).0, 200);
    let mut o = get();
    o["spec"]["volumeName"] = json!("pv-2");
    assert_eq!(req(&a, Method::Put, &format!("{pvcs}/c"), o).0, 422);
    // Bind it, then expand (ok) and shrink below capacity (rejected).
    let mut o = get();
    o["status"] = json!({"phase": "Bound", "capacity": {"storage": "1Gi"}});
    assert_eq!(req(&a, Method::Put, &format!("{pvcs}/c/status"), o).0, 200);
    let mut o = get();
    o["spec"]["resources"]["requests"]["storage"] = json!("2Gi");
    let (c, e) = req(&a, Method::Put, &format!("{pvcs}/c"), o);
    assert_eq!(c, 200, "{e}");
    let mut o = get();
    o["spec"]["resources"]["requests"]["storage"] = json!("500Mi");
    let (c, e) = req(&a, Method::Put, &format!("{pvcs}/c"), o);
    assert_eq!(c, 422, "{e}");
    assert!(
        msg(&e).contains("field can not be less than status.capacity"),
        "{e}"
    );
}

#[test]
fn deployment_generation_tracks_spec_and_annotations() {
    let a = api();
    assert_eq!(req(&a, Method::Post, DEPS, deployment("d")).0, 201);
    let get = || req(&a, Method::Get, &format!("{DEPS}/d"), Value::Null).1;
    let mut o = get();
    assert_eq!(o["metadata"]["generation"], 1);
    o["metadata"]["labels"] = json!({"l": "1"});
    let (_, o) = req(&a, Method::Put, &format!("{DEPS}/d"), o);
    assert_eq!(o["metadata"]["generation"], 1, "labels do not bump");
    let mut o = o;
    o["metadata"]["annotations"] = json!({"note": "x"});
    let (_, o) = req(&a, Method::Put, &format!("{DEPS}/d"), o);
    assert_eq!(o["metadata"]["generation"], 2, "annotations bump");
    let mut o = o;
    o["spec"]["replicas"] = json!(4);
    let (_, o) = req(&a, Method::Put, &format!("{DEPS}/d"), o);
    assert_eq!(o["metadata"]["generation"], 3);
}

const SVCS: &str = "/api/v1/namespaces/ns/services";

fn svc(name: &str, ty: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
           "spec": {"type": ty, "selector": {"app": "x"}, "ports": [{"port": 80}]}})
}

#[test]
fn services_get_deterministic_cluster_ips_and_node_ports() {
    let a = api();
    let (c, s1) = req(&a, Method::Post, SVCS, svc("a", "ClusterIP"));
    assert_eq!(c, 201, "{s1}");
    assert_eq!(s1["spec"]["clusterIP"], "10.96.0.1");
    assert_eq!(s1["spec"]["clusterIPs"], json!(["10.96.0.1"]));
    assert_eq!(s1["spec"]["ipFamilies"], json!(["IPv4"]));
    let (_, s2) = req(&a, Method::Post, SVCS, svc("b", "NodePort"));
    assert_eq!(s2["spec"]["clusterIP"], "10.96.0.2");
    assert_eq!(s2["spec"]["ports"][0]["nodePort"], 30000);
    // Explicit duplicates are rejected.
    let mut dup = svc("c", "ClusterIP");
    dup["spec"]["clusterIP"] = json!("10.96.0.1");
    let (c, o) = req(&a, Method::Post, SVCS, dup);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("provided IP is already allocated"), "{o}");
    let mut dup = svc("d", "NodePort");
    dup["spec"]["ports"][0]["nodePort"] = json!(30000);
    let (c, o) = req(&a, Method::Post, SVCS, dup);
    assert_eq!(c, 422, "{o}");
    let mut out = svc("e", "ClusterIP");
    out["spec"]["clusterIP"] = json!("192.168.0.1");
    assert_eq!(req(&a, Method::Post, SVCS, out).0, 422);
    // Updates keep allocations when omitted; changing them is immutable.
    let mut u = svc("b", "NodePort");
    u["metadata"]["resourceVersion"] = json!(rv(&s2));
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/b"), u);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "10.96.0.2");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30000);
    let mut u = o.clone();
    u["spec"]["clusterIP"] = json!("10.96.0.9");
    u["spec"]["clusterIPs"] = json!(["10.96.0.9"]);
    assert_eq!(req(&a, Method::Put, &format!("{SVCS}/b"), u).0, 422);
    // Freed addresses are reused deterministically.
    assert_eq!(
        req(&a, Method::Delete, &format!("{SVCS}/a"), Value::Null).0,
        200
    );
    let (_, s3) = req(&a, Method::Post, SVCS, svc("f", "ClusterIP"));
    assert_eq!(s3["spec"]["clusterIP"], "10.96.0.1");
    // Headless services get none.
    let mut h = svc("h", "ClusterIP");
    h["spec"]["clusterIP"] = json!("None");
    let (c, o) = req(&a, Method::Post, SVCS, h);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "None");
}

const PCS: &str = "/apis/scheduling.k8s.io/v1/priorityclasses";

fn pc(name: &str, value: i64, global: bool) -> Value {
    json!({"apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
           "metadata": {"name": name}, "value": value, "globalDefault": global})
}

#[test]
fn priority_classes_are_served_and_used_by_admission() {
    let a = with_plugins(&[BuiltinPlugin::Priority]);
    let (c, o) = req(&a, Method::Get, "/apis/scheduling.k8s.io/v1", Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["resources"][0]["name"], "priorityclasses");
    let (c, o) = req(&a, Method::Post, PCS, pc("high", 1000, false));
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["preemptionPolicy"], "PreemptLowerPriority");
    assert_eq!(req(&a, Method::Post, PCS, pc("dflt", 7, true)).0, 201);
    let mut p = pod("p", "");
    p["spec"]["priorityClassName"] = json!("high");
    let (c, o) = req(&a, Method::Post, PODS, p);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["priority"], 1000);
    let (c, o) = req(&a, Method::Post, PODS, pod("q", ""));
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["priority"], 7);
    assert_eq!(o["spec"]["priorityClassName"], "dflt");
    let mut p = pod("r", "");
    p["spec"]["priorityClassName"] = json!("system-node-critical");
    let (c, o) = req(&a, Method::Post, PODS, p);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["priority"], 2_000_001_000);
    // value is immutable; system classes cannot be deleted.
    let mut u = req(&a, Method::Get, &format!("{PCS}/high"), Value::Null).1;
    u["value"] = json!(5);
    assert_eq!(req(&a, Method::Put, &format!("{PCS}/high"), u).0, 422);
    assert_eq!(
        req(
            &a,
            Method::Post,
            PCS,
            pc("system-node-critical", 2_000_001_000, false)
        )
        .0,
        201
    );
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{PCS}/system-node-critical"),
        Value::Null,
    );
    assert_eq!(c, 403, "{o}");
}

// ---------------------------------------------------------------------------
// Break-glass DELETE of an undecodable stored object
// (`ignoreStoreReadErrorWithClusterBreakingPotential`)
// ---------------------------------------------------------------------------

#[test]
fn unsafe_delete_of_corrupt_object_requires_extra_verb() {
    use rk_store_api::{KvStore as _, TxnRequest};

    let a = api().with_authorizer(Rules(vec![
        ("admin", "*", "*", "*"),
        ("bob", "delete", "configmaps", "*"),
        ("bob", "get", "configmaps", "*"),
    ]));
    block_on(a.store().txn(TxnRequest::put(
        b"/registry/configmaps/ns/bad".as_slice(),
        b"\xff\xff\xff\xff\x00corrupt".as_slice(),
    )))
    .unwrap();
    let path = format!("{CMS}/bad");
    let unsafe_opts = json!({"apiVersion": "v1", "kind": "DeleteOptions",
        "ignoreStoreReadErrorWithClusterBreakingPotential": true});
    let admin = Identity::new("admin");
    let bob = Identity::new("bob");

    // A plain DELETE cannot decode the object.
    let (c, body) = req_as(&a, &admin, Method::Delete, &path, &Value::Null, JSON);
    assert_eq!(c, 500, "{body}");
    // `delete` alone is not enough: the extra `unsafe-delete-ignore-read-errors` verb is required.
    let (c, body) = req_as(&a, &bob, Method::Delete, &path, &unsafe_opts, JSON);
    assert_eq!(c, 403, "{body}");
    assert!(
        msg(&body).contains("unsafe-delete-ignore-read-errors"),
        "{body}"
    );
    // A caller holding every verb removes it; afterwards it is gone.
    let (c, body) = req_as(&a, &admin, Method::Delete, &path, &unsafe_opts, JSON);
    assert_eq!(c, 200, "{body}");
    let (c, _) = req_as(&a, &admin, Method::Get, &path, &Value::Null, JSON);
    assert_eq!(c, 404);
    // On a decodable object the flag is a normal DELETE.
    let (c, body) = req_as(&a, &admin, Method::Post, CMS, &cm("ok"), JSON);
    assert_eq!(c, 201, "{body}");
    let (c, body) = req_as(
        &a,
        &admin,
        Method::Delete,
        &format!("{CMS}/ok"),
        &unsafe_opts,
        JSON,
    );
    assert_eq!(c, 200, "{body}");
}

// ---------------------------------------------------------------------------
// Upstream Audit Batch 4: S2 (RV "0"), S3 (WatchList without bookmarks),
// W3 (future-RV watch)
// ---------------------------------------------------------------------------

#[test]
fn s2_resource_version_zero_unconditional_create_update_patch() {
    let a = api();

    // Create with resourceVersion: "0" and "00" succeeds (201) and stamps a real RV.
    let mut cm0 = cm("rv0");
    cm0["metadata"]["resourceVersion"] = json!("0");
    let (c, created) = req(&a, Method::Post, CMS, cm0);
    assert_eq!(c, 201, "{created}");
    let rv1 = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rv1, "0");
    assert!(!rv1.is_empty());

    let mut cm00 = cm("rv00");
    cm00["metadata"]["resourceVersion"] = json!("00");
    let (c, created00) = req(&a, Method::Post, CMS, cm00);
    assert_eq!(c, 201, "{created00}");

    // Create with a non-zero resourceVersion still fails with 500.
    let mut cm_nz = cm("rv-nz");
    cm_nz["metadata"]["resourceVersion"] = json!("99");
    let (c, err) = req(&a, Method::Post, CMS, cm_nz);
    assert_eq!(c, 500, "{err}");
    assert!(
        msg(&err).contains("resourceVersion should not be set on objects to be created"),
        "{err}"
    );

    // PUT ConfigMap with resourceVersion: "0" is unconditional (200).
    let path = format!("{CMS}/rv0");
    let mut put0 = cm("rv0");
    put0["metadata"]["resourceVersion"] = json!("0");
    put0["data"] = json!({"step": "put0"});
    let (c, updated) = req(&a, Method::Put, &path, put0);
    assert_eq!(c, 200, "{updated}");
    let rv2 = updated["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rv2, rv1);

    // PUT ConfigMap with a non-zero stale RV still returns 409 Conflict.
    let mut put_stale = cm("rv0");
    put_stale["metadata"]["resourceVersion"] = json!(rv1);
    put_stale["data"] = json!({"step": "stale"});
    let (c, err) = req(&a, Method::Put, &path, put_stale);
    assert_eq!(c, 409, "{err}");

    // Merge PATCH with resourceVersion: "0" succeeds (200); stale non-zero RV returns 409.
    let (c, patched) = patch(
        &a,
        &path,
        "application/merge-patch+json",
        r#"{"metadata":{"resourceVersion":"0"},"data":{"step":"merge0"}}"#,
    );
    assert_eq!(c, 200, "{patched}");
    let (c, err) = patch(
        &a,
        &path,
        "application/merge-patch+json",
        &json!({"metadata": {"resourceVersion": rv1}, "data": {"step": "merge-stale"}}).to_string(),
    );
    assert_eq!(c, 409, "{err}");

    // JSON PATCH setting resourceVersion: "0" succeeds (200).
    let (c, patched) = patch(
        &a,
        &path,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"/metadata/resourceVersion","value":"0"},{"op":"replace","path":"/data/step","value":"jsonp0"}]"#,
    );
    assert_eq!(c, 200, "{patched}");

    // Strategic Merge PATCH with resourceVersion: "0" succeeds (200).
    let (c, patched) = patch(
        &a,
        &path,
        "application/strategic-merge-patch+json",
        r#"{"metadata":{"resourceVersion":"0"},"data":{"step":"smp0"}}"#,
    );
    assert_eq!(c, 200, "{patched}");

    // Server-Side Apply with resourceVersion: "0" succeeds (200); stale non-zero RV returns 409.
    let ssa_path = format!("{path}?fieldManager=s2-test&force=true");
    let ssa_body = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rv0\n  resourceVersion: \"0\"\ndata:\n  step: ssa0\n";
    let (c, applied) = patch(&a, &ssa_path, "application/apply-patch+yaml", ssa_body);
    assert_eq!(c, 200, "{applied}");
    let ssa_stale = format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rv0\n  resourceVersion: \"{rv1}\"\ndata:\n  step: ssa-stale\n"
    );
    let (c, err) = patch(&a, &ssa_path, "application/apply-patch+yaml", &ssa_stale);
    assert_eq!(c, 409, "{err}");

    // Kind that disallows unconditional updates (Lease): resourceVersion: "0"
    // returns 422 "must be specified for an update" (upstream store.go:799),
    // while stale non-zero RV returns 409.
    let leases = "/apis/coordination.k8s.io/v1/namespaces/ns/leases";
    let lease = json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": "l0", "resourceVersion": "0"},
        "spec": {"holderIdentity": "h1"}
    });
    let (c, created_l) = req(&a, Method::Post, leases, lease);
    assert_eq!(c, 201, "{created_l}");
    let l_rv = created_l["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut put_l0 = created_l.clone();
    put_l0["metadata"]["resourceVersion"] = json!("0");
    let (c, err) = req(&a, Method::Put, &format!("{leases}/l0"), put_l0);
    assert_eq!(c, 422, "{err}");
    assert!(
        msg(&err).contains("must be specified for an update"),
        "{err}"
    );

    let mut put_l_stale = created_l;
    put_l_stale["metadata"]["resourceVersion"] = json!("999999");
    let (c, err) = req(&a, Method::Put, &format!("{leases}/l0"), put_l_stale);
    assert_eq!(c, 409, "{err}");
    assert!(!l_rv.is_empty());
}

#[test]
fn s3_watchlist_without_allow_watch_bookmarks_streams_initial_events_only() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    assert_eq!(req(&a, Method::Post, CMS, cm("b")).0, 201);

    // sendInitialEvents=true without allowWatchBookmarks=true returns a watch
    // with initial ADDED events, NO bookmark, and continues streaming live events.
    let reply = call(
        &a,
        Method::Get,
        &format!(
            "{CMS}?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&resourceVersion=0"
        ),
        &Value::Null,
    );
    let RestReply::Watch(mut w) = reply else {
        panic!("expected Watch stream");
    };
    let mut cx = Context::from_waker(core::task::Waker::noop());
    let mut init_kinds = Vec::new();
    while let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) {
        init_kinds.push(ev.event);
    }
    assert_eq!(
        init_kinds,
        [rk_wire::EventType::Added, rk_wire::EventType::Added],
        "expected 2 ADDED and no BOOKMARK: {init_kinds:?}"
    );
    assert!(w.stream.initial_events_done());
    assert!(w.stream.progress_bookmark().is_none());

    // Live events continue after the initial snapshot.
    assert_eq!(req(&a, Method::Post, CMS, cm("c")).0, 201);
    let Poll::Ready(Some(live)) = w.stream.poll_out(&mut cx) else {
        panic!("expected live ADDED event");
    };
    assert_eq!(live.event, rk_wire::EventType::Added);
    let live_obj: Value = serde_json::from_slice(&live.body).unwrap();
    assert_eq!(live_obj["metadata"]["name"], "c");

    // With allowWatchBookmarks=true, the synthetic initial-events-end bookmark IS sent.
    let evs = drain(call(
        &a,
        Method::Get,
        &format!(
            "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=0"
        ),
        &Value::Null,
    ))
    .unwrap();
    let kinds: Vec<&str> = evs.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["ADDED", "ADDED", "ADDED", "BOOKMARK"]);
    assert_eq!(
        evs[3].object["metadata"]["annotations"]["k8s.io/initial-events-end"],
        "true"
    );

    // Omitting resourceVersionMatch=NotOlderThan still fails with 422.
    let (c, err) = json_of(call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&sendInitialEvents=true"),
        &Value::Null,
    ));
    assert_eq!(c, 422, "{err}");
}

#[test]
fn w3_future_rv_watch_holds_open_and_delivers_once_store_catches_up() {
    use rk_store_api::KvStore as _;

    let a = api();
    let cur = a.store().current_revision().get();
    let target = cur + 2;

    // 1. Regular watch from a future RV returns a Watch stream (NOT 504).
    let RestReply::Watch(mut w) = call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&resourceVersion={target}&allowWatchBookmarks=true"),
        &Value::Null,
    ) else {
        panic!("expected Watch stream for future RV");
    };
    let mut cx = Context::from_waker(core::task::Waker::noop());
    assert!(matches!(w.stream.poll_out(&mut cx), Poll::Pending));
    assert!(
        w.stream.progress_bookmark().is_none(),
        "must not emit backwards bookmark below requested future RV"
    );

    // Writes at cur+1 and cur+2 (<= target) are suppressed.
    assert_eq!(req(&a, Method::Post, CMS, cm("at-plus-1")).0, 201);
    assert!(matches!(w.stream.poll_out(&mut cx), Poll::Pending));
    assert_eq!(req(&a, Method::Post, CMS, cm("at-plus-2")).0, 201);
    assert!(matches!(w.stream.poll_out(&mut cx), Poll::Pending));

    // Write at cur+3 (> target) is delivered!
    assert_eq!(req(&a, Method::Post, CMS, cm("at-plus-3")).0, 201);
    let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) else {
        panic!("expected ADDED event once store passed future RV");
    };
    assert_eq!(ev.event, rk_wire::EventType::Added);
    let obj: Value = serde_json::from_slice(&ev.body).unwrap();
    assert_eq!(obj["metadata"]["name"], "at-plus-3");
    assert!(w.stream.progress_bookmark().is_some());

    // 2. WatchList (`sendInitialEvents=true`) from a future RV waits until the
    // store reaches target, then streams initial ADDED events + bookmark.
    let cur2 = a.store().current_revision().get();
    let wl_target = cur2 + 2;
    let RestReply::Watch(mut wl) = call(
        &a,
        Method::Get,
        &format!(
            "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={wl_target}"
        ),
        &Value::Null,
    ) else {
        panic!("expected WatchList stream for future RV");
    };
    assert!(!wl.stream.initial_events_done());
    assert!(matches!(wl.stream.poll_out(&mut cx), Poll::Pending));
    assert_eq!(req(&a, Method::Post, CMS, cm("wl-1")).0, 201);
    assert!(matches!(wl.stream.poll_out(&mut cx), Poll::Pending));
    assert_eq!(req(&a, Method::Post, CMS, cm("wl-2")).0, 201);

    let mut saw_added = 0usize;
    let mut saw_end = false;
    while let Poll::Ready(Some(ev)) = wl.stream.poll_out(&mut cx) {
        if ev.event == rk_wire::EventType::Added {
            saw_added += 1;
        } else if ev.event == rk_wire::EventType::Bookmark && ev.initial_events_end {
            saw_end = true;
            let rv_num: u64 = ev.resource_version.parse().unwrap();
            assert!(rv_num >= wl_target, "bookmark rv {rv_num} < {wl_target}");
        }
    }
    assert_eq!(
        saw_added, 5,
        "all 5 existing ConfigMaps must be in snapshot"
    );
    assert!(saw_end, "expected k8s.io/initial-events-end bookmark");
}

fn widget_scale_crd() -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "names": {
                "plural": "widgets",
                "singular": "widget",
                "kind": "Widget",
                "listKind": "WidgetList"
            },
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "replicas": {"type": "integer"},
                                    "note": {"type": "string"}
                                }
                            },
                            "status": {
                                "type": "object",
                                "properties": {
                                    "replicas": {"type": "integer"}
                                }
                            }
                        }
                    }
                },
                "subresources": {
                    "status": {},
                    "scale": {
                        "specReplicasPath": ".spec.replicas",
                        "statusReplicasPath": ".status.replicas"
                    }
                }
            }]
        }
    })
}

const CRDS_PATH: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const WIDGETS_PATH: &str = "/apis/example.com/v1/namespaces/ns/widgets";

#[test]
fn r2_p1_1_ssa_rv_zero_rejected_on_conditional_only_kinds() {
    let a = api().with_crds();

    // 1. Lease (unconditional_update = false): SSA with explicit RV "0" / "00"
    // must be rejected with 422 Invalid, while omitted-RV SSA keeps working.
    let lease_obj = json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": "l-ssa"},
        "spec": {"holderIdentity": "h1"}
    });
    let (c, created) = req(&a, Method::Post, LEASES, lease_obj);
    assert_eq!(c, 201, "{created}");

    for zero in ["0", "00"] {
        let body = format!(
            "apiVersion: coordination.k8s.io/v1\nkind: Lease\nmetadata:\n  name: l-ssa\n  resourceVersion: \"{zero}\"\nspec:\n  holderIdentity: h-zero\n"
        );
        let (c, err) = patch(
            &a,
            &format!("{LEASES}/l-ssa?fieldManager=ssa-test&force=true"),
            "application/apply-patch+yaml",
            &body,
        );
        assert_eq!(c, 422, "Lease SSA RV={zero} must fail 422: {err}");
        assert!(
            msg(&err).contains("must be specified for an update"),
            "{err}"
        );
    }

    // Omitted RV on Lease SSA still succeeds.
    let omit_body = "apiVersion: coordination.k8s.io/v1\nkind: Lease\nmetadata:\n  name: l-ssa\nspec:\n  holderIdentity: h2\n";
    let (c, applied) = patch(
        &a,
        &format!("{LEASES}/l-ssa?fieldManager=ssa-test&force=true"),
        "application/apply-patch+yaml",
        omit_body,
    );
    assert_eq!(c, 200, "Lease SSA with omitted RV must succeed: {applied}");
    assert_eq!(applied["spec"]["holderIdentity"], "h2");

    // 2. Custom Resource (always conditional-update-only): SSA with explicit RV
    // "0" / "00" must fail 422, while omitted-RV SSA keeps working.
    let (c, b) = req(&a, Method::Post, CRDS_PATH, widget_scale_crd());
    assert_eq!(c, 201, "{b}");
    let widget = json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {"name": "w-ssa"},
        "spec": {"replicas": 1, "note": "v1"}
    });
    let (c, created_w) = req(&a, Method::Post, WIDGETS_PATH, widget);
    assert_eq!(c, 201, "{created_w}");

    for zero in ["0", "00"] {
        let body = format!(
            "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w-ssa\n  resourceVersion: \"{zero}\"\nspec:\n  note: zero\n"
        );
        let (c, err) = patch(
            &a,
            &format!("{WIDGETS_PATH}/w-ssa?fieldManager=ssa-test&force=true"),
            "application/apply-patch+yaml",
            &body,
        );
        assert_eq!(c, 422, "CR SSA RV={zero} must fail 422: {err}");
        assert!(
            msg(&err).contains("must be specified for an update"),
            "{err}"
        );
    }

    let cr_omit =
        "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w-ssa\nspec:\n  note: v2\n";
    let (c, applied_w) = patch(
        &a,
        &format!("{WIDGETS_PATH}/w-ssa?fieldManager=ssa-test&force=true"),
        "application/apply-patch+yaml",
        cr_omit,
    );
    assert_eq!(c, 200, "CR SSA with omitted RV must succeed: {applied_w}");
    assert_eq!(applied_w["spec"]["note"], "v2");
}

#[test]
fn r2_p1_2_cr_scale_rejects_explicit_zero_rv() {
    let a = api().with_crds();
    let (c, b) = req(&a, Method::Post, CRDS_PATH, widget_scale_crd());
    assert_eq!(c, 201, "{b}");
    let widget = json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {"name": "w-scale"},
        "spec": {"replicas": 1}
    });
    let (c, created) = req(&a, Method::Post, WIDGETS_PATH, widget);
    assert_eq!(c, 201, "{created}");
    let scale_path = format!("{WIDGETS_PATH}/w-scale/scale");

    // 1. PUT /scale with explicit "0" / "00" fails 422; omitted RV succeeds.
    for zero in ["0", "00"] {
        let body = json!({
            "apiVersion": "autoscaling/v1",
            "kind": "Scale",
            "metadata": {"name": "w-scale", "namespace": "ns", "resourceVersion": zero},
            "spec": {"replicas": 9}
        });
        let (c, err) = req(&a, Method::Put, &scale_path, body);
        assert_eq!(c, 422, "CR PUT /scale RV={zero} must fail 422: {err}");
        assert!(
            msg(&err).contains("must be specified for an update"),
            "{err}"
        );
    }
    let put_omit = json!({
        "apiVersion": "autoscaling/v1",
        "kind": "Scale",
        "metadata": {"name": "w-scale", "namespace": "ns"},
        "spec": {"replicas": 2}
    });
    let (c, out) = req(&a, Method::Put, &scale_path, put_omit);
    assert_eq!(c, 200, "CR PUT /scale with omitted RV must succeed: {out}");
    assert_eq!(out["spec"]["replicas"], 2);

    // 2. Merge PATCH /scale with explicit "0" / "00" fails 422; omitted RV succeeds.
    for zero in ["0", "00"] {
        let body =
            json!({"metadata": {"resourceVersion": zero}, "spec": {"replicas": 9}}).to_string();
        let (c, err) = patch(&a, &scale_path, "application/merge-patch+json", &body);
        assert_eq!(
            c, 422,
            "CR merge PATCH /scale RV={zero} must fail 422: {err}"
        );
        assert!(
            msg(&err).contains("must be specified for an update"),
            "{err}"
        );
    }
    let (c, out) = patch(
        &a,
        &scale_path,
        "application/merge-patch+json",
        r#"{"spec":{"replicas":3}}"#,
    );
    assert_eq!(
        c, 200,
        "CR merge PATCH /scale with omitted RV must succeed: {out}"
    );
    assert_eq!(out["spec"]["replicas"], 3);

    // 3. JSON PATCH /scale setting explicit "0" fails 422.
    let (c, err) = patch(
        &a,
        &scale_path,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"/metadata/resourceVersion","value":"0"},{"op":"replace","path":"/spec/replicas","value":9}]"#,
    );
    assert_eq!(c, 422, "CR JSON PATCH /scale RV=0 must fail 422: {err}");

    // 4. SSA PATCH /scale with explicit "0" / "00" fails 422; omitted RV succeeds.
    for zero in ["0", "00"] {
        let body = format!(
            "apiVersion: autoscaling/v1\nkind: Scale\nmetadata:\n  name: w-scale\n  namespace: ns\n  resourceVersion: \"{zero}\"\nspec:\n  replicas: 9\n"
        );
        let (c, err) = patch(
            &a,
            &format!("{scale_path}?fieldManager=scale-ssa&force=true"),
            "application/apply-patch+yaml",
            &body,
        );
        assert_eq!(c, 422, "CR SSA /scale RV={zero} must fail 422: {err}");
        assert!(
            msg(&err).contains("must be specified for an update"),
            "{err}"
        );
    }
    let ssa_omit = "apiVersion: autoscaling/v1\nkind: Scale\nmetadata:\n  name: w-scale\n  namespace: ns\nspec:\n  replicas: 4\n";
    let (c, out) = patch(
        &a,
        &format!("{scale_path}?fieldManager=scale-ssa&force=true"),
        "application/apply-patch+yaml",
        ssa_omit,
    );
    assert_eq!(c, 200, "CR SSA /scale with omitted RV must succeed: {out}");
    assert_eq!(out["spec"]["replicas"], 4);
}

#[test]
fn r2_p3_malformed_and_overflow_rv_create_vs_update() {
    let a = api().with_crds();
    let (c, b) = req(&a, Method::Post, CRDS_PATH, widget_scale_crd());
    assert_eq!(c, 201, "{b}");

    // Built-in ConfigMap: malformed / overflowing RV on Create succeeds (upstream
    // etcd3 store.go:297 ignores parse errors on Create), while Update rejects (400).
    for (idx, bad_rv) in ["notanumber", "99999999999999999999999999"]
        .into_iter()
        .enumerate()
    {
        let name = format!("p3-cm-{idx}");
        let mut obj = cm(&name);
        obj["metadata"]["resourceVersion"] = json!(bad_rv);
        let (c, created) = req(&a, Method::Post, CMS, obj);
        assert_eq!(c, 201, "Create CM with RV={bad_rv} must succeed: {created}");
        let assigned = created["metadata"]["resourceVersion"].as_str().unwrap();
        assert!(assigned.parse::<u64>().is_ok_and(|v| v > 0), "{created}");

        let mut upd = cm(&name);
        upd["metadata"]["resourceVersion"] = json!(bad_rv);
        let (c, err) = req(&a, Method::Put, &format!("{CMS}/{name}"), upd);
        assert_eq!(c, 400, "Update CM with RV={bad_rv} must fail 400: {err}");

        // Custom Resource: same contract.
        let cr_name = format!("p3-w-{idx}");
        let cr_obj = json!({
            "apiVersion": "example.com/v1",
            "kind": "Widget",
            "metadata": {"name": cr_name, "resourceVersion": bad_rv},
            "spec": {"replicas": 1}
        });
        let (c, created_cr) = req(&a, Method::Post, WIDGETS_PATH, cr_obj.clone());
        assert_eq!(
            c, 201,
            "Create CR with RV={bad_rv} must succeed: {created_cr}"
        );
        let (c, err) = req(
            &a,
            Method::Put,
            &format!("{WIDGETS_PATH}/{cr_name}"),
            cr_obj,
        );
        assert_eq!(c, 400, "Update CR with RV={bad_rv} must fail 400: {err}");
    }
}
