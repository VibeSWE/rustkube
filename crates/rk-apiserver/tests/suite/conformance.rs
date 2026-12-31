//! Regression tests for the upstream-conformance and security fixes:
//! bound-token revocation, impersonation, routing, RBAC escalation,
//! create-on-update authorization, DELETE admission + namespace lifecycle,
//! LimitRanger, eviction, unconditional updates, PATCH engines, watch
//! semantics, `/scale`, status validation, graceful deletion, pagination and
//! the per-kind strategies (Secret, PVC, Deployment, Service, PriorityClass).

use core::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use std::sync::Arc;

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_api_meta::Time;
use rk_apiserver::auth::{BoundFuture, BoundObjectSource};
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

use crate::common::{
    SA_ISSUER, call, call_as, call_raw, drain, forged_jwt, json_of, sa_jwt_claims,
};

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
    let source: Arc<dyn BoundObjectSource> = Arc::<Api>::clone(api);
    sa_authenticator_over(source)
}

fn sa_authenticator_over(
    source: Arc<dyn BoundObjectSource>,
) -> (ChainAuthenticator, Arc<ServiceAccountTokenAuthenticator>) {
    let ring = SigningKeyRing::new(SigningKey::generate().unwrap());
    let sa = Arc::new(ServiceAccountTokenAuthenticator::new(SA_ISSUER, Arc::new(ring)).unwrap());
    let chain = AuthenticatorChain::new().with_service_account(Arc::clone(&sa));
    (ChainAuthenticator::new(chain, source), sa)
}

fn review(a: &ChainAuthenticator, token: &str) -> rk_api_authentication::TokenReview {
    let mut r = rk_api_authentication::TokenReview::default();
    token.clone_into(&mut r.spec.token);
    block_on(a.authenticate_token_with_audiences(&r)).expect("TokenReview never errors")
}

fn authn(a: &ChainAuthenticator, token: &str) -> Result<Identity, ApiError> {
    let hdr = format!("Bearer {token}");
    let creds = Credentials {
        client_cert_chain: &[],
        authorization: Some(&hdr),
        x509_cache: None,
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
    // Fails closed with the generic upstream `DefaultUnauthorized` reply;
    // the storage detail never reaches the caller.
    let e = authn(&broken, &token).unwrap_err();
    assert_eq!(
        (e.code(), e.reason(), e.message()),
        (401, "Unauthorized", "Unauthorized")
    );
    let r = review(&broken, &token);
    assert!(!r.status.authenticated, "{r:?}");
    assert_eq!(r.status.error, "token authentication failed");
}

/// The real pipeline as a bound-object source, counting `prefetch` calls.
struct CountingSource {
    api: Arc<Api>,
    reads: AtomicUsize,
}

impl BoundObjectSource for CountingSource {
    fn prefetch<'a>(&'a self, c: &'a KubernetesClaims) -> BoundFuture<'a> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.api.prefetch(c)
    }
}

/// SECURITY: bound objects are read only for a ServiceAccount JWT whose
/// signature (and issuer / validity / audience / identity claims) verified.
/// Forged tokens naming real objects, or an empty namespace, are a generic
/// `401 Unauthorized` (TokenReview: `authenticated: false`) with ZERO
/// bound-object reads. Before verify-first ordering each forged token cost up
/// to 5 store reads + decodes, and the empty-namespace one surfaced the
/// ServiceAccount lookup's `404 NotFound` instead of `401`.
#[test]
fn forged_service_account_jwts_never_read_bound_objects() {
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
    let (c, po) = req(&a, Method::Post, PODS, p);
    assert_eq!(c, 201, "{po}");
    let pod_uid = po["metadata"]["uid"].as_str().unwrap().to_owned();

    let source = Arc::new(CountingSource {
        api: Arc::clone(&a),
        reads: AtomicUsize::new(0),
    });
    let (auth, issuer) = sa_authenticator_over(Arc::clone(&source) as Arc<dyn BoundObjectSource>);
    // Same issuer, attacker-held key: a well-formed token naming the real
    // ServiceAccount and Pod.
    let (_, attacker) = sa_authenticator_over(Arc::new(Broken));
    let clock = rk_authn::SystemClock;
    let wrong_key = attacker
        .issue_token(
            &IssueTokenParams::new("ns", "sa", &sa_uid).with_pod(ObjectRef::new("p", &pod_uid)),
            &clock,
        )
        .unwrap()
        .token;
    let forged = [
        wrong_key,
        forged_jwt(&sa_jwt_claims("ns", "sa", &sa_uid, Some(("p", &pod_uid)))),
        forged_jwt(&sa_jwt_claims("", "sa", &sa_uid, None)),
        forged_jwt(&sa_jwt_claims("ns", "sa", &sa_uid, Some(("", "")))),
    ];
    for token in &forged {
        let e = authn(&auth, token).unwrap_err();
        assert_eq!(
            (e.code(), e.reason(), e.message()),
            (401, "Unauthorized", "Unauthorized"),
            "{token}"
        );
        let r = review(&auth, token);
        assert!(!r.status.authenticated, "{r:?}");
        assert_eq!(r.status.error, "token authentication failed");
        assert!(r.status.user.username.is_empty());
    }
    assert_eq!(
        source.reads.load(Ordering::SeqCst),
        0,
        "forged tokens read storage"
    );

    // A validly signed bound token still authenticates (one prefetch each
    // for HTTPS and TokenReview) ...
    let token = issuer
        .issue_token(
            &IssueTokenParams::new("ns", "sa", &sa_uid).with_pod(ObjectRef::new("p", &pod_uid)),
            &clock,
        )
        .unwrap()
        .token;
    assert_eq!(
        authn(&auth, &token).unwrap().username,
        "system:serviceaccount:ns:sa"
    );
    assert!(review(&auth, &token).status.authenticated);
    assert_eq!(source.reads.load(Ordering::SeqCst), 2);
    // ... and is revoked once its bound Pod is gone.
    assert_eq!(
        req(&a, Method::Delete, &format!("{PODS}/p"), Value::Null).0,
        200
    );
    assert_eq!(authn(&auth, &token).unwrap_err().code(), 401);
    let r = review(&auth, &token);
    assert!(!r.status.authenticated, "{r:?}");
    assert_eq!(r.status.error, "token authentication failed");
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
    assert_eq!(
        o["message"], "invalid key: \"/configmaps/../c\"",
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
fn hpa_policies_default_only_when_absent_or_null() {
    let a = api();
    let path = "/apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers";
    for direction in ["scaleUp", "scaleDown"] {
        for (suffix, rules, expected) in [
            ("empty", json!({"policies":[]}), 422),
            ("missing", json!({}), 201),
            ("null", json!({"policies":null}), 201),
        ] {
            let name = format!("{}-{suffix}", direction.to_ascii_lowercase());
            let obj = json!({
                "apiVersion":"autoscaling/v2", "kind":"HorizontalPodAutoscaler",
                "metadata":{"name":name},
                "spec":{
                    "scaleTargetRef":{"apiVersion":"apps/v1","kind":"Deployment","name":"target"},
                    "maxReplicas":5,
                    "behavior":{(direction):rules}
                }
            });
            let (code, response) = req(&a, Method::Post, path, obj);
            assert_eq!(code, expected, "{direction} {suffix}: {response}");
            if expected == 422 {
                assert_eq!(
                    response["details"]["causes"][0]["field"],
                    format!("spec.behavior.{direction}.policies")
                );
                assert!(
                    msg(&response).contains("must specify at least one Policy"),
                    "{response}"
                );
            } else {
                let policies = response["spec"]["behavior"][direction]["policies"]
                    .as_array()
                    .unwrap();
                assert_eq!(policies.len(), if direction == "scaleUp" { 2 } else { 1 });
            }
        }
    }
}

#[test]
fn pdb_spec_validation_on_create_and_update() {
    let a = api();
    let budget = |spec: Value| {
        json!({
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": {"name": "budget"}, "spec": spec
        })
    };
    for (spec, field) in [
        (json!({"minAvailable": 1, "maxUnavailable": 0}), "spec"),
        (json!({"minAvailable": -1}), "spec.minAvailable"),
        (json!({"maxUnavailable": "101%"}), "spec.maxUnavailable"),
        (
            json!({"minAvailable": "99999999999999999999%"}),
            "spec.minAvailable",
        ),
        (json!({"maxUnavailable": "2"}), "spec.maxUnavailable"),
        (
            json!({"unhealthyPodEvictionPolicy": "Unknown"}),
            "spec.unhealthyPodEvictionPolicy",
        ),
        (
            json!({"selector":{"matchLabels":{"bad key": "x"}}}),
            "spec.selector.matchLabels",
        ),
    ] {
        let (code, err) = req(&a, Method::Post, PDBS, budget(spec));
        assert_eq!(code, 422, "{err}");
        assert_eq!(err["details"]["causes"][0]["field"], field, "{err}");
    }
    let (code, mut obj) = req(
        &a,
        Method::Post,
        PDBS,
        budget(json!({"minAvailable":"100%"})),
    );
    assert_eq!(code, 201, "{obj}");
    let url = format!("{PDBS}/budget");
    obj["spec"] = json!({"maxUnavailable":"101%"});
    let (code, err) = req(&a, Method::Put, &url, obj.clone());
    assert_eq!(code, 422, "{err}");
    assert_eq!(err["details"]["causes"][0]["field"], "spec.maxUnavailable");
    obj["spec"] = json!({"maxUnavailable": 101, "unhealthyPodEvictionPolicy":"AlwaysAllow"});
    let (code, obj) = req(&a, Method::Put, &url, obj);
    assert_eq!(code, 200, "{obj}");
}

#[test]
fn pdb_status_validates_conditions_and_budget_counters() {
    let a = api();
    let (code, mut obj) = req(
        &a,
        Method::Post,
        PDBS,
        json!({
            "apiVersion":"policy/v1", "kind":"PodDisruptionBudget",
            "metadata":{"name":"budget"}, "spec":{"maxUnavailable":1}
        }),
    );
    assert_eq!(code, 201, "{obj}");
    let url = format!("{PDBS}/budget/status");
    let condition = json!({
        "type":"DisruptionAllowed", "status":"True", "reason":"SufficientPods",
        "lastTransitionTime":"2026-01-01T00:00:00Z", "message":""
    });
    obj["status"] = json!({"conditions":[condition], "observedGeneration":-1});
    let mut bad_status = obj.clone();
    bad_status["status"]["conditions"][0]["status"] = json!("Maybe");
    let mut bad_generation = obj.clone();
    bad_generation["status"]["conditions"][0]["observedGeneration"] = json!(-1);
    let mut bad_count = obj.clone();
    bad_count["status"]["currentHealthy"] = json!(-1);
    for (bad, field) in [
        (bad_status, "status.conditions[0].status"),
        (bad_generation, "status.conditions[0].observedGeneration"),
        (bad_count, "status.currentHealthy"),
    ] {
        let (code, err) = req(&a, Method::Put, &url, bad);
        assert_eq!(code, 422, "{err}");
        assert_eq!(err["details"]["causes"][0]["field"], field, "{err}");
    }
    let (code, obj) = req(&a, Method::Put, &url, obj);
    assert_eq!(code, 200, "{obj}");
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
    // DeleteCollection is not supported on namespaces (upstream 405; DL2).
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{nss}?labelSelector=kubernetes.io%2Fmetadata.name%3Dy"),
        Value::Null,
    );
    assert_eq!(c, 405, "{o}");
    let (c, o) = req(&a, Method::Get, &format!("{nss}/y"), Value::Null);
    assert_eq!(c, 200);
    assert_eq!(o["status"]["phase"], "Active");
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

fn disruption_target(a: &Api, name: &str) -> Option<Value> {
    let (_, o) = req(a, Method::Get, &format!("{PODS}/{name}"), Value::Null);
    o["status"]["conditions"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["type"] == "DisruptionTarget"))
        .cloned()
}

/// Conformance `[sig-apps] Job should allow to use a pod failure policy to
/// ignore failure matching on DisruptionTarget condition`: upstream
/// `addConditionAndDeletePod` stamps `DisruptionTarget=True` /
/// `EvictionByEvictionAPI` on the pod BEFORE deleting it, so the Job's
/// `onPodConditions` rule can `Ignore` the evicted pod's failure. A dry
/// run writes nothing; a matching client `resourceVersion` precondition
/// still succeeds (the delete is re-pinned to the condition write).
#[test]
fn eviction_marks_disruption_target_before_deleting() {
    // No budget: condition written, pod gracefully deleted.
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "n1")).0, 201);
    set_pod_status(&a, "p", true);
    let (c, o) = evict(&a, "p", Value::Null);
    assert_eq!(c, 201, "{o}");
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(p["metadata"]["deletionTimestamp"].is_string(), "{p}");
    let dt = disruption_target(&a, "p").expect("DisruptionTarget condition");
    assert_eq!(dt["status"], "True", "{dt}");
    assert_eq!(dt["reason"], "EvictionByEvictionAPI", "{dt}");
    assert_eq!(dt["message"], "Eviction API: evicting", "{dt}");
    assert!(dt["lastTransitionTime"].is_string(), "{dt}");
    // Evicting the already-terminating pod again keeps the condition as is.
    let (c, o) = evict(&a, "p", Value::Null);
    assert_eq!(c, 201, "{o}");
    assert_eq!(disruption_target(&a, "p"), Some(dt));

    // With a budget: charged once, condition written.
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "n1")).0, 201);
    set_pod_status(&a, "p", true);
    make_pdb(&a, "b", None, 1, 2, 1);
    let (c, o) = evict(&a, "p", Value::Null);
    assert_eq!(c, 201, "{o}");
    assert_eq!(disruptions_allowed(&a, "b"), 0);
    assert!(disruption_target(&a, "p").is_some());

    // A client `resourceVersion` precondition matching the pod still
    // evicts: the delete is pinned to the condition write's revision.
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "n1")).0, 201);
    set_pod_status(&a, "p", true);
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    let rv = p["metadata"]["resourceVersion"].clone();
    let (c, o) = evict(&a, "p", json!({"preconditions": {"resourceVersion": rv}}));
    assert_eq!(c, 201, "{o}");
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(p["metadata"]["deletionTimestamp"].is_string(), "{p}");
    assert!(disruption_target(&a, "p").is_some());

    // Dry run: neither the condition nor the delete is persisted.
    let a = api();
    assert_eq!(req(&a, Method::Post, PODS, pod("p", "n1")).0, 201);
    set_pod_status(&a, "p", true);
    let (c, o) = evict(&a, "p", json!({"dryRun": ["All"]}));
    assert_eq!(c, 201, "{o}");
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(p["metadata"]["deletionTimestamp"].is_null(), "{p}");
    assert!(disruption_target(&a, "p").is_none());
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

/// Regression (`test-kube-state-metrics`): a periodic bookmark on an idle
/// collection advertises the store's watch progress revision (etcd
/// `progress_notify` semantics) once every queued event was delivered, so
/// a reflector resuming after a compaction to the head does not `410`.
#[test]
fn progress_bookmarks_follow_store_progress_on_idle_collections() {
    use rk_apiserver::pipeline::rv_string;
    use rk_store_api::KvStore;

    let a = api();
    let (code, created) = req(&a, Method::Post, CMS, cm("a"));
    assert_eq!(code, 201);
    let rv = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let RestReply::Watch(mut w) = call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&resourceVersion={rv}&allowWatchBookmarks=true"),
        &Value::Null,
    ) else {
        panic!("not a watch");
    };
    // Writes outside the watched collection only.
    for n in ["x", "y"] {
        let (code, _) = req(
            &a,
            Method::Post,
            "/api/v1/namespaces/other/configmaps",
            cm(n),
        );
        assert_eq!(code, 201);
    }
    let progress = a.store().watch_progress_revision();
    assert!(progress.get() > rv.parse::<u64>().unwrap());
    // Event-only progress stays at the watch RV ...
    assert_eq!(w.stream.progress_bookmark().unwrap().resource_version, rv);
    // ... store progress advances the idle watch.
    let b = w.stream.progress_bookmark_at(progress).unwrap();
    assert_eq!(b.event, rk_wire::EventType::Bookmark);
    assert_eq!(b.resource_version, rv_string(progress));

    // An event already queued is delivered before any bookmark covering it.
    assert_eq!(req(&a, Method::Post, CMS, cm("b")).0, 201);
    let p2 = a.store().watch_progress_revision();
    let ev = w.stream.progress_bookmark_at(p2).unwrap();
    assert_eq!(ev.event, rk_wire::EventType::Added);
    assert_eq!(ev.resource_version, rv_string(p2));
    let b = w.stream.progress_bookmark_at(p2).unwrap();
    assert_eq!(b.event, rk_wire::EventType::Bookmark);
    assert_eq!(b.resource_version, rv_string(p2));

    // Resuming from the bookmark after compacting to it succeeds.
    let (code, _) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/other/configmaps",
        cm("z"),
    );
    assert_eq!(code, 201);
    let p3 = a.store().watch_progress_revision();
    let b = w.stream.progress_bookmark_at(p3).unwrap();
    assert_eq!(b.event, rk_wire::EventType::Bookmark);
    assert_eq!(b.resource_version, rv_string(p3));
    a.store().compact_sync(p3);
    let RestReply::Watch(mut resumed) = call(
        &a,
        Method::Get,
        &format!(
            "{CMS}?watch=true&resourceVersion={}&allowWatchBookmarks=true",
            b.resource_version
        ),
        &Value::Null,
    ) else {
        panic!("not a watch");
    };
    let mut cx = Context::from_waker(core::task::Waker::noop());
    assert!(
        matches!(resumed.stream.poll_out(&mut cx), Poll::Pending),
        "resume at the bookmarked RV must not expire"
    );
}

/// Edge-case hardening for `progress_bookmark_at`:
/// - `allowWatchBookmarks=false` never emits a bookmark and never consumes/drops a queued event.
/// - `sendInitialEvents=true` does not advance or emit a bookmark while the initial snapshot is pending.
#[test]
fn progress_bookmark_at_respects_opt_out_and_initial_snapshot() {
    use rk_apiserver::pipeline::rv_string;
    use rk_store_api::KvStore;

    let a = api();
    let (code, created) = req(&a, Method::Post, CMS, cm("seed"));
    assert_eq!(code, 201);
    let rv = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut cx = Context::from_waker(core::task::Waker::noop());

    // 1. allowWatchBookmarks=false: never emits a bookmark and never consumes
    //    or drops a queued event on Tick.
    let RestReply::Watch(mut no_bm) = call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&resourceVersion={rv}&allowWatchBookmarks=false"),
        &Value::Null,
    ) else {
        panic!("not a watch");
    };
    assert_eq!(
        req(
            &a,
            Method::Post,
            "/api/v1/namespaces/other/configmaps",
            cm("o1")
        )
        .0,
        201
    );
    let p1 = a.store().watch_progress_revision();
    assert!(
        no_bm.stream.progress_bookmark_at(p1).is_none(),
        "allowWatchBookmarks=false must not emit a bookmark"
    );
    // Queue a real event on the watched collection; Tick must NOT eat it.
    assert_eq!(req(&a, Method::Post, CMS, cm("queued")).0, 201);
    let p2 = a.store().watch_progress_revision();
    assert!(
        no_bm.stream.progress_bookmark_at(p2).is_none(),
        "allowWatchBookmarks=false must not emit or consume on Tick"
    );
    let Poll::Ready(Some(ev)) = no_bm.stream.poll_out(&mut cx) else {
        panic!("queued event must still be intact for poll_out");
    };
    assert_eq!(ev.event, rk_wire::EventType::Added);
    let obj: Value = serde_json::from_slice(&ev.body).unwrap();
    assert_eq!(obj["metadata"]["name"], "queued");

    // 2. sendInitialEvents=true while initial snapshot is still in progress:
    //    must not advance last_rev, emit a premature bookmark, or consume a
    //    snapshot item.
    let RestReply::Watch(mut wl) = call(
        &a,
        Method::Get,
        &format!(
            "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan"
        ),
        &Value::Null,
    ) else {
        panic!("not a watch");
    };
    assert_eq!(
        req(
            &a,
            Method::Post,
            "/api/v1/namespaces/other/configmaps",
            cm("o2")
        )
        .0,
        201
    );
    let p_ahead = a.store().watch_progress_revision();
    assert!(!wl.stream.initial_events_done());
    assert!(
        wl.stream.progress_bookmark_at(p_ahead).is_none(),
        "must not emit or consume while initial snapshot is pending"
    );
    let mut added_names = Vec::new();
    let mut end_rv = String::new();
    while let Poll::Ready(Some(ev)) = wl.stream.poll_out(&mut cx) {
        if ev.initial_events_end {
            end_rv = ev.resource_version;
        } else if ev.event == rk_wire::EventType::Added {
            let v: Value = serde_json::from_slice(&ev.body).unwrap();
            added_names.push(v["metadata"]["name"].as_str().unwrap().to_owned());
        }
    }
    added_names.sort();
    assert_eq!(added_names, vec!["queued", "seed"]);
    assert!(!end_rv.is_empty());
    assert!(end_rv.parse::<u64>().unwrap() < p_ahead.get());
    assert!(wl.stream.initial_events_done());
    // Event-only bookmark still sits at the snapshot end RV (not p_ahead)...
    assert_eq!(
        wl.stream.progress_bookmark().unwrap().resource_version,
        end_rv
    );
    // ...and once drained, store progress advances the bookmark to p_ahead.
    let b = wl.stream.progress_bookmark_at(p_ahead).unwrap();
    assert_eq!(b.event, rk_wire::EventType::Bookmark);
    assert_eq!(b.resource_version, rv_string(p_ahead));
}

/// Edge-case hardening for `progress_bookmark_at`:
/// - Dual-prefix watches (`Events`) retain event-only progress.
/// - Closed / terminated cursors never advance or emit a bookmark.
#[test]
fn progress_bookmark_at_keeps_dual_event_only_and_stops_when_closed() {
    use rk_apiserver::pipeline::rv_string;
    use rk_store_api::KvStore;

    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("seed")).0, 201);
    let mut cx = Context::from_waker(core::task::Waker::noop());

    // 1. Dual-prefix watch (Events) keeps event-only progress.
    let ev_rv = rv_string(a.store().current_revision());
    let RestReply::Watch(mut dual) = call(
        &a,
        Method::Get,
        &format!(
            "/api/v1/namespaces/default/events?watch=true&resourceVersion={ev_rv}&allowWatchBookmarks=true"
        ),
        &Value::Null,
    ) else {
        panic!("not a dual watch");
    };
    assert_eq!(
        req(
            &a,
            Method::Post,
            "/api/v1/namespaces/other/configmaps",
            cm("o3")
        )
        .0,
        201
    );
    let p_dual = a.store().watch_progress_revision();
    assert!(p_dual.get() > ev_rv.parse::<u64>().unwrap());
    let dual_bm = dual.stream.progress_bookmark_at(p_dual).unwrap();
    assert_eq!(dual_bm.event, rk_wire::EventType::Bookmark);
    assert_eq!(
        dual_bm.resource_version, ev_rv,
        "dual-prefix watch must keep event-only progress"
    );

    // 2. Closed cursor / Poll::Ready(None): never advances or emits a bookmark
    //    once closed or terminated.
    let RestReply::Watch(mut closed_w) = call(
        &a,
        Method::Get,
        &format!(
            "{CMS}?watch=true&resourceVersion={}&allowWatchBookmarks=true",
            rv_string(a.store().current_revision())
        ),
        &Value::Null,
    ) else {
        panic!("not a watch");
    };
    let closed_before = a.store().watch_progress_revision();
    assert!(a.store().close_watches() >= 1);
    let future_p = rk_store_api::Revision(closed_before.get() + 10);
    assert!(
        closed_w.stream.progress_bookmark_at(future_p).is_none(),
        "closed cursor must not advance or emit a bookmark"
    );
    assert!(
        closed_w.stream.progress_bookmark().is_none(),
        "closed cursor must not emit an event-only bookmark"
    );
    let Poll::Ready(Some(err_ev)) = closed_w.stream.poll_out(&mut cx) else {
        panic!("expected terminal error from closed cursor");
    };
    assert_eq!(err_ev.event, rk_wire::EventType::Error);
    assert!(matches!(
        closed_w.stream.poll_out(&mut cx),
        Poll::Ready(None)
    ));
    assert!(
        closed_w.stream.progress_bookmark_at(future_p).is_none(),
        "terminated watch must not emit a bookmark"
    );
    assert!(
        closed_w.stream.progress_bookmark().is_none(),
        "terminated watch must not emit an event-only bookmark"
    );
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
    let mut u = o;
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
fn pvc_shrink_with_absent_status_capacity_treats_it_as_zero() {
    let a = api();
    let pvcs = "/api/v1/namespaces/ns/persistentvolumeclaims";
    assert_eq!(req(&a, Method::Post, pvcs, pvc("shrink", "1Gi")).0, 201);
    let (_, mut o) = req(&a, Method::Get, &format!("{pvcs}/shrink"), Value::Null);
    o["status"] = json!({"phase": "Bound"});
    assert_eq!(
        req(&a, Method::Put, &format!("{pvcs}/shrink/status"), o).0,
        200,
        "bound claim with no status capacity"
    );
    let (_, mut o) = req(&a, Method::Get, &format!("{pvcs}/shrink"), Value::Null);
    o["spec"]["resources"]["requests"]["storage"] = json!("500Mi");
    let (c, body) = req(&a, Method::Put, &format!("{pvcs}/shrink"), o);
    assert_eq!(c, 200, "{body}");
    let (_, mut o) = req(&a, Method::Get, &format!("{pvcs}/shrink"), Value::Null);
    o["spec"]["resources"]["requests"]["storage"] = json!("0");
    let (c, body) = req(&a, Method::Put, &format!("{pvcs}/shrink"), o);
    assert_eq!(c, 422, "{body}");
    assert!(
        msg(&body).contains("field can not be less than status.capacity"),
        "{body}"
    );
}

#[test]
fn pvc_volume_mode_change_reports_both_spec_and_immutable_field() {
    let a = api();
    let path = "/api/v1/namespaces/ns/persistentvolumeclaims";
    let mut claim = pvc("mode", "1Gi");
    claim["spec"]["volumeMode"] = json!("Filesystem");
    let (code, mut saved) = req(&a, Method::Post, path, claim);
    assert_eq!(code, 201, "{saved}");
    saved["spec"]["volumeMode"] = json!("Block");
    let (code, body) = req(&a, Method::Put, &format!("{path}/mode"), saved);
    assert_eq!(code, 422, "{body}");
    let causes = body["details"]["causes"].as_array().unwrap();
    assert_eq!(causes.len(), 2, "{body}");
    assert_eq!(causes[0]["field"], "spec");
    assert_eq!(causes[1]["field"], "volumeMode");
    assert!(msg(&body).contains("field is immutable"), "{body}");
}

#[test]
fn pvc_volume_attributes_class_cannot_be_cleared_once_applied() {
    let a = api();
    let pvcs = "/api/v1/namespaces/ns/persistentvolumeclaims";
    let mut claim = pvc("vac", "1Gi");
    claim["spec"]["volumeAttributesClassName"] = json!("silver");
    assert_eq!(req(&a, Method::Post, pvcs, claim).0, 201);
    let get = || req(&a, Method::Get, &format!("{pvcs}/vac"), Value::Null).1;
    let set_class = |class: Value| {
        let mut o = get();
        o["spec"]["volumeAttributesClassName"] = class;
        req(&a, Method::Put, &format!("{pvcs}/vac"), o)
    };
    let set_status = |status: Value| {
        let mut o = get();
        o["status"] = status;
        let (c, body) = req(&a, Method::Put, &format!("{pvcs}/vac/status"), o);
        assert_eq!(c, 200, "{body}");
    };

    // Bound, but no class applied yet: clearing is still allowed.
    set_status(json!({"phase": "Bound"}));
    for class in [Value::Null, json!(""), json!("silver")] {
        let (c, body) = set_class(class.clone());
        assert_eq!(c, 200, "{class}: {body}");
    }

    set_status(json!({"phase": "Bound", "currentVolumeAttributesClassName": "silver"}));
    for (class, want) in [
        (Value::Null, "update to nil is forbidden"),
        (json!(""), "update to empty string is forbidden"),
    ] {
        let (c, body) = set_class(class);
        assert_eq!(c, 422, "{body}");
        assert!(
            msg(&body).contains(&format!(
                "spec.volumeAttributesClassName: Forbidden: {want} when status.currentVolumeAttributesClassName is not nil"
            )),
            "{body}"
        );
    }
    assert_eq!(get()["spec"]["volumeAttributesClassName"], "silver");
    let (c, body) = set_class(json!("gold"));
    assert_eq!(c, 200, "{body}");
}

#[test]
fn pvc_status_validates_allocated_resource_statuses_and_keys() {
    let a = api();
    let pvcs = "/api/v1/namespaces/ns/persistentvolumeclaims";
    assert_eq!(req(&a, Method::Post, pvcs, pvc("st", "1Gi")).0, 201);
    let put_status = |status: Value| {
        let (_, mut o) = req(&a, Method::Get, &format!("{pvcs}/st"), Value::Null);
        o["status"] = status;
        req(&a, Method::Put, &format!("{pvcs}/st/status"), o)
    };

    for st in [
        "ControllerResizeInProgress",
        "ControllerResizeInfeasible",
        "NodeResizePending",
        "NodeResizeInProgress",
        "NodeResizeInfeasible",
    ] {
        let (c, body) = put_status(json!({
            "phase": "Bound",
            "capacity": {"storage": "1Gi"},
            "allocatedResources": {"storage": "1Gi"},
            "allocatedResourceStatuses": {"storage": st},
        }));
        assert_eq!(c, 200, "{st}: {body}");
    }
    // Extended (fully qualified) resource keys are accepted.
    let (c, body) = put_status(json!({
        "phase": "Bound",
        "allocatedResources": {"storage": "1Gi", "example.com/custom": "2"},
        "allocatedResourceStatuses": {"storage": "NodeResizePending", "example.com/custom": "NodeResizePending"},
    }));
    assert_eq!(c, 200, "{body}");

    for bad in [
        json!({"phase": "Bound", "allocatedResourceStatuses": {"storage": "Bogus"}}),
        json!({"phase": "Bound", "allocatedResourceStatuses": {"bogus": "NodeResizePending"}}),
        json!({"phase": "Bound", "allocatedResourceStatuses": {"kubernetes.io/foo": "NodeResizePending"}}),
        json!({"phase": "Bound", "allocatedResources": {"cpu": "1"}}),
        json!({"phase": "Bound", "allocatedResources": {"storage": "-1"}}),
    ] {
        let (c, body) = put_status(bad.clone());
        assert_eq!(c, 422, "{bad}: {body}");
        assert_eq!(body["reason"], "Invalid", "{bad}: {body}");
    }
    let (_, body) = put_status(json!({
        "phase": "Bound",
        "allocatedResourceStatuses": {"storage": "Bogus"},
    }));
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("status.allocatedResourceStatuses")
                && m.contains("supported values")),
        "{body}"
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
    let ip1 = s1["spec"]["clusterIP"].as_str().unwrap().to_owned();
    assert_eq!(s1["spec"]["clusterIPs"], json!([ip1]));
    assert_eq!(s1["spec"]["ipFamilies"], json!(["IPv4"]));
    let ip1_addr: std::net::Ipv4Addr = ip1.parse().unwrap();
    assert!(
        u32::from(ip1_addr) >= u32::from(std::net::Ipv4Addr::new(10, 96, 1, 1)),
        "dynamic IP should be in upper band: {ip1}"
    );
    let (_, s2) = req(&a, Method::Post, SVCS, svc("b", "NodePort"));
    let ip2 = s2["spec"]["clusterIP"].as_str().unwrap().to_owned();
    let np2 = s2["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    assert_ne!(ip2, ip1);
    assert!(
        (30086..=32767).contains(&np2),
        "dynamic NP in upper band: {np2}"
    );
    // Explicit duplicates are rejected.
    let mut dup = svc("c", "ClusterIP");
    dup["spec"]["clusterIP"] = json!(ip1);
    let (c, o) = req(&a, Method::Post, SVCS, dup);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("provided IP is already allocated"), "{o}");
    let mut dup = svc("d", "NodePort");
    dup["spec"]["ports"][0]["nodePort"] = json!(np2);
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
    assert_eq!(o["spec"]["clusterIP"], ip2);
    assert_eq!(o["spec"]["ports"][0]["nodePort"], np2);
    let mut u = o;
    u["spec"]["clusterIP"] = json!("10.96.0.9");
    u["spec"]["clusterIPs"] = json!(["10.96.0.9"]);
    assert_eq!(req(&a, Method::Put, &format!("{SVCS}/b"), u).0, 422);
    // Freed addresses can be explicitly re-allocated.
    assert_eq!(
        req(&a, Method::Delete, &format!("{SVCS}/a"), Value::Null).0,
        200
    );
    let mut reuse = svc("f", "ClusterIP");
    reuse["spec"]["clusterIP"] = json!(ip1);
    let (c, s3) = req(&a, Method::Post, SVCS, reuse);
    assert_eq!(c, 201, "{s3}");
    assert_eq!(s3["spec"]["clusterIP"], ip1);
    // Headless services with selector get clusterIP=None and ipFamilies=[IPv4].
    let mut h = svc("h", "ClusterIP");
    h["spec"]["clusterIP"] = json!("None");
    let (c, o) = req(&a, Method::Post, SVCS, h);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "None");
    assert_eq!(o["spec"]["ipFamilies"], json!(["IPv4"]));
    assert_eq!(o["spec"]["ipFamilyPolicy"], "SingleStack");
}

#[test]
fn sn2_service_type_change_drops_type_dependent_fields_and_releases_allocations() {
    let a = api();
    // 1. ClusterIP -> ExternalName echoing old clusterIP (scalar only, like u4):
    //    succeeds 200, clears clusterIP(s)/ipFamilies/ipFamilyPolicy, releases IP.
    let (c, s) = req(&a, Method::Post, SVCS, svc("sn2-ext", "ClusterIP"));
    assert_eq!(c, 201, "{s}");
    let old_ip = s["spec"]["clusterIP"].as_str().unwrap().to_owned();
    let upd = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "sn2-ext", "resourceVersion": rv(&s)},
        "spec": {
            "type": "ExternalName",
            "externalName": "a.b",
            "clusterIP": old_ip,
            "ports": [{"port": 80}]
        }
    });
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/sn2-ext"), upd);
    assert_eq!(c, 200, "{o}");
    assert!(o["spec"].get("clusterIP").is_none(), "{o}");
    assert!(o["spec"].get("clusterIPs").is_none(), "{o}");
    assert!(o["spec"].get("ipFamilies").is_none(), "{o}");
    assert!(o["spec"].get("ipFamilyPolicy").is_none(), "{o}");
    // Released IP is immediately allocatable by another Service.
    let mut grab = svc("sn2-reclaim", "ClusterIP");
    grab["spec"]["clusterIP"] = json!(old_ip);
    assert_eq!(req(&a, Method::Post, SVCS, grab).0, 201);

    // 2. ClusterIP -> ExternalName with a CHANGED clusterIP must fail 422.
    let (c, s) = req(&a, Method::Post, SVCS, svc("sn2-ext-bad", "ClusterIP"));
    assert_eq!(c, 201, "{s}");
    let mut bad = s;
    bad["spec"]["type"] = json!("ExternalName");
    bad["spec"]["externalName"] = json!("a.b");
    bad["spec"]["clusterIP"] = json!("10.96.0.99");
    bad["spec"]["clusterIPs"] = json!(["10.96.0.99"]);
    assert_eq!(
        req(&a, Method::Put, &format!("{SVCS}/sn2-ext-bad"), bad).0,
        422
    );

    // 3. NodePort -> ClusterIP echoing old nodePort (like u8): clears & releases nodePort.
    let mut np_svc = svc("sn2-np", "NodePort");
    np_svc["spec"]["ports"][0]["nodePort"] = json!(31801);
    let (c, s) = req(&a, Method::Post, SVCS, np_svc);
    assert_eq!(c, 201, "{s}");
    let mut upd = s;
    upd["spec"]["type"] = json!("ClusterIP");
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/sn2-np"), upd);
    assert_eq!(c, 200, "{o}");
    assert!(o["spec"]["ports"][0].get("nodePort").is_none(), "{o}");
    assert!(o["spec"].get("externalTrafficPolicy").is_none(), "{o}");
    // NodePort 31801 was released and can be claimed by a new Service.
    let mut grab_np = svc("sn2-np-reclaim", "NodePort");
    grab_np["spec"]["ports"][0]["nodePort"] = json!(31801);
    assert_eq!(req(&a, Method::Post, SVCS, grab_np).0, 201);

    // 4. NodePort -> ClusterIP with a CHANGED nodePort must fail 422.
    let mut np_bad = svc("sn2-np-bad", "NodePort");
    np_bad["spec"]["ports"][0]["nodePort"] = json!(31802);
    let (c, s) = req(&a, Method::Post, SVCS, np_bad);
    assert_eq!(c, 201, "{s}");
    let mut upd = s;
    upd["spec"]["type"] = json!("ClusterIP");
    upd["spec"]["ports"][0]["nodePort"] = json!(31803);
    assert_eq!(
        req(&a, Method::Put, &format!("{SVCS}/sn2-np-bad"), upd).0,
        422
    );

    // 5. LoadBalancer (Local -> Cluster) echoing healthCheckNodePort (like u9):
    //    clears & releases healthCheckNodePort.
    let mut lb = svc("sn2-lb", "LoadBalancer");
    lb["spec"]["externalTrafficPolicy"] = json!("Local");
    lb["spec"]["healthCheckNodePort"] = json!(31901);
    let (c, s) = req(&a, Method::Post, SVCS, lb);
    assert_eq!(c, 201, "{s}");
    let mut upd = s;
    upd["spec"]["externalTrafficPolicy"] = json!("Cluster");
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/sn2-lb"), upd);
    assert_eq!(c, 200, "{o}");
    assert!(o["spec"].get("healthCheckNodePort").is_none(), "{o}");
    let mut grab_hc = svc("sn2-hc-reclaim", "NodePort");
    grab_hc["spec"]["ports"][0]["nodePort"] = json!(31901);
    assert_eq!(req(&a, Method::Post, SVCS, grab_hc).0, 201);

    // 6. LoadBalancer -> ClusterIP drops allocateLoadBalancerNodePorts,
    //    loadBalancerClass, externalTrafficPolicy, nodePort, and status.loadBalancer.
    let mut lb2 = svc("sn2-lb2", "LoadBalancer");
    lb2["spec"]["loadBalancerClass"] = json!("example.com/lb");
    let (c, s) = req(&a, Method::Post, SVCS, lb2);
    assert_eq!(c, 201, "{s}");
    let mut st = s;
    st["status"] = json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}});
    let (c, s) = req(&a, Method::Put, &format!("{SVCS}/sn2-lb2/status"), st);
    assert_eq!(c, 200, "{s}");
    let mut upd = s;
    upd["spec"]["type"] = json!("ClusterIP");
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/sn2-lb2"), upd);
    assert_eq!(c, 200, "{o}");
    assert!(
        o["spec"].get("allocateLoadBalancerNodePorts").is_none(),
        "{o}"
    );
    assert!(o["spec"].get("loadBalancerClass").is_none(), "{o}");
    assert!(o["spec"].get("externalTrafficPolicy").is_none(), "{o}");
    assert!(o["status"]["loadBalancer"].get("ingress").is_none(), "{o}");

    // 7. Headless PUT omitting clusterIP (like u11) preserves clusterIP: None.
    let hl = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "sn2-hl"},
        "spec": {"clusterIP": "None", "ports": [{"port": 80}]}
    });
    let (c, s) = req(&a, Method::Post, SVCS, hl);
    assert_eq!(c, 201, "{s}");
    let upd = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "sn2-hl", "resourceVersion": rv(&s)},
        "spec": {"clusterIP": "", "ports": [{"port": 80}]}
    });
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/sn2-hl"), upd);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "None");
    assert_eq!(o["spec"]["clusterIPs"], json!(["None"]));
    assert_eq!(o["spec"]["ipFamilies"], json!(["IPv4", "IPv6"]));
    assert_eq!(o["spec"]["ipFamilyPolicy"], "RequireDualStack");
}

#[test]
fn sn3_static_low_band_stays_free_for_explicit_cluster_ip_and_node_port() {
    let a = api();
    // Create 15 dynamic NodePort services (enough to have taken 10.96.0.10 and
    // 30000 under the old sequential allocator).
    for i in 0..15 {
        let (c, o) = req(&a, Method::Post, SVCS, svc(&format!("dyn-{i}"), "NodePort"));
        assert_eq!(c, 201, "{o}");
        let ip: std::net::Ipv4Addr = o["spec"]["clusterIP"].as_str().unwrap().parse().unwrap();
        assert!(
            u32::from(ip) >= u32::from(std::net::Ipv4Addr::new(10, 96, 1, 1)),
            "dynamic IP leaked into static band: {ip}"
        );
        let np = o["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
        assert!(
            np >= 30086,
            "dynamic NodePort leaked into static band: {np}"
        );
    }
    // Explicit kube-dns IP 10.96.0.10 and low NodePort 30000 must succeed.
    let mut dns = svc("kube-dns", "ClusterIP");
    dns["spec"]["clusterIP"] = json!("10.96.0.10");
    let (c, o) = req(&a, Method::Post, SVCS, dns);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "10.96.0.10");

    let mut np = svc("np30000", "NodePort");
    np["spec"]["ports"][0]["nodePort"] = json!(30000);
    let (c, o) = req(&a, Method::Post, SVCS, np);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30000);
}

#[test]
fn sn5_headless_services_default_ip_families_for_selector_and_selectorless() {
    let a = api();
    // Headless with selector -> SingleStack, [IPv4].
    let hl_sel = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "hl-sel"},
        "spec": {"clusterIP": "None", "selector": {"app": "web"}, "ports": [{"port": 80}]}
    });
    let (c, o) = req(&a, Method::Post, SVCS, hl_sel);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ipFamilyPolicy"], "SingleStack");
    assert_eq!(o["spec"]["ipFamilies"], json!(["IPv4"]));

    // Headless without selector -> RequireDualStack, [IPv4, IPv6] (even on single-stack).
    let hl_nosel = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "hl-nosel"},
        "spec": {"clusterIP": "None", "ports": [{"port": 80}]}
    });
    let (c, o) = req(&a, Method::Post, SVCS, hl_nosel);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ipFamilyPolicy"], "RequireDualStack");
    assert_eq!(o["spec"]["ipFamilies"], json!(["IPv4", "IPv6"]));

    // Headless without selector + explicit ipFamilies: [IPv6] -> RequireDualStack, [IPv6, IPv4].
    let hl_v6 = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "hl-v6"},
        "spec": {"clusterIP": "None", "ipFamilies": ["IPv6"], "ports": [{"port": 80}]}
    });
    let (c, o) = req(&a, Method::Post, SVCS, hl_v6);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ipFamilyPolicy"], "RequireDualStack");
    assert_eq!(o["spec"]["ipFamilies"], json!(["IPv6", "IPv4"]));
}

#[test]
fn sn6_single_stack_cluster_rejects_require_dual_stack_and_unconfigured_family() {
    let a = api();
    // RequireDualStack on single-stack cluster -> 422.
    let mut req_dual = svc("e1", "ClusterIP");
    req_dual["spec"]["ipFamilyPolicy"] = json!("RequireDualStack");
    let (c, o) = req(&a, Method::Post, SVCS, req_dual);
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("this cluster is not configured for dual-stack services"),
        "{o}"
    );
    assert!(msg(&o).contains("spec.ipFamilyPolicy"), "{o}");

    // Explicit IPv6 family on IPv4-only cluster -> 422 on spec.ipFamilies[0].
    let mut v6 = svc("e2", "ClusterIP");
    v6["spec"]["ipFamilies"] = json!(["IPv6"]);
    let (c, o) = req(&a, Method::Post, SVCS, v6);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("spec.ipFamilies[0]"), "{o}");
    assert!(msg(&o).contains("not configured on this cluster"), "{o}");

    // Explicit second family [IPv4, IPv6] with PreferDualStack on single-stack -> 422 on spec.ipFamilies[1].
    let mut second = svc("e3", "ClusterIP");
    second["spec"]["ipFamilyPolicy"] = json!("PreferDualStack");
    second["spec"]["ipFamilies"] = json!(["IPv4", "IPv6"]);
    let (c, o) = req(&a, Method::Post, SVCS, second);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("spec.ipFamilies[1]"), "{o}");
    assert!(msg(&o).contains("not configured on this cluster"), "{o}");

    // PreferDualStack without explicit IPv6 still succeeds on single-stack with [IPv4].
    let mut pref = svc("ok-pref", "ClusterIP");
    pref["spec"]["ipFamilyPolicy"] = json!("PreferDualStack");
    let (c, o) = req(&a, Method::Post, SVCS, pref);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ipFamilies"], json!(["IPv4"]));
}

#[test]
fn p1_1_legacy_service_without_cluster_ips_cannot_change_primary_ip() {
    use rk_api_core::{Service, ServicePort, ServiceSpec};
    use rk_api_meta::{IntOrString, ObjectMeta};
    use rk_store_api::{KvStore as _, TxnRequest};

    let a = api();
    // Seed a legacy stored Service with scalar `clusterIP` and empty `clusterIPs`
    // (as persisted before plural `clusterIPs` existed).
    let legacy = Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "legacy-ip".to_owned(),
            namespace: "ns".to_owned(),
            uid: "uid-legacy-ip".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.0.7".to_owned(),
            ports: vec![ServicePort {
                port: 80,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&legacy, &mut raw).unwrap();
    let key = rk_apiserver::registry::SERVICES.key("ns", "legacy-ip");
    block_on(a.store().txn(TxnRequest::put(key.into_bytes(), raw))).unwrap();

    // GET decorates the legacy object with plural `clusterIPs` and `ipFamilies`.
    let (c, got) = req(&a, Method::Get, &format!("{SVCS}/legacy-ip"), Value::Null);
    assert_eq!(c, 200, "{got}");
    assert_eq!(got["spec"]["clusterIP"], "10.96.0.7");
    assert_eq!(got["spec"]["clusterIPs"], json!(["10.96.0.7"]));
    assert_eq!(got["spec"]["ipFamilies"], json!(["IPv4"]));

    // PUT attempting to change the immutable primary IP on the legacy stored
    // Service (whose raw storage still lacks `clusterIPs`) must be rejected
    // with 422 (upstream `beginUpdate` normalizes `old` before validation).
    let mut bad = got;
    bad["spec"]["clusterIP"] = json!("192.0.2.7");
    bad["spec"]["clusterIPs"] = json!(["192.0.2.7"]);
    let (c, err) = req(&a, Method::Put, &format!("{SVCS}/legacy-ip"), bad);
    assert_eq!(c, 422, "{err}");
    assert!(msg(&err).contains("may not change once set"), "{err}");

    // Stored Service still has its original ClusterIP, and typed JSON PATCH
    // sees the read-defaulted legacy `clusterIPs`/`ipFamilies` before decode.
    let (c, patched) = patch(
        &a,
        &format!("{SVCS}/legacy-ip"),
        "application/json-patch+json",
        r#"[{"op":"test","path":"/spec/clusterIPs/0","value":"10.96.0.7"},{"op":"test","path":"/spec/ipFamilies/0","value":"IPv4"},{"op":"add","path":"/metadata/labels","value":{"patched":"yes"}}]"#,
    );
    assert_eq!(c, 200, "{patched}");
    assert_eq!(patched["metadata"]["labels"]["patched"], "yes");
    assert_eq!(patched["spec"]["clusterIPs"], json!(["10.96.0.7"]));

    // Stored Service still has its original ClusterIP.
    let (c, after) = req(&a, Method::Get, &format!("{SVCS}/legacy-ip"), Value::Null);
    assert_eq!(c, 200, "{after}");
    assert_eq!(after["spec"]["clusterIP"], "10.96.0.7");
    assert_eq!(after["spec"]["clusterIPs"], json!(["10.96.0.7"]));
}

#[test]
fn p1_2_legacy_headless_service_decorated_on_get_list_and_watch() {
    use std::collections::BTreeMap;

    use rk_api_core::{Service, ServicePort, ServiceSpec};
    use rk_api_meta::{IntOrString, ObjectMeta};
    use rk_apiserver::watch::{WatchItem, WatchParams};
    use rk_store_api::{KvStore as _, TxnRequest};

    let a = api();
    // Seed pre-upgrade headless Services stored without `ipFamilies` / `clusterIPs`.
    let hl_sel = Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "hl-sel-old".to_owned(),
            namespace: "ns".to_owned(),
            uid: "uid-hl-sel".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "None".to_owned(),
            selector: Some(BTreeMap::from([("app".to_owned(), "web".to_owned())])),
            ports: vec![ServicePort {
                port: 80,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let hl_nosel = Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "hl-nosel-old".to_owned(),
            namespace: "ns".to_owned(),
            uid: "uid-hl-nosel".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "None".to_owned(),
            ports: vec![ServicePort {
                port: 80,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    for (name, body) in [("hl-sel-old", hl_sel), ("hl-nosel-old", hl_nosel)] {
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&body, &mut raw).unwrap();
        let key = rk_apiserver::registry::SERVICES.key("ns", name);
        block_on(a.store().txn(TxnRequest::put(key.into_bytes(), raw))).unwrap();
    }

    // 1. GET returns defaulted `ipFamilies` and `ipFamilyPolicy`.
    let (c, got_sel) = req(&a, Method::Get, &format!("{SVCS}/hl-sel-old"), Value::Null);
    assert_eq!(c, 200, "{got_sel}");
    assert_eq!(got_sel["spec"]["ipFamilies"], json!(["IPv4"]));
    assert_eq!(got_sel["spec"]["ipFamilyPolicy"], "SingleStack");
    assert_eq!(got_sel["spec"]["clusterIPs"], json!(["None"]));

    let (c, got_nosel) = req(
        &a,
        Method::Get,
        &format!("{SVCS}/hl-nosel-old"),
        Value::Null,
    );
    assert_eq!(c, 200, "{got_nosel}");
    assert_eq!(got_nosel["spec"]["ipFamilies"], json!(["IPv4", "IPv6"]));
    assert_eq!(got_nosel["spec"]["ipFamilyPolicy"], "RequireDualStack");

    // 2. LIST returns decorated items too.
    let (c, list) = req(&a, Method::Get, SVCS, Value::Null);
    assert_eq!(c, 200, "{list}");
    let items = list["items"].as_array().unwrap();
    let sel_item = items
        .iter()
        .find(|i| i["metadata"]["name"] == "hl-sel-old")
        .unwrap();
    assert_eq!(sel_item["spec"]["ipFamilies"], json!(["IPv4"]));
    let nosel_item = items
        .iter()
        .find(|i| i["metadata"]["name"] == "hl-nosel-old")
        .unwrap();
    assert_eq!(nosel_item["spec"]["ipFamilies"], json!(["IPv4", "IPv6"]));

    // 3. WATCH (WatchList initial snapshot) decorates every emitted Service.
    let mut watch = block_on(a.watch::<rk_api_core::Service>(
        "ns",
        &WatchParams {
            send_initial_events: Some(true),
            allow_bookmarks: true,
            ..WatchParams::default()
        },
    ))
    .unwrap();
    let mut seen = std::collections::BTreeMap::new();
    while let Some(item) = watch.try_next() {
        match item {
            WatchItem::Added(s) => {
                seen.insert(s.metadata.name.clone(), s.spec.ip_families);
            }
            WatchItem::Bookmark {
                initial_events_end: true,
                ..
            } => break,
            _ => {}
        }
    }
    assert_eq!(seen.get("hl-sel-old"), Some(&vec!["IPv4".to_owned()]));
    assert_eq!(
        seen.get("hl-nosel-old"),
        Some(&vec!["IPv4".to_owned(), "IPv6".to_owned()])
    );
}

#[test]
fn p1_3_dual_stack_allocates_per_family_v6_primary_and_rolls_back_on_partial_failure() {
    use rk_apiserver::alloc::{IpCidr, NodePortRange, SERVICE_IP_RESERVATIONS, ServiceAllocConfig};
    use rk_store_api::KvStore as _;

    let v4: IpCidr = "10.100.0.0/28".parse().unwrap();
    let v6: IpCidr = "fd00:10:100::/124".parse().unwrap();
    let a = ApiPipeline::new(MvccCacher::new()).with_service_alloc(ServiceAllocConfig {
        primary_cidr: v4,
        secondary_cidr: Some(v6),
        node_port_range: NodePortRange::default(),
    });

    // 1. RequireDualStack with no addresses allocates BOTH IPv4 and IPv6 addresses.
    let mut dual = svc("dual-auto", "ClusterIP");
    dual["spec"]["ipFamilyPolicy"] = json!("RequireDualStack");
    let (c, o) = req(&a, Method::Post, SVCS, dual);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ipFamilies"], json!(["IPv4", "IPv6"]));
    let ips = o["spec"]["clusterIPs"].as_array().unwrap();
    assert_eq!(ips.len(), 2, "must allocate one address per family: {o}");
    let ip0: std::net::IpAddr = ips[0].as_str().unwrap().parse().unwrap();
    let ip1: std::net::IpAddr = ips[1].as_str().unwrap().parse().unwrap();
    assert!(v4.contains_usable(ip0), "primary must be in v4 CIDR: {ip0}");
    assert!(
        v6.contains_usable(ip1),
        "secondary must be in v6 CIDR: {ip1}"
    );
    assert_eq!(o["spec"]["clusterIP"], ips[0]);

    // 2. IPv6-primary single-stack request allocates from the IPv6 CIDR (not IPv4).
    let mut v6_only = svc("v6-primary", "ClusterIP");
    v6_only["spec"]["ipFamilies"] = json!(["IPv6"]);
    let (c, o) = req(&a, Method::Post, SVCS, v6_only);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ipFamilies"], json!(["IPv6"]));
    let v6_ip: std::net::IpAddr = o["spec"]["clusterIP"].as_str().unwrap().parse().unwrap();
    assert!(v6.contains_usable(v6_ip), "must use v6 allocator: {v6_ip}");
    assert_eq!(o["spec"]["clusterIPs"], json!([v6_ip.to_string()]));

    // 3. IPv6-primary dual-stack allocates [IPv6, IPv4].
    let mut v6_dual = svc("v6-dual", "ClusterIP");
    v6_dual["spec"]["ipFamilyPolicy"] = json!("RequireDualStack");
    v6_dual["spec"]["ipFamilies"] = json!(["IPv6", "IPv4"]);
    let (c, o) = req(&a, Method::Post, SVCS, v6_dual);
    assert_eq!(c, 201, "{o}");
    let ips = o["spec"]["clusterIPs"].as_array().unwrap();
    assert_eq!(ips.len(), 2, "{o}");
    assert!(v6.contains_usable(ips[0].as_str().unwrap().parse().unwrap()));
    let v4_b: std::net::IpAddr = ips[1].as_str().unwrap().parse().unwrap();
    assert!(v4.contains_usable(v4_b));
    assert_eq!(o["spec"]["clusterIP"], ips[0]);

    // 4. Partial failure rolls back: valid IPv4 + out-of-range IPv6 fails 422
    //    and leaves no IPv4 reservation behind.
    //
    //    F-137: the requested IPv4 must be one that steps 1 and 3 did not
    //    allocate. Those draw randomly from the 14 usable addresses of the
    //    /28, so a fixed 10.100.0.5 was already held by an earlier Service
    //    about 1 run in 7. Its (legitimate) reservation then failed the
    //    "absent" check, which was never a leak.
    let reserved = |key: &str| {
        block_on(a.store().get(key.as_bytes(), None))
            .unwrap()
            .0
            .is_some()
    };
    let held = [ip0, v4_b];
    let free_v4 = (1..=14_u8)
        .map(|h| std::net::IpAddr::from([10, 100, 0, h]))
        .find(|ip| !held.contains(ip) && !reserved(&format!("{SERVICE_IP_RESERVATIONS}{ip}")))
        .expect("a /28 with two Services holds a free usable IPv4");
    let key = format!("{SERVICE_IP_RESERVATIONS}{free_v4}");
    let mut bad = svc("bad-partial", "ClusterIP");
    bad["spec"]["ipFamilyPolicy"] = json!("RequireDualStack");
    bad["spec"]["ipFamilies"] = json!(["IPv4", "IPv6"]);
    bad["spec"]["clusterIP"] = json!(free_v4.to_string());
    bad["spec"]["clusterIPs"] = json!([free_v4.to_string(), "2001:db8::99"]);
    let (c, o) = req(&a, Method::Post, SVCS, bad);
    assert_eq!(c, 422, "{o}");
    assert!(
        !reserved(&key),
        "failed dual-stack create leaked the {free_v4} reservation"
    );

    // 5. Partial failure when IPv6 range is exhausted rolls back the IPv4 auto-alloc.
    let tiny = ApiPipeline::new(MvccCacher::new()).with_service_alloc(ServiceAllocConfig {
        primary_cidr: v4,
        secondary_cidr: Some("fd00:99::/127".parse().unwrap()), // 1 usable IP: fd00:99::1
        node_port_range: NodePortRange::default(),
    });
    let mut first = svc("fill-v6", "ClusterIP");
    first["spec"]["ipFamilyPolicy"] = json!("RequireDualStack");
    let (c, first_out) = req(&tiny, Method::Post, SVCS, first);
    assert_eq!(c, 201, "{first_out}");
    assert_eq!(first_out["spec"]["clusterIPs"][1], "fd00:99::1");
    let mut second = svc("exhaust-v6", "ClusterIP");
    second["spec"]["ipFamilyPolicy"] = json!("RequireDualStack");
    let (c, o) = req(&tiny, Method::Post, SVCS, second);
    assert_eq!(c, 500, "{o}");
    let page = block_on(
        tiny.store()
            .list_page(SERVICE_IP_RESERVATIONS.as_bytes(), None, 0, None),
    )
    .unwrap();
    assert_eq!(
        page.entries.len(),
        2,
        "failed dual-stack create must not leak an IPv4 reservation"
    );

    // 6. Upgrade SingleStack -> RequireDualStack allocates the secondary IPv6,
    //    and downgrade back to SingleStack releases it.
    let (c, s1) = req(&a, Method::Post, SVCS, svc("up-down", "ClusterIP"));
    assert_eq!(c, 201, "{s1}");
    assert_eq!(s1["spec"]["clusterIPs"].as_array().unwrap().len(), 1);
    let mut up = s1.clone();
    up["spec"]["ipFamilyPolicy"] = json!("RequireDualStack");
    let (c, s2) = req(&a, Method::Put, &format!("{SVCS}/up-down"), up);
    assert_eq!(c, 200, "{s2}");
    let up_ips = s2["spec"]["clusterIPs"].as_array().unwrap();
    assert_eq!(up_ips.len(), 2, "{s2}");
    assert_eq!(up_ips[0], s1["spec"]["clusterIP"]);
    let upgraded_v6 = up_ips[1].as_str().unwrap().to_owned();
    assert!(v6.contains_usable(upgraded_v6.parse().unwrap()));
    let mut down = s2.clone();
    down["spec"]["ipFamilyPolicy"] = json!("SingleStack");
    let (c, s3) = req(&a, Method::Put, &format!("{SVCS}/up-down"), down);
    assert_eq!(c, 200, "{s3}");
    assert_eq!(s3["spec"]["clusterIPs"], json!([s1["spec"]["clusterIP"]]));
    let v6_key = format!("{SERVICE_IP_RESERVATIONS}{upgraded_v6}");
    assert!(
        block_on(a.store().get(v6_key.as_bytes(), None))
            .unwrap()
            .0
            .is_none()
    );
}

#[test]
fn p1_5_external_name_transition_does_not_reserve_unused_node_port() {
    use rk_apiserver::alloc::NODE_PORT_RESERVATIONS;
    use rk_store_api::{KvStore as _, TxnRequest};

    let a = api();
    let mut np = svc("ext-np", "NodePort");
    np["spec"]["ports"][0]["nodePort"] = json!(31000);
    let (c, created) = req(&a, Method::Post, SVCS, np);
    assert_eq!(c, 201, "{created}");
    assert_eq!(created["spec"]["ports"][0]["nodePort"], 31000);

    // PUT as ExternalName while changing nodePort to 31001: field-drop keeps
    // 31001 because it differs from 31000, but ExternalName must release 31000
    // and reserve NOTHING (not 31001).
    let mut ext = created;
    ext["spec"]["type"] = json!("ExternalName");
    ext["spec"]["externalName"] = json!("example.com");
    ext["spec"]["ports"][0]["nodePort"] = json!(31001);
    let (c, updated) = req(&a, Method::Put, &format!("{SVCS}/ext-np"), ext);
    assert_eq!(c, 200, "{updated}");

    let k31000 = format!("{NODE_PORT_RESERVATIONS}31000");
    let k31001 = format!("{NODE_PORT_RESERVATIONS}31001");
    assert!(
        block_on(a.store().get(k31000.as_bytes(), None))
            .unwrap()
            .0
            .is_none()
    );
    assert!(
        block_on(a.store().get(k31001.as_bytes(), None))
            .unwrap()
            .0
            .is_none()
    );

    // Startup repair must also not treat ExternalName's 31001 as held.
    block_on(a.store().txn(TxnRequest::put(
        k31001.as_bytes().to_vec(),
        b"ns/stale-owner".to_vec(),
    )))
    .unwrap();
    let reclaimed = block_on(a.reclaim_legacy_orphan_service_reservations()).unwrap();
    assert_eq!(reclaimed, 1, "orphan 31001 must be reclaimed");

    // Later NodePort Services can claim both 31001 and 31000.
    let mut claim_31001 = svc("claim-31001", "NodePort");
    claim_31001["spec"]["ports"][0]["nodePort"] = json!(31001);
    let (c, o) = req(&a, Method::Post, SVCS, claim_31001);
    assert_eq!(c, 201, "{o}");

    let mut claim_31000 = svc("claim-31000", "NodePort");
    claim_31000["spec"]["ports"][0]["nodePort"] = json!(31000);
    let (c, o) = req(&a, Method::Post, SVCS, claim_31000);
    assert_eq!(c, 201, "{o}");
}

#[test]
fn p2_a_dry_run_matches_upstream_ip_and_port_allocator_semantics() {
    use rk_apiserver::alloc::{IpCidr, NodePortRange, ServiceAllocConfig};

    let a = api();
    let mut held = svc("dns", "ClusterIP");
    held["spec"]["clusterIP"] = json!("10.96.0.10");
    let (c, o) = req(&a, Method::Post, SVCS, held);
    assert_eq!(c, 201, "{o}");

    // Dry-run requesting an already-allocated in-range IP succeeds (upstream
    // `ipallocator/ipallocator.go:198-209` skips occupancy checks on dryRun).
    let mut dry_same = svc("dry-same", "ClusterIP");
    dry_same["spec"]["clusterIP"] = json!("10.96.0.10");
    let (c, o) = req(&a, Method::Post, &format!("{SVCS}?dryRun=All"), dry_same);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "10.96.0.10");
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/dry-same"), Value::Null).0,
        404
    );

    // Dry-run requesting an out-of-range IP still fails 422.
    let mut dry_oob = svc("dry-oob", "ClusterIP");
    dry_oob["spec"]["clusterIP"] = json!("192.0.2.10");
    let (c, o) = req(&a, Method::Post, &format!("{SVCS}?dryRun=All"), dry_oob);
    assert_eq!(c, 422, "{o}");

    // Dry-run auto-allocation succeeds even when the NodePort pool is full
    // (upstream `portallocator/operation.go:132-158`).
    let tiny = ApiPipeline::new(MvccCacher::new()).with_service_alloc(ServiceAllocConfig {
        primary_cidr: IpCidr::default_v4(),
        secondary_cidr: None,
        node_port_range: NodePortRange::new(31000, 31000).unwrap(),
    });
    let (c, o) = req(&tiny, Method::Post, SVCS, svc("only-np", "NodePort"));
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 31000);
    let (c, o) = req(
        &tiny,
        Method::Post,
        &format!("{SVCS}?dryRun=All"),
        svc("dry-full-np", "NodePort"),
    );
    assert_eq!(c, 201, "{o}");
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
    let mut invalid = pc("high", 1000, false);
    invalid["preemptionPolicy"] = json!("");
    let (c, o) = req(&a, Method::Post, PCS, invalid);
    assert_eq!(c, 422, "{o}");
    assert_eq!(o["details"]["causes"][0]["field"], "preemptionPolicy");
    assert_eq!(o["details"]["causes"][0]["reason"], "FieldValueRequired");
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
    // On a decodable (healthy) object, upstream authorizes
    // `unsafe-delete-ignore-read-errors` up front (403 for ordinary deleter)
    // and returns 409 Conflict even for a fully authorized caller
    // (`endpoints/handlers/delete.go:157`, `storage/etcd3/store.go:1234`).
    let (c, body) = req_as(&a, &admin, Method::Post, CMS, &cm("ok"), JSON);
    assert_eq!(c, 201, "{body}");
    let (c, body) = req_as(
        &a,
        &bob,
        Method::Delete,
        &format!("{CMS}/ok"),
        &unsafe_opts,
        JSON,
    );
    assert_eq!(c, 403, "{body}");
    assert!(
        msg(&body).contains("unsafe-delete-ignore-read-errors"),
        "{body}"
    );
    let (c, body) = req_as(
        &a,
        &admin,
        Method::Delete,
        &format!("{CMS}/ok"),
        &unsafe_opts,
        JSON,
    );
    assert_eq!(c, 409, "{body}");
    assert_eq!(body["reason"], "Conflict", "{body}");
    assert_eq!(body["details"]["kind"], "configmaps", "{body}");
    assert!(
        msg(&body).contains(
            "unsafe deletion is not allowed because the object is decodable from storage"
        ),
        "{body}"
    );
    let (c, _) = req_as(
        &a,
        &admin,
        Method::Get,
        &format!("{CMS}/ok"),
        &Value::Null,
        JSON,
    );
    assert_eq!(c, 200, "healthy object must survive unsafe-delete refusal");
}

/// Upstream `ValidateIgnoreStoreReadError`
/// (`apimachinery/pkg/apis/meta/v1/validation/validation.go:417-419`):
/// combining `ignoreStoreReadErrorWithClusterBreakingPotential: true` with
/// `preconditions` over HTTP is `422 Invalid` (preserving the corrupt entry),
/// while omitting `preconditions` removes the corrupt entry (`200 OK`).
/// (`pipeline::tests::unsafe_delete_corrupt_enforces_authz_and_pinned_rv_defense_in_depth`
/// exercises the internal defense-in-depth RV check directly.)
#[test]
fn unsafe_delete_of_corrupt_object_honors_pinned_resource_version() {
    use rk_store_api::{KvStore as _, TxnRequest};

    let a = api().with_authorizer(Rules(vec![("admin", "*", "*", "*")]));
    let key = b"/registry/configmaps/ns/bad-pinned";
    block_on(a.store().txn(TxnRequest::put(
        key.as_slice(),
        b"\xff\xff\xff\xff\x00corrupt".as_slice(),
    )))
    .unwrap();
    let entry = block_on(a.store().get(key.as_slice(), None))
        .unwrap()
        .0
        .expect("corrupt entry stored");
    let rv = rk_apiserver::pipeline::rv_string(entry.mod_rev);
    let stale = rk_apiserver::pipeline::rv_string(entry.mod_rev.next().expect("next revision"));
    assert_ne!(rv, stale);
    let path = format!("{CMS}/bad-pinned");
    let admin = Identity::new("admin");
    let pinned = |rv: &str| {
        json!({"apiVersion": "v1", "kind": "DeleteOptions",
            "ignoreStoreReadErrorWithClusterBreakingPotential": true,
            "preconditions": {"resourceVersion": rv}})
    };

    for candidate in [stale.as_str(), rv.as_str()] {
        let (c, body) = req_as(&a, &admin, Method::Delete, &path, &pinned(candidate), JSON);
        assert_eq!(c, 422, "{body}");
        assert_eq!(body["reason"], "Invalid", "{body}");
        assert!(
            msg(&body).contains("cannot be set together with .preconditions"),
            "{body}"
        );
        assert!(
            block_on(a.store().get(key.as_slice(), None))
                .unwrap()
                .0
                .is_some(),
            "rejected unsafe-delete with preconditions must preserve the corrupt entry"
        );
    }
    let unpinned = json!({"apiVersion": "v1", "kind": "DeleteOptions",
        "ignoreStoreReadErrorWithClusterBreakingPotential": true});
    let (c, body) = req_as(&a, &admin, Method::Delete, &path, &unpinned, JSON);
    assert_eq!(c, 200, "{body}");
    assert!(
        block_on(a.store().get(key.as_slice(), None))
            .unwrap()
            .0
            .is_none()
    );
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

    // 4. SSA PATCH /scale on a CR: any apply that mutates the Scale object
    //    (including setting `resourceVersion: "0"`/`"00"` or changing replicas)
    //    fails 500 before storage like upstream (`structuredmerge.go:166-174` +
    //    `conversion/converter.go:195`), while a no-op apply (`newObjTyped ==
    //    nil` at `structuredmerge.go:162`) returns 200.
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
        assert_eq!(c, 500, "CR SSA /scale RV={zero} must fail 500: {err}");
        assert!(
            msg(&err).contains("request to convert CR to an invalid group/version: autoscaling/v1"),
            "{err}"
        );
    }
    let ssa_noop = "apiVersion: autoscaling/v1\nkind: Scale\nmetadata:\n  name: w-scale\n  namespace: ns\nspec:\n  replicas: 3\n";
    let (c, out) = patch(
        &a,
        &format!("{scale_path}?fieldManager=scale-ssa&force=true"),
        "application/apply-patch+yaml",
        ssa_noop,
    );
    assert_eq!(
        c, 200,
        "no-op CR SSA /scale with omitted RV must succeed: {out}"
    );
    assert_eq!(out["spec"]["replicas"], 3);
    let ssa_mutate = "apiVersion: autoscaling/v1\nkind: Scale\nmetadata:\n  name: w-scale\n  namespace: ns\nspec:\n  replicas: 4\n";
    let (c, err) = patch(
        &a,
        &format!("{scale_path}?fieldManager=scale-ssa&force=true"),
        "application/apply-patch+yaml",
        ssa_mutate,
    );
    assert_eq!(c, 500, "mutating CR SSA /scale must fail 500: {err}");
    let (_, after) = req(&a, Method::Get, &scale_path, Value::Null);
    assert_eq!(after["spec"]["replicas"], 3, "{after}");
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
        // Upstream `Store.Update` (`store.go:730`) propagates raw
        // `strconv.ParseUint` to `responsewriters/status.go:60` (500, empty reason).
        assert_eq!(c, 500, "Update CM with RV={bad_rv} must fail 500: {err}");
        assert_eq!(err.get("reason").and_then(Value::as_str).unwrap_or(""), "");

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

// ---------------------------------------------------------------------------
// Audit-2 Batch A2-B7: built-in kind defaulting, validation & generation
// (SN1, SN10, SN7/DL4, WV2/DL7, LS4)
// ---------------------------------------------------------------------------

const INGS: &str = "/apis/networking.k8s.io/v1/namespaces/ns/ingresses";
const ICS: &str = "/apis/networking.k8s.io/v1/ingressclasses";
const NPS: &str = "/apis/networking.k8s.io/v1/namespaces/ns/networkpolicies";
const IPADDRS: &str = "/apis/networking.k8s.io/v1/ipaddresses";
const CIDRS: &str = "/apis/networking.k8s.io/v1/servicecidrs";
const PTMPLS: &str = "/api/v1/namespaces/ns/podtemplates";
const PVS: &str = "/api/v1/persistentvolumes";

#[test]
fn networking_kinds_validate_create_update_and_status() {
    let a = api();
    let backend = json!({"service": {"name": "s", "port": {"number": 80}}});

    // SN1: Ingress missing pathType -> 422; valid create -> 201; bad /status IP -> 422.
    let (c, o) = req(
        &a,
        Method::Post,
        INGS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
               "metadata": {"name": "bad-pt"},
               "spec": {"rules": [{"http": {"paths": [{"path": "/", "backend": backend}]}}]}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("pathType"), "{o}");

    let (c, o) = req(
        &a,
        Method::Post,
        INGS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
               "metadata": {"name": "ann-mismatch",
                            "annotations": {"kubernetes.io/ingress.class": "b"}},
               "spec": {"ingressClassName": "a", "defaultBackend": backend}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("must match `ingressClassName`"), "{o}");

    let (c, ing) = req(
        &a,
        Method::Post,
        INGS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
               "metadata": {"name": "ok"},
               "spec": {"defaultBackend": backend}}),
    );
    assert_eq!(c, 201, "{ing}");

    let (c, o) = patch(
        &a,
        &format!("{INGS}/ok/status"),
        "application/merge-patch+json",
        r#"{"status":{"loadBalancer":{"ingress":[{"ip":"abc"}]}}}"#,
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("status.loadBalancer.ingress[0].ip"), "{o}");

    let (c, o) = patch(
        &a,
        &format!("{INGS}/ok/status"),
        "application/merge-patch+json",
        r#"{"status":{"loadBalancer":{"ingress":[{"ip":"1.2.3.4"}]}}}"#,
    );
    assert_eq!(c, 200, "{o}");

    // SN1: IngressClass missing controller -> 422; controller immutable on update -> 422.
    let (c, o) = req(
        &a,
        Method::Post,
        ICS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass",
               "metadata": {"name": "no-ctrl"}, "spec": {}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("spec.controller"), "{o}");

    let (c, ic) = req(
        &a,
        Method::Post,
        ICS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass",
               "metadata": {"name": "ic1"},
               "spec": {"controller": "example.com/c"}}),
    );
    assert_eq!(c, 201, "{ic}");
    let mut ic_mut = ic;
    ic_mut["spec"]["controller"] = json!("example.com/d");
    let (c, o) = req(&a, Method::Put, &format!("{ICS}/ic1"), ic_mut);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("field is immutable"), "{o}");

    // SN1: NetworkPolicy bad CIDR / except / endPort / empty peer -> 422; valid defaults work.
    let (c, o) = req(
        &a,
        Method::Post,
        NPS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
               "metadata": {"name": "bad-np"},
               "spec": {"podSelector": {},
                        "ingress": [{"from": [{"ipBlock": {"cidr": "10.0.0.0/33"}}]}]}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("must be a valid CIDR value"), "{o}");

    let (c, np) = req(
        &a,
        Method::Post,
        NPS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
               "metadata": {"name": "ok-np"},
               "spec": {"podSelector": {}, "ingress": [{"ports": [{"port": 80}]}]}}),
    );
    assert_eq!(c, 201, "{np}");
    assert_eq!(np["spec"]["policyTypes"], json!(["Ingress"]));
    assert_eq!(np["spec"]["ingress"][0]["ports"][0]["protocol"], "TCP");

    // SN1: IPAddress bad name & missing parentRef -> 422; parentRef immutable -> 422.
    let (c, o) = req(
        &a,
        Method::Post,
        IPADDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "IPAddress",
               "metadata": {"name": "not-an-ip"},
               "spec": {"parentRef": {"resource": "services", "name": "x", "namespace": "ns"}}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("metadata.name"), "{o}");

    let (c, o) = req(
        &a,
        Method::Post,
        IPADDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "IPAddress",
               "metadata": {"name": "192.168.7.7"}, "spec": {}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("spec.parentRef"), "{o}");

    let (c, ipa) = req(
        &a,
        Method::Post,
        IPADDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "IPAddress",
               "metadata": {"name": "192.168.7.7"},
               "spec": {"parentRef": {"resource": "services", "name": "x", "namespace": "ns"}}}),
    );
    assert_eq!(c, 201, "{ipa}");
    let mut ipa_mut = ipa;
    ipa_mut["spec"]["parentRef"]["name"] = json!("y");
    let (c, o) = req(&a, Method::Put, &format!("{IPADDRS}/192.168.7.7"), ipa_mut);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("spec.parentRef"), "{o}");

    // SN1: ServiceCIDR invalid CIDR -> 422; valid create + dual-stack add -> 200; mutate -> 422.
    let (c, o) = req(
        &a,
        Method::Post,
        CIDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "ServiceCIDR",
               "metadata": {"name": "bad-cidr"},
               "spec": {"cidrs": ["10.0.0.0/33"]}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("spec.cidrs[0]"), "{o}");

    let (c, sc) = req(
        &a,
        Method::Post,
        CIDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "ServiceCIDR",
               "metadata": {"name": "sc1"},
               "spec": {"cidrs": ["10.96.0.0/16"]}}),
    );
    assert_eq!(c, 201, "{sc}");
    let mut sc_bad_upd = sc.clone();
    sc_bad_upd["spec"]["cidrs"] = json!(["10.97.0.0/16"]);
    assert_eq!(
        req(&a, Method::Put, &format!("{CIDRS}/sc1"), sc_bad_upd).0,
        422
    );
    let mut sc_dual = sc;
    sc_dual["spec"]["cidrs"] = json!(["10.96.0.0/16", "fd00:10:96::/112"]);
    assert_eq!(
        req(&a, Method::Put, &format!("{CIDRS}/sc1"), sc_dual).0,
        200
    );
}

/// `[sig-network] Service CIDRs should create Services and serve on different
/// Service CIDRs`: a newly created ServiceCIDR reports Ready=True and its
/// address range is accepted for explicitly requested ClusterIPs.
#[test]
fn r5_service_cidr_ready_and_explicit_cluster_ip_in_dynamic_cidr() {
    let a = api();
    const CIDRS: &str = "/apis/networking.k8s.io/v1/servicecidrs";
    let (c, sc) = req(
        &a,
        Method::Post,
        CIDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "ServiceCIDR",
               "metadata": {"name": "test-svc-cidr"},
               "spec": {"cidrs": ["203.0.113.0/24"]}}),
    );
    assert_eq!(c, 201, "{sc}");
    assert_eq!(sc["status"]["conditions"][0]["type"], "Ready", "{sc}");
    assert_eq!(sc["status"]["conditions"][0]["status"], "True", "{sc}");

    let (c, svc) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/default/services",
        json!({"apiVersion": "v1", "kind": "Service",
               "metadata": {"name": "cidr1-test"},
               "spec": {"clusterIP": "203.0.113.10", "type": "NodePort",
                        "ports": [{"port": 80, "name": "http"}]}}),
    );
    assert_eq!(c, 201, "{svc}");
    assert_eq!(svc["spec"]["clusterIP"], "203.0.113.10", "{svc}");
    assert_eq!(svc["spec"]["clusterIPs"][0], "203.0.113.10", "{svc}");

    // Out-of-range addresses are still rejected.
    let (c, err) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/default/services",
        json!({"apiVersion": "v1", "kind": "Service",
               "metadata": {"name": "outside-test"},
               "spec": {"clusterIP": "198.51.100.10", "types": "ClusterIP",
                        "ports": [{"port": 80}]}}),
    );
    assert_eq!(c, 422, "{err}");

    // A ServiceCIDR marked Ready=False no longer authorizes addresses in it.
    let mut not_ready = sc;
    not_ready["status"]["conditions"][0]["status"] = json!("False");
    let (c, updated) = req(
        &a,
        Method::Put,
        &format!("{CIDRS}/test-svc-cidr/status"),
        not_ready,
    );
    assert_eq!(c, 200, "{updated}");
    let (c, err) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/default/services",
        json!({"apiVersion": "v1", "kind": "Service",
               "metadata": {"name": "disabled-test"},
               "spec": {"clusterIP": "203.0.113.11",
                        "ports": [{"port": 80}]}}),
    );
    assert_eq!(c, 422, "{err}");
}

#[test]
fn ingress_class_tracks_metadata_generation() {
    let a = api();
    let (c, ic) = req(
        &a,
        Method::Post,
        ICS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass",
               "metadata": {"name": "gen-ic"},
               "spec": {"controller": "example.com/c"}}),
    );
    assert_eq!(c, 201, "{ic}");
    assert_eq!(ic["metadata"]["generation"], 1, "{ic}");

    // Label-only update keeps generation at 1.
    let (c, ic2) = patch(
        &a,
        &format!("{ICS}/gen-ic"),
        "application/merge-patch+json",
        r#"{"metadata":{"labels":{"a":"b"}}}"#,
    );
    assert_eq!(c, 200, "{ic2}");
    assert_eq!(ic2["metadata"]["generation"], 1, "{ic2}");

    // Spec update bumps generation to 2.
    let (c, ic3) = patch(
        &a,
        &format!("{ICS}/gen-ic"),
        "application/merge-patch+json",
        r#"{"spec":{"parameters":{"kind":"Config","name":"cfg","apiGroup":"example.com"}}}"#,
    );
    assert_eq!(c, 200, "{ic3}");
    assert_eq!(ic3["metadata"]["generation"], 2, "{ic3}");
    assert_eq!(ic3["spec"]["parameters"]["scope"], "Cluster", "{ic3}");
}

#[test]
fn service_source_ranges_are_validated_strictly() {
    const KEY: &str = "service.beta.kubernetes.io/load-balancer-source-ranges";
    let a = api();
    let mut bad = svc("lb-range", "LoadBalancer");
    bad["spec"]["loadBalancerSourceRanges"] = json!(["10.1.2.3/8"]);
    let (c, o) = req(&a, Method::Post, SVCS, bad.clone());
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("must not have bits set beyond the prefix length"),
        "{o}"
    );
    bad["spec"]["loadBalancerSourceRanges"] = json!(["10.0.0.0/8"]);
    let (c, o) = req(&a, Method::Post, SVCS, bad);
    assert_eq!(c, 201, "{o}");

    let mut annotated = svc("cip-range", "ClusterIP");
    annotated["metadata"]["annotations"] = json!({KEY: "10.0.0.0/8"});
    let (c, o) = req(&a, Method::Post, SVCS, annotated.clone());
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("may only be used when `type` is 'LoadBalancer'"),
        "{o}"
    );
    annotated["spec"]["type"] = json!("LoadBalancer");
    let (c, o) = req(&a, Method::Post, SVCS, annotated);
    assert_eq!(c, 201, "{o}");
}

#[test]
fn service_status_updates_are_validated() {
    let a = api();

    // ClusterIP Service must reject status.loadBalancer.ingress.
    let (c, _) = req(&a, Method::Post, SVCS, svc("cip", "ClusterIP"));
    assert_eq!(c, 201);
    let (c, o) = patch(
        &a,
        &format!("{SVCS}/cip/status"),
        "application/merge-patch+json",
        r#"{"status":{"loadBalancer":{"ingress":[{"ip":"1.2.3.4"}]}}}"#,
    );
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("may only be used when `spec.type` is 'LoadBalancer'"),
        "{o}"
    );

    // LoadBalancer Service rejects invalid ingress IP and ipMode-without-ip.
    let (c, lb) = req(&a, Method::Post, SVCS, svc("lb", "LoadBalancer"));
    assert_eq!(c, 201, "{lb}");
    let (c, o) = patch(
        &a,
        &format!("{SVCS}/lb/status"),
        "application/merge-patch+json",
        r#"{"status":{"loadBalancer":{"ingress":[{"ip":"not-an-ip"}]}}}"#,
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("status.loadBalancer.ingress[0].ip"), "{o}");

    let (c, o) = patch(
        &a,
        &format!("{SVCS}/lb/status"),
        "application/merge-patch+json",
        r#"{"status":{"loadBalancer":{"ingress":[{"hostname":"a.example.com","ipMode":"VIP"}]}}}"#,
    );
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("may not be specified when `ip` is not set"),
        "{o}"
    );

    // Valid LoadBalancer ingress succeeds and defaults ipMode to VIP.
    let (c, o) = patch(
        &a,
        &format!("{SVCS}/lb/status"),
        "application/merge-patch+json",
        r#"{"status":{"loadBalancer":{"ingress":[{"ip":"1.2.3.4"}]}}}"#,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["loadBalancer"]["ingress"][0]["ipMode"], "VIP");
}

#[test]
fn pod_template_defaults_validates_and_tracks_generation() {
    let a = api();

    // Invalid templates are rejected on create.
    for body in [
        json!({"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "pt-bad"},
               "template": {"spec": {"containers": [{"name": "Bad", "image": "nginx"}]}}}),
        json!({"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "pt-empty"},
               "template": {"spec": {"containers": []}}}),
        json!({"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "pt-pull"},
               "template": {"spec": {"containers": [{"name": "c", "image": "nginx",
                                                     "imagePullPolicy": "Sometimes"}]}}}),
    ] {
        let (c, o) = req(&a, Method::Post, PTMPLS, body);
        assert_eq!(c, 422, "{o}");
    }

    // Valid minimal PodTemplate receives PodSpec defaults and generation = 1.
    let (c, pt) = req(
        &a,
        Method::Post,
        PTMPLS,
        json!({"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "pt-ok"},
               "template": {"spec": {"containers": [{"name": "c", "image": "nginx"}]}}}),
    );
    assert_eq!(c, 201, "{pt}");
    assert_eq!(pt["metadata"]["generation"], 1, "{pt}");
    assert_eq!(pt["template"]["spec"]["dnsPolicy"], "ClusterFirst", "{pt}");
    assert_eq!(pt["template"]["spec"]["restartPolicy"], "Always", "{pt}");
    assert_eq!(
        pt["template"]["spec"]["terminationGracePeriodSeconds"], 30,
        "{pt}"
    );
    assert_eq!(
        pt["template"]["spec"]["containers"][0]["imagePullPolicy"], "Always",
        "{pt}"
    );

    // Label update keeps generation at 1.
    let (c, pt2) = patch(
        &a,
        &format!("{PTMPLS}/pt-ok"),
        "application/merge-patch+json",
        r#"{"metadata":{"labels":{"touched":"1"}}}"#,
    );
    assert_eq!(c, 200, "{pt2}");
    assert_eq!(pt2["metadata"]["generation"], 1, "{pt2}");

    // Template update bumps generation to 2.
    let (c, pt3) = patch(
        &a,
        &format!("{PTMPLS}/pt-ok"),
        "application/merge-patch+json",
        r#"{"template":{"spec":{"containers":[{"name":"c","image":"nginx:1.27"}]}}}"#,
    );
    assert_eq!(c, 200, "{pt3}");
    assert_eq!(pt3["metadata"]["generation"], 2, "{pt3}");

    // Invalid template update is rejected with 422.
    let mut bad_put = pt3;
    bad_put["template"]["spec"]["containers"][0]["name"] = json!("Bad");
    let (c, o) = req(&a, Method::Put, &format!("{PTMPLS}/pt-ok"), bad_put);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("template.spec.containers[0].name"), "{o}");
}

#[test]
fn persistent_volume_defaults_and_tracks_last_phase_transition_time() {
    let t0 = 1_800_000_000;
    let tick = Arc::new(AtomicI64::new(t0));
    let a = api().with_clock(TestClock(tick.clone()));

    let (c, pv) = req(
        &a,
        Method::Post,
        PVS,
        json!({"apiVersion": "v1", "kind": "PersistentVolume",
               "metadata": {"name": "pv-min"},
               "spec": {"capacity": {"storage": "1Gi"},
                        "accessModes": ["ReadWriteOnce"],
                        "hostPath": {"path": "/tmp/y"}}}),
    );
    assert_eq!(c, 201, "{pv}");
    assert_eq!(pv["spec"]["volumeMode"], "Filesystem", "{pv}");
    assert_eq!(
        pv["spec"]["persistentVolumeReclaimPolicy"], "Retain",
        "{pv}"
    );
    assert_eq!(pv["spec"]["hostPath"]["type"], "", "{pv}");
    assert_eq!(pv["status"]["phase"], "Pending", "{pv}");
    let created_ts = pv["status"]["lastPhaseTransitionTime"]
        .as_str()
        .expect("lastPhaseTransitionTime must be set on create")
        .to_owned();

    // Advance clock; same-phase status update omitting lastPhaseTransitionTime preserves it.
    tick.store(t0 + 60, Ordering::SeqCst);
    let mut same_phase = pv;
    same_phase["status"] = json!({"phase": "Pending", "message": "still pending"});
    let (c, pv2) = req(&a, Method::Put, &format!("{PVS}/pv-min/status"), same_phase);
    assert_eq!(c, 200, "{pv2}");
    assert_eq!(
        pv2["status"]["lastPhaseTransitionTime"].as_str(),
        Some(created_ts.as_str()),
        "{pv2}"
    );

    // Advance clock; phase change stamps a new lastPhaseTransitionTime.
    tick.store(t0 + 120, Ordering::SeqCst);
    let (c, pv3) = patch(
        &a,
        &format!("{PVS}/pv-min/status"),
        "application/merge-patch+json",
        r#"{"status":{"phase":"Available"}}"#,
    );
    assert_eq!(c, 200, "{pv3}");
    assert_eq!(pv3["status"]["phase"], "Available", "{pv3}");
    let transitioned_ts = pv3["status"]["lastPhaseTransitionTime"]
        .as_str()
        .expect("lastPhaseTransitionTime must be set on transition");
    assert_ne!(transitioned_ts, created_ts, "{pv3}");

    // P2-h: distinct client-supplied lastPhaseTransitionTime on phase transition is preserved.
    tick.store(t0 + 240, Ordering::SeqCst);
    let custom_ts = "2025-01-02T03:04:05Z";
    let mut custom_phase = pv3.clone();
    custom_phase["status"] = json!({
        "phase": "Bound",
        "lastPhaseTransitionTime": custom_ts,
    });
    let (c, pv4) = req(
        &a,
        Method::Put,
        &format!("{PVS}/pv-min/status"),
        custom_phase,
    );
    assert_eq!(c, 200, "{pv4}");
    assert_eq!(pv4["status"]["phase"], "Bound", "{pv4}");
    assert_eq!(
        pv4["status"]["lastPhaseTransitionTime"].as_str(),
        Some(custom_ts),
        "{pv4}"
    );
}

#[test]
fn r2_p1a_pod_template_and_ingress_class_noop_put_generation() {
    let a = api();
    let (c, pt) = req(
        &a,
        Method::Post,
        PTMPLS,
        json!({"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "pt-p1a"},
               "template": {"spec": {"containers": [{"name": "c", "image": "nginx"}]}}}),
    );
    assert_eq!(c, 201, "{pt}");
    assert_eq!(pt["metadata"]["generation"], 1, "{pt}");

    // PUT with `nodeSelector: {}` is semantically equal to omitted `nodeSelector` -> generation stays 1.
    let mut noop_put = pt;
    noop_put["template"]["spec"]["nodeSelector"] = json!({});
    let (c, pt2) = req(&a, Method::Put, &format!("{PTMPLS}/pt-p1a"), noop_put);
    assert_eq!(c, 200, "{pt2}");
    assert_eq!(
        pt2["metadata"]["generation"], 1,
        "no-op nodeSelector:{{}} PUT must not bump generation: {pt2}"
    );

    // IngressClass no-op PUT keeps generation at 1.
    let (c, ic) = req(
        &a,
        Method::Post,
        ICS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass",
               "metadata": {"name": "ic-p1a"},
               "spec": {"controller": "example.com/ctrl"}}),
    );
    assert_eq!(c, 201, "{ic}");
    assert_eq!(ic["metadata"]["generation"], 1, "{ic}");
    let (c, ic2) = req(&a, Method::Put, &format!("{ICS}/ic-p1a"), ic);
    assert_eq!(c, 200, "{ic2}");
    assert_eq!(ic2["metadata"]["generation"], 1, "{ic2}");
}

#[test]
fn r2_p1b_persistent_volume_create_and_update_spec_validation() {
    let a = api();
    let (c, pv_bad) = req(
        &a,
        Method::Post,
        PVS,
        json!({"apiVersion": "v1", "kind": "PersistentVolume",
               "metadata": {"name": "pv-p1b-bad"},
               "spec": {"capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"]}}),
    );
    assert_eq!(c, 422, "{pv_bad}");

    let (c, pv) = req(
        &a,
        Method::Post,
        PVS,
        json!({"apiVersion": "v1", "kind": "PersistentVolume",
               "metadata": {"name": "pv-p1b"},
               "spec": {"capacity": {"storage": "1Gi"},
                        "accessModes": ["ReadWriteOnce"],
                        "hostPath": {"path": "/tmp/pv-p1b"}}}),
    );
    assert_eq!(c, 201, "{pv}");
    assert_eq!(pv["spec"]["volumeMode"], "Filesystem", "{pv}");

    let (c, o) = patch(
        &a,
        &format!("{PVS}/pv-p1b"),
        "application/merge-patch+json",
        r#"{"spec":{"volumeMode":"Block"}}"#,
    );
    assert_eq!(c, 422, "changing PV volumeMode must fail 422: {o}");
    assert!(msg(&o).contains("volumeMode"), "{o}");
    assert!(msg(&o).contains("field is immutable"), "{o}");

    let (c, o) = patch(
        &a,
        &format!("{PVS}/pv-p1b"),
        "application/merge-patch+json",
        r#"{"spec":{"hostPath":{"path":"/tmp/pv-p1b-changed"}}}"#,
    );
    assert_eq!(c, 422, "changing PV source must fail 422: {o}");
    assert!(msg(&o).contains("spec.persistentvolumesource"), "{o}");
}

#[test]
fn r2_p2b_pod_template_drops_disabled_fields() {
    let a = api();
    let (c, pt) = req(
        &a,
        Method::Post,
        PTMPLS,
        json!({"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "pt-p2b"},
        "template": {"spec": {
            "containers": [{"name": "c", "image": "nginx"}],
            "schedulingGroup": {"podGroupName": "g"},
            "volumes": [{"name": "v", "emptyDir": {"mode": 420}}]
        }}}),
    );
    assert_eq!(c, 201, "{pt}");
    assert_eq!(pt["metadata"]["generation"], 1, "{pt}");
    assert!(
        pt["template"]["spec"]["schedulingGroup"].is_null(),
        "schedulingGroup must be dropped on create: {pt}"
    );
    // `EmptyDirVolumeMode` is on by default since v1.38.
    assert_eq!(
        pt["template"]["spec"]["volumes"][0]["emptyDir"]["mode"], 420,
        "{pt}"
    );

    // PUT adding the gated-off `schedulingGroup` drops it before generation comparison -> generation stays 1.
    let mut put = pt;
    put["template"]["spec"]["schedulingGroup"] = json!({"podGroupName": "g"});
    let (c, pt2) = req(&a, Method::Put, &format!("{PTMPLS}/pt-p2b"), put);
    assert_eq!(c, 200, "{pt2}");
    assert_eq!(
        pt2["metadata"]["generation"], 1,
        "dropped schedulingGroup must not bump generation: {pt2}"
    );
    assert!(
        pt2["template"]["spec"]["schedulingGroup"].is_null(),
        "schedulingGroup must be dropped on update: {pt2}"
    );
}

#[test]
fn r2_p2c_pod_template_ephemeral_pvc_quantity_normalisation() {
    let a = api();
    let (c, pt_eph) = req(
        &a,
        Method::Post,
        PTMPLS,
        json!({"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "pt-p2c"},
        "template": {"spec": {
            "containers": [{"name": "c", "image": "nginx"}],
            "volumes": [{
                "name": "scratch",
                "ephemeral": {
                    "volumeClaimTemplate": {
                        "spec": {
                            "accessModes": ["ReadWriteOnce"],
                            "resources": {"requests": {"storage": "1.0001"}}
                        }
                    }
                }
            }]
        }}}),
    );
    assert_eq!(c, 201, "{pt_eph}");
    assert_eq!(
        pt_eph["template"]["spec"]["volumes"][0]["ephemeral"]["volumeClaimTemplate"]["spec"]["resources"]
            ["requests"]["storage"],
        "1001m",
        "{pt_eph}"
    );
}

#[test]
fn r2_p2d_service_cidr_status_reset_object_meta_preserves_generate_name() {
    let a = api();
    let (c, sc) = req(
        &a,
        Method::Post,
        CIDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "ServiceCIDR",
               "metadata": {"name": "sc-p2d", "labels": {"orig": "1"}},
               "spec": {"cidrs": ["10.99.0.0/16"]}}),
    );
    assert_eq!(c, 201, "{sc}");
    let mut sc_st = sc;
    sc_st["metadata"]["generateName"] = json!("sc-gen-");
    sc_st["metadata"]["labels"] = json!({"injected": "yes"});
    sc_st["status"] = json!({"conditions": []});
    let (c, sc_after) = req(&a, Method::Put, &format!("{CIDRS}/sc-p2d/status"), sc_st);
    assert_eq!(c, 200, "{sc_after}");
    assert_eq!(
        sc_after["metadata"]["generateName"], "sc-gen-",
        "{sc_after}"
    );
    assert_eq!(
        sc_after["metadata"]["labels"],
        json!({"orig": "1"}),
        "{sc_after}"
    );
}

#[test]
fn r2_p2e_networking_422_rejected_values_match_upstream() {
    let a = api();
    let (c, o) = req(
        &a,
        Method::Post,
        INGS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
               "metadata": {"name": "ing-empty-p2e"},
               "spec": {"rules": []}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("Invalid value: []:"), "{o}");

    let (c, o) = req(
        &a,
        Method::Post,
        CIDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "ServiceCIDR",
               "metadata": {"name": "sc-three-p2e"},
               "spec": {"cidrs": ["10.96.0.0/16", "10.97.0.0/16", "10.98.0.0/16"]}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o)
            .contains(r#"Invalid value: {"CIDRs":["10.96.0.0/16","10.97.0.0/16","10.98.0.0/16"]}"#),
        "{o}"
    );

    let (c, ip) = req(
        &a,
        Method::Post,
        IPADDRS,
        json!({"apiVersion": "networking.k8s.io/v1", "kind": "IPAddress",
               "metadata": {"name": "10.99.0.10"},
               "spec": {"parentRef": {"resource": "services", "namespace": "ns", "name": "s1"}}}),
    );
    assert_eq!(c, 201, "{ip}");
    let (c, o) = patch(
        &a,
        &format!("{IPADDRS}/10.99.0.10"),
        "application/merge-patch+json",
        r#"{"spec":{"parentRef":{"resource":"services","namespace":"ns","name":"s2"}}}"#,
    );
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("Invalid value: null: field is immutable"),
        "{o}"
    );
}

fn write_with_warnings(
    a: &Api,
    method: Method,
    path: &str,
    obj: &Value,
    expected: &[&str],
) -> Value {
    let reply = call(a, method, path, obj);
    let RestReply::Response(response) = &reply else {
        panic!("expected a response")
    };
    assert_eq!(response.warnings, expected, "{path}");
    let (code, body) = json_of(reply);
    assert_eq!(
        code,
        if method == Method::Post { 201 } else { 200 },
        "{body}"
    );
    body
}

#[test]
fn networking_warnings_for_service_spec_and_status_are_independent() {
    let a = api();
    let mut lb = svc("warn", "LoadBalancer");
    lb["spec"]["externalIPs"] = json!(["192.0.2.5"]);
    lb["spec"]["loadBalancerSourceRanges"] = json!(["2001:DB8::/32"]);
    lb["spec"]["trafficDistribution"] = json!("PreferClose");
    let expected = [
        "spec.externalIPs is deprecated and may no longer be implemented in some clusters",
        r#"spec.loadBalancerSourceRanges[0]: IPv6 CIDR value "2001:DB8::/32" should be in RFC 5952 canonical format ("2001:db8::/32")"#,
        r#"spec.trafficDistribution: "PreferClose" is deprecated; use "PreferSameZone""#,
    ];
    let mut obj = write_with_warnings(&a, Method::Post, SVCS, &lb, &expected);
    obj["status"] = json!({"loadBalancer":{"ingress":[{"ip":"2001:DB8::5"}]}});
    let mut obj = write_with_warnings(
        &a,
        Method::Put,
        &format!("{SVCS}/warn/status"),
        &obj,
        &[
            r#"status.loadBalancer.ingress[0]: IPv6 address "2001:DB8::5" should be in RFC 5952 canonical format ("2001:db8::5")"#,
        ],
    );
    obj["metadata"]["labels"] = json!({"updated":"yes"});
    write_with_warnings(&a, Method::Put, &format!("{SVCS}/warn"), &obj, &expected);

    let mut headless = svc("headless", "ClusterIP");
    headless["spec"]["clusterIP"] = json!("None");
    headless["spec"]["sessionAffinity"] = json!("ClientIP");
    headless["metadata"]["annotations"] =
        json!({"service.kubernetes.io/topology-aware-hints":"Auto"});
    write_with_warnings(
        &a,
        Method::Post,
        SVCS,
        &headless,
        &[
            "annotation service.kubernetes.io/topology-aware-hints is deprecated, please use service.kubernetes.io/topology-mode instead",
            "spec.SessionAffinity is ignored for headless services",
        ],
    );
}

#[test]
fn networking_warnings_on_policy_writes_and_ingress_status_only() {
    let a = api();
    let policy = json!({
        "apiVersion":"networking.k8s.io/v1", "kind":"NetworkPolicy",
        "metadata":{"name":"warnings"},
        "spec":{
            "podSelector":{},
            "ingress":[{"from":[{"podSelector":{}},{"ipBlock":{
                "cidr":"2001:DB8::/32", "except":["2001:db8:1::/48","2001:0db8:2::/48"]
            }}]}],
            "egress":[{"to":[{"ipBlock":{"cidr":"2001:db8:0:0::/64"}}]}]
        }
    });
    let expected = [
        r#"spec.ingress[0].from[1].ipBlock.cidr: IPv6 CIDR value "2001:DB8::/32" should be in RFC 5952 canonical format ("2001:db8::/32")"#,
        r#"spec.ingress[0].from[1].ipBlock.except[1]: IPv6 CIDR value "2001:0db8:2::/48" should be in RFC 5952 canonical format ("2001:db8:2::/48")"#,
        r#"spec.egress[0].to[0].ipBlock.cidr: IPv6 CIDR value "2001:db8:0:0::/64" should be in RFC 5952 canonical format ("2001:db8::/64")"#,
    ];
    let mut np = write_with_warnings(&a, Method::Post, NPS, &policy, &expected);
    np["metadata"]["labels"] = json!({"updated":"yes"});
    let mut np = write_with_warnings(&a, Method::Put, &format!("{NPS}/warnings"), &np, &expected);
    np["spec"] = json!({"podSelector":{}, "egress":[{"to":[{"ipBlock":{"cidr":"192.0.2.0/24"}}]}]});
    write_with_warnings(&a, Method::Put, &format!("{NPS}/warnings"), &np, &[]);

    let ingress = json!({
        "apiVersion":"networking.k8s.io/v1","kind":"Ingress",
        "metadata":{"name":"address"},
        "spec":{"defaultBackend":{"service":{"name":"svc","port":{"number":80}}}}
    });
    let mut ing = write_with_warnings(&a, Method::Post, INGS, &ingress, &[]);
    ing["status"] =
        json!({"loadBalancer":{"ingress":[{"hostname":"edge.test"},{"ip":"2001:DB8::A"}]}});
    let mut ing = write_with_warnings(
        &a,
        Method::Put,
        &format!("{INGS}/address/status"),
        &ing,
        &[
            r#"status.loadBalancer.ingress[1]: IPv6 address "2001:DB8::A" should be in RFC 5952 canonical format ("2001:db8::a")"#,
        ],
    );
    ing["metadata"]["labels"] = json!({"updated":"yes"});
    write_with_warnings(&a, Method::Put, &format!("{INGS}/address"), &ing, &[]);
}

#[test]
fn r2_p2f_ingress_create_deprecated_class_annotation_warning() {
    let a = api();
    let backend = json!({"service": {"name": "s", "port": {"number": 80}}});
    let ing_ann = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "Ingress",
        "metadata": {
            "name": "ing-deprecated-class",
            "annotations": {"kubernetes.io/ingress.class": "nginx"}
        },
        "spec": {"defaultBackend": backend}
    });
    match call(&a, Method::Post, INGS, &ing_ann) {
        RestReply::Response(r) => {
            assert_eq!(r.code, 201);
            assert!(
                r.warnings.iter().any(|w| w
                    == r#"annotation "kubernetes.io/ingress.class" is deprecated, please use 'spec.ingressClassName' instead"#),
                "missing deprecation warning: {:?}",
                r.warnings
            );
        }
        _ => panic!("expected response"),
    }

    let ing_class = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "Ingress",
        "metadata": {"name": "ing-modern-class"},
        "spec": {"ingressClassName": "nginx", "defaultBackend": backend}
    });
    match call(&a, Method::Post, INGS, &ing_class) {
        RestReply::Response(r) => {
            assert_eq!(r.code, 201);
            assert!(
                r.warnings.is_empty(),
                "modern ingressClassName must not warn: {:?}",
                r.warnings
            );
        }
        _ => panic!("expected response"),
    }
}

/// Regression for `[sig-network] ServiceCIDR and IPAddress API should support
/// IPAddress API operations [Conformance]` (`test/e2e/network/service_cidrs.go:212-330`)
/// plus IPv6 URL/selector/watch/Table/pagination and `noopNameGenerator` parity.
#[test]
fn r4_ipaddress_ipv6_e2e_api_operations() {
    let a = api();
    let parent_ref = json!({
        "group": "mygroup",
        "resource": "myresources",
        "namespace": "foo",
        "name": "bar"
    });
    let make_ip = |name: &str, label: &str| {
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IPAddress",
            "metadata": {"name": name, "labels": {"type": label}},
            "spec": {"parentRef": parent_ref}
        })
    };

    // 1. Discovery lists `ipaddresses` under `networking.k8s.io/v1`.
    let (c, disc) = req(&a, Method::Get, "/apis/networking.k8s.io/v1", Value::Null);
    assert_eq!(c, 200, "{disc}");
    assert!(
        disc["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "ipaddresses" && r["namespaced"] == false),
        "ipaddresses missing from discovery: {disc}"
    );

    // 2. Reject non-canonical IPv6, IPv4-mapped IPv6, leading-zero IPv4, and non-IP names.
    for (bad, expect_substr) in [
        ("not-an-ip", "must be a valid IP address"),
        (
            "2001:4860:4860:0::8888",
            "must be in canonical form (\"2001:4860:4860::8888\")",
        ),
        ("0:0:0:0:0:0:0:0", "must be in canonical form (\"::\")"),
        ("::ffff:1.1.1.1", "must not be an IPv4-mapped IPv6 address"),
        ("1.1.1.01", "must not have leading 0s"),
    ] {
        let (c, o) = req(&a, Method::Post, IPADDRS, make_ip(bad, "bad"));
        assert_eq!(c, 422, "{bad}: {o}");
        assert!(msg(&o).contains(expect_substr), "{bad}: {o}");
    }

    // 3. `noopNameGenerator` (`pkg/registry/networking/ipaddress/strategy.go:37-45`):
    //    `generateName` is used verbatim without appending a random suffix.
    let (c, gen_ok) = req(
        &a,
        Method::Post,
        IPADDRS,
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IPAddress",
            "metadata": {"generateName": "2001:db8::9"},
            "spec": {"parentRef": parent_ref}
        }),
    );
    assert_eq!(c, 201, "noopNameGenerator create failed: {gen_ok}");
    assert_eq!(gen_ok["metadata"]["name"], "2001:db8::9");
    let (c, gen_dup) = req(
        &a,
        Method::Post,
        IPADDRS,
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IPAddress",
            "metadata": {"generateName": "2001:db8::9"},
            "spec": {"parentRef": parent_ref}
        }),
    );
    assert_eq!(c, 409, "duplicate noopNameGenerator must 409: {gen_dup}");
    let (c, gen_bad) = req(
        &a,
        Method::Post,
        IPADDRS,
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IPAddress",
            "metadata": {"generateName": "not-an-ip"},
            "spec": {"parentRef": parent_ref}
        }),
    );
    assert_eq!(c, 422, "{gen_bad}");
    assert!(
        msg(&gen_bad).contains(r#"metadata.name: Invalid value: "not-an-ip":"#),
        "must not append random suffix to generateName: {gen_bad}"
    );
    assert_eq!(
        req(
            &a,
            Method::Delete,
            &format!("{IPADDRS}/2001:db8::9"),
            Value::Null
        )
        .0,
        200
    );

    // 4. Create IPv4, IPv6 (`fe80::42:1dff:fe84:f9e2` from upstream e2e), and `::`.
    let v4 = "255.255.255.255";
    let v6 = "fe80::42:1dff:fe84:f9e2";
    let v6_zero = "::";
    let (c, created_v4) = req(&a, Method::Post, IPADDRS, make_ip(v4, "broadcast"));
    assert_eq!(c, 201, "{created_v4}");
    assert!(!rv(&created_v4).is_empty());

    let (c, created_v6) = req(&a, Method::Post, IPADDRS, make_ip(v6, "link-local"));
    assert_eq!(c, 201, "{created_v6}");
    assert_eq!(created_v6["metadata"]["name"], v6);
    let v6_rv1: u64 = rv(&created_v6).parse().unwrap();

    let (c, created_zero) = req(&a, Method::Post, IPADDRS, make_ip(v6_zero, "zero"));
    assert_eq!(c, 201, "{created_zero}");
    assert_eq!(created_zero["metadata"]["name"], v6_zero);

    // 5. Patch (merge-patch, json-patch, SSA) on IPv6 name with colons.
    let (c, patched_v6) = patch(
        &a,
        &format!("{IPADDRS}/{v6}"),
        "application/merge-patch+json",
        r#"{"metadata":{"annotations":{"patched":"true"}}}"#,
    );
    assert_eq!(c, 200, "{patched_v6}");
    assert_eq!(patched_v6["metadata"]["annotations"]["patched"], "true");
    let v6_rv2: u64 = rv(&patched_v6).parse().unwrap();
    assert!(v6_rv2 > v6_rv1, "RV must advance: {v6_rv1} -> {v6_rv2}");

    let (c, jpatched_v6) = patch(
        &a,
        &format!("{IPADDRS}/{v6}"),
        "application/json-patch+json",
        r#"[{"op":"add","path":"/metadata/annotations/jpatched","value":"yes"}]"#,
    );
    assert_eq!(c, 200, "{jpatched_v6}");
    assert_eq!(jpatched_v6["metadata"]["annotations"]["jpatched"], "yes");

    let ssa_doc = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "IPAddress",
        "metadata": {"name": v6, "annotations": {"ssa": "true"}},
        "spec": {"parentRef": parent_ref}
    });
    let (c, ssa_v6) = patch(
        &a,
        &format!("{IPADDRS}/{v6}?fieldManager=e2e-test&force=true"),
        "application/apply-patch+yaml",
        &ssa_doc.to_string(),
    );
    assert_eq!(c, 200, "{ssa_v6}");
    assert_eq!(ssa_v6["metadata"]["annotations"]["ssa"], "true");

    // 6. Update (GET then PUT) on IPv6 name; immutable parentRef rejected.
    let (c, mut fetched_v6) = req(&a, Method::Get, &format!("{IPADDRS}/{v6}"), Value::Null);
    assert_eq!(c, 200, "{fetched_v6}");
    fetched_v6["metadata"]["annotations"]["updated"] = json!("true");
    let (c, updated_v6) = req(&a, Method::Put, &format!("{IPADDRS}/{v6}"), fetched_v6);
    assert_eq!(c, 200, "{updated_v6}");
    assert_eq!(updated_v6["metadata"]["annotations"]["updated"], "true");

    let mut bad_update = updated_v6;
    bad_update["spec"]["parentRef"]["name"] = json!("mutated");
    let (c, o) = req(&a, Method::Put, &format!("{IPADDRS}/{v6}"), bad_update);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("spec.parentRef"), "{o}");

    // 7. Get by raw colons, percent-encoded colons, `::`, and Table representation.
    let (c, pct) = req(
        &a,
        Method::Get,
        &format!("{IPADDRS}/fe80%3A%3A42%3A1dff%3Afe84%3Af9e2"),
        Value::Null,
    );
    assert_eq!(c, 200, "{pct}");
    assert_eq!(pct["metadata"]["name"], v6);

    let (c, z) = req(
        &a,
        Method::Get,
        &format!("{IPADDRS}/{v6_zero}"),
        Value::Null,
    );
    assert_eq!(c, 200, "{z}");
    assert_eq!(z["metadata"]["name"], v6_zero);

    let (c, tbl) = json_of(call_raw(
        &a,
        Method::Get,
        &format!("{IPADDRS}/{v6}"),
        &[],
        "",
        "application/json;as=Table;g=meta.k8s.io;v=v1",
    ));
    assert_eq!(c, 200, "{tbl}");
    assert_eq!(tbl["kind"], "Table");
    assert_eq!(tbl["rows"][0]["cells"][0], v6);
    assert_eq!(tbl["rows"][0]["cells"][1], "myresources.mygroup/foo/bar");

    // 8. List with labelSelector, fieldSelector metadata.name (raw + encoded + `::`), and pagination.
    let (c, list) = req(
        &a,
        Method::Get,
        &format!("{IPADDRS}?labelSelector=type%3Dlink-local"),
        Value::Null,
    );
    assert_eq!(c, 200, "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["metadata"]["name"], v6);

    for qs in [
        format!("fieldSelector=metadata.name%3D{v6}"),
        "fieldSelector=metadata.name%3Dfe80%3A%3A42%3A1dff%3Afe84%3Af9e2".to_owned(),
    ] {
        let (c, flist) = req(&a, Method::Get, &format!("{IPADDRS}?{qs}"), Value::Null);
        assert_eq!(c, 200, "{qs}: {flist}");
        assert_eq!(flist["items"].as_array().unwrap().len(), 1, "{qs}: {flist}");
        assert_eq!(flist["items"][0]["metadata"]["name"], v6);
    }

    let (c, zlist) = req(
        &a,
        Method::Get,
        &format!("{IPADDRS}?fieldSelector=metadata.name%3D%3A%3A"),
        Value::Null,
    );
    assert_eq!(c, 200, "{zlist}");
    assert_eq!(zlist["items"].as_array().unwrap().len(), 1);
    assert_eq!(zlist["items"][0]["metadata"]["name"], v6_zero);

    // Pagination (`limit=1` + `continue`) across IPv4 + IPv6 keys.
    let mut seen = Vec::new();
    let mut cont = String::new();
    loop {
        let path = if cont.is_empty() {
            format!("{IPADDRS}?limit=1")
        } else {
            format!("{IPADDRS}?limit=1&continue={cont}")
        };
        let (c, page) = req(&a, Method::Get, &path, Value::Null);
        assert_eq!(c, 200, "{page}");
        for item in page["items"].as_array().unwrap() {
            seen.push(item["metadata"]["name"].as_str().unwrap().to_owned());
        }
        cont = page["metadata"]["continue"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if cont.is_empty() {
            break;
        }
    }
    assert_eq!(seen, vec![v4, v6_zero, v6]);

    // 9. Watch with labelSelector, fieldSelector metadata.name=<ipv6>, and legacy `/watch/`.
    for wpath in [
        format!("{IPADDRS}?watch=true&labelSelector=type%3Dlink-local"),
        format!(
            "{IPADDRS}?watch=true&fieldSelector=metadata.name%3Dfe80%3A%3A42%3A1dff%3Afe84%3Af9e2"
        ),
        format!("/apis/networking.k8s.io/v1/watch/ipaddresses/{v6}"),
    ] {
        let reply = call(&a, Method::Get, &wpath, &Value::Null);
        assert!(matches!(reply, RestReply::Watch(_)), "{wpath}");
        let evs = drain(reply).unwrap();
        assert_eq!(evs.len(), 1, "{wpath}: {evs:?}");
        assert_eq!(evs[0].kind, "ADDED");
        assert_eq!(evs[0].object["metadata"]["name"], v6);
    }

    // 10. Delete individual IPv4 & `::`, then DeleteCollection for IPv6 `type=link-local`.
    assert_eq!(
        req(&a, Method::Delete, &format!("{IPADDRS}/{v4}"), Value::Null).0,
        200
    );
    assert_eq!(
        req(
            &a,
            Method::Delete,
            &format!("{IPADDRS}/{v6_zero}"),
            Value::Null
        )
        .0,
        200
    );
    let (c, dc) = req(
        &a,
        Method::Delete,
        &format!("{IPADDRS}?labelSelector=type%3Dlink-local"),
        Value::Null,
    );
    assert_eq!(c, 200, "{dc}");
    assert_eq!(dc["items"].as_array().unwrap().len(), 1);
    assert_eq!(dc["items"][0]["metadata"]["name"], v6);

    let (c, after) = req(
        &a,
        Method::Get,
        &format!("{IPADDRS}?labelSelector=type%3Dlink-local"),
        Value::Null,
    );
    assert_eq!(c, 200, "{after}");
    assert!(after["items"].as_array().unwrap().is_empty(), "{after}");
}

// ---------------------------------------------------------------------------
// PA-2 (audit round 2): JSON patch follows `evanphx/json-patch.v4`
// ---------------------------------------------------------------------------

/// One PA-2 REST case: PATCH `body` (`application/json-patch+json`) on a
/// fresh ConfigMap (`configmap`) or Deployment named `id`; upstream answered
/// `code` and, for a 200, stored the JSON `want` at pointer `ptr`.
struct JpCase {
    id: &'static str,
    configmap: bool,
    body: &'static str,
    code: u16,
    ptr: &'static str,
    want: &'static str,
}

/// REST-level outcomes pinned from upstream kube-apiserver v1.37.3
/// (`gopkg.in/evanphx/json-patch.v4` v4.13.0) for the same requests; a
/// `null` map value decodes to `""`, like Go.
const JP_CASES: &[JpCase] = &[
    JpCase {
        id: "c01",
        configmap: true,
        body: r#"[{"op":"replace","path":"/data/zzz","value":"1"}]"#,
        code: 200,
        ptr: "/data/zzz",
        want: r#""1""#,
    },
    JpCase {
        id: "c02",
        configmap: true,
        body: r#"[{"op":"add","path":"/data/x"}]"#,
        code: 200,
        ptr: "/data/x",
        want: r#""""#,
    },
    JpCase {
        id: "c03",
        configmap: true,
        body: r#"[{"op":"replace","path":"/data/a"}]"#,
        code: 200,
        ptr: "/data/a",
        want: r#""""#,
    },
    JpCase {
        id: "c04",
        configmap: true,
        body: r#"[{"op":"remove","path":"/metadata/finalizers/-1"}]"#,
        code: 200,
        ptr: "/metadata/finalizers",
        want: r#"["e.io/a","e.io/b"]"#,
    },
    JpCase {
        id: "c05",
        configmap: true,
        body: r#"[{"op":"replace","path":"/metadata/finalizers/01","value":"e.io/q"}]"#,
        code: 200,
        ptr: "/metadata/finalizers",
        want: r#"["e.io/a","e.io/q","e.io/c"]"#,
    },
    JpCase {
        id: "c06",
        configmap: true,
        body: r#"[{"op":"add","path":"/metadata/finalizers/-2","value":"e.io/n"}]"#,
        code: 200,
        ptr: "/metadata/finalizers",
        want: r#"["e.io/a","e.io/b","e.io/n","e.io/c"]"#,
    },
    JpCase {
        id: "c07",
        configmap: true,
        body: r#"[{"op":"test","path":"/metadata/finalizers/-1","value":"e.io/c"},{"op":"add","path":"/data/t","value":"ok"}]"#,
        code: 200,
        ptr: "/data/t",
        want: r#""ok""#,
    },
    JpCase {
        id: "c09",
        configmap: true,
        body: r#"[{"op":"add","path":"/metadata/finalizers/-4","value":"e.io/p"}]"#,
        code: 200,
        ptr: "/metadata/finalizers",
        want: r#"["e.io/p","e.io/a","e.io/b","e.io/c"]"#,
    },
    JpCase {
        id: "c10",
        configmap: true,
        body: r#"[{"op":"add","path":"/metadata/finalizers/-5","value":"e.io/p"}]"#,
        code: 422,
        ptr: "",
        want: r#""#,
    },
    JpCase {
        id: "c13",
        configmap: true,
        body: r#"[{"op":"remove","path":"/metadata/finalizers/-"}]"#,
        code: 422,
        ptr: "",
        want: r#""#,
    },
    JpCase {
        id: "c18",
        configmap: true,
        body: r#"[{"op":"test","path":"/data/zzz"},{"op":"add","path":"/data/t","value":"ok"}]"#,
        code: 200,
        ptr: "/data/t",
        want: r#""ok""#,
    },
    JpCase {
        id: "c19",
        configmap: true,
        body: r#"[{"op":"test","path":"/data/a"}]"#,
        code: 422,
        ptr: "",
        want: r#""#,
    },
    JpCase {
        id: "c25",
        configmap: true,
        body: r#"[{"op":"replace","path":"x/data","value":{"q":"1"}}]"#,
        code: 200,
        ptr: "/data",
        want: r#"{"q":"1"}"#,
    },
    JpCase {
        id: "c26",
        configmap: true,
        body: r#"[{"op":"add","path":"data","value":{"q":"1"}}]"#,
        code: 422,
        ptr: "",
        want: r#""#,
    },
    JpCase {
        id: "c27",
        configmap: true,
        body: r#"[{"op":"test","path":"/data/a~2b","value":null},{"op":"add","path":"/data/t","value":"ok"}]"#,
        code: 200,
        ptr: "/data/t",
        want: r#""ok""#,
    },
    JpCase {
        id: "c30",
        configmap: true,
        body: r#"[{"op":"copy","from":"/data/zzz","path":"/data/c"}]"#,
        code: 200,
        ptr: "/data/c",
        want: r#""""#,
    },
    JpCase {
        id: "c31",
        configmap: true,
        body: r#"[{"op":"move","from":"/data","path":"/data/x"}]"#,
        code: 422,
        ptr: "",
        want: r#""#,
    },
    JpCase {
        id: "c34",
        configmap: true,
        body: r#"[{"op":"move","from":"/metadata/finalizers/-1","path":"/metadata/finalizers/0"}]"#,
        code: 200,
        ptr: "/metadata/finalizers",
        want: r#"["e.io/c","e.io/a","e.io/b"]"#,
    },
    JpCase {
        id: "c59",
        configmap: true,
        body: r#"[{"op":"remove","path":"/metadata/finalizers/-0"}]"#,
        code: 200,
        ptr: "/metadata/finalizers",
        want: r#"["e.io/b","e.io/c"]"#,
    },
    JpCase {
        id: "c61a",
        configmap: true,
        body: r#"[{"op":"replace","path":"/metadata/annotations/foo","value":"bar"}]"#,
        code: 200,
        ptr: "/metadata/annotations",
        want: r#"{"an":"1","foo":"bar"}"#,
    },
    JpCase {
        id: "c61b",
        configmap: true,
        body: r#"[{"op":"replace","path":"/metadata/labels/foo","value":"bar"}]"#,
        code: 200,
        ptr: "/metadata/labels",
        want: r#"{"foo":"bar","l":"v"}"#,
    },
    JpCase {
        id: "d42",
        configmap: false,
        body: r#"[{"op":"test","path":"/spec/replicas","value":1.0},{"op":"replace","path":"/spec/replicas","value":3}]"#,
        code: 422,
        ptr: "",
        want: r#""#,
    },
    JpCase {
        id: "d43",
        configmap: false,
        body: r#"[{"op":"test","path":"/spec/replicas","value":1},{"op":"replace","path":"/spec/replicas","value":3}]"#,
        code: 200,
        ptr: "/spec/replicas",
        want: r#"3"#,
    },
    JpCase {
        id: "d49",
        configmap: false,
        body: r#"[{"op":"add","path":"/spec/template/spec/containers/0/args/-1","value":"new"}]"#,
        code: 200,
        ptr: "/spec/template/spec/containers/0/args",
        want: r#"["x","y","z","new"]"#,
    },
    JpCase {
        id: "d50",
        configmap: false,
        body: r#"[{"op":"replace","path":"/spec/template/spec/containers/-1/image","value":"busybox:2"}]"#,
        code: 200,
        ptr: "/spec/template/spec/containers/1/image",
        want: r#""busybox:2""#,
    },
    JpCase {
        id: "d52",
        configmap: false,
        body: r#"[{"op":"replace","path":"/spec/minReadySeconds","value":5}]"#,
        code: 200,
        ptr: "/spec/minReadySeconds",
        want: r#"5"#,
    },
    JpCase {
        id: "d55",
        configmap: false,
        body: r#"[{"op":"move","from":"/spec/template/spec/containers/-1","path":"/spec/template/spec/containers/0"}]"#,
        code: 200,
        ptr: "/spec/template/spec/containers/0/name",
        want: r#""d""#,
    },
    JpCase {
        id: "d56",
        configmap: false,
        body: r#"[{"op":"copy","from":"/spec/template/spec/containers/0/args/+2","path":"/spec/template/spec/containers/0/args/+0"}]"#,
        code: 200,
        ptr: "/spec/template/spec/containers/0/args",
        want: r#"["z","x","y","z"]"#,
    },
    JpCase {
        id: "d57",
        configmap: false,
        body: r#"[{"op":"replace","path":"/spec/template/spec/containers/0/image"}]"#,
        code: 422,
        ptr: "",
        want: r#""#,
    },
];

fn jp_case_object(c: &JpCase) -> Value {
    if c.configmap {
        json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": c.id, "annotations": {"an": "1"}, "labels": {"l": "v"},
                         "finalizers": ["e.io/a", "e.io/b", "e.io/c"]},
            "data": {"a": "1", "b": "2", "d": "a&b"}})
    } else {
        json!({"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": c.id, "labels": {"l": "v"}},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": c.id}},
                     "template": {"metadata": {"labels": {"app": c.id}},
                                  "spec": {"containers": [
                                      {"name": "c", "image": "busybox", "args": ["x", "y", "z"]},
                                      {"name": "d", "image": "busybox"}]}}}})
    }
}

#[test]
fn rest_json_patch_matches_upstream_evanphx_v4() {
    let a = api();
    for c in JP_CASES {
        let coll = if c.configmap { CMS } else { DEPS };
        assert_eq!(
            req(&a, Method::Post, coll, jp_case_object(c)).0,
            201,
            "{}",
            c.id
        );
        let (code, o) = patch(
            &a,
            &format!("{coll}/{}", c.id),
            "application/json-patch+json",
            c.body,
        );
        assert_eq!(code, c.code, "{}: {o}", c.id);
        if c.code == 200 {
            let want: Value = serde_json::from_str(c.want).unwrap();
            assert_eq!(o.pointer(c.ptr), Some(&want), "{}: {o}", c.id);
        } else {
            assert_eq!(o["reason"], "Invalid", "{}: {o}", c.id);
        }
    }
}

#[test]
fn cluster_trust_bundle_and_pod_certificate_request_api_lifecycle() {
    let a = api();
    let ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .expect("generate ca");
    let cert_pem = ca.cert_pem();
    let other_ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .expect("generate the second ca");

    // Discovery exposes both clustertrustbundles and podcertificaterequests on certificates.k8s.io/v1.
    let (c, disc) = req(&a, Method::Get, "/apis/certificates.k8s.io/v1", Value::Null);
    assert_eq!(c, 200, "{disc}");
    let names: Vec<&str> = disc["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert!(names.contains(&"clustertrustbundles"), "{names:?}");
    assert!(names.contains(&"podcertificaterequests"), "{names:?}");
    assert!(
        names.contains(&"podcertificaterequests/status"),
        "{names:?}"
    );

    // ClusterTrustBundle without signerName (no colon allowed in name).
    let ctbs = "/apis/certificates.k8s.io/v1/clustertrustbundles";
    let bad_colon = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "ClusterTrustBundle",
        "metadata": {"name": "bad:name"},
        "spec": {"trustBundle": cert_pem}
    });
    assert_eq!(req(&a, Method::Post, ctbs, bad_colon).0, 422);

    let signer_ctb = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "ClusterTrustBundle",
        "metadata": {
            "name": "example.com:signer:bundle-1",
            "labels": {"env": "prod"}
        },
        "spec": {
            "signerName": "example.com/signer",
            "trustBundle": cert_pem
        }
    });
    let (c, created) = req(&a, Method::Post, ctbs, signer_ctb);
    assert_eq!(c, 201, "{created}");
    assert_eq!(created["metadata"]["name"], "example.com:signer:bundle-1");

    // v1.38 `clustertrustbundle` strategy: generation starts at 1 and a spec
    // change bumps it; a metadata change does not.
    assert_eq!(created["metadata"]["generation"], 1, "{created}");
    let one = format!("{ctbs}/example.com:signer:bundle-1");
    let mut relabel = created;
    relabel["metadata"]["labels"]["env"] = json!("test");
    let (c, relabelled) = req(&a, Method::Put, &one, relabel);
    assert_eq!(c, 200, "{relabelled}");
    assert_eq!(relabelled["metadata"]["generation"], 1, "{relabelled}");
    let mut two_certs = relabelled;
    two_certs["spec"]["trustBundle"] = json!(format!("{cert_pem}{}", other_ca.cert_pem()));
    let (c, created) = req(&a, Method::Put, &one, two_certs);
    assert_eq!(c, 200, "{created}");
    assert_eq!(created["metadata"]["generation"], 2, "{created}");

    // Signer prefix mismatch is rejected.
    let wrong_prefix = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "ClusterTrustBundle",
        "metadata": {"name": "other.com:signer:bundle-2"},
        "spec": {"signerName": "example.com/signer", "trustBundle": cert_pem}
    });
    assert_eq!(req(&a, Method::Post, ctbs, wrong_prefix).0, 422);

    // Invalid PEM is rejected.
    let bad_pem = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "ClusterTrustBundle",
        "metadata": {"name": "plain-bundle"},
        "spec": {"trustBundle": "not-a-cert"}
    });
    assert_eq!(req(&a, Method::Post, ctbs, bad_pem).0, 422);

    // Field selector on spec.signerName works.
    let (c, list) = req(
        &a,
        Method::Get,
        &format!("{ctbs}?fieldSelector=spec.signerName=example.com/signer"),
        Value::Null,
    );
    assert_eq!(c, 200, "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);

    // SignerName is immutable on update.
    let mut upd = created;
    upd["spec"]["signerName"] = json!("example.com/other");
    assert_eq!(
        req(
            &a,
            Method::Put,
            &format!("{ctbs}/example.com:signer:bundle-1"),
            upd
        )
        .0,
        422
    );

    // PodCertificateRequest CRUD, default maxExpirationSeconds=86400, and /status issuance.
    let pcrs = "/apis/certificates.k8s.io/v1/namespaces/ns/podcertificaterequests";
    let stub = rk_authn::generate_stub_pkcs10_request("ECDSAP256").expect("stub pkcs10");
    let pcr_body = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "PodCertificateRequest",
        "metadata": {"name": "pcr-1"},
        "spec": {
            "signerName": "example.com/signer",
            "podName": "app-1",
            "podUID": "pod-uid-1",
            "serviceAccountName": "default",
            "serviceAccountUID": "sa-uid-1",
            "nodeName": "node-1",
            "nodeUID": "node-uid-1",
            "stubPKCS10Request": base64_std(&stub.csr_der)
        }
    });
    let (c, created_pcr) = req(&a, Method::Post, pcrs, pcr_body);
    assert_eq!(c, 201, "{created_pcr}");
    assert_eq!(created_pcr["spec"]["maxExpirationSeconds"], 86400);

    // Issue a leaf certifying the stub's key via /status (the CA's own
    // certificate is refused: it does not certify that key).
    let mut ca_as_leaf = created_pcr.clone();
    ca_as_leaf["status"] = json!({"certificateChain": cert_pem});
    assert_eq!(
        req(&a, Method::Put, &format!("{pcrs}/pcr-1/status"), ca_as_leaf).0,
        422
    );
    let stub_key = rk_authn::verify_pkcs10_der(&stub.csr_der).expect("stub key");
    let mut leaf_spec =
        rk_authn::LeafCertSpec::server("app-1", vec!["app-1.ns.pod".to_owned()], Vec::new());
    leaf_spec.not_before_skew_secs = 0;
    leaf_spec.validity_secs = 7200;
    let leaf = ca
        .sign_public_key(&leaf_spec, &stub_key, &rk_authn::SystemClock)
        .expect("sign stub key");
    let ts = |secs: i64| {
        let mut out = Vec::new();
        rk_api_meta::Time::from_unix_seconds(secs).write_rfc3339(&mut out);
        String::from_utf8(out).expect("utf8")
    };
    let mut status_upd = created_pcr;
    status_upd["status"] = json!({
        "certificateChain": leaf.cert_pem,
        "notBefore": ts(leaf.not_before_unix),
        "beginRefreshAt": ts(leaf.not_before_unix + 3600),
        "notAfter": ts(leaf.not_after_unix),
        "conditions": [{
            "type": "Issued",
            "status": "True",
            "reason": "Issued",
            "message": "issued",
            "lastTransitionTime": "2026-12-06T00:00:00Z"
        }]
    });
    let (c, issued) = req(&a, Method::Put, &format!("{pcrs}/pcr-1/status"), status_upd);
    assert_eq!(c, 200, "{issued}");
    assert_eq!(issued["status"]["certificateChain"], leaf.cert_pem);
}

fn base64_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let at = |idx: u32| char::from(TABLE.get(idx as usize).copied().unwrap_or(b'A'));
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(at((n >> 18) & 0x3f));
        out.push(at((n >> 12) & 0x3f));
        out.push(if chunk.len() > 1 {
            at((n >> 6) & 0x3f)
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { at(n & 0x3f) } else { '=' });
    }
    out
}

#[test]
fn runtime_class_api_and_pod_admission_e2e() {
    let a = with_plugins(&[BuiltinPlugin::RuntimeClass]);
    let rcs = "/apis/node.k8s.io/v1/runtimeclasses";

    // Discovery exposes node.k8s.io/v1 runtimeclasses.
    let (c, disc) = req(&a, Method::Get, "/apis/node.k8s.io/v1", Value::Null);
    assert_eq!(c, 200, "{disc}");
    assert!(
        disc["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "runtimeclasses"),
        "{disc}"
    );

    // Pod requesting a non-existent RuntimeClass is rejected 403 Forbidden.
    let mut missing_rc_pod = pod("p-missing", "");
    missing_rc_pod["spec"]["runtimeClassName"] = json!("nonexistent-rc");
    let (c, err) = req(&a, Method::Post, PODS, missing_rc_pod);
    assert_eq!(c, 403, "{err}");

    // Create a RuntimeClass with overhead + scheduling.
    let rc_body = json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "kata"},
        "handler": "kata-runtime",
        "overhead": {"podFixed": {"cpu": "250m", "memory": "120Mi"}},
        "scheduling": {
            "nodeSelector": {"runtime": "kata"},
            "tolerations": [{"key": "kata", "operator": "Equal", "value": "true", "effect": "NoSchedule"}]
        }
    });
    let (c, created_rc) = req(&a, Method::Post, rcs, rc_body);
    assert_eq!(c, 201, "{created_rc}");

    // Handler is immutable on update.
    let mut bad_upd = created_rc;
    bad_upd["handler"] = json!("other-handler");
    assert_eq!(req(&a, Method::Put, &format!("{rcs}/kata"), bad_upd).0, 422);

    // Pod requesting "kata" is admitted with merged overhead, nodeSelector, and tolerations.
    let mut rc_pod = pod("p-kata", "");
    rc_pod["spec"]["runtimeClassName"] = json!("kata");
    rc_pod["spec"]["nodeSelector"] = json!({"zone": "us-a"});
    let (c, admitted) = req(&a, Method::Post, PODS, rc_pod);
    assert_eq!(c, 201, "{admitted}");
    assert_eq!(admitted["spec"]["overhead"]["cpu"], "250m");
    assert_eq!(admitted["spec"]["overhead"]["memory"], "120Mi");
    assert_eq!(admitted["spec"]["nodeSelector"]["runtime"], "kata");
    assert_eq!(admitted["spec"]["nodeSelector"]["zone"], "us-a");
    assert!(
        admitted["spec"]["tolerations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["key"] == "kata" && t["effect"] == "NoSchedule"),
        "{admitted}"
    );

    // Deleting the RuntimeClass causes subsequent Pods requesting it to be rejected 403.
    assert_eq!(
        req(&a, Method::Delete, &format!("{rcs}/kata"), Value::Null).0,
        200
    );
    let mut after_del = pod("p-kata-2", "");
    after_del["spec"]["runtimeClassName"] = json!("kata");
    assert_eq!(req(&a, Method::Post, PODS, after_del).0, 403);
}

// ---------------------------------------------------------------------------
// Audit batch A2-B1: DELETE / PATCH verb safety (DL2, DL1, DL10, PA-5 = EK9)
// ---------------------------------------------------------------------------

#[test]
fn dl2_namespace_deletecollection_refused_without_touching_namespaces() {
    use rk_api_core::Namespace;
    use rk_api_meta::DeleteOptions;
    use rk_apiserver::pipeline::{ListParams, WriteOpts};

    let a = api();
    let nss = "/api/v1/namespaces";
    for name in ["aaa-dl2-victim", "default", "zzz-dl2-survivor"] {
        assert_eq!(
            req(
                &a,
                Method::Post,
                nss,
                json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {"name": name, "labels": {"dl2": "dc"}},
                }),
            )
            .0,
            201,
            "{name}"
        );
    }

    // 1. Typed pipeline path: delete_collection::<Namespace> must refuse 405
    // with upstream's Status shape and touch zero namespaces.
    let admin = Identity::new("system:admin").with_group("system:masters");
    let err = block_on(a.delete_collection::<Namespace>(
        "",
        &ListParams::default(),
        &DeleteOptions::default(),
        &WriteOpts::new(&admin, false),
    ))
    .unwrap_err();
    assert_eq!(err.code(), 405);
    assert_eq!(err.reason(), "MethodNotAllowed");
    assert_eq!(
        err.message(),
        "the server does not allow this method on the requested resource"
    );
    assert_eq!(
        err.status().details.as_deref(),
        Some(&rk_api_meta::StatusDetails::default())
    );

    // 2. REST path: unselected DELETE /api/v1/namespaces and selected variant.
    for path in [nss, "/api/v1/namespaces?labelSelector=dl2%3Ddc"] {
        let (c, o) = req(&a, Method::Delete, path, Value::Null);
        assert_eq!(c, 405, "{path}: {o}");
        assert_eq!(o["reason"], "MethodNotAllowed");
        assert_eq!(
            o["message"],
            "the server does not allow this method on the requested resource"
        );
        assert_eq!(o["details"], json!({}));
    }

    // 3. Every namespace stays Active with no deletionTimestamp.
    for name in ["aaa-dl2-victim", "default", "zzz-dl2-survivor"] {
        let (c, o) = req(&a, Method::Get, &format!("{nss}/{name}"), Value::Null);
        assert_eq!(c, 200, "{name}: {o}");
        assert_eq!(o["status"]["phase"], "Active", "{name}: {o}");
        assert!(
            o["metadata"].get("deletionTimestamp").is_none(),
            "{name}: {o}"
        );
    }

    // 4. Discovery (/api/v1 and aggregated /api) omits deletecollection for namespaces.
    let (c, disc) = req(&a, Method::Get, "/api/v1", Value::Null);
    assert_eq!(c, 200);
    let ns_res = disc["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "namespaces")
        .unwrap();
    let verbs: Vec<&str> = ns_res["verbs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!verbs.contains(&"deletecollection"), "{verbs:?}");

    let agg_reply = block_on(a.handle(&rk_apiserver::rest::RestRequest {
        method: Method::Get,
        target: "/api",
        accept: "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
        content_type: "",
        body: &[],
        identity: &admin,
        user_agent: "test",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    let agg: Value = match agg_reply {
        RestReply::Response(r) => {
            assert_eq!(r.code, 200);
            serde_json::from_slice(&r.body).unwrap()
        }
        _ => panic!("expected response"),
    };
    let agg_ns = agg["items"][0]["versions"][0]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["resource"] == "namespaces")
        .unwrap();
    let agg_verbs: Vec<&str> = agg_ns["verbs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!agg_verbs.contains(&"deletecollection"), "{agg_verbs:?}");
}

#[test]
fn dl1_delete_query_preconditions_single_and_collection() {
    let a = api();
    let (c, q1) = req(
        &a,
        Method::Post,
        CMS,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "q1", "labels": {"dl1": "y"}},
        }),
    );
    assert_eq!(c, 201, "{q1}");
    let q1_rv = q1["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let q1_uid = q1["metadata"]["uid"].as_str().unwrap().to_owned();

    // Stale ?resourceVersion=1 -> 409 Conflict with upstream details & message; object survives.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/q1?resourceVersion=1"),
        Value::Null,
    );
    assert_eq!(c, 409, "{o}");
    assert_eq!(o["reason"], "Conflict");
    assert_eq!(o["details"]["name"], "q1");
    assert_eq!(o["details"]["kind"], "ConfigMap");
    assert!(
        msg(&o).contains(&format!(
            "the ResourceVersion in the precondition (1) does not match the ResourceVersion in record ({q1_rv})"
        )),
        "{o}"
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/q1"), Value::Null).0,
        200
    );

    // Wrong ?uid= -> 409 Conflict with upstream rest.BeforeDelete message; object survives.
    let bad_uid = "00000000-0000-0000-0000-000000000000";
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/q1?uid={bad_uid}"),
        Value::Null,
    );
    assert_eq!(c, 409, "{o}");
    assert_eq!(o["reason"], "Conflict");
    assert_eq!(o["details"]["name"], "q1");
    assert_eq!(o["details"]["kind"], "ConfigMap");
    assert!(
        msg(&o).contains(&format!(
            "the UID in the precondition ({bad_uid}) does not match the UID in record ({q1_uid}). The object might have been deleted and then recreated"
        )),
        "{o}"
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/q1"), Value::Null).0,
        200
    );

    // DeleteCollection with ?resourceVersion=0 (and NotOlderThan) / ?uid= -> 409, untouched.
    for query in [
        "labelSelector=dl1%3Dy&resourceVersion=0",
        "labelSelector=dl1%3Dy&resourceVersion=0&resourceVersionMatch=NotOlderThan",
        "labelSelector=dl1%3Dy&uid=00000000-0000-0000-0000-000000000000",
    ] {
        let (c, o) = req(&a, Method::Delete, &format!("{CMS}?{query}"), Value::Null);
        assert_eq!(c, 409, "{query}: {o}");
        assert_eq!(o["reason"], "Conflict");
        assert_eq!(
            req(&a, Method::Get, &format!("{CMS}/q1"), Value::Null).0,
            200,
            "{query}"
        );
    }

    // Matching ?resourceVersion & ?uid deletes the object.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/q1?resourceVersion={q1_rv}&uid={q1_uid}"),
        Value::Null,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/q1"), Value::Null).0,
        404
    );

    // Namespace single DELETE query preconditions use upstream namespaces storage wording.
    let (c, ns_o) = req(&a, Method::Post, "/api/v1/namespaces", ns_obj("dl1-ns"));
    assert_eq!(c, 201, "{ns_o}");
    let (c, o) = req(
        &a,
        Method::Delete,
        "/api/v1/namespaces/dl1-ns?uid=x",
        Value::Null,
    );
    assert_eq!(c, 409, "{o}");
    assert_eq!(o["details"]["kind"], "namespaces");
    assert!(
        msg(&o).contains("Precondition failed: UID in precondition: x"),
        "{o}"
    );
    let (c, o) = req(
        &a,
        Method::Delete,
        "/api/v1/namespaces/dl1-ns?resourceVersion=1",
        Value::Null,
    );
    assert_eq!(c, 409, "{o}");
    assert_eq!(o["details"]["kind"], "namespaces");
    assert!(
        msg(&o).contains("Precondition failed: ResourceVersion in precondition: 1"),
        "{o}"
    );
}

#[test]
fn dl10_delete_body_ignores_query_parameters() {
    let a = api();
    let empty_opts = json!({"apiVersion": "v1", "kind": "DeleteOptions"});

    // ?dryRun=All ignored when body is present -> object is really deleted.
    assert_eq!(req(&a, Method::Post, CMS, cm("q3")).0, 201);
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/q3?dryRun=All"),
        empty_opts.clone(),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/q3"), Value::Null).0,
        404
    );

    // ?propagationPolicy=Orphan ignored when body is present -> no orphan finalizer added.
    assert_eq!(
        req(
            &a,
            Method::Post,
            CMS,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "q4", "finalizers": ["example.com/x"]},
            }),
        )
        .0,
        201
    );
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/q4?propagationPolicy=Orphan"),
        empty_opts.clone(),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["finalizers"], json!(["example.com/x"]));

    // Stale ?resourceVersion, wrong ?uid, and even invalid ?dryRun=Bogus are ignored with body.
    assert_eq!(req(&a, Method::Post, CMS, cm("q5")).0, 201);
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/q5?resourceVersion=1&uid=wrong&dryRun=Bogus"),
        empty_opts.clone(),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/q5"), Value::Null).0,
        404
    );

    // DeleteCollection with body honours ListOptions (?labelSelector) but ignores
    // DeleteOptions query params (?dryRun=All, ?resourceVersion precondition).
    assert_eq!(
        req(
            &a,
            Method::Post,
            CMS,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "dc1", "labels": {"dl10": "y"}},
            }),
        )
        .0,
        201
    );
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}?labelSelector=dl10%3Dy&resourceVersion=0&dryRun=All"),
        empty_opts,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/dc1"), Value::Null).0,
        404
    );
}

#[test]
fn pa5_ek9_patch_on_collection_returns_405() {
    let a = api();
    for (ct, path, body) in [
        ("application/merge-patch+json", CMS, r#"{"data":{"a":"1"}}"#),
        (
            "application/strategic-merge-patch+json",
            CMS,
            r#"{"data":{"a":"1"}}"#,
        ),
        ("application/json-patch+json", CMS, "[]"),
        (
            "application/apply-patch+yaml",
            "/api/v1/namespaces/ns/configmaps?fieldManager=m",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: z\n",
        ),
        (
            "application/merge-patch+json",
            "/api/v1/configmaps",
            r#"{"data":{"a":"1"}}"#,
        ),
        (
            "application/merge-patch+json",
            "/api/v1/namespaces",
            r#"{"metadata":{"labels":{"a":"1"}}}"#,
        ),
    ] {
        let (c, o) = patch(&a, path, ct, body);
        assert_eq!(c, 405, "{ct} {path}: {o}");
        assert_eq!(o["reason"], "MethodNotAllowed");
        assert_eq!(
            o["message"],
            "the server does not allow this method on the requested resource"
        );
        assert_eq!(o["details"], json!({}));
    }
}

// ---------------------------------------------------------------------------
// Audit batch A2-B1 R2: Astra review fixes (P0-1..3, P1, P2a..e)
// ---------------------------------------------------------------------------

#[test]
fn p0_1_typed_delete_collection_refuses_cross_namespace_namespaced_kind() {
    use rk_api_core::ConfigMap;
    use rk_api_meta::DeleteOptions;
    use rk_apiserver::LoopbackClient;
    use rk_apiserver::pipeline::{ListParams, WriteOpts};
    use rk_client_api::{
        CollectionRef, DeleteCollectionOptions, GroupVersionResource, RequestContext, RkClient,
    };

    let a = Arc::new(api());
    for (ns, name) in [("ns-a", "cm-a"), ("ns-b", "cm-b")] {
        assert_eq!(
            req(
                &a,
                Method::Post,
                &format!("/api/v1/namespaces/{ns}/configmaps"),
                cm(name),
            )
            .0,
            201
        );
    }

    // 1. Direct typed ApiPipeline::delete_collection with ns="" on a namespaced
    // kind must return 405 MethodNotAllowed before any list/delete.
    let admin = Identity::new("system:admin").with_group("system:masters");
    let err = block_on(a.delete_collection::<ConfigMap>(
        "",
        &ListParams::default(),
        &DeleteOptions::default(),
        &WriteOpts::new(&admin, false),
    ))
    .unwrap_err();
    assert_eq!(err.code(), 405, "{err:?}");
    let status = err.status();
    assert_eq!(status.reason, "MethodNotAllowed");
    assert_eq!(
        status.message,
        "the server does not allow this method on the requested resource"
    );
    assert_eq!(
        status.details.as_deref(),
        Some(&rk_api_meta::StatusDetails::default())
    );

    // 2. Loopback client with cluster-scope CollectionRef for a namespaced kind
    // must also refuse with 405.
    let lb = LoopbackClient::new(Arc::clone(&a));
    let ctx = RequestContext::new(admin);
    let col = CollectionRef::cluster(GroupVersionResource::core("v1", "configmaps"));
    let err = block_on(lb.delete_collection(&ctx, &col, &DeleteCollectionOptions::default()))
        .unwrap_err();
    assert!(
        err.to_string().contains("405")
            || err
                .to_string()
                .contains("does not allow this method on the requested resource"),
        "{err:?}"
    );

    // Both ConfigMaps across both namespaces must still exist untouched.
    for (ns, name) in [("ns-a", "cm-a"), ("ns-b", "cm-b")] {
        assert_eq!(
            req(
                &a,
                Method::Get,
                &format!("/api/v1/namespaces/{ns}/configmaps/{name}"),
                Value::Null,
            )
            .0,
            200,
            "{ns}/{name} must survive"
        );
    }
}

#[test]
fn p0_2_dl9_delete_body_rejects_wrong_kind_single_and_collection() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("bk")).0, 201);

    // Wrong kind with ?dryRun=All must fail 400 (NOT ignore ?dryRun=All and delete).
    for (label, body, want_msg) in [
        (
            "Pod",
            json!({"apiVersion": "v1", "kind": "Pod"}),
            "no kind \"Pod\" is registered for version \"v1\" in scheme \"pkg/apis/meta/internalversion/scheme/register.go:27\"",
        ),
        (
            "ConfigMap full object",
            cm("bk"),
            "no kind \"ConfigMap\" is registered for version \"v1\" in scheme \"pkg/apis/meta/internalversion/scheme/register.go:27\"",
        ),
        (
            "Pod without apiVersion",
            json!({"kind": "Pod"}),
            "no kind \"Pod\" is registered for version \"v1\" in scheme \"pkg/apis/meta/internalversion/scheme/register.go:27\"",
        ),
        (
            "v1 ListOptions (unregistered in v1 meta scheme)",
            json!({"apiVersion": "v1", "kind": "ListOptions"}),
            "no kind \"ListOptions\" is registered for version \"v1\" in scheme \"pkg/apis/meta/internalversion/scheme/register.go:27\"",
        ),
        (
            "registered non-DeleteOptions meta kind (meta.k8s.io/v1 ListOptions)",
            json!({"apiVersion": "meta.k8s.io/v1", "kind": "ListOptions"}),
            "decoded object cannot be converted to DeleteOptions",
        ),
        (
            "registered unversioned meta kind (CreateOptions)",
            json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions"}),
            "decoded object cannot be converted to DeleteOptions",
        ),
    ] {
        let (c, o) = req(&a, Method::Delete, &format!("{CMS}/bk?dryRun=All"), body);
        assert_eq!(c, 400, "{label}: {o}");
        assert_eq!(o["reason"], "BadRequest", "{label}: {o}");
        assert_eq!(msg(&o), want_msg, "{label}: {o}");
        assert_eq!(
            req(&a, Method::Get, &format!("{CMS}/bk"), Value::Null).0,
            200,
            "{label}: object must NOT be deleted"
        );
    }

    // Missing version in apiVersion ("apps/") fails 400 and leaves object intact.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/bk?dryRun=All"),
        json!({"apiVersion": "apps/", "kind": "DeleteOptions"}),
    );
    assert_eq!(c, 400, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/bk"), Value::Null).0,
        200
    );

    // Collection DELETE with a non-matching selector + wrong kind body -> 400.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}?labelSelector=match%3Dnone&dryRun=All"),
        json!({"apiVersion": "v1", "kind": "Pod"}),
    );
    assert_eq!(c, 400, "{o}");
    assert_eq!(o["reason"], "BadRequest");
    assert_eq!(
        msg(&o),
        "no kind \"Pod\" is registered for version \"v1\" in scheme \"pkg/apis/meta/internalversion/scheme/register.go:27\""
    );

    // Valid DeleteOptions bodies still succeed (meta.k8s.io/v1, apps/v1,
    // omitted apiVersion, empty object, unknown field).
    for (idx, body) in [
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "DeleteOptions"}),
        json!({"apiVersion": "apps/v1", "kind": "DeleteOptions"}),
        json!({"kind": "DeleteOptions"}),
        json!({}),
        json!({"apiVersion": "v1", "kind": "DeleteOptions", "bogusField": 1}),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("ok-{idx}");
        assert_eq!(req(&a, Method::Post, CMS, cm(&name)).0, 201);
        let (c, o) = req(&a, Method::Delete, &format!("{CMS}/{name}"), body);
        assert_eq!(c, 200, "case {idx}: {o}");
        assert_eq!(
            req(&a, Method::Get, &format!("{CMS}/{name}"), Value::Null).0,
            404
        );
    }
}

#[test]
fn p0_3_delete_collection_rejects_ignore_store_read_error_body_query_and_typed() {
    use rk_api_core::ConfigMap;
    use rk_api_meta::DeleteOptions;
    use rk_apiserver::pipeline::{ListParams, WriteOpts};

    let a = api();
    assert_eq!(
        req(
            &a,
            Method::Post,
            CMS,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "ig1", "labels": {"ig": "y"}},
            }),
        )
        .0,
        201
    );

    let assert_422 = |label: &str, c: u16, o: &Value| {
        assert_eq!(c, 422, "{label}: {o}");
        assert_eq!(o["reason"], "Invalid", "{label}: {o}");
        assert_eq!(o["details"]["group"], "meta.k8s.io", "{label}: {o}");
        assert_eq!(o["details"]["kind"], "DeleteOptions", "{label}: {o}");
        assert_eq!(
            o["details"]["causes"][0]["field"], "ignoreStoreReadErrorWithClusterBreakingPotential",
            "{label}: {o}"
        );
        assert!(
            msg(o).contains(
                "is not allowed with DELETECOLLECTION, try again after removing the option"
            ),
            "{label}: {o}"
        );
    };

    // 1. Body path.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}?labelSelector=ig%3Dy"),
        json!({
            "apiVersion": "v1",
            "kind": "DeleteOptions",
            "ignoreStoreReadErrorWithClusterBreakingPotential": true,
        }),
    );
    assert_422("body", c, &o);
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/ig1"), Value::Null).0,
        200
    );

    // 2. Empty-body query path (plain and percent-encoded key > 32 bytes).
    for (label, q) in [
        (
            "query",
            "labelSelector=ig%3Dy&ignoreStoreReadErrorWithClusterBreakingPotential=true",
        ),
        (
            "query-encoded-key",
            "labelSelector=ig%3Dy&%69gnoreStoreReadErrorWithClusterBreakingPotential=true",
        ),
    ] {
        let (c, o) = req(&a, Method::Delete, &format!("{CMS}?{q}"), Value::Null);
        assert_422(label, c, &o);
        assert_eq!(
            req(&a, Method::Get, &format!("{CMS}/ig1"), Value::Null).0,
            200,
            "{label}: ig1 must survive"
        );
    }

    // 3. Typed pipeline path.
    let admin = Identity::new("system:admin").with_group("system:masters");
    let opts = DeleteOptions {
        ignore_store_read_error_with_cluster_breaking_potential: Some(true),
        ..DeleteOptions::default()
    };
    let err = block_on(a.delete_collection::<ConfigMap>(
        "ns",
        &ListParams::default(),
        &opts,
        &WriteOpts::new(&admin, false),
    ))
    .unwrap_err();
    assert_eq!(err.code(), 422, "{err:?}");
    assert!(
        err.status()
            .message
            .contains("is not allowed with DELETECOLLECTION"),
        "{err:?}"
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/ig1"), Value::Null).0,
        200
    );

    // 4. Explicit false is allowed on both query and body paths.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!(
            "{CMS}?labelSelector=ig%3Dy&ignoreStoreReadErrorWithClusterBreakingPotential=false"
        ),
        Value::Null,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/ig1"), Value::Null).0,
        404
    );
}

#[test]
fn p1_namespace_delete_pins_first_read_uid_across_cas_retry() {
    use core::future::Future;
    use rk_api_core::Namespace;
    use rk_api_meta::DeleteOptions;
    use rk_apiserver::pipeline::WriteOpts;
    use rk_store_api::{
        BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
        TxnOutcome, TxnRequest,
    };
    use std::sync::Mutex;

    type TxnHook = Box<dyn FnOnce(&MvccCacher) + Send>;
    type ArmedHook = Arc<Mutex<Option<(Vec<u8>, TxnHook)>>>;

    #[derive(Clone)]
    struct NsRaceStore {
        inner: Arc<MvccCacher>,
        hook: ArmedHook,
    }

    impl NsRaceStore {
        fn new(inner: Arc<MvccCacher>) -> Self {
            Self {
                inner,
                hook: Arc::new(Mutex::new(None)),
            }
        }
        fn arm(&self, key: &str, f: impl FnOnce(&MvccCacher) + Send + 'static) {
            *self.hook.lock().unwrap() = Some((key.as_bytes().to_vec(), Box::new(f)));
        }
    }

    impl KvStore for NsRaceStore {
        type Watch = <MvccCacher as KvStore>::Watch;
        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }
        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }
        fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.inner.read_index()
        }
        fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
            self.inner.get(key, at)
        }
        fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
            self.inner.list_page(prefix, start_after, limit, at)
        }
        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            let hook = {
                let mut g = self.hook.lock().unwrap();
                if g.as_ref()
                    .is_some_and(|(k, _)| k.as_slice() == req.key.as_ref())
                {
                    g.take().map(|(_, f)| f)
                } else {
                    None
                }
            };
            if let Some(f) = hook {
                f(&self.inner);
            }
            self.inner.txn(req).await
        }
        fn batch_txn(
            &self,
            req: BatchTxnRequest,
        ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
            self.inner.batch_txn(req)
        }
        fn compact(
            &self,
            rev: Revision,
        ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.inner.compact(rev)
        }
        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }
        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
        }
        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    let backing = Arc::new(MvccCacher::new());
    let race_store = NsRaceStore::new(Arc::clone(&backing));
    let plain_store = NsRaceStore::new(Arc::clone(&backing));
    let a = crate::common::fault_pipeline(race_store.clone());
    let direct = crate::common::fault_pipeline(plain_store);
    let admin = Identity::new("system:admin").with_group("system:masters");
    let w = WriteOpts::new(&admin, false);

    let make_ns = |name: &str| {
        let mut ns = Namespace::default();
        ns.metadata.name = name.to_owned();
        ns
    };

    // 1. Delete + recreate race: replacement namespace with new UID must NOT be terminated.
    let orig = block_on(a.create::<Namespace>("", make_ns("race-ns"), &w)).unwrap();
    let uid1 = orig.metadata.uid;
    let uid2_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let uid2_write = Arc::clone(&uid2_slot);
    let direct_for_hook = direct;
    let admin_for_hook = admin.clone();

    race_store.arm("/registry/namespaces/race-ns", move |store| {
        // Delete original namespace from store and create replacement under same name.
        let (entry, _) = block_on(store.get(b"/registry/namespaces/race-ns", None)).unwrap();
        let rev = entry.unwrap().mod_rev;
        let _ = block_on(store.txn(TxnRequest {
            key: bytes::Bytes::from_static(b"/registry/namespaces/race-ns"),
            expect: rk_store_api::ExpectRev::Exact(rev),
            op: rk_store_api::WriteOp::Delete,
            return_flags: rk_store_api::TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        }))
        .unwrap();
        let mut ns = Namespace::default();
        ns.metadata.name = "race-ns".to_owned();
        let repl = block_on(direct_for_hook.create::<Namespace>(
            "",
            ns,
            &WriteOpts::new(&admin_for_hook, false),
        ))
        .unwrap();
        *uid2_write.lock().unwrap() = repl.metadata.uid;
    });

    let err =
        block_on(a.delete::<Namespace>("", "race-ns", &DeleteOptions::default(), &w)).unwrap_err();
    let uid2 = uid2_slot.lock().unwrap().clone();
    assert_ne!(uid1, uid2);
    assert_eq!(err.code(), 409, "{err:?}");
    let st = err.status();
    assert_eq!(st.reason, "Conflict");
    assert_eq!(
        st.details.as_deref().map(|d| d.kind.as_str()),
        Some("namespaces")
    );
    assert!(
        st.message.contains(&format!(
            "Precondition failed: UID in precondition: {uid1}, UID in object meta: {uid2}"
        )),
        "{st:?}"
    );

    // Verify replacement namespace is still Active and has no deletionTimestamp.
    let got = block_on(a.get::<Namespace>("", "race-ns", "")).unwrap();
    assert_eq!(got.metadata.uid, uid2);
    assert_eq!(got.status.phase, "Active");
    assert!(got.metadata.deletion_timestamp.is_none(), "{got:?}");

    // 2. Concurrent label update on the SAME namespace (same UID): CAS retry MUST succeed.
    let ns2 = block_on(a.create::<Namespace>("", make_ns("same-uid-ns"), &w)).unwrap();
    let same_uid = ns2.metadata.uid.clone();
    let direct2 = crate::common::fault_pipeline(NsRaceStore::new(Arc::clone(&backing)));
    let admin2 = admin.clone();
    let mut updated_ns2 = ns2;
    updated_ns2
        .metadata
        .labels
        .get_or_insert_default()
        .insert("concurrent".to_owned(), "yes".to_owned());
    race_store.arm("/registry/namespaces/same-uid-ns", move |_store| {
        let _ = block_on(direct2.update::<Namespace>(
            "",
            "same-uid-ns",
            updated_ns2,
            rk_apiserver::pipeline::UpdateMode::Main,
            &WriteOpts::new(&admin2, false),
        ))
        .unwrap();
    });
    let outcome = block_on(a.delete::<Namespace>("", "same-uid-ns", &DeleteOptions::default(), &w))
        .expect("same-UID CAS retry must succeed");
    let ns_out = outcome.into_inner();
    assert_eq!(ns_out.metadata.uid, same_uid);
    assert!(ns_out.metadata.deletion_timestamp.is_some());
    assert_eq!(ns_out.status.phase, "Terminating");
}

#[test]
fn p2a_crd_collection_patch_matches_upstream() {
    let a = api().with_crds();
    assert_eq!(req(&a, Method::Post, CRDS_PATH, widget_scale_crd()).0, 201);
    let cluster_crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "clusterwidgets.example.com"},
        "spec": {
            "group": "example.com",
            "names": {
                "plural": "clusterwidgets",
                "singular": "clusterwidget",
                "kind": "ClusterWidget",
                "listKind": "ClusterWidgetList",
            },
            "scope": "Cluster",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": true}},
            }],
        },
    });
    assert_eq!(req(&a, Method::Post, CRDS_PATH, cluster_crd).0, 201);

    let ns_col = "/apis/example.com/v1/namespaces/default/widgets";
    let no_ns_col = "/apis/example.com/v1/widgets";
    let cluster_col = "/apis/example.com/v1/clusterwidgets";

    // Namespaced CRD collection PATCH with namespace segment:
    // json-patch, merge-patch, apply-yaml -> 400 "name must be provided";
    // strategic-merge -> 415.
    for (ct, path, body) in [
        ("application/json-patch+json", ns_col, "[]"),
        (
            "application/merge-patch+json",
            ns_col,
            r#"{"spec":{"x":1}}"#,
        ),
        (
            "application/apply-patch+yaml",
            "/apis/example.com/v1/namespaces/default/widgets?fieldManager=m",
            "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\n",
        ),
        (
            "application/apply-patch+yaml",
            ns_col,
            "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\n",
        ),
    ] {
        let (c, o) = patch(&a, path, ct, body);
        assert_eq!(c, 400, "{ct} {path}: {o}");
        assert_eq!(o["reason"], "BadRequest", "{ct} {path}: {o}");
        assert_eq!(msg(&o), "name must be provided", "{ct} {path}: {o}");
    }
    let (c, o) = patch(
        &a,
        ns_col,
        "application/strategic-merge-patch+json",
        r#"{"spec":{"x":1}}"#,
    );
    assert_eq!(c, 415, "strategic-merge on namespaced CRD collection: {o}");

    // Namespaced CRD omitting the namespace segment -> 404 for all 4 content types.
    for (ct, body) in [
        ("application/json-patch+json", "[]"),
        ("application/merge-patch+json", r#"{"spec":{"x":1}}"#),
        (
            "application/strategic-merge-patch+json",
            r#"{"spec":{"x":1}}"#,
        ),
        (
            "application/apply-patch+yaml",
            "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\n",
        ),
    ] {
        let (c, o) = patch(&a, no_ns_col, ct, body);
        assert_eq!(c, 404, "missing ns {ct}: {o}");
    }

    // Cluster-scoped CRD collection PATCH: same 400 / 415 behavior.
    for (ct, body) in [
        ("application/json-patch+json", "[]"),
        ("application/merge-patch+json", r#"{"spec":{"x":1}}"#),
        (
            "application/apply-patch+yaml",
            "apiVersion: example.com/v1\nkind: ClusterWidget\nmetadata:\n  name: w\n",
        ),
    ] {
        let (c, o) = patch(&a, cluster_col, ct, body);
        assert_eq!(c, 400, "cluster CRD {ct}: {o}");
        assert_eq!(msg(&o), "name must be provided", "cluster CRD {ct}: {o}");
    }
    let (c, o) = patch(
        &a,
        cluster_col,
        "application/strategic-merge-patch+json",
        r#"{"spec":{"x":1}}"#,
    );
    assert_eq!(c, 415, "cluster CRD strategic-merge: {o}");
}

#[test]
fn p2b_ordering_authz_before_405_and_405_before_bad_query() {
    use rk_store_api::KvStore;

    let a = api().with_authorizer(Rules(vec![
        ("admin", "*", "*", "*"),
        ("reader", "get", "namespaces", "*"),
        ("reader", "list", "namespaces", "*"),
    ]));
    let admin = Identity::new("admin");
    let reader = Identity::new("reader");

    // Seed a namespace so we also prove storage is never mutated.
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Post,
            "/api/v1/namespaces",
            &ns_obj("ord-ns"),
            JSON
        )
        .0,
        201
    );
    let rev_before = a.store().current_revision();

    // 1. Authorized caller + DELETE /api/v1/namespaces?limit=bad -> 405 (not 400).
    let (c, o) = json_of(call_as(
        &a,
        &admin,
        Method::Delete,
        "/api/v1/namespaces?limit=bad",
        b"",
        JSON,
    ));
    assert_eq!(c, 405, "{o}");
    assert_eq!(o["reason"], "MethodNotAllowed");
    assert_eq!(o["details"], json!({}));

    // 2. Caller denied deletecollection + DELETE /api/v1/namespaces (with or without
    // bad query) -> 403 Forbidden (not 405, not 400).
    for path in ["/api/v1/namespaces", "/api/v1/namespaces?limit=bad"] {
        let (c, o) = json_of(call_as(&a, &reader, Method::Delete, path, b"", JSON));
        assert_eq!(c, 403, "{path}: {o}");
        assert_eq!(o["reason"], "Forbidden", "{path}: {o}");
    }

    // 3. Authorized caller on a served deletecollection route with ?limit=bad -> 400.
    let (c, o) = json_of(call_as(
        &a,
        &admin,
        Method::Delete,
        "/api/v1/namespaces/ns/configmaps?limit=bad",
        b"",
        JSON,
    ));
    assert_eq!(c, 400, "{o}");

    // Storage revision never moved and namespace remains Active.
    assert_eq!(a.store().current_revision(), rev_before);
    let (c, got) = req_as(
        &a,
        &admin,
        Method::Get,
        "/api/v1/namespaces/ord-ns",
        &Value::Null,
        JSON,
    );
    assert_eq!(c, 200, "{got}");
    assert_eq!(got["status"]["phase"], "Active");
}

#[test]
fn p2c_crd_definition_delete_precondition_wording_and_details() {
    let a = api().with_crds();
    let (c, created) = req(&a, Method::Post, CRDS_PATH, widget_scale_crd());
    assert_eq!(c, 201, "{created}");
    let crd_url = format!("{CRDS_PATH}/widgets.example.com");
    let (c, settled) = req(&a, Method::Get, &crd_url, Value::Null);
    assert_eq!(c, 200, "{settled}");
    let uid = settled["metadata"]["uid"].as_str().unwrap();
    let cur_rv = rv(&settled);

    // Stale UID precondition -> 409, details.kind="customresourcedefinitions",
    // lowercase "precondition failed".
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{crd_url}?uid=stale-uid"),
        Value::Null,
    );
    assert_eq!(c, 409, "{o}");
    assert_eq!(o["reason"], "Conflict");
    assert_eq!(o["details"]["group"], "apiextensions.k8s.io");
    assert_eq!(o["details"]["kind"], "customresourcedefinitions");
    assert_eq!(o["details"]["name"], "widgets.example.com");
    assert!(
        msg(&o).contains(&format!(
            "precondition failed: UID in precondition: stale-uid, UID in object meta: {uid}"
        )),
        "{o}"
    );

    // Stale resourceVersion precondition -> 409, same details & lowercase wording.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{crd_url}?resourceVersion=1"),
        Value::Null,
    );
    assert_eq!(c, 409, "{o}");
    assert_eq!(o["reason"], "Conflict");
    assert_eq!(o["details"]["group"], "apiextensions.k8s.io");
    assert_eq!(o["details"]["kind"], "customresourcedefinitions");
    assert_eq!(o["details"]["name"], "widgets.example.com");
    assert!(
        msg(&o).contains(&format!(
            "precondition failed: ResourceVersion in precondition: 1, ResourceVersion in object meta: {cur_rv}"
        )),
        "{o}"
    );
}

#[test]
fn p2d_pod_binding_uid_mismatch_keeps_storage_wording() {
    let a = api();
    let (c, created) = req(&a, Method::Post, PODS, pod("bind-p", ""));
    assert_eq!(c, 201, "{created}");
    let actual_uid = created["metadata"]["uid"].as_str().unwrap();

    let (c, o) = req(
        &a,
        Method::Post,
        &format!("{PODS}/bind-p/binding"),
        json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": {"name": "bind-p", "uid": "stale-uid"},
            "target": {"kind": "Node", "name": "node-1"},
        }),
    );
    assert_eq!(c, 409, "{o}");
    assert_eq!(o["reason"], "Conflict");
    assert_eq!(o["details"]["kind"], "pods", "{o}");
    assert_eq!(o["details"]["name"], "bind-p", "{o}");
    assert!(
        msg(&o).contains(&format!(
            "StorageError: invalid object, Code: 4, Key: /registry/pods/ns/bind-p, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: stale-uid, UID in object meta: {actual_uid}"
        )),
        "{o}"
    );
    assert!(
        !msg(&o).contains("might have been deleted and then recreated"),
        "pod binding must not use DELETE-specific wording: {o}"
    );

    // Stale resourceVersion on binding also uses details.kind "pods" + StorageError context.
    let actual_rv = rv(&created);
    let (c, o) = req(
        &a,
        Method::Post,
        &format!("{PODS}/bind-p/binding"),
        json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": {"name": "bind-p", "resourceVersion": "999999"},
            "target": {"kind": "Node", "name": "node-1"},
        }),
    );
    assert_eq!(c, 409, "{o}");
    assert_eq!(o["details"]["kind"], "pods", "{o}");
    assert!(
        msg(&o).contains(&format!(
            "StorageError: invalid object, Code: 4, Key: /registry/pods/ns/bind-p, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: ResourceVersion in precondition: 999999, ResourceVersion in object meta: {actual_rv}"
        )),
        "{o}"
    );
}

#[test]
fn p2e_delete_collection_returns_original_list_snapshot() {
    let a = api().with_crds();
    let (c, fin_created) = req(
        &a,
        Method::Post,
        CMS,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "cm-fin",
                "labels": {"snap": "y"},
                "finalizers": ["example.com/keep"],
            },
        }),
    );
    assert_eq!(c, 201, "{fin_created}");
    let orig_fin_rv = rv(&fin_created);
    assert_eq!(
        req(
            &a,
            Method::Post,
            CMS,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cm-plain", "labels": {"snap": "y"}},
            }),
        )
        .0,
        201
    );

    // 1. dryRun=All + propagationPolicy=Orphan must return original list snapshot
    // (no synthetic deletionTimestamp, no "orphan" finalizer, original RV).
    let (c, list) = req(
        &a,
        Method::Delete,
        &format!("{CMS}?labelSelector=snap%3Dy&dryRun=All&propagationPolicy=Orphan"),
        Value::Null,
    );
    assert_eq!(c, 200, "{list}");
    assert_eq!(list["kind"], "ConfigMapList");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{list}");
    let fin_item = items
        .iter()
        .find(|i| i["metadata"]["name"] == "cm-fin")
        .unwrap();
    assert!(
        fin_item["metadata"]["deletionTimestamp"].is_null(),
        "dryRun collection delete must return original snapshot without deletionTimestamp: {fin_item}"
    );
    assert_eq!(
        fin_item["metadata"]["finalizers"],
        json!(["example.com/keep"]),
        "dryRun collection delete must not include simulated orphan finalizer: {fin_item}"
    );
    assert_eq!(fin_item["metadata"]["resourceVersion"], orig_fin_rv);

    // 2. Real collection DELETE also returns the ORIGINAL list snapshot while
    // actually deleting cm-plain and marking cm-fin for deletion.
    let (c, list) = req(
        &a,
        Method::Delete,
        &format!("{CMS}?labelSelector=snap%3Dy"),
        Value::Null,
    );
    assert_eq!(c, 200, "{list}");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{list}");
    let fin_item = items
        .iter()
        .find(|i| i["metadata"]["name"] == "cm-fin")
        .unwrap();
    assert!(
        fin_item["metadata"]["deletionTimestamp"].is_null(),
        "collection delete must return original list snapshot: {fin_item}"
    );
    assert_eq!(fin_item["metadata"]["resourceVersion"], orig_fin_rv);

    // Storage actually mutated: cm-plain is gone, cm-fin now has deletionTimestamp.
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/cm-plain"), Value::Null).0,
        404
    );
    let (c, after_fin) = req(&a, Method::Get, &format!("{CMS}/cm-fin"), Value::Null);
    assert_eq!(c, 200, "{after_fin}");
    assert!(after_fin["metadata"]["deletionTimestamp"].is_string());
    assert_ne!(rv(&after_fin), orig_fin_rv);

    // 3. Per-item precondition conflict still propagates (409).
    let (c, err) = req(
        &a,
        Method::Delete,
        &format!("{CMS}?labelSelector=snap%3Dy&resourceVersion=0"),
        Value::Null,
    );
    assert_eq!(c, 409, "{err}");

    // 4. Custom resource collection DELETE also returns original list snapshot.
    assert_eq!(req(&a, Method::Post, CRDS_PATH, widget_scale_crd()).0, 201);
    let (c, cr_created) = req(
        &a,
        Method::Post,
        WIDGETS_PATH,
        json!({
            "apiVersion": "example.com/v1",
            "kind": "Widget",
            "metadata": {
                "name": "w-fin",
                "labels": {"snap": "y"},
                "finalizers": ["example.com/keep"],
            },
            "spec": {"replicas": 1},
        }),
    );
    assert_eq!(c, 201, "{cr_created}");
    let orig_cr_rv = rv(&cr_created);
    let (c, cr_list) = req(
        &a,
        Method::Delete,
        &format!("{WIDGETS_PATH}?labelSelector=snap%3Dy&dryRun=All&propagationPolicy=Orphan"),
        Value::Null,
    );
    assert_eq!(c, 200, "{cr_list}");
    let cr_item = &cr_list["items"][0];
    assert!(
        cr_item["metadata"]["deletionTimestamp"].is_null(),
        "CRD collection delete must return original snapshot: {cr_item}"
    );
    assert_eq!(cr_item["metadata"]["resourceVersion"], orig_cr_rv);
}

// ---------------------------------------------------------------------------
// A2-B1 R4 regression suite (Astra R2 blocking P0s + P2a / P2b / P2d)
// ---------------------------------------------------------------------------

#[test]
fn r4_p0_unsafe_delete_healthy_object_authz_and_409_builtin_and_crd() {
    use rk_store_api::{KvStore as _, TxnRequest};

    let a = api().with_crds().with_authorizer(Rules(vec![
        ("admin", "*", "*", "*"),
        ("bob", "delete", "configmaps", "*"),
        ("bob", "delete", "widgets", "*"),
    ]));
    let admin = Identity::new("admin");
    let bob = Identity::new("bob");

    // 1. Built-in healthy ConfigMap via query flag: 403 for ordinary deleter,
    // 409 for admin (including dryRun=All), object stays intact.
    assert_eq!(
        req_as(&a, &admin, Method::Post, CMS, &cm("healthy-q"), JSON).0,
        201
    );
    let q_path = format!("{CMS}/healthy-q?ignoreStoreReadErrorWithClusterBreakingPotential=true");
    let (c, o) = json_of(call_as(&a, &bob, Method::Delete, &q_path, b"", JSON));
    assert_eq!(c, 403, "{o}");
    assert!(msg(&o).contains("unsafe-delete-ignore-read-errors"), "{o}");

    for path in [
        q_path.as_str(),
        &format!(
            "{CMS}/healthy-q?ignoreStoreReadErrorWithClusterBreakingPotential=true&dryRun=All"
        ),
    ] {
        let (c, o) = json_of(call_as(&a, &admin, Method::Delete, path, b"", JSON));
        assert_eq!(c, 409, "{path}: {o}");
        assert_eq!(o["reason"], "Conflict", "{path}: {o}");
        assert_eq!(o["details"]["kind"], "configmaps", "{path}: {o}");
        assert!(
            msg(&o).contains(
                "StorageError: invalid object, Code: 4, Key: /registry/configmaps/ns/healthy-q, ResourceVersion: 0, AdditionalErrorMsg: unsafe deletion is not allowed because the object is decodable from storage"
            ),
            "{path}: {o}"
        );
    }
    // Missing object still fails with 403 for ordinary deleter before storage lookup.
    let (c, o) = json_of(call_as(
        &a,
        &bob,
        Method::Delete,
        &format!("{CMS}/does-not-exist?ignoreStoreReadErrorWithClusterBreakingPotential=true"),
        b"",
        JSON,
    ));
    assert_eq!(c, 403, "{o}");
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Get,
            &format!("{CMS}/healthy-q"),
            &Value::Null,
            JSON
        )
        .0,
        200
    );

    // 2. Custom resource healthy & corrupt paths.
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Post,
            CRDS_PATH,
            &widget_scale_crd(),
            JSON
        )
        .0,
        201
    );
    let w_obj = json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {"name": "w-ok"},
        "spec": {"replicas": 1},
    });
    assert_eq!(
        req_as(&a, &admin, Method::Post, WIDGETS_PATH, &w_obj, JSON).0,
        201
    );
    let w_q = format!("{WIDGETS_PATH}/w-ok?ignoreStoreReadErrorWithClusterBreakingPotential=true");
    let (c, o) = json_of(call_as(&a, &bob, Method::Delete, &w_q, b"", JSON));
    assert_eq!(c, 403, "CR ordinary deleter: {o}");
    assert!(msg(&o).contains("unsafe-delete-ignore-read-errors"), "{o}");

    let (c, o) = json_of(call_as(&a, &admin, Method::Delete, &w_q, b"", JSON));
    assert_eq!(c, 409, "CR admin healthy: {o}");
    assert_eq!(o["reason"], "Conflict", "{o}");
    assert_eq!(o["details"]["group"], "example.com", "{o}");
    assert_eq!(o["details"]["kind"], "widgets", "{o}");
    assert!(
        msg(&o).contains(
            "unsafe deletion is not allowed because the object is decodable from storage"
        ),
        "{o}"
    );
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Get,
            &format!("{WIDGETS_PATH}/w-ok"),
            &Value::Null,
            JSON
        )
        .0,
        200
    );

    // Corrupt CR bytes can be deleted by admin (not bob) with the flag.
    block_on(a.store().txn(TxnRequest::put(
        b"/registry/crds/example.com/widgets/ns/w-corrupt".as_slice(),
        b"{not-valid-json".as_slice(),
    )))
    .unwrap();
    let corrupt_q =
        format!("{WIDGETS_PATH}/w-corrupt?ignoreStoreReadErrorWithClusterBreakingPotential=true");
    assert_eq!(
        json_of(call_as(&a, &bob, Method::Delete, &corrupt_q, b"", JSON)).0,
        403
    );
    let (c, o) = json_of(call_as(&a, &admin, Method::Delete, &corrupt_q, b"", JSON));
    assert_eq!(c, 200, "corrupt CR unsafe delete: {o}");
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Get,
            &format!("{WIDGETS_PATH}/w-corrupt"),
            &Value::Null,
            JSON
        )
        .0,
        404
    );
}

#[test]
fn r4_p0_delete_options_ignore_read_error_combinations_422() {
    let a = api().with_crds();
    assert_eq!(req(&a, Method::Post, CMS, cm("combo")).0, 201);
    assert_eq!(req(&a, Method::Post, CRDS_PATH, widget_scale_crd()).0, 201);
    assert_eq!(
        req(
            &a,
            Method::Post,
            WIDGETS_PATH,
            json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": "w-combo"},
                "spec": {"replicas": 1},
            })
        )
        .0,
        201
    );

    let cases = [
        (
            "gracePeriodSeconds",
            json!({"ignoreStoreReadErrorWithClusterBreakingPotential": true, "gracePeriodSeconds": 0}),
            "cannot be set together with .gracePeriodSeconds",
        ),
        (
            "preconditions",
            json!({"ignoreStoreReadErrorWithClusterBreakingPotential": true, "preconditions": {"resourceVersion": "1"}}),
            "cannot be set together with .preconditions",
        ),
        (
            "propagationPolicy",
            json!({"ignoreStoreReadErrorWithClusterBreakingPotential": true, "propagationPolicy": "Background"}),
            "cannot be set together with .propagationPolicy",
        ),
        (
            "orphanDependents",
            json!({"ignoreStoreReadErrorWithClusterBreakingPotential": true, "orphanDependents": true}),
            "cannot be set together with .orphanDependents",
        ),
    ];

    // Single DELETE and collection DELETE (built-in + CRD) must all return 422
    // with the exact ValidateIgnoreStoreReadError cause (not DELETECOLLECTION's
    // standalone cause) before touching storage.
    for (label, body, want) in cases {
        for path in [
            format!("{CMS}/combo"),
            CMS.to_owned(),
            format!("{WIDGETS_PATH}/w-combo"),
            WIDGETS_PATH.to_owned(),
        ] {
            let (c, o) = req(&a, Method::Delete, &path, body.clone());
            assert_eq!(c, 422, "{label} {path}: {o}");
            assert_eq!(o["reason"], "Invalid", "{label} {path}: {o}");
            assert_eq!(o["details"]["kind"], "DeleteOptions", "{label} {path}: {o}");
            assert!(msg(&o).contains(want), "{label} {path}: {o}");
            assert!(
                !msg(&o).contains("is not allowed with DELETECOLLECTION"),
                "collection must report combination cause first for {label} {path}: {o}"
            );
        }
    }

    // Query-param combination on single and collection DELETE.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!(
            "{CMS}/combo?ignoreStoreReadErrorWithClusterBreakingPotential=true&gracePeriodSeconds=0"
        ),
        Value::Null,
    );
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("cannot be set together with .gracePeriodSeconds"),
        "{o}"
    );

    // Objects must survive every rejected request.
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/combo"), Value::Null).0,
        200
    );
    assert_eq!(
        req(
            &a,
            Method::Get,
            &format!("{WIDGETS_PATH}/w-combo"),
            Value::Null
        )
        .0,
        200
    );
}

#[test]
fn r4_p0_case_insensitive_gvk_in_delete_options_body() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("ci-gvk")).0, 201);

    for body in [
        json!({"apiVersion": "v1", "Kind": "Pod"}),
        json!({"APIVERSION": "v1", "KIND": "ConfigMap"}),
        json!({"ApiVersion": "meta.k8s.io/v1", "Kind": "ListOptions"}),
        json!({"APIVERSION": "apps/", "kind": "DeleteOptions"}),
    ] {
        for path in [format!("{CMS}/ci-gvk"), CMS.to_owned()] {
            let (c, o) = req(&a, Method::Delete, &path, body.clone());
            assert_eq!(c, 400, "{path} {body}: {o}");
            assert_eq!(o["reason"], "BadRequest", "{path} {body}: {o}");
        }
    }
    // ConfigMap must still exist.
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/ci-gvk"), Value::Null).0,
        200
    );
    // Mixed-case valid DeleteOptions succeeds.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/ci-gvk"),
        json!({"APIVERSION": "v1", "Kind": "DeleteOptions"}),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/ci-gvk"), Value::Null).0,
        404
    );
}

#[test]
fn r4_p0_delete_collection_list_options_validation() {
    let a = api().with_crds();
    assert_eq!(req(&a, Method::Post, CMS, cm("keep-me")).0, 201);
    assert_eq!(req(&a, Method::Post, CRDS_PATH, widget_scale_crd()).0, 201);
    assert_eq!(
        req(
            &a,
            Method::Post,
            WIDGETS_PATH,
            json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": "w-keep"},
                "spec": {"replicas": 1},
            })
        )
        .0,
        201
    );

    let bad_queries = [
        (
            "sendInitialEvents=false&fieldSelector=metadata.name%3Dkeep-me",
            "sendInitialEvents is forbidden for list",
        ),
        (
            "sendInitialEvents=true",
            "sendInitialEvents is forbidden for list",
        ),
        (
            "resourceVersionMatch=Exact",
            "resourceVersionMatch is forbidden unless resourceVersion is provided",
        ),
        (
            "resourceVersion=0&resourceVersionMatch=Exact",
            "resourceVersionMatch \"exact\" is forbidden for resourceVersion \"0\"",
        ),
        (
            "watch=true&resourceVersion=1&resourceVersionMatch=Exact",
            "resourceVersionMatch is forbidden for watch unless sendInitialEvents is provided",
        ),
    ];

    for (q, want) in bad_queries {
        for base in [CMS, WIDGETS_PATH] {
            let path = format!("{base}?{q}");
            let (c, o) = req(&a, Method::Delete, &path, Value::Null);
            assert_eq!(c, 422, "{path}: {o}");
            assert_eq!(o["reason"], "Invalid", "{path}: {o}");
            assert_eq!(o["details"]["kind"], "ListOptions", "{path}: {o}");
            assert!(msg(&o).contains(want), "{path}: {o}");
        }
    }

    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/keep-me"), Value::Null).0,
        200
    );
    assert_eq!(
        req(
            &a,
            Method::Get,
            &format!("{WIDGETS_PATH}/w-keep"),
            Value::Null
        )
        .0,
        200
    );
}

#[test]
fn r4_p0_empty_propagation_policy_query_422() {
    let a = api().with_crds();
    assert_eq!(req(&a, Method::Post, CMS, cm("pp-empty")).0, 201);
    assert_eq!(req(&a, Method::Post, CRDS_PATH, widget_scale_crd()).0, 201);
    assert_eq!(
        req(
            &a,
            Method::Post,
            WIDGETS_PATH,
            json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": "w-pp"},
                "spec": {"replicas": 1},
            })
        )
        .0,
        201
    );

    for path in [
        format!("{CMS}/pp-empty?propagationPolicy="),
        format!("{CMS}/pp-empty?propagationPolicy"),
        format!("{CMS}?propagationPolicy="),
        format!("{WIDGETS_PATH}/w-pp?propagationPolicy="),
    ] {
        let (c, o) = req(&a, Method::Delete, &path, Value::Null);
        assert_eq!(c, 422, "{path}: {o}");
        assert_eq!(o["reason"], "Invalid", "{path}: {o}");
        assert!(msg(&o).contains("propagationPolicy"), "{path}: {o}");
    }

    // Objects survive.
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/pp-empty"), Value::Null).0,
        200
    );
    assert_eq!(
        req(
            &a,
            Method::Get,
            &format!("{WIDGETS_PATH}/w-pp"),
            Value::Null
        )
        .0,
        200
    );

    // Non-empty body ignores `?propagationPolicy=` query param.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/pp-empty?propagationPolicy="),
        json!({}),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/pp-empty"), Value::Null).0,
        404
    );
}

#[test]
fn r4_p0_typed_scope_mismatch_all_entry_points() {
    use std::sync::Arc;

    use rk_api_core::{ConfigMap, Node};
    use rk_api_meta::{DeleteOptions, ObjectMeta};
    use rk_apiserver::pipeline::{ListParams, UpdateMode, WriteOpts};
    use rk_apiserver::{LoopbackClient, WatchParams};
    use rk_client_api::{
        GroupVersionResource, ObjectRef, PatchBody, PatchOptions, RequestContext, RkClient,
    };

    let a = Arc::new(api());
    let admin = Identity::new("admin");
    let w = WriteOpts::new(&admin, false);

    // Seed a cluster-scoped Node.
    let node = Node {
        metadata: ObjectMeta {
            name: "node-safe".to_owned(),
            ..ObjectMeta::default()
        },
        ..Node::default()
    };
    block_on(a.create::<Node>("", node.clone(), &w)).unwrap();

    // Every typed entry point on a cluster-scoped kind with a non-empty
    // namespace MUST fail with 404 and never widen to cluster scope.
    assert_eq!(
        block_on(a.delete_collection::<Node>(
            "review",
            &ListParams::default(),
            &DeleteOptions::default(),
            &w
        ))
        .unwrap_err()
        .code(),
        404
    );
    assert_eq!(
        block_on(a.list::<Node>("review", &ListParams::default()))
            .unwrap_err()
            .code(),
        404
    );
    match block_on(a.watch::<Node>("review", &WatchParams::default())) {
        Err(e) => assert_eq!(e.code(), 404),
        Ok(_) => panic!("watch with namespace on cluster-scoped kind must fail"),
    }
    assert_eq!(
        block_on(a.get::<Node>("review", "node-safe", ""))
            .unwrap_err()
            .code(),
        404
    );
    assert_eq!(
        block_on(a.lookup::<Node>("review", "node-safe"))
            .unwrap_err()
            .code(),
        404
    );
    assert_eq!(
        block_on(a.create::<Node>("review", node.clone(), &w))
            .unwrap_err()
            .code(),
        404
    );
    assert_eq!(
        block_on(a.update::<Node>("review", "node-safe", node, UpdateMode::Main, &w))
            .unwrap_err()
            .code(),
        404
    );
    assert_eq!(
        block_on(a.delete::<Node>("review", "node-safe", &DeleteOptions::default(), &w))
            .unwrap_err()
            .code(),
        404
    );

    // LoopbackClient::patch on a namespaced Node ref also returns 404.
    let client = LoopbackClient::new(Arc::clone(&a));
    let ctx = RequestContext::new(admin.clone());
    let bad_node_ref = ObjectRef::namespaced(
        GroupVersionResource::core_v1("nodes"),
        "review",
        "node-safe",
    );
    let patch_err = block_on(client.patch(
        &ctx,
        &bad_node_ref,
        PatchBody::merge_patch(b"{}".as_slice()),
        &PatchOptions::default(),
    ))
    .unwrap_err();
    assert_eq!(patch_err.status_code(), Some(404), "{patch_err:?}");

    // Empty namespace on namespaced single-object entry points also fails 404.
    assert_eq!(
        block_on(a.get::<ConfigMap>("", "x", ""))
            .unwrap_err()
            .code(),
        404
    );
    assert_eq!(
        block_on(a.delete::<ConfigMap>("", "x", &DeleteOptions::default(), &w))
            .unwrap_err()
            .code(),
        404
    );

    // Cluster-scoped Node was never modified or deleted.
    assert!(block_on(a.get::<Node>("", "node-safe", "")).is_ok());
}

#[test]
fn r4_p2a_crd_collection_patch_strategic_merge_415_before_bad_query() {
    let a = api().with_crds();
    assert_eq!(req(&a, Method::Post, CRDS_PATH, widget_scale_crd()).0, 201);

    // Strategic-merge collection PATCH with ?dryRun=bad -> 415 (not 422).
    let (c, o) = patch(
        &a,
        "/apis/example.com/v1/namespaces/review/widgets?dryRun=bad",
        "application/strategic-merge-patch+json",
        "{}",
    );
    assert_eq!(c, 415, "{o}");
    assert_eq!(o["reason"], "UnsupportedMediaType", "{o}");

    // Merge collection PATCH with ?dryRun=bad -> 400 "name must be provided" (not 422).
    let (c, o) = patch(
        &a,
        "/apis/example.com/v1/namespaces/review/widgets?dryRun=bad",
        "application/merge-patch+json",
        "{}",
    );
    assert_eq!(c, 400, "{o}");
    assert_eq!(msg(&o), "name must be provided", "{o}");

    // Built-in item PATCH with unsupported Content-Type and ?dryRun=bad -> 415 (not 422).
    assert_eq!(req(&a, Method::Post, CMS, cm("p2a-cm")).0, 201);
    let (c, o) = patch(&a, &format!("{CMS}/p2a-cm?dryRun=bad"), "text/plain", "{}");
    assert_eq!(c, 415, "{o}");
}

#[test]
fn r4_p2b_subresource_405_before_bad_query_and_crd_cluster_delete_404() {
    let a = api().with_crds();
    assert_eq!(req(&a, Method::Post, PODS, pod("p2b-pod", "")).0, 201);
    assert_eq!(req(&a, Method::Post, CRDS_PATH, widget_scale_crd()).0, 201);

    // Built-in subresource unsupported method with bad query -> 405 (not 400).
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{PODS}/p2b-pod/status?gracePeriodSeconds=bad"),
        Value::Null,
    );
    assert_eq!(c, 405, "{o}");
    assert_eq!(o["reason"], "MethodNotAllowed", "{o}");

    // CRD subresource unsupported method with bad query -> 405 (not 400).
    let (c, o) = req(
        &a,
        Method::Delete,
        "/apis/example.com/v1/namespaces/default/widgets/w1/status?gracePeriodSeconds=bad",
        Value::Null,
    );
    assert_eq!(c, 405, "{o}");
    assert_eq!(o["reason"], "MethodNotAllowed", "{o}");

    // Installed namespaced CRD cluster-wide DELETE -> 404 (not 405), matching
    // upstream `customresource_handler.go:278`.
    let (c, o) = req(
        &a,
        Method::Delete,
        "/apis/example.com/v1/widgets",
        Value::Null,
    );
    assert_eq!(c, 404, "{o}");
    assert_eq!(o["reason"], "NotFound", "{o}");
}

/// R5 P0-3: unsafe delete (`ignoreStoreReadErrorWithClusterBreakingPotential=true`)
/// is allowed only for kinds whose upstream REST storage implements
/// `rest.CorruptObjectDeleterProvider` (`endpoints/handlers/delete.go:147`).
/// `Namespace` (`pkg/registry/core/namespace/storage/storage.go:44`) and the
/// four RBAC policybased storages (`Role`, `RoleBinding`, `ClusterRole`,
/// `ClusterRoleBinding`, `pkg/registry/rbac/*/policybased/storage.go`) must
/// return upstream's `500 InternalError` BEFORE authorization and BEFORE any
/// storage read, with no physical removal (even for corrupt bytes).
#[test]
fn r5_p0_3_unsafe_delete_rejected_500_for_kinds_without_corrupt_deleter() {
    use rk_store_api::{KvStore as _, TxnRequest};

    let a = api().with_authorizer(Rules(vec![
        ("admin", "*", "*", "*"),
        ("bob", "delete", "*", "*"),
    ]));
    let admin = Identity::new("admin");
    let bob = Identity::new("bob");

    // Seed one healthy object of every kind lacking CorruptObjectDeleterProvider.
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Post,
            "/api/v1/namespaces",
            &ns_obj("ns-u"),
            JSON
        )
        .0,
        201
    );
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Post,
            ROLES,
            &role("r-u", "configmaps"),
            JSON
        )
        .0,
        201
    );
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Post,
            RBS,
            &binding("RoleBinding", "rb-u", "Role", "r-u", "bob"),
            JSON,
        )
        .0,
        201
    );
    let mut cr_u = role("cr-u", "configmaps");
    cr_u["kind"] = json!("ClusterRole");
    assert_eq!(req_as(&a, &admin, Method::Post, CROLES, &cr_u, JSON).0, 201);
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Post,
            CRBS,
            &binding("ClusterRoleBinding", "crb-u", "ClusterRole", "cr-u", "bob"),
            JSON,
        )
        .0,
        201
    );

    // Plant corrupt bytes for a Namespace and a Role to prove storage is never
    // read or physically removed.
    block_on(a.store().txn(TxnRequest::put(
        b"/registry/namespaces/ns-corrupt".as_slice(),
        b"{not-valid-json".as_slice(),
    )))
    .unwrap();
    block_on(a.store().txn(TxnRequest::put(
        b"/registry/roles/ns/r-corrupt".as_slice(),
        b"{not-valid-json".as_slice(),
    )))
    .unwrap();

    let want_msg = "Internal error occurred: no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential";
    for path in [
        "/api/v1/namespaces/ns-u",
        "/api/v1/namespaces/ns-missing",
        "/api/v1/namespaces/ns-corrupt",
        &format!("{ROLES}/r-u"),
        &format!("{ROLES}/r-corrupt"),
        &format!("{RBS}/rb-u"),
        &format!("{CROLES}/cr-u"),
        &format!("{CRBS}/crb-u"),
    ] {
        let u_path = format!("{path}?ignoreStoreReadErrorWithClusterBreakingPotential=true");
        // Both admin and ordinary deleter get 500 BEFORE unsafe-delete authz
        // and BEFORE storage lookup (`handlers/delete.go:147` before `:157`).
        for id in [&admin, &bob] {
            let (c, o) = json_of(call_as(&a, id, Method::Delete, &u_path, b"", JSON));
            assert_eq!(c, 500, "{path} as {}: {o}", id.username);
            assert_eq!(o["reason"], "InternalError", "{path}: {o}");
            assert_eq!(msg(&o), want_msg, "{path}: {o}");
        }
        // JSON body form must also return 500 before storage.
        let body = json!({"ignoreStoreReadErrorWithClusterBreakingPotential": true});
        let (c, o) = req_as(&a, &admin, Method::Delete, path, &body, JSON);
        assert_eq!(c, 500, "{path} body: {o}");
        assert_eq!(o["reason"], "InternalError", "{path} body: {o}");
        assert_eq!(msg(&o), want_msg, "{path} body: {o}");
    }

    // ValidateDeleteOptions still runs BEFORE the 500 check (`delete.go:131` before `:147`).
    let (c, o) = json_of(call_as(
        &a,
        &admin,
        Method::Delete,
        "/api/v1/namespaces/ns-u?ignoreStoreReadErrorWithClusterBreakingPotential=true&gracePeriodSeconds=0",
        b"",
        JSON,
    ));
    assert_eq!(c, 422, "{o}");

    // Healthy objects and corrupt bytes must all survive untouched.
    let (c, ns_after) = req_as(
        &a,
        &admin,
        Method::Get,
        "/api/v1/namespaces/ns-u",
        &Value::Null,
        JSON,
    );
    assert_eq!(c, 200, "{ns_after}");
    assert!(
        ns_after["metadata"]["deletionTimestamp"].is_null(),
        "Namespace must not be terminating: {ns_after}"
    );
    for key in [
        b"/registry/namespaces/ns-corrupt".as_slice(),
        b"/registry/roles/ns/r-corrupt".as_slice(),
    ] {
        assert!(
            block_on(a.store().get(key, None)).unwrap().0.is_some(),
            "corrupt entry {} must not be physically deleted",
            String::from_utf8_lossy(key)
        );
    }

    // Contrast: Pod, Node, Service, and ConfigMap embed `*genericregistry.Store`
    // and DO provide CorruptObjectDeleterProvider -> 409 Conflict on healthy objects.
    assert_eq!(
        req_as(&a, &admin, Method::Post, CMS, &cm("cm-u"), JSON).0,
        201
    );
    assert_eq!(
        req_as(&a, &admin, Method::Post, PODS, &pod("p-u", ""), JSON).0,
        201
    );
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Post,
            "/api/v1/nodes",
            &json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n-u"}}),
            JSON,
        )
        .0,
        201
    );
    assert_eq!(
        req_as(
            &a,
            &admin,
            Method::Post,
            "/api/v1/namespaces/ns/services",
            &json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "s-u"},
                "spec": {"ports": [{"port": 80}]}
            }),
            JSON,
        )
        .0,
        201
    );
    for path in [
        format!("{CMS}/cm-u"),
        format!("{PODS}/p-u"),
        "/api/v1/nodes/n-u".to_owned(),
        "/api/v1/namespaces/ns/services/s-u".to_owned(),
    ] {
        let (c, o) = json_of(call_as(
            &a,
            &admin,
            Method::Delete,
            &format!("{path}?ignoreStoreReadErrorWithClusterBreakingPotential=true"),
            b"",
            JSON,
        ));
        assert_eq!(
            c, 409,
            "{path} must provide corrupt deleter (409 on healthy): {o}"
        );
    }
}

const SLICES: &str = "/apis/discovery.k8s.io/v1/namespaces/ns/endpointslices";

fn endpoint_slice(name: &str, kind: &str, address: &str) -> Value {
    json!({"apiVersion":"discovery.k8s.io/v1", "kind":"EndpointSlice",
        "metadata":{"name":name}, "addressType":kind,
        "endpoints":[{"addresses":[address]}]})
}

#[test]
fn endpoint_slice_generation_tracks_labels_and_submitted_endpoints() {
    let a = api();
    let path = format!("{SLICES}/web");
    let mut obj = endpoint_slice("web", "IPv4", "192.0.2.1");
    let topology = json!({"kubernetes.io/hostname":"node-a", "topology.kubernetes.io/zone":"west"});
    obj["endpoints"][0]["deprecatedTopology"] = topology.clone();
    let mut obj = write_with_warnings(&a, Method::Post, SLICES, &obj, &[]);
    assert_eq!(obj["metadata"]["generation"], 1);
    assert!(obj["endpoints"][0].get("deprecatedTopology").is_none());
    assert!(obj["endpoints"][0].get("nodeName").is_none());

    obj["metadata"]["annotations"] = json!({"a":"b"});
    let mut obj = write_with_warnings(&a, Method::Put, &path, &obj, &[]);
    assert_eq!(obj["metadata"]["generation"], 1);
    obj["metadata"]["labels"] = json!({"kubernetes.io/service-name":"web"});
    let mut obj = write_with_warnings(&a, Method::Put, &path, &obj, &[]);
    assert_eq!(obj["metadata"]["generation"], 2);

    // Upstream compares the submitted endpoints before dropping topology.
    obj["endpoints"][0]["deprecatedTopology"] = topology;
    let obj = write_with_warnings(&a, Method::Put, &path, &obj, &[]);
    assert_eq!(obj["metadata"]["generation"], 3);
    assert!(obj["endpoints"][0].get("deprecatedTopology").is_none());
    assert!(obj["endpoints"][0].get("nodeName").is_none());
}

#[test]
fn endpoint_slice_preserves_only_preexisting_topology_hostnames() {
    use rk_api_discovery::EndpointSlice;

    let a = api();
    let path = format!("{SLICES}/legacy");
    let obj = endpoint_slice("legacy", "IPv4", "192.0.2.1");
    write_with_warnings(&a, Method::Post, SLICES, &obj, &[]);
    let key = rk_apiserver::registry::ENDPOINTSLICES.key("ns", "legacy");
    crate::core_v138::edit_stored(&a, key, |slice: &mut EndpointSlice| {
        let ep = slice.endpoints.as_mut().unwrap().first_mut().unwrap();
        ep.deprecated_topology = Some([("kubernetes.io/hostname".into(), "node-a".into())].into());
    });
    let (code, mut obj) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(code, 200, "{obj}");
    obj["metadata"]["labels"] = json!({"app":"web"});
    let mut obj = write_with_warnings(&a, Method::Put, &path, &obj, &[]);
    assert_eq!(
        obj["endpoints"][0]["deprecatedTopology"]["kubernetes.io/hostname"],
        "node-a"
    );
    obj["endpoints"] = json!([
        {"addresses":["192.0.2.2"], "deprecatedTopology":{"kubernetes.io/hostname":"node-b"}},
        {"addresses":["192.0.2.3"], "deprecatedTopology":{"kubernetes.io/hostname":"node-a"}},
        {"addresses":["192.0.2.4"], "deprecatedTopology":{"kubernetes.io/hostname":"node-a"}, "nodeName":"explicit"}
    ]);
    let obj = write_with_warnings(&a, Method::Put, &path, &obj, &[]);
    assert!(obj["endpoints"][0].get("nodeName").is_none());
    assert_eq!(obj["endpoints"][1]["nodeName"], "node-a");
    assert_eq!(obj["endpoints"][2]["nodeName"], "explicit");
    for ep in obj["endpoints"].as_array().unwrap() {
        assert!(ep.get("deprecatedTopology").is_none());
    }
}

#[test]
fn endpoint_slice_warnings_match_address_type_and_controller_ownership() {
    let a = api();
    let obj = endpoint_slice("fqdn", "FQDN", "example.com");
    let obj = write_with_warnings(
        &a,
        Method::Post,
        SLICES,
        &obj,
        &["spec.addressType: FQDN endpoints are deprecated"],
    );
    write_with_warnings(&a, Method::Put, &format!("{SLICES}/fqdn"), &obj, &[]);

    let obj = endpoint_slice("v6", "IPv6", "2001:DB8::1");
    // A new noncanonical IPv6 address fails strict validation. Only
    // unchanged legacy endpoints can reach the warning path on update.
    assert_eq!(req(&a, Method::Post, SLICES, obj).0, 422);
    let obj = endpoint_slice("v6", "IPv6", "2001:db8::1");
    write_with_warnings(&a, Method::Post, SLICES, &obj, &[]);
    let key = rk_apiserver::registry::ENDPOINTSLICES.key("ns", "v6");
    crate::core_v138::edit_stored(&a, key, |slice: &mut rk_api_discovery::EndpointSlice| {
        let ep = slice.endpoints.as_mut().unwrap().first_mut().unwrap();
        ep.addresses = Some(vec!["2001:DB8::1".into()]);
    });
    let expected = [
        r#"endpoints[0].addresses[0]: IPv6 address "2001:DB8::1" should be in RFC 5952 canonical format ("2001:db8::1")"#,
    ];
    let path = format!("{SLICES}/v6");
    let (code, mut obj) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(code, 200, "{obj}");
    for owner in [
        "endpointslice-controller.k8s.io",
        "endpointslicemirroring-controller.k8s.io",
        "custom",
    ] {
        obj["metadata"]["labels"] = json!({"endpointslice.kubernetes.io/managed-by":owner});
        obj = write_with_warnings(
            &a,
            Method::Put,
            &path,
            &obj,
            if owner == "custom" { &expected } else { &[] },
        );
    }
}
