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
    Credentials, Decision, PipelineConfig,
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
    ]));
    let w = Identity::new("watcher");
    for path in [
        "/api/v1/watch/namespaces/ns/configmaps/a".to_owned(),
        format!("{CMS}/a?watch=true"),
    ] {
        let reply = call_as(&a, &w, Method::Get, &path, &[], "");
        let RestReply::Watch(_) = reply else {
            panic!("{path}: {:?}", json_of(reply));
        };
    }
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
    let reply2 = call_as(&a, &w, Method::Get, &format!("{CMS}/a?watch=true"), &[], "");
    assert_eq!(req(&a, Method::Post, CMS, cm("b")).0, 201);
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    assert_eq!(req(&a, Method::Post, CMS, cm("c")).0, 201);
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

/// Audit round 2 / W2-2 R3 REST-level regressions (P1-1, P2-a, P2-c, P2-e).
#[test]
fn rest_json_patch_r3_regressions() {
    let a = api();

    // P1-1 (c45): data.d = "a&b" is Go-encoded as "a\u0026b"; unescaped "a&b"
    // must fail 422 and MUST NOT commit the subsequent `add`.
    let cm = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "r3-c45"},
        "data": {"d": "a&b"}
    });
    assert_eq!(req(&a, Method::Post, CMS, cm).0, 201);
    let (code, body) = patch(
        &a,
        &format!("{CMS}/r3-c45"),
        "application/json-patch+json",
        r#"[{"op":"test","path":"/data/d","value":"a&b"},{"op":"add","path":"/data/t","value":"ok"}]"#,
    );
    assert_eq!(code, 422, "c45 must fail 422: {body}");
    assert_eq!(body["reason"], "Invalid", "{body}");
    let (gcode, stored) = req(&a, Method::Get, &format!("{CMS}/r3-c45"), Value::Null);
    assert_eq!(gcode, 200);
    assert!(
        stored["data"].get("t").is_none(),
        "failed test must never commit a write: {stored}"
    );

    // P1-1 numeric spelling: Deployment replicas=0, test -0 must fail 422.
    let dp = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "r3-neg0"},
        "spec": {
            "replicas": 0,
            "selector": {"matchLabels": {"app": "r3-neg0"}},
            "template": {
                "metadata": {"labels": {"app": "r3-neg0"}},
                "spec": {"containers": [{"name": "c", "image": "busybox"}]}
            }
        }
    });
    assert_eq!(req(&a, Method::Post, DEPS, dp).0, 201);
    let (code, body) = patch(
        &a,
        &format!("{DEPS}/r3-neg0"),
        "application/json-patch+json",
        r#"[{"op":"test","path":"/spec/replicas","value":-0},{"op":"replace","path":"/spec/replicas","value":2}]"#,
    );
    assert_eq!(code, 422, "-0 vs 0 must fail 422: {body}");
    let (_, stored) = req(&a, Method::Get, &format!("{DEPS}/r3-neg0"), Value::Null);
    assert_eq!(stored["spec"]["replicas"], 0, "replicas must stay 0: {stored}");

    // P2-a: explicit null vs omitted value.
    let (code, body) = patch(
        &a,
        &format!("{CMS}/r3-c45"),
        "application/json-patch+json",
        r#"[{"op":"add","path":"/data/x","value":null},{"op":"test","path":"/data/x"}]"#,
    );
    assert_eq!(code, 422, "P2-a must fail 422: {body}");
    let (_, stored) = req(&a, Method::Get, &format!("{CMS}/r3-c45"), Value::Null);
    assert!(stored["data"].get("x").is_none(), "P2-a must not write x: {stored}");

    // P2-c: ?fieldValidation=Ignore, 10_000 {} then 1 -> 400 (not 413); 10_001 {} -> 413.
    let mut bad_ops = String::from("[");
    for _ in 0..10_000 {
        bad_ops.push_str("{},");
    }
    bad_ops.push_str("1]");
    let (code, body) = patch(
        &a,
        &format!("{CMS}/r3-c45?fieldValidation=Ignore"),
        "application/json-patch+json",
        &bad_ops,
    );
    assert_eq!(code, 400, "P2-c numeric element must be 400: {body}");

    // P2-e: ?fieldValidation=Strict unknown op field includes details.causes[0].
    let (code, body) = patch(
        &a,
        &format!("{CMS}/r3-c45?fieldValidation=Strict"),
        "application/json-patch+json",
        r#"[{"op":"test","path":"/kind","value":"ConfigMap","extra":1}]"#,
    );
    assert_eq!(code, 422, "P2-e strict op error must be 422: {body}");
    assert_eq!(body["reason"], "Invalid", "{body}");
    assert_eq!(body["details"]["causes"][0]["field"], "patch", "{body}");
    assert_eq!(
        body["details"]["causes"][0]["reason"],
        "FieldValueInvalid",
        "{body}"
    );
    assert!(
        body["details"]["causes"][0]["message"]
            .as_str()
            .is_some_and(|m| m.contains(r#"strict decoding error: json patch unknown field "[0].extra""#)),
        "{body}"
    );
}
