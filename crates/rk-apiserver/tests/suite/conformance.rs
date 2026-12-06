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
    // sendInitialEvents=true still requires bookmarks.
    let (c, _) = json_of(call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan"),
        &Value::Null,
    ));
    assert_eq!(c, 422);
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
