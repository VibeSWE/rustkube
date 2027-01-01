//! Audit round 2 DL3: `PUT` on a missing object creates it
//! (`AllowCreateOnUpdate`) for every kind whose upstream v1.37.3 strategy
//! allows it (`Service`, `LimitRange`, `Role`, `RoleBinding`, `ClusterRole`,
//! `ClusterRoleBinding`, plus the long-served `Endpoints`, `Event`, `Lease`).
//! A create-via-PUT is the full create path: `201`, `uid` /
//! `creationTimestamp`, Service ClusterIP / NodePort allocation (released on
//! failure), RBAC escalation / bind checks with CREATE semantics, and
//! admission as `CREATE`. The caller also needs `create`, checked after
//! strategy validation and before validating admission (upstream
//! `endpoints/handlers/update.go:192-215,258`,
//! `registry/generic/registry/store.go:714-772`).

use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rk_admission::{
    AdmissionAttributes, AdmissionChain, AdmissionConfig, AdmissionError, AdmissionObject,
    AdmissionOperation, BuiltinPlugin,
};
use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_core::Endpoints;
use rk_api_meta::ObjectMeta;
use rk_apiserver::{
    AdmissionPlugin, ApiPipeline, Authorizer, AuthzAttributes, Decision, PipelineConfig,
    UpdateMode, WriteOpts,
};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp,
};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_as, json_of};
use crate::core_v138::edit_stored;

type Api = ApiPipeline<MvccCacher>;

const JSON: &str = "application/json";
const SVCS: &str = "/api/v1/namespaces/ns/services";
const LIMITS: &str = "/api/v1/namespaces/ns/limitranges";
const ROLES: &str = "/apis/rbac.authorization.k8s.io/v1/namespaces/ns/roles";
const RBS: &str = "/apis/rbac.authorization.k8s.io/v1/namespaces/ns/rolebindings";
const CROLES: &str = "/apis/rbac.authorization.k8s.io/v1/clusterroles";
const CRBS: &str = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";

fn api() -> Api {
    ApiPipeline::new(MvccCacher::new())
}

fn req(a: &Api, m: Method, p: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, m, p, body))
}

fn req_as(a: &Api, who: &str, m: Method, p: &str, body: &Value) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    json_of(call_as(a, &Identity::new(who), m, p, &raw, JSON))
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

fn svc(name: &str, ty: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
           "spec": {"type": ty, "selector": {"app": "x"}, "ports": [{"port": 80}]}})
}

fn limit_range(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "LimitRange", "metadata": {"name": name},
           "spec": {"limits": [{"type": "Container", "default": {"cpu": "100m"}}]}})
}

fn role(name: &str, resource: &str) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
           "metadata": {"name": name},
           "rules": [{"apiGroups": [""], "resources": [resource], "verbs": ["get"]}]})
}

fn cluster_role(name: &str, resource: &str) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
           "metadata": {"name": name},
           "rules": [{"apiGroups": [""], "resources": [resource], "verbs": ["get"]}]})
}

fn binding(kind: &str, name: &str, role_kind: &str, role: &str, user: &str) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind,
           "metadata": {"name": name},
           "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": role},
           "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": user}]})
}

fn with_name(mut body: Value, name: &str) -> Value {
    body["metadata"]["name"] = json!(name);
    body
}

/// Drops what legitimately differs between two creates of the same body
/// (identity, revision, timestamps, allocated ClusterIPs).
fn normalized(mut o: Value) -> Value {
    if let Some(m) = o["metadata"].as_object_mut() {
        for k in ["name", "uid", "resourceVersion", "creationTimestamp"] {
            m.remove(k);
        }
        if let Some(mf) = m.get_mut("managedFields").and_then(Value::as_array_mut) {
            for e in mf {
                if let Some(e) = e.as_object_mut() {
                    e.remove("time");
                }
            }
        }
    }
    if let Some(s) = o["spec"].as_object_mut() {
        s.remove("clusterIP");
        s.remove("clusterIPs");
    }
    o
}

/// Every kind whose upstream strategy sets `AllowCreateOnUpdate() == true`:
/// a `PUT` on a missing name answers `201` with exactly what a `POST` of the
/// same body stores (modulo identity / timestamps / allocated IPs), and the
/// object then exists; a second `PUT` is a plain `200` update.
#[test]
fn put_on_missing_object_creates_exactly_like_post() {
    let a = api();
    let kinds: [(&str, Value); 9] = [
        (SVCS, svc("x", "ClusterIP")),
        (LIMITS, limit_range("x")),
        (ROLES, role("x", "configmaps")),
        (RBS, binding("RoleBinding", "x", "Role", "x", "alice")),
        (CROLES, cluster_role("x", "configmaps")),
        (
            CRBS,
            binding("ClusterRoleBinding", "x", "ClusterRole", "x", "alice"),
        ),
        (
            "/api/v1/namespaces/ns/endpoints",
            json!({"apiVersion": "v1", "kind": "Endpoints", "metadata": {"name": "x"}}),
        ),
        (
            "/api/v1/namespaces/ns/events",
            json!({"apiVersion": "v1", "kind": "Event", "metadata": {"name": "x"},
                   "involvedObject": {"kind": "Pod", "name": "p", "namespace": "ns"},
                   "reason": "R", "message": "m", "type": "Normal"}),
        ),
        (
            "/apis/coordination.k8s.io/v1/namespaces/ns/leases",
            json!({"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                   "metadata": {"name": "x"}, "spec": {"holderIdentity": "h"}}),
        ),
    ];
    for (coll, body) in kinds {
        let (c, posted) = req(&a, Method::Post, coll, &with_name(body.clone(), "via-post"));
        assert_eq!(c, 201, "POST {coll}: {posted}");
        let target = format!("{coll}/via-put");
        let (c, put) = req(
            &a,
            Method::Put,
            &target,
            &with_name(body.clone(), "via-put"),
        );
        assert_eq!(
            c, 201,
            "PUT {target} on a missing object must create it: {put}"
        );
        assert_eq!(put["metadata"]["name"], "via-put", "{put}");
        assert!(
            put["metadata"]["uid"]
                .as_str()
                .is_some_and(|u| !u.is_empty()),
            "{put}"
        );
        assert!(put["metadata"]["creationTimestamp"].is_string(), "{put}");
        assert!(put["metadata"]["resourceVersion"].is_string(), "{put}");
        assert_eq!(
            normalized(put.clone()),
            normalized(posted),
            "create-via-PUT of {coll} differs from POST"
        );
        let (c, got) = req(&a, Method::Get, &target, &Value::Null);
        assert_eq!(c, 200, "{got}");
        assert_eq!(got["metadata"]["uid"], put["metadata"]["uid"]);
        // Existing now: an (unconditional) PUT updates it in place.
        if !coll.contains("/leases") {
            let (c, again) = req(&a, Method::Put, &target, &with_name(body, "via-put"));
            assert_eq!(c, 200, "{again}");
            assert_eq!(again["metadata"]["uid"], put["metadata"]["uid"]);
        }
    }
    // Kinds whose upstream strategy disallows it stay `404`.
    for (coll, body) in [
        (
            "/api/v1/namespaces/ns/configmaps",
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "m"}}),
        ),
        (
            "/api/v1/namespaces/ns/serviceaccounts",
            json!({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "m"}}),
        ),
        (
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            json!({"apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
                   "metadata": {"name": "m"}, "value": 5}),
        ),
    ] {
        let (c, o) = req(&a, Method::Put, &format!("{coll}/m"), &body);
        assert_eq!(c, 404, "{coll}: {o}");
    }
    // A JSON / merge PATCH on a missing object never creates.
    let (c, o) = json_of(crate::common::call_raw(
        &a,
        Method::Patch,
        &format!("{SVCS}/never"),
        br#"{"metadata":{"labels":{"a":"b"}}}"#,
        "application/merge-patch+json",
        JSON,
    ));
    assert_eq!(c, 404, "{o}");
}

/// Service create-via-PUT allocates a ClusterIP / NodePort exactly like a
/// POST; dry runs and failed creates (denied `create`) reserve nothing; a
/// delete releases the values again.
#[test]
fn service_create_on_update_allocates_and_releases() {
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("updater", "update", "services", "*"),
    ]));
    let (c, o) = req(
        &a,
        Method::Put,
        &format!("{SVCS}/np"),
        &svc("np", "NodePort"),
    );
    assert_eq!(c, 201, "{o}");
    let alloc_ip = o["spec"]["clusterIP"].as_str().unwrap().to_owned();
    assert!(is_default_service_ip(&alloc_ip), "{o}");
    assert_eq!(o["spec"]["clusterIPs"], json!([alloc_ip]));
    let alloc_port = o["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    assert!((30000..=32767).contains(&alloc_port), "{o}");
    // Both values are now held.
    let mut dup = svc("dup", "NodePort");
    dup["spec"]["clusterIP"] = json!(alloc_ip);
    let (c, o) = req(&a, Method::Post, SVCS, &dup);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("provided IP is already allocated"), "{o}");
    let mut dup = svc("dup", "NodePort");
    dup["spec"]["ports"][0]["nodePort"] = json!(alloc_port);
    assert_eq!(req(&a, Method::Post, SVCS, &dup).0, 422);

    // Dry run: 201 with allocated values, nothing stored or reserved.
    let mut dry = svc("dry", "ClusterIP");
    dry["spec"]["clusterIP"] = json!("10.96.0.60");
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/dry?dryRun=All"), &dry);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "10.96.0.60");
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/dry"), &Value::Null).0,
        404
    );

    // `update` without `create`: forbidden after allocation planning, and
    // the requested ClusterIP stays free.
    let mut denied = svc("denied", "ClusterIP");
    denied["spec"]["clusterIP"] = json!("10.96.0.50");
    let (c, o) = req_as(
        &a,
        "updater",
        Method::Put,
        &format!("{SVCS}/denied"),
        &denied,
    );
    assert_eq!(c, 403, "{o}");
    assert!(
        msg(&o).contains("cannot create resource \"services\""),
        "{o}"
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/denied"), &Value::Null).0,
        404
    );
    for (name, ip) in [("dry2", "10.96.0.60"), ("denied2", "10.96.0.50")] {
        let mut s = svc(name, "ClusterIP");
        s["spec"]["clusterIP"] = json!(ip);
        let (c, o) = req(&a, Method::Post, SVCS, &s);
        assert_eq!(c, 201, "{ip} must not have been reserved: {o}");
    }

    // Deleting the PUT-created Service releases both values.
    assert_eq!(
        req(&a, Method::Delete, &format!("{SVCS}/np"), &Value::Null).0,
        200
    );
    let mut again = svc("again", "NodePort");
    again["spec"]["clusterIP"] = json!(alloc_ip);
    again["spec"]["ports"][0]["nodePort"] = json!(alloc_port);
    let (c, o) = req(&a, Method::Post, SVCS, &again);
    assert_eq!(c, 201, "{o}");
}

fn is_default_service_ip(ip: &str) -> bool {
    ip.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| a.octets()[0] == 10 && (96..112).contains(&a.octets()[1]))
}

/// The `create` permission is checked where upstream's `withAuthorization`
/// runs it: after strategy validation (an invalid object is `422` even for a
/// caller without `create`) and before the object is stored.
#[test]
fn create_permission_is_checked_after_validation() {
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("updater", "update", "*", "*"),
        ("updater", "get", "*", "*"),
        // The RBAC escalation / bind checks pass through the authorizer,
        // so the only missing permission is `create`.
        ("updater", "escalate", "*", "*"),
        ("updater", "bind", "*", "*"),
    ]));
    // No ports: `spec.ports: Required value`.
    let invalid = json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "bad"},
                         "spec": {"type": "ClusterIP"}});
    let (c, o) = req_as(&a, "updater", Method::Put, &format!("{SVCS}/bad"), &invalid);
    assert_eq!(c, 422, "{o}");
    // A valid one is forbidden for every create-on-update kind.
    for (coll, body) in [
        (SVCS, svc("v", "ClusterIP")),
        (LIMITS, limit_range("v")),
        (ROLES, role("v", "configmaps")),
        (RBS, binding("RoleBinding", "v", "Role", "x", "u")),
        (CROLES, cluster_role("v", "configmaps")),
        (
            CRBS,
            binding("ClusterRoleBinding", "v", "ClusterRole", "x", "u"),
        ),
    ] {
        let (c, o) = req_as(&a, "updater", Method::Put, &format!("{coll}/v"), &body);
        assert_eq!(c, 403, "{coll}: {o}");
        assert!(msg(&o).contains("cannot create resource"), "{coll}: {o}");
        assert_eq!(
            req(&a, Method::Get, &format!("{coll}/v"), &Value::Null).0,
            404
        );
    }
}

/// RBAC create-via-PUT runs the policy-based CREATE checks: escalation for
/// (Cluster)Roles (including the `aggregationRule` full-authority gate) and
/// `bind` for (Cluster)RoleBindings; the `escalate` shortcut sees the URL
/// name (`RoleEscalationAuthorized` reads `RequestInfo.Name`).
#[test]
fn rbac_create_on_update_runs_escalation_and_bind_checks() {
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("*", "create", "*", "*"),
        ("*", "update", "*", "*"),
        ("*", "get", "*", "*"),
        // `escalate` only on the Role named `named`.
        ("dave", "escalate", "roles", "named"),
    ]));
    // Admin sets up alice's real authority: get configmaps in `ns`.
    assert_eq!(
        req(&a, Method::Post, ROLES, &role("cm-reader", "configmaps")).0,
        201
    );
    assert_eq!(
        req(&a, Method::Post, ROLES, &role("secret-reader", "secrets")).0,
        201
    );
    assert_eq!(
        req(
            &a,
            Method::Post,
            CROLES,
            &cluster_role("cluster-admin", "secrets")
        )
        .0,
        201
    );
    assert_eq!(
        req(
            &a,
            Method::Post,
            RBS,
            &binding("RoleBinding", "alice-cm", "Role", "cm-reader", "alice")
        )
        .0,
        201
    );
    let put = |who: &str, coll: &str, name: &str, body: &Value| {
        req_as(&a, who, Method::Put, &format!("{coll}/{name}"), body)
    };
    let gone = |coll: &str, name: &str| {
        req(&a, Method::Get, &format!("{coll}/{name}"), &Value::Null).0 == 404
    };

    // Within her authority: created.
    let (c, o) = put("alice", ROLES, "mine", &role("mine", "configmaps"));
    assert_eq!(c, 201, "{o}");
    let (c, o) = put(
        "alice",
        RBS,
        "ok",
        &binding("RoleBinding", "ok", "Role", "cm-reader", "bob"),
    );
    assert_eq!(c, 201, "{o}");

    // Escalation: forbidden, nothing stored.
    let (c, o) = put("alice", ROLES, "esc", &role("esc", "secrets"));
    assert_eq!(c, 403, "{o}");
    assert!(
        msg(&o).starts_with("roles.rbac.authorization.k8s.io \"esc\" is forbidden"),
        "{o}"
    );
    assert!(gone(ROLES, "esc"));
    let (c, o) = put(
        "alice",
        CROLES,
        "esc",
        &json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "esc"},
                "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}),
    );
    assert_eq!(c, 403, "{o}");
    assert!(gone(CROLES, "esc"));
    let (c, o) = put(
        "alice",
        CROLES,
        "agg",
        &json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "agg"},
                "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"a": "b"}}]}}),
    );
    assert_eq!(c, 403, "{o}");
    assert!(msg(&o).contains("aggregationRule"), "{o}");
    assert!(gone(CROLES, "agg"));

    // Bind: a role she does not fully hold is forbidden.
    let (c, o) = put(
        "alice",
        RBS,
        "esc",
        &binding("RoleBinding", "esc", "Role", "secret-reader", "alice"),
    );
    assert_eq!(c, 403, "{o}");
    assert!(gone(RBS, "esc"));
    let (c, o) = put(
        "alice",
        CRBS,
        "esc",
        &binding(
            "ClusterRoleBinding",
            "esc",
            "ClusterRole",
            "cluster-admin",
            "alice",
        ),
    );
    assert_eq!(c, 403, "{o}");
    assert!(gone(CRBS, "esc"));

    // `escalate` on `roles/named`: a PUT to that URL may grant anything; a
    // POST of the same body (request name `""`) or a PUT elsewhere may not.
    let (c, o) = req_as(&a, "dave", Method::Post, ROLES, &role("named", "secrets"));
    assert_eq!(c, 403, "{o}");
    let (c, o) = put("dave", ROLES, "other", &role("other", "secrets"));
    assert_eq!(c, 403, "{o}");
    let (c, o) = put("dave", ROLES, "named", &role("named", "secrets"));
    assert_eq!(c, 201, "{o}");
}

/// Admission sees create-via-PUT as `CREATE`: `NamespaceLifecycle` refuses
/// new content in a terminating namespace (it lets updates through).
#[test]
fn create_on_update_admission_runs_as_create() {
    let cfg = AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true);
    let a = api().with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(cfg)),
    });
    let nss = "/api/v1/namespaces";
    for n in ["live", "dying"] {
        let (c, o) = req(
            &a,
            Method::Post,
            nss,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}}),
        );
        assert_eq!(c, 201, "{o}");
    }
    let lr = |ns: &str| format!("/api/v1/namespaces/{ns}/limitranges");
    // Existing object in the namespace before it starts terminating.
    assert_eq!(
        req(&a, Method::Post, &lr("dying"), &limit_range("old")).0,
        201
    );
    let (c, o) = req(&a, Method::Delete, &format!("{nss}/dying"), &Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["phase"], "Terminating");

    let (c, o) = req(
        &a,
        Method::Put,
        &format!("{}/new", lr("dying")),
        &limit_range("new"),
    );
    assert_eq!(c, 403, "{o}");
    assert!(msg(&o).contains("being terminated"), "{o}");
    // An update in the same namespace is still admitted.
    let (c, o) = req(
        &a,
        Method::Put,
        &format!("{}/old", lr("dying")),
        &limit_range("old"),
    );
    assert_eq!(c, 200, "{o}");
    // A missing namespace refuses the create as well.
    let (c, o) = req(
        &a,
        Method::Put,
        &format!("{}/x", lr("absent")),
        &limit_range("x"),
    );
    assert_eq!(c, 404, "{o}");
    assert!(msg(&o).contains("namespaces \"absent\" not found"), "{o}");
    // A live namespace: created.
    let (c, o) = req(
        &a,
        Method::Put,
        &format!("{}/x", lr("live")),
        &limit_range("x"),
    );
    assert_eq!(c, 201, "{o}");
}

/// Upstream `Store.Update` decides create-vs-update only on whether the
/// object exists, so a client `PUT` carrying a (stale) `resourceVersion`
/// for a missing object still creates it, with a fresh revision
/// (`kubectl replace -f` of a deleted object). Kinds without
/// `AllowCreateOnUpdate` stay `404`.
#[test]
fn put_with_resource_version_on_missing_object_creates() {
    let a = api();
    let mut s = svc("rv", "ClusterIP");
    s["metadata"]["resourceVersion"] = json!("12345");
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/rv"), &s);
    assert_eq!(c, 201, "{o}");
    assert_ne!(o["metadata"]["resourceVersion"], "12345", "{o}");
    assert!(
        is_default_service_ip(o["spec"]["clusterIP"].as_str().unwrap_or("")),
        "{o}"
    );
    let leases = "/apis/coordination.k8s.io/v1/namespaces/ns/leases";
    let (c, o) = req(
        &a,
        Method::Put,
        &format!("{leases}/l"),
        &json!({"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                "metadata": {"name": "l", "resourceVersion": "12345"},
                "spec": {"holderIdentity": "h"}}),
    );
    assert_eq!(c, 201, "{o}");
    // Existing object, stale revision: still a conflict.
    let mut stale = role("r", "configmaps");
    assert_eq!(req(&a, Method::Put, &format!("{ROLES}/r"), &stale).0, 201);
    stale["metadata"]["resourceVersion"] = json!("1");
    let (c, o) = req(&a, Method::Put, &format!("{ROLES}/r"), &stale);
    assert_eq!(c, 409, "{o}");
    let (c, o) = req(
        &a,
        Method::Put,
        "/api/v1/namespaces/ns/configmaps/m",
        &json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "m", "resourceVersion": "12345"}}),
    );
    assert_eq!(c, 404, "{o}");
}

/// Audit batch 3 LimitRange defaulting (A4) and validation (W11) run on the
/// create-via-PUT path just as on POST: `Container` `max` cascades into
/// `default` and `defaultRequest`, and an invalid `min > max` LimitRange is
/// rejected with `422 Invalid` before the `create` permission check runs.
#[test]
fn put_create_applies_limit_range_defaults_and_validation() {
    let a = api().with_authorizer(Rules(vec![
        ("system:admin", "*", "*", "*"),
        ("updater", "update", "limitranges", "*"),
        ("updater", "get", "limitranges", "*"),
    ]));
    // Defaulting: `max` cascades to `default` and `defaultRequest`.
    let body = json!({
        "apiVersion": "v1",
        "kind": "LimitRange",
        "metadata": {"name": "lr-def"},
        "spec": {"limits": [{"type": "Container", "max": {"cpu": "500m", "memory": "256Mi"}}]}
    });
    let (c, o) = req(&a, Method::Put, &format!("{LIMITS}/lr-def"), &body);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["limits"][0]["default"]["cpu"], "500m", "{o}");
    assert_eq!(o["spec"]["limits"][0]["default"]["memory"], "256Mi", "{o}");
    assert_eq!(
        o["spec"]["limits"][0]["defaultRequest"]["cpu"], "500m",
        "{o}"
    );
    assert_eq!(
        o["spec"]["limits"][0]["defaultRequest"]["memory"], "256Mi",
        "{o}"
    );
    let (c, got) = req(&a, Method::Get, &format!("{LIMITS}/lr-def"), &Value::Null);
    assert_eq!(c, 200, "{got}");
    assert_eq!(got["spec"]["limits"][0]["defaultRequest"]["cpu"], "500m");

    // Validation: `min > max` is 422 Invalid (and ordered ahead of `create`
    // authz, so an update-only caller sees 422 rather than 403).
    let invalid = json!({
        "apiVersion": "v1",
        "kind": "LimitRange",
        "metadata": {"name": "lr-bad"},
        "spec": {"limits": [{"type": "Container", "min": {"cpu": "1"}, "max": {"cpu": "500m"}}]}
    });
    let (c, o) = req_as(
        &a,
        "updater",
        Method::Put,
        &format!("{LIMITS}/lr-bad"),
        &invalid,
    );
    assert_eq!(c, 422, "{o}");
    assert_eq!(o["reason"], "Invalid", "{o}");
    assert!(
        msg(&o).contains("min value 1 is greater than max value 500m"),
        "{o}"
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{LIMITS}/lr-bad"), &Value::Null).0,
        404
    );
}

// ===========================================================================
// Audit round 2 W2-3 R3 regressions (Astra R1 review @ 7002ddbb)
// ===========================================================================

/// Allow-list authorizer over `(user, verb, resource, subresource, name)`
/// tuples (`"*"` matches anything).
struct SubRules(
    Vec<(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    )>,
);

impl Authorizer for SubRules {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        let m = |p: &str, v: &str| p == "*" || p == v;
        if self.0.iter().any(|(u, verb, res, sub, name)| {
            m(u, &a.identity.username)
                && m(verb, a.verb)
                && m(res, a.resource)
                && m(sub, a.subresource)
                && m(name, a.name)
        }) {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

/// Deterministic `KvStore` wrapper that injects a concurrent winning write
/// right before the caller's `ExpectRev::Absent` create write on `target_key`,
/// forcing a create-on-PUT collision without sleeps or threads.
pub(crate) struct RacingCreateStore {
    inner: MvccCacher,
    target_key: Vec<u8>,
    winner_payload: Bytes,
    /// Number of collisions to inject (`usize::MAX` = always collide by
    /// alternating create/delete so retry bounding is exercised).
    remaining_collisions: AtomicUsize,
    attempts: AtomicUsize,
    always_ping_pong: bool,
    /// When `true`, inject `winner_payload` on `ExpectRev::Exact(rev)` (an
    /// existing-object CAS race) instead of `ExpectRev::Absent` (a create race).
    on_exact: bool,
}

impl RacingCreateStore {
    pub(crate) fn single_collision(target_key: &str, winner_payload: Bytes) -> Self {
        Self {
            inner: MvccCacher::new(),
            target_key: target_key.as_bytes().to_vec(),
            winner_payload,
            remaining_collisions: AtomicUsize::new(1),
            attempts: AtomicUsize::new(0),
            always_ping_pong: false,
            on_exact: false,
        }
    }

    /// Deterministic CAS race store: starts with `initial_payload` stored at
    /// `target_key`, then on the first `ExpectRev::Exact(rev)` write for
    /// `target_key`, atomically overwrites it with `concurrent_payload` so the
    /// caller's CAS fails with `Conflict` and must retry against the winner.
    pub(crate) async fn single_cas_race(
        target_key: &str,
        initial_payload: Bytes,
        concurrent_payload: Bytes,
    ) -> (Self, u64) {
        let inner = MvccCacher::new();
        let outcome = inner
            .txn(TxnRequest {
                key: Bytes::copy_from_slice(target_key.as_bytes()),
                expect: ExpectRev::Absent,
                op: WriteOp::Put {
                    value: initial_payload,
                    ttl_secs: None,
                    rv_offset: None,
                },
                return_flags: TxnReturnFlags::default(),
            })
            .await
            .unwrap();
        let TxnOutcome::Committed { rev, .. } = outcome else {
            panic!("seed initial_payload failed");
        };
        (
            Self {
                inner,
                target_key: target_key.as_bytes().to_vec(),
                winner_payload: concurrent_payload,
                remaining_collisions: AtomicUsize::new(1),
                attempts: AtomicUsize::new(0),
                always_ping_pong: false,
                on_exact: true,
            },
            rev.get(),
        )
    }

    fn perpetual_collision(target_key: &str, winner_payload: Bytes) -> Self {
        Self {
            inner: MvccCacher::new(),
            target_key: target_key.as_bytes().to_vec(),
            winner_payload,
            remaining_collisions: AtomicUsize::new(usize::MAX),
            attempts: AtomicUsize::new(0),
            always_ping_pong: true,
            on_exact: false,
        }
    }

    async fn maybe_inject(&self, key: &[u8], expect: ExpectRev) {
        if key != self.target_key.as_slice() {
            return;
        }
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.always_ping_pong {
            // Force every attempt to fail CAS: if caller expects Absent, create
            // the key first; if caller expects Exact(rev), overwrite it first.
            let cur = self.inner.get(key, None).await.unwrap().0;
            match expect {
                ExpectRev::Absent if cur.is_none() => {
                    drop(
                        self.inner
                            .txn(TxnRequest {
                                key: Bytes::copy_from_slice(key),
                                expect: ExpectRev::Absent,
                                op: WriteOp::Put {
                                    value: self.winner_payload.clone(),
                                    ttl_secs: None,
                                    rv_offset: None,
                                },
                                return_flags: TxnReturnFlags::default(),
                            })
                            .await
                            .unwrap(),
                    );
                }
                ExpectRev::Exact(rev) => {
                    drop(
                        self.inner
                            .txn(TxnRequest {
                                key: Bytes::copy_from_slice(key),
                                expect: ExpectRev::Exact(rev),
                                op: WriteOp::Delete,
                                return_flags: TxnReturnFlags::default(),
                            })
                            .await
                            .unwrap(),
                    );
                }
                _ => {}
            }
            return;
        }
        let matched = if self.on_exact {
            matches!(expect, ExpectRev::Exact(_))
        } else {
            matches!(expect, ExpectRev::Absent)
        };
        if matched {
            let mut cur = self.remaining_collisions.load(Ordering::SeqCst);
            let mut triggered = false;
            while cur > 0 {
                match self.remaining_collisions.compare_exchange(
                    cur,
                    cur - 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => {
                        triggered = true;
                        break;
                    }
                    Err(actual) => cur = actual,
                }
            }
            if triggered {
                let outcome = self
                    .inner
                    .txn(TxnRequest {
                        key: Bytes::copy_from_slice(key),
                        expect,
                        op: WriteOp::Put {
                            value: self.winner_payload.clone(),
                            ttl_secs: None,
                            rv_offset: None,
                        },
                        return_flags: TxnReturnFlags::default(),
                    })
                    .await
                    .unwrap();
                assert!(matches!(outcome, TxnOutcome::Committed { .. }));
            }
        }
    }
}

impl KvStore for RacingCreateStore {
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

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.inner.get(key, at).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.inner.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.maybe_inject(&req.key, req.expect).await;
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        if let Some(first) = req.ops.first() {
            self.maybe_inject(&first.key, first.expect).await;
        }
        self.inner.batch_txn(req).await
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

type AdmitEvent = (&'static str, AdmissionOperation, String, bool);
type AdmitLog = Arc<Mutex<Vec<AdmitEvent>>>;

/// Records every admission call (`phase`, `operation`, `subresource`, `has_old`)
/// and optionally stamps a create-only label during `CREATE` mutation so tests
/// can prove retry starts from the original pristine input.
#[derive(Clone, Default)]
struct RecordingPlugin {
    log: AdmitLog,
    stamp_create_only_label: bool,
}

impl AdmissionPlugin for RecordingPlugin {
    fn admit(
        &self,
        attrs: &AdmissionAttributes,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        self.log.lock().unwrap().push((
            "mutate",
            attrs.operation,
            attrs
                .subresource
                .as_ref()
                .map(|s| s.as_str().to_owned())
                .unwrap_or_default(),
            old.is_some(),
        ));
        if self.stamp_create_only_label && attrs.operation == AdmissionOperation::Create {
            match obj {
                AdmissionObject::Other(m) => {
                    m.metadata
                        .labels
                        .get_or_insert_with(Default::default)
                        .insert("create-only-leak".to_owned(), "yes".to_owned());
                }
                AdmissionObject::Service(s) => {
                    s.metadata
                        .labels
                        .get_or_insert_with(Default::default)
                        .insert("create-only-leak".to_owned(), "yes".to_owned());
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn validate(
        &self,
        attrs: &AdmissionAttributes,
        _obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        self.log.lock().unwrap().push((
            "validate",
            attrs.operation,
            attrs
                .subresource
                .as_ref()
                .map(|s| s.as_str().to_owned())
                .unwrap_or_default(),
            old.is_some(),
        ));
        Ok(())
    }
}

/// P0: `PUT` carrying a `metadata.uid` enforces the storage UID precondition
/// (`registry/rest/update.go:202` -> `storage/etcd3/store.go:510`) before
/// admission, RV parsing, and creation — for both create-on-PUT kinds and
/// existing objects of ordinary kinds.
#[test]
fn r3_p0_put_uid_precondition_enforced_before_rv_admission_and_create() {
    let cfg = AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true);
    let a = api().with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(cfg)),
    });
    assert_eq!(
        req(
            &a,
            Method::Post,
            "/api/v1/namespaces",
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ns"}})
        )
        .0,
        201
    );

    let fake_uid = "11111111-1111-1111-1111-111111111111";
    let ep_url = "/api/v1/namespaces/ns/endpoints/x";

    // 1. Absent create-on-PUT kind with UID + numeric RV -> 409 Conflict, nothing created.
    let (c, o) = req(
        &a,
        Method::Put,
        ep_url,
        &json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {"name": "x", "uid": fake_uid, "resourceVersion": "12345"}
        }),
    );
    assert_eq!(c, 409, "absent Endpoints with UID must return 409: {o}");
    assert_eq!(o["reason"], "Conflict", "{o}");
    assert_eq!(o["details"]["kind"], "endpoints", "{o}");
    assert_eq!(o["details"]["name"], "x", "{o}");
    assert_eq!(
        msg(&o),
        format!(
            "Operation cannot be fulfilled on endpoints \"x\": StorageError: invalid object, Code: 4, Key: /registry/services/endpoints/ns/x, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: {fake_uid}, UID in object meta: "
        ),
        "{o}"
    );
    assert_eq!(req(&a, Method::Get, ep_url, &Value::Null).0, 404);

    // 2. Absent create-on-PUT kind with UID + malformed RV -> 409 before RV parse.
    let (c, o) = req(
        &a,
        Method::Put,
        ep_url,
        &json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {"name": "x", "uid": fake_uid, "resourceVersion": "bad"}
        }),
    );
    assert_eq!(c, 409, "UID precondition must precede RV parse: {o}");

    // 3. Absent create-on-PUT kind in missing namespace -> 409 BEFORE NamespaceLifecycle admission (404).
    let (c, o) = req(
        &a,
        Method::Put,
        "/api/v1/namespaces/no-such-ns/limitranges/lr",
        &json!({
            "apiVersion": "v1",
            "kind": "LimitRange",
            "metadata": {"name": "lr", "uid": fake_uid},
            "spec": {"limits": [{"type": "Container", "default": {"cpu": "100m"}}]}
        }),
    );
    assert_eq!(
        c, 409,
        "UID precondition must precede NamespaceLifecycle admission: {o}"
    );

    // 4. Absent Service /status with UID -> 409 Conflict, nothing created.
    let (c, o) = req(
        &a,
        Method::Put,
        &format!("{SVCS}/st-uid/status"),
        &json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "st-uid", "uid": fake_uid},
            "spec": {"ports": [{"port": 80}]}
        }),
    );
    assert_eq!(c, 409, "absent Service /status with UID must 409: {o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/st-uid"), &Value::Null).0,
        404
    );

    // 5. Absent ordinary (non-create-on-PUT) kind with UID -> 404 NotFound (ignoreNotFound=false).
    let (c, o) = req(
        &a,
        Method::Put,
        "/api/v1/namespaces/ns/configmaps/absent-cm",
        &json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "absent-cm", "uid": fake_uid}
        }),
    );
    assert_eq!(c, 404, "absent ConfigMap must stay 404: {o}");

    // 6. Existing create-on-PUT kind (Endpoints) with mismatched UID -> 409 Conflict.
    let (c, created_ep) = req(
        &a,
        Method::Put,
        ep_url,
        &json!({"apiVersion": "v1", "kind": "Endpoints", "metadata": {"name": "x"}}),
    );
    assert_eq!(c, 201, "{created_ep}");
    let real_ep_uid = created_ep["metadata"]["uid"].as_str().unwrap().to_owned();
    let (c, o) = req(
        &a,
        Method::Put,
        ep_url,
        &json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {"name": "x", "uid": fake_uid, "labels": {"stale": "yes"}}
        }),
    );
    assert_eq!(c, 409, "existing Endpoints wrong UID must 409: {o}");
    assert_eq!(
        msg(&o),
        format!(
            "Operation cannot be fulfilled on endpoints \"x\": StorageError: invalid object, Code: 4, Key: /registry/services/endpoints/ns/x, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: {fake_uid}, UID in object meta: {real_ep_uid}"
        ),
        "{o}"
    );
    // Matching UID succeeds.
    let (c, o) = req(
        &a,
        Method::Put,
        ep_url,
        &json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {"name": "x", "uid": real_ep_uid, "labels": {"fresh": "yes"}}
        }),
    );
    assert_eq!(c, 200, "matching UID must succeed: {o}");

    // 7. Existing ordinary kind (ConfigMap) with mismatched UID + malformed RV -> 409 before RV parse.
    let cm_url = "/api/v1/namespaces/ns/configmaps/m";
    let (c, created_cm) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/ns/configmaps",
        &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "m"}, "data": {"k": "v"}}),
    );
    assert_eq!(c, 201, "{created_cm}");
    let real_cm_uid = created_cm["metadata"]["uid"].as_str().unwrap().to_owned();
    let (c, o) = req(
        &a,
        Method::Put,
        cm_url,
        &json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "m", "uid": fake_uid, "resourceVersion": "bad"}
        }),
    );
    assert_eq!(
        c, 409,
        "existing ConfigMap wrong UID must 409 before RV parse: {o}"
    );
    assert_eq!(
        msg(&o),
        format!(
            "Operation cannot be fulfilled on configmaps \"m\": StorageError: invalid object, Code: 4, Key: /registry/configmaps/ns/m, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: {fake_uid}, UID in object meta: {real_cm_uid}"
        ),
        "{o}"
    );
    // Matching UID updates cleanly.
    let (c, o) = req(
        &a,
        Method::Put,
        cm_url,
        &json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "m", "uid": real_cm_uid},
            "data": {"k": "v2"}
        }),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["data"]["k"], "v2");
}

/// P1-1: When two writers concurrently PUT a missing create-on-PUT object and
/// collide on the `ExpectRev::Absent` create write, the loser retries from its
/// original pristine input against the winner, runs UPDATE admission, and
/// returns `200` (upstream `GuaranteedUpdate`, `storage/etcd3/store.go:617`).
#[test]
fn r3_p1_1_concurrent_put_create_collision_retries_as_update() {
    // Prepare a valid stored protobuf Endpoints payload as the concurrent winner.
    let seed = api();
    let (c, winner) = req(
        &seed,
        Method::Put,
        "/api/v1/namespaces/ns/endpoints/race-ep",
        &json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {"name": "race-ep", "labels": {"who": "winner"}}
        }),
    );
    assert_eq!(c, 201, "{winner}");
    let winner_uid = winner["metadata"]["uid"].as_str().unwrap().to_owned();
    let winner_bytes = rk_dst::block_on(
        seed.store()
            .get(b"/registry/services/endpoints/ns/race-ep", None),
    )
    .unwrap()
    .0
    .unwrap()
    .value;

    // 1. Unconditional PUT colliding on create -> retries against winner, runs UPDATE admission, returns 200.
    // Call `ApiPipeline::update_put` directly on `RacingCreateStore` so the test
    // binary does not monomorphize all 44 `RestRequest` kinds for the mock store.
    let admin = Identity::new("system:admin").with_group("system:masters");
    let w = WriteOpts::new(&admin, false);
    let plugin = RecordingPlugin {
        log: Arc::new(Mutex::new(Vec::new())),
        stamp_create_only_label: true,
    };
    let log = Arc::clone(&plugin.log);
    let store = RacingCreateStore::single_collision(
        "/registry/services/endpoints/ns/race-ep",
        winner_bytes.clone(),
    );
    let raced = ApiPipeline::new(store).with_admission_plugin(Arc::new(plugin));
    let mut labels = std::collections::BTreeMap::new();
    labels.insert("who".to_owned(), "loser".to_owned());
    let ep_req = Endpoints {
        metadata: ObjectMeta {
            name: "race-ep".to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        ..Endpoints::default()
    };
    let (out, created) = rk_dst::block_on(raced.update_put::<Endpoints>(
        "ns",
        "race-ep",
        ep_req,
        UpdateMode::Main,
        &w,
    ))
    .expect("create-on-PUT collision must retry as UPDATE and succeed");
    assert!(
        !created,
        "create-on-PUT collision must retry as UPDATE (created=false -> HTTP 200)"
    );
    assert_eq!(
        out.metadata.uid, winner_uid,
        "retry must update the winning object's UID"
    );
    let out_labels = out.metadata.labels.as_ref().expect("labels");
    assert_eq!(out_labels.get("who").map(String::as_str), Some("loser"));
    assert!(
        !out_labels.contains_key("create-only-leak"),
        "retry must start from original pristine input, not attempt-1 create mutation"
    );
    let events = log.lock().unwrap().clone();
    assert_eq!(
        events,
        vec![
            ("mutate", AdmissionOperation::Create, String::new(), false),
            ("validate", AdmissionOperation::Create, String::new(), false),
            ("mutate", AdmissionOperation::Update, String::new(), true),
            ("validate", AdmissionOperation::Update, String::new(), true),
        ],
        "expected CREATE admission on attempt 1 then UPDATE admission on retry"
    );

    // 2. Versioned PUT (`resourceVersion: "12345"`) colliding on create -> retry sees RV mismatch -> 409 modified (not AlreadyExists).
    let store = RacingCreateStore::single_collision(
        "/registry/services/endpoints/ns/race-ep",
        winner_bytes.clone(),
    );
    let raced = ApiPipeline::new(store);
    let ep_rv = Endpoints {
        metadata: ObjectMeta {
            name: "race-ep".to_owned(),
            resource_version: "12345".to_owned(),
            ..ObjectMeta::default()
        },
        ..Endpoints::default()
    };
    let err = rk_dst::block_on(raced.update_put::<Endpoints>(
        "ns",
        "race-ep",
        ep_rv,
        UpdateMode::Main,
        &w,
    ))
    .unwrap_err();
    assert_eq!(err.code(), 409, "{}", err.message());
    assert_eq!(err.reason(), "Conflict", "{}", err.message());
    assert!(
        err.message().contains("the object has been modified"),
        "versioned collision must report Conflict modified, not AlreadyExists: {}",
        err.message()
    );

    // 3. Lease (`AllowUnconditionalUpdate == false`) colliding on create -> retry returns 422 Invalid.
    let (c, _) = req(
        &seed,
        Method::Put,
        "/apis/coordination.k8s.io/v1/namespaces/ns/leases/race-lease",
        &json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {"name": "race-lease"},
            "spec": {"holderIdentity": "w1"}
        }),
    );
    assert_eq!(c, 201);
    let lease_bytes = rk_dst::block_on(seed.store().get(b"/registry/leases/ns/race-lease", None))
        .unwrap()
        .0
        .unwrap()
        .value;
    let store = RacingCreateStore::single_collision("/registry/leases/ns/race-lease", lease_bytes);
    let raced = ApiPipeline::new(store);
    let lease_req = Lease {
        metadata: ObjectMeta {
            name: "race-lease".to_owned(),
            ..ObjectMeta::default()
        },
        spec: LeaseSpec {
            holder_identity: Some("w2".to_owned()),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    };
    let err = rk_dst::block_on(raced.update_put::<Lease>(
        "ns",
        "race-lease",
        lease_req,
        UpdateMode::Main,
        &w,
    ))
    .unwrap_err();
    assert_eq!(
        err.code(),
        422,
        "Lease create collision must retry and fail 422 (RV required for update): {}",
        err.message()
    );
    assert_eq!(err.reason(), "Invalid", "{}", err.message());

    // 4. Perpetual collisions retry until the request deadline like upstream
    //    `GuaranteedUpdate` (F-308): the 1024-round backstop ends them with
    //    upstream's 504 Timeout.
    let store = RacingCreateStore::perpetual_collision(
        "/registry/services/endpoints/ns/race-ep",
        winner_bytes,
    );
    let raced = ApiPipeline::new(store);
    let ep_empty = Endpoints {
        metadata: ObjectMeta {
            name: "race-ep".to_owned(),
            ..ObjectMeta::default()
        },
        ..Endpoints::default()
    };
    let err = rk_dst::block_on(raced.update_put::<Endpoints>(
        "ns",
        "race-ep",
        ep_empty,
        UpdateMode::Main,
        &w,
    ))
    .unwrap_err();
    assert_eq!(
        err.code(),
        504,
        "retry exhaustion must return upstream's 504: {}",
        err.message()
    );
    assert_eq!(err.reason(), "Timeout", "{}", err.message());
    assert_eq!(
        raced.store().attempts.load(Ordering::SeqCst),
        1024,
        "GuaranteedUpdate loop ends at the 1024-round backstop"
    );
}

/// P2-a: `PUT services/<name>/status` on a missing Service creates it like
/// upstream (`service/storage/storage.go:106`): Service create strategy clears
/// submitted status, skips ClusterIP / NodePort allocation, and carries
/// `subresource = "status"` through create authorization, admission, and field
/// management; returns `201` then `GET` `200`.
#[test]
fn r3_p2_a_put_missing_service_status_creates_without_allocation() {
    let plugin = RecordingPlugin::default();
    let log = Arc::clone(&plugin.log);
    let a = api()
        .with_admission_plugin(Arc::new(plugin))
        .with_authorizer(SubRules(vec![
            ("system:admin", "*", "*", "*", "*"),
            // `main-creator` has `update` on `services/status` and `create` ONLY on `services` (sub="").
            ("main-creator", "update", "services", "status", "*"),
            ("main-creator", "create", "services", "", "*"),
            // `status-creator` has `update` + `create` on `services/status`.
            ("status-creator", "update", "services", "status", "*"),
            ("status-creator", "create", "services", "status", "*"),
        ]));

    // 1. Caller missing `create` on `services/status` is forbidden (403); invalid body is 422 first.
    let (c, o) = req_as(
        &a,
        "main-creator",
        Method::Put,
        &format!("{SVCS}/bad/status"),
        &json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "bad"},
            "spec": {"type": "ClusterIP"}
        }),
    );
    assert_eq!(c, 422, "validation must run before create authz: {o}");

    let body = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "st", "labels": {"from": "status"}},
        "spec": {"type": "NodePort", "ports": [{"port": 80}]},
        "status": {"loadBalancer": {"ingress": [{"ip": "1.2.3.4"}]}}
    });
    let (c, o) = req_as(
        &a,
        "main-creator",
        Method::Put,
        &format!("{SVCS}/st/status"),
        &body,
    );
    assert_eq!(c, 403, "create authz must carry subresource=status: {o}");
    assert!(
        msg(&o).contains("cannot create resource \"services/status\""),
        "{o}"
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/st"), &Value::Null).0,
        404
    );

    // 2. Authorized caller creates via `/status`: 201, cleared status, NO ClusterIP/NodePort,
    // `subresource: "status"` in admission and managedFields.
    log.lock().unwrap().clear();
    let (c, created) = req_as(
        &a,
        "status-creator",
        Method::Put,
        &format!("{SVCS}/st/status?fieldManager=st-mgr"),
        &body,
    );
    assert_eq!(
        c, 201,
        "PUT missing services/st/status must create (201): {created}"
    );
    assert!(
        created["spec"]
            .get("clusterIP")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty(),
        "Service /status create must NOT allocate ClusterIP: {created}"
    );
    assert!(
        created["spec"]
            .get("clusterIPs")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty),
        "Service /status create must NOT allocate clusterIPs: {created}"
    );
    assert!(
        created["spec"]["ports"][0]
            .get("nodePort")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            == 0,
        "Service /status create must NOT allocate NodePort: {created}"
    );
    assert!(
        created["status"]["loadBalancer"]
            .get("ingress")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty),
        "Service create strategy must clear submitted status: {created}"
    );
    let mf = created["metadata"]["managedFields"]
        .as_array()
        .expect("managedFields");
    assert!(
        mf.iter()
            .any(|e| e["manager"] == "st-mgr" && e["subresource"] == "status"),
        "field management must record subresource=status: {created}"
    );
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            (
                "mutate",
                AdmissionOperation::Create,
                "status".to_owned(),
                false
            ),
            (
                "validate",
                AdmissionOperation::Create,
                "status".to_owned(),
                false
            ),
        ],
        "admission must see CREATE with subresource=status"
    );

    // 3. GET returns 200 with the same unallocated Service.
    let (c, got) = req(&a, Method::Get, &format!("{SVCS}/st"), &Value::Null);
    assert_eq!(c, 200, "{got}");
    assert_eq!(got["metadata"]["uid"], created["metadata"]["uid"]);
    assert!(
        got["spec"]
            .get("clusterIP")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty(),
        "{got}"
    );

    // 4. Pool is untouched: a normal POST NodePort Service still receives a ClusterIP and NodePort.
    let mut normal_req = svc("normal", "NodePort");
    normal_req["spec"]["clusterIP"] = json!("10.96.0.1");
    normal_req["spec"]["ports"][0]["nodePort"] = json!(30000);
    let (c, normal) = req(&a, Method::Post, SVCS, &normal_req);
    assert_eq!(c, 201, "{normal}");
    assert_eq!(normal["spec"]["clusterIP"], "10.96.0.1", "{normal}");
    assert_eq!(normal["spec"]["ports"][0]["nodePort"], 30000, "{normal}");
}

/// P2-b: A malformed `metadata.resourceVersion` on PUT returns upstream's `500`
/// with an empty `reason` (`strconv.ParseUint` propagated via
/// `responsewriters/status.go:60`), and key existence is checked first so a
/// missing non-create-on-update kind returns `404` (`store.go:705`).
#[test]
fn r3_p2_b_malformed_rv_returns_500_empty_reason_and_checks_existence_first() {
    let a = api();
    let ep_url = "/api/v1/namespaces/ns/endpoints/bad-rv";

    // 1. Missing create-on-update kind with malformed RV -> 500 with empty reason.
    let (c, o) = req(
        &a,
        Method::Put,
        ep_url,
        &json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {"name": "bad-rv", "resourceVersion": "bad"}
        }),
    );
    assert_eq!(c, 500, "malformed RV on PUT must return 500: {o}");
    assert_eq!(
        o.get("reason").and_then(Value::as_str).unwrap_or(""),
        "",
        "reason must be empty: {o}"
    );
    assert_eq!(
        msg(&o),
        r#"strconv.ParseUint: parsing "bad": invalid syntax"#,
        "{o}"
    );

    // 2. Overflowing RV -> 500 with empty reason.
    let (c, o) = req(
        &a,
        Method::Put,
        ep_url,
        &json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {"name": "bad-rv", "resourceVersion": "99999999999999999999999999"}
        }),
    );
    assert_eq!(c, 500, "{o}");
    assert_eq!(o.get("reason").and_then(Value::as_str).unwrap_or(""), "");
    assert_eq!(
        msg(&o),
        r#"strconv.ParseUint: parsing "99999999999999999999999999": value out of range"#,
        "{o}"
    );

    // 3. Missing non-create-on-update kind (ConfigMap) with bad RV -> 404 before parsing.
    let (c, o) = req(
        &a,
        Method::Put,
        "/api/v1/namespaces/ns/configmaps/missing-bad-rv",
        &json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "missing-bad-rv", "resourceVersion": "bad"}
        }),
    );
    assert_eq!(
        c, 404,
        "missing ConfigMap with bad RV must return 404 before RV parse: {o}"
    );
    assert_eq!(o["reason"], "NotFound", "{o}");

    // 4. Existing ConfigMap with bad RV -> 500 with empty reason.
    assert_eq!(
        req(
            &a,
            Method::Post,
            "/api/v1/namespaces/ns/configmaps",
            &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "exists"}})
        )
        .0,
        201
    );
    let (c, o) = req(
        &a,
        Method::Put,
        "/api/v1/namespaces/ns/configmaps/exists",
        &json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "exists", "resourceVersion": "bad"}
        }),
    );
    assert_eq!(c, 500, "{o}");
    assert_eq!(o.get("reason").and_then(Value::as_str).unwrap_or(""), "");
    assert_eq!(
        msg(&o),
        r#"strconv.ParseUint: parsing "bad": invalid syntax"#,
        "{o}"
    );
}

/// P2-c: Dry-run create-via-PUT echoes the supplied numeric `resourceVersion`
/// (`rest/meta.go:30`, `registry/generic/registry/dryrun.go:101`) while
/// persisting nothing.
#[test]
fn r3_p2_c_dry_run_create_via_put_echoes_numeric_rv() {
    let a = api();
    let ep_url = "/api/v1/namespaces/ns/endpoints/dry-rv";
    let (c, o) = req(
        &a,
        Method::Put,
        &format!("{ep_url}?dryRun=All"),
        &json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {"name": "dry-rv", "resourceVersion": "12345"}
        }),
    );
    assert_eq!(c, 201, "{o}");
    assert_eq!(
        o["metadata"]["resourceVersion"], "12345",
        "dry-run create-via-PUT must echo supplied numeric RV: {o}"
    );
    assert_eq!(req(&a, Method::Get, ep_url, &Value::Null).0, 404);
}

/// P2-d: A PUT body with `generateName` only (empty `metadata.name`) returns
/// upstream's exact `400 BadRequest` message from `handlers/namer.go:69` and
/// `handlers/rest.go:273`.
#[test]
fn r3_p2_d_generate_name_only_body_gives_undeterminable_name_error() {
    let a = api();
    let ep_url = "/api/v1/namespaces/ns/endpoints/x";
    for meta in [json!({"generateName": "x-"}), json!({})] {
        let (c, o) = req(
            &a,
            Method::Put,
            ep_url,
            &json!({"apiVersion": "v1", "kind": "Endpoints", "metadata": meta}),
        );
        assert_eq!(c, 400, "{o}");
        assert_eq!(o["reason"], "BadRequest", "{o}");
        assert_eq!(
            msg(&o),
            "the name of the object (x based on URL) was undeterminable: name must be provided",
            "{o}"
        );
    }
    // Non-empty mismatched name keeps the mismatch message.
    let (c, o) = req(
        &a,
        Method::Put,
        ep_url,
        &json!({"apiVersion": "v1", "kind": "Endpoints", "metadata": {"name": "y"}}),
    );
    assert_eq!(c, 400, "{o}");
    assert_eq!(
        msg(&o),
        "the name of the object (y) does not match the name on the URL (x)",
        "{o}"
    );
}

/// `leaseStrategy.PrepareForCreate` / `PrepareForUpdate`: the gate
/// `CoordinatedLeaderElection` is off by default, so new uses of `strategy`
/// and `preferredHolder` are dropped before validation and each stored one
/// stays writable on its own.
#[test]
fn lease_drops_coordinated_leader_election_fields() {
    let a = api();
    let leases = "/apis/coordination.k8s.io/v1/namespaces/ns/leases";
    let lease = |name: &str, spec: Value| {
        json!({"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
               "metadata": {"name": name}, "spec": spec})
    };
    let plain = json!({"holderIdentity": "h"});
    let both = json!({"holderIdentity": "h", "strategy": "OldestEmulationVersion",
                      "preferredHolder": "p"});

    // POST and create-via-PUT. The last two specs would fail validation if
    // the fields were still set.
    for (i, spec) in [
        both.clone(),
        json!({"holderIdentity": "h", "preferredHolder": "p"}),
        json!({"holderIdentity": "h", "strategy": "Unknown"}),
    ]
    .into_iter()
    .enumerate()
    {
        let (post, put) = (format!("post-{i}"), format!("put-{i}"));
        let (c, o) = req(&a, Method::Post, leases, &lease(&post, spec.clone()));
        assert_eq!((c, &o["spec"]), (201, &plain), "{o}");
        let path = format!("{leases}/{put}");
        let (c, o) = req(&a, Method::Put, &path, &lease(&put, spec));
        assert_eq!((c, &o["spec"]), (201, &plain), "{o}");
    }

    let path = format!("{leases}/post-0");
    let update = |spec: &Value| {
        let (c, mut o) = req(&a, Method::Get, &path, &Value::Null);
        assert_eq!(c, 200, "{o}");
        o["spec"] = spec.clone();
        req(&a, Method::Put, &path, &o)
    };
    let store = |strategy: Option<&str>, holder: Option<&str>| {
        let key = rk_apiserver::registry::LEASES.key("ns", "post-0");
        edit_stored(&a, key, |l: &mut Lease| {
            l.spec.strategy = strategy.map(str::to_owned);
            l.spec.preferred_holder = holder.map(str::to_owned);
        });
    };

    // Neither field stored: both are dropped.
    let (c, o) = update(&both);
    assert_eq!((c, &o["spec"]), (200, &plain), "{o}");

    // Only `strategy` stored: it can change, `preferredHolder` is dropped.
    store(Some("OldestEmulationVersion"), None);
    let (c, o) = update(&json!({"holderIdentity": "h", "strategy": "example.com/s",
                                "preferredHolder": "p"}));
    let want = json!({"holderIdentity": "h", "strategy": "example.com/s"});
    assert_eq!((c, &o["spec"]), (200, &want), "{o}");

    // Both stored: both can change, and are still validated.
    store(Some("OldestEmulationVersion"), Some("old"));
    let (c, o) = update(&both);
    assert_eq!((c, &o["spec"]), (200, &both), "{o}");
    let (c, o) = update(&json!({"holderIdentity": "h", "strategy": "Unknown"}));
    assert_eq!(c, 422, "{o}");

    // Both can be removed, and then not set again.
    let (c, o) = update(&plain);
    assert_eq!((c, &o["spec"]), (200, &plain), "{o}");
    let (c, o) = update(&both);
    assert_eq!((c, &o["spec"]), (200, &plain), "{o}");
}
