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

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_apiserver::{ApiPipeline, Authorizer, AuthzAttributes, Decision, PipelineConfig};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_as, json_of};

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
    assert_eq!(o["spec"]["clusterIP"], "10.96.0.1", "{o}");
    assert_eq!(o["spec"]["clusterIPs"], json!(["10.96.0.1"]));
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30000, "{o}");
    // Both values are now held.
    let mut dup = svc("dup", "NodePort");
    dup["spec"]["clusterIP"] = json!("10.96.0.1");
    let (c, o) = req(&a, Method::Post, SVCS, &dup);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("provided IP is already allocated"), "{o}");
    let mut dup = svc("dup", "NodePort");
    dup["spec"]["ports"][0]["nodePort"] = json!(30000);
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
    again["spec"]["clusterIP"] = json!("10.96.0.1");
    again["spec"]["ports"][0]["nodePort"] = json!(30000);
    let (c, o) = req(&a, Method::Post, SVCS, &again);
    assert_eq!(c, 201, "{o}");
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
    assert_eq!(o["spec"]["clusterIP"], "10.96.0.1", "{o}");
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
