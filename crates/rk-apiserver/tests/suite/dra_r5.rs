//! Regression tests for the `rk-scheduler-preemption-dra` R5 review findings
//! on the `resource.k8s.io/v1` endpoints (upstream v1.37.3
//! `pkg/apis/resource/v1/defaults.go`, `pkg/apis/resource/validation`,
//! `pkg/registry/resource/**/strategy.go` and `pkg/registry/resource/utils.go`):
//!
//! * 14: the admin-access namespace label on claim / template create and on
//!   newly granted admin access in claim status;
//! * 15: `resourceclaims/binding` and per-driver `resourceclaims/driver`
//!   authorization of `/status` writes;
//! * 16: CEL selector compilation and cost limit, node selector content;
//! * 17: device status conditions and interface addresses;
//! * 18: consumable-capacity request policies;
//! * 19: template metadata allow-list, full object-meta validation on update;
//! * 20: v1 defaults, disabled-gate field drops and deallocated-device
//!   pruning, checked on the returned objects.
//!
//! Every rejected request is checked for the exact cause: its `reason` (the
//! cause type clients match on), its `field` and a fragment of the upstream
//! message, through the REST layer.

use rk_apiserver::auth::{Authorizer, AuthzAttributes, Decision};
use rk_client_api::Identity;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call_as, json_of};
use crate::dra_r4::{
    Api, CLAIMS, CLASSES, NS, SLICES, TEMPLATES, api, claim, class, many, slice, template,
};
use crate::r4::req;

/// A cause type (`StatusCause.reason`).
#[derive(Clone, Copy, Debug)]
enum T {
    Invalid,
    Required,
    Forbidden,
    Duplicate,
    NotSupported,
    TooLong,
    TooMany,
    Internal,
}

impl T {
    const fn reason(self) -> &'static str {
        match self {
            Self::Invalid => "FieldValueInvalid",
            Self::Required => "FieldValueRequired",
            Self::Forbidden => "FieldValueForbidden",
            Self::Duplicate => "FieldValueDuplicate",
            Self::NotSupported => "FieldValueNotSupported",
            Self::TooLong => "FieldValueTooLong",
            Self::TooMany => "FieldValueTooMany",
            Self::Internal => "InternalError",
        }
    }
}

/// Whether `o` is a `422` `Status` carrying a cause of type `t` at exactly
/// `field` whose message contains `fragment`.
fn has_cause(code: u16, o: &Value, t: T, field: &str, fragment: &str) -> bool {
    code == 422
        && o["reason"] == "Invalid"
        && o["details"]["causes"].as_array().is_some_and(|causes| {
            causes.iter().any(|c| {
                c["reason"] == t.reason()
                    && c["field"] == field
                    && c["message"].as_str().is_some_and(|m| m.contains(fragment))
            })
        })
}

#[track_caller]
fn assert_cause(code: u16, o: &Value, t: T, field: &str, fragment: &str) {
    assert!(
        has_cause(code, o, t, field, fragment),
        "expected 422 with a {} cause at {field}: ...{fragment}..., got {code}: {o}",
        t.reason()
    );
}

/// Named negative cases; every case that is not rejected with its expected
/// cause is reported at the end.
struct Cases<'a> {
    api: &'a Api,
    seq: usize,
    failures: Vec<String>,
}

impl<'a> Cases<'a> {
    fn new(api: &'a Api) -> Self {
        Self {
            api,
            seq: 0,
            failures: Vec::new(),
        }
    }

    fn check(&mut self, case: &str, code: u16, o: &Value, t: T, field: &str, fragment: &str) {
        if !has_cause(code, o, t, field, fragment) {
            self.failures.push(format!(
                "{case}: expected 422 {} {field}: ...{fragment}..., got {code}: {o}",
                t.reason()
            ));
        }
    }

    /// POSTs `make(<fresh name>)` after `edit` and expects the cause.
    #[allow(clippy::too_many_arguments)]
    fn post(
        &mut self,
        case: &str,
        url: &str,
        make: fn(&str) -> Value,
        t: T,
        field: &str,
        fragment: &str,
        edit: impl FnOnce(&mut Value),
    ) {
        self.seq += 1;
        let mut obj = make(&format!("case-{}", self.seq));
        edit(&mut obj);
        let (code, o) = req(self.api, Method::Post, url, obj);
        self.check(case, code, &o, t, field, fragment);
    }

    #[track_caller]
    fn finish(self) {
        assert!(
            self.failures.is_empty(),
            "{} case(s) not rejected as expected:\n{}",
            self.failures.len(),
            self.failures.join("\n")
        );
    }
}

fn admin() -> Identity {
    Identity::new("system:admin").with_group("system:masters")
}

fn send(a: &Api, id: &Identity, m: Method, target: &str, body: &Value) -> (u16, Value) {
    let raw = serde_json::to_vec(body).unwrap();
    let ct = if m == Method::Patch {
        "application/merge-patch+json"
    } else {
        "application/json"
    };
    json_of(call_as(a, id, m, target, &raw, ct))
}

fn namespace(a: &Api, name: &str, labels: Value) {
    let (c, o) = req(
        a,
        Method::Post,
        "/api/v1/namespaces",
        json!({"apiVersion": "v1", "kind": "Namespace",
               "metadata": {"name": name, "labels": labels}}),
    );
    assert_eq!(c, 201, "{o}");
}

fn label_namespace(a: &Api, name: &str, value: Value) {
    let (c, o) = req(
        a,
        Method::Patch,
        &format!("/api/v1/namespaces/{name}"),
        json!({"metadata": {"labels": {"resource.kubernetes.io/admin-access": value}}}),
    );
    assert_eq!(c, 200, "{o}");
}

/// A claim with one plain `exactly` request named `gpu`.
fn simple_claim(ns: &str, name: &str) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaim",
        "metadata": {"name": name, "namespace": ns},
        "spec": {"devices": {"requests": [
            {"name": "gpu", "exactly": {"deviceClassName": "gpu.example.com"}}
        ]}}
    })
}

fn claims_url(ns: &str) -> String {
    format!("/apis/resource.k8s.io/v1/namespaces/{ns}/resourceclaims")
}

fn create_claim(a: &Api, ns: &str, name: &str) -> Value {
    let (c, o) = req(a, Method::Post, &claims_url(ns), simple_claim(ns, name));
    assert_eq!(c, 201, "{o}");
    o
}

/// One allocation result for request `gpu` on `driver`'s device `g0`.
fn result(driver: &str) -> Value {
    json!({"request": "gpu", "driver": driver, "pool": "pool-a", "device": "g0"})
}

fn allocation(results: Value) -> Value {
    json!({"devices": {"results": results}})
}

/// An allocation of `g0` that is only usable on `node`.
fn node_allocation(driver: &str, node: &str) -> Value {
    json!({
        "devices": {"results": [result(driver)]},
        "nodeSelector": {"nodeSelectorTerms": [{"matchFields": [
            {"key": "metadata.name", "operator": "In", "values": [node]}
        ]}]}
    })
}

fn device_status(driver: &str) -> Value {
    json!({"driver": driver, "pool": "pool-a", "device": "g0"})
}

/// GETs claim `ns/name` (as admin), lets `edit` change its `status` and
/// writes it to `/status` as `id` with `method`.
fn write_status(
    a: &Api,
    id: &Identity,
    method: Method,
    ns: &str,
    name: &str,
    edit: impl FnOnce(&mut Value),
) -> (u16, Value) {
    let url = format!("{}/{name}", claims_url(ns));
    let (c, mut obj) = req(a, Method::Get, &url, Value::Null);
    assert_eq!(c, 200, "{obj}");
    if obj["status"].is_null() {
        obj["status"] = json!({});
    }
    edit(&mut obj["status"]);
    let body = if method == Method::Patch {
        json!({"status": obj["status"]})
    } else {
        obj
    };
    send(a, id, method, &format!("{url}/status"), &body)
}

fn put_status(a: &Api, ns: &str, name: &str, edit: impl FnOnce(&mut Value)) -> (u16, Value) {
    write_status(a, &admin(), Method::Put, ns, name, edit)
}

// ---------------------------------------------------------------------------
// 14: admin access needs the namespace label
// ---------------------------------------------------------------------------

const ADMIN_LABEL_MSG: &str = "admin access to devices requires the `resource.kubernetes.io/admin-access: true` label on the containing namespace";

fn admin_claim(ns: &str, name: &str) -> Value {
    let mut c = simple_claim(ns, name);
    c["spec"]["devices"]["requests"] = json!([
        {"name": "plain", "exactly": {"deviceClassName": "gpu.example.com"}},
        {"name": "gpu", "exactly": {"deviceClassName": "gpu.example.com", "adminAccess": true}}
    ]);
    c
}

#[test]
fn r5_14_admin_access_on_create_needs_the_namespace_label() {
    let a = api();
    namespace(
        &a,
        "admin-ns",
        json!({"resource.kubernetes.io/admin-access": "true"}),
    );
    namespace(
        &a,
        "false-ns",
        json!({"resource.kubernetes.io/admin-access": "false"}),
    );
    let field = "spec.devices.requests[1].adminAccess";

    // Unlabeled namespace: the claim and the template are rejected, with the
    // path of the first request that asks for admin access.
    let (c, o) = req(&a, Method::Post, CLAIMS, admin_claim(NS, "c"));
    assert_cause(c, &o, T::Forbidden, field, ADMIN_LABEL_MSG);
    let mut tpl = template("t");
    tpl["spec"]["spec"] = admin_claim(NS, "x")["spec"].clone();
    let (c, o) = req(&a, Method::Post, TEMPLATES, tpl.clone());
    // Upstream reports the claim-relative path for templates too.
    assert_cause(c, &o, T::Forbidden, field, ADMIN_LABEL_MSG);

    // Any label value but "true" is no grant.
    let (c, o) = req(
        &a,
        Method::Post,
        &claims_url("false-ns"),
        admin_claim("false-ns", "c"),
    );
    assert_cause(c, &o, T::Forbidden, field, ADMIN_LABEL_MSG);

    // The authorization errors come first, next to the validation errors.
    let mut both = admin_claim(NS, "both");
    both["spec"]["devices"]["requests"][0]["name"] = json!("Not_A_Label");
    let (c, o) = req(&a, Method::Post, CLAIMS, both);
    assert_cause(c, &o, T::Forbidden, field, ADMIN_LABEL_MSG);
    assert_eq!(o["details"]["causes"][0]["field"], field, "{o}");
    assert_cause(
        c,
        &o,
        T::Invalid,
        "spec.devices.requests[0].name",
        "a lowercase RFC 1123 label must consist of",
    );

    // `adminAccess: false` asks for nothing.
    let mut plain = admin_claim(NS, "not-admin");
    plain["spec"]["devices"]["requests"][1]["exactly"]["adminAccess"] = json!(false);
    let (c, o) = req(&a, Method::Post, CLAIMS, plain);
    assert_eq!(c, 201, "{o}");

    // The labeled namespace admits both kinds.
    let url = claims_url("admin-ns");
    let (c, o) = req(&a, Method::Post, &url, admin_claim("admin-ns", "c"));
    assert_eq!(c, 201, "{o}");
    assert_eq!(
        o["spec"]["devices"]["requests"][1]["exactly"]["adminAccess"], true,
        "{o}"
    );
    tpl["metadata"]["namespace"] = json!("admin-ns");
    let (c, o) = req(
        &a,
        Method::Post,
        "/apis/resource.k8s.io/v1/namespaces/admin-ns/resourceclaimtemplates",
        tpl,
    );
    assert_eq!(c, 201, "{o}");

    // Labeling the namespace later is enough.
    label_namespace(&a, NS, json!("true"));
    let (c, o) = req(&a, Method::Post, CLAIMS, admin_claim(NS, "c"));
    assert_eq!(c, 201, "{o}");
}

#[test]
fn r5_14_admin_access_without_a_namespace_is_an_internal_error() {
    // Without the NamespaceLifecycle admission plugin the claim reaches the
    // strategy although its namespace does not exist.
    let a = api();
    let (c, o) = req(
        &a,
        Method::Post,
        &claims_url("ghost"),
        admin_claim("ghost", "c"),
    );
    assert_cause(
        c,
        &o,
        T::Internal,
        "spec.devices.requests[1].adminAccess",
        "could not retrieve namespace to verify admin access: namespaces \"ghost\" not found",
    );
}

#[test]
fn r5_14_newly_granted_admin_access_in_status_needs_the_namespace_label() {
    let a = api();
    create_claim(&a, NS, "c");
    let field = "status.allocation.devices.results[1].adminAccess";
    let admin_results = || {
        let mut granted = result("gpu.example.com");
        granted["device"] = json!("g1");
        granted["adminAccess"] = json!(true);
        json!([result("gpu.example.com"), granted])
    };

    let (c, o) = put_status(&a, NS, "c", |st| {
        st["allocation"] = allocation(admin_results());
    });
    assert_cause(c, &o, T::Forbidden, field, ADMIN_LABEL_MSG);

    // `adminAccess: false` grants nothing.
    let (c, o) = put_status(&a, NS, "c", |st| {
        let mut results = admin_results();
        results[1]["adminAccess"] = json!(false);
        st["allocation"] = allocation(results);
    });
    assert_eq!(c, 200, "{o}");
    let (c, o) = put_status(&a, NS, "c", |st| st["allocation"] = Value::Null);
    assert_eq!(c, 200, "{o}");

    // With the label the grant is stored ...
    label_namespace(&a, NS, json!("true"));
    let (c, o) = put_status(&a, NS, "c", |st| {
        st["allocation"] = allocation(admin_results());
    });
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["status"]["allocation"]["devices"]["results"][1]["adminAccess"], true,
        "{o}"
    );
    // ... and an allocation that already has admin access is not checked
    // again when the label goes away.
    label_namespace(&a, NS, Value::Null);
    let (c, o) = put_status(&a, NS, "c", |st| {
        st["reservedFor"] = json!([{"resource": "pods", "name": "p", "uid": "u1"}]);
    });
    assert_eq!(c, 200, "{o}");
}

// ---------------------------------------------------------------------------
// 15: granular status authorization
// ---------------------------------------------------------------------------

/// `(user, verb, resource[/subresource], namespace, name)` allow rules
/// (`"*"` matches anything; the namespace `""` is the cluster scope).
/// `system:masters` is allowed everything.
struct Policy(Vec<[&'static str; 5]>);

impl Authorizer for Policy {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.identity.groups.iter().any(|g| g == "system:masters") {
            return Decision::Allow;
        }
        let resource = if a.subresource.is_empty() {
            a.resource.to_owned()
        } else {
            format!("{}/{}", a.resource, a.subresource)
        };
        let m = |pattern: &str, value: &str| pattern == "*" || pattern == value;
        let allowed = self.0.iter().any(|[user, verb, res, ns, name]| {
            m(user, &a.identity.username)
                && m(verb, a.verb)
                && m(res, &resource)
                && m(ns, a.namespace)
                && m(name, a.name)
        });
        if allowed {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

const STATUS: &str = "resourceclaims/status";
const BINDING: &str = "resourceclaims/binding";
const DRIVER: &str = "resourceclaims/driver";
const NODE_NAME_KEY: &str = "authentication.kubernetes.io/node-name";

fn authz_api() -> Api {
    api().with_authorizer(Policy(vec![
        // Every test identity may write `resourceclaims/status` itself.
        ["*", "update", STATUS, "*", "*"],
        ["*", "patch", STATUS, "*", "*"],
        // The scheduler's bootstrap rule: cluster-wide binding.
        ["scheduler", "update", BINDING, "", "*"],
        ["scheduler", "patch", BINDING, "", "*"],
        // A binding permission in ONE namespace is not the cluster-wide one.
        ["namespaced-binder", "update", BINDING, NS, "*"],
        // A control-plane driver component: one driver, one namespace.
        ["driver", "update", DRIVER, NS, "gpu.example.com"],
        [
            "driver",
            "arbitrary-node:update",
            DRIVER,
            NS,
            "gpu.example.com",
        ],
        [
            "driver",
            "arbitrary-node:patch",
            DRIVER,
            NS,
            "gpu.example.com",
        ],
        // A node-local driver plugin: only claims allocated on its node.
        [
            "system:serviceaccount:dra:plugin",
            "associated-node:update",
            DRIVER,
            NS,
            "gpu.example.com",
        ],
    ]))
}

fn binding_msg(verb: &str, user: &str) -> String {
    format!(
        "changing status.allocation or status.reservedFor requires resource=\"resourceclaims/binding\", verb=\"{verb}\" permission: resourceclaims.resource.k8s.io is forbidden: User \"{user}\" cannot {verb} resource \"resourceclaims/binding\" in API group \"resource.k8s.io\" at the cluster scope"
    )
}

#[test]
fn r5_15_allocation_and_reservation_changes_need_the_binding_permission() {
    let a = authz_api();
    create_claim(&a, NS, "c");
    let status_only = Identity::new("status-only");
    let scheduler = Identity::new("scheduler");
    let allocate =
        |st: &mut Value| st["allocation"] = allocation(json!([result("gpu.example.com")]));
    let reserve = |st: &mut Value| {
        st["reservedFor"] = json!([{"resource": "pods", "name": "p", "uid": "u1"}]);
    };

    // A status-only identity may write a status that changes neither.
    let (c, o) = write_status(&a, &status_only, Method::Put, NS, "c", |_| {});
    assert_eq!(c, 200, "{o}");

    // Allocating is binding: PUT and PATCH name their own verb.
    let (c, o) = write_status(&a, &status_only, Method::Put, NS, "c", allocate);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.allocation",
        &binding_msg("update", "status-only"),
    );
    let (c, o) = write_status(&a, &status_only, Method::Patch, NS, "c", allocate);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.allocation",
        &binding_msg("patch", "status-only"),
    );
    // The permission is cluster-wide: a namespaced grant is not enough.
    let binder = Identity::new("namespaced-binder");
    let (c, o) = write_status(&a, &binder, Method::Put, NS, "c", allocate);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.allocation",
        &binding_msg("update", "namespaced-binder"),
    );

    // The scheduler allocates (PUT) and reserves (PATCH).
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "c", allocate);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["status"]["allocation"]["devices"]["results"][0]["device"], "g0",
        "{o}"
    );
    let (c, o) = write_status(&a, &scheduler, Method::Patch, NS, "c", reserve);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["reservedFor"][0]["uid"], "u1", "{o}");

    // Changing only the reservation, or deallocating, is binding too.
    let (c, o) = write_status(&a, &status_only, Method::Put, NS, "c", |st| {
        st["reservedFor"] = json!([]);
    });
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.allocation",
        &binding_msg("update", "status-only"),
    );
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "c", |st| {
        st["reservedFor"] = json!([]);
    });
    assert_eq!(c, 200, "{o}");
    let (c, o) = write_status(&a, &status_only, Method::Put, NS, "c", |st| {
        st["allocation"] = Value::Null;
    });
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.allocation",
        &binding_msg("update", "status-only"),
    );
}

fn driver_msg(verbs: &str, user: &str, verb: &str) -> String {
    format!(
        "changing status.devices requires resource=\"resourceclaims/driver\", verb=\"[{verbs}]\" permission: resourceclaims.resource.k8s.io \"gpu.example.com\" is forbidden: User \"{user}\" cannot {verb} resource \"resourceclaims/driver\" in API group \"resource.k8s.io\" in the namespace \"dra\""
    )
}

#[test]
fn r5_15_device_status_changes_need_the_driver_permission() {
    let a = authz_api();
    create_claim(&a, NS, "c");
    let scheduler = Identity::new("scheduler");
    let driver = Identity::new("driver");
    let report = |st: &mut Value| st["devices"] = json!([device_status("gpu.example.com")]);

    // Unallocated claim: device status cannot be valid, and the driver
    // check is skipped (upstream only runs it for an allocated claim).
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "c", report);
    assert_cause(
        c,
        &o,
        T::Invalid,
        "status.devices[0]",
        "must be an allocated device in the claim",
    );
    assert!(
        !o.to_string().contains("resourceclaims/driver"),
        "no driver check without an allocation: {o}"
    );

    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "c", |st| {
        st["allocation"] = node_allocation("gpu.example.com", "n1");
    });
    assert_eq!(c, 200, "{o}");

    // The scheduler binds but does not report device status.
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "c", report);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        &driver_msg(
            "arbitrary-node:update",
            "scheduler",
            "arbitrary-node:update",
        ),
    );
    let (c, o) = write_status(&a, &scheduler, Method::Patch, NS, "c", report);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        &driver_msg("arbitrary-node:patch", "scheduler", "arbitrary-node:patch"),
    );

    // The driver reports its device (PUT, then a PATCH that changes it) ...
    let (c, o) = write_status(&a, &driver, Method::Put, NS, "c", report);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["devices"][0]["device"], "g0", "{o}");
    let (c, o) = write_status(&a, &driver, Method::Patch, NS, "c", |st| {
        st["devices"][0]["data"] = json!({"ready": true});
    });
    assert_eq!(c, 200, "{o}");
    // ... the scheduler can neither change nor remove that entry ...
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "c", |st| {
        st["devices"][0]["data"] = json!({"ready": false});
    });
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        &driver_msg(
            "arbitrary-node:update",
            "scheduler",
            "arbitrary-node:update",
        ),
    );
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "c", |st| {
        st["devices"] = json!([]);
    });
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        &driver_msg(
            "arbitrary-node:update",
            "scheduler",
            "arbitrary-node:update",
        ),
    );
    // ... but may still reserve the claim while the entry is untouched.
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "c", |st| {
        st["reservedFor"] = json!([{"resource": "pods", "name": "p", "uid": "u1"}]);
    });
    assert_eq!(c, 200, "{o}");
    // The driver in turn cannot touch the allocation or the reservation.
    let (c, o) = write_status(&a, &driver, Method::Put, NS, "c", |st| {
        st["reservedFor"] = json!([]);
    });
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.allocation",
        &binding_msg("update", "driver"),
    );
}

#[test]
fn r5_15_driver_permission_is_scoped_to_driver_namespace_and_node() {
    let a = authz_api();
    namespace(&a, "other", json!({}));
    let scheduler = Identity::new("scheduler");
    let driver = Identity::new("driver");

    // Another driver's device in the same claim: one denial per driver the
    // caller is not authorized for.
    create_claim(&a, NS, "two");
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "two", |st| {
        let mut second = result("other.example.com");
        second["device"] = json!("o0");
        st["allocation"] = allocation(json!([result("gpu.example.com"), second]));
    });
    assert_eq!(c, 200, "{o}");
    let (c, o) = write_status(&a, &driver, Method::Put, NS, "two", |st| {
        let mut other = device_status("other.example.com");
        other["device"] = json!("o0");
        st["devices"] = json!([device_status("gpu.example.com"), other]);
    });
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        "resourceclaims.resource.k8s.io \"other.example.com\" is forbidden: User \"driver\" cannot arbitrary-node:update resource \"resourceclaims/driver\"",
    );
    assert_eq!(
        o["details"]["causes"].as_array().map(Vec::len),
        Some(1),
        "only the unauthorized driver is reported: {o}"
    );

    // The same driver in another namespace is another permission.
    create_claim(&a, "other", "c");
    let (c, o) = write_status(&a, &scheduler, Method::Put, "other", "c", |st| {
        st["allocation"] = allocation(json!([result("gpu.example.com")]));
    });
    assert_eq!(c, 200, "{o}");
    let (c, o) = write_status(&a, &driver, Method::Put, "other", "c", |st| {
        st["devices"] = json!([device_status("gpu.example.com")]);
    });
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        "cannot arbitrary-node:update resource \"resourceclaims/driver\" in API group \"resource.k8s.io\" in the namespace \"other\"",
    );

    // A node-bound service account uses `associated-node:<verb>`, but only
    // for a claim that is allocated on exactly its node.
    let plugin = |node: &str| {
        Identity::new("system:serviceaccount:dra:plugin")
            .with_extra(NODE_NAME_KEY, vec![node.to_owned()])
    };
    let report = |st: &mut Value| st["devices"] = json!([device_status("gpu.example.com")]);
    create_claim(&a, NS, "on-n1");
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "on-n1", |st| {
        st["allocation"] = node_allocation("gpu.example.com", "n1");
    });
    assert_eq!(c, 200, "{o}");
    // Bound to another node: only the arbitrary-node verb is tried.
    let (c, o) = write_status(&a, &plugin("n2"), Method::Put, NS, "on-n1", report);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        &driver_msg(
            "arbitrary-node:update",
            "system:serviceaccount:dra:plugin",
            "arbitrary-node:update",
        ),
    );
    // A token without node binding is no node-local caller either.
    let unbound = Identity::new("system:serviceaccount:dra:plugin");
    let (c, o) = write_status(&a, &unbound, Method::Put, NS, "on-n1", report);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        &driver_msg(
            "arbitrary-node:update",
            "system:serviceaccount:dra:plugin",
            "arbitrary-node:update",
        ),
    );
    // On its node, without any grant for the verb used (PATCH): both verbs
    // are tried and the first denial is reported.
    let (c, o) = write_status(&a, &plugin("n1"), Method::Patch, NS, "on-n1", report);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        &driver_msg(
            "associated-node:patch arbitrary-node:patch",
            "system:serviceaccount:dra:plugin",
            "associated-node:patch",
        ),
    );
    // On its node with the associated-node grant.
    let (c, o) = write_status(&a, &plugin("n1"), Method::Put, NS, "on-n1", report);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["status"]["devices"][0]["driver"], "gpu.example.com",
        "{o}"
    );

    // A claim that is not node-local has no associated node.
    create_claim(&a, NS, "anywhere");
    let (c, o) = write_status(&a, &scheduler, Method::Put, NS, "anywhere", |st| {
        st["allocation"] = allocation(json!([result("gpu.example.com")]));
    });
    assert_eq!(c, 200, "{o}");
    let (c, o) = write_status(&a, &plugin("n1"), Method::Put, NS, "anywhere", report);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "status.devices",
        &driver_msg(
            "arbitrary-node:update",
            "system:serviceaccount:dra:plugin",
            "arbitrary-node:update",
        ),
    );
}

// ---------------------------------------------------------------------------
// 16: CEL selectors and node selectors
// ---------------------------------------------------------------------------

/// Upstream's cost fixture: `levels` nested `all()` over ten-element lists.
fn nested_all(levels: usize) -> String {
    (0..levels)
        .rev()
        .fold("int('1'.find('[0-9]*')) < 100".to_owned(), |body, i| {
            format!("[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(x{i}, {body})")
        })
}

fn selector(expression: &str) -> Value {
    json!([{"cel": {"expression": expression}}])
}

#[test]
fn r5_16_new_cel_selectors_must_compile_to_bool_within_the_cost_limit() {
    let a = api();
    const EXACTLY: &str = "spec.devices.requests[0].exactly.selectors[0].cel.expression";
    const SUB: &str = "spec.devices.requests[1].firstAvailable[1].selectors[0].cel.expression";
    const TEMPLATE: &str = "spec.spec.devices.requests[0].exactly.selectors[0].cel.expression";
    const CLASS: &str = "spec.selectors[0].cel.expression";
    let too_complex = nested_all(7);

    // What upstream's compile corpus accepts is accepted.
    let mut ok = claim("ok");
    ok["spec"]["devices"]["requests"][0]["exactly"]["selectors"] = json!([
        {"cel": {"expression": "device.driver == 'gpu.example.com' && device.attributes['gpu.example.com'].model == 'a100'"}},
        {"cel": {"expression": "device.capacity['gpu.example.com'].memory.isGreaterThan(quantity('8Gi'))"}},
        {"cel": {"expression": "cel.bind(dra, device.attributes['gpu.example.com'], dra.family == 'x' && dra.index < 4)"}},
        {"cel": {"expression": "device.allowMultipleAllocations == false"}},
        {"cel": {"expression": nested_all(5)}}
    ]);
    let (c, o) = req(&a, Method::Post, CLAIMS, ok);
    assert_eq!(c, 201, "{o}");

    let mut t = Cases::new(&a);
    let cases: [(&str, T, &str, &str); 7] = [
        ("syntax", T::Invalid, "?!", "compilation failed: "),
        ("empty", T::Invalid, "", "compilation failed: "),
        (
            "undeclared-variable",
            T::Invalid,
            "noSuchVar",
            "compilation failed: ",
        ),
        (
            "ill-typed-index",
            T::Invalid,
            "device.attributes[true].someBoolean",
            "compilation failed: ",
        ),
        (
            "unknown-device-field",
            T::Invalid,
            "device.vendor == 'x'",
            "compilation failed: ",
        ),
        (
            "not-bool",
            T::Invalid,
            "1",
            "must evaluate to bool or the unknown type, not int",
        ),
        (
            "too-complex",
            T::Forbidden,
            &too_complex,
            "too complex, exceeds cost limit",
        ),
    ];
    for (case, ty, expression, fragment) in cases {
        t.post(
            &format!("claim-{case}"),
            CLAIMS,
            claim,
            ty,
            EXACTLY,
            fragment,
            |o| o["spec"]["devices"]["requests"][0]["exactly"]["selectors"] = selector(expression),
        );
        t.post(
            &format!("subrequest-{case}"),
            CLAIMS,
            claim,
            ty,
            SUB,
            fragment,
            |o| {
                o["spec"]["devices"]["requests"][1]["firstAvailable"][1]["selectors"] =
                    selector(expression);
            },
        );
        t.post(
            &format!("template-{case}"),
            TEMPLATES,
            template,
            ty,
            TEMPLATE,
            fragment,
            |o| {
                o["spec"]["spec"]["devices"]["requests"][0]["exactly"]["selectors"] =
                    selector(expression);
            },
        );
        t.post(
            &format!("class-{case}"),
            CLASSES,
            class,
            ty,
            CLASS,
            fragment,
            |o| o["spec"]["selectors"] = selector(expression),
        );
    }
    // The offending expression is the cause's value.
    t.post(
        "value-is-the-expression",
        CLASSES,
        class,
        T::Invalid,
        CLASS,
        "Invalid value: \"noSuchVar\": compilation failed: ",
        |o| o["spec"]["selectors"] = selector("noSuchVar"),
    );
    // Too long: reported as such and not compiled.
    t.post(
        "too-long",
        CLASSES,
        class,
        T::TooLong,
        CLASS,
        "may not be more than 10240 bytes",
        |o| o["spec"]["selectors"] = selector(&format!("true{}", " ".repeat(10240))),
    );
    t.finish();

    // DeviceClass UPDATE: a changed selector is a new expression ...
    let (c, mut stored) = req(&a, Method::Post, CLASSES, class("upd"));
    assert_eq!(c, 201, "{stored}");
    let url = format!("{CLASSES}/upd");
    let mut bad = stored.clone();
    bad["spec"]["selectors"] = selector("noSuchVar");
    let (c, o) = req(&a, Method::Put, &url, bad);
    assert_cause(c, &o, T::Invalid, CLASS, "compilation failed: ");
    let mut complex = stored.clone();
    complex["spec"]["selectors"] = selector(&too_complex);
    let (c, o) = req(&a, Method::Put, &url, complex);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        CLASS,
        "too complex, exceeds cost limit",
    );
    // ... and the stored ones stay acceptable when something else changes.
    stored["spec"]["extendedResourceName"] = json!("example.com/other");
    let (c, o) = req(&a, Method::Put, &url, stored);
    assert_eq!(c, 200, "{o}");
}

fn spec(o: &mut Value) -> &mut Value {
    &mut o["spec"]
}

/// A node selector with one `matchExpressions` requirement.
fn node_selector(requirement: Value) -> Value {
    json!({"nodeSelectorTerms": [{"matchExpressions": [requirement]}]})
}

#[test]
fn r5_16_node_selectors_are_validated_on_slices_devices_and_allocations() {
    let a = api();
    let by_selector = |name: &str| {
        let mut s = slice(name);
        spec(&mut s).as_object_mut().unwrap().remove("nodeName");
        spec(&mut s)["nodeSelector"] =
            node_selector(json!({"key": "zone", "operator": "In", "values": ["a"]}));
        s
    };
    let per_device = |name: &str| {
        let mut s = slice(name);
        spec(&mut s).as_object_mut().unwrap().remove("nodeName");
        spec(&mut s)["perDeviceNodeSelection"] = json!(true);
        spec(&mut s)["devices"][0]["nodeSelector"] =
            node_selector(json!({"key": "zone", "operator": "In", "values": ["a"]}));
        s
    };
    let (c, o) = req(&a, Method::Post, SLICES, by_selector("valid-selector"));
    assert_eq!(c, 201, "{o}");
    let (c, o) = req(&a, Method::Post, SLICES, per_device("valid-device"));
    assert_eq!(c, 201, "{o}");

    // (case, type, requirement, path below the term, message fragment)
    let requirement = "nodeSelectorTerms[0].matchExpressions[0]";
    let cases: [(&str, T, Value, String, &str); 6] = [
        (
            "operator",
            T::Invalid,
            json!({"key": "zone", "operator": "Near", "values": ["a"]}),
            format!("{requirement}.operator"),
            "not a valid selector operator",
        ),
        (
            "in-without-values",
            T::Required,
            json!({"key": "zone", "operator": "In"}),
            format!("{requirement}.values"),
            "must be specified when `operator` is 'In' or 'NotIn'",
        ),
        (
            "exists-with-values",
            T::Forbidden,
            json!({"key": "zone", "operator": "Exists", "values": ["a"]}),
            format!("{requirement}.values"),
            "may not be specified when `operator` is 'Exists' or 'DoesNotExist'",
        ),
        (
            "gt-two-values",
            T::Required,
            json!({"key": "zone", "operator": "Gt", "values": ["1", "2"]}),
            format!("{requirement}.values"),
            "must be specified single value when `operator` is 'Lt' or 'Gt'",
        ),
        (
            "key",
            T::Invalid,
            json!({"key": "not a key", "operator": "Exists"}),
            format!("{requirement}.key"),
            "name part must consist of alphanumeric characters",
        ),
        (
            "label-value",
            T::Invalid,
            json!({"key": "zone", "operator": "In", "values": ["not a value"]}),
            format!("{requirement}.values[0]"),
            "a valid label must be an empty string or consist of alphanumeric characters",
        ),
    ];
    let mut t = Cases::new(&a);
    for (case, ty, requirement, path, fragment) in &cases {
        t.post(
            &format!("slice-{case}"),
            SLICES,
            slice,
            *ty,
            &format!("spec.nodeSelector.{path}"),
            fragment,
            |o| {
                *o = by_selector(o["metadata"]["name"].as_str().unwrap());
                spec(o)["nodeSelector"] = node_selector(requirement.clone());
            },
        );
        t.post(
            &format!("device-{case}"),
            SLICES,
            slice,
            *ty,
            &format!("spec.devices[0].nodeSelector.{path}"),
            fragment,
            |o| {
                *o = per_device(o["metadata"]["name"].as_str().unwrap());
                spec(o)["devices"][0]["nodeSelector"] = node_selector(requirement.clone());
            },
        );
    }
    // No term at all: the core validator and the single-term rule both fire.
    t.post(
        "slice-no-terms",
        SLICES,
        slice,
        T::Required,
        "spec.nodeSelector.nodeSelectorTerms",
        "must have at least one node selector term",
        |o| {
            *o = by_selector(o["metadata"]["name"].as_str().unwrap());
            spec(o)["nodeSelector"] = json!({"nodeSelectorTerms": []});
        },
    );
    t.post(
        "device-no-terms",
        SLICES,
        slice,
        T::Required,
        "spec.devices[0].nodeSelector.nodeSelectorTerms",
        "must have at least one node selector term",
        |o| {
            *o = per_device(o["metadata"]["name"].as_str().unwrap());
            spec(o)["devices"][0]["nodeSelector"] = json!({"nodeSelectorTerms": []});
        },
    );
    // Field requirements: only `metadata.name`, only `In` / `NotIn`.
    t.post(
        "slice-match-fields-key",
        SLICES,
        slice,
        T::Invalid,
        "spec.nodeSelector.nodeSelectorTerms[0].matchFields[0].key",
        "not a valid field selector key",
        |o| {
            *o = by_selector(o["metadata"]["name"].as_str().unwrap());
            spec(o)["nodeSelector"] = json!({"nodeSelectorTerms": [{"matchFields": [
                {"key": "metadata.uid", "operator": "In", "values": ["x"]}
            ]}]});
        },
    );
    t.finish();

    // The node selector of a NEW allocation.
    create_claim(&a, NS, "c");
    let alloc_path = "status.allocation.nodeSelector";
    for (case, ty, requirement, path, fragment) in &cases {
        let (c, o) = put_status(&a, NS, "c", |st| {
            st["allocation"] = allocation(json!([result("gpu.example.com")]));
            st["allocation"]["nodeSelector"] = node_selector(requirement.clone());
        });
        assert!(
            has_cause(c, &o, *ty, &format!("{alloc_path}.{path}"), fragment),
            "allocation-{case}: {c} {o}"
        );
    }
    let (c, o) = put_status(&a, NS, "c", |st| {
        st["allocation"] = allocation(json!([result("gpu.example.com")]));
        st["allocation"]["nodeSelector"] = json!({"nodeSelectorTerms": []});
    });
    assert_cause(
        c,
        &o,
        T::Required,
        "status.allocation.nodeSelector.nodeSelectorTerms",
        "must have at least one node selector term",
    );
    let (c, o) = put_status(&a, NS, "c", |st| {
        st["allocation"] = node_allocation("gpu.example.com", "Not_A_Node");
    });
    assert_cause(
        c,
        &o,
        T::Invalid,
        "status.allocation.nodeSelector.nodeSelectorTerms[0].matchFields[0].values[0]",
        "a lowercase RFC 1123 subdomain must consist of",
    );
    let (c, o) = put_status(&a, NS, "c", |st| {
        st["allocation"] = node_allocation("gpu.example.com", "n1");
    });
    assert_eq!(c, 200, "{o}");
}

// ---------------------------------------------------------------------------
// 17: device status conditions and interface addresses
// ---------------------------------------------------------------------------

fn condition() -> Value {
    json!({
        "type": "example.com/Ready", "status": "True", "reason": "DeviceReady",
        "message": "ok", "observedGeneration": 1,
        "lastTransitionTime": "2026-01-02T03:04:05Z"
    })
}

/// An allocated claim `name` whose single device status `edit` changes.
fn device_status_case(a: &Api, name: &str, edit: impl FnOnce(&mut Value)) -> (u16, Value) {
    create_claim(a, NS, name);
    let (c, o) = put_status(a, NS, name, |st| {
        st["allocation"] = allocation(json!([result("gpu.example.com")]));
    });
    assert_eq!(c, 200, "{o}");
    put_status(a, NS, name, |st| {
        let mut device = device_status("gpu.example.com");
        device["conditions"] = json!([condition()]);
        device["networkData"] = json!({"interfaceName": "eth0", "ips": ["10.0.0.5/24"]});
        edit(&mut device);
        st["devices"] = json!([device]);
    })
}

#[test]
fn r5_17_device_status_conditions_and_addresses_are_validated() {
    let a = api();
    let (c, o) = device_status_case(&a, "valid", |d| {
        d["conditions"].as_array_mut().unwrap().push({
            let mut second = condition();
            second["type"] = json!("Healthy");
            second["status"] = json!("Unknown");
            second["reason"] = json!("Probe_1:pending,slow");
            second
        });
        d["networkData"]["ips"] = json!(["10.0.0.5/24", "2001:db8::1/64", "192.168.1.5/32"]);
    });
    assert_eq!(c, 200, "the baseline device status must be valid: {o}");
    assert_eq!(
        o["status"]["devices"][0]["conditions"][1]["reason"], "Probe_1:pending,slow",
        "{o}"
    );

    const CONDITIONS: &str = "status.devices[0].conditions";
    const IPS: &str = "status.devices[0].networkData.ips";
    type Edit = fn(&mut Value);
    let cases: [(&str, T, String, &str, Edit); 20] = [
        (
            "duplicate-type",
            T::Duplicate,
            format!("{CONDITIONS}[1]"),
            "Duplicate value: \"example.com/Ready\"",
            |d| d["conditions"] = json!([condition(), condition()]),
        ),
        (
            "type-required",
            T::Required,
            format!("{CONDITIONS}[0].type"),
            "Required value: is required",
            |d| d["conditions"][0]["type"] = json!(""),
        ),
        (
            "type-format",
            T::Invalid,
            format!("{CONDITIONS}[0].type"),
            "name part must consist of alphanumeric characters",
            |d| d["conditions"][0]["type"] = json!("not a type"),
        ),
        (
            "status-required",
            T::Required,
            format!("{CONDITIONS}[0].status"),
            "Required value",
            |d| d["conditions"][0]["status"] = json!(""),
        ),
        (
            "status-unsupported",
            T::NotSupported,
            format!("{CONDITIONS}[0].status"),
            "Unsupported value: \"Maybe\": supported values: \"False\", \"True\", \"Unknown\"",
            |d| d["conditions"][0]["status"] = json!("Maybe"),
        ),
        (
            "observed-generation",
            T::Invalid,
            format!("{CONDITIONS}[0].observedGeneration"),
            "Invalid value: -1: must be greater than or equal to zero",
            |d| d["conditions"][0]["observedGeneration"] = json!(-1),
        ),
        (
            "last-transition-time",
            T::Required,
            format!("{CONDITIONS}[0].lastTransitionTime"),
            "Required value",
            |d| {
                d["conditions"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("lastTransitionTime");
            },
        ),
        (
            "reason-required",
            T::Required,
            format!("{CONDITIONS}[0].reason"),
            "Required value",
            |d| d["conditions"][0]["reason"] = json!(""),
        ),
        (
            "reason-format",
            T::Invalid,
            format!("{CONDITIONS}[0].reason"),
            "a condition reason must start with alphabetic character, optionally followed by a string of alphanumeric characters or '_,:', and must end with an alphanumeric character or '_' (e.g. 'my_name',  or 'MY_NAME',  or 'MyName',  or 'ReasonA,ReasonB',  or 'ReasonA:ReasonB', regex used for validation is '[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?')",
            |d| d["conditions"][0]["reason"] = json!("not ready"),
        ),
        (
            "reason-trailing-separator",
            T::Invalid,
            format!("{CONDITIONS}[0].reason"),
            "a condition reason must start with alphabetic character",
            |d| d["conditions"][0]["reason"] = json!("Ready:"),
        ),
        (
            "reason-leading-digit",
            T::Invalid,
            format!("{CONDITIONS}[0].reason"),
            "a condition reason must start with alphabetic character",
            |d| d["conditions"][0]["reason"] = json!("1Ready"),
        ),
        (
            "reason-too-long",
            T::TooLong,
            format!("{CONDITIONS}[0].reason"),
            "may not be more than 1024 bytes",
            |d| d["conditions"][0]["reason"] = json!("R".repeat(1025)),
        ),
        (
            "message-too-long",
            T::TooLong,
            format!("{CONDITIONS}[0].message"),
            "may not be more than 32768 bytes",
            |d| d["conditions"][0]["message"] = json!("m".repeat(32769)),
        ),
        (
            "ip-without-prefix",
            T::Invalid,
            format!("{IPS}[0]"),
            "Invalid value: \"10.0.0.5\": must be a valid address in CIDR form, (e.g. 10.9.8.7/24 or 2001:db8::1/64)",
            |d| d["networkData"]["ips"] = json!(["10.0.0.5"]),
        ),
        (
            "ip-prefix-out-of-range",
            T::Invalid,
            format!("{IPS}[1]"),
            "must be a valid address in CIDR form",
            |d| d["networkData"]["ips"] = json!(["10.0.0.5/24", "10.0.0.6/33"]),
        ),
        (
            "ip-not-an-address",
            T::Invalid,
            format!("{IPS}[0]"),
            "must be a valid address in CIDR form",
            |d| d["networkData"]["ips"] = json!(["eth0/24"]),
        ),
        (
            "ipv4-leading-zeros",
            T::Invalid,
            format!("{IPS}[0]"),
            "must be in canonical form (\"10.0.0.5/24\")",
            |d| d["networkData"]["ips"] = json!(["010.0.0.5/24"]),
        ),
        (
            "ipv6-not-canonical",
            T::Invalid,
            format!("{IPS}[0]"),
            "must be in canonical form (\"2001:db8::1/64\")",
            |d| d["networkData"]["ips"] = json!(["2001:DB8:0::1/64"]),
        ),
        (
            "ipv4-mapped",
            T::Invalid,
            format!("{IPS}[0]"),
            "must be in canonical form (\"10.0.0.5/24\")",
            |d| d["networkData"]["ips"] = json!(["::ffff:10.0.0.5/120"]),
        ),
        (
            "ipv4-mapped-mid-prefix",
            T::Invalid,
            format!("{IPS}[0]"),
            "must be in canonical form (\"10.0.0.5/-32\")",
            |d| d["networkData"]["ips"] = json!(["::ffff:10.0.0.5/64"]),
        ),
    ];
    let mut failures = Vec::new();
    for (case, ty, field, fragment, edit) in cases {
        let (c, o) = device_status_case(&a, &format!("case-{case}"), edit);
        if !has_cause(c, &o, ty, &field, fragment) {
            failures.push(format!(
                "{case}: expected 422 {} {field}: ...{fragment}..., got {c}: {o}",
                ty.reason()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---------------------------------------------------------------------------
// 18: consumable-capacity request policies
// ---------------------------------------------------------------------------

/// A slice with one multi-allocatable device whose `memory` capacity is
/// `value` with `policy`.
fn policy_slice(name: &str, value: &str, policy: Value) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceSlice",
        "metadata": {"name": name},
        "spec": {
            "driver": "gpu.example.com",
            "pool": {"name": "pool-a", "generation": 1, "resourceSliceCount": 1},
            "nodeName": "n1",
            "devices": [{
                "name": "g0",
                "allowMultipleAllocations": true,
                "capacity": {"memory": {"value": value, "requestPolicy": policy}}
            }]
        }
    })
}

/// `(case, cause type, path below requestPolicy, message fragment, capacity,
/// policy)`.
fn invalid_policies() -> Vec<(
    &'static str,
    T,
    &'static str,
    &'static str,
    &'static str,
    Value,
)> {
    vec![
        (
            "values-and-range",
            T::Forbidden,
            "",
            "exactly one policy can be specified, cannot specify \"validValues\" and \"validRange\" at the same time",
            "10Gi",
            json!({"default": "1Gi", "validValues": ["1Gi"], "validRange": {"min": "1Gi"}}),
        ),
        (
            "values-without-default",
            T::Required,
            ".default",
            "required when validValues is defined",
            "10Gi",
            json!({"validValues": ["1Gi", "2Gi"]}),
        ),
        (
            "values-not-ascending",
            T::Invalid,
            ".validValues[1]",
            "Invalid value: \"1Gi\": values must be sorted in ascending order",
            "10Gi",
            json!({"default": "1Gi", "validValues": ["2Gi", "1Gi"]}),
        ),
        (
            "values-too-many",
            T::TooMany,
            ".validValues",
            "must have at most 10 items",
            "100",
            json!({"default": "1", "validValues": many(11, |i| json!((i + 1).to_string()))}),
        ),
        (
            "value-above-capacity",
            T::Invalid,
            ".validValues[1]",
            "Invalid value: \"20Gi\": option is larger than capacity value: 10Gi",
            "10Gi",
            json!({"default": "1Gi", "validValues": ["1Gi", "20Gi"]}),
        ),
        (
            "values-duplicate",
            T::Duplicate,
            ".validValues[1]",
            "Duplicate value: \"1073741824\"",
            "10Gi",
            json!({"default": "1Gi", "validValues": ["1Gi", "1Gi"]}),
        ),
        (
            "values-duplicate-other-notation",
            T::Duplicate,
            ".validValues[1]",
            "Duplicate value: \"1000\"",
            "10k",
            json!({"default": "1k", "validValues": ["1k", "1000"]}),
        ),
        (
            "default-not-a-value",
            T::Invalid,
            ".validValues",
            "Invalid value: \"3Gi\": default value is not valid according to the requestPolicy",
            "10Gi",
            json!({"default": "3Gi", "validValues": ["1Gi", "2Gi"]}),
        ),
        (
            "range-without-default",
            T::Required,
            ".default",
            "required when validRange is defined",
            "10Gi",
            json!({"validRange": {"min": "1Gi"}}),
        ),
        (
            "range-without-min",
            T::Required,
            ".validRange.min",
            "required when validRange is defined",
            "10Gi",
            json!({"default": "1Gi", "validRange": {"max": "2Gi"}}),
        ),
        (
            "min-above-capacity",
            T::Invalid,
            ".validRange.min",
            "Invalid value: \"20Gi\": min is larger than capacity value: 10Gi",
            "10Gi",
            json!({"default": "20Gi", "validRange": {"min": "20Gi"}}),
        ),
        (
            "default-below-min",
            T::Invalid,
            ".validRange.default",
            "Invalid value: \"1Gi\": default is less than min: 2Gi",
            "10Gi",
            json!({"default": "1Gi", "validRange": {"min": "2Gi"}}),
        ),
        (
            "min-above-max",
            T::Invalid,
            ".validRange.max",
            "Invalid value: \"2Gi\": min is larger than max: 1Gi",
            "10Gi",
            json!({"default": "2Gi", "validRange": {"min": "2Gi", "max": "1Gi"}}),
        ),
        (
            "max-above-capacity",
            T::Invalid,
            ".validRange.max",
            "Invalid value: \"20Gi\": max is larger than capacity value: 10Gi",
            "10Gi",
            json!({"default": "1Gi", "validRange": {"min": "1Gi", "max": "20Gi"}}),
        ),
        (
            "default-above-max",
            T::Invalid,
            ".validRange.default",
            "Invalid value: \"5Gi\": default is more than max: 4Gi",
            "10Gi",
            json!({"default": "5Gi", "validRange": {"min": "1Gi", "max": "4Gi"}}),
        ),
        (
            "step-zero",
            T::Invalid,
            ".validRange.step",
            "Invalid value: \"0\": must be greater than zero",
            "10Gi",
            json!({"default": "1Gi", "validRange": {"min": "1Gi", "step": "0"}}),
        ),
        (
            "step-negative",
            T::Invalid,
            ".validRange.step",
            "Invalid value: \"-1Gi\": must be greater than zero",
            "10Gi",
            json!({"default": "1Gi", "validRange": {"min": "1Gi", "step": "-1Gi"}}),
        ),
        (
            "one-step-above-capacity",
            T::Invalid,
            ".validRange.step",
            "Invalid value: \"8Gi\": one step 12Gi is larger than capacity value: 10Gi",
            "10Gi",
            json!({"default": "4Gi", "validRange": {"min": "4Gi", "step": "8Gi"}}),
        ),
        (
            "default-off-step",
            T::Invalid,
            ".validRange.step",
            "Invalid value: \"2Gi\": value is not a multiple of a given step (2Gi) from (1Gi)",
            "10Gi",
            json!({"default": "2Gi", "validRange": {"min": "1Gi", "step": "2Gi"}}),
        ),
        (
            "max-off-step",
            T::Invalid,
            ".validRange.step",
            "Invalid value: \"8Gi\": value is not a multiple of a given step (2Gi) from (1Gi)",
            "10Gi",
            json!({"default": "3Gi", "validRange": {"min": "1Gi", "max": "8Gi", "step": "2Gi"}}),
        ),
        (
            "fractional-default-off-step",
            T::Invalid,
            ".validRange.step",
            "Invalid value: \"600m\": value is not a multiple of a given step (200m) from (500m)",
            "10",
            json!({"default": "600m", "validRange": {"min": "500m", "step": "200m"}}),
        ),
        (
            // A fractional default with an integer range still uses the
            // milli arithmetic (whole units would round 1500m up to 2).
            "fractional-default-integer-range",
            T::Invalid,
            ".validRange.step",
            "Invalid value: \"1500m\": value is not a multiple of a given step (1) from (1)",
            "10",
            json!({"default": "1500m", "validRange": {"min": "1", "step": "1"}}),
        ),
        (
            "not-a-milli-value",
            T::Invalid,
            ".validRange.min",
            "Invalid value: \"500u\": value cannot be represented as a milli value",
            "10",
            json!({"default": "1", "validRange": {"min": "500u", "step": "1"}}),
        ),
        (
            "negative-min",
            T::Invalid,
            ".validRange.min",
            "Invalid value: \"-1\": must be greater than or equal to 0",
            "10",
            json!({"default": "0", "validRange": {"min": "-1", "step": "1"}}),
        ),
        (
            "max-over-int64",
            T::Invalid,
            ".validRange.max",
            "Invalid value: \"10E\": must not be larger than 9223372036854775807",
            "10E",
            json!({"default": "1", "validRange": {"min": "1", "max": "10E", "step": "1"}}),
        ),
    ]
}

#[test]
fn r5_18_capacity_request_policy_is_validated_on_create_and_update() {
    let a = api();
    const POLICY: &str = "spec.devices[0].capacity[memory].requestPolicy";
    let valid: [(&str, &str, Value); 5] = [
        (
            "values",
            "10Gi",
            json!({"default": "1Gi", "validValues": ["1Gi", "2Gi", "10Gi"]}),
        ),
        (
            "range",
            "10Gi",
            json!({"default": "3Gi", "validRange": {"min": "1Gi", "max": "9Gi", "step": "2Gi"}}),
        ),
        (
            "range-min-only",
            "10Gi",
            json!({"default": "5Gi", "validRange": {"min": "1Gi"}}),
        ),
        (
            "range-fractional",
            "10",
            json!({"default": "900m", "validRange": {"min": "500m", "max": "1500m", "step": "200m"}}),
        ),
        ("default-only", "10Gi", json!({"default": "1Gi"})),
    ];
    for (case, capacity, policy) in valid {
        let name = format!("valid-{case}");
        let (c, o) = req(
            &a,
            Method::Post,
            SLICES,
            policy_slice(&name, capacity, policy),
        );
        assert_eq!(c, 201, "{case}: {o}");
    }

    // CREATE.
    let mut failures = Vec::new();
    for (case, ty, path, fragment, capacity, policy) in invalid_policies() {
        let name = format!("create-{case}");
        let (c, o) = req(
            &a,
            Method::Post,
            SLICES,
            policy_slice(&name, capacity, policy),
        );
        if !has_cause(c, &o, ty, &format!("{POLICY}{path}"), fragment) {
            failures.push(format!(
                "create {case}: expected 422 {} {POLICY}{path}: ...{fragment}..., got {c}: {o}",
                ty.reason()
            ));
        }
    }

    // UPDATE: a changed capacity is validated like a new one.
    let (c, stored) = req(
        &a,
        Method::Post,
        SLICES,
        policy_slice(
            "upd",
            "10Gi",
            json!({"default": "1Gi", "validValues": ["1Gi"]}),
        ),
    );
    assert_eq!(c, 201, "{stored}");
    for (case, ty, path, fragment, capacity, policy) in invalid_policies() {
        let mut upd = stored.clone();
        upd["spec"]["devices"][0]["capacity"]["memory"] =
            json!({"value": capacity, "requestPolicy": policy});
        let (c, o) = req(&a, Method::Put, &format!("{SLICES}/upd"), upd);
        if !has_cause(c, &o, ty, &format!("{POLICY}{path}"), fragment) {
            failures.push(format!(
                "update {case}: expected 422 {} {POLICY}{path}: ...{fragment}..., got {c}: {o}",
                ty.reason()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // An update that leaves the capacity alone is not held to the policy
    // rules again, and a valid change is stored.
    let mut upd = stored;
    upd["spec"]["devices"][0]["attributes"] = json!({"model": {"string": "a100"}});
    let (c, o) = req(&a, Method::Put, &format!("{SLICES}/upd"), upd);
    assert_eq!(c, 200, "{o}");
    let mut upd = o;
    upd["spec"]["devices"][0]["capacity"]["memory"]["requestPolicy"] =
        json!({"default": "2Gi", "validRange": {"min": "2Gi", "step": "2Gi"}});
    let (c, o) = req(&a, Method::Put, &format!("{SLICES}/upd"), upd);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["spec"]["devices"][0]["capacity"]["memory"]["requestPolicy"]["validRange"]["step"], "2Gi",
        "{o}"
    );
}

// ---------------------------------------------------------------------------
// 19: template metadata allow-list, object metadata on update
// ---------------------------------------------------------------------------

#[test]
fn r5_19_template_metadata_admits_only_labels_and_annotations() {
    let a = api();
    let (c, o) = req(&a, Method::Post, TEMPLATES, template("valid"));
    assert_eq!(c, 201, "{o}");

    let mut t = Cases::new(&a);
    let fields: [(&str, Value); 13] = [
        ("name", json!("x")),
        ("generateName", json!("x-")),
        ("namespace", json!("dra")),
        ("selfLink", json!("/x")),
        // `validateFieldAllowList` lower-cases the first letter of `UID`.
        ("uID", json!("0b9f8f4c-3c5e-4a5e-9c4a-1a2b3c4d5e6f")),
        ("resourceVersion", json!("7")),
        ("generation", json!(3)),
        ("creationTimestamp", json!("2026-01-02T03:04:05Z")),
        ("deletionTimestamp", json!("2026-01-02T03:04:05Z")),
        ("deletionGracePeriodSeconds", json!(30)),
        (
            "ownerReferences",
            json!([{"apiVersion": "v1", "kind": "Pod", "name": "p", "uid": "u"}]),
        ),
        ("finalizers", json!(["example.com/keep"])),
        (
            "managedFields",
            json!([{"manager": "m", "operation": "Update", "apiVersion": "v1"}]),
        ),
    ];
    for (field, value) in fields {
        // The JSON name of `uID` is `uid`.
        let json_name = if field == "uID" { "uid" } else { field };
        t.post(
            field,
            TEMPLATES,
            template,
            T::Forbidden,
            &format!("spec.metadata.{field}"),
            "Forbidden: cannot be set",
            |o| o["spec"]["metadata"][json_name] = value,
        );
    }
    // Labels and annotations are still validated.
    t.post(
        "label-value",
        TEMPLATES,
        template,
        T::Invalid,
        "spec.metadata.labels",
        "a valid label must be an empty string or consist of alphanumeric characters",
        |o| o["spec"]["metadata"]["labels"] = json!({"app": "not a value"}),
    );
    t.finish();

    // An UPDATE validates the whole template again: a stored template cannot
    // gain a forbidden metadata field (which also changes the immutable
    // spec).
    let (c, stored) = req(&a, Method::Get, &format!("{TEMPLATES}/valid"), Value::Null);
    assert_eq!(c, 200, "{stored}");
    let mut upd = stored.clone();
    upd["spec"]["metadata"]["finalizers"] = json!(["example.com/keep"]);
    let (c, o) = req(&a, Method::Put, &format!("{TEMPLATES}/valid"), upd);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "spec.metadata.finalizers",
        "cannot be set",
    );
    assert_cause(c, &o, T::Invalid, "spec", "field is immutable");
    // Object metadata of the template itself is validated in full.
    let mut upd = stored;
    upd["metadata"]["finalizers"] = json!(["not a finalizer"]);
    let (c, o) = req(&a, Method::Put, &format!("{TEMPLATES}/valid"), upd);
    assert_cause(
        c,
        &o,
        T::Invalid,
        "metadata.finalizers",
        "name part must consist of alphanumeric characters",
    );
}

#[test]
fn r5_19_claim_and_class_updates_validate_object_metadata_in_full() {
    let a = api();
    let (c, stored_claim) = req(&a, Method::Post, CLAIMS, claim("c"));
    assert_eq!(c, 201, "{stored_claim}");
    let (c, stored_class) = req(&a, Method::Post, CLASSES, class("k"));
    assert_eq!(c, 201, "{stored_class}");

    for (kind, url, stored) in [
        ("claim", format!("{CLAIMS}/c"), &stored_claim),
        ("class", format!("{CLASSES}/k"), &stored_class),
    ] {
        // The reviewer's scenario: an invalid finalizer on PUT.
        let mut upd = stored.clone();
        upd["metadata"]["finalizers"] = json!(["not a finalizer"]);
        let (c, o) = req(&a, Method::Put, &url, upd);
        assert!(
            has_cause(
                c,
                &o,
                T::Invalid,
                "metadata.finalizers",
                "name part must consist of alphanumeric characters"
            ),
            "{kind}: {c} {o}"
        );
        let mut upd = stored.clone();
        upd["metadata"]["labels"] = json!({"app": "not a value"});
        let (c, o) = req(&a, Method::Put, &url, upd);
        assert!(
            has_cause(
                c,
                &o,
                T::Invalid,
                "metadata.labels",
                "a valid label must be an empty string or consist of alphanumeric characters"
            ),
            "{kind}: {c} {o}"
        );
        let mut upd = stored.clone();
        upd["metadata"]["annotations"] = json!({"not a key": "v"});
        let (c, o) = req(&a, Method::Put, &url, upd);
        assert!(
            has_cause(
                c,
                &o,
                T::Invalid,
                "metadata.annotations",
                "name part must consist of alphanumeric characters"
            ),
            "{kind}: {c} {o}"
        );
        let mut upd = stored.clone();
        upd["metadata"]["ownerReferences"] =
            json!([{"apiVersion": "v1", "kind": "Pod", "name": "p", "uid": ""}]);
        let (c, o) = req(&a, Method::Put, &url, upd);
        assert!(
            has_cause(
                c,
                &o,
                T::Required,
                "metadata.ownerReferences[0].uid",
                "Required value: must not be empty"
            ),
            "{kind}: {c} {o}"
        );
        // Valid metadata changes are stored, with the spec left alone.
        let mut upd = stored.clone();
        upd["metadata"]["finalizers"] = json!(["example.com/keep"]);
        upd["metadata"]["labels"] = json!({"app": "x"});
        let (c, o) = req(&a, Method::Put, &url, upd);
        assert_eq!(c, 200, "{kind}: {o}");
        assert_eq!(
            o["metadata"]["finalizers"],
            json!(["example.com/keep"]),
            "{o}"
        );
        assert_eq!(o["spec"], stored["spec"], "{kind}: {o}");
    }
}

// ---------------------------------------------------------------------------
// 20: defaults, disabled-gate fields, deallocated devices
// ---------------------------------------------------------------------------

fn undefaulted_devices() -> Value {
    json!({"requests": [
        {"name": "one", "exactly": {
            "deviceClassName": "c",
            "tolerations": [{"key": "example.com/t", "value": "v", "effect": "NoSchedule"}]
        }},
        {"name": "explicit", "exactly": {
            "deviceClassName": "c", "allocationMode": "ExactCount", "count": 3,
            "tolerations": [{"key": "example.com/t", "operator": "Exists"}]
        }},
        {"name": "all", "exactly": {"deviceClassName": "c", "allocationMode": "All"}},
        {"name": "alt", "firstAvailable": [
            {"name": "a", "deviceClassName": "c",
             "tolerations": [{"key": "example.com/t", "value": "v"}]},
            {"name": "b", "deviceClassName": "c", "allocationMode": "All"},
            {"name": "c", "deviceClassName": "c", "allocationMode": "ExactCount"}
        ]}
    ]})
}

#[track_caller]
fn assert_defaulted_devices(devices: &Value) {
    let requests = &devices["requests"];
    let one = &requests[0]["exactly"];
    assert_eq!(one["allocationMode"], "ExactCount", "{devices}");
    assert_eq!(one["count"], 1, "{devices}");
    assert_eq!(one["tolerations"][0]["operator"], "Equal", "{devices}");
    let explicit = &requests[1]["exactly"];
    assert_eq!(explicit["allocationMode"], "ExactCount", "{devices}");
    assert_eq!(explicit["count"], 3, "{devices}");
    assert_eq!(
        explicit["tolerations"][0]["operator"], "Exists",
        "{devices}"
    );
    let all = &requests[2]["exactly"];
    assert_eq!(all["allocationMode"], "All", "{devices}");
    assert!(all.get("count").is_none(), "`All` has no count: {devices}");
    let subs = &requests[3]["firstAvailable"];
    assert_eq!(subs[0]["allocationMode"], "ExactCount", "{devices}");
    assert_eq!(subs[0]["count"], 1, "{devices}");
    assert_eq!(subs[0]["tolerations"][0]["operator"], "Equal", "{devices}");
    assert_eq!(subs[1]["allocationMode"], "All", "{devices}");
    assert!(subs[1].get("count").is_none(), "{devices}");
    assert_eq!(subs[2]["allocationMode"], "ExactCount", "{devices}");
    assert_eq!(subs[2]["count"], 1, "{devices}");
}

#[test]
fn r5_20_claims_and_templates_are_defaulted() {
    let a = api();
    let mut c0 = claim("c");
    c0["spec"]["devices"] = undefaulted_devices();
    let (c, o) = req(&a, Method::Post, CLAIMS, c0);
    assert_eq!(c, 201, "{o}");
    assert_defaulted_devices(&o["spec"]["devices"]);
    let (c, o) = req(&a, Method::Get, &format!("{CLAIMS}/c"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_defaulted_devices(&o["spec"]["devices"]);
    // A PUT that sends the undefaulted spec again is the same spec (the
    // immutable spec is compared after defaulting).
    let mut again = o;
    again["spec"]["devices"] = undefaulted_devices();
    again["metadata"]["labels"] = json!({"app": "x"});
    let (c, o) = req(&a, Method::Put, &format!("{CLAIMS}/c"), again);
    assert_eq!(c, 200, "{o}");
    assert_defaulted_devices(&o["spec"]["devices"]);

    let mut t0 = template("t");
    t0["spec"]["spec"]["devices"] = undefaulted_devices();
    let (c, o) = req(&a, Method::Post, TEMPLATES, t0);
    assert_eq!(c, 201, "{o}");
    assert_defaulted_devices(&o["spec"]["spec"]["devices"]);
    let (c, o) = req(&a, Method::Get, &format!("{TEMPLATES}/t"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_defaulted_devices(&o["spec"]["spec"]["devices"]);

    // Status results: the toleration operator.
    let (c, o) = put_status(&a, NS, "c", |st| {
        let mut r = result("gpu.example.com");
        r["request"] = json!("one");
        r["tolerations"] = json!([{"key": "example.com/t", "value": "v"}]);
        st["allocation"] = allocation(json!([r]));
    });
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["status"]["allocation"]["devices"]["results"][0]["tolerations"][0]["operator"], "Equal",
        "{o}"
    );

    // What defaulting leaves invalid is rejected with upstream's causes.
    let mut t = Cases::new(&a);
    const EXACTLY: &str = "spec.devices.requests[0].exactly";
    t.post(
        "negative-count",
        CLAIMS,
        claim,
        T::Invalid,
        &format!("{EXACTLY}.count"),
        "Invalid value: -1: must be greater than zero",
        |o| o["spec"]["devices"]["requests"][0]["exactly"]["count"] = json!(-1),
    );
    t.post(
        "unknown-mode",
        CLAIMS,
        claim,
        T::NotSupported,
        &format!("{EXACTLY}.allocationMode"),
        "Unsupported value: \"Some\": supported values: \"All\", \"ExactCount\"",
        |o| o["spec"]["devices"]["requests"][0]["exactly"]["allocationMode"] = json!("Some"),
    );
    t.post(
        "all-with-count",
        CLAIMS,
        claim,
        T::Invalid,
        &format!("{EXACTLY}.count"),
        "must not be specified when allocationMode is 'All'",
        |o| {
            o["spec"]["devices"]["requests"][0]["exactly"]["allocationMode"] = json!("All");
        },
    );
    t.post(
        "unknown-toleration-operator",
        CLAIMS,
        claim,
        T::NotSupported,
        &format!("{EXACTLY}.tolerations[0].operator"),
        "Unsupported value: \"Matches\": supported values: \"Equal\", \"Exists\"",
        |o| {
            o["spec"]["devices"]["requests"][0]["exactly"]["tolerations"][0]["operator"] =
                json!("Matches");
        },
    );
    t.finish();
}

#[test]
fn r5_20_disabled_gate_fields_are_dropped_from_claims_and_templates() {
    let a = api();
    let derived = json!([{"name": "example.com/numa", "expression": "1"}]);
    let with_derived = |mut devices: Value| {
        devices["requests"][0]["exactly"]["derivedAttributes"] = derived.clone();
        devices["requests"][1]["firstAvailable"][0]["derivedAttributes"] = derived.clone();
        devices
    };
    let assert_dropped = |devices: &Value| {
        assert!(
            devices["requests"][0]["exactly"]
                .get("derivedAttributes")
                .is_none()
                && devices["requests"][1]["firstAvailable"][0]
                    .get("derivedAttributes")
                    .is_none(),
            "DRADerivedAttributes is off: {devices}"
        );
    };

    let mut c0 = claim("c");
    c0["spec"]["devices"] = with_derived(c0["spec"]["devices"].clone());
    let (c, o) = req(&a, Method::Post, CLAIMS, c0);
    assert_eq!(c, 201, "{o}");
    assert_dropped(&o["spec"]["devices"]);
    // On UPDATE the field is dropped before the immutability check.
    let mut upd = o;
    upd["spec"]["devices"] = with_derived(upd["spec"]["devices"].clone());
    upd["metadata"]["labels"] = json!({"app": "x"});
    let (c, o) = req(&a, Method::Put, &format!("{CLAIMS}/c"), upd);
    assert_eq!(c, 200, "{o}");
    assert_dropped(&o["spec"]["devices"]);

    let mut t0 = template("t");
    t0["spec"]["spec"]["devices"] = with_derived(t0["spec"]["spec"]["devices"].clone());
    let (c, o) = req(&a, Method::Post, TEMPLATES, t0);
    assert_eq!(c, 201, "{o}");
    assert_dropped(&o["spec"]["spec"]["devices"]);
    let mut upd = o;
    upd["spec"]["spec"]["devices"] = with_derived(upd["spec"]["spec"]["devices"].clone());
    let (c, o) = req(&a, Method::Put, &format!("{TEMPLATES}/t"), upd);
    assert_eq!(c, 200, "{o}");
    assert_dropped(&o["spec"]["spec"]["devices"]);

    // Status: `skipNodeOperations` (DRAOptionalNodeOperations, on in v1.38) is
    // stored; `consumedCounters` (DRASharedConsumableCapacity) is dropped from
    // a new allocation.
    create_claim(&a, NS, "s");
    let skip = json!(["NodeUnprepareResources"]);
    let (c, o) = put_status(&a, NS, "s", |st| {
        let mut r = result("gpu.example.com");
        r["skipNodeOperations"] = skip.clone();
        r["consumedCounters"] = json!([{"counterSet": "cs", "counters": {"mem": "1Gi"}}]);
        st["allocation"] = allocation(json!([r]));
    });
    assert_eq!(c, 200, "{o}");
    let stored = &o["status"]["allocation"]["devices"]["results"][0];
    assert_eq!(stored["device"], "g0", "{o}");
    assert_eq!(stored["skipNodeOperations"], skip);
    assert!(stored.get("consumedCounters").is_none(), "{o}");
}

#[test]
fn r5_20_resource_slice_defaults_and_disabled_gate_fields() {
    let a = api();
    let mut s = slice("s");
    let skip = json!(["NodeUnprepareResources"]);
    {
        let spec = spec(&mut s);
        spec["skipNodeOperations"] = skip.clone();
        spec["partitionTypeAttribute"] = json!("gpu.example.com/type");
        let device = &mut spec["devices"][0];
        device["attributes"]["model"] = json!({"strings": ["a", "b"]});
        device["nodeAllocatableResources"] = json!({"cpu": {}});
        device["consumesCounters"][0]["compatibilityGroups"] = json!(["g1"]);
    }
    let (c, o) = req(&a, Method::Post, SLICES, s.clone());
    assert_eq!(c, 201, "{o}");
    let stored = &o["spec"];
    // `DRAOptionalNodeOperations` and `DRAListTypeAttributes` are on in v1.38.
    assert_eq!(stored["skipNodeOperations"], skip);
    assert!(stored.get("partitionTypeAttribute").is_none(), "{o}");
    let device = &stored["devices"][0];
    assert_eq!(
        device["attributes"]["model"],
        json!({"strings": ["a", "b"]})
    );
    assert!(device.get("nodeAllocatableResources").is_none(), "{o}");
    assert_eq!(
        device["consumesCounters"][0],
        json!({"counterSet": "set-a", "counters": {"mem": {"value": "1"}}}),
        "{o}"
    );
    // `SetDefaults_DeviceTaint`: `timeAdded` is the request time.
    let added = device["taints"][0]["timeAdded"]
        .as_str()
        .unwrap_or_default();
    assert!(
        added.len() == 20 && added.ends_with('Z'),
        "timeAdded must be defaulted to an RFC 3339 second: {o}"
    );
    assert_eq!(o["metadata"]["generation"], 1, "{o}");

    let mut both = slice("both");
    spec(&mut both)["devices"][0]["attributes"]["model"] = json!({"string": "a", "strings": ["a"]});
    let (c, o2) = req(&a, Method::Post, SLICES, both);
    assert_cause(
        c,
        &o2,
        T::Invalid,
        "spec.devices[0].attributes[model]",
        "exactly one value must be specified",
    );

    // UPDATE: the fields are dropped again, a given `timeAdded` is kept, and
    // (as upstream, which compares the specs before dropping) the update
    // still counts as a spec change for `metadata.generation`.
    let mut upd = o.clone();
    spec(&mut upd)["partitionTypeAttribute"] = json!("gpu.example.com/type");
    let (c, o3) = req(&a, Method::Put, &format!("{SLICES}/s"), upd);
    assert_eq!(c, 200, "{o3}");
    assert_eq!(o3["spec"], o["spec"], "{o3}");
    assert_eq!(
        o3["spec"]["devices"][0]["taints"][0]["timeAdded"],
        o["spec"]["devices"][0]["taints"][0]["timeAdded"],
        "{o3}"
    );
    assert_eq!(o3["metadata"]["generation"], 2, "{o3}");
    // An update that changes nothing does not.
    let (c, o4) = req(&a, Method::Put, &format!("{SLICES}/s"), o3);
    assert_eq!(c, 200, "{o4}");
    assert_eq!(o4["metadata"]["generation"], 2, "{o4}");
}

#[test]
fn r5_20_status_of_deallocated_devices_is_pruned_before_validation() {
    let a = api();
    create_claim(&a, NS, "c");
    let two = |st: &mut Value| {
        let mut second = result("gpu.example.com");
        second["device"] = json!("g1");
        st["allocation"] = allocation(json!([result("gpu.example.com"), second]));
    };
    let (c, o) = put_status(&a, NS, "c", two);
    assert_eq!(c, 200, "{o}");
    let (c, o) = put_status(&a, NS, "c", |st| {
        let mut second = device_status("gpu.example.com");
        second["device"] = json!("g1");
        st["devices"] = json!([device_status("gpu.example.com"), second]);
    });
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["status"]["devices"].as_array().map(Vec::len),
        Some(2),
        "{o}"
    );

    // Deallocating with the device status still in the request: without the
    // pruning the write would fail ("must be an allocated device").
    let (c, o) = put_status(&a, NS, "c", |st| st["allocation"] = Value::Null);
    assert_eq!(c, 200, "{o}");
    assert!(o["status"].get("allocation").is_none(), "{o}");
    assert!(
        o["status"].get("devices").is_none(),
        "the status of deallocated devices must be pruned: {o}"
    );
    let (c, o) = req(&a, Method::Get, &format!("{CLAIMS}/c"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert!(o["status"].get("devices").is_none(), "{o}");

    // A status for a device that never was allocated is not pruned: it is
    // still an error.
    let (c, o) = put_status(&a, NS, "c", |st| {
        st["devices"] = json!([device_status("gpu.example.com")]);
    });
    assert_cause(
        c,
        &o,
        T::Invalid,
        "status.devices[0]",
        "must be an allocated device in the claim",
    );
}

#[test]
fn r6_p0_14_valid_values_huge_exponent_bounded_canonical_key() {
    let a = api();
    let mut s = slice("huge-exp");
    s["spec"]["devices"][0]["allowMultipleAllocations"] = json!(true);
    s["spec"]["devices"][0]["capacity"] = json!({
        "mem": {
            "value": "1e1000000",
            "requestPolicy": {
                "default": "1e999999",
                "validValues": ["1e999999", "10e999998"]
            }
        }
    });
    let (c, o) = req(&a, Method::Post, SLICES, s);
    assert_eq!(c, 422, "{o}");
    let causes = o["details"]["causes"].as_array().expect("causes");
    let dup = causes
        .iter()
        .find(|cause| {
            cause["reason"] == T::Duplicate.reason()
                && cause["field"] == "spec.devices[0].capacity[mem].requestPolicy.validValues[1]"
        })
        .unwrap_or_else(|| panic!("expected Duplicate cause on validValues[1]: {o}"));
    let msg = dup["message"].as_str().unwrap_or("");
    assert!(
        msg.len() < 256,
        "duplicate key must stay bounded instead of zero-expanding huge exponent (got {} bytes)",
        msg.len()
    );

    // Billion-scale exponent (`1e1000000000`) completes in O(input_len) memory/time without OOM.
    let mut s_billion = slice("huge-exp-billion");
    s_billion["spec"]["devices"][0]["allowMultipleAllocations"] = json!(true);
    s_billion["spec"]["devices"][0]["capacity"] = json!({
        "mem": {
            "value": "2e1000000000",
            "requestPolicy": {
                "default": "1e1000000000",
                "validValues": ["1e1000000000", "10e999999999"]
            }
        }
    });
    let (cb, ob) = req(&a, Method::Post, SLICES, s_billion);
    assert_cause(
        cb,
        &ob,
        T::Duplicate,
        "spec.devices[0].capacity[mem].requestPolicy.validValues[1]",
        "Duplicate value: \"1e1000000000\"",
    );

    // Exact numeric equality: 1 == 1.0 == 1000m, -0 == 0.
    for (name, cap, default, vals) in [
        ("eq-one", "10", "1", json!(["1", "1.0", "1000m"])),
        ("eq-zero", "10", "0", json!(["-0", "0"])),
    ] {
        let mut s2 = slice(name);
        s2["spec"]["devices"][0]["allowMultipleAllocations"] = json!(true);
        s2["spec"]["devices"][0]["capacity"] = json!({
            "mem": {
                "value": cap,
                "requestPolicy": {
                    "default": default,
                    "validValues": vals
                }
            }
        });
        let (c2, o2) = req(&a, Method::Post, SLICES, s2);
        assert_cause(
            c2,
            &o2,
            T::Duplicate,
            "spec.devices[0].capacity[mem].requestPolicy.validValues[1]",
            "Duplicate value",
        );
    }
}

#[test]
fn r6_p1_4_pod_status_resource_claim_statuses_validation() {
    let a = api();
    let pods = format!("/api/v1/namespaces/{NS}/pods");
    let (c, pod) = req(
        &a,
        Method::Post,
        &pods,
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "dra-pod", "namespace": NS},
            "spec": {
                "containers": [{"name": "c", "image": "busybox"}],
                "resourceClaims": [
                    {"name": "gpu", "resourceClaimTemplateName": "gpu-tmpl"}
                ]
            }
        }),
    );
    assert_eq!(c, 201, "{pod}");
    let status_url = format!("{pods}/dra-pod/status");
    let put_pod_status = |statuses: Value| {
        let (_, mut cur) = req(&a, Method::Get, &format!("{pods}/dra-pod"), Value::Null);
        cur["status"]["resourceClaimStatuses"] = statuses;
        req(&a, Method::Put, &status_url, cur)
    };

    // Explicitly empty resourceClaimName must be rejected.
    let (c, o) = put_pod_status(json!([{"name": "gpu", "resourceClaimName": ""}]));
    assert_cause(
        c,
        &o,
        T::Invalid,
        "status.resourceClaimStatuses[0].resourceClaimName",
        "lowercase RFC 1123 subdomain",
    );

    // Invalid (uppercase/underscore) resourceClaimName must be rejected.
    let (c, o) = put_pod_status(json!([{"name": "gpu", "resourceClaimName": "Bad_Claim"}]));
    assert_cause(
        c,
        &o,
        T::Invalid,
        "status.resourceClaimStatuses[0].resourceClaimName",
        "lowercase RFC 1123 subdomain",
    );

    // Unknown slot reference must be rejected.
    let (c, o) = put_pod_status(json!([{"name": "no-such-slot", "resourceClaimName": "claim-a"}]));
    assert_cause(
        c,
        &o,
        T::Invalid,
        "status.resourceClaimStatuses[0].name",
        "must match the name of an entry in `spec.resourceClaims`",
    );

    // Duplicate slot name must be rejected.
    let (c, o) = put_pod_status(json!([
        {"name": "gpu", "resourceClaimName": "claim-a"},
        {"name": "gpu", "resourceClaimName": "claim-b"}
    ]));
    assert_cause(
        c,
        &o,
        T::Duplicate,
        "status.resourceClaimStatuses[1].name",
        "Duplicate value: \"gpu\"",
    );

    // Absent resourceClaimName (null / omitted) is allowed.
    let (c, o) = put_pod_status(json!([{"name": "gpu"}]));
    assert_eq!(c, 200, "{o}");

    // Valid DNS-1123 subdomain resourceClaimName is allowed.
    let (c, o) = put_pod_status(json!([{"name": "gpu", "resourceClaimName": "dra-pod-gpu-abc"}]));
    assert_eq!(c, 200, "{o}");
}

#[test]
fn r6_p1_12_and_p1_13_dra_cel_selectors_admission_parity() {
    let a = api();
    for (idx, expr) in [
        r#"cel.bind(d, device.driver, d == "gpu.example.com")"#,
        r#"cel.bind(missing, device.attributes["no.such.domain"].nope, device.driver == "gpu.example.com")"#,
        r#"device.attributes.all(domain, attrs, size(attrs) >= 0)"#,
        r#"device.attributes.exists(domain, attrs, domain == "gpu.example.com" && size(attrs) >= 0)"#,
        r#"device.attributes.exists_one(domain, attrs, domain == "gpu.example.com")"#,
        r#"size(device.attributes.transformList(d, attrs, d)) >= 0"#,
        r#"size(device.attributes.transformList(d, attrs, size(attrs) > 0, d)) >= 0"#,
        r#"size(device.attributes.transformMap(d, attrs, size(attrs))) >= 0"#,
        r#"size(device.attributes.transformMapEntry(d, attrs, {d: size(attrs)})) >= 0"#,
        r#"[2, 1].sortBy(x, x)[0] == 1"#,
        r#"[3, 1, 2].sort()[0] == 1"#,
    ]
    .into_iter()
    .enumerate()
    {
        let mut dc = class(&format!("r6-cel-{idx}"));
        dc["spec"]["selectors"] = json!([{"cel": {"expression": expr}}]);
        let (c, o) = req(&a, Method::Post, CLASSES, dc);
        assert_eq!(c, 201, "expected admission to accept `{expr}`, got {c}: {o}");
    }

    // Cost estimation rejects unbounded/huge sortBy & two-var comprehensions.
    let mut expensive_sort = class("r6-cel-expensive-sort");
    expensive_sort["spec"]["selectors"] =
        json!([{"cel": {"expression": "lists.range(2000).sortBy(x, x)[0] == 0"}}]);
    let (c, o) = req(&a, Method::Post, CLASSES, expensive_sort);
    assert_cause(
        c,
        &o,
        T::Forbidden,
        "spec.selectors[0].cel.expression",
        "too complex, exceeds cost limit",
    );
}

#[test]
fn r6_p3_resource_slice_mixed_case_driver_warning() {
    let a = api();
    let expected_warning = r#"spec.driver: driver names should be lowercase; "GPU.Example.com" contains uppercase characters"#;

    let mut mixed = slice("mixed-driver");
    mixed["spec"]["driver"] = json!("GPU.Example.com");
    let reply = crate::common::call(&a, Method::Post, SLICES, &mixed);
    let rk_apiserver::rest::RestReply::Response(resp) = reply else {
        panic!("expected Response");
    };
    assert_eq!(resp.code, 201, "{}", String::from_utf8_lossy(&resp.body));
    assert!(
        resp.warnings.iter().any(|w| w == expected_warning),
        "expected mixed-case driver warning on create, got: {:?}",
        resp.warnings
    );

    // Update also returns the warning.
    let mut updated: Value = serde_json::from_slice(&resp.body).unwrap();
    updated["metadata"]["labels"] = json!({"updated": "true"});
    let reply = crate::common::call(&a, Method::Put, &format!("{SLICES}/mixed-driver"), &updated);
    let rk_apiserver::rest::RestReply::Response(resp) = reply else {
        panic!("expected Response");
    };
    assert_eq!(resp.code, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert!(
        resp.warnings.iter().any(|w| w == expected_warning),
        "expected mixed-case driver warning on update, got: {:?}",
        resp.warnings
    );

    // Lowercase driver produces no driver-case warning.
    let lower = slice("lower-driver");
    let reply = crate::common::call(&a, Method::Post, SLICES, &lower);
    let rk_apiserver::rest::RestReply::Response(resp) = reply else {
        panic!("expected Response");
    };
    assert_eq!(resp.code, 201);
    assert!(
        resp.warnings.is_empty(),
        "unexpected warnings for lowercase driver: {:?}",
        resp.warnings
    );
}
