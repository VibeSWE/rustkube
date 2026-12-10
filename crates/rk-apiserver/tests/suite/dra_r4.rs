//! Regression tests for the `rk-scheduler-preemption-dra` R4 review findings
//! on the `resource.k8s.io/v1` endpoints (upstream v1.37.3
//! `pkg/apis/resource/validation` and `pkg/registry/resource/*`):
//!
//! * P1-10: `ResourceClaim` create and `/status` validation (request limits,
//!   name uniqueness, allocation-result references, reservation transitions);
//! * P1-12: kind-specific create / update validation of `DeviceClass`,
//!   `ResourceClaimTemplate` and `ResourceSlice`, and `metadata.generation`
//!   tracking of `DeviceClass` and `ResourceSlice`;
//! * P1-13: the `ResourceSlice` field selectors `spec.driver`,
//!   `spec.nodeName` and `spec.pool.name` on LIST and WATCH.
//!
//! Every rejected request is checked for the exact cause (`field` and a
//! fragment of the upstream message), through the REST layer, so removing a
//! single validation rule (or its wiring into the registration) fails the
//! named case.

use core::task::{Context, Poll, Waker};

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::{RestReply, WatchResponse};
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call_raw, esc, json_of};
use crate::r4::req;

pub(crate) type Api = ApiPipeline<MvccCacher>;

pub(crate) const NS: &str = "dra";
pub(crate) const CLAIMS: &str = "/apis/resource.k8s.io/v1/namespaces/dra/resourceclaims";
pub(crate) const TEMPLATES: &str = "/apis/resource.k8s.io/v1/namespaces/dra/resourceclaimtemplates";
pub(crate) const CLASSES: &str = "/apis/resource.k8s.io/v1/deviceclasses";
pub(crate) const SLICES: &str = "/apis/resource.k8s.io/v1/resourceslices";
pub(crate) const SHARE_ID: &str = "00000000-0000-4000-8000-0000000000aa";

pub(crate) fn api() -> Api {
    let a = ApiPipeline::new(MvccCacher::new()).with_dynamic_resources();
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}),
    );
    assert_eq!(c, 201, "{o}");
    a
}

/// A valid device claim: one `exactly` request, one request with two
/// alternatives, a constraint and an opaque configuration.
pub(crate) fn devices() -> Value {
    json!({
        "requests": [
            {"name": "gpu", "exactly": {
                "deviceClassName": "gpu.example.com",
                "selectors": [{"cel": {"expression": "true"}}],
                "allocationMode": "ExactCount",
                "count": 2,
                "tolerations": [
                    {"key": "example.com/t", "operator": "Exists", "effect": "NoSchedule"}
                ]
            }},
            {"name": "alt", "firstAvailable": [
                {"name": "small", "deviceClassName": "small"},
                {"name": "large", "deviceClassName": "large", "allocationMode": "All"}
            ]}
        ],
        "constraints": [
            {"requests": ["gpu", "alt/small"], "matchAttribute": "gpu.example.com/model"}
        ],
        "config": [
            {"requests": ["alt"],
             "opaque": {"driver": "gpu.example.com", "parameters": {"mode": "fast"}}}
        ]
    })
}

pub(crate) fn claim(name: &str) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaim",
        "metadata": {"name": name, "namespace": NS},
        "spec": {"devices": devices()}
    })
}

pub(crate) fn template(name: &str) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaimTemplate",
        "metadata": {"name": name, "namespace": NS},
        "spec": {
            "metadata": {"labels": {"app": "x"}, "annotations": {"example.com/a": "b"}},
            "spec": {"devices": devices()}
        }
    })
}

pub(crate) fn class(name: &str) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "DeviceClass",
        "metadata": {"name": name},
        "spec": {
            "selectors": [{"cel": {"expression": "device.driver == 'gpu.example.com'"}}],
            "config": [
                {"opaque": {"driver": "gpu.example.com", "parameters": {"mode": "fast"}}}
            ],
            "extendedResourceName": "example.com/gpu"
        }
    })
}

/// A valid node-local slice with one fully featured device.
pub(crate) fn slice(name: &str) -> Value {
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
                "attributes": {
                    "model": {"string": "H100"},
                    "gpu.example.com/firmware": {"version": "1.2.3-rc.1+build.5"},
                    "cores": {"int": 8}
                },
                "capacity": {"memory": {"value": "80Gi"}},
                "taints": [{"key": "example.com/t", "value": "v", "effect": "NoSchedule"}],
                "consumesCounters": [
                    {"counterSet": "set-a", "counters": {"mem": {"value": "1"}}}
                ],
                "bindingConditions": ["example.com/ready"],
                "bindingFailureConditions": ["example.com/failed"]
            }]
        }
    })
}

/// A valid `/status` payload for [`claim`]: two results (one for a
/// subrequest), a configuration, one consumer and one device status.
fn status() -> Value {
    json!({
        "allocation": {"devices": {
            "results": [
                {"request": "gpu", "driver": "gpu.example.com", "pool": "pool-a/n1",
                 "device": "g0", "shareID": SHARE_ID,
                 "bindingConditions": ["example.com/ready"],
                 "bindingFailureConditions": ["example.com/failed"],
                 "tolerations": [{"key": "example.com/t", "operator": "Exists"}]},
                {"request": "alt/small", "driver": "gpu.example.com", "pool": "n1",
                 "device": "g1"}
            ],
            "config": [
                {"source": "FromClaim", "requests": ["alt"],
                 "opaque": {"driver": "gpu.example.com", "parameters": {"mode": "fast"}}}
            ]
        }},
        "reservedFor": [{"resource": "pods", "name": "p1", "uid": "uid-1"}],
        "devices": [{
            "driver": "gpu.example.com", "pool": "pool-a/n1", "device": "g0",
            "shareID": SHARE_ID,
            "data": {"k": "v"},
            "networkData": {"interfaceName": "eth0", "ips": ["10.0.0.1/24"],
                            "hardwareAddress": "aa:bb:cc:dd:ee:ff"}
        }]
    })
}

pub(crate) fn many(n: usize, f: impl Fn(usize) -> Value) -> Value {
    Value::Array((0..n).map(f).collect())
}

/// The cause type (`metav1.CauseType`) a message fragment stands for: every
/// `field.Error` body starts with its type's text, and the fragments below
/// either quote that start or the detail only that type carries. A fragment
/// that names none of them belongs to a `field.Invalid`.
fn cause_type(fragment: &str) -> &'static str {
    const TYPES: [(&[&str], &str); 6] = [
        (&["Required value"], "FieldValueRequired"),
        (&["Duplicate value"], "FieldValueDuplicate"),
        (
            &["Unsupported value", "supported values"],
            "FieldValueNotSupported",
        ),
        (&["Forbidden"], "FieldValueForbidden"),
        (&["Too long", "may not be more than"], "FieldValueTooLong"),
        (&["Too many", "must have at most"], "FieldValueTooMany"),
    ];
    TYPES
        .iter()
        .find(|(marks, _)| marks.iter().any(|m| fragment.contains(m)))
        .map_or("FieldValueInvalid", |(_, reason)| reason)
}

/// Whether `o` is a `422` `Invalid` `Status` carrying a cause at exactly
/// `field` whose message contains `fragment` and whose type is the one the
/// fragment stands for ([`cause_type`]): clients match on the cause type
/// (`reason`), not on the message.
fn has_cause(code: u16, o: &Value, field: &str, fragment: &str) -> bool {
    code == 422
        && o["reason"] == "Invalid"
        && o["details"]["causes"].as_array().is_some_and(|causes| {
            causes.iter().any(|c| {
                c["field"] == field
                    && c["reason"] == cause_type(fragment)
                    && c["message"].as_str().is_some_and(|m| m.contains(fragment))
            })
        })
}

#[track_caller]
fn assert_cause(code: u16, o: &Value, field: &str, fragment: &str) {
    assert!(
        has_cause(code, o, field, fragment),
        "expected 422 with cause {field}: ...{fragment}..., got {code}: {o}"
    );
}

/// Runs named negative cases and reports every case that was not rejected
/// with its expected cause.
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

    fn check(&mut self, case: &str, code: u16, o: &Value, field: &str, fragment: &str) {
        if !has_cause(code, o, field, fragment) {
            self.failures.push(format!(
                "{case}: expected 422 {field}: ...{fragment}..., got {code}: {o}"
            ));
        }
    }

    /// POSTs `make(<fresh name>)` after `edit` and expects the cause.
    fn post(
        &mut self,
        case: &str,
        url: &str,
        make: fn(&str) -> Value,
        field: &str,
        fragment: &str,
        edit: impl FnOnce(&mut Value),
    ) {
        self.seq += 1;
        let mut obj = make(&format!("case-{}", self.seq));
        edit(&mut obj);
        let (code, o) = req(self.api, Method::Post, url, obj);
        self.check(case, code, &o, field, fragment);
    }

    /// Creates a fresh valid claim, PUTs `status()` after `edit` to its
    /// `/status` and expects the cause.
    fn status(&mut self, case: &str, field: &str, fragment: &str, edit: impl FnOnce(&mut Value)) {
        self.seq += 1;
        let name = format!("case-{}", self.seq);
        let (code, mut obj) = req(self.api, Method::Post, CLAIMS, claim(&name));
        assert_eq!(code, 201, "{obj}");
        let mut st = status();
        edit(&mut st);
        obj["status"] = st;
        let (code, o) = req(
            self.api,
            Method::Put,
            &format!("{CLAIMS}/{name}/status"),
            obj,
        );
        self.check(case, code, &o, field, fragment);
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

fn reqs(o: &mut Value) -> &mut Value {
    &mut o["spec"]["devices"]["requests"]
}

fn exactly(o: &mut Value) -> &mut Value {
    &mut o["spec"]["devices"]["requests"][0]["exactly"]
}

fn subs(o: &mut Value) -> &mut Value {
    &mut o["spec"]["devices"]["requests"][1]["firstAvailable"]
}

const REQ: &str = "spec.devices.requests";
const EXACTLY: &str = "spec.devices.requests[0].exactly";
const SUBS: &str = "spec.devices.requests[1].firstAvailable";
const LABEL: &str = "a lowercase RFC 1123 label must consist of";
const SUBDOMAIN: &str = "a lowercase RFC 1123 subdomain must consist of";
const REF: &str = "must be the name of a request in the claim";

// ---------------------------------------------------------------------------
// P1-10: ResourceClaim create validation
// ---------------------------------------------------------------------------

#[test]
fn r4_p1_10_resource_claim_create_rejects_invalid_requests() {
    let a = api();
    let (c, o) = req(&a, Method::Post, CLAIMS, claim("valid"));
    assert_eq!(c, 201, "the baseline claim must be valid: {o}");
    // Limits are inclusive: 32 requests with 8 alternatives each are valid.
    let mut at_limit = claim("at-limit");
    at_limit["spec"]["devices"] = json!({"requests": many(32, |i| json!({
        "name": format!("r{i}"),
        "firstAvailable": many(8, |j| json!({"name": format!("s{j}"), "deviceClassName": "c"}))
    }))});
    let (c, o) = req(&a, Method::Post, CLAIMS, at_limit);
    assert_eq!(c, 201, "{o}");

    let mut t = Cases::new(&a);
    let mut post = |case: &str, field: &str, fragment: &str, edit: &dyn Fn(&mut Value)| {
        t.post(case, CLAIMS, claim, field, fragment, edit);
    };

    // The reviewer's scenarios: nine alternatives, duplicate subrequest names.
    post(
        "nine-first-available",
        SUBS,
        "must have at most 8 items",
        &|o| {
            *subs(o) = many(
                9,
                |i| json!({"name": format!("s{i}"), "deviceClassName": "c"}),
            );
        },
    );
    post(
        "duplicate-subrequest-name",
        &format!("{SUBS}[1]"),
        "Duplicate value: \"small\"",
        &|o| {
            subs(o)[1]["name"] = json!("small");
        },
    );

    post(
        "too-many-requests",
        REQ,
        "must have at most 32 items",
        &|o| {
            *reqs(o) = many(
                33,
                |i| json!({"name": format!("r{i}"), "exactly": {"deviceClassName": "c"}}),
            );
        },
    );
    post(
        "request-name-format",
        &format!("{REQ}[0].name"),
        LABEL,
        &|o| {
            reqs(o)[0]["name"] = json!("GPU");
        },
    );
    post(
        "duplicate-request-name",
        &format!("{REQ}[1]"),
        "Duplicate value: \"gpu\"",
        &|o| {
            reqs(o)[1]["name"] = json!("gpu");
        },
    );
    post(
        "neither-exactly-nor-first-available",
        &format!("{REQ}[0]"),
        "Required value: exactly one of `exactly` or `firstAvailable` is required",
        &|o| {
            reqs(o)[0].as_object_mut().unwrap().remove("exactly");
        },
    );
    post(
        "both-exactly-and-first-available",
        &format!("{REQ}[0]"),
        "but multiple fields are set",
        &|o| {
            reqs(o)[0]["firstAvailable"] = json!([{"name": "s", "deviceClassName": "c"}]);
        },
    );
    post(
        "subrequest-name-format",
        &format!("{SUBS}[0].name"),
        LABEL,
        &|o| {
            subs(o)[0]["name"] = json!("Small");
        },
    );
    post(
        "subrequest-class-required",
        &format!("{SUBS}[0].deviceClassName"),
        "Required value",
        &|o| {
            subs(o)[0]["deviceClassName"] = json!("");
        },
    );
    post(
        "exactly-class-required",
        &format!("{EXACTLY}.deviceClassName"),
        "Required value",
        &|o| {
            exactly(o)["deviceClassName"] = json!("");
        },
    );
    post(
        "exactly-class-format",
        &format!("{EXACTLY}.deviceClassName"),
        SUBDOMAIN,
        &|o| {
            exactly(o)["deviceClassName"] = json!("Bad_Class");
        },
    );
    post(
        "too-many-selectors",
        &format!("{EXACTLY}.selectors"),
        "must have at most 32 items",
        &|o| {
            exactly(o)["selectors"] = many(33, |_| json!({"cel": {"expression": "true"}}));
        },
    );
    post(
        "selector-cel-required",
        &format!("{EXACTLY}.selectors[0].cel"),
        "Required value",
        &|o| {
            exactly(o)["selectors"] = json!([{}]);
        },
    );
    post(
        "selector-expression-too-long",
        &format!("{EXACTLY}.selectors[0].cel.expression"),
        "may not be more than 10240 bytes",
        &|o| {
            exactly(o)["selectors"][0]["cel"]["expression"] = json!("1".repeat(10 * 1024 + 1));
        },
    );
    post(
        "allocation-mode-unsupported",
        &format!("{EXACTLY}.allocationMode"),
        "Unsupported value: \"Some\"",
        &|o| {
            exactly(o)["allocationMode"] = json!("Some");
        },
    );
    post(
        "count-with-mode-all",
        &format!("{EXACTLY}.count"),
        "must not be specified when allocationMode is 'All'",
        &|o| {
            exactly(o)["allocationMode"] = json!("All");
        },
    );
    post(
        "count-negative",
        &format!("{EXACTLY}.count"),
        "must be greater than zero",
        &|o| {
            exactly(o)["count"] = json!(-1);
        },
    );
    let tol = format!("{EXACTLY}.tolerations[0]");
    post(
        "toleration-key-format",
        &format!("{tol}.key"),
        "name part must consist of",
        &|o| {
            exactly(o)["tolerations"][0]["key"] = json!("bad key!");
        },
    );
    post(
        "toleration-exists-with-value",
        &format!("{tol}.value"),
        "must be empty for operator `Exists`",
        &|o| {
            exactly(o)["tolerations"][0]["value"] = json!("v");
        },
    );
    post(
        "toleration-equal-value-format",
        &format!("{tol}.value"),
        "a valid label must be an empty string or consist of",
        &|o| {
            exactly(o)["tolerations"][0] = json!({"key": "k", "value": "bad value!"});
        },
    );
    post(
        "toleration-operator-unsupported",
        &format!("{tol}.operator"),
        "Unsupported value: \"Gt\"",
        &|o| {
            exactly(o)["tolerations"][0]["operator"] = json!("Gt");
        },
    );
    post(
        "toleration-effect-unsupported",
        &format!("{tol}.effect"),
        "Unsupported value: \"Sometimes\"",
        &|o| {
            exactly(o)["tolerations"][0]["effect"] = json!("Sometimes");
        },
    );
    t.finish();
}

#[test]
fn r4_p1_10_resource_claim_create_rejects_invalid_constraints_and_config() {
    let a = api();
    let mut t = Cases::new(&a);
    let mut post = |case: &str, field: &str, fragment: &str, edit: &dyn Fn(&mut Value)| {
        t.post(case, CLAIMS, claim, field, fragment, edit);
    };
    fn constraint(o: &mut Value) -> &mut Value {
        &mut o["spec"]["devices"]["constraints"][0]
    }
    fn config(o: &mut Value) -> &mut Value {
        &mut o["spec"]["devices"]["config"][0]
    }
    const CONSTRAINT: &str = "spec.devices.constraints[0]";
    const CONFIG: &str = "spec.devices.config[0]";
    let attr = format!("{CONSTRAINT}.matchAttribute");

    post(
        "too-many-constraints",
        "spec.devices.constraints",
        "must have at most 32 items",
        &|o| {
            o["spec"]["devices"]["constraints"] =
                many(33, |_| json!({"matchAttribute": "gpu.example.com/model"}));
        },
    );
    post(
        "constraint-request-unknown",
        &format!("{CONSTRAINT}.requests[0]"),
        REF,
        &|o| {
            constraint(o)["requests"] = json!(["nope"]);
        },
    );
    post(
        "constraint-subrequest-unknown",
        &format!("{CONSTRAINT}.requests[0]"),
        REF,
        &|o| {
            constraint(o)["requests"] = json!(["alt/nope"]);
        },
    );
    post(
        "constraint-subrequest-of-exact-request",
        &format!("{CONSTRAINT}.requests[0]"),
        REF,
        &|o| {
            constraint(o)["requests"] = json!(["gpu/small"]);
        },
    );
    post(
        "constraint-request-too-many-segments",
        &format!("{CONSTRAINT}.requests[0]"),
        REF,
        &|o| {
            constraint(o)["requests"] = json!(["alt/small/x"]);
        },
    );
    post(
        "constraint-request-segment-format",
        &format!("{CONSTRAINT}.requests[0]"),
        LABEL,
        &|o| {
            constraint(o)["requests"] = json!(["Alt"]);
        },
    );
    post(
        "constraint-requests-duplicate",
        &format!("{CONSTRAINT}.requests[1]"),
        "Duplicate value: \"gpu\"",
        &|o| {
            constraint(o)["requests"] = json!(["gpu", "gpu"]);
        },
    );
    post(
        "constraint-requests-too-many",
        &format!("{CONSTRAINT}.requests"),
        "must have at most 32 items",
        &|o| {
            constraint(o)["requests"] = many(33, |_| json!("gpu"));
        },
    );
    post(
        "constraint-attribute-required",
        CONSTRAINT,
        "Required value: exactly one of \"matchAttribute\" or \"distinctAttribute\" is required",
        &|o| {
            constraint(o)
                .as_object_mut()
                .unwrap()
                .remove("matchAttribute");
        },
    );
    post(
        "match-attribute-not-fully-qualified",
        &attr,
        "a fully qualified name must be a domain and a name separated by a slash",
        &|o| {
            constraint(o)["matchAttribute"] = json!("model");
        },
    );
    post(
        "match-attribute-identifier-format",
        &attr,
        "a valid C identifier must start with",
        &|o| {
            constraint(o)["matchAttribute"] = json!("gpu.example.com/bad-id");
        },
    );
    post(
        "match-attribute-bare-identifier-format",
        &attr,
        "a valid C identifier must start with",
        &|o| {
            constraint(o)["matchAttribute"] = json!("bad-id");
        },
    );
    post(
        "match-attribute-identifier-too-long",
        &attr,
        "may not be more than 32 bytes",
        &|o| {
            constraint(o)["matchAttribute"] = json!(format!("gpu.example.com/{}", "a".repeat(33)));
        },
    );
    post(
        "match-attribute-empty-domain",
        &attr,
        "the domain must not be empty",
        &|o| {
            constraint(o)["matchAttribute"] = json!("/model");
        },
    );
    post(
        "match-attribute-empty-name",
        &attr,
        "the name must not be empty",
        &|o| {
            constraint(o)["matchAttribute"] = json!("gpu.example.com/");
        },
    );
    post("match-attribute-domain-format", &attr, SUBDOMAIN, &|o| {
        constraint(o)["matchAttribute"] = json!("bad_domain!/model");
    });
    post(
        "distinct-attribute-not-fully-qualified",
        &format!("{CONSTRAINT}.distinctAttribute"),
        "a fully qualified name must be a domain and a name separated by a slash",
        &|o| {
            *constraint(o) = json!({"requests": ["gpu"], "distinctAttribute": "model"});
        },
    );

    post(
        "too-many-config",
        "spec.devices.config",
        "must have at most 32 items",
        &|o| {
            o["spec"]["devices"]["config"] = many(
                33,
                |_| json!({"opaque": {"driver": "gpu.example.com", "parameters": {"a": 1}}}),
            );
        },
    );
    post(
        "config-request-unknown",
        &format!("{CONFIG}.requests[0]"),
        REF,
        &|o| {
            config(o)["requests"] = json!(["nope"]);
        },
    );
    post(
        "config-opaque-required",
        &format!("{CONFIG}.opaque"),
        "Required value",
        &|o| {
            config(o).as_object_mut().unwrap().remove("opaque");
        },
    );
    post(
        "config-driver-required",
        &format!("{CONFIG}.opaque.driver"),
        "Required value",
        &|o| {
            config(o)["opaque"]["driver"] = json!("");
        },
    );
    post(
        "config-driver-too-long",
        &format!("{CONFIG}.opaque.driver"),
        "may not be more than 63 bytes",
        &|o| {
            config(o)["opaque"]["driver"] = json!("a".repeat(64));
        },
    );
    post(
        "config-driver-format",
        &format!("{CONFIG}.opaque.driver"),
        SUBDOMAIN,
        &|o| {
            config(o)["opaque"]["driver"] = json!("bad driver");
        },
    );
    post(
        "config-parameters-required",
        &format!("{CONFIG}.opaque.parameters"),
        "Required value",
        &|o| {
            config(o)["opaque"]
                .as_object_mut()
                .unwrap()
                .remove("parameters");
        },
    );
    post(
        "config-parameters-not-an-object",
        &format!("{CONFIG}.opaque.parameters"),
        "must be a valid JSON object",
        &|o| {
            config(o)["opaque"]["parameters"] = json!(5);
        },
    );
    post(
        "config-parameters-too-long",
        &format!("{CONFIG}.opaque.parameters"),
        "may not be more than 10240 bytes",
        &|o| {
            config(o)["opaque"]["parameters"] = json!({"blob": "x".repeat(10 * 1024)});
        },
    );
    t.finish();
}

// ---------------------------------------------------------------------------
// P1-10: ResourceClaim /status validation
// ---------------------------------------------------------------------------

#[test]
fn r4_p1_10_resource_claim_status_rejects_invalid_allocations() {
    let a = api();
    // Baseline: the unmodified status is accepted.
    let (c, mut obj) = req(&a, Method::Post, CLAIMS, claim("valid"));
    assert_eq!(c, 201, "{obj}");
    obj["status"] = status();
    let (c, o) = req(&a, Method::Put, &format!("{CLAIMS}/valid/status"), obj);
    assert_eq!(c, 200, "the baseline status must be valid: {o}");
    assert_eq!(
        o["status"]["allocation"]["devices"]["results"][1]["request"],
        "alt/small"
    );

    let mut t = Cases::new(&a);
    fn result(s: &mut Value) -> &mut Value {
        &mut s["allocation"]["devices"]["results"][0]
    }
    fn config(s: &mut Value) -> &mut Value {
        &mut s["allocation"]["devices"]["config"][0]
    }
    const RESULTS: &str = "status.allocation.devices.results";
    const RESULT: &str = "status.allocation.devices.results[0]";
    const CONFIG: &str = "status.allocation.devices.config[0]";

    // The reviewer's scenario: a result for a request the spec does not declare.
    t.status(
        "result-request-undeclared",
        &format!("{RESULT}.request"),
        REF,
        |s| {
            result(s)["request"] = json!("r");
        },
    );
    t.status(
        "result-subrequest-undeclared",
        &format!("{RESULT}.request"),
        REF,
        |s| {
            result(s)["request"] = json!("alt/nope");
        },
    );
    t.status(
        "too-many-results",
        RESULTS,
        "must have at most 32 items",
        |s| {
            s["allocation"]["devices"]["results"] = many(33, |i| {
                json!({"request": "gpu", "driver": "gpu.example.com", "pool": "n1",
                   "device": format!("g{i}")})
            });
            s["devices"] = json!([]);
        },
    );
    t.status(
        "result-driver-required",
        &format!("{RESULT}.driver"),
        "Required value",
        |s| {
            result(s)["driver"] = json!("");
            s["devices"] = json!([]);
        },
    );
    t.status(
        "result-pool-required",
        &format!("{RESULT}.pool"),
        "Required value",
        |s| {
            result(s)["pool"] = json!("");
            s["devices"] = json!([]);
        },
    );
    t.status(
        "result-pool-format",
        &format!("{RESULT}.pool"),
        SUBDOMAIN,
        |s| {
            result(s)["pool"] = json!("pool-a/Bad_Pool");
            s["devices"] = json!([]);
        },
    );
    t.status(
        "result-pool-too-long",
        &format!("{RESULT}.pool"),
        "may not be more than 253 bytes",
        |s| {
            result(s)["pool"] = json!(vec!["a".repeat(63); 4].join("/"));
            s["devices"] = json!([]);
        },
    );
    t.status(
        "result-device-format",
        &format!("{RESULT}.device"),
        LABEL,
        |s| {
            result(s)["device"] = json!("G0");
            s["devices"] = json!([]);
        },
    );
    t.status(
        "too-many-binding-conditions",
        &format!("{RESULT}.bindingConditions"),
        "must have at most 4 items",
        |s| {
            result(s)["bindingConditions"] = many(5, |i| json!(format!("example.com/c{i}")));
        },
    );
    t.status(
        "too-many-binding-failure-conditions",
        &format!("{RESULT}.bindingFailureConditions"),
        "must have at most 4 items",
        |s| {
            result(s)["bindingFailureConditions"] = many(5, |i| json!(format!("example.com/f{i}")));
        },
    );
    t.status(
        "binding-condition-format",
        &format!("{RESULT}.bindingConditions[0]"),
        "name part must consist of",
        |s| {
            result(s)["bindingConditions"] = json!(["bad name!"]);
        },
    );
    t.status(
        "binding-failure-condition-format",
        &format!("{RESULT}.bindingFailureConditions[0]"),
        "name part must consist of",
        |s| {
            result(s)["bindingFailureConditions"] = json!(["bad name!"]);
        },
    );
    t.status(
        "binding-condition-duplicate",
        &format!("{RESULT}.bindingConditions[1]"),
        "Duplicate value",
        |s| {
            result(s)["bindingConditions"] = json!(["example.com/ready", "example.com/ready"]);
        },
    );
    t.status(
        "binding-failure-condition-duplicate",
        &format!("{RESULT}.bindingFailureConditions[1]"),
        "Duplicate value",
        |s| {
            result(s)["bindingFailureConditions"] =
                json!(["example.com/failed", "example.com/failed"]);
        },
    );
    t.status(
        "binding-conditions-overlap",
        &format!("{RESULT}.bindingFailureConditions[0]"),
        "bindingFailureConditions must not overlap with bindingConditions",
        |s| {
            result(s)["bindingFailureConditions"] = json!(["example.com/ready"]);
        },
    );
    t.status(
        "binding-conditions-required",
        &format!("{RESULT}.bindingConditions"),
        "bindingConditions are required to use bindingFailureConditions",
        |s| {
            result(s)["bindingConditions"] = json!([]);
        },
    );
    t.status(
        "binding-failure-conditions-required",
        &format!("{RESULT}.bindingFailureConditions"),
        "bindingFailureConditions are required to use bindingConditions",
        |s| {
            result(s)["bindingFailureConditions"] = json!([]);
        },
    );
    t.status(
        "result-toleration-operator",
        &format!("{RESULT}.tolerations[0].operator"),
        "Unsupported value: \"Gt\"",
        |s| {
            result(s)["tolerations"][0]["operator"] = json!("Gt");
        },
    );
    t.status(
        "share-id-not-a-uuid",
        &format!("{RESULT}.shareID"),
        "error validating uid: invalid UUID length: 16",
        |s| {
            result(s)["shareID"] = json!("NOT-A-VALID-UUID");
            s["devices"] = json!([]);
        },
    );
    t.status(
        "share-id-malformed",
        &format!("{RESULT}.shareID"),
        "error validating uid: invalid UUID format",
        |s| {
            result(s)["shareID"] = json!("0000000000000-4000-8000-0000000000aa");
            s["devices"] = json!([]);
        },
    );
    t.status(
        "share-id-uppercase",
        &format!("{RESULT}.shareID"),
        "uid must be in RFC 4122 normalized form",
        |s| {
            result(s)["shareID"] = json!("00000000-0000-4000-8000-0000000000AA");
            s["devices"] = json!([]);
        },
    );
    t.status(
        "share-id-urn-form",
        &format!("{RESULT}.shareID"),
        "uid must be in RFC 4122 normalized form",
        |s| {
            result(s)["shareID"] = json!(format!("urn:uuid:{SHARE_ID}"));
            s["devices"] = json!([]);
        },
    );

    t.status(
        "too-many-allocation-config",
        "status.allocation.devices.config",
        "must have at most 64 items",
        |s| {
            s["allocation"]["devices"]["config"] = many(65, |_| {
                json!({"source": "FromClass",
                       "opaque": {"driver": "gpu.example.com", "parameters": {"a": 1}}})
            });
        },
    );
    t.status(
        "config-source-required",
        &format!("{CONFIG}.source"),
        "Required value",
        |s| {
            config(s)["source"] = json!("");
        },
    );
    t.status(
        "config-source-unsupported",
        &format!("{CONFIG}.source"),
        "Unsupported value: \"FromNowhere\"",
        |s| {
            config(s)["source"] = json!("FromNowhere");
        },
    );
    t.status(
        "config-request-undeclared",
        &format!("{CONFIG}.requests[0]"),
        REF,
        |s| {
            config(s)["requests"] = json!(["r"]);
        },
    );
    t.status(
        "config-opaque-required",
        &format!("{CONFIG}.opaque"),
        "Required value",
        |s| {
            config(s).as_object_mut().unwrap().remove("opaque");
        },
    );
    t.finish();
}

#[test]
fn r4_p1_10_resource_claim_status_rejects_invalid_consumers_and_devices() {
    let a = api();
    let mut t = Cases::new(&a);
    fn device(s: &mut Value) -> &mut Value {
        &mut s["devices"][0]
    }
    const RESERVED: &str = "status.reservedFor";
    const DEVICE: &str = "status.devices[0]";

    t.status(
        "too-many-consumers",
        RESERVED,
        "must have at most 256 items",
        |s| {
            s["reservedFor"] = many(
                257,
                |i| json!({"resource": "pods", "name": format!("p{i}"), "uid": format!("u{i}")}),
            );
        },
    );
    t.status(
        "consumer-resource-required",
        &format!("{RESERVED}[0].resource"),
        "Required value",
        |s| {
            s["reservedFor"][0]["resource"] = json!("");
        },
    );
    t.status(
        "consumer-name-required",
        &format!("{RESERVED}[0].name"),
        "Required value",
        |s| {
            s["reservedFor"][0]["name"] = json!("");
        },
    );
    t.status(
        "consumer-uid-required",
        &format!("{RESERVED}[0].uid"),
        "Required value",
        |s| {
            s["reservedFor"][0]["uid"] = json!("");
        },
    );
    t.status(
        "consumer-uid-duplicate",
        &format!("{RESERVED}[1]"),
        "Duplicate value: \"uid-1\"",
        |s| {
            s["reservedFor"] = json!([
                {"resource": "pods", "name": "p1", "uid": "uid-1"},
                {"resource": "pods", "name": "p2", "uid": "uid-1"}
            ]);
        },
    );
    t.status(
        "consumer-without-allocation",
        RESERVED,
        "Forbidden: may not be specified when `allocated` is not set",
        |s| {
            s["allocation"] = json!(null);
            s["devices"] = json!([]);
        },
    );

    t.status(
        "device-not-allocated",
        DEVICE,
        "must be an allocated device in the claim",
        |s| {
            device(s)["device"] = json!("g9");
        },
    );
    t.status(
        "device-share-id-not-allocated",
        DEVICE,
        "must be an allocated device in the claim",
        |s| {
            device(s).as_object_mut().unwrap().remove("shareID");
        },
    );
    t.status(
        "device-duplicate",
        "status.devices[1]",
        "Duplicate value",
        |s| {
            let first = device(s).clone();
            s["devices"] = json!([first.clone(), first]);
        },
    );
    t.status(
        "device-driver-required",
        &format!("{DEVICE}.driver"),
        "Required value",
        |s| {
            device(s)["driver"] = json!("");
        },
    );
    t.status(
        "device-pool-required",
        &format!("{DEVICE}.pool"),
        "Required value",
        |s| {
            device(s)["pool"] = json!("");
        },
    );
    t.status(
        "device-name-format",
        &format!("{DEVICE}.device"),
        LABEL,
        |s| {
            device(s)["device"] = json!("G0");
        },
    );
    t.status(
        "device-share-id-format",
        &format!("{DEVICE}.shareID"),
        "uid must be in RFC 4122 normalized form",
        |s| {
            device(s)["shareID"] = json!("00000000-0000-4000-8000-0000000000AA");
        },
    );
    t.status(
        "device-too-many-conditions",
        &format!("{DEVICE}.conditions"),
        "must have at most 8 items",
        |s| {
            device(s)["conditions"] = many(9, |i| {
                json!({"type": format!("C{i}"), "status": "True", "reason": "Ok",
                       "message": "", "lastTransitionTime": "2026-01-01T00:00:00Z"})
            });
        },
    );
    t.status(
        "device-data-not-an-object",
        &format!("{DEVICE}.data"),
        "must be a valid JSON object",
        |s| {
            device(s)["data"] = json!([1, 2]);
        },
    );
    t.status(
        "device-data-too-long",
        &format!("{DEVICE}.data"),
        "may not be more than 10240 bytes",
        |s| {
            device(s)["data"] = json!({"blob": "x".repeat(10 * 1024)});
        },
    );
    t.status(
        "network-interface-name-too-long",
        &format!("{DEVICE}.networkData.interfaceName"),
        "may not be more than 256 bytes",
        |s| {
            device(s)["networkData"]["interfaceName"] = json!("i".repeat(257));
        },
    );
    t.status(
        "network-hardware-address-too-long",
        &format!("{DEVICE}.networkData.hardwareAddress"),
        "may not be more than 128 bytes",
        |s| {
            device(s)["networkData"]["hardwareAddress"] = json!("a".repeat(129));
        },
    );
    t.status(
        "network-too-many-ips",
        &format!("{DEVICE}.networkData.ips"),
        "must have at most 16 items",
        |s| {
            device(s)["networkData"]["ips"] = many(17, |i| json!(format!("10.0.0.{i}/24")));
        },
    );
    t.status(
        "network-duplicate-ip",
        &format!("{DEVICE}.networkData.ips[1]"),
        "Duplicate value",
        |s| {
            device(s)["networkData"]["ips"] = json!(["10.0.0.1/24", "10.0.0.1/24"]);
        },
    );
    t.finish();
}

/// Reservation and allocation transitions on one claim.
#[test]
fn r4_p1_10_resource_claim_status_transitions() {
    let a = api();
    let url = format!("{CLAIMS}/c");
    let status_url = format!("{url}/status");
    let mut c0 = claim("c");
    c0["metadata"]["finalizers"] = json!(["resource.kubernetes.io/delete-protection"]);
    let (c, created) = req(&a, Method::Post, CLAIMS, c0);
    assert_eq!(c, 201, "{created}");

    // Allocate and reserve for one consumer.
    let mut alloc = created.clone();
    alloc["status"] = status();
    let (c, allocated) = req(&a, Method::Put, &status_url, alloc);
    assert_eq!(c, 200, "{allocated}");

    // A populated allocation is immutable, whatever the change.
    let mut in_place = allocated.clone();
    in_place["status"]["allocation"]["devices"]["results"][1]["device"] = json!("g2");
    let (c, o) = req(&a, Method::Put, &status_url, in_place);
    assert_cause(c, &o, "status.allocation", "field is immutable");
    // An unchanged allocation is not validated again: a second consumer is
    // added without re-checking the stored results.
    let mut second = allocated.clone();
    second["status"]["reservedFor"]
        .as_array_mut()
        .unwrap()
        .push(json!({"resource": "pods", "name": "p2", "uid": "uid-2"}));
    let (c, two) = req(&a, Method::Put, &status_url, second);
    assert_eq!(c, 200, "{two}");
    assert_eq!(two["status"]["reservedFor"].as_array().unwrap().len(), 2);

    // Deallocating while consumers remain is rejected.
    let mut dealloc_reserved = two.clone();
    dealloc_reserved["status"]["allocation"] = json!(null);
    dealloc_reserved["status"]["devices"] = json!([]);
    let (c, o) = req(&a, Method::Put, &status_url, dealloc_reserved);
    assert_cause(
        c,
        &o,
        "status.reservedFor",
        "Forbidden: may not be specified when `allocated` is not set",
    );

    // The claim is being deleted (the finalizer keeps it): consumers may be
    // removed or kept, but none may be added.
    let (c, o) = req(&a, Method::Delete, &url, json!(null));
    assert!(c == 200 || c == 202, "{c}: {o}");
    let (c, deleting) = req(&a, Method::Get, &url, json!(null));
    assert_eq!(c, 200, "{deleting}");
    assert!(
        deleting["metadata"]["deletionTimestamp"].is_string(),
        "{deleting}"
    );

    let mut add = deleting.clone();
    add["status"]["reservedFor"]
        .as_array_mut()
        .unwrap()
        .push(json!({"resource": "pods", "name": "p3", "uid": "uid-3"}));
    let (c, o) = req(&a, Method::Put, &status_url, add);
    assert_cause(
        c,
        &o,
        "status.reservedFor",
        "Forbidden: new entries may not be added while `deallocationRequested` or `deletionTimestamp` are set",
    );
    // Replacing a consumer is adding one, too.
    let mut swap = deleting.clone();
    swap["status"]["reservedFor"][1] = json!({"resource": "pods", "name": "p3", "uid": "uid-3"});
    let (c, o) = req(&a, Method::Put, &status_url, swap);
    assert_cause(
        c,
        &o,
        "status.reservedFor",
        "Forbidden: new entries may not be added",
    );

    let mut keep = deleting.clone();
    keep["metadata"]["annotations"] = json!({"ignored": "on-status"});
    let (c, o) = req(&a, Method::Put, &status_url, keep);
    assert_eq!(
        c, 200,
        "keeping the consumers of a deleting claim is allowed: {o}"
    );
    let mut remove = deleting.clone();
    remove["status"]["reservedFor"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let (c, one) = req(&a, Method::Put, &status_url, remove);
    assert_eq!(
        c, 200,
        "removing a consumer of a deleting claim is allowed: {one}"
    );
    assert_eq!(one["status"]["reservedFor"][0]["uid"], "uid-2");

    // Clearing consumers and allocation together succeeds.
    let mut dealloc = one.clone();
    dealloc["status"] = json!({});
    let (c, o) = req(&a, Method::Put, &status_url, dealloc);
    assert_eq!(c, 200, "{o}");
    assert!(o["status"]["allocation"].is_null(), "{o}");
}

// ---------------------------------------------------------------------------
// P1-12: ResourceClaimTemplate
// ---------------------------------------------------------------------------

#[test]
fn r4_p1_12_resource_claim_template_validation_and_immutable_spec() {
    let a = api();
    let (c, created) = req(&a, Method::Post, TEMPLATES, template("t"));
    assert_eq!(c, 201, "{created}");

    let mut t = Cases::new(&a);
    let mut post = |case: &str, field: &str, fragment: &str, edit: &dyn Fn(&mut Value)| {
        t.post(case, TEMPLATES, template, field, fragment, edit);
    };
    const SPEC: &str = "spec.spec.devices.requests";
    post(
        "template-nine-first-available",
        &format!("{SPEC}[1].firstAvailable"),
        "must have at most 8 items",
        &|o| {
            o["spec"]["spec"]["devices"]["requests"][1]["firstAvailable"] = many(
                9,
                |i| json!({"name": format!("s{i}"), "deviceClassName": "c"}),
            );
        },
    );
    post(
        "template-duplicate-request-name",
        &format!("{SPEC}[1]"),
        "Duplicate value: \"gpu\"",
        &|o| {
            o["spec"]["spec"]["devices"]["requests"][1]["name"] = json!("gpu");
        },
    );
    post(
        "template-label-format",
        "spec.metadata.labels",
        "a valid label must be an empty string or consist of",
        &|o| {
            o["spec"]["metadata"]["labels"] = json!({"app": "bad value!"});
        },
    );
    post(
        "template-annotation-format",
        "spec.metadata.annotations",
        "name part must consist of",
        &|o| {
            o["spec"]["metadata"]["annotations"] = json!({"bad key!": "v"});
        },
    );
    t.finish();

    // The spec is immutable on update (claim spec and template metadata).
    let url = format!("{TEMPLATES}/t");
    let mut spec_change = created.clone();
    spec_change["spec"]["spec"]["devices"]["requests"][0]["exactly"]["deviceClassName"] =
        json!("other");
    let (c, o) = req(&a, Method::Put, &url, spec_change);
    assert_cause(c, &o, "spec", "field is immutable");
    let mut meta_change = created.clone();
    meta_change["spec"]["metadata"]["labels"] = json!({"app": "y"});
    let (c, o) = req(&a, Method::Put, &url, meta_change);
    assert_cause(c, &o, "spec", "field is immutable");
    // Object metadata stays mutable.
    let mut labelled = created.clone();
    labelled["metadata"]["labels"] = json!({"team": "a"});
    let (c, o) = req(&a, Method::Put, &url, labelled);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"], created["spec"]);
}

// ---------------------------------------------------------------------------
// P1-12: DeviceClass
// ---------------------------------------------------------------------------

#[test]
fn r4_p1_12_device_class_validation_and_generation() {
    let a = api();
    let (c, created) = req(&a, Method::Post, CLASSES, class("gpu"));
    assert_eq!(c, 201, "{created}");
    assert_eq!(created["metadata"]["generation"], 1, "{created}");

    let mut t = Cases::new(&a);
    let mut post = |case: &str, field: &str, fragment: &str, edit: &dyn Fn(&mut Value)| {
        t.post(case, CLASSES, class, field, fragment, edit);
    };
    post(
        "class-too-many-selectors",
        "spec.selectors",
        "must have at most 32 items",
        &|o| {
            o["spec"]["selectors"] = many(33, |_| json!({"cel": {"expression": "true"}}));
        },
    );
    post(
        "class-selector-cel-required",
        "spec.selectors[0].cel",
        "Required value",
        &|o| {
            o["spec"]["selectors"] = json!([{}]);
        },
    );
    post(
        "class-selector-expression-too-long",
        "spec.selectors[0].cel.expression",
        "may not be more than 10240 bytes",
        &|o| {
            o["spec"]["selectors"][0]["cel"]["expression"] = json!("1".repeat(10 * 1024 + 1));
        },
    );
    post(
        "class-too-many-config",
        "spec.config",
        "must have at most 32 items",
        &|o| {
            o["spec"]["config"] = many(
                33,
                |_| json!({"opaque": {"driver": "gpu.example.com", "parameters": {"a": 1}}}),
            );
        },
    );
    post(
        "class-config-opaque-required",
        "spec.config[0].opaque",
        "Required value",
        &|o| {
            o["spec"]["config"] = json!([{}]);
        },
    );
    post(
        "class-config-parameters-not-an-object",
        "spec.config[0].opaque.parameters",
        "must be a valid JSON object",
        &|o| {
            o["spec"]["config"][0]["opaque"]["parameters"] = json!("text");
        },
    );
    for (case, name) in [
        ("class-extended-resource-native", "cpu"),
        ("class-extended-resource-kubernetes-io", "kubernetes.io/gpu"),
        (
            "class-extended-resource-requests-prefix",
            "requests.example.com/gpu",
        ),
        ("class-extended-resource-format", "example.com/bad name"),
    ] {
        post(
            case,
            "spec.extendedResourceName",
            "must be a valid extended resource name",
            &|o| {
                o["spec"]["extendedResourceName"] = json!(name);
            },
        );
    }
    post("class-name-format", "metadata.name", SUBDOMAIN, &|o| {
        o["metadata"]["name"] = json!("Bad_Name");
    });
    t.finish();

    // UPDATE validates the new spec ...
    let url = format!("{CLASSES}/gpu");
    let mut bad = created.clone();
    bad["spec"]["selectors"] = json!([{}]);
    let (c, o) = req(&a, Method::Put, &url, bad);
    assert_cause(c, &o, "spec.selectors[0].cel", "Required value");
    // ... a spec change bumps metadata.generation ...
    let mut changed = created.clone();
    changed["spec"]["selectors"][0]["cel"]["expression"] = json!("device.driver == 'x'");
    let (c, second) = req(&a, Method::Put, &url, changed);
    assert_eq!(c, 200, "{second}");
    assert_eq!(second["metadata"]["generation"], 2, "{second}");
    // ... and a metadata-only update does not.
    let mut labelled = second.clone();
    labelled["metadata"]["labels"] = json!({"team": "a"});
    let (c, third) = req(&a, Method::Put, &url, labelled);
    assert_eq!(c, 200, "{third}");
    assert_eq!(third["metadata"]["generation"], 2, "{third}");
}

// ---------------------------------------------------------------------------
// P1-12: ResourceSlice
// ---------------------------------------------------------------------------

fn spec(o: &mut Value) -> &mut Value {
    &mut o["spec"]
}

fn dev(o: &mut Value) -> &mut Value {
    &mut o["spec"]["devices"][0]
}

/// `n` plain devices `d0..`.
fn plain_devices(n: usize) -> Value {
    many(n, |i| json!({"name": format!("d{i}")}))
}

#[test]
fn r4_p1_12_resource_slice_create_rejects_invalid_spec() {
    let a = api();
    let (c, o) = req(&a, Method::Post, SLICES, slice("valid"));
    assert_eq!(c, 201, "the baseline slice must be valid: {o}");
    assert_eq!(o["metadata"]["generation"], 1, "{o}");
    // Inclusive limits: 128 plain devices; 64 once a device carries a taint.
    let mut full = slice("full");
    spec(&mut full)["devices"] = plain_devices(128);
    let (c, o) = req(&a, Method::Post, SLICES, full);
    assert_eq!(c, 201, "{o}");
    let mut tainted = slice("tainted");
    spec(&mut tainted)["devices"] = plain_devices(64);
    dev(&mut tainted)["taints"] = json!([{"key": "k", "effect": "NoExecute"}]);
    let (c, o) = req(&a, Method::Post, SLICES, tainted);
    assert_eq!(c, 201, "{o}");
    // Counter sets live in their own slice.
    let mut counters = slice("counters");
    *spec(&mut counters) = json!({
        "driver": "gpu.example.com",
        "pool": {"name": "pool-a", "generation": 1, "resourceSliceCount": 2},
        "allNodes": true,
        "sharedCounters": [{"name": "set-a", "counters": {"mem": {"value": "8"}}}]
    });
    let (c, o) = req(&a, Method::Post, SLICES, counters);
    assert_eq!(c, 201, "{o}");

    let mut t = Cases::new(&a);
    let mut post = |case: &str, field: &str, fragment: &str, edit: &dyn Fn(&mut Value)| {
        t.post(case, SLICES, slice, field, fragment, edit);
    };
    const ONE_OF: &str = "exactly one of `nodeName`, `nodeSelector`, `allNodes`, `perDeviceNodeSelection` is required";

    post("driver-required", "spec.driver", "Required value", &|o| {
        spec(o)["driver"] = json!("");
    });
    post("driver-format", "spec.driver", SUBDOMAIN, &|o| {
        spec(o)["driver"] = json!("bad driver");
    });
    post(
        "pool-name-required",
        "spec.pool.name",
        "Required value",
        &|o| {
            spec(o)["pool"]["name"] = json!("");
        },
    );
    post("pool-name-format", "spec.pool.name", SUBDOMAIN, &|o| {
        spec(o)["pool"]["name"] = json!("Bad_Pool");
    });
    post(
        "pool-slice-count",
        "spec.pool.resourceSliceCount",
        "must be greater than zero",
        &|o| {
            spec(o)["pool"]["resourceSliceCount"] = json!(0);
        },
    );
    post(
        "pool-generation",
        "spec.pool.generation",
        "must be greater than or equal to zero",
        &|o| {
            spec(o)["pool"]["generation"] = json!(-1);
        },
    );
    post(
        "node-name-empty",
        "spec.nodeName",
        "must be either unset or set to a non-empty string",
        &|o| {
            spec(o)["nodeName"] = json!("");
            spec(o)["allNodes"] = json!(true);
        },
    );
    post("node-name-format", "spec.nodeName", SUBDOMAIN, &|o| {
        spec(o)["nodeName"] = json!("Bad_Node");
    });
    post(
        "node-selector-two-terms",
        "spec.nodeSelector.nodeSelectorTerms",
        "must have exactly one node selector term",
        &|o| {
            spec(o).as_object_mut().unwrap().remove("nodeName");
            let term = json!({"matchExpressions": [
                {"key": "zone", "operator": "In", "values": ["east"]}
            ]});
            spec(o)["nodeSelector"] = json!({"nodeSelectorTerms": [term.clone(), term]});
        },
    );
    post(
        "all-nodes-false",
        "spec.allNodes",
        "must be either unset or set to true",
        &|o| {
            spec(o)["allNodes"] = json!(false);
        },
    );
    post(
        "per-device-node-selection-false",
        "spec.perDeviceNodeSelection",
        "must be either unset or set to true",
        &|o| {
            spec(o)["perDeviceNodeSelection"] = json!(false);
        },
    );
    post(
        "node-selection-required",
        "spec",
        &format!("Required value: {ONE_OF}"),
        &|o| {
            spec(o).as_object_mut().unwrap().remove("nodeName");
        },
    );
    post(
        "node-selection-multiple",
        "spec",
        "but multiple fields are set",
        &|o| {
            spec(o)["allNodes"] = json!(true);
        },
    );
    post(
        "shared-counters-and-devices",
        "spec",
        "only one of `sharedCounters` or `devices` is allowed",
        &|o| {
            spec(o)["sharedCounters"] =
                json!([{"name": "set-a", "counters": {"mem": {"value": "8"}}}]);
        },
    );
    post(
        "too-many-devices",
        "spec.devices",
        "must have at most 128 items",
        &|o| {
            spec(o)["devices"] = plain_devices(129);
        },
    );
    post(
        "too-many-devices-with-taints",
        "spec.devices",
        "must have at most 64 items",
        &|o| {
            spec(o)["devices"] = plain_devices(65);
            dev(o)["taints"] = json!([{"key": "k", "effect": "NoExecute"}]);
        },
    );
    post(
        "too-many-devices-with-counters",
        "spec.devices",
        "must have at most 64 items",
        &|o| {
            spec(o)["devices"] = plain_devices(65);
            dev(o)["consumesCounters"] =
                json!([{"counterSet": "set-a", "counters": {"mem": {"value": "1"}}}]);
        },
    );
    post("device-name-format", "spec.devices[0].name", LABEL, &|o| {
        dev(o)["name"] = json!("G0");
    });
    post(
        "device-name-duplicate",
        "spec.devices[1]",
        "Duplicate value: \"g0\"",
        &|o| {
            spec(o)["devices"] = json!([{"name": "g0"}, {"name": "g0"}]);
        },
    );
    post(
        "too-many-shared-counter-sets",
        "spec.sharedCounters",
        "must have at most 8 items",
        &|o| {
            spec(o).as_object_mut().unwrap().remove("devices");
            spec(o)["sharedCounters"] = many(
                9,
                |i| json!({"name": format!("set-{i}"), "counters": {"mem": {"value": "8"}}}),
            );
        },
    );
    post(
        "shared-counter-set-name-required",
        "spec.sharedCounters[0].name",
        "Required value",
        &|o| {
            spec(o).as_object_mut().unwrap().remove("devices");
            spec(o)["sharedCounters"] = json!([{"name": "", "counters": {"mem": {"value": "8"}}}]);
        },
    );
    post(
        "shared-counter-set-name-duplicate",
        "spec.sharedCounters[1]",
        "Duplicate value: \"set-a\"",
        &|o| {
            spec(o).as_object_mut().unwrap().remove("devices");
            let set = json!({"name": "set-a", "counters": {"mem": {"value": "8"}}});
            spec(o)["sharedCounters"] = json!([set.clone(), set]);
        },
    );
    post(
        "shared-counter-set-counters-required",
        "spec.sharedCounters[0].counters",
        "Required value",
        &|o| {
            spec(o).as_object_mut().unwrap().remove("devices");
            spec(o)["sharedCounters"] = json!([{"name": "set-a"}]);
        },
    );
    t.finish();
}

#[test]
fn r4_p1_12_resource_slice_create_rejects_invalid_devices() {
    let a = api();
    let mut t = Cases::new(&a);
    let mut post = |case: &str, field: &str, fragment: &str, edit: &dyn Fn(&mut Value)| {
        t.post(case, SLICES, slice, field, fragment, edit);
    };
    const DEV: &str = "spec.devices[0]";
    const PER_DEVICE: &str = "is required when `perDeviceNodeSelection` is set to true";
    fn per_device(o: &mut Value) {
        spec(o).as_object_mut().unwrap().remove("nodeName");
        spec(o)["perDeviceNodeSelection"] = json!(true);
    }

    post(
        "too-many-attributes-and-capacities",
        DEV,
        "the total number of attributes and capacities must not exceed 32",
        &|o| {
            let attrs: serde_json::Map<String, Value> = (0..32)
                .map(|i| (format!("a{i}"), json!({"int": i})))
                .collect();
            dev(o)["attributes"] = Value::Object(attrs);
        },
    );
    post(
        "attribute-name-format",
        &format!("{DEV}.attributes"),
        "a valid C identifier must start with",
        &|o| {
            dev(o)["attributes"] = json!({"bad-name": {"int": 1}});
        },
    );
    post(
        "attribute-without-value",
        &format!("{DEV}.attributes[model]"),
        "exactly one value must be specified",
        &|o| {
            dev(o)["attributes"]["model"] = json!({});
        },
    );
    post(
        "attribute-with-two-values",
        &format!("{DEV}.attributes[model]"),
        "exactly one value must be specified",
        &|o| {
            dev(o)["attributes"]["model"] = json!({"string": "H100", "int": 1});
        },
    );
    post(
        "attribute-string-too-long",
        &format!("{DEV}.attributes[model].string"),
        "may not be more than 64 bytes",
        &|o| {
            dev(o)["attributes"]["model"] = json!({"string": "x".repeat(65)});
        },
    );
    for (case, version) in [
        ("attribute-version-two-segments", "1.2"),
        ("attribute-version-v-prefix", "v1.2.3"),
        ("attribute-version-leading-zero", "1.02.3"),
        (
            "attribute-version-numeric-prerelease-leading-zero",
            "1.2.3-01",
        ),
        ("attribute-version-empty-build", "1.2.3+"),
    ] {
        post(
            case,
            &format!("{DEV}.attributes[model].version"),
            "must be a string compatible with semver.org spec 2.0.0",
            &|o| {
                dev(o)["attributes"]["model"] = json!({"version": version});
            },
        );
    }
    post(
        "attribute-version-too-long",
        &format!("{DEV}.attributes[model].version"),
        "may not be more than 64 bytes",
        &|o| {
            dev(o)["attributes"]["model"] = json!({"version": format!("1.2.3-{}", "a".repeat(60))});
        },
    );
    post(
        "capacity-name-format",
        &format!("{DEV}.capacity"),
        "a valid C identifier must start with",
        &|o| {
            dev(o)["capacity"] = json!({"bad-name": {"value": "1"}});
        },
    );
    post(
        "capacity-request-policy-single-allocation",
        &format!("{DEV}.capacity[memory].requestPolicy"),
        "Forbidden: allowMultipleAllocations must be true",
        &|o| {
            dev(o)["capacity"]["memory"]["requestPolicy"] = json!({"default": "1Gi"});
        },
    );
    post(
        "too-many-taints",
        &format!("{DEV}.taints"),
        "must have at most 16 items",
        &|o| {
            dev(o)["taints"] = many(
                17,
                |i| json!({"key": format!("k{i}"), "effect": "NoSchedule"}),
            );
        },
    );
    post(
        "taint-key-required",
        &format!("{DEV}.taints[0].key"),
        "name part must be non-empty",
        &|o| {
            dev(o)["taints"][0]["key"] = json!("");
        },
    );
    post(
        "taint-value-format",
        &format!("{DEV}.taints[0].value"),
        "a valid label must be an empty string or consist of",
        &|o| {
            dev(o)["taints"][0]["value"] = json!("bad value!");
        },
    );
    post(
        "taint-effect-required",
        &format!("{DEV}.taints[0].effect"),
        "Required value",
        &|o| {
            dev(o)["taints"][0]["effect"] = json!("");
        },
    );
    post(
        "taint-effect-unsupported",
        &format!("{DEV}.taints[0].effect"),
        "Unsupported value: \"Sometimes\"",
        &|o| {
            dev(o)["taints"][0]["effect"] = json!("Sometimes");
        },
    );
    let consumes = format!("{DEV}.consumesCounters");
    post(
        "too-many-counter-consumptions",
        &consumes,
        "must have at most 2 items",
        &|o| {
            dev(o)["consumesCounters"] = many(
                3,
                |i| json!({"counterSet": format!("set-{i}"), "counters": {"mem": {"value": "1"}}}),
            );
        },
    );
    post(
        "counter-set-required",
        &format!("{consumes}[0].counterSet"),
        "Required value",
        &|o| {
            dev(o)["consumesCounters"][0]["counterSet"] = json!("");
        },
    );
    post(
        "counter-set-format",
        &format!("{consumes}[0].counterSet"),
        LABEL,
        &|o| {
            dev(o)["consumesCounters"][0]["counterSet"] = json!("Set_A");
        },
    );
    post(
        "counter-set-duplicate",
        &format!("{consumes}[1]"),
        "Duplicate value: \"set-a\"",
        &|o| {
            let c = dev(o)["consumesCounters"][0].clone();
            dev(o)["consumesCounters"] = json!([c.clone(), c]);
        },
    );
    post(
        "counters-required",
        &format!("{consumes}[0].counters"),
        "Required value",
        &|o| {
            dev(o)["consumesCounters"][0]["counters"] = json!({});
        },
    );
    post(
        "too-many-counters",
        &format!("{consumes}[0].counters"),
        "must have at most 32 items",
        &|o| {
            let counters: serde_json::Map<String, Value> = (0..33)
                .map(|i| (format!("c{i}"), json!({"value": "1"})))
                .collect();
            dev(o)["consumesCounters"][0]["counters"] = Value::Object(counters);
        },
    );
    post(
        "counter-name-format",
        &format!("{consumes}[0].counters"),
        LABEL,
        &|o| {
            dev(o)["consumesCounters"][0]["counters"] = json!({"Bad_Counter": {"value": "1"}});
        },
    );
    post(
        "device-node-fields-without-per-device-selection",
        DEV,
        "can only be set if `perDeviceNodeSelection` is set to true",
        &|o| {
            dev(o)["nodeName"] = json!("n1");
        },
    );
    post(
        "per-device-selection-required",
        DEV,
        &format!(
            "Required value: exactly one of `nodeName`, `nodeSelector`, or `allNodes` {PER_DEVICE}"
        ),
        &|o| {
            per_device(o);
        },
    );
    post(
        "per-device-selection-multiple",
        DEV,
        &format!(
            "Invalid value: \"{{`nodeName`, `allNodes`}}\": exactly one of `nodeName`, `nodeSelector`, or `allNodes` {PER_DEVICE}"
        ),
        &|o| {
            per_device(o);
            dev(o)["nodeName"] = json!("n1");
            dev(o)["allNodes"] = json!(true);
        },
    );
    post(
        "per-device-node-name-empty",
        &format!("{DEV}.nodeName"),
        "must not be empty",
        &|o| {
            per_device(o);
            dev(o)["nodeName"] = json!("");
            dev(o)["allNodes"] = json!(true);
        },
    );
    post(
        "per-device-node-name-format",
        &format!("{DEV}.nodeName"),
        SUBDOMAIN,
        &|o| {
            per_device(o);
            dev(o)["nodeName"] = json!("Bad_Node");
        },
    );
    post(
        "per-device-all-nodes-false",
        &format!("{DEV}.allNodes"),
        "must be either unset or set to true",
        &|o| {
            per_device(o);
            dev(o)["nodeName"] = json!("n1");
            dev(o)["allNodes"] = json!(false);
        },
    );
    post(
        "device-too-many-binding-conditions",
        &format!("{DEV}.bindingConditions"),
        "must have at most 4 items",
        &|o| {
            dev(o)["bindingConditions"] = many(5, |i| json!(format!("example.com/c{i}")));
        },
    );
    t.finish();

    // Positive controls: a multi-allocatable device may carry a request
    // policy, and per-device node selection accepts one selector per device.
    let mut multi = slice("multi");
    dev(&mut multi)["allowMultipleAllocations"] = json!(true);
    dev(&mut multi)["capacity"]["memory"]["requestPolicy"] = json!({"default": "1Gi"});
    let (c, o) = req(&a, Method::Post, SLICES, multi);
    assert_eq!(c, 201, "{o}");
    let mut per = slice("per-device");
    per_device(&mut per);
    dev(&mut per)["nodeName"] = json!("n1");
    let (c, o) = req(&a, Method::Post, SLICES, per);
    assert_eq!(c, 201, "{o}");
}

#[test]
fn r4_p1_12_resource_slice_update_immutability_and_generation() {
    let a = api();
    let (c, created) = req(&a, Method::Post, SLICES, slice("s"));
    assert_eq!(c, 201, "{created}");
    assert_eq!(created["metadata"]["generation"], 1, "{created}");
    let url = format!("{SLICES}/s");

    // The reviewer's scenario: an ordinary PUT moves the slice to another
    // driver, pool or node.
    let mut driver = created.clone();
    spec(&mut driver)["driver"] = json!("other.example.com");
    let (c, o) = req(&a, Method::Put, &url, driver);
    assert_cause(c, &o, "spec.driver", "field is immutable");
    let mut pool = created.clone();
    spec(&mut pool)["pool"]["name"] = json!("pool-b");
    let (c, o) = req(&a, Method::Put, &url, pool);
    assert_cause(c, &o, "spec.pool.name", "field is immutable");
    let mut node = created.clone();
    spec(&mut node)["nodeName"] = json!("n2");
    let (c, o) = req(&a, Method::Put, &url, node);
    assert_cause(c, &o, "spec.nodeName", "field is immutable");
    let mut unpinned = created.clone();
    spec(&mut unpinned)
        .as_object_mut()
        .unwrap()
        .remove("nodeName");
    spec(&mut unpinned)["allNodes"] = json!(true);
    let (c, o) = req(&a, Method::Put, &url, unpinned);
    assert_cause(c, &o, "spec.nodeName", "field is immutable");
    // UPDATE validates the rest of the spec again.
    let mut bad = created.clone();
    spec(&mut bad)["pool"]["resourceSliceCount"] = json!(0);
    let (c, o) = req(&a, Method::Put, &url, bad);
    assert_cause(
        c,
        &o,
        "spec.pool.resourceSliceCount",
        "must be greater than zero",
    );
    let (_, unchanged) = req(&a, Method::Get, &url, json!(null));
    assert_eq!(unchanged["spec"], created["spec"]);
    assert_eq!(unchanged["metadata"]["generation"], 1, "{unchanged}");

    // A spec change (a new pool generation with another device) bumps
    // metadata.generation; a metadata-only update does not.
    let mut changed = created.clone();
    spec(&mut changed)["pool"]["generation"] = json!(2);
    spec(&mut changed)["devices"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "g1"}));
    let (c, second) = req(&a, Method::Put, &url, changed);
    assert_eq!(c, 200, "{second}");
    assert_eq!(second["metadata"]["generation"], 2, "{second}");
    let mut labelled = second.clone();
    labelled["metadata"]["labels"] = json!({"team": "a"});
    let (c, third) = req(&a, Method::Put, &url, labelled);
    assert_eq!(c, 200, "{third}");
    assert_eq!(third["metadata"]["generation"], 2, "{third}");
}

// ---------------------------------------------------------------------------
// P1-13: ResourceSlice field selectors
// ---------------------------------------------------------------------------

fn slice_of(name: &str, driver: &str, pool: &str, node: Option<&str>) -> Value {
    let mut s = slice(name);
    spec(&mut s)["driver"] = json!(driver);
    spec(&mut s)["pool"]["name"] = json!(pool);
    match node {
        Some(node) => spec(&mut s)["nodeName"] = json!(node),
        None => {
            spec(&mut s).as_object_mut().unwrap().remove("nodeName");
            spec(&mut s)["allNodes"] = json!(true);
        }
    }
    s
}

fn names(list: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metadata"]["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    names
}

fn watch(a: &Api, target: &str) -> WatchResponse {
    match call_raw(a, Method::Get, target, &[], "", "application/json") {
        RestReply::Watch(w) => w,
        other => panic!("not a watch: {:?}", json_of(other)),
    }
}

/// `(type, name)` of every event available now.
fn events(w: &mut WatchResponse) -> Vec<(String, String)> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut out = Vec::new();
    loop {
        match w.stream.poll_out(&mut cx) {
            Poll::Ready(Some(ev)) => {
                let object: Value = serde_json::from_slice(&ev.body).unwrap();
                let name = object["metadata"]["name"].as_str();
                out.push((
                    ev.event.as_str().to_owned(),
                    name.unwrap_or_else(|| panic!("unexpected event {object}"))
                        .to_owned(),
                ));
            }
            Poll::Ready(None) => panic!("watch ended after {out:?}"),
            Poll::Pending => return out,
        }
    }
}

#[test]
fn r4_p1_13_resource_slice_field_selectors_filter_list_and_watch() {
    let a = api();
    for s in [
        slice_of("a-n1", "gpu.example.com", "pool-n1", Some("n1")),
        slice_of("a-n2", "gpu.example.com", "pool-n2", Some("n2")),
        slice_of("a-all", "gpu.example.com", "pool-all", None),
        slice_of("b-n1", "net.example.com", "pool-n1", Some("n1")),
    ] {
        let (c, o) = req(&a, Method::Post, SLICES, s);
        assert_eq!(c, 201, "{o}");
    }
    let list = |selector: &str| {
        let (c, o) = req(
            &a,
            Method::Get,
            &format!("{SLICES}?fieldSelector={}", esc(selector)),
            json!(null),
        );
        (c, o)
    };
    let select = |selector: &str| {
        let (c, o) = list(selector);
        assert_eq!(c, 200, "{selector}: {o}");
        names(&o).into_iter().map(str::to_owned).collect::<Vec<_>>()
    };

    // The selector the upstream ResourceSlice controller uses: `spec.driver`.
    assert_eq!(
        select("spec.driver=gpu.example.com"),
        ["a-all", "a-n1", "a-n2"]
    );
    assert_eq!(select("spec.driver=net.example.com"), ["b-n1"]);
    assert_eq!(select("spec.driver=none.example.com"), [] as [&str; 0]);
    assert_eq!(select("spec.driver!=gpu.example.com"), ["b-n1"]);
    // The kubelet plugin's selector: `spec.nodeName` (unset selects as "").
    assert_eq!(select("spec.nodeName=n1"), ["a-n1", "b-n1"]);
    assert_eq!(select("spec.nodeName="), ["a-all"]);
    assert_eq!(select("spec.pool.name=pool-n1"), ["a-n1", "b-n1"]);
    assert_eq!(select("spec.pool.name=pool-all"), ["a-all"]);
    assert_eq!(
        select("spec.driver=gpu.example.com,spec.nodeName=n1,spec.pool.name=pool-n1"),
        ["a-n1"]
    );
    assert_eq!(select("spec.nodeName=n2,metadata.name=a-n2"), ["a-n2"]);
    // Other labels stay unsupported, as upstream's field-label conversion.
    let (c, o) = list("spec.allNodes=true");
    assert_eq!(c, 400, "{o}");
    assert_eq!(
        o["message"], "field label not supported: spec.allNodes",
        "unsupported label uses upstream custom conversion error: {o}"
    );

    // A filtered WATCH delivers the matching slices only: as initial state ...
    let rv = {
        let (c, o) = req(&a, Method::Get, SLICES, json!(null));
        assert_eq!(c, 200, "{o}");
        o["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let mut initial = watch(
        &a,
        &format!(
            "{SLICES}?watch=true&fieldSelector={}",
            esc("spec.driver=net.example.com")
        ),
    );
    assert_eq!(
        events(&mut initial),
        [("ADDED".to_owned(), "b-n1".to_owned())]
    );
    // ... and as changes after the list's resourceVersion.
    let mut by_driver = watch(
        &a,
        &format!(
            "{SLICES}?watch=true&resourceVersion={rv}&fieldSelector={}",
            esc("spec.driver=gpu.example.com")
        ),
    );
    let mut by_node = watch(
        &a,
        &format!(
            "{SLICES}?watch=true&resourceVersion={rv}&fieldSelector={}",
            esc("spec.nodeName=n3,spec.pool.name=pool-n3")
        ),
    );
    assert!(events(&mut by_driver).is_empty());
    for s in [
        slice_of("b-n3", "net.example.com", "pool-n3", Some("n3")),
        slice_of("a-n3", "gpu.example.com", "pool-n3", Some("n3")),
        slice_of("b-other", "net.example.com", "pool-other", Some("n3")),
    ] {
        let (c, o) = req(&a, Method::Post, SLICES, s);
        assert_eq!(c, 201, "{o}");
    }
    let (c, o) = req(&a, Method::Delete, &format!("{SLICES}/a-n1"), json!(null));
    assert_eq!(c, 200, "{o}");
    let (c, o) = req(&a, Method::Delete, &format!("{SLICES}/b-n1"), json!(null));
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        events(&mut by_driver),
        [
            ("ADDED".to_owned(), "a-n3".to_owned()),
            ("DELETED".to_owned(), "a-n1".to_owned())
        ]
    );
    assert_eq!(
        events(&mut by_node),
        [
            ("ADDED".to_owned(), "b-n3".to_owned()),
            ("ADDED".to_owned(), "a-n3".to_owned())
        ]
    );
    assert!(
        events(&mut initial)
            .iter()
            .all(|(_, n)| n.starts_with("b-"))
    );
}
