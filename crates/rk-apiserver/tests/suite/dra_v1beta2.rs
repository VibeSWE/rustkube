//! `resource.k8s.io/v1beta2` (`ApiPipeline::with_resource_v1beta2`, upstream
//! `--runtime-config=resource.k8s.io/v1beta2=true`), through the REST layer.
//! The upstream specs behind it are `[sig-node] [DRA] kubelet
//! [Feature:DynamicResourceAllocation] with v1beta2 API ...`: claims and
//! templates are written through the `v1beta2` client, allocated by `v1`
//! components, and the allocation is read back through `v1beta2`.
//!
//! * off by default: no discovery entry and `404`;
//! * one stored object, always `v1`, readable and writable at both versions
//!   (JSON, protobuf, watch, table, merge / strategic merge / apply patch);
//! * the `v1` defaults, validation and status handling;
//! * `devicetaintrules` keeps upstream's two `v1beta2` REST differences;
//! * hooks matching `v1` with `matchPolicy: Equivalent` catch `v1beta2`
//!   requests (and the reverse), so the second version is no way around them.

use core::task::{Context, Poll, Waker};

use rk_api_admissionregistration::{
    MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, ValidatingAdmissionPolicy,
    ValidatingAdmissionPolicyBinding,
};
use rk_api_meta::schema::Message;
use rk_apiserver::ApiPipeline;
use rk_apiserver::kind::types::ResourceClaimV1Beta2;
use rk_apiserver::rest::RestReply;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::KvStore as _;
use rk_wire::{DecodeOptions, Method};
use serde_json::{Value, json};

use crate::common::{call_raw, json_of};
use crate::dra_r4::{Api, CLAIMS, CLASSES, NS, SLICES, TEMPLATES, claim, class, slice, template};
use crate::r4::req;

const RULES: &str = "/apis/resource.k8s.io/v1/devicetaintrules";
const V1: &str = "resource.k8s.io/v1";
const V1BETA2: &str = "resource.k8s.io/v1beta2";
const PROTO: &str = "application/vnd.kubernetes.protobuf";

/// `url` of the `v1` endpoints at `v1beta2`.
fn beta(url: &str) -> String {
    url.replacen("resource.k8s.io/v1/", "resource.k8s.io/v1beta2/", 1)
}

/// `o` relabelled as `v1beta2`.
fn as_beta(mut o: Value) -> Value {
    o["apiVersion"] = json!(V1BETA2);
    o
}

/// `o` without its `apiVersion`, to compare the two views.
fn body(mut o: Value) -> Value {
    o.as_object_mut().unwrap().remove("apiVersion");
    o
}

fn api() -> Api {
    let a = ApiPipeline::new(MvccCacher::new())
        .with_dynamic_resources()
        .with_resource_v1beta2(true);
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}),
    );
    assert_eq!(c, 201, "{o}");
    a
}

fn get(a: &Api, url: &str) -> Value {
    let (c, o) = req(a, Method::Get, url, json!(null));
    assert_eq!(c, 200, "{url}: {o}");
    o
}

fn create(a: &Api, url: &str, obj: Value) -> Value {
    let (c, o) = req(a, Method::Post, url, obj);
    assert_eq!(c, 201, "{url}: {o}");
    o
}

fn rule(name: &str) -> Value {
    json!({
        "apiVersion": V1,
        "kind": "DeviceTaintRule",
        "metadata": {"name": name},
        "spec": {
            "deviceSelector": {"driver": "gpu.example.com"},
            "taint": {"key": "example.com/broken", "effect": "NoSchedule"}
        }
    })
}

/// `(v1 collection, v1 object)` of every kind.
fn kinds() -> [(&'static str, Value); 5] {
    [
        (CLASSES, class("obj")),
        (CLAIMS, claim("obj")),
        (TEMPLATES, template("obj")),
        (SLICES, slice("obj")),
        (RULES, rule("obj")),
    ]
}

#[test]
fn off_by_default() {
    let a = crate::dra_r4::api();
    let versions = &get(&a, "/apis/resource.k8s.io")["versions"];
    assert_eq!(versions.as_array().unwrap().len(), 1, "{versions}");
    for url in [CLAIMS, TEMPLATES, CLASSES, "/apis/resource.k8s.io/v1/"] {
        let (c, o) = req(&a, Method::Get, &beta(url), json!(null));
        assert_eq!(c, 404, "{o}");
    }
    for (url, obj) in [(CLAIMS, claim("c")), (TEMPLATES, template("t"))] {
        let (c, o) = req(&a, Method::Post, &beta(url), as_beta(obj.clone()));
        assert_eq!(c, 404, "{o}");
        assert_eq!(create(&a, url, obj)["apiVersion"], V1);
    }
}

#[test]
fn discovery_prefers_v1_and_shares_the_storage_version() {
    let a = api();
    let group = get(&a, "/apis/resource.k8s.io");
    assert_eq!(group["preferredVersion"]["version"], "v1", "{group}");
    let versions: Vec<&str> = group["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_str().unwrap())
        .collect();
    assert_eq!(versions, ["v1", "v1beta2"]);

    let v1 = get(&a, "/apis/resource.k8s.io/v1");
    let v1beta2 = get(&a, "/apis/resource.k8s.io/v1beta2");
    assert_eq!(v1beta2["groupVersion"], V1BETA2);
    // Same names, verbs, subresources and `storageVersionHash`.
    assert_eq!(v1["resources"], v1beta2["resources"]);
    assert_eq!(v1["resources"].as_array().unwrap().len(), 7, "{v1}");
}

/// What the upstream specs do, minus the kubelet.
#[test]
fn claim_written_as_v1beta2_and_allocated_through_v1() {
    let a = api();
    // Only `v1beta2` spellings of the defaults: none.
    let claim = json!({
        "apiVersion": V1BETA2, "kind": "ResourceClaim",
        "metadata": {"name": "c", "namespace": NS},
        "spec": {"devices": {"requests": [
            {"name": "request-1", "firstAvailable": [
                {"name": "sub-request-1", "deviceClassName": "missing"},
                {"name": "sub-request-2", "deviceClassName": "gpu.example.com"}
            ]},
            {"name": "request-2", "exactly": {
                "deviceClassName": "gpu.example.com",
                "tolerations": [{"key": "example.com/t", "effect": "NoSchedule"}]
            }}
        ]}}
    });
    let made = create(&a, &beta(CLAIMS), claim);
    assert_eq!(made["apiVersion"], V1BETA2);
    let requests = &made["spec"]["devices"]["requests"];
    let sub = &requests[0]["firstAvailable"][1];
    assert_eq!(sub["allocationMode"], "ExactCount", "{made}");
    assert_eq!(sub["count"], 1, "{made}");
    assert_eq!(requests[1]["exactly"]["count"], 1, "{made}");
    assert_eq!(
        requests[1]["exactly"]["tolerations"][0]["operator"], "Equal",
        "{made}"
    );

    // The scheduler allocates through v1.
    let mut v1 = get(&a, &format!("{CLAIMS}/c"));
    assert_eq!(v1["apiVersion"], V1);
    assert_eq!(body(v1.clone()), body(made));
    v1["status"] = json!({"allocation": {"devices": {"results": [
        {"request": "request-1/sub-request-2", "driver": "gpu.example.com",
         "pool": "pool-a", "device": "g0"},
        {"request": "request-2", "driver": "gpu.example.com",
         "pool": "pool-a", "device": "g1"}
    ]}}});
    let (c, o) = req(&a, Method::Put, &format!("{CLAIMS}/c/status"), v1);
    assert_eq!(c, 200, "{o}");

    let back = get(&a, &beta(&format!("{CLAIMS}/c")));
    assert_eq!(back["apiVersion"], V1BETA2);
    let results = &back["status"]["allocation"]["devices"]["results"];
    assert_eq!(results.as_array().unwrap().len(), 2, "{back}");
    assert_eq!(results[0]["request"], "request-1/sub-request-2", "{back}");

    // A v1beta2 /status write reaches the v1 view, and leaves the spec alone.
    let mut reserve = back.clone();
    reserve["spec"] = json!({"devices": {}});
    reserve["status"]["reservedFor"] = json!([{"resource": "pods", "name": "p", "uid": "u"}]);
    let url = beta(&format!("{CLAIMS}/c/status"));
    let (c, o) = req(&a, Method::Put, &url, reserve);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["apiVersion"], V1BETA2);
    let v1 = get(&a, &format!("{CLAIMS}/c"));
    assert_eq!(v1["status"]["reservedFor"][0]["name"], "p", "{v1}");
    assert_eq!(v1["spec"], back["spec"]);
}

#[test]
fn every_kind_is_one_object_at_two_versions() {
    for (url, obj) in kinds() {
        let a = api();
        let item = format!("{url}/obj");
        let made = create(&a, &beta(url), as_beta(obj));
        assert_eq!(made["apiVersion"], V1BETA2, "{made}");
        let v1 = get(&a, &item);
        assert_eq!(v1["apiVersion"], V1);
        assert_eq!(body(v1), body(made), "{url}");

        let (list, blist) = (get(&a, url), get(&a, &beta(url)));
        assert_eq!(list["apiVersion"], V1);
        assert_eq!(blist["apiVersion"], V1BETA2);
        assert_eq!(list["kind"], blist["kind"]);
        assert_eq!(blist["items"].as_array().unwrap().len(), 1, "{blist}");
        assert_eq!(list["items"], blist["items"], "{url}");

        // Deleted at one version, gone at both.
        let (c, o) = req(&a, Method::Delete, &beta(&item), json!(null));
        assert_eq!(c, 200, "{o}");
        let (c, _) = req(&a, Method::Get, &item, json!(null));
        assert_eq!(c, 404, "{url}");
    }
}

#[test]
fn the_stored_envelope_is_v1() {
    let a = api();
    for (url, obj) in kinds() {
        create(&a, &beta(url), as_beta(obj));
    }
    for key in [
        "deviceclasses/obj",
        "resourceclaims/dra/obj",
        "resourceclaimtemplates/dra/obj",
        "resourceslices/obj",
        "devicetaintrules/obj",
    ] {
        let key = format!("/registry/{key}");
        let (entry, _) = block_on(a.store().get(key.as_bytes(), None)).unwrap();
        let raw = entry.unwrap_or_else(|| panic!("{key}")).value;
        // The envelope opens with the type; `managedFields`, further in, name
        // the version each manager wrote through, as upstream.
        let head = raw.get(..32).unwrap();
        assert!(head.starts_with(b"k8s\0"), "{key}");
        assert!(contains(head, b"resource.k8s.io/v1"), "{key}");
        assert!(!contains(head, b"v1beta2"), "{key}");
        assert!(contains(&raw, V1BETA2.as_bytes()), "{key}: managedFields");
    }
}

#[test]
fn an_object_of_the_other_version_is_rejected() {
    let a = api();
    for (url, obj) in [
        (beta(CLAIMS), claim("c")),
        (CLAIMS.to_owned(), as_beta(claim("c"))),
    ] {
        let (c, o) = req(&a, Method::Post, &url, obj);
        assert_eq!(c, 400, "{o}");
    }
}

#[test]
fn protobuf_and_table_and_watch() {
    let a = api();
    let mut w = match call_raw(
        &a,
        Method::Get,
        &beta(&format!("{CLAIMS}?watch=true")),
        &[],
        "",
        "application/json",
    ) {
        RestReply::Watch(w) => w,
        other => panic!("not a watch: {:?}", json_of(other)),
    };
    create(&a, CLAIMS, claim("c"));

    let RestReply::Response(r) = call_raw(
        &a,
        Method::Get,
        &beta(&format!("{CLAIMS}/c")),
        &[],
        "",
        PROTO,
    ) else {
        panic!("not a response");
    };
    assert_eq!(r.code, 200);
    let mut got: ResourceClaimV1Beta2 =
        rk_wire::decode_protobuf(&r.body, &DecodeOptions::default()).unwrap();
    assert_eq!(got.0.metadata.name, "c");
    // ... and a protobuf create, as the upstream client sends it.
    got.0.metadata = rk_api_meta::ObjectMeta {
        name: "p".to_owned(),
        namespace: NS.to_owned(),
        ..Default::default()
    };
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&got, &mut raw).unwrap();
    assert!(contains(&raw, V1BETA2.as_bytes()));
    let (c, o) = json_of(call_raw(
        &a,
        Method::Post,
        &beta(CLAIMS),
        &raw,
        PROTO,
        "application/json",
    ));
    assert_eq!(c, 201, "{o}");
    let v1 = get(&a, &format!("{CLAIMS}/p"));
    assert_eq!(v1["spec"], get(&a, &format!("{CLAIMS}/c"))["spec"]);

    let table = "application/json;as=Table;g=meta.k8s.io;v=v1";
    let rows = |url: &str| {
        let (c, o) = match call_raw(&a, Method::Get, url, &[], "", table) {
            RestReply::Response(r) => json_of(RestReply::Response(r)),
            other => json_of(other),
        };
        assert_eq!(c, 200, "{o}");
        let cells = |r: &Value| (r["cells"][0].clone(), r["cells"][1].clone());
        let rows: Vec<_> = o["rows"].as_array().unwrap().iter().map(cells).collect();
        (o["columnDefinitions"].clone(), rows)
    };
    let seen = rows(&beta(CLAIMS));
    assert_eq!(seen, rows(CLAIMS));
    assert_eq!(seen.1.first(), Some(&(json!("c"), json!("pending"))));

    let mut cx = Context::from_waker(Waker::noop());
    let mut events = Vec::new();
    while let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) {
        let o: Value = serde_json::from_slice(&ev.body).unwrap();
        events.push((o["apiVersion"].clone(), o["metadata"]["name"].clone()));
    }
    assert_eq!(
        events,
        [(json!(V1BETA2), json!("c")), (json!(V1BETA2), json!("p"))]
    );
}

#[test]
fn patches_across_versions() {
    let a = api();
    create(&a, CLASSES, class("k"));
    let item = format!("{CLASSES}/k");
    let patch = |url: &str, ct: &str, p: Value| {
        let raw = serde_json::to_vec(&p).unwrap();
        let (c, o) = json_of(call_raw(
            &a,
            Method::Patch,
            url,
            &raw,
            ct,
            "application/json",
        ));
        assert!(matches!(c, 200 | 201), "{ct}: {c} {o}");
        o
    };
    let o = patch(
        &beta(&item),
        "application/strategic-merge-patch+json",
        json!({"spec": {"selectors": [{"cel": {"expression": "true"}}]}}),
    );
    assert_eq!(o["apiVersion"], V1BETA2);
    assert_eq!(o["spec"]["selectors"].as_array().unwrap().len(), 1, "{o}");
    let o = patch(
        &beta(&item),
        "application/merge-patch+json",
        json!({"metadata": {"labels": {"a": "b"}}}),
    );
    assert_eq!(o["metadata"]["labels"]["a"], "b");

    // One manager applying at each version: the fields it stops applying are
    // removed although it owned them at the other version.
    let apply = |url: &str, version: &str, labels: Value| {
        patch(
            &format!("{url}?fieldManager=m&force=true"),
            "application/apply-patch+yaml",
            json!({"apiVersion": version, "kind": "DeviceClass",
                   "metadata": {"name": "applied", "labels": labels}, "spec": {}}),
        )
    };
    let item = format!("{CLASSES}/applied");
    let o = apply(&beta(&item), V1BETA2, json!({"one": "1", "two": "2"}));
    assert_eq!(o["metadata"]["managedFields"][0]["apiVersion"], V1BETA2);
    let o = apply(&item, V1, json!({"one": "1"}));
    assert_eq!(o["apiVersion"], V1);
    assert_eq!(o["metadata"]["labels"], json!({"one": "1"}), "{o}");
}

#[test]
fn invalid_objects_are_rejected_like_v1() {
    let a = api();
    for (url, make, edit) in [
        (
            CLAIMS,
            claim as fn(&str) -> Value,
            "/spec/devices/requests/0/name",
        ),
        (TEMPLATES, template, "/spec/spec/devices/requests/0/name"),
        (CLASSES, class, "/spec/selectors/0/cel/expression"),
        (SLICES, slice, "/spec/driver"),
        (RULES, rule, "/spec/taint/key"),
    ] {
        let mut bad = make("bad");
        *bad.pointer_mut(edit).unwrap() = json!("Not/Valid/ ");
        let (c1, v1) = req(&a, Method::Post, url, bad.clone());
        let (c2, v1beta2) = req(&a, Method::Post, &beta(url), as_beta(bad));
        assert_eq!((c1, c2), (422, 422), "{url}: {v1} {v1beta2}");
        assert_eq!(v1, v1beta2, "{url}");
    }
}

/// Upstream `NewRESTLegacy`: an unconditional PUT is allowed and DELETE
/// returns the object, unlike `v1`.
#[test]
fn device_taint_rule_rest_differences() {
    let a = api();
    let item = format!("{RULES}/r");
    create(&a, RULES, rule("r"));
    let (c, o) = req(&a, Method::Put, &item, rule("r"));
    assert_eq!(c, 422, "v1 needs metadata.resourceVersion: {o}");
    let (c, o) = req(&a, Method::Put, &beta(&item), as_beta(rule("r")));
    assert_eq!(c, 200, "{o}");
    let (c, o) = req(&a, Method::Delete, &beta(&item), json!(null));
    assert_eq!((c, &o["kind"]), (200, &json!("DeviceTaintRule")), "{o}");
    create(&a, RULES, rule("r"));
    let (c, o) = req(&a, Method::Delete, &item, json!(null));
    assert_eq!((c, &o["kind"]), (200, &json!("Status")), "{o}");
}

#[test]
fn deprecation_warnings() {
    let a = api();
    for (url, kind) in [
        (CLASSES, "DeviceClass"),
        (CLAIMS, "ResourceClaim"),
        (TEMPLATES, "ResourceClaimTemplate"),
        (SLICES, "ResourceSlice"),
        (RULES, ""),
    ] {
        let mut obj = kinds().into_iter().find(|(u, _)| *u == url).unwrap().1;
        obj["metadata"]["name"] = json!("w");
        let warnings = |url: &str, obj: Value| {
            let raw = serde_json::to_vec(&obj).unwrap();
            let json = "application/json";
            match call_raw(&a, Method::Post, url, &raw, json, json) {
                RestReply::Response(r) => (r.code, r.warnings),
                other => panic!("{:?}", json_of(other)),
            }
        };
        assert_eq!(warnings(url, obj.clone()), (201, vec![]), "{url}");
        obj["metadata"]["name"] = json!("w2");
        let want: Vec<String> = (!kind.is_empty())
            .then(|| format!("{V1BETA2} {kind} is deprecated in v1.36+, unavailable in v1.39+"))
            .into_iter()
            .collect();
        assert_eq!(warnings(&beta(url), as_beta(obj)), (201, want), "{url}");
    }
}

fn decode<M: Message>(v: &Value) -> M {
    let raw = serde_json::to_vec(v).unwrap();
    rk_wire::decode_json(&raw, &DecodeOptions::default(), &mut Vec::new()).unwrap()
}

fn rules(version: &str, policy: &str) -> Value {
    json!({
        "matchPolicy": policy,
        "resourceRules": [{"operations": ["CREATE", "UPDATE"], "apiGroups": ["resource.k8s.io"],
                           "apiVersions": [version], "resources": ["resourceclaims"]}]
    })
}

/// A validating policy written for one version catches a write through the
/// other, and sees the object at the version it was written for.
#[test]
fn validating_policy_of_one_version_covers_the_other() {
    for (policy_version, url, relabel) in [
        ("v1", beta(CLAIMS), as_beta as fn(Value) -> Value),
        ("v1beta2", CLAIMS.to_owned(), core::convert::identity),
    ] {
        let a = api();
        let gv = format!("resource.k8s.io/{policy_version}");
        let install = |match_policy: &str| {
            let policy: ValidatingAdmissionPolicy = decode(&json!({
                "metadata": {"name": "p"},
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": rules(policy_version, match_policy),
                    "validations": [{
                        "expression": format!("object.apiVersion != '{gv}'"),
                        "message": "denied by the policy"
                    }]
                }
            }));
            let binding: ValidatingAdmissionPolicyBinding = decode(&json!({
                "metadata": {"name": "b"},
                "spec": {"policyName": "p", "validationActions": ["Deny"]}
            }));
            a.set_validating_admission_policies(&[policy], &[binding])
                .unwrap();
        };
        install("Equivalent");
        let (c, o) = req(&a, Method::Post, &url, relabel(claim("c")));
        assert_eq!(c, 422, "{policy_version}: {o}");
        let message = o["message"].as_str().unwrap();
        assert!(message.contains("denied by the policy"), "{o}");
        install("Exact");
        let (c, o) = req(&a, Method::Post, &url, relabel(claim("c")));
        assert_eq!(c, 201, "{policy_version}: {o}");
    }
}

/// A `v1` mutating policy changes a `v1beta2` write: every mutation sees the
/// `v1` object, and the reply and the stored object keep their versions.
#[test]
fn mutating_policy_of_v1_changes_a_v1beta2_write() {
    let a = api();
    let set = |key: &str| {
        json!({"patchType": "ApplyConfiguration", "applyConfiguration": {"expression": format!(
            "Object{{metadata: Object.metadata{{labels: {{'{key}': object.apiVersion == '{V1}' ? 'v1' : 'other'}}}}}}"
        )}})
    };
    let policy: MutatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "p"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": rules("v1", "Equivalent"),
            "mutations": [set("first"), set("second")]
        }
    }));
    let binding: MutatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "b"}, "spec": {"policyName": "p"}
    }));
    a.set_mutating_admission_policies(&[policy], &[binding])
        .unwrap();
    let o = create(&a, &beta(CLAIMS), as_beta(claim("c")));
    assert_eq!(o["apiVersion"], V1BETA2);
    let labels = json!({"first": "v1", "second": "v1"});
    assert_eq!(o["metadata"]["labels"], labels, "{o}");
    let v1 = get(&a, &format!("{CLAIMS}/c"));
    assert_eq!(v1["metadata"]["labels"], labels, "{v1}");
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
