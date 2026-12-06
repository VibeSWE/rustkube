//! `rk-admission-psa-quota` through the REST layer: Pod Security Admission
//! (enforce `403`, `Warning` headers, audit annotations, controller
//! warnings, namespace label validation), `ResourceQuota` (recount on
//! create, `403 exceeded quota`, cpu / memory constraints, release on
//! delete and on terminal Pods, dry runs, and no overshoot under
//! concurrency) and `LimitRanger` (defaults, and upstream-exact min / max /
//! ratio errors for Containers and PVCs).

use std::sync::Arc;

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_apiserver::{ApiPipeline, PipelineConfig};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

type Api = ApiPipeline<MvccCacher>;

fn api() -> Api {
    let cfg = AdmissionConfig::none()
        .with_plugin(BuiltinPlugin::BuiltinDefaulting, true)
        .with_plugin(BuiltinPlugin::NamespaceLifecycle, true)
        .with_plugin(BuiltinPlugin::LimitRanger, true)
        .with_plugin(BuiltinPlugin::PodSecurity, true)
        .with_plugin(BuiltinPlugin::ResourceQuota, true);
    ApiPipeline::new(MvccCacher::new()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(cfg)),
    })
}

fn req(a: &Api, m: Method, p: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, m, p, body))
}

/// `(code, body, warnings)`.
fn req_w(a: &Api, m: Method, p: &str, body: &Value) -> (u16, Value, Vec<String>) {
    match call(a, m, p, body) {
        RestReply::Response(r) => (
            r.code,
            serde_json::from_slice(&r.body).unwrap_or(Value::Null),
            r.warnings,
        ),
        other => {
            let (c, v) = json_of(other);
            (c, v, Vec::new())
        }
    }
}

fn namespace(a: &Api, name: &str, labels: &Value) {
    let (c, b) = req(
        a,
        Method::Post,
        "/api/v1/namespaces",
        &json!({"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": name, "labels": labels}}),
    );
    assert_eq!(c, 201, "{b}");
}

fn pods(ns: &str) -> String {
    format!("/api/v1/namespaces/{ns}/pods")
}

fn plain_pod(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
        "spec": {"containers": [{"name": "c", "image": "busybox"}]}})
}

fn restricted_pod(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
        "spec": {
            "securityContext": {"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "c", "image": "busybox", "securityContext": {
                "allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]}})
}

const RESTRICTED_VIOLATIONS: &str = "allowPrivilegeEscalation != false (container \"c\" must set securityContext.allowPrivilegeEscalation=false), unrestricted capabilities (container \"c\" must set securityContext.capabilities.drop=[\"ALL\"]), runAsNonRoot != true (pod or container \"c\" must set securityContext.runAsNonRoot=true), seccompProfile (pod or container \"c\" must set securityContext.seccompProfile.type to \"RuntimeDefault\" or \"Localhost\")";

#[test]
fn psa_restricted_enforce_denies_with_the_upstream_message() {
    let a = api();
    namespace(
        &a,
        "r",
        &json!({"pod-security.kubernetes.io/enforce": "restricted"}),
    );
    let (c, b) = req(&a, Method::Post, &pods("r"), &plain_pod("p1"));
    assert_eq!(c, 403, "{b}");
    assert_eq!(b["reason"], "Forbidden");
    assert_eq!(
        b["message"],
        format!(
            "pods \"p1\" is forbidden: violates PodSecurity \"restricted:latest\": {RESTRICTED_VIOLATIONS}"
        )
    );
    // Nothing was stored.
    let (c, _) = req(&a, Method::Get, &format!("{}/p1", pods("r")), &Value::Null);
    assert_eq!(c, 404);
    let (c, b) = req(&a, Method::Post, &pods("r"), &restricted_pod("ok"));
    assert_eq!(c, 201, "{b}");
}

#[test]
fn psa_baseline_enforce_with_version_label() {
    let a = api();
    namespace(
        &a,
        "b",
        &json!({"pod-security.kubernetes.io/enforce": "baseline",
            "pod-security.kubernetes.io/enforce-version": "v1.30"}),
    );
    let mut p = plain_pod("priv");
    p["spec"]["hostNetwork"] = json!(true);
    p["spec"]["containers"][0]["securityContext"] = json!({"privileged": true});
    let (c, b) = req(&a, Method::Post, &pods("b"), &p);
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "pods \"priv\" is forbidden: violates PodSecurity \"baseline:v1.30\": host namespaces (hostNetwork=true), privileged (container \"c\" must not set securityContext.privileged=true)"
    );
    // Baseline admits a plain (non-restricted) Pod.
    let (c, b) = req(&a, Method::Post, &pods("b"), &plain_pod("plain"));
    assert_eq!(c, 201, "{b}");
}

#[test]
fn psa_warn_header_and_audit_annotation_without_denial() {
    let a = api();
    namespace(
        &a,
        "w",
        &json!({"pod-security.kubernetes.io/warn": "restricted",
            "pod-security.kubernetes.io/audit": "restricted"}),
    );
    let (c, b, warnings) = req_w(&a, Method::Post, &pods("w"), &plain_pod("p"));
    assert_eq!(c, 201, "{b}");
    assert_eq!(
        warnings,
        vec![format!(
            "would violate PodSecurity \"restricted:latest\": {RESTRICTED_VIOLATIONS}"
        )]
    );
    let audit = a.admission_hooks().audit_records();
    assert!(
        audit.iter().any(|r| r.annotations.iter().any(|(k, v)| {
            k == "pod-security.kubernetes.io/audit-violations"
                && v.starts_with(
                    "would violate PodSecurity \"restricted:latest\": allowPrivilegeEscalation",
                )
        })),
        "{audit:?}"
    );
    // A compliant Pod produces no warning.
    let (c, _, warnings) = req_w(&a, Method::Post, &pods("w"), &restricted_pod("ok"));
    assert_eq!(c, 201);
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn psa_controllers_only_warn_and_enforce_implies_warn() {
    let a = api();
    namespace(
        &a,
        "c",
        &json!({"pod-security.kubernetes.io/enforce": "restricted"}),
    );
    let deploy = json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d"},
        "spec": {"selector": {"matchLabels": {"app": "x"}},
            "template": {"metadata": {"labels": {"app": "x"}},
                "spec": {"containers": [{"name": "c", "image": "busybox"}]}}}});
    let (c, b, warnings) = req_w(
        &a,
        Method::Post,
        "/apis/apps/v1/namespaces/c/deployments",
        &deploy,
    );
    assert_eq!(c, 201, "{b}");
    assert_eq!(
        warnings,
        vec![format!(
            "would violate PodSecurity \"restricted:latest\": {RESTRICTED_VIOLATIONS}"
        )]
    );
    let rc = json!({"apiVersion": "v1", "kind": "ReplicationController", "metadata": {"name": "rc"},
        "spec": {"selector": {"app": "x"}, "template": {"metadata": {"labels": {"app": "x"}},
            "spec": {"containers": [{"name": "c", "image": "busybox"}]}}}});
    let (c, b, warnings) = req_w(
        &a,
        Method::Post,
        "/api/v1/namespaces/c/replicationcontrollers",
        &rc,
    );
    assert_eq!(c, 201, "{b}");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

#[test]
fn psa_namespace_labels_are_validated_and_tightening_warns() {
    let a = api();
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "bad",
            "labels": {"pod-security.kubernetes.io/enforce": "bogus"}}}),
    );
    assert_eq!(c, 422, "{b}");
    assert_eq!(b["reason"], "Invalid", "{b}");
    assert_eq!(
        b["message"],
        "namespaces \"bad\" is invalid: metadata.labels[pod-security.kubernetes.io/enforce]: \
         Invalid value: \"bogus\": must be one of privileged, baseline, restricted",
        "{b}"
    );
    namespace(&a, "t", &json!({}));
    for n in ["p1", "p2"] {
        let (c, b) = req(&a, Method::Post, &pods("t"), &plain_pod(n));
        assert_eq!(c, 201, "{b}");
    }
    let (c, b, warnings) = req_w(
        &a,
        Method::Patch,
        "/api/v1/namespaces/t",
        &json!({"metadata": {"labels": {"pod-security.kubernetes.io/enforce": "restricted"}}}),
    );
    assert_eq!(c, 200, "{b}");
    assert_eq!(
        warnings,
        vec![
            "existing pods in namespace \"t\" violate the new PodSecurity enforce level \"restricted:latest\"".to_owned(),
            "p1 (and 1 other pod): allowPrivilegeEscalation != false, unrestricted capabilities, runAsNonRoot != true, seccompProfile".to_owned(),
        ]
    );
}

fn quota(a: &Api, ns: &str, name: &str, hard: &Value) {
    let (c, b) = req(
        a,
        Method::Post,
        &format!("/api/v1/namespaces/{ns}/resourcequotas"),
        &json!({"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": name},
            "spec": {"hard": hard}}),
    );
    assert_eq!(c, 201, "{b}");
}

fn quota_status(a: &Api, ns: &str, name: &str) -> Value {
    let (c, b) = req(
        a,
        Method::Get,
        &format!("/api/v1/namespaces/{ns}/resourcequotas/{name}"),
        &Value::Null,
    );
    assert_eq!(c, 200, "{b}");
    b["status"].clone()
}

#[test]
fn quota_pod_count_is_enforced_and_released() {
    let a = api();
    namespace(&a, "q", &json!({}));
    // A pre-existing Pod is counted when the quota is created.
    let (c, _) = req(&a, Method::Post, &pods("q"), &plain_pod("pre"));
    assert_eq!(c, 201);
    quota(&a, "q", "q", &json!({"pods": "2", "count/configmaps": "1"}));
    let st = quota_status(&a, "q", "q");
    assert_eq!(
        st["hard"],
        json!({"count/configmaps": "1", "pods": "2"}),
        "{st}"
    );
    assert_eq!(
        st["used"],
        json!({"count/configmaps": "0", "pods": "1"}),
        "{st}"
    );
    let (c, b) = req(&a, Method::Post, &pods("q"), &plain_pod("p2"));
    assert_eq!(c, 201, "{b}");
    let (c, b) = req(&a, Method::Post, &pods("q"), &plain_pod("p3"));
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "pods \"p3\" is forbidden: exceeded quota: q, requested: pods=1, used: pods=2, limited: pods=2"
    );
    // A dry run is evaluated but never charged.
    let (c, _) = req(
        &a,
        Method::Post,
        &format!("{}?dryRun=All", pods("q")),
        &plain_pod("dry"),
    );
    assert_eq!(c, 403);
    assert_eq!(quota_status(&a, "q", "q")["used"]["pods"], "2");
    // Deleting a Pod releases it in the same write.
    let (c, b) = req(
        &a,
        Method::Delete,
        &format!("{}/pre?gracePeriodSeconds=0", pods("q")),
        &Value::Null,
    );
    assert_eq!(c, 200, "{b}");
    assert_eq!(quota_status(&a, "q", "q")["used"]["pods"], "1");
    let (c, b) = req(&a, Method::Post, &pods("q"), &plain_pod("p3"));
    assert_eq!(c, 201, "{b}");
    // A terminal Pod no longer consumes `pods`.
    let (c, mut p) = req(&a, Method::Get, &format!("{}/p2", pods("q")), &Value::Null);
    assert_eq!(c, 200);
    p["status"]["phase"] = json!("Succeeded");
    let (c, b) = req(&a, Method::Put, &format!("{}/p2/status", pods("q")), &p);
    assert_eq!(c, 200, "{b}");
    assert_eq!(quota_status(&a, "q", "q")["used"]["pods"], "1");
    // Object counts.
    let cm = |n: &str| json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": n}});
    let (c, _) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/q/configmaps",
        &cm("a"),
    );
    assert_eq!(c, 201);
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/q/configmaps",
        &cm("b"),
    );
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "configmaps \"b\" is forbidden: exceeded quota: q, requested: count/configmaps=1, used: count/configmaps=1, limited: count/configmaps=1"
    );
}

#[test]
fn quota_compute_resources_with_limit_range_defaults() {
    let a = api();
    namespace(&a, "cpu", &json!({}));
    // Without requests, a cpu / memory quota demands them.
    quota(
        &a,
        "cpu",
        "compute",
        &json!({"requests.cpu": "250m", "requests.memory": "1Gi", "limits.memory": "2Gi"}),
    );
    let (c, b) = req(&a, Method::Post, &pods("cpu"), &plain_pod("bare"));
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "pods \"bare\" is forbidden: failed quota: compute: must specify limits.memory for: c; requests.cpu for: c; requests.memory for: c"
    );
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/cpu/limitranges",
        &json!({"apiVersion": "v1", "kind": "LimitRange", "metadata": {"name": "lr"},
            "spec": {"limits": [{"type": "Container",
                "default": {"cpu": "200m", "memory": "128Mi"},
                "defaultRequest": {"cpu": "100m", "memory": "64Mi"},
                "max": {"cpu": "500m", "memory": "256Mi"}}]}}),
    );
    assert_eq!(c, 201, "{b}");
    for n in ["a", "b"] {
        let (c, b) = req(&a, Method::Post, &pods("cpu"), &plain_pod(n));
        assert_eq!(c, 201, "{b}");
        assert_eq!(
            b["spec"]["containers"][0]["resources"]["requests"]["cpu"],
            "100m"
        );
        assert_eq!(
            b["spec"]["containers"][0]["resources"]["limits"]["memory"],
            "128Mi"
        );
        assert_eq!(
            b["metadata"]["annotations"]["kubernetes.io/limit-ranger"],
            "LimitRanger plugin set: cpu, memory request for container c; cpu, memory limit for container c"
        );
    }
    let (c, b) = req(&a, Method::Post, &pods("cpu"), &plain_pod("third"));
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "pods \"third\" is forbidden: exceeded quota: compute, requested: requests.cpu=100m, used: requests.cpu=200m, limited: requests.cpu=250m"
    );
    let used = quota_status(&a, "cpu", "compute")["used"].clone();
    assert_eq!(
        used,
        json!({"limits.memory": "256Mi", "requests.cpu": "200m", "requests.memory": "128Mi"}),
        "{used}"
    );
    // LimitRanger max.
    let mut big = plain_pod("big");
    big["spec"]["containers"][0]["resources"] = json!({"limits": {"cpu": "1"}});
    let (c, b) = req(&a, Method::Post, &pods("cpu"), &big);
    assert_eq!(c, 403, "{b}");
    // Upstream `maxConstraint` stops at the limit (the defaulted request
    // `1` is not reported again).
    assert_eq!(
        b["message"],
        "pods \"big\" is forbidden: maximum cpu usage per Container is 500m, but limit is 1"
    );
}

#[test]
fn limit_ranger_min_max_ratio_messages_match_upstream() {
    let a = api();
    namespace(&a, "lr", &json!({}));
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/lr/limitranges",
        &json!({"apiVersion": "v1", "kind": "LimitRange", "metadata": {"name": "lr"},
            "spec": {"limits": [
                {"type": "Container", "min": {"cpu": "100m"}, "max": {"memory": "1Gi"},
                 "maxLimitRequestRatio": {"cpu": "2"}},
                {"type": "PersistentVolumeClaim", "min": {"storage": "1Gi"}, "max": {"storage": "5Gi"}}]}}),
    );
    assert_eq!(c, 201, "{b}");
    let deny = |name: &str, res: Value| {
        let mut p = plain_pod(name);
        p["spec"]["containers"][0]["resources"] = res;
        let (c, b) = req(&a, Method::Post, &pods("lr"), &p);
        assert_eq!(c, 403, "{b}");
        b["message"].as_str().unwrap().to_owned()
    };
    // No limit for a `max` resource, the request below `min` and the
    // ratio: three distinct errors, aggregated as `[a, b, c]`.
    assert_eq!(
        deny(
            "r1",
            json!({"requests": {"cpu": "50m"}, "limits": {"cpu": "200m"}})
        ),
        "pods \"r1\" is forbidden: [minimum cpu usage per Container is 100m, but request is 50m, \
         maximum memory usage per Container is 1Gi.  No limit is specified, \
         cpu max limit to request ratio per Container is 2, but provided ratio is 4.000000]"
    );
    assert_eq!(
        deny(
            "r2",
            json!({"requests": {"cpu": "200m"}, "limits": {"memory": "2Gi"}})
        ),
        "pods \"r2\" is forbidden: [maximum memory usage per Container is 1Gi, but limit is 2Gi, \
         cpu max limit to request ratio per Container is 2, but no limit is specified or limit is 0]"
    );
    let pvc = |name: &str, storage: &str| {
        req(
            &a,
            Method::Post,
            "/api/v1/namespaces/lr/persistentvolumeclaims",
            &json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name},
                "spec": {"accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": storage}}}}),
        )
    };
    let (c, b) = pvc("small", "500Mi");
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "persistentvolumeclaims \"small\" is forbidden: minimum storage usage per PersistentVolumeClaim is 1Gi, but request is 500Mi"
    );
    let (c, b) = pvc("huge", "10Gi");
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "persistentvolumeclaims \"huge\" is forbidden: maximum storage usage per PersistentVolumeClaim is 5Gi, but request is 10Gi"
    );
    let (c, b) = pvc("ok", "2Gi");
    assert_eq!(c, 201, "{b}");
}

#[test]
fn quota_never_overshoots_under_concurrency() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let a = Arc::new(api());
    namespace(&a, "conc", &json!({}));
    quota(&a, "conc", "q", &json!({"pods": "5"}));
    let results: Vec<(u16, String)> = rt.block_on(async {
        let mut tasks = Vec::new();
        for i in 0..32 {
            let a = Arc::clone(&a);
            tasks.push(tokio::spawn(async move {
                let body = serde_json::to_vec(&plain_pod(&format!("p{i}"))).unwrap();
                let id = Identity::new("system:admin").with_group("system:masters");
                let target = pods("conc");
                let r = a
                    .handle(&RestRequest {
                        method: Method::Post,
                        target: &target,
                        accept: "application/json",
                        content_type: "application/json",
                        body: &body,
                        identity: &id,
                        user_agent: "",
                        raw_items: false,
                        if_none_match: "",
                        accept_encoding: "",
                    })
                    .await;
                let (c, v) = json_of(r);
                (c, v["message"].as_str().unwrap_or_default().to_owned())
            }));
        }
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        out
    });
    let ok = results.iter().filter(|(c, _)| *c == 201).count();
    assert_eq!(ok, 5, "{results:?}");
    assert!(
        results
            .iter()
            .filter(|(c, _)| *c != 201)
            .all(|(c, m)| *c == 403 && m.contains("exceeded quota: q")),
        "{results:?}"
    );
    let (c, list) = req(&a, Method::Get, &pods("conc"), &Value::Null);
    assert_eq!(c, 200);
    assert_eq!(list["items"].as_array().unwrap().len(), 5);
    assert_eq!(quota_status(&a, "conc", "q")["used"]["pods"], "5");

    // Concurrent deletes and creates keep `used` equal to the stored Pods.
    let names: Vec<String> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["metadata"]["name"].as_str().unwrap().to_owned())
        .collect();
    rt.block_on(async {
        let mut tasks = Vec::new();
        for (i, n) in names.iter().enumerate() {
            let a = Arc::clone(&a);
            let n = n.clone();
            tasks.push(tokio::spawn(async move {
                let id = Identity::new("system:admin").with_group("system:masters");
                let del = format!("{}/{n}?gracePeriodSeconds=0", pods("conc"));
                let _r = a
                    .handle(&RestRequest {
                        method: Method::Delete,
                        target: &del,
                        accept: "application/json",
                        content_type: "application/json",
                        body: &[],
                        identity: &id,
                        user_agent: "",
                        raw_items: false,
                        if_none_match: "",
                        accept_encoding: "",
                    })
                    .await;
                let body = serde_json::to_vec(&plain_pod(&format!("n{i}"))).unwrap();
                let target = pods("conc");
                let _r = a
                    .handle(&RestRequest {
                        method: Method::Post,
                        target: &target,
                        accept: "application/json",
                        content_type: "application/json",
                        body: &body,
                        identity: &id,
                        user_agent: "",
                        raw_items: false,
                        if_none_match: "",
                        accept_encoding: "",
                    })
                    .await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    });
    let (_, list) = req(&a, Method::Get, &pods("conc"), &Value::Null);
    let stored = list["items"].as_array().unwrap().len();
    assert!(stored <= 5, "{stored}");
    assert_eq!(
        quota_status(&a, "conc", "q")["used"]["pods"],
        stored.to_string()
    );
}
