//! `rk-admission-psa-quota` through the REST layer: Pod Security Admission
//! (enforce `403`, `Warning` headers, audit annotations, controller
//! warnings, namespace label validation), `ResourceQuota` (recount on
//! create, `403 exceeded quota`, cpu / memory constraints, release on
//! delete and on terminal Pods, dry runs, and no overshoot under
//! concurrency) and `LimitRanger` (defaults, and upstream-exact min / max /
//! ratio errors for Containers and PVCs).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin, PodSecurityExemptions};
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_apiserver::{ApiPipeline, PipelineConfig, scope_audit_annotations};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::Method;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::common::{call, call_as, json_of};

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

/// `count/resourceclaims.resource.k8s.io` must recount DRA's opt-in
/// `resourceclaims` storage (not fall through to the CRD prefix, which counts
/// 0 and would let a second claim pass after the replenishing recount).
#[test]
fn quota_count_resourceclaims_recounts_opt_in_dra_storage() {
    let cfg = AdmissionConfig::none()
        .with_plugin(BuiltinPlugin::BuiltinDefaulting, true)
        .with_plugin(BuiltinPlugin::NamespaceLifecycle, true)
        .with_plugin(BuiltinPlugin::ResourceQuota, true);
    let a = ApiPipeline::new(MvccCacher::new())
        .with_dynamic_resources()
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::with_config(cfg)),
        });
    namespace(&a, "dra-quota", &json!({}));
    quota(
        &a,
        "dra-quota",
        "object-count",
        &json!({"count/resourceclaims.resource.k8s.io": "1"}),
    );
    let claims = "/apis/resource.k8s.io/v1/namespaces/dra-quota/resourceclaims";
    let claim = |name: &str| {
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaim",
            "metadata": {"name": name, "namespace": "dra-quota"},
            "spec": {"devices": {"requests": [{
                "name": "req-0",
                "exactly": {"deviceClassName": "dra.example.com"}
            }]}}
        })
    };
    let (c, b) = req(&a, Method::Post, claims, &claim("claim-0"));
    assert_eq!(c, 201, "{b}");
    assert_eq!(
        quota_status(&a, "dra-quota", "object-count")["used"]["count/resourceclaims.resource.k8s.io"],
        "1"
    );
    let (c, b) = req(&a, Method::Post, claims, &claim("claim-1"));
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "resourceclaims.resource.k8s.io \"claim-1\" is forbidden: exceeded quota: object-count, \
         requested: count/resourceclaims.resource.k8s.io=1, \
         used: count/resourceclaims.resource.k8s.io=1, \
         limited: count/resourceclaims.resource.k8s.io=1"
    );
    assert_eq!(
        quota_status(&a, "dra-quota", "object-count")["used"]["count/resourceclaims.resource.k8s.io"],
        "1"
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
    // The request below `min`, a limit above `max` and the ratio: three
    // distinct errors, aggregated as `[a, b, c]`. (`SetDefaults_LimitRangeItem`
    // derives `default.memory` from `max`, so a missing memory limit is
    // defaulted to 1Gi rather than reported.)
    assert_eq!(
        deny(
            "r1",
            json!({"requests": {"cpu": "50m"}, "limits": {"cpu": "200m", "memory": "2Gi"}})
        ),
        "pods \"r1\" is forbidden: [minimum cpu usage per Container is 100m, but request is 50m, \
         maximum memory usage per Container is 1Gi, but limit is 2Gi, \
         cpu max limit to request ratio per Container is 2, but provided ratio is 4.000000]"
    );
    let mut bare = plain_pod("r0");
    bare["spec"]["containers"][0]["resources"] = json!({"requests": {"cpu": "100m"}});
    let (c, b) = req(&a, Method::Post, &pods("lr"), &bare);
    assert_eq!(c, 403, "{b}");
    assert_eq!(
        b["message"],
        "pods \"r0\" is forbidden: cpu max limit to request ratio per Container is 2, \
         but no limit is specified or limit is 0",
        "the memory limit is defaulted from max: {b}"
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

#[derive(Clone)]
struct PauseBatchStore {
    inner: MvccCacher,
    target_key: Vec<u8>,
    pause_after: bool,
    /// [`Self::on_list`]: pause the first armed `list_page` of this prefix
    /// (before it reads) instead of a `batch_txn`.
    list_prefix: Option<Vec<u8>>,
    armed: Arc<AtomicBool>,
    paused: Arc<Notify>,
    release: Arc<Notify>,
    hit: Arc<AtomicBool>,
}

impl PauseBatchStore {
    fn new(inner: MvccCacher, target_key: &str, pause_after: bool) -> Self {
        Self {
            inner,
            target_key: target_key.as_bytes().to_vec(),
            pause_after,
            list_prefix: None,
            armed: Arc::new(AtomicBool::new(true)),
            paused: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
            hit: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Pauses (before reading) the first `list_page` of `prefix` issued
    /// after `armed` is set; batches are never paused.
    fn on_list(inner: MvccCacher, prefix: &str) -> Self {
        let mut s = Self::new(inner, "", false);
        s.list_prefix = Some(prefix.as_bytes().to_vec());
        s.armed.store(false, Ordering::SeqCst);
        s
    }
}

impl KvStore for PauseBatchStore {
    type Watch = <MvccCacher as KvStore>::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        self.inner.read_index().await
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
        let matches = self.list_prefix.as_deref() == Some(prefix);
        if matches && self.armed.swap(false, Ordering::AcqRel) {
            self.hit.store(true, Ordering::Release);
            self.paused.notify_one();
            self.release.notified().await;
        }
        self.inner.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        let matches =
            self.list_prefix.is_none() && req.ops.iter().any(|o| o.key.as_ref() == self.target_key);
        if matches && self.armed.swap(false, Ordering::AcqRel) {
            if !self.pause_after {
                self.hit.store(true, Ordering::Release);
                self.paused.notify_one();
                self.release.notified().await;
                return self.inner.batch_txn(req).await;
            }
            let res = self.inner.batch_txn(req).await;
            self.hit.store(true, Ordering::Release);
            self.paused.notify_one();
            self.release.notified().await;
            return res;
        }
        self.inner.batch_txn(req).await
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        self.inner.compact(rev).await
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

fn api_on<S: KvStore>(store: S, cfg: AdmissionConfig) -> ApiPipeline<S> {
    ApiPipeline::new(store).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(cfg)),
    })
}

fn default_psa_quota_cfg() -> AdmissionConfig {
    AdmissionConfig::none()
        .with_plugin(BuiltinPlugin::BuiltinDefaulting, true)
        .with_plugin(BuiltinPlugin::NamespaceLifecycle, true)
        .with_plugin(BuiltinPlugin::LimitRanger, true)
        .with_plugin(BuiltinPlugin::PodSecurity, true)
        .with_plugin(BuiltinPlugin::ResourceQuota, true)
}

async fn async_req<S: KvStore>(
    a: &ApiPipeline<S>,
    method: Method,
    target: &str,
    body: &Value,
) -> (u16, Value)
where
    S::Watch: 'static,
{
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let id = Identity::new("system:admin").with_group("system:masters");
    json_of(
        a.handle(&RestRequest {
            method,
            target,
            accept: "application/json",
            content_type: "application/json",
            body: &raw,
            identity: &id,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await,
    )
}

#[test]
fn quota_install_concurrent_with_object_write_never_loses_charge() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Case 1: Pod writer sees empty quota list, pauses right before batch_txn;
    // ResourceQuota(pods=1) installs; Pod writer resumes -> GEN_KEY conflict ->
    // retries against new quota and charges it (`used.pods == "1"`).
    rt.block_on(async {
        let base = MvccCacher::new();
        let pause = PauseBatchStore::new(base.clone(), "/registry/pods/race1/p1", false);
        let paused = Arc::clone(&pause.paused);
        let release = Arc::clone(&pause.release);
        let hit = Arc::clone(&pause.hit);
        let a1 = Arc::new(api_on(pause, default_psa_quota_cfg()));
        let a2 = Arc::new(api_on(base, default_psa_quota_cfg()));
        let (c, _) = async_req(
            &a2,
            Method::Post,
            "/api/v1/namespaces",
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "race1"}}),
        )
        .await;
        assert_eq!(c, 201);

        let a1_pod = Arc::clone(&a1);
        let pod_task = tokio::spawn(async move {
            async_req(&a1_pod, Method::Post, &pods("race1"), &plain_pod("p1")).await
        });
        paused.notified().await;
        assert!(hit.load(Ordering::Acquire));

        let (c, b) = async_req(
            &a2,
            Method::Post,
            "/api/v1/namespaces/race1/resourcequotas",
            &json!({"apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": "q"}, "spec": {"hard": {"pods": "1"}}}),
        )
        .await;
        assert_eq!(c, 201, "{b}");
        release.notify_one();

        let (c, b) = pod_task.await.unwrap();
        assert_eq!(c, 201, "{b}");
        let (c, q) = async_req(
            &a2,
            Method::Get,
            "/api/v1/namespaces/race1/resourcequotas/q",
            &Value::Null,
        )
        .await;
        assert_eq!(c, 200);
        assert_eq!(q["status"]["used"]["pods"], "1", "{q}");
    });

    // Case 2: Same race with hard `pods: 0` -> retried Pod is rejected (403).
    rt.block_on(async {
        let base = MvccCacher::new();
        let pause = PauseBatchStore::new(base.clone(), "/registry/pods/race2/p1", false);
        let paused = Arc::clone(&pause.paused);
        let release = Arc::clone(&pause.release);
        let hit = Arc::clone(&pause.hit);
        let a1 = Arc::new(api_on(pause, default_psa_quota_cfg()));
        let a2 = Arc::new(api_on(base, default_psa_quota_cfg()));
        let (c, _) = async_req(
            &a2,
            Method::Post,
            "/api/v1/namespaces",
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "race2"}}),
        )
        .await;
        assert_eq!(c, 201);

        let a1_pod = Arc::clone(&a1);
        let pod_task = tokio::spawn(async move {
            async_req(&a1_pod, Method::Post, &pods("race2"), &plain_pod("p1")).await
        });
        paused.notified().await;
        assert!(hit.load(Ordering::Acquire));

        let (c, b) = async_req(
            &a2,
            Method::Post,
            "/api/v1/namespaces/race2/resourcequotas",
            &json!({"apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": "q"}, "spec": {"hard": {"pods": "0"}}}),
        )
        .await;
        assert_eq!(c, 201, "{b}");
        release.notify_one();

        let (c, b) = pod_task.await.unwrap();
        assert_eq!(c, 403, "{b}");
        assert!(b["message"].as_str().unwrap().contains("exceeded quota: q"));
        let (_, q) = async_req(
            &a2,
            Method::Get,
            "/api/v1/namespaces/race2/resourcequotas/q",
            &Value::Null,
        )
        .await;
        assert_eq!(q["status"]["used"]["pods"], "0", "{q}");
    });

    // Case 3: Quota install pauses right after staging uninitialized quota in
    // Step 1; concurrent Pods on another pipeline trigger on-demand recount,
    // admit p1, reject p2, and quota install returns `used.pods == "1"`.
    rt.block_on(async {
        let base = MvccCacher::new();
        let pause = PauseBatchStore::new(base.clone(), "/registry/resourcequotas/race3/q", true);
        let paused = Arc::clone(&pause.paused);
        let release = Arc::clone(&pause.release);
        let hit = Arc::clone(&pause.hit);
        let a1 = Arc::new(api_on(pause, default_psa_quota_cfg()));
        let a2 = Arc::new(api_on(base, default_psa_quota_cfg()));
        let (c, _) = async_req(
            &a2,
            Method::Post,
            "/api/v1/namespaces",
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "race3"}}),
        )
        .await;
        assert_eq!(c, 201);

        let a1_q = Arc::clone(&a1);
        let quota_task = tokio::spawn(async move {
            async_req(
                &a1_q,
                Method::Post,
                "/api/v1/namespaces/race3/resourcequotas",
                &json!({"apiVersion": "v1", "kind": "ResourceQuota",
                    "metadata": {"name": "q"}, "spec": {"hard": {"pods": "1"}}}),
            )
            .await
        });
        paused.notified().await;
        assert!(hit.load(Ordering::Acquire));

        let (c1, b1) = async_req(&a2, Method::Post, &pods("race3"), &plain_pod("p1")).await;
        assert_eq!(c1, 201, "{b1}");
        let (c2, b2) = async_req(&a2, Method::Post, &pods("race3"), &plain_pod("p2")).await;
        assert_eq!(c2, 403, "{b2}");
        release.notify_one();

        let (cq, bq) = quota_task.await.unwrap();
        assert_eq!(cq, 201, "{bq}");
        assert_eq!(bq["status"]["used"]["pods"], "1", "{bq}");
    });
}

#[test]
fn quota_preexisting_uninitialized_enforced_after_upgrade() {
    let store = MvccCacher::new();
    // Simulate a pre-upgrade server (admission disabled) persisting a Pod and
    // a ResourceQuota with `spec.hard` set and empty `status.hard`.
    let legacy = ApiPipeline::new(store.clone());
    namespace(&legacy, "upg", &json!({}));
    let (c, b) = req(&legacy, Method::Post, &pods("upg"), &plain_pod("pre"));
    assert_eq!(c, 201, "{b}");
    let (c, b) = req(
        &legacy,
        Method::Post,
        "/api/v1/namespaces/upg/resourcequotas",
        &json!({"apiVersion": "v1", "kind": "ResourceQuota",
            "metadata": {"name": "q-ondemand"}, "spec": {"hard": {"pods": "1"}}}),
    );
    assert_eq!(c, 201, "{b}");
    assert!(b["status"]["hard"].is_null(), "{b}");

    // Upgraded pipeline enforces the uninitialized quota immediately (dry-run AND real write).
    let upgraded = api_on(store, default_psa_quota_cfg());
    let (c, b) = req(
        &upgraded,
        Method::Post,
        &format!("{}?dryRun=All", pods("upg")),
        &plain_pod("p2"),
    );
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("exceeded quota: q-ondemand")
    );

    let (c, b) = req(&upgraded, Method::Post, &pods("upg"), &plain_pod("p2"));
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("exceeded quota: q-ondemand")
    );
    let st = quota_status(&upgraded, "upg", "q-ondemand");
    assert_eq!(st["hard"], json!({"pods": "1"}), "{st}");
    assert_eq!(st["used"], json!({"pods": "1"}), "{st}");

    // Startup reconciliation initializes pre-existing quotas before any write.
    let (c, b) = req(
        &legacy,
        Method::Post,
        "/api/v1/namespaces/upg/resourcequotas",
        &json!({"apiVersion": "v1", "kind": "ResourceQuota",
            "metadata": {"name": "q-startup"}, "spec": {"hard": {"pods": "2"}}}),
    );
    assert_eq!(c, 201, "{b}");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let initialized = rt
        .block_on(upgraded.reconcile_uninitialized_quotas())
        .unwrap();
    assert_eq!(initialized, 1);
    let st = quota_status(&upgraded, "upg", "q-startup");
    assert_eq!(st["hard"], json!({"pods": "2"}), "{st}");
    assert_eq!(st["used"], json!({"pods": "1"}), "{st}");
}

#[test]
fn quota_pod_update_moves_charge_across_terminating_scopes() {
    let a = api();
    namespace(&a, "sc", &json!({}));
    for (name, scope, hard) in [
        ("not-term", "NotTerminating", "2"),
        ("term", "Terminating", "1"),
    ] {
        let (c, b) = req(
            &a,
            Method::Post,
            "/api/v1/namespaces/sc/resourcequotas",
            &json!({"apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": name},
                "spec": {"hard": {"pods": hard}, "scopes": [scope]}}),
        );
        assert_eq!(c, 201, "{b}");
    }
    let (c, mut p1) = req(&a, Method::Post, &pods("sc"), &plain_pod("p1"));
    assert_eq!(c, 201, "{p1}");
    let (c, mut p2) = req(&a, Method::Post, &pods("sc"), &plain_pod("p2"));
    assert_eq!(c, 201, "{p2}");
    assert_eq!(quota_status(&a, "sc", "not-term")["used"]["pods"], "2");
    assert_eq!(quota_status(&a, "sc", "term")["used"]["pods"], "0");

    // Setting activeDeadlineSeconds moves p1 from NotTerminating -> Terminating.
    p1["spec"]["activeDeadlineSeconds"] = json!(60);
    let (c, b) = req(&a, Method::Put, &format!("{}/p1", pods("sc")), &p1);
    assert_eq!(c, 200, "{b}");
    assert_eq!(quota_status(&a, "sc", "not-term")["used"]["pods"], "1");
    assert_eq!(quota_status(&a, "sc", "term")["used"]["pods"], "1");

    // Moving p2 into Terminating exceeds Terminating's hard limit of 1.
    p2["spec"]["activeDeadlineSeconds"] = json!(60);
    let (c, b) = req(&a, Method::Put, &format!("{}/p2", pods("sc")), &p2);
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("exceeded quota: term")
    );
    assert_eq!(quota_status(&a, "sc", "not-term")["used"]["pods"], "1");
    assert_eq!(quota_status(&a, "sc", "term")["used"]["pods"], "1");
}

#[test]
fn quota_pod_level_resources_and_status_enforcement() {
    let a = api();
    namespace(&a, "pl", &json!({}));
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/pl/resourcequotas",
        &json!({"apiVersion": "v1", "kind": "ResourceQuota",
            "metadata": {"name": "nbe"},
            "spec": {"hard": {"pods": "1", "requests.cpu": "500m", "requests.memory": "512Mi"},
                "scopes": ["NotBestEffort"]}}),
    );
    assert_eq!(c, 201, "{b}");
    let pod_level = json!({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p1"},
        "spec": {
            "resources": {"requests": {"cpu": "250m", "memory": "128Mi"}},
            "containers": [{"name": "c", "image": "busybox"}]
        }
    });
    // Pod-level resources satisfy compute constraints and charge NotBestEffort.
    let (c, mut p1) = req(&a, Method::Post, &pods("pl"), &pod_level);
    assert_eq!(c, 201, "{p1}");
    assert_eq!(quota_status(&a, "pl", "nbe")["used"]["pods"], "1");
    assert_eq!(
        quota_status(&a, "pl", "nbe")["used"]["requests.cpu"],
        "250m"
    );

    // Transitioning p1 to Succeeded releases quota, allowing p2.
    p1["status"]["phase"] = json!("Succeeded");
    let (c, mut p1) = req(&a, Method::Put, &format!("{}/p1/status", pods("pl")), &p1);
    assert_eq!(c, 200, "{p1}");
    assert_eq!(quota_status(&a, "pl", "nbe")["used"]["pods"], "0");

    let mut pod_level2 = pod_level;
    pod_level2["metadata"]["name"] = json!("p2");
    let (c, b) = req(&a, Method::Post, &pods("pl"), &pod_level2);
    assert_eq!(c, 201, "{b}");
    assert_eq!(quota_status(&a, "pl", "nbe")["used"]["pods"], "1");

    // Attempting to revert terminal p1 back to Running/Pending is rejected (422).
    for phase in ["Running", "Pending"] {
        p1["status"]["phase"] = json!(phase);
        let (c, b) = req(&a, Method::Put, &format!("{}/p1/status", pods("pl")), &p1);
        assert_eq!(c, 422, "{phase}: {b}");
    }
    assert_eq!(quota_status(&a, "pl", "nbe")["used"]["pods"], "1");

    // Positive quota delta on `/status` (PVC `status.allocatedResources.storage`)
    // is enforced against hard quota.
    quota(&a, "pl", "stor", &json!({"requests.storage": "2Gi"}));
    let (c, mut pvc) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/pl/persistentvolumeclaims",
        &json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": "c1"},
            "spec": {"accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "1Gi"}}}}),
    );
    assert_eq!(c, 201, "{pvc}");
    pvc["status"]["allocatedResources"] = json!({"storage": "3Gi"});
    let (c, b) = req(
        &a,
        Method::Put,
        "/api/v1/namespaces/pl/persistentvolumeclaims/c1/status",
        &pvc,
    );
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("exceeded quota: stor")
    );
    assert_eq!(
        quota_status(&a, "pl", "stor")["used"]["requests.storage"],
        "1Gi"
    );
}

#[test]
fn quota_negative_pvc_and_explicit_lb_nodeports() {
    let a = api();
    namespace(&a, "np", &json!({}));
    quota(
        &a,
        "np",
        "q",
        &json!({"requests.storage": "5Gi", "services.loadbalancers": "2", "services.nodeports": "1"}),
    );
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/np/persistentvolumeclaims",
        &json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": "good"},
            "spec": {"accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "2Gi"}}}}),
    );
    assert_eq!(c, 201, "{b}");
    assert_eq!(
        quota_status(&a, "np", "q")["used"]["requests.storage"],
        "2Gi"
    );

    // Negative PVC storage is rejected by validation (422) and cannot reduce usage.
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/np/persistentvolumeclaims",
        &json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": "neg"},
            "spec": {"accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "-2Gi"}}}}),
    );
    assert_eq!(c, 422, "{b}");
    assert_eq!(
        quota_status(&a, "np", "q")["used"]["requests.storage"],
        "2Gi"
    );

    // LoadBalancer with allocateLoadBalancerNodePorts: false and 1 explicit nodePort
    // consumes 1 services.nodeports; a second one is rejected (403).
    let lb = |name: &str, np_val: i32| {
        json!({
            "apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
            "spec": {
                "type": "LoadBalancer",
                "allocateLoadBalancerNodePorts": false,
                "ports": [
                    {"name": "a", "port": 80, "nodePort": np_val},
                    {"name": "b", "port": 443}
                ]
            }
        })
    };
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/np/services",
        &lb("lb1", 30101),
    );
    assert_eq!(c, 201, "{b}");
    assert_eq!(
        quota_status(&a, "np", "q")["used"]["services.nodeports"],
        "1"
    );
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/np/services",
        &lb("lb2", 30102),
    );
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("services.nodeports=1")
    );
}

#[test]
fn quota_namespaced_custom_resource_count_recounts_charges_and_releases() {
    let a = api().with_crds();
    namespace(&a, "crq", &json!({}));
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                    "spec": {"type": "object", "properties": {"size": {"type": "integer"}}}
                }}}
            }]
        }
    });
    let (c, b) = req(
        &a,
        Method::Post,
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        &crd,
    );
    assert_eq!(c, 201, "{b}");
    let url = "/apis/example.com/v1/namespaces/crq/widgets";
    let widget = |name: &str| {
        json!({"apiVersion": "example.com/v1", "kind": "Widget",
            "metadata": {"name": name}, "spec": {"size": 1}})
    };
    // Pre-existing CR is counted when the quota is created.
    let (c, b) = req(&a, Method::Post, url, &widget("w0"));
    assert_eq!(c, 201, "{b}");
    quota(
        &a,
        "crq",
        "cr-quota",
        &json!({"count/widgets.example.com": "2"}),
    );
    assert_eq!(
        quota_status(&a, "crq", "cr-quota")["used"]["count/widgets.example.com"],
        "1"
    );
    let (c, b) = req(&a, Method::Post, url, &widget("w1"));
    assert_eq!(c, 201, "{b}");
    assert_eq!(
        quota_status(&a, "crq", "cr-quota")["used"]["count/widgets.example.com"],
        "2"
    );
    // Exceeding hard limit rejects both real create and dry-run.
    let (c, b) = req(
        &a,
        Method::Post,
        &format!("{url}?dryRun=All"),
        &widget("w2"),
    );
    assert_eq!(c, 403, "{b}");
    let (c, b) = req(&a, Method::Post, url, &widget("w2"));
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("exceeded quota: cr-quota"),
        "{b}"
    );
    // Deleting releases the count and allows creating w2.
    let (c, b) = req(&a, Method::Delete, &format!("{url}/w0"), &Value::Null);
    assert_eq!(c, 200, "{b}");
    assert_eq!(
        quota_status(&a, "crq", "cr-quota")["used"]["count/widgets.example.com"],
        "1"
    );
    let (c, b) = req(&a, Method::Post, url, &widget("w2"));
    assert_eq!(c, 201, "{b}");
    assert_eq!(
        quota_status(&a, "crq", "cr-quota")["used"]["count/widgets.example.com"],
        "2"
    );
}

#[test]
fn psa_audit_annotations_captured_for_allowed_and_denied_requests() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let a = api();
    namespace(
        &a,
        "aud",
        &json!({
            "pod-security.kubernetes.io/enforce": "baseline",
            "pod-security.kubernetes.io/audit": "restricted",
            "pod-security.kubernetes.io/warn": "restricted"
        }),
    );
    let mut bad = plain_pod("denied");
    bad["spec"]["hostNetwork"] = json!(true);
    let ((c, b), denied_ann) = rt.block_on(scope_audit_annotations(async_req(
        &a,
        Method::Post,
        &pods("aud"),
        &bad,
    )));
    assert_eq!(c, 403, "{b}");
    let denied_map: BTreeMap<String, String> = denied_ann.into_iter().collect();
    assert_eq!(
        denied_map
            .get("pod-security.kubernetes.io/enforce-policy")
            .map(String::as_str),
        Some("baseline:latest"),
        "{denied_map:?}"
    );
    assert!(
        denied_map
            .get("pod-security.kubernetes.io/audit-violations")
            .is_some_and(|v| v.contains("would violate PodSecurity \"restricted:latest\"")),
        "{denied_map:?}"
    );

    let ((c, b), allowed_ann) = rt.block_on(scope_audit_annotations(async_req(
        &a,
        Method::Post,
        &pods("aud"),
        &plain_pod("allowed"),
    )));
    assert_eq!(c, 201, "{b}");
    let allowed_map: BTreeMap<String, String> = allowed_ann.into_iter().collect();
    assert_eq!(
        allowed_map
            .get("pod-security.kubernetes.io/enforce-policy")
            .map(String::as_str),
        Some("baseline:latest"),
        "{allowed_map:?}"
    );
    assert!(
        allowed_map
            .get("pod-security.kubernetes.io/audit-violations")
            .is_some_and(|v| v.contains("would violate PodSecurity \"restricted:latest\"")),
        "{allowed_map:?}"
    );
}

#[test]
fn psa_exemptions_honored_in_apiserver() {
    let exemptions = PodSecurityExemptions::new()
        .with_usernames(["system:exempt-admin"])
        .with_namespaces(["exempt-ns"])
        .with_runtime_classes(["kata"]);
    let a = api_on(
        MvccCacher::new(),
        default_psa_quota_cfg().with_pod_security_exemptions(exemptions),
    );
    namespace(
        &a,
        "enforced",
        &json!({
            "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/warn": "restricted"
        }),
    );
    namespace(
        &a,
        "exempt-ns",
        &json!({
            "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/warn": "restricted"
        }),
    );

    let post_as = |user: &str, ns: &str, doc: &Value| {
        let id = Identity::new(user);
        let raw = serde_json::to_vec(doc).unwrap();
        match call_as(&a, &id, Method::Post, &pods(ns), &raw, "application/json") {
            RestReply::Response(r) => (
                r.code,
                serde_json::from_slice::<Value>(&r.body).unwrap_or(Value::Null),
                r.warnings,
            ),
            other => {
                let (c, v) = json_of(other);
                (c, v, Vec::new())
            }
        }
    };

    // Non-exempt caller in enforced namespace is denied.
    let (c, _, _) = post_as("alice", "enforced", &plain_pod("denied"));
    assert_eq!(c, 403);

    // 1. Exempt username is allowed without warnings.
    let (c, b, w) = post_as("system:exempt-admin", "enforced", &plain_pod("by-user"));
    assert_eq!(c, 201, "{b}");
    assert!(w.is_empty(), "{w:?}");

    // 2. Exempt namespace allows violating Pods without warnings and skips
    //    namespace-level enforcement tightening warnings.
    let (c, b, w) = post_as("alice", "exempt-ns", &plain_pod("in-exempt-ns"));
    assert_eq!(c, 201, "{b}");
    assert!(w.is_empty(), "{w:?}");
    let (c, b, w) = req_w(
        &a,
        Method::Patch,
        "/api/v1/namespaces/exempt-ns",
        &json!({"metadata": {"labels": {"pod-security.kubernetes.io/enforce-version": "v1.35"}}}),
    );
    assert_eq!(c, 200, "{b}");
    assert!(
        w.is_empty(),
        "exempt namespace should not warn on tightening: {w:?}"
    );
    // Invalid labels on an exempt namespace are still rejected (422).
    let (c, b) = req(
        &a,
        Method::Patch,
        "/api/v1/namespaces/exempt-ns",
        &json!({"metadata": {"labels": {"pod-security.kubernetes.io/enforce": "bogus"}}}),
    );
    assert_eq!(c, 422, "{b}");

    // 3. Exempt runtimeClassName is allowed without warnings; non-exempt denied.
    let mut kata_pod = plain_pod("kata-pod");
    kata_pod["spec"]["runtimeClassName"] = json!("kata");
    let (c, b, w) = post_as("alice", "enforced", &kata_pod);
    assert_eq!(c, 201, "{b}");
    assert!(w.is_empty(), "{w:?}");

    let mut runc_pod = plain_pod("runc-pod");
    runc_pod["spec"]["runtimeClassName"] = json!("runc");
    let (c, _, _) = post_as("alice", "enforced", &runc_pod);
    assert_eq!(c, 403);
}

/// Asserts `(code, body)` is a 422 `Invalid` whose message has every `want`.
fn assert_invalid(code: u16, body: &Value, want: &[&str]) {
    assert_eq!(code, 422, "{body}");
    assert_eq!(body["reason"], "Invalid", "{body}");
    let msg = body["message"].as_str().unwrap_or_default();
    for w in want {
        assert!(msg.contains(w), "missing {w:?} in {msg}");
    }
}

/// Astra R2 P1-13: upstream `ValidateResourceQuota{,Update,StatusUpdate}`.
#[test]
fn quota_r2_upstream_validation_rejects_invalid_quotas() {
    let a = api();
    namespace(&a, "qv", &json!({}));
    let path = "/api/v1/namespaces/qv/resourcequotas";
    let post = |name: &str, spec: Value| {
        req(
            &a,
            Method::Post,
            path,
            &json!({"apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": name}, "spec": spec}),
        )
    };
    let (c, b) = post("neg", json!({"hard": {"cpu": "-1"}}));
    assert_invalid(
        c,
        &b,
        &["spec.hard[cpu]: Invalid value: \"-1\": must be greater than or equal to 0"],
    );
    let (c, b) = post("frac", json!({"hard": {"pods": "1500m"}}));
    assert_invalid(c, &b, &["spec.hard[pods]", "must be an integer"]);
    let (c, b) = post("name", json!({"hard": {"widgets": "1"}}));
    assert_invalid(c, &b, &["must be a standard resource for quota"]);
    let (c, b) = post("scope", json!({"hard": {"pods": "1"}, "scopes": ["Bogus"]}));
    assert_invalid(
        c,
        &b,
        &[r#"spec.scopes: Invalid value: ["Bogus"]: unsupported scope"#],
    );
    let (c, b) = post(
        "be",
        json!({"hard": {"requests.cpu": "1"}, "scopes": ["BestEffort"]}),
    );
    assert_invalid(c, &b, &["unsupported scope applied to resource"]);
    let (c, b) = post(
        "conflict",
        json!({"hard": {"pods": "1"}, "scopes": ["Terminating", "NotTerminating"]}),
    );
    assert_invalid(c, &b, &["conflicting scopes"]);
    let (c, b) = post(
        "exists-values",
        json!({"hard": {"pods": "1"}, "scopeSelector": {"matchExpressions": [
            {"scopeName": "PriorityClass", "operator": "Exists", "values": ["x"]}]}}),
    );
    assert_invalid(
        c,
        &b,
        &["must be no value when `operator` is 'Exist' or 'DoesNotExist' for scope selector"],
    );
    let (c, b) = post(
        "in-empty",
        json!({"hard": {"pods": "1"}, "scopeSelector": {"matchExpressions": [
            {"scopeName": "PriorityClass", "operator": "In"}]}}),
    );
    assert_invalid(
        c,
        &b,
        &["must be at least one value when `operator` is 'In' or 'NotIn' for scope selector"],
    );
    let (c, b) = post(
        "terminating-in",
        json!({"hard": {"pods": "1"}, "scopeSelector": {"matchExpressions": [
            {"scopeName": "Terminating", "operator": "In", "values": ["x"]}]}}),
    );
    assert_invalid(c, &b, &["must be 'Exists' when scope is any of"]);

    // Scopes are immutable; status usage must be non-negative.
    let (c, b) = post(
        "ok",
        json!({"hard": {"pods": "2"}, "scopes": ["NotTerminating"]}),
    );
    assert_eq!(c, 201, "{b}");
    let mut upd = b;
    upd["spec"]["scopes"] = json!(["Terminating"]);
    let (c, b) = req(&a, Method::Put, &format!("{path}/ok"), &upd);
    assert_invalid(c, &b, &["spec.scopes", "field is immutable"]);
    let (c, mut cur) = req(&a, Method::Get, &format!("{path}/ok"), &Value::Null);
    assert_eq!(c, 200, "{cur}");
    cur["status"]["used"] = json!({"pods": "-1"});
    let (c, b) = req(&a, Method::Put, &format!("{path}/ok/status"), &cur);
    assert_invalid(
        c,
        &b,
        &["status.used[pods]", "must be greater than or equal to 0"],
    );
}

/// Astra R2 P1-14: `SetDefaults_LimitRangeItem` is persisted and drives
/// LimitRanger: a max-only Container item defaults limits and requests to max.
#[test]
fn limit_range_r2_max_only_item_defaults_are_persisted_and_applied() {
    let a = api();
    namespace(&a, "lrd", &json!({}));
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/lrd/limitranges",
        &json!({"apiVersion": "v1", "kind": "LimitRange", "metadata": {"name": "lr"},
            "spec": {"limits": [{"type": "Container",
                "max": {"cpu": "500m", "memory": "256Mi"}}]}}),
    );
    assert_eq!(c, 201, "{b}");
    let (c, got) = req(
        &a,
        Method::Get,
        "/api/v1/namespaces/lrd/limitranges/lr",
        &Value::Null,
    );
    assert_eq!(c, 200, "{got}");
    let item = &got["spec"]["limits"][0];
    let max = json!({"cpu": "500m", "memory": "256Mi"});
    assert_eq!(item["default"], max, "{got}");
    assert_eq!(item["defaultRequest"], max, "{got}");

    let (c, pod) = req(&a, Method::Post, &pods("lrd"), &plain_pod("bare"));
    assert_eq!(c, 201, "{pod}");
    let res = &pod["spec"]["containers"][0]["resources"];
    assert_eq!(res["limits"], max, "{pod}");
    assert_eq!(res["requests"], max, "{pod}");
}

/// Astra R2 P1-9: core `v1` and `events.k8s.io` Events are one logical
/// object; both quota counts track it across groups and agree with a recount.
#[test]
fn quota_r2_event_counts_are_consistent_across_groups() {
    let a = api();
    namespace(&a, "ev", &json!({}));
    let hard = json!({"count/events": "10", "count/events.events.k8s.io": "10"});
    quota(&a, "ev", "q", &hard);
    let core = "/api/v1/namespaces/ev/events";
    let grouped = "/apis/events.k8s.io/v1/namespaces/ev/events";
    let core_event = |name: &str| {
        json!({"apiVersion": "v1", "kind": "Event", "metadata": {"name": name},
            "involvedObject": {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm",
                "namespace": "ev"},
            "reason": "R", "message": "m", "type": "Normal",
            "source": {"component": "test"}})
    };
    let grouped_event = |name: &str| {
        json!({"apiVersion": "events.k8s.io/v1", "kind": "Event", "metadata": {"name": name},
            "eventTime": "2026-01-01T00:00:00.000000Z",
            "reportingController": "rustkube.dev/test", "reportingInstance": "i",
            "action": "A", "reason": "R", "note": "n", "type": "Normal",
            "regarding": {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm",
                "namespace": "ev"}})
    };
    let used = |a: &Api, name: &str| quota_status(a, "ev", name)["used"].clone();
    let both = |n: &str| json!({"count/events": n, "count/events.events.k8s.io": n});

    let (c, b) = req(&a, Method::Post, core, &core_event("a"));
    assert_eq!(c, 201, "{b}");
    let (c, b) = req(&a, Method::Post, grouped, &grouped_event("b"));
    assert_eq!(c, 201, "{b}");
    assert_eq!(used(&a, "q"), both("2"));
    // Create in one group, delete through the other.
    let (c, b) = req(&a, Method::Delete, &format!("{grouped}/a"), &Value::Null);
    assert_eq!(c, 200, "{b}");
    assert_eq!(used(&a, "q"), both("1"));
    let (c, b) = req(&a, Method::Delete, &format!("{core}/b"), &Value::Null);
    assert_eq!(c, 200, "{b}");
    assert_eq!(used(&a, "q"), both("0"));
    let (c, b) = req(&a, Method::Post, grouped, &grouped_event("c"));
    assert_eq!(c, 201, "{b}");
    // A freshly installed quota recounts the same logical objects once.
    quota(&a, "ev", "fresh", &hard);
    assert_eq!(used(&a, "fresh"), both("1"));
    assert_eq!(used(&a, "q"), both("1"));
}

/// Settable wall clock (seconds) for deletion-deadline scenarios.
struct StepClock(Arc<AtomicI64>);

impl rk_apiserver::Clock for StepClock {
    fn now(&self) -> rk_api_meta::Time {
        rk_api_meta::Time::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

const T0: i64 = 1_800_000_000;

/// [`api`] on a [`StepClock`] starting at [`T0`].
fn clocked_api() -> (Api, Arc<AtomicI64>) {
    let now = Arc::new(AtomicI64::new(T0));
    (api().with_clock(StepClock(Arc::clone(&now))), now)
}

/// A [`plain_pod`] bound to a node (graceful deletion applies).
fn bound_pod(name: &str) -> Value {
    let mut p = plain_pod(name);
    p["spec"]["nodeName"] = json!("n1");
    p
}

/// Astra R3 P1-4: of a `/status` update, upstream's Pod evaluator checks
/// only what DRA drivers add, so a kubelet status report of resources
/// already in use is never rejected by quota — but the observed usage is
/// accounted, so later creations cannot bypass the quota.
#[test]
fn quota_r3_pod_status_report_commits_and_is_accounted() {
    let a = api();
    namespace(&a, "st", &json!({}));
    quota(
        &a,
        "st",
        "q",
        &json!({"requests.cpu": "400m", "limits.cpu": "2"}),
    );
    let mut spec = plain_pod("p");
    spec["spec"]["containers"][0]["resources"] =
        json!({"requests": {"cpu": "100m"}, "limits": {"cpu": "200m"}});
    let (c, mut p) = req(&a, Method::Post, &pods("st"), &spec);
    assert_eq!(c, 201, "{p}");
    assert_eq!(
        quota_status(&a, "st", "q")["used"],
        json!({"requests.cpu": "100m", "limits.cpu": "200m"})
    );
    // The kubelet reports a larger allocation (500m) than `hard` (400m).
    p["status"] = json!({"phase": "Running", "containerStatuses": [{"name": "c",
        "image": "busybox", "imageID": "", "ready": true, "restartCount": 0,
        "allocatedResources": {"cpu": "500m"},
        "resources": {"requests": {"cpu": "300m"}, "limits": {"cpu": "1"}}}]});
    let (c, b) = req(&a, Method::Put, &format!("{}/p/status", pods("st")), &p);
    assert_eq!(c, 200, "the status report commits: {b}");
    assert_eq!(
        b["status"]["containerStatuses"][0]["allocatedResources"]["cpu"], "500m",
        "{b}"
    );
    let (c, got) = req(&a, Method::Get, &format!("{}/p", pods("st")), &Value::Null);
    assert_eq!(c, 200, "{got}");
    assert_eq!(
        got["status"]["containerStatuses"][0]["allocatedResources"]["cpu"], "500m",
        "the new status is visible: {got}"
    );
    assert_eq!(
        quota_status(&a, "st", "q")["used"],
        json!({"requests.cpu": "500m", "limits.cpu": "1"}),
        "the observed usage is accounted"
    );
    // A new Pod exceeding `hard` against the true usage is denied.
    let mut p2 = plain_pod("p2");
    p2["spec"]["containers"][0]["resources"] =
        json!({"requests": {"cpu": "10m"}, "limits": {"cpu": "10m"}});
    let (c, b) = req(&a, Method::Post, &pods("st"), &p2);
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap_or_default()
            .contains("exceeded quota: q"),
        "{b}"
    );
}

/// Astra R3 P1-3: finalizer-held Pods pass their deletion deadlines; the
/// finalizers are then removed by real updates (`deletionTimestamp`
/// unchanged). `status.used` drops to zero right away in a namespace well
/// below quota — no `403` is needed to trigger the recount — and stays
/// exact through the final (force) deletion.
#[test]
fn quota_r3_expired_pod_finalizer_removal_recounts_usage() {
    let (a, now) = clocked_api();
    namespace(&a, "fin", &json!({}));
    quota(
        &a,
        "fin",
        "q",
        &json!({"pods": "10", "requests.cpu": "8", "limits.cpu": "8"}),
    );
    let held_pod = |name: &str| {
        let mut p = bound_pod(name);
        p["metadata"]["finalizers"] = json!(["example.com/hold"]);
        p["spec"]["terminationGracePeriodSeconds"] = json!(30);
        p["spec"]["containers"][0]["resources"] =
            json!({"requests": {"cpu": "1"}, "limits": {"cpu": "1"}});
        p
    };
    for name in ["now", "slow"] {
        let (c, b) = req(&a, Method::Post, &pods("fin"), &held_pod(name));
        assert_eq!(c, 201, "{b}");
    }
    let stale = json!({"pods": "2", "requests.cpu": "2", "limits.cpu": "2"});
    assert_eq!(quota_status(&a, "fin", "q")["used"], stale);
    let path = |name: &str| format!("{}/{name}", pods("fin"));
    // `now`: deleted with `gracePeriodSeconds=0` (finalizer pending), so
    // removing its finalizer removes it; `slow`: a 30 s graceful deletion.
    let (c, b) = req(
        &a,
        Method::Delete,
        &format!("{}?gracePeriodSeconds=0", path("now")),
        &Value::Null,
    );
    assert_eq!(c, 200, "{b}");
    assert!(b["metadata"]["deletionTimestamp"].is_string(), "{b}");
    let (c, b) = req(&a, Method::Delete, &path("slow"), &Value::Null);
    assert_eq!(c, 200, "{b}");
    assert_eq!(b["metadata"]["deletionGracePeriodSeconds"], 30, "{b}");
    assert_eq!(quota_status(&a, "fin", "q")["used"], stale);

    // Strictly past both `deletionTimestamp + deletionGracePeriodSeconds`;
    // nothing has recounted yet.
    now.store(T0 + 61, Ordering::SeqCst);
    assert_eq!(quota_status(&a, "fin", "q")["used"], stale);
    let remove_finalizers = |name: &str| {
        let (c, mut cur) = req(&a, Method::Get, &path(name), &Value::Null);
        assert_eq!(c, 200, "{cur}");
        let ts = cur["metadata"]["deletionTimestamp"].clone();
        cur["metadata"]["finalizers"] = json!([]);
        let (c, b) = req(&a, Method::Put, &path(name), &cur);
        assert_eq!(c, 200, "{b}");
        assert_eq!(b["metadata"]["deletionTimestamp"], ts, "unchanged: {b}");
    };
    let zero = json!({"pods": "0", "requests.cpu": "0", "limits.cpu": "0"});
    remove_finalizers("now");
    let (c, b) = req(&a, Method::Get, &path("now"), &Value::Null);
    assert_eq!(c, 404, "the Pod left storage: {b}");
    assert_eq!(
        quota_status(&a, "fin", "q")["used"],
        zero,
        "no stale usage once expired Pods are written or gone"
    );
    // `slow` stays (grace 30) until its final deletion; usage stays exact.
    remove_finalizers("slow");
    assert_eq!(quota_status(&a, "fin", "q")["used"], zero);
    let (c, b) = req(
        &a,
        Method::Delete,
        &format!("{}?gracePeriodSeconds=0", path("slow")),
        &Value::Null,
    );
    assert_eq!(c, 200, "{b}");
    let (c, b) = req(&a, Method::Get, &path("slow"), &Value::Null);
    assert_eq!(c, 404, "{b}");
    assert_eq!(quota_status(&a, "fin", "q")["used"], zero);
}

/// Astra R3 P1-2: with `pods: 1`, an expired terminating Pod is recounted
/// out and its replacement admitted; force-deleting the old Pod in the same
/// second rewrites its deletion metadata (making it consume quota for that
/// second) — the delete releases exactly that, never the replacement's
/// charge, so a third Pod is still denied.
#[test]
fn quota_r3_force_delete_of_expired_pod_keeps_replacement_charge() {
    let (a, now) = clocked_api();
    namespace(&a, "fd", &json!({}));
    quota(&a, "fd", "q", &json!({"pods": "1"}));
    let (c, b) = req(&a, Method::Post, &pods("fd"), &bound_pod("old"));
    assert_eq!(c, 201, "{b}");
    let old = format!("{}/old", pods("fd"));
    let (c, b) = req(&a, Method::Delete, &old, &Value::Null);
    assert_eq!(c, 200, "{b}");
    assert_eq!(b["metadata"]["deletionGracePeriodSeconds"], 30, "{b}");
    assert_eq!(quota_status(&a, "fd", "q")["used"], json!({"pods": "1"}));

    now.store(T0 + 61, Ordering::SeqCst);
    let (c, b) = req(&a, Method::Post, &pods("fd"), &plain_pod("replacement"));
    assert_eq!(c, 201, "the expired Pod is recounted out: {b}");
    assert_eq!(quota_status(&a, "fd", "q")["used"], json!({"pods": "1"}));

    // Force delete in the same second.
    let (c, b) = req(
        &a,
        Method::Delete,
        &format!("{old}?gracePeriodSeconds=0"),
        &Value::Null,
    );
    assert_eq!(c, 200, "{b}");
    let (c, b) = req(&a, Method::Get, &old, &Value::Null);
    assert_eq!(c, 404, "{b}");
    assert_eq!(
        quota_status(&a, "fd", "q")["used"],
        json!({"pods": "1"}),
        "the replacement's charge is intact"
    );
    let (c, b) = req(&a, Method::Post, &pods("fd"), &plain_pod("third"));
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap_or_default()
            .contains("exceeded quota: q"),
        "{b}"
    );
    assert_eq!(quota_status(&a, "fd", "q")["used"], json!({"pods": "1"}));
}

/// Astra R4 P1 (Rule 3): a terminating Pod's `/status` update samples the
/// clock just before its deletion deadline, then waits (here: right before
/// its first quota read) while another Pod's creation — after the deadline
/// — recounts the expired Pod out and charges the replacement
/// (`used.pods = 1`). When the `/status` write resumes it reads that
/// recounted quota; its charged → terminal transition must be evaluated at
/// a clock sampled after that read (the Pod is already released), never at
/// the stale pre-deadline one — which would subtract the Pod a second time,
/// commit `used.pods = 0` under a valid CAS fence, and admit a Pod past
/// `hard.pods`.
#[test]
fn quota_r4_status_update_racing_a_recount_never_double_releases() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let now = Arc::new(AtomicI64::new(T0));
        let pause = PauseBatchStore::on_list(MvccCacher::new(), "/registry/resourcequotas/rr/");
        let armed = Arc::clone(&pause.armed);
        let paused = Arc::clone(&pause.paused);
        let release = Arc::clone(&pause.release);
        let hit = Arc::clone(&pause.hit);
        let clock = StepClock(Arc::clone(&now));
        let a = Arc::new(api_on(pause, default_psa_quota_cfg()).with_clock(clock));
        let quota_used = |a: Arc<ApiPipeline<PauseBatchStore>>| async move {
            let (c, q) = async_req(
                &a,
                Method::Get,
                "/api/v1/namespaces/rr/resourcequotas/q",
                &Value::Null,
            )
            .await;
            assert_eq!(c, 200, "{q}");
            q["status"]["used"].clone()
        };
        let (c, b) = async_req(
            &a,
            Method::Post,
            "/api/v1/namespaces",
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "rr"}}),
        )
        .await;
        assert_eq!(c, 201, "{b}");
        let (c, b) = async_req(
            &a,
            Method::Post,
            "/api/v1/namespaces/rr/resourcequotas",
            &json!({"apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": "q"}, "spec": {"hard": {"pods": "1"}}}),
        )
        .await;
        assert_eq!(c, 201, "{b}");
        let (c, b) = async_req(&a, Method::Post, &pods("rr"), &bound_pod("old")).await;
        assert_eq!(c, 201, "{b}");
        let old = format!("{}/old", pods("rr"));
        let (c, b) = async_req(&a, Method::Delete, &old, &Value::Null).await;
        assert_eq!(c, 200, "{b}");
        assert_eq!(b["metadata"]["deletionGracePeriodSeconds"], 30, "{b}");
        assert_eq!(quota_used(Arc::clone(&a)).await, json!({"pods": "1"}));

        // The kubelet reports the terminating Pod terminal, before its
        // deadline; the write pauses right before its first quota read.
        let (c, mut cur) = async_req(&a, Method::Get, &old, &Value::Null).await;
        assert_eq!(c, 200, "{cur}");
        cur["status"]["phase"] = json!("Succeeded");
        armed.store(true, Ordering::SeqCst);
        let a_status = Arc::clone(&a);
        let status_path = format!("{old}/status");
        let put = async move { async_req(&a_status, Method::Put, &status_path, &cur).await };
        let status_task = tokio::spawn(put);
        paused.notified().await;
        assert!(hit.load(Ordering::Acquire));

        // Past the deadline, another Pod's creation recounts the expired
        // Pod out and is charged: `used.pods = 1` (the replacement).
        now.store(T0 + 61, Ordering::SeqCst);
        let (c, b) = async_req(&a, Method::Post, &pods("rr"), &plain_pod("replacement")).await;
        assert_eq!(c, 201, "the expired Pod is recounted out: {b}");
        assert_eq!(quota_used(Arc::clone(&a)).await, json!({"pods": "1"}));

        // The `/status` write resumes and commits.
        release.notify_one();
        let (c, b) = status_task.await.unwrap();
        assert_eq!(c, 200, "{b}");
        assert_eq!(
            quota_used(Arc::clone(&a)).await,
            json!({"pods": "1"}),
            "the replacement's charge survives the racing status update"
        );
        let (c, b) = async_req(&a, Method::Post, &pods("rr"), &plain_pod("third")).await;
        assert_eq!(c, 403, "hard.pods = 1 is still enforced: {b}");
        assert!(
            b["message"]
                .as_str()
                .unwrap_or_default()
                .contains("exceeded quota: q"),
            "{b}"
        );
        assert_eq!(quota_used(Arc::clone(&a)).await, json!({"pods": "1"}));
    });
}

/// P1 #3: with `ResourceQuota` enabled, `plan.ops` is non-empty even in a
/// namespace without quotas (the quota-generation fence). Creating a duplicate
/// `Event` whose pre-upgrade record exists only under its legacy key
/// (`/registry/events.k8s.io/events/<ns>/<name>`) MUST diagnose both keys at
/// the same revision and return `409 AlreadyExists`, never retry 8 times and
/// fail with `500 InternalError`.
#[test]
fn duplicate_pre_upgrade_legacy_event_returns_409_with_resource_quota_enabled() {
    use bytes::Bytes;
    use rk_api_core::ObjectReference;
    use rk_api_events::Event as EventV1;
    use rk_api_meta::{MicroTime, ObjectMeta};
    use rk_store_api::{ExpectRev, TxnReturnFlags, WriteOp};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let a = api();
    namespace(&a, "evns", &json!({}));

    // Seed a pre-upgrade Event ONLY under its legacy key.
    let legacy_ev = EventV1 {
        metadata: ObjectMeta {
            name: "ev-legacy".to_owned(),
            namespace: "evns".to_owned(),
            uid: "uid-ev-legacy".to_owned(),
            ..ObjectMeta::default()
        },
        event_time: MicroTime::from_unix(1_700_000_000, 0),
        reporting_controller: "legacy.rustkube.dev/ctrl".to_owned(),
        reporting_instance: "inst-0".to_owned(),
        action: "LegacyAction".to_owned(),
        reason: "LegacyReason".to_owned(),
        regarding: ObjectReference {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            name: "cm-legacy".to_owned(),
            namespace: "evns".to_owned(),
            uid: "uid-cm-legacy".to_owned(),
            ..ObjectReference::default()
        },
        note: "pre-upgrade".to_owned(),
        type_: "Normal".to_owned(),
        ..EventV1::default()
    };
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&legacy_ev, &mut raw).unwrap();
    rt.block_on(a.store().txn(TxnRequest {
        key: Bytes::from_static(b"/registry/events.k8s.io/events/evns/ev-legacy"),
        expect: ExpectRev::Absent,
        op: WriteOp::Put {
            value: Bytes::from(raw),
            ttl_secs: Some(3600),
            rv_offset: None,
        },
        return_flags: TxnReturnFlags {
            return_prev: false,
            return_current: false,
        },
    }))
    .unwrap();

    // 1. Namespace WITHOUT any ResourceQuota (generation fence still makes plan.ops non-empty).
    let dup_core = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": { "name": "ev-legacy", "namespace": "evns" },
        "involvedObject": { "kind": "ConfigMap", "name": "cm-legacy", "namespace": "evns" },
        "reason": "Dup",
        "message": "duplicate",
        "type": "Normal"
    });
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/evns/events",
        &dup_core,
    );
    assert_eq!(c, 409, "core/v1 duplicate legacy Event must be 409: {b}");
    assert_eq!(b["reason"], "AlreadyExists", "{b}");

    let dup_v1 = json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": { "name": "ev-legacy", "namespace": "evns" },
        "eventTime": "2023-11-14T22:13:20.000000Z",
        "reportingController": "legacy.rustkube.dev/ctrl",
        "reportingInstance": "inst-0",
        "action": "LegacyAction",
        "reason": "Dup",
        "regarding": { "kind": "ConfigMap", "name": "cm-legacy", "namespace": "evns" },
        "note": "duplicate",
        "type": "Normal"
    });
    let (c, b) = req(
        &a,
        Method::Post,
        "/apis/events.k8s.io/v1/namespaces/evns/events",
        &dup_v1,
    );
    assert_eq!(
        c, 409,
        "events.k8s.io/v1 duplicate legacy Event must be 409: {b}"
    );
    assert_eq!(b["reason"], "AlreadyExists", "{b}");

    // 2. Namespace WITH an active ResourceQuota covering pods/configmaps.
    quota(&a, "evns", "q", &json!({ "configmaps": "5" }));
    let (c, b) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/evns/events",
        &dup_core,
    );
    assert_eq!(c, 409, "duplicate legacy Event with quota must be 409: {b}");
    assert_eq!(b["reason"], "AlreadyExists", "{b}");
}

#[test]
fn service_account_warns_only_when_newly_setting_mountable_secrets_annotation() {
    let a = api();
    namespace(&a, "sa-warnings", &json!({}));
    let path = "/api/v1/namespaces/sa-warnings/serviceaccounts";
    let key = "kubernetes.io/enforce-mountable-secrets";
    let warning = "metadata.annotations[kubernetes.io/enforce-mountable-secrets]: deprecated in v1.32+; prefer separate namespaces to isolate access to mounted secrets";
    let mut body = json!({"metadata":{"name":"mountable","annotations":{(key):"false"}}});
    let (code, saved, warnings) = req_w(&a, Method::Post, path, &body);
    assert_eq!(code, 201, "{saved}");
    assert_eq!(warnings, [warning]);
    body = saved;
    for (value, warn) in [
        (json!("true"), false),
        (Value::Null, false),
        (json!("false"), true),
    ] {
        body["metadata"]["annotations"] = if value.is_null() {
            json!({})
        } else {
            json!({(key):value})
        };
        let (code, saved, warnings) = req_w(&a, Method::Put, &format!("{path}/mountable"), &body);
        assert_eq!(code, 200, "{saved}");
        assert_eq!(warnings, if warn { vec![warning] } else { vec![] });
        body = saved;
    }
}
