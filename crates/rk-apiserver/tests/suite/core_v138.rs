//! `core/v1` strategy behaviour that Kubernetes v1.38 changed, by upstream
//! case name.

use std::collections::BTreeMap;

use rk_api_core::ResourceQuota;
use rk_api_meta::Quantity;
use rk_api_meta::validation::ErrorList;
use rk_apiserver::ApiPipeline;
use rk_apiserver::kind::quota_validation;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

const PODS: &str = "/api/v1/namespaces/default/pods";

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

fn req(a: &ApiPipeline<MvccCacher>, method: Method, target: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, method, target, body))
}

type List<'a> = &'a [(&'a str, &'a str)];

fn list(l: List<'_>) -> Option<BTreeMap<String, Quantity>> {
    let parse = |(k, v): &(&str, &str)| ((*k).to_owned(), Quantity::parse(v).unwrap());
    (!l.is_empty()).then(|| l.iter().map(parse).collect())
}

fn fields(errs: &ErrorList) -> Vec<&str> {
    errs.iter().map(|e| e.field.as_str()).collect()
}

/// 2^64 milli-pods, not a whole number of pods.
const FRACTIONAL: &str = "18446744073709551616m";

fn quota(hard: List<'_>, label: &str) -> ResourceQuota {
    let mut q = ResourceQuota::default();
    q.metadata.name = "abc".to_owned();
    q.metadata.namespace = "foo".to_owned();
    q.metadata.resource_version = "1".to_owned();
    q.metadata.labels = Some(BTreeMap::from([("l".to_owned(), label.to_owned())]));
    q.spec.hard = list(hard);
    q
}

/// `TestValidateResourceQuotaUpdateKeepsStoredQuantities`, the spec cases.
#[test]
fn quota_update_keeps_stored_quantities() {
    let fractional: List<'_> = &[("pods", FRACTIONAL)];
    assert_eq!(
        fields(&quota_validation::validate(&quota(fractional, "new"))),
        ["spec.hard[pods]"],
        "create still rejects a fractional value"
    );
    let cases: &[(&str, List<'_>, List<'_>, &[&str])] = &[
        (
            "label-only update keeps a stored whole number past the milli range",
            &[("pods", "10000000000000000")],
            &[("pods", "10000000000000000")],
            &[],
        ),
        (
            "label-only update keeps a stored fractional value",
            fractional,
            fractional,
            &[],
        ),
        (
            "the same stored value spelled differently is unchanged",
            fractional,
            &[("pods", "18446744073709551.616")],
            &[],
        ),
        (
            "adding another resource leaves the stored fractional value alone",
            fractional,
            &[("pods", FRACTIONAL), ("services", "10")],
            &[],
        ),
        (
            "changing the stored fractional value to another fractional value is rejected",
            fractional,
            &[("pods", "18446744073709551617m")],
            &["spec.hard[pods]"],
        ),
        (
            "adding a fractional value is rejected",
            &[],
            fractional,
            &["spec.hard[pods]"],
        ),
        (
            "a fractional value stored under another key is not borrowed",
            &[("services", FRACTIONAL)],
            fractional,
            &["spec.hard[pods]"],
        ),
    ];
    for (case, old, new, want) in cases {
        let errs = quota_validation::validate_update(&quota(new, "after"), &quota(old, "before"));
        assert_eq!(fields(&errs), *want, "{case}");
    }
    let mut scoped = quota(fractional, "before");
    scoped.spec.scopes = vec!["Terminating".to_owned()];
    assert_eq!(
        fields(&quota_validation::validate_update(
            &scoped,
            &quota(fractional, "before")
        )),
        ["spec.scopes"],
        "a scope change is still rejected while the stored fractional value passes"
    );
}

/// `TestValidateResourceQuotaUpdateKeepsStoredQuantities`, the status cases.
#[test]
fn quota_status_update_keeps_stored_quantities() {
    let fractional: List<'_> = &[("pods", FRACTIONAL)];
    let ten: List<'_> = &[("pods", "10")];
    let with = |spec: List<'_>, hard: List<'_>, used: List<'_>| {
        let mut q = quota(spec, "x");
        q.status.hard = list(hard);
        q.status.used = list(used);
        q
    };
    for (case, old, new, want) in [
        (
            "stored fractional hard and used pass a status update that keeps them",
            with(ten, fractional, fractional),
            with(ten, fractional, fractional),
            None,
        ),
        (
            "the controller may copy a stored fractional spec.hard into status.hard",
            with(fractional, &[], &[]),
            with(fractional, fractional, &[("pods", "0")]),
            None,
        ),
        (
            "a fractional status.hard that neither the stored status nor the spec holds is rejected",
            with(ten, &[], &[]),
            with(ten, fractional, &[]),
            Some("status.hard[pods]"),
        ),
        (
            "a stored fractional spec.hard does not excuse a new fractional used",
            with(fractional, &[], &[]),
            with(fractional, &[], fractional),
            Some("status.used[pods]"),
        ),
        (
            "a stored fractional hard does not excuse a new fractional used",
            with(ten, fractional, &[]),
            with(ten, fractional, fractional),
            Some("status.used[pods]"),
        ),
        (
            "changing a stored fractional used is rejected",
            with(ten, ten, fractional),
            with(ten, ten, &[("pods", "18446744073709551617m")]),
            Some("status.used[pods]"),
        ),
    ] {
        let errs = quota_validation::validate_status_update(&new, &old);
        let want: Vec<&str> = want.into_iter().collect();
        assert_eq!(fields(&errs), want, "{case}");
    }
}

/// `podResizeStrategy`: a resize may change the size limit of a memory-backed
/// `emptyDir` volume, and completes a new pod-level list.
#[test]
fn pod_resize_changes_memory_backed_volumes_and_pod_level_resources() {
    let a = api();
    let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {
        "containers": [{"name": "c", "image": "busybox", "resources": {
            "requests": {"cpu": "100m", "memory": "64Mi"}, "limits": {"memory": "128Mi"}}}],
        "volumes": [{"name": "cache", "emptyDir": {"medium": "Memory", "sizeLimit": "32Mi"}}]}});
    let (code, stored) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{stored}");
    let mut new = stored.clone();
    new["spec"]["volumes"][0]["emptyDir"]["sizeLimit"] = json!("64Mi");
    new["spec"]["resources"] = json!({"requests": {"cpu": "200m"}});
    let (code, resized) = req(&a, Method::Put, &format!("{PODS}/p/resize"), &new);
    assert_eq!(code, 200, "{resized}");
    assert_eq!(
        resized["spec"]["volumes"][0]["emptyDir"]["sizeLimit"],
        "64Mi"
    );
    assert_eq!(
        resized["spec"]["resources"],
        json!({"requests": {"cpu": "200m", "memory": "64Mi"}, "limits": {"memory": "128Mi"}})
    );
    assert_eq!(resized["metadata"]["generation"], 2);
}

/// `podStrategy.PrepareForUpdate`: a plain update keeps the pod-level
/// resources and does not default them again.
#[test]
fn pod_update_does_not_default_pod_level_resources_again() {
    let a = api();
    let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {
        "resources": {"limits": {"cpu": "1"}},
        "containers": [{"name": "c", "image": "busybox", "resources": {
            "requests": {"memory": "64Mi"}, "limits": {"memory": "128Mi"}}}]}});
    let (code, stored) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{stored}");
    let complete = json!({"requests": {"cpu": "1", "memory": "64Mi"},
                          "limits": {"cpu": "1", "memory": "128Mi"}});
    assert_eq!(stored["spec"]["resources"], complete);

    let mut dropped = stored.clone();
    dropped["spec"].as_object_mut().unwrap().remove("resources");
    dropped["metadata"]["labels"] = json!({"a": "b"});
    let (code, updated) = req(&a, Method::Put, &format!("{PODS}/p"), &dropped);
    assert_eq!(code, 200, "{updated}");
    assert_eq!(updated["spec"]["resources"], complete);

    // Defaulting the shortened list would hide that it was changed.
    let mut shortened = updated;
    shortened["spec"]["resources"] = json!({"limits": {"cpu": "1"}});
    let (code, refused) = req(&a, Method::Put, &format!("{PODS}/p"), &shortened);
    assert_eq!(code, 422, "{refused}");
}

/// `podStatusStrategy`: `volumeStatuses` needs an alpha gate, a cleared
/// `observedGeneration`, QoS class or DRA field keeps its stored value, and
/// the new fields are validated.
#[test]
fn pod_status_update_follows_the_v138_strategy() {
    let a = api();
    let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {
        "containers": [{"name": "c", "image": "busybox"}]}});
    let (code, mut stored) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{stored}");
    let target = format!("{PODS}/p/status");
    let extra = json!([{"requests": {"cpu": "1"}, "limits": {"cpu": "1"}}]);
    stored["status"]["observedGeneration"] = json!(1);
    stored["status"]["conditions"] =
        json!([{"type": "Ready", "status": "True", "observedGeneration": 1}]);
    stored["status"]["extraNodeAllocatableResources"] = extra.clone();
    stored["status"]["volumeStatuses"] = json!([{"name": "v", "hostPhase": "Mounted"}]);
    let (code, set) = req(&a, Method::Put, &target, &stored);
    assert_eq!(code, 200, "{set}");
    assert_eq!(set["status"].get("volumeStatuses"), None, "{set}");
    assert_eq!(set["status"]["extraNodeAllocatableResources"], extra);

    let mut cleared = set.clone();
    cleared["status"] = json!({"conditions": [{"type": "Ready", "status": "False"}]});
    let (code, kept) = req(&a, Method::Put, &target, &cleared);
    assert_eq!(code, 200, "{kept}");
    assert_eq!(kept["status"]["observedGeneration"], 1);
    assert_eq!(kept["status"]["conditions"][0]["status"], "False");
    assert_eq!(kept["status"]["conditions"][0]["observedGeneration"], 1);
    assert_eq!(kept["status"]["qosClass"], "BestEffort");
    assert_eq!(kept["status"]["extraNodeAllocatableResources"], extra);

    let mut bad = kept;
    bad["status"]["observedGeneration"] = json!(-1);
    bad["status"]["extraNodeAllocatableResources"][0]["containerName"] = json!("c");
    let (code, refused) = req(&a, Method::Put, &target, &bad);
    assert_eq!(code, 422, "{refused}");
    let causes = refused["details"]["causes"].as_array().unwrap();
    let mut causes: Vec<&str> = causes
        .iter()
        .map(|c| c["field"].as_str().unwrap())
        .collect();
    causes.sort_unstable();
    assert_eq!(
        causes,
        [
            "status.extraNodeAllocatableResources",
            "status.observedGeneration"
        ]
    );
}
