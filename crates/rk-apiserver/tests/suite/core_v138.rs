//! `core/v1` strategy behaviour that Kubernetes v1.38 changed, by upstream
//! case name.

use std::collections::BTreeMap;

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_api_core::{
    Container, ExtraNodeAllocatableResource, Node, Pod, ResourceQuota, ResourceRequirements,
};
use rk_api_meta::Quantity;
use rk_api_meta::validation::ErrorList;
use rk_apiserver::kind::quota_validation;
use rk_apiserver::pod_resize_admission::{
    validate_pod_resize_against_node, validate_requests_within_allocatable,
};
use rk_apiserver::registry::PODS as PODS_KIND;
use rk_apiserver::{ApiPipeline, PipelineConfig};
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{KvStore as _, TxnOutcome, TxnRequest};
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

/// Changes the object stored at `key` without the rules of a request, as if
/// a server with other feature gates had written it.
pub(crate) fn edit_stored<M: rk_api_meta::schema::Message>(
    a: &ApiPipeline<MvccCacher>,
    key: String,
    edit: impl FnOnce(&mut M),
) {
    let (entry, _) = block_on(a.store().get(key.as_bytes(), None)).unwrap();
    let options = rk_wire::DecodeOptions::default();
    let mut object: M = rk_wire::decode_protobuf(&entry.unwrap().value, &options).unwrap();
    edit(&mut object);
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&object, &mut raw).unwrap();
    let put = block_on(a.store().txn(TxnRequest::put(key.into_bytes(), raw))).unwrap();
    assert!(matches!(put, TxnOutcome::Committed { .. }));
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
    "abc".clone_into(&mut q.metadata.name);
    "foo".clone_into(&mut q.metadata.namespace);
    "1".clone_into(&mut q.metadata.resource_version);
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
    let mut new = stored;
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

    let mut dropped = stored;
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

/// One pod level entry, as the scheduler writes it for a DRA device.
fn extra_cpu(cpu: &str) -> ExtraNodeAllocatableResource {
    ExtraNodeAllocatableResource {
        requests: list(&[("cpu", cpu)]),
        limits: list(&[("cpu", cpu)]),
        ..ExtraNodeAllocatableResource::default()
    }
}

/// `podStatusStrategy`: `volumeStatuses` and `extraNodeAllocatableResources`
/// need gates that are off, a cleared `observedGeneration`, QoS class or DRA
/// field keeps its stored value, and the new fields are validated.
#[test]
fn pod_status_update_follows_the_v138_strategy() {
    let a = api();
    let extra = json!([{"containerName": "", "requests": {"cpu": "1"}, "limits": {"cpu": "1"}}]);
    let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {
        "containers": [{"name": "c", "image": "busybox"}]},
        "status": {"extraNodeAllocatableResources": extra}});
    let (code, mut stored) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{stored}");
    let extras = |pod: &Value| pod["status"].get("extraNodeAllocatableResources").cloned();
    assert_eq!(extras(&stored), None, "{stored}");
    let target = format!("{PODS}/p/status");
    stored["status"]["observedGeneration"] = json!(1);
    stored["status"]["conditions"] =
        json!([{"type": "Ready", "status": "True", "observedGeneration": 1}]);
    stored["status"]["extraNodeAllocatableResources"] = extra.clone();
    stored["status"]["volumeStatuses"] = json!([{"name": "v", "hostPhase": "Mounted"}]);
    let (code, set) = req(&a, Method::Put, &target, &stored);
    assert_eq!(code, 200, "{set}");
    assert_eq!(set["status"].get("volumeStatuses"), None, "{set}");
    assert_eq!(extras(&set), None, "{set}");
    let patch = json!({"status": {"extraNodeAllocatableResources": extra}});
    let (code, patched) = req(&a, Method::Patch, &target, &patch);
    assert_eq!(code, 200, "{patched}");
    assert_eq!(extras(&patched), None, "{patched}");

    // A Pod that already uses the gated field keeps it.
    edit_stored(&a, PODS_KIND.key("default", "p"), |pod: &mut Pod| {
        pod.status.extra_node_allocatable_resources = vec![extra_cpu("1")];
    });
    let (code, set) = req(&a, Method::Get, &format!("{PODS}/p"), &Value::Null);
    assert_eq!(code, 200, "{set}");
    assert_eq!(extras(&set), Some(extra.clone()), "{set}");

    let mut cleared = set;
    cleared["status"] = json!({"conditions": [{"type": "Ready", "status": "False"}]});
    let (code, kept) = req(&a, Method::Put, &target, &cleared);
    assert_eq!(code, 200, "{kept}");
    assert_eq!(kept["status"]["observedGeneration"], 1);
    assert_eq!(kept["status"]["conditions"][0]["status"], "False");
    assert_eq!(kept["status"]["conditions"][0]["observedGeneration"], 1);
    assert_eq!(kept["status"]["qosClass"], "BestEffort");
    assert_eq!(extras(&kept), Some(extra), "{kept}");

    let two = json!([{"containerName": "", "requests": {"cpu": "2"}, "limits": {"cpu": "2"}}]);
    let mut changed = kept;
    changed["status"]["extraNodeAllocatableResources"] = two.clone();
    let (code, changed) = req(&a, Method::Put, &target, &changed);
    assert_eq!(code, 200, "{changed}");
    assert_eq!(extras(&changed), Some(two), "{changed}");

    let mut bad = changed;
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

fn reqs(requests: List<'_>, limits: List<'_>) -> ResourceRequirements {
    ResourceRequirements {
        requests: list(requests),
        limits: list(limits),
        ..ResourceRequirements::default()
    }
}

/// A Pod of `generation` on a node, with one container per item.
fn bound_pod(generation: i64, containers: &[(&str, ResourceRequirements)]) -> Pod {
    let mut pod = Pod::default();
    "test-pod".clone_into(&mut pod.metadata.name);
    pod.metadata.generation = generation;
    "node".clone_into(&mut pod.spec.node_name);
    let containers = containers.iter().map(|(name, resources)| Container {
        name: (*name).to_owned(),
        resources: resources.clone(),
        ..Container::default()
    });
    pod.spec.containers = Some(containers.collect());
    pod
}

/// `TestValidate` of the `PodResizeValidator` plugin: only changed requests
/// are compared with the node, which may have shrunk.
#[test]
fn pod_resize_admission_checks_changed_requests() {
    let mut node = Node::default();
    node.metadata.name = "node".to_owned();
    node.status.allocatable = list(&[("cpu", "4"), ("memory", "8Gi")]);
    let message = |old: &Pod, new: &Pod| {
        let result = validate_pod_resize_against_node(new, old, Some(&node));
        result.err().map(|e| e.into_status().message)
    };
    let too_big: List<'_> = &[("cpu", "10"), ("memory", "1Gi")];
    let one: List<'_> = &[("cpu", "1"), ("memory", "1Gi")];
    let refused = |cpu: &str| {
        Some(format!(
            "pods \"test-pod\" is forbidden: node didn't have enough allocatable resources: cpu, requested: {cpu}, allocatable: 4000"
        ))
    };
    let stored = bound_pod(1, &[("main", reqs(too_big, &[]))]);

    let limits_only = bound_pod(2, &[("main", reqs(too_big, &[("memory", "2Gi")]))]);
    assert_eq!(message(&stored, &limits_only), None, "limits-only resize");
    let respelled: List<'_> = &[("cpu", "10000m"), ("memory", "1024Mi")];
    let same = bound_pod(2, &[("main", reqs(respelled, &[("memory", "2Gi")]))]);
    assert_eq!(message(&stored, &same), None, "the same requests respelled");

    let small = bound_pod(1, &[("main", reqs(one, &[]))]);
    let grown = bound_pod(2, &[("main", reqs(too_big, &[]))]);
    assert_eq!(message(&small, &grown), refused("10000"), "changed request");
    let mut pod_level = limits_only;
    pod_level.spec.resources = Some(Box::new(reqs(&[("cpu", "11")], &[])));
    assert_eq!(
        message(&stored, &pod_level),
        refused("11000"),
        "changed pod-level request"
    );
    let two = bound_pod(2, &[("main", reqs(too_big, &[])), ("new", reqs(one, &[]))]);
    assert_eq!(message(&stored, &two), refused("11000"), "added container");
    assert_eq!(
        message(&two, &bound_pod(3, &[("main", reqs(too_big, &[]))])),
        refused("10000"),
        "removed container"
    );
}

/// `TestValidateRequestsWithinAllocatable`.
#[test]
fn pod_resize_admission_counts_all_requests() {
    let check = |pod: &Pod, allocatable: List<'_>, want: &str| {
        let got = validate_requests_within_allocatable(pod, list(allocatable).as_ref());
        let want = match want {
            "" => Ok(()),
            want => Err(format!(
                "node didn't have enough allocatable resources: {want}"
            )),
        };
        assert_eq!(got, want);
    };
    let one = |requests: List<'_>| bound_pod(1, &[("c1", reqs(requests, &[]))]);
    let both: List<'_> = &[("cpu", "200m"), ("memory", "200Mi")];
    // cpu and mem requests within allocatable
    check(&one(&[("cpu", "100m"), ("memory", "100Mi")]), both, "");
    // both exceed allocatable
    check(
        &one(&[("cpu", "500m"), ("memory", "500Mi")]),
        both,
        "cpu, requested: 500, allocatable: 200; memory, requested: 524288000, allocatable: 209715200",
    );
    // cpu and mem alone are within allocatable, but overhead causes failure
    let mut pod = one(&[("cpu", "150m"), ("memory", "150Mi")]);
    pod.spec.overhead = list(&[("cpu", "100m")]);
    check(&pod, both, "cpu, requested: 250, allocatable: 200");
    // ..., but extra node allocatable resources cause failure
    pod.spec.overhead = None;
    pod.status.extra_node_allocatable_resources = vec![ExtraNodeAllocatableResource {
        requests: list(&[("cpu", "100m")]),
        limits: list(&[("cpu", "100m")]),
        ..ExtraNodeAllocatableResource::default()
    }];
    check(&pod, both, "cpu, requested: 250, allocatable: 200");
    // pod level resources override container requests and fit
    let mut pod = one(&[("cpu", "1")]);
    pod.spec.resources = Some(Box::new(reqs(&[("cpu", "100m")], &[])));
    check(&pod, &[("cpu", "200m")], "");
}

/// A server that checks quotas, with the Pod `p` requesting 100m CPU, of
/// which `edit` changes what is stored, and a quota `q` on `hard`.
fn quota_api(hard: &Value, edit: impl FnOnce(&mut Pod)) -> (ApiPipeline<MvccCacher>, Value) {
    let plugins = AdmissionConfig::none().with_plugin(BuiltinPlugin::ResourceQuota, true);
    let a = api().with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(plugins)),
    });
    let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {
        "containers": [{"name": "c", "image": "busybox",
            "resources": {"requests": {"cpu": "100m"}}}]}});
    let (code, stored) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{stored}");
    edit_stored(&a, PODS_KIND.key("default", "p"), edit);
    let (code, stored) = req(&a, Method::Get, &format!("{PODS}/p"), &Value::Null);
    assert_eq!(code, 200, "{stored}");
    let quota = json!({"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "q"},
                       "spec": {"hard": hard}});
    let (code, body) = req(&a, Method::Post, QUOTAS, &quota);
    assert_eq!(code, 201, "{body}");
    (a, stored)
}

const QUOTAS: &str = "/api/v1/namespaces/default/resourcequotas";

fn used_cpu(a: &ApiPipeline<MvccCacher>) -> Value {
    let (code, quota) = req(a, Method::Get, &format!("{QUOTAS}/q"), &Value::Null);
    assert_eq!(code, 200, "{quota}");
    quota["status"]["used"]["requests.cpu"].clone()
}

/// `TestAdmitPodStatusExtraNodeAllocatableResources`: a status update that
/// changes what DRA drivers add is checked, any other only records usage.
/// The Pod already uses the field: its gate is off by default.
#[test]
fn quota_checks_extra_node_allocatable_resources() {
    let (a, mut pod) = quota_api(&json!({"requests.cpu": "2"}), |pod| {
        pod.status.extra_node_allocatable_resources = vec![extra_cpu("500m")];
    });
    assert_eq!(used_cpu(&a), "600m");
    let target = format!("{PODS}/p/status");
    let extra = |cpu: &str| {
        let list = json!({"cpu": cpu});
        json!([{"requests": list, "limits": list}, {"containerName": "c", "limits": list}])
    };
    pod["status"]["extraNodeAllocatableResources"] = extra("3");
    let (code, refused) = req(&a, Method::Put, &target, &pod);
    assert_eq!(code, 403, "{refused}");
    assert_eq!(
        refused["message"],
        "pods \"p\" is forbidden: exceeded quota: q, requested: requests.cpu=2500m, used: requests.cpu=600m, limited: requests.cpu=2"
    );
    assert_eq!(used_cpu(&a), "600m");

    pod["status"]["extraNodeAllocatableResources"] = extra("1");
    let (code, mut pod) = req(&a, Method::Put, &target, &pod);
    assert_eq!(code, 200, "{pod}");
    assert_eq!(used_cpu(&a), "1100m");

    // The kubelet reports more than the quota allows, with the same extras.
    pod["status"]["containerStatuses"] = json!([{"name": "c", "image": "busybox", "imageID": "",
        "ready": true, "restartCount": 0, "allocatedResources": {"cpu": "4"}}]);
    let (code, reported) = req(&a, Method::Put, &target, &pod);
    assert_eq!(code, 200, "{reported}");
    assert_eq!(used_cpu(&a), "5");
}

/// `podEvaluator.Handles`: a resize has to name every resource that the quota
/// requires, also when the Pod is older than the quota. Another update of
/// that Pod does not.
#[test]
fn quota_constraints_apply_to_a_resize() {
    let hard = json!({"requests.cpu": "2", "requests.memory": "1Gi"});
    let (a, mut pod) = quota_api(&hard, |_| {});
    pod["metadata"]["labels"] = json!({"a": "b"});
    let (code, mut pod) = req(&a, Method::Put, &format!("{PODS}/p"), &pod);
    assert_eq!(code, 200, "{pod}");
    pod["spec"]["containers"][0]["resources"] = json!({"requests": {"cpu": "200m"}});
    let (code, refused) = req(&a, Method::Put, &format!("{PODS}/p/resize"), &pod);
    assert_eq!(code, 403, "{refused}");
    assert_eq!(
        refused["message"],
        "pods \"p\" is forbidden: failed quota: q: must specify requests.memory for: c"
    );
    assert_eq!(used_cpu(&a), "100m");
}

/// `dropDisabledRuntimeHandlerFeatures` and `DropDisabledFieldsFromStatus`:
/// status fields of gates that are off are not stored.
#[test]
fn status_fields_of_disabled_gates_are_dropped() {
    let a = api();
    let handlers = json!([{"name": "", "features": {
        "recursiveReadOnlyMounts": true, "cgroupNamespaces": true}}]);
    let stored = json!([{"name": "", "features": {"recursiveReadOnlyMounts": true}}]);
    let node = json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n"},
                      "status": {"runtimeHandlers": handlers}});
    let (code, mut node) = req(&a, Method::Post, "/api/v1/nodes", &node);
    assert_eq!(code, 201, "{node}");
    assert_eq!(node["status"]["runtimeHandlers"], stored);
    node["status"]["runtimeHandlers"] = handlers;
    let (code, node) = req(&a, Method::Put, "/api/v1/nodes/n/status", &node);
    assert_eq!(code, 200, "{node}");
    assert_eq!(node["status"]["runtimeHandlers"], stored);

    let claims = "/api/v1/namespaces/default/persistentvolumeclaims";
    let claim = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "c"}, "spec": {"accessModes": ["ReadWriteOnce"],
        "resources": {"requests": {"storage": "1Gi"}}}});
    let (code, mut claim) = req(&a, Method::Post, claims, &claim);
    assert_eq!(code, 201, "{claim}");
    claim["status"] = json!({"phase": "Lost", "healthStatus": {}});
    let (code, claim) = req(&a, Method::Put, &format!("{claims}/c/status"), &claim);
    assert_eq!(code, 200, "{claim}");
    assert_eq!(claim["status"], json!({"phase": "Lost"}));
}

/// `pods/dynamic` needs the alpha gate `DynamicContainers`.
#[test]
fn pods_dynamic_is_not_served() {
    let a = api();
    let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {
        "containers": [{"name": "c", "image": "busybox"}]}});
    let (code, stored) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{stored}");
    for method in [Method::Get, Method::Put] {
        let (code, body) = req(&a, method, &format!("{PODS}/p/dynamic"), &stored);
        assert_eq!(code, 404, "{body}");
    }
    let (code, served) = req(&a, Method::Get, "/api/v1", &Value::Null);
    assert_eq!(code, 200, "{served}");
    let served = served["resources"].as_array().unwrap();
    let names = || served.iter().map(|r| r["name"].as_str().unwrap());
    assert!(names().any(|n| n == "pods/resize"));
    assert!(!names().any(|n| n == "pods/dynamic"));
}
