//! `core/v1` strategy behaviour that Kubernetes v1.38 changed, by upstream
//! case name.

use std::collections::BTreeMap;

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_api_core::{
    Container, ExtraNodeAllocatableResource, Node, Pod, ResourceQuota, ResourceRequirements,
    ScopeSelector, ScopedResourceSelectorRequirement,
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

/// `field.Error.ErrorBody`: a value that is not a plain `string` is printed
/// as `json.Marshal` renders it. The internal quota types have no JSON tags,
/// so a selector keeps its Go field names, and a nil slice is `null`.
#[test]
fn quota_errors_print_bad_values_as_json() {
    fn requirement(
        scope: &str,
        operator: &str,
        values: &[&str],
    ) -> ScopedResourceSelectorRequirement {
        ScopedResourceSelectorRequirement {
            scope_name: scope.to_owned(),
            operator: operator.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }
    }
    let with = |hard: List<'_>, scopes: &[&str], exprs: Vec<ScopedResourceSelectorRequirement>| {
        let mut q = quota(hard, "x");
        q.spec.scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        q.spec.scope_selector = (!exprs.is_empty()).then(|| {
            Box::new(ScopeSelector {
                match_expressions: exprs,
            })
        });
        q
    };
    let msgs = |errs: &ErrorList| -> Vec<String> {
        errs.iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect()
    };
    let pods: List<'_> = &[("pods", "1")];
    let cpu: List<'_> = &[("requests.cpu", "1")];
    let cases: Vec<(&str, ResourceQuota, &[&str])> = vec![
        (
            "unsupported scope",
            with(pods, &["Terminating", "a<b"], vec![]),
            &[r#"spec.scopes: Invalid value: ["Terminating","a\u003cb"]: unsupported scope"#],
        ),
        (
            "scope that does not apply to a resource",
            with(cpu, &["BestEffort"], vec![]),
            &[
                r#"spec.scopes: Invalid value: ["BestEffort"]: unsupported scope applied to resource"#,
            ],
        ),
        (
            "conflicting scopes",
            with(pods, &["BestEffort", "NotBestEffort"], vec![]),
            &[r#"spec.scopes: Invalid value: ["BestEffort","NotBestEffort"]: conflicting scopes"#],
        ),
        (
            "selector that does not apply to a resource",
            with(
                cpu,
                &[],
                vec![
                    requirement("BestEffort", "Exists", &[]),
                    requirement("PriorityClass", "In", &["high", "low"]),
                ],
            ),
            &[
                r#"spec.scopeSelector.matchExpressions: Invalid value: {"MatchExpressions":[{"ScopeName":"BestEffort","Operator":"Exists","Values":null},{"ScopeName":"PriorityClass","Operator":"In","Values":["high","low"]}]}: unsupported scope applied to resource"#,
            ],
        ),
        (
            "conflicting selector scopes print spec.scopes",
            with(
                pods,
                &[],
                vec![
                    requirement("Terminating", "Exists", &[]),
                    requirement("NotTerminating", "Exists", &[]),
                ],
            ),
            &["spec.scopeSelector.matchExpressions: Invalid value: null: conflicting scopes"],
        ),
        (
            "values with an operator that takes none",
            with(
                pods,
                &[],
                vec![requirement("PriorityClass", "Exists", &["a", "b"])],
            ),
            &[
                r#"spec.scopeSelector.matchExpressions.values: Invalid value: ["a","b"]: must be no value when `operator` is 'Exist' or 'DoesNotExist' for scope selector"#,
            ],
        ),
        (
            "named strings are JSON too",
            with(pods, &[], vec![requirement("a&b", ">", &[])]),
            &[
                r#"spec.scopeSelector.matchExpressions.scopeName: Invalid value: "a\u0026b": unsupported scope"#,
                r#"spec.scopeSelector.matchExpressions.operator: Invalid value: "\u003e": not a valid selector operator"#,
            ],
        ),
        (
            "unknown resource",
            with(&[("widgets", "1")], &[], vec![]),
            &[
                r#"spec.hard[widgets]: Invalid value: "widgets": must be a standard resource type or fully qualified"#,
                r#"spec.hard[widgets]: Invalid value: "widgets": must be a standard resource for quota"#,
            ],
        ),
    ];
    for (case, q, want) in cases {
        assert_eq!(msgs(&quota_validation::validate(&q)), want, "{case}");
    }
    let old = with(pods, &["Terminating"], vec![]);
    for (scopes, printed) in [
        (&["NotTerminating"][..], r#"["NotTerminating"]"#),
        (&[], "null"),
    ] {
        assert_eq!(
            msgs(&quota_validation::validate_update(
                &with(pods, scopes, vec![]),
                &old
            )),
            [format!(
                "spec.scopes: Invalid value: {printed}: field is immutable"
            )],
        );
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

#[test]
fn node_status_validates_resources_features_and_duplicate_addresses() {
    let a = api();
    let path = "/api/v1/nodes";
    let status_path = "/api/v1/nodes/worker/status";
    let mut node = json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"worker"}});
    for (status, field) in [
        (json!({"capacity":{"cpu":"-1"}}), "status.capacity.cpu"),
        (
            json!({"allocatable":{"pods":"1500m"}}),
            "status.allocatable.pods",
        ),
        (
            json!({"nodeInfo":{"swap":{"capacity":0}}}),
            "metadata.nodeSwapStatus.capacity",
        ),
        (
            json!({"declaredFeatures":["notCamel"]}),
            "status.declaredFeatures[0]",
        ),
    ] {
        node["status"] = status;
        let (code, body) = req(&a, Method::Post, path, &node);
        assert_eq!(code, 422, "{body}");
        assert_eq!(body["details"]["causes"][0]["field"], field, "{body}");
    }
    node["status"] = json!({"capacity":{"cpu":"500m","pods":"10"},
        "declaredFeatures":["FeatureA","FeatureB/sub2"]});
    let (code, mut node) = req(&a, Method::Post, path, &node);
    assert_eq!(code, 201, "{node}");
    let original = node.clone();
    let addr = json!({"type":"InternalIP","address":"192.0.2.10"});
    for (status, field) in [
        (
            json!({"capacity":{"example.org/gpu":"500m"}}),
            "status.capacity.example.org/gpu",
        ),
        (
            json!({"allocatable":{"memory":"-1Gi"}}),
            "status.allocatable.memory",
        ),
        (json!({"addresses":[addr,addr]}), "status.addresses[1]"),
        (
            json!({"declaredFeatures":["FeatureB","FeatureA"]}),
            "status.declaredFeatures[1]",
        ),
        (
            json!({"declaredFeatures":["FeatureA","FeatureA"]}),
            "status.declaredFeatures[1]",
        ),
    ] {
        node["status"] = status;
        let (code, body) = req(&a, Method::Put, status_path, &node);
        assert_eq!(code, 422, "{body}");
        assert_eq!(body["details"]["causes"][0]["field"], field, "{body}");
    }
    // A rejected write must not advance the stored resourceVersion.
    node["status"] = json!({"allocatable":{"cpu":"250m","pods":"5"}});
    let (code, saved) = req(&a, Method::Put, status_path, &node);
    assert_eq!(code, 200, "{saved}");
    assert_eq!(saved["status"]["allocatable"]["cpu"], "250m");
    assert_ne!(
        saved["metadata"]["resourceVersion"],
        original["metadata"]["resourceVersion"]
    );
}

/// API portion of v1.38's Linux "Pod Level Resources Spec and QoS" case.
/// Use the conformance transport for both the create and the persisted read.
#[test]
fn pod_level_resources_spec_and_qos_over_protobuf() {
    use crate::common::call_raw;
    use rk_apiserver::rest::RestReply;
    const PB: &str = "application/vnd.kubernetes.protobuf";
    let a = api();
    let mut pod = Pod {
        type_meta: Pod::type_meta(),
        ..Default::default()
    };
    pod.metadata.name = "testpod".into();
    pod.metadata.namespace = "default".into();
    let resources = list(&[("cpu", "100m"), ("memory", "100Mi")]);
    pod.spec.resources = Some(Box::new(ResourceRequirements {
        requests: resources.clone(),
        limits: resources,
        ..Default::default()
    }));
    pod.spec.containers = Some(
        ["c1", "c2"]
            .into_iter()
            .map(|name| Container {
                name: name.into(),
                image: "registry.k8s.io/pause:3.10".into(),
                ..Default::default()
            })
            .collect(),
    );
    let mut bytes = Vec::new();
    rk_wire::encode_protobuf(&pod, &mut bytes).unwrap();
    let get_path = format!("{PODS}/testpod");
    for (method, path, body, code) in [
        (Method::Post, PODS, bytes.as_slice(), 201),
        (Method::Get, get_path.as_str(), &[][..], 200),
    ] {
        let RestReply::Response(response) = call_raw(&a, method, path, body, PB, PB) else {
            panic!("expected Pod response");
        };
        assert_eq!(response.code, code, "{response:?}");
        assert!(response.content_type.starts_with(PB));
        let saved: Pod = rk_wire::decode_protobuf(&response.body, &Default::default()).unwrap();
        assert_eq!(saved.spec.resources, pod.spec.resources);
        assert_eq!(saved.status.qos_class, "Guaranteed");
        assert_eq!(saved.spec.containers.as_deref().unwrap().len(), 2);
    }
}

#[test]
fn pod_status_rejects_invalid_conditions_qos_changes_and_bound_nominations() {
    let a = api();
    for (name, node) in [("free", ""), ("bound", "worker")] {
        let pod = json!({"metadata":{"name":name},"spec":{
            "nodeName":node,"containers":[{"name":"c","image":"example.com/test:v1"}]
        }});
        let (code, saved) = req(&a, Method::Post, PODS, &pod);
        assert_eq!(code, 201, "{saved}");
        let path = format!("{PODS}/{name}/status");
        let update = |status: Value| {
            let mut body = saved.clone();
            body["status"] = status;
            req(&a, Method::Put, &path, &body)
        };
        for (status, field) in [
            (
                json!({"conditions":[{"type":"bad type","status":"True"}]}),
                "status.conditions[0].Type",
            ),
            (json!({"qosClass":"Guaranteed"}), "status.qosClass"),
            (json!({"podIP":"10.01.0.1"}), "status.podIPs[0]"),
            (
                json!({"podIPs":[{"ip":"10.0.0.1"},{"ip":"10.0.0.2"}]}),
                "status.podIPs",
            ),
            (
                json!({"hostIP":"10.0.0.1","hostIPs":[{"ip":"10.0.0.2"}]}),
                "status.hostIPs[0].ip",
            ),
            (
                json!({"hostIP":"::1","hostIPs":[{"ip":"::1"},{"ip":"::2"}]}),
                "status.hostIPs",
            ),
            (
                json!({"nominatedNodeName":"Bad_Name"}),
                "status.nominatedNodeName",
            ),
        ] {
            let (code, body) = update(status);
            assert_eq!(code, 422, "{body}");
            assert_eq!(body["details"]["causes"][0]["field"], field, "{body}");
        }
        let (code, result) = update(json!({
            "nominatedNodeName":"candidate.example.org",
            "podIPs":[{"ip":"10.0.0.1"},{"ip":"2001:db8::1"}],
            "hostIP":"2001:db8::2","hostIPs":[{"ip":"2001:db8::2"},{"ip":"10.0.0.2"}],
            "conditions":[{"type":"example.org/Ready","status":"True"}]
        }));
        if node.is_empty() {
            assert_eq!(code, 200, "{result}");
            assert_eq!(result["status"]["qosClass"], "BestEffort");
            assert_eq!(
                result["status"]["nominatedNodeName"],
                "candidate.example.org"
            );
        } else {
            assert_eq!(code, 422, "{result}");
            assert_eq!(
                result["details"]["causes"][0]["reason"],
                "FieldValueForbidden"
            );
        }
    }
}

#[test]
fn pod_status_runtime_user_id_and_group_id_ranges() {
    let a = api();
    for (name, os) in [
        ("implicit", Value::Null),
        ("linux", json!({"name":"linux"})),
        ("windows", json!({"name":"windows"})),
    ] {
        let pod = json!({"metadata":{"name":name},"spec":{"os":os,
            "containers":[{"name":"c","image":"example.com/test:v1"}]
        }});
        let (code, mut saved) = req(&a, Method::Post, PODS, &pod);
        assert_eq!(code, 201, "{saved}");
        let path = format!("{PODS}/{name}/status");
        for field in [
            "containerStatuses",
            "initContainerStatuses",
            "ephemeralContainerStatuses",
        ] {
            saved["status"] = json!({(field):[{"name":"c","user":{"linux":{
                "uid":4294967296_i64, "gid":2147483648_i64,"supplementalGroups":[0,-1]
            }}}]});
            let (code, result) = req(&a, Method::Put, &path, &saved);
            assert_eq!(code, 422, "{result}");
            let causes = result["details"]["causes"].as_array().unwrap();
            let base = format!("{field}[0].user.linux");
            if name == "windows" {
                assert_eq!(causes.len(), 1);
                assert_eq!(causes[0]["reason"], "FieldValueForbidden");
                assert_eq!(causes[0]["field"], format!("status.{base}"));
            } else {
                assert_eq!(causes.len(), 3, "{result}");
                for (cause, suffix) in causes.iter().zip(["uid", "gid", "supplementalGroups[1]"]) {
                    assert_eq!(cause["field"], format!("status.{base}.{suffix}"));
                }
            }
        }
        if name != "windows" {
            saved["status"] = json!({"containerStatuses":[{"name":"c","user":{"linux":{
                "uid":4294967295_i64,"gid":2147483647,"supplementalGroups":[0,2147483647]
            }}}]});
            let (code, result) = req(&a, Method::Put, &path, &saved);
            assert_eq!(code, 200, "{result}");
            assert_eq!(
                result["status"]["containerStatuses"][0]["user"]["linux"]["uid"],
                4294967295_i64
            );
        }
    }
}

#[test]
fn pod_status_resource_health_validates_device_ids_messages_and_ephemeral_containers() {
    let a = api();
    let pod = json!({"metadata":{"name":"health"},"spec":{
        "containers":[{"name":"c","image":"example.com/test:v1","resources":{"requests":{"cpu":"1"}}}]
    }});
    let (code, mut saved) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{saved}");
    let path = format!("{PODS}/health/status");
    let allocation = json!({"name":"cpu","resources":[
        {"resourceID":"a","health":"Unknown","message":""},
        {"resourceID":"a","health":"Fail","message":"é".repeat(513)}
    ]});
    for field in [
        "containerStatuses",
        "initContainerStatuses",
        "ephemeralContainerStatuses",
    ] {
        saved["status"] = json!({(field):[{"name":"c","allocatedResourcesStatus":[allocation]}]});
        let (code, result) = req(&a, Method::Put, &path, &saved);
        assert_eq!(code, 422, "{result}");
        let causes = result["details"]["causes"].as_array().unwrap();
        let base = format!("status.{field}[0].allocatedResourcesStatus");
        if field == "ephemeralContainerStatuses" {
            assert_eq!(causes.len(), 1);
            assert_eq!(causes[0]["field"], base);
            assert_eq!(causes[0]["reason"], "FieldValueForbidden");
        } else {
            assert_eq!(causes.len(), 4, "{result}");
            for (cause, suffix) in
                causes
                    .iter()
                    .zip(["[0].message", "[1].health", "[1].message", "[1].resourceID"])
            {
                assert_eq!(cause["field"], format!("{base}[0].resources{suffix}"));
            }
        }
    }
    saved["status"] = json!({"containerStatuses":[{"name":"c","allocatedResourcesStatus":[{"name":"cpu","resources":[
        {"resourceID":"a","health":"Unhealthy","message":"é".repeat(512)},
        {"resourceID":"b","health":"Healthy"}
    ]}]}]});
    let (code, result) = req(&a, Method::Put, &path, &saved);
    assert_eq!(code, 200, "{result}");
}

#[test]
fn pod_status_extended_resource_claim_mapping_errors_follow_upstream_paths() {
    let a = api();
    let pod = json!({"metadata":{"name":"mapping"},"spec":{
        "containers":[{"name":"c","image":"example.com/test:v1","resources":{"limits":{"example.com/gpu":"1"}}}]
    }});
    let (code, saved) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{saved}");
    let path = format!("{PODS}/mapping/status");
    let update = |claim: Value| {
        let mut body = saved.clone();
        body["status"] = json!({"extendedResourceClaimStatus":claim});
        req(&a, Method::Put, &path, &body)
    };
    let mapping = json!({"containerName":"c","resourceName":"example.com/gpu","requestName":"gpu"});
    for (claim, fields) in [
        (json!({}), vec!["requestMappings", "resourceClaimName"]),
        (
            json!({"resourceClaimName":"Bad_Name","requestMappings":[
                {"containerName":"unknown","resourceName":"example.com/gpu","requestName":"Bad_Name"},
                {"containerName":"c","resourceName":"example.com/other","requestName":"other"}
            ]}),
            vec![
                "requestMappings[0].containerName",
                "requestName",
                "requestMappings[1].resourceName",
                "resourceClaimName",
            ],
        ),
        (
            json!({"resourceClaimName":"generated","requestMappings":[mapping,mapping]}),
            vec![
                "requestMappings[1].containerName",
                "requestMappings[1].resourceName",
                "requestMappings[1].requestName",
            ],
        ),
    ] {
        let (code, result) = update(claim);
        assert_eq!(code, 422, "{result}");
        let causes = result["details"]["causes"].as_array().unwrap();
        assert_eq!(causes.len(), fields.len(), "{result}");
        for (cause, field) in causes.iter().zip(fields) {
            assert_eq!(
                cause["field"],
                format!("status.extendedResourceClaimStatus.{field}")
            );
        }
    }
    let (code, result) =
        update(json!({"resourceClaimName":"generated","requestMappings":[mapping]}));
    assert_eq!(code, 200, "{result}");
}

#[test]
fn pod_status_image_volume_digest_is_dropped_unless_already_in_use() {
    let a = api();
    let pod = json!({"metadata":{"name":"digest"},"spec":{
        "containers":[{"name":"c","image":"example.com/test:v1"}]
    }});
    let (code, mut body) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(code, 201, "{body}");
    let path = format!("{PODS}/digest");
    let target = format!("{path}/status");
    let fields = [
        "containerStatuses",
        "initContainerStatuses",
        "ephemeralContainerStatuses",
    ];
    let volume = json!({"image":{"imageRef":"example.com/image@sha256:abcd"}});
    let report = |pod: &mut Value| {
        for field in fields {
            pod["status"][field] = json!([{"name":"c","volumeMounts":[{
                "name":"image","mountPath":"/image","readOnly":true,"volumeStatus":volume
            }]}]);
        }
        req(&a, Method::Put, &target, pod)
    };
    let (code, saved) = report(&mut body);
    assert_eq!(code, 200, "{saved}");
    for field in fields {
        let mount = &saved["status"][field][0]["volumeMounts"][0];
        assert_eq!(mount["mountPath"], "/image");
        assert_eq!(mount["readOnly"], true);
        assert!(mount.get("volumeStatus").is_none(), "{saved}");
    }
    edit_stored(&a, PODS_KIND.key("default", "digest"), |pod: &mut Pod| {
        pod.status.ephemeral_container_statuses[0].volume_mounts[0].volume_status =
            Some(Box::new(rk_api_core::VolumeStatus {
                image: Some(Box::new(rk_api_core::ImageVolumeStatus {
                    image_ref: "prior".into(),
                })),
            }));
    });
    let (code, mut current) = req(&a, Method::Get, &path, &Value::Null);
    assert_eq!(code, 200, "{current}");
    let (code, saved) = report(&mut current);
    assert_eq!(code, 200, "{saved}");
    for field in fields {
        assert_eq!(
            saved["status"][field][0]["volumeMounts"][0]["volumeStatus"],
            volume
        );
    }
}

#[test]
fn endpoints_warn_on_user_managed_ready_and_not_ready_addresses() {
    use rk_api_core::{EndpointAddress, EndpointSubset, Endpoints};
    use rk_apiserver::ApiKind;
    let address = |ip: &str| EndpointAddress {
        ip: ip.into(),
        ..Default::default()
    };
    let mut ep = Endpoints {
        subsets: vec![EndpointSubset {
            addresses: vec![address("10.0.0.1"), address("2001:DB8::2")],
            not_ready_addresses: vec![address("010.0.0.3")],
            ..Default::default()
        }],
        ..Default::default()
    };
    let expected = [
        r#"subsets[0].addresses[1].ip: IPv6 address "2001:DB8::2" should be in RFC 5952 canonical format ("2001:db8::2")"#,
        r#"subsets[0].notReadyAddresses[0].ip: non-standard IP address "010.0.0.3" is invalid: use "10.0.0.3""#,
    ];
    assert_eq!(ep.warnings_on_create(), expected);
    assert_eq!(ep.warnings_on_update(&ep), expected);
    ep.metadata.labels = Some(
        [(
            "endpoints.kubernetes.io/managed-by".into(),
            "endpoint-controller".into(),
        )]
        .into(),
    );
    assert!(ep.warnings_on_create().is_empty());
    assert!(ep.warnings_on_update(&ep).is_empty());
}

#[test]
fn namespace_generated_name_is_labeled_and_client_status_is_discarded() {
    let a = api();
    let path = "/api/v1/namespaces";
    let key = "kubernetes.io/metadata.name";
    let request = json!({
        "metadata":{"generateName":"space-","labels":{(key):"spoofed","owner":"test"}},
        "status":{"phase":"Terminating","conditions":[{"type":"NamespaceContentRemaining","status":"True"}]}
    });
    let (code, saved) = req(&a, Method::Post, path, &request);
    assert_eq!(code, 201, "{saved}");
    let name = saved["metadata"]["name"].as_str().unwrap();
    assert!(name.starts_with("space-"));
    let (code, stored) = req(&a, Method::Get, &format!("{path}/{name}"), &Value::Null);
    assert_eq!(code, 200, "{stored}");
    for ns in [&saved, &stored] {
        assert_eq!(ns["metadata"]["labels"][key], name, "{ns}");
        assert_eq!(ns["metadata"]["labels"]["owner"], "test");
        assert_eq!(ns["status"], json!({"phase":"Active"}));
        assert_eq!(ns["spec"]["finalizers"], json!(["kubernetes"]));
    }
}
