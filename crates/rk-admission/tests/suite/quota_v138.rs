//! The v1.38 cases of the `ResourceQuota` Pod evaluator, by upstream case
//! name.

use std::collections::BTreeMap;

use rk_admission::AdmissionObject;
use rk_admission::plugins::resource_quota::{ResourceList, pod_usage};
use rk_api_core::{ContainerStatus, ExtraNodeAllocatableResource, Pod, ResourceRequirements};
use serde_json::{Value, json};

use super::psa_quota::{NOW, charge, pod, q, quota};

type List<'a> = &'a [(&'a str, &'a str)];

fn list(l: List<'_>) -> ResourceList {
    l.iter().map(|(k, v)| ((*k).to_owned(), q(v))).collect()
}

fn resources(requests: List<'_>, limits: List<'_>) -> ResourceRequirements {
    ResourceRequirements {
        requests: (!requests.is_empty()).then(|| list(requests)),
        limits: (!limits.is_empty()).then(|| list(limits)),
        ..ResourceRequirements::default()
    }
}

fn extra(container: &str, requests: List<'_>, limits: List<'_>) -> ExtraNodeAllocatableResource {
    let r = resources(requests, limits);
    ExtraNodeAllocatableResource {
        container_name: container.to_owned(),
        requests: r.requests,
        limits: r.limits,
    }
}

/// The complaint about a Pod under a quota on `required`, if any.
fn constraint_error(spec: &Value, required: &[&str]) -> Option<String> {
    let hard: BTreeMap<&str, &str> = required.iter().map(|r| (*r, "100Gi")).collect();
    let used: BTreeMap<&str, &str> = required.iter().map(|r| (*r, "0")).collect();
    let quotas = [quota("q", &json!(hard), &json!(used))];
    let pod = AdmissionObject::pod(pod(spec));
    charge(&quotas, "pods", Some(&pod), None, true)
        .err()
        .map(|e| {
            e.strip_prefix("pods \"x\" is forbidden: failed quota: q: ")
                .unwrap_or(&e)
                .to_owned()
        })
}

const ALL: &[&str] = &[
    "cpu",
    "memory",
    "requests.cpu",
    "requests.memory",
    "limits.cpu",
    "limits.memory",
];

/// `TestPodConstraintsFunc`: a pod-level value satisfies only the resource
/// that it names.
#[test]
fn pod_level_resources_satisfy_their_own_constraints() {
    let zero = json!({"requests": {"cpu": "0", "memory": "0"},
                      "limits": {"cpu": "0", "memory": "0"}});
    let memory = |m: &str| json!({"requests": {"memory": m}});
    let cases: Vec<(&str, Value, &[&str], &str)> = vec![
        (
            "pod-level covers all required resources, container-level missing",
            json!({"resources": {"requests": {"cpu": "1m", "memory": "1Mi"},
                                 "limits": {"cpu": "2m", "memory": "2Mi"}},
                   "containers": [{"name": "foo"}, {"name": "bar"}],
                   "initContainers": [{"name": "init"}]}),
            ALL,
            "",
        ),
        (
            "pod-level covers cpu only, container-level memory missing",
            json!({"resources": {"requests": {"cpu": "1m"}, "limits": {"cpu": "2m"}},
                   "containers": [{"name": "foo"}, {"name": "bar"}]}),
            &["cpu", "memory"],
            "must specify memory for: bar,foo",
        ),
        (
            "pod-level covers cpu and containers cover memory",
            json!({"resources": {"requests": {"cpu": "10m"}},
                   "initContainers": [{"name": "init", "resources": memory("1Mi")}],
                   "containers": [{"name": "foo", "resources": memory("1Mi")},
                                  {"name": "bar", "resources": memory("2Mi")}]}),
            &["requests.cpu", "requests.memory"],
            "",
        ),
        (
            "pod-level covers cpu, init container missing required memory",
            json!({"resources": {"requests": {"cpu": "10m"}},
                   "initContainers": [{"name": "init"}],
                   "containers": [{"name": "foo", "resources": memory("1Mi")}]}),
            &["requests.cpu", "requests.memory"],
            "must specify requests.memory for: init",
        ),
        (
            "pod-level covers requests only, one container missing required limit",
            json!({"resources": {"requests": {"cpu": "10m", "memory": "10Mi"}},
                   "containers": [
                       {"name": "foo", "resources": {"limits": {"memory": "5Mi"}}},
                       {"name": "bar"}]}),
            &["requests.cpu", "requests.memory", "limits.memory"],
            "must specify limits.memory for: bar",
        ),
        (
            "pod-level explicit zero quantities satisfy constraints matching container behavior",
            json!({"resources": zero, "containers": [{"name": "foo"}]}),
            ALL,
            "",
        ),
        (
            "container explicit zero quantities satisfy constraints",
            json!({"containers": [{"name": "foo", "resources": zero}]}),
            ALL,
            "",
        ),
        (
            "pod-level non-cpu/memory resource does not satisfy cpu or memory constraints",
            json!({"resources": {"requests": {"hugepages-2Mi": "2Mi"},
                                 "limits": {"hugepages-2Mi": "2Mi"}},
                   "containers": [{"name": "foo"}]}),
            &["cpu", "memory"],
            "must specify cpu for: foo; memory for: foo",
        ),
        (
            "pod-level pids limit only does not bypass required container resources",
            json!({"resources": {"limits": {"pid": "2048"}}, "containers": [{"name": "foo"}]}),
            &["cpu"],
            "must specify cpu for: foo",
        ),
    ];
    for (case, spec, required, want) in &cases {
        let got = constraint_error(spec, required).unwrap_or_default();
        assert_eq!(got, *want, "{case}");
    }
}

/// A resize or a status update of a Pod that the quota already covers still
/// has to name what the quota requires.
#[test]
fn constraints_apply_to_a_pod_that_the_quota_already_covers() {
    let quotas = [quota(
        "q",
        &json!({"requests.cpu": "1", "requests.memory": "1Gi"}),
        &json!({"requests.cpu": "100m", "requests.memory": "0"}),
    )];
    let with_cpu = |cpu: &str| {
        AdmissionObject::pod(pod(&json!({"containers": [
            {"name": "c", "resources": {"requests": {"cpu": cpu}}}]})))
    };
    let (old, new) = (with_cpu("100m"), with_cpu("200m"));
    assert_eq!(
        charge(&quotas, "pods", Some(&new), Some(&old), true).unwrap_err(),
        "pods \"x\" is forbidden: failed quota: q: must specify requests.memory for: c"
    );
    let recorded = charge(&quotas, "pods", Some(&new), Some(&old), false).unwrap();
    assert_eq!(recorded[0].1["requests.cpu"], q("200m"));
}

fn check_usage(case: &str, pod: &Pod, want: List<'_>) {
    let mut want = list(want);
    want.extend(list(&[("pods", "1"), ("count/pods", "1")]));
    assert_eq!(pod_usage(pod, NOW).unwrap(), want, "{case}");
}

/// `TestPodEvaluatorUsage`: what DRA drivers add counts, unless the pod-level
/// resources cover it.
#[test]
fn usage_counts_extra_node_allocatable_resources() {
    let mut p = pod(&json!({"containers": [
        {"name": "c1", "resources": {"requests": {"cpu": "100m", "memory": "100Mi"}}}]}));
    let shared: List<'_> = &[
        ("cpu", "750m"),
        ("memory", "200Mi"),
        ("hugepages-2Mi", "64Mi"),
    ];
    p.status.extra_node_allocatable_resources = vec![
        extra("", shared, shared),
        extra("c1", &[("cpu", "50m")], shared),
    ];
    check_usage(
        "extra node allocatable resources mapping and overhead",
        &p,
        &[
            ("cpu", "850m"),
            ("requests.cpu", "850m"),
            ("memory", "300Mi"),
            ("requests.memory", "300Mi"),
            ("hugepages-2Mi", "64Mi"),
            ("requests.hugepages-2Mi", "64Mi"),
        ],
    );

    let mut p = pod(&json!({"resources": {"requests": {"cpu": "2"}},
                            "containers": [{"name": "c1"}]}));
    let shared: List<'_> = &[("cpu", "500m"), ("memory", "200Mi")];
    p.status.extra_node_allocatable_resources =
        vec![extra("", shared, shared), extra("c1", &[], shared)];
    check_usage(
        "pod-level resources override extra node allocatable resources for covered resource",
        &p,
        &[
            ("cpu", "2"),
            ("requests.cpu", "2"),
            ("memory", "200Mi"),
            ("requests.memory", "200Mi"),
        ],
    );
}

fn status(name: &str, state: &str, resources: Option<ResourceRequirements>) -> ContainerStatus {
    let mut s = ContainerStatus {
        name: name.to_owned(),
        resources: resources.map(Box::new),
        ..ContainerStatus::default()
    };
    match state {
        "running" => s.state.running = Some(Box::default()),
        "terminated" => s.state.terminated = Some(Box::default()),
        _ => {}
    }
    s
}

/// `TestPodEvaluatorUsage`: "containers sharing a device are charged its
/// limits once".
#[test]
fn usage_charges_a_shared_device_once() {
    let mut p = pod(&json!({"containers": [
        {"name": "c1", "resources": {"limits": {"cpu": "1"}}},
        {"name": "c2", "resources": {"limits": {"cpu": "1"}}}]}));
    // Every container reports the 8 shared CPUs, the Pod reports them once.
    let nine = || Some(resources(&[], &[("cpu", "9")]));
    p.status.container_statuses = vec![status("c1", "", nine()), status("c2", "", nine())];
    p.status.resources = Some(Box::new(resources(&[], &[("cpu", "10")])));
    let eight: List<'_> = &[("cpu", "8")];
    p.status.extra_node_allocatable_resources = vec![
        extra("", eight, eight),
        extra("c1", &[], eight),
        extra("c2", &[], eight),
    ];
    check_usage(
        "containers sharing a device are charged its limits once",
        &p,
        &[("cpu", "8"), ("requests.cpu", "8"), ("limits.cpu", "10")],
    );
}

/// `TestPodEvaluatorUsageRemovedContainers`: a container that left the spec
/// counts until it stops.
#[test]
fn usage_counts_removed_containers_that_still_run() {
    let mut p = pod(&json!({"containers": [{"name": "c", "resources": {
        "requests": {"cpu": "100m", "memory": "200Mi"},
        "limits": {"cpu": "200m", "memory": "400Mi"}}}]}));
    let both = |l: List<'_>| Some(resources(l, l));
    p.status.container_statuses = vec![
        status("c", "running", None),
        status(
            "removed",
            "running",
            both(&[("cpu", "300m"), ("memory", "100Mi")]),
        ),
        status(
            "stopped",
            "terminated",
            both(&[("cpu", "1"), ("memory", "1Gi")]),
        ),
    ];
    check_usage(
        "removed containers",
        &p,
        &[
            ("requests.cpu", "400m"),
            ("requests.memory", "300Mi"),
            ("limits.cpu", "500m"),
            ("limits.memory", "500Mi"),
            ("cpu", "400m"),
            ("memory", "300Mi"),
        ],
    );
}
