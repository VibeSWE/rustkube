//! Ports of the upstream v1.37.3 quota tests.
//!
//! * `pkg/controller/resourcequota/resource_quota_controller_test.go`
//!   `TestSyncResourceQuota`: every row, by upstream row name, with the
//!   upstream fixtures (`newTestPods`, `newBestEffortTestPods`,
//!   `newTestPodsWithPriorityClasses`). Upstream asserts the `update
//!   resourcequotas/status` action; here the returned update is asserted.
//! * `pkg/quota/v1/evaluator/core/services_test.go`
//!   `TestServiceEvaluatorUsage`: every row.
//! * `persistent_volume_claims_test.go`
//!   `TestPersistentVolumeClaimEvaluatorUsage`: every row (the
//!   `RecoverVolumeExpansionFailure` gate is always on here).
//! * `pods_test.go` `TestPodEvaluatorUsage`: the row "init container
//!   maximums override sum of containers" with upstream's values; the
//!   scenarios of "terminated generic count still appears", "pod deletion
//!   timestamp exceeded" / "not exceeded", "count pod overhead as usage",
//!   "pod-level CPU" and the `Max(Container.Spec.Requests,
//!   ContainerStatus.Resources)` rows with this file's own values.
//!   `TestPodEvaluatorMatchingScopes`: the Terminating, NotBestEffort,
//!   PriorityClass and cross-namespace affinity scenarios.
//!
//! Not ported: `TestAddQuota` (the two-queue prioritisation is not
//! reproduced), `TestDiscoverySync` / the quota monitor tests (no monitor),
//! the `Constraints` tests (admission-side validation).

#![allow(clippy::too_many_lines)]

use rk_api_core::{
    Affinity, Container, ContainerStatus, PodAffinity, PodAffinityTerm, PodCondition,
    ResourceRequirements, ScopeSelector, ScopedResourceSelectorRequirement, ServicePort,
};
use rk_api_meta::Time;
use rk_api_meta::wellknown::Quantity;

use super::evaluator::{
    claim_usage, is_best_effort, pod_matches_scope, pod_usage, quota_v1_pod, service_usage,
};
use super::*;

const NOW: i64 = 1_800_000_000;

fn q(s: &str) -> Quantity {
    Quantity::parse(s).unwrap()
}

fn list(entries: &[(&str, &str)]) -> ResourceList {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), q(value)))
        .collect()
}

/// `getResourceRequirements(getResourceList(cpu, memory), {})`.
fn container(cpu: &str, memory: &str) -> Container {
    let mut requests = ResourceList::new();
    if !cpu.is_empty() {
        requests.insert("cpu".to_owned(), q(cpu));
    }
    if !memory.is_empty() {
        requests.insert("memory".to_owned(), q(memory));
    }
    Container {
        name: "ctr".to_owned(),
        image: "image".to_owned(),
        resources: ResourceRequirements {
            requests: Some(requests),
            limits: Some(ResourceList::new()),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn pod(name: &str, phase: &str, cpu: &str, memory: &str, class: &str) -> Pod {
    let mut p = Pod::default();
    p.metadata.name = name.to_owned();
    p.metadata.namespace = "testing".to_owned();
    p.status.phase = phase.to_owned();
    p.spec.containers = Some(vec![container(cpu, memory)]);
    p.spec.priority_class_name = class.to_owned();
    p
}

/// `newTestPods`.
fn test_pods() -> Vec<Pod> {
    vec![
        pod("pod-running", "Running", "100m", "1Gi", ""),
        pod("pod-running-2", "Running", "100m", "1Gi", ""),
        pod("pod-failed", "Failed", "100m", "1Gi", ""),
    ]
}

/// `newBestEffortTestPods`.
fn best_effort_test_pods() -> Vec<Pod> {
    vec![
        pod("pod-running", "Running", "", "", ""),
        pod("pod-running-2", "Running", "", "", ""),
        pod("pod-failed", "Failed", "100m", "1Gi", ""),
    ]
}

/// `newTestPodsWithPriorityClasses`.
fn priority_class_test_pods() -> Vec<Pod> {
    vec![
        pod("pod-running", "Running", "500m", "50Gi", "high"),
        pod("pod-running-2", "Running", "100m", "1Gi", "low"),
        pod("pod-failed", "Failed", "100m", "1Gi", ""),
    ]
}

/// Fake [`UsageSource`]: `None` lists fail with "error listing".
#[derive(Default)]
struct Fake {
    pods: Option<Vec<Pod>>,
    services: Option<Vec<Service>>,
    claims: Option<Vec<PersistentVolumeClaim>>,
    resource_claims: Option<Vec<rk_api_resource::ResourceClaim>>,
    counts: BTreeMap<(&'static str, &'static str), i64>,
}

fn wrap<T: crate::resource::ApiKind>(items: Option<&Vec<T>>) -> Result<Vec<Arc<Kube<T>>>, String> {
    items
        .map(|v| v.iter().cloned().map(|o| Arc::new(Kube(o))).collect())
        .ok_or_else(|| "error listing".to_owned())
}

impl UsageSource for Fake {
    async fn pods(&self, _ns: &str) -> Result<Vec<Arc<Kube<Pod>>>, String> {
        wrap(self.pods.as_ref())
    }

    async fn services(&self, _ns: &str) -> Result<Vec<Arc<Kube<Service>>>, String> {
        wrap(self.services.as_ref())
    }

    async fn claims(&self, _ns: &str) -> Result<Vec<Arc<Kube<PersistentVolumeClaim>>>, String> {
        wrap(self.claims.as_ref())
    }

    async fn resource_claims(
        &self,
        _ns: &str,
    ) -> Result<Vec<Arc<Kube<rk_api_resource::ResourceClaim>>>, String> {
        wrap(self.resource_claims.as_ref())
    }

    async fn count(&self, group: &str, resource: &str, _ns: &str) -> Result<Option<i64>, String> {
        Ok(self
            .counts
            .iter()
            .find(|((g, r), _)| *g == group && *r == resource)
            .map(|(_, n)| *n))
    }
}

fn quota(hard: &[(&str, &str)]) -> ResourceQuota {
    let mut rq = ResourceQuota::default();
    rq.metadata.name = "quota".to_owned();
    rq.metadata.namespace = "testing".to_owned();
    rq.spec.hard = Some(list(hard));
    rq
}

const COMPUTE: [(&str, &str); 3] = [("cpu", "3"), ("memory", "100Gi"), ("pods", "5")];

fn priority_scope(operator: &str, values: &[&str]) -> Option<Box<ScopeSelector>> {
    Some(Box::new(ScopeSelector {
        match_expressions: vec![ScopedResourceSelectorRequirement {
            scope_name: "PriorityClass".to_owned(),
            operator: operator.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }],
    }))
}

struct Row {
    name: &'static str,
    quota: ResourceQuota,
    source: Fake,
    hard: ResourceList,
    used: ResourceList,
    error: Option<&'static str>,
}

fn pods_source(pods: Vec<Pod>) -> Fake {
    Fake {
        pods: Some(pods),
        ..Fake::default()
    }
}

fn rows() -> Vec<Row> {
    let compute_row = |name, quota: ResourceQuota, pods, used: [&str; 3]| Row {
        name,
        quota,
        source: pods_source(pods),
        hard: list(&COMPUTE),
        used: list(&[("cpu", used[0]), ("memory", used[1]), ("pods", used[2])]),
        error: None,
    };
    let scoped = |scope: &str| {
        let mut rq = quota(&COMPUTE);
        rq.spec.scopes = vec![scope.to_owned()];
        rq
    };
    let by_priority = |operator: &str, values: &[&str]| {
        let mut rq = quota(&COMPUTE);
        rq.spec.scope_selector = priority_scope(operator, values);
        rq
    };
    let mut hard_updated = quota(&[("cpu", "4")]);
    hard_updated.status.hard = Some(list(&[("cpu", "3")]));
    hard_updated.status.used = Some(list(&[("cpu", "0")]));
    let mut unchanged = quota(&[("cpu", "4")]);
    unchanged.status.hard = Some(list(&[("cpu", "0")]));
    vec![
        compute_row(
            "non-matching-best-effort-scoped-quota",
            scoped("BestEffort"),
            test_pods(),
            ["0", "0", "0"],
        ),
        compute_row(
            "matching-best-effort-scoped-quota",
            scoped("BestEffort"),
            best_effort_test_pods(),
            ["0", "0", "2"],
        ),
        compute_row(
            "non-matching-priorityclass-scoped-quota-OpExists",
            by_priority("Exists", &[]),
            test_pods(),
            ["0", "0", "0"],
        ),
        compute_row(
            "matching-priorityclass-scoped-quota-OpExists",
            by_priority("Exists", &[]),
            priority_class_test_pods(),
            ["600m", "51Gi", "2"],
        ),
        compute_row(
            "matching-priorityclass-scoped-quota-OpIn",
            by_priority("In", &["high", "low"]),
            priority_class_test_pods(),
            ["600m", "51Gi", "2"],
        ),
        compute_row(
            "matching-priorityclass-scoped-quota-OpIn-high",
            by_priority("In", &["high"]),
            priority_class_test_pods(),
            ["500m", "50Gi", "1"],
        ),
        compute_row(
            "matching-priorityclass-scoped-quota-OpIn-low",
            by_priority("In", &["low"]),
            priority_class_test_pods(),
            ["100m", "1Gi", "1"],
        ),
        compute_row(
            "matching-priorityclass-scoped-quota-OpNotIn-low",
            by_priority("NotIn", &["high"]),
            priority_class_test_pods(),
            ["100m", "1Gi", "1"],
        ),
        compute_row(
            "non-matching-priorityclass-scoped-quota-OpIn",
            by_priority("In", &["random"]),
            priority_class_test_pods(),
            ["0", "0", "0"],
        ),
        compute_row(
            "non-matching-priorityclass-scoped-quota-OpNotIn",
            by_priority("NotIn", &["random"]),
            test_pods(),
            ["200m", "2Gi", "2"],
        ),
        compute_row(
            "matching-priorityclass-scoped-quota-OpDoesNotExist",
            by_priority("DoesNotExist", &[]),
            test_pods(),
            ["200m", "2Gi", "2"],
        ),
        compute_row("pods", quota(&COMPUTE), test_pods(), ["200m", "2Gi", "2"]),
        Row {
            name: "quota-spec-hard-updated",
            quota: hard_updated,
            source: pods_source(Vec::new()),
            hard: list(&[("cpu", "4")]),
            used: list(&[("cpu", "0")]),
            error: None,
        },
        Row {
            name: "quota-unchanged",
            quota: unchanged,
            source: pods_source(Vec::new()),
            hard: list(&[("cpu", "4")]),
            used: list(&[("cpu", "0")]),
            error: None,
        },
        Row {
            name: "quota-missing-status-with-calculation-error",
            quota: quota(&[("pods", "1")]),
            source: Fake::default(),
            hard: list(&[("pods", "1")]),
            used: ResourceList::new(),
            error: Some("error listing"),
        },
        Row {
            name: "quota-missing-status-with-partial-calculation-error",
            quota: quota(&[("pods", "1"), ("configmaps", "1")]),
            source: Fake {
                counts: BTreeMap::from([(("", "configmaps"), 0)]),
                ..Fake::default()
            },
            hard: list(&[("pods", "1"), ("configmaps", "1")]),
            used: list(&[("configmaps", "0")]),
            error: Some("error listing"),
        },
    ]
}

/// Upstream compares `String()` forms, so do the same (a `Quantity`'s
/// equality is numeric and would accept `1024Mi` for `1Gi`).
fn strings(l: &ResourceList) -> Vec<(String, String)> {
    l.iter()
        .map(|(n, q)| (n.clone(), q.as_str().to_owned()))
        .collect()
}

#[tokio::test]
async fn test_sync_resource_quota() {
    let rows = rows();
    assert_eq!(rows.len(), 16);
    for row in rows {
        let out = sync_resource_quota(&row.source, &row.quota, NOW).await;
        match row.error {
            Some(want) => assert!(
                out.errors.iter().any(|e| e.contains(want)),
                "{}: errors {:?}",
                row.name,
                out.errors
            ),
            None => assert!(out.errors.is_empty(), "{}: {:?}", row.name, out.errors),
        }
        let usage = out
            .update
            .unwrap_or_else(|| panic!("{}: expected a status update", row.name));
        assert_eq!(
            strings(usage.status.hard.as_ref().unwrap()),
            strings(&row.hard),
            "{}: hard",
            row.name
        );
        assert_eq!(
            strings(usage.status.used.as_ref().unwrap()),
            strings(&row.used),
            "{}: used",
            row.name
        );
        // The update carries the stored object (resourceVersion, spec).
        assert_eq!(usage.spec, row.quota.spec, "{}", row.name);
    }
}

/// A quota whose status already matches is not written again, and a
/// failed list keeps the previous observation of that resource.
#[tokio::test]
async fn synced_quota_is_not_rewritten_and_keeps_usage_it_cannot_measure() {
    let source = pods_source(test_pods());
    let mut rq = quota(&COMPUTE);
    let first = sync_resource_quota(&source, &rq, NOW).await.update.unwrap();
    rq.status = first.status;
    let again = sync_resource_quota(&source, &rq, NOW).await;
    assert!(again.update.is_none() && again.errors.is_empty());

    let broken = sync_resource_quota(&Fake::default(), &rq, NOW).await;
    assert_eq!(broken.errors, vec!["failed to list content: error listing"]);
    assert!(broken.update.is_none(), "previous usage must be kept");

    // One pod fewer: only then is the status written.
    let fewer = pods_source(test_pods().into_iter().skip(1).collect());
    let out = sync_resource_quota(&fewer, &rq, NOW).await.update.unwrap();
    assert_eq!(
        strings(out.status.used.as_ref().unwrap()),
        strings(&list(&[("cpu", "100m"), ("memory", "1Gi"), ("pods", "1")]))
    );
}

/// Object counts: `count/<resource>.<group>` and the legacy aliases come
/// from the same evaluator; a resource nobody serves is left alone; a
/// scoped quota charges nothing for kinds without scopes.
#[tokio::test]
async fn object_counts_aliases_unknown_resources_and_scopes() {
    let source = Fake {
        pods: Some(test_pods()),
        services: Some(Vec::new()),
        counts: BTreeMap::from([
            (("", "secrets"), 3),
            (("apps", "replicasets"), 2),
            (("", "configmaps"), 4),
        ]),
        ..Fake::default()
    };
    let hard = [
        ("secrets", "10"),
        ("count/secrets", "10"),
        ("count/replicasets.apps", "10"),
        ("count/widgets.example.com", "10"),
        ("count/pods", "10"),
        ("services", "10"),
    ];
    let out = sync_resource_quota(&source, &quota(&hard), NOW).await;
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(
        strings(out.update.unwrap().status.used.as_ref().unwrap()),
        strings(&list(&[
            // Every stored pod, the failed one included.
            ("count/pods", "3"),
            ("count/replicasets.apps", "2"),
            ("count/secrets", "3"),
            ("secrets", "3"),
            ("services", "0"),
        ]))
    );

    let mut scoped = quota(&[("count/configmaps", "10"), ("pods", "10")]);
    scoped.spec.scopes = vec!["NotBestEffort".to_owned()];
    let out = sync_resource_quota(&source, &scoped, NOW).await;
    assert_eq!(
        strings(out.update.unwrap().status.used.as_ref().unwrap()),
        strings(&list(&[("count/configmaps", "0"), ("pods", "2")]))
    );
    assert!(tracks_uncached(
        &list(&[("count/replicasets.apps", "1")]),
        true
    ));
    assert!(!tracks_uncached(
        &list(&[
            ("count/secrets", "1"),
            ("pods", "1"),
            ("count/services", "1")
        ]),
        false
    ));
    assert!(tracks_uncached(
        &list(&[("count/resourceclaims.resource.k8s.io", "1")]),
        false
    ));
    assert!(!tracks_uncached(
        &list(&[("count/resourceclaims.resource.k8s.io", "1")]),
        true
    ));
}

/// DRA `ResourceClaim` quota evaluator: object count and per-device-class
/// device requests (upstream `pkg/quota/v1/evaluator/core/resource_claims.go`).
#[tokio::test]
async fn resource_claim_object_count_and_device_class_usage() {
    use rk_api_resource::{DeviceClaim, DeviceRequest, ExactDeviceRequest, ResourceClaimSpec};

    let mut claim = rk_api_resource::ResourceClaim::default();
    claim.metadata.name = "claim".to_owned();
    claim.metadata.namespace = "ns".to_owned();
    claim.spec = ResourceClaimSpec {
        devices: DeviceClaim {
            requests: Some(vec![
                DeviceRequest {
                    name: "req-0".to_owned(),
                    exactly: Some(Box::new(ExactDeviceRequest {
                        device_class_name: "gold".to_owned(),
                        allocation_mode: "ExactCount".to_owned(),
                        count: 2,
                        ..ExactDeviceRequest::default()
                    })),
                    first_available: Vec::new(),
                },
                DeviceRequest {
                    name: "req-1".to_owned(),
                    exactly: None,
                    first_available: vec![
                        rk_api_resource::DeviceSubRequest {
                            name: "sub-0".to_owned(),
                            device_class_name: "gold".to_owned(),
                            allocation_mode: "ExactCount".to_owned(),
                            count: 1,
                            ..rk_api_resource::DeviceSubRequest::default()
                        },
                        rk_api_resource::DeviceSubRequest {
                            name: "sub-1".to_owned(),
                            device_class_name: "gold".to_owned(),
                            allocation_mode: "All".to_owned(),
                            ..rk_api_resource::DeviceSubRequest::default()
                        },
                    ],
                },
            ]),
            ..DeviceClaim::default()
        },
    };

    let source = Fake {
        resource_claims: Some(vec![claim]),
        ..Fake::default()
    };
    let hard = [
        ("count/resourceclaims.resource.k8s.io", "5"),
        ("gold.deviceclass.resource.k8s.io/devices", "10"),
        ("silver.deviceclass.resource.k8s.io/devices", "10"),
    ];
    let out = sync_resource_quota(&source, &quota(&hard), NOW).await;
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(
        strings(out.update.unwrap().status.used.as_ref().unwrap()),
        strings(&list(&[
            ("count/resourceclaims.resource.k8s.io", "1"),
            // exactly(2) + firstAvailable max(1, All=32) = 34
            ("gold.deviceclass.resource.k8s.io/devices", "34"),
            ("silver.deviceclass.resource.k8s.io/devices", "0"),
        ]))
    );
    assert!(
        evaluator::resource_claim_matching_resources(
            &hard
                .iter()
                .map(|(n, _)| (*n).to_owned())
                .collect::<Vec<_>>()
        )
        .contains(&"count/resourceclaims.resource.k8s.io".to_owned())
    );
}

fn service(type_: &str, ports: &[(i32, i32)], allocate: Option<bool>) -> Service {
    let mut svc = Service::default();
    svc.spec.type_ = type_.to_owned();
    svc.spec.ports = ports
        .iter()
        .map(|(port, node_port)| ServicePort {
            port: *port,
            node_port: *node_port,
            ..Default::default()
        })
        .collect();
    svc.spec.allocate_load_balancer_node_ports = allocate;
    svc
}

#[test]
fn test_service_evaluator_usage() {
    let two = [(27443, 0), (27444, 0)];
    let explicit = [(27443, 32001), (27444, 32002)];
    // (row, service, services.nodeports, services.loadbalancers)
    let rows = [
        ("loadbalancer", service("LoadBalancer", &[], None), "0", "1"),
        (
            "loadbalancer_ports",
            service("LoadBalancer", &[(27443, 0)], None),
            "1",
            "1",
        ),
        (
            "loadbalancer_2_ports",
            service("LoadBalancer", &two, None),
            "2",
            "1",
        ),
        ("clusterip", service("ClusterIP", &[], None), "0", "0"),
        (
            "nodeports",
            service("NodePort", &[(27443, 0)], None),
            "1",
            "0",
        ),
        ("multi-nodeports", service("NodePort", &two, None), "2", "0"),
        (
            "nodeports-disabled",
            service("LoadBalancer", &two, Some(false)),
            "0",
            "1",
        ),
        (
            "nodeports-default-enabled",
            service("LoadBalancer", &explicit, None),
            "2",
            "1",
        ),
        (
            "nodeports-explicitly-enabled",
            service("LoadBalancer", &two, Some(true)),
            "2",
            "1",
        ),
        (
            "nodeports-disabled-but-specified",
            service("LoadBalancer", &explicit, Some(false)),
            "2",
            "1",
        ),
    ];
    for (name, svc, node_ports, load_balancers) in rows {
        assert_eq!(
            strings(&service_usage(&svc)),
            strings(&list(&[
                ("count/services", "1"),
                ("services", "1"),
                ("services.loadbalancers", load_balancers),
                ("services.nodeports", node_ports),
            ])),
            "{name}"
        );
    }
}

fn claim(request: &str, class: Option<&str>, allocated: Option<&str>) -> PersistentVolumeClaim {
    let mut pvc = PersistentVolumeClaim::default();
    pvc.spec.resources.requests = Some(list(&[("storage", request)]));
    pvc.spec.storage_class_name = class.map(str::to_owned);
    pvc.status.allocated_resources = allocated.map(|a| list(&[("storage", a)]));
    pvc
}

#[test]
fn test_persistent_volume_claim_evaluator_usage() {
    const GOLD_STORAGE: &str = "gold.storageclass.storage.k8s.io/requests.storage";
    const GOLD_CLAIMS: &str = "gold.storageclass.storage.k8s.io/persistentvolumeclaims";
    let plain = |storage| {
        list(&[
            ("count/persistentvolumeclaims", "1"),
            ("persistentvolumeclaims", "1"),
            ("requests.storage", storage),
        ])
    };
    let gold = |storage| {
        let mut l = plain(storage);
        l.insert(GOLD_STORAGE.to_owned(), q(storage));
        l.insert(GOLD_CLAIMS.to_owned(), q("1"));
        l
    };
    let rows = [
        ("pvc-usage", claim("10Gi", None, None), plain("10Gi")),
        (
            "pvc-usage-by-class",
            claim("10Gi", Some("gold"), None),
            gold("10Gi"),
        ),
        // 1001m -> 2
        ("pvc-usage-rounded", claim("1001m", None, None), plain("2")),
        (
            "pvc-usage-by-class-rounded",
            claim("1001m", Some("gold"), None),
            gold("2"),
        ),
        (
            "pvc-usage-higher-allocated-resource",
            claim("5G", None, Some("10G")),
            plain("10G"),
        ),
        (
            "pvc-usage-lower-allocated-resource",
            claim("10G", None, Some("5G")),
            plain("10G"),
        ),
    ];
    for (name, pvc, want) in rows {
        assert_eq!(strings(&claim_usage(&pvc)), strings(&want), "{name}");
    }
    // The beta annotation wins over `spec.storageClassName`.
    let mut annotated = claim("1Gi", Some("gold"), None);
    annotated.metadata.annotations = Some(BTreeMap::from([(
        "volume.beta.kubernetes.io/storage-class".to_owned(),
        "silver".to_owned(),
    )]));
    assert!(
        claim_usage(&annotated).contains_key("silver.storageclass.storage.k8s.io/requests.storage")
    );
}

fn resources(requests: &[(&str, &str)], limits: &[(&str, &str)]) -> ResourceRequirements {
    ResourceRequirements {
        requests: Some(list(requests)),
        limits: Some(list(limits)),
        ..Default::default()
    }
}

fn with_resources(requests: &[(&str, &str)], limits: &[(&str, &str)]) -> Container {
    Container {
        resources: resources(requests, limits),
        ..Default::default()
    }
}

#[test]
fn test_pod_evaluator_usage() {
    const DONGLE: &str = "example.com/dongle";
    // "init container maximums override sum of containers".
    let mut p = Pod::default();
    p.spec.init_containers = vec![
        with_resources(
            &[("cpu", "4"), ("memory", "100M"), (DONGLE, "4")],
            &[("cpu", "8"), ("memory", "200M"), (DONGLE, "4")],
        ),
        with_resources(
            &[("cpu", "1"), ("memory", "50M"), (DONGLE, "2")],
            &[("cpu", "2"), ("memory", "100M"), (DONGLE, "2")],
        ),
    ];
    p.spec.containers = Some(vec![
        with_resources(
            &[("cpu", "1"), ("memory", "50M"), (DONGLE, "1")],
            &[("cpu", "2"), ("memory", "100M"), (DONGLE, "1")],
        ),
        with_resources(
            &[("cpu", "2"), ("memory", "25M"), (DONGLE, "2")],
            &[("cpu", "5"), ("memory", "50M"), (DONGLE, "2")],
        ),
    ]);
    let maximums = list(&[
        ("count/pods", "1"),
        ("cpu", "4"),
        ("limits.cpu", "8"),
        ("limits.memory", "200M"),
        ("memory", "100M"),
        ("pods", "1"),
        ("requests.cpu", "4"),
        ("requests.example.com/dongle", "4"),
        ("requests.memory", "100M"),
    ]);
    assert_eq!(strings(&pod_usage(&p, NOW)), strings(&maximums));

    // A restartable init container (sidecar) adds to the app containers.
    let mut sidecar = p.clone();
    sidecar.spec.init_containers = vec![Container {
        restart_policy: Some("Always".to_owned()),
        ..with_resources(&[("cpu", "1")], &[])
    }];
    assert_eq!(pod_usage(&sidecar, NOW).get("requests.cpu"), Some(&q("4")));

    // "terminated generic count still appears".
    let mut done = p.clone();
    done.status.phase = "Succeeded".to_owned();
    assert_eq!(
        strings(&pod_usage(&done, NOW)),
        strings(&list(&[("count/pods", "1")]))
    );

    // "pod deletion timestamp exceeded" / "not exceeded".
    let mut terminating = p.clone();
    terminating.metadata.deletion_timestamp = Some(Time::from_unix_seconds(NOW - 31));
    terminating.metadata.deletion_grace_period_seconds = Some(30);
    assert!(!quota_v1_pod(&terminating, NOW));
    assert_eq!(pod_usage(&terminating, NOW).len(), 1);
    terminating.metadata.deletion_timestamp = Some(Time::from_unix_seconds(NOW - 30));
    assert!(quota_v1_pod(&terminating, NOW));
    assert_eq!(strings(&pod_usage(&terminating, NOW)), strings(&maximums));

    // "count pod overhead as usage": added to requests, and to a limit
    // only where one is set.
    let mut overhead = Pod::default();
    overhead.spec.containers = Some(vec![with_resources(
        &[("cpu", "1"), ("memory", "1Gi")],
        &[("cpu", "2")],
    )]);
    overhead.spec.overhead = Some(list(&[("cpu", "1"), ("memory", "1Gi")]));
    let usage = pod_usage(&overhead, NOW);
    assert_eq!(usage.get("requests.cpu"), Some(&q("2")));
    assert_eq!(usage.get("limits.cpu"), Some(&q("3")));
    assert_eq!(usage.get("requests.memory"), Some(&q("2Gi")));
    assert_eq!(usage.get("limits.memory"), None);

    // "pod-level CPU": pod-level resources replace the container sum.
    let mut pod_level = overhead.clone();
    pod_level.spec.overhead = None;
    pod_level.spec.resources = Some(Box::new(resources(&[("cpu", "500m")], &[("cpu", "5")])));
    let usage = pod_usage(&pod_level, NOW);
    assert_eq!(usage.get("requests.cpu"), Some(&q("500m")));
    assert_eq!(usage.get("limits.cpu"), Some(&q("5")));
    assert_eq!(usage.get("requests.memory"), Some(&q("1Gi")));

    // "verify Max(Container.Spec.Requests, ContainerStatus.Resources)":
    // an in-place resize charges the larger of desired and actual, unless
    // the resize is infeasible (then only what is actuated counts).
    let mut resized = Pod::default();
    resized.spec.containers = Some(vec![Container {
        name: "c".to_owned(),
        ..with_resources(&[("cpu", "2")], &[("cpu", "4")])
    }]);
    resized.status.container_statuses = vec![ContainerStatus {
        name: "c".to_owned(),
        resources: Some(Box::new(resources(&[("cpu", "1")], &[("cpu", "2")]))),
        ..Default::default()
    }];
    let usage = pod_usage(&resized, NOW);
    assert_eq!(usage.get("requests.cpu"), Some(&q("2")));
    assert_eq!(usage.get("limits.cpu"), Some(&q("4")));
    resized.status.conditions = vec![PodCondition {
        type_: "PodResizePending".to_owned(),
        reason: "Infeasible".to_owned(),
        ..Default::default()
    }];
    let usage = pod_usage(&resized, NOW);
    assert_eq!(usage.get("requests.cpu"), Some(&q("1")));
    assert_eq!(usage.get("limits.cpu"), Some(&q("2")));
}

#[test]
fn test_pod_evaluator_matching_scopes() {
    let scope = |name: &str| ScopedResourceSelectorRequirement {
        scope_name: name.to_owned(),
        operator: "Exists".to_owned(),
        values: Vec::new(),
    };
    let matches = |name: &str, pod: &Pod| pod_matches_scope(&scope(name), pod).unwrap();

    // "EmptyPod": best effort, not terminating.
    let empty = Pod::default();
    assert!(matches("BestEffort", &empty) && matches("NotTerminating", &empty));
    assert!(!matches("Terminating", &empty) && !matches("PriorityClass", &empty));
    assert!(!matches("CrossNamespacePodAffinity", &empty));
    assert!(!matches("NoSuchScope", &empty));

    // "Terminating".
    let mut deadline = Pod::default();
    deadline.spec.active_deadline_seconds = Some(1);
    assert!(matches("Terminating", &deadline) && !matches("NotTerminating", &deadline));

    // "NotBestEffort": the persisted class wins when the status has one.
    let burstable = pod("p", "Running", "1", "", "");
    assert!(matches("NotBestEffort", &burstable) && !is_best_effort(&burstable));
    let mut persisted = burstable.clone();
    persisted.status.qos_class = "BestEffort".to_owned();
    assert!(is_best_effort(&persisted));

    // "PriorityClass".
    let high = pod("p", "Running", "", "", "high");
    assert!(matches("PriorityClass", &high));
    let invalid = ScopedResourceSelectorRequirement {
        scope_name: "PriorityClass".to_owned(),
        operator: "In".to_owned(),
        values: Vec::new(),
    };
    assert!(pod_matches_scope(&invalid, &high).is_err());

    // "CrossNamespaceRequiredAffinity".
    let mut affine = Pod::default();
    affine.spec.affinity = Some(Box::new(Affinity {
        pod_affinity: Some(Box::new(PodAffinity {
            required_during_scheduling_ignored_during_execution: vec![PodAffinityTerm {
                namespaces: vec!["ns1".to_owned()],
                ..Default::default()
            }],
            ..Default::default()
        })),
        ..Default::default()
    }));
    assert!(matches("CrossNamespacePodAffinity", &affine));
}

/// R2 P2-2: PVC quota usage evaluates `VolumeAttributesClass` scope across
/// requested, current, and modification-target classes.
#[tokio::test]
async fn r2_p2_2_pvc_volume_attributes_class_scope() {
    use super::evaluator::claim_matches_scope;
    use rk_api_core::ModifyVolumeStatus;

    let req = |op: &str, vals: &[&str]| ScopedResourceSelectorRequirement {
        scope_name: "VolumeAttributesClass".to_owned(),
        operator: op.to_owned(),
        values: vals.iter().map(|s| (*s).to_owned()).collect(),
    };
    let mut pvc = PersistentVolumeClaim::default();
    pvc.metadata.name = "c1".to_owned();
    pvc.metadata.namespace = "ns".to_owned();
    pvc.spec.resources = rk_api_core::VolumeResourceRequirements {
        requests: Some(ResourceList::from([("storage".to_owned(), q("5Gi"))])),
        ..Default::default()
    };
    // No VAC set.
    assert!(!claim_matches_scope(&req("Exists", &[]), &pvc).unwrap());
    assert!(claim_matches_scope(&req("DoesNotExist", &[]), &pvc).unwrap());
    assert!(!claim_matches_scope(&req("In", &["gold"]), &pvc).unwrap());
    assert!(claim_matches_scope(&req("NotIn", &["gold"]), &pvc).unwrap());

    // Requested class.
    pvc.spec.volume_attributes_class_name = Some("gold".to_owned());
    assert!(claim_matches_scope(&req("Exists", &[]), &pvc).unwrap());
    assert!(claim_matches_scope(&req("In", &["gold"]), &pvc).unwrap());
    assert!(!claim_matches_scope(&req("NotIn", &["gold"]), &pvc).unwrap());

    // Current class (status) & modification target class.
    let mut pvc_cur = PersistentVolumeClaim::default();
    pvc_cur.status.current_volume_attributes_class_name = Some("silver".to_owned());
    assert!(claim_matches_scope(&req("In", &["silver"]), &pvc_cur).unwrap());

    let mut pvc_mod = PersistentVolumeClaim::default();
    pvc_mod.status.modify_volume_status = Some(Box::new(ModifyVolumeStatus {
        target_volume_attributes_class_name: "platinum".to_owned(),
        status: "InProgress".to_owned(),
    }));
    assert!(claim_matches_scope(&req("In", &["platinum"]), &pvc_mod).unwrap());

    // End-to-end calculate_usage charges matching PVC under VolumeAttributesClass scope.
    let source = Fake {
        claims: Some(vec![pvc]),
        ..Fake::default()
    };
    let mut quota = ResourceQuota::default();
    quota.metadata.namespace = "ns".to_owned();
    quota.spec.scope_selector = Some(Box::new(ScopeSelector {
        match_expressions: vec![req("In", &["gold"])],
    }));
    let hard = ResourceList::from([
        ("persistentvolumeclaims".to_owned(), q("5")),
        ("requests.storage".to_owned(), q("20Gi")),
    ]);
    let (used, errs) = calculate_usage(&source, &quota, &hard, 0).await;
    assert!(errs.is_empty(), "{errs:?}");
    assert_eq!(used.get("persistentvolumeclaims"), Some(&q("1")));
    assert_eq!(used.get("requests.storage"), Some(&q("5Gi")));
}

/// R3b P2-1: a PVC update that changes ONLY its referenced
/// `VolumeAttributesClass` (`spec.volumeAttributesClassName`,
/// `status.currentVolumeAttributesClassName`, or
/// `status.modifyVolumeStatus.targetVolumeAttributesClassName`) leaves
/// `claim_usage` equal, yet MUST trigger immediate quota recalculation.
#[test]
fn r3b_p2_1_pvc_volume_attributes_class_only_update_triggers_quota_recalc() {
    use rk_api_core::ModifyVolumeStatus;

    let mut base = claim("5Gi", Some("fast"), None);
    base.metadata.name = "pvc-vac".to_owned();
    base.metadata.namespace = "ns".to_owned();
    base.spec.volume_attributes_class_name = Some("silver".to_owned());

    // 1. Changing ONLY `spec.volumeAttributesClassName` ("silver" -> "gold").
    let mut spec_changed = base.clone();
    spec_changed.spec.volume_attributes_class_name = Some("gold".to_owned());
    assert_eq!(claim_usage(&base), claim_usage(&spec_changed));
    assert!(
        claim_update_affects_quota(&base, &spec_changed),
        "spec.volumeAttributesClassName change must trigger quota recalculation"
    );

    // 2. Changing ONLY `status.currentVolumeAttributesClassName`.
    let mut cur_changed = base.clone();
    cur_changed.status.current_volume_attributes_class_name = Some("gold".to_owned());
    assert_eq!(claim_usage(&base), claim_usage(&cur_changed));
    assert!(
        claim_update_affects_quota(&base, &cur_changed),
        "status.currentVolumeAttributesClassName change must trigger quota recalculation"
    );

    // 3. Changing ONLY `status.modifyVolumeStatus.targetVolumeAttributesClassName`.
    let mut target_changed = base.clone();
    target_changed.status.modify_volume_status = Some(Box::new(ModifyVolumeStatus {
        target_volume_attributes_class_name: "platinum".to_owned(),
        status: "InProgress".to_owned(),
    }));
    assert_eq!(claim_usage(&base), claim_usage(&target_changed));
    assert!(
        claim_update_affects_quota(&base, &target_changed),
        "status.modifyVolumeStatus target VAC change must trigger quota recalculation"
    );

    // 4. Same VAC set in different field slots (e.g. spec="silver", current="gold"
    //    vs spec="gold", current="silver") or unrelated metadata change -> no-op.
    let mut same_set_a = base.clone();
    same_set_a.status.current_volume_attributes_class_name = Some("gold".to_owned());
    let mut same_set_b = base.clone();
    same_set_b.spec.volume_attributes_class_name = Some("gold".to_owned());
    same_set_b.status.current_volume_attributes_class_name = Some("silver".to_owned());
    assert!(!claim_update_affects_quota(&same_set_a, &same_set_b));

    let mut unrelated = base.clone();
    unrelated.status.phase = "Bound".to_owned();
    assert!(!claim_update_affects_quota(&base, &unrelated));
}

/// A status-only update (client `PATCH .../status`) that makes `status.hard`
/// diverge from `spec.hard` must enqueue the quota at once (not wait for the
/// 5 min resync); the controller's own steady-state status write
/// (`status.hard == spec.hard`) and unrelated updates must not.
#[test]
fn status_only_update_with_diverged_hard_enqueues_quota() {
    let mut synced = quota(&COMPUTE);
    synced.status.hard = Some(list(&COMPUTE));
    synced.status.used = Some(list(&[("cpu", "0"), ("memory", "0"), ("pods", "0")]));

    // Diverged status.hard via a status-only patch: spec unchanged.
    let mut patched = synced.clone();
    patched.status.hard = Some(list(&[("cpu", "1"), ("memory", "1Gi"), ("pods", "1")]));
    assert_eq!(synced.spec.hard, patched.spec.hard);
    assert!(quota_update_needs_sync(&synced, &patched));
    // status.hard cleared entirely also diverges.
    let mut cleared = synced.clone();
    cleared.status.hard = None;
    assert!(quota_update_needs_sync(&synced, &cleared));

    // The controller's own repair write (status.hard back to spec.hard, new
    // usage) is steady state: no re-enqueue loop.
    let mut repaired = synced.clone();
    repaired.status.used = Some(list(&[("cpu", "1"), ("memory", "0"), ("pods", "1")]));
    assert!(!quota_update_needs_sync(&patched, &synced));
    assert!(!quota_update_needs_sync(&synced, &repaired));
    let mut relabelled = synced.clone();
    relabelled.metadata.labels = Some(BTreeMap::from([("a".to_owned(), "b".to_owned())]));
    assert!(!quota_update_needs_sync(&synced, &relabelled));

    // A spec.hard change still enqueues (upstream `UpdateFunc`).
    let mut respec = synced.clone();
    respec.spec.hard = Some(list(&[("pods", "9")]));
    assert!(quota_update_needs_sync(&synced, &respec));
}
