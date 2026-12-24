//! Pod-level resource helpers (KEP-2837 / `InPlacePodLevelResourcesVerticalScaling`)
//! and Linux `oom_score_adj` computation (upstream `pkg/kubelet/qos/policy.go`).

use std::collections::BTreeMap;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;

use crate::allocation::ContainerAlloc;
use crate::error::Result;
use crate::eviction::{PodSource, is_critical_pod_with_source};
use crate::lifecycle::requirements_limits;
use crate::runtime::ResourceLimits;
use crate::status::{is_sidecar, qos_class};

fn is_supported_pod_level_resource(name: &str) -> bool {
    name == "cpu" || name == "memory" || name.starts_with("hugepages-")
}

/// Upstream `component-helpers/resource.IsPodLevelResourcesSet`.
#[must_use]
pub fn is_pod_level_resources_set(pod: &v1::Pod) -> bool {
    is_pod_level_requirements_set(pod.spec.resources.as_deref())
}

/// Like [`is_pod_level_resources_set`], taking `spec.resources` directly.
#[must_use]
pub fn is_pod_level_requirements_set(r: Option<&v1::ResourceRequirements>) -> bool {
    let Some(r) = r else {
        return false;
    };
    r.requests
        .iter()
        .flatten()
        .chain(r.limits.iter().flatten())
        .any(|(k, _)| is_supported_pod_level_resource(k))
}

/// Upstream `component-helpers/resource.IsPodLevelRequestsSet`.
#[must_use]
pub fn is_pod_level_requests_set(pod: &v1::Pod) -> bool {
    pod.spec
        .resources
        .as_deref()
        .and_then(|r| r.requests.as_ref())
        .is_some_and(|m| m.keys().any(|k| is_supported_pod_level_resource(k)))
}

fn add_qty_map(dst: &mut BTreeMap<String, Quantity>, src: &BTreeMap<String, Quantity>) {
    for (k, v) in src {
        match dst.get_mut(k) {
            Some(cur) => {
                if let Some(sum) = cur.checked_add(v) {
                    *cur = sum;
                }
            }
            None => {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
}

fn max_qty_map(dst: &mut BTreeMap<String, Quantity>, src: &BTreeMap<String, Quantity>) {
    for (k, v) in src {
        match dst.get_mut(k) {
            Some(cur) if *cur >= *v => {}
            Some(cur) => *cur = v.clone(),
            None => {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
}

/// Upstream `component-helpers/resource.AggregateContainerRequests` for
/// memory (bytes), used by `remainingPodMemReqPerContainer` in OOM score
/// adjustment.
#[must_use]
pub fn aggregate_container_memory_requests(pod: &v1::Pod) -> i64 {
    let mem_of = |c: &v1::Container| {
        c.resources
            .requests
            .as_ref()
            .and_then(|m| m.get("memory"))
            .and_then(Quantity::as_bytes_i64)
            .unwrap_or(0)
            .max(0)
    };
    let mut mem = 0i64;
    for c in pod.spec.containers.iter().flatten() {
        mem = mem.saturating_add(mem_of(c));
    }
    let (mut side, mut init_max) = (0i64, 0i64);
    for c in &pod.spec.init_containers {
        let cm = mem_of(c);
        if is_sidecar(c) {
            side = side.saturating_add(cm);
            init_max = init_max.max(side);
        } else {
            init_max = init_max.max(cm.saturating_add(side));
        }
    }
    mem.saturating_add(side).max(init_max)
}

/// The containers' `of` lists combined for the pod (KEP-753: sidecars run
/// next to everything started after them).
fn aggregate_containers(
    pod: &v1::Pod,
    of: fn(&v1::ResourceRequirements) -> Option<&BTreeMap<String, Quantity>>,
) -> BTreeMap<String, Quantity> {
    let mut sum: BTreeMap<String, Quantity> = BTreeMap::new();
    for c in pod.spec.containers.iter().flatten() {
        if let Some(m) = of(&c.resources) {
            add_qty_map(&mut sum, m);
        }
    }
    let mut sidecars: BTreeMap<String, Quantity> = BTreeMap::new();
    let mut init_max: BTreeMap<String, Quantity> = BTreeMap::new();
    for c in &pod.spec.init_containers {
        if is_sidecar(c) {
            if let Some(m) = of(&c.resources) {
                add_qty_map(&mut sum, m);
                add_qty_map(&mut sidecars, m);
            }
            max_qty_map(&mut init_max, &sidecars);
        } else {
            let mut combined = sidecars.clone();
            if let Some(m) = of(&c.resources) {
                add_qty_map(&mut combined, m);
            }
            max_qty_map(&mut init_max, &combined);
        }
    }
    max_qty_map(&mut sum, &init_max);
    sum
}

/// Upstream v1.38 `component-helpers/resource.PodLimits`: cpu / memory are
/// left out unless every init and app container sets a non-zero limit (one
/// without is unlimited, and so is the pod); `spec.resources.limits` replace
/// the containers' ones; overhead is added to every non-zero limit.
#[must_use]
pub fn pod_limits_list(pod: &v1::Pod) -> BTreeMap<String, Quantity> {
    let mut limits = aggregate_containers(pod, |r| r.limits.as_ref());
    for name in ["cpu", "memory"] {
        let all_set = pod
            .spec
            .init_containers
            .iter()
            .chain(pod.spec.containers.iter().flatten())
            .all(|c| {
                let limit = c.resources.limits.as_ref().and_then(|m| m.get(name));
                limit.is_some_and(|q| !q.is_zero())
            });
        if !all_set {
            limits.remove(name);
        }
    }
    let pod_level = pod.spec.resources.as_deref();
    for (k, v) in pod_level
        .and_then(|r| r.limits.as_ref())
        .into_iter()
        .flatten()
    {
        if is_supported_pod_level_resource(k) {
            limits.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in pod.spec.overhead.iter().flatten() {
        if let Some(sum) = limits
            .get(k)
            .filter(|cur| !cur.is_zero())
            .and_then(|cur| cur.checked_add(v))
        {
            limits.insert(k.clone(), sum);
        }
    }
    limits
}

/// Upstream `component-helpers/resource.PodRequests` as a `ResourceList`
/// (`Pod.status.allocatedResources` under
/// `InPlacePodLevelResourcesVerticalScaling`, preserving exact pod-level
/// `Quantity` formatting and `omitempty` → `None` when empty).
#[must_use]
pub fn pod_requests_list(pod: &v1::Pod) -> Option<BTreeMap<String, Quantity>> {
    let mut reqs = aggregate_containers(pod, |r| r.requests.as_ref());
    if is_pod_level_requests_set(pod) {
        if let Some(m) = pod
            .spec
            .resources
            .as_deref()
            .and_then(|r| r.requests.as_ref())
        {
            for (k, v) in m {
                if is_supported_pod_level_resource(k) {
                    reqs.insert(k.clone(), v.clone());
                }
            }
        }
    }
    if let Some(o) = pod.spec.overhead.as_ref() {
        add_qty_map(&mut reqs, o);
    }
    (!reqs.is_empty()).then_some(reqs)
}

/// `Pod.status.resources` of a pod with `spec.resources` (upstream v1.38
/// `getEffectiveAllocatedResources`): what the whole pod may use, i.e. the
/// containers' aggregate where `spec.resources` is silent, overhead included.
/// `actuated` are the pod-level resources its cgroup has now: those that
/// differ from the `allocated` ones (a resize in progress) are reported as
/// they are. `None` for a pod that has no cgroup (any more).
#[must_use]
pub fn effective_pod_resources(
    pod: &v1::Pod,
    allocated: Option<&ContainerAlloc>,
    actuated: Option<&ContainerAlloc>,
) -> v1::ResourceRequirements {
    let limits = pod_limits_list(pod);
    let mut r = v1::ResourceRequirements {
        requests: pod_requests_list(pod),
        limits: (!limits.is_empty()).then_some(limits),
        ..v1::ResourceRequirements::default()
    };
    if let (Some(want), Some(now)) = (allocated, actuated) {
        let mut shown = ContainerAlloc::of(&r);
        if !want.same_cpu(now) {
            shown.cpu_request.clone_from(&now.cpu_request);
            shown.cpu_limit.clone_from(&now.cpu_limit);
        }
        if !want.same_memory(now) {
            shown.memory_request.clone_from(&now.memory_request);
            shown.memory_limit.clone_from(&now.memory_limit);
        }
        shown.apply(&mut r);
    }
    r
}

/// cgroup limits for one container, inheriting `pod_resources.limits.{cpu,memory}`
/// when the container-level limit is absent or zero (upstream
/// `kuberuntime_container_linux.go` `getCPULimit` / `getMemoryLimit` +
/// `generateLinuxContainerResources` under `PodLevelResources`).
///
/// # Errors
/// Any present `cpu` / `memory` quantity is unrepresentable or overflows cgroup units.
pub fn container_resource_limits(
    c: &v1::Container,
    pod_resources: Option<&v1::ResourceRequirements>,
) -> Result<ResourceLimits> {
    if !is_pod_level_requirements_set(pod_resources) {
        return requirements_limits(&c.resources);
    }
    let Some(pod_lim) = pod_resources.and_then(|r| r.limits.as_ref()) else {
        return requirements_limits(&c.resources);
    };
    let mut eff = c.resources.clone();
    for key in ["cpu", "memory"] {
        let ctr_is_unset = eff
            .limits
            .as_ref()
            .and_then(|m| m.get(key))
            .is_none_or(Quantity::is_zero);
        if ctr_is_unset {
            if let Some(pq) = pod_lim.get(key) {
                eff.limits
                    .get_or_insert_with(BTreeMap::new)
                    .insert(key.to_owned(), pq.clone());
            }
        }
    }
    requirements_limits(&eff)
}

/// Aggregated pod-level cgroup target as a [`ContainerAlloc`] for a
/// `Guaranteed` QoS pod that specifies only container-level resources
/// (`!is_pod_level_resources_set(pod)`), matching upstream
/// `pod_container_manager_linux.go:ResourceConfigForPod`.
#[must_use]
pub fn guaranteed_pod_cgroup_alloc(pod: &v1::Pod) -> Option<ContainerAlloc> {
    if is_pod_level_resources_set(pod) || qos_class(pod) != "Guaranteed" {
        return None;
    }
    let mut lims = aggregate_containers(pod, |r| r.limits.as_ref());
    if let Some(o) = pod.spec.overhead.as_ref() {
        add_qty_map(&mut lims, o);
    }
    let reqs = v1::ResourceRequirements {
        limits: Some(lims.clone()),
        requests: Some(lims),
        ..v1::ResourceRequirements::default()
    };
    let a = ContainerAlloc::of(&reqs);
    (!a.is_empty()).then_some(a)
}

/// Effective pod-level parent cgroup target derived strictly from the accepted
/// allocation: explicit `pod_alloc` (`spec.resources`) when present, else the
/// implicit `Guaranteed` pod container-limit aggregation of `pod` (which is
/// already projected from the accepted container allocations).
#[must_use]
pub fn effective_pod_cgroup_alloc(
    pod: &v1::Pod,
    pod_alloc: Option<&ContainerAlloc>,
) -> Option<ContainerAlloc> {
    if let Some(pa) = pod_alloc {
        return Some(pa.clone());
    }
    guaranteed_pod_cgroup_alloc(pod)
}

/// Aggregated pod-level cgroup limits for a `Guaranteed` QoS pod that specifies
/// only container-level resources (`!is_pod_level_resources_set(pod)`), matching
/// upstream `pod_container_manager_linux.go:ResourceConfigForPod`.
#[must_use]
pub fn guaranteed_pod_cgroup_limits(pod: &v1::Pod) -> Option<ResourceLimits> {
    let a = guaranteed_pod_cgroup_alloc(pod)?;
    crate::lifecycle::pod_resource_limits(&a.requirements()).ok()
}

/// Upstream `pkg/kubelet/qos/policy.go` `GetContainerOOMScoreAdjust` (v1.37,
/// `PodLevelResources` enabled).
///
/// `memory_capacity` is the node's memory capacity in bytes
/// (`Node.status.capacity["memory"]`). `pod` should already be projected with
/// the container's and pod's accepted allocations.
#[must_use]
pub fn container_oom_score_adj(
    pod: &v1::Pod,
    container: &v1::Container,
    source: PodSource,
    memory_capacity: i64,
) -> i32 {
    const GUARANTEED: i32 = -997;
    const BEST_EFFORT: i32 = 1000;
    const MIN_BURSTABLE: i32 = 1000 + GUARANTEED; // 3

    let is_node_critical = matches!(source, PodSource::Static | PodSource::Mirror)
        || (is_critical_pod_with_source(pod, source)
            && pod.spec.priority_class_name == "system-node-critical");
    if is_node_critical {
        return GUARANTEED;
    }
    match qos_class(pod) {
        "Guaranteed" => return GUARANTEED,
        "BestEffort" => return BEST_EFFORT,
        _ => {}
    }
    if memory_capacity <= 0 {
        return BEST_EFFORT - 1;
    }
    let cap = i128::from(memory_capacity);
    let score_for = |mem_req: i64| -> i32 {
        let delta = (1000_i128 * i128::from(mem_req.max(0))) / cap;
        let raw = 1000_i128 - delta;
        i32::try_from(raw.clamp(i128::from(i32::MIN), i128::from(i32::MAX))).unwrap_or(BEST_EFFORT)
    };
    let mem_req_of = |c: &v1::Container| -> i64 {
        c.resources
            .requests
            .as_ref()
            .and_then(|m| m.get("memory"))
            .and_then(Quantity::as_bytes_i64)
            .unwrap_or(0)
            .max(0)
    };
    let remaining_per_ctr = if is_pod_level_requests_set(pod) {
        let pod_mem = pod
            .spec
            .resources
            .as_deref()
            .and_then(|r| r.requests.as_ref())
            .and_then(|m| m.get("memory"))
            .and_then(Quantity::as_bytes_i64)
            .unwrap_or(0)
            .max(0);
        let num_ctrs = pod
            .spec
            .containers
            .as_deref()
            .map_or(0, <[v1::Container]>::len)
            + pod.spec.init_containers.len();
        if pod_mem > 0 && num_ctrs > 0 {
            let aggr = aggregate_container_memory_requests(pod);
            let denom = i64::try_from(num_ctrs).unwrap_or(i64::MAX);
            pod_mem.saturating_sub(aggr).max(0) / denom
        } else {
            0
        }
    } else {
        0
    };
    let mut score = score_for(mem_req_of(container).saturating_add(remaining_per_ctr));
    let is_sc = is_sidecar(container)
        && pod
            .spec
            .init_containers
            .iter()
            .any(|ic| ic.name == container.name);
    if is_sc {
        if let Some(min_mem) = pod.spec.containers.iter().flatten().map(mem_req_of).min() {
            let min_score = score_for(min_mem.saturating_add(remaining_per_ctr));
            if score > min_score {
                score = min_score;
            }
        }
    }
    if score < MIN_BURSTABLE {
        MIN_BURSTABLE
    } else if score == BEST_EFFORT {
        BEST_EFFORT - 1
    } else {
        score
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &str) -> Quantity {
        Quantity::parse(s).unwrap()
    }

    fn ctr(name: &str, cpu: &str, mem: &str) -> v1::Container {
        let rl = Some(BTreeMap::from([
            ("cpu".to_owned(), q(cpu)),
            ("memory".to_owned(), q(mem)),
        ]));
        v1::Container {
            name: name.to_owned(),
            resources: v1::ResourceRequirements {
                requests: rl.clone(),
                limits: rl,
                ..v1::ResourceRequirements::default()
            },
            ..v1::Container::default()
        }
    }

    /// Upstream v1.38 `TestPodLimits` (`PodLevelResourcesFixInitContainerLimits`).
    #[test]
    fn pod_limits_list_omits_a_limit_some_container_does_not_set() {
        let mut p = v1::Pod::default();
        p.spec.containers = Some(vec![ctr("a", "1", "100Mi"), ctr("b", "2", "50Mi")]);
        p.spec.init_containers = vec![ctr("init", "4", "20Mi")];
        let limits = |p: &v1::Pod| -> Vec<(String, String)> {
            pod_limits_list(p)
                .into_iter()
                .map(|(k, v)| (k, v.as_str().to_owned()))
                .collect()
        };
        let pair = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        assert_eq!(limits(&p), [pair("cpu", "4"), pair("memory", "150Mi")]);

        p.spec.overhead = Some(BTreeMap::from([
            ("cpu".to_owned(), q("1")),
            ("memory".to_owned(), q("50Mi")),
        ]));
        assert_eq!(limits(&p), [pair("cpu", "5"), pair("memory", "200Mi")]);

        // An init container without a cpu limit and one with `0` memory.
        p.spec.init_containers = vec![ctr("init", "4", "0")];
        if let Some(l) = p.spec.init_containers[0].resources.limits.as_mut() {
            l.remove("cpu");
        }
        assert_eq!(limits(&p), []);

        p.spec.resources = Some(Box::new(v1::ResourceRequirements {
            limits: Some(BTreeMap::from([("memory".to_owned(), q("1Gi"))])),
            ..v1::ResourceRequirements::default()
        }));
        assert_eq!(limits(&p), [pair("memory", "1074Mi")]);
    }

    /// Upstream v1.38 `TestConvertToAPIPodLevelResourcesStatus`.
    #[test]
    fn effective_pod_resources_fill_in_the_containers_and_show_a_resize() {
        let mut p = v1::Pod::default();
        p.spec.containers = Some(vec![ctr("a", "1", "100Mi")]);
        p.spec.resources = Some(Box::new(v1::ResourceRequirements {
            limits: Some(BTreeMap::from([("cpu".to_owned(), q("3"))])),
            ..v1::ResourceRequirements::default()
        }));
        let show = |r: &v1::ResourceRequirements| {
            let a = ContainerAlloc::of(r);
            [a.cpu_request, a.cpu_limit, a.memory_request, a.memory_limit]
                .map(|x| x.map(|x| x.as_str().to_owned()).unwrap_or_default())
        };
        let allocated = ContainerAlloc {
            cpu_limit: Some(q("3")),
            ..ContainerAlloc::default()
        };
        let settled = ["1", "3", "100Mi", "100Mi"];
        for actuated in [None, Some(&allocated)] {
            let r = effective_pod_resources(&p, Some(&allocated), actuated);
            assert_eq!(show(&r), settled);
        }
        let before = ContainerAlloc {
            cpu_request: Some(q("1")),
            cpu_limit: Some(q("2")),
            ..ContainerAlloc::default()
        };
        let r = effective_pod_resources(&p, Some(&allocated), Some(&before));
        assert_eq!(show(&r), ["1", "2", "100Mi", "100Mi"]);
    }

    #[test]
    fn pod_requests_list_handles_plr_override_and_aggregation() {
        let mut p = v1::Pod::default();
        p.spec.containers = Some(vec![ctr("c1", "25m", "30Mi")]);
        let mut sc = ctr("sc", "25m", "30Mi");
        sc.restart_policy = Some("Always".to_owned());
        p.spec.init_containers.push(sc);
        let got = pod_requests_list(&p).expect("non-empty requests");
        assert_eq!(got.get("cpu").map(Quantity::as_str), Some("50m"));
        assert_eq!(got.get("memory").map(Quantity::as_str), Some("60Mi"));

        p.spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: Some(BTreeMap::from([
                ("cpu".to_owned(), q("80m")),
                ("memory".to_owned(), q("95Mi")),
            ])),
            ..v1::ResourceRequirements::default()
        }));
        let got = pod_requests_list(&p).expect("pod-level requests");
        assert_eq!(got.get("cpu").map(Quantity::as_str), Some("80m"));
        assert_eq!(got.get("memory").map(Quantity::as_str), Some("95Mi"));

        let mut empty = v1::Pod::default();
        empty.spec.containers = Some(vec![v1::Container::default()]);
        assert_eq!(pod_requests_list(&empty), None);

        let mut g = v1::Pod::default();
        g.spec.containers = Some(vec![ctr("c1", "60m", "60Mi"), ctr("c2", "60m", "60Mi")]);
        let glim = guaranteed_pod_cgroup_limits(&g).expect("guaranteed pod cgroup limits");
        assert_eq!(glim.cpu_quota_us, 12_000);
        assert_eq!(glim.cpu_period_us, 100_000);
        assert_eq!(glim.memory_max, 120 * 1024 * 1024);

        let eff = effective_pod_cgroup_alloc(&g, None).expect("implicit guaranteed alloc");
        assert_eq!(eff.cpu_limit.as_ref().map(Quantity::as_str), Some("120m"));
        assert_eq!(
            eff.memory_limit.as_ref().map(Quantity::as_str),
            Some("120Mi")
        );

        let explicit = ContainerAlloc::of(&v1::ResourceRequirements {
            requests: Some(BTreeMap::from([("cpu".to_owned(), q("500m"))])),
            limits: Some(BTreeMap::from([("cpu".to_owned(), q("500m"))])),
            ..v1::ResourceRequirements::default()
        });
        let eff_explicit =
            effective_pod_cgroup_alloc(&g, Some(&explicit)).expect("explicit pod alloc wins");
        assert_eq!(
            eff_explicit.cpu_limit.as_ref().map(Quantity::as_str),
            Some("500m")
        );

        // Burstable pod without explicit spec.resources has no implicit parent cgroup target.
        let mut burstable = v1::Pod::default();
        let mut c = ctr("c1", "50m", "64Mi");
        c.resources
            .limits
            .as_mut()
            .unwrap()
            .insert("cpu".to_owned(), q("100m"));
        burstable.spec.containers = Some(vec![c]);
        assert!(effective_pod_cgroup_alloc(&burstable, None).is_none());
    }

    #[test]
    fn container_resource_limits_inherits_pod_level_limits() {
        let pod_res = v1::ResourceRequirements {
            requests: Some(BTreeMap::from([
                ("cpu".to_owned(), q("80m")),
                ("memory".to_owned(), q("95Mi")),
            ])),
            limits: Some(BTreeMap::from([
                ("cpu".to_owned(), q("80m")),
                ("memory".to_owned(), q("95Mi")),
            ])),
            ..v1::ResourceRequirements::default()
        };
        let empty = v1::Container::default();
        let lim = container_resource_limits(&empty, Some(&pod_res)).unwrap();
        assert_eq!(lim.cpu_quota_us, 8_000);
        assert_eq!(lim.cpu_period_us, 100_000);
        assert_eq!(lim.memory_max, 95 * 1024 * 1024);
        assert_eq!(lim.cpu_shares, 81);

        let mut partial = v1::Container::default();
        partial.resources.limits = Some(BTreeMap::from([("cpu".to_owned(), q("25m"))]));
        partial.resources.requests = Some(BTreeMap::from([("cpu".to_owned(), q("20m"))]));
        let lim = container_resource_limits(&partial, Some(&pod_res)).unwrap();
        assert_eq!(lim.cpu_quota_us, 2_500);
        assert_eq!(lim.memory_max, 95 * 1024 * 1024);
        assert_eq!(lim.cpu_shares, 20);

        let mut zero_lim = v1::Container::default();
        zero_lim.resources.limits = Some(BTreeMap::from([("memory".to_owned(), q("0"))]));
        let lim = container_resource_limits(&zero_lim, Some(&pod_res)).unwrap();
        assert_eq!(lim.memory_max, 95 * 1024 * 1024);
    }

    #[test]
    fn container_oom_score_adj_matches_upstream_qos_formula() {
        let src = PodSource::Api;
        let cap = 1000 * 1024 * 1024_i64;

        let c_be = v1::Container {
            name: "c1".to_owned(),
            ..v1::Container::default()
        };
        let mut be = v1::Pod::default();
        be.spec.containers = Some(vec![c_be.clone()]);
        assert_eq!(container_oom_score_adj(&be, &c_be, src, cap), 1000);

        let mut g = be;
        g.spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: Some(BTreeMap::from([
                ("cpu".to_owned(), q("80m")),
                ("memory".to_owned(), q("100Mi")),
            ])),
            limits: Some(BTreeMap::from([
                ("cpu".to_owned(), q("80m")),
                ("memory".to_owned(), q("100Mi")),
            ])),
            ..v1::ResourceRequirements::default()
        }));
        assert_eq!(container_oom_score_adj(&g, &c_be, src, cap), -997);

        let mut c_b = v1::Container {
            name: "c1".to_owned(),
            ..v1::Container::default()
        };
        c_b.resources.requests = Some(BTreeMap::from([("memory".to_owned(), q("100Mi"))]));
        let mut b = v1::Pod::default();
        b.spec.containers = Some(vec![c_b.clone()]);
        assert_eq!(container_oom_score_adj(&b, &c_b, src, cap), 900);

        let c_b2 = v1::Container {
            name: "c2".to_owned(),
            ..v1::Container::default()
        };
        b.spec.containers = Some(vec![c_b.clone(), c_b2.clone()]);
        b.spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: Some(BTreeMap::from([("memory".to_owned(), q("300Mi"))])),
            limits: Some(BTreeMap::from([("memory".to_owned(), q("500Mi"))])),
            ..v1::ResourceRequirements::default()
        }));
        assert_eq!(container_oom_score_adj(&b, &c_b, src, cap), 800);
        assert_eq!(container_oom_score_adj(&b, &c_b2, src, cap), 900);

        let mut c_full = v1::Container {
            name: "c1".to_owned(),
            ..v1::Container::default()
        };
        c_full.resources.requests = Some(BTreeMap::from([("memory".to_owned(), q("1000Mi"))]));
        let mut full = v1::Pod::default();
        full.spec.containers = Some(vec![c_full.clone()]);
        assert_eq!(container_oom_score_adj(&full, &c_full, src, cap), 3);

        let mut c_cpu = v1::Container {
            name: "c1".to_owned(),
            ..v1::Container::default()
        };
        c_cpu.resources.requests = Some(BTreeMap::from([("cpu".to_owned(), q("100m"))]));
        let mut cpu_only = v1::Pod::default();
        cpu_only.spec.containers = Some(vec![c_cpu.clone()]);
        assert_eq!(container_oom_score_adj(&cpu_only, &c_cpu, src, cap), 999);
    }
}
