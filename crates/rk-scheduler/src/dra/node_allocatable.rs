//! Node allocatable resources of allocated devices
//! (`DRANodeAllocatableResources`; upstream
//! `dynamicresources/nodeallocatabledynamicresources.go`).
//!
//! A device can stand for cpu, memory, ephemeral storage or hugepages of the
//! node (`nodeAllocatableResources[].mapping`), or cost some of them
//! (`overhead`). A pod that gets such a device uses these resources on top of
//! its own requests. The DRA Filter computes them per node from the devices it
//! picked, the kernel checks them against the node's free capacity
//! ([`rk_scheduler_core::NodeExtension::extra_requests`]), and `PreBind`
//! records them in `pod.status.extraNodeAllocatableResources`, from where the
//! kubelet and every later accounting of the pod read them.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use rk_api_core::core_v1::{
    Container, ContainerExtendedResourceRequest, ExtraNodeAllocatableResource, Pod,
};
use rk_api_meta::{Quantity, write_json_string};
use rk_api_resource::ResourceSlice;
use rk_api_resource::resource_v1::{Device, NodeAllocatableMapping};
use rk_scheduler_core::{
    ClusterSnapshot, DraAllocError, DraAllocatedDevice, DraClaimAllocation, DraNodeSolution,
    DraPodPreFilter, FailReason, NANO, NodeFeatures, NodeId, PodDraClaimRef, ResourceVec,
};

use super::{
    DraControllerState, DraFilter, create_extended_requests_and_mappings, nanos_quantity,
    resolve_claim_refs,
};

/// `v1.ResourceList`.
type Resources = BTreeMap<String, Quantity>;

const FEATURE_MISSING: &str = "node does not declare the DRAExtraNodeAllocatableResources \
     feature (requires a kubelet with the DRANodeAllocatableResources feature gate enabled)";

/// The `ResourceSlice`s with a device that has `nodeAllocatableResources`.
#[derive(Debug, Default)]
pub(super) struct NodeAllocatableSlices {
    /// Slice name -> pool name.
    pools: HashMap<String, String>,
    /// Pool name -> its slices.
    slices: HashMap<String, Vec<Arc<ResourceSlice>>>,
}

fn uses_node_allocatable(device: &Device) -> bool {
    device
        .node_allocatable_resources
        .as_ref()
        .is_some_and(|r| !r.is_empty())
}

impl NodeAllocatableSlices {
    pub(super) fn upsert(&mut self, slice: &Arc<ResourceSlice>) {
        self.remove(&slice.metadata.name);
        if slice.spec.devices.iter().any(uses_node_allocatable) {
            let pool = &slice.spec.pool.name;
            self.pools.insert(slice.metadata.name.clone(), pool.clone());
            self.slices
                .entry(pool.clone())
                .or_default()
                .push(Arc::clone(slice));
        }
    }

    pub(super) fn remove(&mut self, name: &str) {
        let Some(pool) = self.pools.remove(name) else {
            return;
        };
        if let Some(slices) = self.slices.get_mut(&pool) {
            slices.retain(|s| s.metadata.name != name);
            if slices.is_empty() {
                self.slices.remove(&pool);
            }
        }
    }

    /// The allocated device when it has node allocatable resources and counts
    /// (admin access uses no resources).
    fn device(&self, result: &DraAllocatedDevice) -> Option<&Device> {
        if result.admin_access {
            return None;
        }
        self.slices
            .get(&result.pool)?
            .iter()
            .filter(|s| s.spec.driver == result.driver)
            .flat_map(|s| s.spec.devices.iter().map(|d| (s.spec.pool.generation, d)))
            .filter(|(_, d)| d.name == result.device && uses_node_allocatable(d))
            .max_by_key(|(generation, _)| *generation)
            .map(|(_, d)| d)
    }

    /// `allocationHasNodeAllocatableMapping`.
    fn has_mapping(&self, alloc: &DraClaimAllocation) -> bool {
        alloc
            .results
            .iter()
            .filter_map(|r| self.device(r))
            .any(|d| {
                d.node_allocatable_resources
                    .iter()
                    .flat_map(BTreeMap::values)
                    .any(|r| r.mapping.is_some())
            })
    }
}

/// Why a pod cannot use its devices on a node.
enum Reject {
    /// `UnschedulableAndUnresolvable`.
    Unusable(String),
    /// `Error`: the whole cycle fails.
    Error(String),
}

impl From<String> for Reject {
    fn from(message: String) -> Self {
        Self::Error(message)
    }
}

/// What the devices picked on one node cost.
#[derive(Debug)]
struct NodeDemand {
    /// `status.extraNodeAllocatableResources`.
    entries: Vec<ExtraNodeAllocatableResource>,
    /// The part of them that comes on top of the pod's requests.
    requests: ResourceVec,
}

/// Node allocatable part of one pod's [`DraFilter`].
pub(super) struct NodeAllocatableFilter<'a> {
    pod: &'a Pod,
    claims: Vec<PodDraClaimRef>,
    extended: Vec<ContainerExtendedResourceRequest>,
    demands: BTreeMap<u32, NodeDemand>,
    failures: BTreeMap<u32, String>,
}

fn overflow(name: &str) -> String {
    format!("node allocatable amount of resource {name} is out of range")
}

fn add(total: &mut Resources, name: &str, more: &Quantity) -> Result<(), String> {
    let slot = total.entry(name.to_owned()).or_default();
    *slot = slot.checked_add(more).ok_or_else(|| overflow(name))?;
    Ok(())
}

fn add_all(total: &mut Resources, more: &Resources) -> Result<(), String> {
    more.iter().try_for_each(|(name, q)| add(total, name, q))
}

/// `maxResourceList`.
fn raise(total: &mut Resources, other: &Resources) {
    for (name, q) in other {
        if total.get(name).is_none_or(|cur| q > cur) {
            total.insert(name.clone(), q.clone());
        }
    }
}

/// `draapi.LookupByQualifiedName`.
fn lookup<T>(key: &str, driver: &str, get: impl Fn(&str) -> Option<T>) -> Option<T> {
    match key.split_once('/') {
        Some((domain, name)) if domain == driver => get(key).or_else(|| get(name)),
        Some(_) => get(key),
        None => get(&format!("{driver}/{key}")).or_else(|| get(key)),
    }
}

/// Product of two nano-unit amounts, rounded up.
fn mul_nanos(a: i128, b: i128) -> Option<i128> {
    let part = a.rem_euclid(NANO).checked_mul(b)?;
    let part = part.div_euclid(NANO) + i128::from(part.rem_euclid(NANO) != 0);
    a.div_euclid(NANO).checked_mul(b)?.checked_add(part)
}

/// The amount a device `mapping` adds, `None` when its capacity key is not
/// part of the allocation (`addDeviceMapping`).
fn mapped_amount(
    claim: &str,
    resource: &str,
    mapping: &NodeAllocatableMapping,
    result: &DraAllocatedDevice,
    device: &Device,
) -> Result<Option<Quantity>, String> {
    let Some(key) = mapping.capacity_key.as_deref().filter(|k| !k.is_empty()) else {
        return Ok(mapping.device_multiplier.clone());
    };
    let err = |what: &str| Err(format!("claim {claim}, device {}: {what}", result.device));
    if result.consumed_capacity.is_empty() {
        return err(&format!(
            "ConsumedCapacity is nil, but Capacity key '{key}' is set in \
             NodeAllocatableResources for resource {resource}"
        ));
    }
    let consumed = lookup(key, &result.driver, |name| {
        let mut all = result.consumed_capacity.iter();
        all.find(|(n, _)| n == name).map(|&(_, v)| v)
    });
    let Some(consumed) = consumed else {
        return Ok(None);
    };
    if consumed < 0 {
        return err(&format!(
            "ConsumedCapacity for capacity key '{key}' must not be negative, got {}",
            nanos_quantity(consumed)
        ));
    }
    let multiplier = match mapping.capacity_multiplier.as_ref() {
        Some(m) => m.as_nanos_i128(),
        None => Some(NANO),
    };
    let product = multiplier.and_then(|m| mul_nanos(consumed, m));
    let Some(amount) = product.filter(|_| !result.capacity_overflow) else {
        return Err(overflow(resource));
    };
    if amount < 0 {
        return err(&format!(
            "computed node-allocatable footprint for resource {resource} must not be negative, \
             got {}",
            nanos_quantity(amount)
        ));
    }
    // Shown in the format of the device's capacity (`10Gi`).
    let format = lookup(key, &result.driver, |name| {
        let capacity = device.capacity.as_ref()?.get(name)?;
        Some(capacity.value.format())
    });
    let whole = i64::try_from(amount / NANO).ok();
    Ok(Some(match (format, whole) {
        (Some(format), Some(whole)) if amount % NANO == 0 => Quantity::new(whole, format),
        _ => nanos_quantity(amount),
    }))
}

/// The devices of one claim that the same containers use.
#[derive(Default)]
struct DeviceGroup {
    /// Mappings and `perPod` overhead: used once by the pod.
    pod: Resources,
    /// `perContainer` overhead: used by each container of the group.
    container: Resources,
}

/// Device groups by claim key and (sorted) container names.
type DeviceGroups = BTreeMap<(String, Vec<String>), DeviceGroup>;

fn app_containers(pod: &Pod) -> &[Container] {
    pod.spec.containers.as_deref().unwrap_or(&[])
}

fn is_sidecar(c: &Container) -> bool {
    c.restart_policy.as_deref() == Some("Always")
}

/// `resourcehelper.AggregateContainerRequestsFromSource`: regular containers
/// and sidecars add up, each other init container counts at its peak together
/// with the sidecars started before it.
fn peak(pod: &Pod, source: &BTreeMap<&str, Resources>) -> Result<Resources, String> {
    let of = |c: &Container| source.get(c.name.as_str()).cloned().unwrap_or_default();
    let mut total = Resources::new();
    for c in app_containers(pod) {
        add_all(&mut total, &of(c))?;
    }
    let (mut sidecars, mut init) = (Resources::new(), Resources::new());
    for c in &pod.spec.init_containers {
        let mut own = of(c);
        if is_sidecar(c) {
            add_all(&mut total, &own)?;
            add_all(&mut sidecars, &own)?;
            raise(&mut init, &sidecars);
        } else {
            add_all(&mut own, &sidecars)?;
            raise(&mut init, &own);
        }
    }
    raise(&mut total, &init);
    Ok(total)
}

/// How much `extra` of the containers raises the [`peak`] of `spec`, for each
/// resource of `extra` (`peakIncrease`).
fn peak_increase(
    pod: &Pod,
    spec: &BTreeMap<&str, Resources>,
    extra: &BTreeMap<&str, Resources>,
) -> Result<Resources, String> {
    let mut with_extra = spec.clone();
    for (container, total) in &mut with_extra {
        if let Some(more) = extra.get(container) {
            add_all(total, more)?;
        }
    }
    let (before, after) = (peak(pod, spec)?, peak(pod, &with_extra)?);
    let mut increase = Resources::new();
    for name in extra.values().flat_map(BTreeMap::keys) {
        let after = after.get(name).cloned().unwrap_or_default();
        let grown = match before.get(name) {
            Some(b) => after.checked_sub(b).ok_or_else(|| overflow(name))?,
            None => after,
        };
        increase.insert(name.clone(), grown);
    }
    Ok(increase)
}

/// `buildNodeAllocatableDRAInfo`: the pod entry, then one entry per container
/// that uses the devices.
fn build_entries(
    pod: &Pod,
    groups: &DeviceGroups,
) -> Result<Vec<ExtraNodeAllocatableResource>, String> {
    let entry = |container: &str, requests: &Resources, limits: &Resources| {
        let set = |r: &Resources| (!r.is_empty()).then(|| r.clone());
        ExtraNodeAllocatableResource {
            container_name: container.to_owned(),
            requests: set(requests),
            limits: set(limits),
        }
    };
    let mut once = Resources::new();
    let mut requests: BTreeMap<&str, Resources> = BTreeMap::new();
    let mut limits: BTreeMap<&str, Resources> = BTreeMap::new();
    for ((_, containers), group) in groups {
        add_all(&mut once, &group.pod)?;
        for container in containers {
            add_all(requests.entry(container).or_default(), &group.container)?;
            // The container can use the pod's share too, but that is requested
            // only once, in the pod entry.
            let limit = limits.entry(container).or_default();
            add_all(limit, &group.container)?;
            add_all(limit, &group.pod)?;
        }
    }

    let mut entries = vec![ExtraNodeAllocatableResource::default()];
    let (mut spec_requests, mut spec_limits) = (BTreeMap::new(), BTreeMap::new());
    let mut persistent = Resources::new();
    let init = pod.spec.init_containers.iter().map(|c| (c, is_sidecar(c)));
    let app = app_containers(pod).iter().map(|c| (c, true));
    for (c, persists) in init.chain(app) {
        let name = c.name.as_str();
        spec_requests.insert(name, c.resources.requests.clone().unwrap_or_default());
        spec_limits.insert(name, c.resources.limits.clone().unwrap_or_default());
        let (Some(r), Some(l)) = (requests.get(name), limits.get(name)) else {
            continue;
        };
        if persists {
            add_all(&mut persistent, r)?;
        }
        if !l.is_empty() {
            entries.push(entry(name, r, l));
        }
    }

    // The pod's requests are the peak of its spec plus the pod entry, so the
    // entry is what the containers' extra resources add to that peak.
    let mut pod_requests = peak_increase(pod, &spec_requests, &requests)?;
    let mut pod_limits = peak_increase(pod, &spec_limits, &requests)?;
    raise_known(&mut pod_requests, &persistent);
    raise(&mut pod_limits, &pod_requests);
    add_all(&mut pod_requests, &once)?;
    add_all(&mut pod_limits, &once)?;
    if pod_limits.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(first) = entries.first_mut() {
        *first = entry("", &pod_requests, &pod_limits);
    }
    Ok(entries)
}

/// [`raise`] for the resources `total` has.
fn raise_known(total: &mut Resources, other: &Resources) {
    for (name, cur) in total {
        if let Some(q) = other.get(name).filter(|q| *q > cur) {
            *cur = q.clone();
        }
    }
}

fn is_hugepage(name: &str) -> bool {
    name.starts_with("hugepages-")
}

/// `resourcehelper.IsSupportedPodLevelResource`.
fn is_pod_level_resource(name: &str) -> bool {
    name == "cpu" || name == "memory" || is_hugepage(name)
}

fn entry_of<'e>(
    entries: &'e [ExtraNodeAllocatableResource],
    container: &str,
) -> Option<&'e ExtraNodeAllocatableResource> {
    entries.iter().find(|e| e.container_name == container)
}

/// `validatePodLevelResourcesCoverDRA`: the pod-level requests and limits
/// are the pod's whole budget, so they must have room for the devices.
fn check_pod_level(pod: &Pod, entries: &[ExtraNodeAllocatableResource]) -> Result<(), Reject> {
    let Some(budget) = pod.spec.resources.as_deref() else {
        return Ok(());
    };
    let Some(pod_entry) = entry_of(entries, "") else {
        return Ok(());
    };
    let total = |list: fn(&Container) -> Option<&Resources>, extra: Option<&Resources>| {
        let containers = pod.spec.init_containers.iter().chain(app_containers(pod));
        let source = containers
            .map(|c| (c.name.as_str(), list(c).cloned().unwrap_or_default()))
            .collect();
        let mut total = peak(pod, &source)?;
        if let Some(extra) = extra {
            add_all(&mut total, extra)?;
        }
        Ok::<_, String>(total)
    };
    if let Some(requests) = budget.requests.as_ref() {
        let used = total(
            |c| c.resources.requests.as_ref(),
            pod_entry.requests.as_ref(),
        )?;
        for (name, request) in requests {
            if is_pod_level_resource(name) && used.get(name).is_some_and(|u| u > request) {
                return Err(Reject::Unusable(format!(
                    "pod level request for {name} is insufficient to cover the aggregated \
                     container and node-allocatable DRA requests"
                )));
            }
        }
    }
    let Some(limits) = budget.limits.as_ref() else {
        return Ok(());
    };
    let used = total(|c| c.resources.limits.as_ref(), pod_entry.limits.as_ref())?;
    for (name, u) in used.iter().filter(|(name, _)| is_hugepage(name)) {
        if limits.get(name).is_some_and(|limit| u > limit) {
            return Err(Reject::Unusable(format!(
                "pod level limit for {name} is insufficient to cover the aggregated container \
                 and node-allocatable DRA limits"
            )));
        }
    }
    for c in app_containers(pod).iter().chain(&pod.spec.init_containers) {
        let extra = entry_of(entries, &c.name).and_then(|e| e.limits.as_ref());
        for (name, own) in c.resources.limits.iter().flatten() {
            let Some(limit) = limits.get(name).filter(|_| !is_hugepage(name)) else {
                continue;
            };
            let with_devices = match extra.and_then(|e| e.get(name)) {
                Some(e) => own.checked_add(e).ok_or_else(|| overflow(name))?,
                None => own.clone(),
            };
            if with_devices > *limit {
                return Err(Reject::Unusable(format!(
                    "pod level limit for {name} is insufficient to cover the limit and DRA \
                     overhead for container {}",
                    c.name
                )));
            }
        }
    }
    Ok(())
}

/// The requests of the pod entry that come on top of the pod's requests:
/// pod-level requests are the pod's footprint and include the devices.
fn extra_requests(pod: &Pod, entries: &[ExtraNodeAllocatableResource]) -> Vec<(String, Quantity)> {
    let budget = pod.spec.resources.as_deref();
    let budget = budget.and_then(|r| r.requests.as_ref());
    entry_of(entries, "")
        .and_then(|e| e.requests.as_ref())
        .into_iter()
        .flatten()
        .filter(|(name, _)| {
            !(is_pod_level_resource(name) && budget.is_some_and(|b| b.contains_key(*name)))
        })
        .map(|(name, q)| (name.clone(), q.clone()))
        .collect()
}

/// `amounts` in the kernel's units (rounded up).
fn resource_vec(
    snap: &ClusterSnapshot,
    amounts: &[(String, Quantity)],
) -> Result<ResourceVec, Reject> {
    let mut out = ResourceVec::default();
    for (name, q) in amounts {
        let nanos = q.as_nanos_i128().unwrap_or(i128::MAX).max(0);
        let ceil = |unit: i128| nanos / unit + i128::from(nanos % unit != 0);
        match name.as_str() {
            "cpu" => out.milli_cpu = ceil(NANO / 1000),
            "memory" => out.memory = ceil(NANO),
            "ephemeral-storage" => out.ephemeral_storage = ceil(NANO),
            other if !is_hugepage(other) || nanos == 0 => {}
            other => match snap.interner().get(other) {
                Some(sym) => out.scalars.push((sym, ceil(NANO))),
                // No node and no pod has it.
                None => return Err(Reject::Unusable(format!("Insufficient {other}"))),
            },
        }
    }
    out.scalars.sort_unstable();
    Ok(out)
}

impl NodeAllocatableFilter<'_> {
    /// `deviceContainers`: sorted names of the containers using the device.
    fn containers(&self, claim_key: &str, extended: bool, request: &str) -> Vec<String> {
        let mut names: Vec<String> = if extended {
            // The scheduler made this claim, no container names it.
            self.extended
                .iter()
                .filter(|m| m.request_name == request)
                .map(|m| m.container_name.clone())
                .collect()
        } else {
            // Containers name main requests, never subrequests.
            let request = request.split_once('/').map_or(request, |(main, _)| main);
            let uses = |c: &Container| {
                c.resources.claims.iter().flatten().any(|r| {
                    (r.request.is_empty() || r.request == request)
                        && self
                            .claims
                            .iter()
                            .any(|p| p.pod_claim_name == r.name && p.claim_key == claim_key)
                })
            };
            let containers = self.pod.spec.init_containers.iter();
            containers
                .chain(app_containers(self.pod))
                .filter(|c| uses(c))
                .map(|c| c.name.clone())
                .collect()
        };
        names.sort_unstable();
        names.dedup();
        names
    }

    fn add_claim(
        &self,
        slices: &NodeAllocatableSlices,
        groups: &mut DeviceGroups,
        claim_key: &str,
        extended: bool,
        alloc: &DraClaimAllocation,
    ) -> Result<(), String> {
        for result in &alloc.results {
            let Some(device) = slices.device(result) else {
                continue;
            };
            let containers = self.containers(claim_key, extended, &result.request);
            let group = groups
                .entry((claim_key.to_owned(), containers))
                .or_default();
            for (name, r) in device.node_allocatable_resources.iter().flatten() {
                if let Some(m) = r.mapping.as_deref() {
                    if let Some(q) = mapped_amount(claim_key, name, m, result, device)? {
                        add(&mut group.pod, name, &q)?;
                    }
                }
                if let Some(o) = r.overhead.as_deref() {
                    if let Some(q) = o.per_pod.as_ref() {
                        add(&mut group.pod, name, q)?;
                    }
                    if let Some(q) = o.per_container.as_ref() {
                        add(&mut group.container, name, q)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// `calculateAndCheckNodeAllocatableResources` without the fit check,
    /// which the kernel does.
    fn demand(
        &self,
        state: &DraControllerState,
        snap: &ClusterSnapshot,
        prefilter: &DraPodPreFilter,
        node: NodeId,
        solution: &DraNodeSolution,
    ) -> Result<Option<NodeDemand>, Reject> {
        let slices = &state.node_allocatable;
        // `validateNodeAllocatableDRAClaimSharing`: a mapped device is
        // counted for one pod only.
        for key in &prefilter.allocated_claims {
            let mapped = state
                .core
                .effective_allocation(key)
                .is_some_and(|a| slices.has_mapping(a));
            if mapped && state.core.reserved_for_other(key, &prefilter.pod_uid) {
                let name = key.split_once('/').map_or(key.as_str(), |(_, name)| name);
                return Err(Reject::Unusable(format!(
                    "node allocatable resource claim {name} has a mapped device and cannot be \
                     shared across pods"
                )));
            }
        }
        let plan = state
            .core
            .materialize(snap, node, prefilter, solution)
            .map_err(|e| match e {
                DraAllocError::Unschedulable(r) => r.message().to_owned(),
                DraAllocError::Eval(e) => e.to_string(),
            })?;
        let mut groups = DeviceGroups::new();
        for key in &plan.existing_claims {
            if let Some(alloc) = state.core.effective_allocation(key) {
                self.add_claim(slices, &mut groups, key, false, alloc)?;
            }
        }
        for (key, alloc) in &plan.new_allocations {
            self.add_claim(slices, &mut groups, key, false, alloc)?;
        }
        if let Some(ext) = plan.extended_allocation.as_ref() {
            self.add_claim(slices, &mut groups, &ext.claim_key, true, &ext.allocation)?;
        }
        if groups.is_empty() {
            return Ok(None);
        }
        let declared = snap.node_info(node).is_some_and(|n| {
            n.features
                .contains(NodeFeatures::DRA_EXTRA_NODE_ALLOCATABLE)
        });
        if !declared {
            return Err(Reject::Unusable(FEATURE_MISSING.to_owned()));
        }
        let entries = build_entries(self.pod, &groups)?;
        check_pod_level(self.pod, &entries)?;
        let requests = resource_vec(snap, &extra_requests(self.pod, &entries))?;
        Ok(Some(NodeDemand { entries, requests }))
    }
}

impl<'a> DraFilter<'a> {
    /// Counts the node allocatable resources of the devices picked for `pod`,
    /// the pod the filter was created for.
    #[must_use]
    pub fn with_pod(mut self, pod: &'a Pod) -> Self {
        if !self.state.node_allocatable.slices.is_empty() {
            self.node_allocatable = Some(NodeAllocatableFilter {
                pod,
                claims: resolve_claim_refs(pod).unwrap_or_default(),
                extended: create_extended_requests_and_mappings(pod, &self.state.core).1,
                demands: BTreeMap::new(),
                failures: BTreeMap::new(),
            });
        }
        self
    }

    /// Rejects `node` when the pod cannot have the node allocatable resources
    /// of the devices in `solution` there.
    pub(super) fn admit_node_allocatable(
        &mut self,
        node: NodeId,
        solution: DraNodeSolution,
    ) -> Result<DraNodeSolution, FailReason> {
        let Some(own) = self.node_allocatable.as_mut() else {
            return Ok(solution);
        };
        match own.demand(self.state, self.snap, self.prefilter, node, &solution) {
            Ok(demand) => {
                if let Some(demand) = demand {
                    own.demands.insert(node.index(), demand);
                }
                return Ok(solution);
            }
            Err(Reject::Unusable(reason)) => {
                own.failures.insert(node.index(), reason);
            }
            Err(Reject::Error(message)) => {
                if self.error.is_none() {
                    self.error = Some(message);
                }
            }
        }
        Err(FailReason::DraNodeAllocatable)
    }

    pub(super) fn node_allocatable_failure(&self, node: NodeId) -> Option<String> {
        let own = self.node_allocatable.as_ref()?;
        own.failures.get(&node.index()).cloned()
    }

    /// [`rk_scheduler_core::NodeExtension::extra_requests`].
    pub(super) fn node_allocatable_requests(&self, node: NodeId) -> Option<&ResourceVec> {
        let demand = self.node_allocatable.as_ref()?.demands.get(&node.index())?;
        Some(&demand.requests).filter(|r| !r.is_zero())
    }

    /// `status.extraNodeAllocatableResources` of the pod on `node`.
    #[must_use]
    pub fn take_extra_node_allocatable(
        &mut self,
        node: NodeId,
    ) -> Vec<ExtraNodeAllocatableResource> {
        self.node_allocatable
            .as_mut()
            .and_then(|own| own.demands.remove(&node.index()))
            .map(|d| d.entries)
            .unwrap_or_default()
    }
}

/// Writes `status.extraNodeAllocatableResources` as a JSON field. The list is
/// atomic: it replaces whatever the pod has, an empty list clears it.
pub(super) fn write_entries_json(entries: &[ExtraNodeAllocatableResource], out: &mut Vec<u8>) {
    out.extend_from_slice(br#""extraNodeAllocatableResources":["#);
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"containerName":"#);
        write_json_string(&e.container_name, out);
        for (field, list) in [("requests", &e.requests), ("limits", &e.limits)] {
            let Some(list) = list.as_ref().filter(|l| !l.is_empty()) else {
                continue;
            };
            out.push(b',');
            write_json_string(field, out);
            out.extend_from_slice(b":{");
            for (j, (name, q)) in list.iter().enumerate() {
                if j > 0 {
                    out.push(b',');
                }
                write_json_string(name, out);
                out.push(b':');
                write_json_string(q.as_str(), out);
            }
            out.push(b'}');
        }
        out.push(b'}');
    }
    out.push(b']');
}
