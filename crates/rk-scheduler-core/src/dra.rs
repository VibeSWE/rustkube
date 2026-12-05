//! Dynamic Resource Allocation (DRA) structured-parameters core allocator
//! (`resource.k8s.io/v1` `DeviceClass`, `ResourceSlice`, `ResourceClaim`).
//!
//! Pure, deterministic, zero-async, zero-external-dependency core:
//!
//! * Pool generation tracking: per `(driver, pool.name)` only devices from the
//!   **latest** `pool.generation` are active; stale generations are ignored.
//! * Node visibility: supports `nodeName`, `allNodes`, `nodeSelector`, and
//!   `perDeviceNodeSelection` (`Device.nodeName` / `allNodes` / `nodeSelector`).
//! * Structured parameter matching: `DeviceClass` + request CEL selectors via
//!   the statically dispatched [`DeviceSelectorEval`] trait (backed by `rk-cel`
//!   in `rk-scheduler`), capacity requirements, device taints / tolerations,
//!   `ExactCount` and `All` allocation modes, `firstAvailable` sub-requests,
//!   and `matchAttribute` / `distinctAttribute` constraints.
//! * Exclusive allocation & sharing: prevents double-booking across claims,
//!   in-flight assumed reservations, and requests within a claim while honoring
//!   `allowMultipleAllocations`, `adminAccess`, and the 256-consumer
//!   `status.reservedFor` limit.
//! * Preemption integration: during preemption simulation (`removed_pod_uids`),
//!   devices held solely by claims consumed/owned exclusively by the removed
//!   victims are treated as available.

use std::collections::{BTreeMap, BTreeSet};

use crate::diagnosis::FailReason;
use crate::error::{Error, ErrorKind, err_cold};
use crate::info::NodeInfo;
use crate::input::{NodeSelectorTermInput, RequirementInput};
use crate::intern::Interner;
use crate::selector::matches_node_selector_terms;
use crate::snapshot::{ClusterSnapshot, NodeId};

/// Kubernetes `resource.ResourceClaimReservedForMaxSize` (max pods in
/// `ResourceClaim.status.reservedFor`).
pub const RESOURCE_CLAIM_MAX_RESERVED_FOR: usize = 256;

/// Upper bound on backtracking steps per node allocation attempt so adversarial
/// constraint graphs never hang a scheduling cycle.
const MAX_SOLVER_STEPS: usize = 10_000;

/// Unique `(driver, pool, device)` identifier of a DRA device.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DeviceKey {
    /// `ResourceSlice.spec.driver`.
    pub driver: String,
    /// `ResourceSlice.spec.pool.name`.
    pub pool: String,
    /// `Device.name`.
    pub device: String,
}

/// Unique `(driver, pool)` pool identifier.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PoolKey {
    /// `ResourceSlice.spec.driver`.
    pub driver: String,
    /// `ResourceSlice.spec.pool.name`.
    pub pool: String,
}

/// Mirror of `resource.k8s.io/v1.DeviceAttribute` (exactly one variant set).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DraAttributeValue {
    /// `int`.
    Int(i64),
    /// `bool`.
    Bool(bool),
    /// `string`.
    String(String),
    /// `version` (semver string).
    Version(String),
    /// `ints`.
    Ints(Vec<i64>),
    /// `bools`.
    Bools(Vec<bool>),
    /// `strings`.
    Strings(Vec<String>),
    /// `versions`.
    Versions(Vec<String>),
}

/// Mirror of `resource.k8s.io/v1.DeviceTaint`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraDeviceTaint {
    /// Taint key.
    pub key: String,
    /// Taint value.
    pub value: String,
    /// `NoSchedule` / `NoExecute` / `None`.
    pub effect: String,
}

/// Mirror of `resource.k8s.io/v1.DeviceToleration`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraDeviceToleration {
    /// Key (`""` with `Exists` matches any key).
    pub key: String,
    /// `Equal` (or empty) / `Exists`.
    pub operator: String,
    /// Value.
    pub value: String,
    /// Effect (`""` matches any effect).
    pub effect: String,
}

impl DraDeviceToleration {
    /// `true` when this toleration tolerates `taint`.
    #[must_use]
    pub fn tolerates(&self, taint: &DraDeviceTaint) -> bool {
        if !self.effect.is_empty() && self.effect != taint.effect {
            return false;
        }
        match self.operator.as_str() {
            "Exists" => self.key.is_empty() || self.key == taint.key,
            "" | "Equal" => self.key == taint.key && self.value == taint.value,
            _ => false,
        }
    }
}

/// Mirror of `resource.k8s.io/v1.Device`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraDeviceInput {
    /// `Device.name`.
    pub name: String,
    /// `Device.attributes`.
    pub attributes: Vec<(String, DraAttributeValue)>,
    /// `Device.capacity` in exact milli-units (for numeric capacity matching).
    pub capacity_milli: Vec<(String, i128)>,
    /// `Device.capacity` raw `Quantity` strings (for CEL `quantity()` evaluation).
    pub capacity_raw: Vec<(String, String)>,
    /// `Device.allowMultipleAllocations`.
    pub allow_multiple_allocations: bool,
    /// `Device.taints`.
    pub taints: Vec<DraDeviceTaint>,
    /// `Device.nodeName` (when `perDeviceNodeSelection` is true).
    pub node_name: Option<String>,
    /// `Device.nodeSelector` (when `perDeviceNodeSelection` is true).
    pub node_selector: Option<Vec<NodeSelectorTermInput>>,
    /// `Device.allNodes` (when `perDeviceNodeSelection` is true).
    pub all_nodes: Option<bool>,
    /// `Device.bindsToNode`.
    pub binds_to_node: bool,
}

/// Node visibility of a `ResourceSlice`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum DraNodeSelection {
    /// Slice belongs to one specific node (`spec.nodeName`).
    NodeName(String),
    /// Slice is visible to all nodes (`spec.allNodes: true`).
    #[default]
    AllNodes,
    /// Slice is visible to nodes matching `spec.nodeSelector`.
    NodeSelector(Vec<NodeSelectorTermInput>),
    /// Visibility is defined per device (`spec.perDeviceNodeSelection: true`).
    PerDevice,
}

/// Mirror of `resource.k8s.io/v1.ResourceSlice`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResourceSliceInput {
    /// `metadata.name`.
    pub name: String,
    /// `spec.driver`.
    pub driver: String,
    /// `spec.pool.name`.
    pub pool_name: String,
    /// `spec.pool.generation`.
    pub pool_generation: i64,
    /// `spec.pool.resourceSliceCount`.
    pub resource_slice_count: i64,
    /// Node visibility of this slice.
    pub node_selection: DraNodeSelection,
    /// `spec.devices`.
    pub devices: Vec<DraDeviceInput>,
}

/// Mirror of `resource.k8s.io/v1.DeviceClass`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceClassInput {
    /// `metadata.name`.
    pub name: String,
    /// `spec.selectors[].cel.expression`.
    pub cel_selectors: Vec<String>,
}

/// `DeviceAllocationMode` (`ExactCount` or `All`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DraAllocationMode {
    /// Allocate an exact number of devices (default `1`).
    ExactCount(u64),
    /// Allocate every matching device on the node (must match at least 1).
    All,
}

impl Default for DraAllocationMode {
    fn default() -> Self {
        Self::ExactCount(1)
    }
}

/// Mirror of `ExactDeviceRequest` or one `DeviceSubRequest`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraSubRequestInput {
    /// Sub-request name (empty for `exactly`, non-empty for `firstAvailable`).
    pub name: String,
    /// `deviceClassName`.
    pub device_class_name: String,
    /// `selectors[].cel.expression`.
    pub cel_selectors: Vec<String>,
    /// `allocationMode` + `count`.
    pub allocation_mode: DraAllocationMode,
    /// `adminAccess` (exact requests only; `false` for `firstAvailable`).
    pub admin_access: bool,
    /// `tolerations`.
    pub tolerations: Vec<DraDeviceToleration>,
    /// `capacity.requests` in exact milli-units.
    pub capacity_requests: Vec<(String, i128)>,
}

/// `DeviceRequest` mode (`exactly` vs `firstAvailable`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DraRequestMode {
    /// `DeviceRequest.exactly`.
    Exactly(DraSubRequestInput),
    /// `DeviceRequest.firstAvailable` (tried in declaration order).
    FirstAvailable(Vec<DraSubRequestInput>),
}

/// Mirror of `resource.k8s.io/v1.DeviceRequest`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DraRequestInput {
    /// `DeviceRequest.name`.
    pub name: String,
    /// Request body.
    pub mode: DraRequestMode,
}

/// Mirror of `resource.k8s.io/v1.DeviceConstraint`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraConstraintInput {
    /// Request names covered by this constraint (empty = all requests).
    pub requests: Vec<String>,
    /// `matchAttribute`: all covered devices must share the same attribute value.
    pub match_attribute: Option<String>,
    /// `distinctAttribute`: all covered devices must have pairwise distinct values.
    pub distinct_attribute: Option<String>,
}

/// Mirror of `resource.k8s.io/v1.DeviceRequestAllocationResult`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraAllocatedDevice {
    /// Request name (`"<req>"` or `"<req>/<subreq>"`).
    pub request: String,
    /// Driver name.
    pub driver: String,
    /// Pool name.
    pub pool: String,
    /// Device name.
    pub device: String,
    /// `adminAccess`.
    pub admin_access: bool,
    /// `shareID` (populated when `allowMultipleAllocations` is true).
    pub share_id: Option<String>,
}

impl DraAllocatedDevice {
    /// Device key `(driver, pool, device)`.
    #[must_use]
    pub fn key(&self) -> DeviceKey {
        DeviceKey {
            driver: self.driver.clone(),
            pool: self.pool.clone(),
            device: self.device.clone(),
        }
    }
}

/// Mirror of `resource.k8s.io/v1.AllocationResult`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraClaimAllocation {
    /// `devices.results`.
    pub results: Vec<DraAllocatedDevice>,
    /// `nodeSelector.nodeSelectorTerms` (`None` = available on all nodes).
    pub node_selector: Option<Vec<NodeSelectorTermInput>>,
}

/// Mirror of `resource.k8s.io/v1.ResourceClaimConsumerReference`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DraConsumerRef {
    /// `apiGroup`.
    pub api_group: String,
    /// `resource` (e.g. `"pods"`).
    pub resource: String,
    /// `name`.
    pub name: String,
    /// `uid`.
    pub uid: String,
}

/// Mirror of `resource.k8s.io/v1.ResourceClaim`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResourceClaimInput {
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.resourceVersion`.
    pub resource_version: String,
    /// `metadata.deletionTimestamp != nil`.
    pub deleting: bool,
    /// If owned by a Pod (e.g. generated from a `ResourceClaimTemplate`), that
    /// Pod's UID (`ownerReferences` with `kind == "Pod"`).
    pub owner_pod_uid: Option<String>,
    /// `spec.devices.requests`.
    pub requests: Vec<DraRequestInput>,
    /// `spec.devices.constraints`.
    pub constraints: Vec<DraConstraintInput>,
    /// `status.allocation`.
    pub allocation: Option<DraClaimAllocation>,
    /// `status.reservedFor`.
    pub reserved_for: Vec<DraConsumerRef>,
}

impl ResourceClaimInput {
    /// `namespace/name` key.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }
}

/// One resolved `ResourceClaim` referenced by a Pod (`pod.spec.resourceClaims`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PodDraClaimRef {
    /// `pod.spec.resourceClaims[].name`.
    pub pod_claim_name: String,
    /// `namespace/claim_name` cache key.
    pub claim_key: String,
    /// `true` when resolved via `resourceClaimTemplateName`.
    pub from_template: bool,
}

/// Read-only device view passed to [`DeviceSelectorEval`].
#[derive(Copy, Clone, Debug)]
pub struct DraDeviceView<'a> {
    /// Driver name (`ResourceSlice.spec.driver`).
    pub driver: &'a str,
    /// Pool name (`ResourceSlice.spec.pool.name`).
    pub pool: &'a str,
    /// Device definition.
    pub device: &'a DraDeviceInput,
}

/// Statically dispatched evaluator for `CELDeviceSelector` expressions.
///
/// Keeps `rk-scheduler-core` zero-dependency while allowing `rk-scheduler` to
/// plug in `rk-cel` (`CompiledProgram` + `ProgramCache`) with zero `&dyn`
/// dispatch.
pub trait DeviceSelectorEval {
    /// Evaluates CEL selector `expr` against `device`.
    ///
    /// Returning `Err` treats the selector as non-matching (or invalid CEL).
    fn eval_selector(&mut self, expr: &str, device: DraDeviceView<'_>) -> Result<bool, Error>;
}

/// Trivial selector evaluator that accepts every non-empty selector (for
/// non-CEL kernel tests).
#[derive(Copy, Clone, Debug, Default)]
pub struct AcceptAllSelectors;

impl DeviceSelectorEval for AcceptAllSelectors {
    #[inline]
    fn eval_selector(&mut self, _expr: &str, _device: DraDeviceView<'_>) -> Result<bool, Error> {
        Ok(true)
    }
}

/// Per-pod PreFilter summary produced by [`DraState::prefilter_pod`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraPodPreFilter {
    /// Pod UID.
    pub pod_uid: String,
    /// Already-allocated claim keys whose `nodeSelector` must match the node.
    pub allocated_claims: Vec<String>,
    /// Unallocated claim keys that need fresh allocation on the candidate node.
    pub unallocated_claims: Vec<String>,
}

impl DraPodPreFilter {
    /// `true` when the pod references at least one claim.
    #[must_use]
    pub fn has_claims(&self) -> bool {
        !self.allocated_claims.is_empty() || !self.unallocated_claims.is_empty()
    }
}

/// Planned DRA actions for binding one Pod to one Node.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraPodAllocationPlan {
    /// Target node name.
    pub node_name: String,
    /// Newly computed allocations: `(claim_key, allocation)`.
    pub new_allocations: Vec<(String, DraClaimAllocation)>,
    /// Already-allocated claim keys to add the pod to `status.reservedFor`.
    pub existing_claims: Vec<String>,
}

/// In-memory assumed reservation owned by `(pod_uid, attempt)`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct AssumedClaimEntry {
    owner_uid: std::sync::Arc<str>,
    attempt: u64,
    consumer: DraConsumerRef,
    /// `Some` when this reservation is allocating a previously unallocated claim.
    allocation: Option<DraClaimAllocation>,
}

/// Pure, deterministic DRA state and structured-parameters allocator.
#[derive(Clone, Debug, Default)]
pub struct DraState {
    classes: BTreeMap<String, DeviceClassInput>,
    slices: BTreeMap<String, ResourceSliceInput>,
    claims: BTreeMap<String, ResourceClaimInput>,
    /// `claim_key` -> in-flight reservations from Reserve (not yet confirmed or
    /// reverted via Unreserve).
    assumed: BTreeMap<String, Vec<AssumedClaimEntry>>,
}

impl DraState {
    /// Empty DRA state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a `DeviceClass`.
    pub fn upsert_device_class(&mut self, class: DeviceClassInput) {
        self.classes.insert(class.name.clone(), class);
    }

    /// Removes a `DeviceClass`.
    pub fn remove_device_class(&mut self, name: &str) -> bool {
        self.classes.remove(name).is_some()
    }

    /// Gets a `DeviceClass`.
    #[must_use]
    pub fn device_class(&self, name: &str) -> Option<&DeviceClassInput> {
        self.classes.get(name)
    }

    /// Adds or replaces a `ResourceSlice`.
    pub fn upsert_resource_slice(&mut self, slice: ResourceSliceInput) {
        self.slices.insert(slice.name.clone(), slice);
    }

    /// Removes a `ResourceSlice`.
    pub fn remove_resource_slice(&mut self, name: &str) -> bool {
        self.slices.remove(name).is_some()
    }

    /// Adds or replaces a `ResourceClaim`.
    pub fn upsert_resource_claim(&mut self, claim: ResourceClaimInput) {
        let key = claim.key();
        self.claims.insert(key, claim);
    }

    /// Removes a `ResourceClaim` by `namespace/name` key.
    pub fn remove_resource_claim(&mut self, key: &str) -> bool {
        self.assumed.remove(key);
        self.claims.remove(key).is_some()
    }

    /// Gets a `ResourceClaim` by `namespace/name` key.
    #[must_use]
    pub fn claim(&self, key: &str) -> Option<&ResourceClaimInput> {
        self.claims.get(key)
    }

    /// Returns the active `ResourceSlice`s (strictly those matching the latest
    /// `pool.generation` for their `(driver, pool.name)`).
    #[must_use]
    pub fn active_slices(&self) -> Vec<&ResourceSliceInput> {
        let mut max_gen: BTreeMap<PoolKey, i64> = BTreeMap::new();
        for s in self.slices.values() {
            let pk = PoolKey {
                driver: s.driver.clone(),
                pool: s.pool_name.clone(),
            };
            max_gen
                .entry(pk)
                .and_modify(|g| {
                    if s.pool_generation > *g {
                        *g = s.pool_generation;
                    }
                })
                .or_insert(s.pool_generation);
        }
        self.slices
            .values()
            .filter(|s| {
                let pk = PoolKey {
                    driver: s.driver.clone(),
                    pool: s.pool_name.clone(),
                };
                max_gen.get(&pk).copied() == Some(s.pool_generation)
            })
            .collect()
    }

    /// Effective allocation of `claim_key` (persisted `status.allocation`, or
    /// an in-flight assumed allocation).
    fn effective_allocation<'a>(&'a self, key: &str) -> Option<&'a DraClaimAllocation> {
        let persisted = self.claims.get(key).and_then(|c| c.allocation.as_ref());
        if persisted.is_some() {
            return persisted;
        }
        self.assumed
            .get(key)
            .and_then(|entries| entries.iter().find_map(|e| e.allocation.as_ref()))
    }

    /// Effective `reservedFor` consumer UIDs of `claim_key` (persisted union
    /// assumed, deduplicated).
    fn effective_reserved_uids(&self, key: &str) -> BTreeSet<String> {
        let mut uids = BTreeSet::new();
        if let Some(c) = self.claims.get(key) {
            for r in &c.reserved_for {
                uids.insert(r.uid.clone());
            }
        }
        if let Some(entries) = self.assumed.get(key) {
            for e in entries {
                uids.insert(e.consumer.uid.clone());
            }
        }
        uids
    }

    /// PreFilter: validates every referenced `ResourceClaim` exists, is not
    /// terminating, has `reservedFor` room, and partitions claims into
    /// already-allocated vs unallocated.
    pub fn prefilter_pod(
        &self,
        pod_uid: &str,
        claims: &[PodDraClaimRef],
    ) -> Result<DraPodPreFilter, FailReason> {
        let mut out = DraPodPreFilter {
            pod_uid: pod_uid.to_owned(),
            allocated_claims: Vec::new(),
            unallocated_claims: Vec::new(),
        };
        let mut seen = BTreeSet::new();
        for cref in claims {
            if !seen.insert(cref.claim_key.clone()) {
                continue;
            }
            let Some(claim) = self.claims.get(&cref.claim_key) else {
                return Err(FailReason::DraClaimNotFound);
            };
            if claim.deleting {
                return Err(FailReason::DraClaimNotFound);
            }
            if cref.from_template {
                if let Some(owner) = claim.owner_pod_uid.as_deref() {
                    if !owner.is_empty() && owner != pod_uid {
                        return Err(FailReason::DraClaimNotFound);
                    }
                }
            }
            if self.effective_allocation(&cref.claim_key).is_some() {
                let reserved = self.effective_reserved_uids(&cref.claim_key);
                if !reserved.contains(pod_uid) && reserved.len() >= RESOURCE_CLAIM_MAX_RESERVED_FOR
                {
                    return Err(FailReason::DraReservedForFull);
                }
                out.allocated_claims.push(cref.claim_key.clone());
            } else {
                // Verify all referenced DeviceClasses exist for Exact requests.
                for req in &claim.requests {
                    match &req.mode {
                        DraRequestMode::Exactly(sub) => {
                            if !self.classes.contains_key(&sub.device_class_name) {
                                return Err(FailReason::DraCannotAllocate);
                            }
                        }
                        DraRequestMode::FirstAvailable(subs) => {
                            if subs.is_empty()
                                || !subs
                                    .iter()
                                    .any(|s| self.classes.contains_key(&s.device_class_name))
                            {
                                return Err(FailReason::DraCannotAllocate);
                            }
                        }
                    }
                }
                out.unallocated_claims.push(cref.claim_key.clone());
            }
        }
        Ok(out)
    }

    /// Filter / structured-parameter allocation on one candidate `node`.
    ///
    /// When `removed_pod_uids` is non-empty (preemption simulation), claims
    /// whose consumers (or pod owner) are exclusively in `removed_pod_uids`
    /// release their exclusive devices for the simulation.
    pub fn allocate_for_node<E: DeviceSelectorEval>(
        &self,
        snap: &ClusterSnapshot,
        node_id: NodeId,
        prefilter: &DraPodPreFilter,
        removed_pod_uids: &[&str],
        eval: &mut E,
    ) -> Result<DraPodAllocationPlan, FailReason> {
        let Some(node) = snap.node_info(node_id) else {
            return Err(FailReason::DraNodeMismatch);
        };
        let interner = snap.interner();
        let node_name = interner.resolve(node.name);

        // 1. Verify every already-allocated claim matches this candidate node.
        for key in &prefilter.allocated_claims {
            let Some(alloc) = self.effective_allocation(key) else {
                return Err(FailReason::DraClaimNotFound);
            };
            if let Some(terms) = alloc.node_selector.as_deref() {
                if !matches_node_selector_terms(terms, &node.labels, node.name, interner) {
                    return Err(FailReason::DraNodeMismatch);
                }
            }
            // Re-check reservedFor limit (accounting for removed pods if any).
            let reserved = self.effective_reserved_uids(key);
            if !reserved.contains(&prefilter.pod_uid) {
                let live_count = reserved
                    .iter()
                    .filter(|u| !removed_pod_uids.contains(&u.as_str()))
                    .count();
                if live_count >= RESOURCE_CLAIM_MAX_RESERVED_FOR {
                    return Err(FailReason::DraReservedForFull);
                }
            }
        }

        if prefilter.unallocated_claims.is_empty() {
            return Ok(DraPodAllocationPlan {
                node_name: node_name.to_owned(),
                new_allocations: Vec::new(),
                existing_claims: prefilter.allocated_claims.clone(),
            });
        }

        // 2. Collect visible devices from the latest generation of every pool.
        let active = self.active_slices();
        let mut pool_slice_counts: BTreeMap<PoolKey, (usize, i64)> = BTreeMap::new();
        for s in &active {
            let pk = PoolKey {
                driver: s.driver.clone(),
                pool: s.pool_name.clone(),
            };
            pool_slice_counts
                .entry(pk)
                .and_modify(|(cnt, expected)| {
                    *cnt += 1;
                    if s.resource_slice_count > *expected {
                        *expected = s.resource_slice_count;
                    }
                })
                .or_insert((1, s.resource_slice_count));
        }

        let mut visible: Vec<VisibleDevice<'_>> = Vec::new();
        for s in &active {
            let pk = PoolKey {
                driver: s.driver.clone(),
                pool: s.pool_name.clone(),
            };
            let pool_complete = pool_slice_counts.get(&pk).is_none_or(|&(cnt, expected)| {
                expected <= 1 || cnt >= usize::try_from(expected).unwrap_or(usize::MAX)
            });
            for dev in &s.devices {
                if let Some(eff_sel) = device_node_visibility(s, dev, node, node_name, interner) {
                    visible.push(VisibleDevice {
                        key: DeviceKey {
                            driver: s.driver.clone(),
                            pool: s.pool_name.clone(),
                            device: dev.name.clone(),
                        },
                        driver: &s.driver,
                        pool: &s.pool_name,
                        device: dev,
                        effective_selection: eff_sel,
                        pool_complete,
                    });
                }
            }
        }
        visible.sort_by(|a, b| a.key.cmp(&b.key));

        // 3. Build the set of exclusively allocated devices (skipping claims
        //    whose consumers/owner are all in `removed_pod_uids`).
        let multi_allowed: BTreeSet<DeviceKey> = visible
            .iter()
            .filter(|v| v.device.allow_multiple_allocations)
            .map(|v| v.key.clone())
            .collect();
        let mut used_exclusive =
            self.collect_used_exclusive_devices(&multi_allowed, removed_pod_uids);

        // 4. Allocate each unallocated claim sequentially while preventing
        //    double-booking of exclusive devices across claims of the same pod.
        let mut new_allocations: Vec<(String, DraClaimAllocation)> =
            Vec::with_capacity(prefilter.unallocated_claims.len());
        let mut claim_keys = prefilter.unallocated_claims.clone();
        claim_keys.sort();

        for key in &claim_keys {
            let Some(claim) = self.claims.get(key) else {
                return Err(FailReason::DraClaimNotFound);
            };
            let alloc =
                self.allocate_single_claim(claim, node_name, &visible, &mut used_exclusive, eval)?;
            new_allocations.push((key.clone(), alloc));
        }

        Ok(DraPodAllocationPlan {
            node_name: node_name.to_owned(),
            new_allocations,
            existing_claims: prefilter.allocated_claims.clone(),
        })
    }

    fn collect_used_exclusive_devices(
        &self,
        multi_allowed: &BTreeSet<DeviceKey>,
        removed_pod_uids: &[&str],
    ) -> BTreeSet<DeviceKey> {
        let mut used = BTreeSet::new();
        for (key, claim) in &self.claims {
            if claim.deleting {
                continue;
            }
            let Some(alloc) = self.effective_allocation(key) else {
                continue;
            };
            if !removed_pod_uids.is_empty()
                && self.claim_freed_by_removals(key, claim, removed_pod_uids)
            {
                continue;
            }
            for res in &alloc.results {
                if res.admin_access {
                    continue;
                }
                let dk = res.key();
                if !multi_allowed.contains(&dk) {
                    used.insert(dk);
                }
            }
        }
        used
    }

    fn claim_freed_by_removals(
        &self,
        key: &str,
        claim: &ResourceClaimInput,
        removed_pod_uids: &[&str],
    ) -> bool {
        let reserved = self.effective_reserved_uids(key);
        if !reserved.is_empty() {
            return reserved
                .iter()
                .all(|uid| removed_pod_uids.contains(&uid.as_str()));
        }
        claim
            .owner_pod_uid
            .as_deref()
            .is_some_and(|owner| !owner.is_empty() && removed_pod_uids.contains(&owner))
    }

    fn allocate_single_claim<E: DeviceSelectorEval>(
        &self,
        claim: &ResourceClaimInput,
        node_name: &str,
        visible: &[VisibleDevice<'_>],
        used_exclusive: &mut BTreeSet<DeviceKey>,
        eval: &mut E,
    ) -> Result<DraClaimAllocation, FailReason> {
        if claim.requests.is_empty() {
            return Ok(DraClaimAllocation {
                results: Vec::new(),
                node_selector: None,
            });
        }

        // Pre-filter candidate device indices per (req_idx, sub_idx).
        let mut candidates_per_req: Vec<Vec<Vec<usize>>> = Vec::with_capacity(claim.requests.len());
        for req in &claim.requests {
            let subs: &[DraSubRequestInput] = match &req.mode {
                DraRequestMode::Exactly(sub) => core::slice::from_ref(sub),
                DraRequestMode::FirstAvailable(subs) => subs.as_slice(),
            };
            let mut sub_cands = Vec::with_capacity(subs.len());
            for sub in subs {
                let cands = self.matching_devices_for_sub(sub, visible, used_exclusive, eval);
                sub_cands.push(cands);
            }
            candidates_per_req.push(sub_cands);
        }

        let mut chosen: Vec<ChosenDevice> = Vec::new();
        let mut local_used: BTreeSet<DeviceKey> = BTreeSet::new();
        let mut steps = 0usize;

        let ok = solve_requests(
            claim,
            0,
            visible,
            &candidates_per_req,
            &mut local_used,
            &mut chosen,
            &mut steps,
        );
        if !ok {
            return Err(FailReason::DraCannotAllocate);
        }

        // Commit newly chosen exclusive devices so subsequent claims of the same
        // pod cannot reuse them.
        build_claim_allocation(claim, node_name, visible, &chosen, used_exclusive)
    }

    fn matching_devices_for_sub<E: DeviceSelectorEval>(
        &self,
        sub: &DraSubRequestInput,
        visible: &[VisibleDevice<'_>],
        used_exclusive: &BTreeSet<DeviceKey>,
        eval: &mut E,
    ) -> Vec<usize> {
        let Some(class) = self.classes.get(&sub.device_class_name) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (idx, vd) in visible.iter().enumerate() {
            // Exclusive availability check.
            if !sub.admin_access
                && !vd.device.allow_multiple_allocations
                && used_exclusive.contains(&vd.key)
            {
                continue;
            }
            // For `All` mode, require a complete pool.
            if sub.allocation_mode == DraAllocationMode::All && !vd.pool_complete {
                continue;
            }
            // Device taints / tolerations check.
            if !device_taints_tolerated(&vd.device.taints, &sub.tolerations) {
                continue;
            }
            // Capacity requirements check.
            if !device_satisfies_capacity(vd.driver, vd.device, &sub.capacity_requests) {
                continue;
            }
            let view = DraDeviceView {
                driver: vd.driver,
                pool: vd.pool,
                device: vd.device,
            };
            // DeviceClass CEL selectors.
            let class_ok = class
                .cel_selectors
                .iter()
                .all(|expr| eval.eval_selector(expr, view).unwrap_or(false));
            if !class_ok {
                continue;
            }
            // Request CEL selectors.
            let req_ok = sub
                .cel_selectors
                .iter()
                .all(|expr| eval.eval_selector(expr, view).unwrap_or(false));
            if !req_ok {
                continue;
            }
            out.push(idx);
        }
        out
    }

    /// Atomically reserves `plan` in memory under `(owner_uid, attempt)`.
    ///
    /// Rejects if a concurrent reservation already claimed an exclusive device
    /// or filled a claim's `reservedFor` limit.
    pub fn reserve(
        &mut self,
        owner_uid: &str,
        attempt: u64,
        consumer: &DraConsumerRef,
        plan: &DraPodAllocationPlan,
    ) -> Result<(), Error> {
        // Validate everything before mutating so Reserve is all-or-nothing.
        let multi_allowed: BTreeSet<DeviceKey> = self
            .active_slices()
            .into_iter()
            .flat_map(|s| {
                s.devices
                    .iter()
                    .filter(|d| d.allow_multiple_allocations)
                    .map(|d| DeviceKey {
                        driver: s.driver.clone(),
                        pool: s.pool_name.clone(),
                        device: d.name.clone(),
                    })
            })
            .collect();
        let used = self.collect_used_exclusive_devices(&multi_allowed, &[]);

        for (key, alloc) in &plan.new_allocations {
            if self.effective_allocation(key).is_some() {
                return Err(err_claim_allocated(key));
            }
            for res in &alloc.results {
                if !res.admin_access {
                    let dk = res.key();
                    if !multi_allowed.contains(&dk) && used.contains(&dk) {
                        return Err(err_device_in_use(&dk));
                    }
                }
            }
        }
        for key in &plan.existing_claims {
            let reserved = self.effective_reserved_uids(key);
            if !reserved.contains(&consumer.uid)
                && reserved.len() >= RESOURCE_CLAIM_MAX_RESERVED_FOR
            {
                return Err(err_reserved_for_full(key));
            }
        }

        // Commit reservations.
        let owner: std::sync::Arc<str> = std::sync::Arc::from(owner_uid);
        for (key, alloc) in &plan.new_allocations {
            self.assumed
                .entry(key.clone())
                .or_default()
                .push(AssumedClaimEntry {
                    owner_uid: std::sync::Arc::clone(&owner),
                    attempt,
                    consumer: consumer.clone(),
                    allocation: Some(alloc.clone()),
                });
        }
        for key in &plan.existing_claims {
            self.assumed
                .entry(key.clone())
                .or_default()
                .push(AssumedClaimEntry {
                    owner_uid: std::sync::Arc::clone(&owner),
                    attempt,
                    consumer: consumer.clone(),
                    allocation: None,
                });
        }
        Ok(())
    }

    /// Reverts all in-memory reservations owned by `(owner_uid, attempt)`.
    /// Returns `true` if at least one reservation was released.
    pub fn unreserve(&mut self, owner_uid: &str, attempt: u64) -> bool {
        let mut released = false;
        let mut empty_keys = Vec::new();
        for (key, entries) in &mut self.assumed {
            let before = entries.len();
            entries.retain(|e| !(&*e.owner_uid == owner_uid && e.attempt == attempt));
            if entries.len() != before {
                released = true;
            }
            if entries.is_empty() {
                empty_keys.push(key.clone());
            }
        }
        for k in empty_keys {
            self.assumed.remove(&k);
        }
        released
    }

    /// Drops the in-memory assumed entries for `(owner_uid, attempt)` once the
    /// Pod bind is confirmed (persisted informer state supersedes them).
    pub fn confirm_reservation(&mut self, owner_uid: &str, attempt: u64) {
        self.unreserve(owner_uid, attempt);
    }

    /// Number of claims with active in-memory assumed reservations.
    #[must_use]
    pub fn num_assumed_claims(&self) -> usize {
        self.assumed.len()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum EffectiveSelection {
    NodeName,
    AllNodes,
    NodeSelector(Vec<NodeSelectorTermInput>),
}

#[derive(Clone, Debug)]
struct VisibleDevice<'a> {
    key: DeviceKey,
    driver: &'a str,
    pool: &'a str,
    device: &'a DraDeviceInput,
    effective_selection: EffectiveSelection,
    pool_complete: bool,
}

#[cold]
#[inline(never)]
fn err_claim_allocated(key: &str) -> Error {
    err_cold(
        ErrorKind::InvalidInput,
        format!("DRA Reserve: claim {key} is already allocated"),
    )
}

#[cold]
#[inline(never)]
fn err_device_in_use(dk: &DeviceKey) -> Error {
    err_cold(
        ErrorKind::InvalidInput,
        format!(
            "DRA Reserve: device {}/{}/{} already exclusively allocated",
            dk.driver, dk.pool, dk.device
        ),
    )
}

#[cold]
#[inline(never)]
fn err_reserved_for_full(key: &str) -> Error {
    err_cold(
        ErrorKind::InvalidInput,
        format!("DRA Reserve: claim {key} reservedFor is full"),
    )
}

#[derive(Copy, Clone, Debug)]
struct ChosenDevice {
    req_idx: usize,
    sub_idx: Option<usize>,
    visible_idx: usize,
    admin_access: bool,
}

fn build_claim_allocation(
    claim: &ResourceClaimInput,
    node_name: &str,
    visible: &[VisibleDevice<'_>],
    chosen: &[ChosenDevice],
    used_exclusive: &mut BTreeSet<DeviceKey>,
) -> Result<DraClaimAllocation, FailReason> {
    let mut results = Vec::with_capacity(chosen.len());
    let mut selections: Vec<EffectiveSelection> = Vec::with_capacity(chosen.len());
    // PERF-ALLOW(hot-loop-alloc): post-solve materialization of owned allocation output (runs once per winning claim).
    for (idx, c) in chosen.iter().enumerate() {
        let Some(vd) = visible.get(c.visible_idx) else {
            return Err(FailReason::DraCannotAllocate);
        };
        if !c.admin_access && !vd.device.allow_multiple_allocations {
            used_exclusive.insert(vd.key.clone());
        }
        let req_label = format_request_label(claim, c.req_idx, c.sub_idx);
        let share_id = vd
            .device
            .allow_multiple_allocations
            .then(|| format!("share-{}-{req_label}-{idx}", claim.uid));
        results.push(DraAllocatedDevice {
            request: req_label,
            driver: vd.driver.to_owned(),
            pool: vd.pool.to_owned(),
            device: vd.device.name.clone(),
            admin_access: c.admin_access,
            share_id,
        });
        selections.push(vd.effective_selection.clone());
    }
    let node_selector = compute_allocation_node_selector(&selections, node_name);
    Ok(DraClaimAllocation {
        results,
        node_selector,
    })
}

fn format_request_label(
    claim: &ResourceClaimInput,
    req_idx: usize,
    sub_idx: Option<usize>,
) -> String {
    let Some(req) = claim.requests.get(req_idx) else {
        return String::new();
    };
    match (sub_idx, &req.mode) {
        (Some(si), DraRequestMode::FirstAvailable(subs)) => {
            if let Some(sub) = subs.get(si) {
                return format!("{}/{}", req.name, sub.name);
            }
            req.name.clone()
        }
        _ => req.name.clone(),
    }
}

fn device_node_visibility(
    slice: &ResourceSliceInput,
    dev: &DraDeviceInput,
    node: &NodeInfo,
    node_name: &str,
    interner: &Interner,
) -> Option<EffectiveSelection> {
    let base = match &slice.node_selection {
        DraNodeSelection::NodeName(n) => {
            if n == node_name {
                EffectiveSelection::NodeName
            } else {
                return None;
            }
        }
        DraNodeSelection::AllNodes => EffectiveSelection::AllNodes,
        DraNodeSelection::NodeSelector(terms) => {
            if matches_node_selector_terms(terms, &node.labels, node.name, interner) {
                EffectiveSelection::NodeSelector(terms.clone())
            } else {
                return None;
            }
        }
        DraNodeSelection::PerDevice => {
            if let Some(n) = dev.node_name.as_deref() {
                if n == node_name {
                    EffectiveSelection::NodeName
                } else {
                    return None;
                }
            } else if dev.all_nodes == Some(true) {
                EffectiveSelection::AllNodes
            } else {
                let terms = dev.node_selector.as_deref()?;
                if matches_node_selector_terms(terms, &node.labels, node.name, interner) {
                    EffectiveSelection::NodeSelector(terms.to_vec())
                } else {
                    return None;
                }
            }
        }
    };
    if dev.binds_to_node {
        Some(EffectiveSelection::NodeName)
    } else {
        Some(base)
    }
}

fn device_taints_tolerated(taints: &[DraDeviceTaint], tolerations: &[DraDeviceToleration]) -> bool {
    taints.iter().all(|t| {
        if t.effect != "NoSchedule" && t.effect != "NoExecute" {
            return true;
        }
        tolerations.iter().any(|tol| tol.tolerates(t))
    })
}

fn device_satisfies_capacity(
    driver: &str,
    dev: &DraDeviceInput,
    requests: &[(String, i128)],
) -> bool {
    requests.iter().all(|(req_name, req_milli)| {
        let found = lookup_capacity_milli(driver, dev, req_name);
        found.is_some_and(|avail| avail >= *req_milli)
    })
}

fn lookup_capacity_milli(driver: &str, dev: &DraDeviceInput, name: &str) -> Option<i128> {
    if let Some((_, v)) = dev.capacity_milli.iter().find(|(k, _)| k == name) {
        return Some(*v);
    }
    if let Some((dom, short)) = name.split_once('/') {
        if dom == driver {
            if let Some((_, v)) = dev.capacity_milli.iter().find(|(k, _)| k == short) {
                return Some(*v);
            }
        }
    } else {
        for (k, v) in &dev.capacity_milli {
            if let Some((dom, short)) = k.split_once('/') {
                if dom == driver && short == name {
                    return Some(*v);
                }
            }
        }
    }
    None
}

/// Looks up a device attribute supporting both qualified (`"<driver>/<name>"`)
/// and short (`"<name>"`) forms.
#[must_use]
pub fn lookup_device_attribute<'a>(
    driver: &str,
    dev: &'a DraDeviceInput,
    attr_name: &str,
) -> Option<&'a DraAttributeValue> {
    if let Some((_, v)) = dev.attributes.iter().find(|(k, _)| k == attr_name) {
        return Some(v);
    }
    if let Some((dom, short)) = attr_name.split_once('/') {
        if dom == driver {
            if let Some((_, v)) = dev.attributes.iter().find(|(k, _)| k == short) {
                return Some(v);
            }
        }
    } else {
        for (k, v) in &dev.attributes {
            if let Some((dom, short)) = k.split_once('/') {
                if dom == driver && short == attr_name {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn constraint_applies(
    claim: &ResourceClaimInput,
    c: &DraConstraintInput,
    chosen: &ChosenDevice,
) -> bool {
    if c.requests.is_empty() {
        return true;
    }
    let Some(req) = claim.requests.get(chosen.req_idx) else {
        return false;
    };
    let sub_name = match (chosen.sub_idx, &req.mode) {
        (Some(si), DraRequestMode::FirstAvailable(subs)) => subs.get(si).map(|s| s.name.as_str()),
        _ => None,
    };
    c.requests.iter().any(|r| {
        if r == &req.name {
            return true;
        }
        if let Some(sn) = sub_name {
            if let Some((parent, child)) = r.split_once('/') {
                return parent == req.name && child == sn;
            }
        }
        false
    })
}

fn constraints_hold(
    claim: &ResourceClaimInput,
    visible: &[VisibleDevice<'_>],
    chosen: &[ChosenDevice],
) -> bool {
    let mut seen: Vec<&DraAttributeValue> = Vec::new();
    for c in &claim.constraints {
        if let Some(attr_name) = c.match_attribute.as_deref() {
            let mut expected: Option<&DraAttributeValue> = None;
            for ch in chosen {
                if !constraint_applies(claim, c, ch) {
                    continue;
                }
                let Some(vd) = visible.get(ch.visible_idx) else {
                    return false;
                };
                let Some(val) = lookup_device_attribute(vd.driver, vd.device, attr_name) else {
                    return false;
                };
                match expected {
                    None => expected = Some(val),
                    Some(exp) if exp != val => return false,
                    Some(_) => {}
                }
            }
        }
        if let Some(attr_name) = c.distinct_attribute.as_deref() {
            seen.clear();
            for ch in chosen {
                if !constraint_applies(claim, c, ch) {
                    continue;
                }
                let Some(vd) = visible.get(ch.visible_idx) else {
                    return false;
                };
                let Some(val) = lookup_device_attribute(vd.driver, vd.device, attr_name) else {
                    return false;
                };
                if seen.contains(&val) {
                    return false;
                }
                seen.push(val);
            }
        }
    }
    true
}

fn solve_requests(
    claim: &ResourceClaimInput,
    req_idx: usize,
    visible: &[VisibleDevice<'_>],
    candidates_per_req: &[Vec<Vec<usize>>],
    local_used: &mut BTreeSet<DeviceKey>,
    chosen: &mut Vec<ChosenDevice>,
    steps: &mut usize,
) -> bool {
    if req_idx >= claim.requests.len() {
        return true;
    }
    if *steps >= MAX_SOLVER_STEPS {
        return false;
    }
    let Some(req) = claim.requests.get(req_idx) else {
        return false;
    };
    let Some(sub_cands_list) = candidates_per_req.get(req_idx) else {
        return false;
    };

    match &req.mode {
        DraRequestMode::Exactly(sub) => {
            let cands = sub_cands_list.first().map_or(&[][..], Vec::as_slice);
            solve_sub_request(
                claim,
                req_idx,
                None,
                sub,
                cands,
                visible,
                candidates_per_req,
                local_used,
                chosen,
                steps,
            )
        }
        DraRequestMode::FirstAvailable(subs) => {
            for (sub_i, sub) in subs.iter().enumerate() {
                let cands = sub_cands_list.get(sub_i).map_or(&[][..], Vec::as_slice);
                if solve_sub_request(
                    claim,
                    req_idx,
                    Some(sub_i),
                    sub,
                    cands,
                    visible,
                    candidates_per_req,
                    local_used,
                    chosen,
                    steps,
                ) {
                    return true;
                }
            }
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn solve_sub_request(
    claim: &ResourceClaimInput,
    req_idx: usize,
    sub_idx: Option<usize>,
    sub: &DraSubRequestInput,
    cands: &[usize],
    visible: &[VisibleDevice<'_>],
    candidates_per_req: &[Vec<Vec<usize>>],
    local_used: &mut BTreeSet<DeviceKey>,
    chosen: &mut Vec<ChosenDevice>,
    steps: &mut usize,
) -> bool {
    *steps = steps.saturating_add(1);
    if *steps >= MAX_SOLVER_STEPS {
        return false;
    }

    match sub.allocation_mode {
        DraAllocationMode::All => {
            let mut picked_keys: Vec<DeviceKey> = Vec::new();
            let chosen_mark = chosen.len();
            for &vi in cands {
                let Some(vd) = visible.get(vi) else {
                    continue;
                };
                if !sub.admin_access
                    && !vd.device.allow_multiple_allocations
                    && local_used.contains(&vd.key)
                {
                    continue;
                }
                if !sub.admin_access && !vd.device.allow_multiple_allocations {
                    local_used.insert(vd.key.clone());
                    picked_keys.push(vd.key.clone());
                }
                chosen.push(ChosenDevice {
                    req_idx,
                    sub_idx,
                    visible_idx: vi,
                    admin_access: sub.admin_access,
                });
            }
            let ok = chosen.len() > chosen_mark
                && constraints_hold(claim, visible, chosen)
                && solve_requests(
                    claim,
                    req_idx + 1,
                    visible,
                    candidates_per_req,
                    local_used,
                    chosen,
                    steps,
                );
            if ok {
                return true;
            }
            chosen.truncate(chosen_mark);
            for k in picked_keys {
                local_used.remove(&k);
            }
            false
        }
        DraAllocationMode::ExactCount(count) => {
            let need = usize::try_from(count.max(1)).unwrap_or(usize::MAX);
            pick_exact(
                claim,
                req_idx,
                sub_idx,
                sub,
                cands,
                0,
                need,
                visible,
                candidates_per_req,
                local_used,
                chosen,
                steps,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pick_exact(
    claim: &ResourceClaimInput,
    req_idx: usize,
    sub_idx: Option<usize>,
    sub: &DraSubRequestInput,
    cands: &[usize],
    start: usize,
    remaining: usize,
    visible: &[VisibleDevice<'_>],
    candidates_per_req: &[Vec<Vec<usize>>],
    local_used: &mut BTreeSet<DeviceKey>,
    chosen: &mut Vec<ChosenDevice>,
    steps: &mut usize,
) -> bool {
    if remaining == 0 {
        return solve_requests(
            claim,
            req_idx + 1,
            visible,
            candidates_per_req,
            local_used,
            chosen,
            steps,
        );
    }
    if *steps >= MAX_SOLVER_STEPS || start + remaining > cands.len() {
        return false;
    }

    for pos in start..=(cands.len() - remaining) {
        *steps = steps.saturating_add(1);
        if *steps >= MAX_SOLVER_STEPS {
            return false;
        }
        let Some(&vi) = cands.get(pos) else {
            continue;
        };
        let Some(vd) = visible.get(vi) else {
            continue;
        };
        let exclusive = !sub.admin_access && !vd.device.allow_multiple_allocations;
        if exclusive && local_used.contains(&vd.key) {
            continue;
        }
        if exclusive {
            local_used.insert(vd.key.clone());
        }
        chosen.push(ChosenDevice {
            req_idx,
            sub_idx,
            visible_idx: vi,
            admin_access: sub.admin_access,
        });

        let ok = constraints_hold(claim, visible, chosen)
            && pick_exact(
                claim,
                req_idx,
                sub_idx,
                sub,
                cands,
                pos + 1,
                remaining - 1,
                visible,
                candidates_per_req,
                local_used,
                chosen,
                steps,
            );
        if ok {
            return true;
        }
        chosen.pop();
        if exclusive {
            local_used.remove(&vd.key);
        }
    }
    false
}

fn compute_allocation_node_selector(
    selections: &[EffectiveSelection],
    node_name: &str,
) -> Option<Vec<NodeSelectorTermInput>> {
    let pin_node = || {
        Some(vec![NodeSelectorTermInput {
            match_expressions: Vec::new(),
            match_fields: vec![RequirementInput::new("metadata.name", "In", &[node_name])],
        }])
    };
    let mut shared_terms: Option<&[NodeSelectorTermInput]> = None;
    for sel in selections {
        match sel {
            EffectiveSelection::NodeName => return pin_node(),
            EffectiveSelection::AllNodes => {}
            EffectiveSelection::NodeSelector(terms) => match shared_terms {
                None => shared_terms = Some(terms.as_slice()),
                Some(prev) if prev == terms.as_slice() => {}
                Some(_) => return pin_node(),
            },
        }
    }
    shared_terms.map(<[NodeSelectorTermInput]>::to_vec)
}
