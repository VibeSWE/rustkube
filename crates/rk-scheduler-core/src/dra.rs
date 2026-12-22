//! Dynamic Resource Allocation (DRA) structured-parameters core allocator
//! (`resource.k8s.io/v1` `DeviceClass`, `ResourceSlice`, `ResourceClaim`).
//!
//! Pure, deterministic, zero-async, zero-external-dependency core:
//!
//! * **Pool inventory** (rebuilt once per `ResourceSlice` change, cached by
//!   [`DraState::generation`]): per `(driver, pool.name)` only devices from
//!   the **latest** `pool.generation` are active, and a pool is *complete*
//!   only when every one of its `resourceSliceCount` slices of that
//!   generation is present, they agree on the count and no device name is
//!   duplicated. Incomplete pools are never allocated from (`ExactCount`
//!   skips them; `All` is deferred when any potentially matching device
//!   lives in one).
//! * **Node visibility**: `nodeName`, `allNodes`, `nodeSelector` and
//!   `perDeviceNodeSelection`.
//! * **Matching**: `DeviceClass` + request CEL selectors through the
//!   statically dispatched [`DeviceSelectorEval`]; evaluation errors are
//!   propagated ([`DraAllocError::Eval`]), never coerced to `false`, so `All`
//!   can never silently skip an errored device. Device taints / tolerations,
//!   capacity requests (with the device's `requestPolicy`). Devices with
//!   `bindingConditions` are allocated like any other (their conditions are
//!   copied into the result; pools holding such devices are tried last, like
//!   upstream) and an allocated claim follows [`claim_binding_state`]:
//!   pending and unexpired passes Filter (PreBind waits), failed or timed out
//!   rejects every node.
//! * **Shared counters** (partitionable devices, upstream
//!   `checkAvailableCounters`): each pool's `sharedCounters` minus the
//!   `consumesCounters` of every allocated device of that pool is what the
//!   devices being allocated may still consume — across claims and within
//!   one claim. Counter names are resolved to indices when the inventory is
//!   rebuilt; the per-cycle availability lives in [`DraUsage`] and the
//!   in-search consumption in [`DraScratch`], so the search stays
//!   allocation-free. A pool with a duplicate counter set, or a device
//!   consuming an unknown counter, is invalid and never allocated from.
//! * **One backtracking search over every unallocated claim of the pod**
//!   ([`DraState::solve_node`]): `ExactCount`, `All` (the FULL matching set
//!   must be available or the request fails), `firstAvailable` alternatives,
//!   per-claim `matchAttribute` / `distinctAttribute` constraints with
//!   set semantics for list-valued attributes, and the API limit of
//!   [`MAX_ALLOCATION_RESULTS`] results per claim enforced during search.
//! * **Exclusive vs shared devices**: an existing result without a `shareID`
//!   keeps its device exclusive even if a newer slice advertises
//!   `allowMultipleAllocations`; shared devices track persisted, assumed and
//!   in-plan `consumedCapacity` per capacity (after the `requestPolicy`).
//!   Allocated claims keep counting while terminating (`deletionTimestamp`)
//!   until deallocated or deleted from the cache.
//! * **Assumptions**: in-flight reservations owned by `(pod uid, attempt)`
//!   ([`DraState::reserve`] / [`DraState::unreserve`]) plus persisted-write
//!   records ([`DraState::record_persisted`]) that override the informer's
//!   view of a claim (same UID) until it observes a `resourceVersion` at least
//!   as new, or the claim's deletion, independently of the Pod bind outcome.
//! * **Preemption**: device occupancy is fixed for the whole scheduling
//!   attempt, exactly like upstream (`GatherAllocatedState` runs once in
//!   PreFilter and the plugin has no `PreFilterExtensions` / `RemovePod`).
//!   Deleting a pod never deallocates a `ResourceClaim` by itself — a
//!   standalone claim stays allocated, and a generated one only goes away
//!   once the garbage collector deleted it — so the victim simulation never
//!   treats a victim's devices as free (`removed_pod_uids` is accepted for
//!   call-shape compatibility and has no effect).
//! * The steady-state search ([`DraState::solve_node`] with a reused
//!   [`DraScratch`] and [`DraUsage`]) performs zero heap allocations
//!   (`tests/alloc.rs`); owned [`DraPodAllocationPlan`]s are materialized
//!   only for the winning node ([`DraState::materialize`]).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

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

/// Kubernetes `resource.AllocationResultsMaxSize`: at most 32
/// `DeviceRequestAllocationResult`s per claim (enforced during search, so a
/// `firstAvailable` alternative can be chosen instead of failing at PreBind).
pub const MAX_ALLOCATION_RESULTS: usize = 32;

/// Kubernetes `resource.FirstAvailableDeviceRequestMaxSize`: upper bound on
/// `firstAvailable` alternatives per request, used for prioritized-list
/// scoring (`FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE - index`).
pub const FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE: i64 = 8;

/// Finalizer protecting an allocated `ResourceClaim` from deletion while its
/// devices are in use (upstream `resourceapi.Finalizer`).
pub const DELETE_PROTECTION_FINALIZER: &str = "resource.kubernetes.io/delete-protection";

/// Annotation marking a scheduler-created implicit `ResourceClaim` for
/// DeviceClass-backed extended resources (upstream
/// `resourceapi.ExtendedResourceClaimAnnotation`).
pub const EXTENDED_RESOURCE_CLAIM_ANNOTATION: &str =
    "resource.kubernetes.io/extended-resource-claim";

/// Prefix for implicit DeviceClass-backed extended resource names (upstream
/// `resourceapi.ResourceDeviceClassPrefix`).
pub const RESOURCE_DEVICE_CLASS_PREFIX: &str = "deviceclass.resource.kubernetes.io/";

/// Nano-units per whole unit for exact [`DraCapacity`] amounts.
pub const NANO: i128 = 1_000_000_000;

/// Upper bound on backtracking steps per node so adversarial constraint
/// graphs never hang a scheduling cycle.
const MAX_SOLVER_STEPS: usize = 100_000;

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
///
/// `Version` / `Versions` hold semantic-version strings; `rk-scheduler`
/// surfaces them to CEL device selectors as typed `kubernetes.Semver`.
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

/// One element of a (possibly list-valued) attribute: scalars are singleton
/// sets for `matchAttribute` / `distinctAttribute`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum AttrElem<'a> {
    Int(i64),
    Bool(bool),
    Str(&'a str),
    Ver(&'a str),
}

impl DraAttributeValue {
    fn len(&self) -> usize {
        match self {
            Self::Int(_) | Self::Bool(_) | Self::String(_) | Self::Version(_) => 1,
            Self::Ints(v) => v.len(),
            Self::Bools(v) => v.len(),
            Self::Strings(v) | Self::Versions(v) => v.len(),
        }
    }

    fn elem(&self, i: usize) -> Option<AttrElem<'_>> {
        match self {
            Self::Int(v) => (i == 0).then_some(AttrElem::Int(*v)),
            Self::Bool(v) => (i == 0).then_some(AttrElem::Bool(*v)),
            Self::String(v) => (i == 0).then_some(AttrElem::Str(v)),
            Self::Version(v) => (i == 0).then_some(AttrElem::Ver(v)),
            Self::Ints(v) => v.get(i).map(|x| AttrElem::Int(*x)),
            Self::Bools(v) => v.get(i).map(|x| AttrElem::Bool(*x)),
            Self::Strings(v) => v.get(i).map(|x| AttrElem::Str(x)),
            Self::Versions(v) => v.get(i).map(|x| AttrElem::Ver(x)),
        }
    }

    fn contains(&self, e: AttrElem<'_>) -> bool {
        (0..self.len()).any(|i| self.elem(i) == Some(e))
    }

    fn intersects(&self, other: &Self) -> bool {
        (0..self.len()).any(|i| self.elem(i).is_some_and(|e| other.contains(e)))
    }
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
    /// `tolerationSeconds` (carried into the allocation result).
    pub toleration_seconds: Option<i64>,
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

/// `CapacityRequestPolicyRange` (exact nano-units).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraValidRange {
    /// `min` (required).
    pub min: i128,
    /// `max`.
    pub max: Option<i128>,
    /// `step`.
    pub step: Option<i128>,
}

/// `CapacityRequestPolicy` of a shareable device capacity (exact nano-units).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraRequestPolicy {
    /// `default`: consumed when the request does not name this capacity.
    pub default: Option<i128>,
    /// `validValues` (ascending): a request is rounded up to the smallest
    /// valid value; none large enough makes the device ineligible.
    pub valid_values: Vec<i128>,
    /// `validRange`: a request is raised to `min`, rounded up to
    /// `min + k * step` and must not exceed `max`.
    pub valid_range: Option<DraValidRange>,
}

impl DraRequestPolicy {
    /// Amount actually consumed for a `requested` amount (`None`: the request
    /// violates the policy).
    #[must_use]
    pub fn apply(&self, requested: i128) -> Option<i128> {
        if let Some(r) = &self.valid_range {
            let mut v = requested.max(r.min);
            if let Some(step) = r.step.filter(|s| *s > 0) {
                let over = v.checked_sub(r.min)?;
                let k = over.checked_add(step - 1)? / step;
                v = r.min.checked_add(k.checked_mul(step)?)?;
            }
            if r.max.is_some_and(|max| v > max) {
                return None;
            }
            return Some(v);
        }
        if !self.valid_values.is_empty() {
            return self
                .valid_values
                .iter()
                .copied()
                .filter(|v| *v >= requested)
                .min();
        }
        Some(requested)
    }
}

/// One `Device.capacity` entry.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraCapacity {
    /// Capacity name (short or `<domain>/<name>`).
    pub name: String,
    /// Exact amount in nano-units (sub-milli quantities keep their order).
    pub value: i128,
    /// Raw `Quantity` string (for CEL `quantity()` evaluation).
    pub raw: String,
    /// `requestPolicy` (consulted only for `allowMultipleAllocations`).
    pub request_policy: Option<DraRequestPolicy>,
    /// `true` when the capacity or its request policy contained a `Quantity`
    /// that could not be represented exactly in `i128` nano-units (fails
    /// capacity allocation conservatively instead of saturating).
    pub overflow: bool,
}

impl DraCapacity {
    /// Capacity `name` = `nano` nano-units (`raw` is its `Quantity` string).
    #[must_use]
    pub fn new(name: &str, nano: i128, raw: &str) -> Self {
        Self {
            name: name.to_owned(),
            value: nano,
            raw: raw.to_owned(),
            request_policy: None,
            overflow: false,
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
    /// `Device.capacity`.
    pub capacity: Vec<DraCapacity>,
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
    /// `Device.bindingConditions`: external conditions that must become
    /// `True` before the pod may bind. Copied into the allocation result;
    /// PreBind waits for them ([`claim_binding_state`]).
    pub binding_conditions: Vec<String>,
    /// `Device.bindingFailureConditions`.
    pub binding_failure_conditions: Vec<String>,
    /// `Device.consumesCounters`: what allocating this device draws from
    /// the pool's shared counter sets.
    pub consumes_counters: Vec<DraCounterConsumption>,
}

/// Mirror of `resource.k8s.io/v1.CounterSet`: one named set of shared
/// counters of a pool (`ResourceSlice.spec.sharedCounters`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraCounterSet {
    /// `CounterSet.name` (unique within the pool).
    pub name: String,
    /// `CounterSet.counters`: `(name, value)` in exact nano-units.
    pub counters: Vec<(String, i128)>,
    /// Counter names in this set whose `Quantity` overflowed `i128` nano-units.
    pub overflow_counters: Vec<String>,
}

/// Mirror of `resource.k8s.io/v1.DeviceCounterConsumption`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraCounterConsumption {
    /// `counterSet`: the pool counter set consumed from.
    pub counter_set: String,
    /// `counters`: `(name, amount)` in exact nano-units.
    pub counters: Vec<(String, i128)>,
    /// Counter names whose consumed `Quantity` overflowed `i128` nano-units.
    pub overflow_counters: Vec<String>,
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
    /// `spec.extendedResourceName` (explicit extended resource backed by this class).
    pub extended_resource_name: Option<String>,
    /// `metadata.creationTimestamp` in Unix nanoseconds (used to prefer the
    /// newer `DeviceClass` when two classes declare the same
    /// `extendedResourceName`, matching upstream `ExtendedResourceCache`).
    pub creation_timestamp_nanos: i128,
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
    /// `capacity.requests` in exact nano-units.
    pub capacity_requests: Vec<(String, i128)>,
    /// `true` when any requested capacity `Quantity` overflowed `i128` nano-units
    /// (fails capacity matching conservatively instead of saturating).
    pub capacity_overflow: bool,
}

/// `DeviceRequest` mode (`exactly` vs `firstAvailable`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DraRequestMode {
    /// `DeviceRequest.exactly`.
    Exactly(DraSubRequestInput),
    /// `DeviceRequest.firstAvailable` (tried in declaration order).
    FirstAvailable(Vec<DraSubRequestInput>),
}

impl DraRequestMode {
    /// Sub-requests (one for `exactly`).
    #[must_use]
    pub fn subs(&self) -> &[DraSubRequestInput] {
        match self {
            Self::Exactly(sub) => core::slice::from_ref(sub),
            Self::FirstAvailable(subs) => subs,
        }
    }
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
    /// `matchAttribute`: the covered devices' attribute value sets must have
    /// a non-empty common intersection (scalars are singleton sets).
    pub match_attribute: Option<String>,
    /// `distinctAttribute`: the covered devices' attribute value sets must be
    /// pairwise disjoint.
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
    /// `shareID`: a canonical lowercase UUID for an allocation of a shareable
    /// (`allowMultipleAllocations`) device; `None` marks the device
    /// **exclusively** allocated.
    pub share_id: Option<String>,
    /// `consumedCapacity` (shared devices), exact nano-units.
    pub consumed_capacity: Vec<(String, i128)>,
    /// `true` when any persisted `consumedCapacity` `Quantity` overflowed `i128`
    /// nano-units (prevents further shared allocations on this device).
    pub capacity_overflow: bool,
    /// `tolerations` of the satisfied (sub-)request.
    pub tolerations: Vec<DraDeviceToleration>,
    /// `bindingConditions` copied from the device.
    pub binding_conditions: Vec<String>,
    /// `bindingFailureConditions` copied from the device.
    pub binding_failure_conditions: Vec<String>,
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

/// Mirror of `resource.k8s.io/v1.AllocationResult` (device part).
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

/// Mirror of `resource.k8s.io/v1.AllocatedDeviceStatus` (conditions used to
/// verify `bindingConditions` / `bindingFailureConditions` on already-allocated
/// claims).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraAllocatedDeviceStatus {
    /// Driver name.
    pub driver: String,
    /// Pool name.
    pub pool: String,
    /// Device name.
    pub device: String,
    /// Optional `shareID` (canonical lowercase UUID).
    pub share_id: Option<String>,
    /// `(condition_type, status)` pairs (e.g. `("Ready", "True")`).
    pub conditions: Vec<(String, String)>,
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
    /// UID of the **controlling** Pod (`ownerReferences` entry with
    /// `kind: Pod` and `controller: true`), e.g. a claim generated from a
    /// `ResourceClaimTemplate`.
    pub owner_pod_uid: Option<String>,
    /// `spec.devices.requests`.
    pub requests: Vec<DraRequestInput>,
    /// `spec.devices.constraints`.
    pub constraints: Vec<DraConstraintInput>,
    /// `status.allocation`.
    pub allocation: Option<DraClaimAllocation>,
    /// `status.reservedFor`.
    pub reserved_for: Vec<DraConsumerRef>,
    /// `status.devices` (driver-reported allocated device conditions).
    pub device_statuses: Vec<DraAllocatedDeviceStatus>,
    /// `status.allocation.allocationTimestamp` (Unix epoch seconds): start of
    /// the `bindingConditions` timeout.
    pub allocation_timestamp_secs: Option<i64>,
}

/// Binding-condition state of an allocated claim (upstream
/// `isClaimReadyForBinding` + `isClaimTimeout`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DraBindingState {
    /// No `bindingConditions`, or every one is `True` and no
    /// `bindingFailureConditions` is `True`: the pod may bind.
    Ready,
    /// Some `bindingConditions` is not `True` yet (or the device has no
    /// status) and the timeout has not expired: Filter passes, PreBind waits.
    Pending,
    /// A `bindingFailureConditions` is `True` (upstream
    /// `ErrDeviceBindingFailed`).
    Failed,
    /// Not ready and `allocationTimestamp + timeout` is in the past (upstream
    /// `ErrDeviceBindingTimeout`).
    TimedOut,
}

/// Wall-clock inputs of the `bindingConditions` timeout (upstream
/// `DynamicResourcesArgs.bindingTimeout`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DraBindingClock {
    /// Current time (Unix epoch seconds). Build it with [`Self::at`] to keep
    /// the sub-second part of the wall clock and of the timeout.
    pub now_secs: i64,
    /// Binding timeout in seconds.
    pub timeout_secs: i64,
}

impl DraBindingClock {
    /// The clock at wall-clock time `now` (since the Unix epoch) for a
    /// binding `timeout`, at full precision.
    ///
    /// Upstream compares `allocationTimestamp.Add(timeout).Before(now)` on
    /// nanoseconds, while an `allocationTimestamp` only has whole seconds on
    /// the wire. For a whole-second `ts`, `ts + timeout < now` holds exactly
    /// when `ts < ceil(now - timeout)`, so the two whole-second fields are
    /// normalised to `timeout_secs = floor(timeout)` and
    /// `now_secs = ceil(now - timeout) + timeout_secs`: the comparison
    /// [`claim_binding_state`] makes on them is then upstream's, with no
    /// truncation of either input (a claim allocated at `100` with a `600 s`
    /// timeout is expired at `700.000000001`, not only at `701`).
    #[must_use]
    pub fn at(now: core::time::Duration, timeout: core::time::Duration) -> Self {
        let nanos = |d: core::time::Duration| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX);
        let threshold = nanos(now).saturating_sub(nanos(timeout));
        let ceil_secs = threshold
            .div_euclid(NANO)
            .saturating_add(i128::from(threshold.rem_euclid(NANO) != 0));
        let timeout_secs = i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX);
        let clamp = |v: i128| i64::try_from(v).unwrap_or(if v < 0 { i64::MIN } else { i64::MAX });
        Self {
            now_secs: clamp(ceil_secs).saturating_add(timeout_secs),
            timeout_secs,
        }
    }
}

/// Classifies an allocated claim exactly like upstream v1.37.3
/// `isClaimReadyForBinding` followed by `isClaimTimeout`:
///
/// * results are visited in order and only those **with** `bindingConditions`
///   are considered;
/// * the device status is looked up by `(driver, pool, device)`; a missing
///   status is "not ready yet" (and ends the scan, like upstream);
/// * a `True` failure condition is [`DraBindingState::Failed`];
/// * a binding condition that is not `True` is "not ready yet";
/// * "not ready yet" is [`DraBindingState::TimedOut`] once
///   `allocationTimestamp + timeout < now` (never without a timestamp or a
///   `clock`), else [`DraBindingState::Pending`].
#[must_use]
pub fn claim_binding_state(
    alloc: &DraClaimAllocation,
    statuses: &[DraAllocatedDeviceStatus],
    allocation_timestamp_secs: Option<i64>,
    clock: Option<DraBindingClock>,
) -> DraBindingState {
    let mut ready = true;
    for res in &alloc.results {
        if res.binding_conditions.is_empty() {
            continue;
        }
        let Some(status) = statuses
            .iter()
            .find(|s| s.driver == res.driver && s.pool == res.pool && s.device == res.device)
        else {
            ready = false;
            break;
        };
        let is_true = |cond: &String| {
            status
                .conditions
                .iter()
                .any(|(t, v)| t == cond && v == "True")
        };
        if res.binding_failure_conditions.iter().any(is_true) {
            return DraBindingState::Failed;
        }
        if !res.binding_conditions.iter().all(is_true) {
            ready = false;
            break;
        }
    }
    if ready {
        return DraBindingState::Ready;
    }
    let expired = match (allocation_timestamp_secs, clock) {
        (Some(ts), Some(c)) => ts.saturating_add(c.timeout_secs) < c.now_secs,
        _ => false,
    };
    if expired {
        DraBindingState::TimedOut
    } else {
        DraBindingState::Pending
    }
}

impl ResourceClaimInput {
    /// `namespace/name` key.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }

    fn rv(&self) -> u64 {
        self.resource_version.parse().unwrap_or(0)
    }
}

/// One resolved `ResourceClaim` referenced by a Pod (`pod.spec.resourceClaims`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PodDraClaimRef {
    /// `pod.spec.resourceClaims[].name`.
    pub pod_claim_name: String,
    /// `namespace/claim_name` cache key.
    pub claim_key: String,
    /// `true` when resolved via `resourceClaimTemplateName`: the claim must
    /// then be controller-owned by the pod.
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
    /// `Ok(false)` is a non-match; `Err` (compile error, missing field, type
    /// error, non-boolean result, cost limit) aborts the allocation with
    /// [`DraAllocError::Eval`] — it is never treated as a non-match.
    fn eval_selector(&mut self, expr: &str, device: DraDeviceView<'_>) -> Result<bool, Error>;
}

/// Trivial selector evaluator that accepts every selector (for non-CEL
/// kernel tests).
#[derive(Copy, Clone, Debug, Default)]
pub struct AcceptAllSelectors;

impl DeviceSelectorEval for AcceptAllSelectors {
    #[inline]
    fn eval_selector(&mut self, _expr: &str, _device: DraDeviceView<'_>) -> Result<bool, Error> {
        Ok(true)
    }
}

/// Why DRA allocation failed on a node.
#[derive(Debug)]
pub enum DraAllocError {
    /// The node is unschedulable for the pod's claims.
    Unschedulable(FailReason),
    /// Selector evaluation failed: a scheduling **error** (upstream Filter
    /// `Error` status), not a non-match.
    Eval(Error),
}

impl DraAllocError {
    /// The diagnosis reason (`DraCannotAllocate` for evaluation errors).
    #[must_use]
    pub fn fail_reason(&self) -> FailReason {
        match self {
            Self::Unschedulable(r) => *r,
            Self::Eval(_) => FailReason::DraCannotAllocate,
        }
    }
}

impl From<FailReason> for DraAllocError {
    fn from(r: FailReason) -> Self {
        Self::Unschedulable(r)
    }
}

/// One extended resource requested by a pod that maps to a DRA `DeviceClass`
/// (explicit `DeviceClass.spec.extendedResourceName` or implicit
/// `deviceclass.resource.kubernetes.io/<class>`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraExtendedResourceRequest {
    /// Extended resource name (e.g. `example.com/gpu` or
    /// `deviceclass.resource.kubernetes.io/gpu`).
    pub resource_name: String,
    /// Resolved `DeviceClass` name.
    pub device_class_name: String,
    /// Per-container `ExactCount` requests for this resource (produced by
    /// upstream `createRequestsAndMappings`).
    pub requests: Vec<DraRequestInput>,
}

/// Implicit extended-resource claim allocation materialized for the winning node.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraExtendedAllocation {
    /// Synthetic claim key used to hold the in-memory reservation until PreBind
    /// creates the real `ResourceClaim`.
    pub claim_key: String,
    /// Extended resource names satisfied via DRA on the winning node (subset of
    /// the pod's DRA-mapped extended resources whose `node.allocatable == 0`).
    pub resource_names: Vec<String>,
    /// `spec.devices.requests` of the implicit `ResourceClaim` to create.
    pub requests: Vec<DraRequestInput>,
    /// Computed allocation for those requests.
    pub allocation: DraClaimAllocation,
}

/// Per-pod PreFilter summary produced by [`DraState::prefilter_pod`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraPodPreFilter {
    /// Pod UID.
    pub pod_uid: String,
    /// Already-allocated claim keys whose `nodeSelector` must match the node.
    pub allocated_claims: Vec<String>,
    /// Unallocated claim keys (sorted) that need fresh allocation.
    pub unallocated_claims: Vec<String>,
    /// `firstAvailable` score of the already-allocated claims (the same on
    /// every node): added to each node's rank so the normalized score weighs
    /// previously chosen alternatives like upstream.
    pub allocated_first_available_rank: i64,
    /// Extended resources requested by the pod that map to a `DeviceClass`.
    pub extended_resources: Vec<DraExtendedResourceRequest>,
    /// Synthetic in-memory claim key for the pod's implicit extended-resource claim.
    pub extended_claim_key: Option<String>,
    /// Existing extended-resource claim left over from a prior scheduling cycle
    /// (Filter rejects every node so PostFilter deletes it and retries fresh).
    pub stale_extended_claim: Option<String>,
}

impl DraPodPreFilter {
    /// `true` when the pod references at least one claim (explicit or implicit
    /// extended-resource claim).
    #[must_use]
    pub fn has_claims(&self) -> bool {
        !self.allocated_claims.is_empty()
            || !self.unallocated_claims.is_empty()
            || !self.extended_resources.is_empty()
            || self.stale_extended_claim.is_some()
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
    /// Implicit extended-resource claim to create and allocate in PreBind.
    pub extended_allocation: Option<DraExtendedAllocation>,
    /// `firstAvailable` preference score (higher = earlier alternatives).
    pub first_available_rank: i64,
}

/// One device chosen by the search (compact, allocation-free).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DraPick {
    claim: u32,
    req: u32,
    sub: u32,
    inv: u32,
    consumed_start: u32,
    consumed_len: u32,
    exclusive: bool,
    /// Picked with `adminAccess`: only its own claim sees it as in use.
    admin: bool,
    shared: bool,
    /// The pick reserved the device's `consumesCounters` in the scratch.
    counters: bool,
}

/// A node's compact solution (picks + consumed amounts), materialized into a
/// [`DraPodAllocationPlan`] only for the winning node.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DraNodeSolution {
    picks: Vec<DraPick>,
    consumed: Vec<(u32, u32, i128)>,
    /// `firstAvailable` preference score of this solution.
    pub first_available_rank: i64,
}

/// Device occupancy of every claim except those being allocated
/// (persisted + assumed), indexed by the inventory of one
/// [`DraState::generation`].
#[derive(Clone, Debug, Default)]
pub struct DraUsage {
    generation: u64,
    /// Per inventory device: `0` free, `1` shared allocations only, `2`
    /// exclusively allocated (blocks every new non-admin allocation).
    blocked: Vec<u8>,
    /// `(inventory device, capacity index, consumed)` sorted (`None`: overflow).
    consumed: Vec<(u32, u32, Option<i128>)>,
    /// Inventory devices whose persisted shared allocation had an overflowing
    /// `consumedCapacity` quantity (no further shared allocation may fit).
    consumed_overflow: Vec<bool>,
    /// Per inventory counter: its value minus what every allocated device of
    /// the pool consumes (`None`: conversion or arithmetic overflow — nothing
    /// in the pool may draw counters).
    counters: Vec<Option<i128>>,
}

impl DraUsage {
    fn consumed(&self, inv: u32, cap: u32) -> Option<i128> {
        if self
            .consumed_overflow
            .get(inv as usize)
            .copied()
            .unwrap_or(false)
        {
            return None;
        }
        match self
            .consumed
            .binary_search_by(|e| (e.0, e.1).cmp(&(inv, cap)))
        {
            Ok(i) => self.consumed.get(i).and_then(|e| e.2),
            Err(_) => Some(0),
        }
    }

    fn blocked(&self, inv: u32) -> u8 {
        self.blocked.get(inv as usize).copied().unwrap_or(0)
    }
}

#[derive(Copy, Clone, Debug, Default)]
struct SlotInfo {
    claim: u32,
    req: u32,
    n_subs: u32,
    cand_base: u32,
    is_first_available: bool,
}

/// Cached static match state per `(sub-request slot, inventory device)`.
const SEL_UNKNOWN: u8 = 0;
const SEL_MATCH: u8 = 1;
const SEL_NO: u8 = 2;

/// Candidate list state per sub-request slot.
const CAND_NONE: u8 = 0;
const CAND_OK: u8 = 1;
/// `All` request whose matching set includes a device of an incomplete pool.
const CAND_DEFERRED: u8 = 2;

/// Reusable solver buffers: steady-state [`DraState::solve_node`] performs no
/// heap allocation once warmed. Call [`Self::begin_pod`] once per pod cycle
/// (it resets the cross-node selector match cache).
#[derive(Clone, Debug, Default)]
pub struct DraScratch {
    visible: Vec<u32>,
    slots: Vec<SlotInfo>,
    cands: Vec<Vec<u32>>,
    cand_state: Vec<u8>,
    sel_cache: Vec<u8>,
    sel_stride: usize,
    picks: Vec<DraPick>,
    consumed: Vec<(u32, u32, i128)>,
    /// Per inventory device: count of active non-multi-allocatable picks
    /// without admin access, across claims in the current search (upstream
    /// `allocatingDevices`).
    local_excl: Vec<u32>,
    local_shared: Vec<u32>,
    claim_counts: Vec<u32>,
    /// Per inventory counter: consumed by the picks of the running search.
    counters_used: Vec<i128>,
    /// Per pool: a slice of the pool visible on the node holds a device
    /// with `bindingConditions` (such pools are tried last).
    pool_binding: Vec<bool>,
    /// Compact `(ext_group_idx, req_idx)` indices into
    /// `prefilter.extended_resources` active for the current node (sorted by
    /// request name; empty when the pod has no DRA-backed extended resources
    /// on this node). Storing indices avoids per-node `String` cloning so
    /// steady-state `solve_node` stays zero-allocation.
    ext_requests: Vec<(u32, u32)>,
    steps: usize,
    cache_generation: u64,
}

impl DraScratch {
    /// Empty scratch.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets the cross-node selector match cache (new pod / new cycle).
    pub fn begin_pod(&mut self) {
        self.sel_cache.clear();
        self.sel_stride = 0;
        self.cache_generation = u64::MAX;
    }

    /// Compact copy of the last successful solution.
    #[must_use]
    pub fn solution(&self, first_available_rank: i64) -> DraNodeSolution {
        DraNodeSolution {
            picks: self.picks.clone(),
            consumed: self.consumed.clone(),
            first_available_rank,
        }
    }
}

/// In-flight assumed reservation owned by `(pod_uid, attempt)`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct AssumedClaimEntry {
    owner_uid: Arc<str>,
    attempt: u64,
    /// UID of the claim the reservation was made against (a replacement
    /// claim at the same key never inherits it).
    claim_uid: String,
    consumer: DraConsumerRef,
    /// `Some` when this reservation allocates a previously unallocated claim.
    allocation: Option<DraClaimAllocation>,
    /// `true` while a write of this attempt on the claim has an unknown
    /// outcome or an effect that is not rolled back yet: kept charged across
    /// `unreserve` until its owner settles it by identity
    /// ([`DraState::settle_unresolved`]) or the claim is deleted / replaced.
    unresolved: bool,
}

/// Last state of a claim written (or reconciled) by this scheduler, kept
/// until the informer observes it.
#[derive(Clone, Debug, Eq, PartialEq)]
struct PersistedWrite {
    uid: String,
    rv: u64,
    allocation: Option<DraClaimAllocation>,
    reserved_for: Vec<String>,
}

#[derive(Clone, Debug)]
struct InvDevice {
    key: DeviceKey,
    slice_idx: u32,
    dev_idx: usize,
    pool: u32,
    /// Range of [`Inventory::dev_counters`] this device consumes.
    counters_start: u32,
    counters_len: u32,
    /// The device's slice holds a device with `bindingConditions`.
    slice_binding: bool,
}

#[derive(Clone, Debug, Default)]
struct Inventory {
    /// Active slices owned once and referenced by `slice_idx` from [`InvDevice`]
    /// and `incomplete_slices`, avoiding per-device `Arc::clone` refcount churn.
    slices: Vec<Arc<ResourceSliceInput>>,
    devices: Vec<InvDevice>,
    index: BTreeMap<DeviceKey, u32>,
    /// Per pool: complete and valid (unique device names, unique counter
    /// sets, every consumed counter declared)?
    pool_complete: Vec<bool>,
    /// Shared counter values (nano-units; `None` on conversion overflow), grouped by pool.
    counters: Vec<Option<i128>>,
    /// Per pool: its range of [`Self::counters`].
    pool_counters: Vec<(u32, u32)>,
    /// `(counter index, amount)` consumed per device (`None` on conversion overflow),
    /// resolved once per rebuild ([`InvDevice::counters_start`]).
    dev_counters: Vec<(u32, Option<i128>)>,
    /// Indices into [`Self::slices`] for latest-generation slices belonging to
    /// incomplete pools (so `All` defers whenever a potentially affected node
    /// sees an incomplete pool, even if the missing slice is the one that would
    /// contain matching devices).
    incomplete_slices: Vec<u32>,
}

impl Inventory {
    #[inline]
    fn slice_of(&self, slice_idx: u32) -> Option<&ResourceSliceInput> {
        self.slices.get(slice_idx as usize).map(Arc::as_ref)
    }

    fn device(&self, inv: u32) -> Option<(&InvDevice, &DraDeviceInput)> {
        let d = self.devices.get(inv as usize)?;
        let slice = self.slice_of(d.slice_idx)?;
        Some((d, slice.devices.get(d.dev_idx)?))
    }

    fn lookup(&self, driver: &str, pool: &str, device: &str) -> Option<u32> {
        // Avoid allocating a `DeviceKey` on the hot path: binary search.
        self.devices
            .binary_search_by(|d| {
                (
                    d.key.driver.as_str(),
                    d.key.pool.as_str(),
                    d.key.device.as_str(),
                )
                    .cmp(&(driver, pool, device))
            })
            .ok()
            .and_then(|i| u32::try_from(i).ok())
    }

    /// `(counter index, amount)` entries device `d` consumes (`None` on overflow).
    fn device_counters(&self, d: &InvDevice) -> &[(u32, Option<i128>)] {
        let start = d.counters_start as usize;
        let end = start.saturating_add(d.counters_len as usize);
        self.dev_counters.get(start..end).unwrap_or(&[])
    }

    /// Counter index range of `pool`.
    fn pool_counter_range(&self, pool: u32) -> core::ops::Range<usize> {
        let (start, len) = self
            .pool_counters
            .get(pool as usize)
            .copied()
            .unwrap_or((0, 0));
        (start as usize)..(start as usize).saturating_add(len as usize)
    }

    fn rebuild(
        slices: &BTreeMap<String, Arc<ResourceSliceInput>>,
        counter_sets: &BTreeMap<String, Vec<DraCounterSet>>,
    ) -> Self {
        let mut max_gen: BTreeMap<PoolKey, i64> = BTreeMap::new();
        for s in slices.values() {
            let pk = PoolKey {
                driver: s.driver.clone(),
                pool: s.pool_name.clone(),
            };
            let e = max_gen.entry(pk).or_insert(s.pool_generation);
            if s.pool_generation > *e {
                *e = s.pool_generation;
            }
        }
        let all_slices: Vec<Arc<ResourceSliceInput>> = slices.values().cloned().collect();
        // (slice indices at max gen, expected count, consistent)
        let mut pools: BTreeMap<PoolKey, (Vec<u32>, i64, bool)> = BTreeMap::new();
        // PERF-ALLOW(hot-loop-alloc): cold ResourceSlice informer inventory rebuild (off hot solve_node path).
        for (raw_idx, s) in all_slices.iter().enumerate() {
            let pk = PoolKey {
                driver: s.driver.clone(),
                pool: s.pool_name.clone(),
            };
            if max_gen.get(&pk).copied() != Some(s.pool_generation) {
                continue;
            }
            let e = pools
                .entry(pk)
                .or_insert_with(|| (Vec::new(), s.resource_slice_count, true));
            if e.1 != s.resource_slice_count {
                e.2 = false;
            }
            e.0.push(u32::try_from(raw_idx).unwrap_or(u32::MAX));
        }
        let mut inv = Self::default();
        let mut member_refs: Vec<&Arc<ResourceSliceInput>> = Vec::new();
        for (pool_idx, (pk, (members, expected, consistent))) in pools.into_iter().enumerate() {
            member_refs.clear();
            for &si in &members {
                if let Some(s) = all_slices.get(si as usize) {
                    member_refs.push(s);
                }
            }
            let mut names: BTreeSet<&str> = BTreeSet::new();
            let mut dup = false;
            for s in &member_refs {
                for d in &s.devices {
                    if !names.insert(d.name.as_str()) {
                        dup = true;
                    }
                }
            }
            let (counter_index, mut invalid) = inv.index_pool_counters(&member_refs, counter_sets);
            let pool = u32::try_from(pool_idx).unwrap_or(u32::MAX);
            for &slice_idx in &members {
                let Some(s) = all_slices.get(slice_idx as usize) else {
                    continue;
                };
                let slice_binding = s.devices.iter().any(|d| !d.binding_conditions.is_empty());
                for (dev_idx, d) in s.devices.iter().enumerate() {
                    let (counters_start, counters_len, dev_invalid) =
                        inv.append_device_counters(d, &counter_index);
                    invalid |= dev_invalid;
                    inv.devices.push(InvDevice {
                        key: DeviceKey {
                            driver: pk.driver.clone(),
                            pool: pk.pool.clone(),
                            device: d.name.clone(),
                        },
                        slice_idx,
                        dev_idx,
                        pool,
                        counters_start,
                        counters_len,
                        slice_binding,
                    });
                }
            }
            let expected = usize::try_from(expected.max(1)).unwrap_or(usize::MAX);
            let complete = consistent && !dup && !invalid && members.len() == expected;
            inv.pool_complete.push(complete);
            if !complete {
                inv.incomplete_slices.extend(members);
            }
        }
        inv.slices = all_slices;
        inv.devices.sort_by(|a, b| a.key.cmp(&b.key));
        for (i, d) in inv.devices.iter().enumerate() {
            inv.index
                .insert(d.key.clone(), u32::try_from(i).unwrap_or(u32::MAX));
        }
        inv
    }

    fn index_pool_counters<'a>(
        &mut self,
        members: &[&'a Arc<ResourceSliceInput>],
        counter_sets: &'a BTreeMap<String, Vec<DraCounterSet>>,
    ) -> (BTreeMap<(&'a str, &'a str), u32>, bool) {
        let mut counter_index: BTreeMap<(&str, &str), u32> = BTreeMap::new();
        let mut set_names: BTreeSet<&str> = BTreeSet::new();
        let mut invalid = false;
        let counters_base = self.counters.len();
        for s in members {
            for set in counter_sets.get(&s.name).map_or(&[][..], Vec::as_slice) {
                if !set_names.insert(set.name.as_str()) {
                    invalid = true;
                    continue;
                }
                for (name, value) in &set.counters {
                    let key = (set.name.as_str(), name.as_str());
                    if let Entry::Vacant(slot) = counter_index.entry(key) {
                        slot.insert(u32::try_from(self.counters.len()).unwrap_or(u32::MAX));
                        let overflowed = set.overflow_counters.iter().any(|o| o == name);
                        self.counters.push((!overflowed).then_some(*value));
                    }
                }
                for name in &set.overflow_counters {
                    let key = (set.name.as_str(), name.as_str());
                    if let Entry::Vacant(slot) = counter_index.entry(key) {
                        slot.insert(u32::try_from(self.counters.len()).unwrap_or(u32::MAX));
                        self.counters.push(None);
                    }
                }
            }
        }
        self.pool_counters.push((
            u32::try_from(counters_base).unwrap_or(u32::MAX),
            u32::try_from(self.counters.len() - counters_base).unwrap_or(u32::MAX),
        ));
        (counter_index, invalid)
    }

    fn append_device_counters(
        &mut self,
        d: &DraDeviceInput,
        counter_index: &BTreeMap<(&str, &str), u32>,
    ) -> (u32, u32, bool) {
        let counters_start = self.dev_counters.len();
        let mut invalid = false;
        for c in &d.consumes_counters {
            for (name, amount) in &c.counters {
                match counter_index.get(&(c.counter_set.as_str(), name.as_str())) {
                    Some(idx) => {
                        let overflowed = c.overflow_counters.iter().any(|o| o == name);
                        self.dev_counters
                            .push((*idx, (!overflowed).then_some(*amount)));
                    }
                    None => invalid = true,
                }
            }
            for name in &c.overflow_counters {
                if c.counters.iter().any(|(n, _)| n == name) {
                    continue;
                }
                match counter_index.get(&(c.counter_set.as_str(), name.as_str())) {
                    Some(idx) => self.dev_counters.push((*idx, None)),
                    None => invalid = true,
                }
            }
        }
        (
            u32::try_from(counters_start).unwrap_or(u32::MAX),
            u32::try_from(self.dev_counters.len() - counters_start).unwrap_or(u32::MAX),
            invalid,
        )
    }
}

/// Maximum deleted claim UID tombstones retained in [`DraState`] before the
/// oldest watermark is folded into `deleted_claim_rv_floor`.
const MAX_DELETED_CLAIM_UIDS: usize = 4096;

/// Pure, deterministic DRA state and structured-parameters allocator.
#[derive(Clone, Debug, Default)]
pub struct DraState {
    classes: BTreeMap<String, DeviceClassInput>,
    /// Extended resource name (explicit `spec.extendedResourceName` or implicit
    /// `deviceclass.resource.kubernetes.io/<class>`) -> `DeviceClass.metadata.name`.
    extended_resource_to_class: BTreeMap<String, String>,
    slices: BTreeMap<String, Arc<ResourceSliceInput>>,
    /// Slice name -> `spec.sharedCounters` of a counter slice
    /// ([`Self::upsert_counter_slice`]).
    counter_sets: BTreeMap<String, Vec<DraCounterSet>>,
    claims: BTreeMap<String, ResourceClaimInput>,
    /// `claim_key` -> in-flight reservations (Reserve .. bind completion).
    assumed: BTreeMap<String, Vec<AssumedClaimEntry>>,
    /// `claim_key` -> state this scheduler persisted, until observed.
    persisted: BTreeMap<String, PersistedWrite>,
    /// Bounded tombstone map (`claim_uid` -> observed deletion RV) preventing a
    /// delayed bind completion from resurrecting an already-deleted claim.
    deleted_claim_uids: BTreeMap<String, u64>,
    /// FIFO eviction order for `deleted_claim_uids`.
    deleted_claim_order: VecDeque<String>,
    /// Highest deletion RV evicted from `deleted_claim_uids`.
    deleted_claim_rv_floor: u64,
    inventory: Inventory,
    generation: u64,
}

impl DraState {
    /// Empty DRA state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inventory generation: bumped on every `ResourceSlice` change.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn bump_inventory(&mut self) {
        self.inventory = Inventory::rebuild(&self.slices, &self.counter_sets);
        self.generation = self.generation.wrapping_add(1);
    }

    fn rebuild_extended_resource_map(&mut self) {
        self.extended_resource_to_class.clear();
        let mut explicit_best: BTreeMap<&str, (i128, &str)> = BTreeMap::new();
        for class in self.classes.values() {
            if let Some(ext) = class
                .extended_resource_name
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                let replace = match explicit_best.get(ext) {
                    None => true,
                    Some(&(best_ts, best_name)) => {
                        class.creation_timestamp_nanos > best_ts
                            || (class.creation_timestamp_nanos == best_ts
                                && class.name.as_str() < best_name)
                    }
                };
                if replace {
                    explicit_best
                        .insert(ext, (class.creation_timestamp_nanos, class.name.as_str()));
                }
            }
        }
        for (ext, (_, class_name)) in explicit_best {
            // PERF-ALLOW(hot-loop-alloc): cold DeviceClass informer cache rebuild (off hot solve_node path).
            self.extended_resource_to_class
                .insert(String::from(ext), String::from(class_name));
        }
    }

    /// Adds or replaces a `DeviceClass`.
    pub fn upsert_device_class(&mut self, class: DeviceClassInput) {
        self.classes.insert(class.name.clone(), class);
        self.rebuild_extended_resource_map();
    }

    /// Removes a `DeviceClass`.
    pub fn remove_device_class(&mut self, name: &str) -> bool {
        let removed = self.classes.remove(name).is_some();
        if removed {
            self.rebuild_extended_resource_map();
        }
        removed
    }

    /// Gets a `DeviceClass`.
    #[must_use]
    pub fn device_class(&self, name: &str) -> Option<&DeviceClassInput> {
        self.classes.get(name)
    }

    /// Resolves an extended resource name (explicit `spec.extendedResourceName`
    /// or implicit `deviceclass.resource.kubernetes.io/<class>`) to its
    /// `DeviceClass` name.
    #[must_use]
    pub fn resolve_extended_resource_class(&self, resource_name: &str) -> Option<&str> {
        if let Some(cls) = resource_name.strip_prefix(RESOURCE_DEVICE_CLASS_PREFIX) {
            return self.classes.get(cls).map(|c| c.name.as_str());
        }
        self.extended_resource_to_class
            .get(resource_name)
            .map(String::as_str)
    }

    /// `true` when `resource_name` has a DRA `DeviceClass` mapping.
    #[must_use]
    pub fn is_dra_extended_resource(&self, resource_name: &str) -> bool {
        self.resolve_extended_resource_class(resource_name)
            .is_some()
    }

    /// Adds or replaces a `ResourceSlice` that publishes devices (rebuilds
    /// the pool inventory).
    pub fn upsert_resource_slice(&mut self, slice: ResourceSliceInput) {
        self.counter_sets.remove(&slice.name);
        self.slices.insert(slice.name.clone(), Arc::new(slice));
        self.bump_inventory();
    }

    /// Adds or replaces a `ResourceSlice` that publishes
    /// `spec.sharedCounters` (rebuilds the pool inventory). A slice carries
    /// either counter sets or devices, never both, so — like upstream
    /// `buildPool` — such a slice contributes its `counter_sets` to its pool
    /// (and counts towards the pool's `resourceSliceCount`) while any
    /// `slice.devices` are ignored.
    pub fn upsert_counter_slice(
        &mut self,
        mut slice: ResourceSliceInput,
        counter_sets: Vec<DraCounterSet>,
    ) {
        slice.devices.clear();
        self.counter_sets.insert(slice.name.clone(), counter_sets);
        self.slices.insert(slice.name.clone(), Arc::new(slice));
        self.bump_inventory();
    }

    /// Removes a `ResourceSlice` of either kind (rebuilds the pool
    /// inventory).
    pub fn remove_resource_slice(&mut self, name: &str) -> bool {
        self.counter_sets.remove(name);
        let removed = self.slices.remove(name).is_some();
        if removed {
            self.bump_inventory();
        }
        removed
    }

    /// Adds or replaces a `ResourceClaim` as observed by the informer. A
    /// persisted-write record for the same UID is dropped once this
    /// observation is at least as new; a different UID (replacement claim)
    /// drops it too. An unresolved reservation ([`Self::mark_unresolved`]) of
    /// the **same** claim UID is never released here, whatever the observed
    /// version: an unchanged claim does not prove the write cannot commit
    /// any more, and a landed write still has to be rolled back by its owner
    /// ([`Self::settle_unresolved`]). Only a replacement claim (other UID —
    /// no write against the old incarnation can land on it) drops the old
    /// incarnation's unresolved reservations.
    pub fn upsert_resource_claim(&mut self, claim: ResourceClaimInput) {
        let key = claim.key();
        let observed = claim.rv();
        if self
            .persisted
            .get(&key)
            .is_some_and(|p| p.uid != claim.uid || observed >= p.rv)
        {
            self.persisted.remove(&key);
        }
        if let Some(entries) = self.assumed.get_mut(&key) {
            entries.retain(|e| !e.unresolved || e.claim_uid == claim.uid);
            if entries.is_empty() {
                self.assumed.remove(&key);
            }
        }
        self.claims.insert(key, claim);
    }

    fn record_deleted_claim_uid(&mut self, claim_uid: &str, rv: u64) {
        if claim_uid.is_empty() {
            return;
        }
        match self.deleted_claim_uids.entry(claim_uid.to_owned()) {
            Entry::Occupied(mut o) => {
                let cur = *o.get();
                if rv > cur {
                    o.insert(rv);
                }
            }
            Entry::Vacant(v) => {
                v.insert(rv);
                self.deleted_claim_order.push_back(claim_uid.to_owned());
                while self.deleted_claim_order.len() > MAX_DELETED_CLAIM_UIDS {
                    if let Some(evicted) = self.deleted_claim_order.pop_front() {
                        if let Some(evicted_rv) = self.deleted_claim_uids.remove(&evicted) {
                            self.deleted_claim_rv_floor =
                                self.deleted_claim_rv_floor.max(evicted_rv);
                        }
                    }
                }
            }
        }
    }

    /// `true` when `claim_uid` was already observed deleted by the informer.
    #[must_use]
    pub fn is_claim_uid_deleted(&self, claim_uid: &str) -> bool {
        !claim_uid.is_empty() && self.deleted_claim_uids.contains_key(claim_uid)
    }

    /// Removes a `ResourceClaim` (confirmed deleted from the cache): its
    /// devices are free, and every assumption / persisted record for it is
    /// dropped. A completion arriving later for the deleted claim is rejected
    /// by [`Self::record_persisted`] and [`Self::record_created_persisted`].
    pub fn remove_resource_claim(&mut self, key: &str) -> bool {
        let uid_rv = self
            .claims
            .get(key)
            .map(|c| (c.uid.clone(), c.rv()))
            .or_else(|| self.persisted.get(key).map(|p| (p.uid.clone(), p.rv)));
        if let Some((uid, rv)) = uid_rv {
            self.record_deleted_claim_uid(&uid, rv);
        }
        self.assumed.remove(key);
        self.persisted.remove(key);
        self.claims.remove(key).is_some()
    }

    /// Removes a `ResourceClaim` whose deletion was observed by the informer
    /// for `(key, claim_uid)` at `rv`, recording a bounded deletion tombstone
    /// even when the claim's `Added` event was never observed before `Deleted`,
    /// so a delayed [`Self::record_created_persisted`] can never resurrect it.
    pub fn remove_resource_claim_with_watermark(
        &mut self,
        key: &str,
        claim_uid: &str,
        rv: u64,
    ) -> bool {
        self.record_deleted_claim_uid(claim_uid, rv);
        self.remove_resource_claim(key)
    }

    /// Gets a `ResourceClaim` by `namespace/name` key (informer view).
    #[must_use]
    pub fn claim(&self, key: &str) -> Option<&ResourceClaimInput> {
        self.claims.get(key)
    }

    /// Returns the active `ResourceSlice`s (strictly those matching the latest
    /// `pool.generation` for their `(driver, pool.name)`).
    #[must_use]
    pub fn active_slices(&self) -> Vec<&ResourceSliceInput> {
        let mut out: Vec<&ResourceSliceInput> = Vec::new();
        for d in &self.inventory.devices {
            if let Some(slice) = self.inventory.slice_of(d.slice_idx) {
                if !out.iter().any(|s| core::ptr::eq(*s, slice)) {
                    out.push(slice);
                }
            }
        }
        out
    }

    /// `true` when the latest generation of `(driver, pool)` is complete.
    #[must_use]
    pub fn pool_complete(&self, driver: &str, pool: &str) -> bool {
        self.inventory
            .devices
            .iter()
            .find(|d| d.key.driver == driver && d.key.pool == pool)
            .and_then(|d| self.inventory.pool_complete.get(d.pool as usize))
            .copied()
            .unwrap_or(false)
    }

    /// Persisted-write record overriding the informer view of `key`.
    fn persisted_view(&self, key: &str) -> Option<&PersistedWrite> {
        let p = self.persisted.get(key)?;
        match self.claims.get(key) {
            Some(c) if c.uid == p.uid => (c.rv() < p.rv).then_some(p),
            Some(_) => None,
            None => Some(p),
        }
    }

    fn current_uid<'a>(&'a self, key: &str) -> Option<&'a str> {
        self.claims
            .get(key)
            .map(|c| c.uid.as_str())
            .or_else(|| self.persisted.get(key).map(|p| p.uid.as_str()))
    }

    fn live_assumed<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a AssumedClaimEntry> + 'a {
        let uid = self.current_uid(key);
        self.assumed
            .get(key)
            .into_iter()
            .flatten()
            .filter(move |e| uid.is_none_or(|u| u == e.claim_uid))
    }

    /// Effective allocation of `claim_key` (persisted-write record, informer
    /// `status.allocation`, or an in-flight assumed allocation).
    #[must_use]
    pub fn effective_allocation<'a>(&'a self, key: &str) -> Option<&'a DraClaimAllocation> {
        let base = match self.persisted_view(key) {
            Some(p) => p.allocation.as_ref(),
            None => self.claims.get(key).and_then(|c| c.allocation.as_ref()),
        };
        base.or_else(|| self.live_assumed(key).find_map(|e| e.allocation.as_ref()))
    }

    /// Effective `reservedFor` consumer UIDs of `claim_key` (deduplicated).
    fn effective_reserved_uids(&self, key: &str) -> BTreeSet<&str> {
        let mut uids = BTreeSet::new();
        match self.persisted_view(key) {
            Some(p) => uids.extend(p.reserved_for.iter().map(String::as_str)),
            None => {
                if let Some(c) = self.claims.get(key) {
                    uids.extend(c.reserved_for.iter().map(|r| r.uid.as_str()));
                }
            }
        }
        for e in self.live_assumed(key) {
            uids.insert(e.consumer.uid.as_str());
        }
        uids
    }

    /// [`Self::prefilter_pod_at`] without a binding-timeout clock (a pending
    /// `bindingConditions` claim never times out).
    ///
    /// # Errors
    ///
    /// See [`Self::prefilter_pod_at`].
    pub fn prefilter_pod(
        &self,
        pod_uid: &str,
        claims: &[PodDraClaimRef],
    ) -> Result<DraPodPreFilter, FailReason> {
        self.prefilter_pod_at(pod_uid, claims, None)
    }

    /// PreFilter: validates every referenced `ResourceClaim` exists, is not
    /// terminating, is controller-owned by the pod when generated from a
    /// template (checked **before** de-duplication), has `reservedFor` room,
    /// and partitions claims into already-allocated vs unallocated (sorted).
    ///
    /// Everything node-independent about an already-allocated claim is
    /// decided here, **once per pod** instead of once per node:
    ///
    /// * `reservedFor` capacity (the distinct consumers are de-duplicated a
    ///   single time; [`Self::reserve`] re-checks atomically);
    /// * its binding state ([`claim_binding_state`] at `clock`): a failed or
    ///   timed-out device binding makes the claim unavailable on every node
    ///   ([`FailReason::DraClaimNotAvailable`], upstream Filter), while a
    ///   pending, unexpired one passes — PreBind waits for it.
    ///
    /// # Errors
    ///
    /// The `UnschedulableAndUnresolvable`-style [`FailReason`].
    pub fn prefilter_pod_at(
        &self,
        pod_uid: &str,
        claims: &[PodDraClaimRef],
        clock: Option<DraBindingClock>,
    ) -> Result<DraPodPreFilter, FailReason> {
        let mut out = DraPodPreFilter {
            pod_uid: pod_uid.to_owned(),
            allocated_claims: Vec::new(),
            unallocated_claims: Vec::new(),
            allocated_first_available_rank: 0,
            extended_resources: Vec::new(),
            extended_claim_key: None,
            stale_extended_claim: None,
        };
        for cref in claims {
            let Some(claim) = self.claims.get(&cref.claim_key) else {
                return Err(FailReason::DraClaimNotFound);
            };
            if claim.deleting {
                return Err(FailReason::DraClaimNotFound);
            }
            if cref.from_template && claim.owner_pod_uid.as_deref() != Some(pod_uid) {
                return Err(FailReason::DraClaimNotFound);
            }
        }
        let mut seen = BTreeSet::new();
        for cref in claims {
            if !seen.insert(cref.claim_key.as_str()) {
                continue;
            }
            let Some(claim) = self.claims.get(&cref.claim_key) else {
                return Err(FailReason::DraClaimNotFound);
            };
            if let Some(alloc) = self.effective_allocation(&cref.claim_key) {
                out.allocated_first_available_rank = out
                    .allocated_first_available_rank
                    .saturating_add(Self::allocated_first_available_rank(claim, alloc));
                let reserved = self.effective_reserved_uids(&cref.claim_key);
                if !reserved.contains(pod_uid) && reserved.len() >= RESOURCE_CLAIM_MAX_RESERVED_FOR
                {
                    return Err(FailReason::DraReservedForFull);
                }
                if matches!(
                    claim_binding_state(
                        alloc,
                        &claim.device_statuses,
                        claim.allocation_timestamp_secs,
                        clock,
                    ),
                    DraBindingState::Failed | DraBindingState::TimedOut
                ) {
                    return Err(FailReason::DraClaimNotAvailable);
                }
                out.allocated_claims.push(cref.claim_key.clone());
            } else {
                for req in &claim.requests {
                    let subs = req.mode.subs();
                    if subs.is_empty()
                        || !subs
                            .iter()
                            .any(|s| self.classes.contains_key(&s.device_class_name))
                    {
                        return Err(FailReason::DraCannotAllocate);
                    }
                }
                out.unallocated_claims.push(cref.claim_key.clone());
            }
        }
        out.unallocated_claims.sort();
        Ok(out)
    }

    /// Device occupancy of every claim (persisted, informer, assumed).
    ///
    /// Invariant: occupancy does not depend on which pods a preemption
    /// simulation removes. `_removed_pod_uids` is kept for call-shape
    /// compatibility only: evicting a pod does not release the allocation
    /// of any claim it consumes or owns (upstream never frees devices
    /// during `SelectVictimsOnNode`).
    #[must_use]
    pub fn usage(&self, _removed_pod_uids: &[&str]) -> DraUsage {
        self.usage_for_pod(&[], &[])
    }

    /// Same as [`Self::usage`]: both arguments are kept for call-shape
    /// compatibility and have no effect (every allocated claim stays
    /// charged, so the preemptor's own allocated claims do too).
    #[must_use]
    pub fn usage_for_pod(
        &self,
        _removed_pod_uids: &[&str],
        _keep_charged_claims: &[String],
    ) -> DraUsage {
        let n = self.inventory.devices.len();
        let mut usage = DraUsage {
            generation: self.generation,
            blocked: vec![0; n],
            consumed: Vec::new(),
            consumed_overflow: vec![false; n],
            counters: Vec::new(),
        };
        let mut keys: BTreeSet<&str> = self.claims.keys().map(String::as_str).collect();
        keys.extend(self.persisted.keys().map(String::as_str));
        keys.extend(self.assumed.keys().map(String::as_str));
        for key in keys {
            let Some(alloc) = self.effective_allocation(key) else {
                continue;
            };
            for res in &alloc.results {
                if res.admin_access {
                    continue;
                }
                let Some(inv) = self.inventory.lookup(&res.driver, &res.pool, &res.device) else {
                    continue;
                };
                let Some(slot) = usage.blocked.get_mut(inv as usize) else {
                    continue;
                };
                if res.share_id.is_none() {
                    *slot = 2;
                    continue;
                }
                *slot = (*slot).max(1);
                if res.capacity_overflow {
                    if let Some(ovf) = usage.consumed_overflow.get_mut(inv as usize) {
                        *ovf = true;
                    }
                    continue;
                }
                let Some((d, dev)) = self.inventory.device(inv) else {
                    continue;
                };
                for (name, amount) in &res.consumed_capacity {
                    if let Some(ci) = capacity_index(&d.key.driver, dev, name) {
                        usage.consumed.push((inv, ci, Some(*amount)));
                    }
                }
            }
        }
        usage.consumed.sort_by_key(|a| (a.0, a.1));
        usage.consumed.dedup_by(|b, a| {
            if (a.0, a.1) == (b.0, b.1) {
                a.2 = match (a.2, b.2) {
                    (Some(x), Some(y)) => x.checked_add(y),
                    _ => None,
                };
                true
            } else {
                false
            }
        });
        usage.counters = self.counter_availability(&usage.blocked);
        usage
    }

    /// What is left of every shared counter once the `consumesCounters` of
    /// each **allocated** device (`blocked != 0`: exclusively allocated, or
    /// shared at least once — a device is charged once however many shares
    /// it has) are subtracted, like upstream `checkAvailableCounters` builds
    /// `availableCounters` from the allocated state. One `Vec` per
    /// [`DraUsage`] (none when no pool declares counters), never per node.
    ///
    /// Uses checked arithmetic (`None` on conversion or subtraction overflow)
    /// so overflow never saturates and admits an impossible allocation.
    fn counter_availability(&self, blocked: &[u8]) -> Vec<Option<i128>> {
        let mut avail = self.inventory.counters.clone();
        if avail.is_empty() {
            return avail;
        }
        for (d, state) in self.inventory.devices.iter().zip(blocked) {
            if *state == 0 {
                continue;
            }
            for &(counter, opt_amount) in self.inventory.device_counters(d) {
                if let Some(a) = avail.get_mut(counter as usize) {
                    *a = match (*a, opt_amount) {
                        (Some(cur), Some(amt)) => cur.checked_sub(amt),
                        _ => None,
                    };
                }
            }
        }
        avail
    }

    /// `firstAvailable` preference of the alternative an already-allocated
    /// claim was allocated from: per `firstAvailable` request,
    /// [`FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE`]` - chosen_index` (the same
    /// scale as a fresh allocation, [`Solver::rank`]).
    fn allocated_first_available_rank(
        claim: &ResourceClaimInput,
        alloc: &DraClaimAllocation,
    ) -> i64 {
        let mut rank = 0i64;
        for req in &claim.requests {
            let DraRequestMode::FirstAvailable(subs) = &req.mode else {
                continue;
            };
            let chosen = alloc.results.iter().find_map(|res| {
                let (parent, sub) = res.request.split_once('/')?;
                if parent != req.name {
                    return None;
                }
                subs.iter().position(|s| s.name == sub)
            });
            if let Some(index) = chosen {
                rank = rank.saturating_add(first_available_score(index));
            }
        }
        rank
    }

    /// Checks the pod's already-allocated claims against `node`: only the
    /// allocation's `nodeSelector` depends on the node. `reservedFor`
    /// capacity and the binding state were decided once for the pod by
    /// [`Self::prefilter_pod_at`] (`prefilter` must come from this state),
    /// so no consumer list is scanned per node.
    fn check_allocated(
        &self,
        node: &NodeInfo,
        interner: &Interner,
        prefilter: &DraPodPreFilter,
    ) -> Result<(), FailReason> {
        for key in &prefilter.allocated_claims {
            let Some(alloc) = self.effective_allocation(key) else {
                return Err(FailReason::DraClaimNotFound);
            };
            if let Some(terms) = alloc.node_selector.as_deref() {
                if !matches_node_selector_terms(terms, &node.labels, node.name, interner) {
                    return Err(FailReason::DraNodeMismatch);
                }
            }
        }
        Ok(())
    }

    /// Appends to `out` the keys of the pod's already-allocated claims whose
    /// allocation `nodeSelector` does not match `node_id` (not yet in `out`).
    ///
    /// Upstream Filter records exactly these as `unavailableClaims` of the
    /// node it rejects; when the pod ends up unschedulable, PostFilter may
    /// deallocate one that is reserved for nobody or only for this pod.
    /// Cold path: only called for a node [`Self::solve_node`] rejected with
    /// [`FailReason::DraNodeMismatch`].
    pub fn allocated_claims_off_node(
        &self,
        snap: &ClusterSnapshot,
        node_id: NodeId,
        prefilter: &DraPodPreFilter,
        out: &mut Vec<String>,
    ) {
        let Some(node) = snap.node_info(node_id) else {
            return;
        };
        let interner = snap.interner();
        for key in &prefilter.allocated_claims {
            let off_node = self
                .effective_allocation(key)
                .and_then(|a| a.node_selector.as_deref())
                .is_some_and(|terms| {
                    !matches_node_selector_terms(terms, &node.labels, node.name, interner)
                });
            if off_node && !out.contains(key) {
                out.push(key.clone());
            }
        }
    }

    /// Searches an allocation for every unallocated claim of the pod on
    /// `node_id` (one backtracking search across claim boundaries), leaving
    /// the solution in `scratch` ([`DraScratch::solution`]). `usage` must
    /// come from [`Self::usage`] of this state and `prefilter` from
    /// [`Self::prefilter_pod_at`]; `_removed_pod_uids` has no effect (a
    /// preemption simulation never frees devices). Returns the solution's
    /// `firstAvailable` rank.
    ///
    /// Zero heap allocations once `scratch` is warmed (same pod shape).
    ///
    /// # Errors
    ///
    /// [`DraAllocError::Unschedulable`] when no allocation exists on the node
    /// and [`DraAllocError::Eval`] when a selector failed to evaluate.
    #[allow(clippy::too_many_arguments)]
    pub fn solve_node<E: DeviceSelectorEval>(
        &self,
        snap: &ClusterSnapshot,
        node_id: NodeId,
        prefilter: &DraPodPreFilter,
        _removed_pod_uids: &[&str],
        usage: &DraUsage,
        eval: &mut E,
        scratch: &mut DraScratch,
    ) -> Result<i64, DraAllocError> {
        let Some(node) = snap.node_info(node_id) else {
            return Err(FailReason::DraNodeMismatch.into());
        };
        if prefilter.stale_extended_claim.is_some() {
            return Err(FailReason::DraCannotAllocate.into());
        }
        let interner = snap.interner();
        self.check_allocated(node, interner, prefilter)?;
        scratch.picks.clear();
        scratch.consumed.clear();
        scratch.ext_requests.clear();
        if !prefilter.extended_resources.is_empty() {
            for (gi, ext) in prefilter.extended_resources.iter().enumerate() {
                let alloc = interner
                    .get(&ext.resource_name)
                    .map_or(0, |sym| node.allocatable.scalar(sym));
                if alloc == 0 {
                    let g = u32::try_from(gi).unwrap_or(u32::MAX);
                    for ri in 0..ext.requests.len() {
                        scratch
                            .ext_requests
                            .push((g, u32::try_from(ri).unwrap_or(u32::MAX)));
                    }
                }
            }
            // In-place `sort_unstable_by` avoids the scratch merge buffer
            // allocation of `sort_by`, preserving the zero-alloc Filter contract.
            scratch
                .ext_requests
                .sort_unstable_by(|&(ga, ra), &(gb, rb)| {
                    let na = ext_request_at(prefilter, (ga, ra)).map_or("", |r| r.name.as_str());
                    let nb = ext_request_at(prefilter, (gb, rb)).map_or("", |r| r.name.as_str());
                    na.cmp(nb)
                });
        }
        let alloc_rank = prefilter.allocated_first_available_rank;
        if prefilter.unallocated_claims.is_empty() && scratch.ext_requests.is_empty() {
            return Ok(alloc_rank);
        }
        if usage.generation != self.generation {
            return Err(err_cold(ErrorKind::InvalidInput, "DRA usage is stale").into_eval());
        }
        let node_name = interner.resolve(node.name);
        self.prepare_scratch(prefilter, scratch);
        // Node-visible inventory devices (complete and incomplete pools).
        scratch.visible.clear();
        for (i, d) in self.inventory.devices.iter().enumerate() {
            let Some(slice) = self.inventory.slice_of(d.slice_idx) else {
                continue;
            };
            let Some(dev) = slice.devices.get(d.dev_idx) else {
                continue;
            };
            if device_visible(slice, dev, node, node_name, interner) {
                scratch.visible.push(u32::try_from(i).unwrap_or(u32::MAX));
                // Upstream `poolHasBindingConditions`: over the pool's
                // slices relevant for this node.
                if d.slice_binding {
                    if let Some(b) = scratch.pool_binding.get_mut(d.pool as usize) {
                        *b = true;
                    }
                }
            }
        }
        scratch.cand_state.fill(CAND_NONE);
        let mut has_incomplete_visible = false;
        for &si in &self.inventory.incomplete_slices {
            if let Some(s) = self.inventory.slice_of(si) {
                if slice_may_affect_node(s, node, node_name, interner) {
                    has_incomplete_visible = true;
                    break;
                }
            }
        }
        let mut solver = Solver {
            state: self,
            prefilter,
            usage,
            eval,
            s: scratch,
            has_incomplete_visible,
        };
        if solver.solve(0)? {
            Ok(alloc_rank.saturating_add(solver.rank()))
        } else {
            Err(FailReason::DraCannotAllocate.into())
        }
    }

    fn prepare_scratch(&self, prefilter: &DraPodPreFilter, s: &mut DraScratch) {
        let n_inv = self.inventory.devices.len();
        s.slots.clear();
        let mut base = 0u32;
        for (ci, key) in prefilter.unallocated_claims.iter().enumerate() {
            let Some(claim) = self.claims.get(key) else {
                continue;
            };
            for (ri, req) in claim.requests.iter().enumerate() {
                let n_subs = u32::try_from(req.mode.subs().len()).unwrap_or(0);
                s.slots.push(SlotInfo {
                    claim: u32::try_from(ci).unwrap_or(u32::MAX),
                    req: u32::try_from(ri).unwrap_or(u32::MAX),
                    n_subs,
                    cand_base: base,
                    is_first_available: matches!(req.mode, DraRequestMode::FirstAvailable(_)),
                });
                base = base.saturating_add(n_subs);
            }
        }
        let has_ext = !s.ext_requests.is_empty();
        if has_ext {
            let ext_ci = u32::try_from(prefilter.unallocated_claims.len()).unwrap_or(u32::MAX);
            for (ri, &ext_idx) in s.ext_requests.iter().enumerate() {
                let Some(req) = ext_request_at(prefilter, ext_idx) else {
                    continue;
                };
                let n_subs = u32::try_from(req.mode.subs().len()).unwrap_or(0);
                s.slots.push(SlotInfo {
                    claim: ext_ci,
                    req: u32::try_from(ri).unwrap_or(u32::MAX),
                    n_subs,
                    cand_base: base,
                    is_first_available: matches!(req.mode, DraRequestMode::FirstAvailable(_)),
                });
                base = base.saturating_add(n_subs);
            }
        }
        let n_cand = base as usize;
        if s.cands.len() < n_cand {
            s.cands.resize_with(n_cand, Vec::new);
        }
        for c in s.cands.iter_mut().take(n_cand) {
            c.clear();
        }
        s.cand_state.clear();
        s.cand_state.resize(n_cand, CAND_NONE);
        let need = n_cand.saturating_mul(n_inv);
        // When extended-resource requests vary per node, reset selector cache
        // so slot indices always match the active node's request list.
        if has_ext
            || s.cache_generation != self.generation
            || s.sel_stride != n_inv
            || s.sel_cache.len() != need
        {
            s.sel_cache.clear();
            s.sel_cache.resize(need, SEL_UNKNOWN);
            s.sel_stride = n_inv;
            s.cache_generation = self.generation;
        }
        s.local_excl.clear();
        s.local_excl.resize(n_inv, 0);
        s.local_shared.clear();
        s.local_shared.resize(n_inv, 0);
        s.claim_counts.clear();
        s.claim_counts
            .resize(prefilter.unallocated_claims.len() + usize::from(has_ext), 0);
        s.counters_used.clear();
        s.counters_used.resize(self.inventory.counters.len(), 0);
        s.pool_binding.clear();
        s.pool_binding
            .resize(self.inventory.pool_complete.len(), false);
        s.steps = 0;
    }

    /// Materializes `solution` (from [`Self::solve_node`] on `node_id`) into
    /// owned allocations.
    ///
    /// # Errors
    ///
    /// [`DraAllocError::Unschedulable`] when the solution no longer matches
    /// this state (inventory changed).
    pub fn materialize(
        &self,
        snap: &ClusterSnapshot,
        node_id: NodeId,
        prefilter: &DraPodPreFilter,
        solution: &DraNodeSolution,
    ) -> Result<DraPodAllocationPlan, DraAllocError> {
        let Some(node) = snap.node_info(node_id) else {
            return Err(FailReason::DraNodeMismatch.into());
        };
        let interner = snap.interner();
        let node_name = interner.resolve(node.name);
        let mut new_allocations = Vec::with_capacity(prefilter.unallocated_claims.len());
        let mut selections = Vec::new();
        // PERF-ALLOW(hot-loop-alloc): winning-node-only owned plan materialization (off hot solve_node path).
        for (ci, key) in prefilter.unallocated_claims.iter().enumerate() {
            let Some(claim) = self.claims.get(key) else {
                return Err(FailReason::DraClaimNotFound.into());
            };
            let mut results = Vec::new();
            selections.clear();
            // PERF-ALLOW(hot-loop-alloc): winning-node-only allocation result formatting.
            for p in solution.picks.iter().filter(|p| p.claim as usize == ci) {
                let (Some((d, dev)), Some(req)) = (
                    self.inventory.device(p.inv),
                    claim.requests.get(p.req as usize),
                ) else {
                    return Err(FailReason::DraCannotAllocate.into());
                };
                let Some(sub) = req.mode.subs().get(p.sub as usize) else {
                    return Err(FailReason::DraCannotAllocate.into());
                };
                let request = match &req.mode {
                    DraRequestMode::FirstAvailable(_) => format!("{}/{}", req.name, sub.name),
                    DraRequestMode::Exactly(_) => req.name.clone(),
                };
                let ordinal = results.len();
                let share_id = p
                    .shared
                    .then(|| share_uuid(&claim.uid, &request, &d.key, ordinal));
                let consumed_capacity = solution
                    .consumed
                    .iter()
                    .skip(p.consumed_start as usize)
                    .take(p.consumed_len as usize)
                    .filter_map(|&(_, cap, amt)| {
                        dev.capacity
                            .get(cap as usize)
                            .map(|c| (c.name.clone(), amt))
                    })
                    .collect();
                let Some(slice) = self.inventory.slice_of(d.slice_idx) else {
                    return Err(FailReason::DraNodeMismatch.into());
                };
                selections.push(
                    device_selection(slice, dev, node, node_name, interner)
                        .ok_or(FailReason::DraNodeMismatch)?,
                );
                results.push(DraAllocatedDevice {
                    request,
                    driver: d.key.driver.clone(),
                    pool: d.key.pool.clone(),
                    device: d.key.device.clone(),
                    admin_access: sub.admin_access,
                    share_id,
                    consumed_capacity,
                    capacity_overflow: false,
                    tolerations: sub.tolerations.clone(),
                    binding_conditions: dev.binding_conditions.clone(),
                    binding_failure_conditions: dev.binding_failure_conditions.clone(),
                });
            }
            let node_selector = allocation_node_selector(&selections, node_name);
            new_allocations.push((
                key.clone(),
                DraClaimAllocation {
                    results,
                    node_selector,
                },
            ));
        }
        let extended_allocation = if prefilter.extended_resources.is_empty() {
            None
        } else {
            self.materialize_extended(
                node,
                node_name,
                interner,
                prefilter,
                solution,
                &mut selections,
            )?
        };
        Ok(DraPodAllocationPlan {
            node_name: node_name.to_owned(),
            new_allocations,
            existing_claims: prefilter.allocated_claims.clone(),
            extended_allocation,
            first_available_rank: solution.first_available_rank,
        })
    }

    fn materialize_extended(
        &self,
        node: &crate::info::NodeInfo,
        node_name: &str,
        interner: &Interner,
        prefilter: &DraPodPreFilter,
        solution: &DraNodeSolution,
        selections: &mut Vec<Selection>,
    ) -> Result<Option<DraExtendedAllocation>, DraAllocError> {
        let mut ext_requests: Vec<DraRequestInput> = Vec::new();
        let mut resource_names: Vec<String> = Vec::new();
        for ext in &prefilter.extended_resources {
            let alloc = interner
                .get(&ext.resource_name)
                .map_or(0, |sym| node.allocatable.scalar(sym));
            if alloc == 0 {
                resource_names.push(ext.resource_name.clone());
                ext_requests.extend(ext.requests.iter().cloned());
            }
        }
        ext_requests.sort_by(|a, b| a.name.cmp(&b.name));
        if ext_requests.is_empty() {
            return Ok(None);
        }
        let ext_ci = prefilter.unallocated_claims.len();
        let mut results = Vec::new();
        selections.clear();
        let synthetic_uid = format!("{}/extended", prefilter.pod_uid);
        for p in solution.picks.iter().filter(|p| p.claim as usize == ext_ci) {
            let (Some((d, dev)), Some(req)) = (
                self.inventory.device(p.inv),
                ext_requests.get(p.req as usize),
            ) else {
                return Err(FailReason::DraCannotAllocate.into());
            };
            let Some(sub) = req.mode.subs().get(p.sub as usize) else {
                return Err(FailReason::DraCannotAllocate.into());
            };
            let request = match &req.mode {
                // PERF-ALLOW(hot-loop-alloc): winning-node-only extended-resource allocation result formatting.
                DraRequestMode::FirstAvailable(_) => format!("{}/{}", req.name, sub.name),
                DraRequestMode::Exactly(_) => req.name.clone(),
            };
            let ordinal = results.len();
            let share_id = p
                .shared
                .then(|| share_uuid(&synthetic_uid, &request, &d.key, ordinal));
            let consumed_capacity = solution
                .consumed
                .iter()
                .skip(p.consumed_start as usize)
                .take(p.consumed_len as usize)
                .filter_map(|&(_, cap, amt)| {
                    dev.capacity
                        .get(cap as usize)
                        .map(|c| (c.name.clone(), amt))
                })
                .collect();
            let Some(slice) = self.inventory.slice_of(d.slice_idx) else {
                return Err(FailReason::DraNodeMismatch.into());
            };
            selections.push(
                device_selection(slice, dev, node, node_name, interner)
                    .ok_or(FailReason::DraNodeMismatch)?,
            );
            results.push(DraAllocatedDevice {
                request,
                driver: d.key.driver.clone(),
                pool: d.key.pool.clone(),
                device: d.key.device.clone(),
                admin_access: sub.admin_access,
                share_id,
                consumed_capacity,
                capacity_overflow: false,
                tolerations: sub.tolerations.clone(),
                binding_conditions: dev.binding_conditions.clone(),
                binding_failure_conditions: dev.binding_failure_conditions.clone(),
            });
        }
        let node_selector = allocation_node_selector(selections, node_name);
        let claim_key = prefilter
            .extended_claim_key
            .clone()
            .unwrap_or_else(|| format!("<extended-resources>/{}", prefilter.pod_uid));
        Ok(Some(DraExtendedAllocation {
            claim_key,
            resource_names,
            requests: ext_requests,
            allocation: DraClaimAllocation {
                results,
                node_selector,
            },
        }))
    }

    /// Convenience: [`Self::usage`] + [`Self::solve_node`] +
    /// [`Self::materialize`] for one node.
    ///
    /// # Errors
    ///
    /// See [`Self::solve_node`].
    pub fn allocate_for_node<E: DeviceSelectorEval>(
        &self,
        snap: &ClusterSnapshot,
        node_id: NodeId,
        prefilter: &DraPodPreFilter,
        removed_pod_uids: &[&str],
        eval: &mut E,
    ) -> Result<DraPodAllocationPlan, DraAllocError> {
        let usage = self.usage_for_pod(removed_pod_uids, &prefilter.allocated_claims);
        let mut scratch = DraScratch::new();
        let rank = self.solve_node(
            snap,
            node_id,
            prefilter,
            removed_pod_uids,
            &usage,
            eval,
            &mut scratch,
        )?;
        let sol = scratch.solution(rank);
        self.materialize(snap, node_id, prefilter, &sol)
    }

    /// Atomically reserves `plan` in memory under `(owner_uid, attempt)`.
    ///
    /// # Errors
    ///
    /// When a concurrent reservation already allocated a claim, took an
    /// exclusive device, exhausted a shared capacity or a shared counter, or
    /// filled a claim's `reservedFor` limit (all-or-nothing).
    pub fn reserve(
        &mut self,
        owner_uid: &str,
        attempt: u64,
        consumer: &DraConsumerRef,
        plan: &DraPodAllocationPlan,
    ) -> Result<(), Error> {
        let usage = self.usage(&[]);
        let mut plan_excl_any: BTreeSet<u32> = BTreeSet::new();
        let mut plan_excl_by_claim: BTreeSet<(usize, u32)> = BTreeSet::new();
        let mut plan_shared: BTreeSet<u32> = BTreeSet::new();
        let mut plan_consumed: BTreeMap<(u32, u32), i128> = BTreeMap::new();
        let mut plan_counters: BTreeMap<u32, i128> = BTreeMap::new();
        let all_allocs = plan
            .new_allocations
            .iter()
            .map(|(k, a)| (k.as_str(), a))
            .chain(
                plan.extended_allocation
                    .as_ref()
                    .map(|ext| (ext.claim_key.as_str(), &ext.allocation)),
            );
        for (claim_idx, (key, alloc)) in all_allocs.enumerate() {
            if self.effective_allocation(key).is_some() {
                return Err(err_claim_allocated(key));
            }
            for res in &alloc.results {
                let found = self.inventory.lookup(&res.driver, &res.pool, &res.device);
                // Shared counters are charged in result order exactly like
                // the search charged its picks (`Solver::try_pick`): every
                // result, except a further share of a device that is
                // already shared.
                if let Some(inv) = found {
                    let already_shared = usage.blocked(inv) == 1 || plan_shared.contains(&inv);
                    if !self.charge_plan_counters(inv, already_shared, &usage, &mut plan_counters) {
                        return Err(err_counters_exhausted(&res.key()));
                    }
                }
                let Some(inv) = found else {
                    if res.admin_access {
                        continue;
                    }
                    return Err(err_device_in_use(&res.key()));
                };
                let blocked = usage.blocked(inv);
                if res.share_id.is_none() {
                    if res.admin_access {
                        // Checked within this claim only: admin access never
                        // blocks the pod's other claims (upstream v1.37.4).
                        if !plan_excl_by_claim.insert((claim_idx, inv)) {
                            return Err(err_device_in_use(&res.key()));
                        }
                        continue;
                    }
                    if blocked != 0
                        || plan_shared.contains(&inv)
                        || !plan_excl_any.insert(inv)
                        || !plan_excl_by_claim.insert((claim_idx, inv))
                    {
                        return Err(err_device_in_use(&res.key()));
                    }
                    continue;
                }
                if !res.admin_access && (blocked == 2 || plan_excl_any.contains(&inv)) {
                    return Err(err_device_in_use(&res.key()));
                }
                plan_shared.insert(inv);
                let Some((d, dev)) = self.inventory.device(inv) else {
                    return Err(err_device_in_use(&res.key()));
                };
                if res.capacity_overflow {
                    return Err(err_device_in_use(&res.key()));
                }
                for (name, amt) in &res.consumed_capacity {
                    let Some(ci) = capacity_index(&d.key.driver, dev, name) else {
                        return Err(err_device_in_use(&res.key()));
                    };
                    let Some(cap) = dev.capacity.get(ci as usize) else {
                        return Err(err_device_in_use(&res.key()));
                    };
                    if cap.overflow {
                        return Err(err_device_in_use(&res.key()));
                    }
                    let total = plan_consumed.entry((inv, ci)).or_insert(0);
                    let Some(next_total) = total.checked_add(*amt) else {
                        return Err(err_device_in_use(&res.key()));
                    };
                    *total = next_total;
                    let Some(used_total) =
                        usage.consumed(inv, ci).and_then(|u| u.checked_add(*total))
                    else {
                        return Err(err_device_in_use(&res.key()));
                    };
                    if used_total > cap.value {
                        return Err(err_device_in_use(&res.key()));
                    }
                }
            }
        }
        for key in &plan.existing_claims {
            let reserved = self.effective_reserved_uids(key);
            if !reserved.contains(consumer.uid.as_str())
                && reserved.len() >= RESOURCE_CLAIM_MAX_RESERVED_FOR
            {
                return Err(err_reserved_for_full(key));
            }
        }
        let owner: Arc<str> = Arc::from(owner_uid);
        let entries = plan
            .new_allocations
            .iter()
            .map(|(k, a)| (k, Some(a)))
            .chain(
                plan.extended_allocation
                    .as_ref()
                    .map(|ext| (&ext.claim_key, Some(&ext.allocation))),
            )
            .chain(plan.existing_claims.iter().map(|k| (k, None)));
        // PERF-ALLOW(hot-loop-alloc): winning-node-only claim reservation entry insertion.
        // PERF-ALLOW(arc-clone-in-loop): winning-node-only claim reservation; shared `Arc<str>` avoids per-claim `String` allocs.
        for (key, alloc) in entries {
            let claim_uid = self.current_uid(key).unwrap_or_default().to_owned();
            self.assumed
                .entry(key.clone())
                .or_default()
                .push(AssumedClaimEntry {
                    owner_uid: Arc::clone(&owner),
                    attempt,
                    claim_uid,
                    consumer: consumer.clone(),
                    allocation: alloc.cloned(),
                    unresolved: false,
                });
        }
        Ok(())
    }

    /// [`Self::reserve`]'s counterpart of `Solver::reserve_counters`: adds
    /// what device `inv` consumes to `plan_counters` and checks every counter
    /// of its pool against `usage`. `false`: a counter is exhausted or overflowed.
    fn charge_plan_counters(
        &self,
        inv: u32,
        already_shared: bool,
        usage: &DraUsage,
        plan_counters: &mut BTreeMap<u32, i128>,
    ) -> bool {
        let Some((d, dev)) = self.inventory.device(inv) else {
            return true;
        };
        if d.counters_len == 0 || (dev.allow_multiple_allocations && already_shared) {
            return true;
        }
        for &(counter, opt_amount) in self.inventory.device_counters(d) {
            let Some(amount) = opt_amount else {
                return false;
            };
            let total = plan_counters.entry(counter).or_insert(0);
            let Some(next) = total.checked_add(amount) else {
                return false;
            };
            *total = next;
        }
        self.inventory.pool_counter_range(d.pool).all(|c| {
            let counter = u32::try_from(c).unwrap_or(u32::MAX);
            let used = plan_counters.get(&counter).copied().unwrap_or(0);
            usage
                .counters
                .get(c)
                .copied()
                .flatten()
                .is_some_and(|avail| avail >= used)
        })
    }

    /// Transfers in-flight reservations owned by `(owner_uid, attempt)` from
    /// `from_key` (e.g. a synthetic extended-resource key) to `(to_key,
    /// to_claim_uid)`. Used once PreBind creates an implicit extended-resource
    /// claim and receives its API-generated `(name, uid)` so an unresolved
    /// allocation write stays charged under the real claim identity instead of
    /// being released by [`Self::unreserve`].
    pub fn rekey_reservation(
        &mut self,
        owner_uid: &str,
        attempt: u64,
        from_key: &str,
        to_key: &str,
        to_claim_uid: &str,
    ) -> bool {
        if from_key == to_key {
            let Some(entries) = self.assumed.get_mut(to_key) else {
                return false;
            };
            let mut moved = false;
            for e in entries.iter_mut() {
                if &*e.owner_uid == owner_uid && e.attempt == attempt {
                    to_claim_uid.clone_into(&mut e.claim_uid);
                    moved = true;
                }
            }
            return moved;
        }
        let mut moved = Vec::new();
        if let Some(entries) = self.assumed.get_mut(from_key) {
            let mut i = 0;
            while i < entries.len() {
                let matches = entries
                    .get(i)
                    .is_some_and(|e| &*e.owner_uid == owner_uid && e.attempt == attempt);
                if matches {
                    let mut e = entries.swap_remove(i);
                    to_claim_uid.clone_into(&mut e.claim_uid);
                    moved.push(e);
                } else {
                    i += 1;
                }
            }
            if entries.is_empty() {
                self.assumed.remove(from_key);
            }
        }
        if moved.is_empty() {
            return false;
        }
        self.assumed
            .entry(to_key.to_owned())
            .or_default()
            .extend(moved);
        true
    }

    /// Marks `(owner_uid, attempt)`'s reservation on `(claim_key, claim_uid)`
    /// as **unresolved**: a write of that attempt on the claim has an unknown
    /// outcome (issued, no response) or an effect that is not rolled back
    /// yet. An unresolved reservation survives [`Self::unreserve`] and keeps
    /// its devices and `reservedFor` slot charged until its owner settles it
    /// **by identity** ([`Self::settle_unresolved`]), or the claim is deleted
    /// ([`Self::remove_resource_claim`]) or replaced by another UID
    /// ([`Self::upsert_resource_claim`]). An observation of the same claim
    /// UID never releases it. Returns `true` when a reservation was marked.
    pub fn mark_unresolved(
        &mut self,
        owner_uid: &str,
        attempt: u64,
        claim_key: &str,
        claim_uid: &str,
    ) -> bool {
        let Some(entries) = self.assumed.get_mut(claim_key) else {
            return false;
        };
        let mut marked = false;
        for e in entries.iter_mut() {
            if &*e.owner_uid == owner_uid && e.attempt == attempt && e.claim_uid == claim_uid {
                e.unresolved = true;
                marked = true;
            }
        }
        marked
    }

    /// Releases exactly the unresolved reservation of `(owner_uid, attempt)`
    /// on `(claim_key, claim_uid)` — the identity of the write that created
    /// it. Call it once that write's outcome is established and, when it
    /// landed, rolled back (record the final server state with
    /// [`Self::record_persisted`] first). A reservation any **other** attempt
    /// or claim incarnation holds at the same key is never touched, so a
    /// delayed completion for a superseded claim UID cannot expose its
    /// replacement's devices. Returns `true` when the reservation was
    /// released.
    pub fn settle_unresolved(
        &mut self,
        owner_uid: &str,
        attempt: u64,
        claim_key: &str,
        claim_uid: &str,
    ) -> bool {
        let Some(entries) = self.assumed.get_mut(claim_key) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|e| {
            !(e.unresolved
                && &*e.owner_uid == owner_uid
                && e.attempt == attempt
                && e.claim_uid == claim_uid)
        });
        let released = entries.len() != before;
        if entries.is_empty() {
            self.assumed.remove(claim_key);
        }
        released
    }

    /// Number of claims holding an unresolved reservation.
    #[must_use]
    pub fn num_unresolved_claims(&self) -> usize {
        self.assumed
            .values()
            .filter(|es| es.iter().any(|e| e.unresolved))
            .count()
    }

    /// Drops the in-flight reservations owned by `(owner_uid, attempt)`,
    /// except those marked unresolved ([`Self::mark_unresolved`]). Call it
    /// only once the attempt's PreBind can no longer write (its bind
    /// completion arrived), after recording what it persisted via
    /// [`Self::record_persisted`]. Returns `true` if one was released.
    pub fn unreserve(&mut self, owner_uid: &str, attempt: u64) -> bool {
        let mut released = false;
        self.assumed.retain(|_, entries| {
            let before = entries.len();
            entries
                .retain(|e| !(&*e.owner_uid == owner_uid && e.attempt == attempt && !e.unresolved));
            released |= entries.len() != before;
            !entries.is_empty()
        });
        released
    }

    /// Records the last state this scheduler persisted (or reconciled with a
    /// fresh `GET`) for claim `key` at `resourceVersion` `rv`: it overrides
    /// the informer's view of the same claim UID until the informer observes
    /// `rv` (or newer), the claim's deletion, or a replacement UID — so a
    /// bind completing before the claim watch catches up can never
    /// double-book its devices.
    ///
    /// Returns `false` (recording nothing) for a completion that no longer
    /// describes the claim at `key`:
    ///
    /// * the informer holds a **different UID** (the completion belongs to a
    ///   superseded incarnation and must not discard the replacement's
    ///   state);
    /// * the claim is **absent** from the informer view (deleted: every write
    ///   targets a claim the informer delivered, so an absent key can only
    ///   mean its deletion was observed — recording it would charge a ghost);
    /// * the informer, or an earlier record, is already at least as new.
    pub fn record_persisted(
        &mut self,
        key: &str,
        claim_uid: &str,
        rv: u64,
        allocation: Option<DraClaimAllocation>,
        reserved_for: Vec<String>,
    ) -> bool {
        let Some(current) = self.claims.get(key) else {
            return false;
        };
        if current.uid != claim_uid || current.rv() >= rv {
            return false;
        }
        if self
            .persisted
            .get(key)
            .is_some_and(|p| p.uid == claim_uid && p.rv >= rv)
        {
            return false;
        }
        self.persisted.insert(
            key.to_owned(),
            PersistedWrite {
                uid: claim_uid.to_owned(),
                rv,
                allocation,
                reserved_for,
            },
        );
        true
    }

    /// Records a brand-new implicit extended-resource `ResourceClaim` that
    /// PreBind created and allocated before the claim informer delivered its
    /// `Added` event, so its devices stay accounted immediately.
    ///
    /// Refuses to resurrect a claim whose UID was already observed deleted by
    /// the informer (or whose `rv` falls at or below an evicted deletion
    /// watermark).
    pub fn record_created_persisted(
        &mut self,
        key: &str,
        claim_uid: &str,
        rv: u64,
        allocation: Option<DraClaimAllocation>,
        reserved_for: Vec<String>,
    ) -> bool {
        if !claim_uid.is_empty() && self.deleted_claim_uids.contains_key(claim_uid) {
            return false;
        }
        if rv > 0 && rv <= self.deleted_claim_rv_floor {
            return false;
        }
        if let Some(current) = self.claims.get(key) {
            if current.uid != claim_uid || current.rv() >= rv {
                return false;
            }
        }
        if self
            .persisted
            .get(key)
            .is_some_and(|p| p.uid == claim_uid && p.rv >= rv)
        {
            return false;
        }
        self.persisted.insert(
            key.to_owned(),
            PersistedWrite {
                uid: claim_uid.to_owned(),
                rv,
                allocation,
                reserved_for,
            },
        );
        true
    }

    /// Number of claims with in-flight assumed reservations.
    #[must_use]
    pub fn num_assumed_claims(&self) -> usize {
        self.assumed.len()
    }

    /// Number of claims whose persisted write the informer has not observed.
    #[must_use]
    pub fn num_persisted_pending(&self) -> usize {
        self.persisted.len()
    }
}

trait IntoEval {
    fn into_eval(self) -> DraAllocError;
}

impl IntoEval for Error {
    fn into_eval(self) -> DraAllocError {
        DraAllocError::Eval(self)
    }
}

fn ext_request_at(prefilter: &DraPodPreFilter, idx: (u32, u32)) -> Option<&DraRequestInput> {
    prefilter
        .extended_resources
        .get(idx.0 as usize)?
        .requests
        .get(idx.1 as usize)
}

/// Backtracking search state (borrows the reusable scratch).
struct Solver<'a, E> {
    state: &'a DraState,
    prefilter: &'a DraPodPreFilter,
    usage: &'a DraUsage,
    eval: &'a mut E,
    s: &'a mut DraScratch,
    has_incomplete_visible: bool,
}

impl<'a, E: DeviceSelectorEval> Solver<'a, E> {
    fn claim(&self, ci: u32) -> Option<&'a ResourceClaimInput> {
        let state: &'a DraState = self.state;
        let prefilter: &'a DraPodPreFilter = self.prefilter;
        let key = prefilter.unallocated_claims.get(ci as usize)?;
        state.claims.get(key)
    }

    /// `firstAvailable` preference: per `firstAvailable` request,
    /// [`first_available_score`] of the chosen alternative (`8` vs `7` for
    /// the first two, normalizing to `100` vs `87`). A `firstAvailable`
    /// request with a single alternative scores too, like upstream.
    fn rank(&self) -> i64 {
        let mut rank = 0i64;
        for slot in &self.s.slots {
            if !slot.is_first_available {
                continue;
            }
            if let Some(p) = self
                .s
                .picks
                .iter()
                .find(|p| p.claim == slot.claim && p.req == slot.req)
            {
                rank = rank.saturating_add(first_available_score(p.sub as usize));
            }
        }
        rank
    }

    fn solve(&mut self, slot_idx: usize) -> Result<bool, DraAllocError> {
        let Some(slot) = self.s.slots.get(slot_idx).copied() else {
            return Ok(true);
        };
        for sub in 0..slot.n_subs {
            if self.s.steps >= MAX_SOLVER_STEPS {
                return Ok(false);
            }
            self.s.steps += 1;
            let cidx = (slot.cand_base + sub) as usize;
            if !self.ensure_cands(slot, sub, cidx)? {
                continue;
            }
            let Some(sub_req) = self.sub_request(slot, sub) else {
                continue;
            };
            let mode = sub_req.allocation_mode;
            let ok = match mode {
                DraAllocationMode::All => self.try_all(slot_idx, slot, sub, cidx)?,
                DraAllocationMode::ExactCount(n) => {
                    let need = usize::try_from(n.max(1)).unwrap_or(usize::MAX);
                    let have = self
                        .s
                        .claim_counts
                        .get(slot.claim as usize)
                        .copied()
                        .unwrap_or(0) as usize;
                    if have.saturating_add(need) > MAX_ALLOCATION_RESULTS {
                        false
                    } else {
                        self.pick_exact(slot_idx, slot, sub, cidx, 0, need)?
                    }
                }
            };
            if ok {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn sub_request(&self, slot: SlotInfo, sub: u32) -> Option<&'a DraSubRequestInput> {
        let req = if (slot.claim as usize) < self.prefilter.unallocated_claims.len() {
            self.claim(slot.claim)?.requests.get(slot.req as usize)?
        } else {
            let &ext_idx = self.s.ext_requests.get(slot.req as usize)?;
            ext_request_at(self.prefilter, ext_idx)?
        };
        req.mode.subs().get(sub as usize)
    }

    /// Computes the static candidate list of `(slot, sub)`; `false` when the
    /// sub-request can never be satisfied on this node (unknown class, or an
    /// `All` request with a matching device in an incomplete pool).
    fn ensure_cands(
        &mut self,
        slot: SlotInfo,
        sub: u32,
        cidx: usize,
    ) -> Result<bool, DraAllocError> {
        match self.s.cand_state.get(cidx).copied() {
            Some(CAND_OK) => return Ok(true),
            Some(CAND_DEFERRED) => return Ok(false),
            _ => {}
        }
        let state = self.state;
        let Some(sub_req) = self.sub_request(slot, sub) else {
            return Ok(false);
        };
        let Some(class) = state.classes.get(&sub_req.device_class_name) else {
            if let Some(st) = self.s.cand_state.get_mut(cidx) {
                *st = CAND_DEFERRED;
            }
            return Ok(false);
        };
        let all = sub_req.allocation_mode == DraAllocationMode::All;
        if all && self.has_incomplete_visible {
            if let Some(st) = self.s.cand_state.get_mut(cidx) {
                *st = CAND_DEFERRED;
            }
            return Ok(false);
        }
        let stride = self.s.sel_stride;
        let mut deferred = false;
        // Upstream `GatherPools` order: pools (by id) without binding
        // conditions first, then those with — a device that makes the pod
        // wait in PreBind is only chosen when no other pool has one.
        let n_visible = self.s.visible.len();
        for step in 0..n_visible.saturating_mul(2) {
            let (binding_pass, vpos) = (step >= n_visible, step % n_visible.max(1));
            let Some(&inv) = self.s.visible.get(vpos) else {
                continue;
            };
            let Some((d, dev)) = state.inventory.device(inv) else {
                continue;
            };
            let binding_pool = self
                .s
                .pool_binding
                .get(d.pool as usize)
                .copied()
                .unwrap_or(false);
            if binding_pool != binding_pass {
                continue;
            }
            let complete = state
                .inventory
                .pool_complete
                .get(d.pool as usize)
                .copied()
                .unwrap_or(false);
            if !complete && !all {
                continue;
            }
            let cache_idx = cidx.saturating_mul(stride).saturating_add(inv as usize);
            let cached = self
                .s
                .sel_cache
                .get(cache_idx)
                .copied()
                .unwrap_or(SEL_UNKNOWN);
            let matched = match cached {
                SEL_MATCH => true,
                SEL_NO => false,
                _ => {
                    let m =
                        static_match(class, sub_req, &d.key.driver, &d.key.pool, dev, self.eval)
                            .map_err(DraAllocError::Eval)?;
                    if let Some(c) = self.s.sel_cache.get_mut(cache_idx) {
                        *c = if m { SEL_MATCH } else { SEL_NO };
                    }
                    m
                }
            };
            if !matched {
                continue;
            }
            if !complete {
                deferred = true;
                break;
            }
            if let Some(list) = self.s.cands.get_mut(cidx) {
                list.push(inv);
            }
        }
        if let Some(st) = self.s.cand_state.get_mut(cidx) {
            *st = if deferred { CAND_DEFERRED } else { CAND_OK };
        }
        Ok(!deferred)
    }

    fn cand_at(&self, cidx: usize, pos: usize) -> Option<u32> {
        self.s.cands.get(cidx).and_then(|c| c.get(pos)).copied()
    }

    fn cand_len(&self, cidx: usize) -> usize {
        self.s.cands.get(cidx).map_or(0, Vec::len)
    }

    fn try_all(
        &mut self,
        slot_idx: usize,
        slot: SlotInfo,
        sub: u32,
        cidx: usize,
    ) -> Result<bool, DraAllocError> {
        let n = self.cand_len(cidx);
        let have = self
            .s
            .claim_counts
            .get(slot.claim as usize)
            .copied()
            .unwrap_or(0) as usize;
        if n == 0 || have.saturating_add(n) > MAX_ALLOCATION_RESULTS {
            return Ok(false);
        }
        let mark = self.s.picks.len();
        for pos in 0..n {
            let Some(inv) = self.cand_at(cidx, pos) else {
                continue;
            };
            // `All` means ALL matching devices: any occupied one fails it.
            if !self.try_pick(slot, sub, inv) {
                self.undo_to(mark);
                return Ok(false);
            }
        }
        if self.solve(slot_idx + 1)? {
            return Ok(true);
        }
        self.undo_to(mark);
        Ok(false)
    }

    fn pick_exact(
        &mut self,
        slot_idx: usize,
        slot: SlotInfo,
        sub: u32,
        cidx: usize,
        start: usize,
        remaining: usize,
    ) -> Result<bool, DraAllocError> {
        if remaining == 0 {
            return self.solve(slot_idx + 1);
        }
        let n = self.cand_len(cidx);
        let mut pos = start;
        while pos.saturating_add(remaining) <= n {
            if self.s.steps >= MAX_SOLVER_STEPS {
                return Ok(false);
            }
            self.s.steps += 1;
            let Some(inv) = self.cand_at(cidx, pos) else {
                break;
            };
            pos += 1;
            if !self.try_pick(slot, sub, inv) {
                continue;
            }
            if self.pick_exact(slot_idx, slot, sub, cidx, pos, remaining - 1)? {
                return Ok(true);
            }
            let mark = self.s.picks.len().saturating_sub(1);
            self.undo_to(mark);
        }
        Ok(false)
    }

    /// Picks `inv` for `(slot, sub)` if it is available (exclusive /
    /// shared occupancy and capacity), the claim stays within
    /// [`MAX_ALLOCATION_RESULTS`] and the claim's constraints still hold.
    fn try_pick(&mut self, slot: SlotInfo, sub: u32, inv: u32) -> bool {
        let Some(count) = self.s.claim_counts.get(slot.claim as usize).copied() else {
            return false;
        };
        if count as usize >= MAX_ALLOCATION_RESULTS {
            return false;
        }
        let state = self.state;
        let Some((d, dev)) = state.inventory.device(inv) else {
            return false;
        };
        let admin = match self.sub_request(slot, sub) {
            Some(r) => r.admin_access,
            None => return false,
        };
        let allow_multiple = dev.allow_multiple_allocations;
        // Upstream `allocator_incubating.go:1338,1424,1449`:
        // - Non-multi-allocatable devices are tracked per-claim even for admin
        //   requests so two admin requests in ONE claim never pick the same
        //   exclusive device, while cross-claim admin access stays allowed.
        // - Multi-allocatable devices apply shared-capacity accounting and
        //   assign a shareID for BOTH normal and admin requests.
        let exclusive = !allow_multiple;
        let shared = allow_multiple;
        let i = inv as usize;
        let local_excl_count = self.s.local_excl.get(i).copied().unwrap_or(u32::MAX);
        let local_shared = self.s.local_shared.get(i).copied().unwrap_or(0);
        let blocked = self.usage.blocked(inv);
        if exclusive {
            if !admin && (blocked != 0 || local_excl_count > 0 || local_shared > 0) {
                return false;
            }
            // One claim never gets the same exclusive device twice, with or
            // without admin access (upstream `allocatingDeviceForClaim`).
            if self
                .s
                .picks
                .iter()
                .any(|p| p.inv == inv && p.claim == slot.claim && p.exclusive)
            {
                return false;
            }
        }
        if shared && !admin && (blocked == 2 || local_excl_count > 0) {
            return false;
        }
        let consumed_start = self.s.consumed.len();
        if shared {
            for (ci, cap) in dev.capacity.iter().enumerate() {
                if cap.overflow {
                    self.s.consumed.truncate(consumed_start);
                    return false;
                }
                let ci = u32::try_from(ci).unwrap_or(u32::MAX);
                let want = {
                    let Some(sub_req) = self.sub_request(slot, sub) else {
                        self.s.consumed.truncate(consumed_start);
                        return false;
                    };
                    let Some(w) = consumed_amount(sub_req, &d.key.driver, cap) else {
                        self.s.consumed.truncate(consumed_start);
                        return false;
                    };
                    w
                };
                let Some(local) = self
                    .s
                    .consumed
                    .iter()
                    .filter(|e| e.0 == inv && e.1 == ci)
                    .try_fold(0i128, |acc, e| acc.checked_add(e.2))
                else {
                    self.s.consumed.truncate(consumed_start);
                    return false;
                };
                let Some(used) = self
                    .usage
                    .consumed(inv, ci)
                    .and_then(|u| u.checked_add(local))
                    .and_then(|u| u.checked_add(want))
                else {
                    self.s.consumed.truncate(consumed_start);
                    return false;
                };
                if used > cap.value {
                    self.s.consumed.truncate(consumed_start);
                    return false;
                }
                self.s.consumed.push((inv, ci, want));
            }
        }
        // A further share of a device that is already shared (persisted,
        // assumed or picked by this search) does not charge its counters
        // again (upstream `skipCounterCheck`).
        let already_shared = allow_multiple && (blocked == 1 || local_shared > 0);
        let Some(counters) = self.reserve_counters(d, already_shared) else {
            self.s.consumed.truncate(consumed_start);
            return false;
        };
        let consumed_len = self.s.consumed.len() - consumed_start;
        self.s.picks.push(DraPick {
            claim: slot.claim,
            req: slot.req,
            sub,
            inv,
            consumed_start: u32::try_from(consumed_start).unwrap_or(u32::MAX),
            consumed_len: u32::try_from(consumed_len).unwrap_or(0),
            exclusive,
            admin,
            shared,
            counters,
        });
        if let Some(c) = self.s.claim_counts.get_mut(slot.claim as usize) {
            *c += 1;
        }
        // An admin pick must not block the pod's other claims (upstream
        // v1.37.4 `allocatingAdminDevices`, kubernetes/kubernetes#144189).
        if exclusive && !admin {
            if let Some(e) = self.s.local_excl.get_mut(i) {
                *e = e.saturating_add(1);
            }
        }
        if shared {
            if let Some(e) = self.s.local_shared.get_mut(i) {
                *e = e.saturating_add(1);
            }
        }
        if !self.constraints_hold(slot.claim) {
            let mark = self.s.picks.len() - 1;
            self.undo_to(mark);
            return false;
        }
        true
    }

    /// Upstream `checkAvailableCounters` for one candidate: adds what `d`
    /// consumes to the search's running consumption with checked arithmetic
    /// and requires every counter of `d`'s pool to stay within what the
    /// allocated devices left ([`DraUsage`]). Any conversion or arithmetic
    /// overflow fails allocation conservatively and rolls back only the
    /// entries applied so backtracking never loses accumulated usage.
    ///
    /// `Some(true)`: reserved (released by [`Self::undo_to`]);
    /// `Some(false)`: nothing to reserve; `None`: a counter is exhausted or
    /// overflowed (nothing stays reserved). Index arithmetic only — no allocation.
    fn reserve_counters(&mut self, d: &InvDevice, already_shared: bool) -> Option<bool> {
        if d.counters_len == 0 || already_shared {
            return Some(false);
        }
        let state: &'a DraState = self.state;
        let inv = &state.inventory;
        let usage = self.usage;
        let used = &mut self.s.counters_used;
        let entries = inv.device_counters(d);
        let mut applied = 0usize;
        let mut overflowed = false;
        for &(counter, opt_amount) in entries {
            let Some(amount) = opt_amount else {
                overflowed = true;
                break;
            };
            let Some(u) = used.get_mut(counter as usize) else {
                overflowed = true;
                break;
            };
            let Some(next) = u.checked_add(amount) else {
                overflowed = true;
                break;
            };
            *u = next;
            applied += 1;
        }
        let fits = !overflowed
            && inv.pool_counter_range(d.pool).all(|c| {
                match (
                    usage.counters.get(c).copied().flatten(),
                    used.get(c).copied(),
                ) {
                    (Some(avail), Some(u)) => avail >= u,
                    _ => false,
                }
            });
        if fits {
            return Some(true);
        }
        for &(counter, opt_amount) in entries.get(..applied).unwrap_or(&[]) {
            if let (Some(amount), Some(u)) = (opt_amount, used.get_mut(counter as usize)) {
                *u = u.checked_sub(amount).unwrap_or(0);
            }
        }
        None
    }

    fn release_counters(inv: &Inventory, used: &mut [i128], d: &InvDevice) {
        for &(counter, opt_amount) in inv.device_counters(d) {
            if let (Some(amount), Some(u)) = (opt_amount, used.get_mut(counter as usize)) {
                *u = u.checked_sub(amount).unwrap_or(0);
            }
        }
    }

    fn undo_to(&mut self, mark: usize) {
        let Self { state, s, .. } = self;
        let inv = &state.inventory;
        while s.picks.len() > mark {
            let Some(p) = s.picks.pop() else {
                break;
            };
            let i = p.inv as usize;
            if p.counters {
                if let Some(d) = inv.devices.get(i) {
                    Self::release_counters(inv, &mut s.counters_used, d);
                }
            }
            if p.exclusive && !p.admin {
                if let Some(e) = s.local_excl.get_mut(i) {
                    *e = e.saturating_sub(1);
                }
            }
            if p.shared {
                if let Some(e) = s.local_shared.get_mut(i) {
                    *e = e.saturating_sub(1);
                }
            }
            if let Some(c) = s.claim_counts.get_mut(p.claim as usize) {
                *c = c.saturating_sub(1);
            }
            s.consumed.truncate(p.consumed_start as usize);
        }
    }

    /// `matchAttribute` (common intersection) and `distinctAttribute`
    /// (pairwise disjoint) over the claim's picks, with list-valued
    /// attributes as sets and scalars as singletons.
    fn constraints_hold(&self, claim_idx: u32) -> bool {
        if (claim_idx as usize) >= self.prefilter.unallocated_claims.len() {
            // Synthetic implicit extended-resource claim has no constraints.
            return true;
        }
        let Some(claim) = self.claim(claim_idx) else {
            return false;
        };
        if claim.constraints.is_empty() {
            return true;
        }
        let picks = &self.s.picks;
        let start = picks
            .iter()
            .rposition(|p| p.claim != claim_idx)
            .map_or(0, |i| i + 1);
        let Some(mine) = picks.get(start..) else {
            return true;
        };
        let inv = &self.state.inventory;
        let attr = |p: &DraPick, name: &str| {
            inv.device(p.inv)
                .and_then(|(d, dev)| lookup_device_attribute(&d.key.driver, dev, name))
        };
        for c in &claim.constraints {
            let covered = |p: &&DraPick| constraint_applies(claim, c, p);
            if let Some(name) = c.match_attribute.as_deref() {
                let mut first: Option<&DraAttributeValue> = None;
                for p in mine.iter().filter(covered) {
                    let Some(v) = attr(p, name) else {
                        return false;
                    };
                    if v.len() == 0 {
                        return false;
                    }
                    if first.is_none() {
                        first = Some(v);
                    }
                }
                if let Some(f) = first {
                    // Some element of `f` must be shared by every covered device.
                    let common = (0..f.len()).any(|i| {
                        f.elem(i).is_some_and(|e| {
                            mine.iter()
                                .filter(covered)
                                .all(|q| attr(q, name).is_some_and(|w| w.contains(e)))
                        })
                    });
                    if !common {
                        return false;
                    }
                }
            }
            if let Some(name) = c.distinct_attribute.as_deref() {
                for (i, p) in mine.iter().enumerate().filter(|(_, p)| covered(p)) {
                    let Some(v) = attr(p, name) else {
                        return false;
                    };
                    let clash = mine
                        .iter()
                        .skip(i + 1)
                        .filter(covered)
                        .any(|q| attr(q, name).is_none_or(|w| w.intersects(v)));
                    if clash {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Upstream DRA prioritized-list score of the `index`-th `firstAvailable`
/// alternative: [`FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE`]` - index`
/// (never negative).
fn first_available_score(index: usize) -> i64 {
    FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE
        .saturating_sub(i64::try_from(index).unwrap_or(i64::MAX))
        .max(0)
}

/// Static (occupancy-independent) eligibility of `dev` for `sub`: class and
/// request selectors, taints and capacity requests (after `requestPolicy`).
/// Devices with `bindingConditions` and devices that consume shared counters
/// are eligible like any other (upstream `isSelectable` with
/// `DRADeviceBindingConditions` and `DRAPartitionableDevices` enabled, the
/// v1.37.3 defaults): the former make PreBind wait, the latter are subject
/// to the dynamic counter check in `Solver::reserve_counters`.
fn static_match<E: DeviceSelectorEval>(
    class: &DeviceClassInput,
    sub: &DraSubRequestInput,
    driver: &str,
    pool: &str,
    dev: &DraDeviceInput,
    eval: &mut E,
) -> Result<bool, Error> {
    if !device_taints_tolerated(&dev.taints, &sub.tolerations) {
        return Ok(false);
    }
    if !device_satisfies_capacity(driver, dev, sub) {
        return Ok(false);
    }
    let view = DraDeviceView {
        driver,
        pool,
        device: dev,
    };
    for expr in class.cel_selectors.iter().chain(&sub.cel_selectors) {
        if !eval.eval_selector(expr, view)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Deterministic canonical lowercase UUID (`8-4-4-4-12`, version 5 / RFC 4122
/// variant bits) for a shared allocation: stable across retries of the same
/// allocation, unique per `(claim, request, device, ordinal)`.
#[must_use]
pub fn share_uuid(claim_uid: &str, request: &str, key: &DeviceKey, ordinal: usize) -> String {
    let mut parts: [&str; 5] = [claim_uid, request, &key.driver, &key.pool, &key.device];
    let mut h1 = Fnv64::new(0xcbf2_9ce4_8422_2325);
    let mut h2 = Fnv64::new(0x8422_2325_cbf2_9ce4);
    for p in &mut parts {
        h1.write(p.as_bytes());
        h1.write(&[0xff]);
        h2.write(p.as_bytes());
        h2.write(&[0xfe]);
    }
    h1.write(&ordinal.to_le_bytes());
    h2.write(&ordinal.to_le_bytes());
    let mut bytes = [0u8; 16];
    for (dst, src) in bytes.iter_mut().zip(
        h1.finish()
            .to_be_bytes()
            .into_iter()
            .chain(h2.finish().to_be_bytes()),
    ) {
        *dst = src;
    }
    if let Some(b) = bytes.get_mut(6) {
        *b = (*b & 0x0f) | 0x50;
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = (*b & 0x3f) | 0x80;
    }
    let mut out = String::with_capacity(36);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        for nib in [b >> 4, b & 0x0f] {
            if let Some(&c) = HEX.get(usize::from(nib)) {
                out.push(char::from(c));
            }
        }
    }
    out
}

/// `true` when `s` is a canonical lowercase `8-4-4-4-12` UUID.
#[must_use]
pub fn is_lowercase_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

struct Fnv64(u64);

impl Fnv64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn finish(&self) -> u64 {
        // Final avalanche (splitmix64) so similar inputs spread.
        let mut z = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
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
            "DRA Reserve: device {}/{}/{} is no longer available",
            dk.driver, dk.pool, dk.device
        ),
    )
}

#[cold]
#[inline(never)]
fn err_counters_exhausted(dk: &DeviceKey) -> Error {
    err_cold(
        ErrorKind::InvalidInput,
        format!(
            "shared counters of pool {}/{} are exhausted for DRA device {}",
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

/// Effective node selection of a visible device.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Selection {
    /// Pins the allocation to the node.
    Node,
    /// No restriction.
    All,
    /// Restricted to nodes matching these terms (ORed).
    Terms(Vec<NodeSelectorTermInput>),
}

fn slice_may_affect_node(
    slice: &ResourceSliceInput,
    node: &NodeInfo,
    node_name: &str,
    interner: &Interner,
) -> bool {
    match &slice.node_selection {
        DraNodeSelection::NodeName(n) => n == node_name,
        DraNodeSelection::AllNodes | DraNodeSelection::PerDevice => true,
        DraNodeSelection::NodeSelector(terms) => {
            matches_node_selector_terms(terms, &node.labels, node.name, interner)
        }
    }
}

fn device_visible(
    slice: &ResourceSliceInput,
    dev: &DraDeviceInput,
    node: &NodeInfo,
    node_name: &str,
    interner: &Interner,
) -> bool {
    match &slice.node_selection {
        DraNodeSelection::NodeName(n) => n == node_name,
        DraNodeSelection::AllNodes => true,
        DraNodeSelection::NodeSelector(terms) => {
            matches_node_selector_terms(terms, &node.labels, node.name, interner)
        }
        DraNodeSelection::PerDevice => {
            if let Some(n) = dev.node_name.as_deref() {
                n == node_name
            } else if dev.all_nodes == Some(true) {
                true
            } else {
                dev.node_selector.as_deref().is_some_and(|terms| {
                    matches_node_selector_terms(terms, &node.labels, node.name, interner)
                })
            }
        }
    }
}

fn device_selection(
    slice: &ResourceSliceInput,
    dev: &DraDeviceInput,
    node: &NodeInfo,
    node_name: &str,
    interner: &Interner,
) -> Option<Selection> {
    if !device_visible(slice, dev, node, node_name, interner) {
        return None;
    }
    if dev.binds_to_node {
        return Some(Selection::Node);
    }
    Some(match &slice.node_selection {
        DraNodeSelection::NodeName(_) => Selection::Node,
        DraNodeSelection::AllNodes => Selection::All,
        DraNodeSelection::NodeSelector(terms) => Selection::Terms(terms.clone()),
        DraNodeSelection::PerDevice => {
            if dev.node_name.is_some() {
                Selection::Node
            } else if dev.all_nodes == Some(true) {
                Selection::All
            } else {
                Selection::Terms(dev.node_selector.clone().unwrap_or_default())
            }
        }
    })
}

/// `AllocationResult.nodeSelector`, exactly like upstream v1.37.3
/// `allocator.createNodeSelector`:
///
/// * as soon as **one** selected device is local to the node (slice or
///   device `nodeName`) or `bindsToNode`, the selector is the name-only term
///   `metadata.name In [node_name]` and nothing else. The other devices'
///   label terms are deliberately **not** conjoined: the allocation is pinned
///   to that node, and a later relabel of the node must not make its own
///   allocation unusable for further consumers;
/// * otherwise the selected devices' (single-term) node selectors are merged
///   into one term (requirements de-duplicated);
/// * `None` when every device is available on all nodes.
fn allocation_node_selector(
    selections: &[Selection],
    node_name: &str,
) -> Option<Vec<NodeSelectorTermInput>> {
    if selections.contains(&Selection::Node) {
        return Some(vec![NodeSelectorTermInput {
            match_expressions: Vec::new(),
            match_fields: vec![RequirementInput::new("metadata.name", "In", &[node_name])],
        }]);
    }
    let mut acc: Option<Vec<NodeSelectorTermInput>> = None;
    let mut seen: Vec<&[NodeSelectorTermInput]> = Vec::new();
    for sel in selections {
        let Selection::Terms(terms) = sel else {
            continue;
        };
        if seen.contains(&terms.as_slice()) {
            continue;
        }
        seen.push(terms);
        acc = Some(match acc {
            None => terms.clone(),
            Some(prev) => {
                // PERF-ALLOW(hot-loop-alloc): Cartesian merge of DRA node selector terms builds returned Vec
                let mut out = Vec::with_capacity(prev.len().saturating_mul(terms.len()));
                for a in &prev {
                    for b in terms {
                        let mut t = a.clone();
                        for e in &b.match_expressions {
                            if !t.match_expressions.contains(e) {
                                t.match_expressions.push(e.clone());
                            }
                        }
                        for f in &b.match_fields {
                            if !t.match_fields.contains(f) {
                                t.match_fields.push(f.clone());
                            }
                        }
                        out.push(t);
                    }
                }
                out
            }
        });
    }
    acc
}

fn device_taints_tolerated(taints: &[DraDeviceTaint], tolerations: &[DraDeviceToleration]) -> bool {
    taints.iter().all(|t| {
        if t.effect != "NoSchedule" && t.effect != "NoExecute" {
            return true;
        }
        tolerations.iter().any(|tol| tol.tolerates(t))
    })
}

/// Capacity requests: every requested capacity must exist; exclusive
/// devices need `capacity >= request`; shareable devices need a
/// policy-valid consumed amount `<= capacity`.
fn device_satisfies_capacity(driver: &str, dev: &DraDeviceInput, sub: &DraSubRequestInput) -> bool {
    if sub.capacity_overflow {
        return false;
    }
    for (name, want) in &sub.capacity_requests {
        let Some(ci) = capacity_index(driver, dev, name) else {
            return false;
        };
        let Some(cap) = dev.capacity.get(ci as usize) else {
            return false;
        };
        if cap.overflow {
            return false;
        }
        let consumed = if dev.allow_multiple_allocations {
            match &cap.request_policy {
                Some(p) => p.apply(*want),
                None => Some(*want),
            }
        } else {
            Some(*want)
        };
        if consumed.is_none_or(|c| c > cap.value) {
            return false;
        }
    }
    true
}

/// Amount of `cap` a shared allocation for `sub` consumes (`None`: violates
/// the capacity's `requestPolicy` or overflowed).
fn consumed_amount(sub: &DraSubRequestInput, driver: &str, cap: &DraCapacity) -> Option<i128> {
    if sub.capacity_overflow || cap.overflow {
        return None;
    }
    let requested = sub
        .capacity_requests
        .iter()
        .find(|(n, _)| names_match(driver, n, &cap.name))
        .map(|(_, v)| *v);
    match (requested, &cap.request_policy) {
        (None, Some(p)) => Some(p.default.unwrap_or(cap.value)),
        (None, None) => Some(cap.value),
        (Some(r), Some(p)) => p.apply(r),
        (Some(r), None) => Some(r),
    }
}

fn names_match(driver: &str, a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (ok_a, sa) = qualify(driver, a);
    let (ok_b, sb) = qualify(driver, b);
    ok_a && ok_b && sa == sb
}

fn qualify<'s>(driver: &str, s: &'s str) -> (bool, &'s str) {
    match s.split_once('/') {
        Some((dom, short)) if dom == driver => (true, short),
        Some(_) => (false, s),
        None => (true, s),
    }
}

fn capacity_index(driver: &str, dev: &DraDeviceInput, name: &str) -> Option<u32> {
    dev.capacity
        .iter()
        .position(|c| names_match(driver, &c.name, name))
        .and_then(|i| u32::try_from(i).ok())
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
    dev.attributes
        .iter()
        .find(|(k, _)| names_match(driver, k, attr_name))
        .map(|(_, v)| v)
}

fn constraint_applies(claim: &ResourceClaimInput, c: &DraConstraintInput, p: &DraPick) -> bool {
    if c.requests.is_empty() {
        return true;
    }
    let Some(req) = claim.requests.get(p.req as usize) else {
        return false;
    };
    let sub_name = match &req.mode {
        DraRequestMode::FirstAvailable(subs) => subs.get(p.sub as usize).map(|s| s.name.as_str()),
        DraRequestMode::Exactly(_) => None,
    };
    c.requests.iter().any(|r| {
        if *r == req.name {
            return true;
        }
        match (sub_name, r.split_once('/')) {
            (Some(sn), Some((parent, child))) => parent == req.name && child == sn,
            _ => false,
        }
    })
}
