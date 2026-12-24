//! `resource.k8s.io/v1` REST strategy pieces beyond field validation
//! (upstream v1.38.0 `pkg/apis/resource/v1/defaults.go`,
//! `pkg/registry/resource/**/strategy.go`, `pkg/registry/resource/utils.go`,
//! `pkg/api/resourceclaimspec/util.go` and the DRA CEL compiler of
//! `k8s.io/dynamic-resource-allocation/cel`):
//!
//! * **defaulting** ([`default_claim_spec`], [`default_claim_status`],
//!   [`default_slice_taints`]);
//! * **`PrepareForCreate` / `PrepareForUpdate`**: fields of feature gates
//!   that are off by default in v1.38 are dropped unless the stored object
//!   already uses them ([`drop_disabled_claim_spec`],
//!   [`prepare_claim_status`], [`drop_disabled_slice`]), and the status of a
//!   device that was deallocated is pruned;
//! * **selector admission**: a new CEL selector must compile in the DRA
//!   `device` environment, evaluate to `bool` and stay under the static cost
//!   limit ([`selector_expression`]);
//! * **strategy authorization** ([`ApiPipeline::dra_create_errors`],
//!   [`ApiPipeline::dra_status_errors`]): the admin-access namespace label,
//!   `resourceclaims/binding` for allocation / reservation changes and the
//!   per-driver `resourceclaims/driver` check for device status changes.
//!
//! Feature gates are the v1.38.0 defaults (RustKube has no gate switch for
//! this group): `DRAAdminAccess`, `DRAConsumableCapacity`,
//! `DRADeviceBindingConditions`, `DRADeviceTaints`,
//! `DRAFractionalCapacityRange`, `DRAListTypeAttributes`,
//! `DRAOptionalNodeOperations`, `DRAPartitionableDevices`,
//! `DRAPrioritizedList`, `DRAResourceClaimDeviceStatus` and
//! `DRAResourceClaimGranularStatusAuthorization` are on;
//! `DRADerivedAttributes`, `DRADeviceCompatibilityGroups`,
//! `DRAExtendedResourceCapacity`, `DRANodeAllocatableResources`,
//! `DRAPartitionableDevicesType` and `DRASharedConsumableCapacity` are off.
//! `DRANodeAllocatableResources` is on by default only from
//! `MinCompatibilityVersion` 1.38, and a v1.38 server emulates 1.37 as its
//! minimum.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use rk_api_core::Namespace;
use rk_api_meta::Time;
use rk_api_meta::validation::{ErrorList, FieldError, FieldPath};
use rk_api_resource::{
    AllocatedDeviceStatus, AllocationResult, DeviceRequest, DeviceToleration, ResourceClaim,
    ResourceClaimSpec, ResourceClaimStatus, ResourceClaimTemplate, ResourceSlice,
};
use rk_cel::{CelType, CompileConfig, CompileEnv, CompiledProgram};
use rk_client_api::Identity;
use rk_store_api::KvStore;

use crate::auth::{AuthzAttributes, Decision};
use crate::error::ApiResult;
use crate::kind::ApiKind;
use crate::pipeline::{ApiPipeline, WriteOpts};

/// `resource.DRAAdminNamespaceLabelKey`.
pub const ADMIN_ACCESS_NAMESPACE_LABEL: &str = "resource.kubernetes.io/admin-access";
/// `resource.CELSelectorExpressionMaxCost`.
pub const CEL_SELECTOR_EXPRESSION_MAX_COST: u64 = 1_000_000;
/// `resource.CELSelectorExpressionMaxLength`.
pub const CEL_SELECTOR_EXPRESSION_MAX_LEN: usize = 10 * 1024;
/// `resource.DeviceAttributeMaxValueLength`: the size bound the cost
/// estimate uses for an attribute value.
const ATTRIBUTE_MAX_VALUE_LENGTH: u64 = 64;
/// `resourcev1.SubresourceBinding`.
const SUBRESOURCE_BINDING: &str = "binding";
/// `resourcev1.SubresourceDriver`.
const SUBRESOURCE_DRIVER: &str = "driver";
/// `resourcev1.VerbPrefixAssociatedNode`.
const VERB_PREFIX_ASSOCIATED_NODE: &str = "associated-node:";
/// `resourcev1.VerbPrefixArbitraryNode`.
const VERB_PREFIX_ARBITRARY_NODE: &str = "arbitrary-node:";
/// `serviceaccount.NodeNameKey`.
const SERVICE_ACCOUNT_NODE_NAME_KEY: &str = "authentication.kubernetes.io/node-name";
/// `resource.SkipNodeOperationNodePrepareResources`.
pub(crate) const SKIP_NODE_PREPARE: &str = "NodePrepareResources";
/// `resource.SkipNodeOperationNodeUnprepareResources`.
pub(crate) const SKIP_NODE_UNPREPARE: &str = "NodeUnprepareResources";
/// `resource.SkipNodeOperationAll`.
pub(crate) const SKIP_NODE_ALL: &str = "*";

/// The kinds whose REST strategy consults the namespace or the authorizer
/// (see [`ApiKind::dra`]).
#[derive(Clone, Copy, Debug)]
pub enum DraObject<'a> {
    /// A `ResourceClaim`.
    Claim(&'a ResourceClaim),
    /// A `ResourceClaimTemplate`.
    Template(&'a ResourceClaimTemplate),
}

// ---------------------------------------------------------------------------
// Defaulting (`pkg/apis/resource/v1/defaults.go`, `zz_generated.defaults.go`)
// ---------------------------------------------------------------------------

/// `SetDefaults_ExactDeviceRequest` / `SetDefaults_DeviceSubRequest`.
fn default_allocation_mode(mode: &mut String, count: &mut i64) {
    if mode.is_empty() {
        "ExactCount".clone_into(mode);
    }
    if mode == "ExactCount" && *count == 0 {
        *count = 1;
    }
}

/// The generated `DeviceToleration.Operator` default (`Equal`).
fn default_tolerations(tolerations: &mut [DeviceToleration]) {
    for toleration in tolerations {
        if toleration.operator.is_empty() {
            "Equal".clone_into(&mut toleration.operator);
        }
    }
}

/// `SetObjectDefaults_ResourceClaim` / `..._ResourceClaimTemplate` for a
/// claim spec: `allocationMode: ExactCount`, `count: 1` and the toleration
/// operator `Equal` on every request and sub-request.
pub fn default_claim_spec(spec: &mut ResourceClaimSpec) {
    for request in spec.devices.requests.iter_mut().flatten() {
        if let Some(exactly) = request.exactly.as_deref_mut() {
            default_allocation_mode(&mut exactly.allocation_mode, &mut exactly.count);
            default_tolerations(&mut exactly.tolerations);
        }
        for sub in &mut request.first_available {
            default_allocation_mode(&mut sub.allocation_mode, &mut sub.count);
            default_tolerations(&mut sub.tolerations);
        }
    }
}

/// `SetObjectDefaults_ResourceClaim` for the status: the toleration operator
/// of every allocation result.
pub fn default_claim_status(status: &mut ResourceClaimStatus) {
    if let Some(allocation) = status.allocation.as_deref_mut() {
        for result in &mut allocation.devices.results {
            default_tolerations(&mut result.tolerations);
        }
    }
}

/// `SetDefaults_DeviceTaint` on every device of a slice a request carries:
/// an unset `timeAdded` is the request time, truncated to seconds.
pub fn default_slice_taints(slice: &mut ResourceSlice, now: Time) {
    let now = now.truncate_to_seconds();
    for device in &mut slice.spec.devices {
        for taint in &mut device.taints {
            if taint.time_added.is_none() {
                taint.time_added = Some(now);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Disabled-gate fields (`DropDisabledFields`)
// ---------------------------------------------------------------------------

/// `draDerivedAttributesInUse`.
fn derived_attributes_in_use(spec: &ResourceClaimSpec) -> bool {
    spec.devices.requests.iter().flatten().any(|request| {
        request
            .exactly
            .as_deref()
            .is_some_and(|e| !e.derived_attributes.is_empty())
            || request
                .first_available
                .iter()
                .any(|sub| !sub.derived_attributes.is_empty())
    })
}

/// `resourceclaimspec.DropDisabledFields` under the default gates: only
/// `DRADerivedAttributes` is off, so `derivedAttributes` of every request and
/// sub-request is dropped unless the stored spec (`old`) already uses it.
pub fn drop_disabled_claim_spec(new: &mut ResourceClaimSpec, old: Option<&ResourceClaimSpec>) {
    if old.is_some_and(derived_attributes_in_use) {
        return;
    }
    for request in new.devices.requests.iter_mut().flatten() {
        if let Some(exactly) = request.exactly.as_deref_mut() {
            exactly.derived_attributes = Vec::new();
        }
        for sub in &mut request.first_available {
            sub.derived_attributes = Vec::new();
        }
    }
}

/// `structured.SharedDeviceID` of an allocation result or a device status.
type SharedDeviceId<'a> = (&'a str, &'a str, &'a str, Option<&'a str>);

fn allocated_ids(allocation: Option<&AllocationResult>) -> BTreeSet<SharedDeviceId<'_>> {
    allocation
        .into_iter()
        .flat_map(|a| &a.devices.results)
        .map(|r| {
            (
                r.driver.as_str(),
                r.pool.as_str(),
                r.device.as_str(),
                r.share_id.as_deref(),
            )
        })
        .collect()
}

/// `resourceclaimStatusStrategy.PrepareForUpdate` after the spec / metadata
/// reset, for the status a `/status` write carries (`new`) against the
/// stored one (`old`):
///
/// * `dropDisabledStatusFields`: under the default gates only
///   `DRASharedConsumableCapacity` is off, so `consumedCounters` of every
///   allocation result is dropped unless a stored result already uses it;
/// * `dropDeallocatedStatusDevices`: the status of a device that was
///   allocated before and no longer is goes away with the allocation.
pub fn prepare_claim_status(new: &mut ResourceClaimStatus, old: &ResourceClaimStatus) {
    let counters_in_use = old
        .allocation
        .as_deref()
        .into_iter()
        .flat_map(|a| &a.devices.results)
        .any(|r| !r.consumed_counters.is_empty());
    if !counters_in_use {
        if let Some(allocation) = new.allocation.as_deref_mut() {
            for result in &mut allocation.devices.results {
                result.consumed_counters = Vec::new();
            }
        }
    }

    // The ids only borrow `old`, so `new.devices` can be pruned in place.
    let deallocated: BTreeSet<SharedDeviceId<'_>> = {
        let allocated = allocated_ids(new.allocation.as_deref());
        allocated_ids(old.allocation.as_deref())
            .into_iter()
            .filter(|id| !allocated.contains(id))
            .collect()
    };
    if deallocated.is_empty() {
        return;
    }
    new.devices.retain(|d| {
        !deallocated.contains(&(
            d.driver.as_str(),
            d.pool.as_str(),
            d.device.as_str(),
            d.share_id.as_deref(),
        ))
    });
}

/// `draSharedConsumableCapacityFeatureInUse`.
fn shared_capacity_in_use(slice: &ResourceSlice) -> bool {
    slice
        .spec
        .shared_counters
        .iter()
        .flat_map(|s| s.counters.iter().flat_map(BTreeMap::values))
        .any(|c| c.consumption_policy.is_some())
        || slice
            .spec
            .devices
            .iter()
            .flat_map(|d| &d.consumes_counters)
            .flat_map(|c| c.counters.iter().flat_map(BTreeMap::values))
            .any(|c| c.value_from.is_some())
}

/// `resourceslice.dropDisabledFields` under the default gates. Each group is
/// kept when the stored slice (`old`) already uses it:
///
/// * `DRADeviceCompatibilityGroups`: `consumesCounters[].compatibilityGroups`;
/// * `DRASharedConsumableCapacity`: `sharedCounters[].counters[].consumptionPolicy`
///   and `consumesCounters[].counters[].valueFrom`;
/// * `DRANodeAllocatableResources`: `devices[].nodeAllocatableResources`,
///   in use when any stored device has an entry;
/// * `DRAPartitionableDevicesType`: `spec.partitionTypeAttribute`.
pub fn drop_disabled_slice(new: &mut ResourceSlice, old: Option<&ResourceSlice>) {
    let old_devices = || old.into_iter().flat_map(|o| &o.spec.devices);
    let groups_in_use = old_devices()
        .flat_map(|d| &d.consumes_counters)
        .any(|c| !c.compatibility_groups.is_empty());
    let node_allocatable_in_use = old_devices()
        .filter_map(|d| d.node_allocatable_resources.as_ref())
        .any(|resources| !resources.is_empty());
    let partition_type_in_use = old.is_some_and(|o| o.spec.partition_type_attribute.is_some());

    if !old.is_some_and(shared_capacity_in_use) {
        for counter in new
            .spec
            .shared_counters
            .iter_mut()
            .flat_map(|s| s.counters.iter_mut().flat_map(BTreeMap::values_mut))
        {
            counter.consumption_policy = None;
        }
        for counter in new
            .spec
            .devices
            .iter_mut()
            .flat_map(|d| &mut d.consumes_counters)
            .flat_map(|c| c.counters.iter_mut().flat_map(BTreeMap::values_mut))
        {
            counter.value_from = None;
        }
    }
    for device in &mut new.spec.devices {
        if !groups_in_use {
            for consumption in &mut device.consumes_counters {
                consumption.compatibility_groups = Vec::new();
            }
        }
        if !node_allocatable_in_use {
            device.node_allocatable_resources = None;
        }
    }
    if !partition_type_in_use {
        new.spec.partition_type_attribute = None;
    }
}

// ---------------------------------------------------------------------------
// CEL selectors (`validateCELExpression`, `dracel.CompileCELExpression`)
// ---------------------------------------------------------------------------

/// The shared DRA `device` CEL compile environment (`CompileEnv::dra_device_selector`).
fn selector_env() -> &'static CompileEnv {
    static ENV: OnceLock<CompileEnv> = OnceLock::new();
    ENV.get_or_init(CompileEnv::dra_device_selector)
}

/// A CEL type as cel-go prints it in "must evaluate to bool ..., not <type>".
fn cel_type_name(ty: &CelType) -> String {
    match ty {
        // The only untyped values of the environment are attribute values,
        // which upstream declares as `any`.
        CelType::Dyn => "any".to_owned(),
        CelType::Null => "null_type".to_owned(),
        CelType::Bool => "bool".to_owned(),
        CelType::Int => "int".to_owned(),
        CelType::Uint => "uint".to_owned(),
        CelType::Double => "double".to_owned(),
        CelType::String { .. } | CelType::IntOrString => "string".to_owned(),
        CelType::Bytes { .. } => "bytes".to_owned(),
        CelType::Duration => "google.protobuf.Duration".to_owned(),
        CelType::Timestamp => "google.protobuf.Timestamp".to_owned(),
        CelType::Quantity => "kubernetes.Quantity".to_owned(),
        CelType::Semver => "kubernetes.Semver".to_owned(),
        CelType::Url => "kubernetes.URL".to_owned(),
        CelType::Ip => "net.IP".to_owned(),
        CelType::Cidr => "net.CIDR".to_owned(),
        CelType::Format => "kubernetes.NamedFormat".to_owned(),
        CelType::Type => "type".to_owned(),
        CelType::Optional(inner) => format!("optional_type({})", cel_type_name(inner)),
        CelType::List(list) => format!("list({})", cel_type_name(&list.elem)),
        CelType::Map(map) => format!(
            "map({}, {})",
            cel_type_name(&map.key),
            cel_type_name(&map.value)
        ),
        CelType::Object(_) => "kubernetes.DRADevice".to_owned(),
    }
}

/// `validateCELExpression` for a device selector that is NOT stored (a
/// stored expression was valid when it was written and is not looked at
/// again): at most [`CEL_SELECTOR_EXPRESSION_MAX_LEN`] bytes, compiles in
/// the DRA environment, evaluates to `bool` (or an attribute value) and its
/// worst-case cost is at most [`CEL_SELECTOR_EXPRESSION_MAX_COST`].
pub fn selector_expression(expression: &str, path: &FieldPath, errs: &mut ErrorList) {
    if expression.len() > CEL_SELECTOR_EXPRESSION_MAX_LEN {
        // Too long expressions are not compiled.
        errs.push(FieldError::too_long(
            path,
            i64::try_from(CEL_SELECTOR_EXPRESSION_MAX_LEN).unwrap_or(i64::MAX),
        ));
        return;
    }
    // The cost limit is DRA's own, checked below against the estimate.
    let config = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let compilation_failed = |e: &dyn core::fmt::Display| {
        FieldError::invalid(path, expression, format!("compilation failed: {e}"))
    };
    let program = match CompiledProgram::compile_with_config(expression, selector_env(), &config) {
        Ok(program) => program,
        Err(e) => {
            errs.push(compilation_failed(&e));
            return;
        }
    };
    // `CompilationResult.MaxCost`: cel-go's worst-case estimate, not the
    // engine's own. It also reports the one construct cel-go's checker
    // rejects and the engine's does not (iterating an `any` attribute).
    let max_cost = match program.celgo_max_cost(selector_env(), ATTRIBUTE_MAX_VALUE_LENGTH) {
        Ok(cost) => cost,
        Err(e) => {
            errs.push(compilation_failed(&e));
            return;
        }
    };
    let ty = program.result_type();
    if !matches!(ty, CelType::Bool | CelType::Dyn) {
        errs.push(FieldError::invalid(
            path,
            expression,
            format!(
                "must evaluate to bool or the unknown type, not {}",
                cel_type_name(ty)
            ),
        ));
    } else if max_cost > CEL_SELECTOR_EXPRESSION_MAX_COST {
        errs.push(FieldError::forbidden(
            path,
            "too complex, exceeds cost limit",
        ));
    }
}

// ---------------------------------------------------------------------------
// Strategy authorization (`pkg/registry/resource/utils.go`)
// ---------------------------------------------------------------------------

/// `AuthorizedForAdmin`'s request scan: the index of the first request that
/// asks for admin access.
fn admin_request(requests: Option<&[DeviceRequest]>) -> Option<usize> {
    requests.unwrap_or_default().iter().position(|request| {
        request
            .exactly
            .as_deref()
            .is_some_and(|e| e.admin_access == Some(true))
    })
}

/// `adminRequested`: the index of the first allocation result with admin
/// access.
fn admin_result(allocation: Option<&AllocationResult>) -> Option<usize> {
    allocation?
        .devices
        .results
        .iter()
        .position(|r| r.admin_access == Some(true))
}

/// `getModifiedDrivers`: the drivers of every device status that was added,
/// changed or removed, sorted.
fn modified_drivers<'a>(
    new: &'a ResourceClaimStatus,
    old: &'a ResourceClaimStatus,
) -> BTreeSet<&'a str> {
    // `makeDeviceKey` folds an absent `shareID` into the empty string.
    let key = |d: &'a AllocatedDeviceStatus| {
        (
            d.driver.as_str(),
            d.pool.as_str(),
            d.device.as_str(),
            d.share_id.as_deref().unwrap_or_default(),
        )
    };
    let mut old_devices: BTreeMap<_, &AllocatedDeviceStatus> =
        old.devices.iter().map(|d| (key(d), d)).collect();
    let mut drivers = BTreeSet::new();
    for device in &new.devices {
        if old_devices.remove(&key(device)) != Some(device) {
            drivers.insert(device.driver.as_str());
        }
    }
    drivers.extend(old_devices.values().map(|d| d.driver.as_str()));
    drivers
}

/// `nodeNameFromAllocation`: the node of a node-local allocation (exactly
/// one term with the single field requirement `metadata.name In [<node>]`).
fn node_name_from_allocation(allocation: Option<&AllocationResult>) -> Option<&str> {
    let selector = allocation?.node_selector.as_deref()?;
    let [term] = selector.node_selector_terms.as_deref()? else {
        return None;
    };
    if !term.match_expressions.is_empty() {
        return None;
    }
    let [field] = term.match_fields.as_slice() else {
        return None;
    };
    match field.values.as_slice() {
        [node] if field.key == "metadata.name" && field.operator == "In" => Some(node.as_str()),
        _ => None,
    }
}

/// `saAssociatedWithAllocatedNode`: the caller is a service account whose
/// token is bound to exactly the node the claim is allocated on.
fn service_account_on_node(identity: &Identity, allocated_node: Option<&str>) -> bool {
    let Some(allocated_node) = allocated_node.filter(|n| !n.is_empty()) else {
        return false;
    };
    // `serviceaccount.SplitUsername`.
    let Some(rest) = identity.username.strip_prefix("system:serviceaccount:") else {
        return false;
    };
    let mut parts = rest.split(':');
    let (Some(ns), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if !rk_api_meta::validation::is_dns1123_label(ns).is_empty()
        || !rk_api_meta::validation::is_dns1123_subdomain(name).is_empty()
    {
        return false;
    }
    let Some([node]) = identity
        .extra
        .get(SERVICE_ACCOUNT_NODE_NAME_KEY)
        .map(Vec::as_slice)
    else {
        return false;
    };
    rk_api_meta::validation::name_is_dns_subdomain(node, false).is_empty() && node == allocated_node
}

/// `responsewriters.ForbiddenStatusError(attributes, reason).Error()`: the
/// message of the `403` a denied request for `attrs` would get. The
/// qualified resource of the error is the resource without its subresource.
fn forbidden_message(attrs: &AuthzAttributes<'_>, reason: &str) -> String {
    let scope = if attrs.namespace.is_empty() {
        "at the cluster scope".to_owned()
    } else {
        format!("in the namespace \"{}\"", attrs.namespace)
    };
    let name = if attrs.name.is_empty() {
        String::new()
    } else {
        format!(" \"{}\"", attrs.name)
    };
    let reason = if reason.is_empty() {
        String::new()
    } else {
        format!(": {reason}")
    };
    format!(
        "{}.{}{name} is forbidden: User \"{}\" cannot {} resource \"{}/{}\" in API group \"{}\" {scope}{reason}",
        attrs.resource,
        attrs.api_group,
        attrs.identity.username,
        attrs.verb,
        attrs.resource,
        attrs.subresource,
        attrs.api_group,
    )
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// The namespace half of `AuthorizedForAdmin` / `AuthorizedForAdminStatus`:
    /// admin access needs the `resource.kubernetes.io/admin-access: "true"`
    /// label on the containing namespace.
    async fn dra_admin_namespace(&self, namespace: &str, path: &FieldPath) -> ErrorList {
        let labeled = match self.fetch_obj::<Namespace>("", namespace).await {
            Ok((_, ns)) => ns
                .metadata
                .labels
                .as_ref()
                .and_then(|l| l.get(ADMIN_ACCESS_NAMESPACE_LABEL))
                .is_some_and(|v| v == "true"),
            Err(e) => {
                return FieldError::internal(
                    path,
                    format!(
                        "could not retrieve namespace to verify admin access: {}",
                        e.message()
                    ),
                )
                .into();
            }
        };
        if labeled {
            ErrorList::new()
        } else {
            FieldError::forbidden(
                path,
                format!(
                    "admin access to devices requires the `{ADMIN_ACCESS_NAMESPACE_LABEL}: true` label on the containing namespace"
                ),
            )
            .into()
        }
    }

    /// The strategy checks that precede `Validate` on CREATE
    /// (`resourceclaimStrategy.Validate`,
    /// `resourceClaimTemplateStrategy.Validate`): `AuthorizedForAdmin`.
    pub(crate) async fn dra_create_errors(&self, obj: &dyn crate::erased::DynApiObj) -> ErrorList {
        let (requests, namespace) = match obj.dra() {
            Some(DraObject::Claim(claim)) => (
                claim.spec.devices.requests.as_deref(),
                claim.metadata.namespace.as_str(),
            ),
            Some(DraObject::Template(template)) => (
                template.spec.spec.devices.requests.as_deref(),
                template.metadata.namespace.as_str(),
            ),
            None => return ErrorList::new(),
        };
        let Some(i) = admin_request(requests) else {
            return ErrorList::new();
        };
        // Upstream reports the same path for claims and claim templates.
        let path = FieldPath::new("spec")
            .child("devices")
            .child("requests")
            .index(i)
            .child("adminAccess");
        self.dra_admin_namespace(namespace, &path).await
    }

    /// The strategy checks that precede `ValidateUpdate` on a `ResourceClaim`
    /// `/status` write (`resourceclaimStatusStrategy.ValidateUpdate`), on the
    /// prepared object `new` against the stored `old`:
    ///
    /// 1. `AuthorizedForAdminStatus`: newly granted admin access needs the
    ///    namespace label;
    /// 2. `AuthorizedForBinding`: a change of `status.allocation` or
    ///    `status.reservedFor` needs the request verb on
    ///    `resourceclaims/binding` (cluster-wide, all names);
    /// 3. `AuthorizedForDeviceStatus` (allocated claims only): every driver
    ///    whose device status was added, changed or removed needs
    ///    `arbitrary-node:<verb>` on `resourceclaims/driver` named after the
    ///    driver in the claim's namespace, or `associated-node:<verb>` for a
    ///    service account bound to the node the claim is allocated on.
    pub(crate) async fn dra_status_errors(
        &self,
        new: &dyn crate::erased::DynApiObj,
        old: &dyn crate::erased::DynApiObj,
        w: &WriteOpts<'_>,
    ) -> ApiResult<ErrorList> {
        match (new.dra(), old.dra()) {
            (Some(DraObject::Claim(new)), Some(DraObject::Claim(old))) => {
                self.dra_claim_status_errors(new, old, w).await
            }
            _ => Ok(ErrorList::new()),
        }
    }

    /// [`Self::dra_status_errors`] for a claim.
    async fn dra_claim_status_errors(
        &self,
        new: &ResourceClaim,
        old: &ResourceClaim,
        w: &WriteOpts<'_>,
    ) -> ApiResult<ErrorList> {
        let mut errs = ErrorList::new();
        let status_path = FieldPath::new("status");
        let namespace = new.metadata.namespace.as_str();

        if admin_result(old.status.allocation.as_deref()).is_none() {
            if let Some(i) = admin_result(new.status.allocation.as_deref()) {
                let path = status_path
                    .child("allocation")
                    .child("devices")
                    .child("results")
                    .index(i)
                    .child("adminAccess");
                errs.append(self.dra_admin_namespace(namespace, &path).await);
            }
        }

        let verb = if w.patch { "patch" } else { "update" };
        let binding_changed = new.status.allocation != old.status.allocation
            || new.status.reserved_for != old.status.reserved_for;
        let drivers = if new.status.allocation.is_some() {
            modified_drivers(&new.status, &old.status)
        } else {
            BTreeSet::new()
        };
        if !binding_changed && drivers.is_empty() {
            return Ok(errs);
        }
        self.ensure_rbac_fresh().await?;
        // `checkAuthorization`: the denial as upstream words it.
        let attrs = |verb: &str, subresource: &str, namespace: &str, name: &str| {
            let attrs = AuthzAttributes {
                identity: w.identity,
                verb,
                resource_request: true,
                api_group: ResourceClaim::DEF.group,
                api_version: ResourceClaim::DEF.version,
                resource: ResourceClaim::DEF.resource,
                subresource,
                namespace,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            };
            match self.authz.authorize(&attrs) {
                Decision::Allow => Ok(()),
                Decision::Deny(reason) => Err(forbidden_message(&attrs, &reason)),
            }
        };

        if binding_changed {
            if let Err(e) = attrs(verb, SUBRESOURCE_BINDING, "", "") {
                errs.push(FieldError::forbidden(
                    &status_path.child("allocation"),
                    format!(
                        "changing status.allocation or status.reservedFor requires resource=\"resourceclaims/binding\", verb=\"{verb}\" permission: {e}"
                    ),
                ));
            }
        }

        if !drivers.is_empty() {
            let node = node_name_from_allocation(new.status.allocation.as_deref());
            let arbitrary = format!("{VERB_PREFIX_ARBITRARY_NODE}{verb}");
            let associated = format!("{VERB_PREFIX_ASSOCIATED_NODE}{verb}");
            // The verbs are OR'd; the first denial is the one reported.
            let verbs: Vec<&str> = if service_account_on_node(w.identity, node) {
                vec![&associated, &arbitrary]
            } else {
                vec![&arbitrary]
            };
            for driver in drivers {
                let mut first_denial = None;
                let allowed =
                    verbs
                        .iter()
                        .any(|v| match attrs(v, SUBRESOURCE_DRIVER, namespace, driver) {
                            Ok(()) => true,
                            Err(e) => {
                                first_denial.get_or_insert(e);
                                false
                            }
                        });
                if let (false, Some(e)) = (allowed, first_denial) {
                    errs.push(FieldError::forbidden(
                        &status_path.child("devices"),
                        format!(
                            "changing status.devices requires resource=\"resourceclaims/driver\", verb=\"[{}]\" permission: {e}",
                            verbs.join(" ")
                        ),
                    ));
                }
            }
        }
        Ok(errs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn errors_of(expression: &str) -> Vec<String> {
        let mut errs = ErrorList::new();
        selector_expression(expression, &FieldPath::new("expression"), &mut errs);
        errs.iter().map(FieldError::body).collect()
    }

    /// Every expression of upstream `cel/compile_test.go` that compiles under
    /// the default gates (list-type attributes off, consumable capacity on)
    /// is accepted; so is what a driver's documentation typically shows.
    /// (`rk-cel`'s `celgo_cost` suite checks the cost of each against
    /// upstream's expected `MaxCost`.)
    #[test]
    fn dra_selector_accepts_the_upstream_compile_corpus() {
        let mut failures = Vec::new();
        for expression in [
            "true",
            "false",
            r#"device.attributes["no-such-domain"].noSuchAttr.isGreaterThan(quantity("0"))"#,
            r#"device.attributes["no-such-domain"]["noSuchAttr"].isGreaterThan(quantity("0"))"#,
            r#""no-such-domain" in device.attributes"#,
            r#""dra.example.com" in device.attributes"#,
            r#"device.driver == """#,
            r#"device.driver == "dra.example.com""#,
            r#"device.attributes["dra.example.com"].name"#,
            r#"device.attributes["dra.example.com"]["name"]"#,
            r#"cel.bind(dra, device.attributes["dra.example.com"], dra.name)"#,
            r#"device.attributes["other.example.com"].name"#,
            r#"device.attributes["dra.example.com"].name > 0"#,
            r#"device.attributes["dra.example.com"].name == "fish""#,
            r#"device.attributes["dra.example.com"].names.size() == 2"#,
            r#"device.attributes["dra.example.com"].name.isGreaterThan(semver("0.0.1"))"#,
            r#"device.attributes["dra.example.com"].name.isGreaterThan(semver("v0.0.1", true)) && isSemver("v1.0.0", true)"#,
            r#"device.capacity["dra.example.com"].name.isGreaterThan(quantity("1Ki"))"#,
            r#""name" in device.capacity["dra.example.com"] && device.capacity["dra.example.com"].name.isGreaterThan(quantity("1Ki"))"#,
            r#"!("name" in device.capacity["dra.example.com"]) || device.capacity["dra.example.com"].name.isGreaterThan(quantity("1Ki"))"#,
            r#"device.attributes["dra.example.com"].a && device.attributes["dra.example.com"].b && device.attributes["dra.example.com"].c"#,
            r#"device.attributes.exists_one(x, x == "dra.example.com")"#,
            r#"device.attributes["dra.example.com"].exists_one(x, x == "services")"#,
            r#"device.attributes["dra.example.com"].services.split("example").size() >= 2"#,
            r#"device.attributes["dra.example.com"].services.matches("[^a]?sym")"#,
            r#"device.capacity.exists_one(x, x == "dra.example.com")"#,
            r#"device.capacity["dra.example.com"].exists_one(x, x == "memory")"#,
            "device.allowMultipleAllocations == true",
            "device.allowMultipleAllocations == false",
            // Attribute-to-attribute and mixed comparisons.
            r#"device.attributes["dra.example.com"].model == device.attributes["dra.example.com"].family"#,
            r#"device.attributes["dra.example.com"].model.lowerAscii() == "a100""#,
            r#"device.attributes["dra.example.com"].model in ["a100", "h100"]"#,
            r#"device.attributes["dra.example.com"].model.matches("^a[0-9]+$") && device.attributes["dra.example.com"].family.matches("^[a-z]+$")"#,
            r#"cel.bind(dra, device.attributes["dra.example.com"], dra.model == "a100" && dra.index < 4)"#,
            r#"device.driver == "dra.example.com" && device.attributes["dra.example.com"].model == "a100" && device.attributes["dra.example.com"].index < 4 && device.capacity["dra.example.com"].memory.compareTo(quantity("8Gi")) >= 0"#,
        ] {
            let errs = errors_of(expression);
            if !errs.is_empty() {
                failures.push(format!("{expression}: {errs:?}"));
            }
        }
        assert!(
            failures.is_empty(),
            "upstream accepts:\n{}",
            failures.join("\n")
        );
    }

    /// `CELSelectorExpressionMaxCost` against upstream's estimate: the
    /// `CEL-cost` case of `validation_resourceclaim_test.go` (seven nested
    /// comprehensions, 85555551) is rejected; five levels cost 855551 and
    /// pass, six cost 8555551 and do not.
    #[test]
    fn dra_selector_enforces_the_static_cost_limit() {
        fn nested(levels: usize) -> String {
            (0..levels)
                .rev()
                .fold("int('1'.find('[0-9]*')) < 100".to_owned(), |body, i| {
                    format!("[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(x{i}, {body})")
                })
        }
        const TOO_COMPLEX: [&str; 1] = ["Forbidden: too complex, exceeds cost limit"];
        assert_eq!(errors_of(&nested(7)), TOO_COMPLEX);
        assert_eq!(errors_of(&nested(6)), TOO_COMPLEX);
        assert_eq!(errors_of(&nested(5)), Vec::<String>::new());
        // Iterating every attribute of every domain is cheap (32 * 32
        // bounded keys); a range of a million elements is not.
        assert_eq!(
            errors_of(r#"device.attributes.all(d, device.attributes[d].all(k, k != ""))"#),
            Vec::<String>::new()
        );
        assert_eq!(
            errors_of(r#"lists.range(1000001).all(i, i >= 0)"#),
            TOO_COMPLEX
        );
    }

    /// Compile and output-type failures of upstream `cel/compile_test.go`.
    #[test]
    fn dra_selector_rejects_what_does_not_compile_to_bool() {
        for (expression, fragment) in [
            ("?!", "compilation failed: "),
            ("", "compilation failed: "),
            ("noSuchVar", "compilation failed: "),
            ("device.noSuchField", "compilation failed: "),
            (
                "device.attributes[true].someBoolean",
                "compilation failed: ",
            ),
            ("oldSelf == 1", "compilation failed: "),
            // Upstream declares `device` only.
            ("self == 1", "compilation failed: "),
            // An `any` attribute is not iterable (list-type attributes off).
            (
                r#"device.attributes["dra.example.com"].ids.exists(id, id == 1)"#,
                "compilation failed: ",
            ),
            (
                "device",
                "must evaluate to bool or the unknown type, not kubernetes.DRADevice",
            ),
            ("1", "must evaluate to bool or the unknown type, not int"),
            (
                r#""fish""#,
                "must evaluate to bool or the unknown type, not string",
            ),
            (
                "device.attributes",
                "must evaluate to bool or the unknown type, not map(string, map(string, any))",
            ),
            (
                "[true]",
                "must evaluate to bool or the unknown type, not list(bool)",
            ),
        ] {
            let errs = errors_of(expression);
            assert_eq!(errs.len(), 1, "{expression}: {errs:?}");
            assert!(
                errs[0].starts_with("Invalid value: ") && errs[0].contains(fragment),
                "{expression}: {errs:?}"
            );
        }
        // Too long: not compiled at all.
        assert_eq!(
            errors_of(&"1".repeat(CEL_SELECTOR_EXPRESSION_MAX_LEN + 1)),
            ["Too long: may not be more than 10240 bytes"]
        );
    }

    use rk_api_meta::schema::Message;
    use serde_json::json;

    /// A typed object from its JSON form, decoded like a request body.
    fn typed<M: Message>(json: &serde_json::Value) -> M {
        let mut warnings = Vec::new();
        rk_wire::decode_json(
            json.to_string().as_bytes(),
            &rk_wire::DecodeOptions::default(),
            &mut warnings,
        )
        .unwrap()
    }

    fn claim_spec(derived: bool) -> ResourceClaimSpec {
        let derived = if derived {
            json!([{"name": "numa"}])
        } else {
            json!([])
        };
        typed(&json!({"devices": {"requests": [
            {"name": "a", "exactly": {"deviceClassName": "gpu", "derivedAttributes": derived}},
            {"name": "b", "firstAvailable": [
                {"name": "x", "deviceClassName": "gpu", "derivedAttributes": derived}
            ]}
        ]}}))
    }

    fn derived_counts(spec: &ResourceClaimSpec) -> Vec<usize> {
        spec.devices
            .requests
            .iter()
            .flatten()
            .flat_map(|r| {
                r.exactly
                    .iter()
                    .map(|e| e.derived_attributes.len())
                    .chain(r.first_available.iter().map(|s| s.derived_attributes.len()))
            })
            .collect()
    }

    /// R5-20, `resourceclaimspec.DropDisabledFields`: `derivedAttributes` is
    /// dropped from a new spec and kept where the stored spec has it.
    #[test]
    fn dra_claim_spec_drops_derived_attributes_unless_stored() {
        let with = claim_spec(true);
        assert_eq!(
            derived_counts(&with),
            [1, 1],
            "the fixture decodes the field"
        );

        let mut new = with.clone();
        drop_disabled_claim_spec(&mut new, None);
        assert_eq!(derived_counts(&new), [0, 0]);

        let mut new = with.clone();
        drop_disabled_claim_spec(&mut new, Some(&claim_spec(false)));
        assert_eq!(derived_counts(&new), [0, 0]);

        let mut new = with.clone();
        drop_disabled_claim_spec(&mut new, Some(&with));
        assert_eq!(new, with);
    }

    /// Every result names its device and the counter sets it consumes.
    fn claim_status(results: &[(&str, &[&str])], devices: &[&str]) -> ResourceClaimStatus {
        let results: Vec<_> = results
            .iter()
            .map(|(device, sets)| {
                let counters: Vec<_> = sets
                    .iter()
                    .map(|set| json!({"counterSet": set, "counters": {"mem": "1Gi"}}))
                    .collect();
                json!({"request": "r", "driver": "gpu.example.com", "pool": "p",
                       "device": device, "skipNodeOperations": ["*"],
                       "consumedCounters": counters})
            })
            .collect();
        let devices: Vec<_> = devices
            .iter()
            .map(|device| json!({"driver": "gpu.example.com", "pool": "p", "device": device}))
            .collect();
        let allocation = if results.is_empty() {
            json!(null)
        } else {
            json!({"devices": {"results": results}})
        };
        typed(&json!({"allocation": allocation, "devices": devices}))
    }

    /// The number of counter sets each result consumes. A result keeps its
    /// `skipNodeOperations`, whose gate is on.
    fn consumed(status: &ResourceClaimStatus) -> Vec<usize> {
        let results = status
            .allocation
            .iter()
            .flat_map(|a| &a.devices.results)
            .inspect(|r| assert_eq!(r.skip_node_operations, ["*"]));
        results.map(|r| r.consumed_counters.len()).collect()
    }

    fn status_devices(status: &ResourceClaimStatus) -> Vec<&str> {
        status.devices.iter().map(|d| d.device.as_str()).collect()
    }

    /// R5-20, `dropDisabledStatusFields`: `consumedCounters` of a result is
    /// dropped unless a stored result has it.
    #[test]
    fn dra_claim_status_drops_consumed_counters_unless_stored() {
        let written = claim_status(&[("g0", &["cs"]), ("g1", &[])], &[]);
        assert_eq!(consumed(&written), [1, 0]);

        let mut new = written.clone();
        prepare_claim_status(&mut new, &ResourceClaimStatus::default());
        assert_eq!(consumed(&new), [0, 0]);

        let mut new = written.clone();
        prepare_claim_status(&mut new, &claim_status(&[("g0", &[])], &[]));
        assert_eq!(consumed(&new), [0, 0]);

        // Any stored result using the field keeps it everywhere.
        let mut new = written.clone();
        prepare_claim_status(&mut new, &claim_status(&[("g7", &["cs"])], &[]));
        assert_eq!(new.allocation, written.allocation);
    }

    /// R5-20, `dropDeallocatedStatusDevices`: the status of a device that was
    /// allocated and no longer is goes away; every other entry stays.
    #[test]
    fn dra_claim_status_prunes_the_status_of_deallocated_devices() {
        let old = claim_status(&[("g0", &[]), ("g1", &[])], &["g0", "g1"]);

        // Deallocation: both go, an entry that never was allocated stays
        // (validation rejects it afterwards).
        let mut new = claim_status(&[], &["g0", "g1", "stray"]);
        prepare_claim_status(&mut new, &old);
        assert_eq!(status_devices(&new), ["stray"]);

        // One device released.
        let mut new = claim_status(&[("g1", &[])], &["g0", "g1"]);
        prepare_claim_status(&mut new, &old);
        assert_eq!(status_devices(&new), ["g1"]);

        // Nothing released: untouched, in order.
        let mut new = claim_status(&[("g0", &[]), ("g1", &[])], &["g1", "g0"]);
        prepare_claim_status(&mut new, &old);
        assert_eq!(status_devices(&new), ["g1", "g0"]);

        // A share of the same device is a different allocation.
        let shared = |share: &str| -> ResourceClaimStatus {
            typed(&json!({
                "allocation": {"devices": {"results": [
                    {"request": "r", "driver": "gpu.example.com", "pool": "p",
                     "device": "g0", "shareID": share}
                ]}},
                "devices": [
                    {"driver": "gpu.example.com", "pool": "p", "device": "g0",
                     "shareID": "11111111-1111-1111-1111-111111111111"},
                    {"driver": "gpu.example.com", "pool": "p", "device": "g0",
                     "shareID": "22222222-2222-2222-2222-222222222222"}
                ]
            }))
        };
        let mut new = shared("22222222-2222-2222-2222-222222222222");
        prepare_claim_status(&mut new, &shared("11111111-1111-1111-1111-111111111111"));
        assert_eq!(
            new.devices
                .iter()
                .map(|d| d.share_id.as_deref().unwrap_or_default())
                .collect::<Vec<_>>(),
            ["22222222-2222-2222-2222-222222222222"]
        );
    }

    /// One slice using every field that is behind a gate which is off, and
    /// those whose gate is on since v1.38.
    fn gated_slice() -> ResourceSlice {
        typed(&json!({
            "metadata": {"name": "s"},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": "p", "generation": 1, "resourceSliceCount": 1},
                "nodeName": "n1",
                "partitionTypeAttribute": "gpu.example.com/type",
                "skipNodeOperations": ["*"],
                "sharedCounters": [{
                    "name": "cs",
                    "counters": {"mem": {"value": "4Gi", "consumptionPolicy": {"default": "1Gi"}}}
                }],
                "devices": [{
                    "name": "g0",
                    "attributes": {
                        "model": {"string": "a100"},
                        "tags": {"strings": ["a", "b"]},
                        "ids": {"ints": [1]},
                        "flags": {"bools": [true]},
                        "fw": {"versions": ["1.2.3"]}
                    },
                    "consumesCounters": [{
                        "counterSet": "cs",
                        "counters": {"mem": {"valueFrom": {"capacityName": "mem"}}},
                        "compatibilityGroups": ["a"]
                    }],
                    "nodeAllocatableResources": {"cpu": {}}
                }]
            }
        }))
    }

    /// What of the gated fields a slice carries, by group.
    fn gated(slice: &ResourceSlice) -> [bool; 4] {
        [
            slice
                .spec
                .devices
                .iter()
                .flat_map(|d| &d.consumes_counters)
                .any(|c| !c.compatibility_groups.is_empty()),
            slice.spec.partition_type_attribute.is_some(),
            slice
                .spec
                .devices
                .iter()
                .any(|d| d.node_allocatable_resources.is_some()),
            shared_capacity_in_use(slice),
        ]
    }

    /// R5-20, `resourceslice.dropDisabledFields`: each gated group is dropped
    /// from a new slice and kept exactly where the stored slice uses it.
    #[test]
    fn dra_slice_drops_each_disabled_field_group_unless_stored() {
        let full = gated_slice();
        assert_eq!(gated(&full), [true; 4], "the fixture decodes every field");

        let mut plain = full.clone();
        drop_disabled_slice(&mut plain, None);
        assert_eq!(gated(&plain), [false; 4]);
        // What is not gated stays, including the fields whose gate is on
        // since v1.38: list attributes and `skipNodeOperations`.
        let device = plain.spec.devices.first().unwrap();
        assert_eq!(device.attributes, full.spec.devices[0].attributes);
        assert_eq!(plain.spec.skip_node_operations, ["*"]);
        assert_eq!(device.consumes_counters.len(), 1);

        let mut new = full.clone();
        drop_disabled_slice(&mut new, Some(&plain));
        assert_eq!(new, plain);

        // One stored group at a time keeps exactly that group.
        for group in 0..4 {
            let mut old = plain.clone();
            let device = old.spec.devices.first_mut().unwrap();
            let consumption = device.consumes_counters.first_mut().unwrap();
            // An empty map is not a use.
            device.node_allocatable_resources = Some(BTreeMap::new());
            match group {
                0 => consumption.compatibility_groups = vec!["z".to_owned()],
                1 => old.spec.partition_type_attribute = Some("x".to_owned()),
                2 => {
                    device.node_allocatable_resources = Some(BTreeMap::from([(
                        "memory".to_owned(),
                        rk_api_resource::NodeAllocatableResource::default(),
                    )]));
                }
                _ => {
                    consumption
                        .counters
                        .as_mut()
                        .unwrap()
                        .get_mut("mem")
                        .unwrap()
                        .value_from = Some(Box::default());
                }
            }
            let mut new = full.clone();
            drop_disabled_slice(&mut new, Some(&old));
            let mut expected = [false; 4];
            if let Some(slot) = expected.get_mut(group) {
                *slot = true;
            }
            assert_eq!(gated(&new), expected, "group {group}");
        }
    }

    /// R5-20: the v1 defaults of a claim spec, a claim status and slice
    /// taints.
    #[test]
    fn dra_defaults_fill_allocation_mode_count_operator_and_time_added() {
        let mut spec: ResourceClaimSpec = typed(&json!({"devices": {"requests": [
            {"name": "a", "exactly": {"deviceClassName": "gpu",
                                      "tolerations": [{"key": "k"}]}},
            {"name": "all", "exactly": {"deviceClassName": "gpu", "allocationMode": "All"}},
            {"name": "n", "exactly": {"deviceClassName": "gpu", "count": 3}},
            {"name": "f", "firstAvailable": [
                {"name": "x", "deviceClassName": "gpu", "tolerations": [{"operator": "Exists"}]}
            ]}
        ]}}));
        default_claim_spec(&mut spec);
        let modes: Vec<(&str, i64)> = spec
            .devices
            .requests
            .iter()
            .flatten()
            .flat_map(|r| {
                r.exactly
                    .iter()
                    .map(|e| (e.allocation_mode.as_str(), e.count))
                    .chain(
                        r.first_available
                            .iter()
                            .map(|s| (s.allocation_mode.as_str(), s.count)),
                    )
            })
            .collect();
        assert_eq!(
            modes,
            [
                ("ExactCount", 1),
                ("All", 0),
                ("ExactCount", 3),
                ("ExactCount", 1)
            ]
        );
        let operators: Vec<&str> = spec
            .devices
            .requests
            .iter()
            .flatten()
            .flat_map(|r| {
                r.exactly
                    .iter()
                    .flat_map(|e| &e.tolerations)
                    .chain(r.first_available.iter().flat_map(|s| &s.tolerations))
            })
            .map(|t| t.operator.as_str())
            .collect();
        assert_eq!(operators, ["Equal", "Exists"]);

        let mut status: ResourceClaimStatus =
            typed(&json!({"allocation": {"devices": {"results": [
                {"request": "a", "driver": "d", "pool": "p", "device": "g0",
                 "tolerations": [{"key": "k"}, {"operator": "Exists"}]}
            ]}}}));
        default_claim_status(&mut status);
        let operators: Vec<&str> = status
            .allocation
            .iter()
            .flat_map(|a| &a.devices.results)
            .flat_map(|r| &r.tolerations)
            .map(|t| t.operator.as_str())
            .collect();
        assert_eq!(operators, ["Equal", "Exists"]);

        let mut slice: ResourceSlice =
            typed(&json!({"spec": {"devices": [{"name": "g0", "taints": [
                {"key": "a", "effect": "NoSchedule"},
                {"key": "b", "effect": "NoSchedule", "timeAdded": "2020-01-02T03:04:05Z"}
            ]}]}}));
        default_slice_taints(&mut slice, Time::from_unix_seconds(1_700_000_000));
        let times: Vec<Option<Time>> = slice
            .spec
            .devices
            .iter()
            .flat_map(|d| &d.taints)
            .map(|t| t.time_added)
            .collect();
        assert_eq!(
            times,
            [
                Some(Time::from_unix_seconds(1_700_000_000)),
                Some(Time::from_unix_seconds(1_577_934_245))
            ]
        );
    }

    /// R5-15: the message of a strategy authorization failure is the one a
    /// denied request for the synthetic subresource would get.
    #[test]
    fn dra_forbidden_message_names_the_resource_without_its_subresource() {
        let identity = Identity {
            username: "alice".to_owned(),
            ..Identity::default()
        };
        let mut attrs = AuthzAttributes {
            identity: &identity,
            verb: "update",
            api_group: "resource.k8s.io",
            api_version: "v1",
            resource: "resourceclaims",
            subresource: "binding",
            namespace: "ns1",
            name: "c1",
            resource_request: true,
            path: "",
            field_selector: "",
            label_selector: "",
        };
        assert_eq!(
            forbidden_message(&attrs, ""),
            "resourceclaims.resource.k8s.io \"c1\" is forbidden: User \"alice\" cannot update resource \"resourceclaims/binding\" in API group \"resource.k8s.io\" in the namespace \"ns1\""
        );
        attrs.namespace = "";
        attrs.name = "";
        assert_eq!(
            forbidden_message(&attrs, "no rule"),
            "resourceclaims.resource.k8s.io is forbidden: User \"alice\" cannot update resource \"resourceclaims/binding\" in API group \"resource.k8s.io\" at the cluster scope: no rule"
        );
    }
}
