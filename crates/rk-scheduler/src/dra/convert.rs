//! `resource.k8s.io/v1` objects to and from the allocator's input types.

use super::*;

// ============================================================================
// resource.k8s.io/v1 <-> rk_scheduler_core::dra translation
// ============================================================================

/// Translates a `resource.k8s.io/v1` `DeviceClass` into [`DeviceClassInput`].
#[must_use]
pub fn device_class_to_input(dc: &DeviceClass) -> DeviceClassInput {
    let ct = dc.metadata.creation_timestamp;
    let creation_timestamp_nanos = if ct.is_zero() {
        0
    } else {
        i128::from(ct.unix_seconds()) * NANO + i128::from(ct.nanos())
    };
    DeviceClassInput {
        name: dc.metadata.name.clone(),
        cel_selectors: dc
            .spec
            .selectors
            .iter()
            .filter_map(|s| s.cel.as_deref().map(|c| c.expression.clone()))
            .collect(),
        extended_resource_name: dc.spec.extended_resource_name.clone(),
        creation_timestamp_nanos,
    }
}

/// Whether `rule` selects some device of `slice` by driver and pool (the
/// device name is not considered). A rule without a selector selects
/// nothing.
pub(super) fn taint_rule_may_select(rule: &DeviceTaintRule, slice: &ResourceSlice) -> bool {
    rule.spec.device_selector.as_deref().is_some_and(|sel| {
        sel.driver.as_deref().is_none_or(|d| d == slice.spec.driver)
            && sel
                .pool
                .as_deref()
                .is_none_or(|p| p == slice.spec.pool.name)
    })
}

/// Whether `rule` selects device `device` of pool `pool` of driver
/// `driver` (upstream `ruleMatchesDevice`): every set criterion must match,
/// and a rule without a selector selects no device.
#[must_use]
pub fn device_taint_rule_matches(
    rule: &DeviceTaintRule,
    driver: &str,
    pool: &str,
    device: &str,
) -> bool {
    rule.spec.device_selector.as_deref().is_some_and(|sel| {
        sel.driver.as_deref().is_none_or(|d| d == driver)
            && sel.pool.as_deref().is_none_or(|p| p == pool)
            && sel.device.as_deref().is_none_or(|n| n == device)
    })
}

/// Upstream `resourceslice/tracker.applyPatches` (KEP-5055): every
/// selected device of `slice` gets the taint of each matching
/// `DeviceTaintRule` appended (rules in iteration order); the slice is only
/// copied when some rule applies.
///
/// The allocator then treats these taints exactly like taints published in
/// the slice: an untolerated `NoSchedule` or `NoExecute` taint makes the
/// device unallocatable, `None` has no effect on scheduling.
#[must_use]
pub fn apply_device_taint_rules<'a>(
    slice: &'a ResourceSlice,
    rules: impl IntoIterator<Item = &'a DeviceTaintRule>,
) -> std::borrow::Cow<'a, ResourceSlice> {
    let mut patched = std::borrow::Cow::Borrowed(slice);
    for rule in rules {
        if !taint_rule_may_select(rule, slice) {
            continue;
        }
        let device = rule
            .spec
            .device_selector
            .as_deref()
            .and_then(|sel| sel.device.as_deref());
        for (i, d) in slice.spec.devices.iter().enumerate() {
            if device.is_some_and(|n| n != d.name) {
                continue;
            }
            if let Some(dev) = patched.to_mut().spec.devices.get_mut(i) {
                dev.taints.push(rule.spec.taint.clone());
            }
        }
    }
    patched
}

/// Translates a `resource.k8s.io/v1` `ResourceSlice` into [`ResourceSliceInput`].
#[must_use]
pub fn resource_slice_to_input(rs: &ResourceSlice) -> ResourceSliceInput {
    let node_selection = if rs.spec.per_device_node_selection == Some(true) {
        DraNodeSelection::PerDevice
    } else if let Some(n) = rs.spec.node_name.as_deref().filter(|n| !n.is_empty()) {
        DraNodeSelection::NodeName(n.to_owned())
    } else if let Some(ns) = rs.spec.node_selector.as_deref() {
        DraNodeSelection::NodeSelector(
            ns.node_selector_terms
                .iter()
                .flatten()
                .map(node_term)
                .collect(),
        )
    } else if rs.spec.all_nodes == Some(true) {
        DraNodeSelection::AllNodes
    } else {
        // Unspecified node selection defaults to no matching node (empty selector).
        DraNodeSelection::NodeSelector(Vec::new())
    };

    ResourceSliceInput {
        name: rs.metadata.name.clone(),
        driver: rs.spec.driver.clone(),
        pool_name: rs.spec.pool.name.clone(),
        pool_generation: rs.spec.pool.generation,
        resource_slice_count: rs.spec.pool.resource_slice_count,
        node_selection,
        skip_node_operations: rs.spec.skip_node_operations.clone(),
        devices: rs
            .spec
            .devices
            .iter()
            .map(|d| device_to_input(&rs.spec.driver, d))
            .collect(),
    }
}

/// `false` for a short name that `map` also has qualified with the driver
/// name: the qualified entry wins (upstream `draapi` conversion).
fn wins<T>(driver: &str, map: &BTreeMap<String, T>, name: &str) -> bool {
    name.contains('/') || !map.contains_key(&format!("{driver}/{name}"))
}

/// Exact nano-units of a quantity (saturating out-of-range magnitudes).
#[must_use]
pub fn quantity_nanos(q: &Quantity) -> i128 {
    match q.as_nanos_i128() {
        Some(n) => n,
        None if q.as_str().starts_with('-') => i128::MIN,
        None => i128::MAX,
    }
}

/// Canonical `Quantity` for an exact nano-unit amount (`2`, `500m`, `3u`,
/// `7n`).
#[must_use]
pub fn nanos_quantity(n: i128) -> Quantity {
    let s = if n % NANO == 0 {
        format!("{}", n / NANO)
    } else if n % 1_000_000 == 0 {
        format!("{}m", n / 1_000_000)
    } else if n % 1_000 == 0 {
        format!("{}u", n / 1_000)
    } else {
        format!("{n}n")
    };
    Quantity::parse(&s).unwrap_or_default()
}

fn request_policy_to_input(p: &CapacityRequestPolicy) -> Option<DraRequestPolicy> {
    let mut valid_values: Vec<i128> = Vec::with_capacity(p.valid_values.len());
    for q in &p.valid_values {
        valid_values.push(q.as_nanos_i128()?);
    }
    valid_values.sort_unstable();
    let default = match p.default.as_ref() {
        Some(q) => Some(q.as_nanos_i128()?),
        None => None,
    };
    let valid_range = match p.valid_range.as_deref() {
        Some(r) => match r.min.as_ref() {
            Some(min_q) => {
                let min = min_q.as_nanos_i128()?;
                let max = match r.max.as_ref() {
                    Some(q) => Some(q.as_nanos_i128()?),
                    None => None,
                };
                let step = match r.step.as_ref() {
                    Some(q) => Some(q.as_nanos_i128()?),
                    None => None,
                };
                Some(DraValidRange { min, max, step })
            }
            None => None,
        },
        None => None,
    };
    Some(DraRequestPolicy {
        default,
        valid_values,
        valid_range,
    })
}

fn device_to_input(driver: &str, d: &Device) -> DraDeviceInput {
    let attributes = d
        .attributes
        .as_ref()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| wins(driver, m, k))
                .filter_map(|(k, v)| attr_to_input(v).map(|av| (k.clone(), av)))
                .collect()
        })
        .unwrap_or_default();
    let capacity = d
        .capacity
        .as_ref()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| wins(driver, m, k))
                .map(|(k, cap)| {
                    let val_opt = cap.value.as_nanos_i128();
                    let (request_policy, policy_overflow) = match cap.request_policy.as_deref() {
                        Some(p) => match request_policy_to_input(p) {
                            Some(pol) => (Some(pol), false),
                            None => (None, true),
                        },
                        None => (None, false),
                    };
                    DraCapacity {
                        name: k.clone(),
                        value: val_opt.unwrap_or(0),
                        raw: cap.value.as_str().to_owned(),
                        request_policy,
                        overflow: val_opt.is_none() || policy_overflow,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let taints = d
        .taints
        .iter()
        .map(|t| DraDeviceTaint {
            key: t.key.clone(),
            value: t.value.clone(),
            effect: t.effect.clone(),
        })
        .collect();
    let node_selector = d.node_selector.as_deref().map(|ns| {
        ns.node_selector_terms
            .iter()
            .flatten()
            .map(node_term)
            .collect()
    });
    DraDeviceInput {
        name: d.name.clone(),
        attributes,
        capacity,
        allow_multiple_allocations: d.allow_multiple_allocations == Some(true),
        taints,
        node_name: d.node_name.clone(),
        node_selector,
        all_nodes: d.all_nodes,
        binds_to_node: d.binds_to_node == Some(true),
        binding_conditions: d.binding_conditions.clone(),
        binding_failure_conditions: d.binding_failure_conditions.clone(),
        consumes_counters: d
            .consumes_counters
            .iter()
            .map(|c| {
                let mut counters = Vec::new();
                let mut overflow_counters = Vec::new();
                for (name, counter) in c.counters.iter().flatten() {
                    // `valueFrom` slices never get here
                    // ([`slice_uses_disabled_features`]).
                    let Some(value) = counter.value.as_ref() else {
                        overflow_counters.push(name.clone());
                        continue;
                    };
                    if let Some(n) = value.as_nanos_i128() {
                        counters.push((name.clone(), n));
                    } else {
                        overflow_counters.push(name.clone());
                    }
                }
                DraCounterConsumption {
                    counter_set: c.counter_set.clone(),
                    counters,
                    overflow_counters,
                }
            })
            .collect(),
    }
}

/// `spec.sharedCounters` of a counter slice as the kernel's counter sets.
pub(super) fn counter_sets_to_input(rs: &ResourceSlice) -> Vec<DraCounterSet> {
    rs.spec
        .shared_counters
        .iter()
        .map(|set| {
            let mut counters = Vec::new();
            let mut overflow_counters = Vec::new();
            for (name, counter) in set.counters.iter().flatten() {
                if let Some(n) = counter.value.as_nanos_i128() {
                    counters.push((name.clone(), n));
                } else {
                    overflow_counters.push(name.clone());
                }
            }
            DraCounterSet {
                name: set.name.clone(),
                counters,
                overflow_counters,
            }
        })
        .collect()
}

/// `true` when `rs` uses a field whose gate is off in v1.38.0. Upstream then
/// ignores the whole slice:
///
/// * `DRADeviceCompatibilityGroups`: `consumesCounters[].compatibilityGroups`;
/// * `DRASharedConsumableCapacity`: a shared counter's `consumptionPolicy` or
///   a consumed counter's `valueFrom`.
pub(super) fn slice_uses_disabled_features(rs: &ResourceSlice) -> bool {
    rs.spec
        .shared_counters
        .iter()
        .flat_map(|set| set.counters.iter().flat_map(BTreeMap::values))
        .any(|c| c.consumption_policy.is_some())
        || rs
            .spec
            .devices
            .iter()
            .flat_map(|d| &d.consumes_counters)
            .any(|c| {
                !c.compatibility_groups.is_empty()
                    || c.counters
                        .iter()
                        .flat_map(BTreeMap::values)
                        .any(|r| r.value_from.is_some())
            })
}

fn attr_to_input(a: &DeviceAttribute) -> Option<DraAttributeValue> {
    if let Some(i) = a.int {
        return Some(DraAttributeValue::Int(i));
    }
    if let Some(b) = a.bool {
        return Some(DraAttributeValue::Bool(b));
    }
    if let Some(s) = &a.string {
        return Some(DraAttributeValue::String(s.clone()));
    }
    if let Some(v) = &a.version {
        return Some(DraAttributeValue::Version(v.clone()));
    }
    if !a.ints.is_empty() {
        return Some(DraAttributeValue::Ints(a.ints.clone()));
    }
    if !a.bools.is_empty() {
        return Some(DraAttributeValue::Bools(a.bools.clone()));
    }
    if !a.strings.is_empty() {
        return Some(DraAttributeValue::Strings(a.strings.clone()));
    }
    if !a.versions.is_empty() {
        return Some(DraAttributeValue::Versions(a.versions.clone()));
    }
    None
}

/// Translates a `resource.k8s.io/v1` `ResourceClaim` into [`ResourceClaimInput`].
#[must_use]
pub fn resource_claim_to_input(rc: &ResourceClaim) -> ResourceClaimInput {
    let owner_pod_uid = controller_pod_uid(&rc.metadata).cloned();
    let requests = rc
        .spec
        .devices
        .requests
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(request_to_input)
        .collect();
    let constraints = rc
        .spec
        .devices
        .constraints
        .iter()
        .map(constraint_to_input)
        .collect();
    let allocation = rc.status.allocation.as_deref().map(allocation_from_api);
    let reserved_for = rc
        .status
        .reserved_for
        .iter()
        .map(|r| DraConsumerRef {
            api_group: r.api_group.clone(),
            resource: r.resource.clone(),
            name: r.name.clone(),
            uid: r.uid.clone(),
        })
        .collect();

    let device_statuses = rc
        .status
        .devices
        .iter()
        .map(|d| DraAllocatedDeviceStatus {
            driver: d.driver.clone(),
            pool: d.pool.clone(),
            device: d.device.clone(),
            share_id: d.share_id.as_deref().map(str::to_ascii_lowercase),
            conditions: d
                .conditions
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|c| (c.type_.clone(), c.status.clone()))
                .collect(),
        })
        .collect();

    ResourceClaimInput {
        namespace: rc.metadata.namespace.clone(),
        name: rc.metadata.name.clone(),
        uid: rc.metadata.uid.clone(),
        resource_version: rc.metadata.resource_version.clone(),
        deleting: rc.metadata.deletion_timestamp.is_some(),
        owner_pod_uid,
        requests,
        constraints,
        allocation,
        allocation_timestamp_secs: rc
            .status
            .allocation
            .as_deref()
            .and_then(|a| a.allocation_timestamp)
            .map(|t| t.unix_seconds()),
        reserved_for,
        device_statuses,
    }
}

fn allocation_mode_from_str(mode: &str, count: i64) -> DraAllocationMode {
    if mode == "All" {
        DraAllocationMode::All
    } else {
        let c = u64::try_from(count).unwrap_or(1).max(1);
        DraAllocationMode::ExactCount(c)
    }
}

fn request_to_input(r: &DeviceRequest) -> Option<DraRequestInput> {
    if let Some(ex) = r.exactly.as_deref() {
        let mut capacity_requests = Vec::new();
        let mut capacity_overflow = false;
        if let Some(m) = ex.capacity.as_deref().and_then(|c| c.requests.as_ref()) {
            for (k, q) in m {
                if let Some(n) = q.as_nanos_i128() {
                    capacity_requests.push((k.clone(), n));
                } else {
                    capacity_overflow = true;
                }
            }
        }
        return Some(DraRequestInput {
            name: r.name.clone(),
            mode: DraRequestMode::Exactly(DraSubRequestInput {
                name: String::new(),
                device_class_name: ex.device_class_name.clone(),
                cel_selectors: ex
                    .selectors
                    .iter()
                    .filter_map(|s| s.cel.as_deref().map(|c| c.expression.clone()))
                    .collect(),
                allocation_mode: allocation_mode_from_str(&ex.allocation_mode, ex.count),
                admin_access: ex.admin_access == Some(true),
                tolerations: ex.tolerations.iter().map(toleration_from_api).collect(),
                capacity_requests,
                capacity_overflow,
            }),
        });
    }
    if !r.first_available.is_empty() {
        let subs = r.first_available.iter().map(sub_request_to_input).collect();
        return Some(DraRequestInput {
            name: r.name.clone(),
            mode: DraRequestMode::FirstAvailable(subs),
        });
    }
    None
}

fn sub_request_to_input(s: &DeviceSubRequest) -> DraSubRequestInput {
    let mut capacity_requests = Vec::new();
    let mut capacity_overflow = false;
    if let Some(m) = s.capacity.as_deref().and_then(|c| c.requests.as_ref()) {
        for (k, q) in m {
            if let Some(n) = q.as_nanos_i128() {
                capacity_requests.push((k.clone(), n));
            } else {
                capacity_overflow = true;
            }
        }
    }
    DraSubRequestInput {
        name: s.name.clone(),
        device_class_name: s.device_class_name.clone(),
        cel_selectors: s
            .selectors
            .iter()
            .filter_map(|sel| sel.cel.as_deref().map(|c| c.expression.clone()))
            .collect(),
        allocation_mode: allocation_mode_from_str(&s.allocation_mode, s.count),
        admin_access: false,
        tolerations: s.tolerations.iter().map(toleration_from_api).collect(),
        capacity_requests,
        capacity_overflow,
    }
}

fn constraint_to_input(c: &DeviceConstraint) -> DraConstraintInput {
    DraConstraintInput {
        requests: c.requests.clone(),
        match_attribute: c.match_attribute.clone(),
        distinct_attribute: c.distinct_attribute.clone(),
    }
}

fn toleration_from_api(t: &DeviceToleration) -> DraDeviceToleration {
    DraDeviceToleration {
        key: t.key.clone(),
        operator: t.operator.clone(),
        value: t.value.clone(),
        effect: t.effect.clone(),
        toleration_seconds: t.toleration_seconds,
    }
}

pub(super) fn toleration_to_api(t: &DraDeviceToleration) -> DeviceToleration {
    DeviceToleration {
        key: t.key.clone(),
        operator: t.operator.clone(),
        value: t.value.clone(),
        effect: t.effect.clone(),
        toleration_seconds: t.toleration_seconds,
    }
}

/// Translates a persisted `AllocationResult` into [`DraClaimAllocation`].
#[must_use]
pub fn allocation_from_api(a: &AllocationResult) -> DraClaimAllocation {
    let results = a
        .devices
        .results
        .iter()
        .map(|r| {
            let mut consumed_capacity = Vec::new();
            let mut capacity_overflow = false;
            if let Some(m) = r.consumed_capacity.as_ref() {
                for (k, q) in m {
                    if let Some(n) = q.as_nanos_i128() {
                        consumed_capacity.push((k.clone(), n));
                    } else {
                        capacity_overflow = true;
                    }
                }
            }
            DraAllocatedDevice {
                request: r.request.clone(),
                driver: r.driver.clone(),
                pool: r.pool.clone(),
                device: r.device.clone(),
                admin_access: r.admin_access == Some(true),
                share_id: r.share_id.as_deref().map(str::to_ascii_lowercase),
                consumed_capacity,
                capacity_overflow,
                tolerations: r.tolerations.iter().map(toleration_from_api).collect(),
                binding_conditions: r.binding_conditions.clone(),
                binding_failure_conditions: r.binding_failure_conditions.clone(),
                skip_node_operations: r.skip_node_operations.clone(),
            }
        })
        .collect();
    let node_selector = a.node_selector.as_deref().map(|ns| {
        ns.node_selector_terms
            .iter()
            .flatten()
            .map(node_term)
            .collect()
    });
    DraClaimAllocation {
        results,
        node_selector,
    }
}

/// Translates a computed allocation (+ its device config) into the API
/// `AllocationResult` persisted by PreBind.
#[must_use]
pub fn allocation_to_api(
    a: &DraClaimAllocation,
    config: &[DeviceAllocationConfiguration],
    now: SystemTime,
) -> AllocationResult {
    let results = a
        .results
        .iter()
        .map(|r| DeviceRequestAllocationResult {
            request: r.request.clone(),
            driver: r.driver.clone(),
            pool: r.pool.clone(),
            device: r.device.clone(),
            admin_access: r.admin_access.then_some(true),
            share_id: r.share_id.as_deref().map(str::to_ascii_lowercase),
            consumed_capacity: (!r.consumed_capacity.is_empty()).then(|| {
                r.consumed_capacity
                    .iter()
                    .map(|(k, n)| (k.clone(), nanos_quantity(*n)))
                    .collect()
            }),
            tolerations: r.tolerations.iter().map(toleration_to_api).collect(),
            binding_conditions: r.binding_conditions.clone(),
            binding_failure_conditions: r.binding_failure_conditions.clone(),
            skip_node_operations: r.skip_node_operations.clone(),
            ..DeviceRequestAllocationResult::default()
        })
        .collect();
    let node_selector = a.node_selector.as_ref().map(|terms| {
        Box::new(NodeSelector {
            node_selector_terms: Some(terms.iter().map(node_term_to_api).collect()),
        })
    });
    AllocationResult {
        devices: DeviceAllocationResult {
            results,
            config: config.to_vec(),
        },
        node_selector,
        allocation_timestamp: Some(Time::from_system_time(now)),
    }
}

fn node_term_to_api(t: &NodeSelectorTermInput) -> NodeSelectorTerm {
    let to_req = |r: &RequirementInput| NodeSelectorRequirement {
        key: r.key.clone(),
        operator: r.operator.clone(),
        values: r.values.clone(),
    };
    NodeSelectorTerm {
        match_expressions: t.match_expressions.iter().map(to_req).collect(),
        match_fields: t.match_fields.iter().map(to_req).collect(),
    }
}
