//! `pods/status` updates: `podStatusStrategy.PrepareForUpdate`
//! (`pkg/registry/core/pod/strategy.go`) and the status checks of
//! `ValidatePodStatusUpdate` (`pkg/apis/core/validation/validation.go`,
//! Kubernetes v1.38.0).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rk_api_meta::Quantity;
use rk_api_meta::validation::{BadValue, ErrorList, FieldError, FieldPath, IS_NEGATIVE_ERROR_MSG};

use super::resources::is_huge_page;
use crate::core_v1::{ExtraNodeAllocatableResource, PodCondition, PodSpec, PodStatus};
use crate::resource::{ResourceList, add_resource_list, is_restartable_init_container};

const NOT_NEGATIVE: &str = "must be a non-negative integer";

/// Restores what a `pods/status` write may not lose: the `QoS` class, the DRA
/// fields that an older client drops because it does not know them, and every
/// `observedGeneration` that the write leaves at zero.
///
/// Fields of gates that are off by default are dropped:
/// `extraNodeAllocatableResources` (`DRANodeAllocatableResources`) unless the
/// stored Pod has an entry, and `volumeStatuses` (`CSIVolumeHealth`,
/// `DynamicNodeLocalEphemeralVolumes`), which no stored Pod has.
///
/// Upstream clears a DRA list for an explicit `[]`. A decoded list does not
/// say whether it was absent or `[]`, so both keep the stored one here.
pub fn prepare_pod_status_update(new: &mut PodStatus, old: &PodStatus) {
    if new.qos_class.is_empty() {
        new.qos_class.clone_from(&old.qos_class);
    }
    if new.resource_claim_statuses.is_empty() {
        new.resource_claim_statuses
            .clone_from(&old.resource_claim_statuses);
    }
    if new.extended_resource_claim_status.is_none() {
        new.extended_resource_claim_status
            .clone_from(&old.extended_resource_claim_status);
    }
    if new.extra_node_allocatable_resources.is_empty()
        || old.extra_node_allocatable_resources.is_empty()
    {
        new.extra_node_allocatable_resources
            .clone_from(&old.extra_node_allocatable_resources);
    }
    if new.observed_generation == 0 {
        new.observed_generation = old.observed_generation;
    }
    preserve_condition_generations(&mut new.conditions, &old.conditions);
    new.volume_statuses = Vec::new();
}

/// The condition half of `preserveOldObservedGeneration`. Validation permits
/// several conditions of one type, so they are matched in order.
fn preserve_condition_generations(new: &mut [PodCondition], old: &[PodCondition]) {
    let mut stored: BTreeMap<&str, VecDeque<i64>> = BTreeMap::new();
    for c in old {
        stored
            .entry(c.type_.as_str())
            .or_default()
            .push_back(c.observed_generation);
    }
    for c in new {
        let generation = stored
            .get_mut(c.type_.as_str())
            .and_then(VecDeque::pop_front);
        if c.observed_generation == 0 {
            c.observed_generation = generation.unwrap_or(0);
        }
    }
}

/// The checks of `ValidatePodStatusUpdate` on `observedGeneration` and
/// `extraNodeAllocatableResources`.
#[must_use]
pub fn validate_pod_status(status: &PodStatus, spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut generation = |value: i64, path: FieldPath| {
        if value < 0 {
            errs.push(FieldError::invalid(&path, value, NOT_NEGATIVE));
        }
    };
    for (i, c) in status.conditions.iter().enumerate() {
        let path = path.child("conditions").index(i);
        generation(c.observed_generation, path.child("observedGeneration"));
    }
    generation(status.observed_generation, path.child("observedGeneration"));
    errs.append(validate_extra_node_allocatable_resources(
        &status.extra_node_allocatable_resources,
        spec,
        &path.child("extraNodeAllocatableResources"),
    ));
    errs
}

/// `helper.IsNodeAllocatableResourceName`.
fn is_node_allocatable_resource(name: &str) -> bool {
    matches!(name, "cpu" | "memory" | "ephemeral-storage") || is_huge_page(name)
}

/// `validateExtraNodeAllocatableResourceList`.
fn validate_extra_list(list: Option<&ResourceList>, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (name, quantity) in list.into_iter().flatten() {
        let path = path.key(name);
        if !is_node_allocatable_resource(name) {
            errs.push(FieldError::invalid(
                &path,
                name.as_str(),
                "must be a node allocatable resource name",
            ));
        }
        if *quantity < Quantity::default() {
            errs.push(FieldError::invalid(
                &path,
                quantity.as_str(),
                IS_NEGATIVE_ERROR_MSG,
            ));
        }
    }
    errs
}

/// The checks on one entry alone: its lists, and `requests <= limits`.
fn validate_extra_entry(entry: &ExtraNodeAllocatableResource, path: &FieldPath) -> ErrorList {
    let (requests, limits) = (entry.requests.as_ref(), entry.limits.as_ref());
    let mut errs = validate_extra_list(requests, &path.child("requests"));
    errs.append(validate_extra_list(limits, &path.child("limits")));
    let zero = Quantity::default();
    for (name, request) in requests.into_iter().flatten() {
        let limit = limits.and_then(|l| l.get(name)).unwrap_or(&zero);
        if request > limit {
            errs.push(FieldError::invalid(
                &path.child("requests").key(name),
                request.as_str(),
                format!("must be less than or equal to {name} limit of {limit}"),
            ));
        }
    }
    if limits.is_none_or(BTreeMap::is_empty) {
        errs.push(FieldError::required(&path.child("limits"), ""));
    }
    errs
}

/// `validateExtraNodeAllocatableResources`: what DRA allocated per container,
/// and the entry without a container name that totals the Pod.
fn validate_extra_node_allocatable_resources(
    entries: &[ExtraNodeAllocatableResource],
    spec: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if entries.is_empty() {
        return errs;
    }
    let inits: BTreeSet<&str> = spec
        .init_containers
        .iter()
        .filter(|c| !is_restartable_init_container(c))
        .map(|c| c.name.as_str())
        .collect();
    let known: BTreeSet<&str> = spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
        .map(|c| c.name.as_str())
        .collect();
    let mut seen = BTreeSet::new();
    let mut requested = ResourceList::new();
    for (i, entry) in entries.iter().enumerate() {
        let path = path.index(i);
        let container = entry.container_name.as_str();
        errs.append(validate_extra_entry(entry, &path));
        if !seen.insert(container) {
            errs.push(FieldError::duplicate(&path, BadValue::Omitted));
        }
        if container.is_empty() {
            continue;
        }
        if !known.contains(container) {
            errs.push(FieldError::invalid(
                &path.child("containerName"),
                container,
                "must be empty or match the name of an entry in `spec.initContainers` or `spec.containers`",
            ));
        } else if !inits.contains(container) {
            // An init container that ends before the regular containers
            // start does not add to them.
            let added = entry.requests.as_ref();
            if let Some(Err(overflow)) = added.map(|r| add_resource_list(&mut requested, r)) {
                errs.push(FieldError::invalid(
                    &path.child("requests"),
                    container,
                    overflow,
                ));
            }
        }
    }
    errs.append(validate_covered_by_pod(entries, &inits, &requested, path));
    errs
}

/// The Pod entry covers every container limit and the sum of the container
/// requests.
fn validate_covered_by_pod(
    entries: &[ExtraNodeAllocatableResource],
    inits: &BTreeSet<&str>,
    requested: &ResourceList,
    path: &FieldPath,
) -> ErrorList {
    // Upstream keeps the last of several Pod entries.
    let pod = |(_, e): &(usize, &ExtraNodeAllocatableResource)| e.container_name.is_empty();
    let Some((pod_index, pod)) = entries.iter().enumerate().filter(pod).next_back() else {
        return FieldError::required(path, "must have an entry with an empty containerName").into();
    };
    let mut errs = ErrorList::new();
    for (i, entry) in entries.iter().enumerate() {
        let container = entry.container_name.as_str();
        if container.is_empty() || inits.contains(container) {
            continue;
        }
        for (name, limit) in entry.limits.iter().flatten() {
            let pod_limit = pod.limits.as_ref().and_then(|l| l.get(name));
            if let Some(pod_limit) = pod_limit.filter(|p| limit > *p) {
                errs.push(FieldError::invalid(
                    &path.index(i).child("limits").key(name),
                    limit.as_str(),
                    format!(
                        "must be less than or equal to the limit of the entry with an empty containerName ({pod_limit})"
                    ),
                ));
            }
        }
    }
    let zero = Quantity::default();
    for (name, sum) in requested {
        let request = pod.requests.as_ref().and_then(|r| r.get(name));
        let request = request.unwrap_or(&zero);
        if sum > request {
            errs.push(FieldError::invalid(
                &path.index(pod_index).child("requests").key(name),
                request.as_str(),
                format!(
                    "must be greater than or equal to the aggregate requests of the container entries ({sum})"
                ),
            ));
        }
    }
    errs
}
