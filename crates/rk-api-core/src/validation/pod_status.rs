//! `pods/status` updates: `podStatusStrategy.PrepareForUpdate`
//! (`pkg/registry/core/pod/strategy.go`) and the status checks of
//! `ValidatePodStatusUpdate` (`pkg/apis/core/validation/validation.go`,
//! Kubernetes v1.38.0).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rk_api_meta::Quantity;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, IS_NEGATIVE_ERROR_MSG, inclusive_range_error,
    is_dns1123_label, is_dns1123_subdomain, is_qualified_name, is_valid_ip_strict, json_quote,
    parse_ip_sloppy,
};

use super::resources::is_huge_page;
use crate::core_v1::{
    Container, ExtraNodeAllocatableResource, PodCondition, PodExtendedResourceClaimStatus, PodSpec,
    PodStatus, ResourceHealth,
};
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
    drop_disabled_image_volume_status(new, old);
}

/// `ImageVolumeWithDigest` is off by default. A previously stored mount
/// status enables round trips for the whole Pod, across all container types.
fn drop_disabled_image_volume_status(new: &mut PodStatus, old: &PodStatus) {
    let in_use = old
        .container_statuses
        .iter()
        .chain(&old.init_container_statuses)
        .chain(&old.ephemeral_container_statuses)
        .flat_map(|c| &c.volume_mounts)
        .any(|m| m.volume_status.is_some());
    if !in_use {
        for mount in new
            .container_statuses
            .iter_mut()
            .chain(&mut new.init_container_statuses)
            .chain(&mut new.ephemeral_container_statuses)
            .flat_map(|c| &mut c.volume_mounts)
        {
            mount.volume_status = None;
        }
    }
}

/// The condition half of `preserveOldObservedGeneration`. Validation permits
/// several conditions of one type, so they are matched in order.
fn preserve_condition_generations(new: &mut [PodCondition], old: &[PodCondition]) {
    if old.is_empty() || new.iter().all(|c| c.observed_generation != 0) {
        return;
    }
    // Status writers normally keep the condition order. Positional matches
    // are also correct for duplicate types when the sequences agree.
    if new.len() == old.len() && new.iter().zip(old).all(|(a, b)| a.type_ == b.type_) {
        for (c, prior) in new.iter_mut().zip(old) {
            if c.observed_generation == 0 {
                c.observed_generation = prior.observed_generation;
            }
        }
        return;
    }
    // One bit per consumed old entry bounds the scan for short, reordered
    // lists. Even an explicit generation consumes its matching occurrence.
    if old.len() <= u64::BITS as usize {
        let mut used = 0_u64;
        for c in new {
            if let Some((i, prior)) = old
                .iter()
                .enumerate()
                .find(|(i, prior)| used & (1_u64 << i) == 0 && prior.type_ == c.type_)
            {
                used |= 1_u64 << i;
                if c.observed_generation == 0 {
                    c.observed_generation = prior.observed_generation;
                }
            }
        }
        return;
    }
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

/// Validate the parts of a Pod status that do not depend on the previous status.
#[must_use]
pub fn validate_pod_status(status: &PodStatus, spec: &PodSpec, path: &FieldPath) -> ErrorList {
    validate_status(status, None, spec, path)
}

/// Kubernetes 1.38 `ValidatePodStatusUpdate`, including nomination and QoS
/// comparisons against the stored Pod. The status strategy restores the spec.
#[must_use]
pub fn validate_pod_status_update(
    status: &PodStatus,
    old: &PodStatus,
    spec: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    validate_status(status, Some(old), spec, path)
}

fn validate_status(
    status: &PodStatus,
    old: Option<&PodStatus>,
    spec: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, c) in status.conditions.iter().enumerate() {
        if c.observed_generation < 0 {
            errs.push(FieldError::invalid(
                &path
                    .child("conditions")
                    .index(i)
                    .child("observedGeneration"),
                c.observed_generation,
                NOT_NEGATIVE,
            ));
        }
        if !matches!(c.type_.as_str(), "PodScheduled" | "Ready" | "Initialized") {
            for message in is_qualified_name(&c.type_) {
                // Upstream uses the capitalized field name in this error.
                errs.push(FieldError::invalid(
                    &path.child("conditions").index(i).child("Type"),
                    &c.type_,
                    message,
                ));
            }
        }
    }
    if let Some(old) = old {
        let name = &status.nominated_node_name;
        if !name.is_empty() && name != &old.nominated_node_name {
            for message in is_dns1123_subdomain(name) {
                errs.push(FieldError::invalid(
                    &path.child("nominatedNodeName"),
                    name,
                    message,
                ));
            }
            // ClearingNominatedNodeNameAfterBinding is enabled by default.
            if !spec.node_name.is_empty() {
                errs.push(FieldError::forbidden(
                    &path.child("nominatedNodeName"),
                    "may not be set on pods that are already bound to a node",
                ));
            }
        }
    }
    if status.observed_generation < 0 {
        errs.push(FieldError::invalid(
            &path.child("observedGeneration"),
            status.observed_generation,
            NOT_NEGATIVE,
        ));
    }
    if old.is_some_and(|old| status.qos_class != old.qos_class) {
        errs.push(FieldError::immutable(
            &path.child("qosClass"),
            BadValue::GoSyntax(json_quote(&status.qos_class)),
        ));
    }
    if let Some(old) = old {
        errs.append(validate_container_transitions(status, old, spec, path));
    }
    if !status.resource_claim_statuses.is_empty() {
        errs.append(validate_claim_statuses(status, spec, path));
    }
    if let Some(claim) = status.extended_resource_claim_status.as_deref() {
        errs.append(validate_extended_claim(claim, spec, path));
    }
    if !status.extra_node_allocatable_resources.is_empty() {
        errs.append(validate_extra_node_allocatable_resources(
            &status.extra_node_allocatable_resources,
            spec,
            &path.child("extraNodeAllocatableResources"),
        ));
    }
    if spec.pod_network.as_deref() == Some("Isolated") {
        let detail = r#"must be unset when spec.podNetwork is "Isolated""#;
        if !status.pod_ip.is_empty() {
            errs.push(FieldError::forbidden(&path.child("podIP"), detail));
        }
        if !status.pod_ips.is_empty() {
            errs.push(FieldError::forbidden(&path.child("podIPs"), detail));
        }
    } else if !status.pod_ips.is_empty() || !status.pod_ip.is_empty() {
        errs.append(validate_status_ips(
            &status.pod_ips,
            old.map_or(&[], |s| s.pod_ips.as_slice()),
            |p| &p.ip,
            &status.pod_ip,
            "podIPs",
            path,
        ));
    }
    if !status.host_ips.is_empty() {
        errs.append(validate_status_ips(
            &status.host_ips,
            old.map_or(&[], |s| s.host_ips.as_slice()),
            |h| &h.ip,
            &status.host_ip,
            "hostIPs",
            path,
        ));
    }
    errs.append(validate_container_status_users(status, spec, path));
    errs.append(validate_allocated_resources_status(status, spec, path));
    errs
}

/// Error indexes refer to the stored list, even if the update reordered
/// containers. Missing statuses are permitted. Ephemeral containers never
/// participate in a whole-pod restart.
fn validate_container_transitions(
    status: &PodStatus,
    old: &PodStatus,
    spec: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    use crate::restart::{all_containers_could_restart, container_should_restart};
    const DETAIL: &str = "may not be transitioned to non-terminated state";
    let mut errs = ErrorList::new();
    for (field, previous, updated, containers) in [
        (
            "containerStatuses",
            &old.container_statuses,
            &status.container_statuses,
            spec.containers.as_deref().unwrap_or_default(),
        ),
        (
            "initContainerStatuses",
            &old.init_container_statuses,
            &status.init_container_statuses,
            spec.init_containers.as_slice(),
        ),
    ] {
        for (i, prior) in previous.iter().enumerate() {
            let Some(exit) = prior.state.terminated.as_deref() else {
                continue;
            };
            if updated
                .iter()
                .any(|c| c.name == prior.name && c.state.terminated.is_none())
                && !containers
                    .iter()
                    .find(|c| c.name == prior.name)
                    .is_some_and(|c| container_should_restart(c, spec, exit.exit_code))
                && !all_containers_could_restart(spec)
            {
                errs.push(FieldError::forbidden(
                    &path.child(field).index(i).child("state"),
                    DETAIL,
                ));
            }
        }
    }
    for (i, prior) in old.ephemeral_container_statuses.iter().enumerate() {
        if prior.state.terminated.is_none() {
            continue;
        }
        for updated in &status.ephemeral_container_statuses {
            if updated.name == prior.name && updated.state.terminated.is_none() {
                errs.push(FieldError::forbidden(
                    &path
                        .child("ephemeralContainerStatuses")
                        .index(i)
                        .child("state"),
                    DETAIL,
                ));
            }
        }
    }
    errs
}

/// Scan at most seven preceding entries for small lists. Larger lists use
/// a tree from the first element so repeated reports remain O(n log n).
fn duplicate_at<'a, T, K: Ord>(
    items: &'a [T],
    index: usize,
    current: &'a T,
    seen: &mut BTreeSet<K>,
    key: impl Fn(&'a T) -> K,
) -> bool {
    let value = key(current);
    if items.len() <= 8 {
        items.iter().take(index).any(|item| key(item) == value)
    } else {
        !seen.insert(value)
    }
}

/// `validatePodResourceClaimStatuses`. Validate slot references before
/// extended mappings so combined status errors retain upstream ordering.
fn validate_claim_statuses(status: &PodStatus, spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut seen = BTreeSet::new();
    let slots = &status.resource_claim_statuses;
    for (i, slot) in slots.iter().enumerate() {
        let entry = || path.child("resourceClaimStatuses").index(i);
        if !spec.resource_claims.iter().any(|c| c.name == slot.name) {
            errs.push(FieldError::invalid(
                &entry().child("name"),
                &slot.name,
                "must match the name of an entry in `spec.resourceClaims`",
            ));
        }
        if duplicate_at(slots, i, slot, &mut seen, |s| s.name.as_str()) {
            errs.push(FieldError::duplicate(&entry().child("name"), &slot.name));
        }
        if let Some(name) = slot.resource_claim_name.as_deref() {
            for detail in is_dns1123_subdomain(name) {
                errs.push(FieldError::invalid(
                    &entry().child("resourceClaimName"),
                    name,
                    detail,
                ));
            }
        }
    }
    errs
}

/// `validatePodExtendedResourceClaimStatus` in core validation. A duplicate
/// mapping is identified by its complete (container, resource, request) key.
fn validate_extended_claim(
    claim: &PodExtendedResourceClaimStatus,
    spec: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mappings = claim.request_mappings.as_deref().unwrap_or_default();
    let root = || path.child("extendedResourceClaimStatus");
    let list = || root().child("requestMappings");
    if mappings.is_empty() {
        errs.push(FieldError::required(
            &list(),
            "at least one request mapping is required",
        ));
    }
    let mut seen = BTreeSet::new();
    for (i, mapping) in mappings.iter().enumerate() {
        let entry = || list().index(i);
        let container = spec
            .containers
            .iter()
            .flatten()
            .chain(&spec.init_containers)
            .find(|c| c.name == mapping.container_name);
        if let Some(c) = container {
            if !c
                .resources
                .requests
                .as_ref()
                .is_some_and(|requests| requests.contains_key(&mapping.resource_name))
            {
                errs.push(FieldError::invalid(&entry().child("resourceName"), &mapping.resource_name,
                    "must match the extended resource name of an entry in spec.initContainers.resources.requests or spec.containers.resources.requests"));
            }
        } else {
            errs.push(FieldError::invalid(&entry().child("containerName"), &mapping.container_name,
                "must match the name of an entry in spec.initContainers.name or spec.containers.name"));
        }
        for detail in is_dns1123_label(&mapping.request_name) {
            // Upstream reports the syntax error directly under the status.
            errs.push(FieldError::invalid(
                &root().child("requestName"),
                &mapping.request_name,
                detail,
            ));
        }
        if duplicate_at(mappings, i, mapping, &mut seen, |m| {
            (&m.container_name, &m.resource_name, &m.request_name)
        }) {
            for (name, value) in [
                ("containerName", &mapping.container_name),
                ("resourceName", &mapping.resource_name),
                ("requestName", &mapping.request_name),
            ] {
                errs.push(FieldError::duplicate(&entry().child(name), value));
            }
        }
    }
    if claim.resource_claim_name.is_empty() {
        errs.push(FieldError::required(&root().child("resourceClaimName"), ""));
    } else {
        for detail in is_dns1123_subdomain(&claim.resource_claim_name) {
            errs.push(FieldError::invalid(
                &root().child("resourceClaimName"),
                &claim.resource_claim_name,
                detail,
            ));
        }
    }
    errs
}

/// Matches ordinary requests, explicit DRA claims and mappings from extended
/// resources. A bare claim never matches a request-specific claim.
fn matches_resource_status(container: &Container, status: &PodStatus, name: &str) -> bool {
    let resources = &container.resources;
    let Some(reference) = name.strip_prefix("claim:") else {
        return resources
            .requests
            .as_ref()
            .is_some_and(|requests| requests.contains_key(name));
    };
    let (claim, request) = match reference.split_once('/') {
        Some((_, "")) => return false,
        Some(parts) => parts,
        None => (reference, ""),
    };
    if resources
        .claims
        .iter()
        .flatten()
        .any(|c| c.name == claim && c.request == request)
    {
        return true;
    }
    let Some(extended) = status.extended_resource_claim_status.as_ref() else {
        return false;
    };
    !claim.is_empty()
        && !request.is_empty()
        && extended.resource_claim_name == claim
        && extended.request_mappings.iter().flatten().any(|mapping| {
            mapping.container_name == container.name
                && mapping.request_name == request
                && resources
                    .requests
                    .as_ref()
                    .and_then(|r| r.get(&mapping.resource_name))
                    .is_some_and(|q| !q.is_zero())
        })
}

fn validate_resource_health(
    resources: &[ResourceHealth],
    path: impl Fn() -> FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (k, resource) in resources.iter().enumerate() {
        let item = || path().child("resources").index(k);
        const VALUES: [&str; 3] = ["Healthy", "Unhealthy", "Unknown"];
        if !VALUES.contains(&resource.health.as_str()) {
            errs.push(FieldError::not_supported(
                &item().child("health"),
                &resource.health,
                &VALUES,
            ));
        }
        if let Some(message) = &resource.message {
            if message.is_empty() {
                errs.push(FieldError::required(
                    &item().child("message"),
                    "must be non-empty if specified",
                ));
            } else if message.len() > 1024 {
                errs.push(FieldError::too_long(&item().child("message"), 1024));
            }
        }
        if duplicate_at(resources, k, resource, &mut seen, |r| {
            r.resource_id.as_str()
        }) {
            errs.push(FieldError::duplicate(
                &item().child("resourceID"),
                &resource.resource_id,
            ));
        }
    }
    errs
}

/// Kubernetes ignores missing containers for name matching (issue 124915),
/// but still validates their reported devices.
fn validate_allocated_resources_status(
    status: &PodStatus,
    spec: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (field, statuses, containers) in [
        (
            "containerStatuses",
            &status.container_statuses,
            spec.containers.as_deref().unwrap_or_default(),
        ),
        (
            "initContainerStatuses",
            &status.init_container_statuses,
            spec.init_containers.as_slice(),
        ),
    ] {
        for (i, reported) in statuses.iter().enumerate() {
            if reported.allocated_resources_status.is_empty() {
                continue;
            }
            let container = containers.iter().find(|c| c.name == reported.name);
            for (j, allocation) in reported.allocated_resources_status.iter().enumerate() {
                let entry = || {
                    path.child(field)
                        .index(i)
                        .child("allocatedResourcesStatus")
                        .index(j)
                };
                if container.is_some_and(|c| !matches_resource_status(c, status, &allocation.name))
                {
                    let detail = if allocation.name.starts_with("claim:") {
                        "must match one of the container's resource claims as 'claim:<claimName>/<requestName>' when container.resources.claims[*].request is set or 'claim:<claimName>' when it is empty"
                    } else {
                        "must match one of the container's resource requests"
                    };
                    errs.push(FieldError::invalid(
                        &entry().child("name"),
                        &allocation.name,
                        detail,
                    ));
                }
                errs.append(validate_resource_health(&allocation.resources, entry));
            }
        }
    }
    for (i, reported) in status.ephemeral_container_statuses.iter().enumerate() {
        if !reported.allocated_resources_status.is_empty() {
            errs.push(FieldError::forbidden(
                &path
                    .child("ephemeralContainerStatuses")
                    .index(i)
                    .child("allocatedResourcesStatus"),
                "must not be specified in container status",
            ));
        }
    }
    errs
}

/// Runtime UIDs use the full Linux uid_t range. Spec runAsUser and all
/// group IDs retain the narrower Kubernetes limit.
fn validate_container_status_users(
    status: &PodStatus,
    spec: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let os = spec.os.as_ref().map_or("linux", |os| os.name.as_str());
    let max_gid = i64::from(i32::MAX);
    for (field, containers) in [
        ("containerStatuses", &status.container_statuses),
        ("initContainerStatuses", &status.init_container_statuses),
        (
            "ephemeralContainerStatuses",
            &status.ephemeral_container_statuses,
        ),
    ] {
        for (i, container) in containers.iter().enumerate() {
            let Some(user) = container.user.as_ref().and_then(|u| u.linux.as_ref()) else {
                continue;
            };
            let linux = || path.child(field).index(i).child("user").child("linux");
            if os == "windows" {
                errs.push(FieldError::forbidden(
                    &linux(),
                    "cannot be set for a windows pod",
                ));
                continue;
            }
            if os != "linux" {
                continue;
            }
            if u32::try_from(user.uid).is_err() {
                errs.push(FieldError::invalid(
                    &linux().child("uid"),
                    user.uid,
                    inclusive_range_error(0, i64::from(u32::MAX)),
                ));
            }
            if !(0..=max_gid).contains(&user.gid) {
                errs.push(FieldError::invalid(
                    &linux().child("gid"),
                    user.gid,
                    inclusive_range_error(0, max_gid),
                ));
            }
            for (g, &gid) in user.supplemental_groups.iter().enumerate() {
                if !(0..=max_gid).contains(&gid) {
                    errs.push(FieldError::invalid(
                        &linux().child("supplementalGroups").index(g),
                        gid,
                        inclusive_range_error(0, max_gid),
                    ));
                }
            }
        }
    }
    errs
}

/// Kubernetes validates hostIP against the first entry before checking syntax,
/// but checks podIP after the dual-stack rule. A lone hostIP is permitted.
fn validate_status_ips<T>(
    entries: &[T],
    old: &[T],
    ip: impl Fn(&T) -> &str,
    primary: &str,
    field: &str,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let pod = field == "podIPs";
    let list_value = || {
        let kind = if pod { "PodIP" } else { "HostIP" };
        let items = entries
            .iter()
            .map(|item| format!("core.{kind}{{IP:{}}}", json_quote(ip(item))))
            .collect::<Vec<_>>();
        BadValue::GoSyntax(format!("[]core.{kind}{{{}}}", items.join(", ")))
    };
    let first = entries.first().map(&ip);
    if let Some(value) = first.filter(|value| !pod && *value != primary) {
        errs.push(FieldError::invalid(
            &path.child(field).index(0).child("ip"),
            value,
            "must be equal to `hostIP`",
        ));
    }
    let mut families = 0;
    let mut invalid = None;
    for (i, value) in entries.iter().map(&ip).enumerate() {
        let parsed = value.parse::<std::net::IpAddr>().ok();
        let strict = parsed.is_some_and(|addr| addr == addr.to_canonical());
        if !strict && !old.iter().any(|item| ip(item) == value) {
            errs.append(is_valid_ip_strict(&path.child(field).index(i), value));
        }
        if entries.len() > 1 {
            match parsed.or_else(|| parse_ip_sloppy(value)) {
                Some(addr) => families |= if addr.to_canonical().is_ipv4() { 1 } else { 2 },
                None if invalid.is_none() => invalid = Some((i, value)),
                None => {}
            }
        }
    }
    if let Some((i, value)) = invalid {
        errs.push(FieldError::internal(
            &path.child(field),
            format!("failed to check for dual stack with error:invalid IP[{i}]: {value}"),
        ));
    }
    if entries.len() > 1 && (families != 3 || entries.len() > 2) {
        errs.push(FieldError::invalid(
            &path.child(field),
            list_value(),
            "may specify no more than one IP for each IP family",
        ));
    }
    if pod {
        if primary.is_empty() != entries.is_empty() {
            errs.push(FieldError::invalid(
                &path.child(field),
                list_value(),
                "podIP and podIPs must either both be set or both be unset",
            ));
        } else if let Some(value) = first.filter(|value| *value != primary) {
            errs.push(FieldError::invalid(
                &path.child(field).index(0).child("ip"),
                value,
                "must be equal to `podIP`",
            ));
        }
    }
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
    let Some((pod_index, pod)) = entries.iter().enumerate().rfind(pod) else {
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
