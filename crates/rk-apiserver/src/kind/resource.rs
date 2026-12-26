//! `resource.k8s.io/v1` kinds: validation.

use super::*;

// ---------------------------------------------------------------------------
// resource.k8s.io/v1 (opt-in)
// ---------------------------------------------------------------------------
//
// Validation ported from upstream v1.38.0
// `pkg/apis/resource/validation/validation.go`; field paths, error types and
// details follow it so clients see the same `Status` causes. As upstream,
// the validators see DEFAULTED objects (`allocationMode: ExactCount`,
// `count: 1`, toleration `operator: Equal`): see `crate::dra` for the
// defaulting, the disabled-gate field drops, the CEL selector compilation and
// the strategy checks that need the namespace or the authorizer.
//
// Not ported (every validator below shares these omissions):
//
// * the value rules of fields whose feature gate is off by default in v1.38
//   (`derivedAttributes`, `partitionTypeAttribute`, `compatibilityGroups`):
//   the strategy drops those fields before validation, so the rules are only
//   reachable through an object that was stored while the gate was on, which
//   RustKube never does;
// * distinctions between an absent and an empty list (`sharedCounters: []`
//   next to `devices`, an explicitly empty attribute list): the generated
//   types fold both into an empty `Vec`.

/// `resource.AllocationResultsMaxSize`.
const DRA_ALLOCATION_RESULTS_MAX: usize = 32;
/// `resource.DeviceRequestsMaxSize`.
const DRA_DEVICE_REQUESTS_MAX: usize = DRA_ALLOCATION_RESULTS_MAX;
/// `resource.FirstAvailableDeviceRequestMaxSize`.
const DRA_FIRST_AVAILABLE_MAX: usize = 8;
/// `resource.DeviceSelectorsMaxSize`.
const DRA_DEVICE_SELECTORS_MAX: usize = 32;
/// `resource.DeviceConstraintsMaxSize`.
const DRA_DEVICE_CONSTRAINTS_MAX: usize = 32;
/// `resource.DeviceConfigMaxSize`.
const DRA_DEVICE_CONFIG_MAX: usize = 32;
/// `2 * resource.DeviceConfigMaxSize` (class + claim configuration).
const DRA_ALLOCATION_CONFIG_MAX: usize = 2 * DRA_DEVICE_CONFIG_MAX;
/// `resource.OpaqueParametersMaxLength`.
pub(super) const DRA_OPAQUE_PARAMETERS_MAX_LEN: usize = 10 * 1024;
/// `resource.ResourceClaimReservedForMaxSize`.
const DRA_RESERVED_FOR_MAX: usize = 256;
/// `resource.DriverNameMaxLength`.
const DRA_DRIVER_NAME_MAX_LEN: usize = 63;
/// `resource.PoolNameMaxLength`.
const DRA_POOL_NAME_MAX_LEN: usize = 253;
/// `resource.DeviceMaxIDLength`.
const DRA_DEVICE_MAX_ID_LEN: usize = 32;
/// `resource.BindingConditionsMaxSize`.
const DRA_BINDING_CONDITIONS_MAX: usize = 4;
/// `resource.BindingFailureConditionsMaxSize`.
const DRA_BINDING_FAILURE_CONDITIONS_MAX: usize = 4;
/// `resource.AllocatedDeviceStatusMaxConditions`.
const DRA_DEVICE_STATUS_CONDITIONS_MAX: usize = 8;
/// `resource.AllocatedDeviceStatusDataMaxLength`.
const DRA_DEVICE_STATUS_DATA_MAX_LEN: usize = 10 * 1024;
/// `resource.NetworkDeviceDataMaxIPs`.
const DRA_NETWORK_IPS_MAX: usize = 16;
/// `resource.NetworkDeviceDataInterfaceNameMaxLength`.
const DRA_NETWORK_INTERFACE_NAME_MAX_LEN: usize = 256;
/// `resource.NetworkDeviceDataHardwareAddressMaxLength`.
const DRA_NETWORK_HARDWARE_ADDRESS_MAX_LEN: usize = 128;
/// `resource.ResourceSliceMaxDevices`.
const DRA_SLICE_DEVICES_MAX: usize = 128;
/// `resource.ResourceSliceMaxDevicesWithAdvancedFeatures`.
const DRA_SLICE_DEVICES_ADVANCED_MAX: usize = 64;
/// `resource.ResourceSliceMaxCounterSets`.
const DRA_SLICE_COUNTER_SETS_MAX: usize = 8;
/// `resource.ResourceSliceMaxCountersPerCounterSet`.
const DRA_SLICE_COUNTERS_PER_SET_MAX: usize = 32;
/// `resource.ResourceSliceMaxDeviceCounterConsumptionsPerDevice`.
const DRA_SLICE_CONSUMPTIONS_PER_DEVICE_MAX: usize = 2;
/// `resource.ResourceSliceMaxCountersPerDeviceCounterConsumption`.
const DRA_SLICE_COUNTERS_PER_CONSUMPTION_MAX: usize = 32;
/// `resource.ResourceSliceMaxAttributesAndCapacitiesPerDevice`.
const DRA_DEVICE_ATTRIBUTES_AND_CAPACITIES_MAX: usize = 32;
/// `resource.ResourceSliceMaxAttributeValuesPerDevice`.
const DRA_DEVICE_ATTRIBUTE_VALUES_MAX: usize = 48;
/// `resource.DeviceAttributeMaxValueLength`.
const DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN: usize = 64;
/// `resource.DeviceTaintsMaxLength`.
const DRA_DEVICE_TAINTS_MAX: usize = 16;
/// `resource.CapacityRequestPolicyDiscreteMaxOptions`.
const DRA_REQUEST_POLICY_VALUES_MAX: usize = 10;
/// `attributeAndCapacityMaxKeyLength`
/// (`DeviceMaxDomainLength + 1 + DeviceMaxIDLength`).
const DRA_ATTRIBUTE_KEY_MAX_LEN: usize = 63 + 1 + 32;
/// `metav1validation` `maxReasonLen`.
const CONDITION_REASON_MAX_LEN: usize = 1024;
/// `metav1validation` `maxMessageLen`.
const CONDITION_MESSAGE_MAX_LEN: usize = 32 * 1024;
/// `validDeviceTaintEffects` as `sets.List` prints it.
const DRA_TAINT_EFFECTS: [&str; 3] = ["NoExecute", "NoSchedule", "None"];
/// `validateRequestNameRef`'s detail.
const DRA_REQUEST_REF_MSG: &str = "must be the name of a request in the claim or the name of a request and a subrequest separated by '/'";

fn dra_len(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn is_lowercase_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// The size gate of upstream `validateSlice` / `validateSet` / `validateMap`:
/// reports `TooMany` and returns `false` when `len` exceeds `max`, in which
/// case the items are not validated ("maxSize check short-circuits for DOS
/// protection").
fn dra_fits(len: usize, max: Option<usize>, path: &FieldPath, errs: &mut ErrorList) -> bool {
    match max {
        Some(max) if len > max => {
            errs.push(FieldError::too_many(path, dra_len(len), dra_len(max)));
            false
        }
        _ => true,
    }
}

/// The uniqueness half of upstream `validateSet`: `Duplicate(path[i], key)`
/// for every repeated key.
fn dra_unique<K: Ord + AsRef<str>>(
    keys: impl Iterator<Item = K>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let mut seen = BTreeSet::new();
    for (i, key) in keys.enumerate() {
        if seen.contains(&key) {
            errs.push(FieldError::duplicate(&path.index(i), key.as_ref()));
        } else {
            seen.insert(key);
        }
    }
}

/// `validatePodResourceClaimStatuses` (`pkg/apis/core/validation/validation.go:6279`):
/// every status entry must reference an existing `spec.resourceClaims` slot, slot
/// names must be unique, and any present `resourceClaimName` must be a valid
/// DNS-1123 subdomain (rejecting explicitly empty or malformed names).
pub(super) fn validate_pod_resource_claim_statuses(
    statuses: &[rk_api_core::PodResourceClaimStatus],
    pod_claims: &[rk_api_core::PodResourceClaim],
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::default();
    let mut seen = BTreeSet::new();
    for (i, status) in statuses.iter().enumerate() {
        let idx_path = path.index(i);
        if !pod_claims.iter().any(|c| c.name == status.name) {
            errs.push(FieldError::invalid(
                &idx_path.child("name"),
                status.name.as_str(),
                "must match the name of an entry in `spec.resourceClaims`",
            ));
        }
        if !seen.insert(status.name.as_str()) {
            errs.push(FieldError::duplicate(
                &idx_path.child("name"),
                status.name.as_str(),
            ));
        }
        if let Some(claim_name) = status.resource_claim_name.as_deref() {
            errs.append(invalid_each(
                &idx_path.child("resourceClaimName"),
                claim_name,
                name_is_dns_subdomain(claim_name, false),
            ));
        }
    }
    errs
}

/// `validateDriverName` (`corevalidation.ValidateCSIDriverName`).
fn dra_driver_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    if name.is_empty() {
        errs.push(FieldError::required(path, ""));
        return;
    }
    if name.len() > DRA_DRIVER_NAME_MAX_LEN {
        errs.push(FieldError::too_long(path, dra_len(DRA_DRIVER_NAME_MAX_LEN)));
    }
    errs.append(invalid_each(
        path,
        name,
        is_dns1123_subdomain(&name.to_lowercase()),
    ));
}

/// `validatePoolName`: `/`-separated DNS subdomains.
fn dra_pool_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    if name.is_empty() {
        errs.push(FieldError::required(path, ""));
        return;
    }
    if name.len() > DRA_POOL_NAME_MAX_LEN {
        errs.push(FieldError::too_long(path, dra_len(DRA_POOL_NAME_MAX_LEN)));
    }
    for part in name.split('/') {
        errs.append(validate_dns1123_subdomain(part, path));
    }
}

/// `validateNodeName` (`corevalidation.ValidateNodeName`).
fn dra_node_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    errs.append(invalid_each(path, name, name_is_dns_subdomain(name, false)));
}

/// The error text of `uuid.Validate` (github.com/google/uuid), `None` when
/// `s` is one of the forms it accepts.
fn dra_uuid_error(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let body = match bytes.len() {
        36 => bytes,
        45 => {
            let (prefix, rest) = bytes.split_at(9);
            if !prefix.eq_ignore_ascii_case(b"urn:uuid:") {
                return Some(format!(
                    "invalid urn prefix: {:?}",
                    String::from_utf8_lossy(prefix)
                ));
            }
            rest
        }
        38 => match bytes {
            [b'{', body @ .., b'}'] => body,
            _ => return Some("invalid bracketed UUID format".to_owned()),
        },
        32 => {
            return (!bytes.iter().all(u8::is_ascii_hexdigit))
                .then(|| "invalid UUID format".to_owned());
        }
        n => return Some(format!("invalid UUID length: {n}")),
    };
    let well_formed = body.iter().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => *b == b'-',
        _ => b.is_ascii_hexdigit(),
    });
    (!well_formed).then(|| "invalid UUID format".to_owned())
}

/// `validateUID` (`shareID`).
fn dra_share_id(uid: &str, path: &FieldPath, errs: &mut ErrorList) {
    if let Some(e) = dra_uuid_error(uid) {
        errs.push(FieldError::invalid(
            path,
            uid,
            format!("error validating uid: {e}"),
        ));
    } else if !is_lowercase_uuid(uid) {
        errs.push(FieldError::invalid(
            path,
            uid,
            "uid must be in RFC 4122 normalized form, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` with lowercase hexadecimal characters",
        ));
    }
}

/// `validateCIdentifier`.
fn dra_c_identifier(id: &str, path: &FieldPath, errs: &mut ErrorList) {
    if id.len() > DRA_DEVICE_MAX_ID_LEN {
        errs.push(FieldError::too_long(path, dra_len(DRA_DEVICE_MAX_ID_LEN)));
    }
    let bytes = id.as_bytes();
    let well_formed = matches!(bytes.first(), Some(b) if b.is_ascii_alphabetic() || *b == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !well_formed {
        errs.push(FieldError::invalid(
            path,
            id,
            "a valid C identifier must start with alphabetic character or '_', followed by a string of alphanumeric characters or '_' (e.g. 'my_name',  or 'MY_NAME',  or 'MyName', regex used for validation is '[A-Za-z_][A-Za-z0-9_]*')",
        ));
    }
}

/// `validateQualifiedName`: a C identifier, optionally prefixed by a driver
/// domain and `/` (as upstream, more than one `/` is not rejected).
fn dra_qualified_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    let mut parts = name.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(id), None, _) => {
            dra_c_identifier(id, path, errs);
        }
        (Some(domain), Some(id), None) => {
            if domain.is_empty() {
                errs.push(FieldError::invalid(
                    path,
                    "",
                    "the domain must not be empty",
                ));
            } else {
                dra_driver_name(domain, path, errs);
            }
            if id.is_empty() {
                errs.push(FieldError::invalid(path, "", "the name must not be empty"));
            } else {
                dra_c_identifier(id, path, errs);
            }
        }
        _ => {
            errs.push(FieldError::invalid(
                path,
                name,
                "must not contain more than one slash",
            ));
        }
    }
}

/// `validateCapacityNames`: only the keys. A key is reported at the map.
fn dra_capacity_names(
    capacities: Option<&BTreeMap<String, Quantity>>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    for name in capacities.into_iter().flat_map(BTreeMap::keys) {
        dra_qualified_name(name, path, errs);
    }
}

/// `validateCapacityRequirements` plus the generated rules of `requests` (at
/// most 32 entries, none negative). Unchanged requests stay valid.
fn dra_capacity_requirements(
    capacity: Option<&rk_api_resource::CapacityRequirements>,
    old: Option<&rk_api_resource::CapacityRequirements>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let Some(capacity) = capacity else { return };
    if old.is_some_and(|o| o.requests == capacity.requests) {
        return;
    }
    let path = path.child("requests");
    let requests = capacity.requests.as_ref();
    if !dra_fits(
        requests.map_or(0, BTreeMap::len),
        Some(DRA_DEVICE_ATTRIBUTES_AND_CAPACITIES_MAX),
        &path,
        errs,
    ) {
        return;
    }
    dra_capacity_names(requests, &path, errs);
    for (name, quantity) in requests.into_iter().flatten() {
        dra_min_zero(quantity, &path.key(&dra_map_key(name)), errs);
    }
}

/// The generated `+k8s:minimum=0` rule of a quantity.
fn dra_min_zero(quantity: &Quantity, path: &FieldPath, errs: &mut ErrorList) {
    if dra_quantity_sign(quantity).is_lt() {
        errs.push(FieldError::invalid(
            path,
            quantity.as_str(),
            "must be greater than or equal to 0",
        ));
    }
}

/// `validateFullyQualifiedName`: a qualified name that carries a domain.
fn dra_fully_qualified_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    dra_qualified_name(name, path, errs);
    if !name.contains('/') {
        errs.push(FieldError::invalid(
            path,
            name,
            "a fully qualified name must be a domain and a name separated by a slash",
        ));
    }
}

/// Upstream `requestNames` (`gatherRequestNames`): every request name with
/// the names of its `firstAvailable` subrequests (`None` for a request
/// without alternatives).
struct DraRequestNames<'a>(BTreeMap<&'a str, Option<BTreeSet<&'a str>>>);

impl<'a> DraRequestNames<'a> {
    fn gather(claim: &'a rk_api_resource::DeviceClaim) -> Self {
        let mut names = BTreeMap::new();
        for r in claim.requests.as_deref().unwrap_or_default() {
            let subs = (!r.first_available.is_empty())
                .then(|| r.first_available.iter().map(|s| s.name.as_str()).collect());
            names.insert(r.name.as_str(), subs);
        }
        Self(names)
    }

    /// `requestNames.Has`: `<request>` or `<request>/<subrequest>`.
    fn has(&self, name: &str) -> bool {
        let mut segments = name.split('/');
        let (Some(request), sub, None) = (segments.next(), segments.next(), segments.next()) else {
            return false;
        };
        match (self.0.get(request), sub) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(subs), Some(sub)) => subs.as_ref().is_some_and(|s| s.contains(sub)),
        }
    }
}

/// `validateRequestNameRef`.
fn dra_request_ref(
    name: &str,
    path: &FieldPath,
    names: &DraRequestNames<'_>,
    errs: &mut ErrorList,
) {
    if name.split('/').count() > 2 {
        errs.push(FieldError::invalid(path, name, DRA_REQUEST_REF_MSG));
        return;
    }
    for segment in name.split('/') {
        errs.append(validate_dns1123_label(segment, path));
    }
    if !names.has(name) {
        errs.push(FieldError::invalid(path, name, DRA_REQUEST_REF_MSG));
    }
}

/// A `requests` reference list (constraints, claim and allocation
/// configuration): a bounded set of [`dra_request_ref`]s.
fn dra_request_refs(
    refs: &[String],
    path: &FieldPath,
    names: &DraRequestNames<'_>,
    errs: &mut ErrorList,
) {
    if dra_fits(refs.len(), Some(DRA_DEVICE_REQUESTS_MAX), path, errs) {
        for (i, r) in refs.iter().enumerate() {
            dra_request_ref(r, &path.index(i), names, errs);
        }
        dra_unique(refs.iter(), path, errs);
    }
}

/// `validateSelectorSlice` / `validateSelector`. `stored` selectors (an
/// update that leaves them untouched) skip the expression checks; a new
/// expression must be bounded, compile in the DRA `device` CEL environment,
/// evaluate to `bool` and stay under the static cost limit
/// ([`crate::dra::selector_expression`]).
fn dra_selectors(
    selectors: &[rk_api_resource::DeviceSelector],
    path: &FieldPath,
    stored: bool,
    errs: &mut ErrorList,
) {
    if !dra_fits(selectors.len(), Some(DRA_DEVICE_SELECTORS_MAX), path, errs) {
        return;
    }
    for (i, selector) in selectors.iter().enumerate() {
        let cel_path = path.index(i).child("cel");
        let Some(cel) = selector.cel.as_deref() else {
            errs.push(FieldError::required(&cel_path, ""));
            continue;
        };
        if !stored {
            crate::dra::selector_expression(&cel.expression, &cel_path.child("expression"), errs);
        }
    }
}

/// `validateDeviceAllocationMode` (of a defaulted request: an unset mode is
/// `ExactCount` and its unset count `1` by then, so what is left of an empty
/// mode or a non-positive count is an error).
fn dra_allocation_mode(
    mode: &str,
    count: i64,
    mode_path: &FieldPath,
    count_path: &FieldPath,
    errs: &mut ErrorList,
) {
    match mode {
        "All" => {
            if count != 0 {
                errs.push(FieldError::invalid(
                    count_path,
                    count,
                    "must not be specified when allocationMode is 'All'",
                ));
            }
        }
        "ExactCount" => {
            if count <= 0 {
                errs.push(FieldError::invalid(
                    count_path,
                    count,
                    "must be greater than zero",
                ));
            }
        }
        other => {
            errs.push(FieldError::not_supported(
                mode_path,
                other,
                &["All", "ExactCount"],
            ));
        }
    }
}

/// `validateDeviceToleration` (of a defaulted toleration: an unset
/// `operator` is `Equal` by then).
fn dra_toleration(
    toleration: &rk_api_resource::DeviceToleration,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    if !toleration.key.is_empty() {
        errs.append(validate_label_name(&toleration.key, &path.child("key")));
    }
    let value = toleration.value.as_str();
    match toleration.operator.as_str() {
        "Exists" => {
            if !value.is_empty() {
                errs.push(FieldError::invalid(
                    &path.child("value"),
                    value,
                    "must be empty for operator `Exists`",
                ));
            }
        }
        "Equal" => {
            errs.append(invalid_each(
                &path.child("value"),
                value,
                is_valid_label_value(value),
            ));
        }
        "" => errs.push(FieldError::required(&path.child("operator"), "")),
        other => {
            errs.push(FieldError::not_supported(
                &path.child("operator"),
                other,
                &["Equal", "Exists"],
            ));
        }
    }
    let effect = toleration.effect.as_str();
    if !effect.is_empty() && !DRA_TAINT_EFFECTS.contains(&effect) {
        errs.push(FieldError::not_supported(
            &path.child("effect"),
            effect,
            &DRA_TAINT_EFFECTS,
        ));
    }
}

/// `validateDeviceClass` (a request's `deviceClassName`).
fn dra_device_class_name(name: &str, path: &FieldPath, errs: &mut ErrorList) {
    if name.is_empty() {
        errs.push(FieldError::required(path, ""));
    } else {
        errs.append(validate_dns1123_subdomain(name, path));
    }
}

/// The checks `validateExactDeviceRequest` and `validateDeviceSubRequest`
/// share.
fn dra_request_body(
    device_class_name: &str,
    selectors: &[rk_api_resource::DeviceSelector],
    allocation_mode: &str,
    count: i64,
    tolerations: &[rk_api_resource::DeviceToleration],
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    dra_device_class_name(device_class_name, &path.child("deviceClassName"), errs);
    dra_selectors(selectors, &path.child("selectors"), false, errs);
    dra_allocation_mode(
        allocation_mode,
        count,
        &path.child("allocationMode"),
        &path.child("count"),
        errs,
    );
    let tolerations_path = path.child("tolerations");
    for (i, toleration) in tolerations.iter().enumerate() {
        dra_toleration(toleration, &tolerations_path.index(i), errs);
    }
}

/// `validateDeviceRequest`: a DNS-label name and exactly one of `exactly` or
/// a bounded set of uniquely named `firstAvailable` alternatives.
fn dra_device_request(
    request: &rk_api_resource::DeviceRequest,
    old: Option<&rk_api_resource::DeviceRequest>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    errs.append(validate_dns1123_label(&request.name, &path.child("name")));
    match (
        request.exactly.as_deref(),
        request.first_available.as_slice(),
    ) {
        (None, []) => {
            errs.push(FieldError::required(
                path,
                "exactly one of `exactly` or `firstAvailable` is required",
            ));
        }
        (Some(_), [_, ..]) => {
            errs.push(FieldError::invalid(
                path,
                BadValue::Null,
                "exactly one of `exactly` or `firstAvailable` is required, but multiple fields are set",
            ));
        }
        (None, subs) => {
            let subs_path = path.child("firstAvailable");
            if dra_fits(subs.len(), Some(DRA_FIRST_AVAILABLE_MAX), &subs_path, errs) {
                for (i, sub) in subs.iter().enumerate() {
                    let sub_path = subs_path.index(i);
                    errs.append(validate_dns1123_label(&sub.name, &sub_path.child("name")));
                    dra_request_body(
                        &sub.device_class_name,
                        &sub.selectors,
                        &sub.allocation_mode,
                        sub.count,
                        &sub.tolerations,
                        &sub_path,
                        errs,
                    );
                    dra_capacity_requirements(
                        sub.capacity.as_deref(),
                        old.and_then(|o| o.first_available.iter().find(|s| s.name == sub.name))
                            .and_then(|s| s.capacity.as_deref()),
                        &sub_path.child("capacity"),
                        errs,
                    );
                }
                dra_unique(subs.iter().map(|s| s.name.as_str()), &subs_path, errs);
            }
        }
        (Some(exactly), []) => {
            dra_request_body(
                &exactly.device_class_name,
                &exactly.selectors,
                &exactly.allocation_mode,
                exactly.count,
                &exactly.tolerations,
                &path.child("exactly"),
                errs,
            );
            dra_capacity_requirements(
                exactly.capacity.as_deref(),
                old.and_then(|o| o.exactly.as_deref())
                    .and_then(|e| e.capacity.as_deref()),
                &path.child("exactly").child("capacity"),
                errs,
            );
        }
    }
}

/// `validateDeviceConstraint`.
fn dra_constraint(
    constraint: &rk_api_resource::DeviceConstraint,
    path: &FieldPath,
    names: &DraRequestNames<'_>,
    errs: &mut ErrorList,
) {
    dra_request_refs(&constraint.requests, &path.child("requests"), names, errs);
    if let Some(attribute) = constraint.match_attribute.as_deref() {
        dra_fully_qualified_name(attribute, &path.child("matchAttribute"), errs);
    } else if let Some(attribute) = constraint.distinct_attribute.as_deref() {
        dra_fully_qualified_name(attribute, &path.child("distinctAttribute"), errs);
    } else {
        errs.push(FieldError::required(
            path,
            r#"exactly one of "matchAttribute" or "distinctAttribute" is required, but multiple fields are set"#,
        ));
    }
}

/// `validateRawExtension`: required, bounded unless `stored`, and a JSON
/// object.
pub(super) fn dra_raw_extension(
    raw: &rk_api_meta::RawExtension,
    path: &FieldPath,
    stored: bool,
    max_len: usize,
    errs: &mut ErrorList,
) {
    let bytes = raw.raw().unwrap_or_default();
    if bytes.is_empty() {
        errs.push(FieldError::required(path, ""));
        return;
    }
    if !stored && bytes.len() > max_len {
        errs.push(FieldError::too_long(path, dra_len(max_len)));
        return;
    }
    // `write_json` validates and compacts the payload (transcoding CBOR).
    let mut json = Vec::new();
    if raw.write_json(&mut json).is_err() {
        errs.push(FieldError::invalid(
            path,
            "<value omitted>",
            "error parsing data as JSON",
        ));
    } else if json == b"null" {
        errs.push(FieldError::required(path, ""));
    } else if json.first() != Some(&b'{') {
        errs.push(FieldError::invalid(
            path,
            "<value omitted>",
            "must be a valid JSON object",
        ));
    }
}

/// `validateDeviceConfiguration` / `validateOpaqueConfiguration`.
fn dra_device_configuration(
    config: &rk_api_resource::DeviceConfiguration,
    path: &FieldPath,
    stored: bool,
    errs: &mut ErrorList,
) {
    let opaque_path = path.child("opaque");
    let Some(opaque) = config.opaque.as_deref() else {
        errs.push(FieldError::required(&opaque_path, ""));
        return;
    };
    dra_driver_name(&opaque.driver, &opaque_path.child("driver"), errs);
    dra_raw_extension(
        &opaque.parameters,
        &opaque_path.child("parameters"),
        stored,
        DRA_OPAQUE_PARAMETERS_MAX_LEN,
        errs,
    );
}

/// `validateDeviceClaim` at `path` (`spec.devices`, or `spec.spec.devices`
/// of a template): bounded, uniquely named requests, constraints and
/// configuration whose request references name declared (sub)requests.
///
/// `old` is only given when a `ResourceClaimTemplate` is updated: rules added
/// after a spec could be stored must accept its unchanged values.
fn dra_device_claim(
    claim: &rk_api_resource::DeviceClaim,
    old: Option<&rk_api_resource::DeviceClaim>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let names = DraRequestNames::gather(claim);
    let requests = claim.requests.as_deref().unwrap_or_default();
    let requests_path = path.child("requests");
    if dra_fits(
        requests.len(),
        Some(DRA_DEVICE_REQUESTS_MAX),
        &requests_path,
        errs,
    ) {
        for (i, request) in requests.iter().enumerate() {
            let old_request = old
                .and_then(|o| o.requests.as_ref())
                .and_then(|r| r.iter().find(|r| r.name == request.name));
            dra_device_request(request, old_request, &requests_path.index(i), errs);
        }
        dra_unique(
            requests.iter().map(|r| r.name.as_str()),
            &requests_path,
            errs,
        );
    }
    let constraints_path = path.child("constraints");
    if dra_fits(
        claim.constraints.len(),
        Some(DRA_DEVICE_CONSTRAINTS_MAX),
        &constraints_path,
        errs,
    ) {
        for (i, constraint) in claim.constraints.iter().enumerate() {
            dra_constraint(constraint, &constraints_path.index(i), &names, errs);
        }
    }
    let config_path = path.child("config");
    if dra_fits(
        claim.config.len(),
        Some(DRA_DEVICE_CONFIG_MAX),
        &config_path,
        errs,
    ) {
        for (i, config) in claim.config.iter().enumerate() {
            let item_path = config_path.index(i);
            dra_request_refs(&config.requests, &item_path.child("requests"), &names, errs);
            dra_device_configuration(&config.device_configuration, &item_path, false, errs);
        }
    }
}

/// `validateDeviceBindingParameters`.
fn dra_binding_conditions(
    conditions: &[String],
    failure_conditions: &[String],
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let conditions_path = path.child("bindingConditions");
    let failures_path = path.child("bindingFailureConditions");
    if dra_fits(
        conditions.len(),
        Some(DRA_BINDING_CONDITIONS_MAX),
        &conditions_path,
        errs,
    ) {
        for (i, condition) in conditions.iter().enumerate() {
            errs.append(validate_label_name(condition, &conditions_path.index(i)));
        }
    }
    if dra_fits(
        failure_conditions.len(),
        Some(DRA_BINDING_FAILURE_CONDITIONS_MAX),
        &failures_path,
        errs,
    ) {
        for (i, condition) in failure_conditions.iter().enumerate() {
            errs.append(validate_label_name(condition, &failures_path.index(i)));
        }
    }
    dra_unique(conditions.iter(), &conditions_path, errs);
    dra_unique(failure_conditions.iter(), &failures_path, errs);
    for (i, condition) in failure_conditions.iter().enumerate() {
        if conditions.contains(condition) {
            errs.push(FieldError::invalid(
                &failures_path.index(i),
                condition,
                "bindingFailureConditions must not overlap with bindingConditions",
            ));
        }
    }
    if conditions.is_empty() && !failure_conditions.is_empty() {
        errs.push(FieldError::invalid(
            &conditions_path,
            BadValue::string_list(Some(conditions)),
            "bindingConditions are required to use bindingFailureConditions",
        ));
    }
    if failure_conditions.is_empty() && !conditions.is_empty() {
        errs.push(FieldError::invalid(
            &failures_path,
            BadValue::string_list(Some(failure_conditions)),
            "bindingFailureConditions are required to use bindingConditions",
        ));
    }
}

/// `structured.SharedDeviceID` as an error value.
fn dra_shared_device_id(driver: &str, pool: &str, device: &str, share_id: Option<&str>) -> String {
    match share_id {
        Some(share_id) => format!("{driver}/{pool}/{device}/{share_id}"),
        None => format!("{driver}/{pool}/{device}"),
    }
}

/// `validateAllocationResult` for a NEW allocation (`status.allocation` set
/// on a previously unallocated claim): bounded results that reference
/// declared (sub)requests and name a well-formed driver / pool / device, and
/// bounded configuration from a known source.
fn dra_allocation_result(
    allocation: &rk_api_resource::AllocationResult,
    path: &FieldPath,
    names: &DraRequestNames<'_>,
    errs: &mut ErrorList,
) {
    let results = &allocation.devices.results;
    let results_path = path.child("devices").child("results");
    if dra_fits(
        results.len(),
        Some(DRA_ALLOCATION_RESULTS_MAX),
        &results_path,
        errs,
    ) {
        for (i, result) in results.iter().enumerate() {
            let item_path = results_path.index(i);
            dra_request_ref(&result.request, &item_path.child("request"), names, errs);
            dra_driver_name(&result.driver, &item_path.child("driver"), errs);
            dra_pool_name(&result.pool, &item_path.child("pool"), errs);
            errs.append(validate_dns1123_label(
                &result.device,
                &item_path.child("device"),
            ));
            dra_binding_conditions(
                &result.binding_conditions,
                &result.binding_failure_conditions,
                &item_path,
                errs,
            );
            let tolerations_path = item_path.child("tolerations");
            for (ti, toleration) in result.tolerations.iter().enumerate() {
                dra_toleration(toleration, &tolerations_path.index(ti), errs);
            }
            dra_capacity_names(
                result.consumed_capacity.as_ref(),
                &item_path.child("consumedCapacity"),
                errs,
            );
            if let Some(share_id) = result.share_id.as_deref() {
                dra_share_id(share_id, &item_path.child("shareID"), errs);
            }
            dra_skip_node_operations(
                &result.skip_node_operations,
                &item_path.child("skipNodeOperations"),
                errs,
            );
        }
    }
    let config = &allocation.devices.config;
    let config_path = path.child("devices").child("config");
    if dra_fits(
        config.len(),
        Some(DRA_ALLOCATION_CONFIG_MAX),
        &config_path,
        errs,
    ) {
        for (i, item) in config.iter().enumerate() {
            let item_path = config_path.index(i);
            let source = item.source.as_str();
            if source.is_empty() {
                errs.push(FieldError::required(&item_path.child("source"), ""));
            } else if !matches!(source, "FromClaim" | "FromClass") {
                errs.push(FieldError::not_supported(
                    &item_path.child("source"),
                    source,
                    &["FromClaim", "FromClass"],
                ));
            }
            dra_request_refs(&item.requests, &item_path.child("requests"), names, errs);
            dra_device_configuration(&item.device_configuration, &item_path, false, errs);
        }
    }
    if let Some(selector) = allocation.node_selector.as_deref() {
        errs.append(dra_node_selector(selector, &path.child("nodeSelector")));
    }
}

/// `corevalidation.ValidateNodeSelector(selector, false, path)`: the node
/// selector of a slice, a device or an allocation is a required node
/// affinity, so label values are checked too.
fn dra_node_selector(selector: &rk_api_core::NodeSelector, path: &FieldPath) -> ErrorList {
    rk_api_core::validation::validate_node_selector(selector, true, path)
}

/// `validateSkipNodeOperations`: `NodePrepareResources` may only be skipped
/// together with `NodeUnprepareResources` (or everything, `*`).
pub(super) fn dra_skip_node_operations(
    operations: &[String],
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let has = |operation: &str| operations.iter().any(|o| o == operation);
    if has(crate::dra::SKIP_NODE_PREPARE)
        && !has(crate::dra::SKIP_NODE_UNPREPARE)
        && !has(crate::dra::SKIP_NODE_ALL)
    {
        errs.push(FieldError::invalid(
            path,
            BadValue::string_list(Some(operations)),
            "NodePrepareResources cannot be skipped unless NodeUnprepareResources is also skipped",
        ));
    }
    // Declarative upstream (`+k8s:listType=set`, `+k8s:enum`).
    dra_unique(operations.iter().map(String::as_str), path, errs);
    for (i, operation) in operations.iter().enumerate() {
        if !DRA_SKIP_NODE_OPERATIONS.contains(&operation.as_str()) {
            errs.push(FieldError::not_supported(
                &path.index(i),
                operation,
                &DRA_SKIP_NODE_OPERATIONS,
            ));
        }
    }
}

/// `symbolsForSkipNodeOperation`, in the sorted order the error lists them.
const DRA_SKIP_NODE_OPERATIONS: [&str; 3] = [
    crate::dra::SKIP_NODE_ALL,
    crate::dra::SKIP_NODE_PREPARE,
    crate::dra::SKIP_NODE_UNPREPARE,
];

/// `metav1validation.IsValidConditionReason`
/// (`[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?`).
fn is_condition_reason(reason: &str) -> bool {
    let bytes = reason.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    matches!(bytes.first(), Some(b) if b.is_ascii_alphabetic())
        && bytes.iter().all(|b| word(b) || matches!(b, b',' | b':'))
        && (bytes.len() == 1 || bytes.last().is_some_and(word))
}

/// `metav1validation.ValidateConditions`: condition types are unique, and
/// every condition has a qualified-name `type`, a `status` of `True` /
/// `False` / `Unknown`, a non-negative `observedGeneration`, a
/// `lastTransitionTime`, a CamelCase-like `reason` of at most 1024 bytes and
/// a `message` of at most 32 KiB.
pub(super) fn dra_conditions(
    conditions: &[rk_api_meta::Condition],
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let mut seen = BTreeSet::new();
    for (i, condition) in conditions.iter().enumerate() {
        let item_path = path.index(i);
        if !seen.insert(condition.type_.as_str()) {
            errs.push(FieldError::duplicate(&item_path, condition.type_.as_str()));
        }
        let type_path = item_path.child("type");
        if condition.type_.is_empty() {
            errs.push(FieldError::required(&type_path, "is required"));
        } else {
            errs.append(validate_label_name(&condition.type_, &type_path));
        }
        let status = condition.status.as_str();
        if status.is_empty() {
            errs.push(FieldError::required(&item_path.child("status"), ""));
        } else if !matches!(status, "True" | "False" | "Unknown") {
            errs.push(FieldError::not_supported(
                &item_path.child("status"),
                status,
                &["False", "True", "Unknown"],
            ));
        }
        if condition.observed_generation < 0 {
            errs.push(FieldError::invalid(
                &item_path.child("observedGeneration"),
                condition.observed_generation,
                "must be greater than or equal to zero",
            ));
        }
        if condition.last_transition_time.is_zero() {
            errs.push(FieldError::required(
                &item_path.child("lastTransitionTime"),
                "",
            ));
        }
        let reason_path = item_path.child("reason");
        if condition.reason.is_empty() {
            errs.push(FieldError::required(&reason_path, ""));
        } else {
            if !is_condition_reason(&condition.reason) {
                errs.push(FieldError::invalid(
                    &reason_path,
                    condition.reason.as_str(),
                    "a condition reason must start with alphabetic character, optionally followed by a string of alphanumeric characters or '_,:', and must end with an alphanumeric character or '_' (e.g. 'my_name',  or 'MY_NAME',  or 'MyName',  or 'ReasonA,ReasonB',  or 'ReasonA:ReasonB', regex used for validation is '[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?')",
                ));
            }
            if condition.reason.len() > CONDITION_REASON_MAX_LEN {
                errs.push(FieldError::too_long(
                    &reason_path,
                    dra_len(CONDITION_REASON_MAX_LEN),
                ));
            }
        }
        if condition.message.len() > CONDITION_MESSAGE_MAX_LEN {
            errs.push(FieldError::too_long(
                &item_path.child("message"),
                dra_len(CONDITION_MESSAGE_MAX_LEN),
            ));
        }
    }
}

/// `netutils.ParseIPSloppy` for an IPv4 literal: four decimal fields, where
/// (unlike the strict parser) leading zeros are accepted.
fn parse_ipv4_sloppy(s: &str) -> Option<std::net::Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut fields = s.split('.');
    for octet in &mut octets {
        let field = fields.next()?;
        if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Go's `dtoi` stops at 0xFFFFFF; anything above 255 is rejected.
        let value = field.bytes().try_fold(0u32, |n, b| {
            Some(n * 10 + u32::from(b - b'0')).filter(|n| *n <= 0xFF_FFFF)
        })?;
        *octet = u8::try_from(value).ok()?;
    }
    fields.next().is_none().then(|| octets.into())
}

/// The canonical form (`<ip>/<prefix length>`) of an "ifaddr"-style CIDR
/// value as `validation.IsValidInterfaceAddress` computes it, `None` when
/// `netutils.ParseCIDRSloppy` rejects the value. An IPv4-mapped IPv6 address
/// prints as IPv4, with a prefix length above 32 reduced by 96.
fn canonical_interface_address(value: &str) -> Option<String> {
    let (address, prefix) = value.split_once('/')?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Go's `dtoi`: leading zeros are fine, the value is capped.
    let prefix = prefix.bytes().try_fold(0u32, |n, b| {
        Some(n * 10 + u32::from(b - b'0')).filter(|n| *n <= 0xFF_FFFF)
    })?;
    if let Some(v4) = parse_ipv4_sloppy(address) {
        return (prefix <= 32).then(|| format!("{v4}/{prefix}"));
    }
    // A zone is not part of a CIDR value.
    let v6: std::net::Ipv6Addr = address.parse().ok()?;
    if prefix > 128 {
        return None;
    }
    Some(match v6.to_ipv4_mapped() {
        Some(v4) if prefix > 32 => format!("{v4}/{}", i64::from(prefix) - 96),
        Some(v4) => format!("{v4}/{prefix}"),
        None => format!("{v6}/{prefix}"),
    })
}

/// `validation.IsValidInterfaceAddress`: a complete IP address with its
/// subnet length (`10.9.8.7/24`), in canonical form.
fn dra_interface_address(value: &str, path: &FieldPath, errs: &mut ErrorList) {
    match canonical_interface_address(value) {
        None => errs.push(FieldError::invalid(
            path,
            value,
            "must be a valid address in CIDR form, (e.g. 10.9.8.7/24 or 2001:db8::1/64)",
        )),
        Some(canonical) if canonical != value => errs.push(FieldError::invalid(
            path,
            value,
            format!("must be in canonical form ({canonical:?})"),
        )),
        Some(_) => {}
    }
}

/// `validateDeviceStatus`: a well-formed device that the claim's allocation
/// actually contains, with bounded, well-formed conditions
/// ([`dra_conditions`]), bounded data, and network data whose `ips` are
/// unique canonical interface addresses ([`dra_interface_address`]).
fn dra_device_status(
    device: &rk_api_resource::AllocatedDeviceStatus,
    path: &FieldPath,
    allocated: &BTreeSet<(&str, &str, &str, Option<&str>)>,
    errs: &mut ErrorList,
) {
    let share_id = device.share_id.as_deref();
    dra_driver_name(&device.driver, &path.child("driver"), errs);
    dra_pool_name(&device.pool, &path.child("pool"), errs);
    errs.append(validate_dns1123_label(
        &device.device,
        &path.child("device"),
    ));
    if let Some(share_id) = share_id {
        dra_share_id(share_id, &path.child("shareID"), errs);
    }
    let id = (
        device.driver.as_str(),
        device.pool.as_str(),
        device.device.as_str(),
        share_id,
    );
    if !allocated.contains(&id) {
        errs.push(FieldError::invalid(
            path,
            dra_shared_device_id(&device.driver, &device.pool, &device.device, share_id),
            "must be an allocated device in the claim",
        ));
    }
    let conditions = device.conditions.as_deref().unwrap_or_default();
    if conditions.len() > DRA_DEVICE_STATUS_CONDITIONS_MAX {
        errs.push(FieldError::too_many(
            &path.child("conditions"),
            dra_len(conditions.len()),
            dra_len(DRA_DEVICE_STATUS_CONDITIONS_MAX),
        ));
    }
    dra_conditions(conditions, &path.child("conditions"), errs);
    if let Some(data) = device.data.as_ref() {
        if data.raw().is_some_and(|raw| !raw.is_empty()) {
            dra_raw_extension(
                data,
                &path.child("data"),
                false,
                DRA_DEVICE_STATUS_DATA_MAX_LEN,
                errs,
            );
        }
    }
    if let Some(network) = device.network_data.as_deref() {
        let network_path = path.child("networkData");
        if network.interface_name.len() > DRA_NETWORK_INTERFACE_NAME_MAX_LEN {
            errs.push(FieldError::too_long(
                &network_path.child("interfaceName"),
                dra_len(DRA_NETWORK_INTERFACE_NAME_MAX_LEN),
            ));
        }
        if network.hardware_address.len() > DRA_NETWORK_HARDWARE_ADDRESS_MAX_LEN {
            errs.push(FieldError::too_long(
                &network_path.child("hardwareAddress"),
                dra_len(DRA_NETWORK_HARDWARE_ADDRESS_MAX_LEN),
            ));
        }
        let ips_path = network_path.child("ips");
        if dra_fits(
            network.ips.len(),
            Some(DRA_NETWORK_IPS_MAX),
            &ips_path,
            errs,
        ) {
            for (i, ip) in network.ips.iter().enumerate() {
                dra_interface_address(ip, &ips_path.index(i), errs);
            }
            dra_unique(network.ips.iter(), &ips_path, errs);
        }
    }
}

/// `ValidateResourceClaim` (create): object metadata and the device claim
/// (see [`dra_device_claim`]).
pub fn validate_resource_claim(claim: &ResourceClaim) -> ErrorList {
    let mut errs = validate_object_meta(
        &claim.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    dra_device_claim(
        &claim.spec.devices,
        None,
        &FieldPath::new("spec").child("devices"),
        &mut errs,
    );
    errs
}

/// `ValidateResourceClaimUpdate` (main UPDATE): the object metadata is
/// validated in full (`ValidateObjectMeta`, e.g. the finalizers a PUT sets)
/// and as an update; `spec` is immutable and, as upstream, the stored spec
/// is not validated again.
pub fn validate_resource_claim_update(new: &ResourceClaim, old: &ResourceClaim) -> ErrorList {
    let meta_path = FieldPath::new("metadata");
    let mut errs = validate_object_meta(&new.metadata, true, name_is_dns_subdomain, &meta_path);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &meta_path,
    ));
    if new.spec != old.spec {
        errs.push(FieldError::immutable(&FieldPath::new("spec"), ""));
    }
    errs
}

/// `ValidateResourceClaimStatusUpdate` (`/status`):
///
/// - `status.reservedFor` is a set of at most 256 consumers keyed by `uid`,
///   each with `resource`, `name` and `uid`; it requires an allocation, and
///   no consumer may be added while the claim is being deleted;
/// - `status.devices` is a set of well-formed statuses of allocated devices;
/// - a populated `status.allocation` is immutable (deallocate first); a new
///   allocation is validated by [`dra_allocation_result`], in particular every
///   result must reference a request (or `request/subrequest`) of the spec.
pub fn validate_resource_claim_status_update(
    new: &ResourceClaim,
    old: &ResourceClaim,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let names = DraRequestNames::gather(&new.spec.devices);
    let status = &new.status;
    let status_path = FieldPath::new("status");
    let alloc_path = status_path.child("allocation");
    let reserved_path = status_path.child("reservedFor");
    let devices_path = status_path.child("devices");

    if dra_fits(
        status.reserved_for.len(),
        Some(DRA_RESERVED_FOR_MAX),
        &reserved_path,
        &mut errs,
    ) {
        for (i, consumer) in status.reserved_for.iter().enumerate() {
            let consumer_path = reserved_path.index(i);
            if consumer.resource.is_empty() {
                errs.push(FieldError::required(&consumer_path.child("resource"), ""));
            }
            if consumer.name.is_empty() {
                errs.push(FieldError::required(&consumer_path.child("name"), ""));
            }
            if consumer.uid.is_empty() {
                errs.push(FieldError::required(&consumer_path.child("uid"), ""));
            }
        }
        dra_unique(
            status.reserved_for.iter().map(|c| c.uid.as_str()),
            &reserved_path,
            &mut errs,
        );
    }

    let allocated: BTreeSet<(&str, &str, &str, Option<&str>)> = status
        .allocation
        .as_deref()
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
        .collect();
    for (i, device) in status.devices.iter().enumerate() {
        dra_device_status(device, &devices_path.index(i), &allocated, &mut errs);
    }
    dra_unique(
        status
            .devices
            .iter()
            .map(|d| dra_shared_device_id(&d.driver, &d.pool, &d.device, d.share_id.as_deref())),
        &devices_path,
        &mut errs,
    );

    if !status.reserved_for.is_empty() {
        let deleting =
            new.metadata.deletion_timestamp.is_some() || old.metadata.deletion_timestamp.is_some();
        if status.allocation.is_none() {
            errs.push(FieldError::forbidden(
                &reserved_path,
                "may not be specified when `allocated` is not set",
            ));
        } else if deleting
            && status
                .reserved_for
                .iter()
                .any(|c| !old.status.reserved_for.contains(c))
        {
            // Consumers may be removed while the claim is being deallocated,
            // but not added.
            errs.push(FieldError::forbidden(
                &reserved_path,
                "new entries may not be added while `deallocationRequested` or `deletionTimestamp` are set",
            ));
        }
    }

    match (
        old.status.allocation.as_deref(),
        status.allocation.as_deref(),
    ) {
        (Some(old_allocation), Some(allocation)) => {
            // Unmodified results are not validated again (validation of new
            // results is tighter than what stored ones had to pass).
            if old_allocation != allocation {
                errs.push(FieldError::immutable(&alloc_path, ""));
            }
        }
        (None, Some(allocation)) => {
            dra_allocation_result(allocation, &alloc_path, &names, &mut errs);
        }
        (_, None) => {}
    }

    errs
}

/// `corevalidation.ValidateTemplateObjectMeta`: the metadata of the claims a
/// template stamps out carries labels and annotations only; every other
/// `ObjectMeta` field that is set is `Forbidden` ("cannot be set"), in the
/// order of the Go struct.
fn dra_template_object_meta(meta: &ObjectMeta, path: &FieldPath, errs: &mut ErrorList) {
    errs.append(validate_annotations(
        meta.annotations.as_ref(),
        &path.child("annotations"),
    ));
    errs.append(validate_labels(meta.labels.as_ref(), &path.child("labels")));
    // `validateFieldAllowList`: the field name with a lower-cased first
    // letter (so `UID` is `uID`).
    let set = [
        ("name", !meta.name.is_empty()),
        ("generateName", !meta.generate_name.is_empty()),
        ("namespace", !meta.namespace.is_empty()),
        ("selfLink", !meta.self_link.is_empty()),
        ("uID", !meta.uid.is_empty()),
        ("resourceVersion", !meta.resource_version.is_empty()),
        ("generation", meta.generation != 0),
        ("creationTimestamp", !meta.creation_timestamp.is_zero()),
        ("deletionTimestamp", meta.deletion_timestamp.is_some()),
        (
            "deletionGracePeriodSeconds",
            meta.deletion_grace_period_seconds.is_some(),
        ),
        ("ownerReferences", !meta.owner_references.is_empty()),
        ("finalizers", !meta.finalizers.is_empty()),
        ("managedFields", !meta.managed_fields.is_empty()),
    ];
    for (field, is_set) in set {
        if is_set {
            errs.push(FieldError::forbidden(&path.child(field), "cannot be set"));
        }
    }
}

/// `ValidateResourceClaimTemplate` (create): object metadata, the template's
/// metadata allow-list ([`dra_template_object_meta`]) and the embedded claim
/// spec at `spec.spec`.
pub fn validate_resource_claim_template(template: &ResourceClaimTemplate) -> ErrorList {
    dra_claim_template(template, None)
}

/// `validateResourceClaimTemplate`; `old` is the stored template on update.
fn dra_claim_template(
    template: &ResourceClaimTemplate,
    old: Option<&ResourceClaimTemplate>,
) -> ErrorList {
    let mut errs = validate_object_meta(
        &template.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    let spec_path = FieldPath::new("spec");
    dra_template_object_meta(
        &template.spec.metadata,
        &spec_path.child("metadata"),
        &mut errs,
    );
    dra_device_claim(
        &template.spec.spec.devices,
        old.map(|o| &o.spec.spec.devices),
        &spec_path.child("spec").child("devices"),
        &mut errs,
    );
    errs
}

/// `resourceClaimTemplateStrategy.ValidateUpdate`: the whole template is
/// validated again (`ValidateResourceClaimTemplate`), then
/// `ValidateResourceClaimTemplateUpdate`: `spec` is immutable.
pub fn validate_resource_claim_template_update(
    new: &ResourceClaimTemplate,
    old: &ResourceClaimTemplate,
) -> ErrorList {
    let mut errs = dra_claim_template(new, Some(old));
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    ));
    if new.spec != old.spec {
        errs.push(FieldError::immutable(&FieldPath::new("spec"), ""));
    }
    errs
}

/// `v1helper.IsExtendedResourceName`.
fn dra_is_extended_resource_name(name: &str) -> bool {
    let native = !name.contains('/') || name.contains("kubernetes.io/");
    !native
        && !name.starts_with("requests.")
        && is_qualified_name(&format!("requests.{name}")).is_empty()
}

/// `validateDeviceClassSpec`: bounded selectors and opaque configuration and
/// a well-formed `extendedResourceName`. Selectors / configuration an update
/// leaves untouched are "stored" and exempt from the length limits.
fn dra_device_class_spec(
    spec: &rk_api_resource::DeviceClassSpec,
    old: Option<&rk_api_resource::DeviceClassSpec>,
    errs: &mut ErrorList,
) {
    let path = FieldPath::new("spec");
    let stored_selectors = old.is_some_and(|o| o.selectors == spec.selectors);
    dra_selectors(
        &spec.selectors,
        &path.child("selectors"),
        stored_selectors,
        errs,
    );
    let stored_config = old.is_some_and(|o| o.config == spec.config);
    let config_path = path.child("config");
    if dra_fits(
        spec.config.len(),
        Some(DRA_DEVICE_CONFIG_MAX),
        &config_path,
        errs,
    ) {
        for (i, config) in spec.config.iter().enumerate() {
            dra_device_configuration(
                &config.device_configuration,
                &config_path.index(i),
                stored_config,
                errs,
            );
        }
    }
    if let Some(name) = spec.extended_resource_name.as_deref() {
        if !dra_is_extended_resource_name(name) {
            errs.push(FieldError::invalid(
                &path.child("extendedResourceName"),
                name,
                "must be a valid extended resource name",
            ));
        }
    }
    dra_capacity_requirements(
        spec.extended_resource_request
            .as_deref()
            .and_then(|r| r.capacity.as_deref()),
        old.and_then(|o| o.extended_resource_request.as_deref())
            .and_then(|r| r.capacity.as_deref()),
        &path.child("extendedResourceRequest").child("capacity"),
        errs,
    );
}

/// `ValidateDeviceClass` (create).
pub fn validate_device_class(class: &DeviceClass) -> ErrorList {
    let mut errs = validate_object_meta(
        &class.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    dra_device_class_spec(&class.spec, None, &mut errs);
    errs
}

/// `ValidateDeviceClassUpdate`: the object metadata is validated in full
/// (`ValidateObjectMeta`) and as an update; the spec is mutable and
/// validated again.
pub fn validate_device_class_update(new: &DeviceClass, old: &DeviceClass) -> ErrorList {
    let meta_path = FieldPath::new("metadata");
    let mut errs = validate_object_meta(&new.metadata, false, name_is_dns_subdomain, &meta_path);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &meta_path,
    ));
    dra_device_class_spec(&new.spec, Some(&old.spec), &mut errs);
    errs
}

/// `resource.DeviceTaintRuleStatusMaxConditions`.
pub const DEVICE_TAINT_RULE_STATUS_MAX_CONDITIONS: usize = 8;

/// `validateDeviceTaintSelector`: each set criterion must be a valid
/// driver, pool or device (DNS label) name. A missing selector (which
/// matches no device) is valid.
fn dra_device_taint_selector(
    selector: Option<&rk_api_resource::DeviceTaintSelector>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let Some(selector) = selector else {
        return;
    };
    // `all` is unset or true, and forbids every other member.
    if let Some(all) = selector.all {
        for (name, set) in [
            ("driver", selector.driver.is_some()),
            ("pool", selector.pool.is_some()),
            ("device", selector.device.is_some()),
        ] {
            if set {
                errs.push(FieldError::forbidden(
                    &path.child(name),
                    "may not be set when all is set",
                ));
            }
        }
        if !all {
            errs.push(FieldError::invalid(
                &path.child("all"),
                all,
                "must not be equal to false",
            ));
        }
    }
    if let Some(driver) = selector.driver.as_deref() {
        dra_driver_name(driver, &path.child("driver"), errs);
    }
    if let Some(pool) = selector.pool.as_deref() {
        dra_pool_name(pool, &path.child("pool"), errs);
    }
    if let Some(device) = selector.device.as_deref() {
        errs.append(validate_dns1123_label(device, &path.child("device")));
    }
}

/// `validateDeviceTaintRuleSpec`: the selector, and the taint (its
/// `effect` only when new or changed, like upstream `validateDeviceTaint`
/// with an old taint).
fn dra_device_taint_rule_spec(
    spec: &rk_api_resource::DeviceTaintRuleSpec,
    old: Option<&rk_api_resource::DeviceTaintRuleSpec>,
    errs: &mut ErrorList,
) {
    let path = FieldPath::new("spec");
    dra_device_taint_selector(
        spec.device_selector.as_deref(),
        &path.child("deviceSelector"),
        errs,
    );
    let taint_path = path.child("taint");
    let taint = &spec.taint;
    if old.is_some_and(|o| o.taint.effect == taint.effect) {
        // Unchanged effect: only `key` / `value` are validated again.
        errs.append(validate_label_name(&taint.key, &taint_path.child("key")));
        let value = taint.value.as_str();
        if !value.is_empty() {
            errs.append(invalid_each(
                &taint_path.child("value"),
                value,
                is_valid_label_value(value),
            ));
        }
    } else {
        dra_device_taint(taint, &taint_path, errs);
    }
}

/// `ValidateDeviceTaintRule` (create): DNS-subdomain name, then the spec.
pub fn validate_device_taint_rule(rule: &DeviceTaintRule) -> ErrorList {
    let mut errs = validate_object_meta(
        &rule.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    dra_device_taint_rule_spec(&rule.spec, None, &mut errs);
    errs
}

/// `ValidateDeviceTaintRuleUpdate`: `ValidateObjectMetaUpdate`, then the
/// (mutable) spec against the stored one.
pub fn validate_device_taint_rule_update(
    new: &DeviceTaintRule,
    old: &DeviceTaintRule,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    dra_device_taint_rule_spec(&new.spec, Some(&old.spec), &mut errs);
    errs
}

/// `ValidateDeviceTaintRuleStatusUpdate`: `ValidateObjectMetaUpdate`,
/// `metav1validation.ValidateConditions` and at most
/// [`DEVICE_TAINT_RULE_STATUS_MAX_CONDITIONS`] conditions.
pub fn validate_device_taint_rule_status_update(
    new: &DeviceTaintRule,
    old: &DeviceTaintRule,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let conditions_path = FieldPath::new("status").child("conditions");
    dra_conditions(&new.status.conditions, &conditions_path, &mut errs);
    let n = new.status.conditions.len();
    if n > DEVICE_TAINT_RULE_STATUS_MAX_CONDITIONS {
        errs.push(FieldError::too_many(
            &conditions_path,
            dra_len(n),
            dra_len(DEVICE_TAINT_RULE_STATUS_MAX_CONDITIONS),
        ));
    }
    errs
}

mod slice;
pub use slice::*;

pub mod v1beta2;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value
)]
mod tests;
