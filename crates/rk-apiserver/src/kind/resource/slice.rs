//! `ResourceSlice` validation (`validateResourceSliceSpec`).

use super::*;

/// Upstream `semverRe`: the semver.org 2.0.0 grammar (no `v` prefix, no
/// leading zeros in numeric identifiers), with numbers of at most 18 digits so
/// that they fit an `int64`.
fn dra_is_semver(version: &str) -> bool {
    let (rest, build) = match version.split_once('+') {
        Some((rest, build)) => (rest, Some(build)),
        None => (version, None),
    };
    let (core, prerelease) = match rest.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (rest, None),
    };
    let numeric = |s: &str| {
        (1..=18).contains(&s.len())
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0'))
    };
    let identifier =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let prerelease_identifier =
        |s: &str| identifier(s) && (numeric(s) || s.bytes().any(|b| !b.is_ascii_digit()));
    core.split('.').count() == 3
        && core.split('.').all(numeric)
        && prerelease.is_none_or(|p| p.split('.').all(prerelease_identifier))
        && build.is_none_or(|b| b.split('.').all(identifier))
}

/// `validateDeviceAttributeVersionValue`.
fn dra_version_value(version: &str, path: &FieldPath, errs: &mut ErrorList) {
    if !dra_is_semver(version) {
        errs.push(FieldError::invalid(
            path,
            version,
            "must be a string compatible with semver.org spec 2.0.0",
        ));
    }
    if version.len() > DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN {
        errs.push(FieldError::too_long(
            path,
            dra_len(DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN),
        ));
    }
}

/// `validateDeviceAttributeStringValue`.
fn dra_string_value(value: &str, path: &FieldPath, errs: &mut ErrorList) {
    if value.len() > DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN {
        errs.push(FieldError::too_long(
            path,
            dra_len(DRA_DEVICE_ATTRIBUTE_VALUE_MAX_LEN),
        ));
    }
}

/// `validateDeviceAttribute`: exactly one value, strings and versions bounded
/// and versions semver. (An empty list is indistinguishable from an absent
/// one here and counts as absent.)
fn dra_device_attribute(
    attribute: &rk_api_resource::DeviceAttribute,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let mut values = usize::from(attribute.bool.is_some())
        + usize::from(attribute.int.is_some())
        + usize::from(!attribute.bools.is_empty())
        + usize::from(!attribute.ints.is_empty());
    if let Some(value) = attribute.string.as_deref() {
        values += 1;
        dra_string_value(value, &path.child("string"), errs);
    }
    if let Some(version) = attribute.version.as_deref() {
        values += 1;
        dra_version_value(version, &path.child("version"), errs);
    }
    if !attribute.strings.is_empty() {
        values += 1;
        let strings_path = path.child("strings");
        for (i, value) in attribute.strings.iter().enumerate() {
            dra_string_value(value, &strings_path.index(i), errs);
        }
    }
    if !attribute.versions.is_empty() {
        values += 1;
        let versions_path = path.child("versions");
        for (i, version) in attribute.versions.iter().enumerate() {
            dra_version_value(version, &versions_path.index(i), errs);
        }
    }
    if values != 1 {
        errs.push(FieldError::invalid(
            path,
            "",
            "exactly one value must be specified",
        ));
    }
}

/// `validateDeviceTaint` (a new or changed taint).
pub(in crate::kind) fn dra_device_taint(
    taint: &rk_api_resource::DeviceTaint,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    errs.append(validate_label_name(&taint.key, &path.child("key")));
    let value = taint.value.as_str();
    if !value.is_empty() {
        errs.append(invalid_each(
            &path.child("value"),
            value,
            is_valid_label_value(value),
        ));
    }
    let effect = taint.effect.as_str();
    if effect.is_empty() {
        errs.push(FieldError::required(&path.child("effect"), ""));
    } else if !DRA_TAINT_EFFECTS.contains(&effect) {
        errs.push(FieldError::not_supported(
            &path.child("effect"),
            effect,
            &DRA_TAINT_EFFECTS,
        ));
    }
}

/// `validateCounterSet` / `validateDeviceCounterConsumption`: a DNS-label
/// name at `name_field` and a non-empty, bounded map of DNS-label counters.
fn dra_counters<C>(
    name: &str,
    name_field: &str,
    counters: Option<&BTreeMap<String, C>>,
    max: usize,
    path: &FieldPath,
    check: impl Fn(&C, &FieldPath, &mut ErrorList),
    errs: &mut ErrorList,
) {
    let name_path = path.child(name_field);
    if name.is_empty() {
        errs.push(FieldError::required(&name_path, ""));
    } else {
        errs.append(validate_dns1123_label(name, &name_path));
    }
    let counters_path = path.child("counters");
    let Some(counters) = counters.filter(|c| !c.is_empty()) else {
        errs.push(FieldError::required(&counters_path, ""));
        return;
    };
    if dra_fits(counters.len(), Some(max), &counters_path, errs) {
        for (key, counter) in counters {
            errs.append(validate_dns1123_label(key, &counters_path));
            check(counter, &counters_path.key(&dra_map_key(key)), errs);
        }
    }
}

/// `validateDeviceCounterRequirement` and the generated rules: exactly one of
/// `value` (not negative) and `valueFrom` (a device capacity).
fn dra_counter_requirement(
    counter: &rk_api_resource::CounterRequirement,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    dra_exactly_one(
        &[
            ("value", counter.value.is_some()),
            ("valueFrom", counter.value_from.is_some()),
        ],
        path,
        errs,
    );
    if let Some(value) = &counter.value {
        dra_min_zero(value, &path.child("value"), errs);
    }
    if let Some(from) = counter.value_from.as_deref() {
        let name_path = path.child("valueFrom").child("capacityName");
        if from.capacity_name.is_empty() {
            errs.push(FieldError::required(&name_path, ""));
        } else {
            dra_qualified_name(&from.capacity_name, &name_path, errs);
        }
    }
}

/// The generated `validate.Union`: exactly one member is set.
fn dra_exactly_one(members: &[(&str, bool)], path: &FieldPath, errs: &mut ErrorList) {
    let names = |only_set: bool| {
        members
            .iter()
            .filter(|(_, set)| *set || !only_set)
            .map(|(name, _)| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match members.iter().filter(|(_, set)| *set).count() {
        0 => errs.push(FieldError::invalid(
            path,
            "",
            format!("must specify one of: {}", names(false)),
        )),
        1 => {}
        _ => errs.push(FieldError::invalid(
            path,
            format!("{{{}}}", names(true)),
            format!("must specify exactly one of: {}", names(false)),
        )),
    }
}

/// `validateNodeAllocatableResources`: node resources a device consumes, each
/// mapped from the device (or one of its capacities) or added as overhead.
fn dra_node_allocatable_resources(
    device: &rk_api_resource::Device,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    for (name, item) in device.node_allocatable_resources.iter().flatten() {
        let item_path = path.key(name);
        if !(matches!(name.as_str(), "cpu" | "memory" | "ephemeral-storage")
            || name.starts_with("hugepages-"))
        {
            errs.push(FieldError::invalid(
                &item_path,
                name.as_str(),
                "must be a node allocatable resource name",
            ));
        }
        if item.mapping.is_none() && item.overhead.is_none() {
            errs.push(FieldError::required(
                &item_path,
                "at least one of mapping or overhead must be set",
            ));
        }
        if let Some(mapping) = item.mapping.as_deref() {
            dra_node_allocatable_mapping(
                mapping,
                device.capacity.as_ref(),
                &item_path.child("mapping"),
                errs,
            );
        }
        let Some(overhead) = item.overhead.as_deref() else {
            continue;
        };
        let overhead_path = item_path.child("overhead");
        if overhead.per_pod.is_none() && overhead.per_container.is_none() {
            errs.push(FieldError::invalid(
                &overhead_path,
                "",
                "at least one of perPod or perContainer must be set",
            ));
        }
        for (field, quantity) in [
            ("perPod", &overhead.per_pod),
            ("perContainer", &overhead.per_container),
        ] {
            if let Some(q) = quantity.as_ref().filter(|q| dra_quantity_sign(q).is_lt()) {
                errs.push(FieldError::invalid(
                    &overhead_path.child(field),
                    q.as_str(),
                    "must be non-negative",
                ));
            }
        }
    }
}

/// `validateNodeAllocatableMapping`.
fn dra_node_allocatable_mapping(
    mapping: &rk_api_resource::NodeAllocatableMapping,
    capacities: Option<&BTreeMap<String, rk_api_resource::DeviceCapacity>>,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    dra_exactly_one(
        &[
            ("capacityKey", mapping.capacity_key.is_some()),
            ("deviceMultiplier", mapping.device_multiplier.is_some()),
        ],
        path,
        errs,
    );
    let positive = |quantity: &Quantity, field: &str, errs: &mut ErrorList| {
        if dra_quantity_sign(quantity).is_le() {
            errs.push(FieldError::invalid(
                &path.child(field),
                quantity.as_str(),
                "must be positive",
            ));
        }
    };
    if let Some(key) = mapping.capacity_key.as_deref() {
        let key_path = path.child("capacityKey");
        let before = errs.len();
        if key.is_empty() {
            errs.push(FieldError::invalid(
                &key_path,
                "",
                "capacityKey must not be an empty string",
            ));
        } else {
            dra_qualified_name(key, &key_path, errs);
        }
        if errs.len() == before && !capacities.is_some_and(|c| c.contains_key(key)) {
            errs.push(FieldError::not_found(&key_path, key));
        }
        match &mapping.capacity_multiplier {
            None => errs.push(FieldError::required(
                &path.child("capacityMultiplier"),
                "capacityMultiplier is required when capacityKey is set",
            )),
            Some(multiplier) => positive(multiplier, "capacityMultiplier", errs),
        }
    } else if mapping.capacity_multiplier.is_some() {
        errs.push(FieldError::required(
            &path.child("capacityKey"),
            "capacityKey is required when capacityMultiplier is set",
        ));
    }
    if let Some(multiplier) = &mapping.device_multiplier {
        positive(multiplier, "deviceMultiplier", errs);
    }
}

/// `Quantity.Sign()`.
pub(in crate::kind) fn dra_quantity_sign(q: &Quantity) -> core::cmp::Ordering {
    q.cmp(&Quantity::default())
}

/// `isFractionalQuantity`: the value has sub-integer precision.
fn dra_quantity_is_fractional(q: &Quantity) -> bool {
    match q.as_nanos_i128() {
        Some(nanos) => nanos % 1_000_000_000 != 0,
        // Beyond the `i128` nano range only the canonical text tells.
        None => q.as_str().ends_with(['m', 'u', 'n']) || q.as_str().contains("e-"),
    }
}

/// `Quantity.MilliValue()` when the quantity is exactly that many
/// milli-units (`q.Cmp(*NewMilliQuantity(q.MilliValue(), q.Format)) == 0`).
fn dra_quantity_exact_milli(q: &Quantity) -> Option<i64> {
    let nanos = q.as_nanos_i128()?;
    (nanos % 1_000_000 == 0)
        .then(|| i64::try_from(nanos / 1_000_000).ok())
        .flatten()
}

/// Bounded canonical numeric key `(sign, trimmed_significant_digits, scale)`
/// for `ResourceSlice` `validValues` uniqueness.
///
/// Represents `sign * digits * 10^scale` (with zero canonicalized to
/// `(0, "", 0)`), preserving exact numeric equality (`1 == 1.0 == 1000m`,
/// `1k == 1000`, `-0 == 0`, `1Gi == 1073741824`, `1e1000000000 == 10e999999999`)
/// in `O(input_len)` time and memory without zero-expanding large exponents.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(in crate::kind) struct DraQuantityKey {
    /// `-1` for negative, `0` for zero, `1` for positive.
    sign: i8,
    /// Significant ASCII decimal digits with leading and trailing `'0'` stripped
    /// (empty iff `sign == 0`).
    digits: String,
    /// Power of 10 multiplying `digits` (`0` when `sign == 0`).
    scale: i64,
    /// Only populated when `Quantity::as_nanos_i128()` is `None` AND
    /// `!Quantity::display_is_exact()` (e.g. `1000E` whose display text drops
    /// the exponent past `E`), ensuring it never collides with `1`.
    opaque: Option<Quantity>,
}

impl DraQuantityKey {
    /// Maximum plain-decimal width emitted in duplicate diagnostics before
    /// switching to compact scientific notation so error strings stay bounded.
    const MAX_PLAIN_DISPLAY_LEN: usize = 64;

    pub(in crate::kind) fn from_quantity(q: &Quantity) -> Self {
        if let Some(nanos) = q.as_nanos_i128() {
            if nanos == 0 {
                return Self {
                    sign: 0,
                    digits: String::new(),
                    scale: 0,
                    opaque: None,
                };
            }
            let sign = if nanos < 0 { -1 } else { 1 };
            let raw = nanos.unsigned_abs().to_string();
            let trimmed = raw.trim_end_matches('0');
            let trailing = raw.len().saturating_sub(trimmed.len());
            let scale = -9 + i64::try_from(trailing).unwrap_or(0);
            return Self {
                sign,
                digits: trimmed.to_owned(),
                scale,
                opaque: None,
            };
        }
        if q.is_zero() {
            return Self {
                sign: 0,
                digits: String::new(),
                scale: 0,
                opaque: None,
            };
        }
        if !q.display_is_exact() {
            return Self {
                sign: 1,
                digits: String::new(),
                scale: 0,
                opaque: Some(q.clone()),
            };
        }
        let text = q.as_str();
        let (sign, body) = match text.strip_prefix('-') {
            Some(body) => (-1i8, body),
            None => (1i8, text.strip_prefix('+').unwrap_or(text)),
        };
        let split = body
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(body.len());
        let (number, suffix) = body.split_at(split);
        let (int_part, fraction) = number.split_once('.').unwrap_or((number, ""));
        let exponent: Option<i64> = match suffix {
            "" => Some(0),
            "n" => Some(-9),
            "u" => Some(-6),
            "m" => Some(-3),
            "k" => Some(3),
            "M" => Some(6),
            "G" => Some(9),
            "T" => Some(12),
            "P" => Some(15),
            "E" => Some(18),
            other => other.strip_prefix(['e', 'E']).and_then(|e| e.parse().ok()),
        };
        let Some(exponent) = exponent else {
            return Self {
                sign,
                digits: String::new(),
                scale: 0,
                opaque: Some(q.clone()),
            };
        };
        let mut combined = String::with_capacity(int_part.len() + fraction.len());
        combined.push_str(int_part);
        combined.push_str(fraction);
        let no_leading = combined.trim_start_matches('0');
        if no_leading.is_empty() {
            return Self {
                sign: 0,
                digits: String::new(),
                scale: 0,
                opaque: None,
            };
        }
        let trimmed = no_leading.trim_end_matches('0');
        let trailing = no_leading.len().saturating_sub(trimmed.len());
        let scale = exponent
            .saturating_sub(i64::try_from(fraction.len()).unwrap_or(i64::MAX))
            .saturating_add(i64::try_from(trailing).unwrap_or(0));
        Self {
            sign,
            digits: trimmed.to_owned(),
            scale,
            opaque: None,
        }
    }

    /// Bounded human-readable representation for `FieldError::duplicate`:
    /// emits plain decimal for ordinary values (matching upstream `1073741824`,
    /// `1000`, `1.5`, `-2`, `0`) and compact scientific notation when expanding
    /// zeros would exceed [`Self::MAX_PLAIN_DISPLAY_LEN`].
    pub(in crate::kind) fn display_bounded(&self, original: &Quantity) -> String {
        if self.opaque.is_some() {
            return original.as_str().to_owned();
        }
        if self.sign == 0 {
            return "0".to_owned();
        }
        let prefix = if self.sign < 0 { "-" } else { "" };
        if self.scale >= 0 {
            if let Ok(zeros) = usize::try_from(self.scale) {
                if self.digits.len().saturating_add(zeros) <= Self::MAX_PLAIN_DISPLAY_LEN {
                    return format!("{prefix}{}{}", self.digits, "0".repeat(zeros));
                }
            }
            return format!("{prefix}{}e{}", self.digits, self.scale);
        }
        if let Ok(places) = usize::try_from(self.scale.unsigned_abs()) {
            if self.digits.len().max(places + 1) <= Self::MAX_PLAIN_DISPLAY_LEN {
                let padded = format!("{:0>width$}", self.digits, width = places + 1);
                let (whole, fractional) = padded.split_at(padded.len() - places);
                return format!("{prefix}{whole}.{fractional}");
            }
        }
        format!("{prefix}{}e{}", self.digits, self.scale)
    }
}

/// `validateRequestPolicyValidValues`: ascending, at most ten unique options,
/// none above the capacity, and the default is one of them.
fn dra_request_policy_values(
    default: &Quantity,
    capacity: &Quantity,
    values: &[Quantity],
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    for (i, pair) in values.windows(2).enumerate() {
        if let [previous, next] = pair {
            if previous > next {
                errs.push(FieldError::invalid(
                    &path.index(i + 1),
                    next.as_str(),
                    "values must be sorted in ascending order",
                ));
            }
        }
    }
    let mut found_default = false;
    if dra_fits(
        values.len(),
        Some(DRA_REQUEST_POLICY_VALUES_MAX),
        path,
        errs,
    ) {
        let mut seen = BTreeSet::new();
        for (i, option) in values.iter().enumerate() {
            if option > capacity {
                errs.push(FieldError::invalid(
                    &path.index(i),
                    option.as_str(),
                    format!("option is larger than capacity value: {capacity}"),
                ));
            }
            found_default |= option == default;
            let key = DraQuantityKey::from_quantity(option);
            if !seen.insert(key.clone()) {
                errs.push(FieldError::duplicate(
                    &path.index(i),
                    key.display_bounded(option),
                ));
            }
        }
    }
    if !found_default {
        errs.push(FieldError::invalid(
            path,
            default.as_str(),
            "default value is not valid according to the requestPolicy",
        ));
    }
}

/// `validateRequestPolicyRange` (with `DRAFractionalCapacityRange` on): a
/// required `min`; `min`, `max` and the default ordered and within the
/// capacity; a positive `step` that fits the capacity once; and the default
/// and `max` a whole number of steps above `min` — in milli-units when any
/// bound is fractional (every bound must then be an exact milli value), in
/// whole units within `[0, MaxInt64]` otherwise.
#[allow(clippy::too_many_lines)]
fn dra_request_policy_range(
    default: &Quantity,
    capacity: &Quantity,
    range: &rk_api_resource::CapacityRequestPolicyRange,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let Some(min) = range.min.as_ref() else {
        errs.push(FieldError::required(
            &path.child("min"),
            "required when validRange is defined",
        ));
        return;
    };
    if min > capacity {
        errs.push(FieldError::invalid(
            &path.child("min"),
            min.as_str(),
            format!("min is larger than capacity value: {capacity}"),
        ));
    }
    if default < min {
        errs.push(FieldError::invalid(
            &path.child("default"),
            default.as_str(),
            format!("default is less than min: {min}"),
        ));
    }
    if let Some(max) = range.max.as_ref() {
        if min > max {
            errs.push(FieldError::invalid(
                &path.child("max"),
                min.as_str(),
                format!("min is larger than max: {max}"),
            ));
        }
        if max > capacity {
            errs.push(FieldError::invalid(
                &path.child("max"),
                max.as_str(),
                format!("max is larger than capacity value: {capacity}"),
            ));
        }
        if default > max {
            errs.push(FieldError::invalid(
                &path.child("default"),
                default.as_str(),
                format!("default is more than max: {max}"),
            ));
        }
    }
    let bounds = [
        ("default", Some(default)),
        ("min", Some(min)),
        ("max", range.max.as_ref()),
        ("step", range.step.as_ref()),
    ];
    let present = || bounds.iter().filter_map(|(name, q)| Some((*name, (*q)?)));
    let use_milli = present().any(|(_, q)| dra_quantity_is_fractional(q));
    if use_milli {
        let mut unsafe_value = false;
        for (name, q) in present() {
            if dra_quantity_exact_milli(q).is_none() {
                errs.push(FieldError::invalid(
                    &path.child(name),
                    q.as_str(),
                    "value cannot be represented as a milli value",
                ));
                unsafe_value = true;
            }
        }
        if unsafe_value {
            return;
        }
    }
    let Some(step) = range.step.as_ref() else {
        return;
    };
    let step_path = path.child("step");
    if dra_quantity_sign(step).is_le() {
        errs.push(FieldError::invalid(
            &step_path,
            step.as_str(),
            "must be greater than zero",
        ));
        return;
    }
    if let Some(added) = min.checked_add(step).filter(|added| added > capacity) {
        errs.push(FieldError::invalid(
            &step_path,
            step.as_str(),
            format!("one step {added} is larger than capacity value: {capacity}"),
        ));
    }
    // The whole-unit arithmetic reads `Quantity.Value()`, which only holds
    // in `[0, MaxInt64]` (`validateInt64Range`).
    let mut unsafe_value = false;
    if !use_milli {
        const MAX_INT64_NANOS: i128 = i64::MAX as i128 * 1_000_000_000;
        for (name, q) in present() {
            let detail = if dra_quantity_sign(q).is_lt() {
                "must be greater than or equal to 0"
            } else if q.as_nanos_i128().is_none_or(|n| n > MAX_INT64_NANOS) {
                "must not be larger than 9223372036854775807"
            } else {
                continue;
            };
            errs.push(FieldError::invalid(&path.child(name), q.as_str(), detail));
            unsafe_value = true;
        }
    }
    if unsafe_value {
        return;
    }
    let units = |q: &Quantity| {
        if use_milli {
            dra_quantity_exact_milli(q)
        } else {
            q.as_bytes_i64()
        }
        .map(i128::from)
    };
    let (Some(step_units), Some(min_units)) = (units(step), units(min)) else {
        return;
    };
    // `validateRequestPolicyRangeStep` for the default, then for `max`.
    for value in [Some(default), range.max.as_ref()].into_iter().flatten() {
        if units(value).is_some_and(|v| step_units != 0 && (v - min_units) % step_units != 0) {
            errs.push(FieldError::invalid(
                &step_path,
                value.as_str(),
                format!("value is not a multiple of a given step ({step}) from ({min})"),
            ));
        }
    }
}

/// `validateRequestPolicy` (a new or changed capacity of a device that
/// allows multiple allocations): at most one of `validValues` and
/// `validRange`, and whichever is set needs a `default` it admits.
fn dra_request_policy(
    capacity: &Quantity,
    policy: &rk_api_resource::CapacityRequestPolicy,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let range = policy.valid_range.as_deref();
    if !policy.valid_values.is_empty() && range.is_some() {
        errs.push(FieldError::forbidden(
            path,
            r#"exactly one policy can be specified, cannot specify "validValues" and "validRange" at the same time"#,
        ));
    } else if !policy.valid_values.is_empty() {
        match policy.default.as_ref() {
            None => errs.push(FieldError::required(
                &path.child("default"),
                "required when validValues is defined",
            )),
            Some(default) => dra_request_policy_values(
                default,
                capacity,
                &policy.valid_values,
                &path.child("validValues"),
                errs,
            ),
        }
    } else if let Some(range) = range {
        match policy.default.as_ref() {
            None => errs.push(FieldError::required(
                &path.child("default"),
                "required when validRange is defined",
            )),
            Some(default) => {
                dra_request_policy_range(default, capacity, range, &path.child("validRange"), errs);
            }
        }
    }
}

/// `truncateIfTooLong(key, attributeAndCapacityMaxKeyLength)`: the map key
/// of an attribute / capacity field path, cut in the middle when too long.
pub(in crate::kind) fn dra_map_key(key: &str) -> Cow<'_, str> {
    if key.len() <= DRA_ATTRIBUTE_KEY_MAX_LEN {
        return Cow::Borrowed(key);
    }
    let remaining = DRA_ATTRIBUTE_KEY_MAX_LEN - "...".len();
    // Upstream slices bytes; stay on character boundaries.
    let mut head = remaining.div_ceil(2);
    while !key.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = key.len() - remaining / 2;
    while !key.is_char_boundary(tail) {
        tail += 1;
    }
    Cow::Owned(format!(
        "{}...{}",
        key.get(..head).unwrap_or_default(),
        key.get(tail..).unwrap_or_default()
    ))
}

/// The attribute and capacity half of `validateDevice`: at most 32 entries
/// and 48 attribute values, qualified names, exactly one value per attribute,
/// and a `requestPolicy` only on a device that allows multiple allocations,
/// where it must be consistent ([`dra_request_policy`]). Capacities an update
/// leaves untouched are not validated again.
fn dra_device_attributes(device: &rk_api_resource::Device, path: &FieldPath, errs: &mut ErrorList) {
    let attributes = device.attributes.as_ref();
    let capacity = device.capacity.as_ref();
    let entries = attributes.map_or(0, BTreeMap::len) + capacity.map_or(0, BTreeMap::len);
    if entries > DRA_DEVICE_ATTRIBUTES_AND_CAPACITIES_MAX {
        errs.push(FieldError::invalid(
            path,
            dra_len(entries),
            format!(
                "the total number of attributes and capacities must not exceed {DRA_DEVICE_ATTRIBUTES_AND_CAPACITIES_MAX}"
            ),
        ));
    }
    // Every scalar counts once and every list item separately.
    let values: usize = attributes
        .into_iter()
        .flat_map(BTreeMap::values)
        .map(|a| (a.bools.len() + a.ints.len() + a.strings.len() + a.versions.len()).max(1))
        .sum();
    if values > DRA_DEVICE_ATTRIBUTE_VALUES_MAX {
        errs.push(FieldError::invalid(
            path,
            dra_len(values),
            format!(
                "the total number of attribute values must not exceed {DRA_DEVICE_ATTRIBUTE_VALUES_MAX}"
            ),
        ));
    }
    let attributes_path = path.child("attributes");
    for (name, attribute) in attributes.into_iter().flatten() {
        dra_qualified_name(name, &attributes_path, errs);
        dra_device_attribute(attribute, &attributes_path.key(&dra_map_key(name)), errs);
    }

    let capacity_path = path.child("capacity");
    let multi_allocatable = device.allow_multiple_allocations == Some(true);
    for (name, item) in capacity.into_iter().flatten() {
        dra_qualified_name(name, &capacity_path, errs);
        let Some(policy) = item.request_policy.as_deref() else {
            continue;
        };
        let policy_path = capacity_path.key(&dra_map_key(name)).child("requestPolicy");
        if multi_allocatable {
            dra_request_policy(&item.value, policy, &policy_path, errs);
        } else {
            errs.push(FieldError::forbidden(
                &policy_path,
                "allowMultipleAllocations must be true",
            ));
        }
    }
}

/// The single-term rule simplifies merging the selectors of devices that are
/// allocated from different slices.
fn dra_single_node_selector_term(
    selector: &rk_api_core::NodeSelector,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let terms = selector.node_selector_terms.as_deref().unwrap_or_default();
    if terms.len() != 1 {
        errs.push(FieldError::invalid(
            &path.child("nodeSelectorTerms"),
            BadValue::GoSyntax(format!("<{} terms>", terms.len())),
            "must have exactly one node selector term",
        ));
    }
}

/// The node-selection half of `validateDevice`: with
/// `perDeviceNodeSelection` exactly one of `nodeName`, `nodeSelector` (a
/// valid node selector, [`dra_node_selector`]) and `allNodes` is required,
/// without it none may be set.
fn dra_device_node_selection(
    device: &rk_api_resource::Device,
    per_device_node_selection: bool,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    if per_device_node_selection {
        const ONE_OF: &str = "exactly one of `nodeName`, `nodeSelector`, or `allNodes` is required when `perDeviceNodeSelection` is set to true in the ResourceSlice spec";
        let mut set: Vec<&str> = Vec::with_capacity(3);
        if let Some(node_name) = device.node_name.as_deref() {
            let node_name_path = path.child("nodeName");
            if node_name.is_empty() {
                errs.push(FieldError::invalid(
                    &node_name_path,
                    node_name,
                    "must not be empty",
                ));
            } else {
                set.push("`nodeName`");
                dra_node_name(node_name, &node_name_path, errs);
            }
        }
        if let Some(selector) = device.node_selector.as_deref() {
            set.push("`nodeSelector`");
            let selector_path = path.child("nodeSelector");
            errs.append(dra_node_selector(selector, &selector_path));
            dra_single_node_selector_term(selector, &selector_path, errs);
        }
        if let Some(all_nodes) = device.all_nodes {
            if all_nodes {
                set.push("`allNodes`");
            } else {
                errs.push(FieldError::invalid(
                    &path.child("allNodes"),
                    all_nodes,
                    "must be either unset or set to true",
                ));
            }
        }
        if set.is_empty() {
            errs.push(FieldError::required(path, ONE_OF));
        } else if set.len() > 1 {
            errs.push(FieldError::invalid(
                path,
                format!("{{{}}}", set.join(", ")),
                ONE_OF,
            ));
        }
    } else if device.node_name.is_some()
        || device.node_selector.is_some()
        || device.all_nodes.is_some()
    {
        errs.push(FieldError::invalid(
            path,
            BadValue::Null,
            "`nodeName`, `nodeSelector` and `allNodes` can only be set if `perDeviceNodeSelection` is set to true in the ResourceSlice spec",
        ));
    }
}

/// `validateDevice`: a DNS-label name, bounded and well-formed attributes,
/// capacities (validated again only when changed), taints (ditto) and counter
/// consumption, node selection consistent with `perDeviceNodeSelection`, and
/// binding conditions.
fn dra_device(device: &rk_api_resource::Device, path: &FieldPath, errs: &mut ErrorList) {
    errs.append(validate_dns1123_label(&device.name, &path.child("name")));

    dra_device_attributes(device, path, errs);

    let taints_path = path.child("taints");
    if dra_fits(
        device.taints.len(),
        Some(DRA_DEVICE_TAINTS_MAX),
        &taints_path,
        errs,
    ) {
        for (i, taint) in device.taints.iter().enumerate() {
            dra_device_taint(taint, &taints_path.index(i), errs);
        }
    }

    let consumes_path = path.child("consumesCounters");
    if dra_fits(
        device.consumes_counters.len(),
        Some(DRA_SLICE_CONSUMPTIONS_PER_DEVICE_MAX),
        &consumes_path,
        errs,
    ) {
        for (i, consumption) in device.consumes_counters.iter().enumerate() {
            dra_counters(
                &consumption.counter_set,
                "counterSet",
                consumption.counters.as_ref(),
                DRA_SLICE_COUNTERS_PER_CONSUMPTION_MAX,
                &consumes_path.index(i),
                dra_counter_requirement,
                errs,
            );
        }
        dra_unique(
            device
                .consumes_counters
                .iter()
                .map(|c| c.counter_set.as_str()),
            &consumes_path,
            errs,
        );
    }

    dra_binding_conditions(
        &device.binding_conditions,
        &device.binding_failure_conditions,
        path,
        errs,
    );
    dra_node_allocatable_resources(device, &path.child("nodeAllocatableResources"), errs);
}

/// The node-selection half of `validateResourceSliceSpec`: exactly one of
/// `nodeName`, `nodeSelector` (a valid node selector, [`dra_node_selector`],
/// with exactly one term), `allNodes` and `perDeviceNodeSelection`.
fn dra_slice_node_selection(
    spec: &rk_api_resource::ResourceSliceSpec,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    const ONE_OF: &str = "exactly one of `nodeName`, `nodeSelector`, `allNodes`, `perDeviceNodeSelection` is required";
    let node_name_path = path.child("nodeName");
    let mut set: Vec<&str> = Vec::with_capacity(4);
    if let Some(node_name) = spec.node_name.as_deref() {
        if node_name.is_empty() {
            errs.push(FieldError::invalid(
                &node_name_path,
                node_name,
                "must be either unset or set to a non-empty string",
            ));
        } else {
            set.push("`nodeName`");
            dra_node_name(node_name, &node_name_path, errs);
        }
    }
    if let Some(selector) = spec.node_selector.as_deref() {
        set.push("`nodeSelector`");
        let selector_path = path.child("nodeSelector");
        errs.append(dra_node_selector(selector, &selector_path));
        dra_single_node_selector_term(selector, &selector_path, errs);
    }
    if let Some(all_nodes) = spec.all_nodes {
        if all_nodes {
            set.push("`allNodes`");
        } else {
            errs.push(FieldError::invalid(
                &path.child("allNodes"),
                all_nodes,
                "must be either unset or set to true",
            ));
        }
    }
    if let Some(per_device) = spec.per_device_node_selection {
        if per_device {
            set.push("`perDeviceNodeSelection`");
        } else {
            errs.push(FieldError::invalid(
                &path.child("perDeviceNodeSelection"),
                per_device,
                "must be either unset or set to true",
            ));
        }
    }
    if set.is_empty() {
        errs.push(FieldError::required(path, ONE_OF));
    } else if set.len() > 1 {
        errs.push(FieldError::invalid(
            path,
            format!("{{{}}}", set.join(", ")),
            format!("{ONE_OF}, but multiple fields are set"),
        ));
    }
}

/// `maxDevicesFor`: device taints, counter consumption and list attributes
/// halve the limit.
fn dra_max_devices(devices: &[rk_api_resource::Device]) -> usize {
    let advanced = devices.iter().any(|d| {
        !d.taints.is_empty()
            || !d.consumes_counters.is_empty()
            || d.attributes.iter().flat_map(BTreeMap::values).any(|a| {
                !(a.bools.is_empty()
                    && a.ints.is_empty()
                    && a.strings.is_empty()
                    && a.versions.is_empty())
            })
    });
    if advanced {
        DRA_SLICE_DEVICES_ADVANCED_MAX
    } else {
        DRA_SLICE_DEVICES_MAX
    }
}

/// `validateResourceSliceSpec`: a well-formed driver and pool; on update
/// `driver`, `pool.name` and `nodeName` are immutable; exactly one of
/// `nodeName`, `nodeSelector` (one term), `allNodes`,
/// `perDeviceNodeSelection`; either shared counters or devices; a bounded set
/// of uniquely named devices ([`dra_device`]) and counter sets.
fn dra_resource_slice_spec(
    spec: &rk_api_resource::ResourceSliceSpec,
    old: Option<&rk_api_resource::ResourceSliceSpec>,
    errs: &mut ErrorList,
) {
    let path = FieldPath::new("spec");
    let pool_path = path.child("pool");
    let node_name_path = path.child("nodeName");
    dra_driver_name(&spec.driver, &path.child("driver"), errs);
    dra_pool_name(&spec.pool.name, &pool_path.child("name"), errs);
    if spec.pool.resource_slice_count <= 0 {
        errs.push(FieldError::invalid(
            &pool_path.child("resourceSliceCount"),
            spec.pool.resource_slice_count,
            "must be greater than zero",
        ));
    }
    if spec.pool.generation < 0 {
        errs.push(FieldError::invalid(
            &pool_path.child("generation"),
            spec.pool.generation,
            "must be greater than or equal to zero",
        ));
    }
    if let Some(old) = old {
        if spec.pool.name != old.pool.name {
            errs.push(FieldError::immutable(
                &pool_path.child("name"),
                spec.pool.name.as_str(),
            ));
        }
        if spec.driver != old.driver {
            errs.push(FieldError::immutable(
                &path.child("driver"),
                spec.driver.as_str(),
            ));
        }
        if spec.node_name != old.node_name {
            errs.push(FieldError::immutable(
                &node_name_path,
                BadValue::opt_str(spec.node_name.as_deref()),
            ));
        }
    }

    dra_slice_node_selection(spec, &path, errs);

    if !spec.shared_counters.is_empty() && !spec.devices.is_empty() {
        errs.push(FieldError::invalid(
            &path,
            "",
            "only one of `sharedCounters` or `devices` is allowed",
        ));
    }

    // An unchanged device list is accepted as stored: rules added after the
    // object was written need not hold for it. The list is atomic, so any
    // change validates every device.
    let devices_path = path.child("devices");
    let devices_changed = old.is_none_or(|o| o.devices != spec.devices);
    if devices_changed
        && dra_fits(
            spec.devices.len(),
            Some(dra_max_devices(&spec.devices)),
            &devices_path,
            errs,
        )
    {
        for (i, device) in spec.devices.iter().enumerate() {
            dra_device(device, &devices_path.index(i), errs);
        }
        dra_unique(
            spec.devices.iter().map(|d| d.name.as_str()),
            &devices_path,
            errs,
        );
    }
    // Depends on `perDeviceNodeSelection` too, but on nothing else.
    if devices_changed
        || old.is_some_and(|o| o.per_device_node_selection != spec.per_device_node_selection)
    {
        let per_device = spec.per_device_node_selection == Some(true);
        for (i, device) in spec.devices.iter().enumerate() {
            dra_device_node_selection(device, per_device, &devices_path.index(i), errs);
        }
    }

    let counter_sets_path = path.child("sharedCounters");
    if old.is_none_or(|o| o.shared_counters != spec.shared_counters)
        && dra_fits(
            spec.shared_counters.len(),
            Some(DRA_SLICE_COUNTER_SETS_MAX),
            &counter_sets_path,
            errs,
        )
    {
        for (i, counter_set) in spec.shared_counters.iter().enumerate() {
            dra_counters(
                &counter_set.name,
                "name",
                counter_set.counters.as_ref(),
                DRA_SLICE_COUNTERS_PER_SET_MAX,
                &counter_sets_path.index(i),
                |counter: &rk_api_resource::Counter, path, errs| {
                    dra_min_zero(&counter.value, &path.child("value"), errs);
                },
                errs,
            );
        }
        dra_unique(
            spec.shared_counters.iter().map(|c| c.name.as_str()),
            &counter_sets_path,
            errs,
        );
    }

    dra_skip_node_operations(
        &spec.skip_node_operations,
        &path.child("skipNodeOperations"),
        errs,
    );
}

/// `ValidateResourceSlice` (create).
pub fn validate_resource_slice(slice: &ResourceSlice) -> ErrorList {
    let mut errs = validate_object_meta(
        &slice.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    dra_resource_slice_spec(&slice.spec, None, &mut errs);
    errs
}

/// `ValidateResourceSliceUpdate`: `spec.driver`, `spec.pool.name` and
/// `spec.nodeName` are immutable; everything else is validated again.
pub fn validate_resource_slice_update(new: &ResourceSlice, old: &ResourceSlice) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    dra_resource_slice_spec(&new.spec, Some(&old.spec), &mut errs);
    errs
}

// `deviceclass` strategy: the spec is mutable and `metadata.generation`
// tracks it (`gen = true` in the registry).
api_kind!(DeviceClass, rk_api_resource::DeviceClassList, DEVICECLASSES {
    validators!(validate_device_class, validate_device_class_update);

    /// `deviceClassStrategy.PrepareForCreate`: `extendedResourceRequest` is
    /// dropped (`DRAExtendedResourceCapacity` is off).
    fn prepare_for_create(&mut self) {
        self.spec.extended_resource_request = None;
    }

    /// `deviceClassStrategy.PrepareForUpdate`: kept once stored.
    fn prepare_for_update(&mut self, old: &Self) {
        if old.spec.extended_resource_request.is_none() {
            self.spec.extended_resource_request = None;
        }
    }
    default_table!();
    spec_eq!();
});

// `devicetaintrule` strategy (KEP-5055): `metadata.generation` tracks the
// spec (`gen = true`), the status is reset on create and kept on main
// updates, and `/status` only writes the status (`ResetObjectMetaForStatus`).
api_kind!(DeviceTaintRule, rk_api_resource::DeviceTaintRuleList, DEVICETAINTRULES {
    validators!(validate_device_taint_rule, validate_device_taint_rule_update);
    fn table(
        items: &[Self],
        list: Option<&ListMeta>,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        crate::table::device_taint_rule(items, list, opts)
    }
    spec_eq!();

    /// `SetObjectDefaults_DeviceTaintRule`: `spec.taint.timeAdded` defaults
    /// to the request time (seconds resolution).
    fn default_incoming(&mut self, now: rk_api_meta::Time) {
        if self.spec.taint.time_added.is_none() {
            self.spec.taint.time_added = Some(now.truncate_to_seconds());
        }
    }

    /// `deviceTaintRuleStrategy.PrepareForCreate`: the status is reset (the
    /// registry sets `metadata.generation = 1`).
    fn prepare_for_create(&mut self) {
        self.status = Default::default();
    }

    /// `deviceTaintRuleStrategy.PrepareForUpdate`: the status is kept.
    fn prepare_for_update(&mut self, old: &Self) {
        self.status.clone_from(&old.status);
    }

    /// `deviceTaintRuleStrategy.PrepareForUpdate`: a changed `effect` whose
    /// `timeAdded` the client left as stored gets the request time, so
    /// `timeAdded` tracks when the *effect* was added (the basis of
    /// `tolerationSeconds`).
    fn stamp_update_time(&mut self, old: &Self, now: rk_api_meta::Time) {
        let (taint, old_taint) = (&mut self.spec.taint, &old.spec.taint);
        if taint.effect != old_taint.effect && taint.time_added == old_taint.time_added {
            taint.time_added = Some(now.truncate_to_seconds());
        }
    }

    fn adopt_status(&mut self, new: &Self) {
        self.status.clone_from(&new.status);
    }

    /// `deviceTaintRuleStatusStrategy.PrepareForUpdate`: `spec` is kept and
    /// `metav1.ResetObjectMetaForStatus` keeps labels, annotations,
    /// finalizers and owner references from the stored object.
    const STATUS_RESET: Option<&'static [&'static [&'static str]]> = Some(&[
        &["spec"],
        &["metadata", "labels"],
        &["metadata", "annotations"],
        &["metadata", "finalizers"],
        &["metadata", "ownerReferences"],
    ]);

    fn validate_status_update(&self, old: &Self) -> ErrorList {
        validate_device_taint_rule_status_update(self, old)
    }
});
