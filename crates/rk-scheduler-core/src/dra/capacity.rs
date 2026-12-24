//! Capacity requests against published device capacities
//! (`k8s.io/dynamic-resource-allocation@v1.38.0`,
//! `structured/internal/incubating/consumable_capacity.go`).

use super::{DraCapacity, DraDeviceInput, DraRequestPolicy, DraSubRequestInput, NANO};
use crate::error::{Error, ErrorKind, err_cold};

/// Nano-units per milli-unit.
const MILLI: i128 = NANO / 1000;

/// A request or published capacity that aborts the allocation: no other
/// device could make it valid, so it must not look like a device mismatch.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum CapacityError {
    /// Upstream `errNegativeCapacity`: would under-count the device.
    Negative,
    /// Upstream `errCapacityRequestNotRepresentable`.
    NotRepresentable,
}

/// Static check of `sub`'s capacity requests against `dev`, ignoring what
/// other allocations consume. Admin access compares the request with the
/// device's total capacity only.
///
/// # Errors
///
/// A [`CapacityError`], or the same capacity requested both with and without
/// the driver name as domain.
pub(super) fn device_satisfies_capacity(
    driver: &str,
    dev: &DraDeviceInput,
    sub: &DraSubRequestInput,
) -> Result<bool, Error> {
    if sub.capacity_overflow {
        return Ok(false);
    }
    let mut fits = true;
    for (i, (name, _)) in sub.capacity_requests.iter().enumerate() {
        if capacity_index(driver, dev, name).is_none() {
            fits = false;
            continue;
        }
        let mut earlier = sub.capacity_requests.iter().take(i);
        if let Some((other, _)) = earlier.find(|(n, _)| names_match(driver, n, name)) {
            return Err(err_requested_twice(name, other));
        }
    }
    if !fits {
        return Ok(false);
    }
    // Errors win over a capacity that is merely too small, whatever the order.
    for cap in &dev.capacity {
        let requested = requested_amount(sub, driver, cap);
        if cap.overflow {
            fits &= requested.is_none();
            continue;
        }
        let amount = if sub.admin_access {
            match requested {
                Some(r) if r < 0 => Err(CapacityError::Negative),
                r => Ok(Some(r.unwrap_or(0))),
            }
        } else {
            consumed_amount(requested, cap)
        };
        match amount {
            Ok(a) => fits &= a.is_some_and(|a| a <= cap.value),
            Err(e) => return Err(err_capacity(&cap.name, e)),
        }
    }
    Ok(fits)
}

/// What `sub` requests of `cap`.
pub(super) fn requested_amount(
    sub: &DraSubRequestInput,
    driver: &str,
    cap: &DraCapacity,
) -> Option<i128> {
    sub.capacity_requests
        .iter()
        .find(|(n, _)| names_match(driver, n, &cap.name))
        .map(|(_, v)| *v)
}

/// What an allocation requesting `requested` consumes of `cap` (`None`: the
/// request violates the capacity's `requestPolicy`).
///
/// # Errors
///
/// See [`CapacityError`].
pub(super) fn consumed_amount(
    requested: Option<i128>,
    cap: &DraCapacity,
) -> Result<Option<i128>, CapacityError> {
    let policy = cap.request_policy.as_ref();
    let amount = match (requested, policy) {
        (None, p) => Some(p.and_then(|p| p.default).unwrap_or(cap.value)),
        // Before rounding, which could hide the sign.
        (Some(r), _) if r < 0 => return Err(CapacityError::Negative),
        (Some(r), None) => Some(r),
        (Some(r), Some(p)) => round_up(p, r)?,
    };
    match amount {
        Some(a) if a < 0 => Err(CapacityError::Negative),
        a => Ok(a),
    }
}

/// `requested` rounded up to an amount that `policy` allows (`None`: there is
/// none).
fn round_up(policy: &DraRequestPolicy, requested: i128) -> Result<Option<i128>, CapacityError> {
    let Some(range) = &policy.valid_range else {
        if policy.valid_values.is_empty() {
            return Ok(Some(requested));
        }
        let allowed = policy.valid_values.iter().copied();
        return Ok(allowed.filter(|v| *v >= requested).min());
    };
    let within = |v: i128| Ok(range.max.is_none_or(|max| v <= max).then_some(v));
    if requested < range.min {
        return within(range.min);
    }
    let Some(step) = range.step else {
        return within(requested);
    };
    if step <= 0 {
        return Ok(None);
    }
    // Upstream computes in `int64`: in milli-units when the whole range is
    // representable in them (`useMilli`), in whole units otherwise.
    let milli = [Some(range.min), range.max, Some(step)]
        .into_iter()
        .flatten()
        .all(|v| v % MILLI == 0 && i64::try_from(v / MILLI).is_ok());
    let unit = if milli { MILLI } else { NANO };
    if milli && requested % unit != 0 {
        return Err(CapacityError::NotRepresentable);
    }
    let units = |v: i128| v.div_euclid(unit) + i128::from(v.rem_euclid(unit) != 0);
    let (req, min, step) = (units(requested), units(range.min), units(step));
    if i64::try_from(req).is_err() {
        return Err(CapacityError::NotRepresentable);
    }
    let added = req - min;
    let steps = added / step + i128::from(added % step != 0);
    let rounded = min + steps * step;
    if i64::try_from(rounded).is_err() {
        return Err(CapacityError::NotRepresentable);
    }
    within(rounded * unit)
}

pub(super) fn names_match(driver: &str, a: &str, b: &str) -> bool {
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

pub(super) fn capacity_index(driver: &str, dev: &DraDeviceInput, name: &str) -> Option<u32> {
    dev.capacity
        .iter()
        .position(|c| names_match(driver, &c.name, name))
        .and_then(|i| u32::try_from(i).ok())
}

#[cold]
#[inline(never)]
fn err_capacity(name: &str, e: CapacityError) -> Error {
    let why = match e {
        CapacityError::Negative => "capacity value is negative",
        CapacityError::NotRepresentable => {
            "capacity request cannot be represented in the device's range arithmetic"
        }
    };
    err_cold(ErrorKind::InvalidInput, format!("capacity {name:?}: {why}"))
}

#[cold]
#[inline(never)]
fn err_requested_twice(a: &str, b: &str) -> Error {
    let id = a.rsplit('/').next().unwrap_or(a);
    err_cold(
        ErrorKind::InvalidInput,
        format!("capacity {id:?} requested both as {a:?} and as {b:?}"),
    )
}
