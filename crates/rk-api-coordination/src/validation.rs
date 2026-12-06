//! `coordination.k8s.io/v1` validation: port of
//! `k8s.io/kubernetes/pkg/apis/coordination/validation` (Kubernetes v1.37.3)
//! for `Lease`.

use crate::coordination_v1::{Lease, LeaseSpec};

pub use rk_api_meta::validation::*;

/// `validLeaseStrategies`.
pub const LEASE_STRATEGIES: [&str; 1] = ["OldestEmulationVersion"];

/// `ValidateCoordinatedLeaseStrategy`: a Kubernetes-defined strategy or a
/// qualified `prefix/name` (reported on `<path>.strategy`, like upstream).
#[must_use]
pub fn validate_coordinated_lease_strategy(strategy: &str, path: &FieldPath) -> ErrorList {
    let p = path.child("strategy");
    if strategy.contains('/') {
        invalid_each(&p, strategy, is_qualified_name(strategy))
    } else if LEASE_STRATEGIES.contains(&strategy) {
        ErrorList::new()
    } else {
        FieldError::not_supported(&p, strategy, &LEASE_STRATEGIES).into()
    }
}

/// `ValidateLeaseSpec`.
#[must_use]
pub fn validate_lease_spec(spec: &LeaseSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Some(d) = spec.lease_duration_seconds.filter(|d| *d <= 0) {
        errs.push(FieldError::invalid(
            &path.child("leaseDurationSeconds"),
            d,
            "must be greater than 0",
        ));
    }
    if let Some(t) = spec.lease_transitions.filter(|t| *t < 0) {
        errs.push(FieldError::invalid(
            &path.child("leaseTransitions"),
            t,
            "must be greater than or equal to 0",
        ));
    }
    if let Some(s) = spec.strategy.as_deref() {
        errs.append(validate_coordinated_lease_strategy(
            s,
            &path.child("strategy"),
        ));
    }
    let has_holder = spec
        .preferred_holder
        .as_deref()
        .is_some_and(|h| !h.is_empty());
    if has_holder && spec.strategy.as_deref().is_none_or(str::is_empty) {
        errs.push(FieldError::forbidden(
            &path.child("preferredHolder"),
            "may only be specified if `strategy` is defined",
        ));
    }
    errs
}

/// `ValidateLease`: namespaced DNS-subdomain name and a valid spec.
#[must_use]
pub fn validate_lease(lease: &Lease) -> ErrorList {
    let mut errs = validate_generic_object_meta(
        &lease.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_lease_spec(&lease.spec, &FieldPath::new("spec")));
    errs
}

/// `ValidateLeaseUpdate`.
#[must_use]
pub fn validate_lease_update(new: &Lease, old: &Lease) -> ErrorList {
    let mut errs = validate_generic_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_lease_spec(&new.spec, &FieldPath::new("spec")));
    errs
}
