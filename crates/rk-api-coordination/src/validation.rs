//! `coordination.k8s.io/v1` validation: port of
//! `k8s.io/kubernetes/pkg/apis/coordination/validation` (Kubernetes v1.38.0)
//! for `Lease` and the `v1beta1` / `v1alpha2` `LeaseCandidate`.

use core::cmp::Ordering;

use crate::coordination_v1::{Lease, LeaseSpec};
use crate::{coordination_v1alpha2, coordination_v1beta1};

pub use rk_api_meta::validation::*;

/// `validLeaseStrategies`.
pub const LEASE_STRATEGIES: [&str; 1] = ["OldestEmulationVersion"];

/// `ValidateCoordinatedLeaseStrategy`: a Kubernetes-defined strategy or a
/// qualified `prefix/name` (reported on `<path>.strategy`, like upstream).
#[must_use]
pub fn validate_coordinated_lease_strategy(strategy: &str, path: &FieldPath) -> ErrorList {
    // Go renders a named string through json.Marshal in the error body.
    let bad = || BadValue::GoSyntax(json_quote(strategy));
    if strategy.contains('/') {
        let errors = is_qualified_name(strategy);
        if errors.is_empty() {
            return ErrorList::new();
        }
        invalid_each(&path.child("strategy"), bad(), errors)
    } else if LEASE_STRATEGIES.contains(&strategy) {
        ErrorList::new()
    } else {
        FieldError::not_supported(&path.child("strategy"), bad(), &LEASE_STRATEGIES).into()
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

/// `ValidLeaseCandidateName`: any `ConfigMap` key, so uppercase, `_` and a
/// trailing `-` are allowed (also for `generateName`).
#[must_use]
pub fn valid_lease_candidate_name(name: &str, _prefix: bool) -> Vec<String> {
    is_config_map_key(name)
}

/// Pre-release identifier; the variant order makes numbers sort below text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PreRelease<'a> {
    Number(u64),
    Text(&'a str),
}

/// `blang/semver/v4.Version` without build metadata, which it validates but
/// ignores when comparing. The default is Go's zero value, `0.0.0`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SemVer<'a> {
    core: [u64; 3],
    pre: Vec<PreRelease<'a>>,
}

impl<'a> SemVer<'a> {
    /// `semver.Parse`.
    fn parse(s: &'a str) -> Option<Self> {
        let mut parts = s.splitn(3, '.');
        let (major, minor, rest) = (parts.next()?, parts.next()?, parts.next()?);
        let (rest, build) = match rest.split_once('+') {
            Some((rest, build)) => (rest, Some(build)),
            None => (rest, None),
        };
        let (patch, pre) = match rest.split_once('-') {
            Some((patch, pre)) => (patch, Some(pre)),
            None => (rest, None),
        };
        if !build.is_none_or(|b| b.split('.').all(is_semver_identifier)) {
            return None;
        }
        Some(Self {
            core: [
                semver_number(major)?,
                semver_number(minor)?,
                semver_number(patch)?,
            ],
            pre: match pre {
                Some(pre) => pre.split('.').map(pre_release).collect::<Option<_>>()?,
                None => Vec::new(),
            },
        })
    }

    /// `Version.Compare`: a pre-release sorts below its release.
    fn compare(&self, other: &Self) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| self.pre.is_empty().cmp(&other.pre.is_empty()))
            .then_with(|| self.pre.cmp(&other.pre))
    }
}

/// ASCII digits without leading zeroes that fit a `u64`.
fn semver_number(s: &str) -> Option<u64> {
    let digits = s.bytes().all(|b| b.is_ascii_digit());
    let leading_zero = s.len() > 1 && s.starts_with('0');
    (digits && !leading_zero).then(|| s.parse().ok()).flatten()
}

fn is_semver_identifier(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn pre_release(s: &str) -> Option<PreRelease<'_>> {
    if s.bytes().all(|b| b.is_ascii_digit()) {
        semver_number(s).map(PreRelease::Number)
    } else {
        is_semver_identifier(s).then_some(PreRelease::Text(s))
    }
}

fn validate_candidate_spec(spec: &CandidateSpec<'_>, path: &FieldPath) -> ErrorList {
    const BAD_VERSION: &str = "must be a valid semantic version";
    let mut errs = ErrorList::new();
    if spec.lease_name.is_empty() {
        errs.push(FieldError::required(&path.child("leaseName"), ""));
    }
    // Like upstream, a missing or malformed version continues as `0.0.0`.
    let mut emulation = SemVer::default();
    if !spec.emulation_version.is_empty() {
        if let Some(v) = SemVer::parse(spec.emulation_version) {
            emulation = v;
        } else {
            errs.push(FieldError::invalid(
                &path.child("emulationVersion"),
                spec.emulation_version,
                BAD_VERSION,
            ));
        }
    }
    let binary_path = path.child("binaryVersion");
    if spec.binary_version.is_empty() {
        errs.push(FieldError::required(&binary_path, ""));
    } else {
        let binary = SemVer::parse(spec.binary_version).unwrap_or_else(|| {
            errs.push(FieldError::invalid(
                &binary_path,
                spec.binary_version,
                BAD_VERSION,
            ));
            SemVer::default()
        });
        if !spec.emulation_version.is_empty() && binary.compare(&emulation).is_lt() {
            errs.push(FieldError::invalid(
                &binary_path,
                spec.binary_version,
                "must be greater than or equal to `emulationVersion`",
            ));
        }
    }
    let strategy_path = path.child("strategy");
    if spec.strategy.is_empty() {
        errs.push(FieldError::required(&strategy_path, ""));
    } else {
        if spec.strategy == "OldestEmulationVersion" && emulation == SemVer::default() {
            errs.push(FieldError::required(
                &path.child("emulationVersion"),
                "must be specified when `strategy` is 'OldestEmulationVersion'",
            ));
        }
        errs.append(validate_coordinated_lease_strategy(
            spec.strategy,
            &strategy_path,
        ));
    }
    errs
}

mod sealed {
    /// The `LeaseCandidateSpec` fields upstream validates, shared by both API
    /// versions (upstream validates one internal type).
    pub struct CandidateSpec<'a> {
        pub lease_name: &'a str,
        pub binary_version: &'a str,
        pub emulation_version: &'a str,
        pub strategy: &'a str,
    }

    pub trait Sealed {
        fn parts(&self) -> (&rk_api_meta::ObjectMeta, CandidateSpec<'_>);
    }
}
use sealed::CandidateSpec;

/// A generated version of `LeaseCandidate` (`v1beta1` or `v1alpha2`).
pub trait LeaseCandidateVersion: sealed::Sealed {}

macro_rules! impl_lease_candidate {
    ($($version:ident),+) => {$(
        impl sealed::Sealed for $version::LeaseCandidate {
            fn parts(&self) -> (&rk_api_meta::ObjectMeta, CandidateSpec<'_>) {
                let spec = &self.spec;
                (&self.metadata, CandidateSpec {
                    lease_name: &spec.lease_name,
                    binary_version: &spec.binary_version,
                    emulation_version: &spec.emulation_version,
                    strategy: &spec.strategy,
                })
            }
        }
        impl LeaseCandidateVersion for $version::LeaseCandidate {}
    )+};
}
impl_lease_candidate!(coordination_v1beta1, coordination_v1alpha2);

/// `ValidateLeaseCandidate`: namespaced `ConfigMap`-key name and a valid spec.
#[must_use]
pub fn validate_lease_candidate<T: LeaseCandidateVersion>(candidate: &T) -> ErrorList {
    let (meta, spec) = candidate.parts();
    let mut errs = validate_generic_object_meta(
        meta,
        true,
        valid_lease_candidate_name,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_candidate_spec(&spec, &FieldPath::new("spec")));
    errs
}

/// `ValidateLeaseCandidateUpdate`: a valid spec with an unchanged
/// `spec.leaseName`.
#[must_use]
pub fn validate_lease_candidate_update<T: LeaseCandidateVersion>(new: &T, old: &T) -> ErrorList {
    let ((new_meta, new_spec), (old_meta, old_spec)) = (new.parts(), old.parts());
    let path = FieldPath::new("spec");
    let mut errs =
        validate_generic_object_meta_update(new_meta, old_meta, &FieldPath::new("metadata"));
    errs.append(validate_candidate_spec(&new_spec, &path));
    errs.append(validate_immutable_field(
        new_spec.lease_name,
        old_spec.lease_name,
        &path.child("leaseName"),
        || new_spec.lease_name.into(),
    ));
    errs
}
