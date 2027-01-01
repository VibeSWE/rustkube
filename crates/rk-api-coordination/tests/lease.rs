//! Lease and LeaseCandidate validation boundaries and wire round trips.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use proptest::prelude::*;
use rk_api_coordination::coordination_v1::{Lease, LeaseSpec};
use rk_api_coordination::coordination_v1alpha2;
use rk_api_coordination::coordination_v1beta1::{LeaseCandidate, LeaseCandidateSpec};
use rk_api_coordination::defaults::apply_defaults_lease;
use rk_api_coordination::validation::{
    ErrorList, FieldErrorType as T, validate_lease, validate_lease_candidate,
    validate_lease_candidate_update, validate_lease_update,
};
use rk_api_meta::{MicroTime, ObjectMeta, TypeMeta};

fn lease() -> Lease {
    Lease {
        type_meta: Lease::type_meta(),
        metadata: ObjectMeta {
            name: "kube-scheduler".into(),
            namespace: "kube-system".into(),
            resource_version: "9".into(),
            ..ObjectMeta::default()
        },
        spec: LeaseSpec {
            holder_identity: Some("node-1_1234".into()),
            lease_duration_seconds: Some(15),
            acquire_time: Some(MicroTime::from_unix(1_700_000_000, 123_456_000)),
            renew_time: Some(MicroTime::from_unix(1_700_000_010, 654_321_000)),
            lease_transitions: Some(3),
            ..LeaseSpec::default()
        },
    }
}

#[track_caller]
fn assert_only(errs: &ErrorList, ty: T, field: &str) {
    assert!(errs.contains(ty, field), "missing {ty:?} {field} in {errs}");
    assert!(
        errs.iter().all(|e| e.field == field),
        "unexpected extra errors: {errs}"
    );
}

#[test]
fn lease_round_trips() {
    let l = lease();
    let (j, p) = wire::round_trip(&l).expect("round trip");
    assert_eq!(j, l);
    assert_eq!(
        p,
        Lease {
            type_meta: TypeMeta::default(),
            ..l.clone()
        }
    );
    let mut d = l.clone();
    apply_defaults_lease(&mut d);
    assert_eq!(d, l);
}

#[test]
fn lease_strategy_error_is_json_quoted() {
    let mut l = lease();
    l.spec.strategy = Some("a<b".into());
    let errs = validate_lease(&l);
    assert_eq!(errs.len(), 1);
    assert_eq!(
        errs.as_slice()[0].body(),
        r#"Unsupported value: "a\u003cb": supported values: "OldestEmulationVersion""#
    );
}

#[test]
fn lease_boundaries() {
    assert!(validate_lease(&lease()).is_empty());
    let with = |f: fn(&mut LeaseSpec)| {
        let mut l = lease();
        f(&mut l.spec);
        validate_lease(&l)
    };
    assert_only(
        &with(|s| s.lease_duration_seconds = Some(0)),
        T::Invalid,
        "spec.leaseDurationSeconds",
    );
    assert!(with(|s| s.lease_duration_seconds = Some(1)).is_empty());
    assert_only(
        &with(|s| s.lease_transitions = Some(-1)),
        T::Invalid,
        "spec.leaseTransitions",
    );
    assert!(with(|s| s.lease_transitions = Some(0)).is_empty());
    assert_only(
        &with(|s| s.strategy = Some("Newest".into())),
        T::NotSupported,
        "spec.strategy.strategy",
    );
    assert!(with(|s| s.strategy = Some("OldestEmulationVersion".into())).is_empty());
    assert!(with(|s| s.strategy = Some("example.com/custom".into())).is_empty());
    assert_only(
        &with(|s| s.preferred_holder = Some("node-2".into())),
        T::Forbidden,
        "spec.preferredHolder",
    );
    let mut new = lease();
    new.metadata.name = "other".into();
    assert_only(
        &validate_lease_update(&new, &lease()),
        T::Immutable,
        "metadata.name",
    );
}

fn candidate() -> LeaseCandidate {
    LeaseCandidate {
        type_meta: LeaseCandidate::type_meta(),
        metadata: ObjectMeta {
            // A ConfigMap key, not a DNS subdomain.
            name: "Scheduler_0-".into(),
            namespace: "kube-system".into(),
            resource_version: "1".into(),
            ..ObjectMeta::default()
        },
        spec: LeaseCandidateSpec {
            lease_name: "test".into(),
            binary_version: "1.30.0".into(),
            emulation_version: "1.30.0".into(),
            strategy: "OldestEmulationVersion".into(),
            ..LeaseCandidateSpec::default()
        },
    }
}

/// `(type, field)` of every error, in order, for a candidate spec.
fn candidate_errors(lease: &str, bin: &str, emu: &str, strategy: &str) -> Vec<(T, String)> {
    let mut c = candidate();
    c.spec.lease_name = lease.into();
    c.spec.binary_version = bin.into();
    c.spec.emulation_version = emu.into();
    c.spec.strategy = strategy.into();
    let alpha = coordination_v1alpha2::LeaseCandidate {
        metadata: c.metadata.clone(),
        spec: coordination_v1alpha2::LeaseCandidateSpec {
            lease_name: lease.into(),
            binary_version: bin.into(),
            emulation_version: emu.into(),
            strategy: strategy.into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let errs = validate_lease_candidate(&c);
    assert_eq!(
        errs.to_string(),
        validate_lease_candidate(&alpha).to_string()
    );
    errs.iter().map(|e| (e.type_, e.field.clone())).collect()
}

/// Upstream `TestValidateLeaseCandidateSpec`, with the exact errors.
#[test]
fn lease_candidate_spec_matches_upstream() {
    const OLDEST: &str = "OldestEmulationVersion";
    const BIN: &str = "spec.binaryVersion";
    const EMU: &str = "spec.emulationVersion";
    const STRATEGY: &str = "spec.strategy";
    type Case<'a> = ([&'a str; 4], &'a [(T, &'a str)]);
    let cases: &[Case<'_>] = &[
        (["test", "1.30.0", "1.30.0", OLDEST], &[]),
        (["test", "1.30.0", "", "custom.com/foo"], &[]),
        (["test", "", "", "custom.com/foo"], &[(T::Required, BIN)]),
        (
            ["", "1.30.0", "1.30.0", ""],
            &[(T::Required, "spec.leaseName"), (T::Required, STRATEGY)],
        ),
        (
            ["test", "1.30.1.6", "", ""],
            &[(T::Invalid, BIN), (T::Required, STRATEGY)],
        ),
        (["test", "1.29.0", "1.30.0", OLDEST], &[(T::Invalid, BIN)]),
        (
            ["test", "1.30.1", "1.30.1", "foo"],
            &[(T::NotSupported, "spec.strategy.strategy")],
        ),
        (
            ["test", "1.30.1", "1.30.1", "example.com/a/b"],
            &[(T::Invalid, "spec.strategy.strategy")],
        ),
        (["test", "1.30.1", "", OLDEST], &[(T::Required, EMU)]),
        // The zero version counts as unspecified, with or without build data.
        (["test", "1.30.1", "0.0.0+b", OLDEST], &[(T::Required, EMU)]),
        // A malformed version continues as 0.0.0.
        (
            ["test", "1.30.1", "v1.30", OLDEST],
            &[(T::Invalid, EMU), (T::Required, EMU)],
        ),
        (
            ["test", "v1.30.1", "1.30.0", OLDEST],
            &[(T::Invalid, BIN), (T::Invalid, BIN)],
        ),
    ];
    for ([lease, bin, emu, strategy], want) in cases {
        let want: Vec<_> = want.iter().map(|(t, f)| (*t, (*f).to_owned())).collect();
        assert_eq!(
            candidate_errors(lease, bin, emu, strategy),
            want,
            "{bin} {emu} {strategy}"
        );
    }
}

#[test]
fn lease_candidate_versions_follow_semver() {
    let errors = |bin: &str, emu: &str| candidate_errors("test", bin, emu, "a.io/b").len();
    for bad in [
        "1.30",
        "01.30.0",
        "1.030.0",
        "1.30.00",
        "1..0",
        "+1.30.0",
        "1.30.0-",
        "1.30.0-01",
        "1.30.0-a..b",
        "1.30.0+",
        "1.30.0+a_b",
        "1.30.0 ",
        "18446744073709551616.0.0",
    ] {
        assert_eq!(errors(bad, ""), 1, "{bad:?}");
    }
    for good in [
        "0.0.0",
        "1.30.0-alpha.1+0a.-",
        "1.30.0+01",
        "18446744073709551615.0.0",
    ] {
        assert_eq!(errors(good, ""), 0, "{good:?}");
    }
    // Ascending precedence (semver.org section 11).
    let order = [
        "1.9.0",
        "1.10.0-1",
        "1.10.0-2",
        "1.10.0-10",
        "1.10.0-alpha",
        "1.10.0-alpha.1",
        "1.10.0-alpha.beta",
        "1.10.0-beta",
        "1.10.0",
        "1.10.1",
    ];
    for pair in order.windows(2) {
        if let [lo, hi] = pair {
            assert_eq!(errors(hi, lo), 0, "{hi} >= {lo}");
            assert_eq!(errors(lo, hi), 1, "{lo} < {hi}");
        }
    }
    assert_eq!(errors("1.30.0+a", "1.30.0+b"), 0, "build data is ignored");
}

#[test]
fn lease_candidate_metadata_and_update() {
    let old = candidate();
    assert!(validate_lease_candidate(&old).is_empty());
    assert!(validate_lease_candidate_update(&old, &old).is_empty());

    let mut c = candidate();
    c.metadata.name = "invalidName++".into();
    c.metadata.namespace = "==invalid_Namespace==".into();
    let errs = validate_lease_candidate(&c);
    assert!(errs.contains(T::Invalid, "metadata.name"), "{errs}");
    assert!(errs.contains(T::Invalid, "metadata.namespace"), "{errs}");

    let mut new = candidate();
    new.spec.lease_name = "test-update".into();
    assert_only(
        &validate_lease_candidate_update(&new, &old),
        T::Immutable,
        "spec.leaseName",
    );
    new = candidate();
    new.spec.binary_version = "1.29.0".into();
    assert_only(
        &validate_lease_candidate_update(&new, &old),
        T::Invalid,
        "spec.binaryVersion",
    );
}

proptest! {
    #[test]
    fn lease_validation_never_panics(d in any::<Option<i32>>(), t in any::<Option<i32>>(), s in prop::option::of("\\PC{0,30}"), h in prop::option::of("\\PC{0,8}")) {
        let mut l = lease();
        l.spec.lease_duration_seconds = d;
        l.spec.lease_transitions = t;
        l.spec.strategy = s;
        l.spec.preferred_holder = h;
        let errs = validate_lease(&l);
        prop_assert!(errs.iter().all(|e| e.field.starts_with("spec.")));
    }
}
