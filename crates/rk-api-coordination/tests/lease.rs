//! Lease validation boundaries and wire round trips.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use proptest::prelude::*;
use rk_api_coordination::coordination_v1::{Lease, LeaseSpec};
use rk_api_coordination::defaults::apply_defaults_lease;
use rk_api_coordination::validation::{
    ErrorList, FieldErrorType as T, validate_lease, validate_lease_update,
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
