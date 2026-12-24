//! `core/v1` strategy behaviour that Kubernetes v1.38 changed, by upstream
//! case name.

use std::collections::BTreeMap;

use rk_api_core::ResourceQuota;
use rk_api_meta::Quantity;
use rk_api_meta::validation::ErrorList;
use rk_apiserver::kind::quota_validation;

type List<'a> = &'a [(&'a str, &'a str)];

fn list(l: List<'_>) -> Option<BTreeMap<String, Quantity>> {
    let parse = |(k, v): &(&str, &str)| ((*k).to_owned(), Quantity::parse(v).unwrap());
    (!l.is_empty()).then(|| l.iter().map(parse).collect())
}

fn fields(errs: &ErrorList) -> Vec<&str> {
    errs.iter().map(|e| e.field.as_str()).collect()
}

/// 2^64 milli-pods, not a whole number of pods.
const FRACTIONAL: &str = "18446744073709551616m";

fn quota(hard: List<'_>, label: &str) -> ResourceQuota {
    let mut q = ResourceQuota::default();
    q.metadata.name = "abc".to_owned();
    q.metadata.namespace = "foo".to_owned();
    q.metadata.resource_version = "1".to_owned();
    q.metadata.labels = Some(BTreeMap::from([("l".to_owned(), label.to_owned())]));
    q.spec.hard = list(hard);
    q
}

/// `TestValidateResourceQuotaUpdateKeepsStoredQuantities`, the spec cases.
#[test]
fn quota_update_keeps_stored_quantities() {
    let fractional: List<'_> = &[("pods", FRACTIONAL)];
    assert_eq!(
        fields(&quota_validation::validate(&quota(fractional, "new"))),
        ["spec.hard[pods]"],
        "create still rejects a fractional value"
    );
    let cases: &[(&str, List<'_>, List<'_>, &[&str])] = &[
        (
            "label-only update keeps a stored whole number past the milli range",
            &[("pods", "10000000000000000")],
            &[("pods", "10000000000000000")],
            &[],
        ),
        (
            "label-only update keeps a stored fractional value",
            fractional,
            fractional,
            &[],
        ),
        (
            "the same stored value spelled differently is unchanged",
            fractional,
            &[("pods", "18446744073709551.616")],
            &[],
        ),
        (
            "adding another resource leaves the stored fractional value alone",
            fractional,
            &[("pods", FRACTIONAL), ("services", "10")],
            &[],
        ),
        (
            "changing the stored fractional value to another fractional value is rejected",
            fractional,
            &[("pods", "18446744073709551617m")],
            &["spec.hard[pods]"],
        ),
        (
            "adding a fractional value is rejected",
            &[],
            fractional,
            &["spec.hard[pods]"],
        ),
        (
            "a fractional value stored under another key is not borrowed",
            &[("services", FRACTIONAL)],
            fractional,
            &["spec.hard[pods]"],
        ),
    ];
    for (case, old, new, want) in cases {
        let errs = quota_validation::validate_update(&quota(new, "after"), &quota(old, "before"));
        assert_eq!(fields(&errs), *want, "{case}");
    }
    let mut scoped = quota(fractional, "before");
    scoped.spec.scopes = vec!["Terminating".to_owned()];
    assert_eq!(
        fields(&quota_validation::validate_update(
            &scoped,
            &quota(fractional, "before")
        )),
        ["spec.scopes"],
        "a scope change is still rejected while the stored fractional value passes"
    );
}

/// `TestValidateResourceQuotaUpdateKeepsStoredQuantities`, the status cases.
#[test]
fn quota_status_update_keeps_stored_quantities() {
    let fractional: List<'_> = &[("pods", FRACTIONAL)];
    let ten: List<'_> = &[("pods", "10")];
    let with = |spec: List<'_>, hard: List<'_>, used: List<'_>| {
        let mut q = quota(spec, "x");
        q.status.hard = list(hard);
        q.status.used = list(used);
        q
    };
    for (case, old, new, want) in [
        (
            "stored fractional hard and used pass a status update that keeps them",
            with(ten, fractional, fractional),
            with(ten, fractional, fractional),
            None,
        ),
        (
            "the controller may copy a stored fractional spec.hard into status.hard",
            with(fractional, &[], &[]),
            with(fractional, fractional, &[("pods", "0")]),
            None,
        ),
        (
            "a fractional status.hard that neither the stored status nor the spec holds is rejected",
            with(ten, &[], &[]),
            with(ten, fractional, &[]),
            Some("status.hard[pods]"),
        ),
        (
            "a stored fractional spec.hard does not excuse a new fractional used",
            with(fractional, &[], &[]),
            with(fractional, &[], fractional),
            Some("status.used[pods]"),
        ),
        (
            "a stored fractional hard does not excuse a new fractional used",
            with(ten, fractional, &[]),
            with(ten, fractional, fractional),
            Some("status.used[pods]"),
        ),
        (
            "changing a stored fractional used is rejected",
            with(ten, ten, fractional),
            with(ten, ten, &[("pods", "18446744073709551617m")]),
            Some("status.used[pods]"),
        ),
    ] {
        let errs = quota_validation::validate_status_update(&new, &old);
        let want: Vec<&str> = want.into_iter().collect();
        assert_eq!(fields(&errs), want, "{case}");
    }
}
