//! The naming (`NamesAccepted`, `status.acceptedNames`) and establishing
//! (`Established`) controllers, run synchronously on every CRD write, plus
//! the shared condition helper.

use std::collections::BTreeSet;

use rk_api_apiextensions::{
    CustomResourceDefinition, CustomResourceDefinitionCondition, CustomResourceDefinitionNames,
};
use rk_api_meta::Time;

use crate::condition;
use crate::reserved::{BuiltinNames, reserved_in_group};

/// What the naming controller decided for one CRD.
#[derive(Clone, Debug, PartialEq)]
pub struct NamesOutcome {
    /// New `status.acceptedNames`.
    pub names: CustomResourceDefinitionNames,
    /// `NamesAccepted` status (`True` / `False`).
    pub accepted: bool,
    /// `NamesAccepted` reason (`NoConflicts`, `PluralConflict`, …).
    pub reason: &'static str,
    /// `NamesAccepted` message.
    pub message: String,
}

/// Names other CRDs accepted plus the reserved built-in names of a group.
struct Used<'a> {
    others: BTreeSet<&'a str>,
    reserved: BTreeSet<&'a str>,
}

fn fresh(requested: &str, accepted: &str, used: &Used<'_>) -> Result<(), String> {
    // `equalToAcceptedOrFresh`, except that a built-in name is never
    // accepted (not even one accepted before the reservation existed).
    if used.reserved.contains(requested) {
        return Err(format!("{requested:?} is already in use"));
    }
    if requested == accepted || !used.others.contains(requested) {
        Ok(())
    } else {
        Err(format!("{requested:?} is already in use"))
    }
}

/// `NamingConditionController.calculateNamesAndConditions`: deconflicts the
/// requested `spec.names` against the accepted names of every other CRD of
/// the same group (`others` may include `crd` itself; it is skipped by
/// name) **and** against every built-in resource of the group
/// ([`crate::reserved`]: [`reserved::UPSTREAM`](crate::reserved::UPSTREAM)
/// plus the server's own `builtins`), which can never be shadowed.
pub fn accepted_names<'a>(
    crd: &CustomResourceDefinition,
    others: impl IntoIterator<Item = &'a CustomResourceDefinition>,
    builtins: &[BuiltinNames],
) -> NamesOutcome {
    let (reserved_res, reserved_kinds) = reserved_in_group(&crd.spec.group, builtins);
    let mut resources = Used {
        others: BTreeSet::new(),
        reserved: reserved_res.into_iter().collect(),
    };
    let mut kinds = Used {
        others: BTreeSet::new(),
        reserved: reserved_kinds.iter().map(String::as_str).collect(),
    };
    for o in others {
        if o.metadata.name == crd.metadata.name || o.spec.group != crd.spec.group {
            continue;
        }
        let a = &o.status.accepted_names;
        resources.others.insert(a.plural.as_str());
        resources.others.insert(a.singular.as_str());
        for s in &a.short_names {
            resources.others.insert(s.as_str());
        }
        kinds.others.insert(a.kind.as_str());
        kinds.others.insert(a.list_kind.as_str());
    }
    resources.others.remove("");
    kinds.others.remove("");
    let req = &crd.spec.names;
    let acc = &crd.status.accepted_names;
    let mut names = acc.clone();
    let mut verdict: Option<(&'static str, String)> = None;
    let mut fail = |reason: &'static str, msg: String| {
        verdict = Some((reason, msg));
    };
    match fresh(&req.plural, &acc.plural, &resources) {
        Ok(()) => names.plural.clone_from(&req.plural),
        Err(m) => fail("PluralConflict", m),
    }
    match fresh(&req.singular, &acc.singular, &resources) {
        Ok(()) => names.singular.clone_from(&req.singular),
        Err(m) => fail("SingularConflict", m),
    }
    if req.short_names != acc.short_names {
        let mut errs = Vec::new();
        for s in &req.short_names {
            if acc.short_names.contains(s) {
                continue;
            }
            if let Err(m) = fresh(s, "", &resources) {
                errs.push(m);
            }
        }
        if errs.is_empty() {
            names.short_names.clone_from(&req.short_names);
        } else if errs.len() == 1 {
            fail("ShortNamesConflict", errs.concat());
        } else {
            fail("ShortNamesConflict", format!("[{}]", errs.join(", ")));
        }
    }
    match fresh(&req.kind, &acc.kind, &kinds) {
        Ok(()) => names.kind.clone_from(&req.kind),
        Err(m) => fail("KindConflict", m),
    }
    match fresh(&req.list_kind, &acc.list_kind, &kinds) {
        Ok(()) => names.list_kind.clone_from(&req.list_kind),
        Err(m) => fail("ListKindConflict", m),
    }
    names.categories.clone_from(&req.categories);
    match verdict {
        None => NamesOutcome {
            names,
            accepted: true,
            reason: "NoConflicts",
            message: "no conflicts found".to_owned(),
        },
        Some((reason, message)) => NamesOutcome {
            names,
            accepted: false,
            reason,
            message,
        },
    }
}

/// `apiextensionshelpers.SetCRDCondition`: inserts or updates condition
/// `type_`, keeping `lastTransitionTime` unless the status flips. Returns
/// `true` when anything changed.
pub fn set_condition(
    crd: &mut CustomResourceDefinition,
    type_: &str,
    status: &str,
    reason: &str,
    message: &str,
    now: Time,
) -> bool {
    let conds = crd.status.conditions.get_or_insert_with(Vec::new);
    if let Some(c) = conds.iter_mut().find(|c| c.type_ == type_) {
        let changed = c.status != status || c.reason != reason || c.message != message;
        if c.status != status {
            status.clone_into(&mut c.status);
            c.last_transition_time = now;
        }
        reason.clone_into(&mut c.reason);
        message.clone_into(&mut c.message);
        return changed;
    }
    conds.push(CustomResourceDefinitionCondition {
        type_: type_.to_owned(),
        status: status.to_owned(),
        last_transition_time: now,
        reason: reason.to_owned(),
        message: message.to_owned(),
        observed_generation: 0,
    });
    true
}

/// Condition `type_` of `crd`.
#[must_use]
pub fn find_condition<'a>(
    crd: &'a CustomResourceDefinition,
    type_: &str,
) -> Option<&'a CustomResourceDefinitionCondition> {
    crd.status
        .conditions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|c| c.type_ == type_)
}

/// Condition `type_` is `True`.
#[must_use]
pub fn is_condition_true(crd: &CustomResourceDefinition, type_: &str) -> bool {
    find_condition(crd, type_).is_some_and(|c| c.status == "True")
}

/// Runs the naming and establishing controllers on `crd` (in place):
/// `status.acceptedNames`, `NamesAccepted` and — once the names are
/// accepted — `Established=True` (`InitialNamesAccepted`). A CRD that was
/// once established stays established, **unless** its served names collide
/// with a reserved built-in resource ([`crate::reserved::names_reserved`]):
/// then `Established` is revoked (`False`, `NotAccepted`), so it is never
/// routed again. Returns `true` when the status changed.
pub fn reconcile_names<'a>(
    crd: &mut CustomResourceDefinition,
    others: impl IntoIterator<Item = &'a CustomResourceDefinition>,
    now: Time,
    builtins: &[BuiltinNames],
) -> bool {
    let out = accepted_names(crd, others, builtins);
    let mut changed = crd.status.accepted_names != out.names;
    crd.status.accepted_names = out.names;
    changed |= set_condition(
        crd,
        condition::NAMES_ACCEPTED,
        if out.accepted { "True" } else { "False" },
        out.reason,
        &out.message,
        now,
    );
    let reserved =
        crate::reserved::names_reserved(&crd.spec.group, &crd.status.accepted_names, builtins);
    if is_condition_true(crd, condition::ESTABLISHED) && !reserved {
        return changed;
    }
    if out.accepted && !reserved && crd.metadata.deletion_timestamp.is_none() {
        changed |= set_condition(
            crd,
            condition::ESTABLISHED,
            "True",
            "InitialNamesAccepted",
            "the initial names have been accepted",
            now,
        );
    } else {
        changed |= set_condition(
            crd,
            condition::ESTABLISHED,
            "False",
            "NotAccepted",
            "not all names are accepted",
            now,
        );
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crd(group: &str, plural: &str, kind: &str) -> CustomResourceDefinition {
        let mut c = CustomResourceDefinition::default();
        c.metadata.name = format!("{plural}.{group}");
        c.spec.group = group.to_owned();
        c.spec.names = CustomResourceDefinitionNames {
            plural: plural.to_owned(),
            singular: plural.trim_end_matches('s').to_owned(),
            kind: kind.to_owned(),
            list_kind: format!("{kind}List"),
            ..CustomResourceDefinitionNames::default()
        };
        c
    }

    #[test]
    fn built_in_names_are_reserved_in_their_group() {
        for (group, plural, kind, reason) in [
            ("events.k8s.io", "events", "MyEvent", "SingularConflict"),
            (
                "apiextensions.k8s.io",
                "customresourcedefinitions",
                "Thing",
                "SingularConflict",
            ),
            (
                "coordination.k8s.io",
                "widgets",
                "Lease",
                "ListKindConflict",
            ),
            ("apps", "deployments", "Deployment", "ListKindConflict"),
        ] {
            let mut c = crd(group, plural, kind);
            assert!(reconcile_names(&mut c, [], Time::default(), &[]));
            let names = find_condition(&c, condition::NAMES_ACCEPTED).unwrap();
            assert_eq!(names.status, "False", "{group}/{plural}");
            assert_eq!(names.reason, reason, "{group}/{plural}");
            assert!(!is_condition_true(&c, condition::ESTABLISHED));
        }
        // A fresh plural in a built-in group is fine.
        let mut ok = crd("coordination.k8s.io", "widgets", "Widget");
        reconcile_names(&mut ok, [], Time::default(), &[]);
        assert!(is_condition_true(&ok, condition::ESTABLISHED));
        // Server-specific built-ins are reserved too; an accepted name that
        // later becomes reserved is dropped.
        let extra = [BuiltinNames {
            group: "coordination.k8s.io",
            plural: "widgets",
            singular: "widget",
            kind: "Gadget",
            short_names: &[],
        }];
        let out = accepted_names(&ok, [], &extra);
        assert!(!out.accepted);
        assert_eq!(out.reason, "SingularConflict");
    }

    #[test]
    fn established_is_revoked_when_served_names_become_reserved() {
        // Accepted and established before `podgroups` was reserved.
        let mut c = crd("scheduling.k8s.io", "podgroups", "PodGroup");
        c.status.accepted_names = c.spec.names.clone();
        set_condition(
            &mut c,
            condition::ESTABLISHED,
            "True",
            "InitialNamesAccepted",
            "",
            Time::default(),
        );
        assert!(reconcile_names(&mut c, [], Time::default(), &[]));
        let names = find_condition(&c, condition::NAMES_ACCEPTED).unwrap();
        assert_eq!(names.status, "False");
        let est = find_condition(&c, condition::ESTABLISHED).unwrap();
        assert_eq!(
            (est.status.as_str(), est.reason.as_str()),
            ("False", "NotAccepted")
        );
        // A plain naming conflict with another CRD keeps an established CRD
        // established (upstream).
        let mut a = crd("example.com", "widgets", "Widget");
        reconcile_names(&mut a, [], Time::default(), &[]);
        assert!(is_condition_true(&a, condition::ESTABLISHED));
        let mut other = crd("example.com", "gadgets", "Gadget");
        other.metadata.name = "other.example.com".to_owned();
        other.status.accepted_names = other.spec.names.clone();
        a.spec.names.kind = "Gadget".to_owned();
        reconcile_names(&mut a, [&other], Time::default(), &[]);
        assert!(!is_condition_true(&a, condition::NAMES_ACCEPTED));
        assert!(is_condition_true(&a, condition::ESTABLISHED));
    }

    /// `TestSyncReevaluatesNamesAccepted` of apiextensions-apiserver v1.38.0
    /// (both cases). `acceptedNames` keeps the last accepted names over a
    /// conflict, so taking the conflicting name out of the spec makes the two
    /// equal while `NamesAccepted` is still `False`.
    #[test]
    fn removing_a_conflicting_short_name_accepts_the_names_again() {
        let mut other = crd("bravo.com", "indias", "India");
        other.status.accepted_names.plural = "indias".to_owned();
        other.status.accepted_names.short_names = vec!["golf-shortname".to_owned()];

        let mut c = crd("bravo.com", "alfas", "Alfa");
        c.spec.names.short_names = vec!["golf-shortname".to_owned()];
        assert!(reconcile_names(&mut c, [&other], Time::default(), &[]));
        let names = find_condition(&c, condition::NAMES_ACCEPTED).unwrap();
        assert_eq!(
            (names.status.as_str(), names.reason.as_str()),
            ("False", "ShortNamesConflict")
        );
        assert!(!is_condition_true(&c, condition::ESTABLISHED));

        c.spec.names.short_names.clear();
        assert_eq!(c.spec.names, c.status.accepted_names);
        assert!(reconcile_names(&mut c, [&other], Time::default(), &[]));
        assert!(is_condition_true(&c, condition::NAMES_ACCEPTED));
        assert!(is_condition_true(&c, condition::ESTABLISHED));

        // Names already accepted: nothing to write.
        assert!(!reconcile_names(&mut c, [&other], Time::default(), &[]));
    }
}
