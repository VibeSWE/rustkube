//! `ValidateCustomResourceDefinition` / `…Update` / `…StatusUpdate` and the
//! `SetDefaults_CustomResourceDefinition` defaulting.

use rk_api_apiextensions::{
    CustomResourceConversion, CustomResourceDefinition, CustomResourceDefinitionNames,
};
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, is_dns1035_label, is_dns1123_subdomain,
    name_is_dns_subdomain, validate_generic_object_meta, validate_generic_object_meta_update,
    validate_immutable_field,
};

use crate::compile::compile_version;
use crate::condition;

/// `SetDefaults_CustomResourceDefinition` (+ `…Spec`): `names.singular` =
/// lowercase kind, `names.listKind` = `<Kind>List`, conversion `None`.
pub fn set_defaults(crd: &mut CustomResourceDefinition) {
    let n = &mut crd.spec.names;
    if n.singular.is_empty() {
        n.singular = n.kind.to_lowercase();
    }
    if n.list_kind.is_empty() && !n.kind.is_empty() {
        n.list_kind = format!("{}List", n.kind);
    }
    match crd.spec.conversion.as_deref_mut() {
        None => {
            crd.spec.conversion = Some(Box::new(CustomResourceConversion {
                strategy: "None".to_owned(),
                webhook: None,
            }));
        }
        Some(c) if c.strategy.is_empty() => c.strategy = "None".to_owned(),
        Some(_) => {}
    }
}

fn join(errs: &[String]) -> String {
    errs.join(",")
}

/// A non-empty `names` member that must be a DNS-1035 label (`plural`,
/// `singular`).
fn validate_dns1035_name(v: &str, path: &FieldPath, errs: &mut ErrorList) {
    let e = is_dns1035_label(v);
    if !v.is_empty() && !e.is_empty() {
        errs.push(FieldError::invalid(path, v, join(&e)));
    }
}

/// `spec.group`: required, a DNS-1123 subdomain with at least one dot.
fn validate_group(group: &str, path: &FieldPath, errs: &mut ErrorList) {
    if group.is_empty() {
        errs.push(FieldError::required(path, ""));
        return;
    }
    let e = is_dns1123_subdomain(group);
    if !e.is_empty() {
        errs.push(FieldError::invalid(path, group, join(&e)));
    } else if group.split('.').count() < 2 {
        errs.push(FieldError::invalid(
            path,
            group,
            "should be a domain with at least one dot",
        ));
    }
}

/// `spec.names.plural`: required (`ValidateCustomResourceDefinitionSpec`).
fn validate_plural_required(plural: &str, path: &FieldPath, errs: &mut ErrorList) {
    if plural.is_empty() {
        errs.push(FieldError::required(path, ""));
    }
}

/// The identity rules of `ValidateCustomResourceDefinition`, through the very
/// checks [`validate_crd`] runs: `metadata.name` a DNS-1123 subdomain of at most
/// 253 bytes (`NameIsDNSSubdomain`, as `ValidateObjectMeta` applies it) equal to
/// `spec.names.plural + "." + spec.group`, the group a DNS-1123 subdomain with at
/// least one dot, the plural required and a DNS-1035 label. The migration import
/// (F-329) applies them first, before it trusts anything else of a definition.
#[must_use]
pub fn validate_identity(crd: &CustomResourceDefinition) -> ErrorList {
    let mut errs = ErrorList::new();
    let name = &crd.metadata.name;
    let e = name_is_dns_subdomain(name, false);
    if !e.is_empty() {
        let path = FieldPath::new("metadata").child("name");
        errs.push(FieldError::invalid(&path, name.as_str(), join(&e)));
    }
    validate_metadata_name(crd, &mut errs);
    let spec = FieldPath::new("spec");
    validate_group(&crd.spec.group, &spec.child("group"), &mut errs);
    let plural = spec.child("names").child("plural");
    validate_plural_required(&crd.spec.names.plural, &plural, &mut errs);
    validate_dns1035_name(&crd.spec.names.plural, &plural, &mut errs);
    errs
}

/// `ValidateCustomResourceDefinitionNames`.
fn validate_names(names: &CustomResourceDefinitionNames, path: &FieldPath, errs: &mut ErrorList) {
    validate_dns1035_name(&names.plural, &path.child("plural"), errs);
    validate_dns1035_name(&names.singular, &path.child("singular"), errs);
    let kind_lc = names.kind.to_lowercase();
    let e = is_dns1035_label(&kind_lc);
    if !names.kind.is_empty() && !e.is_empty() {
        errs.push(FieldError::invalid(
            &path.child("kind"),
            names.kind.as_str(),
            format!(
                "may have mixed case, but should otherwise match: {}",
                join(&e)
            ),
        ));
    }
    let list_lc = names.list_kind.to_lowercase();
    let e = is_dns1035_label(&list_lc);
    if !names.list_kind.is_empty() && !e.is_empty() {
        errs.push(FieldError::invalid(
            &path.child("listKind"),
            names.list_kind.as_str(),
            format!(
                "may have mixed case, but should otherwise match: {}",
                join(&e)
            ),
        ));
    }
    for (i, s) in names.short_names.iter().enumerate() {
        let e = is_dns1035_label(s);
        if !e.is_empty() {
            errs.push(FieldError::invalid(
                &path.child("shortNames").index(i),
                s.as_str(),
                join(&e),
            ));
        }
    }
    if !names.kind.is_empty() && names.kind == names.list_kind {
        errs.push(FieldError::invalid(
            &path.child("listKind"),
            names.list_kind.as_str(),
            "kind and listKind may not be the same or parsing will be broken",
        ));
    }
    for (i, c) in names.categories.iter().enumerate() {
        let e = is_dns1035_label(c);
        if !e.is_empty() {
            errs.push(FieldError::invalid(
                &path.child("categories").index(i),
                c.as_str(),
                join(&e),
            ));
        }
    }
}

/// `ValidateCustomResourceDefinitionSpec` (+ the per-version compile).
fn validate_spec(crd: &CustomResourceDefinition, errs: &mut ErrorList) {
    let spec = &crd.spec;
    let path = FieldPath::new("spec");
    validate_group(&spec.group, &path.child("group"), errs);
    match spec.scope.as_str() {
        "" => errs.push(FieldError::required(&path.child("scope"), "")),
        "Cluster" | "Namespaced" => {}
        s => errs.push(FieldError::not_supported(
            &path.child("scope"),
            s,
            &["Cluster", "Namespaced"],
        )),
    }
    let names = path.child("names");
    validate_plural_required(&spec.names.plural, &names.child("plural"), errs);
    if spec.names.singular.is_empty() {
        errs.push(FieldError::required(&names.child("singular"), ""));
    }
    if spec.names.kind.is_empty() {
        errs.push(FieldError::required(&names.child("kind"), ""));
    }
    if spec.names.list_kind.is_empty() {
        errs.push(FieldError::required(&names.child("listKind"), ""));
    }
    validate_names(&spec.names, &names, errs);
    if spec.preserve_unknown_fields {
        errs.push(FieldError::invalid(
            &path.child("preserveUnknownFields"),
            true,
            "must be false",
        ));
    }
    if let Some(c) = spec.conversion.as_deref() {
        let cp = path.child("conversion").child("strategy");
        match c.strategy.as_str() {
            "None" => {
                if c.webhook.is_some() {
                    errs.push(FieldError::forbidden(
                        &path.child("conversion").child("webhook"),
                        "should not be set when strategy is not set to Webhook",
                    ));
                }
            }
            "Webhook" => crate::conversion::validate_webhook(
                c.webhook.as_deref(),
                &path.child("conversion"),
                errs,
            ),
            s => errs.push(FieldError::not_supported(&cp, s, &["None", "Webhook"])),
        }
    }
    validate_versions(crd, &path.child("versions"), errs);
}

/// `spec.versions`: storage / served counts, names and the per-version
/// compile.
fn validate_versions(crd: &CustomResourceDefinition, vp: &FieldPath, errs: &mut ErrorList) {
    let versions = crd.spec.versions.as_deref().unwrap_or_default();
    if versions.is_empty() {
        errs.push(FieldError::invalid(
            vp,
            BadValue::GoSyntax("[]".to_owned()),
            "must have exactly one version marked as storage version",
        ));
    }
    let storage = versions.iter().filter(|v| v.storage).count();
    if !versions.is_empty() && storage != 1 {
        errs.push(FieldError::invalid(
            vp,
            BadValue::Omitted,
            "must have exactly one version marked as storage version",
        ));
    }
    if !versions.is_empty() && !versions.iter().any(|v| v.served) {
        errs.push(FieldError::invalid(
            vp,
            BadValue::Omitted,
            "must have at least one version marked as served",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for (i, v) in versions.iter().enumerate() {
        let p = vp.index(i);
        if v.name.is_empty() {
            errs.push(FieldError::required(&p.child("name"), ""));
        } else {
            let e = is_dns1035_label(&v.name);
            if !e.is_empty() {
                errs.push(FieldError::invalid(
                    &p.child("name"),
                    v.name.as_str(),
                    join(&e),
                ));
            }
            if !seen.insert(v.name.as_str()) {
                errs.push(FieldError::duplicate(&p.child("name"), v.name.as_str()));
            }
        }
        if !v.deprecated && v.deprecation_warning.is_some() {
            errs.push(FieldError::invalid(
                &p.child("deprecationWarning"),
                v.deprecation_warning.clone().unwrap_or_default(),
                "can only be set for deprecated versions",
            ));
        }
        if let Some(w) = v.deprecation_warning.as_deref() {
            let wp = p.child("deprecationWarning");
            if w.len() > 256 {
                errs.push(FieldError::too_long(&wp, 256));
            }
            if w.trim().is_empty() {
                errs.push(FieldError::invalid(&wp, w, "must not be empty"));
            } else if !warning_printable(w) {
                errs.push(FieldError::invalid(
                    &wp,
                    w,
                    "must only contain printable UTF-8 characters",
                ));
            }
        }
        let _ = compile_version(v, &p, errs);
    }
}

/// `warningPrintable`: every character is printable (no control
/// characters; a `Warning` header value can carry it verbatim).
#[must_use]
pub fn warning_printable(w: &str) -> bool {
    w.chars().all(|c| !c.is_control())
}

/// `ValidateCustomResourceDefinitionStoredVersions`.
fn validate_stored_versions(crd: &CustomResourceDefinition, errs: &mut ErrorList) {
    let path = FieldPath::new("status").child("storedVersions");
    let stored = crd.status.stored_versions.as_deref().unwrap_or_default();
    if stored.is_empty() {
        errs.push(FieldError::invalid(
            &path,
            BadValue::GoSyntax("[]string(nil)".to_owned()),
            "must have at least one stored version",
        ));
        return;
    }
    let versions = crd.spec.versions.as_deref().unwrap_or_default();
    for (i, s) in stored.iter().enumerate() {
        if !versions.iter().any(|v| &v.name == s) {
            errs.push(FieldError::invalid(
                &path.index(i),
                s.as_str(),
                "must appear in spec.versions",
            ));
        }
    }
    if let Some(sv) = versions.iter().find(|v| v.storage) {
        if !stored.contains(&sv.name) {
            errs.push(FieldError::invalid(
                &path,
                BadValue::string_list(Some(stored)),
                format!("must have the storage version {}", sv.name),
            ));
        }
    }
}

/// `ValidateCustomResourceDefinitionStatus` (accepted names).
fn validate_status(crd: &CustomResourceDefinition, errs: &mut ErrorList) {
    let path = FieldPath::new("status").child("acceptedNames");
    validate_names(&crd.status.accepted_names, &path, errs);
}

fn validate_metadata_name(crd: &CustomResourceDefinition, errs: &mut ErrorList) {
    let want = format!("{}.{}", crd.spec.names.plural, crd.spec.group);
    if crd.metadata.name != want {
        errs.push(FieldError::invalid(
            &FieldPath::new("metadata").child("name"),
            crd.metadata.name.as_str(),
            "must be spec.names.plural+\".\"+spec.group",
        ));
    }
}

/// `ValidateCustomResourceDefinition` (create).
#[must_use]
pub fn validate_crd(crd: &CustomResourceDefinition) -> ErrorList {
    let mut errs = validate_generic_object_meta(
        &crd.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    validate_metadata_name(crd, &mut errs);
    validate_spec(crd, &mut errs);
    validate_status(crd, &mut errs);
    validate_stored_versions(crd, &mut errs);
    errs
}

fn established(crd: &CustomResourceDefinition) -> bool {
    crd.status
        .conditions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|c| c.type_ == condition::ESTABLISHED && c.status == "True")
}

/// `ValidateCustomResourceDefinitionUpdate`.
#[must_use]
pub fn validate_crd_update(
    new: &CustomResourceDefinition,
    old: &CustomResourceDefinition,
) -> ErrorList {
    let mut errs = validate_generic_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    );
    validate_metadata_name(new, &mut errs);
    validate_spec(new, &mut errs);
    let spec = FieldPath::new("spec");
    errs.append(validate_immutable_field(
        new.spec.group.as_str(),
        old.spec.group.as_str(),
        &spec.child("group"),
        || BadValue::from(new.spec.group.as_str()),
    ));
    errs.append(validate_immutable_field(
        new.spec.names.plural.as_str(),
        old.spec.names.plural.as_str(),
        &spec.child("names").child("plural"),
        || BadValue::from(new.spec.names.plural.as_str()),
    ));
    if established(old) {
        errs.append(validate_immutable_field(
            new.spec.scope.as_str(),
            old.spec.scope.as_str(),
            &spec.child("scope"),
            || BadValue::from(new.spec.scope.as_str()),
        ));
        errs.append(validate_immutable_field(
            new.spec.names.kind.as_str(),
            old.spec.names.kind.as_str(),
            &spec.child("names").child("kind"),
            || BadValue::from(new.spec.names.kind.as_str()),
        ));
    }
    validate_status(new, &mut errs);
    validate_stored_versions(new, &mut errs);
    errs
}

/// `ValidateUpdateCustomResourceDefinitionStatus`.
#[must_use]
pub fn validate_crd_status_update(
    new: &CustomResourceDefinition,
    old: &CustomResourceDefinition,
) -> ErrorList {
    let mut errs = validate_generic_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    );
    validate_status(new, &mut errs);
    validate_stored_versions(new, &mut errs);
    errs
}

/// The `storage: true` version name.
#[must_use]
pub fn storage_version(crd: &CustomResourceDefinition) -> Option<&str> {
    crd.spec
        .versions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|v| v.storage)
        .map(|v| v.name.as_str())
}

/// Strategy `PrepareForCreate`: reset status, `generation = 1`,
/// `storedVersions = [storage version]`.
pub fn prepare_for_create(crd: &mut CustomResourceDefinition) {
    crd.status = rk_api_apiextensions::CustomResourceDefinitionStatus::default();
    crd.metadata.generation = 1;
    if let Some(sv) = storage_version(crd).map(str::to_owned) {
        crd.status.stored_versions = Some(vec![sv]);
    }
}

/// Strategy `PrepareForUpdate`: keep the old status, bump `generation` on a
/// spec change and record the (new) storage version in `storedVersions`.
pub fn prepare_for_update(crd: &mut CustomResourceDefinition, old: &CustomResourceDefinition) {
    crd.status = old.status.clone();
    crd.metadata.generation = old.metadata.generation;
    if crd.spec != old.spec {
        crd.metadata.generation = old.metadata.generation.saturating_add(1);
    }
    if let Some(sv) = storage_version(crd).map(str::to_owned) {
        let stored = crd.status.stored_versions.get_or_insert_with(Vec::new);
        if !stored.contains(&sv) {
            stored.push(sv);
        }
    }
}

/// Strategy `PrepareForUpdate` of `/status`: keep the old spec (and
/// metadata other than labels / annotations / finalizers stay the
/// caller's concern).
pub fn prepare_for_status_update(
    crd: &mut CustomResourceDefinition,
    old: &CustomResourceDefinition,
) {
    crd.spec = old.spec.clone();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A definition named `<plural>.<group>`.
    fn named(plural: &str, group: &str) -> CustomResourceDefinition {
        let mut crd = CustomResourceDefinition::default();
        crd.metadata.name = format!("{plural}.{group}");
        crd.spec.group = group.to_owned();
        crd.spec.names.plural = plural.to_owned();
        crd
    }

    /// A group of `n` labels of `len` bytes each (`a…`, `b…`, …).
    fn long_group(len: usize, n: u8) -> String {
        (0..n)
            .map(|i| char::from(b'a' + i).to_string().repeat(len))
            .collect::<Vec<_>>()
            .join(".")
    }

    /// F-329-A2-R7-1: an empty plural is refused by the identity checks (the
    /// name `.example.com` is `<plural>.<group>` for it).
    #[test]
    fn identity_requires_a_plural() {
        let errs = validate_identity(&named("", "example.com"));
        assert!(
            errs.iter()
                .any(|e| e.field == "spec.names.plural" && e.to_string().contains("Required")),
            "an empty plural passed the identity checks: {errs:?}"
        );
    }

    /// F-329-A2-R7-1: a 254-byte name is refused by the identity checks; the
    /// same rules pass a 253-byte one (the control).
    #[test]
    fn identity_limits_the_name_to_253_bytes() {
        let over = named("things", &long_group(61, 4));
        assert_eq!(over.metadata.name.len(), 254);
        let errs = validate_identity(&over);
        assert!(
            errs.iter()
                .any(|e| e.field == "metadata.name" && e.to_string().contains("253")),
            "a 254-byte name passed the identity checks: {errs:?}"
        );
        let mut group = long_group(61, 3);
        group.push('.');
        group.push_str(&"d".repeat(60));
        let max = named("things", &group);
        assert_eq!(max.metadata.name.len(), 253);
        assert!(validate_identity(&max).is_empty());
    }

    #[test]
    fn deprecation_warnings_must_be_printable_and_non_empty() {
        assert!(warning_printable("v1beta1 is deprecated; use v1 ✓"));
        assert!(!warning_printable("bad\nwarning"));
        assert!(!warning_printable("bell\u{7}"));
        let mut crd = CustomResourceDefinition::default();
        let mut v = rk_api_apiextensions::CustomResourceDefinitionVersion {
            name: "v1".to_owned(),
            served: true,
            storage: true,
            deprecated: true,
            ..Default::default()
        };
        for (w, want) in [
            ("", Some("must not be empty")),
            ("   ", Some("must not be empty")),
            ("line\nbreak", Some("printable")),
            ("fine", None),
        ] {
            v.deprecation_warning = Some(w.to_owned());
            crd.spec.versions = Some(vec![v.clone()]);
            let mut errs = ErrorList::new();
            validate_versions(&crd, &FieldPath::new("spec").child("versions"), &mut errs);
            let hit = errs
                .iter()
                .find(|e| e.field.ends_with("deprecationWarning"))
                .map(|e| e.detail.clone());
            match want {
                Some(msg) => assert!(hit.is_some_and(|d| d.contains(msg)), "{w:?}: {errs:?}"),
                None => assert!(hit.is_none(), "{w:?}: {errs:?}"),
            }
        }
    }
}
