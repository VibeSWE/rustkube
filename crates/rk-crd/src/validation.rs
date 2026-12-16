//! `ValidateCustomResourceDefinition` / `…Update` / `…StatusUpdate` and the
//! `SetDefaults_CustomResourceDefinition` defaulting.

use rk_api_apiextensions::{
    CustomResourceConversion, CustomResourceDefinition, CustomResourceDefinitionNames,
    CustomResourceDefinitionVersion,
};
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, is_dns1035_label, is_dns1123_subdomain,
    name_is_dns_subdomain, validate_generic_object_meta, validate_generic_object_meta_update,
    validate_immutable_field,
};

use crate::compile::{SchemaAdmission, compile_version_with, old_has_unpruned_defaults};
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
        Some(c) if c.strategy.is_empty() => "None".clone_into(&mut c.strategy),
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

/// Which structural rule set each version's schema is admitted under (F-320
/// ratcheting, like upstream's exemption of unchanged schemas).
#[derive(Copy, Clone)]
enum Ratchet<'a> {
    /// A create: every schema is new, [`SchemaAdmission::Strict`].
    Create,
    /// An update: a version whose schema is semantically equal to the
    /// same-named version of the old object
    /// ([`crate::semantic::schemas_semantically_equal`]: decoded JSON values,
    /// as upstream's `findVersionsWithUnchangedSchemas` compares them) is
    /// [`SchemaAdmission::Unchanged`] (legacy shapes, defaults validated),
    /// any other Strict.
    Update(&'a CustomResourceDefinition),
    /// A persisted object (migration import / export): all Stored.
    Stored,
}

impl Ratchet<'_> {
    fn admission(self, v: &CustomResourceDefinitionVersion) -> SchemaAdmission {
        let unchanged = |old: &CustomResourceDefinition| {
            old.spec
                .versions
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|o| {
                    o.name == v.name
                        && crate::semantic::schemas_semantically_equal(
                            o.schema.as_deref(),
                            v.schema.as_deref(),
                        )
                })
        };
        let ratcheted = match self {
            Self::Create => false,
            Self::Update(old) => unchanged(old),
            Self::Stored => true,
        };
        match (self, ratcheted) {
            (_, false) => SchemaAdmission::Strict,
            (Self::Update(_), true) => SchemaAdmission::Unchanged,
            (_, true) => SchemaAdmission::Stored,
        }
    }

    /// Upstream `requirePrunedDefaults`: lifted on an update whose old
    /// object already has an unpruned default.
    fn require_pruned_defaults(self) -> bool {
        match self {
            Self::Update(old) => !old_has_unpruned_defaults(old),
            Self::Create | Self::Stored => true,
        }
    }
}

/// `ValidateCustomResourceDefinitionSpec` (+ the per-version compile).
fn validate_spec(crd: &CustomResourceDefinition, ratchet: Ratchet<'_>, errs: &mut ErrorList) {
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
    validate_versions(crd, &path.child("versions"), ratchet, errs);
}

/// `spec.versions`: storage / served counts, names and the per-version
/// compile.
fn validate_versions(
    crd: &CustomResourceDefinition,
    vp: &FieldPath,
    ratchet: Ratchet<'_>,
    errs: &mut ErrorList,
) {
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
    let require_pruned = ratchet.require_pruned_defaults();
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
        let _ = compile_version_with(v, &p, errs, ratchet.admission(v), require_pruned);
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
    validate_crd_with(crd, Ratchet::Create)
}

/// [`validate_crd`] for an object that is already persisted (migration
/// import / export): every version's schema compiles with
/// [`SchemaAdmission::Stored`], so a CRD an older release admitted is kept.
/// Every other create check still applies.
#[must_use]
pub fn validate_stored_crd(crd: &CustomResourceDefinition) -> ErrorList {
    validate_crd_with(crd, Ratchet::Stored)
}

fn validate_crd_with(crd: &CustomResourceDefinition, ratchet: Ratchet<'_>) -> ErrorList {
    let mut errs = validate_generic_object_meta(
        &crd.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    validate_metadata_name(crd, &mut errs);
    validate_spec(crd, ratchet, &mut errs);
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

/// `ValidateCustomResourceDefinitionUpdate`. A version whose schema is
/// unchanged (metadata-only updates, finalizer removal, edits to other
/// versions) is compiled as persisted, [`SchemaAdmission::Stored`].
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
    validate_spec(new, Ratchet::Update(old), &mut errs);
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
            validate_versions(
                &crd,
                &FieldPath::new("spec").child("versions"),
                Ratchet::Create,
                &mut errs,
            );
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

    /// F-320 r2 (audit2 A2-1/A2-2): rc16's legacy int-or-string forms are
    /// refused on create and on a changed schema, but a persisted CRD (load,
    /// migration) and an update leaving the schema unchanged keep them.
    #[test]
    fn f320_legacy_int_or_string_schemas_ratchet() {
        // rc16 admitted this (reversed arms), upstream and Strict refuse it.
        let legacy = serde_json::json!({"type": "object", "properties": {"spec": {
            "type": "object", "properties": {"port": {
                "x-kubernetes-int-or-string": true,
                "anyOf": [{"type": "string"}, {"type": "integer"}]}}}}});
        let valid = serde_json::json!({"type": "object", "properties": {"spec": {
            "type": "object", "properties": {"port": {"x-kubernetes-int-or-string": true}}}}});
        let crd = |v1: &serde_json::Value, v2: &serde_json::Value| -> CustomResourceDefinition {
            let j = serde_json::json!({
                "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
                "metadata": {"name": "legacies.f320.example.com", "uid": "u1", "generation": 1,
                    "resourceVersion": "7"},
                "spec": {"group": "f320.example.com", "scope": "Namespaced",
                    "names": {"plural": "legacies", "singular": "legacy", "kind": "Legacy",
                        "listKind": "LegacyList"},
                    "conversion": {"strategy": "None"},
                    "versions": [
                        {"name": "v1", "served": true, "storage": true,
                         "schema": {"openAPIV3Schema": v1}},
                        {"name": "v1beta1", "served": false, "storage": false,
                         "schema": {"openAPIV3Schema": v2}}]},
                "status": {"storedVersions": ["v1"], "acceptedNames": {"plural": "legacies",
                    "singular": "legacy", "kind": "Legacy", "listKind": "LegacyList"}}});
            let raw = serde_json::to_vec(&j).unwrap();
            let mut w = Vec::new();
            rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut w).unwrap()
        };
        let field = |errs: &ErrorList, f: &str| errs.iter().any(|e| e.field.starts_with(f));
        // A legacy served version, and a legacy unserved one beside a valid served one.
        for (old, at) in [
            (crd(&legacy, &valid), "spec.versions[0]"),
            (crd(&valid, &legacy), "spec.versions[1]"),
        ] {
            let errs = validate_crd(&old);
            assert!(field(&errs, at), "create must be Strict: {errs:?}");
            let stored = validate_stored_crd(&old);
            assert!(stored.is_empty(), "migration keeps it: {stored:?}");
            let compiled = crate::compile_crd(&old).expect("load keeps it");
            assert!(compiled.served_version("v1").is_some());
            // Metadata-only update (also the finalizer removal on delete).
            let mut relabeled = old.clone();
            relabeled.metadata.labels = Some([("k".to_owned(), "v".to_owned())].into());
            relabeled.metadata.finalizers = Vec::new();
            let errs = validate_crd_update(&relabeled, &old);
            assert!(errs.is_empty(), "unchanged schema is ratcheted: {errs:?}");
            // Changing the legacy version's schema (keeping the form) is Strict.
            let mut changed = old.clone();
            let i = usize::from(at.ends_with("[1]"));
            let versions = changed.spec.versions.as_mut().unwrap();
            let schema = versions[i].schema.as_mut().unwrap();
            schema.open_api_v3_schema.as_mut().unwrap().description = "edited".to_owned();
            let errs = validate_crd_update(&changed, &old);
            assert!(field(&errs, at), "changed schema must be Strict: {errs:?}");
        }
        // Editing the OTHER version leaves the unchanged legacy one ratcheted.
        let old = crd(&valid, &legacy);
        let mut other = old.clone();
        let versions = other.spec.versions.as_mut().unwrap();
        let schema = versions[0].schema.as_mut().unwrap();
        schema.open_api_v3_schema.as_mut().unwrap().description = "v1 edit".to_owned();
        let errs = validate_crd_update(&other, &old);
        assert!(errs.is_empty(), "{errs:?}");
    }

    /// F-320 audit2 R5-3: an API update validates the defaults of every
    /// structural version, unchanged ones too (upstream's CRD strategy runs
    /// `ValidateDefaults` on them; only CEL cost is skipped), while loading
    /// and migration never do. `requirePrunedDefaults` is lifted when the old
    /// object already has an unpruned default.
    /// A stored one-version CRD whose `spec` has `spec_props`.
    fn crd(spec_props: &serde_json::Value) -> CustomResourceDefinition {
        let j = serde_json::json!({
            "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": "u64ints.f320.example.com", "uid": "u1", "generation": 1,
                "resourceVersion": "7"},
            "spec": {"group": "f320.example.com", "scope": "Namespaced",
                "names": {"plural": "u64ints", "singular": "u64int", "kind": "U64Int",
                    "listKind": "U64IntList"},
                "conversion": {"strategy": "None"},
                "versions": [{"name": "v1", "served": true, "storage": true,
                    "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                        "spec": {"type": "object", "properties": spec_props}}}}}]},
            "status": {"storedVersions": ["v1"], "acceptedNames": {"plural": "u64ints",
                "singular": "u64int", "kind": "U64Int", "listKind": "U64IntList"}}});
        let raw = serde_json::to_vec(&j).unwrap();
        let mut w = Vec::new();
        rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut w).unwrap()
    }

    /// A metadata-only update of `old`.
    fn relabel(old: &CustomResourceDefinition) -> ErrorList {
        let mut new = old.clone();
        new.metadata.labels = Some([("review".to_owned(), "one".to_owned())].into());
        validate_crd_update(&new, old)
    }

    /// `(reason, field)` of every error.
    fn causes(errs: &ErrorList) -> Vec<(&'static str, String)> {
        errs.iter()
            .map(|e| (e.type_.reason(), e.field.clone()))
            .collect()
    }

    const SPEC: &str = "spec.versions[0].schema.openAPIV3Schema.properties[spec]";

    #[test]
    fn f320_r6_updates_validate_defaults_of_unchanged_versions() {
        // An integer default Go decodes as float64 2^63: invalid, but stored.
        let old = crd(&serde_json::json!({"p": {"type": "integer",
            "default": 9_223_372_036_854_775_808_u64}}));
        assert!(
            crate::compile_crd(&old).is_ok(),
            "a stored definition keeps serving"
        );
        assert!(validate_stored_crd(&old).is_empty(), "migration keeps it");
        let errs = relabel(&old);
        assert!(
            errs.iter().any(|e| e
                .field
                .starts_with("spec.versions[0].schema.openAPIV3Schema")
                && e.field.ends_with("properties[p].default")),
            "a relabel validates the unchanged version's default: {errs:?}"
        );
        // An old unpruned default lifts requirePrunedDefaults (its value is
        // still validated); a create requires pruned defaults.
        let unpruned = crd(&serde_json::json!({"p": {"type": "object",
            "properties": {"kept": {"type": "string"}},
            "default": {"kept": "yes", "extra": "unexpected"}}}));
        assert!(crate::old_has_unpruned_defaults(&unpruned));
        assert!(relabel(&unpruned).is_empty(), "{:?}", relabel(&unpruned));
        assert!(!validate_crd(&unpruned).is_empty());
        let bad_value = crd(&serde_json::json!({"p": {"type": "object",
            "properties": {"kept": {"type": "string"}},
            "default": {"kept": 1, "extra": "unexpected"}}}));
        assert!(
            !relabel(&bad_value).is_empty(),
            "values are validated without the prune check"
        );
    }

    /// F-320 audit2 R6-2: an int-or-string node keeps its declared type for
    /// its default, on a create and on a metadata-only update; the CR value
    /// union still admits both forms without a default.
    #[test]
    fn f320_r7_typed_int_or_string_default_meets_its_declared_type() {
        let typed = crd(&serde_json::json!({"p": {"type": "string",
            "x-kubernetes-int-or-string": true, "default": 7}}));
        let want = vec![(
            "FieldValueTypeInvalid",
            format!("{SPEC}.properties[p].default"),
        )];
        assert_eq!(causes(&validate_crd(&typed)), want);
        assert_eq!(causes(&relabel(&typed)), want);
        assert!(crate::compile_crd(&typed).is_ok(), "it stays loadable");
        let plain = crd(&serde_json::json!({"p": {"type": "string",
            "x-kubernetes-int-or-string": true}}));
        assert!(validate_crd(&plain).is_empty());
        let cv = crate::compile_crd(&plain).unwrap();
        let schema = &cv.storage().unwrap().schema;
        for body in [r#"{"spec":{"p":7}}"#, r#"{"spec":{"p":"7"}}"#] {
            let doc = rk_dyndoc::DynDoc::parse_str(body).unwrap();
            assert!(schema.validate(&doc).is_empty(), "{body}");
        }
    }

    /// F-320 audit2 R6-3: a metadata-only update refuses a default that fails
    /// its CEL rule or typed embedded metadata; both stay loadable.
    #[test]
    fn f320_r7_updates_check_default_cel_and_typed_metadata() {
        let rule = crd(
            &serde_json::json!({"p": {"type": "string", "default": "bad",
            "x-kubernetes-validations": [{"rule": "self != 'bad'"}]}}),
        );
        assert_eq!(
            causes(&relabel(&rule)),
            vec![("FieldValueInvalid", format!("{SPEC}.properties[p].default"))]
        );
        assert!(crate::compile_crd(&rule).is_ok());
        let meta = crd(&serde_json::json!({"e": {"type": "object",
            "x-kubernetes-embedded-resource": true, "properties": {"s": {"type": "string"}},
            "default": {"apiVersion": "v1", "kind": "K", "metadata": {"generation": "bad"}}}}));
        assert_eq!(
            causes(&relabel(&meta)),
            vec![(
                "FieldValueInvalid",
                format!("{SPEC}.properties[e].default.metadata")
            )]
        );
        assert!(crate::compile_crd(&meta).is_ok());
        // A rule the default meets passes on create and update.
        let good = crd(
            &serde_json::json!({"p": {"type": "string", "default": "good",
            "x-kubernetes-validations": [{"rule": "self != 'bad'"}]}}),
        );
        assert!(validate_crd(&good).is_empty());
        assert!(relabel(&good).is_empty());
    }

    /// F-320 audit2 R6-4: the default is validated as supplied, before any
    /// child default, in both directions.
    #[test]
    fn f320_r7_supplied_default_is_validated_before_child_defaults() {
        let missing = crd(&serde_json::json!({"p": {"type": "object", "default": {},
            "required": ["x"], "properties": {"x": {"type": "string", "default": "a"}}}}));
        let want = vec![(
            "FieldValueRequired",
            format!("{SPEC}.properties[p].default.x"),
        )];
        assert_eq!(causes(&validate_crd(&missing)), want);
        assert_eq!(causes(&relabel(&missing)), want);
        let max = crd(
            &serde_json::json!({"p": {"type": "object", "default": {"x": "a"},
            "maxProperties": 1, "properties": {"x": {"type": "string"},
                "y": {"type": "string", "default": "b"}}}}),
        );
        assert!(validate_crd(&max).is_empty(), "{:?}", validate_crd(&max));
        assert!(relabel(&max).is_empty(), "{:?}", relabel(&max));
    }

    /// F-320 audit2 R6-5: defaults under `additionalProperties` are not
    /// validated on their own.
    #[test]
    fn f320_r7_defaults_under_additional_properties_are_not_validated() {
        let old = crd(
            &serde_json::json!({"m": {"type": "object", "additionalProperties": {
            "type": "object", "properties": {"x": {"type": "integer", "default": "legacy"}}}}}),
        );
        assert!(crate::compile_crd(&old).is_ok());
        assert!(relabel(&old).is_empty(), "{:?}", relabel(&old));
    }

    /// F-320 audit2 R6-6: only a version that passes upstream's
    /// `ValidateStructural` can lift `requirePrunedDefaults`; a legacy
    /// nonstructural one never does, even when its defaults are unpruned.
    #[test]
    fn f320_r7_only_structural_versions_lift_required_pruning() {
        let e = serde_json::json!({"type": "object", "x-kubernetes-embedded-resource": true,
            "properties": {"s": {"type": "string"}},
            "default": {"apiVersion": "v1", "kind": "K", "metadata": {"name": "n", "bogus": 1}}});
        let replacement = crd(&serde_json::json!({"p": {"type": "object",
            "properties": {"kept": {"type": "string"}}, "default": {"kept": "yes", "extra": "x"}}}));
        let legacy = crd(
            &serde_json::json!({"u": {"x-kubernetes-int-or-string": true,
            "anyOf": [{"type": "string"}, {"type": "integer"}]}, "e": e}),
        );
        assert!(crate::compile_crd(&legacy).is_ok(), "the legacy CRD serves");
        assert!(!crate::old_has_unpruned_defaults(&legacy));
        assert_eq!(
            causes(&validate_crd_update(&replacement, &legacy)),
            vec![("FieldValueInvalid", format!("{SPEC}.properties[p].default"))]
        );
        // A structural old schema with an unpruned default does qualify.
        let structural = crd(&serde_json::json!({"e": e}));
        assert!(crate::old_has_unpruned_defaults(&structural));
        let errs = validate_crd_update(&replacement, &structural);
        assert!(errs.is_empty(), "{errs:?}");
    }

    /// F-320 audit2 R4-2: the JSON comparator of `semantic.rs` differs from
    /// Go only for invalid UTF-8 inside a schema value (Go reads each bad
    /// byte as U+FFFD). Its served callers, the update ratchet
    /// (`Ratchet::admission`) and the generation check
    /// (`crd_specs_semantically_equal`, rk-apiserver `kind.rs` `spec_eq`),
    /// only act on CRDs that compile, and such a value (a JSON-wire body is
    /// refused earlier; only `set_raw_bytes` on the protobuf wire can store
    /// it) never compiles under any admission mode. So a create, an update
    /// whichever mode the comparator picks, a load and a migration all refuse
    /// it, and no answer of the comparator is ever used for it.
    #[test]
    fn f320_r4_2_invalid_utf8_schema_values_never_compile() {
        let mut bad = crd(&serde_json::json!({"p": {"type": "string", "default": "x"}}));
        let p = bad
            .spec
            .versions
            .as_mut()
            .and_then(|v| v.first_mut())
            .and_then(|v| v.schema.as_mut())
            .and_then(|s| s.open_api_v3_schema.as_mut())
            .and_then(|s| s.properties.as_mut())
            .and_then(|m| m.get_mut("spec"))
            .and_then(|s| s.properties.as_mut())
            .and_then(|m| m.get_mut("p"))
            .unwrap();
        p.default = Some(rk_api_meta::wellknown::Json::new(b"\"\xff\"".to_vec()));
        let v = bad.spec.versions.as_ref().and_then(|v| v.first()).unwrap();
        let path = FieldPath::new("spec").child("versions").index(0);
        for admission in [
            SchemaAdmission::Strict,
            SchemaAdmission::Unchanged,
            SchemaAdmission::Stored,
        ] {
            let mut errs = ErrorList::new();
            let compiled = crate::compile_version_as(v, &path, &mut errs, admission);
            assert!(compiled.is_none() && !errs.is_empty(), "{admission:?}");
        }
        assert!(
            crate::compile_crd(&bad).is_err(),
            "load, refresh, watch, migration"
        );
        assert!(!validate_crd(&bad).is_empty(), "create");
        let good = crd(&serde_json::json!({"p": {"type": "string", "default": "\u{fffd}"}}));
        assert!(!validate_crd_update(&bad, &good).is_empty(), "update");
        assert!(
            !validate_crd_update(&bad, &bad).is_empty(),
            "unchanged update"
        );
    }

    /// F-320 audit2 R7-2: an embedded resource without properties (and
    /// without preserve-unknown-fields) fails upstream `ValidateStructural`
    /// (`validation.go:190-192`), so its unpruned default lifts nothing;
    /// nor does an embedded `kind` that is not a string (`:177-181`).
    #[test]
    fn f320_r7_2_nonstructural_embedded_resources_lift_no_pruning() {
        let replacement = crd(&serde_json::json!({"p": {"type": "object",
            "properties": {"kept": {"type": "string"}}, "default": {"kept": "yes", "extra": "x"}}}));
        let default = serde_json::json!({"apiVersion": "v1", "kind": "K",
            "metadata": {"name": "n", "bogus": 1}});
        let bare = crd(&serde_json::json!({"e": {"type": "object",
            "x-kubernetes-embedded-resource": true, "default": default}}));
        assert!(crate::compile_crd(&bare).is_ok(), "the old CRD serves");
        assert!(!crate::old_has_unpruned_defaults(&bare));
        assert_eq!(
            causes(&validate_crd_update(&replacement, &bare)),
            vec![("FieldValueInvalid", format!("{SPEC}.properties[p].default"))]
        );
        let int_kind = crd(&serde_json::json!({"e": {"type": "object",
            "x-kubernetes-embedded-resource": true,
            "properties": {"kind": {"type": "integer"}, "s": {"type": "string"}},
            "default": default}}));
        assert!(!crate::old_has_unpruned_defaults(&int_kind));
        // Preserving unknown fields, no properties are needed.
        let preserving = crd(&serde_json::json!({"e": {"type": "object",
            "x-kubernetes-embedded-resource": true, "x-kubernetes-preserve-unknown-fields": true,
            "default": default}}));
        assert!(crate::old_has_unpruned_defaults(&preserving));
    }
}
