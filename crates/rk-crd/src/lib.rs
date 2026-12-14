//! # `rk-crd` — Tier-1 dynamic CustomResourceDefinition engine (Track 03 §2.4)
//!
//! Everything the API server needs to serve `apiextensions.k8s.io/v1`
//! `CustomResourceDefinition`s and the custom resources they declare, minus
//! storage and transport (which stay in `rk-apiserver`):
//!
//! * [`validation`] — `ValidateCustomResourceDefinition` /
//!   `ValidateCustomResourceDefinitionUpdate` / status validation: names
//!   (`<plural>.<group>`, DNS-1035 plural / singular / kind / listKind /
//!   shortNames / categories), versions (exactly one `storage`, at least one
//!   `served`, unique DNS-1035 names, a structural `openAPIV3Schema` per
//!   version), `x-kubernetes-validations` CEL compilation and cost budget,
//!   subresource and printer-column JSONPaths, immutable `group` /
//!   `names.plural` (and `scope` / `names.kind` once established), and
//!   `status.storedVersions` consistency.
//! * [`compile`] — the per-version compiled IR ([`CompiledVersion`]) built once
//!   at CRD admit time: the [`rk_schema::CompiledSchema`] (fused decode +
//!   prune, defaulting, structural validation with KEP-4008 ratcheting), the
//!   [`cel::CelTree`] of every `x-kubernetes-validations` rule set (with
//!   `oldSelf` correlation), the [`rk_ssa::smd::DynSchema`] registry for
//!   server-side apply, printer columns, `/scale` paths and selectable fields.
//! * [`registry`] — the immutable [`TypeRegistry`] snapshot (GVR → compiled
//!   CRD) behind an atomically swapped [`CrdRegistry`]: readers clone one
//!   `Arc` and never block writers' compilation.
//! * [`status`] — naming / establishing controller logic (`NamesAccepted`,
//!   `Established`, `Terminating`, `status.acceptedNames`).
//! * [`conversion`] — `strategy: Webhook` `ConversionReview` codec and strict
//!   response verification over a server-supplied [`ConversionTransport`].
//! * [`table`] — server-side `meta.k8s.io/v1` `Table`s of custom resources
//!   from `additionalPrinterColumns`.
//!
//! Zero async, zero I/O, zero `unsafe`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod cel;
pub mod compile;
pub mod conversion;
pub mod gojson;
mod meta_coerce;
pub mod registry;
pub mod reserved;
pub mod semantic;
pub mod status;
pub mod table;
pub mod validation;
pub mod warnings;

pub use compile::{
    CompiledCrd, CompiledVersion, PrinterColumn, ScalePaths, SchemaAdmission, compile_crd,
    compile_version_as, compile_version_with, old_has_unpruned_defaults, spec_digest,
};
pub use conversion::{ConversionFuture, ConversionTransport, WebhookConverter};
pub use registry::{CrdRegistry, TypeRegistry};
pub use reserved::BuiltinNames;
pub use status::{NamesOutcome, accepted_names, set_condition};

/// `apiextensions.k8s.io`.
pub const GROUP: &str = "apiextensions.k8s.io";
/// `apiextensions.k8s.io/v1`.
pub const API_VERSION: &str = "apiextensions.k8s.io/v1";
/// The finalizer the CRD cleanup controller owns: every custom resource is
/// deleted before the CRD itself is removed.
pub const CLEANUP_FINALIZER: &str = "customresourcecleanup.apiextensions.k8s.io";
/// Storage prefix of `customresourcedefinitions`.
pub const CRD_PREFIX: &str = "/registry/apiextensions.k8s.io/customresourcedefinitions/";

/// CRD condition types (`apiextensions/v1` `CustomResourceDefinitionConditionType`).
pub mod condition {
    /// `Established`: the API is served.
    pub const ESTABLISHED: &str = "Established";
    /// `NamesAccepted`: the names do not conflict.
    pub const NAMES_ACCEPTED: &str = "NamesAccepted";
    /// `NonStructuralSchema`: a schema is not structural (never set for v1:
    /// v1 CRDs must be structural).
    pub const NON_STRUCTURAL_SCHEMA: &str = "NonStructuralSchema";
    /// `Terminating`: the CRD is being deleted.
    pub const TERMINATING: &str = "Terminating";
}

/// Root of every custom resource storage key: an isolated namespace that
/// no built-in resource prefix (`/registry/<resource>/` or
/// `/registry/<group>/<resource>/`) can ever share, because no built-in
/// resource or group is named `crds`.
pub const CR_STORAGE_ROOT: &str = "/registry/crds/";

/// Storage key prefix of the custom resources of `group` / `plural`:
/// `/registry/crds/<group>/<plural>/` (see [`CR_STORAGE_ROOT`]).
#[must_use]
pub fn storage_prefix(group: &str, plural: &str) -> String {
    let mut s = String::with_capacity(CR_STORAGE_ROOT.len() + group.len() + plural.len() + 2);
    s.push_str(CR_STORAGE_ROOT);
    s.push_str(group);
    s.push('/');
    s.push_str(plural);
    s.push('/');
    s
}

/// Whether `prefix` is a well-formed custom resource prefix of `group` /
/// `plural` (the independent ownership check the cleanup controller runs
/// before deleting anything under it): exactly
/// `/registry/crds/<group>/<plural>/` with `group` / `plural` free of `/`
/// and non-empty.
#[must_use]
pub fn owns_prefix(prefix: &str, group: &str, plural: &str) -> bool {
    let ok_seg = |s: &str| !s.is_empty() && !s.contains('/') && s != "." && s != "..";
    ok_seg(group) && ok_seg(plural) && prefix == storage_prefix(group, plural)
}

/// The storage key of CRD `name` (`<CRD_PREFIX><name>`): custom resource
/// writes compare its exact `mod_revision` ([`CompiledCrd::mod_rev`]) in
/// their store transaction, and watches bind to exactly this key.
#[must_use]
pub fn crd_key(name: &str) -> String {
    let mut s = String::with_capacity(CRD_PREFIX.len() + name.len());
    s.push_str(CRD_PREFIX);
    s.push_str(name);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_resource_storage_is_isolated() {
        let p = storage_prefix("events.k8s.io", "events");
        assert_eq!(p, "/registry/crds/events.k8s.io/events/");
        assert!(!p.starts_with("/registry/events.k8s.io/"));
        assert!(!p.starts_with(CRD_PREFIX) && !CRD_PREFIX.starts_with(CR_STORAGE_ROOT));
        assert_eq!(
            crd_key("widgets.example.com"),
            format!("{CRD_PREFIX}widgets.example.com")
        );
        assert!(owns_prefix(&p, "events.k8s.io", "events"));
        assert!(!owns_prefix("/registry/events/", "events.k8s.io", "events"));
        assert!(!owns_prefix(&storage_prefix("a", ".."), "a", ".."));
        assert!(!owns_prefix(&storage_prefix("", "x"), "", "x"));
        // No built-in resource is named like the isolated root.
        assert!(
            reserved::UPSTREAM
                .iter()
                .all(|b| b.plural != "crds" && b.group != "crds")
        );
    }
}
