//! `resource.k8s.io` (DRA) strict v1-only guard for snapshot and bundle import.
//!
//! RustKube serves and stores all five DRA kinds (`deviceclasses`,
//! `resourceclaims`, `resourceclaimtemplates`, `resourceslices`,
//! `devicetaintrules`) as `resource.k8s.io/v1`.
//!
//! Import fails **closed** (exit 6, no checkpoint written) on:
//! * Any non-`v1` DRA envelope (`resource.k8s.io/v1beta1`, `v1beta2`,
//!   `v1alpha3`, etc.), with an actionable message telling the operator how to
//!   rewrite objects to storage version `v1` on the source cluster.
//! * Any unknown protobuf field tag (such as historical k8s v1.36 `Device` tag
//!   13 `nodeAllocatableResourceMappings`) or unknown JSON field, via
//!   [`FieldValidation::Strict`].
//!
//! Opaque driver `parameters` (`runtime.RawExtension`) are carried by `rk-wire`
//! as raw bytes without `serde_json::Value` parsing, preserving arbitrary
//! integer precision and nesting up to `rk_wire::DEFAULT_MAX_DEPTH` (256).
// Follow-up: beta/alpha DRA conversion is intentionally omitted from the import
// path so storage-version translation never drops fields or mutates opaque
// driver parameters.

use rk_api_meta::PartialObjectMetadata;
use rk_wire::{DecodeOptions, FieldValidation};

/// `resource.k8s.io/v1` — the only DRA storage version accepted by import.
pub const API_VERSION_V1: &str = "resource.k8s.io/v1";

/// Prefix of every `resource.k8s.io/*` API version.
const DRA_GROUP_PREFIX: &str = "resource.k8s.io/";

/// Strict decode options used for all DRA objects (rejects both unknown
/// protobuf tags and unknown JSON fields).
#[must_use]
pub fn strict_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Strict,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// Returns `true` when `api_version` is a non-`v1` version in `resource.k8s.io`
/// (e.g. `resource.k8s.io/v1beta1`, `v1beta2`, `v1alpha3`).
#[must_use]
pub fn is_non_v1_dra_version(api_version: &str) -> bool {
    api_version.starts_with(DRA_GROUP_PREFIX) && api_version != API_VERSION_V1
}

/// Probes the `apiVersion` of a stored protobuf envelope or JSON object
/// without constructing a `serde_json::Value` (so deep opaque payloads such as
/// 130-deep `RawExtension` parameters are never rejected by `serde_json`'s
/// 128-level recursion limit).
#[must_use]
pub fn probe_api_version(raw: &[u8]) -> Option<String> {
    if raw.starts_with(b"k8s\0") {
        let u = rk_wire::parse_unknown(raw).ok()?;
        return (!u.api_version.is_empty()).then(|| u.api_version.to_owned());
    }
    if raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        let probe_opts = DecodeOptions {
            validation: FieldValidation::Ignore,
            max_len: usize::MAX,
            ..DecodeOptions::default()
        };
        let mut warnings = Vec::new();
        let pom: PartialObjectMetadata =
            rk_wire::decode_json(raw, &probe_opts, &mut warnings).ok()?;
        let av = pom.type_meta.api_version;
        return (!av.is_empty()).then_some(av);
    }
    None
}

/// Fails closed with an actionable remediation message when `raw` is stored
/// under a non-`v1` `resource.k8s.io/*` API version.
///
/// # Errors
/// Returns an error naming `key`, its stored `apiVersion`, and the `kubectl` /
/// `storage-version-migrator` remediation when `raw` is a beta/alpha DRA
/// envelope.
pub fn reject_if_non_v1(key: &str, resource: &str, raw: &[u8]) -> Result<(), String> {
    if let Some(av) = probe_api_version(raw)
        && is_non_v1_dra_version(&av)
    {
        return Err(format!(
            "DRA key `{key}` is stored as `{av}` (only `{API_VERSION_V1}` is accepted); \
             rewrite DRA objects to storage version v1 on the source cluster \
             (e.g. `kubectl get {resource} -A -o json | kubectl replace -f -`, or storage-version-migrator) \
             and re-take the snapshot"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_v1_dra_versions_are_detected() {
        assert!(!is_non_v1_dra_version("resource.k8s.io/v1"));
        assert!(is_non_v1_dra_version("resource.k8s.io/v1beta1"));
        assert!(is_non_v1_dra_version("resource.k8s.io/v1beta2"));
        assert!(is_non_v1_dra_version("resource.k8s.io/v1alpha3"));
        assert!(!is_non_v1_dra_version("apps/v1"));
    }
}
