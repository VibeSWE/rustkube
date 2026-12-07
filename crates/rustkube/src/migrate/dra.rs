//! Fail-closed `resource.k8s.io` (DRA) guard for snapshot and bundle import.
//!
//! RustKube snapshot/bundle import does not yet support importing DRA
//! (`resource.k8s.io`) objects. Any DRA key or value from any source (etcd,
//! Kine/SQLite, or JSON bundle — leased or not, regardless of UTF-8 validity in
//! the key suffix or which storage key it is filed under) fails closed with a
//! mandatory exit-6 reject that `--skip-rejects` cannot override.

use rk_api_meta::PartialObjectMetadata;
use rk_wire::{DecodeOptions, FieldValidation};

/// Upstream DRA API group.
pub const DRA_GROUP: &str = "resource.k8s.io";

/// Actionable diagnostic emitted for every rejected DRA object.
pub const DRA_REJECT_MSG: &str = "RustKube import does not support DRA (resource.k8s.io) objects yet: \
save their manifests, delete them on the source before taking the snapshot, and re-create them \
through the destination API after cutover";

/// Upstream `resource.k8s.io` etcd storage prefixes (from
/// `k8s.io/kubernetes@v1.37.3/test/integration/etcd/data.go`), matched as raw
/// bytes so invalid-UTF-8 key suffixes cannot bypass the gate.
pub const DRA_STORAGE_PREFIXES: [&[u8]; 7] = [
    b"/registry/deviceclasses/",
    b"/registry/resourceclaims/",
    b"/registry/resourceclaimtemplates/",
    b"/registry/resourceslices/",
    b"/registry/devicetaintrules/",
    b"/registry/resourcepoolstatusrequests/",
    b"/registry/resource.k8s.io/",
];

/// The five DRA kinds served in `resource.k8s.io`.
pub const DRA_KINDS: [&str; 5] = [
    "DeviceClass",
    "DeviceTaintRule",
    "ResourceClaim",
    "ResourceClaimTemplate",
    "ResourceSlice",
];

/// Returns `true` when `key` begins with any upstream DRA storage prefix.
#[must_use]
pub fn has_dra_storage_prefix(key: &[u8]) -> bool {
    DRA_STORAGE_PREFIXES.iter().any(|p| key.starts_with(p))
}

/// Returns `true` when `api_version`'s API group is exactly `resource.k8s.io`.
#[must_use]
pub fn is_dra_group(api_version: &str) -> bool {
    api_version
        .rsplit_once('/')
        .is_some_and(|(group, _)| group == DRA_GROUP)
}

/// Returns `true` when `kind` is one of the five DRA kinds.
#[must_use]
pub fn is_dra_kind(kind: &str) -> bool {
    DRA_KINDS.contains(&kind)
}

/// Returns `true` when a stored protobuf (`k8s\0`) or JSON object value has
/// envelope `TypeMeta.apiVersion` in group `resource.k8s.io`.
#[must_use]
pub fn value_has_dra_group(raw: &[u8]) -> bool {
    if raw.starts_with(b"k8s\0") {
        return rk_wire::parse_unknown(raw)
            .ok()
            .is_some_and(|u| is_dra_group(u.api_version));
    }
    if raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        let opts = DecodeOptions {
            validation: FieldValidation::Ignore,
            max_len: usize::MAX,
            ..DecodeOptions::default()
        };
        let mut warnings = Vec::new();
        if let Ok(pom) = rk_wire::decode_json::<PartialObjectMetadata>(raw, &opts, &mut warnings) {
            return is_dra_group(&pom.type_meta.api_version);
        }
    }
    false
}

/// Formats the mandatory reject reason naming `key`.
#[must_use]
pub fn reject_reason(key: &str) -> String {
    format!("DRA key `{key}`: {DRA_REJECT_MSG}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dra_group_and_prefix_predicates_match_only_resource_k8s_io() {
        assert!(is_dra_group("resource.k8s.io/v1"));
        assert!(is_dra_group("resource.k8s.io/v1beta2"));
        assert!(is_dra_group("resource.k8s.io/v1alpha3"));
        assert!(!is_dra_group("resource.k8s.io.example.com/v1"));
        assert!(!is_dra_group("inventory.example.com/v1"));
        assert!(!is_dra_group("v1"));
        assert!(has_dra_storage_prefix(b"/registry/deviceclasses/\xff"));
        assert!(has_dra_storage_prefix(
            b"/registry/resourcepoolstatusrequests/r1"
        ));
        assert!(!has_dra_storage_prefix(
            b"/registry/resource.k8s.io.example.com/gadgets/g1"
        ));
    }
}
