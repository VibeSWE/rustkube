//! Fail-closed `resource.k8s.io` (DRA) storage-prefix guard for snapshot import.
//!
//! RustKube snapshot import does not yet support DRA (`resource.k8s.io`)
//! objects. Any key under an upstream DRA storage prefix from a snapshot source
//! (etcd or Kine/SQLite — leased or not, regardless of UTF-8 validity in the
//! key suffix) fails closed with a mandatory exit-6 reject that
//! `--skip-rejects` cannot override.

/// Actionable diagnostic emitted for every rejected DRA storage key.
pub const DRA_REJECT_MSG: &str = "RustKube import does not support DRA (resource.k8s.io) objects yet: \
save their manifests, delete them on the source before taking the snapshot, and re-create them \
through the destination API after cutover";

/// Upstream `resource.k8s.io` etcd storage prefixes (from
/// `k8s.io/kubernetes@v1.37.3/test/integration/etcd/data.go`: upstream stores
/// DRA built-ins only at these six group-less prefixes, never under
/// `/registry/resource.k8s.io/`, which belongs to CRDs in that group), matched
/// as raw bytes so invalid-UTF-8 key suffixes cannot bypass the gate.
pub const DRA_STORAGE_PREFIXES: [&[u8]; 6] = [
    b"/registry/deviceclasses/",
    b"/registry/resourceclaims/",
    b"/registry/resourceclaimtemplates/",
    b"/registry/resourceslices/",
    b"/registry/devicetaintrules/",
    b"/registry/resourcepoolstatusrequests/",
];

/// Returns `true` when `key` begins with any upstream DRA storage prefix.
#[must_use]
pub fn has_dra_storage_prefix(key: &[u8]) -> bool {
    DRA_STORAGE_PREFIXES.iter().any(|p| key.starts_with(p))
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
    fn dra_prefix_table_matches_upstream_storage_keys() {
        // The six upstream DRA storage prefixes from
        // `k8s.io/kubernetes@v1.37.3/test/integration/etcd/data.go`.
        assert_eq!(DRA_STORAGE_PREFIXES.len(), 6);
        for p in DRA_STORAGE_PREFIXES {
            assert!(has_dra_storage_prefix(p));
        }
        assert!(has_dra_storage_prefix(b"/registry/deviceclasses/\xff"));
        assert!(!has_dra_storage_prefix(
            b"/registry/resource.k8s.io/widgets/w"
        ));
        assert!(!has_dra_storage_prefix(
            b"/registry/resource.k8s.io.example.com/gadgets/g1"
        ));
        assert!(!has_dra_storage_prefix(b"/registry/configmaps/default/cm"));
    }
}
