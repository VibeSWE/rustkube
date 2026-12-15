//! ROLLBACK-RBAC-RESIDUE: the import baseline of the objects RustKube's own
//! bootstrap reconciles over a K3s cluster's state.
//!
//! RustKube's bootstrap adds its own RBAC and edits built-in `system:*` roles
//! and bindings, and every voter publishes its own trust into
//! `kube-system/extension-apiserver-authentication`. K3s never undoes that on
//! its own after a rollback: upstream bootstrap reconciliation only adds
//! missing rules and subjects and never deletes an object it does not define
//! (`pkg/registry/rbac/rest/storage_rbac.go` `ensureRBACPolicy`, `Confirm:
//! true` with `RemoveExtraPermissions` unset;
//! `component-helpers/auth/rbac/reconciliation/reconcile_role.go`
//! `computeReconciledRole`), and its `ClusterAuthenticationTrustController`
//! unions the CA bundles it finds into its own
//! (`pkg/controlplane/controller/clusterauthenticationtrust`
//! `combinedClusterAuthenticationInfo`).
//!
//! So import keeps, in the same checkpoint as the objects themselves, the
//! exact stored bytes of every imported `ClusterRole`, `ClusterRoleBinding`,
//! `Role` and `RoleBinding` and of that ConfigMap under [`BASELINE_PREFIX`],
//! plus [`BASELINE_COMPLETE_KEY`] proving the baseline is whole. The rollback
//! export restores RustKube-edited objects from it and drops RustKube's own
//! additions. A RustKube source carries its records verbatim and mints none.
//! A store without the complete marker (imported before this record existed)
//! has no trustworthy RBAC rollback form, so its export refuses.

use std::collections::BTreeMap;

use rk_apiserver::registry::ResourceId;

/// Key prefix of the baseline records: `<prefix><object key without
/// /registry/>`. Under `/registry/rustkube.internal/`, never served and
/// never exported.
pub const BASELINE_PREFIX: &str = "/registry/rustkube.internal/import-baseline/";

/// Written by every import that records a baseline (with its format as the
/// value), even when the source holds no baselined object.
pub const BASELINE_COMPLETE_KEY: &str = "/registry/rustkube.internal/import-baseline-complete";

/// Value of [`BASELINE_COMPLETE_KEY`].
pub const BASELINE_FORMAT: &[u8] = b"rustkube.io/import-baseline/v1";

/// The ConfigMap every API server publishes its client and request-header
/// trust into.
pub const EXTENSION_AUTH_KEY: &str =
    "/registry/configmaps/kube-system/extension-apiserver-authentication";

/// Whether the object stored at `key` (of resource `id`) is baselined.
#[must_use]
pub fn is_baselined(id: ResourceId, key: &str) -> bool {
    matches!(
        id,
        ResourceId::ClusterRoles
            | ResourceId::ClusterRoleBindings
            | ResourceId::Roles
            | ResourceId::RoleBindings
    ) || key == EXTENSION_AUTH_KEY
}

/// The baseline record key of the object stored at `object_key`.
#[must_use]
pub fn record_key(object_key: &str) -> Option<String> {
    let rest = object_key.strip_prefix("/registry/")?;
    Some(format!("{BASELINE_PREFIX}{rest}"))
}

/// The object key a baseline record key stands for.
#[must_use]
pub fn object_key(record_key: &str) -> Option<String> {
    let rest = record_key.strip_prefix(BASELINE_PREFIX)?;
    (!rest.is_empty()).then(|| format!("/registry/{rest}"))
}

/// The baseline of a keyspace (object key -> stored bytes), or `None` when
/// its [`BASELINE_COMPLETE_KEY`] is missing or carries another format.
pub fn collect<'a>(kvs: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Option<Baseline> {
    let mut complete = false;
    let mut objects = BTreeMap::new();
    for (key, value) in kvs {
        let Ok(key) = core::str::from_utf8(key) else {
            continue;
        };
        if key == BASELINE_COMPLETE_KEY {
            complete = value == BASELINE_FORMAT;
        } else if let Some(obj) = object_key(key) {
            objects.insert(obj, value.to_vec());
        }
    }
    complete.then_some(Baseline { objects })
}

/// A store's import baseline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Baseline {
    /// Object key -> the exact bytes import stored for it.
    pub objects: BTreeMap<String, Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_keys_round_trip_and_stay_internal() {
        let k = "/registry/clusterroles/system:node";
        let r = record_key(k).unwrap();
        assert!(r.starts_with("/registry/rustkube.internal/"));
        assert_eq!(object_key(&r).as_deref(), Some(k));
        assert_eq!(object_key(BASELINE_PREFIX), None);
        assert_eq!(record_key("/bootstrap/x"), None);
    }

    #[test]
    fn a_baseline_without_its_complete_marker_is_none() {
        let rec = record_key("/registry/roles/kube-system/r").unwrap();
        let kvs = [(rec.as_bytes(), b"v".as_slice())];
        assert_eq!(collect(kvs), None);
        let kvs = [
            (rec.as_bytes(), b"v".as_slice()),
            (BASELINE_COMPLETE_KEY.as_bytes(), BASELINE_FORMAT),
        ];
        let b = collect(kvs).unwrap();
        assert_eq!(b.objects["/registry/roles/kube-system/r"], b"v");
        let kvs = [(BASELINE_COMPLETE_KEY.as_bytes(), b"other/v9".as_slice())];
        assert_eq!(collect(kvs), None);
    }

    #[test]
    fn only_rbac_and_the_authentication_configmap_are_baselined() {
        assert!(is_baselined(
            ResourceId::ClusterRoles,
            "/registry/clusterroles/x"
        ));
        assert!(is_baselined(
            ResourceId::RoleBindings,
            "/registry/rolebindings/a/b"
        ));
        assert!(is_baselined(ResourceId::ConfigMaps, EXTENSION_AUTH_KEY));
        assert!(!is_baselined(
            ResourceId::ConfigMaps,
            "/registry/configmaps/kube-system/other"
        ));
        assert!(!is_baselined(ResourceId::Secrets, "/registry/secrets/a/b"));
    }
}
