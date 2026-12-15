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
//! The same holds for the other objects RustKube's bootstrap creates when
//! absent (ROLLBACK-RESIDUE-STORAGECLASS, ROLLBACK-RESIDUE-NODECONFIG): K3s
//! has no reconciler that removes a `StorageClass` or a ConfigMap it does not
//! define. [`RESIDUES`] lists them all, with what marks each as RustKube's.
//! It also lists every namespace's `kube-root-ca.crt` (ROLLBACK-RESIDUE-KUBE-ROOT-CA).
//! Version two records the original maps and counts all records so missing
//! history cannot masquerade as an empty baseline.
//!
//! So import keeps, in the same checkpoint as the objects themselves, the
//! exact stored bytes of every imported `ClusterRole`, `ClusterRoleBinding`,
//! `Role` and `RoleBinding` and of every other [`RESIDUES`] object under
//! [`BASELINE_PREFIX`],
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

/// Original format. It did not cover namespace CA ConfigMaps.
pub const BASELINE_FORMAT: &[u8] = b"rustkube.io/import-baseline/v1";

/// The ConfigMap every API server publishes its client and request-header
/// trust into.
pub const EXTENSION_AUTH_KEY: &str =
    "/registry/configmaps/kube-system/extension-apiserver-authentication";

/// What marks a stored object as RustKube's own residue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Named in RustKube's control-plane RBAC list and labelled
    /// `kubernetes.io/bootstrapping=rbac-defaults`, as bootstrap creates it
    /// (`rustkube_server_single::control_plane_rbac`); a listed object the
    /// baseline holds is restored to it when RustKube only edited it.
    ControlPlaneGrant,
    /// Every stored copy: it carries the serving API server's own trust.
    ServerTrust,
    /// A `StorageClass` that is RustKube's built-in of its name, unchanged:
    /// the provisioner given here, and spec, labels and annotations equal to
    /// `csi_provisioner::default_storage_classes`, without finalizers or
    /// owner references (server-filled fields and create defaults ignored).
    /// F-099/F-123: an operator's class of that name, or the built-in once
    /// edited or held, is the operator's and goes back as stored; so is a
    /// version-drifted built-in an older RustKube made (fail-safe residue).
    BuiltinStorageClass(&'static str),
    /// An object carrying this label.
    Label(&'static str, &'static str),
    /// Namespace root CA. Only the v2 baseline records originals.
    ClusterCa,
}

/// `Residue::name` namespace matching every namespace.
pub const ANY_NAMESPACE: &str = "*";

/// One kind of object RustKube's bootstrap leaves on a K3s cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Residue {
    /// Its resource.
    pub id: ResourceId,
    /// Its kind, as reported.
    pub kind: &'static str,
    /// Its `(namespace, name)` (namespace [`ANY_NAMESPACE`] for that name in
    /// every namespace); `None` for every object of the resource.
    pub name: Option<(&'static str, &'static str)>,
    /// What marks a stored copy as RustKube's.
    pub owner: Owner,
    /// Why the export leaves a matching copy out.
    pub reason: &'static str,
}

/// An RBAC resource's entry: every object, owned when listed and labelled.
const fn rbac(id: ResourceId, kind: &'static str) -> Residue {
    Residue {
        id,
        kind,
        name: None,
        owner: Owner::ControlPlaneGrant,
        reason: "RustKube control-plane RBAC, absent from the import baseline",
    }
}

/// Every object RustKube's bootstrap creates or edits on a cluster it
/// serves. Import records the baseline of each;
/// the rollback export drops a copy only when its [`Owner`] marks it
/// RustKube's AND the baseline does not hold it (see `export_rbac`).
pub const RESIDUES: [Residue; 8] = {
    use rustkube_server_single::{csi_provisioner, node_config};
    [
        rbac(ResourceId::ClusterRoles, "ClusterRole"),
        rbac(ResourceId::ClusterRoleBindings, "ClusterRoleBinding"),
        rbac(ResourceId::Roles, "Role"),
        rbac(ResourceId::RoleBindings, "RoleBinding"),
        Residue {
            id: ResourceId::ConfigMaps,
            kind: "ConfigMap",
            name: Some(("kube-system", "extension-apiserver-authentication")),
            owner: Owner::ServerTrust,
            reason: "RustKube's front-proxy trust; K3s publishes its own on start",
        },
        // Created by bootstrap's `create_local_csi_objects`; useless on K3s,
        // whose export leaves its CSIDriver out as well.
        Residue {
            id: ResourceId::StorageClasses,
            kind: "StorageClass",
            name: Some(("", csi_provisioner::STORAGE_CLASS_LOCAL_CSI)),
            owner: Owner::BuiltinStorageClass(rk_csi_local::DRIVER_NAME),
            reason: "RustKube's built-in local CSI StorageClass, absent from the import baseline",
        },
        // Published for joined workers (`node_config`, F-124).
        Residue {
            id: ResourceId::ConfigMaps,
            kind: "ConfigMap",
            name: Some((node_config::NAMESPACE, node_config::NAME)),
            owner: Owner::Label(node_config::LABEL.0, node_config::LABEL.1),
            reason: "RustKube's agent cluster settings, absent from the import baseline",
        },
        // Published in every namespace by the root-CA publisher.
        Residue {
            id: ResourceId::ConfigMaps,
            kind: "ConfigMap",
            name: Some((ANY_NAMESPACE, "kube-root-ca.crt")),
            owner: Owner::ClusterCa,
            reason: "RustKube's cluster CA bundle; K3s's root-ca-cert-publisher recreates it \
                     with its own CA within seconds",
        },
    ]
};

impl Residue {
    /// Whether this entry covers the object stored at `key`.
    fn covers(&self, id: ResourceId, key: &str) -> bool {
        if self.id != id {
            return false;
        }
        let Some((ns, name)) = self.name else {
            return true;
        };
        let rest = key
            .rsplit_once('/')
            .map(|(dir, n)| (dir.rsplit_once('/'), n));
        match rest {
            Some((Some((_, k_ns)), k_name)) if !ns.is_empty() => {
                (ns == ANY_NAMESPACE || k_ns == ns) && k_name == name
            }
            Some((_, k_name)) => ns.is_empty() && k_name == name,
            None => false,
        }
    }
}

/// The [`RESIDUES`] entry covering the object stored at `key` (of resource
/// `id`).
#[must_use]
pub fn residue(id: ResourceId, key: &str) -> Option<&'static Residue> {
    RESIDUES.iter().find(|r| r.covers(id, key))
}

/// Whether the object stored at `key` (of resource `id`) is baselined.
#[must_use]
pub fn is_baselined(id: ResourceId, key: &str) -> bool {
    residue(id, key).is_some()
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
    let mut marker = None;
    let mut objects = BTreeMap::new();
    for (key, value) in kvs {
        let Ok(key) = core::str::from_utf8(key) else {
            continue;
        };
        if key == BASELINE_COMPLETE_KEY {
            marker = Some(value);
        } else if let Some(obj) = object_key(key) {
            objects.insert(obj, value.to_vec());
        }
    }
    let marker = marker?;
    let coverage = if marker == BASELINE_FORMAT {
        Coverage::Legacy
    } else if marker == complete_marker(u64::try_from(objects.len()).ok()?) {
        Coverage::All
    } else {
        return None;
    };
    Some(Baseline { objects, coverage })
}

pub(super) fn complete_marker(records: u64) -> Vec<u8> {
    format!("rustkube.io/import-baseline/v2/{records}").into_bytes()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Coverage {
    #[default]
    Unknown,
    Legacy,
    All,
}

/// A store's import baseline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Baseline {
    pub(super) coverage: Coverage,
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
    fn v2_counts_records_and_distinguishes_empty_from_incomplete() {
        let key = BASELINE_COMPLETE_KEY.as_bytes();
        let empty = complete_marker(0);
        let one = complete_marker(1);
        assert_eq!(
            collect([(key, empty.as_slice())]).unwrap().coverage,
            Coverage::All
        );
        assert!(collect([(key, one.as_slice())]).is_none());
        assert_eq!(
            collect([(key, BASELINE_FORMAT)]).unwrap().coverage,
            Coverage::Legacy
        );
    }

    #[test]
    fn the_storage_class_and_node_config_residues_are_baselined_by_exact_name() {
        let sc = residue(
            ResourceId::StorageClasses,
            "/registry/storageclasses/local-csi",
        );
        assert_eq!(
            sc.map(|r| r.owner),
            Some(Owner::BuiltinStorageClass("local.csi.rustkube.io"))
        );
        assert!(!is_baselined(
            ResourceId::StorageClasses,
            "/registry/storageclasses/local-path"
        ));
        let cm = "/registry/configmaps/kube-system/rustkube-node-config";
        assert_eq!(
            residue(ResourceId::ConfigMaps, cm).map(|r| r.owner),
            Some(Owner::Label("rustkube.io/addon", "node-config"))
        );
        assert!(!is_baselined(
            ResourceId::ConfigMaps,
            "/registry/configmaps/default/rustkube-node-config"
        ));
        assert_eq!(
            residue(ResourceId::ConfigMaps, EXTENSION_AUTH_KEY).map(|r| r.owner),
            Some(Owner::ServerTrust)
        );
    }

    #[test]
    fn every_kube_root_ca_is_baselined() {
        for key in [
            "/registry/configmaps/default/kube-root-ca.crt",
            "/registry/configmaps/team-a/kube-root-ca.crt",
        ] {
            assert_eq!(
                residue(ResourceId::ConfigMaps, key).map(|r| r.owner),
                Some(Owner::ClusterCa),
                "{key}"
            );
            assert!(is_baselined(ResourceId::ConfigMaps, key), "{key}");
        }
        assert_eq!(
            residue(
                ResourceId::ConfigMaps,
                "/registry/configmaps/default/root-ca"
            ),
            None
        );
        assert_eq!(
            residue(
                ResourceId::Secrets,
                "/registry/secrets/default/kube-root-ca.crt"
            ),
            None
        );
    }

    #[test]
    fn nothing_outside_the_residue_table_is_baselined() {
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
