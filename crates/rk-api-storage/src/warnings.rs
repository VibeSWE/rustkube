//! `storage.k8s.io/v1` strategy warnings: ports of
//! `k8s.io/kubernetes/pkg/api/storage/util.go` and the `WarningsOnCreate` /
//! `WarningsOnUpdate` of `pkg/registry/storage/csidriver/strategy.go`
//! (Kubernetes v1.37.3, `CSIServiceAccountTokenSecrets` on).

use rk_api_core::warnings::{deprecated_node_label_message, warnings_for_node_selector};
use rk_api_meta::semantic::semantic_eq;
use rk_api_meta::validation::FieldPath;

use crate::storage_v1::{CSIDriver, CSIStorageCapacity, StorageClass};

/// `warningServiceAccountTokenInSecretsRecommended`.
pub const SERVICE_ACCOUNT_TOKEN_IN_SECRETS_RECOMMENDED: &str = "spec.serviceAccountTokenInSecrets is unset; if supported by this CSI driver, set to true to prevent possible logging of tokens in volume attributes";

/// `GetWarningsForStorageClass` (create and update): deprecated node labels
/// in `allowedTopologies[*].matchLabelExpressions[*].key`.
#[must_use]
pub fn warnings_for_storage_class(sc: &StorageClass) -> Vec<String> {
    let mut warnings = Vec::new();
    let root = FieldPath::new("allowedTopologies");
    for (i, topo) in sc.allowed_topologies.iter().enumerate() {
        let exprs = root.index(i).child("matchLabelExpressions");
        for (j, expr) in topo.match_label_expressions.iter().enumerate() {
            if let Some(msg) = deprecated_node_label_message(&expr.key) {
                warnings.push(format!("{}: {msg}", exprs.index(j).child("key").as_str()));
            }
        }
    }
    warnings
}

/// `GetWarningsForCSIStorageCapacity` (create and update): deprecated node
/// labels in `nodeTopology`.
#[must_use]
pub fn warnings_for_csi_storage_capacity(c: &CSIStorageCapacity) -> Vec<String> {
    warnings_for_node_selector(c.node_topology.as_deref(), &FieldPath::new("nodeTopology"))
}

/// `csiDriverStrategy.WarningsOnCreate`: `tokenRequests` without
/// `serviceAccountTokenInSecrets`.
#[must_use]
pub fn warnings_on_create_csi_driver(d: &CSIDriver) -> Vec<String> {
    if !d.spec.token_requests.is_empty() && d.spec.service_account_token_in_secrets.is_none() {
        vec![SERVICE_ACCOUNT_TOKEN_IN_SECRETS_RECOMMENDED.to_owned()]
    } else {
        Vec::new()
    }
}

/// `csiDriverStrategy.WarningsOnUpdate`: `tokenRequests` **changed**, still
/// non-empty, and `serviceAccountTokenInSecrets` is unset.
#[must_use]
pub fn warnings_on_update_csi_driver(new: &CSIDriver, old: &CSIDriver) -> Vec<String> {
    if !semantic_eq(&old.spec.token_requests, &new.spec.token_requests)
        && !new.spec.token_requests.is_empty()
        && new.spec.service_account_token_in_secrets.is_none()
    {
        vec![SERVICE_ACCOUNT_TOKEN_IN_SECRETS_RECOMMENDED.to_owned()]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_v1::TokenRequest;
    use rk_api_core::core_v1::{TopologySelectorLabelRequirement, TopologySelectorTerm};

    #[test]
    fn storage_class_topology_warning() {
        let sc = StorageClass {
            allowed_topologies: vec![TopologySelectorTerm {
                match_label_expressions: vec![
                    TopologySelectorLabelRequirement {
                        key: "topology.kubernetes.io/zone".to_owned(),
                        values: Some(vec!["a".to_owned()]),
                    },
                    TopologySelectorLabelRequirement {
                        key: "failure-domain.beta.kubernetes.io/zone".to_owned(),
                        values: Some(vec!["a".to_owned()]),
                    },
                ],
            }],
            ..Default::default()
        };
        assert_eq!(
            warnings_for_storage_class(&sc),
            [
                "allowedTopologies[0].matchLabelExpressions[1].key: deprecated since v1.17; use \"topology.kubernetes.io/zone\" instead"
            ]
        );
    }

    #[test]
    fn csi_driver_token_request_warnings() {
        let mut d = CSIDriver::default();
        assert!(warnings_on_create_csi_driver(&d).is_empty());
        d.spec.token_requests = vec![TokenRequest {
            audience: "aud".to_owned(),
            ..TokenRequest::default()
        }];
        assert_eq!(
            warnings_on_create_csi_driver(&d),
            [SERVICE_ACCOUNT_TOKEN_IN_SECRETS_RECOMMENDED]
        );
        // Update: only when the token requests change.
        assert!(warnings_on_update_csi_driver(&d, &d).is_empty());
        let old = CSIDriver::default();
        assert_eq!(warnings_on_update_csi_driver(&d, &old).len(), 1);
        d.spec.service_account_token_in_secrets = Some(false);
        assert!(warnings_on_update_csi_driver(&d, &old).is_empty());
        assert!(warnings_on_create_csi_driver(&d).is_empty());
    }
}
