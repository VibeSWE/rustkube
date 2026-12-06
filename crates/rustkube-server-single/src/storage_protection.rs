//! In-process storage-object-in-use protection controllers (`pvc-protection`,
//! `pv-protection`, `volumeattributesclass-protection`) and their narrow
//! code-defined loopback authorizer.
//!
//! Running these three controllers on their own [`SharedInformerFactory`]
//! watches only `pods`, `persistentvolumeclaims`, `persistentvolumes` and
//! `volumeattributesclasses` under a dedicated least-privilege identity
//! ([`STORAGE_PROTECTION_USER`]), keeping their permissions independent of
//! `ClusterRole/system:rk-controller-manager` across installs and upgrades.

use rk_authz::{
    Attributes, Authorizer as RbacTraitAuthorizer, AuthorizerResult, Decision as RbacDecision,
    RuleResolution, Subject, Target,
};
use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity, RequestContext};
use rk_controller_manager::storage::vac_protection::{
    StorageProtectionHandle as ManagerProtectionHandle, start_storage_protection,
};

use crate::error::{ServerError, err_server};
use crate::server::SingleNodeLoopback;

/// Username of the in-process storage-object protection controllers.
pub const STORAGE_PROTECTION_USER: &str = "system:controller:storage-protection-controller";

/// Least-privilege identity for the in-process storage-object protection
/// controllers.
#[must_use]
pub fn storage_protection_identity() -> Identity {
    Identity::new(STORAGE_PROTECTION_USER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Code-defined least-privilege authorizer (loopback-only) granting
/// [`STORAGE_PROTECTION_USER`] only the verbs required by upstream's
/// `pvc-protection-controller`, `pv-protection-controller` and
/// `volumeattributesclass-protection-controller`.
pub(crate) struct StorageProtectionAuthorizer;

impl StorageProtectionAuthorizer {
    fn allowed(attrs: &Attributes<'_>) -> bool {
        if attrs.request.user.name != STORAGE_PROTECTION_USER {
            return false;
        }
        let Target::Resource(res) = attrs.request.target else {
            return false;
        };
        let verb = attrs.request.verb;
        match (res.group, res.resource, res.subresource) {
            ("", "pods", "") => matches!(verb, "get" | "list" | "watch"),
            ("", "persistentvolumeclaims" | "persistentvolumes", "") => {
                matches!(verb, "get" | "list" | "watch" | "update")
            }
            ("storage.k8s.io", "volumeattributesclasses", "") => {
                matches!(verb, "get" | "list" | "watch" | "update")
            }
            ("" | "events.k8s.io", "events", "") => matches!(verb, "create" | "update" | "patch"),
            _ => false,
        }
    }
}

impl RbacTraitAuthorizer for StorageProtectionAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> RbacDecision {
        if Self::allowed(attrs) {
            RbacDecision::Allow
        } else {
            RbacDecision::NoOpinion
        }
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        if Self::allowed(attrs) {
            AuthorizerResult {
                decision: RbacDecision::Allow,
                reason: "allowed by storage-protection authorizer".to_owned(),
                error: String::new(),
            }
        } else {
            AuthorizerResult::bare(RbacDecision::NoOpinion)
        }
    }

    fn rules_for(&self, _user: &Subject<'_>, _namespace: &str) -> RuleResolution {
        RuleResolution::default()
    }
}

/// Handle for the running in-process storage-protection controllers.
pub(crate) type StorageProtectionHandle = ManagerProtectionHandle<SingleNodeLoopback>;

/// Starts the in-process `pvc-protection`, `pv-protection` and
/// `volumeattributesclass-protection` controllers over `loopback`.
///
/// # Errors
/// [`ServerError`] if informer or controller construction fails.
pub(crate) fn start_storage_protection_controllers(
    loopback: &SingleNodeLoopback,
) -> Result<StorageProtectionHandle, ServerError> {
    start_storage_protection(
        loopback.clone(),
        RequestContext::new(storage_protection_identity()),
    )
    .map_err(|e| err_server(format!("start storage-protection controllers: {e}")))
}
