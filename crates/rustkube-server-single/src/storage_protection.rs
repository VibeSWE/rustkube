//! In-process storage-object-in-use protection controllers (`pvc-protection`,
//! `pv-protection`, `volumeattributesclass-protection`).
//!
//! Running these three controllers on their own [`SharedInformerFactory`]
//! watches only `pods`, `persistentvolumeclaims`, `persistentvolumes` and
//! `volumeattributesclasses` under a dedicated least-privilege identity
//! ([`STORAGE_PROTECTION_USER`]), authorized through its narrowly scoped,
//! revocable RBAC `ClusterRole` + `ClusterRoleBinding`
//! ([`crate::authz::storage_protection_cluster_role`], installed once by
//! [`crate::rbac_migration::MIGRATIONS`]) — never via an unrevocable external
//! authorizer bypass.

use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity, RequestContext, RkClient};
use rk_controller_manager::storage::vac_protection::{
    StorageProtectionHandle as ManagerProtectionHandle, start_storage_protection,
};

use crate::error::{ServerError, err_server};
use crate::server::ControlPlaneLoopback;

/// Username of the in-process storage-object protection controllers.
pub const STORAGE_PROTECTION_USER: &str = "system:controller:storage-protection-controller";

/// Least-privilege identity for the in-process storage-object protection
/// controllers.
#[must_use]
pub fn storage_protection_identity() -> Identity {
    Identity::new(STORAGE_PROTECTION_USER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Handle for the running in-process storage-protection controllers.
pub(crate) type StorageProtectionHandle<C = ControlPlaneLoopback> = ManagerProtectionHandle<C>;

/// Starts the in-process `pvc-protection`, `pv-protection` and
/// `volumeattributesclass-protection` controllers over `loopback`.
///
/// # Errors
/// [`ServerError`] if informer or controller construction fails.
pub(crate) fn start_storage_protection_controllers<C>(
    loopback: &C,
) -> Result<StorageProtectionHandle<C>, ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    start_storage_protection(
        loopback.clone(),
        RequestContext::new(storage_protection_identity()),
    )
    .map_err(|e| err_server(format!("start storage-protection controllers: {e}")))
}
