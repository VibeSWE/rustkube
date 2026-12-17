//! In-process PV / PVC binder (`persistentvolume-binder-controller`) and CSI
//! attach-detach controller (`persistentvolume-attach-detach-controller`).
//!
//! Both run on their own [`rk_informer::SharedInformerFactory`] under a
//! dedicated least-privilege identity ([`VOLUME_CONTROLLERS_USER`]),
//! authorized through its narrowly scoped, revocable RBAC `ClusterRole` +
//! `ClusterRoleBinding` ([`crate::authz::volume_controllers_cluster_role`],
//! granted once by [`crate::rbac_migration::MIGRATIONS`] row
//! [`crate::authz::MIGRATION_V9_VOLUME_CONTROLLERS`]) — never through the
//! shared controller-manager role, and never through an authorizer bypass.
//! The storage-object-in-use protection controllers keep their own identity
//! and role ([`crate::storage_protection`]).

use std::sync::{Arc, RwLock};

use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity, RequestContext, RkClient};
use rk_controller_manager::storage::{
    VolumeControllersConfig, VolumeControllersHandle as ManagerVolumeHandle,
    start_volume_controllers as start_manager_volume_controllers,
};

use crate::error::{ServerError, err_server};
use crate::server::ControlPlaneLoopback;

/// Scrape-time storage controller gauge producer installed by the running
/// volume controllers (`None` before they start or after they stop).
pub(crate) type StorageSnapshotFn =
    Arc<dyn Fn() -> rk_metrics::StorageSnapshot + Send + Sync + 'static>;

/// Per-server slot threading the volume-controller snapshot into the
/// controller-manager metrics listener without global mutable state.
#[derive(Clone, Default)]
pub(crate) struct StorageSnapshotSlot {
    source: Arc<RwLock<Option<StorageSnapshotFn>>>,
}

impl StorageSnapshotSlot {
    /// Creates an empty slot.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Installs the running volume controllers' snapshot producer.
    pub(crate) fn set(&self, source: StorageSnapshotFn) {
        *self
            .source
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(source);
    }

    /// Clears the producer (controller shutdown).
    pub(crate) fn clear(&self) {
        *self
            .source
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Returns the current scrape-time snapshot, if controllers are running.
    #[must_use]
    pub(crate) fn snapshot(&self) -> Option<rk_metrics::StorageSnapshot> {
        self.source
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|source| source())
    }
}

/// Username of the in-process PV binder and attach-detach controllers.
pub const VOLUME_CONTROLLERS_USER: &str = "system:rk-volume-controllers";

/// Least-privilege identity of the in-process PV binder and attach-detach
/// controllers.
#[must_use]
pub fn volume_controllers_identity() -> Identity {
    Identity::new(VOLUME_CONTROLLERS_USER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Handle for the running in-process volume controllers.
pub(crate) type VolumeControllersHandle<C = ControlPlaneLoopback> = ManagerVolumeHandle<C>;

/// Starts the in-process PV binder and attach-detach controller over
/// `loopback`.
///
/// # Errors
/// [`ServerError`] if informer or controller construction fails.
pub(crate) fn start_volume_controllers<C>(
    loopback: &C,
) -> Result<VolumeControllersHandle<C>, ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    start_manager_volume_controllers(
        loopback.clone(),
        RequestContext::new(volume_controllers_identity()),
        VolumeControllersConfig::default(),
    )
    .map_err(|e| err_server(format!("start volume controllers: {e}")))
}
