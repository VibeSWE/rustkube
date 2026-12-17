//! Track 09 storage controllers (upstream `pkg/controller/volume/*`) over the
//! shared [`rk_volume_binding`] library:
//!
//! * [`pv_controller::PersistentVolumeController`]
//!   (`persistentvolume-binder-controller`): static binding (smallest
//!   sufficient PV, bidirectional `claimRef` with UID, `bind-completed` /
//!   `bound-by-controller`), PV phases `Available → Bound → Released /
//!   Failed`, PVC phases `Pending → Bound → Lost`, reclaim (`Retain`;
//!   `Delete` handed to the external provisioner; `Recycle` rejected), and
//!   the dynamic-provisioning hand-off (`storage-provisioner` annotations,
//!   `WaitForFirstConsumer` waits for the scheduler's `selected-node`).
//! * [`protection::PvcProtectionController`] /
//!   [`protection::PvProtectionController`]: the
//!   `kubernetes.io/pvc-protection` / `kubernetes.io/pv-protection`
//!   finalizers.
//! * [`attach_detach::AttachDetachController`]
//!   (`persistentvolume-attach-detach-controller`): CSI `VolumeAttachment`s
//!   from scheduled pods, `Node.status.volumesAttached`, safe detach
//!   (`volumesInUse`, 6-minute unhealthy-node force detach, out-of-service
//!   taint) and CSINode `allocatable.count` limits.
//! * [`expand::ExpandController`] (`persistentvolume-expander-controller`):
//!   hands a claim whose storage request grew to its volume's resizer.
//! * [`volume_controllers::start_volume_controllers`]: the binder and the
//!   attach-detach controller started on their own informer factory under
//!   a dedicated identity.
//!
//! Every controller is stateless across restarts (desired and actual state
//! are rebuilt from live informer caches), and every write carries the
//! cached `resourceVersion`, so two workers can never bind one PV twice.

pub mod attach_detach;
pub mod expand;
pub mod protection;
pub mod pv_controller;
pub mod vac_protection;
pub mod volume_controllers;

use rk_api_core::{Node, PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_storage::{CSIDriver, CSINode, StorageClass, VolumeAttachment, VolumeAttributesClass};

use crate::resource::Kube;

pub use attach_detach::{
    AttachDetachController, AttachDetachInformers, DEFAULT_AMBIGUOUS_CREATE_FENCE,
    DEFAULT_MAX_WAIT_FOR_UNMOUNT,
};
pub use expand::ExpandController;
pub use protection::{PvProtectionController, PvcProtectionController};
pub use pv_controller::{PENDING_CLAIM_RESYNC, PersistentVolumeController, PvKey};
pub use vac_protection::{VAC_PROTECTION_FINALIZER, VacProtectionController};
pub use volume_controllers::{
    VolumeControllersConfig, VolumeControllersHandle, start_volume_controllers,
};

pub(crate) type PvObj = Kube<PersistentVolume>;
pub(crate) type PvcObj = Kube<PersistentVolumeClaim>;
pub(crate) type PodObj = Kube<Pod>;
pub(crate) type NodeObj = Kube<Node>;
pub(crate) type ClassObj = Kube<StorageClass>;
pub(crate) type DriverObj = Kube<CSIDriver>;
pub(crate) type CsiNodeObj = Kube<CSINode>;
pub(crate) type VaObj = Kube<VolumeAttachment>;
pub(crate) type VacObj = Kube<VolumeAttributesClass>;

/// Full qualified plugin label for storage metrics
/// (`kubernetes.io/csi:<driver>` for CSI, the plugin name otherwise).
#[must_use]
pub fn qualified_plugin_name(plugin: &str, driver: Option<&str>) -> String {
    match driver {
        Some(driver) if !driver.is_empty() => format!("{plugin}:{driver}"),
        _ => plugin.to_owned(),
    }
}

/// Records one `storage_operation_duration_seconds` observation into the
/// process registry.
pub fn observe_storage_operation(
    volume_plugin: &str,
    operation_name: &str,
    success: bool,
    duration: std::time::Duration,
) {
    let status = if success { "success" } else { "fail-unknown" };
    rk_metrics::global().storage().observe_storage_operation(
        rk_metrics::StorageOperationLabels {
            volume_plugin,
            operation_name,
            status,
            migrated: "false",
        },
        duration,
    );
}

/// Records one end-to-end `volume_operation_total_seconds` observation.
pub fn observe_volume_operation(
    plugin_name: &str,
    operation_name: &str,
    duration: std::time::Duration,
) {
    rk_metrics::global().storage().observe_volume_operation(
        rk_metrics::VolumeOperationLabels {
            plugin_name,
            operation_name,
        },
        duration,
    );
}
