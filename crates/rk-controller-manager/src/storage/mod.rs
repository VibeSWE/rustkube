//! Track 09 storage controllers (upstream `pkg/controller/volume/*`) over the
//! shared [`rk_volume_binding`] library:
//!
//! * [`pv_controller::PersistentVolumeController`]
//!   (`persistentvolume-binder-controller`): static binding (smallest
//!   sufficient PV, bidirectional `claimRef` with UID, `bind-completed` /
//!   `bound-by-controller`), PV phases `Available → Bound → Released /
//!   Failed`, PVC phases `Pending → Bound → Lost`, reclaim (`Retain`;
//!   `Delete` handed to the external provisioner; `Recycle` runs an NFS
//!   recycler pod and rejects other volume types), and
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
mod pv_recycler;
pub mod vac_protection;
pub mod volume_controllers;

use rk_api_core::{Node, PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_storage::{CSIDriver, CSINode, StorageClass, VolumeAttachment, VolumeAttributesClass};

use crate::resource::Kube;

pub use attach_detach::{
    AttachDetachController, AttachDetachInformers, DEFAULT_AMBIGUOUS_CREATE_FENCE,
    DEFAULT_MAX_WAIT_FOR_UNMOUNT, DEFAULT_NON_ATTACHABLE_DETACH_GRACE,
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

/// Strips fields that `AttachDetachController` and `PvcProtectionController`
/// never read from cached `v1/Pod` objects (containers, envs, probes,
/// annotations, labels, volumes other than PVC/ephemeral/iSCSI ones, detailed
/// container status strings), retaining `metadata.{name, namespace, uid,
/// resourceVersion, deletionTimestamp, deletionGracePeriodSeconds}`,
/// `spec.{nodeName, volumes (PVC/ephemeral/iSCSI only)}`, and `status.{phase,
/// *containerStatuses (running state only)}`.
pub(crate) fn strip_storage_pod(pod: &mut PodObj) {
    let p = &mut pod.0;
    p.metadata.managed_fields = Vec::new();
    p.metadata.labels = None;
    p.metadata.annotations = None;
    p.metadata.owner_references = Vec::new();
    p.metadata.finalizers = Vec::new();

    let node_name = core::mem::take(&mut p.spec.node_name);
    let mut volumes = core::mem::take(&mut p.spec.volumes);
    volumes.retain(|v| {
        let src = &v.volume_source;
        src.persistent_volume_claim.is_some() || src.ephemeral.is_some() || src.iscsi.is_some()
    });
    p.spec = rk_api_core::PodSpec {
        node_name,
        volumes,
        ..rk_api_core::PodSpec::default()
    };

    let shrink_cs = |cs: Vec<rk_api_core::ContainerStatus>| -> Vec<rk_api_core::ContainerStatus> {
        cs.into_iter()
            .filter(|c| c.state.running.is_some())
            .map(|c| rk_api_core::ContainerStatus {
                state: rk_api_core::ContainerState {
                    running: c.state.running,
                    ..rk_api_core::ContainerState::default()
                },
                ..rk_api_core::ContainerStatus::default()
            })
            .collect()
    };
    let phase = core::mem::take(&mut p.status.phase);
    let container_statuses = shrink_cs(core::mem::take(&mut p.status.container_statuses));
    let init_container_statuses = shrink_cs(core::mem::take(&mut p.status.init_container_statuses));
    let ephemeral_container_statuses =
        shrink_cs(core::mem::take(&mut p.status.ephemeral_container_statuses));
    p.status = rk_api_core::PodStatus {
        phase,
        container_statuses,
        init_container_statuses,
        ephemeral_container_statuses,
        ..rk_api_core::PodStatus::default()
    };
}

/// Strips `status.images` and other unread fields from cached `v1/Node`
/// objects in `VolumeControllers`, retaining only `metadata` identity,
/// `spec.taints`, and `status.{conditions, volumesInUse, volumesAttached}`.
pub(crate) fn strip_storage_node(node: &mut NodeObj) {
    let n = &mut node.0;
    n.metadata.managed_fields = Vec::new();
    n.metadata.labels = None;
    n.metadata.annotations = None;
    n.metadata.owner_references = Vec::new();
    n.metadata.finalizers = Vec::new();

    let taints = core::mem::take(&mut n.spec.taints);
    n.spec = rk_api_core::NodeSpec {
        taints,
        ..rk_api_core::NodeSpec::default()
    };

    let conditions = core::mem::take(&mut n.status.conditions);
    let volumes_in_use = core::mem::take(&mut n.status.volumes_in_use);
    let volumes_attached = core::mem::take(&mut n.status.volumes_attached);
    n.status = rk_api_core::NodeStatus {
        conditions,
        volumes_in_use,
        volumes_attached,
        ..rk_api_core::NodeStatus::default()
    };
}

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
