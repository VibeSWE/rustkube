//! Upstream annotation, finalizer, phase, mode and reason names
//! (`k8s.io/kubernetes/pkg/controller/volume/persistentvolume/util`,
//! `pkg/scheduler/framework/plugins/volumebinding`).

/// `pv.kubernetes.io/bind-completed`: the PVC side of the bind is done.
pub const ANN_BIND_COMPLETED: &str = "pv.kubernetes.io/bind-completed";
/// `pv.kubernetes.io/bound-by-controller`: the controller (not a user) set
/// `claimRef` / `volumeName`.
pub const ANN_BOUND_BY_CONTROLLER: &str = "pv.kubernetes.io/bound-by-controller";
/// `volume.kubernetes.io/selected-node`: WaitForFirstConsumer node chosen by
/// the scheduler for dynamic provisioning.
pub const ANN_SELECTED_NODE: &str = "volume.kubernetes.io/selected-node";
/// `volume.kubernetes.io/storage-provisioner`: provisioner asked to provision.
pub const ANN_STORAGE_PROVISIONER: &str = "volume.kubernetes.io/storage-provisioner";
/// `volume.beta.kubernetes.io/storage-provisioner` (legacy twin of
/// [`ANN_STORAGE_PROVISIONER`], still written for old external provisioners).
pub const ANN_BETA_STORAGE_PROVISIONER: &str = "volume.beta.kubernetes.io/storage-provisioner";
/// `pv.kubernetes.io/provisioned-by`: provisioner that created the PV.
pub const ANN_DYNAMICALLY_PROVISIONED: &str = "pv.kubernetes.io/provisioned-by";
/// `volume.beta.kubernetes.io/storage-class`: legacy class annotation that
/// takes precedence over `storageClassName`.
pub const ANN_BETA_STORAGE_CLASS: &str = "volume.beta.kubernetes.io/storage-class";
/// `storageclass.kubernetes.io/is-default-class`: marks the cluster default class.
pub const ANN_DEFAULT_STORAGE_CLASS: &str = "storageclass.kubernetes.io/is-default-class";
/// Beta twin of [`ANN_DEFAULT_STORAGE_CLASS`].
pub const ANN_BETA_DEFAULT_STORAGE_CLASS: &str = "storageclass.beta.kubernetes.io/is-default-class";
/// `volume.alpha.kubernetes.io/pre-resize-capacity`: status capacity of the
/// PVC before an expansion that still requires a node filesystem resize
/// (set by the external resizer, read when a PVC binds a retained PV, and
/// removed once node expansion completes).
pub const ANN_PRE_RESIZE_CAPACITY: &str = "volume.alpha.kubernetes.io/pre-resize-capacity";

/// Built-in node-local CSI driver name.
pub const LOCAL_CSI_DRIVER: &str = "local.csi.rustkube.io";
/// Rancher `local-path` provisioner shimmed by [`LOCAL_CSI_DRIVER`].
pub const LOCAL_PATH_PROVISIONER: &str = "rancher.io/local-path";

/// PVC protection finalizer.
pub const PVC_PROTECTION_FINALIZER: &str = "kubernetes.io/pvc-protection";
/// PV protection finalizer.
pub const PV_PROTECTION_FINALIZER: &str = "kubernetes.io/pv-protection";

/// `kubernetes.io/no-provisioner`: static-only (e.g. local) classes.
pub const NOT_SUPPORTED_PROVISIONER: &str = "kubernetes.io/no-provisioner";

/// `StorageClass.volumeBindingMode: Immediate` (the API default).
pub const BINDING_IMMEDIATE: &str = "Immediate";
/// `StorageClass.volumeBindingMode: WaitForFirstConsumer`.
pub const BINDING_WAIT_FOR_FIRST_CONSUMER: &str = "WaitForFirstConsumer";

/// PV phase `Pending`.
pub const VOLUME_PENDING: &str = "Pending";
/// PV phase `Available`.
pub const VOLUME_AVAILABLE: &str = "Available";
/// PV phase `Bound`.
pub const VOLUME_BOUND: &str = "Bound";
/// PV phase `Released`.
pub const VOLUME_RELEASED: &str = "Released";
/// PV phase `Failed`.
pub const VOLUME_FAILED: &str = "Failed";

/// PVC phase `Pending`.
pub const CLAIM_PENDING: &str = "Pending";
/// PVC phase `Bound`.
pub const CLAIM_BOUND: &str = "Bound";
/// PVC phase `Lost`.
pub const CLAIM_LOST: &str = "Lost";

/// Reclaim policy `Retain`.
pub const RECLAIM_RETAIN: &str = "Retain";
/// Reclaim policy `Delete`.
pub const RECLAIM_DELETE: &str = "Delete";
/// Reclaim policy `Recycle` (deprecated; no recycler exists for CSI volumes).
pub const RECLAIM_RECYCLE: &str = "Recycle";

/// Volume mode `Filesystem` (the default).
pub const VOLUME_MODE_FILESYSTEM: &str = "Filesystem";

/// `ReadWriteOnce`.
pub const RWO: &str = "ReadWriteOnce";
/// `ReadOnlyMany`.
pub const ROX: &str = "ReadOnlyMany";
/// `ReadWriteMany`.
pub const RWX: &str = "ReadWriteMany";
/// `ReadWriteOncePod`.
pub const RWOP: &str = "ReadWriteOncePod";

/// Storage resource name.
pub const RESOURCE_STORAGE: &str = "storage";

/// Upstream `ErrReasonBindConflict`.
pub const ERR_REASON_BIND_CONFLICT: &str =
    "node(s) didn't find available persistent volumes to bind";
/// Upstream `ErrReasonNodeConflict`.
pub const ERR_REASON_NODE_CONFLICT: &str = "node(s) had volume node affinity conflict";
/// Upstream `ErrReasonNotEnoughSpace`.
pub const ERR_REASON_NOT_ENOUGH_SPACE: &str = "node(s) did not have enough free storage";
/// Upstream `ErrReasonPVNotExist`.
pub const ERR_REASON_PV_NOT_EXIST: &str =
    "node(s) unavailable due to one or more pvc(s) bound to non-existent pv(s)";
/// Upstream `nodevolumelimits.ErrReasonMaxVolumeCountExceeded`.
pub const ERR_REASON_MAX_VOLUME_COUNT: &str = "node(s) exceed max volume count";
/// Upstream `nodevolumelimits/csi.go`: a CSI driver with
/// `preventPodSchedulingIfMissing` is not installed on the node. The actual
/// status message is prefixed with the driver name.
pub const ERR_REASON_CSI_DRIVER_NOT_INSTALLED: &str = "CSI driver is not installed on the node";
/// Upstream `volumerestrictions` conflict (`ReadWriteOncePod` PVC already mounted).
pub const ERR_REASON_VOLUME_CONFLICT: &str =
    "node(s) have volume that is already mounted by another pod";
/// Upstream VolumeBinding PreFilter rejection for unbound Immediate claims.
pub const ERR_UNBOUND_IMMEDIATE: &str = "pod has unbound immediate PersistentVolumeClaims";

/// Upstream attach/detach `maxWaitForUnmountDuration` (6 minutes): how long
/// a volume may stay in `Node.status.volumesInUse` after it left the desired
/// state before an unhealthy node is force-detached.
pub const MAX_WAIT_FOR_UNMOUNT_SECS: u64 = 6 * 60;

/// `node.kubernetes.io/out-of-service` taint (non-graceful node shutdown):
/// force-detach immediately.
pub const TAINT_OUT_OF_SERVICE: &str = "node.kubernetes.io/out-of-service";
