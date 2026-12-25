//! Phase-1 volumes: `emptyDir` (disk / `Memory` + `sizeLimit`), `hostPath`,
//! `configMap`, `secret`, `downwardAPI` and `projected` (`serviceAccountToken`,
//! `configMap`, `secret`, `downwardAPI`) with `items`, `defaultMode`, per-item
//! `mode`, `optional`, and container `subPath` / `readOnly` mounts.
//!
//! The pipeline is split so the policy is pure and testable:
//! 1. [`fetch_volume_sources`] (async, `RkClient`): ConfigMaps, Secrets and
//!    bound service-account tokens referenced by the pod.
//! 2. [`plan_volumes`] (pure): `rk-projected` payload builders → [`VolumePlan`]s.
//! 3. [`VolumeManager::setup`] (sync, fd-only `rk-projected` / `rk-mount`):
//!    materialises the plans under `<root>/pods/<uid>/volumes/<name>`.
//! 4. [`container_mounts`] (pure): `volumeMounts` → runtime [`Mount`]s.
//!
//! `image` volumes (KEP-4639, [`VolumeKind::Image`]) are resolved (pulled
//! through the kubelet's image service, honouring `pullPolicy` and
//! `imagePullSecrets`) by the pod worker into [`VolumeSources::images`] and
//! mounted read-only by [`crate::image_volume::mount_image_volume`]; every
//! bind of one is read-only and resolves `subPath` without following any
//! symlink ([`container_mounts`]).
//!
//! `persistentVolumeClaim` volumes bound to a CSI PV are resolved by
//! [`fetch_volume_sources`] (PVC → bound PV `spec.csi`), planned as
//! [`VolumeKind::Csi`] and published by the node's [`CsiVolumeHost`]
//! (`rustkube-server-single` wires the built-in `local.csi.rustkube.io`
//! driver behind `rk-volume-manager`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use rk_api_authentication::{BoundObjectReference, TokenRequest, TokenRequestSpec};
use rk_api_certificates::{PodCertificateRequest, PodCertificateRequestSpec};
use rk_api_core::core_v1 as v1;
use rk_api_meta::{ObjectMeta, OwnerReference};
use rk_client_api::{
    ClientWatchEvent, CreateOptions, GetOptions, ListOptions, NamespaceScope, RequestContext,
    RkClient, WatchOptions, WatchStream,
};
use rk_projected::{
    ClusterTrustBundleProjection, ConfigMapData, ConfigMapProjection,
    DEFAULT_TOKEN_EXPIRATION_SECONDS, DownwardApiItem, KeyToPath, Payload,
    PodCertificateProjection, PodMetadata, ProjectionSource, SecretData, SecretProjection,
    ServiceAccountTokenProjection,
};

use crate::api::{
    ClusterTrustBundleObj, ConfigMapObj, CsiDriverObj, NodeObj, PodCertificateRequestObj, PvObj,
    PvcObj, SecretObj, ServiceAccountObj, TokenRequestObj, Typed, VolumeAttachmentObj,
    time_to_system,
};
pub use crate::csi_claim::{
    CSI_ATTR_EPHEMERAL, CSI_ATTR_POD_NAME, CSI_ATTR_POD_NAMESPACE, CSI_ATTR_POD_UID,
    CSI_ATTR_SERVICE_ACCOUNT_NAME, CSI_ATTR_SERVICE_ACCOUNT_TOKENS,
    CSI_TOKEN_DEFAULT_EXPIRATION_SECONDS, CsiSecrets, LOCAL_VOLUME_FS_GROUP_POLICY, SecretRef,
    VOLUME_GID_ANNOTATION, driver_fs_group_policy, node_affinity_hold, node_secrets,
    operation_csi_volume, pv_volume_gid,
};
use crate::csi_claim::{check_claim_volume_mode, volume_used};
use crate::downward::PodRuntimeFacts;
use crate::error::{Error, ErrorKind, Result, err};
pub use crate::image_volume::ImageVolume;
#[cfg(target_os = "linux")]
use crate::runtime::PrivateDir;
use crate::runtime::{Mount, VolumeHandle};
pub use crate::volumes_iscsi::IscsiVolume;
#[cfg(target_os = "linux")]
use crate::volumes_iscsi_mount::ISCSI_MARKERS_DIR;
use crate::volumes_items::{default_mode, downward_items, file_owner, key_to_paths, uid};
pub use crate::volumes_local::LocalVolume;
#[cfg(target_os = "linux")]
use crate::volumes_local::{LOCAL_MARKERS_DIR, LocalVolumes};
#[cfg(target_os = "linux")]
use crate::volumes_nfs::NFS_MARKERS_DIR;
pub use crate::volumes_nfs::NfsVolume;

/// What to materialise for one pod volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VolumeKind {
    /// `emptyDir`.
    EmptyDir {
        /// `medium: Memory` (tmpfs).
        memory: bool,
        /// Size cap in bytes ([`crate::volumes_empty_dir::memory_limit`]
        /// for a memory-backed volume, else `sizeLimit`).
        size_limit: Option<u64>,
        /// `mode` of the volume root (`None` = `0777`); no effect on tmpfs.
        mode: Option<u32>,
        /// The pod's `securityContext.fsGroup`: the volume root gets this
        /// group, `setgid` and `ug+rwx` when it is set up (upstream
        /// `SetVolumeOwnership` on `emptyDir`), so files the containers
        /// create in it inherit the group.
        fs_group: Option<u32>,
    },
    /// `hostPath`, or a `persistentVolumeClaim` bound to a `hostPath` /
    /// filesystem-mode `local` PV ([`ClaimSource::HostPath`]).
    HostPath {
        /// Host path.
        path: String,
        /// `type` (`""`, `Directory`, `DirectoryOrCreate`, `File`, …).
        type_: String,
        /// Every mount of the volume is read-only: the pod's
        /// `persistentVolumeClaim.readOnly` for a host-path PV (upstream
        /// `GetAttributes().ReadOnly`); `false` for an inline `hostPath`.
        read_only: bool,
    },
    /// Atomic `..data` payload volume (`configMap` / `secret` / `downwardAPI` / `projected`).
    Payload {
        /// Source plugin (`configMap`, `secret`, `downwardAPI`, `projected`).
        plugin: &'static str,
        /// Files to project.
        payload: Payload,
        /// tmpfs-backed (Secret / token bytes never reach disk).
        memory: bool,
        /// The pod's `securityContext.fsGroup`: payload files get this group
        /// and the read-only group permission bits.
        fs_group: Option<u32>,
    },
    /// `persistentVolumeClaim` bound to a CSI PV (published by the
    /// [`CsiVolumeHost`]).
    Csi(Box<CsiVolume>),
    /// `image` (KEP-4639): the resolved image's layers, mounted read-only
    /// ([`crate::image_volume::mount_image_volume`]).
    Image(Box<ImageVolume>),
    /// `persistentVolumeClaim` bound to a `local` PV (`spec.local`): staged
    /// by the kubelet's local-volume support ([`crate::volumes_local`]).
    Local(Box<LocalVolume>),
    /// Inline `spec.volumes[].nfs` or `persistentVolumeClaim` bound to an
    /// `nfs` PV (`spec.nfs`): mounted by [`crate::volumes_nfs`].
    Nfs(Box<NfsVolume>),
    /// Inline `spec.volumes[].iscsi` or `persistentVolumeClaim` bound to an
    /// `iscsi` PV: logged in to and mounted by `crate::volumes_iscsi_mount`.
    Iscsi(Box<IscsiVolume>),
}

/// Whether a pod's containers may be using its volumes, as the pod worker
/// observed the runtime right before a CSI setup (rc17 audit2
/// RC16FC-05-I): the CSI host decides an ambiguous publication found live
/// at startup from it (a running pod's volume keeps its ownership).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuntimeUse {
    /// Not known (no conclusive runtime answer).
    #[default]
    Unknown,
    /// The pod's verified sandbox runs.
    InUse,
    /// No sandbox of the pod exists.
    NotInUse,
}

/// A CSI volume (PV-backed or inline ephemeral).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CsiVolume {
    /// Bound PV name (empty for inline ephemeral CSI volumes).
    pub pv_name: String,
    /// `spec.csi.driver`.
    pub driver: String,
    /// `spec.csi.volumeHandle` (or `csi-<sha256(podUID + volumeName)>` for inline ephemeral).
    pub volume_handle: String,
    /// PV `spec.csi.readOnly`, `persistentVolumeClaim.readOnly`, or inline `csi.readOnly`.
    pub read_only: bool,
    /// `spec.csi.fsType` or inline `csi.fsType`.
    pub fs_type: String,
    /// `volumeAttributes` (PV-level attributes passed to both `NodeStageVolume`
    /// and `NodePublishVolume`).
    pub volume_attributes: BTreeMap<String, String>,
    /// Per-pod `NodePublishVolume`-only context overrides (`podInfoOnMount`,
    /// `csi.storage.k8s.io/ephemeral`, `csi.storage.k8s.io/serviceAccount.tokens`).
    /// Never forwarded to global `NodeStageVolume`.
    pub publish_attributes: BTreeMap<String, String>,
    /// PV `spec.accessModes` (`["ReadWriteOnce"]` for inline ephemeral).
    pub access_modes: Vec<String>,
    /// PV `spec.mountOptions`.
    pub mount_options: Vec<String>,
    /// `VolumeAttachment.status.attachmentMetadata` passed as CSI
    /// `publish_context` into `NodeStageVolume` and `NodePublishVolume`.
    pub publish_context: BTreeMap<String, String>,
    /// PV `spec.volumeMode: Block`. Raw block publication is not wired
    /// through the volume manager yet: node expansion skips such volumes.
    pub block: bool,
    /// UID of the bound claim this publication was resolved from (empty
    /// when unknown): node expansion only acts on this exact claim.
    pub pvc_uid: String,
    /// UID of the PV this publication was resolved from (empty when
    /// unknown): node expansion only acts on this exact PV.
    pub pv_uid: String,
    /// `spec.csi.nodeStageSecretRef`. Only the reference: the CSI host
    /// resolves it right before each actual `NodeStageVolume` attempt
    /// (upstream `getCredentialsFromSecret` at operation time), so a
    /// rotated or deleted Secret is honoured on retries and an unneeded
    /// stage Secret never holds a pod.
    pub node_stage_secret_ref: Option<SecretRef>,
    /// `spec.csi.nodePublishSecretRef`, resolved by the CSI host before
    /// each `NodePublishVolume` attempt.
    pub node_publish_secret_ref: Option<SecretRef>,
    /// `CSIDriver.spec.fsGroupPolicy` (`None`, `File`, or empty /
    /// `ReadWriteOnceWithFSType`, the upstream default). An adopted
    /// `rancher.io/local-path` PV keeps its original plugin's semantics:
    /// `None` for `hostPath` (never chowned) and
    /// [`LOCAL_VOLUME_FS_GROUP_POLICY`] for `local` (upstream
    /// `pkg/volume/local`: ownership on the first, unshared mount only).
    pub fs_group_policy: String,
    /// The consuming pod's `securityContext.fsGroup` (set by
    /// [`plan_volumes`]).
    pub fs_group: Option<u32>,
    /// The consuming pod's `securityContext.fsGroupChangePolicy` (set by
    /// [`plan_volumes`]; empty: `Always`).
    pub fs_group_change_policy: String,
    /// `CSIDriver.spec.requiresRepublish`: the CSI host publishes the live
    /// volume again whenever the pod is re-processed (upstream
    /// `RequiresRemount`), on each refresh generation, or when the publish
    /// spec changes, with the current secrets, tokens and publish context.
    pub requires_republish: bool,
    /// Whether the pod's containers may be using the volume (set by the pod
    /// worker before each setup, [`RuntimeUse`]).
    pub runtime_use: RuntimeUse,
    /// Inline CSI ephemeral volume (`pod.spec.volumes[].csi`): pod-scoped,
    /// never attached or staged.
    pub ephemeral: bool,
    /// Resolved `nodePublishSecretRef` (and `csi.storage.k8s.io/serviceAccount.tokens`
    /// when `CSIDriver.spec.serviceAccountTokenInSecrets: true`).
    pub publish_secrets: BTreeMap<String, String>,
    /// Monotonic refresh generation propagated to `rk-volume-manager` when
    /// `requires_republish` is true.
    pub republish_generation: u64,
    /// `true` when this established CSI volume was retained from the previous
    /// resolved spec after a refresh error or identity mismatch
    /// (PR52-A2-04-R4-01): the CSI host must hold its target without
    /// republishing cached inputs while keeping its pinned mount intact.
    pub refresh_held: bool,
    /// `CSIDriver.spec.attachRequired` (`Some(false)` for non-attachable
    /// drivers and adopted local-path PVs).
    pub attachable: Option<bool>,
    /// `true` when this [`CsiVolume`] was synthesized from an adopted
    /// `rancher.io/local-path` `hostPath` or `local` PV lacking `spec.csi`
    /// (PR52-A2-05-R4-02): preserves non-CSI local semantics and does not
    /// adopt native `CSIDriver.spec.requiresRepublish` policy.
    pub adopted_local: bool,
}

/// How a pod's inline `csi` ephemeral volume (`pod.spec.volumes[].csi`) resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InlineCsiSource {
    /// `CSIDriver` allows `Ephemeral` lifecycle and secrets/tokens resolved.
    Ready(Box<CsiVolume>),
    /// Waiting on `CSIDriver` (`Ephemeral` lifecycle) or `nodePublishSecretRef` Secret (retried).
    Pending(String),
}

/// How a pod's `persistentVolumeClaim` resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimSource {
    /// Bound to a CSI PV.
    Csi(Box<CsiVolume>),
    /// Missing or not bound yet (the pod waits; retried).
    Pending(String),
    /// Bound to a PV type this kubelet cannot publish.
    Unsupported(String),
    /// The node's volume attachment limit was exceeded while attaching the
    /// volume (`attachError.errorCode == RESOURCE_EXHAUSTED`): the pod is
    /// rejected with reason `VolumeAttachmentLimitExceeded` (upstream
    /// `MutableCSINodeAllocatableCount`).
    AttachLimitExceeded(String),
    /// Bound to a `hostPath` PV or a filesystem-mode `local` PV (that is not
    /// an adopted `rancher.io/local-path` volume): a host directory bound
    /// into the pod like an inline `hostPath` volume (upstream
    /// `pkg/volume/hostpath` and `pkg/volume/local`; neither is attachable).
    HostPath {
        /// The PV's host path.
        path: String,
        /// The `hostPath` PV's `type`.
        type_: String,
    },
    /// Bound to a `local` PV (`spec.local`, not an adopted local-path
    /// volume): directory, block-device filesystem or raw block.
    Local {
        /// PV name.
        pv_name: String,
        /// `spec.local.path`.
        path: String,
        /// `spec.local.fsType` (empty: probe/default).
        fs_type: String,
        /// `spec.volumeMode == "Block"`.
        block: bool,
    },
    /// Bound to an `nfs` PV (`spec.nfs`).
    Nfs(Box<NfsVolume>),
    /// Bound to an `iscsi` PV (`spec.iscsi`).
    Iscsi(Box<IscsiVolume>),
}

/// Publishes PVC-bound CSI volumes for [`HostVolumeManager`]. Synchronous:
/// called from the blocking threads volume setup / teardown run on.
pub trait CsiVolumeHost: Send + Sync + 'static {
    /// Publishes `volumes` (pod volume name → volume) of `pod_uid`
    /// (idempotent) and returns each volume's host path.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] (retried by the pod worker).
    fn publish(
        &self,
        pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, PathBuf>>;
    /// Unpublishes every CSI volume of `pod_uid` (unstaging volumes no
    /// other pod uses). Idempotent.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`]: the pod's volume directory is kept and the
    /// teardown retried.
    fn unpublish(&self, pod_uid: &str) -> Result<()>;
    /// Requests an immediate refresh of CSI node allocatable counts (the
    /// kubelet saw `RESOURCE_EXHAUSTED` on a `VolumeAttachment`).
    fn request_allocatable_refresh(&self, _driver: Option<&str>) {}
    /// [`Self::publish`], returning each volume's host path with an
    /// `O_PATH` descriptor of its publication root that the host verified
    /// (rc17 audit2 RC16FC-05-J): the kubelet pins that descriptor and
    /// never reopens the path. The default opens each returned path (for
    /// hosts that cannot verify a root themselves).
    ///
    /// # Errors
    /// As [`Self::publish`], or an open failure.
    #[cfg(target_os = "linux")]
    fn publish_pinned(
        &self,
        pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, (PathBuf, std::os::fd::OwnedFd)>> {
        self.publish(pod_uid, volumes)?
            .into_iter()
            .map(|(name, path)| {
                let fd = rk_mount::rustix::fs::open(
                    &path,
                    rk_mount::rustix::fs::OFlags::PATH | rk_mount::rustix::fs::OFlags::CLOEXEC,
                    rk_mount::rustix::fs::Mode::empty(),
                )
                .map_err(|e| {
                    err(
                        ErrorKind::Volume,
                        format!("volume {name:?}: open {}: {e}", path.display()),
                    )
                })?;
                Ok((name, (path, fd)))
            })
            .collect()
    }
    /// CSI unique volume names (`kubernetes.io/csi/<driver>^<handle>`)
    /// currently mounted, staged, or being torn down on this node, to publish
    /// in `Node.status.volumesInUse`.
    fn volumes_in_use(&self) -> Vec<String> {
        Vec::new()
    }
    /// Whether [`Self::volumes_in_use`] is complete (rc17 audit2 r10 (A)):
    /// `Err` (an operator hint) until the host's volume state synced; the
    /// node status writer keeps the stored list meanwhile.
    ///
    /// # Errors
    /// The hint while the volume state has not synced.
    fn volumes_in_use_synced(&self) -> std::result::Result<(), String> {
        Ok(())
    }
    /// The `volumesInUse` a node status update just stored (upstream
    /// `MarkVolumesAsReportedInUse`): an attachable volume is staged only
    /// once listed (rc17 audit2 r10 (A)).
    fn mark_volumes_reported_in_use(&self, _names: &[String]) {}
    /// Append stored names still backed by unidentified CSI stages.
    fn retain_unrecorded(&self, _stored: &[String], _out: &mut Vec<String>) {}
    /// UIDs of pods with CSI state left on this node (rc17 audit2
    /// PR52-A2-07-R2-02): orphan candidates of [`VolumeManager::list_pods`]
    /// even once the kubelet's own pod directory is gone, until the host's
    /// teardown removed that state.
    ///
    /// # Errors
    /// The inventory could not be read (the orphan sweep stays pending).
    fn pod_uids_with_state(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    /// CSI `NodeExpandVolume` of the published volume `volume_name` of
    /// `pod_uid` to `required_bytes` with the resolved `nodeExpandSecretRef`
    /// `secrets` (see [`crate::volume_expansion`]); hosts that cannot expand
    /// answer [`CsiExpandOutcome::NotSupported`] (the default).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] for retryable failures (transport, non-final
    /// gRPC codes, volume not published yet).
    fn expand(
        &self,
        _pod_uid: &str,
        _volume_name: &str,
        _required_bytes: i64,
        _secrets: &BTreeMap<String, String>,
    ) -> Result<CsiExpandOutcome> {
        Ok(CsiExpandOutcome::NotSupported)
    }
    /// Whether the driver of the published volume `volume_name` of
    /// `pod_uid` advertises node `EXPAND_VOLUME` (checked before any
    /// `nodeExpandSecretRef` is resolved); `false` by default.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] (retryable: volume not published yet, driver
    /// unreachable).
    fn expand_supported(&self, _pod_uid: &str, _volume_name: &str) -> Result<bool> {
        Ok(false)
    }
    /// Whether `pod_uid` already has a publication of `volume` as
    /// `volume_name` on this node (e.g. one recovered after a restart):
    /// only such a publication may be refreshed ([`Self::refresh`]) while
    /// another claim of the pod waits. `false` by default.
    fn has_publication(&self, _pod_uid: &str, _volume_name: &str, _volume: &CsiVolume) -> bool {
        false
    }
    /// Whether setup can be skipped for this specific binding. A host that
    /// tracks target roots must also verify the current root is still live.
    fn publication_intact(&self, pod_uid: &str, volume_name: &str, volume: &CsiVolume) -> bool {
        self.has_publication(pod_uid, volume_name, volume)
    }
    /// Refreshes the EXISTING publications of `volumes` of `pod_uid` only
    /// (rc17 audit2 RC16FC-06-D): their next operations (a recovered
    /// publication's republish, `requiresRepublish`) run with current
    /// Secrets and context, while every other volume of the pod, desired or
    /// not, is left exactly as it is and nothing new is published. A no-op
    /// by default.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] (retried with the next refresh).
    fn refresh(&self, _pod_uid: &str, _volumes: &[(&str, &CsiVolume)]) -> Result<()> {
        Ok(())
    }
    /// Records explicit per-target holds (`pod.spec.volumes[].name`) for
    /// `pod_uid` without removing desired volumes, pins, or uncertain
    /// publications (PR52-A2-04-R4-01, PR52-A2-04-R4-02). A no-op by default.
    fn hold_targets(&self, _pod_uid: &str, _volumes: &BTreeSet<String>) {}
    /// Signals kubelet shutdown so any in-flight CSI publish / unpublish /
    /// expand wait returns promptly instead of blocking for its operation
    /// timeout. Idempotent; must leave on-disk state inspection
    /// ([`Self::pod_uids_with_state`]) working for post-shutdown teardown.
    fn shutdown(&self) {}
}

/// Non-retryable `NodeExpandVolume` failure classes (upstream
/// `csiDriverClient.NodeExpandVolume` / `isFinalError`: every gRPC code but
/// `CANCELLED`, `DEADLINE_EXCEEDED`, `UNAVAILABLE`, `RESOURCE_EXHAUSTED` and
/// `ABORTED` is final; those five are retryable `Err`s instead).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalExpandError {
    /// `FAILED_PRECONDITION`: the driver cannot expand the volume while it is
    /// in use on this node (upstream `inUseError`); never blocks the mount.
    FailedPrecondition,
    /// `INVALID_ARGUMENT` / `OUT_OF_RANGE` / `NOT_FOUND` (upstream
    /// `isInfeasibleError`).
    Infeasible,
    /// Any other final code.
    Other,
}

/// Result of [`CsiVolumeHost::expand`] / [`VolumeManager::expand_csi`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CsiExpandOutcome {
    /// `NodeExpandVolume` succeeded.
    Expanded,
    /// The driver lacks the node `EXPAND_VOLUME` capability (no RPC made).
    NotSupported,
    /// `NodeExpandVolume` failed with a final gRPC code.
    Failed {
        /// Failure class.
        class: FinalExpandError,
        /// Driver message.
        message: String,
    },
}

/// One planned volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumePlan {
    /// Volume name.
    pub name: String,
    /// Kind.
    pub kind: VolumeKind,
}

impl VolumePlan {
    /// `true` when the kubelet materialises the volume itself beneath its
    /// private pod directory (`emptyDir`, atomic payload volumes); `false`
    /// for a workload-named `hostPath` (whatever path it names) and for CSI
    /// publications.
    #[must_use]
    pub fn kubelet_managed(&self) -> bool {
        match &self.kind {
            VolumeKind::EmptyDir { .. } | VolumeKind::Payload { .. } | VolumeKind::Nfs(_) => true,
            VolumeKind::Local(_) | VolumeKind::Iscsi(_) => !self.raw_block(),
            _ => false,
        }
    }

    /// `true` for a block device handed over as it is (`volumeMode: Block`).
    pub(crate) fn raw_block(&self) -> bool {
        matches!(&self.kind, VolumeKind::Local(lv) if lv.block)
            || matches!(&self.kind, VolumeKind::Iscsi(iv) if iv.block)
    }

    /// `true` when every mount of the volume is read-only.
    pub(crate) fn read_only(&self) -> bool {
        match &self.kind {
            VolumeKind::HostPath { read_only, .. } => *read_only,
            VolumeKind::Local(lv) => lv.read_only,
            VolumeKind::Nfs(nv) => nv.read_only,
            VolumeKind::Iscsi(iv) => iv.read_only,
            _ => false,
        }
    }
}

/// Materialised pod volumes: volume name → host path + pinned handle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodVolumes {
    /// Host paths (diagnostics).
    pub paths: BTreeMap<String, PathBuf>,
    /// Pinned `O_PATH` handles on each volume root, taken (and type-checked
    /// for `hostPath`) at setup time; binds resolve `subPath` beneath these.
    pub handles: BTreeMap<String, VolumeHandle>,
    /// Volumes the kubelet materialised itself beneath its private pod
    /// directory ([`VolumePlan::kubelet_managed`]): never `hostPath` or CSI.
    /// Their mounts carry [`Mount::kubelet_managed`].
    pub managed: BTreeSet<String>,
    /// Volumes whose root the kubelet materialised itself beneath its own
    /// pods directory (`emptyDir`, payload volumes, published CSI volumes):
    /// these may have a missing writable `subPath` created beneath them
    /// ([`Mount::create_missing_sub_path`]). A pod-supplied `hostPath` is
    /// never listed: it is staged for the runtime by pinned inode, not handed
    /// over as a private path. Writable `hostPath` mounts may still create a
    /// missing `subPath` (upstream `makeMounts` -> `SafeMakeDir` does so for
    /// every volume type), confined by the same strict fd-only walk beneath
    /// the pinned root.
    pub kubelet_managed: BTreeSet<String>,
    /// Names of volumes backed by `hostPath` (whose source root may live
    /// outside `--volume-root`): like [`Self::kubelet_managed`] roots, a
    /// writable mount of one may create a missing `subPath` beneath its
    /// pinned root (never for a read-only mount).
    pub host_paths: BTreeSet<String>,
    /// `image` volumes ([`VolumeKind::Image`]): always bound read-only and
    /// resolving `subPath` without following any symlink
    /// ([`container_mounts`]).
    pub images: BTreeSet<String>,
    /// Volumes every mount binds read-only (a read-only
    /// `persistentVolumeClaim` of a host-path PV, [`VolumeKind::HostPath`]).
    pub read_only: BTreeSet<String>,
}

/// Volume materialisation boundary (synchronous, fd-only filesystem work).
pub trait VolumeManager: Send + Sync + 'static {
    /// Sets up (idempotently) every planned volume of `pod_uid`.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn setup(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<PodVolumes>;
    /// Tears down every volume of `pod_uid` and its pod directory (idempotent).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn teardown(&self, pod_uid: &str) -> Result<()>;
    /// Pod UIDs that still own a volume directory (orphan sweep after restart).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn list_pods(&self) -> Result<Vec<String>>;
    /// Signals kubelet shutdown to the volume manager (and its CSI host, if
    /// any) so in-flight mount / unmount / expansion waits unblock promptly.
    /// Idempotent; must remain safe to call before
    /// [`crate::Kubelet::teardown_all_pods_for_shutdown`], which still calls
    /// [`Self::list_pods`] and [`Self::release_memory_volumes`].
    fn shutdown(&self) {}
    /// Requests an immediate refresh of CSI node allocatable counts (the
    /// kubelet saw `RESOURCE_EXHAUSTED` on a `VolumeAttachment`).
    fn request_csi_allocatable_refresh(&self, _driver: Option<&str>) {}
    /// Node-owned-runtime shutdown (`Kubelet::teardown_all_pods_for_shutdown`,
    /// after every pod's containers were stopped): detaches every
    /// tmpfs-backed PAYLOAD volume of `pod_uid` — Secret, ConfigMap,
    /// downwardAPI, the projected `kube-api-access-*` token volume — so no
    /// token / Secret bytes outlive the process that owns the runtime; the
    /// next [`Self::setup`] re-projects them (fresh tmpfs and payload). An
    /// `emptyDir.medium: Memory` tmpfs is KEPT mounted: the pod (same UID)
    /// lives on across an orderly restart, and Kubernetes keeps `emptyDir`
    /// contents for the pod's whole lifetime (the restart's setup adopts the
    /// mount); [`Self::teardown`] (pod deletion / orphan cleanup) unmounts it.
    /// Which mounts are kept is decided from kubelet-owned metadata outside
    /// every volume mount, never from anything a workload can write inside
    /// one: a mount is kept only when the kubelet marked it as a memory
    /// `emptyDir` or — an unmarked mount left by a kubelet that predates the
    /// markers — when `trusted_memory_empty_dirs` (the `medium: Memory`
    /// `emptyDir` names of the pod's trusted API spec, see
    /// [`memory_empty_dir_names`]; empty when unknown) lists it. Every other
    /// mount (payload-marked or unknown) is released, so a legacy Secret
    /// tmpfs never outlives the runtime. Directories and disk-backed
    /// contents stay in place. Idempotent; returns how many mounts were
    /// released.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn release_memory_volumes(
        &self,
        _pod_uid: &str,
        _trusted_memory_empty_dirs: &BTreeSet<String>,
    ) -> Result<usize> {
        Ok(0)
    }
    /// Changes the size of the mounted `medium: Memory` `emptyDir` `name` to
    /// `bytes` in place (in-place pod resize), keeping its contents.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`]: more than `bytes` is in use, or the volume is
    /// not mounted; its size is unchanged.
    fn resize_memory_volume(&self, _pod_uid: &str, _name: &str, _bytes: u64) -> Result<()> {
        Ok(())
    }
    /// Writes a kubelet-managed per-pod file (e.g. `etc-resolv.conf`) under
    /// `<root>/pods/<pod_uid>/<name>` and returns its host path and pinned
    /// `O_PATH` handle. Cleaned up automatically by [`Self::teardown`].
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn write_pod_file(
        &self,
        _pod_uid: &str,
        _name: &str,
        _content: &[u8],
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        Ok(None)
    }
    /// Creates the **fresh, empty** termination-message file of one
    /// container incarnation (upstream `makeMounts`), `<root>/pods/<pod_uid>/`
    /// [`crate::termination::TERMINATION_LOG_DIR`]`/<file>`, mode `0666` so a
    /// non-root container can write it through its bind mount, and returns
    /// its host path and pinned handle — the exclusively creating descriptor
    /// itself, whose `(st_dev, st_ino)` is recorded for
    /// [`Self::read_termination_log`] (`None` = not supported: the container
    /// gets no termination-message mount). The directory is kubelet-private
    /// ([`PrivateDir`]). Any existing entry of that name (a stale file of a
    /// crashed attempt, a planted symlink) is unlinked, never followed or
    /// reused. Cleaned up by [`Self::teardown`].
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn create_termination_log(
        &self,
        _pod_uid: &str,
        _file: &str,
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        Ok(None)
    }
    /// Reads at most the last `max` bytes of a file created by
    /// [`Self::create_termination_log`] ([`crate::termination::read_tail_at`]:
    /// no symlink is followed, only a regular file is read, and only while
    /// the name still names the inode recorded at creation). `Ok(None)` when
    /// it was never created.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn read_termination_log(
        &self,
        _pod_uid: &str,
        _file: &str,
        _max: usize,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Durably (atomically, kubelet-private, next to the incarnation's
    /// termination-message file) records `record` — an encoded
    /// [`crate::termination::SourceRecord`] — as where incarnation `file`
    /// writes its termination message, before its container is created.
    /// Removed by the next [`Self::create_termination_log`] of `file` and by
    /// [`Self::teardown`]. The default persists nothing (a restarted kubelet
    /// then reports the source unknown).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn write_termination_source(&self, _pod_uid: &str, _file: &str, _record: &[u8]) -> Result<()> {
        Ok(())
    }
    /// The record of [`Self::write_termination_source`] (`Ok(None)` when
    /// none was written).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn read_termination_source(&self, _pod_uid: &str, _file: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// F-330 r3 (R2-6): the root of the already-materialised volume
    /// `volume` of `pod_uid`, pinned `O_PATH` without setting anything up
    /// or creating anything: the spec `host_path` of a `hostPath` volume,
    /// otherwise the pod's existing volume directory. `Ok(None)` when it is
    /// missing (or this backend cannot tell). Lets a recorded
    /// termination-message source be read — with its recorded inode
    /// identity — while (or although) a new volume setup is not done.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`].
    fn existing_volume_root(
        &self,
        _pod_uid: &str,
        _volume: &str,
        _host_path: Option<&str>,
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        Ok(None)
    }
    /// Unique volume names (`kubernetes.io/csi/<driver>^<handle>`) currently
    /// active (mounted, staged, or mid-teardown) on this node, published in
    /// `Node.status.volumesInUse`.
    fn volumes_in_use(&self) -> Vec<String> {
        Vec::new()
    }
    /// See [`CsiVolumeHost::volumes_in_use_synced`].
    ///
    /// # Errors
    /// The hint while the volume state has not synced.
    fn volumes_in_use_synced(&self) -> std::result::Result<(), String> {
        Ok(())
    }
    /// See [`CsiVolumeHost::mark_volumes_reported_in_use`].
    fn mark_volumes_reported_in_use(&self, _names: &[String]) {}
    /// Append stored names still backed by unidentified CSI stages.
    fn retain_unrecorded(&self, _stored: &[String], _out: &mut Vec<String>) {}
    /// The `image` volumes (KEP-4639) of `pod_uid` the node still records
    /// as mounted, by volume name: a restarted kubelet adopts exactly these
    /// generations instead of re-pulling (and replacing) them under the
    /// pod's running containers.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] (unreadable records: fail closed).
    fn recorded_image_volumes(&self, _pod_uid: &str) -> Result<BTreeMap<String, ImageVolume>> {
        Ok(BTreeMap::new())
    }
    /// Image-GC roots of every recorded `image` volume on the node — live
    /// pods and orphans whose teardown has not finished alike: reference,
    /// image ID (manifest digest) and every layer `sha256:<diff_id>`
    /// ([`crate::image_volume::gc_roots`]).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`]: the caller must then skip image GC.
    fn image_volume_gc_roots(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    /// CSI node expansion of the published `persistentVolumeClaim` volume
    /// `volume_name` of `pod_uid` ([`CsiVolumeHost::expand`]); managers
    /// without a CSI host answer [`CsiExpandOutcome::NotSupported`].
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] (retryable).
    fn expand_csi(
        &self,
        _pod_uid: &str,
        _volume_name: &str,
        _required_bytes: i64,
        _secrets: &BTreeMap<String, String>,
    ) -> Result<CsiExpandOutcome> {
        Ok(CsiExpandOutcome::NotSupported)
    }
    /// [`CsiVolumeHost::expand_supported`] of the published
    /// `persistentVolumeClaim` volume `volume_name` of `pod_uid`; `false`
    /// without a CSI host.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] (retryable).
    fn csi_expand_supported(&self, _pod_uid: &str, _volume_name: &str) -> Result<bool> {
        Ok(false)
    }
    /// [`CsiVolumeHost::has_publication`]; `false` without a CSI host.
    fn csi_published(&self, _pod_uid: &str, _volume_name: &str, _volume: &CsiVolume) -> bool {
        false
    }
    /// [`CsiVolumeHost::publication_intact`] for a possible setup skip.
    /// A previous publication can still protect its binding when this is false.
    fn csi_publication_intact(&self, pod_uid: &str, volume_name: &str, volume: &CsiVolume) -> bool {
        self.csi_published(pod_uid, volume_name, volume)
    }
    /// [`CsiVolumeHost::refresh`] of the CSI plans in `plans` (existing
    /// publications only; nothing else of the pod changes). A no-op without
    /// a CSI host.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] (retried with the next refresh).
    fn refresh_csi(&self, _pod_uid: &str, _plans: &[VolumePlan]) -> Result<()> {
        Ok(())
    }
    /// [`CsiVolumeHost::hold_targets`]; a no-op without a CSI host.
    fn hold_csi_targets(&self, _pod_uid: &str, _volumes: &BTreeSet<String>) {}
}

/// Lifetime facts of one bound service-account token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenLifetime {
    /// `status.expirationTimestamp` from the `TokenRequest` response.
    pub expires: SystemTime,
    /// When the kubelet must request a fresh token (upstream
    /// `token_manager.go` `requiresRefresh`: 80 % of the *granted* TTL
    /// elapsed, the TTL capped at 24 h).
    pub refresh_at: SystemTime,
}

/// Upstream `maxTTL`: tokens are refreshed at least daily.
pub const TOKEN_MAX_TTL: Duration = Duration::from_secs(24 * 3600);

/// Refresh deadline of a token issued at `issued_at` that expires at
/// `expires` (the server's `status.expirationTimestamp`).
///
/// The deadline follows the **granted** lifetime (`expires - issued_at`,
/// clamped to [`TOKEN_MAX_TTL`]), never the requested `expirationSeconds`:
/// a server granting 1 h for a 24 h request is refreshed after 48 min, not
/// after a deadline already in the past.
#[must_use]
pub fn token_refresh_at(issued_at: SystemTime, expires: SystemTime) -> SystemTime {
    let granted = expires
        .duration_since(issued_at)
        .unwrap_or(Duration::ZERO)
        .min(TOKEN_MAX_TTL);
    issued_at + granted.mul_f64(0.8)
}

/// One `certificates.k8s.io/v1` `ClusterTrustBundle` snapshot for label/signer
/// projected volume matching.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClusterTrustBundleEntry {
    /// `metadata.name`.
    pub name: String,
    /// `spec.signerName`.
    pub signer_name: String,
    /// `metadata.labels`.
    pub labels: BTreeMap<String, String>,
    /// `spec.trustBundle` PEM.
    pub trust_bundle: String,
}

/// Key identifying one `podCertificate` source in a pod (`(volume_name, source_index)`).
pub type PodCertKey = (String, usize);

/// Kubelet-tracked state for one projected `podCertificate` source.
///
/// The private key never leaves the kubelet except into the pod's
/// projected volume (atomic writer, no symlink following); it is redacted
/// from `Debug` output.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct PodCertState {
    /// Name of the `PodCertificateRequest` whose credentials are served (or,
    /// before the first issuance, the one awaiting issuance).
    pub pcr_name: String,
    /// PKCS#8 PEM private key matching that PCR's `stubPKCS10Request`.
    pub key_pem: String,
    /// Issued PEM certificate chain (`None` while waiting for signer issuance).
    pub certificate_chain: Option<String>,
    /// Next certificate refresh deadline (`status.beginRefreshAt` or 80% of TTL).
    pub refresh_at: Option<SystemTime>,
    /// Rotation in flight: the replacement request and its fresh key. The
    /// served `key_pem` / `certificate_chain` stay in place (and on disk)
    /// until the replacement is issued, so a slow signer never takes a
    /// running pod's credentials away.
    pub pending: Option<PendingPodCert>,
}

/// A `PodCertificateRequest` created to rotate already issued credentials.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct PendingPodCert {
    /// Name of the replacement `PodCertificateRequest`.
    pub pcr_name: String,
    /// PKCS#8 PEM private key matching its `stubPKCS10Request`.
    pub key_pem: String,
}

impl Drop for PodCertState {
    fn drop(&mut self) {
        rk_authn::Zeroize::zeroize(&mut self.key_pem);
    }
}

impl Drop for PendingPodCert {
    fn drop(&mut self) {
        rk_authn::Zeroize::zeroize(&mut self.key_pem);
    }
}

impl core::fmt::Debug for PodCertState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PodCertState")
            .field("pcr_name", &self.pcr_name)
            .field("key_pem", &"[REDACTED]")
            .field("certificate_chain", &self.certificate_chain.is_some())
            .field("refresh_at", &self.refresh_at)
            .field("pending", &self.pending)
            .finish()
    }
}

impl core::fmt::Debug for PendingPodCert {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingPodCert")
            .field("pcr_name", &self.pcr_name)
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

/// API objects referenced by a pod's volumes and container environment.
#[derive(Clone, Default)]
pub struct VolumeSources {
    /// ConfigMaps by name (`None` = not found).
    pub config_maps: BTreeMap<String, Option<ConfigMapData>>,
    /// Secrets by name (`None` = not found).
    pub secrets: BTreeMap<String, Option<SecretData>>,
    /// Bound tokens by `(audience, expirationSeconds)`.
    pub tokens: BTreeMap<(String, i64), Vec<u8>>,
    /// Lifetime of each token in [`Self::tokens`].
    pub token_lifetimes: BTreeMap<(String, i64), TokenLifetime>,
    /// `persistentVolumeClaim` resolutions by claim name.
    pub claims: BTreeMap<String, ClaimSource>,
    /// Resolved PV / PVC capacity in bytes by claim name (for volume stats).
    pub claim_capacity: BTreeMap<String, u64>,
    /// Supplementary GID from a bound PV's `pv.beta.kubernetes.io/gid` annotation, keyed by claim.
    pub claim_gids: BTreeMap<String, u32>,
    /// Inline `csi` ephemeral volume resolutions by volume name.
    pub inline_csi: BTreeMap<String, InlineCsiSource>,
    /// Monotonic refresh generation incremented on each refresh fetch so
    /// `CSIDriver.spec.requiresRepublish: true` volumes trigger periodic
    /// `NodePublishVolume` calls even when attributes/tokens did not change.
    pub csi_republish_generation: u64,
    /// `ClusterTrustBundle` PEMs fetched by explicit `name` (`None` = not found).
    pub cluster_trust_bundles_by_name: BTreeMap<String, Option<String>>,
    /// Cluster-wide `ClusterTrustBundle` list (fetched when any source selects
    /// by `signerName`).
    pub cluster_trust_bundles_list: Option<Vec<ClusterTrustBundleEntry>>,
    /// In-flight and issued `podCertificate` sources keyed by `(volume_name, source_index)`.
    pub pod_certificates: BTreeMap<PodCertKey, PodCertState>,
    /// Resolved `image` volumes by volume name (pulled by the pod worker
    /// before the first volume setup; carried over by every later fetch, so
    /// a periodic refresh re-plans the very image that is mounted).
    pub images: BTreeMap<String, ImageVolume>,
    /// Isolated refresh errors encountered while re-resolving already-established
    /// CSI volumes (keyed by `"claim/<name>"` or `"inline/<vol>"`).
    ///
    /// Recorded without failing [`fetch_volume_sources_for_pod`] so projected
    /// service-account token rotation and independent volume refreshes still
    /// complete while the pod worker reports `FailedMount` and backs off
    /// (PR52-A2-04, PR52-A2-05-R2-01).
    pub csi_refresh_errors: BTreeMap<String, String>,
}

/// Which CSI volumes are already established (mounted/published) for the pod.
///
/// Only established CSI volumes may fall back to their prior resolved spec on
/// a transient refresh error or identity mismatch; never-published plans are
/// never retained from cache (PR52-A2-04-R2-01).
#[derive(Clone, Debug, Default)]
pub enum CsiMaterialization {
    /// Treat every previously resolved CSI entry in `prev` as established
    /// (default for direct [`fetch_volume_sources_with`] callers).
    #[default]
    AssumeEstablished,
    /// No CSI volumes have been published for this pod yet.
    Unmounted,
    /// Only the named pod volumes are currently published.
    Mounted(BTreeSet<String>),
}

impl CsiMaterialization {
    fn is_volume_established(&self, vol_name: &str) -> bool {
        match self {
            Self::AssumeEstablished => true,
            Self::Unmounted => false,
            Self::Mounted(names) => names.contains(vol_name),
        }
    }

    fn is_claim_established(&self, pod: &v1::Pod, claim: &str) -> bool {
        match self {
            Self::AssumeEstablished => true,
            Self::Unmounted => false,
            Self::Mounted(names) => pod.spec.volumes.iter().any(|vol| {
                volume_used(pod, &vol.name)
                    && names.contains(vol.name.as_str())
                    && volume_claim(pod, vol).is_some_and(|(c, _)| c == claim)
            }),
        }
    }
}

impl core::fmt::Debug for VolumeSources {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VolumeSources")
            .field("config_maps_len", &self.config_maps.len())
            .field("secrets_len", &self.secrets.len())
            .field("tokens_len", &self.tokens.len())
            .field("token_lifetimes", &self.token_lifetimes)
            .field("claims", &self.claims)
            .field("claim_capacity", &self.claim_capacity)
            .field("claim_gids", &self.claim_gids)
            .field("inline_csi", &self.inline_csi)
            .field("csi_republish_generation", &self.csi_republish_generation)
            .field(
                "cluster_trust_bundles_by_name_len",
                &self.cluster_trust_bundles_by_name.len(),
            )
            .field(
                "cluster_trust_bundles_list_len",
                &self.cluster_trust_bundles_list.as_ref().map(Vec::len),
            )
            .field("pod_certificates", &self.pod_certificates)
            .field("images", &self.images)
            .field("csi_refresh_errors", &self.csi_refresh_errors)
            .finish()
    }
}

impl VolumeSources {
    /// Drops heavy fetched payload maps (`config_maps`, `secrets`,
    /// `cluster_trust_bundles_by_name`, `cluster_trust_bundles_list`) once
    /// volumes have been materialised and container environments resolved,
    /// retaining only lightweight steady-state metadata (`tokens`,
    /// `token_lifetimes`, `claims`, `pod_certificates`, `images`).
    ///
    /// Returns `true` if any payload map held entries that were released.
    pub fn clear_payloads(&mut self) -> bool {
        let had = !self.config_maps.is_empty()
            || !self.secrets.is_empty()
            || !self.cluster_trust_bundles_by_name.is_empty()
            || self.cluster_trust_bundles_list.is_some();
        self.config_maps = BTreeMap::new();
        self.secrets = BTreeMap::new();
        self.cluster_trust_bundles_by_name = BTreeMap::new();
        self.cluster_trust_bundles_list = None;
        had
    }

    /// Earliest token or pod-certificate refresh deadline (`None` = none scheduled).
    #[must_use]
    pub fn next_token_refresh(&self) -> Option<SystemTime> {
        let token_min = self.token_lifetimes.values().map(|l| l.refresh_at).min();
        let cert_min = self
            .pod_certificates
            .values()
            .filter_map(|c| c.refresh_at)
            .min();
        match (token_min, cert_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Claims the pod's **used** volumes reference: the `persistentVolumeClaim`
/// name, or the derived `<pod>-<volume>` claim of a generic `ephemeral`
/// volume (upstream `ephemeral.VolumeClaimName`), of every volume some
/// init, regular or ephemeral container lists in `volumeMounts` or
/// `volumeDevices`. Like upstream `desiredStateOfWorldPopulator` (which
/// skips volumes no container uses before resolving them), an unused
/// claim is never resolved, planned or published: its data is never
/// chowned and its PV, mode or Secrets never hold the pod. The value is
/// `true` when some ephemeral volume derives that name, so the claim must
/// be controlled by this pod ([`rk_volume_binding::claim_is_for_pod`]).
fn claim_names(pod: &v1::Pod) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for vol in pod
        .spec
        .volumes
        .iter()
        .filter(|v| volume_used(pod, &v.name))
    {
        if let Some((claim, _)) = volume_claim(pod, vol) {
            *out.entry(claim).or_insert(false) |= vol.volume_source.ephemeral.is_some();
        }
    }
    out
}

/// Claim name and `readOnly` of a `persistentVolumeClaim` or generic
/// `ephemeral` volume (`None` for every other volume type). An ephemeral
/// volume's claim is never read-only at the volume level (upstream has no
/// such field; the claim's access modes decide).
#[must_use]
pub fn volume_claim(pod: &v1::Pod, vol: &v1::Volume) -> Option<(String, bool)> {
    if let Some(c) = vol.volume_source.persistent_volume_claim.as_deref() {
        return Some((c.claim_name.clone(), c.read_only));
    }
    vol.volume_source
        .ephemeral
        .as_ref()
        .map(|_| (format!("{}-{}", pod.metadata.name, vol.name), false))
}

/// Per-fetch context shared across claim & inline CSI resolution.
pub(crate) struct CsiFetchCtx<'a> {
    pod: &'a v1::Pod,
    ns: &'a str,
    sa: &'a str,
    prev: Option<&'a VolumeSources>,
    now: SystemTime,
    refresh_tokens: bool,
    // The public cache-only API reuses static bindings without a driver GET.
    // Workers supply actual publication state and check live driver policy.
    established: Option<&'a CsiMaterialization>,
}

impl<'a> CsiFetchCtx<'a> {
    pub(crate) fn new(
        pod: &'a v1::Pod,
        prev: Option<&'a VolumeSources>,
        now: SystemTime,
        refresh_tokens: bool,
        established: Option<&'a CsiMaterialization>,
    ) -> Self {
        let sa = if pod.spec.service_account_name.is_empty() {
            "default"
        } else {
            pod.spec.service_account_name.as_str()
        };
        Self {
            pod,
            ns: &pod.metadata.namespace,
            sa,
            prev,
            now,
            refresh_tokens,
            established,
        }
    }
}

async fn get_csi_driver<'a, C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    driver_name: &str,
    cache: &'a mut BTreeMap<String, Option<rk_api_storage::CSIDriver>>,
) -> Result<Option<&'a rk_api_storage::CSIDriver>> {
    if !cache.contains_key(driver_name) {
        let fetched = match client
            .get_typed::<CsiDriverObj>(
                ctx,
                NamespaceScope::Cluster,
                driver_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(d) => Some(d.0),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(Error::api("get csidriver", e)),
        };
        cache.insert(driver_name.to_owned(), fetched);
    }
    Ok(cache.get(driver_name).and_then(Option::as_ref))
}

fn hex_nibble(n: u8) -> char {
    if n < 10 {
        (b'0' + n) as char
    } else {
        (b'a' + (n - 10)) as char
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = u8::try_from(c as u32).unwrap_or(0);
                out.push_str("\\u00");
                out.push(hex_nibble(b >> 4));
                out.push(hex_nibble(b & 0x0f));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn format_csi_tokens_json(tokens: &[(&str, &str, SystemTime)]) -> String {
    let cap = 2 + tokens
        .iter()
        .map(|(a, t, _)| a.len() + t.len() + 64)
        .sum::<usize>();
    let mut out = String::with_capacity(cap);
    let mut ts = Vec::with_capacity(32);
    out.push('{');
    for (i, &(aud, tok, expires)) in tokens.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, aud);
        out.push_str(":{\"token\":");
        push_json_str(&mut out, tok);
        out.push_str(",\"expirationTimestamp\":");
        ts.clear();
        rk_api_meta::Time::from_system_time(expires).write_rfc3339(&mut ts);
        let ts_str = core::str::from_utf8(&ts).unwrap_or("");
        push_json_str(&mut out, ts_str);
        out.push('}');
    }
    out.push('}');
    out
}

async fn ensure_token<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fetch: &CsiFetchCtx<'_>,
    audience: &str,
    exp: i64,
    out: &mut VolumeSources,
) -> Result<()> {
    let key = (audience.to_owned(), exp);
    if out.tokens.contains_key(&key) && out.token_lifetimes.contains_key(&key) {
        return Ok(());
    }
    if let Some(p) = fetch.prev {
        if let (Some(tok), Some(life)) = (p.tokens.get(&key), p.token_lifetimes.get(&key)) {
            if !fetch.refresh_tokens || fetch.now < life.refresh_at {
                out.tokens.insert(key.clone(), tok.clone());
                out.token_lifetimes.insert(key, *life);
                return Ok(());
            }
        }
    }
    let req = Typed(TokenRequest {
        spec: TokenRequestSpec {
            audiences: (!audience.is_empty()).then(|| vec![audience.to_owned()]),
            expiration_seconds: Some(exp),
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Pod".to_owned(),
                api_version: "v1".to_owned(),
                name: fetch.pod.metadata.name.clone(),
                uid: fetch.pod.metadata.uid.clone(),
            })),
            ..TokenRequestSpec::default()
        },
        ..TokenRequest::default()
    });
    let resp: TokenRequestObj = client
        .create_token(ctx, fetch.ns, fetch.sa, &req, &CreateOptions::default())
        .await
        .map_err(|e| Error::api("create serviceaccount token", e))?;
    let expires = time_to_system(&resp.0.status.expiration_timestamp)
        .unwrap_or_else(|| fetch.now + Duration::from_secs(u64::try_from(exp).unwrap_or(0)));
    out.token_lifetimes.insert(
        key.clone(),
        TokenLifetime {
            expires,
            refresh_at: token_refresh_at(fetch.now, expires),
        },
    );
    out.tokens.insert(key, resp.0.status.token.into_bytes());
    Ok(())
}

/// Removes the kubelet-managed keys (pod identity, the ephemeral flag,
/// projected tokens) from PV or pod attributes, so neither can spoof them:
/// the kubelet alone sets them, per pod, in `publish_attributes`. The CSI
/// host applies the same filter to the PV attributes it re-reads right
/// before each operation (rc17 audit2 PR52-A2-N1).
pub fn strip_reserved_csi_attrs(attrs: &mut BTreeMap<String, String>) {
    attrs.remove(CSI_ATTR_POD_NAME);
    attrs.remove(CSI_ATTR_POD_NAMESPACE);
    attrs.remove(CSI_ATTR_POD_UID);
    attrs.remove(CSI_ATTR_SERVICE_ACCOUNT_NAME);
    attrs.remove(CSI_ATTR_EPHEMERAL);
    attrs.remove(CSI_ATTR_SERVICE_ACCOUNT_TOKENS);
}

/// Applies `CSIDriver` metadata (`podInfoOnMount`, `tokenRequests`,
/// `serviceAccountTokenInSecrets`, `requiresRepublish`) to `csi`.
///
/// Kubelet-injected pod identity and token attributes are placed into
/// `csi.publish_attributes` (never `csi.volume_attributes`) so they reach
/// per-pod `NodePublishVolume` and never leak into global `NodeStageVolume`.
async fn apply_csi_driver_attributes<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fetch: &CsiFetchCtx<'_>,
    driver: Option<&rk_api_storage::CSIDriver>,
    csi: &mut CsiVolume,
    out: &mut VolumeSources,
) -> Result<()> {
    // Strip all reserved kubelet-managed keys from PV / pod attributes so
    // neither persistent PVs nor inline pods can spoof pod identity or tokens.
    strip_reserved_csi_attrs(&mut csi.volume_attributes);
    csi.publish_secrets.remove(CSI_ATTR_SERVICE_ACCOUNT_TOKENS);
    // PR52-A2-06: `csi.storage.k8s.io/ephemeral` is injected ONLY inside the
    // `podInfoOnMount == Some(true)` block below (matching upstream
    // `pkg/volume/csi/csi_mounter.go`).
    let Some(driver) = driver else {
        csi.requires_republish = false;
        csi.republish_generation = 0;
        return Ok(());
    };
    csi.requires_republish = driver.spec.requires_republish.unwrap_or(false);
    csi.republish_generation = if csi.requires_republish {
        out.csi_republish_generation
    } else {
        0
    };
    if driver.spec.pod_info_on_mount == Some(true) {
        csi.publish_attributes.insert(
            CSI_ATTR_POD_NAME.to_owned(),
            fetch.pod.metadata.name.clone(),
        );
        csi.publish_attributes.insert(
            CSI_ATTR_POD_NAMESPACE.to_owned(),
            fetch.pod.metadata.namespace.clone(),
        );
        csi.publish_attributes
            .insert(CSI_ATTR_POD_UID.to_owned(), fetch.pod.metadata.uid.clone());
        csi.publish_attributes.insert(
            CSI_ATTR_SERVICE_ACCOUNT_NAME.to_owned(),
            fetch.pod.spec.service_account_name.clone(),
        );
        csi.publish_attributes.insert(
            CSI_ATTR_EPHEMERAL.to_owned(),
            if csi.ephemeral { "true" } else { "false" }.to_owned(),
        );
    }
    if !driver.spec.token_requests.is_empty() {
        let mut keys: BTreeMap<&str, (String, i64)> = BTreeMap::new();
        for tr in &driver.spec.token_requests {
            let exp = tr
                .expiration_seconds
                .unwrap_or(CSI_TOKEN_DEFAULT_EXPIRATION_SECONDS);
            ensure_token(client, ctx, fetch, &tr.audience, exp, out).await?;
            keys.insert(tr.audience.as_str(), (tr.audience.clone(), exp));
        }
        let mut entries: Vec<(&str, &str, SystemTime)> = Vec::with_capacity(keys.len());
        for (&aud, key) in &keys {
            if let (Some(tok), Some(life)) = (out.tokens.get(key), out.token_lifetimes.get(key)) {
                let tok_str = core::str::from_utf8(tok).unwrap_or("");
                entries.push((aud, tok_str, life.expires));
            }
        }
        let json = format_csi_tokens_json(&entries);
        if driver.spec.service_account_token_in_secrets == Some(true) {
            csi.publish_secrets
                .insert(CSI_ATTR_SERVICE_ACCOUNT_TOKENS.to_owned(), json);
        } else {
            csi.publish_attributes
                .insert(CSI_ATTR_SERVICE_ACCOUNT_TOKENS.to_owned(), json);
        }
    }
    Ok(())
}

/// Names of volumes referenced by at least one container (`containers`,
/// `initContainers`, `ephemeralContainers` via `volumeMounts` or `volumeDevices`).
fn referenced_volume_names(pod: &v1::Pod) -> BTreeSet<&str> {
    let mut used = BTreeSet::new();
    for c in pod
        .spec
        .containers
        .iter()
        .flatten()
        .chain(pod.spec.init_containers.iter())
    {
        for vm in &c.volume_mounts {
            used.insert(vm.name.as_str());
        }
        for vd in &c.volume_devices {
            used.insert(vd.name.as_str());
        }
    }
    for ec in &pod.spec.ephemeral_containers {
        for vm in &ec.ephemeral_container_common.volume_mounts {
            used.insert(vm.name.as_str());
        }
        for vd in &ec.ephemeral_container_common.volume_devices {
            used.insert(vd.name.as_str());
        }
    }
    used
}

/// Computes the upstream inline CSI ephemeral volume handle:
/// `csi-<sha256(podUID + volumeName)>`.
#[must_use]
pub fn inline_csi_volume_handle(pod_uid: &str, volume_name: &str) -> String {
    let mut input = Vec::with_capacity(pod_uid.len() + volume_name.len());
    input.extend_from_slice(pod_uid.as_bytes());
    input.extend_from_slice(volume_name.as_bytes());
    format!("csi-{}", rk_authn::csr::sha256_hex(&input))
}

async fn resolve_inline_csi<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fetch: &CsiFetchCtx<'_>,
    vol_name: &str,
    src: &v1::CSIVolumeSource,
    driver_cache: &mut BTreeMap<String, Option<rk_api_storage::CSIDriver>>,
    out: &mut VolumeSources,
) -> Result<InlineCsiSource> {
    if src.driver.is_empty() {
        return Ok(InlineCsiSource::Pending(
            "inline CSI volume specifies an empty driver name".to_owned(),
        ));
    }
    if fetch.pod.metadata.uid.is_empty() {
        return Ok(InlineCsiSource::Pending(
            "pod has no metadata.uid for inline CSI volume handle".to_owned(),
        ));
    }
    let _ = get_csi_driver(client, ctx, &src.driver, driver_cache).await?;
    let Some(driver) = driver_cache.get(&src.driver).and_then(Option::as_ref) else {
        return Ok(InlineCsiSource::Pending(format!(
            "CSIDriver {:?} not found; inline ephemeral CSI volumes require a CSIDriver with \
             volumeLifecycleModes containing Ephemeral",
            src.driver
        )));
    };
    if !driver
        .spec
        .volume_lifecycle_modes
        .iter()
        .any(|m| m == "Ephemeral")
    {
        return Ok(InlineCsiSource::Pending(format!(
            "CSIDriver {:?} does not support Ephemeral volumeLifecycleModes",
            src.driver
        )));
    }
    let mut publish_secrets = BTreeMap::new();
    if let Some(secret_ref) = src.node_publish_secret_ref.as_deref() {
        if secret_ref.name.is_empty() {
            return Ok(InlineCsiSource::Pending(
                "nodePublishSecretRef has an empty secret name".to_owned(),
            ));
        }
        if !out.secrets.contains_key(&secret_ref.name) {
            match client
                .get_typed::<SecretObj>(
                    ctx,
                    NamespaceScope::namespaced(fetch.ns),
                    &secret_ref.name,
                    &GetOptions::default(),
                )
                .await
            {
                Ok(s) => {
                    out.secrets
                        .insert(secret_ref.name.clone(), Some(secret_data(s.0)));
                }
                Err(e) if e.is_not_found() => {
                    out.secrets.insert(secret_ref.name.clone(), None);
                }
                Err(e) => return Err(Error::api("get csi nodePublishSecretRef secret", e)),
            }
        }
        let Some(Some(sd)) = out.secrets.get(&secret_ref.name) else {
            return Ok(InlineCsiSource::Pending(format!(
                "nodePublishSecretRef secret {}/{} not found",
                fetch.ns, secret_ref.name
            )));
        };
        for (k, bytes) in &sd.data {
            let Ok(val) = core::str::from_utf8(bytes) else {
                return Ok(InlineCsiSource::Pending(format!(
                    "nodePublishSecretRef secret {}/{} key {:?} is not valid UTF-8",
                    fetch.ns, secret_ref.name, k
                )));
            };
            publish_secrets.insert(k.clone(), val.to_owned());
        }
    }
    let mut csi = CsiVolume {
        pv_name: String::new(),
        driver: src.driver.clone(),
        volume_handle: inline_csi_volume_handle(&fetch.pod.metadata.uid, vol_name),
        read_only: src.read_only.unwrap_or(false),
        fs_type: src.fs_type.clone().unwrap_or_default(),
        volume_attributes: src.volume_attributes.clone().unwrap_or_default(),
        access_modes: vec!["ReadWriteOnce".to_owned()],
        fs_group_policy: driver_fs_group_policy(Some(driver)),
        ephemeral: true,
        publish_secrets,
        ..CsiVolume::default()
    };
    apply_csi_driver_attributes(client, ctx, fetch, Some(driver), &mut csi, out).await?;
    Ok(InlineCsiSource::Ready(Box::new(csi)))
}

/// Validates that a re-read claim/PV still refers to the same established CSI
/// volume identity before any token issuance or republish proceeds
/// (PR52-A2-05-R2-01).
fn check_claim_pvc_identity(
    expected: &CsiVolume,
    ns: &str,
    claim: &str,
    pvc: &PvcObj,
) -> Option<String> {
    if !expected.pvc_uid.is_empty() && pvc.metadata.uid != expected.pvc_uid {
        return Some(format!(
            "PVC {ns}/{claim} UID changed from {:?} to {:?}; refusing to retarget established CSI publication",
            expected.pvc_uid, pvc.metadata.uid
        ));
    }
    if !expected.pv_name.is_empty() && pvc.spec.volume_name != expected.pv_name {
        return Some(format!(
            "PVC {ns}/{claim} bound PV changed from {:?} to {:?}; refusing to retarget established CSI publication",
            expected.pv_name, pvc.spec.volume_name
        ));
    }
    None
}

fn check_claim_pv_identity(
    expected: &CsiVolume,
    ns: &str,
    claim: &str,
    pv_name: &str,
    pv: &PvObj,
    is_csi_pv: bool,
    csi: &CsiVolume,
) -> Option<String> {
    if !expected.pv_uid.is_empty() && pv.metadata.uid != expected.pv_uid {
        return Some(format!(
            "PV {pv_name} (claim {ns}/{claim}) UID changed from {:?} to {:?}; refusing to retarget established CSI publication",
            expected.pv_uid, pv.metadata.uid
        ));
    }
    let expected_native_csi = !expected.adopted_local;
    if is_csi_pv != expected_native_csi {
        return Some(format!(
            "PV {pv_name} (claim {ns}/{claim}) changed source kind (expected native CSI={expected_native_csi}, got {is_csi_pv}); refusing to retarget established CSI publication"
        ));
    }
    // The handle of an adopted directory is just the PV name. Also pin the
    // directory and its local versus hostPath ownership semantics. Capacity
    // changes alone can be applied without changing the publication.
    if expected.adopted_local
        && (expected.fs_group_policy != csi.fs_group_policy
            || expected.block != csi.block
            || [CTX_LOCAL_PATH, OWNERSHIP_HANDOFF_ANNOTATION]
                .iter()
                .any(|key| expected.volume_attributes.get(*key) != csi.volume_attributes.get(*key)))
    {
        return Some(format!(
            "PV {pv_name} (claim {ns}/{claim}) changed its adopted directory or ownership policy; refusing to retarget established CSI publication"
        ));
    }
    if csi.driver != expected.driver || csi.volume_handle != expected.volume_handle {
        return Some(format!(
            "PV {pv_name} (claim {ns}/{claim}) CSI identity changed from ({:?}, {:?}) to ({:?}, {:?}); refusing to retarget established CSI publication",
            expected.driver, expected.volume_handle, csi.driver, csi.volume_handle
        ));
    }
    None
}

/// PVC → bound PV → `spec.csi` (+ `VolumeAttachment.status.attachmentMetadata`
/// when `CSIDriver.spec.attachRequired` is true, default true when unset or
/// missing, plus `CSIDriver.spec.podInfoOnMount` / `tokenRequests`).
///
/// `owner` is the pod when the claim backs a generic ephemeral volume: such
/// a claim must be controlled by that pod (upstream `VolumeIsForPod`), so a
/// foreign PVC that merely has the derived name is never mounted.
///
/// `expected_identity`, when `Some`, enforces that an established CSI
/// publication still resolves to the exact same PVC UID, PV name, PV UID,
/// CSI source kind, driver, and volumeHandle before any tokens or secrets
/// are requested (PR52-A2-05-R2-01).
#[allow(clippy::too_many_arguments)]
async fn resolve_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fetch: &CsiFetchCtx<'_>,
    claim: &str,
    owner: Option<&v1::Pod>,
    expected_identity: Option<&CsiVolume>,
    driver_cache: &mut BTreeMap<String, Option<rk_api_storage::CSIDriver>>,
    out: &mut VolumeSources,
) -> Result<ClaimSource> {
    let ns = fetch.ns;
    let pvc = match client
        .get_typed::<PvcObj>(
            ctx,
            NamespaceScope::namespaced(ns),
            claim,
            &GetOptions::default(),
        )
        .await
    {
        Ok(pvc) => pvc,
        Err(e) if e.is_not_found() => {
            return Ok(ClaimSource::Pending(format!(
                "persistentvolumeclaim {ns}/{claim} not found"
            )));
        }
        Err(e) => return Err(Error::api("get persistentvolumeclaim", e)),
    };
    if let Some(pod) = owner {
        if pod.metadata.uid.is_empty() || !rk_volume_binding::claim_is_for_pod(pod, &pvc) {
            return Ok(ClaimSource::Pending(format!(
                "PVC {ns}/{claim} was not created for pod {ns}/{} (pod is not owner)",
                pod.metadata.name
            )));
        }
    }
    if let Some(why) = claim_unbound(ns, claim, &pvc) {
        return Ok(ClaimSource::Pending(why));
    }
    if let Some(expected) = expected_identity {
        if let Some(why) = check_claim_pvc_identity(expected, ns, claim, &pvc) {
            return Ok(ClaimSource::Pending(why));
        }
    }
    let pv_name = pvc.spec.volume_name.clone();
    let pv = match client
        .get_typed::<PvObj>(
            ctx,
            NamespaceScope::Cluster,
            &pv_name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(pv) => pv,
        Err(e) if e.is_not_found() => {
            return Ok(ClaimSource::Pending(format!(
                "persistentvolume {pv_name} (bound to {ns}/{claim}) not found"
            )));
        }
        Err(e) => return Err(Error::api("get persistentvolume", e)),
    };
    if let Some(why) = binding_mismatch(&pvc, &pv_name, &pv) {
        return Ok(ClaimSource::Pending(why));
    }
    crate::volume_metrics::record_claim_capacity(&mut out.claim_capacity, claim, &pv, &pvc);
    crate::csi_claim::record_claim_gid(&mut out.claim_gids, claim, &pv);
    let is_csi_pv = pv.spec.persistent_volume_source.csi.is_some();
    let mut source = claim_source(&pv_name, &pv);
    if let ClaimSource::Iscsi(iv) = &mut source {
        let node = &fetch.pod.spec.node_name;
        Box::pin(crate::volumes_iscsi::resolve(
            client, ctx, ns, node, &pv, iv,
        ))
        .await;
    }
    let mut csi = match source {
        ClaimSource::Csi(c) => *c,
        // CSI claims: the CSI host checks nodeAffinity inside every new
        // stage / publish (upstream `checkNodeAffinity` is part of the mount
        // operation), never in planning, so drift never stalls a running pod.
        non_csi @ (ClaimSource::HostPath { .. }
        | ClaimSource::Local { .. }
        | ClaimSource::Nfs(_)
        | ClaimSource::Iscsi(_)) => {
            if expected_identity.is_some() {
                let kind = match non_csi {
                    ClaimSource::Nfs(_) => "nfs",
                    ClaimSource::Iscsi(_) => "iscsi",
                    _ => "hostPath",
                };
                return Ok(ClaimSource::Pending(format!(
                    "PV {pv_name} (claim {ns}/{claim}) changed source kind from CSI to {kind}; refusing to retarget established CSI publication"
                )));
            }
            let node_name = fetch.pod.spec.node_name.as_str();
            if let Some(why) = node_affinity_hold(client, ctx, &pv_name, &pv, node_name).await? {
                return Ok(ClaimSource::Pending(why));
            }
            return Ok(non_csi);
        }
        other => {
            if expected_identity.is_some() {
                return Ok(ClaimSource::Pending(format!(
                    "PV {pv_name} (claim {ns}/{claim}) is no longer a CSI volume; refusing to retarget established CSI publication"
                )));
            }
            return Ok(other);
        }
    };
    csi.pvc_uid.clone_from(&pvc.metadata.uid);
    csi.pv_uid.clone_from(&pv.metadata.uid);
    if let Some(expected) = expected_identity {
        if let Some(why) =
            check_claim_pv_identity(expected, ns, claim, &pv_name, &pv, is_csi_pv, &csi)
        {
            return Ok(ClaimSource::Pending(why));
        }
    }
    if !is_csi_pv {
        // Adopted Rancher `local-path` `hostPath` / `local` PVs are
        // non-attachable volume plugins (upstream `pkg/volume/hostpath`,
        // `pkg/volume/local`) and must never wait on a CSI `VolumeAttachment`,
        // even if the cluster-wide `local.csi.rustkube.io` `CSIDriver` object
        // is deleted while the node plugin stays registered.
        csi.attachable = Some(false);
        return Ok(ClaimSource::Csi(Box::new(csi)));
    }
    resolve_csi_attachment(client, ctx, fetch, csi, driver_cache, out).await
}

/// Checks `CSIDriver.spec.attachRequired` (default `true` when unset or
/// missing) and, when true, waits for the matching `VolumeAttachment`
/// (`status.attached == true`) and copies `status.attachmentMetadata` into
/// `csi.publish_context`. Also applies `podInfoOnMount`, `tokenRequests`,
/// and `requiresRepublish` from the `CSIDriver`.
async fn resolve_csi_attachment<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fetch: &CsiFetchCtx<'_>,
    mut csi: CsiVolume,
    driver_cache: &mut BTreeMap<String, Option<rk_api_storage::CSIDriver>>,
    out: &mut VolumeSources,
) -> Result<ClaimSource> {
    let node_name = fetch.pod.spec.node_name.as_str();
    let _ = get_csi_driver(client, ctx, &csi.driver, driver_cache).await?;
    let driver = driver_cache.get(&csi.driver).and_then(Option::as_ref);
    csi.fs_group_policy = driver_fs_group_policy(driver);
    if let Some(d) = driver {
        if !d.spec.volume_lifecycle_modes.is_empty()
            && !d
                .spec
                .volume_lifecycle_modes
                .iter()
                .any(|m| m == "Persistent")
        {
            return Ok(ClaimSource::Pending(format!(
                "CSIDriver {:?} does not support Persistent volumeLifecycleModes",
                csi.driver
            )));
        }
    }
    let attach = rk_volume_binding::attach_required(driver);
    csi.attachable = Some(attach);
    if attach {
        if node_name.is_empty() {
            return Ok(ClaimSource::Pending(format!(
                "persistentvolume {} ({}): pod has no nodeName yet for VolumeAttachment lookup",
                csi.pv_name, csi.driver
            )));
        }
        let va_name =
            rk_volume_binding::volume_attachment_name(&csi.volume_handle, &csi.driver, node_name);
        let va = match client
            .get_typed::<VolumeAttachmentObj>(
                ctx,
                NamespaceScope::Cluster,
                &va_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(va) => va,
            Err(e) if e.is_not_found() || e.is_forbidden() => {
                return Ok(ClaimSource::Pending(format!(
                    "volumeattachment {va_name} for persistentvolume {} not found yet",
                    csi.pv_name
                )));
            }
            Err(e) => return Err(Error::api("get volumeattachment", e)),
        };
        if !va.0.status.attached {
            if let Some(msg) = crate::csi_claim::attach_limit_exceeded_message(
                &va.0.status,
                driver,
                &va_name,
                &csi.pv_name,
            ) {
                return Ok(ClaimSource::AttachLimitExceeded(msg));
            }
            let detail =
                va.0.status
                    .attach_error
                    .as_deref()
                    .map_or_else(String::new, |err| format!(": {}", err.message));
            return Ok(ClaimSource::Pending(format!(
                "volumeattachment {va_name} for persistentvolume {} is not attached yet{detail}",
                csi.pv_name
            )));
        }
        if let Some(meta) = va.0.status.attachment_metadata {
            csi.publish_context = meta;
        }
    }
    apply_csi_driver_attributes(client, ctx, fetch, driver, &mut csi, out).await?;
    Ok(ClaimSource::Csi(Box::new(csi)))
}

/// Why the PVC `ns/claim` cannot be used yet (`None`: it is `Bound` to a
/// named PV). A claim is only mounted once the PV controller completed the
/// bind: `status.phase == "Bound"` *and* `spec.volumeName` set.
#[must_use]
pub fn claim_unbound(ns: &str, claim: &str, pvc: &v1::PersistentVolumeClaim) -> Option<String> {
    if pvc.spec.volume_name.is_empty() {
        return Some(format!(
            "persistentvolumeclaim {ns}/{claim} is not bound yet"
        ));
    }
    if pvc.status.phase != "Bound" {
        return Some(format!(
            "persistentvolumeclaim {ns}/{claim} names volume {} but is {:?}, not Bound",
            pvc.spec.volume_name,
            if pvc.status.phase.is_empty() {
                "Pending"
            } else {
                pvc.status.phase.as_str()
            }
        ));
    }
    None
}

/// Why `pv` is not (or no longer) bound to exactly this `pvc` (`None`: the
/// two-way bind is complete). Mirrors the upstream kubelet's
/// `getPVCAndPV`/volume-manager check: the PV's `spec.claimRef` must name
/// the PVC's namespace and name *and* carry its UID, so a PVC deleted and
/// recreated under the same name never mounts the previous claim's volume.
#[must_use]
pub fn binding_mismatch(
    pvc: &v1::PersistentVolumeClaim,
    pv_name: &str,
    pv: &v1::PersistentVolume,
) -> Option<String> {
    let (ns, name, uid) = (
        &pvc.metadata.namespace,
        &pvc.metadata.name,
        &pvc.metadata.uid,
    );
    let Some(cref) = pv.spec.claim_ref.as_deref() else {
        return Some(format!(
            "persistentvolume {pv_name} has no claimRef: it is not bound to {ns}/{name}"
        ));
    };
    if cref.namespace != *ns || cref.name != *name {
        return Some(format!(
            "persistentvolume {pv_name} is bound to {}/{}, not {ns}/{name}",
            cref.namespace, cref.name
        ));
    }
    if cref.uid.is_empty() || uid.is_empty() {
        return Some(format!(
            "persistentvolume {pv_name} claimRef to {ns}/{name} carries no UID yet \
             (bind not complete)"
        ));
    }
    if cref.uid != *uid {
        return Some(format!(
            "persistentvolume {pv_name} is bound to {ns}/{name} with UID {}, but the claim \
             now has UID {uid} (the claim was recreated)",
            cref.uid
        ));
    }
    None
}

/// Built-in local CSI driver name used to adopt existing `rancher.io/local-path`
/// `hostPath` / `local` PVs in place without copy.
const LOCAL_CSI_DRIVER: &str = "local.csi.rustkube.io";
/// Rancher `local-path-provisioner` annotation value.
const LOCAL_PATH_PROVISIONER: &str = "rancher.io/local-path";
/// `pv.kubernetes.io/provisioned-by` annotation key.
const PROVISIONED_BY_ANNOTATION: &str = "pv.kubernetes.io/provisioned-by";
/// `rk-csi-local` volume-context keys for in-place local-path adoption.
const CTX_LOCAL_PATH: &str = "local.csi.rustkube.io/path";
const CTX_LOCAL_ORIGIN: &str = "local.csi.rustkube.io/origin";
const CTX_LOCAL_CAPACITY: &str = "local.csi.rustkube.io/capacity-bytes";
/// PV annotation and CSI volume-context key recording explicit operator
/// ownership handoff of an adopted `rancher.io/local-path` directory (`"true"`).
const OWNERSHIP_HANDOFF_ANNOTATION: &str = "local.csi.rustkube.io/ownership-handoff";

fn pv_has_ownership_handoff(pv: &v1::PersistentVolume) -> bool {
    pv.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(OWNERSHIP_HANDOFF_ANNOTATION))
        .map(String::as_str)
        == Some("true")
}

/// Validates a single-component PV name accepted by `rk-csi-local`.
fn valid_local_volume_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 240
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a clean absolute host directory path (no `.`, `..`, or NUL).
fn valid_clean_abs_path(raw: &str) -> bool {
    if raw.contains('\0') {
        return false;
    }
    let p = Path::new(raw);
    p.is_absolute()
        && p.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
}

/// Whether `pv` claims `rancher.io/local-path` origin (provisioned-by
/// annotation or the `local-path` class): such a PV is only ever published
/// through the built-in CSI driver's adoption, never as a plain host path.
fn is_local_path_pv(pv: &v1::PersistentVolume) -> bool {
    let provisioned_by = pv
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(PROVISIONED_BY_ANNOTATION))
        .map(String::as_str);
    provisioned_by == Some(LOCAL_PATH_PROVISIONER) || pv.spec.storage_class_name == "local-path"
}

/// Translates an existing bound `rancher.io/local-path` (`hostPath` or `local`)
/// PV into a `local.csi.rustkube.io` [`CsiVolume`] so the built-in CSI driver
/// adopts and publishes its directory in place (same inode, zero copy).
///
/// Enforces the D-7b / R1 B3 source-PV Retain guard: refuses any local-path PV
/// whose `spec.persistentVolumeReclaimPolicy` is not `"Retain"` so a snapshot
/// taken before patching source K3s PVs to `Retain` cannot be adopted.
fn local_path_csi_volume(
    pv_name: &str,
    pv: &v1::PersistentVolume,
) -> Result<Option<CsiVolume>, String> {
    if !is_local_path_pv(pv) {
        return Ok(None);
    }
    let src = &pv.spec.persistent_volume_source;
    let Some(raw_path) = src
        .host_path
        .as_deref()
        .map(|h| h.path.as_str())
        .or_else(|| src.local.as_deref().map(|l| l.path.as_str()))
    else {
        return Ok(None);
    };
    if pv.spec.persistent_volume_reclaim_policy != "Retain" {
        let policy = if pv.spec.persistent_volume_reclaim_policy.is_empty() {
            "<unset>"
        } else {
            pv.spec.persistent_volume_reclaim_policy.as_str()
        };
        return Err(format!(
            "refusing to adopt local-path persistentvolume {pv_name}: \
             persistentVolumeReclaimPolicy is {policy:?}, must be \"Retain\" \
             (patch the source cluster PV to Retain while bound before cutover)"
        ));
    }
    if !valid_local_volume_id(pv_name) || !valid_clean_abs_path(raw_path) {
        return Ok(None);
    }
    let capacity_bytes = pv
        .spec
        .capacity
        .as_ref()
        .and_then(|c| c.get("storage"))
        .and_then(rk_api_meta::Quantity::as_bytes_i64)
        .and_then(|b| u64::try_from(b).ok())
        .unwrap_or(0);
    let mut volume_attributes = BTreeMap::new();
    volume_attributes.insert(CTX_LOCAL_PATH.to_owned(), raw_path.to_owned());
    volume_attributes.insert(CTX_LOCAL_ORIGIN.to_owned(), "local-path".to_owned());
    if capacity_bytes > 0 {
        volume_attributes.insert(CTX_LOCAL_CAPACITY.to_owned(), capacity_bytes.to_string());
    }
    if pv_has_ownership_handoff(pv) {
        volume_attributes.insert(OWNERSHIP_HANDOFF_ANNOTATION.to_owned(), "true".to_owned());
    }
    Ok(Some(CsiVolume {
        pv_name: pv_name.to_owned(),
        driver: LOCAL_CSI_DRIVER.to_owned(),
        volume_handle: pv_name.to_owned(),
        read_only: false,
        fs_type: String::new(),
        volume_attributes,
        access_modes: pv.spec.access_modes.clone(),
        mount_options: crate::csi_claim::pv_mount_options(pv),
        publish_context: BTreeMap::new(),
        block: pv.spec.volume_mode.as_deref() == Some("Block"),
        pvc_uid: String::new(),
        pv_uid: pv.metadata.uid.clone(),
        // The original plugin's fsGroup semantics: upstream `hostPath` never
        // changes ownership, `local` applies `SetVolumeOwnership` on the
        // first mount only (never while another pod uses the directory).
        fs_group_policy: if src.host_path.is_some() {
            "None"
        } else {
            LOCAL_VOLUME_FS_GROUP_POLICY
        }
        .to_owned(),
        adopted_local: true,
        ..CsiVolume::default()
    }))
}

/// The [`ClaimSource`] of a bound PV.
#[must_use]
pub fn claim_source(pv_name: &str, pv: &v1::PersistentVolume) -> ClaimSource {
    if let Some(csi) = &pv.spec.persistent_volume_source.csi {
        let mut volume_attributes = csi.volume_attributes.clone().unwrap_or_default();
        if csi.driver == LOCAL_CSI_DRIVER {
            let is_adopted = volume_attributes
                .get(CTX_LOCAL_ORIGIN)
                .is_some_and(|v| v == "local-path");
            if is_adopted && pv.spec.persistent_volume_reclaim_policy != "Retain" {
                let policy = if pv.spec.persistent_volume_reclaim_policy.is_empty() {
                    "<unset>"
                } else {
                    pv.spec.persistent_volume_reclaim_policy.as_str()
                };
                return ClaimSource::Unsupported(format!(
                    "refusing to adopt local-path persistentvolume {pv_name}: \
                     persistentVolumeReclaimPolicy is {policy:?}, must be \"Retain\" \
                     (patch the source cluster PV to Retain while bound before cutover)"
                ));
            }
            // Ownership consent for `local.csi.rustkube.io` must always come
            // from the PV's CURRENT `metadata.annotations`, never from a stale
            // value persisted in `spec.csi.volumeAttributes`.
            if pv_has_ownership_handoff(pv) {
                volume_attributes
                    .insert(OWNERSHIP_HANDOFF_ANNOTATION.to_owned(), "true".to_owned());
            } else {
                volume_attributes.remove(OWNERSHIP_HANDOFF_ANNOTATION);
            }
        }
        return ClaimSource::Csi(Box::new(CsiVolume {
            pv_name: pv_name.to_owned(),
            driver: csi.driver.clone(),
            volume_handle: csi.volume_handle.clone(),
            read_only: csi.read_only,
            fs_type: csi.fs_type.clone(),
            volume_attributes,
            access_modes: pv.spec.access_modes.clone(),
            mount_options: crate::csi_claim::pv_mount_options(pv),
            publish_context: BTreeMap::new(),
            block: pv.spec.volume_mode.as_deref() == Some("Block"),
            pvc_uid: String::new(),
            pv_uid: pv.metadata.uid.clone(),
            node_stage_secret_ref: csi.node_stage_secret_ref.as_deref().map(SecretRef::of),
            node_publish_secret_ref: csi.node_publish_secret_ref.as_deref().map(SecretRef::of),
            ..CsiVolume::default()
        }));
    }
    if let Some(nfs) = pv.spec.persistent_volume_source.nfs.as_deref() {
        return crate::volumes_nfs::nfs_claim(pv_name, pv, nfs);
    }
    if let Some(iscsi) = pv.spec.persistent_volume_source.iscsi.as_deref() {
        return crate::volumes_iscsi::iscsi_claim(pv_name, pv, iscsi);
    }
    match local_path_csi_volume(pv_name, pv) {
        Ok(Some(adopted)) => ClaimSource::Csi(Box::new(adopted)),
        Err(reason) => ClaimSource::Unsupported(reason),
        // A local-path PV that failed adoption's identity / path checks is
        // never served as a raw host path instead.
        Ok(None) if is_local_path_pv(pv) => ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name} is a local-path volume that cannot be adopted"
        )),
        Ok(None) => crate::volumes_local::host_path_claim(pv_name, pv),
    }
}

/// Converts an API ConfigMap into `rk-projected` data, moving its maps
/// without cloning their bytes.
#[must_use]
pub fn config_map_data(cm: v1::ConfigMap) -> ConfigMapData {
    ConfigMapData {
        data: cm.data.unwrap_or_default(),
        binary_data: cm
            .binary_data
            .into_iter()
            .flatten()
            .map(|(k, v)| (k, v.unwrap_or_default()))
            .collect(),
    }
}

/// Converts an API Secret into `rk-projected` data (`stringData` merged),
/// moving its maps without cloning their bytes.
#[must_use]
pub fn secret_data(s: v1::Secret) -> SecretData {
    let mut data: BTreeMap<String, Vec<u8>> = s
        .data
        .into_iter()
        .flatten()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect();
    for (k, v) in s.string_data.into_iter().flatten() {
        data.insert(k, v.into_bytes());
    }
    SecretData { data }
}

/// Every ConfigMap / Secret / token the pod's volumes and env reference.
fn referenced(pod: &v1::Pod) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<(String, i64)>) {
    let (mut cms, mut secrets, mut tokens) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for vol in &pod.spec.volumes {
        let src = &vol.volume_source;
        if let Some(cm) = &src.config_map {
            cms.insert(cm.local_object_reference.name.clone());
        }
        if let Some(s) = &src.secret {
            secrets.insert(s.secret_name.clone());
        }
        if let Some(iscsi) = &src.iscsi {
            secrets.extend(crate::volumes_iscsi::inline_secret(iscsi));
        }
        if let Some(p) = &src.projected {
            for proj in p.sources.iter().flatten() {
                if let Some(cm) = &proj.config_map {
                    cms.insert(cm.local_object_reference.name.clone());
                }
                if let Some(s) = &proj.secret {
                    secrets.insert(s.local_object_reference.name.clone());
                }
                if let Some(t) = &proj.service_account_token {
                    let exp = t
                        .expiration_seconds
                        .unwrap_or(DEFAULT_TOKEN_EXPIRATION_SECONDS);
                    tokens.insert((t.audience.clone(), exp));
                }
            }
        }
    }
    // `env[].valueFrom` / `envFrom` references of every container
    // (init, regular, and ephemeral).
    let env_sources = pod
        .spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten())
        .map(|c| (c.env.as_slice(), c.env_from.as_slice()))
        .chain(pod.spec.ephemeral_containers.iter().map(|ec| {
            (
                ec.ephemeral_container_common.env.as_slice(),
                ec.ephemeral_container_common.env_from.as_slice(),
            )
        }));
    for (env, env_from) in env_sources {
        for e in env {
            if let Some(vf) = &e.value_from {
                if let Some(r) = &vf.config_map_key_ref {
                    cms.insert(r.local_object_reference.name.clone());
                }
                if let Some(r) = &vf.secret_key_ref {
                    secrets.insert(r.local_object_reference.name.clone());
                }
            }
        }
        for ef in env_from {
            if let Some(r) = &ef.config_map_ref {
                cms.insert(r.local_object_reference.name.clone());
            }
            if let Some(r) = &ef.secret_ref {
                secrets.insert(r.local_object_reference.name.clone());
            }
        }
    }
    (cms, secrets, tokens)
}

/// ConfigMap / Secret keys referenced specifically by `pod.spec.volumes`
/// (excluding env-only references, which are not re-materialized on disk).
fn volume_referenced_keys(pod: &v1::Pod) -> Vec<SourceKey> {
    let mut keys = BTreeSet::new();
    let ns = pod.metadata.namespace.as_str();
    for vol in &pod.spec.volumes {
        let src = &vol.volume_source;
        if let Some(cm) = &src.config_map {
            keys.insert(SourceKey {
                kind: SourceKind::ConfigMap,
                namespace: ns.to_owned(),
                name: cm.local_object_reference.name.clone(),
            });
        }
        if let Some(s) = &src.secret {
            keys.insert(SourceKey {
                kind: SourceKind::Secret,
                namespace: ns.to_owned(),
                name: s.secret_name.clone(),
            });
        }
        if let Some(p) = &src.projected {
            for proj in p.sources.iter().flatten() {
                if let Some(cm) = &proj.config_map {
                    keys.insert(SourceKey {
                        kind: SourceKind::ConfigMap,
                        namespace: ns.to_owned(),
                        name: cm.local_object_reference.name.clone(),
                    });
                }
                if let Some(s) = &proj.secret {
                    keys.insert(SourceKey {
                        kind: SourceKind::Secret,
                        namespace: ns.to_owned(),
                        name: s.local_object_reference.name.clone(),
                    });
                }
            }
        }
    }
    keys.into_iter().collect()
}

/// `true` when `pod.spec.volumes` references any `downwardAPI` source.
pub(crate) fn pod_has_downward_api_volumes(pod: &v1::Pod) -> bool {
    pod.spec.volumes.iter().any(|vol| {
        vol.volume_source.downward_api.is_some()
            || vol
                .volume_source
                .projected
                .as_ref()
                .is_some_and(|p| p.sources.iter().flatten().any(|s| s.downward_api.is_some()))
    })
}

/// `true` when `pod.spec.volumes` references any dynamic projected source not
/// tracked by [`VolumeSourceCache`] (`clusterTrustBundle` or `podCertificate`).
pub(crate) fn pod_has_uncached_dynamic_volumes(pod: &v1::Pod) -> bool {
    pod.spec.volumes.iter().any(|vol| {
        vol.volume_source.projected.as_ref().is_some_and(|p| {
            p.sources
                .iter()
                .flatten()
                .any(|s| s.cluster_trust_bundle.is_some() || s.pod_certificate.is_some())
        })
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) enum SourceKind {
    ConfigMap,
    Secret,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) struct SourceKey {
    kind: SourceKind,
    namespace: String,
    name: String,
}

#[derive(Clone, Debug)]
enum CachedPayload {
    ConfigMap(ConfigMapData),
    Secret(SecretData),
}

#[derive(Clone, Debug)]
enum CacheEntry {
    /// `immutable == Some(true)`: cached while referenced (zero subsequent GETs).
    Immutable { payload: CachedPayload, rev: u64 },
    /// Mutable object cached with fetch timestamp; when `watched == true`, a
    /// scoped `fieldSelector=metadata.name=<name>` watch keeps the entry
    /// current and removes it on `Deleted`.
    Mutable {
        payload: CachedPayload,
        fetched_at: tokio::time::Instant,
        watched: bool,
        rev: u64,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum WatchCapability {
    /// No `WATCH` has completed yet for this [`SourceKind`].
    #[default]
    Unknown,
    /// A single probe `WATCH` with generation `u64` is opening. Concurrent
    /// fetches of the same kind stay TTL-cached until it resolves so a
    /// `NodeAuthorizer` `get`-only cluster never sees a burst of `403` watches.
    Probing(u64),
    /// The API server accepted a `WATCH` for this [`SourceKind`].
    Allowed,
    /// The API server rejected a `WATCH` with `403 Forbidden` (matching
    /// `NodeAuthorizer`'s `get`-only contract for `configmaps` and `secrets`).
    /// Future refreshes stay on deduplicated TTL-bounded `GET`s.
    Forbidden,
}

#[derive(Debug)]
struct InFlightSlot {
    done: tokio::sync::watch::Sender<Option<Option<CachedPayload>>>,
}

#[derive(Debug, Default)]
struct CacheState {
    entries: HashMap<SourceKey, CacheEntry>,
    in_flight: HashMap<SourceKey, Arc<InFlightSlot>>,
    /// Active background watch per key, paired with its monotonic watch generation
    /// so an aborted/evicted watch can never resurrect an entry or remove a newer watch.
    watches: HashMap<SourceKey, (u64, tokio::task::JoinHandle<()>)>,
    /// Per-kind `WATCH` capability learned from the API server (independent for
    /// `ConfigMap` and `Secret`).
    configmap_watch: WatchCapability,
    secret_watch: WatchCapability,
    /// Per-pod set of referenced `SourceKey`s (keyed by pod UID).
    pod_refs: HashMap<String, HashSet<SourceKey>>,
    /// Reference counts across active pods (`SourceKey -> live pod count`).
    refcounts: HashMap<SourceKey, usize>,
    /// Monotonic revision counter bumped on every cache fill or watch update.
    next_rev: u64,
    /// Monotonic watch generation counter.
    next_watch_gen: u64,
    /// Bumped only by asynchronous watch updates/deletes and refcount evictions
    /// so callers can detect concurrent mutations during `fetch_volume_sources_cached`.
    watch_update_seq: u64,
}

impl CacheState {
    fn watch_capability(&self, kind: SourceKind) -> WatchCapability {
        match kind {
            SourceKind::ConfigMap => self.configmap_watch,
            SourceKind::Secret => self.secret_watch,
        }
    }

    fn watch_capability_mut(&mut self, kind: SourceKind) -> &mut WatchCapability {
        match kind {
            SourceKind::ConfigMap => &mut self.configmap_watch,
            SourceKind::Secret => &mut self.secret_watch,
        }
    }

    fn bump_rev(&mut self) -> u64 {
        self.next_rev = self.next_rev.saturating_add(1);
        self.next_rev
    }

    fn bump_watch_gen(&mut self) -> u64 {
        self.next_watch_gen = self.next_watch_gen.saturating_add(1);
        self.next_watch_gen
    }

    fn dec_ref(&mut self, key: &SourceKey) -> Option<tokio::task::JoinHandle<()>> {
        let zero = match self.refcounts.get_mut(key) {
            Some(c) => {
                *c = c.saturating_sub(1);
                *c == 0
            }
            None => false,
        };
        if zero {
            self.refcounts.remove(key);
            self.entries.remove(key);
            self.watch_update_seq = self.watch_update_seq.saturating_add(1);
            return self.watches.remove(key).map(|(_, h)| h);
        }
        None
    }
}

struct InFlightGuard {
    inner: Arc<Mutex<CacheState>>,
    key: SourceKey,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .in_flight
            .remove(&self.key);
    }
}

/// Constructed synchronously when transitioning a [`SourceKind`] into
/// [`WatchCapability::Probing`] and moved into [`run_source_watch`] so even an
/// abort before the task is first polled resets `Probing(watch_gen)` to
/// [`WatchCapability::Unknown`].
struct WatchProbeGuard {
    inner: Arc<Mutex<CacheState>>,
    kind: SourceKind,
    watch_gen: u64,
}

impl WatchProbeGuard {
    fn allow(self) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let cap = st.watch_capability_mut(self.kind);
        if *cap == WatchCapability::Probing(self.watch_gen) {
            *cap = WatchCapability::Allowed;
        }
    }
}

impl Drop for WatchProbeGuard {
    fn drop(&mut self) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let cap = st.watch_capability_mut(self.kind);
        if *cap == WatchCapability::Probing(self.watch_gen) {
            *cap = WatchCapability::Unknown;
        }
    }
}

/// Node-scoped shared cache for `ConfigMap` and `Secret` objects referenced by
/// pods on the same node.
///
/// * Permanently caches `immutable == Some(true)` ConfigMaps and Secrets (zero
///   subsequent API `GET`s across all pods and all periodic volume refreshes).
/// * Deduplicates concurrent fetches across pods via singleflight coalescing.
/// * Caches mutable objects for `ttl` (default [`crate::config::defaults::VOLUME_REFRESH`])
///   and, when a shutdown signal is attached via [`Self::with_shutdown`], probes a
///   single scoped `fieldSelector=metadata.name=<name>` watch per kind
///   (`ConfigMap` / `Secret`) to push updates/deletions without periodic polling
///   `GET`s. If the server rejects `WATCH` with `403 Forbidden` (the default
///   `NodeAuthorizer` `get`-only contract), that kind permanently falls back to
///   deduplicated TTL-bounded `GET`s without repeating failed watches.
#[derive(Clone, Debug)]
pub struct VolumeSourceCache {
    inner: Arc<Mutex<CacheState>>,
    ttl: Duration,
    shutdown: Option<tokio::sync::watch::Receiver<bool>>,
}

impl Default for VolumeSourceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl VolumeSourceCache {
    /// Creates a cache with the default mutable-object TTL
    /// ([`crate::config::defaults::VOLUME_REFRESH`]).
    #[must_use]
    pub fn new() -> Self {
        Self::with_ttl(crate::config::defaults::VOLUME_REFRESH)
    }

    /// Creates a cache with an explicit mutable-object TTL.
    #[must_use]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CacheState::default())),
            ttl,
            shutdown: None,
        }
    }

    /// Enables scoped `fieldSelector=metadata.name=<name>` watches for mutable
    /// objects, tied to `shutdown` so all watch tasks stop cleanly on kubelet
    /// shutdown.
    #[must_use]
    pub fn with_shutdown(mut self, shutdown: tokio::sync::watch::Receiver<bool>) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    /// Stops all active background watches (called during kubelet shutdown).
    pub fn shutdown(&self) {
        let handles: Vec<tokio::task::JoinHandle<()>> = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .watches
            .drain()
            .map(|(_, (_, h))| h)
            .collect();
        for h in handles {
            h.abort();
        }
    }

    /// Monotonic sequence bumped on every watch update/delete or refcount eviction.
    pub(crate) fn watch_update_seq(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .watch_update_seq
    }

    /// Number of currently cached objects (immutable + mutable).
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Number of active background watch tasks.
    #[must_use]
    pub fn watch_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .watches
            .len()
    }

    /// `true` when no objects are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Registers (or updates) the set of `ConfigMap` / `Secret` keys referenced
    /// by `pod` (idempotent per pod UID). Any key no longer referenced by any
    /// pod has its background watch aborted and cached payload evicted.
    pub fn retain_pod(&self, pod: &v1::Pod) {
        let uid = pod.metadata.uid.as_str();
        if uid.is_empty() {
            return;
        }
        let (cms, secrets, _) = referenced(pod);
        let ns = pod.metadata.namespace.as_str();
        let mut new_keys = HashSet::with_capacity(cms.len() + secrets.len());
        for name in cms {
            new_keys.insert(SourceKey {
                kind: SourceKind::ConfigMap,
                namespace: ns.to_owned(),
                name,
            });
        }
        for name in secrets {
            new_keys.insert(SourceKey {
                kind: SourceKind::Secret,
                namespace: ns.to_owned(),
                name,
            });
        }
        let mut to_abort = Vec::new();
        {
            let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let old_keys = st.pod_refs.remove(uid).unwrap_or_default();
            for key in new_keys.difference(&old_keys) {
                *st.refcounts.entry(key.clone()).or_insert(0) += 1;
            }
            for key in old_keys.difference(&new_keys) {
                if let Some(h) = st.dec_ref(key) {
                    to_abort.push(h);
                }
            }
            if !new_keys.is_empty() {
                st.pod_refs.insert(uid.to_owned(), new_keys);
            }
        }
        for h in to_abort {
            h.abort();
        }
    }

    /// Releases all source references held by `pod_uid`. When a ConfigMap or
    /// Secret's reference count drops to zero, its background watch is aborted
    /// and its cached payload is evicted.
    pub fn release_pod(&self, pod_uid: &str) {
        if pod_uid.is_empty() {
            return;
        }
        let mut to_abort = Vec::new();
        {
            let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(old_keys) = st.pod_refs.remove(pod_uid) {
                for key in &old_keys {
                    if let Some(h) = st.dec_ref(key) {
                        to_abort.push(h);
                    }
                }
            }
        }
        for h in to_abort {
            h.abort();
        }
    }

    /// Same as [`Self::volume_source_revisions`], but returns `None` if any
    /// concurrent watch update, refcount eviction, or cache replacement
    /// advanced `watch_update_seq` beyond `expected_watch_seq` — checked
    /// atomically under the same lock so the returned revision vector can
    /// never describe a newer payload than what the caller fetched.
    pub(crate) fn volume_source_revisions_if_unchanged(
        &self,
        pod: &v1::Pod,
        expected_watch_seq: u64,
    ) -> Option<Vec<(SourceKey, u64)>> {
        let keys = volume_referenced_keys(pod);
        let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if st.watch_update_seq != expected_watch_seq {
            return None;
        }
        if keys.is_empty() {
            return Some(Vec::new());
        }
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            match st.entries.get(&key) {
                Some(CacheEntry::Immutable { rev, .. }) => out.push((key, *rev)),
                Some(CacheEntry::Mutable {
                    fetched_at,
                    watched,
                    rev,
                    ..
                }) if *watched || fetched_at.elapsed() < self.ttl => out.push((key, *rev)),
                _ => return None,
            }
        }
        Some(out)
    }

    /// Returns the current monotonic revision vector for every `ConfigMap` and
    /// `Secret` mounted in `pod.spec.volumes`, ONLY if every such key is
    /// currently cached and fresh (immutable, actively watched, or within TTL).
    /// Returns `None` if any referenced volume source is uncached, deleted, or
    /// expired (signalling that `refresh_volumes()` must run).
    pub(crate) fn volume_source_revisions(&self, pod: &v1::Pod) -> Option<Vec<(SourceKey, u64)>> {
        let keys = volume_referenced_keys(pod);
        if keys.is_empty() {
            return Some(Vec::new());
        }
        let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            match st.entries.get(&key) {
                Some(CacheEntry::Immutable { rev, .. }) => out.push((key, *rev)),
                Some(CacheEntry::Mutable {
                    fetched_at,
                    watched,
                    rev,
                    ..
                }) if *watched || fetched_at.elapsed() < self.ttl => out.push((key, *rev)),
                _ => return None,
            }
        }
        Some(out)
    }

    /// Fetches `ConfigMap` `ns/name` through the node cache (`Ok(None)` = `404`).
    ///
    /// # Errors
    /// [`ErrorKind::Api`] for non-404 API failures.
    pub async fn get_config_map<C: RkClient + 'static>(
        &self,
        client: &Arc<C>,
        ctx: &RequestContext,
        ns: &str,
        name: &str,
    ) -> Result<Option<ConfigMapData>> {
        let key = SourceKey {
            kind: SourceKind::ConfigMap,
            namespace: ns.to_owned(),
            name: name.to_owned(),
        };
        match self.get_or_fetch(client, ctx, key, false, self.ttl).await? {
            Some(CachedPayload::ConfigMap(d)) => Ok(Some(d)),
            _ => Ok(None),
        }
    }

    /// Fetches `Secret` `ns/name` through the node cache (`Ok(None)` = `404`).
    ///
    /// # Errors
    /// [`ErrorKind::Api`] for non-404 API failures.
    pub async fn get_secret<C: RkClient + 'static>(
        &self,
        client: &Arc<C>,
        ctx: &RequestContext,
        ns: &str,
        name: &str,
    ) -> Result<Option<SecretData>> {
        let key = SourceKey {
            kind: SourceKind::Secret,
            namespace: ns.to_owned(),
            name: name.to_owned(),
        };
        match self.get_or_fetch(client, ctx, key, false, self.ttl).await? {
            Some(CachedPayload::Secret(d)) => Ok(Some(d)),
            _ => Ok(None),
        }
    }

    async fn get_or_fetch<C: RkClient + 'static>(
        &self,
        client: &Arc<C>,
        ctx: &RequestContext,
        key: SourceKey,
        pod_tracked: bool,
        max_age: Duration,
    ) -> Result<Option<CachedPayload>> {
        loop {
            let follower = {
                let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                match st.entries.get(&key) {
                    Some(CacheEntry::Immutable { payload, .. }) => {
                        return Ok(Some(payload.clone()));
                    }
                    Some(CacheEntry::Mutable {
                        payload,
                        fetched_at,
                        watched,
                        ..
                    }) if *watched || fetched_at.elapsed() < max_age => {
                        return Ok(Some(payload.clone()));
                    }
                    _ => {}
                }
                if let Some(slot) = st.in_flight.get(&key) {
                    Some(slot.done.subscribe())
                } else {
                    let (tx, _rx) = tokio::sync::watch::channel(None);
                    st.in_flight
                        .insert(key.clone(), Arc::new(InFlightSlot { done: tx }));
                    None
                }
            };

            if let Some(mut rx) = follower {
                // Wait for the in-flight leader; if the leader errored or was
                // cancelled, `changed()` yields `Err` and we loop to retry.
                if let Some(res) = rx.borrow().clone() {
                    return Ok(res);
                }
                if rx.changed().await.is_ok() {
                    if let Some(res) = rx.borrow().clone() {
                        return Ok(res);
                    }
                }
                continue;
            }

            let guard = InFlightGuard {
                inner: Arc::clone(&self.inner),
                key: key.clone(),
            };
            let fetched = fetch_single_source(&**client, ctx, &key).await?;
            let result = match fetched {
                Some((payload, immutable, rv)) => {
                    self.store_and_watch(
                        client,
                        ctx,
                        &key,
                        payload.clone(),
                        immutable,
                        rv,
                        pod_tracked,
                    );
                    Some(payload)
                }
                None => None,
            };
            let slot = {
                let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if result.is_none()
                    && !st.watches.contains_key(&key)
                    && st.entries.remove(&key).is_some()
                {
                    st.watch_update_seq = st.watch_update_seq.saturating_add(1);
                }
                st.in_flight.remove(&key)
            };
            drop(guard);
            if let Some(slot) = slot {
                let _sent = slot.done.send(Some(result.clone())).is_err();
            }
            return Ok(result);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store_and_watch<C: RkClient + 'static>(
        &self,
        client: &Arc<C>,
        ctx: &RequestContext,
        key: &SourceKey,
        payload: CachedPayload,
        immutable: bool,
        rv: String,
        pod_tracked: bool,
    ) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        // If this fetch was initiated for a tracked pod that already finished
        // while the fetch was in flight (refcount dropped to 0), do not retain
        // the payload or spawn a leaked watch.
        if pod_tracked && st.refcounts.get(key).copied().unwrap_or(0) == 0 {
            return;
        }
        let rev = st.bump_rev();
        if immutable {
            if st
                .entries
                .insert(key.clone(), CacheEntry::Immutable { payload, rev })
                .is_some()
            {
                st.watch_update_seq = st.watch_update_seq.saturating_add(1);
            }
            let old_watch = st.watches.remove(key);
            drop(st);
            if let Some((_, h)) = old_watch {
                h.abort();
            }
            return;
        }
        let already_watched = st.watches.contains_key(key);
        if st
            .entries
            .insert(
                key.clone(),
                CacheEntry::Mutable {
                    payload,
                    fetched_at: tokio::time::Instant::now(),
                    watched: already_watched,
                    rev,
                },
            )
            .is_some()
        {
            st.watch_update_seq = st.watch_update_seq.saturating_add(1);
        }
        let Some(stop) = self.shutdown.clone() else {
            return;
        };
        if already_watched || *stop.borrow() {
            return;
        }
        let (watch_gen, probe_guard) = match st.watch_capability(key.kind) {
            WatchCapability::Allowed => (st.bump_watch_gen(), None),
            WatchCapability::Unknown => {
                let watch_gen = st.bump_watch_gen();
                *st.watch_capability_mut(key.kind) = WatchCapability::Probing(watch_gen);
                let probe = WatchProbeGuard {
                    inner: Arc::clone(&self.inner),
                    kind: key.kind,
                    watch_gen,
                };
                (watch_gen, Some(probe))
            }
            WatchCapability::Probing(_) | WatchCapability::Forbidden => return,
        };
        let handle = tokio::spawn(run_source_watch(
            Arc::clone(&self.inner),
            Arc::clone(client),
            ctx.clone(),
            key.clone(),
            rv,
            watch_gen,
            probe_guard,
            stop,
        ));
        st.watches.insert(key.clone(), (watch_gen, handle));
    }
}

async fn fetch_single_source<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    key: &SourceKey,
) -> Result<Option<(CachedPayload, bool, String)>> {
    let scope = NamespaceScope::namespaced(key.namespace.as_str());
    match key.kind {
        SourceKind::ConfigMap => match client
            .get_typed::<ConfigMapObj>(ctx, scope, &key.name, &GetOptions::default())
            .await
        {
            Ok(cm) => {
                let imm = cm.0.immutable == Some(true);
                let rv = cm.0.metadata.resource_version.clone();
                Ok(Some((
                    CachedPayload::ConfigMap(config_map_data(cm.0)),
                    imm,
                    rv,
                )))
            }
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(Error::api("get configmap", e)),
        },
        SourceKind::Secret => match client
            .get_typed::<SecretObj>(ctx, scope, &key.name, &GetOptions::default())
            .await
        {
            Ok(s) => {
                let imm = s.0.immutable == Some(true);
                let rv = s.0.metadata.resource_version.clone();
                Ok(Some((CachedPayload::Secret(secret_data(s.0)), imm, rv)))
            }
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(Error::api("get secret", e)),
        },
    }
}

async fn drive_source_watch<T, S, F>(
    inner: &Mutex<CacheState>,
    key: &SourceKey,
    watch_gen: u64,
    probe_guard: Option<WatchProbeGuard>,
    opened: std::result::Result<S, rk_client_api::ClientError>,
    stop: &mut tokio::sync::watch::Receiver<bool>,
    into_payload: F,
) where
    S: WatchStream<Item = T> + Unpin,
    F: Fn(T) -> (CachedPayload, bool),
{
    let mut stream = match opened {
        Ok(stream) => stream,
        Err(e) if e.is_forbidden() => {
            mark_watch_forbidden(inner, key.kind);
            return;
        }
        Err(_) => return,
    };
    if let Some(probe) = probe_guard {
        probe.allow();
    }
    if !mark_watched(inner, key, watch_gen, true) {
        return;
    }
    loop {
        let ev = tokio::select! {
            ev = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next_event(cx)) => ev,
            _ = stop.changed() => break,
        };
        match ev {
            Some(Ok(ClientWatchEvent::Added(obj) | ClientWatchEvent::Modified(obj))) => {
                let (data, imm) = into_payload(obj);
                if apply_watch_update(inner, key, watch_gen, data, imm) {
                    break;
                }
            }
            Some(Ok(ClientWatchEvent::Deleted(_))) => {
                apply_watch_delete(inner, key, watch_gen);
                break;
            }
            Some(Ok(ClientWatchEvent::Bookmark { .. })) => {}
            Some(Err(e)) if e.is_forbidden() => {
                mark_watch_forbidden(inner, key.kind);
                break;
            }
            _ => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_source_watch<C: RkClient + 'static>(
    inner: Arc<Mutex<CacheState>>,
    client: Arc<C>,
    ctx: RequestContext,
    key: SourceKey,
    rv: String,
    watch_gen: u64,
    probe_guard: Option<WatchProbeGuard>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let opts = WatchOptions {
        field_selector: format!("metadata.name={}", key.name),
        resource_version: rv,
        ..WatchOptions::default()
    };
    let scope = NamespaceScope::namespaced(key.namespace.as_str());
    match key.kind {
        SourceKind::ConfigMap => {
            let opened = client.watch_typed::<ConfigMapObj>(&ctx, scope, &opts).await;
            drive_source_watch(
                &inner,
                &key,
                watch_gen,
                probe_guard,
                opened,
                &mut stop,
                |cm| {
                    let imm = cm.0.immutable == Some(true);
                    (CachedPayload::ConfigMap(config_map_data(cm.0)), imm)
                },
            )
            .await;
        }
        SourceKind::Secret => {
            let opened = client.watch_typed::<SecretObj>(&ctx, scope, &opts).await;
            drive_source_watch(
                &inner,
                &key,
                watch_gen,
                probe_guard,
                opened,
                &mut stop,
                |s| {
                    let imm = s.0.immutable == Some(true);
                    (CachedPayload::Secret(secret_data(s.0)), imm)
                },
            )
            .await;
        }
    }
    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
    if st.watches.get(&key).is_some_and(|(g, _)| *g == watch_gen) {
        if let Some(CacheEntry::Mutable { watched, .. }) = st.entries.get_mut(&key) {
            *watched = false;
        }
        st.watches.remove(&key);
    }
}

fn mark_watch_forbidden(inner: &Mutex<CacheState>, kind: SourceKind) {
    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
    *st.watch_capability_mut(kind) = WatchCapability::Forbidden;
}

fn mark_watched(inner: &Mutex<CacheState>, key: &SourceKey, watch_gen: u64, flag: bool) -> bool {
    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
    if st.watches.get(key).is_none_or(|(g, _)| *g != watch_gen) {
        return false;
    }
    if let Some(CacheEntry::Mutable { watched, .. }) = st.entries.get_mut(key) {
        *watched = flag;
    }
    true
}

/// Applies a watch `Added`/`Modified` event only if `watch_gen` still owns the
/// key's active watch; returns `true` when the watch should stop (object became
/// immutable or watch was superseded/evicted).
fn apply_watch_update(
    inner: &Mutex<CacheState>,
    key: &SourceKey,
    watch_gen: u64,
    payload: CachedPayload,
    immutable: bool,
) -> bool {
    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
    if st.watches.get(key).is_none_or(|(g, _)| *g != watch_gen) {
        return true;
    }
    let rev = st.bump_rev();
    st.watch_update_seq = st.watch_update_seq.saturating_add(1);
    if immutable {
        st.entries
            .insert(key.clone(), CacheEntry::Immutable { payload, rev });
        true
    } else {
        st.entries.insert(
            key.clone(),
            CacheEntry::Mutable {
                payload,
                fetched_at: tokio::time::Instant::now(),
                watched: true,
                rev,
            },
        );
        false
    }
}

fn apply_watch_delete(inner: &Mutex<CacheState>, key: &SourceKey, watch_gen: u64) {
    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
    if st.watches.get(key).is_none_or(|(g, _)| *g != watch_gen) {
        return;
    }
    st.entries.remove(key);
    st.watch_update_seq = st.watch_update_seq.saturating_add(1);
}

/// Fetches every ConfigMap / Secret / bound token the pod's volumes and
/// container environment (`valueFrom`, `envFrom`) reference.
///
/// Tokens in `prev` whose refresh deadline is still ahead of `now` are
/// reused; the rest are re-requested (`TokenRequest`), recording the
/// response's `expirationTimestamp`.
///
/// # Errors
/// [`ErrorKind::Api`] for non-404 API failures.
pub async fn fetch_volume_sources<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pod: &v1::Pod,
    prev: Option<&VolumeSources>,
    now: SystemTime,
) -> Result<VolumeSources> {
    fetch_volume_sources_with(client, ctx, pod, prev, now, true).await
}

/// Records the resolution of claim `claim` in `out`.
///
/// Like upstream's populator, a CSI claim already set up for this pod
/// (in the sources committed by its last successful setup) keeps its
/// handle when re-resolution now fails: the CSI host keeps its
/// publication, and every other volume (projected tokens, ConfigMaps,
/// Secrets) is refreshed. A hostPath / local claim is never re-planned
/// from a stale path (that would re-open, or create, the path): it
/// waits, and the pod worker keeps its pinned root while it refreshes
/// the independent projections ([`plan_independent_volumes`]).
///
/// A claim-specific read failure fails only that claim (it waits):
/// the tokens and every other source are still fetched (rc17
/// audit2 RC16FC-02-B; upstream's populator skips just that volume).
///
/// Only an already-established CSI publication (`established_prev.is_some()`)
/// retains its prior spec on a refresh failure or identity mismatch, recording
/// the failure in `out.csi_refresh_errors`. A never-published cached plan is
/// never retained (PR52-A2-04-R2-01).
fn commit_claim(
    out: &mut VolumeSources,
    established_prev: Option<&CsiVolume>,
    claim: String,
    resolved: Result<ClaimSource>,
) {
    let resolved = match resolved {
        Ok(resolved) => resolved,
        Err(e) => ClaimSource::Pending(format!(
            "persistentvolumeclaim {claim} could not be read: {}",
            e.detail()
        )),
    };
    match (&resolved, established_prev) {
        (ClaimSource::Pending(why) | ClaimSource::Unsupported(why), Some(kept)) => {
            out.csi_refresh_errors
                .insert(format!("claim/{claim}"), why.clone());
            let mut held = kept.clone();
            held.refresh_held = true;
            out.claims.insert(claim, ClaimSource::Csi(Box::new(held)));
        }
        _ => {
            out.claims.insert(claim, resolved);
        }
    }
}

/// Same isolation contract as [`commit_claim`] for inline CSI volumes: a
/// transient API or dependency error never aborts projected-token fetching,
/// and only an already-established inline publication retains its prior spec
/// while recording the error in `out.csi_refresh_errors` (PR52-A2-04,
/// PR52-A2-04-R2-01).
fn commit_inline_csi(
    out: &mut VolumeSources,
    established_prev: Option<&CsiVolume>,
    vol_name: String,
    resolved: Result<InlineCsiSource>,
) {
    let resolved = match resolved {
        Ok(resolved) => resolved,
        Err(e) => InlineCsiSource::Pending(format!(
            "inline CSI volume {vol_name} could not be read: {}",
            e.detail()
        )),
    };
    match (&resolved, established_prev) {
        (InlineCsiSource::Pending(why), Some(kept)) => {
            out.csi_refresh_errors
                .insert(format!("inline/{vol_name}"), why.clone());
            let mut held = kept.clone();
            held.refresh_held = true;
            out.inline_csi
                .insert(vol_name, InlineCsiSource::Ready(Box::new(held)));
        }
        _ => {
            out.inline_csi.insert(vol_name, resolved);
        }
    }
}

/// Checks live `CSIDriver` policy (`requiresRepublish`, `attachRequired`) for an
/// established CSI volume with `requires_republish == false` (PR52-A2-05,
/// upstream `MarkVolumeAttachability(_, false)`).
async fn driver_live_policy<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    driver_name: &str,
    err_key: String,
    driver_cache: &mut BTreeMap<String, Option<rk_api_storage::CSIDriver>>,
    out: &mut VolumeSources,
) -> (bool, Option<bool>, bool) {
    if driver_name.is_empty() {
        return (false, None, false);
    }
    match get_csi_driver(client, ctx, driver_name, driver_cache).await {
        Ok(driver) => (
            driver
                .and_then(|d| d.spec.requires_republish)
                .unwrap_or(false),
            Some(rk_volume_binding::attach_required(driver)),
            false,
        ),
        Err(e) => {
            out.csi_refresh_errors
                .insert(err_key, e.detail().to_owned());
            (false, None, true)
        }
    }
}

async fn fetch_csi_claims<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fetch_ctx: &CsiFetchCtx<'_>,
    established: &CsiMaterialization,
    driver_cache: &mut BTreeMap<String, Option<rk_api_storage::CSIDriver>>,
    out: &mut VolumeSources,
) {
    for (claim, ephemeral) in claim_names(fetch_ctx.pod) {
        let established_prev = fetch_ctx
            .prev
            .and_then(|p| p.claims.get(&claim))
            .and_then(|c| match c {
                ClaimSource::Csi(v) => Some(v.as_ref()),
                _ => None,
            })
            .filter(|_| established.is_claim_established(fetch_ctx.pod, &claim));
        if let Some(prev_csi) = established_prev {
            if !prev_csi.adopted_local && !prev_csi.requires_republish {
                let (live_republish, live_attach_required, driver_err) =
                    if (fetch_ctx.refresh_tokens && fetch_ctx.established.is_some())
                        || prev_csi.refresh_held
                    {
                        driver_live_policy(
                            client,
                            ctx,
                            &prev_csi.driver,
                            format!("claim/{claim}"),
                            driver_cache,
                            out,
                        )
                        .await
                    } else {
                        (false, None, false)
                    };
                if !live_republish {
                    let mut kept = prev_csi.clone();
                    if live_attach_required == Some(false) {
                        kept.attachable = Some(false);
                    }
                    kept.refresh_held = driver_err;
                    out.claims.insert(claim, ClaimSource::Csi(Box::new(kept)));
                    continue;
                }
            }
        }
        let owner = ephemeral.then_some(fetch_ctx.pod);
        let resolved = resolve_claim(
            client,
            ctx,
            fetch_ctx,
            &claim,
            owner,
            established_prev,
            driver_cache,
            out,
        )
        .await;
        commit_claim(out, established_prev, claim, resolved);
    }
}

async fn fetch_inline_csi_volumes<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fetch_ctx: &CsiFetchCtx<'_>,
    established: &CsiMaterialization,
    driver_cache: &mut BTreeMap<String, Option<rk_api_storage::CSIDriver>>,
    out: &mut VolumeSources,
) {
    let used_vols = referenced_volume_names(fetch_ctx.pod);
    for vol in &fetch_ctx.pod.spec.volumes {
        let Some(csi_src) = vol.volume_source.csi.as_deref() else {
            continue;
        };
        if !used_vols.contains(vol.name.as_str()) {
            continue;
        }
        let established_prev = fetch_ctx
            .prev
            .and_then(|p| p.inline_csi.get(&vol.name))
            .and_then(|s| match s {
                InlineCsiSource::Ready(v) => Some(v.as_ref()),
                InlineCsiSource::Pending(_) => None,
            })
            .filter(|_| established.is_volume_established(&vol.name));
        if let Some(prev_csi) = established_prev {
            if !prev_csi.requires_republish {
                let (live_republish, _, driver_err) = if (fetch_ctx.refresh_tokens
                    && fetch_ctx.established.is_some())
                    || prev_csi.refresh_held
                {
                    driver_live_policy(
                        client,
                        ctx,
                        &prev_csi.driver,
                        format!("inline/{}", vol.name),
                        driver_cache,
                        out,
                    )
                    .await
                } else {
                    (false, None, false)
                };
                if !live_republish {
                    let mut kept = prev_csi.clone();
                    kept.refresh_held = driver_err;
                    out.inline_csi
                        .insert(vol.name.clone(), InlineCsiSource::Ready(Box::new(kept)));
                    continue;
                }
            }
        }
        let resolved = resolve_inline_csi(
            client,
            ctx,
            fetch_ctx,
            &vol.name,
            csi_src,
            driver_cache,
            out,
        )
        .await;
        commit_inline_csi(out, established_prev, vol.name.clone(), resolved);
    }
}

/// [`fetch_volume_sources`] with explicit token handling: with
/// `refresh_tokens == false` every token present in `prev` is reused as-is
/// (whatever its deadline) — used when only ConfigMaps / Secrets must be
/// re-read, so a token is never refreshed without being materialised.
///
/// On periodic refreshes, established static mounts reuse their PVC, PV
/// and attachment. A live driver policy change can require republishing.
///
/// # Errors
/// [`ErrorKind::Api`] for non-404 API failures.
pub async fn fetch_volume_sources_with<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pod: &v1::Pod,
    prev: Option<&VolumeSources>,
    now: SystemTime,
    refresh_tokens: bool,
) -> Result<VolumeSources> {
    fetch_volume_sources_for_pod(
        client,
        ctx,
        pod,
        prev,
        now,
        refresh_tokens,
        &CsiMaterialization::AssumeEstablished,
    )
    .await
}

/// [`fetch_volume_sources_with`] parameterized by which CSI volumes are
/// already established on this node ([`CsiMaterialization`]).
///
/// # Errors
/// [`ErrorKind::Api`] for non-404 API failures on non-CSI sources.
pub async fn fetch_volume_sources_for_pod<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pod: &v1::Pod,
    prev: Option<&VolumeSources>,
    now: SystemTime,
    refresh_tokens: bool,
    established: &CsiMaterialization,
) -> Result<VolumeSources> {
    let (cms, secrets, tokens) = referenced(pod);
    let ns = pod.metadata.namespace.as_str();
    let mut out = VolumeSources::default();
    if let Some(p) = prev {
        out.images.clone_from(&p.images);
        out.csi_republish_generation = if refresh_tokens {
            p.csi_republish_generation.saturating_add(1)
        } else {
            p.csi_republish_generation
        };
    }
    for name in cms {
        let got = client
            .get_typed::<ConfigMapObj>(
                ctx,
                NamespaceScope::namespaced(ns),
                &name,
                &GetOptions::default(),
            )
            .await;
        match got {
            Ok(cm) => {
                out.config_maps.insert(name, Some(config_map_data(cm.0)));
            }
            Err(e) if e.is_not_found() => {
                out.config_maps.insert(name, None);
            }
            Err(e) => return Err(Error::api("get configmap", e)),
        }
    }
    for name in secrets {
        let got = client
            .get_typed::<SecretObj>(
                ctx,
                NamespaceScope::namespaced(ns),
                &name,
                &GetOptions::default(),
            )
            .await;
        match got {
            Ok(s) => {
                out.secrets.insert(name, Some(secret_data(s.0)));
            }
            Err(e) if e.is_not_found() => {
                out.secrets.insert(name, None);
            }
            Err(e) => return Err(Error::api("get secret", e)),
        }
    }
    let fetch = CsiFetchCtx::new(pod, prev, now, refresh_tokens, Some(established));
    resolve_csi_sources(client, ctx, &fetch, out)
        .await
        .finish(client, ctx, &fetch, tokens)
        .await
}

/// [`fetch_volume_sources_with`] backed by a node-scoped shared
/// [`VolumeSourceCache`] so `ConfigMap` and `Secret` reads are deduplicated
/// across pods, `immutable == Some(true)` objects are permanently cached, and
/// already-resolved CSI claim metadata is reused on periodic refreshes.
///
/// # Errors
/// [`ErrorKind::Api`] for non-404 API failures.
pub async fn fetch_volume_sources_cached<C: RkClient + 'static>(
    client: &Arc<C>,
    ctx: &RequestContext,
    pod: &v1::Pod,
    prev: Option<&VolumeSources>,
    now: SystemTime,
    refresh_tokens: bool,
    cache: &VolumeSourceCache,
) -> Result<VolumeSources> {
    let fetch = CsiFetchCtx::new(pod, prev, now, refresh_tokens, None);
    fetch_cached_for_pod(client, ctx, &fetch, cache)
        .await
        .finish_cached(client, ctx, &fetch, cache)
        .await
}

/// The worker shares the source cache but tracks which CSI publications
/// actually exist, including those recovered during restart.
pub(crate) async fn fetch_cached_for_pod<C: RkClient + 'static>(
    client: &Arc<C>,
    ctx: &RequestContext,
    fetch: &CsiFetchCtx<'_>,
    cache: &VolumeSourceCache,
) -> PendingSources {
    let pod = fetch.pod;
    let prev = fetch.prev;
    let refresh_tokens = fetch.refresh_tokens;
    if !pod.metadata.uid.is_empty() && pod.metadata.deletion_timestamp.is_none() {
        cache.retain_pod(pod);
    }
    let mut out = VolumeSources::default();
    if let Some(p) = prev {
        out.images.clone_from(&p.images);
        out.csi_republish_generation = if refresh_tokens {
            p.csi_republish_generation.saturating_add(1)
        } else {
            p.csi_republish_generation
        };
    }
    resolve_csi_sources(&**client, ctx, fetch, out).await
}

/// The worker can pause a CSI target as soon as resolution detects a missing
/// dependency. A later projection read may fail, so it cannot own that pause.
pub(crate) struct PendingSources {
    pub(crate) sources: VolumeSources,
}

async fn resolve_csi_sources<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fetch_ctx: &CsiFetchCtx<'_>,
    mut sources: VolumeSources,
) -> PendingSources {
    let out = &mut sources;
    let established = fetch_ctx
        .established
        .unwrap_or(&CsiMaterialization::AssumeEstablished);
    let mut driver_cache: BTreeMap<String, Option<rk_api_storage::CSIDriver>> = BTreeMap::new();
    fetch_csi_claims(client, ctx, fetch_ctx, established, &mut driver_cache, out).await;
    fetch_inline_csi_volumes(client, ctx, fetch_ctx, established, &mut driver_cache, out).await;
    PendingSources { sources }
}

impl PendingSources {
    /// Read unrelated payloads only after the caller has parked targets
    /// whose CSI dependencies could not be resolved.
    pub(crate) async fn finish_cached<C: RkClient + 'static>(
        mut self,
        client: &Arc<C>,
        ctx: &RequestContext,
        fetch: &CsiFetchCtx<'_>,
        cache: &VolumeSourceCache,
    ) -> Result<VolumeSources> {
        let pod = fetch.pod;
        let tracked = !pod.metadata.uid.is_empty() && pod.metadata.deletion_timestamp.is_none();
        // On a pod's initial fetch, cap unwatched mutable cache reuse to 1s so
        // concurrent startup bursts still coalesce while rolling updates / pod
        // replacements pick up recent ConfigMap/Secret edits without waiting 60s.
        let max_age = if fetch.prev.is_none() {
            cache.ttl.min(Duration::from_secs(1))
        } else {
            cache.ttl
        };
        let (cms, secrets, tokens) = referenced(pod);
        let ns = pod.metadata.namespace.as_str();
        let key = |kind, name: &str| SourceKey {
            kind,
            namespace: ns.to_owned(),
            name: name.to_owned(),
        };
        for name in cms {
            let k = key(SourceKind::ConfigMap, &name);
            let got = match cache.get_or_fetch(client, ctx, k, tracked, max_age).await? {
                Some(CachedPayload::ConfigMap(d)) => Some(d),
                _ => None,
            };
            self.sources.config_maps.insert(name, got);
        }
        for name in secrets {
            // An inline volume may have read the same Secret directly. Keep
            // one observation for both uses, including a confirmed absence.
            if self.sources.secrets.contains_key(&name) {
                continue;
            }
            let k = key(SourceKind::Secret, &name);
            let got = match cache.get_or_fetch(client, ctx, k, tracked, max_age).await? {
                Some(CachedPayload::Secret(d)) => Some(d),
                _ => None,
            };
            self.sources.secrets.insert(name, got);
        }

        self.finish(&**client, ctx, fetch, tokens).await
    }

    async fn finish<C: RkClient>(
        mut self,
        client: &C,
        ctx: &RequestContext,
        fetch_ctx: &CsiFetchCtx<'_>,
        tokens: BTreeSet<(String, i64)>,
    ) -> Result<VolumeSources> {
        let pod = fetch_ctx.pod;
        let out = &mut self.sources;
        for (audience, exp) in tokens {
            ensure_token(client, ctx, fetch_ctx, &audience, exp, out).await?;
        }
        fetch_cluster_trust_bundles(client, ctx, pod, out).await?;
        fetch_pod_certificates(
            client,
            ctx,
            pod,
            fetch_ctx.sa,
            fetch_ctx.prev,
            fetch_ctx.now,
            fetch_ctx.refresh_tokens,
            out,
        )
        .await?;
        Ok(self.sources)
    }
}

fn ctb_refs(pod: &v1::Pod) -> (BTreeSet<String>, bool) {
    let mut by_name = BTreeSet::new();
    let mut needs_list = false;
    for vol in &pod.spec.volumes {
        let Some(p) = &vol.volume_source.projected else {
            continue;
        };
        for proj in p.sources.iter().flatten() {
            let Some(ctb) = &proj.cluster_trust_bundle else {
                continue;
            };
            if let Some(name) = ctb.name.as_deref().filter(|s| !s.is_empty()) {
                by_name.insert(name.to_owned());
            } else if ctb.signer_name.as_deref().is_some_and(|s| !s.is_empty()) {
                needs_list = true;
            }
        }
    }
    (by_name, needs_list)
}

async fn fetch_cluster_trust_bundles<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pod: &v1::Pod,
    out: &mut VolumeSources,
) -> Result<()> {
    let (by_name, needs_list) = ctb_refs(pod);
    for name in by_name {
        match client
            .get_typed::<ClusterTrustBundleObj>(
                ctx,
                NamespaceScope::Cluster,
                &name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(ctb) => {
                out.cluster_trust_bundles_by_name
                    .insert(name, Some(ctb.0.spec.trust_bundle));
            }
            Err(e) if e.is_not_found() => {
                out.cluster_trust_bundles_by_name.insert(name, None);
            }
            Err(e) => return Err(Error::api("get clustertrustbundle", e)),
        }
    }
    if needs_list {
        let list = client
            .list_typed::<ClusterTrustBundleObj>(
                ctx,
                NamespaceScope::Cluster,
                &ListOptions::default(),
            )
            .await
            .map_err(|e| Error::api("list clustertrustbundles", e))?;
        let entries = list
            .items
            .into_iter()
            .map(|ctb| ClusterTrustBundleEntry {
                name: ctb.0.metadata.name,
                signer_name: ctb.0.spec.signer_name,
                labels: ctb.0.metadata.labels.unwrap_or_default(),
                trust_bundle: ctb.0.spec.trust_bundle,
            })
            .collect();
        out.cluster_trust_bundles_list = Some(entries);
    }
    Ok(())
}

/// Re-poll interval of a pending `PodCertificateRequest` rotation (served
/// via the refresh deadline, so a slow signer never spins the pod worker).
pub const PCR_ROTATION_POLL: Duration = Duration::from_secs(10);

/// `generateName` of a pod's `PodCertificateRequest`s (upstream kubelet
/// `podcertificate` manager: `req-<pod>-`).
fn pcr_generate_name(pod_name: &str) -> String {
    format!("req-{pod_name}-")
}

fn pcr_is_terminal_failure(pcr: &PodCertificateRequest) -> bool {
    pcr.status.conditions.iter().any(|c| {
        c.status == "True" && matches!(c.type_.as_str(), "Denied" | "Failed" | "UnsupportedKeyType")
    })
}

/// Issued: an `Issued=True` condition AND a non-empty `certificateChain`.
/// Either alone is an inconsistent state (the apiserver refuses both), so
/// the request stays pending rather than projecting an unconfirmed chain.
fn pcr_is_issued(pcr: &PodCertificateRequest) -> bool {
    !pcr.status.certificate_chain.is_empty()
        && pcr
            .status
            .conditions
            .iter()
            .any(|c| c.status == "True" && c.type_ == "Issued")
}

fn pcr_refresh_at(pcr: &PodCertificateRequest, now: SystemTime) -> Option<SystemTime> {
    if let Some(t) = pcr
        .status
        .begin_refresh_at
        .as_ref()
        .and_then(time_to_system)
    {
        return Some(t);
    }
    pcr.status
        .not_after
        .as_ref()
        .and_then(time_to_system)
        .map(|exp| token_refresh_at(now, exp))
}

/// What a poll of one in-flight `PodCertificateRequest` found.
enum PcrPoll {
    /// Issued: the chain and its refresh deadline.
    Issued(String, Option<SystemTime>),
    /// Still waiting for the signer.
    Pending,
    /// Gone or terminally failed: a fresh request (with a fresh key) is needed.
    Retry,
}

async fn poll_pcr<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ns: &str,
    name: &str,
    now: SystemTime,
) -> Result<PcrPoll> {
    match client
        .get_typed::<PodCertificateRequestObj>(
            ctx,
            NamespaceScope::namespaced(ns),
            name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(pcr) if pcr_is_issued(&pcr.0) => {
            let refresh_at = pcr_refresh_at(&pcr.0, now);
            Ok(PcrPoll::Issued(pcr.0.status.certificate_chain, refresh_at))
        }
        Ok(pcr) if pcr_is_terminal_failure(&pcr.0) => Ok(PcrPoll::Retry),
        Ok(_) => Ok(PcrPoll::Pending),
        Err(e) if e.is_not_found() => Ok(PcrPoll::Retry),
        Err(e) => Err(Error::api("get podcertificaterequest", e)),
    }
}

/// Lazily resolved identities a `PodCertificateRequest` binds to (the
/// apiserver's `NodeRestriction` pins both UIDs to live objects, so a
/// missing ServiceAccount or Node fails the volume instead of minting a
/// request that names an unprovable identity).
struct PcrBinding<'a> {
    pod: &'a v1::Pod,
    sa_name: &'a str,
    sa_uid: Option<String>,
    node_uid: Option<String>,
}

impl PcrBinding<'_> {
    async fn sa_uid<C: RkClient>(&mut self, client: &C, ctx: &RequestContext) -> Result<String> {
        if let Some(u) = &self.sa_uid {
            return Ok(u.clone());
        }
        let ns = self.pod.metadata.namespace.as_str();
        let sa = client
            .get_typed::<ServiceAccountObj>(
                ctx,
                NamespaceScope::namespaced(ns),
                self.sa_name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| Error::api("get serviceaccount for podCertificate", e))?;
        if sa.0.metadata.uid.is_empty() {
            return Err(err(
                ErrorKind::Volume,
                format!("serviceaccount {ns}/{} has no UID", self.sa_name),
            ));
        }
        self.sa_uid = Some(sa.0.metadata.uid.clone());
        Ok(sa.0.metadata.uid)
    }

    async fn node_uid<C: RkClient>(&mut self, client: &C, ctx: &RequestContext) -> Result<String> {
        if let Some(u) = &self.node_uid {
            return Ok(u.clone());
        }
        let node_name = self.pod.spec.node_name.as_str();
        if node_name.is_empty() {
            return Err(err(
                ErrorKind::Volume,
                "podCertificate volumes need a pod bound to a node",
            ));
        }
        let node = client
            .get_typed::<NodeObj>(
                ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| Error::api("get node for podCertificate", e))?;
        if node.0.metadata.uid.is_empty() {
            return Err(err(
                ErrorKind::Volume,
                format!("node {node_name} has no UID"),
            ));
        }
        self.node_uid = Some(node.0.metadata.uid.clone());
        Ok(node.0.metadata.uid)
    }

    /// Creates a fresh `PodCertificateRequest` (new key, server-generated
    /// name, owned by the pod so it is garbage-collected with it). Never
    /// adopts an existing request: its key would not be ours.
    async fn create<C: RkClient>(
        &mut self,
        client: &C,
        ctx: &RequestContext,
        pc: &v1::PodCertificateProjection,
        now: SystemTime,
    ) -> Result<PodCertState> {
        let service_account_uid = self.sa_uid(client, ctx).await?;
        let node_uid = self.node_uid(client, ctx).await?;
        let pod = self.pod;
        let stub = rk_authn::generate_stub_pkcs10_request(&pc.key_type).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("podCertificate key generation ({}): {e}", pc.key_type),
            )
        })?;
        let pcr = Typed(PodCertificateRequest {
            metadata: ObjectMeta {
                generate_name: pcr_generate_name(&pod.metadata.name),
                namespace: pod.metadata.namespace.clone(),
                owner_references: vec![OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    name: pod.metadata.name.clone(),
                    uid: pod.metadata.uid.clone(),
                    ..OwnerReference::default()
                }],
                ..ObjectMeta::default()
            },
            spec: PodCertificateRequestSpec {
                signer_name: pc.signer_name.clone(),
                pod_name: pod.metadata.name.clone(),
                pod_uid: pod.metadata.uid.clone(),
                service_account_name: self.sa_name.to_owned(),
                service_account_uid,
                node_name: pod.spec.node_name.clone(),
                node_uid,
                max_expiration_seconds: pc.max_expiration_seconds,
                stub_pkc_s10_request: Some(stub.csr_der),
                unverified_user_annotations: pc.user_annotations.clone(),
            },
            ..PodCertificateRequest::default()
        });
        let created = client
            .create_typed::<PodCertificateRequestObj>(ctx, &pcr, &CreateOptions::default())
            .await
            .map_err(|e| Error::api("create podcertificaterequest", e))?;
        let chain = (!created.0.status.certificate_chain.is_empty())
            .then(|| created.0.status.certificate_chain.clone());
        let refresh_at = chain.as_ref().and_then(|_| pcr_refresh_at(&created.0, now));
        Ok(PodCertState {
            pcr_name: created.0.metadata.name,
            key_pem: (*stub.key_pem).clone(),
            certificate_chain: chain,
            refresh_at,
            pending: None,
        })
    }
}

/// Requests, polls and rotates the credentials of every `podCertificate`
/// projected source of `pod` (upstream kubelet `podcertificate` manager).
#[allow(clippy::too_many_arguments)]
async fn fetch_pod_certificates<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pod: &v1::Pod,
    sa_name: &str,
    prev: Option<&VolumeSources>,
    now: SystemTime,
    refresh_tokens: bool,
    out: &mut VolumeSources,
) -> Result<()> {
    let mut specs: Vec<(String, usize, &v1::PodCertificateProjection)> = Vec::new();
    for vol in &pod.spec.volumes {
        let Some(p) = &vol.volume_source.projected else {
            continue;
        };
        for (si, proj) in p.sources.iter().flatten().enumerate() {
            if let Some(pc) = proj.pod_certificate.as_deref() {
                specs.push((vol.name.clone(), si, pc));
            }
        }
    }
    if specs.is_empty() {
        return Ok(());
    }
    let ns = pod.metadata.namespace.as_str();
    let mut binding = PcrBinding {
        pod,
        sa_name,
        sa_uid: None,
        node_uid: None,
    };
    for (vol_name, si, pc) in specs {
        let key = (vol_name, si);
        let Some(mut st) = prev.and_then(|p| p.pod_certificates.get(&key)).cloned() else {
            let fresh = Box::pin(binding.create(client, ctx, pc, now)).await?;
            out.pod_certificates.insert(key, fresh);
            continue;
        };
        if st.certificate_chain.is_none() {
            // First issuance still in flight.
            match poll_pcr(client, ctx, ns, &st.pcr_name, now).await? {
                PcrPoll::Issued(chain, refresh_at) => {
                    st.certificate_chain = Some(chain);
                    st.refresh_at = refresh_at;
                    st.pending = None;
                }
                PcrPoll::Pending => {}
                PcrPoll::Retry => {
                    st = Box::pin(binding.create(client, ctx, pc, now)).await?;
                }
            }
            out.pod_certificates.insert(key, st);
            continue;
        }
        if let Some(mut p) = st.pending.take() {
            match poll_pcr(client, ctx, ns, &p.pcr_name, now).await? {
                PcrPoll::Issued(chain, refresh_at) => {
                    // Swap in the rotated key and chain together.
                    out.pod_certificates.insert(
                        key,
                        PodCertState {
                            pcr_name: core::mem::take(&mut p.pcr_name),
                            key_pem: core::mem::take(&mut p.key_pem),
                            certificate_chain: Some(chain),
                            refresh_at,
                            pending: None,
                        },
                    );
                    continue;
                }
                PcrPoll::Pending => {
                    st.pending = Some(p);
                    st.refresh_at = Some(now + PCR_ROTATION_POLL);
                    out.pod_certificates.insert(key, st);
                    continue;
                }
                // The replacement failed: keep serving, re-request below.
                PcrPoll::Retry => {}
            }
        }
        if refresh_tokens && st.refresh_at.is_some_and(|r| now >= r) {
            let mut fresh = Box::pin(binding.create(client, ctx, pc, now)).await?;
            if fresh.certificate_chain.is_some() {
                st = fresh;
            } else {
                st.pending = Some(PendingPodCert {
                    pcr_name: core::mem::take(&mut fresh.pcr_name),
                    key_pem: core::mem::take(&mut fresh.key_pem),
                });
                st.refresh_at = Some(now + PCR_ROTATION_POLL);
            }
        }
        out.pod_certificates.insert(key, st);
    }
    Ok(())
}

/// Volumes whose contents the kubelet owns (`secret`, `configMap`,
/// `downwardAPI`, `projected`) and `image` volumes: always bound
/// read-only, whatever `volumeMounts[].readOnly` says (upstream forces these
/// plugins read-only; KEP-4639 image volumes are always read-only).
#[must_use]
pub fn forced_read_only(pod: &v1::Pod) -> BTreeSet<String> {
    pod.spec
        .volumes
        .iter()
        .filter(|v| {
            let s = &v.volume_source;
            s.secret.is_some()
                || s.config_map.is_some()
                || s.downward_api.is_some()
                || s.projected.is_some()
                || s.image.is_some()
                || s.csi.as_deref().and_then(|c| c.read_only) == Some(true)
        })
        .map(|v| v.name.clone())
        .collect()
}

fn pod_metadata(pod: &v1::Pod) -> PodMetadata {
    PodMetadata {
        name: pod.metadata.name.clone(),
        namespace: pod.metadata.namespace.clone(),
        uid: pod.metadata.uid.clone(),
        labels: pod.metadata.labels.clone().unwrap_or_default(),
        annotations: pod.metadata.annotations.clone().unwrap_or_default(),
    }
}

fn vol_err(name: &str, e: &rk_projected::Error) -> Error {
    err(ErrorKind::Volume, format!("volume {name:?}: {e}"))
}

fn fs_group_change_policy(pod: &v1::Pod) -> String {
    pod.spec
        .security_context
        .as_ref()
        .and_then(|s| s.fs_group_change_policy.clone())
        .unwrap_or_default()
}

fn fs_group(pod: &v1::Pod) -> Option<u32> {
    pod.spec
        .security_context
        .as_ref()
        .and_then(|s| s.fs_group)
        .and_then(|g| u32::try_from(g).ok())
}

/// `(label, PEM bundles)` a `clusterTrustBundle` projection source selects.
fn select_trust_bundles(
    name: &str,
    ctb: &v1::ClusterTrustBundleProjection,
    sources: &VolumeSources,
) -> Result<(String, Vec<String>)> {
    let mut label = String::new();
    let mut bundles = Vec::new();
    if let Some(bundle_name) = ctb.name.as_deref().filter(|s| !s.is_empty()) {
        bundle_name.clone_into(&mut label);
        if let Some(Some(pem)) = sources.cluster_trust_bundles_by_name.get(bundle_name) {
            bundles.push(pem.clone());
        }
    } else if let Some(signer) = ctb.signer_name.as_deref().filter(|s| !s.is_empty()) {
        signer.clone_into(&mut label);
        // Upstream Kubernetes: a nil `labelSelector` matches NOTHING;
        // an empty `{}` `labelSelector` matches ALL bundles of `signerName`.
        if let Some(sel) = ctb.label_selector.as_deref() {
            if let Some(all) = &sources.cluster_trust_bundles_list {
                for entry in all {
                    if entry.signer_name != signer {
                        continue;
                    }
                    let matched = sel.matches(&entry.labels).map_err(|e| {
                        err(
                            ErrorKind::Volume,
                            format!(
                                "volume {name:?}: invalid clusterTrustBundle labelSelector: {e}"
                            ),
                        )
                    })?;
                    if matched {
                        bundles.push(entry.trust_bundle.clone());
                    }
                }
            }
        }
    }
    Ok((label, bundles))
}

/// `(key PEM, chain PEM)` for an issued `podCertificate` projection source.
fn issued_pod_certificate(
    name: &str,
    src_idx: usize,
    pc: &v1::PodCertificateProjection,
    sources: &VolumeSources,
) -> Result<(String, String)> {
    let key = (name.to_owned(), src_idx);
    let Some(state) = sources.pod_certificates.get(&key) else {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "volume {name:?}: podCertificate for signer {:?} not requested yet",
                pc.signer_name
            ),
        ));
    };
    let Some(chain) = &state.certificate_chain else {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "volume {name:?}: waiting for PodCertificateRequest {:?} issuance (signer {:?})",
                state.pcr_name, pc.signer_name
            ),
        ));
    };
    Ok((state.key_pem.clone(), chain.clone()))
}

fn plan_projected(
    pod: &v1::Pod,
    name: &str,
    p: &v1::ProjectedVolumeSource,
    sources: &VolumeSources,
    facts: &PodRuntimeFacts,
) -> Result<Payload> {
    let meta = pod_metadata(pod);
    // Owned backing storage that the borrowed `ProjectionSource`s point into.
    struct Owned {
        items: Vec<KeyToPath>,
        dapi: Vec<DownwardApiItem>,
        token: Option<(ServiceAccountTokenProjection, Vec<u8>)>,
        ctb_label: String,
        ctb_bundles: Vec<String>,
        pod_cert: Option<(String, String)>,
    }
    let mut owned = Vec::new();
    for (src_idx, proj) in p.sources.iter().flatten().enumerate() {
        let mut o = Owned {
            items: Vec::new(),
            dapi: Vec::new(),
            token: None,
            ctb_label: String::new(),
            ctb_bundles: Vec::new(),
            pod_cert: None,
        };
        if let Some(cm) = &proj.config_map {
            o.items = key_to_paths(&cm.items);
        } else if let Some(s) = &proj.secret {
            o.items = key_to_paths(&s.items);
        } else if let Some(d) = &proj.downward_api {
            o.dapi = downward_items(pod, &d.items, facts)?;
        } else if let Some(t) = &proj.service_account_token {
            let exp = t
                .expiration_seconds
                .unwrap_or(DEFAULT_TOKEN_EXPIRATION_SECONDS);
            let token = sources
                .tokens
                .get(&(t.audience.clone(), exp))
                .cloned()
                .ok_or_else(|| err(ErrorKind::Volume, "service account token not fetched"))?;
            o.token = Some((
                ServiceAccountTokenProjection {
                    path: t.path.clone(),
                    audience: (!t.audience.is_empty()).then(|| t.audience.clone()),
                    expiration_seconds: exp,
                },
                token,
            ));
        } else if let Some(ctb) = proj.cluster_trust_bundle.as_deref() {
            (o.ctb_label, o.ctb_bundles) = select_trust_bundles(name, ctb, sources)?;
        } else if let Some(pc) = proj.pod_certificate.as_deref() {
            o.pod_cert = Some(issued_pod_certificate(name, src_idx, pc, sources)?);
        }
        owned.push(o);
    }
    let ctb_refs: Vec<Vec<&str>> = owned
        .iter()
        .map(|o| o.ctb_bundles.iter().map(String::as_str).collect())
        .collect();
    // A source's own `user`, else the volume's `defaultUser`, else the pod's.
    let fsu = file_owner(pod, p.default_user);
    let fsg = fs_group(pod);
    let mut srcs = Vec::new();
    for ((proj, o), ctb_slices) in p.sources.iter().flatten().zip(&owned).zip(&ctb_refs) {
        if let Some(cm) = &proj.config_map {
            let name = cm.local_object_reference.name.as_str();
            srcs.push(ProjectionSource::ConfigMap(ConfigMapProjection {
                name,
                object: sources.config_maps.get(name).and_then(Option::as_ref),
                items: &o.items,
                optional: cm.optional.unwrap_or(false),
            }));
        } else if let Some(s) = &proj.secret {
            let name = s.local_object_reference.name.as_str();
            srcs.push(ProjectionSource::Secret(SecretProjection {
                name,
                object: sources.secrets.get(name).and_then(Option::as_ref),
                items: &o.items,
                optional: s.optional.unwrap_or(false),
            }));
        } else if proj.downward_api.is_some() {
            srcs.push(ProjectionSource::DownwardApi {
                items: &o.dapi,
                pod: &meta,
            });
        } else if let Some((projection, token)) = &o.token {
            srcs.push(ProjectionSource::ServiceAccountToken {
                projection,
                token,
                fs_user: proj
                    .service_account_token
                    .as_ref()
                    .and_then(|t| uid(t.user)),
                fs_group: fsg,
            });
        } else if let Some(ctb) = proj.cluster_trust_bundle.as_deref() {
            srcs.push(ProjectionSource::ClusterTrustBundle(
                ClusterTrustBundleProjection {
                    label: &o.ctb_label,
                    path: &ctb.path,
                    bundles: ctb_slices,
                    optional: ctb.optional.unwrap_or(false),
                    fs_user: uid(ctb.user),
                },
            ));
        } else if let Some(pc) = proj.pod_certificate.as_deref() {
            if let Some((key_pem, chain_pem)) = &o.pod_cert {
                srcs.push(ProjectionSource::PodCertificate(PodCertificateProjection {
                    signer_name: &pc.signer_name,
                    key_pem,
                    certificate_chain_pem: chain_pem,
                    credential_bundle_path: &pc.credential_bundle_path,
                    key_path: &pc.key_path,
                    certificate_chain_path: &pc.certificate_chain_path,
                    fs_user: uid(pc.user),
                }));
            }
        }
    }
    rk_projected::projected_payload(&srcs, default_mode(p.default_mode), fsu, fsg)
        .map(|pp| pp.payload)
        .map_err(|e| vol_err(name, &e))
}

pub use crate::csi_claim::{held_csi_volume_names, waiting_claims};

/// The independent projections of `pod` alone (`configMap`, `secret`,
/// `downwardAPI`, `projected`: service-account tokens and the rest), for a
/// verified running pod whose claim must wait ([`waiting_claims`]):
/// refreshing them never opens, creates or mounts a claim, `hostPath`,
/// `emptyDir` or image volume (new mounts stay gated; existing pinned
/// roots are kept by the caller).
///
/// # Errors
/// As [`plan_volumes`].
pub fn plan_independent_volumes(
    pod: &v1::Pod,
    sources: &VolumeSources,
    facts: &PodRuntimeFacts,
) -> Result<Vec<VolumePlan>> {
    let mut only = pod.clone();
    only.spec.volumes.retain(|v| {
        let s = &v.volume_source;
        s.config_map.is_some()
            || s.secret.is_some()
            || s.downward_api.is_some()
            || s.projected.is_some()
    });
    plan_volumes(&only, sources, facts)
}

/// The plans of `pod`'s claims and inline CSI volumes that resolved to a CSI
/// volume (none of them waits): with [`plan_independent_volumes`], what a
/// running pod whose OTHER claim/inline CSI volume must wait still refreshes,
/// through [`VolumeManager::refresh_csi`] and only where a publication already
/// exists (rc17 audit2 RC16FC-06-D, PR52-A2-04-R2-01).
///
/// # Errors
/// As [`plan_volumes`].
pub fn plan_resolved_csi_volumes(
    pod: &v1::Pod,
    sources: &VolumeSources,
    facts: &PodRuntimeFacts,
) -> Result<Vec<VolumePlan>> {
    let mut only = pod.clone();
    only.spec.volumes.retain(|v| {
        if v.volume_source.csi.is_some() {
            return matches!(
                sources.inline_csi.get(&v.name),
                Some(InlineCsiSource::Ready(_))
            );
        }
        volume_claim(pod, v).is_some_and(|(claim, _)| {
            matches!(sources.claims.get(&claim), Some(ClaimSource::Csi(_)))
        })
    });
    let mut plans = plan_volumes(&only, sources, facts)?;
    plans.retain(|p| matches!(p.kind, VolumeKind::Csi(_)));
    Ok(plans)
}

/// Builds the [`VolumePlan`]s of `pod` (pure).
///
/// # Errors
/// [`ErrorKind::Volume`] for missing non-optional sources / bad items, and
/// [`ErrorKind::Unsupported`] for volume types outside Phase 1.
#[allow(clippy::too_many_lines)]
pub fn plan_volumes(
    pod: &v1::Pod,
    sources: &VolumeSources,
    facts: &PodRuntimeFacts,
) -> Result<Vec<VolumePlan>> {
    let mut plans = Vec::with_capacity(pod.spec.volumes.len());
    let fsg = fs_group(pod);
    for vol in &pod.spec.volumes {
        let src = &vol.volume_source;
        let name = vol.name.as_str();
        let kind = if let Some(ed) = &src.empty_dir {
            crate::volumes_empty_dir::plan(pod, ed, facts.node_memory_bytes, fsg)
        } else if let Some(hp) = &src.host_path {
            VolumeKind::HostPath {
                path: hp.path.clone(),
                type_: hp.type_.clone().unwrap_or_default(),
                read_only: false,
            }
        } else if let Some(cm) = &src.config_map {
            let items = key_to_paths(&cm.items);
            let cm_name = cm.local_object_reference.name.as_str();
            let payload = rk_projected::configmap_payload(
                &ConfigMapProjection {
                    name: cm_name,
                    object: sources.config_maps.get(cm_name).and_then(Option::as_ref),
                    items: &items,
                    optional: cm.optional.unwrap_or(false),
                },
                default_mode(cm.default_mode),
                file_owner(pod, cm.default_user),
            )
            .map_err(|e| vol_err(name, &e))?;
            VolumeKind::Payload {
                plugin: "configMap",
                payload,
                memory: false,
                fs_group: fsg,
            }
        } else if let Some(s) = &src.secret {
            let items = key_to_paths(&s.items);
            let payload = rk_projected::secret_payload(
                &SecretProjection {
                    name: &s.secret_name,
                    object: sources.secrets.get(&s.secret_name).and_then(Option::as_ref),
                    items: &items,
                    optional: s.optional.unwrap_or(false),
                },
                default_mode(s.default_mode),
                file_owner(pod, s.default_user),
            )
            .map_err(|e| vol_err(name, &e))?;
            VolumeKind::Payload {
                plugin: "secret",
                payload,
                memory: true,
                fs_group: fsg,
            }
        } else if let Some(d) = &src.downward_api {
            let items = downward_items(pod, &d.items, facts)?;
            let payload = rk_projected::downward_api_payload(
                &items,
                &pod_metadata(pod),
                default_mode(d.default_mode),
                file_owner(pod, d.default_user),
            )
            .map_err(|e| vol_err(name, &e))?;
            VolumeKind::Payload {
                plugin: "downwardAPI",
                payload,
                memory: false,
                fs_group: fsg,
            }
        } else if let Some(p) = &src.projected {
            VolumeKind::Payload {
                plugin: "projected",
                payload: plan_projected(pod, name, p, sources, facts)?,
                memory: true,
                fs_group: fsg,
            }
        } else if let Some((claim_name, read_only)) = volume_claim(pod, vol) {
            if !volume_used(pod, name) {
                // Never resolved (see `claim_names`): nothing to set up.
                continue;
            }
            match sources.claims.get(&claim_name) {
                Some(ClaimSource::Csi(v)) => {
                    let source = format!("persistentvolume {}", v.pv_name);
                    check_claim_volume_mode(pod, name, &source, v.block)?;
                    let mut v = v.clone();
                    v.read_only |= read_only;
                    v.fs_group = fsg;
                    v.fs_group_change_policy = fs_group_change_policy(pod);
                    VolumeKind::Csi(v)
                }
                Some(ClaimSource::HostPath { path, type_ }) => {
                    let source = format!("persistentvolumeclaim {claim_name}");
                    check_claim_volume_mode(pod, name, &source, false)?;
                    VolumeKind::HostPath {
                        path: path.clone(),
                        type_: type_.clone(),
                        read_only,
                    }
                }
                Some(ClaimSource::Local {
                    pv_name,
                    path,
                    fs_type,
                    block,
                }) => crate::volumes_local::plan_claim(
                    pod,
                    name,
                    pv_name,
                    path,
                    fs_type,
                    *block,
                    read_only,
                    fsg,
                    fs_group_change_policy(pod),
                )?,
                Some(ClaimSource::Nfs(nv)) => {
                    crate::volumes_nfs::plan_claim(pod, name, nv, read_only)?
                }
                Some(ClaimSource::Iscsi(iv)) => crate::volumes_iscsi::plan_claim(
                    pod,
                    name,
                    iv,
                    read_only,
                    fsg,
                    fs_group_change_policy(pod),
                )?,
                Some(ClaimSource::Unsupported(why)) => {
                    return Err(err(
                        ErrorKind::Unsupported,
                        format!("volume {name:?}: {why}"),
                    ));
                }
                Some(ClaimSource::Pending(why) | ClaimSource::AttachLimitExceeded(why)) => {
                    return Err(err(ErrorKind::Volume, format!("volume {name:?}: {why}")));
                }
                None => {
                    return Err(err(
                        ErrorKind::Volume,
                        format!(
                            "volume {name:?}: persistentvolumeclaim {claim_name} not resolved yet"
                        ),
                    ));
                }
            }
        } else if src.csi.is_some() {
            if !referenced_volume_names(pod).contains(name) {
                continue;
            }
            match sources.inline_csi.get(name) {
                Some(InlineCsiSource::Ready(v)) => {
                    let mut v = v.clone();
                    v.fs_group = fsg;
                    v.fs_group_change_policy = fs_group_change_policy(pod);
                    VolumeKind::Csi(v)
                }
                Some(InlineCsiSource::Pending(why)) => {
                    return Err(err(ErrorKind::Volume, format!("volume {name:?}: {why}")));
                }
                None => {
                    return Err(err(
                        ErrorKind::Volume,
                        format!("volume {name:?}: inline CSI volume not resolved yet"),
                    ));
                }
            }
        } else if let Some(nfs) = src.nfs.as_deref() {
            if !volume_used(pod, name) {
                continue;
            }
            crate::volumes_nfs::plan_inline(pod, name, nfs)?
        } else if let Some(iscsi) = src.iscsi.as_deref() {
            if !volume_used(pod, name) {
                continue;
            }
            crate::volumes_iscsi::plan_inline(
                pod,
                name,
                iscsi,
                &sources.secrets,
                fsg,
                fs_group_change_policy(pod),
            )?
        } else if let Some(iv) = &src.image {
            match sources.images.get(name) {
                Some(img) if img.reference == iv.reference => {
                    crate::image_volume::validate_image_layers(name, &img.layers)?;
                    VolumeKind::Image(Box::new(img.clone()))
                }
                _ => {
                    return Err(err(
                        ErrorKind::Volume,
                        format!(
                            "volume {name:?}: image {:?} is not pulled yet",
                            iv.reference
                        ),
                    ));
                }
            }
        } else {
            return Err(err(
                ErrorKind::Unsupported,
                format!("volume {name:?}: type not supported by the Phase-1 kubelet"),
            ));
        };
        plans.push(VolumePlan {
            name: name.to_owned(),
            kind,
        });
    }
    Ok(plans)
}

/// Validates a `subPath` (relative, no `..`, no NUL).
///
/// # Errors
/// [`ErrorKind::Config`].
pub fn validate_sub_path(sub: &str) -> Result<()> {
    if sub.starts_with('/') || sub.contains('\0') || sub.split('/').any(|c| c == "..") {
        return Err(err(
            ErrorKind::Config,
            format!("invalid subPath {sub:?}: must be relative and must not contain '..'"),
        ));
    }
    Ok(())
}

/// Validates `volumeMounts[].mountPropagation` for one container and maps it
/// onto [`rk_mount::MountPropagation`] (`None` → `rprivate`,
/// `HostToContainer` → `rslave`, `Bidirectional` → `rshared`).
///
/// The kubelet never trusts the API server's admission alone
/// (defense-in-depth, fail closed) and applies the one policy every layer
/// shares ([`rk_mount::MountPropagation::authorize`]):
/// * **any** propagating mode (`HostToContainer` or `Bidirectional`, across
///   every volume type: `hostPath`, CSI publish, `emptyDir`, `local`, etc.)
///   requires a `securityContext.privileged: true` container — deliberate
///   security divergence from upstream Kubernetes
///   (`pkg/kubelet/kubelet_pods.go:468`): Linux `MS_SLAVE` / `MS_SHARED`
///   propagates late host submounts with raw host flags that bypass startup
///   `nodev,nosuid` and kernel-filesystem `ro,noexec` hardening. Operator
///   effect: non-privileged `HostToContainer` pods (such as `node-exporter`)
///   fail before payload startup with `CreateContainerConfigError` /
///   `CreateContainerError` unless switched to `None` or `privileged: true`;
/// * any propagating mode is refused when the effective mount is read-only
///   (`read_only`: `volumeMounts[].readOnly` or a kubelet-forced read-only
///   volume) or the pod runs in a user namespace (`hostUsers: false`): a
///   submount propagated in later arrives without the bind's `ro` /
///   idmapping, so neither guarantee could hold for it.
///
/// Unknown values (including other spellings such as `rshared`) are refused
/// instead of silently running with private propagation.
///
/// # Errors
/// [`ErrorKind::Config`].
pub fn validate_mount_propagation(
    vm: &v1::VolumeMount,
    privileged: bool,
    read_only: bool,
    user_namespaced: bool,
) -> Result<rk_mount::MountPropagation> {
    let raw = vm.mount_propagation.as_deref();
    let Some(mode) = rk_mount::MountPropagation::parse(raw) else {
        return Err(err(
            ErrorKind::Config,
            format!(
                "volumeMount {:?}: mountPropagation {:?} is not supported (supported: \"None\", \"HostToContainer\", \"Bidirectional\")",
                vm.name,
                raw.unwrap_or_default()
            ),
        ));
    };
    mode.authorize(privileged, read_only, user_namespaced)
        .map_err(|why| {
            err(
                ErrorKind::Config,
                format!(
                    "volumeMount {:?}: mountPropagation \"{}\" {why}",
                    vm.name,
                    mode.as_str()
                ),
            )
        })?;
    Ok(mode)
}

pub use crate::volumes_rro::{
    check_recursive_read_only, mount_non_recursive_read_only, resolve_recursive_read_only,
};

/// Maps a container's `volumeMounts` onto runtime [`Mount`]s. Volumes in
/// `read_only` ([`forced_read_only`]) are always bound read-only (and retain
/// recursive read-only protection). `user_namespaced` is the pod's
/// `hostUsers: false` ([`validate_mount_propagation`]); `supports_rro` is
/// whether the target runtime handler supports recursive read-only mounts.
///
/// # Errors
/// [`ErrorKind::Config`] for unknown volumes / bad `subPath` / unsupported
/// or unauthorized `mountPropagation` / unsatisfiable `recursiveReadOnly`.
pub fn container_mounts(
    c: &v1::Container,
    vols: &PodVolumes,
    read_only: &BTreeSet<String>,
    user_namespaced: bool,
    supports_rro: bool,
    expand_env: &dyn Fn(&str) -> String,
) -> Result<Vec<Mount>> {
    let privileged = c
        .security_context
        .as_deref()
        .and_then(|s| s.privileged)
        .unwrap_or(false);
    c.volume_mounts
        .iter()
        .map(|vm| {
            let host = vols.paths.get(&vm.name).ok_or_else(|| {
                err(
                    ErrorKind::Config,
                    format!("volumeMount {:?}: volume not found", vm.name),
                )
            })?;
            let sub = if vm.sub_path_expr.is_empty() {
                vm.sub_path.clone()
            } else {
                expand_env(&vm.sub_path_expr)
            };
            validate_sub_path(&sub)?;
            // An image volume is read-only whatever the caller's forced set
            // says (fail closed), and never an atomic-writer volume: its
            // `subPath` never follows a symlink (`RESOLVE_NO_SYMLINKS`).
            let image = vols.images.contains(&vm.name);
            let forced_ro =
                image || read_only.contains(&vm.name) || vols.read_only.contains(&vm.name);
            let effective_ro = vm.read_only || forced_ro;
            let non_recursive_read_only =
                mount_non_recursive_read_only(vm, forced_ro, supports_rro)?;
            let propagation =
                validate_mount_propagation(vm, privileged, effective_ro, user_namespaced)?;
            if !vm.mount_path.starts_with('/')
                && !(crate::node::NODE_OS == "windows"
                    && crate::windows_sec::is_windows_drive_absolute(&vm.mount_path))
            {
                return Err(err(
                    ErrorKind::Config,
                    format!("mountPath {:?} must be absolute", vm.mount_path),
                ));
            }
            Ok(Mount {
                host_path: host.clone(),
                root: vols.handles.get(&vm.name).cloned(),
                sub_path: sub,
                container_path: vm.mount_path.clone(),
                read_only: effective_ro,
                non_recursive_read_only,
                atomic_writer: read_only.contains(&vm.name) && !image,
                kubelet_managed: vols.managed.contains(&vm.name),
                // Upstream `makeMounts` (`pkg/kubelet/kubelet_pods.go`)
                // creates a missing writable `subPath` for every volume type,
                // `hostPath` included (`SafeMakeDir` beneath the volume
                // path). `Mount::open_source` keeps that confined to the
                // pinned root and still refuses a read-only mount, so the
                // flag is cleared for one (defense in depth: no mount ever
                // asks for creation it must not perform).
                create_missing_sub_path: !effective_ro
                    && (vols.kubelet_managed.contains(&vm.name)
                        || vols.host_paths.contains(&vm.name))
                    && !image,
                is_host_path: vols.host_paths.contains(&vm.name),
                propagation,
            })
        })
        .collect()
}

/// Resolves `container.volumeDevices` (`volumeMode: Block`) into runtime
/// [`crate::runtime::DeviceMapping`]s backed by published pod volume paths.
///
/// # Errors
/// [`ErrorKind::Config`] for unknown volumes or non-absolute `devicePath`.
pub fn container_volume_devices(
    c: &v1::Container,
    vols: &PodVolumes,
    read_only: &BTreeSet<String>,
) -> Result<Vec<crate::runtime::DeviceMapping>> {
    c.volume_devices
        .iter()
        .map(|vd| {
            let host = vols.paths.get(&vd.name).ok_or_else(|| {
                err(
                    ErrorKind::Config,
                    format!("volumeDevice {:?}: volume not found", vd.name),
                )
            })?;
            if !vd.device_path.starts_with('/') {
                return Err(err(
                    ErrorKind::Config,
                    format!("devicePath {:?} must be absolute", vd.device_path),
                ));
            }
            let effective_ro = read_only.contains(&vd.name) || vols.read_only.contains(&vd.name);
            Ok(crate::runtime::DeviceMapping {
                host_path: host.to_string_lossy().into_owned(),
                container_path: vd.device_path.clone(),
                permissions: if effective_ro { "r" } else { "rwm" }.to_owned(),
            })
        })
        .collect()
}

/// Lock stripes of [`HostVolumeManager`] (setup / teardown of one pod UID
/// are serialised; different pods almost never contend).
pub const VOLUME_LOCK_STRIPES: usize = 64;

/// Stable key of volume `name` of pod `pod_uid` in a stripe's state.
#[must_use]
pub fn volume_key(pod_uid: &str, name: &str) -> u64 {
    crate::runtime::fnv1a64(&[pod_uid.as_bytes(), name.as_bytes()])
}

/// Names of the `medium: Memory` `emptyDir` volumes of a trusted pod spec.
#[must_use]
pub fn memory_empty_dir_names(spec: &v1::PodSpec) -> BTreeSet<String> {
    spec.volumes
        .iter()
        .filter(|v| {
            v.volume_source
                .empty_dir
                .as_ref()
                .is_some_and(|ed| ed.medium == "Memory")
        })
        .map(|v| v.name.clone())
        .collect()
}

#[cfg(target_os = "linux")]
mod host_volume_manager {
    use super::*;
    const TEARDOWN_DIRENT_BUF: usize = 8 * 1024;
    struct Fnv(u64);
    impl Fnv {
        const fn new() -> Self {
            Self(0xcbf2_9ce4_8422_2325)
        }
        fn write(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.0 ^= u64::from(b);
                self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        fn write_len(&mut self, n: usize) {
            self.write(&(n as u64).to_le_bytes());
        }
    }
    #[derive(Default)]
    struct PreHashed(u64);
    impl std::hash::Hasher for PreHashed {
        fn finish(&self) -> u64 {
            self.0
        }
        fn write(&mut self, bytes: &[u8]) {
            let mut h = Fnv::new();
            h.write(bytes);
            self.0 = h.0;
        }
        fn write_u64(&mut self, n: u64) {
            self.0 = n;
        }
    }
    /// Per-stripe state: content fingerprint of every volume materialised by
    /// the last successful setup ([`volume_key`] → fingerprint).
    #[derive(Debug, Default)]
    pub(super) struct StripeState {
        written: std::collections::HashMap<u64, Written, std::hash::BuildHasherDefault<PreHashed>>,
    }

    /// What the written-volume cache remembers about one materialised volume:
    /// the payload fingerprint, the `(st_dev, st_ino)` of the directory it was
    /// written into **and**, for a payload volume, the `(st_dev, st_ino)` of the
    /// generation directory its `..data` symlink resolved to. A volume is only
    /// reused when the directory found on refresh is that very inode and its
    /// `..data` still resolves to that very generation directory — a directory
    /// replaced out of band (e.g. by a fresh empty one) or a dangling /
    /// retargeted `..data` (generation directory removed: every projected file
    /// would be `ENOENT`) is a cache miss and is rewritten.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Written {
        fingerprint: u64,
        dev: u64,
        ino: u64,
        /// `..data` target `(st_dev, st_ino)`; `(0, 0)` for non-payload volumes.
        data: (u64, u64),
    }

    const _: () = assert!(core::mem::size_of::<Written>() <= 40);

    /// Work for one volume, prepared **before** the stripe is taken.
    enum Prepared {
        /// A validated, type-checked `hostPath` handle (never under the pod dir).
        Pinned(std::os::fd::OwnedFd),
        /// A volume directory under the pod dir.
        Owned {
            key: u64,
            fingerprint: u64,
            /// Validated payload (`None` = `emptyDir`).
            payload: Option<Payload>,
            /// Handle on the already existing volume directory, if any.
            existing: Option<std::os::fd::OwnedFd>,
        },
        Local(crate::volumes_local::LocalPrepared),
        Nfs(crate::volumes_nfs::NfsPrepared),
        /// Everything is checked and compared under the stripe.
        Iscsi,
    }

    /// Production [`VolumeManager`] over `rk-projected` / `rk-mount`:
    /// `<root>/pods/<uid>/volumes/<name>`.
    ///
    /// Locking: a fixed array of [`VOLUME_LOCK_STRIPES`] mutexes selected by
    /// pod UID (no global mutex, no lock map to grow).
    ///
    /// * **setup**: every path, map key and output slot is prepared, every
    ///   payload is validated and fingerprinted, `hostPath`s are validated and
    ///   pinned, and existing volume directories are pinned *before* the
    ///   stripe is taken. Under the stripe, a volume whose fingerprint matches
    ///   the last materialised one (and whose directory is still the pinned
    ///   inode) is reused as-is — the steady-state refresh of unchanged
    ///   Secret / ConfigMap / downwardAPI / projected volumes performs no
    ///   `AtomicWriter` work, no map cloning and no allocation under the lock.
    ///   Only changed or missing volumes are (re)materialised there.
    /// * **teardown**: directory handles, the `getdents64` buffer and the path
    ///   scratch buffer are allocated first; the enumeration of the pod's
    ///   volume directory, the unmounts and the removal all run under the same
    ///   stripe as setup, so a concurrent setup of the UID can never mount a
    ///   tmpfs between enumeration and unmount (`EBUSY`).
    #[derive(Debug)]
    pub struct HostVolumeManager {
        /// Kubelet root directory (`<data-dir>/kubelet` in this server), used to
        /// map the upstream `/var/lib/kubelet` hostPath namespace onto this
        /// server's actual layout (`<root>/csi/{pods,plugins}`,
        /// `<root>/plugins_registry`).
        kubelet_root: PathBuf,
        pods_dir: PathBuf,
        /// The kubelet image store (`rustkube-oci`) whose layers `image`
        /// volumes stack ([`Self::with_image_store_root`]).
        image_store_root: PathBuf,
        /// `<pods_dir>/`[`crate::image_volume::IMAGE_VOLUME_ROOT_DIR`]: the
        /// private kubelet-level mount every image-volume overlay lives below
        /// (inside the runtime's `--volume-root`: bound unstaged).
        image_root: PathBuf,
        /// Serialises establishing [`Self::image_root`].
        image_root_lock: Mutex<()>,
        memory_backed: bool,
        locks: [Mutex<StripeState>; VOLUME_LOCK_STRIPES],
        payload_writes: std::sync::atomic::AtomicU64,
        local: LocalVolumes,
        csi: Option<CsiHost>,
    }

    /// The configured [`CsiVolumeHost`] (opaque in `Debug`).
    #[derive(Clone)]
    struct CsiHost(Arc<dyn CsiVolumeHost>);

    impl core::fmt::Debug for CsiHost {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("CsiVolumeHost")
        }
    }

    /// Stripe index of `pod_uid` (stable, `< VOLUME_LOCK_STRIPES`).
    #[must_use]
    pub fn volume_lock_stripe(pod_uid: &str) -> usize {
        let h = crate::runtime::fnv1a64(&[pod_uid.as_bytes()]);
        let n = u64::try_from(VOLUME_LOCK_STRIPES).unwrap_or(1);
        usize::try_from(h % n).unwrap_or(0)
    }

    /// `true` if `parent/name` (not following symlinks) is the inode `fd` pins.
    /// `(st_dev, st_ino)` of a pinned volume directory.
    fn dev_ino(fd: &std::os::fd::OwnedFd) -> Option<(u64, u64)> {
        rk_mount::rustix::fs::fstat(fd)
            .ok()
            .map(|st| (st.st_dev, st.st_ino))
    }

    /// The `AtomicWriter` `..data` symlink is present in a pinned volume dir.
    fn has_data_link(fd: &std::os::fd::OwnedFd) -> bool {
        use rk_mount::rustix::fs::{AtFlags, FileType, statat};
        statat(fd, rk_projected::DATA_DIR_NAME, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink)
    }

    /// `(st_dev, st_ino)` of the directory the `..data` symlink of a pinned
    /// payload volume dir resolves to (followed). `None`: no link, a dangling
    /// link (generation directory removed) or a target that is not a directory.
    fn data_target(fd: &std::os::fd::OwnedFd) -> Option<(u64, u64)> {
        use rk_mount::rustix::fs::{AtFlags, FileType, statat};
        statat(fd, rk_projected::DATA_DIR_NAME, AtFlags::empty())
            .ok()
            .filter(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory)
            .map(|st| (st.st_dev, st.st_ino))
    }

    fn same_inode(parent: &std::fs::File, name: &str, fd: &std::os::fd::OwnedFd) -> bool {
        use rk_mount::rustix::fs::{AtFlags, fstat, statat};
        match (statat(parent, name, AtFlags::SYMLINK_NOFOLLOW), fstat(fd)) {
            (Ok(a), Ok(b)) => a.st_dev == b.st_dev && a.st_ino == b.st_ino,
            _ => false,
        }
    }

    /// Kubelet-owned sibling of `<pod>/volumes`: one empty marker file per
    /// projected PAYLOAD volume (Secret / ConfigMap / downwardAPI / projected,
    /// e.g. `kube-api-access-*`) of the pod. A marker is created BEFORE the
    /// volume's tmpfs is mounted (setup fails closed when it cannot be) and only
    /// goes away with the pod directory, after every unmount. It lives outside
    /// every volume mount, so no workload can create, remove or spoof it, and a
    /// payload whose first projection failed before publishing `..data` is
    /// still recorded.
    pub(super) const PAYLOAD_MARKERS_DIR: &str = "payload-volumes";

    /// Kubelet-owned sibling of `<pod>/volumes`: one empty marker file per
    /// `medium: Memory` `emptyDir` of the pod, created BEFORE its tmpfs is
    /// mounted (or adopted after a restart), removed with the pod directory.
    /// Like [`PAYLOAD_MARKERS_DIR`] it lives outside every volume mount; it is
    /// the ONLY on-disk evidence that keeps a tmpfs mounted across the shutdown
    /// release (a workload-created `..data` inside the mount never counts).
    pub(super) const EMPTY_DIR_MARKERS_DIR: &str = "emptydir-volumes";

    /// Kubelet-owned sibling of `<pod>/volumes`: one empty marker file per
    /// `emptyDir` of the pod (either medium) whose setup — fsGroup ownership
    /// included — completed (upstream `volumeutil.SetReady` in
    /// `<pod>/plugins/kubernetes.io~empty-dir/<volume>/ready`). A ready volume
    /// whose directory still exists (disk) or whose tmpfs is still mounted
    /// (memory) — and, with fsGroup, whose root still has the group and
    /// `setgid` — is reused as it stands when the kubelet materialises it again
    /// after a restart: its root is not re-`chmod`ed and fsGroup ownership is
    /// not walked again (upstream `SetUpAt` returns early on `IsReady`), so
    /// modes the containers set are kept and a restart costs no `O(files)`
    /// walk. Removed before any setup that is not a reuse (disk) or right after
    /// it (memory: adoption is only known then), written only after setup and
    /// ownership succeeded (a crash mid-walk redoes it); removed with the pod
    /// directory.
    const EMPTY_DIR_READY_DIR: &str = "emptydir-ready";

    /// The pod's opened kubelet-owned kind-marker directories (`None`: absent).
    #[derive(Clone, Copy, Debug, Default)]
    struct KindMarkers<'a> {
        /// [`PAYLOAD_MARKERS_DIR`].
        payload: Option<&'a std::fs::File>,
        /// [`LOCAL_MARKERS_DIR`].
        local: Option<&'a std::fs::File>,
        /// [`NFS_MARKERS_DIR`].
        nfs: Option<&'a std::fs::File>,
        /// [`ISCSI_MARKERS_DIR`].
        iscsi: Option<&'a std::fs::File>,
        /// [`EMPTY_DIR_MARKERS_DIR`].
        empty_dir: Option<&'a std::fs::File>,
        /// [`EMPTY_DIR_READY_DIR`] (setup only).
        empty_dir_ready: Option<&'a std::fs::File>,
        /// [`crate::image_volume::IMAGE_VOLUME_BASE_DIR`] (setup only): the
        /// verified-empty bottom layer of the pod's image-volume overlays.
        image_base: Option<&'a std::fs::File>,
        /// [`crate::image_volume::IMAGE_VOLUME_RECORDS_DIR`] (setup only): the
        /// kubelet's record of every image volume it claimed / mounted.
        image_records: Option<&'a std::fs::File>,
        /// The pinned image store root (setup only).
        image_store: Option<&'a std::fs::File>,
        /// `<image-volume root>/<pod uid>` (setup only): the pod's overlay
        /// mount points.
        image_mounts: Option<&'a std::fs::File>,
    }

    /// Records `name` in the kind-marker directory `markers` (idempotent; never
    /// follows a symlink).
    fn mark_volume(markers: Option<&std::fs::File>, name: &str) -> Result<()> {
        use rk_mount::rustix::fs::{Mode, OFlags, openat};
        rk_projected::validate_volume_name(name).map_err(|e| vol_err(name, &e))?;
        let Some(markers) = markers else {
            return Err(err(
                ErrorKind::Volume,
                format!("volume {name:?}: no kind marker directory"),
            ));
        };
        openat(
            markers,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map(|_fd| ())
        .map_err(|e| err(ErrorKind::Volume, format!("mark volume {name:?}: {e}")))
    }

    /// The kubelet recorded `name` in the kind-marker directory `markers`
    /// ([`mark_volume`]). Only `ENOENT` means "not recorded": any other lookup
    /// failure (`EIO`, `ENOTDIR`, `EACCES`, ...) is an error, so unreadable
    /// kubelet metadata is never mistaken for an absent marker.
    fn volume_marked(markers: Option<&std::fs::File>, name: &str) -> Result<bool> {
        use rk_mount::rustix::fs::{AtFlags, FileType, statat};
        use rk_mount::rustix::io::Errno;
        let Some(markers) = markers else {
            return Ok(false);
        };
        match statat(markers, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(FileType::from_raw_mode(st.st_mode) == FileType::RegularFile),
            Err(e) if e == Errno::NOENT => Ok(false),
            Err(e) => Err(err(
                ErrorKind::Volume,
                format!("volume {name:?}: kind marker lookup: {e}"),
            )),
        }
    }

    /// Which teardown pass enumerates a pod's volume directory.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum TeardownMode {
        /// Orderly node shutdown: the pod lives on (same UID after the restart).
        ShutdownRelease,
        /// Pod deletion / orphan cleanup: the pod directory goes away.
        PodDeletion,
    }

    /// What kubelet-owned metadata (never the workload-writable mount) says
    /// about one enumerated volume.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum RecordedKind {
        /// Marked in [`PAYLOAD_MARKERS_DIR`] (wins over every other record).
        Payload,
        /// Marked in [`EMPTY_DIR_MARKERS_DIR`], or — unmarked legacy mount — a
        /// `medium: Memory` `emptyDir` per the trusted pod spec
        /// ([`memory_empty_dir_names`]).
        MemoryEmptyDir,
        /// No marker and no trusted `emptyDir` record (e.g. a Secret tmpfs left
        /// by a crashed kubelet that predates the markers): treated as payload,
        /// so a legacy Secret / token tmpfs never outlives the runtime.
        Unknown,
    }

    /// Classifies `name` from the kind markers, then the trusted spec names.
    /// Fails on any marker lookup error other than `ENOENT` ([`volume_marked`]).
    fn recorded_kind(
        markers: KindMarkers<'_>,
        trusted_memory_empty_dirs: &BTreeSet<String>,
        name: &str,
    ) -> Result<RecordedKind> {
        Ok(if volume_marked(markers.payload, name)? {
            RecordedKind::Payload
        } else if volume_marked(markers.empty_dir, name)?
            || trusted_memory_empty_dirs.contains(name)
        {
            RecordedKind::MemoryEmptyDir
        } else {
            RecordedKind::Unknown
        })
    }

    /// Pure detach decision for one enumerated volume directory. Pod deletion
    /// detaches every mount; the shutdown release keeps ONLY mounts recorded as
    /// a memory `emptyDir` ([`RecordedKind::MemoryEmptyDir`]) and detaches
    /// everything else (payload-marked or unknown). Nothing inside the
    /// workload-writable mount is consulted: a `..data` planted in a marked
    /// memory `emptyDir` keeps it mounted, and a payload tmpfs whose first
    /// projection failed (no `..data`) is still detached.
    pub(super) const fn detach_volume(
        mode: TeardownMode,
        is_mount: bool,
        kind: RecordedKind,
    ) -> bool {
        is_mount
            && (matches!(mode, TeardownMode::PodDeletion)
                || !matches!(kind, RecordedKind::MemoryEmptyDir))
    }

    /// [`detach_volume`] for one enumerated volume, classifying it
    /// ([`recorded_kind`]) only when the answer matters: the shutdown release
    /// of a mount (pod deletion detaches every mount whatever its kind). A
    /// marker lookup failure KEEPS that mount — a memory `emptyDir`'s data is
    /// never silently discarded — and is recorded in `failed` (the first one
    /// wins) for the caller to report after releasing every other volume.
    fn detach_decision(
        mode: TeardownMode,
        is_mount: bool,
        markers: KindMarkers<'_>,
        trusted_memory_empty_dirs: &BTreeSet<String>,
        name: &str,
        failed: &mut Option<Error>,
    ) -> bool {
        if !is_mount || mode == TeardownMode::PodDeletion {
            return is_mount;
        }
        match recorded_kind(markers, trusted_memory_empty_dirs, name) {
            Ok(kind) => detach_volume(mode, is_mount, kind),
            Err(e) => {
                if failed.is_none() {
                    *failed = Some(e);
                }
                false
            }
        }
    }

    /// Mode of the kubelet's shared (traversable) directories: the pods root,
    /// pod directories and their `volumes` / plugin subtrees. Private ones are
    /// `0700` ([`crate::runtime::PrivateDir`]).
    pub(crate) const KUBELET_DIR_MODE: u32 = 0o755;

    /// Gives a directory THIS call just created its exact `mode` through the
    /// descriptor opened on it: `mkdir` applies the process umask, so `0755`
    /// would come out `0775` under `0002` (group-writable: the kubelet-private
    /// walk then refuses every path beneath it), `0750` under `0027` or `0700`
    /// under `0077` (workloads lose traversal). The directory is created with
    /// `mode` first, so it never carries more than `mode` in between; a
    /// pre-existing directory (EEXIST) is never re-moded.
    fn set_created_dir_mode(
        fd: impl rk_mount::rustix::fd::AsFd,
        mode: u32,
    ) -> rk_mount::rustix::io::Result<()> {
        rk_mount::rustix::fs::fchmod(fd, rk_mount::rustix::fs::Mode::from_raw_mode(mode))
    }

    /// Creates the kubelet-owned directory `dir` and its missing parents, each
    /// newly created one with exactly [`KUBELET_DIR_MODE`] whatever the process
    /// umask ([`set_created_dir_mode`]). The existing prefix is resolved like
    /// `create_dir_all` does; every new component is then made `mkdirat` +
    /// `openat(O_NOFOLLOW)` relative to its parent's descriptor. Existing
    /// directories keep their mode.
    pub(crate) fn create_kubelet_dirs(dir: &Path) -> std::io::Result<()> {
        use rk_mount::rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};
        use rk_mount::rustix::io::Errno;
        let mut missing = Vec::new();
        let mut existing = dir;
        loop {
            match std::fs::metadata(existing) {
                Ok(m) if m.is_dir() => break,
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("{} is not a directory", existing.display()),
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let (Some(name), Some(parent)) = (existing.file_name(), existing.parent())
                    else {
                        return Err(e);
                    };
                    missing.push(name);
                    existing = if parent.as_os_str().is_empty() {
                        Path::new(".")
                    } else {
                        parent
                    };
                }
                Err(e) => return Err(e),
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut cur = openat(CWD, existing, dir_flags, Mode::empty())?;
        for name in missing.iter().rev() {
            let created = match mkdirat(&cur, *name, Mode::from_raw_mode(KUBELET_DIR_MODE)) {
                Ok(()) => true,
                Err(Errno::EXIST) => false,
                Err(e) => return Err(e.into()),
            };
            let next = openat(&cur, *name, dir_flags | OFlags::NOFOLLOW, Mode::empty())?;
            if created {
                set_created_dir_mode(&next, KUBELET_DIR_MODE)?;
            }
            cur = next;
        }
        Ok(())
    }

    /// The configured pods root (the trust anchor every pod directory is
    /// resolved beneath): created when `create`, `Ok(None)` when absent.
    fn open_pods_root(pods_dir: &Path, create: bool) -> Result<Option<std::fs::File>> {
        use rk_mount::rustix::fs::{Mode, OFlags, open};
        use rk_mount::rustix::io::Errno;
        if create {
            create_kubelet_dirs(pods_dir).map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("mkdir {}: {e}", pods_dir.display()),
                )
            })?;
        }
        match open(
            pods_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(std::fs::File::from(fd))),
            Err(e) if e == Errno::NOENT && !create => Ok(None),
            Err(e) => Err(err(
                ErrorKind::Volume,
                format!("open {}: {e}", pods_dir.display()),
            )),
        }
    }

    /// The directory `parent/name` (one validated component, never a symlink):
    /// created with `mode` when missing and `create` is given, `Ok(None)` when
    /// absent otherwise.
    fn child_dir(
        parent: &std::fs::File,
        name: &str,
        create: Option<u32>,
    ) -> Result<Option<std::fs::File>> {
        use rk_mount::rustix::fs::{Mode, OFlags, mkdirat, openat};
        use rk_mount::rustix::io::Errno;
        rk_projected::validate_volume_name(name)
            .map_err(|e| err(ErrorKind::Volume, format!("directory {name:?}: {e}")))?;
        let mut created = None;
        if let Some(mode) = create {
            match mkdirat(parent, name, Mode::from_raw_mode(mode)) {
                Ok(()) => created = Some(mode),
                Err(e) if e == Errno::EXIST => {}
                Err(e) => {
                    return Err(err(ErrorKind::Volume, format!("mkdir {name}: {e}")));
                }
            }
        }
        // An existing entry is opened like `File::open` but never through a
        // symlink: a non-directory there fails every lookup beneath it.
        let flags = if create.is_some() {
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
        } else {
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC
        };
        match openat(parent, name, flags, Mode::empty()) {
            Ok(fd) => {
                if let Some(mode) = created {
                    set_created_dir_mode(&fd, mode)
                        .map_err(|e| err(ErrorKind::Volume, format!("chmod {name}: {e}")))?;
                }
                Ok(Some(std::fs::File::from(fd)))
            }
            Err(e) if e == Errno::NOENT && create.is_none() => Ok(None),
            Err(e) => Err(err(ErrorKind::Volume, format!("open {name}: {e}"))),
        }
    }

    /// [`child_dir`] that creates the directory (`mode`) when missing.
    pub(super) fn ensure_child_dir(
        parent: &std::fs::File,
        name: &str,
        mode: u32,
    ) -> Result<std::fs::File> {
        child_dir(parent, name, Some(mode))?
            .ok_or_else(|| err(ErrorKind::Volume, format!("open {name}: missing")))
    }

    /// The existing kubelet-owned directories of one pod, every one pinned
    /// beneath the pods root ([`child_dir`]); `None` where absent.
    #[derive(Debug, Default)]
    struct PodDirs {
        root: Option<std::fs::File>,
        volumes: Option<std::fs::File>,
        payload: Option<std::fs::File>,
        empty_dir: Option<std::fs::File>,
        local: Option<std::fs::File>,
        iscsi: Option<std::fs::File>,
        image_records: Option<std::fs::File>,
    }

    /// The mount-table side of a teardown pass, statically dispatched: the
    /// kernel ([`KernelMounts`]) in production, an in-memory table in the
    /// unprivileged unit tests (which therefore always run every assertion).
    pub(super) trait MountTable {
        /// Whether `vol` — pinned `O_PATH` beneath `parent`, at host `path` — is
        /// the root of a mount.
        fn is_mount_root(
            &self,
            parent: &std::fs::File,
            vol: &std::os::fd::OwnedFd,
            path: &Path,
        ) -> bool;
        /// Lazily (`MNT_DETACH`) unmounts the mount `vol` pins (at host
        /// `path`), through the pinned fd — never by re-resolving the path.
        fn detach(
            &self,
            vol: &std::os::fd::OwnedFd,
            path: &Path,
        ) -> core::result::Result<(), rk_mount::rustix::io::Errno>;
    }

    /// [`MountTable`] over the kernel (mount-root check, `umount2(2)`).
    #[derive(Clone, Copy, Debug)]
    struct KernelMounts;

    impl MountTable for KernelMounts {
        fn is_mount_root(
            &self,
            parent: &std::fs::File,
            vol: &std::os::fd::OwnedFd,
            _path: &Path,
        ) -> bool {
            rk_mount::is_mount_root(parent, vol).unwrap_or(false)
        }

        fn detach(
            &self,
            vol: &std::os::fd::OwnedFd,
            _path: &Path,
        ) -> core::result::Result<(), rk_mount::rustix::io::Errno> {
            use std::os::fd::AsFd as _;
            crate::image_volume::detach_fd(vol.as_fd())
        }
    }

    impl HostVolumeManager {
        /// Volumes under `<root_dir>/pods`. `memory_backed = false` stores Secret /
        /// token / `Memory` volumes on disk (unprivileged test hosts only).
        #[must_use]
        pub fn new(root_dir: &Path, memory_backed: bool) -> Self {
            Self {
                kubelet_root: root_dir.to_path_buf(),
                pods_dir: root_dir.join("pods"),
                // The rustkube data-dir layout: `<data>/kubelet` next to the
                // image store `<data>/images`.
                image_store_root: root_dir
                    .parent()
                    .map_or_else(|| root_dir.join("images"), |data| data.join("images")),
                image_root: root_dir
                    .join("pods")
                    .join(crate::image_volume::IMAGE_VOLUME_ROOT_DIR),
                image_root_lock: Mutex::new(()),
                memory_backed,
                locks: core::array::from_fn(|_| Mutex::new(StripeState::default())),
                payload_writes: std::sync::atomic::AtomicU64::new(0),
                local: LocalVolumes::default(),
                csi: None,
            }
        }

        /// Maps the known upstream `/var/lib/kubelet/...` kubelet / CSI internal
        /// state prefixes (`pods`, `plugins`, `plugins_registry`, `csi`) to this
        /// server's actual layout under `--data-dir` (`<data-dir>/kubelet`).
        /// Other `/var/lib/kubelet/...` paths (for example hostPath volumes
        /// mounted by e2e tests) are returned verbatim, not redirected into the
        /// private data dir. Paths outside the legacy prefix are unchanged too.
        #[must_use]
        pub(super) fn host_path_for(&self, path: &str) -> PathBuf {
            crate::volumes_local::host_path_for(&self.kubelet_root, path)
        }

        /// The image store root `image` volume layers must live in (default:
        /// `images` next to the kubelet root directory, the rustkube data-dir
        /// layout). Every layer is opened beneath it, never by its own path.
        #[must_use]
        pub fn with_image_store_root(mut self, root: &Path) -> Self {
            root.clone_into(&mut self.image_store_root);
            self
        }

        /// Publishes `persistentVolumeClaim` (CSI PV) volumes through `host`;
        /// without one such volumes fail setup with [`ErrorKind::Unsupported`].
        #[must_use]
        pub fn with_csi(mut self, host: Arc<dyn CsiVolumeHost>) -> Self {
            self.csi = Some(CsiHost(host));
            self
        }

        /// Whether a [`CsiVolumeHost`] is configured.
        #[must_use]
        pub fn has_csi(&self) -> bool {
            self.csi.is_some()
        }

        /// Pod UIDs with a kubelet pod directory ([`VolumeManager::list_pods`]
        /// adds those with CSI state only).
        fn list_pod_dirs(&self) -> Result<Vec<String>> {
            let rd = match std::fs::read_dir(&self.pods_dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => {
                    return Err(err(
                        ErrorKind::Volume,
                        format!("list pod volume dirs {}: {e}", self.pods_dir.display()),
                    ));
                }
            };
            let mut out = Vec::new();
            for entry in rd {
                let entry = entry.map_err(|e| {
                    err(
                        ErrorKind::Volume,
                        format!("list pod volume dirs {}: {e}", self.pods_dir.display()),
                    )
                })?;
                // `.image-volumes-root` (and any other dot entry) is never a
                // pod UID: never an orphan candidate.
                if let Ok(name) = entry.file_name().into_string() {
                    if !name.starts_with('.') {
                        out.push(name);
                    }
                }
            }
            Ok(out)
        }

        /// Setup of a pod with CSI volumes: the local kinds first, then the
        /// CSI host publishes the rest and every published root is pinned.
        fn setup_with_csi(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<PodVolumes> {
            let Some(CsiHost(host)) = &self.csi else {
                return Err(err(
                    ErrorKind::Unsupported,
                    "persistentVolumeClaim (CSI) volumes need a CSI volume host; none is configured",
                ));
            };
            let local: Vec<VolumePlan> = plans
                .iter()
                .filter(|p| !matches!(p.kind, VolumeKind::Csi(_)))
                .cloned()
                .collect();
            let mut out = self.setup_local(pod_uid, &local)?;
            let wanted: Vec<(&str, &CsiVolume)> = plans
                .iter()
                .filter_map(|p| match &p.kind {
                    VolumeKind::Csi(v) => Some((p.name.as_str(), v.as_ref())),
                    _ => None,
                })
                .collect();
            // The publication roots (a bind mount, or the driver's symlink to
            // the volume directory), each pinned by the descriptor the host
            // verified: never reopened here (rc17 audit2 RC16FC-05-J).
            let mut published = host.publish_pinned(pod_uid, &wanted)?;
            for (name, csi) in wanted {
                let (path, fd) = published.remove(name).ok_or_else(|| {
                    err(
                        ErrorKind::Volume,
                        format!("volume {name:?}: the CSI volume host returned no path"),
                    )
                })?;
                if csi.read_only {
                    out.read_only.insert(name.to_owned());
                }
                out.handles.insert(name.to_owned(), VolumeHandle::new(fd));
                out.paths.insert(name.to_owned(), path);
                out.kubelet_managed.insert(name.to_owned());
            }
            Ok(out)
        }

        /// Payload (`AtomicWriter`) writes performed so far: unchanged volumes
        /// are never rewritten on refresh.
        #[must_use]
        pub fn payload_writes(&self) -> u64 {
            self.payload_writes
                .load(std::sync::atomic::Ordering::Relaxed)
        }

        pub(super) fn stripe(&self, pod_uid: &str) -> std::sync::MutexGuard<'_, StripeState> {
            let [first, ..] = &self.locks;
            let m = self.locks.get(volume_lock_stripe(pod_uid)).unwrap_or(first);
            m.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn volumes_dir(&self, pod_uid: &str) -> Result<PathBuf> {
            rk_projected::validate_volume_name(pod_uid)
                .map_err(|e| err(ErrorKind::Invalid, format!("pod uid {pod_uid:?}: {e}")))?;
            // Dot entries of the pods directory are kubelet-internal
            // (`.image-volumes-root`), never a pod.
            if pod_uid.starts_with('.') {
                return Err(err(
                    ErrorKind::Invalid,
                    format!("pod uid {pod_uid:?}: reserved name"),
                ));
            }
            Ok(self.pods_dir.join(pod_uid).join("volumes"))
        }

        /// Outside the stripe: validation, fingerprinting and pinning.
        fn prepare(
            &self,
            parent: &std::fs::File,
            pod_uid: &str,
            plan: &VolumePlan,
        ) -> Result<Prepared> {
            let name = plan.name.as_str();
            let mut fp = Fnv::new();
            let payload = match &plan.kind {
                VolumeKind::HostPath { path, type_, .. } => {
                    let ty = rk_projected::HostPathType::parse(type_).ok_or_else(|| {
                        err(
                            ErrorKind::Volume,
                            format!("hostPath type {type_:?} invalid"),
                        )
                    })?;
                    // Keep the validated, type-checked fd: later binds go through
                    // it, never through the (swappable) path string.
                    let mapped = self.host_path_for(path);
                    let mapped = mapped.to_str().ok_or_else(|| {
                        err(
                            ErrorKind::Volume,
                            format!("hostPath {path:?}: mapped path is not UTF-8"),
                        )
                    })?;
                    let pinned = rk_projected::prepare_host_path(mapped, ty)
                        .map_err(|e| vol_err(name, &e))?;
                    return Ok(Prepared::Pinned(pinned.into_fd()));
                }
                VolumeKind::EmptyDir {
                    memory,
                    size_limit,
                    mode,
                    fs_group,
                } => {
                    fp.write(b"emptyDir");
                    fp.write(&[u8::from(*memory && self.memory_backed)]);
                    fp.write(&[u8::from(size_limit.is_some())]);
                    fp.write(&size_limit.unwrap_or(0).to_le_bytes());
                    // Only when set: a volume without fsGroup keeps the
                    // fingerprint it had before ownership was applied.
                    if let Some(gid) = fs_group {
                        fp.write(b"fsGroup");
                        fp.write(&gid.to_le_bytes());
                    }
                    if let Some(mode) = mode {
                        fp.write(b"mode");
                        fp.write(&mode.to_le_bytes());
                    }
                    None
                }
                VolumeKind::Payload {
                    payload,
                    memory,
                    fs_group,
                    ..
                } => {
                    let validated =
                        rk_projected::validate_payload(payload).map_err(|e| vol_err(name, &e))?;
                    fp.write(b"payload");
                    fp.write(&[u8::from(*memory && self.memory_backed)]);
                    if let Some(gid) = fs_group {
                        fp.write(b"fsGroup");
                        fp.write(&gid.to_le_bytes());
                    }
                    for (path, f) in &validated {
                        fp.write_len(path.len());
                        fp.write(path.as_bytes());
                        fp.write_len(f.data.len());
                        fp.write(&f.data);
                        fp.write(&f.mode.to_le_bytes());
                        fp.write(&[u8::from(f.fs_user.is_some())]);
                        fp.write(&f.fs_user.unwrap_or(0).to_le_bytes());
                    }
                    Some(validated)
                }
                VolumeKind::Local(lv) => {
                    return Ok(Prepared::Local(crate::volumes_local::prepare(
                        pod_uid, name, lv,
                    )?));
                }
                VolumeKind::Nfs(nv) => {
                    return Ok(Prepared::Nfs(crate::volumes_nfs::prepare(
                        pod_uid, name, nv,
                    )?));
                }
                VolumeKind::Iscsi(_) => return Ok(Prepared::Iscsi),
                VolumeKind::Csi(_) => {
                    return Err(err(
                        ErrorKind::Volume,
                        format!(
                            "volume {name:?}: CSI volumes are published by the CSI volume host"
                        ),
                    ));
                }
                VolumeKind::Image(iv) => {
                    crate::image_volume::validate_image_layers(name, &iv.layers)?;
                    fp.write(b"image");
                    fp.write_len(iv.image_id.len());
                    fp.write(iv.image_id.as_bytes());
                    for layer in &iv.layers {
                        let raw = layer.as_os_str().as_encoded_bytes();
                        fp.write_len(raw.len());
                        fp.write(raw);
                    }
                    None
                }
            };
            Ok(Prepared::Owned {
                key: volume_key(pod_uid, name),
                fingerprint: fp.0,
                payload,
                existing: pin_child(parent, name).ok(),
            })
        }

        /// (Re)materialises a changed or missing volume (cold path, under the
        /// stripe).
        fn materialize(
            &self,
            parent: &std::fs::File,
            markers: KindMarkers<'_>,
            plan: &VolumePlan,
            payload: Option<&Payload>,
        ) -> Result<std::os::fd::OwnedFd> {
            let name = plan.name.as_str();
            match (&plan.kind, payload) {
                (
                    VolumeKind::EmptyDir {
                        memory,
                        size_limit,
                        mode,
                        fs_group,
                    },
                    _,
                ) => {
                    if *memory {
                        // Kubelet-owned kind metadata first (also when adopting a
                        // mount left by an older kubelet): only a marked memory
                        // `emptyDir` survives the shutdown release.
                        mark_volume(markers.empty_dir, name)?;
                    }
                    let medium = if *memory && self.memory_backed {
                        rk_projected::EmptyDirMedium::Memory {
                            size_limit_bytes: *size_limit,
                        }
                    } else {
                        rk_projected::EmptyDirMedium::Disk
                    };
                    // Reused only when ready AND, with fsGroup, its root still
                    // carries the group and setgid: a root that lost them (e.g.
                    // a tmpfs remounted after a reboot whose walk never
                    // finished) is walked again.
                    let ready = volume_marked(markers.empty_dir_ready, name)?;
                    let disk = medium == rk_projected::EmptyDirMedium::Disk;
                    if ready && disk {
                        if let Some(fd) = existing_dir(parent, name) {
                            if crate::volumes_local::fs_group_root_ok(
                                std::os::fd::AsFd::as_fd(&fd),
                                *fs_group,
                            ) {
                                return Ok(fd);
                            }
                        }
                    }
                    // Not reused: the marker goes BEFORE anything is set up
                    // (upstream removes it when the volume directory is
                    // missing), so a crash from here on never leaves a stale
                    // "ready" behind. A memory volume is only known to be
                    // adopted once set up: its marker goes right after.
                    if disk {
                        crate::volumes_local::unmark_volume(markers.empty_dir_ready, name)?;
                    }
                    let vol = rk_projected::setup_resizable_empty_dir(parent, name, medium, *mode)
                        .map_err(|e| vol_err(name, &e))?;
                    if ready
                        && vol.adopted()
                        && crate::volumes_local::fs_group_root_ok(vol.dir(), *fs_group)
                    {
                        return pin_child(parent, name);
                    }
                    crate::volumes_local::unmark_volume(markers.empty_dir_ready, name)?;
                    if let Some(gid) = *fs_group {
                        rk_mount::apply_fs_group(vol.dir(), &rk_mount::FsGroupOptions::new(gid))
                            .map_err(|e| {
                                err(
                                    ErrorKind::Volume,
                                    format!("volume {name:?}: fsGroup {gid}: {e}"),
                                )
                            })?;
                    }
                    mark_volume(markers.empty_dir_ready, name)?;
                    pin_child(parent, name)
                }
                (VolumeKind::Image(iv), _) => {
                    let (Some(base), Some(records), Some(store), Some(mounts)) = (
                        markers.image_base,
                        markers.image_records,
                        markers.image_store,
                        markers.image_mounts,
                    ) else {
                        return Err(err(
                            ErrorKind::Volume,
                            format!("volume {name:?}: image-volume directories not prepared"),
                        ));
                    };
                    crate::image_volume::mount_image_volume(
                        crate::image_volume::ImageVolumeDirs {
                            mounts,
                            records,
                            base,
                            store,
                            store_root: &self.image_store_root,
                        },
                        name,
                        iv,
                    )
                }
                (
                    VolumeKind::Payload {
                        memory, fs_group, ..
                    },
                    Some(validated),
                ) => {
                    // Kubelet-owned kind metadata first: a tmpfs is never mounted
                    // without it (the shutdown release relies on it).
                    mark_volume(markers.payload, name)?;
                    let vol = if *memory && self.memory_backed {
                        rk_projected::setup_memory_backed_dir(parent, name, None)
                    } else {
                        rk_projected::setup_volume_dir(
                            parent,
                            name,
                            rk_projected::EmptyDirMedium::Disk,
                            0o755,
                        )
                    }
                    .map_err(|e| vol_err(name, &e))?;
                    let mut writer = rk_projected::AtomicWriter::new(vol.dir())
                        .map_err(|e| vol_err(name, &e))?;
                    if let Some(gid) = *fs_group {
                        let mut opts = rk_mount::FsGroupOptions::new(gid);
                        opts.read_only = true;
                        writer = writer.with_fs_group(opts);
                    }
                    writer.write(validated).map_err(|e| vol_err(name, &e))?;
                    self.payload_writes
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    pin_child(parent, name)
                }
                _ => Err(err(
                    ErrorKind::Volume,
                    format!("volume {name:?}: inconsistent preparation"),
                )),
            }
        }

        /// Under the stripe: reuse unchanged volumes, (re)materialise the rest.
        /// `fds` has capacity for every plan (no growth).
        #[allow(clippy::too_many_arguments)]
        fn setup_locked(
            &self,
            parent: &std::fs::File,
            volumes_dir: &Path,
            markers: KindMarkers<'_>,
            pod_uid: &str,
            plans: &[VolumePlan],
            prepared: Vec<Prepared>,
            state: &mut StripeState,
            fds: &mut Vec<Option<std::os::fd::OwnedFd>>,
        ) -> Result<()> {
            for (plan, prep) in plans.iter().zip(prepared) {
                let fd = match prep {
                    Prepared::Pinned(fd) => Some(fd),
                    Prepared::Local(prep) => match &plan.kind {
                        VolumeKind::Local(lv) => crate::volumes_local::setup_locked(
                            crate::volumes_local::SetupCtx {
                                registry: &self.local,
                                pods_dir: &self.pods_dir,
                                kubelet_root: &self.kubelet_root,
                                parent,
                                marker_dir: markers.local,
                                pod_uid,
                                name: &plan.name,
                            },
                            lv,
                            prep,
                        )?,
                        _ => None,
                    },
                    Prepared::Nfs(prep) => match &plan.kind {
                        VolumeKind::Nfs(nv) => crate::volumes_nfs::setup_locked(
                            crate::volumes_nfs::SetupCtx {
                                parent,
                                volumes_dir,
                                marker_dir: markers.nfs,
                                name: &plan.name,
                            },
                            nv,
                            prep,
                        )?,
                        _ => None,
                    },
                    Prepared::Iscsi => match &plan.kind {
                        VolumeKind::Iscsi(iv) => crate::volumes_iscsi_mount::setup_locked(
                            &crate::volumes_iscsi_mount::SetupCtx {
                                pods: &self.pods_dir,
                                kubelet_root: &self.kubelet_root,
                                parent,
                                marker_dir: markers.iscsi,
                                pod_uid,
                                name: &plan.name,
                                in_use: &self.local.iscsi,
                            },
                            iv,
                        )?,
                        _ => None,
                    },
                    Prepared::Owned {
                        key,
                        fingerprint,
                        payload,
                        existing,
                    } => {
                        // Reuse only the very directory inode the cached payload
                        // was written into (and still linked at `name`): a
                        // directory replaced out of band — even by an empty one
                        // under the same name — is a cache miss.
                        // A payload volume must also still carry its `..data`
                        // link (an emptied directory whose inode number the
                        // filesystem happened to reuse is still a miss), and
                        // following it must still reach the very generation
                        // directory the payload was written into (a dangling
                        // `..data` — generation directory removed — is a miss).
                        // An `image` volume is never a cache hit: every setup
                        // re-pins its layers and re-verifies the on-disk
                        // ownership record against the current top mount
                        // exactly like a restart adoption
                        // ([`crate::image_volume::mount_image_volume`]) — a
                        // same-inode bind or an unreadable record is refused.
                        let reusable = !matches!(plan.kind, VolumeKind::Image(_));
                        let current = reusable
                            && state.written.get(&key).is_some_and(|w| {
                                w.fingerprint == fingerprint
                                    && existing.as_ref().is_some_and(|fd| {
                                        dev_ino(fd) == Some((w.dev, w.ino))
                                            && same_inode(parent, &plan.name, fd)
                                            && (payload.is_none()
                                                || (has_data_link(fd)
                                                    && data_target(fd) == Some(w.data)))
                                    })
                            });
                        match existing {
                            Some(fd) if current => Some(fd),
                            _ => {
                                state.written.remove(&key);
                                let fd =
                                    self.materialize(parent, markers, plan, payload.as_ref())?;
                                let data = if payload.is_some() {
                                    data_target(&fd)
                                } else {
                                    Some((0, 0))
                                };
                                // No resolvable `..data` right after the write:
                                // nothing to reuse safely (rewritten next time).
                                // Never for an image volume (it is never reused,
                                // and teardown does not enumerate it there).
                                if let (true, Some((dev, ino)), Some(data)) =
                                    (reusable, dev_ino(&fd), data)
                                {
                                    state.written.insert(
                                        key,
                                        Written {
                                            fingerprint,
                                            dev,
                                            ino,
                                            data,
                                        },
                                    );
                                }
                                Some(fd)
                            }
                        }
                    }
                };
                fds.push(fd);
            }
            Ok(())
        }

        /// Under the stripe: enumerate the pod's volume directory (into the
        /// pre-allocated `dirents` buffer), forget each volume's fingerprint,
        /// unmount tmpfs-backed volumes (path built in the pre-allocated
        /// `scratch`), then remove the pod directory (only when `root` is given).
        /// Returns the number of volume entries enumerated and of tmpfs-backed
        /// volumes detached.
        ///
        /// Without `root` (the shutdown release, the pod lives on) every mount
        /// is detached — payload volumes (Secret / ConfigMap / downwardAPI /
        /// projected, e.g. `kube-api-access-*`, recorded in the pod's
        /// [`PAYLOAD_MARKERS_DIR`]) and unknown legacy mounts alike, re-projected
        /// by the next setup — EXCEPT a `medium: Memory` `emptyDir` tmpfs
        /// recorded in [`EMPTY_DIR_MARKERS_DIR`] or, unmarked, listed in
        /// `trusted_memory_empty_dirs` (the trusted pod spec): its
        /// workload-written contents must survive a same-UID kubelet restart
        /// (the restart adopts the mount, see [`rk_projected::setup_volume_dir`]);
        /// it is detached by the pod's real teardown (deletion / orphan cleanup)
        /// only. See [`recorded_kind`] and [`detach_decision`]: a kind-marker
        /// lookup error keeps that mount and fails the release.
        #[allow(clippy::too_many_arguments)]
        fn teardown_locked<M: MountTable>(
            mounts: &M,
            parent: Option<&std::fs::File>,
            markers: KindMarkers<'_>,
            trusted_memory_empty_dirs: &BTreeSet<String>,
            dir: &Path,
            scratch: &mut PathBuf,
            dirents: &mut [core::mem::MaybeUninit<u8>],
            root: Option<&std::fs::File>,
            pod_uid: &str,
            pod_dir: &Path,
            state: &mut StripeState,
            local: Option<&crate::volumes_local::LocalTeardown<'_>>,
        ) -> Result<(usize, usize)> {
            use rk_mount::rustix::fs::{Mode, OFlags, RawDir, openat};
            let mut seen = 0usize;
            let mut detached = 0usize;
            let mut lookup_failed: Option<Error> = None;
            let mode = if root.is_some() {
                TeardownMode::PodDeletion
            } else {
                TeardownMode::ShutdownRelease
            };
            if let Some(parent) = parent {
                let mut it = RawDir::new(parent, dirents);
                while let Some(entry) = it.next() {
                    let entry = entry
                        .map_err(|e| err(ErrorKind::Volume, format!("read volumes dir: {e}")))?;
                    let raw = entry.file_name();
                    let Ok(name) = raw.to_str() else {
                        continue;
                    };
                    if name == "." || name == ".." {
                        continue;
                    }
                    seen = seen.saturating_add(1);
                    state.written.remove(&volume_key(pod_uid, name));
                    // Unmount a tmpfs-backed volume (Secret / token / `Memory`).
                    let vol = openat(
                        parent,
                        raw,
                        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .ok();
                    scratch.as_mut_os_string().clear();
                    scratch.push(dir);
                    scratch.push(name);
                    let is_mount = vol
                        .as_ref()
                        .is_some_and(|d| mounts.is_mount_root(parent, d, scratch.as_path()));
                    // Image volumes never live here (they are torn down by
                    // their own strict pass, [`Self::teardown_image_volumes`]).
                    let detach = detach_decision(
                        mode,
                        is_mount,
                        markers,
                        trusted_memory_empty_dirs,
                        name,
                        &mut lookup_failed,
                    );
                    if let (true, Some(v)) = (detach, vol.as_ref()) {
                        mounts
                            .detach(v, scratch.as_path())
                            .map_err(|e| err(ErrorKind::Volume, format!("umount {name}: {e}")))?;
                        detached = detached.saturating_add(1);
                    }
                }
            }
            // A kept mount whose kind markers were unreadable fails the release.
            if let Some(e) = lookup_failed {
                return Err(e);
            }
            if let Some(t) = local {
                crate::volumes_local::release_pod(t, markers.local, pod_uid)?;
                crate::volumes_iscsi_mount::release_pod(t, markers.iscsi, pod_uid)?;
            }
            if let Some(root) = root {
                if pod_dir.exists() {
                    rk_mount::remove_tree_at(root, pod_uid)
                        .map_err(|e| err(ErrorKind::Volume, format!("remove pod dir: {e}")))?;
                }
            }
            Ok((seen, detached))
        }

        /// [`VolumeManager::release_memory_volumes`]: under the stripe, the same
        /// enumerate-and-detach pass as [`Self::teardown_locked`] WITHOUT removing
        /// the pod directory (`root: None`: every mount but a recorded memory
        /// `emptyDir`, which is kept). Returns the number of mounts detached.
        fn release_memory_counted(
            &self,
            pod_uid: &str,
            trusted_memory_empty_dirs: &BTreeSet<String>,
        ) -> Result<usize> {
            self.release_memory_counted_with(&KernelMounts, pod_uid, trusted_memory_empty_dirs)
        }

        /// [`Self::release_memory_counted`] over the given [`MountTable`].
        pub(super) fn release_memory_counted_with<M: MountTable>(
            &self,
            mounts: &M,
            pod_uid: &str,
            trusted_memory_empty_dirs: &BTreeSet<String>,
        ) -> Result<usize> {
            let dir = self.volumes_dir(pod_uid)?;
            let pod_dir = self.pods_dir.join(pod_uid);
            let mut dirents = vec![core::mem::MaybeUninit::<u8>::uninit(); TEARDOWN_DIRENT_BUF];
            let mut scratch = PathBuf::with_capacity(dir.as_os_str().len().saturating_add(258));
            let mut state = self.stripe(pod_uid);
            let dirs = match self.existing_pod_dirs(pod_uid) {
                Ok(d) => d,
                Err(e) => {
                    drop(state);
                    return Err(e);
                }
            };
            // Recorded image overlays are kept (the next setup adopts them);
            // a foreign mount there fails the release (after the rest of it).
            let images = Self::teardown_image_volumes(
                dirs.root.as_ref(),
                pod_uid,
                dirs.image_records.as_ref(),
                false,
            );
            let markers = KindMarkers {
                payload: dirs.payload.as_ref(),
                empty_dir: dirs.empty_dir.as_ref(),
                local: dirs.local.as_ref(),
                ..KindMarkers::default()
            };
            let out = Self::teardown_locked(
                mounts,
                dirs.volumes.as_ref(),
                markers,
                trusted_memory_empty_dirs,
                &dir,
                &mut scratch,
                &mut dirents,
                None,
                pod_uid,
                &pod_dir,
                &mut state,
                None,
            )
            .map(|(_, detached)| detached);
            drop(state);
            images.and(out)
        }

        /// [`VolumeManager::teardown`], returning the number of volume entries
        /// enumerated under the stripe.
        pub(super) fn teardown_counted(&self, pod_uid: &str) -> Result<usize> {
            self.teardown_counted_with(&KernelMounts, pod_uid)
                .map(|(seen, _)| seen)
        }

        /// [`Self::teardown_counted`] over the given [`MountTable`]: the volume
        /// entries enumerated and the mounts detached.
        pub(super) fn teardown_counted_with<M: MountTable>(
            &self,
            mounts: &M,
            pod_uid: &str,
        ) -> Result<(usize, usize)> {
            let dir = self.volumes_dir(pod_uid)?;
            // Buffers first; the stripe is taken **before** the `volumes` parent
            // (and the pods root) is opened, so the directory enumerated,
            // unmounted and removed is the one that exists under the lock: a
            // concurrent setup that created the parent (and a tmpfs volume in
            // it) while teardown waited is never missed because an earlier,
            // unlocked `open` saw `ENOENT`.
            let pod_dir = self.pods_dir.join(pod_uid);
            let mut dirents = vec![core::mem::MaybeUninit::<u8>::uninit(); TEARDOWN_DIRENT_BUF];
            let mut scratch = PathBuf::with_capacity(dir.as_os_str().len().saturating_add(258));
            let mut state = self.stripe(pod_uid);
            let dirs = match self.existing_pod_dirs(pod_uid) {
                Ok(d) => d,
                Err(e) => {
                    drop(state);
                    return Err(e);
                }
            };
            // Image volumes first, strictly: only the exact recorded overlays
            // are unmounted; any other mount fails the deletion BEFORE anything
            // else is touched, and the pod directory (with its records) is kept.
            let images = match Self::teardown_image_volumes(
                dirs.root.as_ref(),
                pod_uid,
                dirs.image_records.as_ref(),
                true,
            ) {
                Ok(n) => n,
                Err(e) => {
                    drop(state);
                    return Err(e);
                }
            };
            // Pod deletion detaches every other mount (no kind metadata needed).
            let markers = KindMarkers {
                local: dirs.local.as_ref(),
                iscsi: dirs.iscsi.as_ref(),
                ..KindMarkers::default()
            };
            let teardown = crate::volumes_local::LocalTeardown {
                registry: &self.local,
                pods_dir: &self.pods_dir,
                kubelet_root: &self.kubelet_root,
            };
            let out = Self::teardown_locked(
                mounts,
                dirs.volumes.as_ref(),
                markers,
                &BTreeSet::new(),
                &dir,
                &mut scratch,
                &mut dirents,
                dirs.root.as_ref(),
                pod_uid,
                &pod_dir,
                &mut state,
                Some(&teardown),
            );
            drop(state);
            out.map(|(seen, detached)| (seen, detached.saturating_add(images)))
        }
    }

    /// Pins `parent/name` (no symlink / mount escape) as an `O_PATH` handle.
    fn pin_child(parent: &std::fs::File, name: &str) -> Result<std::os::fd::OwnedFd> {
        rk_mount::resolve_subpath_beneath(parent, name)
            .map(rk_mount::Resolved::into_fd)
            .map_err(|e| err(ErrorKind::Volume, format!("pin volume {name:?}: {e}")))
    }

    /// The existing volume directory `name` beneath `parent` (never through a
    /// symlink); `None` when it is missing or not a directory.
    fn existing_dir(parent: &std::fs::File, name: &str) -> Option<std::os::fd::OwnedFd> {
        use rk_mount::rustix::fs::{FileType, fstat};
        let fd = pin_child(parent, name).ok()?;
        let st = fstat(&fd).ok()?;
        (FileType::from_raw_mode(st.st_mode) == FileType::Directory).then_some(fd)
    }

    /// Creates (when `needed`) and opens the pod's kind-marker directory
    /// `<pod>/<sub>` ([`PAYLOAD_MARKERS_DIR`] / [`EMPTY_DIR_MARKERS_DIR`]).
    fn marker_dir(pod: &std::fs::File, sub: &str, needed: bool) -> Result<Option<std::fs::File>> {
        if !needed {
            return Ok(None);
        }
        ensure_child_dir(pod, sub, 0o755).map(Some)
    }

    impl HostVolumeManager {
        /// The pod's existing kubelet-owned directories, pinned beneath the
        /// pods root ([`PodDirs`]).
        fn existing_pod_dirs(&self, pod_uid: &str) -> Result<PodDirs> {
            let mut out = PodDirs::default();
            let Some(root) = open_pods_root(&self.pods_dir, false)? else {
                return Ok(out);
            };
            let pod = child_dir(&root, pod_uid, None)?;
            out.root = Some(root);
            let Some(pod) = pod else {
                return Ok(out);
            };
            out.volumes = child_dir(&pod, "volumes", None)?;
            out.payload = child_dir(&pod, PAYLOAD_MARKERS_DIR, None)?;
            out.empty_dir = child_dir(&pod, EMPTY_DIR_MARKERS_DIR, None)?;
            out.local = child_dir(&pod, LOCAL_MARKERS_DIR, None)?;
            out.iscsi = child_dir(&pod, ISCSI_MARKERS_DIR, None)?;
            out.image_records =
                child_dir(&pod, crate::image_volume::IMAGE_VOLUME_RECORDS_DIR, None)?;
            Ok(out)
        }

        /// The kubelet's private node-level image-volume root, established once
        /// (serialised) before the first overlay is attached
        /// ([`crate::image_volume::ensure_private_image_root`]).
        fn private_image_root(&self, pods: &std::fs::File) -> Result<std::fs::File> {
            let guard = self
                .image_root_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let root = crate::image_volume::ensure_private_image_root(pods);
            drop(guard);
            root
        }

        /// [`Self::teardown_image_volumes`] without changing anything (under
        /// the stripe): fails when any image-volume mount of the pod is not
        /// exactly its recorded overlay.
        fn verify_image_volumes(&self, pod_uid: &str) -> Result<()> {
            self.volumes_dir(pod_uid)?;
            let state = self.stripe(pod_uid);
            let res = self.existing_pod_dirs(pod_uid).and_then(|dirs| {
                Self::teardown_image_volumes(
                    dirs.root.as_ref(),
                    pod_uid,
                    dirs.image_records.as_ref(),
                    false,
                )
            });
            drop(state);
            res.map(|_| ())
        }

        /// The strict image-volume pass of a teardown (under the stripe, BEFORE
        /// the generic one): EVERY entry of `<image-volume root>/<uid>` is an
        /// image volume — whether setup ever reached (claimed) it or not — so
        /// a mount there is only ever unmounted when it is exactly the
        /// recorded overlay (`detach`: pod deletion; otherwise kept), and any
        /// other mount, or one without a readable matching record, fails the
        /// pass without detaching it (never a generic unmount). On a clean pod
        /// deletion pass the pod's image-volume directory is removed. Returns
        /// the number of overlays unmounted.
        ///
        /// The root is opened beneath the pinned pods root `pods` exactly like
        /// setup does ([`crate::image_volume::open_trusted_image_root`]:
        /// `O_DIRECTORY | O_NOFOLLOW`, kubelet-owned): a symlinked root fails
        /// every teardown closed — nothing outside it is ever enumerated or
        /// removed.
        fn teardown_image_volumes(
            pods: Option<&std::fs::File>,
            pod_uid: &str,
            records: Option<&std::fs::File>,
            detach: bool,
        ) -> Result<usize> {
            use rk_mount::rustix::fs::RawDir;
            let Some(pods) = pods else {
                return Ok(0);
            };
            let Some(root) = crate::image_volume::open_trusted_image_root(pods)? else {
                return Ok(0);
            };
            // A mounted root must be the kubelet's own self-bind BEFORE an
            // absent `<uid>` below it is trusted (a foreign mount covering the
            // root fails the pass — before CSI unpublish and before the pod
            // directory and its records are removed).
            crate::image_volume::verify_image_root(pods, &root)?;
            let root = std::fs::File::from(root);
            // `RESOLVE_NO_XDEV`: a mount covering `<root>/<uid>` (even an empty
            // one) fails the pass — and so the pre-CSI verify-only pass —
            // before anything is enumerated, unmounted or removed.
            let Some(pod) = crate::image_volume::open_pod_image_dir(&root, pod_uid, false)? else {
                return Ok(0);
            };
            let mut names = Vec::new();
            {
                let mut buf = vec![core::mem::MaybeUninit::<u8>::uninit(); TEARDOWN_DIRENT_BUF];
                let mut it = RawDir::new(&pod, &mut buf);
                while let Some(entry) = it.next() {
                    let entry = entry
                        .map_err(|e| err(ErrorKind::Volume, format!("read image volumes: {e}")))?;
                    let raw = entry.file_name().to_bytes();
                    if raw == b"." || raw == b".." {
                        continue;
                    }
                    // The kubelet never creates anything else: fail closed.
                    let name = core::str::from_utf8(raw).map_err(|_utf8| {
                        err(ErrorKind::Volume, "image volumes: a non-UTF-8 entry")
                    })?;
                    names.push(name.to_owned());
                }
            }
            let mut detached = 0usize;
            let mut failed: Option<Error> = None;
            for name in &names {
                let (rec, rec_err) =
                    match records.map(|r| crate::image_volume::read_record(r, name)) {
                        None | Some(Ok(None)) => (None, None),
                        Some(Ok(Some(rec))) => (Some(rec), None),
                        Some(Err(e)) => (None, Some(e)),
                    };
                match crate::image_volume::release_image_volume(&pod, name, rec.as_ref(), detach) {
                    Ok(n) => detached = detached.saturating_add(n),
                    Err(e) => {
                        if failed.is_none() {
                            failed = Some(rec_err.unwrap_or(e));
                        }
                    }
                }
            }
            if let Some(e) = failed {
                return Err(e);
            }
            if detach {
                drop(pod);
                rk_mount::remove_tree_at(&root, pod_uid)
                    .map_err(|e| err(ErrorKind::Volume, format!("remove image volumes: {e}")))?;
            }
            Ok(detached)
        }

        /// The configured image store root (the trust anchor every image
        /// volume layer is resolved beneath).
        fn open_image_store(&self) -> Result<std::fs::File> {
            use rk_mount::rustix::fs::{Mode, OFlags, open};
            open(
                &self.image_store_root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(std::fs::File::from)
            .map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("open image store {}: {e}", self.image_store_root.display()),
                )
            })
        }

        /// Every [`crate::image_volume::ImageVolumeRecord`] of `pod_uid` (none
        /// when the pod has no directory or no records).
        fn image_records_of(
            &self,
            pod_uid: &str,
        ) -> Result<BTreeMap<String, crate::image_volume::ImageVolumeRecord>> {
            self.volumes_dir(pod_uid)?;
            match self.existing_pod_dirs(pod_uid)?.image_records {
                Some(records) => crate::image_volume::read_records(&records),
                None => Ok(BTreeMap::new()),
            }
        }

        /// Setup of the locally materialised kinds (everything but CSI).
        #[allow(clippy::too_many_lines)]
        fn setup_local(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<PodVolumes> {
            // Everything that allocates — paths, names, map keys, output slots,
            // payload validation, fingerprints, host-path and existing-volume
            // handles — happens before taking the stripe.
            let dir = self.volumes_dir(pod_uid)?;
            // Every pod directory is pinned component by component beneath the
            // configured pods root (never through a symlink).
            let root = open_pods_root(&self.pods_dir, true)?
                .ok_or_else(|| err(ErrorKind::Volume, "pods root is missing"))?;
            let pod = ensure_child_dir(&root, pod_uid, 0o755)?;
            let parent = ensure_child_dir(&pod, "volumes", 0o755)?;
            // Kubelet-owned kind markers (outside every volume mount).
            let has = |f: fn(&VolumeKind) -> bool| plans.iter().any(|p| f(&p.kind));
            let payload_markers = marker_dir(
                &pod,
                PAYLOAD_MARKERS_DIR,
                has(|k| matches!(k, VolumeKind::Payload { .. })),
            )?;
            let empty_dir_markers = marker_dir(
                &pod,
                EMPTY_DIR_MARKERS_DIR,
                has(|k| matches!(k, VolumeKind::EmptyDir { memory: true, .. })),
            )?;
            let empty_dir_ready = marker_dir(
                &pod,
                EMPTY_DIR_READY_DIR,
                has(|k| matches!(k, VolumeKind::EmptyDir { .. })),
            )?;
            let local_markers = marker_dir(
                &pod,
                LOCAL_MARKERS_DIR,
                has(|k| matches!(k, VolumeKind::Local(lv) if !lv.block)),
            )?;
            let nfs_markers = marker_dir(
                &pod,
                NFS_MARKERS_DIR,
                has(|k| matches!(k, VolumeKind::Nfs(_))),
            )?;
            let iscsi_markers = marker_dir(
                &pod,
                ISCSI_MARKERS_DIR,
                has(|k| matches!(k, VolumeKind::Iscsi(_))),
            )?;
            // `image` volumes: the pod's empty base layer, its kubelet-private
            // mount records and the pinned image store.
            let (image_base, image_records, image_store, image_mounts) =
                if plans.iter().any(|p| matches!(p.kind, VolumeKind::Image(_))) {
                    (
                        Some(crate::image_volume::open_image_volume_base(&pod)?),
                        Some(ensure_child_dir(
                            &pod,
                            crate::image_volume::IMAGE_VOLUME_RECORDS_DIR,
                            0o700,
                        )?),
                        Some(self.open_image_store()?),
                        // `<image-volume root>/<uid>` (0700) on the private
                        // kubelet-level root mount, never across a mount.
                        Some(
                            crate::image_volume::open_pod_image_dir(
                                &self.private_image_root(&root)?,
                                pod_uid,
                                true,
                            )?
                            .ok_or_else(|| {
                                err(ErrorKind::Volume, "image volumes: pod directory missing")
                            })?,
                        ),
                    )
                } else {
                    (None, None, None, None)
                };
            let markers = KindMarkers {
                payload: payload_markers.as_ref(),
                empty_dir: empty_dir_markers.as_ref(),
                local: local_markers.as_ref(),
                nfs: nfs_markers.as_ref(),
                iscsi: iscsi_markers.as_ref(),
                empty_dir_ready: empty_dir_ready.as_ref(),
                image_base: image_base.as_ref(),
                image_records: image_records.as_ref(),
                image_store: image_store.as_ref(),
                image_mounts: image_mounts.as_ref(),
            };
            let image_dir = self.image_root.join(pod_uid);
            let paths: Vec<(String, PathBuf)> = plans
                .iter()
                .map(|p| {
                    let path = match &p.kind {
                        VolumeKind::HostPath { path, .. } => self.host_path_for(path),
                        VolumeKind::Image(_) => image_dir.join(&p.name),
                        VolumeKind::Local(lv) if lv.block => PathBuf::from(&lv.path),
                        VolumeKind::Iscsi(iv) if iv.block => {
                            crate::volumes_iscsi_mount::device_link(&self.kubelet_root, iv)
                        }
                        _ => dir.join(&p.name),
                    };
                    (p.name.clone(), path)
                })
                .collect();
            let mut prepared = Vec::with_capacity(plans.len());
            for plan in plans {
                prepared.push(self.prepare(&parent, pod_uid, plan)?);
            }
            let mut fds: Vec<Option<std::os::fd::OwnedFd>> = Vec::with_capacity(plans.len());
            let mut state = self.stripe(pod_uid);
            let res = self.setup_locked(
                &parent, &dir, markers, pod_uid, plans, prepared, &mut state, &mut fds,
            );
            drop(state);
            res?;
            let mut out = PodVolumes {
                managed: plans
                    .iter()
                    .filter(|p| p.kubelet_managed())
                    .map(|p| p.name.clone())
                    .collect(),
                ..PodVolumes::default()
            };
            for ((plan, (name, path)), fd) in plans.iter().zip(paths).zip(fds) {
                if matches!(plan.kind, VolumeKind::HostPath { .. }) {
                    out.host_paths.insert(name.clone());
                }
                if plan.read_only() {
                    out.read_only.insert(name.clone());
                }
                if matches!(plan.kind, VolumeKind::Image(_)) {
                    out.images.insert(name.clone());
                }
                if let Some(fd) = fd {
                    out.handles.insert(name.clone(), VolumeHandle::new(fd));
                }
                out.paths.insert(name, path);
            }
            // Never an image volume: nothing is ever created beneath one.
            out.kubelet_managed = plans
                .iter()
                .filter(|p| {
                    !matches!(p.kind, VolumeKind::HostPath { .. } | VolumeKind::Image(_))
                        && !p.raw_block()
                })
                .map(|p| p.name.clone())
                .collect();
            Ok(out)
        }
    }

    impl VolumeManager for HostVolumeManager {
        fn setup(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<PodVolumes> {
            if plans.iter().any(|p| matches!(p.kind, VolumeKind::Csi(_))) {
                return self.setup_with_csi(pod_uid, plans);
            }
            self.setup_local(pod_uid, plans)
        }

        fn release_memory_volumes(
            &self,
            pod_uid: &str,
            trusted_memory_empty_dirs: &BTreeSet<String>,
        ) -> Result<usize> {
            self.release_memory_counted(pod_uid, trusted_memory_empty_dirs)
        }

        fn resize_memory_volume(&self, pod_uid: &str, name: &str, bytes: u64) -> Result<()> {
            if !self.memory_backed {
                return Ok(());
            }
            self.volumes_dir(pod_uid)?;
            let _stripe = self.stripe(pod_uid);
            let missing = || err(ErrorKind::Volume, format!("volume {name:?} is not mounted"));
            let volumes = self.existing_pod_dirs(pod_uid)?.volumes;
            let parent = volumes.ok_or_else(missing)?;
            rk_projected::resize_memory_empty_dir(&parent, name, bytes)
                .map_err(|e| vol_err(name, &e))?
                .then_some(())
                .ok_or_else(missing)
        }

        fn request_csi_allocatable_refresh(&self, driver: Option<&str>) {
            if let Some(CsiHost(host)) = &self.csi {
                host.request_allocatable_refresh(driver);
            }
        }

        fn teardown(&self, pod_uid: &str) -> Result<()> {
            // The strict image-volume ownership check first (nothing changed):
            // a foreign image mount fails the deletion BEFORE the pod loses
            // its CSI publications.
            self.verify_image_volumes(pod_uid)?;
            // CSI publications first: the pod directory is only removed once
            // nothing is published for the pod any more.
            if let Some(CsiHost(host)) = &self.csi {
                host.unpublish(pod_uid)?;
            }
            self.teardown_counted(pod_uid).map(|_| ())
        }

        fn volumes_in_use(&self) -> Vec<String> {
            let csi = self.csi.as_ref();
            let names = csi.map_or_else(Vec::new, |CsiHost(host)| host.volumes_in_use());
            self.local.iscsi.add_to(names, &self.pods_dir)
        }

        fn volumes_in_use_synced(&self) -> std::result::Result<(), String> {
            self.local.iscsi.synced(&self.pods_dir)?;
            self.csi
                .as_ref()
                .map_or(Ok(()), |CsiHost(host)| host.volumes_in_use_synced())
        }

        fn retain_unrecorded(&self, stored: &[String], out: &mut Vec<String>) {
            if let Some(CsiHost(host)) = &self.csi {
                host.retain_unrecorded(stored, out);
            }
        }

        fn mark_volumes_reported_in_use(&self, names: &[String]) {
            if let Some(CsiHost(host)) = &self.csi {
                host.mark_volumes_reported_in_use(names);
            }
        }

        fn expand_csi(
            &self,
            pod_uid: &str,
            volume_name: &str,
            required_bytes: i64,
            secrets: &BTreeMap<String, String>,
        ) -> Result<CsiExpandOutcome> {
            // Like `publish`, never under a lock stripe (a CSI RPC may take
            // minutes): the pod's own worker is the only caller and runs its
            // setup / refresh / expansion sequentially.
            let Some(CsiHost(host)) = &self.csi else {
                return Ok(CsiExpandOutcome::NotSupported);
            };
            host.expand(pod_uid, volume_name, required_bytes, secrets)
        }

        fn csi_expand_supported(&self, pod_uid: &str, volume_name: &str) -> Result<bool> {
            let Some(CsiHost(host)) = &self.csi else {
                return Ok(false);
            };
            host.expand_supported(pod_uid, volume_name)
        }

        fn csi_published(&self, pod_uid: &str, volume_name: &str, volume: &CsiVolume) -> bool {
            self.csi
                .as_ref()
                .is_some_and(|CsiHost(host)| host.has_publication(pod_uid, volume_name, volume))
        }

        fn csi_publication_intact(
            &self,
            pod_uid: &str,
            volume_name: &str,
            volume: &CsiVolume,
        ) -> bool {
            self.csi
                .as_ref()
                .is_some_and(|CsiHost(host)| host.publication_intact(pod_uid, volume_name, volume))
        }

        fn refresh_csi(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<()> {
            // Like `publish`, never under a lock stripe.
            let Some(CsiHost(host)) = &self.csi else {
                return Ok(());
            };
            let wanted: Vec<(&str, &CsiVolume)> = plans
                .iter()
                .filter_map(|p| match &p.kind {
                    VolumeKind::Csi(v) => Some((p.name.as_str(), v.as_ref())),
                    _ => None,
                })
                .collect();
            if wanted.is_empty() {
                return Ok(());
            }
            host.refresh(pod_uid, &wanted)
        }

        fn hold_csi_targets(&self, pod_uid: &str, volumes: &BTreeSet<String>) {
            if let Some(CsiHost(host)) = &self.csi {
                host.hold_targets(pod_uid, volumes);
            }
        }

        fn shutdown(&self) {
            if let Some(CsiHost(host)) = &self.csi {
                host.shutdown();
            }
        }

        fn recorded_image_volumes(&self, pod_uid: &str) -> Result<BTreeMap<String, ImageVolume>> {
            // Only generations actually mounted (a bare claim / shield is
            // re-resolved, its record is overwritten by the next mount).
            Ok(self
                .image_records_of(pod_uid)?
                .into_iter()
                .filter(|(_, rec)| rec.has_overlay())
                .map(|(name, rec)| (name, rec.volume))
                .collect())
        }

        fn image_volume_gc_roots(&self) -> Result<Vec<String>> {
            let mut out = Vec::new();
            for uid in self.list_pod_dirs()? {
                // Only kubelet-created pod directories can carry records.
                if rk_projected::validate_volume_name(&uid).is_err() {
                    continue;
                }
                for rec in self.image_records_of(&uid)?.values() {
                    out.extend(crate::image_volume::gc_roots(
                        &rec.volume,
                        Some(&self.image_store_root),
                    )?);
                }
            }
            Ok(out)
        }

        /// Pod UIDs with a volume directory. Only a missing pods directory is
        /// "no pods"; any other `read_dir` / entry error is propagated so the
        /// orphan sweep stays pending and retries instead of concluding that no
        /// volume directory leaked.
        fn list_pods(&self) -> Result<Vec<String>> {
            let mut out = self.list_pod_dirs()?;
            // rc17 audit2 PR52-A2-07-R2-02: a pod known only from its CSI state
            // stays an orphan candidate until the CSI host tore it down.
            if let Some(CsiHost(host)) = &self.csi {
                for uid in host.pod_uids_with_state()? {
                    if !out.contains(&uid) {
                        out.push(uid);
                    }
                }
            }
            Ok(out)
        }

        fn write_pod_file(
            &self,
            pod_uid: &str,
            name: &str,
            content: &[u8],
        ) -> Result<Option<(PathBuf, VolumeHandle)>> {
            use rk_mount::rustix::fs::{
                AtFlags, CWD, Mode, OFlags, mkdirat, openat, renameat, unlinkat,
            };
            use rk_mount::rustix::io::Errno;
            use std::io::Write as _;
            use std::os::unix::fs::PermissionsExt as _;

            if pod_uid.is_empty()
                || pod_uid.contains('/')
                || pod_uid == "."
                || pod_uid == ".."
                || name.is_empty()
                || name.contains('/')
                || name == "."
                || name == ".."
            {
                return Err(err(
                    ErrorKind::Volume,
                    format!("invalid pod file target {pod_uid:?}/{name:?}"),
                ));
            }
            // Every step below the kubelet-owned `pods_dir` is descriptor-relative
            // and never follows a symlink: the pod dir is opened `O_NOFOLLOW`, the
            // temp file is created `O_CREAT|O_EXCL|O_NOFOLLOW` and renamed with
            // `renameat` within that same directory fd.
            let vol_err = |what: &str, e: &dyn core::fmt::Display| {
                err(ErrorKind::Volume, format!("{what} {pod_uid}/{name}: {e}"))
            };
            create_kubelet_dirs(&self.pods_dir).map_err(|e| vol_err("mkdir pods dir for", &e))?;
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let pods = openat(CWD, &self.pods_dir, dir_flags, Mode::empty())
                .map_err(|e| vol_err("open pods dir for", &e))?;
            let created = match mkdirat(&pods, pod_uid, Mode::from_raw_mode(KUBELET_DIR_MODE)) {
                Ok(()) => true,
                Err(Errno::EXIST) => false,
                Err(e) => return Err(vol_err("mkdir pod dir for", &e)),
            };
            let pod_dir = std::fs::File::from(
                openat(&pods, pod_uid, dir_flags, Mode::empty())
                    .map_err(|e| vol_err("open pod dir for", &e))?,
            );
            if created {
                set_created_dir_mode(&pod_dir, KUBELET_DIR_MODE)
                    .map_err(|e| vol_err("chmod pod dir for", &e))?;
            }
            let final_path = self.pods_dir.join(pod_uid).join(name);

            // Unchanged content: keep the existing inode (and so the identity a
            // runtime pinned for a running container's bind source).
            let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            if let Ok(fd) = openat(&pod_dir, name, file_flags, Mode::empty()) {
                let mut cur = std::fs::File::from(fd);
                let regular = cur.metadata().is_ok_and(|m| m.file_type().is_file());
                let mut buf = Vec::with_capacity(content.len() + 1);
                let limit = u64::try_from(content.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(1);
                if regular
                    && std::io::Read::read_to_end(
                        &mut std::io::Read::take(&mut cur, limit),
                        &mut buf,
                    )
                    .is_ok()
                    && buf == content
                {
                    let fd = pin_child(&pod_dir, name)?;
                    return Ok(Some((final_path, VolumeHandle::new(fd))));
                }
            }

            let tmp = format!(".{name}.tmp");
            // A stale temp (crash mid-write) is unlinked, never followed.
            match unlinkat(&pod_dir, tmp.as_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(vol_err("remove stale temp for", &e)),
            }
            {
                let fd = openat(
                    &pod_dir,
                    tmp.as_str(),
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o644),
                )
                .map_err(|e| vol_err("create temp for", &e))?;
                let mut f = std::fs::File::from(fd);
                f.write_all(content)
                    .map_err(|e| vol_err("write temp for", &e))?;
                f.set_permissions(std::fs::Permissions::from_mode(0o644))
                    .map_err(|e| vol_err("chmod temp for", &e))?;
            }
            renameat(&pod_dir, tmp.as_str(), &pod_dir, name)
                .map_err(|e| vol_err("rename temp into", &e))?;
            rk_mount::rustix::fs::fsync(&pod_dir).map_err(|e| vol_err("fsync pod dir", &e))?;
            let fd = pin_child(&pod_dir, name)?;
            Ok(Some((final_path, VolumeHandle::new(fd))))
        }

        fn create_termination_log(
            &self,
            pod_uid: &str,
            file: &str,
        ) -> Result<Option<(PathBuf, VolumeHandle)>> {
            use rk_mount::rustix::fs::{AtFlags, Mode, OFlags, fchmod, openat, unlinkat};
            use rk_mount::rustix::io::Errno;

            check_termination_file(file)?;
            let vol_err = |what: &str, e: &dyn core::fmt::Display| {
                err(
                    ErrorKind::Volume,
                    format!("{what} termination-message file {pod_uid}/{file}: {e}"),
                )
            };
            let Some(dir) = self.termination_log_dir(pod_uid, true)? else {
                return Err(vol_err("open directory of", &"missing"));
            };
            let ident_name = format!("{file}{}", crate::termination::IDENT_SUFFIX);
            let source_name = format!("{file}{}", crate::termination::SOURCE_SUFFIX);
            // A stale file (an attempt that crashed before its container was
            // created) or anything planted in its place is unlinked, never
            // opened: the new incarnation always starts from an empty file (and
            // without a stale source record).
            for name in [file, ident_name.as_str(), source_name.as_str()] {
                match unlinkat(&dir, name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(e) => return Err(vol_err("remove stale", &e)),
                }
            }
            let fd = openat(
                &dir,
                file,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| vol_err("create", &e))?;
            // `fchmod` on the fd: the umask can never narrow it and no path is
            // re-resolved (upstream `Chmod(containerLogPath, 0666)`).
            fchmod(
                &fd,
                Mode::from_raw_mode(crate::termination::TERMINATION_LOG_MODE),
            )
            .map_err(|e| vol_err("chmod", &e))?;
            // The identity of the exclusively created inode, from its own fd:
            // recorded (atomically, kubelet-private) so every later status read
            // — also after a kubelet restart — reads exactly this inode.
            let ident = crate::termination::ident_of(&fd).map_err(|e| vol_err("fstat", &e))?;
            publish_private_record(
                &dir,
                &ident_name,
                crate::termination::encode_ident(ident).as_bytes(),
            )
            .map_err(|e| vol_err("write identity record of", &e))?;
            // The creating descriptor itself is the pin: no reopen by path.
            Ok(Some((dir.path().join(file), VolumeHandle::new(fd))))
        }

        fn read_termination_log(
            &self,
            pod_uid: &str,
            file: &str,
            max: usize,
        ) -> Result<Option<Vec<u8>>> {
            use rk_mount::rustix::fs::{AtFlags, statat};
            use rk_mount::rustix::io::Errno;

            check_termination_file(file)?;
            let vol_err = |what: &str, e: &dyn core::fmt::Display| {
                err(
                    ErrorKind::Volume,
                    format!("{what} termination-message file {pod_uid}/{file}: {e}"),
                )
            };
            let Some(dir) = self.termination_log_dir(pod_uid, false)? else {
                return Ok(None);
            };
            let ident_name = format!("{file}{}", crate::termination::IDENT_SUFFIX);
            let ident = crate::termination::read_tail_at(&dir, &ident_name, 64, None)
                .map_err(|e| vol_err("read identity record of", &e))?;
            let Some(raw) = ident else {
                // No record: only a file that was never created is acceptable.
                return match statat(&dir, file, AtFlags::SYMLINK_NOFOLLOW) {
                    Err(Errno::NOENT) => Ok(None),
                    Ok(_) => Err(vol_err("unverifiable (no identity record)", &"refused")),
                    Err(e) => Err(vol_err("stat", &e)),
                };
            };
            let Some(want) = crate::termination::parse_ident(&raw) else {
                return Err(vol_err("malformed identity record of", &"refused"));
            };
            crate::termination::read_tail_at(&dir, file, max, Some(want))
                .map_err(|e| vol_err("read", &e))
        }

        fn write_termination_source(&self, pod_uid: &str, file: &str, record: &[u8]) -> Result<()> {
            check_termination_file(file)?;
            let Some(dir) = self.termination_log_dir(pod_uid, true)? else {
                return Err(err(
                    ErrorKind::Volume,
                    format!("termination-message directory of {pod_uid} is missing"),
                ));
            };
            let name = format!("{file}{}", crate::termination::SOURCE_SUFFIX);
            publish_private_record(&dir, &name, record).map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("record termination-message source {pod_uid}/{file}: {e}"),
                )
            })
        }

        fn existing_volume_root(
            &self,
            pod_uid: &str,
            volume: &str,
            host_path: Option<&str>,
        ) -> Result<Option<(PathBuf, VolumeHandle)>> {
            open_existing_volume_root(self, pod_uid, volume, host_path)
        }

        fn read_termination_source(&self, pod_uid: &str, file: &str) -> Result<Option<Vec<u8>>> {
            check_termination_file(file)?;
            let Some(dir) = self.termination_log_dir(pod_uid, false)? else {
                return Ok(None);
            };
            let name = format!("{file}{}", crate::termination::SOURCE_SUFFIX);
            crate::termination::read_tail_at(&dir, &name, 64 * 1024, None).map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("read termination-message source {pod_uid}/{file}: {e}"),
                )
            })
        }
    }

    /// [`VolumeManager::existing_volume_root`] of the host volume manager: a
    /// `hostPath` root is pinned through its (immutable) spec path, any other
    /// root only as the existing directory beneath the pod's pinned volumes
    /// directory (never through a symlink, never created).
    fn open_existing_volume_root(
        mgr: &HostVolumeManager,
        pod_uid: &str,
        volume: &str,
        host_path: Option<&str>,
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        use rk_mount::rustix::fs::{CWD, Mode, OFlags, openat};
        use rk_mount::rustix::io::Errno;
        if let Some(path) = host_path {
            // Restart recovery must pin the same root as initial setup.
            let path = mgr.host_path_for(path);
            return match openat(CWD, &path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => Ok(Some((path, VolumeHandle::new(fd)))),
                Err(Errno::NOENT) => Ok(None),
                Err(e) => Err(err(
                    ErrorKind::Volume,
                    format!("pin hostPath {path:?} of volume {volume:?}: {e}"),
                )),
            };
        }
        if !crate::runtime::is_component(volume) {
            return Ok(None);
        }
        let path = mgr.volumes_dir(pod_uid)?.join(volume);
        let dirs = mgr.existing_pod_dirs(pod_uid)?;
        let Some(parent) = dirs.volumes.as_ref() else {
            return Ok(None);
        };
        Ok(existing_dir(parent, volume).map(|fd| (path, VolumeHandle::new(fd))))
    }

    /// Refuses a termination-message file name [`crate::termination::file_name`]
    /// cannot produce (never a path, never a record name).
    fn check_termination_file(file: &str) -> Result<()> {
        if crate::termination::is_file_name(file) {
            Ok(())
        } else {
            Err(err(
                ErrorKind::Volume,
                format!("invalid termination-message file {file:?}"),
            ))
        }
    }

    /// Atomically and durably publishes `data` as `name` in the kubelet-private
    /// `dir`: an exclusively created temporary (any stale one unlinked, never
    /// followed), `fsync`ed, then `renameat` over `name`, then the directory
    /// itself `fsync`ed (through a readable descriptor of `"."` relative to its
    /// pinned fd: no path lookup) — a reader, also after a crash or power
    /// loss, sees the previous record or the complete new one, never a torn
    /// write or a lost rename.
    fn publish_private_record(dir: &PrivateDir, name: &str, data: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;

        use rk_mount::rustix::fs::{AtFlags, Mode, OFlags, fsync, openat, renameat, unlinkat};
        use rk_mount::rustix::io::Errno;

        let tmp_name = format!(".{name}.tmp");
        match unlinkat(dir, tmp_name.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let tmp = openat(
            dir,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let mut tmp = std::fs::File::from(tmp);
        tmp.write_all(data)?;
        tmp.sync_all()?;
        renameat(dir, tmp_name.as_str(), dir, name)?;
        let rd = openat(
            dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        fsync(&rd)?;
        Ok(())
    }

    impl HostVolumeManager {
        /// Opens (creating when `create`) `<pods>/<pod_uid>/`
        /// [`crate::termination::TERMINATION_LOG_DIR`] as a kubelet-private
        /// directory ([`PrivateDir::open_root`]): the whole walk from `/` is
        /// proven symlink-free and owned by root / the kubelet, and the directory
        /// itself is the kubelet's `0700` before anything is created, unlinked
        /// or read in it. `Ok(None)` when it does not exist (and not `create`).
        fn termination_log_dir(&self, pod_uid: &str, create: bool) -> Result<Option<PrivateDir>> {
            if !crate::runtime::is_component(pod_uid) {
                return Err(err(
                    ErrorKind::Volume,
                    format!("invalid pod uid {pod_uid:?}"),
                ));
            }
            let pod_dir = self.pods_dir.join(pod_uid);
            if create {
                create_kubelet_dirs(&pod_dir).map_err(|e| {
                    err(
                        ErrorKind::Volume,
                        format!("mkdir {}: {e}", pod_dir.display()),
                    )
                })?;
            }
            PrivateDir::open_root(
                &pod_dir.join(crate::termination::TERMINATION_LOG_DIR),
                create,
            )
        }
    }
}
#[cfg(target_os = "linux")]
pub(crate) use host_volume_manager::create_kubelet_dirs;
#[cfg(all(test, target_os = "linux"))]
use host_volume_manager::{
    EMPTY_DIR_MARKERS_DIR, KUBELET_DIR_MODE, MountTable, PAYLOAD_MARKERS_DIR, RecordedKind,
    TeardownMode, detach_volume, ensure_child_dir,
};
#[cfg(target_os = "linux")]
pub use host_volume_manager::{HostVolumeManager, volume_lock_stripe};

#[cfg(test)]
mod binding_tests {
    use super::*;

    fn pvc(phase: &str, volume: &str, uid: &str) -> v1::PersistentVolumeClaim {
        let mut c = v1::PersistentVolumeClaim::default();
        c.metadata.namespace = "default".to_owned();
        c.metadata.name = "data".to_owned();
        c.metadata.uid = uid.to_owned();
        c.spec.volume_name = volume.to_owned();
        c.status.phase = phase.to_owned();
        c
    }

    fn pv(claim: Option<(&str, &str, &str)>) -> v1::PersistentVolume {
        let mut v = v1::PersistentVolume::default();
        v.metadata.name = "pv-1".to_owned();
        v.spec.claim_ref = claim.map(|(ns, name, uid)| {
            Box::new(v1::ObjectReference {
                kind: "PersistentVolumeClaim".to_owned(),
                namespace: ns.to_owned(),
                name: name.to_owned(),
                uid: uid.to_owned(),
                ..v1::ObjectReference::default()
            })
        });
        v
    }

    #[test]
    fn only_a_bound_claim_with_a_matching_two_way_bind_is_usable() {
        let bound = pvc("Bound", "pv-1", "uid-1");
        assert_eq!(claim_unbound("default", "data", &bound), None);
        assert_eq!(
            binding_mismatch(&bound, "pv-1", &pv(Some(("default", "data", "uid-1")))),
            None
        );
    }

    #[test]
    fn pending_or_unnamed_claims_are_not_mounted() {
        // `volumeName` pre-set (static binding request) but the PV
        // controller has not completed the bind.
        let why = claim_unbound("default", "data", &pvc("Pending", "pv-1", "uid-1")).unwrap();
        assert!(why.contains("not Bound"), "{why}");
        let why = claim_unbound("default", "data", &pvc("", "pv-1", "uid-1")).unwrap();
        assert!(why.contains("Pending"), "{why}");
        let why = claim_unbound("default", "data", &pvc("Lost", "pv-1", "uid-1")).unwrap();
        assert!(why.contains("Lost"), "{why}");
        let why = claim_unbound("default", "data", &pvc("Bound", "", "uid-1")).unwrap();
        assert!(why.contains("not bound yet"), "{why}");
    }

    #[test]
    fn a_pv_bound_to_another_claim_is_refused() {
        let c = pvc("Bound", "pv-1", "uid-1");
        let why = binding_mismatch(&c, "pv-1", &pv(None)).unwrap();
        assert!(why.contains("no claimRef"), "{why}");
        let why = binding_mismatch(&c, "pv-1", &pv(Some(("other", "data", "uid-1")))).unwrap();
        assert!(why.contains("other/data"), "{why}");
        let why = binding_mismatch(&c, "pv-1", &pv(Some(("default", "logs", "uid-1")))).unwrap();
        assert!(why.contains("default/logs"), "{why}");
    }

    #[test]
    fn a_recreated_claim_never_mounts_the_previous_claims_volume() {
        // The PVC was deleted and recreated with the same name: its UID no
        // longer matches the PV's claimRef (the PV is Released, not ours).
        let recreated = pvc("Bound", "pv-1", "uid-2");
        let why =
            binding_mismatch(&recreated, "pv-1", &pv(Some(("default", "data", "uid-1")))).unwrap();
        assert!(why.contains("recreated"), "{why}");
        // A claimRef (or claim) without a UID is an incomplete bind.
        let why = binding_mismatch(&recreated, "pv-1", &pv(Some(("default", "data", "")))).unwrap();
        assert!(why.contains("no UID"), "{why}");
        let no_uid = pvc("Bound", "pv-1", "");
        assert!(
            binding_mismatch(&no_uid, "pv-1", &pv(Some(("default", "data", "uid-1")))).is_some()
        );
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    #[test]
    fn token_refresh_follows_upstream_requires_refresh() {
        let iat = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let exp = iat + Duration::from_secs(3600);
        assert_eq!(token_refresh_at(iat, exp), iat + Duration::from_secs(2880));
        // Long-lived tokens: the lifetime is capped at 24 h (refresh at 80 %).
        let week = 7 * 24 * 3600;
        let exp = iat + Duration::from_secs(week);
        assert_eq!(
            token_refresh_at(iat, exp),
            iat + Duration::from_secs(24 * 3600 * 4 / 5)
        );
        assert!(token_refresh_at(iat, exp) <= iat + TOKEN_MAX_TTL);
    }

    #[test]
    fn refresh_deadline_follows_the_granted_not_the_requested_lifetime() {
        let iat = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000);
        // Requested 24 h, the server granted only 1 h.
        let granted = iat + Duration::from_secs(3600);
        let at = token_refresh_at(iat, granted);
        assert_eq!(at, iat + Duration::from_secs(48 * 60), "~48 min");
        assert!(at > iat, "never a deadline in the past");
        assert!(at < granted);
        // An already-expired grant refreshes immediately (not before issue).
        assert_eq!(token_refresh_at(iat, iat), iat);
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    /// A symlinked image-volume root is never followed: teardown opens it
    /// `O_DIRECTORY | O_NOFOLLOW` beneath the pinned pods root exactly like
    /// setup, so it fails closed — for pods that never had an image volume
    /// too — and the symlink target is neither enumerated nor removed. The
    /// root is never listed as a pod.
    #[test]
    fn teardown_refuses_a_symlinked_image_volume_root() {
        let base =
            std::env::temp_dir().join(format!("rk-kubelet-imgroot-ln-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&base).is_err();
        let kubelet = base.join("kubelet");
        let pods = kubelet.join("pods");
        let target = base.join("elsewhere");
        std::fs::create_dir_all(pods.join("pod-a")).expect("pod dir");
        std::fs::create_dir_all(target.join("pod-a/volume")).expect("target");
        std::fs::write(target.join("pod-a/volume/keep"), b"x").expect("keep");
        std::os::unix::fs::symlink(
            &target,
            pods.join(crate::image_volume::IMAGE_VOLUME_ROOT_DIR),
        )
        .expect("symlink");
        let mgr = HostVolumeManager::new(&kubelet, false);
        assert!(mgr.teardown("pod-a").is_err(), "symlinked root refused");
        assert!(
            mgr.teardown("never-had-images").is_err(),
            "refused for every pod"
        );
        assert_eq!(
            std::fs::read(target.join("pod-a/volume/keep")).expect("untouched"),
            b"x"
        );
        assert!(pods.join("pod-a").exists(), "the pod directory is kept");
        assert_eq!(mgr.list_pods().expect("pods"), vec!["pod-a".to_owned()]);
        assert!(mgr.teardown(".image-volumes-root").is_err(), "never a pod");
        let _cleanup = std::fs::remove_dir_all(&base).is_err();
    }

    #[test]
    fn volume_locks_are_per_pod_stripes_and_survive_concurrent_pods() {
        assert_eq!(volume_lock_stripe("u1"), volume_lock_stripe("u1"));
        assert!((0..256).all(|i| volume_lock_stripe(&format!("pod-{i}")) < VOLUME_LOCK_STRIPES));
        let distinct: BTreeSet<usize> = (0..256)
            .map(|i| volume_lock_stripe(&format!("pod-{i}")))
            .collect();
        assert!(
            distinct.len() > VOLUME_LOCK_STRIPES / 2,
            "UIDs spread over stripes"
        );

        let root = std::env::temp_dir().join(format!("rk-kubelet-stripes-{}", std::process::id()));
        let mgr = std::sync::Arc::new(HostVolumeManager::new(&root, false));
        let plans = vec![VolumePlan {
            name: "data".to_owned(),
            kind: VolumeKind::EmptyDir {
                memory: false,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        }];
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let mgr = std::sync::Arc::clone(&mgr);
                let plans = plans.clone();
                std::thread::spawn(move || {
                    for i in 0..10 {
                        let uid = format!("pod-{t}-{i}");
                        let v = mgr.setup(&uid, &plans).expect("setup");
                        assert!(v.handles.contains_key("data") && v.paths.contains_key("data"));
                        // Idempotent re-setup of the same pod.
                        mgr.setup(&uid, &plans).expect("re-setup");
                        mgr.teardown(&uid).expect("teardown");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("join");
        }
        assert!(mgr.list_pods().expect("list").is_empty());
        let _c = std::fs::remove_dir_all(&root).is_err();
    }
    fn payload_plan(name: &str, value: &str) -> VolumePlan {
        let mut payload = Payload::new();
        payload.insert(
            "key".to_owned(),
            rk_projected::FileProjection::new(value.as_bytes().to_vec(), 0o644),
        );
        VolumePlan {
            name: name.to_owned(),
            kind: VolumeKind::Payload {
                plugin: "configMap",
                payload,
                memory: false,
                fs_group: None,
            },
        }
    }

    /// R3 volume locking: payloads are validated (and fingerprinted) before
    /// the stripe is taken, and a steady-state refresh of an unchanged
    /// volume performs no `AtomicWriter` work (no map clone) under it.
    #[test]
    fn steady_state_refresh_skips_unchanged_payloads_and_validates_outside_the_stripe() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-refresh-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = std::sync::Arc::new(HostVolumeManager::new(&root, false));
        let uid = "pod-refresh";
        let plans = vec![
            payload_plan("cm", "v1"),
            VolumePlan {
                name: "scratch".to_owned(),
                kind: VolumeKind::EmptyDir {
                    memory: false,
                    size_limit: None,
                    mode: None,
                    fs_group: None,
                },
            },
        ];
        let first = mgr.setup(uid, &plans).expect("setup");
        assert_eq!(mgr.payload_writes(), 1);
        let file = root.join("pods").join(uid).join("volumes/cm/key");
        assert_eq!(std::fs::read(&file).expect("read"), b"v1");
        for _ in 0..5 {
            let again = mgr.setup(uid, &plans).expect("refresh");
            assert_eq!(again.paths, first.paths);
            assert!(again.handles.contains_key("cm") && again.handles.contains_key("scratch"));
        }
        assert_eq!(
            mgr.payload_writes(),
            1,
            "unchanged payload is never rewritten"
        );
        // A changed payload is rewritten exactly once.
        let changed = vec![payload_plan("cm", "v2")];
        mgr.setup(uid, &changed).expect("changed");
        mgr.setup(uid, &changed).expect("steady");
        assert_eq!(mgr.payload_writes(), 2);
        assert_eq!(std::fs::read(&file).expect("read"), b"v2");
        // A volume directory replaced out of band is rematerialised.
        std::fs::remove_dir_all(root.join("pods").join(uid).join("volumes/cm")).expect("rm");
        mgr.setup(uid, &changed).expect("heal");
        assert_eq!(mgr.payload_writes(), 3);
        assert_eq!(std::fs::read(&file).expect("read"), b"v2");

        // Validation happens before the stripe: an invalid payload is
        // rejected even while another thread holds this pod's stripe.
        let mut bad = payload_plan("bad", "x");
        if let VolumeKind::Payload { payload, .. } = &mut bad.kind {
            payload.insert(
                "../escape".to_owned(),
                rk_projected::FileProjection::new(b"x".to_vec(), 0o644),
            );
        }
        let held = mgr.stripe(uid);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let m2 = std::sync::Arc::clone(&mgr);
        let t = std::thread::spawn(move || {
            let _sent = tx.send(m2.setup(uid, &[bad]).is_err()).is_err();
        });
        let rejected = rx.recv_timeout(Duration::from_secs(10));
        drop(held);
        t.join().expect("join");
        assert_eq!(
            rejected,
            Ok(true),
            "rejected without waiting for the stripe"
        );
        mgr.teardown(uid).expect("teardown");
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// R4 P2-4: the written-volume cache remembers the `(dev, ino)` of the
    /// directory it wrote into. A volume directory replaced out of band by a
    /// fresh **empty** directory under the same name (a different inode) is
    /// a cache miss: every projected file is rewritten on refresh.
    /// Rule 6 shutdown release: nothing mounted (disk-backed manager) means
    /// nothing detached; the pod's directories and disk contents are KEPT
    /// (unlike `teardown`), the fingerprints are forgotten so the next setup
    /// re-materialises, and a missing pod is a no-op.
    #[test]
    fn release_memory_volumes_keeps_directories_and_rematerialises() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-release-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        let uid = "pod-release";
        let plans = vec![payload_plan("cm", "v1")];
        mgr.setup(uid, &plans).expect("setup");
        assert_eq!(mgr.payload_writes(), 1);
        let file = root.join("pods").join(uid).join("volumes/cm/key");
        let none = BTreeSet::new();
        assert_eq!(mgr.release_memory_volumes(uid, &none).expect("release"), 0);
        assert_eq!(std::fs::read(&file).expect("kept"), b"v1");
        assert_eq!(
            mgr.release_memory_volumes(uid, &none).expect("idempotent"),
            0
        );
        assert_eq!(
            mgr.release_memory_volumes("pod-absent", &none)
                .expect("absent"),
            0
        );
        mgr.setup(uid, &plans).expect("setup after release");
        assert_eq!(mgr.payload_writes(), 2, "released: re-materialised");
        assert_eq!(std::fs::read(&file).expect("read"), b"v1");
        mgr.teardown(uid).expect("teardown");
        let _cleanup = std::fs::remove_dir_all(&root).is_err();
    }

    #[test]
    fn volume_dir_replaced_by_an_empty_dir_is_rewritten_on_refresh() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-inode-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        let uid = "pod-inode";
        let plans = vec![payload_plan("cm", "v1")];
        mgr.setup(uid, &plans).expect("setup");
        mgr.setup(uid, &plans).expect("steady");
        assert_eq!(mgr.payload_writes(), 1);
        let vols = root.join("pods").join(uid).join("volumes");
        let file = vols.join("cm/key");
        assert_eq!(std::fs::read(&file).expect("read"), b"v1");
        // Swap in a fresh empty directory (created while the old one still
        // exists, so its inode is guaranteed to differ).
        std::fs::create_dir(vols.join("cm.new")).expect("mkdir");
        std::fs::rename(vols.join("cm"), vols.join("cm.old")).expect("move old");
        std::fs::rename(vols.join("cm.new"), vols.join("cm")).expect("swap in");
        assert!(!file.exists(), "the replacement is empty");
        mgr.setup(uid, &plans).expect("refresh");
        assert_eq!(mgr.payload_writes(), 2, "cache miss: rewritten");
        assert_eq!(std::fs::read(&file).expect("read"), b"v1");
        // Same for an emptied directory whose inode is kept.
        std::fs::remove_dir_all(vols.join("cm.old")).expect("rm old");
        for e in std::fs::read_dir(vols.join("cm")).expect("ls") {
            let p = e.expect("entry").path();
            if p.is_dir() && !p.is_symlink() {
                std::fs::remove_dir_all(&p).expect("rm");
            } else {
                std::fs::remove_file(&p).expect("rm");
            }
        }
        mgr.setup(uid, &plans).expect("refresh");
        assert_eq!(mgr.payload_writes(), 3, "emptied dir: rewritten");
        assert_eq!(std::fs::read(&file).expect("read"), b"v1");
        mgr.setup(uid, &plans).expect("steady");
        assert_eq!(mgr.payload_writes(), 3, "steady state is still write-free");
        mgr.teardown(uid).expect("teardown");
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// R5 P2-7: the generation directory behind `..data` is removed while
    /// the `..data` symlink (and the volume dir inode, and the payload) stay
    /// the same: the dangling link is a cache miss and refresh rewrites
    /// every projected file (never left returning `ENOENT`).
    #[test]
    fn dangling_data_link_misses_the_reuse_cache() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-dangle-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        let uid = "pod-dangle";
        let plans = vec![payload_plan("cm", "v1")];
        mgr.setup(uid, &plans).expect("setup");
        mgr.setup(uid, &plans).expect("steady");
        assert_eq!(mgr.payload_writes(), 1);
        let vol = root.join("pods").join(uid).join("volumes").join("cm");
        let file = vol.join("key");
        assert_eq!(std::fs::read(&file).expect("read"), b"v1");
        let link = vol.join(rk_projected::DATA_DIR_NAME);
        let target = std::fs::read_link(&link).expect("..data is a symlink");
        let generation = vol.join(&target);
        assert!(generation.is_dir(), "{}", generation.display());
        let vol_ino = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(&vol).expect("stat").ino()
        };
        // Remove the generation directory behind `..data`.
        std::fs::remove_dir_all(&generation).expect("rm generation");
        assert!(
            std::fs::symlink_metadata(&link).is_ok(),
            "..data still exists (dangling)"
        );
        assert!(std::fs::read(&file).is_err(), "projected file is ENOENT");
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(std::fs::metadata(&vol).expect("stat").ino(), vol_ino);
        }
        mgr.setup(uid, &plans).expect("refresh");
        assert_eq!(mgr.payload_writes(), 2, "dangling ..data: rewritten");
        assert_eq!(std::fs::read(&file).expect("read"), b"v1");
        mgr.setup(uid, &plans).expect("steady");
        assert_eq!(mgr.payload_writes(), 2, "steady state is still write-free");
        mgr.teardown(uid).expect("teardown");
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// R7 P2-7: `..data` retargeted to an ordinary directory name (`oops`)
    /// is a reuse-cache miss, and the refresh **heals** it (the writer
    /// stages a fresh generation and swaps `..data` back) instead of failing
    /// every refresh forever; the foreign directory is left alone.
    #[test]
    fn data_link_retargeted_to_an_ordinary_dir_is_healed_on_refresh() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-oops-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        let uid = "pod-oops";
        let plans = vec![payload_plan("cm", "v1")];
        mgr.setup(uid, &plans).expect("setup");
        assert_eq!(mgr.payload_writes(), 1);
        let vol = root.join("pods").join(uid).join("volumes").join("cm");
        let file = vol.join("key");
        let link = vol.join(rk_projected::DATA_DIR_NAME);
        std::fs::create_dir(vol.join("oops")).expect("mkdir oops");
        std::fs::remove_file(&link).expect("rm ..data");
        std::os::unix::fs::symlink("oops", &link).expect("retarget ..data");
        assert!(std::fs::read(&file).is_err(), "projected file is ENOENT");
        mgr.setup(uid, &plans).expect("refresh heals ..data");
        assert_eq!(mgr.payload_writes(), 2, "retargeted ..data: rewritten");
        assert_eq!(std::fs::read(&file).expect("read"), b"v1");
        let target = std::fs::read_link(&link).expect("..data is a symlink");
        assert!(
            rk_projected::is_generation_name(target.to_str().expect("utf-8")),
            "{target:?}"
        );
        assert!(vol.join("oops").is_dir(), "foreign dir never deleted");
        mgr.setup(uid, &plans).expect("steady");
        assert_eq!(mgr.payload_writes(), 2, "steady state is still write-free");
        mgr.teardown(uid).expect("teardown");
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// R5 P2-5: only a missing pods directory is "no pods"; any other
    /// listing failure is an error (so the orphan sweep stays pending).
    #[test]
    fn list_pods_propagates_real_io_errors() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-lspods-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        assert_eq!(
            mgr.list_pods().expect("missing = empty"),
            Vec::<String>::new()
        );
        mgr.setup("pod-a", &[payload_plan("cm", "v1")])
            .expect("setup");
        assert_eq!(mgr.list_pods().expect("ls"), vec!["pod-a".to_owned()]);
        mgr.teardown("pod-a").expect("teardown");
        // A non-directory in place of the pods directory: ENOTDIR.
        let _c = std::fs::remove_dir_all(root.join("pods")).is_err();
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("pods"), b"").expect("file");
        let e = mgr.list_pods().expect_err("ENOTDIR is not 'no pods'");
        assert_eq!(e.kind(), ErrorKind::Volume);
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// R4 P2-5: teardown takes the per-pod stripe **before** opening the
    /// `volumes` parent: a parent that did not exist yet when teardown was
    /// called but was created (with a volume in it) by a setup holding the
    /// stripe is still enumerated and removed — never skipped on a stale,
    /// unlocked `ENOENT`.
    #[test]
    fn teardown_opens_the_volumes_parent_only_under_the_stripe() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-tdo-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = std::sync::Arc::new(HostVolumeManager::new(&root, false));
        let uid = "pod-late-parent";
        std::fs::create_dir_all(root.join("pods")).expect("pods root");
        assert!(!root.join("pods").join(uid).exists());
        // A concurrent setup holds the stripe ...
        let held = mgr.stripe(uid);
        let m2 = std::sync::Arc::clone(&mgr);
        let t = std::thread::spawn(move || m2.teardown_counted(uid));
        std::thread::sleep(Duration::from_millis(200));
        // ... and creates the parent and a volume before releasing it.
        std::fs::create_dir_all(root.join("pods").join(uid).join("volumes/late"))
            .expect("late parent + volume");
        drop(held);
        let seen = t.join().expect("join").expect("teardown");
        assert_eq!(seen, 1, "the parent is opened under the stripe");
        assert!(
            !root.join("pods").join(uid).exists(),
            "pod directory removed"
        );
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// R3 volume locking: teardown enumerates the pod's volume directory
    /// **inside** the stripe, so a volume that a concurrent setup created
    /// while teardown waited for the stripe is still seen (and unmounted)
    /// before the pod directory is removed.
    #[test]
    fn teardown_enumerates_volumes_inside_the_stripe() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-td-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = std::sync::Arc::new(HostVolumeManager::new(&root, false));
        let uid = "pod-teardown";
        mgr.setup(uid, &[payload_plan("a", "1")]).expect("setup");
        let held = mgr.stripe(uid);
        let m2 = std::sync::Arc::clone(&mgr);
        let t = std::thread::spawn(move || m2.teardown_counted(uid));
        // Let teardown do all its pre-lock work and block on the stripe.
        std::thread::sleep(Duration::from_millis(200));
        // A setup that won the stripe first adds a volume meanwhile.
        std::fs::create_dir_all(root.join("pods").join(uid).join("volumes/late"))
            .expect("late volume");
        drop(held);
        let seen = t.join().expect("join").expect("teardown");
        assert_eq!(seen, 2, "the late volume is enumerated under the stripe");
        assert!(!root.join("pods").join(uid).exists());
        // Fingerprints are forgotten: a re-setup rematerialises.
        let before = mgr.payload_writes();
        mgr.setup(uid, &[payload_plan("a", "1")]).expect("setup");
        assert_eq!(mgr.payload_writes(), before + 1);
        mgr.teardown(uid).expect("teardown");
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    #[test]
    fn referenced_includes_ephemeral_container_env_and_env_from() {
        let mut pod = v1::Pod::default();
        pod.spec.containers = Some(vec![v1::Container {
            name: "app".to_owned(),
            ..v1::Container::default()
        }]);
        pod.spec.ephemeral_containers = vec![v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                name: "debugger".to_owned(),
                image: "busybox:latest".to_owned(),
                env: vec![
                    v1::EnvVar {
                        name: "FROM_CM".to_owned(),
                        value_from: Some(Box::new(v1::EnvVarSource {
                            config_map_key_ref: Some(Box::new(v1::ConfigMapKeySelector {
                                local_object_reference: v1::LocalObjectReference {
                                    name: "eph-only-cm".to_owned(),
                                },
                                key: "k".to_owned(),
                                optional: Some(false),
                            })),
                            ..v1::EnvVarSource::default()
                        })),
                        ..v1::EnvVar::default()
                    },
                    v1::EnvVar {
                        name: "FROM_SEC".to_owned(),
                        value_from: Some(Box::new(v1::EnvVarSource {
                            secret_key_ref: Some(Box::new(v1::SecretKeySelector {
                                local_object_reference: v1::LocalObjectReference {
                                    name: "eph-only-sec-key".to_owned(),
                                },
                                key: "s".to_owned(),
                                optional: Some(false),
                            })),
                            ..v1::EnvVarSource::default()
                        })),
                        ..v1::EnvVar::default()
                    },
                ],
                env_from: vec![
                    v1::EnvFromSource {
                        config_map_ref: Some(Box::new(v1::ConfigMapEnvSource {
                            local_object_reference: v1::LocalObjectReference {
                                name: "eph-only-cm-from".to_owned(),
                            },
                            optional: Some(false),
                        })),
                        ..v1::EnvFromSource::default()
                    },
                    v1::EnvFromSource {
                        secret_ref: Some(Box::new(v1::SecretEnvSource {
                            local_object_reference: v1::LocalObjectReference {
                                name: "eph-only-sec-from".to_owned(),
                            },
                            optional: Some(false),
                        })),
                        ..v1::EnvFromSource::default()
                    },
                ],
                ..v1::EphemeralContainerCommon::default()
            },
            target_container_name: "app".to_owned(),
        }];
        let (cms, secrets, _tokens) = referenced(&pod);
        assert!(cms.contains("eph-only-cm"), "cms={cms:?}");
        assert!(cms.contains("eph-only-cm-from"), "cms={cms:?}");
        assert!(secrets.contains("eph-only-sec-key"), "secrets={secrets:?}");
        assert!(secrets.contains("eph-only-sec-from"), "secrets={secrets:?}");
    }
}

#[cfg(test)]
mod managed_tests {
    use super::*;

    /// Env var that turns [`kubelet_dirs_keep_exact_modes_under_any_umask`]
    /// into its child half, carrying the octal umask to apply (the umask is
    /// process-wide, so each runs alone in a re-executed test binary and
    /// never races other tests' file modes).
    const UMASK_CHILD_ENV: &str = "RK_KUBELET_UMASK_CHILD";
    const UMASK_CHILD_OK: &str = "rk-kubelet-umask-child-ok";
    /// Permissive (group-writable), group-only and owner-only service umasks.
    const UMASKS: [u32; 3] = [0o002, 0o027, 0o077];

    /// F-082 / F-107: every directory the kubelet creates gets its exact
    /// mode whatever the service umask — shared ones `0755` (never `0775`
    /// under `0002`, `0750` under `0027` or `0700` under `0077`), private
    /// ones `0700`, the image-volume base `0555` — checked per created
    /// component in one child process per umask; a pre-existing directory
    /// is never re-moded. The child always builds a real fixture: it can
    /// only pass by checking modes.
    #[test]
    fn kubelet_dirs_keep_exact_modes_under_any_umask() {
        use std::os::unix::fs::PermissionsExt as _;
        let Some(umask) = std::env::var(UMASK_CHILD_ENV)
            .ok()
            .and_then(|v| u32::from_str_radix(&v, 8).ok())
        else {
            for umask in UMASKS {
                let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
                    .args([
                        "volumes::managed_tests::kubelet_dirs_keep_exact_modes_under_any_umask",
                        "--exact",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(UMASK_CHILD_ENV, format!("{umask:04o}"))
                    .output()
                    .expect("run the umask child");
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(
                    out.status.success(),
                    "umask {umask:04o} child failed: {text}"
                );
                let token = format!("{UMASK_CHILD_OK} umask={umask:04o}");
                assert!(
                    text.contains(&token),
                    "umask {umask:04o} child never ran: {text}"
                );
            }
            return;
        };
        let _old =
            rk_mount::rustix::process::umask(rk_mount::rustix::fs::Mode::from_raw_mode(umask));
        let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o7777;
        let chmod = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "rk-kubelet-umask-{umask:04o}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir(&base).expect("fixture dir");
        chmod(&base, 0o755);
        // The umask is in effect.
        let plain = base.join("plain");
        std::fs::create_dir(&plain).expect("mkdir");
        assert_eq!(
            mode(&plain),
            0o777 & !umask,
            "umask {umask:04o} not in effect"
        );

        // `create_kubelet_dirs`: every new component exactly 0755.
        create_kubelet_dirs(&base.join("k/a/b")).expect("kubelet dirs");
        for c in ["k", "k/a", "k/a/b"] {
            assert_eq!(
                mode(&base.join(c)),
                KUBELET_DIR_MODE,
                "{c} under umask {umask:04o}"
            );
        }
        // A pre-existing directory keeps its mode; only the new child is set.
        let pre = base.join("pre");
        std::fs::create_dir(&pre).expect("mkdir");
        chmod(&pre, 0o711);
        create_kubelet_dirs(&pre.join("x")).expect("kubelet dirs");
        assert_eq!(mode(&pre), 0o711, "pre-existing dir re-moded");
        assert_eq!(mode(&pre.join("x")), KUBELET_DIR_MODE);

        // `ensure_child_dir`: the requested exact mode, shared and private.
        let parent = std::fs::File::open(&base).expect("open fixture");
        let _shared = ensure_child_dir(&parent, "shared", KUBELET_DIR_MODE).expect("shared");
        let _private = ensure_child_dir(&parent, "private", 0o700).expect("private");
        assert_eq!(
            mode(&base.join("shared")),
            KUBELET_DIR_MODE,
            "umask {umask:04o}"
        );
        assert_eq!(mode(&base.join("private")), 0o700, "umask {umask:04o}");

        // Image-volume base layer: exactly 0555.
        let _layer = crate::image_volume::open_image_volume_base(&parent).expect("base layer");
        assert_eq!(
            mode(&base.join(crate::image_volume::IMAGE_VOLUME_BASE_DIR)),
            0o555,
            "umask {umask:04o}"
        );

        // The manager's own pods root / pod dir / termination-log dir, and a
        // termination file that reads back through the private walk (only
        // where the host's temp dir ancestry is kubelet-trustworthy).
        if let Some(trusted) = crate::runtime::private_test_tmp("rk-kubelet-umask-mgr") {
            let root = trusted.join("root");
            let mgr = HostVolumeManager::new(&root, false);
            let (path, _handle) = mgr
                .create_termination_log("pod-u", "app.0")
                .expect("termination log")
                .expect("supported");
            let pods = root.join("pods");
            let pod = pods.join("pod-u");
            for d in [&root, &pods, &pod] {
                assert_eq!(
                    mode(d),
                    KUBELET_DIR_MODE,
                    "{} under umask {umask:04o}",
                    d.display()
                );
            }
            assert_eq!(
                mode(&pod.join("termination-log")),
                0o700,
                "termination-log dir"
            );
            assert_eq!(mode(&path), 0o666, "termination-message file");
            assert_eq!(
                mgr.read_termination_log(
                    "pod-u",
                    "app.0",
                    crate::termination::MAX_CONTAINER_TERMINATION_MESSAGE_LENGTH
                )
                .expect("readable"),
                Some(Vec::new())
            );
            let _cleanup = std::fs::remove_dir_all(&trusted).is_err();
        }
        let _cleanup = std::fs::remove_dir_all(&base).is_err();
        println!("{UMASK_CHILD_OK} umask={umask:04o}");
    }

    /// Astra R3 P1-6: only volumes the kubelet materialised itself are
    /// marked kubelet-managed; a `hostPath` volume is never — even when it
    /// names a directory beneath the kubelet's own root.
    #[test]
    fn host_path_mounts_are_never_kubelet_managed() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-managed-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let inside = root.join("hp-inside-root");
        let mgr = HostVolumeManager::new(&root, false);
        let plans = vec![
            VolumePlan {
                name: "scratch".to_owned(),
                kind: VolumeKind::EmptyDir {
                    memory: false,
                    size_limit: None,
                    mode: None,
                    fs_group: None,
                },
            },
            VolumePlan {
                name: "host".to_owned(),
                kind: VolumeKind::HostPath {
                    path: inside.to_string_lossy().into_owned(),
                    type_: "DirectoryOrCreate".to_owned(),
                    read_only: false,
                },
            },
        ];
        assert!(plans.first().is_some_and(VolumePlan::kubelet_managed));
        assert!(!plans.get(1).is_some_and(VolumePlan::kubelet_managed));
        let vols = mgr.setup("pod-m", &plans).expect("setup");
        assert_eq!(
            vols.managed.iter().map(String::as_str).collect::<Vec<_>>(),
            ["scratch"]
        );
        let mut c = v1::Container::default();
        for (name, path) in [("scratch", "/scratch"), ("host", "/host")] {
            c.volume_mounts.push(v1::VolumeMount {
                name: name.to_owned(),
                mount_path: path.to_owned(),
                ..v1::VolumeMount::default()
            });
        }
        let mounts = container_mounts(&c, &vols, &BTreeSet::new(), false, true, &|s| s.to_owned())
            .expect("mounts");
        let managed: Vec<(&str, bool)> = mounts
            .iter()
            .map(|m| (m.container_path.as_str(), m.kubelet_managed))
            .collect();
        assert_eq!(managed, [("/scratch", true), ("/host", false)]);
        assert!(
            mounts
                .iter()
                .any(|m| m.host_path.starts_with(&root) && !m.kubelet_managed),
            "a hostPath under the kubelet root stays unmanaged"
        );
        mgr.teardown("pod-m").expect("teardown");
        let _cleanup = std::fs::remove_dir_all(&root).is_err();
    }

    /// Termination-message files: created exclusively `0666` in a
    /// kubelet-private `0700` directory, pinned by the creating fd, and read
    /// back only while the name still names that very inode.
    #[test]
    fn termination_log_files_keep_their_created_identity() {
        use std::os::unix::fs::PermissionsExt as _;

        let Some(base) = crate::runtime::private_test_tmp("rk-kubelet-term") else {
            return;
        };
        let root = base.join("root");
        let mgr = HostVolumeManager::new(&root, false);
        let max = crate::termination::MAX_CONTAINER_TERMINATION_MESSAGE_LENGTH;
        assert_eq!(
            mgr.read_termination_log("pod-t", "app.0", max)
                .expect("none"),
            None
        );
        let (path, handle) = mgr
            .create_termination_log("pod-t", "app.0")
            .expect("create")
            .expect("supported");
        let dir = root.join("pods").join("pod-t").join("termination-log");
        assert_eq!(path, dir.join("app.0"));
        let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o7777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&path), 0o666);
        assert_eq!(
            crate::termination::ident_of(&handle).expect("ident"),
            crate::termination::ident_of(std::fs::File::open(&path).expect("open")).expect("ident")
        );
        assert_eq!(
            mgr.read_termination_log("pod-t", "app.0", max)
                .expect("empty"),
            Some(Vec::new())
        );
        std::fs::write(&path, b"OK").expect("container writes");
        assert_eq!(
            mgr.read_termination_log("pod-t", "app.0", max)
                .expect("read")
                .as_deref(),
            Some(&b"OK"[..])
        );
        // A replacement inode at the same name is refused, as is a symlink.
        std::fs::remove_file(&path).expect("unlink");
        std::fs::write(&path, b"planted").expect("plant");
        assert!(mgr.read_termination_log("pod-t", "app.0", max).is_err());
        std::fs::remove_file(&path).expect("unlink");
        std::os::unix::fs::symlink("/etc/hostname", &path).expect("symlink");
        assert!(mgr.read_termination_log("pod-t", "app.0", max).is_err());
        // A file without an identity record is unverifiable.
        std::fs::remove_file(&path).expect("unlink");
        std::fs::write(dir.join("app.1"), b"x").expect("plant");
        assert!(mgr.read_termination_log("pod-t", "app.1", max).is_err());
        // A fresh attempt replaces whatever is at its name.
        mgr.create_termination_log("pod-t", "app.1")
            .expect("recreate");
        assert_eq!(
            mgr.read_termination_log("pod-t", "app.1", max)
                .expect("fresh"),
            Some(Vec::new())
        );
        // An incarnation's source record round-trips and is dropped by the
        // next creation of its file.
        assert_eq!(
            mgr.read_termination_source("pod-t", "app.1").expect("none"),
            None
        );
        mgr.write_termination_source("pod-t", "app.1", b"rec")
            .expect("record");
        assert_eq!(
            mgr.read_termination_source("pod-t", "app.1")
                .expect("rec")
                .as_deref(),
            Some(&b"rec"[..])
        );
        mgr.create_termination_log("pod-t", "app.1")
            .expect("recreate");
        assert_eq!(
            mgr.read_termination_source("pod-t", "app.1")
                .expect("dropped"),
            None
        );
        for bad in ["../x.0", "app", "app.0.ident", "app.0.source", "app.0/x"] {
            assert!(
                mgr.write_termination_source("pod-t", bad, b"r").is_err(),
                "{bad}"
            );
            assert!(mgr.read_termination_source("pod-t", bad).is_err(), "{bad}");
            assert!(mgr.create_termination_log("pod-t", bad).is_err(), "{bad}");
            assert!(
                mgr.read_termination_log("pod-t", bad, max).is_err(),
                "{bad}"
            );
        }
        // A symlinked termination-log directory is refused.
        std::fs::create_dir_all(root.join("elsewhere")).expect("mkdir");
        std::fs::create_dir_all(root.join("pods").join("pod-s")).expect("mkdir");
        std::os::unix::fs::symlink(
            root.join("elsewhere"),
            root.join("pods").join("pod-s").join("termination-log"),
        )
        .expect("symlink");
        assert!(mgr.create_termination_log("pod-s", "app.0").is_err());
        assert!(!root.join("elsewhere").join("app.0").exists());
        drop(handle);
        mgr.teardown("pod-t").expect("teardown");
        assert!(!dir.exists());
        std::fs::remove_dir_all(&base).ok();
    }
}

#[cfg(test)]
mod shutdown_plan_tests {
    use super::*;
    use std::cell::RefCell;

    /// In-memory [`MountTable`]: the host paths currently mounted. Runs
    /// unprivileged everywhere, so every assertion below always executes.
    #[derive(Debug, Default)]
    struct FakeMounts(RefCell<BTreeSet<PathBuf>>);

    impl FakeMounts {
        fn mount(&self, path: PathBuf) {
            assert!(self.0.borrow_mut().insert(path), "never stacked");
        }

        fn mounted(&self, path: &Path) -> bool {
            self.0.borrow().contains(path)
        }

        fn is_empty(&self) -> bool {
            self.0.borrow().is_empty()
        }
    }

    impl MountTable for FakeMounts {
        fn is_mount_root(
            &self,
            _parent: &std::fs::File,
            _vol: &std::os::fd::OwnedFd,
            path: &Path,
        ) -> bool {
            self.mounted(path)
        }

        fn detach(
            &self,
            _vol: &std::os::fd::OwnedFd,
            path: &Path,
        ) -> core::result::Result<(), rk_mount::rustix::io::Errno> {
            if self.0.borrow_mut().remove(path) {
                Ok(())
            } else {
                Err(rk_mount::rustix::io::Errno::INVAL)
            }
        }
    }

    const TOKEN: &str = "kube-api-access-x7k2p";
    const SECRET: &str = "db-creds";
    const CACHE: &str = "cache";

    fn payload(plugin: &'static str, name: &str) -> VolumePlan {
        let mut payload = Payload::new();
        payload.insert(
            "token".to_owned(),
            rk_projected::FileProjection::new(b"jwt".to_vec(), 0o644),
        );
        VolumePlan {
            name: name.to_owned(),
            kind: VolumeKind::Payload {
                plugin,
                payload,
                memory: true,
                fs_group: None,
            },
        }
    }

    fn memory_empty_dir() -> VolumePlan {
        VolumePlan {
            name: CACHE.to_owned(),
            kind: VolumeKind::EmptyDir {
                memory: true,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        }
    }

    /// Astra R9 P1 #1/#2, R10 P1 #1: the shutdown-release planner is driven
    /// by kubelet metadata only: every combination of mode, mount state and
    /// recorded kind (an unknown mount is released, never kept).
    #[test]
    fn detach_decision_uses_kubelet_metadata_only() {
        use RecordedKind::{MemoryEmptyDir, Payload, Unknown};
        use TeardownMode::{PodDeletion, ShutdownRelease};
        for kind in [Payload, MemoryEmptyDir, Unknown] {
            assert!(detach_volume(PodDeletion, true, kind));
            assert!(!detach_volume(PodDeletion, false, kind));
            assert!(!detach_volume(ShutdownRelease, false, kind));
        }
        assert!(detach_volume(ShutdownRelease, true, Payload));
        assert!(detach_volume(ShutdownRelease, true, Unknown));
        assert!(!detach_volume(ShutdownRelease, true, MemoryEmptyDir));
    }

    /// Astra R9 P1 #1/#2 (unprivileged, never skipped): on orderly shutdown
    /// (a) a memory `emptyDir` with a workload-planted `..data` symlink stays
    /// mounted with its contents, (b) a Secret payload tmpfs whose first
    /// projection never published `..data` is unmounted, (c) the projected
    /// `kube-api-access-*` tmpfs is unmounted; pod deletion then unmounts
    /// everything and removes the pod directory (markers included).
    #[test]
    fn shutdown_release_plans_from_kubelet_markers_not_workload_data() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-plan-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        let uid = "pod-plan";
        let pod = root.join("pods").join(uid);
        let base = pod.join("volumes");
        let (token, secret, cache) = (base.join(TOKEN), base.join(SECRET), base.join(CACHE));
        let plans = vec![
            payload("projected", TOKEN),
            payload("secret", SECRET),
            memory_empty_dir(),
        ];
        mgr.setup(uid, &plans).expect("setup");

        // Kubelet-owned kind markers, outside `volumes/`.
        let markers = pod.join(PAYLOAD_MARKERS_DIR);
        let empty_dirs = pod.join(EMPTY_DIR_MARKERS_DIR);
        assert!(markers.join(TOKEN).is_file() && markers.join(SECRET).is_file());
        assert!(!markers.join(CACHE).exists(), "emptyDir is never payload");
        assert!(empty_dirs.join(CACHE).is_file(), "memory emptyDir marked");
        assert!(!empty_dirs.join(TOKEN).exists() && !empty_dirs.join(SECRET).exists());
        let none = BTreeSet::new();

        let fake = FakeMounts::default();
        for p in [&token, &secret, &cache] {
            fake.mount(p.clone());
        }
        // (a) The workload plants a `..data` link in its memory emptyDir.
        std::fs::create_dir(cache.join("..gen")).expect("workload dir");
        std::os::unix::fs::symlink("..gen", cache.join(rk_projected::DATA_DIR_NAME))
            .expect("workload ..data");
        std::fs::write(cache.join("state"), b"workload").expect("workload write");
        // (b) First projection failed: the tmpfs carries no `..data`.
        let data = secret.join(rk_projected::DATA_DIR_NAME);
        let generation = secret.join(std::fs::read_link(&data).expect("..data"));
        std::fs::remove_file(&data).expect("rm ..data");
        std::fs::remove_dir_all(&generation).expect("rm generation");
        // (c) The normal projected token keeps its `..data`.
        assert!(token.join(rk_projected::DATA_DIR_NAME).is_symlink());

        assert_eq!(
            mgr.release_memory_counted_with(&fake, uid, &none)
                .expect("release"),
            2
        );
        assert!(fake.mounted(&cache), "memory emptyDir stays mounted");
        assert!(!fake.mounted(&secret), "failed-projection Secret unmounted");
        assert!(!fake.mounted(&token), "kube-api-access-* unmounted");
        assert_eq!(
            std::fs::read(cache.join("state")).expect("kept"),
            b"workload"
        );
        assert!(cache.join(rk_projected::DATA_DIR_NAME).is_symlink());
        assert!(markers.join(TOKEN).is_file() && markers.join(SECRET).is_file());
        assert_eq!(
            mgr.release_memory_counted_with(&fake, uid, &none)
                .expect("idempotent"),
            0
        );
        assert!(fake.mounted(&cache));

        // A pod with only a memory emptyDir (no payload marker dir at all)
        // keeps it: its kubelet-owned emptyDir marker decides.
        let other = "pod-plan-cache-only";
        mgr.setup(other, &[memory_empty_dir()])
            .expect("setup other");
        let other_cache = root.join("pods").join(other).join("volumes").join(CACHE);
        fake.mount(other_cache.clone());
        assert_eq!(
            mgr.release_memory_counted_with(&fake, other, &none)
                .expect("release other"),
            0
        );
        assert!(fake.mounted(&other_cache));
        assert_eq!(
            mgr.teardown_counted_with(&fake, other)
                .expect("teardown other"),
            (1, 1)
        );

        // Pod deletion unmounts everything still mounted and removes the pod
        // directory with its markers.
        fake.mount(token);
        fake.mount(secret);
        assert_eq!(
            mgr.teardown_counted_with(&fake, uid).expect("teardown"),
            (3, 3)
        );
        assert!(fake.is_empty(), "nothing left mounted");
        assert!(!pod.exists(), "pod dir (and markers) removed");
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// Astra R11 P1 #1 & R12 Rule 5 (unprivileged, never skipped — `ENOTDIR`
    /// fails even as root): a kind-marker lookup error other than `ENOENT` is
    /// never read as "no marker". The first volume enumerated by `read_dir` is
    /// the memory `emptyDir` that triggers `ENOTDIR`, proving teardown keeps
    /// that mount AND continues to detach the later payload-marked Secret
    /// instead of returning early. Pod deletion is not blocked by the broken
    /// marker.
    #[test]
    fn shutdown_release_marker_lookup_error_keeps_mount_and_fails() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-mkerr-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        let uid = "pod-mkerr";
        let pod = root.join("pods").join(uid);
        let base = pod.join("volumes");
        // Pre-create both entries and inspect the kernel's actual `read_dir`
        // order so the `ENOTDIR`-triggering emptyDir is ALWAYS enumerated
        // BEFORE the Secret (never accidentally detached first).
        std::fs::create_dir_all(base.join(CACHE)).expect("mkdir cache");
        std::fs::create_dir_all(base.join(SECRET)).expect("mkdir secret");
        let mut names = std::fs::read_dir(&base)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned());
        let first_name = names.next().expect("first dir entry");
        let second_name = names.next().expect("second dir entry");
        assert!(names.next().is_none(), "expected exactly 2 volume entries");
        let (cache, secret) = (base.join(&first_name), base.join(&second_name));
        let first_empty_dir = VolumePlan {
            name: first_name.clone(),
            kind: VolumeKind::EmptyDir {
                memory: true,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        };
        mgr.setup(uid, &[first_empty_dir, payload("secret", &second_name)])
            .expect("setup");
        let first_after = std::fs::read_dir(&base)
            .expect("read_dir after setup")
            .next()
            .expect("first entry after setup")
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            first_after, first_name,
            "ENOTDIR emptyDir must remain the first enumerated entry"
        );
        // A regular file where `emptydir-volumes/` belongs: every marker
        // lookup beneath it fails with ENOTDIR.
        let empty_dirs = pod.join(EMPTY_DIR_MARKERS_DIR);
        assert!(
            empty_dirs.join(&first_name).is_file(),
            "memory emptyDir marked"
        );
        std::fs::remove_dir_all(&empty_dirs).expect("rm marker dir");
        std::fs::write(&empty_dirs, b"").expect("marker dir -> file");
        std::fs::write(cache.join("state"), b"workload").expect("workload write");

        let fake = FakeMounts::default();
        fake.mount(secret.clone());
        fake.mount(cache.clone());
        let none = BTreeSet::new();
        let e = mgr
            .release_memory_counted_with(&fake, uid, &none)
            .expect_err("ENOTDIR is not 'no marker'");
        assert_eq!(e.kind(), ErrorKind::Volume);
        assert!(e.to_string().contains(&first_name), "{e}");
        assert!(fake.mounted(&cache), "memory emptyDir NOT detached");
        assert!(
            !fake.mounted(&secret),
            "later payload-marked Secret released"
        );
        assert_eq!(
            std::fs::read(cache.join("state")).expect("kept"),
            b"workload"
        );
        // Still failing (never silently Ok) while the marker is unreadable.
        assert!(mgr.release_memory_counted_with(&fake, uid, &none).is_err());
        assert!(fake.mounted(&cache));

        // Pod deletion detaches every mount without classifying it.
        assert_eq!(
            mgr.teardown_counted_with(&fake, uid).expect("teardown"),
            (2, 1)
        );
        assert!(fake.is_empty(), "nothing left mounted");
        assert!(!pod.exists(), "pod dir (and markers) removed");
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// The trusted API pod spec: a Secret volume and a memory `emptyDir`.
    fn trusted_spec() -> v1::PodSpec {
        let vol = |name: &str, volume_source: v1::VolumeSource| v1::Volume {
            name: name.to_owned(),
            volume_source,
        };
        v1::PodSpec {
            volumes: vec![
                vol(
                    SECRET,
                    v1::VolumeSource {
                        secret: Some(Box::default()),
                        ..v1::VolumeSource::default()
                    },
                ),
                vol(
                    CACHE,
                    v1::VolumeSource {
                        empty_dir: Some(Box::new(v1::EmptyDirVolumeSource {
                            medium: "Memory".to_owned(),
                            ..v1::EmptyDirVolumeSource::default()
                        })),
                        ..v1::VolumeSource::default()
                    },
                ),
                vol(
                    "scratch",
                    v1::VolumeSource {
                        empty_dir: Some(Box::default()),
                        ..v1::VolumeSource::default()
                    },
                ),
            ],
            ..v1::PodSpec::default()
        }
    }

    /// The on-disk layout a pre-marker kubelet left behind when it crashed:
    /// a projected Secret (`..data` published) and a memory `emptyDir` with
    /// workload data, both "mounted", and NO kind marker directory at all.
    fn legacy_pod(fake: &FakeMounts, base: &Path) -> (PathBuf, PathBuf) {
        let (secret, cache) = (base.join(SECRET), base.join(CACHE));
        std::fs::create_dir_all(secret.join("..2026_12_06_00_00_00.1")).expect("legacy gen");
        std::fs::write(secret.join("..2026_12_06_00_00_00.1/token"), b"jwt").expect("secret");
        std::os::unix::fs::symlink(
            "..2026_12_06_00_00_00.1",
            secret.join(rk_projected::DATA_DIR_NAME),
        )
        .expect("legacy ..data");
        std::fs::create_dir_all(&cache).expect("legacy cache");
        std::fs::write(cache.join("state"), b"workload").expect("workload write");
        fake.mount(secret.clone());
        fake.mount(cache.clone());
        (secret, cache)
    }

    /// Astra R10 P1 #1 (crash upgrade): a kubelet that predates the kind
    /// markers crashed with a Secret tmpfs and a memory `emptyDir` mounted;
    /// the upgraded kubelet shuts down BEFORE any setup re-marked them. The
    /// unmarked Secret tmpfs is released (never leaked); the memory
    /// `emptyDir` is kept only because the trusted pod spec says so — with no
    /// trusted metadata at all, both unmarked mounts are released.
    #[test]
    fn crash_upgrade_unmarked_secret_tmpfs_released_trusted_empty_dir_kept() {
        let root = std::env::temp_dir().join(format!("rk-kubelet-upgrade-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        let fake = FakeMounts::default();

        let trusted = memory_empty_dir_names(&trusted_spec());
        assert_eq!(trusted, BTreeSet::from([CACHE.to_owned()]));

        let uid = "pod-upgrade";
        let pod = root.join("pods").join(uid);
        let (secret, cache) = legacy_pod(&fake, &pod.join("volumes"));
        assert!(!pod.join(PAYLOAD_MARKERS_DIR).exists());
        assert!(!pod.join(EMPTY_DIR_MARKERS_DIR).exists());
        assert_eq!(
            mgr.release_memory_counted_with(&fake, uid, &trusted)
                .expect("release"),
            1
        );
        assert!(!fake.mounted(&secret), "legacy Secret tmpfs unmounted");
        assert!(fake.mounted(&cache), "trusted memory emptyDir kept");
        assert_eq!(
            std::fs::read(cache.join("state")).expect("kept"),
            b"workload"
        );

        // No trusted emptyDir metadata at all: fail closed, release both.
        let blind = "pod-upgrade-blind";
        let (secret_b, cache_b) = legacy_pod(&fake, &root.join("pods").join(blind).join("volumes"));
        assert_eq!(
            mgr.release_memory_counted_with(&fake, blind, &BTreeSet::new())
                .expect("release blind"),
            2
        );
        assert!(!fake.mounted(&secret_b) && !fake.mounted(&cache_b));

        // A payload marker always wins, even over a (bogus) trusted listing.
        let marked = "pod-upgrade-marked";
        let marked_pod = root.join("pods").join(marked);
        let (secret_m, cache_m) = legacy_pod(&fake, &marked_pod.join("volumes"));
        std::fs::create_dir_all(marked_pod.join(PAYLOAD_MARKERS_DIR)).expect("marker dir");
        std::fs::write(marked_pod.join(PAYLOAD_MARKERS_DIR).join(SECRET), b"").expect("marker");
        let bogus = BTreeSet::from([SECRET.to_owned(), CACHE.to_owned()]);
        assert_eq!(
            mgr.release_memory_counted_with(&fake, marked, &bogus)
                .expect("release marked"),
            1
        );
        assert!(!fake.mounted(&secret_m) && fake.mounted(&cache_m));

        for uid in [uid, marked] {
            assert_eq!(
                mgr.teardown_counted_with(&fake, uid).expect("teardown"),
                (2, 1)
            );
        }
        assert_eq!(
            mgr.teardown_counted_with(&fake, blind)
                .expect("teardown blind"),
            (2, 0)
        );
        assert!(fake.is_empty(), "nothing left mounted");
        let _c = std::fs::remove_dir_all(&root).is_err();
    }

    /// Astra R10 P1 #2: a REAL first-projection failure. The Secret volume
    /// directory (the tmpfs root in production, adopted here on disk) holds a
    /// non-symlink `..data`, so the atomic writer fails before any `..data`
    /// link is ever published. The kubelet-owned payload marker must already
    /// exist at that point (written BEFORE the volume is mounted and
    /// projected — writing it after a successful projection fails this
    /// test), and the shutdown release detaches the mount.
    #[test]
    fn first_projection_failure_is_already_marked_and_released() {
        let root =
            std::env::temp_dir().join(format!("rk-kubelet-firstproj-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        let mgr = HostVolumeManager::new(&root, false);
        let uid = "pod-first-projection";
        let pod = root.join("pods").join(uid);
        let secret = pod.join("volumes").join(SECRET);
        std::fs::create_dir_all(&secret).expect("volume dir");
        let data = secret.join(rk_projected::DATA_DIR_NAME);
        std::fs::write(&data, b"not a symlink").expect("blocking ..data");

        let failed = mgr.setup(uid, &[payload("secret", SECRET)]);
        assert!(failed.is_err(), "first projection must fail");
        assert_eq!(mgr.payload_writes(), 0, "nothing was projected");
        assert!(!data.is_symlink(), "..data was never published");
        assert!(
            pod.join(PAYLOAD_MARKERS_DIR).join(SECRET).is_file(),
            "payload marker written BEFORE the projection failed"
        );

        // The (modelled) tmpfs mount of the failed volume is released on
        // shutdown, even with a trusted spec naming no Secret at all.
        let fake = FakeMounts::default();
        fake.mount(secret.clone());
        let trusted = BTreeSet::from([SECRET.to_owned()]);
        assert_eq!(
            mgr.release_memory_counted_with(&fake, uid, &trusted)
                .expect("release"),
            1
        );
        assert!(!fake.mounted(&secret), "failed-projection tmpfs unmounted");
        assert_eq!(
            mgr.teardown_counted_with(&fake, uid).expect("teardown"),
            (1, 0)
        );
        assert!(!pod.exists());
        let _c = std::fs::remove_dir_all(&root).is_err();
    }
}

#[cfg(test)]
mod shutdown_release_tests {
    use super::*;

    /// Set (to the scratch root) in the re-executed test inside `unshare -Urm`.
    const CHILD_ENV: &str = "RK_KUBELET_SHUTDOWN_RELEASE_ROOT";
    const TEST: &str = "volumes::shutdown_release_tests::\
                        shutdown_release_unmounts_projected_tokens_but_keeps_memory_empty_dirs";

    /// How many mounts `/proc/self/mountinfo` lists AT `path`.
    fn mounts_at(path: &Path) -> usize {
        let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        let want = path.to_str().expect("utf-8 scratch path");
        info.lines()
            .filter(|l| l.split(' ').nth(4) == Some(want))
            .count()
    }

    const TOKEN: &str = "kube-api-access-x7k2p";

    /// The projected token (tmpfs-backed when `token_memory`) and a
    /// `medium: Memory` `emptyDir`.
    fn plans(token_memory: bool) -> Vec<VolumePlan> {
        let mut payload = Payload::new();
        payload.insert(
            "token".to_owned(),
            rk_projected::FileProjection::new(b"jwt".to_vec(), 0o644),
        );
        vec![
            VolumePlan {
                name: TOKEN.to_owned(),
                kind: VolumeKind::Payload {
                    plugin: "projected",
                    payload,
                    memory: token_memory,
                    fs_group: None,
                },
            },
            VolumePlan {
                name: "cache".to_owned(),
                kind: VolumeKind::EmptyDir {
                    memory: true,
                    size_limit: None,
                    mode: None,
                    fs_group: None,
                },
            },
        ]
    }

    /// Runs as (mapped) root in a private user + mount namespace: real tmpfs.
    fn in_namespace(root: &Path) {
        let mgr = HostVolumeManager::new(root, true);
        let uid = "pod-same-uid";
        let base = root.join("pods").join(uid).join("volumes");
        let (token, cache) = (base.join(TOKEN), base.join("cache"));
        // Secret / token tmpfs require `noswap`, which unprivileged user
        // namespaces refuse: there the token tmpfs is mounted over the volume
        // directory first and setup projects into it (the same `..data`
        // payload mount the shutdown release sees).
        let real = match mgr.setup(uid, &plans(true)) {
            Ok(_) => true,
            Err(e) if e.to_string().contains("noswap") => {
                mgr.setup(uid, &plans(false)).expect("setup (disk token)");
                let vols = std::fs::File::open(&base).expect("volumes dir");
                let medium = rk_projected::EmptyDirMedium::Memory {
                    size_limit_bytes: None,
                };
                drop(rk_projected::setup_empty_dir(&vols, TOKEN, medium).expect("token tmpfs"));
                mgr.setup(uid, &plans(false))
                    .expect("setup into the token tmpfs");
                false
            }
            Err(e) => panic!("setup: {e}"),
        };
        let plans = plans(real);
        assert_eq!((mounts_at(&token), mounts_at(&cache)), (1, 1));
        assert!(token.join(rk_projected::DATA_DIR_NAME).is_symlink());
        std::fs::write(cache.join("state"), b"workload").expect("workload write");
        // The workload's own `..data` link never turns its emptyDir into a
        // payload volume (kubelet-owned markers decide).
        std::os::unix::fs::symlink("state", cache.join(rk_projected::DATA_DIR_NAME))
            .expect("workload ..data");

        // (a) Orderly shutdown: the projected token tmpfs is released, the
        // memory emptyDir keeps its mount and contents.
        let none = BTreeSet::new();
        assert_eq!(mgr.release_memory_volumes(uid, &none).expect("release"), 1);
        assert_eq!(mounts_at(&token), 0, "kube-api-access-* tmpfs unmounted");
        assert_eq!(mounts_at(&cache), 1, "memory emptyDir stays mounted");
        assert_eq!(
            std::fs::read(cache.join("state")).expect("kept"),
            b"workload"
        );
        assert_eq!(
            mgr.release_memory_volumes(uid, &none).expect("idempotent"),
            0
        );

        // Restart (a fresh manager, same pod UID): the token is re-projected,
        // the emptyDir tmpfs adopted (never stacked) with its contents.
        let restarted = HostVolumeManager::new(root, true);
        restarted.setup(uid, &plans).expect("setup after restart");
        assert_eq!(mounts_at(&token), usize::from(real));
        assert_eq!(std::fs::read(token.join("token")).expect("token"), b"jwt");
        assert_eq!(mounts_at(&cache), 1, "adopted, not stacked");
        assert_eq!(
            std::fs::read(cache.join("state")).expect("survived"),
            b"workload"
        );

        // (b) Pod deletion still unmounts everything and removes the pod dir.
        restarted.teardown(uid).expect("teardown");
        assert_eq!((mounts_at(&token), mounts_at(&cache)), (0, 0));
        assert!(!root.join("pods").join(uid).exists());
    }

    /// Rule 3: an orderly server restart keeps a pod's `medium: Memory`
    /// `emptyDir` (same UID: Kubernetes `emptyDir` lifetime) while the
    /// projected `kube-api-access-*` tmpfs is unmounted (Rule 6) and
    /// re-projected; pod deletion unmounts both. Re-executes itself under
    /// `unshare -Urm` for real tmpfs mounts; it FAILS (never passes vacuously)
    /// where that is unavailable, hence `#[ignore]` — the same planner is
    /// covered unprivileged by `shutdown_plan_tests`.
    #[test]
    fn clear_payloads_drops_heavy_maps_but_keeps_steady_state_metadata() {
        let mut s = VolumeSources::default();
        s.config_maps.insert(
            "cm".to_owned(),
            Some(config_map_data(v1::ConfigMap {
                data: Some(BTreeMap::from([("k".to_owned(), "v".to_owned())])),
                ..v1::ConfigMap::default()
            })),
        );
        s.secrets.insert(
            "sec".to_owned(),
            Some(secret_data(v1::Secret {
                string_data: Some(BTreeMap::from([("pw".to_owned(), "topsecret".to_owned())])),
                ..v1::Secret::default()
            })),
        );
        s.cluster_trust_bundles_by_name
            .insert("ctb".to_owned(), Some("PEM".to_owned()));
        s.cluster_trust_bundles_list = Some(vec![ClusterTrustBundleEntry::default()]);
        let tok_key = ("aud".to_owned(), 3600);
        s.tokens.insert(tok_key.clone(), b"jwt".to_vec());
        s.token_lifetimes.insert(
            tok_key.clone(),
            TokenLifetime {
                expires: SystemTime::UNIX_EPOCH + Duration::from_secs(3600),
                refresh_at: SystemTime::UNIX_EPOCH + Duration::from_secs(2880),
            },
        );
        s.claims
            .insert("pvc".to_owned(), ClaimSource::Pending("p".to_owned()));

        assert!(s.clear_payloads());
        assert!(s.config_maps.is_empty());
        assert!(s.secrets.is_empty());
        assert!(s.cluster_trust_bundles_by_name.is_empty());
        assert!(s.cluster_trust_bundles_list.is_none());
        assert!(!s.clear_payloads());
        assert_eq!(s.tokens.get(&tok_key).map(Vec::as_slice), Some(&b"jwt"[..]));
        assert!(s.next_token_refresh().is_some());
        assert!(s.claims.contains_key("pvc"));
    }

    #[test]
    #[ignore = "requires CAP_SYS_ADMIN / userns mount"]
    fn shutdown_release_unmounts_projected_tokens_but_keeps_memory_empty_dirs() {
        use std::process::{Command, Stdio};
        if let Some(root) = std::env::var_os(CHILD_ENV) {
            in_namespace(Path::new(&root));
            return;
        }
        let root = std::env::temp_dir().join(format!("rk-kubelet-shutrel-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        std::fs::create_dir_all(&root).expect("scratch root");
        // Unprivileged user namespaces may exist yet deny mounts (e.g. an
        // AppArmor userns restriction): probe an actual tmpfs mount.
        let probe = Command::new("unshare")
            .args(["-Urm", "mount", "-t", "tmpfs", "rk-probe"])
            .arg(&root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !probe.is_ok_and(|s| s.success()) {
            let _cleanup = std::fs::remove_dir_all(&root).is_err();
            panic!("no tmpfs mount in an unprivileged `unshare -Urm` (run where it is allowed)");
        }
        let out = Command::new("unshare")
            .args(["-Urm", "--"])
            .arg(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                TEST,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, &root)
            .output()
            .expect("spawn unshare");
        let _cleanup = std::fs::remove_dir_all(&root).is_err();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("1 passed"), "child ran the test: {stdout}");
    }
}

#[cfg(test)]
#[path = "volumes_legacy_path_tests.rs"]
mod legacy_kubelet_path_tests;

#[cfg(test)]
#[path = "volumes_cache_tests.rs"]
mod cache_tests;
