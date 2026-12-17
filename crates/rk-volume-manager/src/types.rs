//! Pod / volume identities and volume specs.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use rk_api_core::{
    CSIPersistentVolumeSource, CSIVolumeSource, ConfigMapVolumeSource, DownwardAPIVolumeSource,
    ProjectedVolumeSource, SecretVolumeSource, Volume,
};
use rk_csi_node::csi::{AccessModeKind, VolumeCapability};
pub use rk_mount::FsGroupChangePolicy;
use rk_projected::{EmptyDirMedium, HostPathType, Payload};

use crate::error::{Error, ErrorKind, Result};
use crate::paths::validate_component;

/// Pod UID (validated as a single path component).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PodUid(String);

impl PodUid {
    /// Validates `uid`.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidSpec`] if it is not a single path component.
    pub fn new(uid: impl Into<String>) -> Result<Self> {
        let uid = uid.into();
        validate_component("pod UID", &uid)?;
        Ok(Self(uid))
    }

    /// The UID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PodUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Upstream `UniqueVolumeName`: `kubernetes.io/csi/<driver>^<handle>` for
/// shareable CSI volumes, `<plugin>/<podUID>-<name>` for pod-scoped ones.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UniqueVolumeName(String);

impl UniqueVolumeName {
    /// Wraps a raw name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Shareable CSI volume key.
    #[must_use]
    pub fn csi(driver: &str, volume_handle: &str) -> Self {
        Self(format!("kubernetes.io/csi/{driver}^{volume_handle}"))
    }

    /// Pod-scoped key.
    #[must_use]
    pub fn pod_scoped(plugin: VolumePlugin, pod: &PodUid, name: &str) -> Self {
        Self(format!("{}/{}-{name}", plugin.name(), pod.as_str()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UniqueVolumeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Volume plugin (directory naming + behaviour).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VolumePlugin {
    /// `kubernetes.io/csi`.
    Csi,
    /// `kubernetes.io/empty-dir`.
    EmptyDir,
    /// `kubernetes.io/configmap`.
    ConfigMap,
    /// `kubernetes.io/secret`.
    Secret,
    /// `kubernetes.io/downward-api`.
    DownwardApi,
    /// `kubernetes.io/projected`.
    Projected,
    /// `kubernetes.io/host-path`.
    HostPath,
}

impl VolumePlugin {
    /// Every plugin that owns a per-pod volume directory.
    pub const WITH_POD_DIR: [Self; 6] = [
        Self::Csi,
        Self::EmptyDir,
        Self::ConfigMap,
        Self::Secret,
        Self::DownwardApi,
        Self::Projected,
    ];

    /// Upstream plugin name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Csi => "kubernetes.io/csi",
            Self::EmptyDir => "kubernetes.io/empty-dir",
            Self::ConfigMap => "kubernetes.io/configmap",
            Self::Secret => "kubernetes.io/secret",
            Self::DownwardApi => "kubernetes.io/downward-api",
            Self::Projected => "kubernetes.io/projected",
            Self::HostPath => "kubernetes.io/host-path",
        }
    }

    /// Escaped directory name (`/` → `~`).
    #[must_use]
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Csi => "kubernetes.io~csi",
            Self::EmptyDir => "kubernetes.io~empty-dir",
            Self::ConfigMap => "kubernetes.io~configmap",
            Self::Secret => "kubernetes.io~secret",
            Self::DownwardApi => "kubernetes.io~downward-api",
            Self::Projected => "kubernetes.io~projected",
            Self::HostPath => "kubernetes.io~host-path",
        }
    }

    /// Inverse of [`Self::dir_name`].
    #[must_use]
    pub fn from_dir_name(name: &str) -> Option<Self> {
        Self::WITH_POD_DIR
            .into_iter()
            .chain([Self::HostPath])
            .find(|p| p.dir_name() == name)
    }

    /// Whether the plugin stores data in a per-pod directory.
    #[must_use]
    pub fn has_pod_dir(self) -> bool {
        self != Self::HostPath
    }
}

/// `CSIDriver.spec.fsGroupPolicy`: whether the kubelet applies `fsGroup`
/// ownership itself when the driver does not take `VOLUME_MOUNT_GROUP`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FsGroupPolicy {
    /// `None`: never change ownership.
    None,
    /// `File`: always apply `fsGroup`.
    File,
    /// `ReadWriteOnceWithFSType` (default): only with an explicit `fsType`
    /// and a single-node-writer access mode (inline volumes always qualify).
    #[default]
    ReadWriteOnceWithFsType,
    /// Upstream `pkg/volume/local` semantics (an adopted `local` PV served
    /// by the built-in driver): ownership is applied only by the **first**
    /// writable publication of the volume on this node. While any other
    /// pod holds a publication of it (live, or recovered from its on-disk
    /// journal after a restart; the global stage does not count), a new
    /// publication never walks the shared backing tree.
    LocalVolume,
}

/// Outcome of [`crate::VolumeManager::expand_pod_volume`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeExpansion {
    /// `NodeExpandVolume` succeeded.
    Expanded {
        /// Size the driver reported (`None`: CSI `capacity_bytes == 0`,
        /// i.e. not reported; e.g. `seaweedfs-csi-driver`).
        capacity_bytes: Option<u64>,
    },
    /// The driver does not advertise the node `EXPAND_VOLUME` capability:
    /// no RPC was made (upstream `OperationNotSupportedError`).
    NotSupported,
}

/// A CSI volume (PV-backed or inline ephemeral).
///
/// One instance is kept *per consuming pod* (in [`crate::DesiredMount`]):
/// the publish-time settings (`read_only`, `publish_context`,
/// `publish_secrets`, `access_mode`, `mount_flags`, ...) of one pod never
/// overwrite another pod's, while the single global stage of the
/// `(driver, volume_handle)` uses the latest spec.
///
/// `Debug` never prints `stage_secrets` / `publish_secrets` (only their
/// lengths) nor projected tokens, so a spec can be formatted into errors
/// or logs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CsiVolumeSpec {
    /// Driver name.
    pub driver: String,
    /// Volume handle (`volume_id` in CSI calls).
    pub volume_handle: String,
    /// Backing PV name (`None` for inline volumes).
    pub pv_name: Option<String>,
    /// Backing PV UID (`None` when unknown or for inline volumes).
    pub pv_uid: Option<String>,
    /// Publish read-only.
    pub read_only: bool,
    /// Filesystem type (empty: driver default).
    pub fs_type: String,
    /// Extra mount options (`PV.spec.mountOptions`).
    pub mount_flags: Vec<String>,
    /// Raw block (`volumeMode: Block`) instead of a filesystem.
    pub block: bool,
    /// CSI access mode.
    pub access_mode: Option<AccessModeKind>,
    /// `volumeAttributes` (PV-level attributes passed to both `NodeStageVolume`
    /// and `NodePublishVolume`).
    pub volume_attributes: BTreeMap<String, String>,
    /// Per-pod `NodePublishVolume`-only context overrides (`podInfoOnMount`,
    /// `csi.storage.k8s.io/ephemeral`, `csi.storage.k8s.io/serviceAccount.tokens`).
    /// Never forwarded to global `NodeStageVolume`.
    pub publish_attributes: BTreeMap<String, String>,
    /// `VolumeAttachment.status.attachmentMetadata`.
    pub publish_context: BTreeMap<String, String>,
    /// Resolved `nodeStageSecretRef`.
    pub stage_secrets: BTreeMap<String, String>,
    /// Resolved `nodePublishSecretRef`.
    pub publish_secrets: BTreeMap<String, String>,
    /// Inline (`Ephemeral` lifecycle): pod-scoped, never staged.
    pub ephemeral: bool,
    /// `CSIDriver.spec.fsGroupPolicy`.
    pub fs_group_policy: FsGroupPolicy,
    /// Whether the PV's full `accessModes` list contains `ReadWriteOnce` or
    /// `ReadWriteOncePod` (upstream `hasReadWriteOnce`), which decides
    /// `ReadWriteOnceWithFSType` eligibility independently of the single
    /// CSI capability [`Self::access_mode`] sent to the driver. `None`
    /// (not known): [`Self::access_mode`] decides.
    pub pv_access_modes_rwo: Option<bool>,
    /// `CSIDriver.spec.requiresRepublish`: a live publication is published
    /// again (idempotent `NodePublishVolume` with the current secrets,
    /// publish attributes and publish context) whenever the kubelet
    /// re-processes its pod (upstream `csiPlugin.RequiresRemount` +
    /// `MarkRemountRequired`), on each refresh generation, or whenever the
    /// desired publish spec changes, while it keeps counting as mounted.
    pub requires_republish: bool,
    /// Monotonic refresh generation for `requiresRepublish` drivers so periodic
    /// refreshes trigger exactly one `NodePublishVolume` even when attributes
    /// and tokens are unchanged.
    pub republish_generation: u64,
    /// Whether the volume is attachable (`CSIDriver.spec.attachRequired`
    /// is not `false`), as the backend resolved it right before a stage
    /// (`None`: not known). An attachable volume is staged only once a
    /// node status update reporting it in use has succeeded (rc17 audit2
    /// r10 (A), upstream `waitForVolumeAttach` / `ReportedInUse`).
    pub attachable: Option<bool>,
}

/// Attributes with the projected service account tokens redacted.
struct RedactedAttrs<'a>(&'a BTreeMap<String, String>);

impl fmt::Debug for RedactedAttrs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut m = f.debug_map();
        for (k, v) in self.0 {
            if k == "csi.storage.k8s.io/serviceAccount.tokens" {
                m.entry(k, &"[REDACTED]");
            } else {
                m.entry(k, v);
            }
        }
        m.finish()
    }
}

impl fmt::Debug for CsiVolumeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CsiVolumeSpec")
            .field("driver", &self.driver)
            .field("volume_handle", &self.volume_handle)
            .field("pv_name", &self.pv_name)
            .field("pv_uid", &self.pv_uid)
            .field("read_only", &self.read_only)
            .field("fs_type", &self.fs_type)
            .field("mount_flags", &self.mount_flags)
            .field("block", &self.block)
            .field("access_mode", &self.access_mode)
            .field("volume_attributes", &RedactedAttrs(&self.volume_attributes))
            .field(
                "publish_attributes",
                &RedactedAttrs(&self.publish_attributes),
            )
            .field("publish_context", &self.publish_context)
            .field("stage_secrets_len", &self.stage_secrets.len())
            .field("publish_secrets_len", &self.publish_secrets.len())
            .field("ephemeral", &self.ephemeral)
            .field("fs_group_policy", &self.fs_group_policy)
            .field("pv_access_modes_rwo", &self.pv_access_modes_rwo)
            .field("requires_republish", &self.requires_republish)
            .field("republish_generation", &self.republish_generation)
            .field("attachable", &self.attachable)
            .finish()
    }
}

pub(crate) fn inline_handle(pod: &PodUid, name: &str) -> String {
    format!(
        "csi-{}",
        crate::paths::sha256_hex(format!("{}{name}", pod.as_str()).as_bytes())
    )
}

impl CsiVolumeSpec {
    /// A spec from a bound PV's `spec.csi` (`access_mode` from the PV/PVC).
    #[must_use]
    pub fn from_persistent_volume(
        pv_name: &str,
        src: &CSIPersistentVolumeSource,
        access_mode: AccessModeKind,
        mount_options: &[String],
        claim_read_only: bool,
    ) -> Self {
        Self {
            driver: src.driver.clone(),
            volume_handle: src.volume_handle.clone(),
            pv_name: Some(pv_name.to_owned()),
            read_only: src.read_only || claim_read_only,
            fs_type: src.fs_type.clone(),
            mount_flags: mount_options.to_vec(),
            block: false,
            access_mode: Some(access_mode),
            volume_attributes: src.volume_attributes.clone().unwrap_or_default(),
            ..Self::default()
        }
    }

    /// An inline ephemeral CSI volume (`pod.spec.volumes[].csi`). The handle
    /// is `csi-<sha256(podUID + volumeName)>` like upstream.
    #[must_use]
    pub fn from_inline(src: &CSIVolumeSource, pod: &PodUid, volume_name: &str) -> Self {
        let publish_attributes =
            BTreeMap::from([("csi.storage.k8s.io/ephemeral".to_owned(), "true".to_owned())]);
        Self {
            driver: src.driver.clone(),
            volume_handle: inline_handle(pod, volume_name),
            pv_name: None,
            read_only: src.read_only.unwrap_or(false),
            fs_type: src.fs_type.clone().unwrap_or_default(),
            access_mode: Some(AccessModeKind::SingleNodeWriter),
            volume_attributes: src.volume_attributes.clone().unwrap_or_default(),
            publish_attributes,
            ephemeral: true,
            ..Self::default()
        }
    }

    /// CSI `VolumeCapability` (`volume_mount_group` = `fsGroup` when the
    /// driver advertises `VOLUME_MOUNT_GROUP`).
    #[must_use]
    pub fn capability(&self, mount_group: Option<u32>) -> VolumeCapability {
        let mode = self.access_mode.unwrap_or(AccessModeKind::SingleNodeWriter);
        if self.block {
            return VolumeCapability::block(mode);
        }
        let mut cap = VolumeCapability::mount(&self.fs_type, self.mount_flags.clone(), mode);
        if let (Some(gid), Some(m)) = (mount_group, cap.as_mount_mut()) {
            m.volume_mount_group = gid.to_string();
        }
        cap
    }

    /// The `fsGroup` the kubelet must apply itself after `NodePublishVolume`
    /// (upstream `supportsFSGroup`): none when the driver took it via
    /// `VOLUME_MOUNT_GROUP`, for raw block, or when the [`FsGroupPolicy`]
    /// excludes this volume (`ReadWriteOnceWithFSType` needs an `fsType`
    /// and `ReadWriteOnce` / `ReadWriteOncePod` anywhere in the PV's
    /// `accessModes` ([`Self::pv_access_modes_rwo`]), whatever their order;
    /// a PV with only RWX / ROX modes is skipped).
    /// Read-only publications are never chowned / chmodded locally (upstream
    /// `supportsFSGroup`): the target is mounted `ro`, so it would only fail
    /// with `EROFS` and retry forever. [`FsGroupPolicy::LocalVolume`] is
    /// eligible here; the manager additionally skips it while the volume is
    /// shared.
    #[must_use]
    pub fn local_fs_group(&self, fs_group: Option<u32>, driver_mount_group: bool) -> Option<u32> {
        let gid = fs_group?;
        if driver_mount_group || self.block || self.read_only {
            return None;
        }
        match self.fs_group_policy {
            FsGroupPolicy::None => None,
            FsGroupPolicy::File | FsGroupPolicy::LocalVolume => Some(gid),
            FsGroupPolicy::ReadWriteOnceWithFsType => {
                if self.fs_type.is_empty() {
                    return None;
                }
                let rwo = self.ephemeral
                    || self.pv_access_modes_rwo.unwrap_or(matches!(
                        self.access_mode,
                        Some(
                            AccessModeKind::SingleNodeWriter
                                | AccessModeKind::SingleNodeSingleWriter
                                | AccessModeKind::SingleNodeMultiWriter
                        )
                    ));
                rwo.then_some(gid)
            }
        }
    }
}

/// Payload-style (`..data`) volume content, already resolved by the caller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PayloadSpec {
    /// Files to project.
    pub payload: Payload,
    /// Back with a pod-scoped tmpfs (Secrets, SA tokens).
    pub memory_backed: bool,
}

/// What to mount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VolumeSpec {
    /// `emptyDir`.
    EmptyDir {
        /// Disk or memory.
        medium: EmptyDirMedium,
    },
    /// `hostPath` (validated / created; bound directly from the host).
    HostPath {
        /// Absolute host path.
        path: String,
        /// Type check.
        host_path_type: HostPathType,
    },
    /// `configMap`.
    ConfigMap(PayloadSpec),
    /// `secret`.
    Secret(PayloadSpec),
    /// `downwardAPI`.
    DownwardApi(PayloadSpec),
    /// `projected`.
    Projected(PayloadSpec),
    /// CSI (PVC-bound or inline). Boxed so `VolumeSpec` stays small (`<= 64 B`)
    /// for every built-in volume variant.
    Csi(Box<CsiVolumeSpec>),
}

const _: () = assert!(core::mem::size_of::<VolumeSpec>() <= 64);

impl VolumeSpec {
    /// Plugin.
    #[must_use]
    pub fn plugin(&self) -> VolumePlugin {
        match self {
            Self::EmptyDir { .. } => VolumePlugin::EmptyDir,
            Self::HostPath { .. } => VolumePlugin::HostPath,
            Self::ConfigMap(_) => VolumePlugin::ConfigMap,
            Self::Secret(_) => VolumePlugin::Secret,
            Self::DownwardApi(_) => VolumePlugin::DownwardApi,
            Self::Projected(_) => VolumePlugin::Projected,
            Self::Csi(_) => VolumePlugin::Csi,
        }
    }

    /// The CSI spec, if any.
    #[must_use]
    pub fn as_csi(&self) -> Option<&CsiVolumeSpec> {
        match self {
            Self::Csi(c) => Some(c),
            _ => None,
        }
    }

    /// Unique name for this volume mounted as `spec_name` by `pod`.
    #[must_use]
    pub fn unique_name(&self, pod: &PodUid, spec_name: &str) -> UniqueVolumeName {
        match self {
            Self::Csi(c) if !c.ephemeral => UniqueVolumeName::csi(&c.driver, &c.volume_handle),
            other => UniqueVolumeName::pod_scoped(other.plugin(), pod, spec_name),
        }
    }

    /// Durable on-disk directory name under
    /// `pods/<uid>/volumes/<plugin>/` (upstream `spec.Name()`): the PV name
    /// for PV-backed CSI volumes, the pod's volume name (`alias`) otherwise.
    /// A pod mounting PV `pvc-123` as `data` therefore publishes at
    /// `kubernetes.io~csi/pvc-123/mount`, exactly like stock kubelet.
    #[must_use]
    pub fn dir_name<'a>(&'a self, alias: &'a str) -> &'a str {
        match self {
            Self::Csi(c) if !c.ephemeral => c.pv_name.as_deref().unwrap_or(alias),
            _ => alias,
        }
    }
}

/// One volume a pod wants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodVolume {
    /// `pod.spec.volumes[].name`.
    pub name: String,
    /// Resolved spec.
    pub spec: Arc<VolumeSpec>,
}

impl PodVolume {
    /// Convenience constructor.
    #[must_use]
    pub fn new(name: impl Into<String>, spec: VolumeSpec) -> Self {
        Self {
            name: name.into(),
            spec: Arc::new(spec),
        }
    }
}

/// Whether the pod's containers may be using its volumes right now, as the
/// kubelet observed the runtime (rc17 audit2 RC16FC-05-I): decides an
/// ambiguous `pending` publication found live at startup that predates
/// `rkOwnershipOwed` (an rc16 republish interrupted mid-way, or an rc16
/// first bind).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RuntimeUse {
    /// Not known (no runtime answer): an ambiguous publication holds.
    #[default]
    Unknown,
    /// The pod's sandbox runs: its existing ownership is kept (no walk).
    InUse,
    /// No sandbox of the pod exists: nothing can use the volume yet, so a
    /// first bind's owed ownership is applied.
    NotInUse,
}

/// A pod's volume requirements (the DSW populator's input).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodVolumes {
    /// Pod UID.
    pub uid: PodUid,
    /// Namespace (diagnostics, CSI `podInfoOnMount`).
    pub namespace: String,
    /// Name (diagnostics, CSI `podInfoOnMount`).
    pub name: String,
    /// `securityContext.fsGroup`.
    pub fs_group: Option<u32>,
    /// `securityContext.fsGroupChangePolicy` for the ownership change the
    /// kubelet applies itself (upstream `SetVolumeOwnership`).
    pub fs_group_change_policy: FsGroupChangePolicy,
    /// Whether the pod's containers may be using its volumes
    /// ([`RuntimeUse`]).
    pub runtime_use: RuntimeUse,
    /// Volumes.
    pub volumes: Vec<PodVolume>,
}

impl PodVolumes {
    /// A pod with no volumes yet.
    #[must_use]
    pub fn new(uid: PodUid, namespace: &str, name: &str) -> Self {
        Self {
            uid,
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            fs_group: None,
            fs_group_change_policy: FsGroupChangePolicy::Always,
            runtime_use: RuntimeUse::Unknown,
            volumes: Vec::new(),
        }
    }

    /// Adds a volume (builder style).
    #[must_use]
    pub fn with_volume(mut self, name: &str, spec: VolumeSpec) -> Self {
        self.volumes.push(PodVolume::new(name, spec));
        self
    }
}

/// Classification of a core `v1.Volume` for the DSW populator.
#[derive(Debug)]
pub enum CoreVolume<'a> {
    /// Fully specified without API lookups (`emptyDir`, `hostPath`, inline CSI).
    Ready(Box<VolumeSpec>),
    /// Needs PVC → PV resolution, then [`CsiVolumeSpec::from_persistent_volume`].
    PersistentVolumeClaim {
        /// Claim name.
        claim_name: &'a str,
        /// `readOnly`.
        read_only: bool,
    },
    /// Generic ephemeral volume: claim `<podName>-<volumeName>`.
    GenericEphemeral,
    /// Needs the ConfigMap ([`rk_projected::configmap_payload`]).
    ConfigMap(&'a ConfigMapVolumeSource),
    /// Needs the Secret ([`rk_projected::secret_payload`]).
    Secret(&'a SecretVolumeSource),
    /// Needs pod metadata ([`rk_projected::downward_api_payload`]).
    DownwardApi(&'a DownwardAPIVolumeSource),
    /// Needs its sources ([`rk_projected::projected_payload`]).
    Projected(&'a ProjectedVolumeSource),
}

/// Classifies `volume`. Unknown / in-tree-removed volume types are an
/// explicit error, never a silent empty directory.
///
/// # Errors
/// [`ErrorKind::InvalidSpec`] for malformed sources and
/// [`ErrorKind::Unsupported`] for unsupported types.
pub fn classify_core_volume<'a>(pod: &PodUid, volume: &'a Volume) -> Result<CoreVolume<'a>> {
    validate_component("volume name", &volume.name)?;
    let src = &volume.volume_source;
    if let Some(e) = &src.empty_dir {
        let medium = if e.medium == "Memory" {
            EmptyDirMedium::Memory {
                size_limit_bytes: e
                    .size_limit
                    .as_ref()
                    .and_then(rk_api_meta::wellknown::Quantity::as_bytes_i64)
                    .and_then(|n| u64::try_from(n).ok()),
            }
        } else if e.medium.is_empty() {
            EmptyDirMedium::Disk
        } else {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!("volume {:?}: emptyDir medium {:?}", volume.name, e.medium),
            ));
        };
        return Ok(CoreVolume::Ready(Box::new(VolumeSpec::EmptyDir { medium })));
    }
    if let Some(h) = &src.host_path {
        let ty = h.type_.as_deref().unwrap_or("");
        let host_path_type = HostPathType::parse(ty).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidSpec,
                format!("volume {:?}: invalid hostPath type {ty:?}", volume.name),
            )
        })?;
        return Ok(CoreVolume::Ready(Box::new(VolumeSpec::HostPath {
            path: h.path.clone(),
            host_path_type,
        })));
    }
    if let Some(c) = &src.csi {
        validate_component("CSI driver name", &c.driver)?;
        return Ok(CoreVolume::Ready(Box::new(VolumeSpec::Csi(Box::new(
            CsiVolumeSpec::from_inline(c, pod, &volume.name),
        )))));
    }
    if let Some(p) = &src.persistent_volume_claim {
        return Ok(CoreVolume::PersistentVolumeClaim {
            claim_name: &p.claim_name,
            read_only: p.read_only,
        });
    }
    if src.ephemeral.is_some() {
        return Ok(CoreVolume::GenericEphemeral);
    }
    if let Some(c) = &src.config_map {
        return Ok(CoreVolume::ConfigMap(c));
    }
    if let Some(s) = &src.secret {
        return Ok(CoreVolume::Secret(s));
    }
    if let Some(d) = &src.downward_api {
        return Ok(CoreVolume::DownwardApi(d));
    }
    if let Some(p) = &src.projected {
        return Ok(CoreVolume::Projected(p));
    }
    Err(Error::new(
        ErrorKind::Unsupported,
        format!(
            "volume {:?}: unsupported volume type (only emptyDir, hostPath, configMap, secret, downwardAPI, projected, csi, persistentVolumeClaim and ephemeral are supported)",
            volume.name
        ),
    ))
}

/// Observable per-(pod, volume) lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MountState {
    /// Desired, nothing done yet.
    Unmounted,
    /// `NodeStageVolume` in flight or uncertain.
    Staging,
    /// Globally staged, not yet published for this pod.
    Staged,
    /// `NodePublishVolume` / built-in setup in flight or uncertain.
    Publishing,
    /// Mounted for the pod.
    Published,
    /// `NodeUnpublishVolume` / built-in teardown in flight or failing.
    Unpublishing,
    /// Pod released the volume; it was the last consumer and the global
    /// stage is being torn down.
    Unstaging,
    /// Nothing left for this pod.
    TornDown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_names_and_dirs() {
        let pod = PodUid::new("p1").unwrap();
        let csi = VolumeSpec::Csi(Box::new(CsiVolumeSpec {
            driver: "d".into(),
            volume_handle: "h".into(),
            ..CsiVolumeSpec::default()
        }));
        assert_eq!(csi.unique_name(&pod, "x").as_str(), "kubernetes.io/csi/d^h");
        let ed = VolumeSpec::EmptyDir {
            medium: EmptyDirMedium::Disk,
        };
        assert_eq!(
            ed.unique_name(&pod, "cache").as_str(),
            "kubernetes.io/empty-dir/p1-cache"
        );
        for p in VolumePlugin::WITH_POD_DIR {
            assert_eq!(VolumePlugin::from_dir_name(p.dir_name()), Some(p));
        }
        assert!(PodUid::new("../etc").is_err());
    }

    #[test]
    fn inline_csi_is_pod_scoped() {
        let pod = PodUid::new("p1").unwrap();
        let src = CSIVolumeSource {
            driver: "inline.csi".into(),
            ..CSIVolumeSource::default()
        };
        let spec = CsiVolumeSpec::from_inline(&src, &pod, "v");
        assert!(spec.ephemeral);
        assert!(spec.volume_handle.starts_with("csi-"));
        assert_eq!(
            VolumeSpec::Csi(Box::new(spec))
                .unique_name(&pod, "v")
                .as_str(),
            "kubernetes.io/csi/p1-v"
        );
    }

    #[test]
    fn dir_name_is_the_pv_name_for_pv_backed_csi() {
        let pv = VolumeSpec::Csi(Box::new(CsiVolumeSpec {
            driver: "d".into(),
            volume_handle: "h".into(),
            pv_name: Some("pvc-123".into()),
            ..CsiVolumeSpec::default()
        }));
        assert_eq!(pv.dir_name("app-data"), "pvc-123");
        let ed = VolumeSpec::EmptyDir {
            medium: EmptyDirMedium::Disk,
        };
        assert_eq!(ed.dir_name("cache"), "cache");
    }

    #[test]
    fn local_fs_group_follows_policy_and_access_mode() {
        let rwo = CsiVolumeSpec {
            fs_type: "ext4".into(),
            access_mode: Some(AccessModeKind::SingleNodeWriter),
            ..CsiVolumeSpec::default()
        };
        assert_eq!(rwo.local_fs_group(Some(7), false), Some(7));
        assert_eq!(rwo.local_fs_group(Some(7), true), None, "driver took it");
        assert_eq!(rwo.local_fs_group(None, false), None);
        let rwx = CsiVolumeSpec {
            access_mode: Some(AccessModeKind::MultiNodeMultiWriter),
            ..rwo.clone()
        };
        assert_eq!(rwx.local_fs_group(Some(7), false), None, "RWX skipped");
        let no_fs = CsiVolumeSpec {
            fs_type: String::new(),
            ..rwo.clone()
        };
        assert_eq!(no_fs.local_fs_group(Some(7), false), None);
        let file = CsiVolumeSpec {
            fs_group_policy: FsGroupPolicy::File,
            ..rwx
        };
        assert_eq!(file.local_fs_group(Some(7), false), Some(7));
        let none = CsiVolumeSpec {
            fs_group_policy: FsGroupPolicy::None,
            ..rwo.clone()
        };
        assert_eq!(none.local_fs_group(Some(7), false), None);
        // [P2-1] read-only targets are never chowned locally (no EROFS loop).
        let ro = CsiVolumeSpec {
            read_only: true,
            ..file
        };
        assert_eq!(ro.local_fs_group(Some(7), false), None, "readonly skipped");
        let block = CsiVolumeSpec { block: true, ..rwo };
        assert_eq!(block.local_fs_group(Some(7), false), None);
        assert_eq!(none.local_fs_group(Some(7), true), None);
        let cap = none.capability(Some(7));
        assert_eq!(
            cap.as_mount().map(|m| m.volume_mount_group.as_str()),
            Some("7")
        );
    }

    /// RC16FC-05-C: `ReadWriteOnceWithFSType` eligibility follows the PV's
    /// whole `accessModes` list, not the single CSI capability.
    #[test]
    fn rwo_with_fs_type_eligibility_uses_the_whole_pv_access_mode_list() {
        let base = CsiVolumeSpec {
            fs_type: "ext4".into(),
            access_mode: Some(AccessModeKind::MultiNodeMultiWriter),
            pv_access_modes_rwo: Some(true),
            ..CsiVolumeSpec::default()
        };
        assert_eq!(base.local_fs_group(Some(7), false), Some(7), "RWX + RWO");
        let single = CsiVolumeSpec {
            access_mode: Some(AccessModeKind::SingleNodeWriter),
            pv_access_modes_rwo: Some(false),
            ..base.clone()
        };
        assert_eq!(single.local_fs_group(Some(7), false), None, "no RWO mode");
        let no_fs = CsiVolumeSpec {
            fs_type: String::new(),
            ..base.clone()
        };
        assert_eq!(no_fs.local_fs_group(Some(7), false), None, "empty fsType");
        let ro = CsiVolumeSpec {
            read_only: true,
            ..base.clone()
        };
        assert_eq!(ro.local_fs_group(Some(7), false), None, "read-only");
        let local = CsiVolumeSpec {
            fs_group_policy: FsGroupPolicy::LocalVolume,
            fs_type: String::new(),
            pv_access_modes_rwo: Some(false),
            ..base
        };
        assert_eq!(local.local_fs_group(Some(7), false), Some(7));
    }

    #[test]
    fn csi_spec_debug_never_prints_node_secret_values() {
        let spec = CsiVolumeSpec {
            stage_secrets: BTreeMap::from([("password".into(), "stage-value-1".into())]),
            publish_secrets: BTreeMap::from([("token".into(), "publish-value-2".into())]),
            ..CsiVolumeSpec::default()
        };
        let shown = format!("{spec:?}");
        // Lengths at most (rc17 r10 restack ruling 2): neither values nor
        // key names.
        assert!(
            shown.contains("stage_secrets_len: 1") && shown.contains("publish_secrets_len: 1"),
            "{shown}"
        );
        assert!(!shown.contains("password"), "{shown}");
        assert!(
            !shown.contains("stage-value-1") && !shown.contains("publish-value-2"),
            "{shown}"
        );
    }

    #[test]
    fn classify_rejects_unknown() {
        let pod = PodUid::new("p1").unwrap();
        let v = Volume {
            name: "nfs".into(),
            ..Volume::default()
        };
        assert_eq!(
            classify_core_volume(&pod, &v).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
    }
}
