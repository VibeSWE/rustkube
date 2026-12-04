//! Desired State of World (from assigned pods) and Actual State of World
//! (what is staged / published on this node).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use crate::error::{Error, ErrorKind, Result};
use crate::paths::validate_component;
use crate::types::{MountState, PodUid, PodVolumes, UniqueVolumeName, VolumePlugin, VolumeSpec};

/// One pod's desire to mount a volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredMount {
    /// `pod.spec.volumes[].name`.
    pub spec_name: String,
    /// `fsGroup`.
    pub fs_group: Option<u32>,
    /// Pod name (CSI `podInfoOnMount`).
    pub pod_name: String,
    /// Pod namespace.
    pub pod_namespace: String,
}

/// A volume some pod wants.
#[derive(Clone, Debug)]
pub struct DesiredVolume {
    /// Latest spec.
    pub spec: Arc<VolumeSpec>,
    /// Pods referencing it.
    pub pods: BTreeMap<PodUid, DesiredMount>,
}

/// Desired State of World.
#[derive(Clone, Debug, Default)]
pub struct DesiredStateOfWorld {
    pods: BTreeMap<PodUid, Vec<UniqueVolumeName>>,
    volumes: BTreeMap<UniqueVolumeName, DesiredVolume>,
}

impl DesiredStateOfWorld {
    /// Adds or replaces `pod`; returns every volume key whose desired state
    /// changed (old and new).
    ///
    /// # Errors
    /// [`ErrorKind::InvalidSpec`] for duplicate / invalid volume names or CSI
    /// driver names (the DSW is left unchanged).
    pub fn add_pod(&mut self, pod: &PodVolumes) -> Result<Vec<UniqueVolumeName>> {
        let mut names = BTreeSet::new();
        let mut keys = Vec::with_capacity(pod.volumes.len());
        for v in &pod.volumes {
            validate_component("volume name", &v.name)?;
            if !names.insert(v.name.as_str()) {
                return Err(Error::new(
                    ErrorKind::InvalidSpec,
                    format!("pod {}: duplicate volume name {:?}", pod.uid, v.name),
                ));
            }
            if let Some(c) = v.spec.as_csi() {
                validate_component("CSI driver name", &c.driver)?;
                if c.volume_handle.is_empty() {
                    return Err(Error::new(
                        ErrorKind::InvalidSpec,
                        format!(
                            "pod {}: volume {:?} has an empty CSI volume handle",
                            pod.uid, v.name
                        ),
                    ));
                }
            }
            keys.push(v.spec.unique_name(&pod.uid, &v.name));
        }
        if keys.iter().collect::<BTreeSet<_>>().len() != keys.len() {
            return Err(Error::new(
                ErrorKind::InvalidSpec,
                format!(
                    "pod {}: two volumes reference the same underlying volume",
                    pod.uid
                ),
            ));
        }
        let mut touched = self.remove_pod(&pod.uid);
        for (v, key) in pod.volumes.iter().zip(&keys) {
            let entry = self
                .volumes
                .entry(key.clone())
                .or_insert_with(|| DesiredVolume {
                    spec: Arc::clone(&v.spec),
                    pods: BTreeMap::new(),
                });
            entry.spec = Arc::clone(&v.spec);
            entry.pods.insert(
                pod.uid.clone(),
                DesiredMount {
                    spec_name: v.name.clone(),
                    fs_group: pod.fs_group,
                    pod_name: pod.name.clone(),
                    pod_namespace: pod.namespace.clone(),
                },
            );
            touched.push(key.clone());
        }
        self.pods.insert(pod.uid.clone(), keys);
        touched.sort();
        touched.dedup();
        Ok(touched)
    }

    /// Removes `pod`; returns the volume keys it referenced.
    pub fn remove_pod(&mut self, pod: &PodUid) -> Vec<UniqueVolumeName> {
        let keys = self.pods.remove(pod).unwrap_or_default();
        for key in &keys {
            if let Some(v) = self.volumes.get_mut(key) {
                v.pods.remove(pod);
                if v.pods.is_empty() {
                    self.volumes.remove(key);
                }
            }
        }
        keys
    }

    /// Whether `pod` is desired.
    #[must_use]
    pub fn has_pod(&self, pod: &PodUid) -> bool {
        self.pods.contains_key(pod)
    }

    /// Volume keys of `pod`.
    #[must_use]
    pub fn pod_volumes(&self, pod: &PodUid) -> &[UniqueVolumeName] {
        self.pods.get(pod).map_or(&[], Vec::as_slice)
    }

    /// A desired volume.
    #[must_use]
    pub fn volume(&self, key: &UniqueVolumeName) -> Option<&DesiredVolume> {
        self.volumes.get(key)
    }

    /// Every desired volume key.
    pub fn volume_keys(&self) -> impl Iterator<Item = &UniqueVolumeName> {
        self.volumes.keys()
    }
}

/// Global (per-volume, node-wide) CSI stage state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GlobalMountState {
    /// Not staged (or driver without `STAGE_UNSTAGE_VOLUME`).
    NotStaged,
    /// `NodeStageVolume` issued; outcome uncertain until it succeeds.
    Staging,
    /// Staged at the global path.
    Staged,
    /// `NodeUnstageVolume` issued; outcome uncertain until it succeeds.
    Unstaging,
}

/// Per-pod publish state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PodMountState {
    /// Publish / setup issued; uncertain until it succeeds.
    Publishing,
    /// Published.
    Published,
    /// Unpublish / teardown issued; uncertain until it succeeds.
    Unpublishing,
}

/// CSI identity of an actual volume (needed to tear it down even without a
/// desired spec, e.g. after reconstruction).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsiIdentity {
    /// Driver.
    pub driver: String,
    /// Volume handle.
    pub volume_handle: String,
    /// Inline ephemeral volume.
    pub ephemeral: bool,
}

/// One pod's actual mount of a volume.
#[derive(Clone, Debug)]
pub struct ActualPodMount {
    /// `pod.spec.volumes[].name`.
    pub spec_name: String,
    /// State.
    pub state: PodMountState,
    /// The spec last applied successfully (`None` when reconstructed).
    pub applied: Option<Arc<VolumeSpec>>,
    /// Discovered at startup rather than set up by this process.
    pub reconstructed: bool,
}

/// An actual volume.
#[derive(Clone, Debug)]
pub struct ActualVolume {
    /// Plugin.
    pub plugin: VolumePlugin,
    /// CSI identity (CSI volumes only).
    pub csi: Option<CsiIdentity>,
    /// Global stage state.
    pub global: GlobalMountState,
    /// Cached `STAGE_UNSTAGE_VOLUME` (`None` until known).
    pub stage_required: Option<bool>,
    /// Cached `VOLUME_MOUNT_GROUP`.
    pub mount_group: bool,
    /// Pods with an actual (or uncertain) publication.
    pub pods: BTreeMap<PodUid, ActualPodMount>,
    /// Pods that released the volume as its last consumer and wait for the
    /// global unstage before they count as torn down.
    pub pending_release: BTreeSet<PodUid>,
    /// Global state discovered at startup.
    pub reconstructed: bool,
    /// Last operation error.
    pub last_error: Option<String>,
    /// Consecutive failed operations.
    pub failures: u32,
}

impl ActualVolume {
    /// Empty actual volume for `plugin`.
    #[must_use]
    pub fn new(plugin: VolumePlugin, csi: Option<CsiIdentity>) -> Self {
        Self {
            plugin,
            csi,
            global: GlobalMountState::NotStaged,
            stage_required: None,
            mount_group: false,
            pods: BTreeMap::new(),
            pending_release: BTreeSet::new(),
            reconstructed: false,
            last_error: None,
            failures: 0,
        }
    }

    /// Nothing left on the node.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pods.is_empty() && self.global == GlobalMountState::NotStaged
    }
}

/// Actual State of World.
#[derive(Clone, Debug, Default)]
pub struct ActualStateOfWorld {
    volumes: BTreeMap<UniqueVolumeName, ActualVolume>,
}

impl ActualStateOfWorld {
    /// A volume.
    #[must_use]
    pub fn volume(&self, key: &UniqueVolumeName) -> Option<&ActualVolume> {
        self.volumes.get(key)
    }

    /// Mutable volume.
    pub fn volume_mut(&mut self, key: &UniqueVolumeName) -> Option<&mut ActualVolume> {
        self.volumes.get_mut(key)
    }

    /// Gets or creates a volume entry.
    pub fn entry(
        &mut self,
        key: &UniqueVolumeName,
        plugin: VolumePlugin,
        csi: Option<CsiIdentity>,
    ) -> &mut ActualVolume {
        self.volumes
            .entry(key.clone())
            .or_insert_with(|| ActualVolume::new(plugin, csi))
    }

    /// Drops `key` if nothing is left.
    pub fn prune(&mut self, key: &UniqueVolumeName) {
        if self.volumes.get(key).is_some_and(ActualVolume::is_empty) {
            self.volumes.remove(key);
        }
    }

    /// Every actual volume.
    pub fn iter(&self) -> impl Iterator<Item = (&UniqueVolumeName, &ActualVolume)> {
        self.volumes.iter()
    }

    /// Whether any actual state still pins `pod` (publication in any state,
    /// or a pending last-consumer unstage).
    #[must_use]
    pub fn pod_has_volumes(&self, pod: &PodUid) -> bool {
        self.volumes
            .values()
            .any(|v| v.pods.contains_key(pod) || v.pending_release.contains(pod))
    }

    /// Mount state of `pod`'s volume `key`.
    #[must_use]
    pub fn mount_state(&self, key: &UniqueVolumeName, pod: &PodUid, desired: bool) -> MountState {
        let Some(v) = self.volumes.get(key) else {
            return if desired {
                MountState::Unmounted
            } else {
                MountState::TornDown
            };
        };
        if let Some(m) = v.pods.get(pod) {
            return match m.state {
                PodMountState::Publishing => MountState::Publishing,
                PodMountState::Published => MountState::Published,
                PodMountState::Unpublishing => MountState::Unpublishing,
            };
        }
        if v.pending_release.contains(pod) {
            return MountState::Unstaging;
        }
        if !desired {
            return MountState::TornDown;
        }
        match v.global {
            GlobalMountState::Staging => MountState::Staging,
            GlobalMountState::Staged => MountState::Staged,
            GlobalMountState::NotStaged | GlobalMountState::Unstaging => MountState::Unmounted,
        }
    }

    /// Number of actual volumes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.volumes.len()
    }

    /// Whether empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.volumes.is_empty()
    }
}

/// Read-only snapshot of one actual volume (public status API).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeStatus {
    /// Key.
    pub key: UniqueVolumeName,
    /// Global state.
    pub global: GlobalMountState,
    /// Per-pod states.
    pub pods: BTreeMap<PodUid, PodMountState>,
    /// Last error.
    pub last_error: Option<String>,
    /// Consecutive failures.
    pub failures: u32,
    /// Global stage path (CSI with staging).
    pub staging_path: Option<PathBuf>,
}
