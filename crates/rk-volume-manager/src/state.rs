//! Desired State of World (from assigned pods) and Actual State of World
//! (what is staged / published on this node).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use crate::error::{Error, ErrorKind, Result};
use crate::paths::{Sha256, validate_component};
use crate::types::{
    MountState, PayloadSpec, PodUid, PodVolumes, UniqueVolumeName, VolumePlugin, VolumeSpec,
};

/// Computes a 32-byte SHA-256 content digest for built-in payload volumes
/// (`ConfigMap` / `Secret` / `DownwardApi` / `Projected`), or `None` for
/// non-payload volumes.
#[must_use]
pub(crate) fn payload_digest(spec: &VolumeSpec) -> Option<[u8; 32]> {
    let (tag, ps): (u8, &PayloadSpec) = match spec {
        VolumeSpec::ConfigMap(p) => (1, p),
        VolumeSpec::Secret(p) => (2, p),
        VolumeSpec::DownwardApi(p) => (3, p),
        VolumeSpec::Projected(p) => (4, p),
        VolumeSpec::EmptyDir { .. } | VolumeSpec::HostPath { .. } | VolumeSpec::Csi(_) => {
            return None;
        }
    };
    let mut h = Sha256::new();
    h.update(&[tag, u8::from(ps.memory_backed)]);
    h.update(&(ps.payload.len() as u64).to_be_bytes());
    for (path, file) in &ps.payload {
        h.update(&(path.len() as u64).to_be_bytes());
        h.update(path.as_bytes());
        h.update(&file.mode.to_be_bytes());
        match file.fs_user {
            Some(uid) => {
                h.update(&[1]);
                h.update(&uid.to_be_bytes());
            }
            None => h.update(&[0]),
        }
        h.update(&(file.data.len() as u64).to_be_bytes());
        h.update(&file.data);
    }
    Some(h.finalize())
}

/// Returns a metadata-only copy of a payload [`VolumeSpec`] with the raw
/// `Payload` map cleared, releasing ConfigMap/Secret plaintext bytes once
/// materialised on disk.
fn strip_payload(spec: &VolumeSpec) -> Option<VolumeSpec> {
    match spec {
        VolumeSpec::ConfigMap(p) if !p.payload.is_empty() => {
            Some(VolumeSpec::ConfigMap(PayloadSpec {
                payload: BTreeMap::new(),
                memory_backed: p.memory_backed,
            }))
        }
        VolumeSpec::Secret(p) if !p.payload.is_empty() => Some(VolumeSpec::Secret(PayloadSpec {
            payload: BTreeMap::new(),
            memory_backed: p.memory_backed,
        })),
        VolumeSpec::DownwardApi(p) if !p.payload.is_empty() => {
            Some(VolumeSpec::DownwardApi(PayloadSpec {
                payload: BTreeMap::new(),
                memory_backed: p.memory_backed,
            }))
        }
        VolumeSpec::Projected(p) if !p.payload.is_empty() => {
            Some(VolumeSpec::Projected(PayloadSpec {
                payload: BTreeMap::new(),
                memory_backed: p.memory_backed,
            }))
        }
        _ => None,
    }
}

/// One pod's desire to mount a volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredMount {
    /// `pod.spec.volumes[].name` (the pod-local alias).
    pub spec_name: String,
    /// Durable on-disk directory name ([`VolumeSpec::dir_name`]: the PV
    /// name for PV-backed CSI volumes, the alias otherwise).
    pub dir_name: String,
    /// This pod's own spec. Publish-time settings (`readOnly`, publish
    /// secrets, publish context, access mode, mount options, payload) are
    /// per consumer and never overwritten by another pod sharing the volume.
    /// For applied built-in payload volumes, raw payload bytes are released
    /// once materialised and change detection uses [`Self::payload_digest`].
    pub spec: Arc<VolumeSpec>,
    /// 32-byte SHA-256 content digest for built-in payload volumes
    /// (`ConfigMap` / `Secret` / `DownwardApi` / `Projected`), `None` otherwise.
    pub payload_digest: Option<[u8; 32]>,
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
    /// Latest spec (used for the volume-wide global stage only; publishes use
    /// each pod's [`DesiredMount::spec`]).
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
        let mut dirs = BTreeSet::new();
        let mut keys = Vec::with_capacity(pod.volumes.len());
        for v in &pod.volumes {
            validate_component("volume name", &v.name)?;
            if !names.insert(v.name.as_str()) {
                return Err(Error::new(
                    ErrorKind::InvalidSpec,
                    format!("pod {}: duplicate volume name {:?}", pod.uid, v.name),
                ));
            }
            let dir = v.spec.dir_name(&v.name);
            validate_component("volume directory name", dir)?;
            if !dirs.insert((v.spec.plugin(), dir)) {
                return Err(Error::new(
                    ErrorKind::InvalidSpec,
                    format!(
                        "pod {}: volume {:?} collides with another volume on directory {dir:?}",
                        pod.uid, v.name
                    ),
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
                    dir_name: v.spec.dir_name(&v.name).to_owned(),
                    spec: Arc::clone(&v.spec),
                    payload_digest: payload_digest(&v.spec),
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

    /// Releases raw `Payload` bytes for `(key, pod)` once `digest` has been
    /// applied to disk, so steady-state DSW retains 0 plaintext ConfigMap /
    /// Secret bytes while keeping [`DesiredMount::payload_digest`] for change
    /// detection. No-op if a newer spec with a different digest arrived.
    pub(crate) fn release_applied_payload(
        &mut self,
        key: &UniqueVolumeName,
        pod: &PodUid,
        digest: [u8; 32],
    ) {
        let Some(vol) = self.volumes.get_mut(key) else {
            return;
        };
        let Some(dm) = vol.pods.get_mut(pod) else {
            return;
        };
        if dm.payload_digest != Some(digest) {
            return;
        }
        if let Some(stripped) = strip_payload(&dm.spec) {
            let stripped = Arc::new(stripped);
            if Arc::ptr_eq(&vol.spec, &dm.spec) {
                vol.spec = Arc::clone(&stripped);
            }
            dm.spec = stripped;
        } else if let Some(stripped) = strip_payload(&vol.spec) {
            vol.spec = Arc::new(stripped);
        }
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
    /// Durable on-disk directory name (PV name for PV-backed CSI volumes).
    pub dir_name: String,
    /// `pod.spec.volumes[].name` (from the journal when reconstructed).
    pub spec_name: String,
    /// State.
    pub state: PodMountState,
    /// The spec last applied successfully (`None` when reconstructed or for
    /// built-in payload volumes tracked via [`Self::applied_payload_digest`]).
    pub applied: Option<Arc<VolumeSpec>>,
    /// 32-byte SHA-256 content digest of the built-in payload last applied
    /// successfully (`None` when reconstructed or for non-payload volumes).
    pub applied_payload_digest: Option<[u8; 32]>,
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
    /// Cached `STAGE_UNSTAGE_VOLUME` (`None` until known; reconstruction
    /// infers it from the journals).
    pub stage_required: Option<bool>,
    /// Cached `VOLUME_MOUNT_GROUP` (`None` until probed: reconstructed
    /// volumes re-probe the driver before the next stage / publish).
    pub mount_group: Option<bool>,
    /// Pods with an actual (or uncertain) publication.
    pub pods: BTreeMap<PodUid, ActualPodMount>,
    /// Further reconstructed publications of a pod that already has one in
    /// [`Self::pods`] at a *different* directory (same pod and volume, e.g.
    /// both an alias-named and a PV-named directory left by an older
    /// kubelet), keyed by `(pod, dir_name)`. Every one of them is
    /// unpublished before the volume may be unstaged, and the pod counts as
    /// mounted ([`ActualStateOfWorld::pod_has_volumes`]) until all are gone.
    pub duplicates: BTreeMap<(PodUid, String), ActualPodMount>,
    /// Pods associated with the global stage (persisted in the global
    /// journal, recorded before `NodeStageVolume` / each staged publish).
    /// A consumer is released only once another pod still holds the stage,
    /// or when the global unstage and its cleanup succeed; until then
    /// [`ActualStateOfWorld::pod_has_volumes`] keeps it pinned.
    pub consumers: BTreeSet<PodUid>,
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
            mount_group: None,
            pods: BTreeMap::new(),
            duplicates: BTreeMap::new(),
            consumers: BTreeSet::new(),
            reconstructed: false,
            last_error: None,
            failures: 0,
        }
    }

    /// Nothing left on the node.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.has_publications() && self.global == GlobalMountState::NotStaged
    }

    /// Any publication (primary or duplicate, in any state) left.
    #[must_use]
    pub fn has_publications(&self) -> bool {
        !self.pods.is_empty() || !self.duplicates.is_empty()
    }

    /// Whether `pod` holds any publication (primary or duplicate).
    #[must_use]
    pub fn holds_pod(&self, pod: &PodUid) -> bool {
        self.pods.contains_key(pod) || self.duplicates.keys().any(|(p, _)| p == pod)
    }

    /// Every publication: primaries first, then duplicates.
    pub fn publications(&self) -> impl Iterator<Item = (&PodUid, &ActualPodMount)> {
        self.pods
            .iter()
            .chain(self.duplicates.iter().map(|((p, _), m)| (p, m)))
    }

    /// The publication of `pod` at `dir_name` (primary or duplicate).
    pub fn publication_mut(&mut self, pod: &PodUid, dir_name: &str) -> Option<&mut ActualPodMount> {
        match self.pods.get_mut(pod) {
            Some(m) if m.dir_name == dir_name => Some(m),
            _ => self.duplicates.get_mut(&(pod.clone(), dir_name.to_owned())),
        }
    }

    /// Records a discovered publication without ever overwriting a known
    /// one: it becomes the pod's primary publication if it has none, is
    /// ignored if the pod already has one at the same directory, and is
    /// kept as a duplicate otherwise. Returns whether it was recorded.
    pub fn adopt(&mut self, pod: PodUid, m: ActualPodMount) -> bool {
        match self.pods.get(&pod) {
            None => {
                self.pods.insert(pod, m);
                true
            }
            Some(have) if have.dir_name == m.dir_name => false,
            Some(_) => {
                let key = (pod, m.dir_name.clone());
                if self.duplicates.contains_key(&key) {
                    return false;
                }
                self.duplicates.insert(key, m);
                true
            }
        }
    }

    /// Forgets the publication of `pod` at `dir_name` (after a successful
    /// unpublish). A removed primary is replaced by one of the pod's
    /// duplicates, if any, so it is never lost track of.
    pub fn remove_publication(&mut self, pod: &PodUid, dir_name: &str) {
        if self.pods.get(pod).is_some_and(|m| m.dir_name == dir_name) {
            self.pods.remove(pod);
            let next = self.duplicates.keys().find(|(p, _)| p == pod).cloned();
            if let Some(next) = next.and_then(|k| self.duplicates.remove(&k)) {
                self.pods.insert(pod.clone(), next);
            }
        } else {
            self.duplicates.remove(&(pod.clone(), dir_name.to_owned()));
        }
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
    /// or an association with a global stage that has not been released:
    /// in-flight stage, or pending / retrying last-consumer unstage).
    #[must_use]
    pub fn pod_has_volumes(&self, pod: &PodUid) -> bool {
        self.volumes
            .values()
            .any(|v| v.holds_pod(pod) || v.consumers.contains(pod))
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
        if !desired {
            if v.consumers.contains(pod) {
                return match v.global {
                    GlobalMountState::Staging => MountState::Staging,
                    _ => MountState::Unstaging,
                };
            }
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
    /// Pods associated with the global stage.
    pub consumers: BTreeSet<PodUid>,
}
