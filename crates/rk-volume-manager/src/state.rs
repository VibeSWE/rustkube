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
    /// `fsGroupChangePolicy` of a kubelet-applied ownership change.
    pub fs_group_change_policy: crate::types::FsGroupChangePolicy,
    /// Pod name (CSI `podInfoOnMount`).
    pub pod_name: String,
    /// Pod namespace.
    pub pod_namespace: String,
    /// Whether the pod's containers may be using the volume
    /// ([`crate::RuntimeUse`]).
    pub runtime_use: crate::types::RuntimeUse,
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
    /// Validates `pod` without mutating the DSW and returns its ordered volume
    /// keys on success.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidSpec`] on invalid or colliding names, handles, or
    /// driver names.
    pub fn validate_pod(&self, pod: &PodVolumes) -> Result<Vec<UniqueVolumeName>> {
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
        Ok(keys)
    }

    /// Adds or replaces `pod`'s desired volumes. Returns the affected volume
    /// keys (added, updated, or removed from this pod).
    ///
    /// # Errors
    /// [`ErrorKind::InvalidSpec`] on invalid or colliding names, handles, or
    /// driver names (the DSW is left unchanged).
    pub fn add_pod(&mut self, pod: &PodVolumes) -> Result<Vec<UniqueVolumeName>> {
        self.add_merged_pod(pod, &BTreeMap::new())
    }

    /// Register a validated union of incoming and retained volumes. A
    /// retained payload may have already released its bytes, so reuse its
    /// original digest. Explicit empty payloads still get a fresh digest.
    pub(crate) fn add_merged_pod(
        &mut self,
        pod: &PodVolumes,
        retained: &BTreeMap<UniqueVolumeName, [u8; 32]>,
    ) -> Result<Vec<UniqueVolumeName>> {
        let keys = self.validate_pod(pod)?;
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
                    payload_digest: retained
                        .get(key)
                        .copied()
                        .or_else(|| payload_digest(&v.spec)),
                    fs_group: pod.fs_group,
                    fs_group_change_policy: pod.fs_group_change_policy,
                    pod_name: pod.name.clone(),
                    pod_namespace: pod.namespace.clone(),
                    runtime_use: pod.runtime_use,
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
    /// Known CSI PV retained even for a failed setup or after restart.
    /// None for a driver-proven orphan without a pod journal, or built-ins.
    pub journal_pv: Option<String>,
    /// Known CSI PV UID retained alongside [`Self::journal_pv`] when present.
    pub journal_pv_uid: Option<String>,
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
    /// A `complete`, still-mounted CSI publication found at startup
    /// (upstream: reconstructed as *uncertain*): `NodePublishVolume` runs
    /// again (idempotent; the driver verifies the target is its own
    /// publication of this volume) with the current secrets and publish
    /// context before it counts as `Published`. Its journal stays
    /// `complete` and it never gets an ownership walk; a failure keeps the
    /// mount.
    pub recovered: bool,
    /// `requiresRepublish`: a `Published` publication the kubelet
    /// re-processed is published again while it keeps counting as mounted
    /// (a failure keeps the mount and is retried).
    pub remount: bool,
    /// What the target opened to when its last setup completed (rc17
    /// audit2 r7 R1 / R2): the only root a verified handle may pin.
    pub(crate) root: Option<crate::observe::Root>,
    /// A confirmed loss of the target (rc17 audit2 RC16FC-05-J-repair): it
    /// is set up again as a first setup (journal `pending` first), whatever
    /// `requiresRepublish` says, and withheld until that succeeds.
    pub(crate) lost: bool,
    /// A live republish of the target is in flight: its root may change
    /// under it, so a handoff is withheld (never treated as a loss).
    pub(crate) refreshing: bool,
    /// The publication completed at least once (rc17 audit2 r8 S2: its pod
    /// journal is or was `complete`, [`crate::VolData::completed_once`]):
    /// no later setup of it walks ownership again.
    pub(crate) completed_once: bool,
    /// Created here, with no successful intent or possible dispatch yet.
    pub(crate) undispatched: bool,
}

/// Directory cleanup after a first stage that made no driver call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageLayout {
    Clean,
    /// Setup failed before recording any intent. Sweep on actor exit.
    Sweep,
    /// A cancelled stage left a directory. It must remain in use until
    /// the actor has verified absence of a mount and removed the layout.
    Retry,
}

/// An actual volume.
#[derive(Clone, Debug)]
pub struct ActualVolume {
    /// Plugin.
    pub plugin: VolumePlugin,
    /// CSI identity (CSI volumes only).
    pub csi: Option<CsiIdentity>,
    /// Raw block (`volumeMode: Block`) CSI volume.
    pub(crate) block: bool,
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
    /// Global state discovered at startup.
    pub reconstructed: bool,
    /// A target's `NodePublishVolume` failed with `FAILED_PRECONDITION`: an
    /// idempotent `NodeStageVolume` re-call verifies the stage on its own
    /// turn and back-off, while the stage stays `Staged` and every other
    /// target keeps publishing (rc17 audit2 RC16FC-05-L).
    pub stage_verify: bool,
    /// A reconstructed stage nobody publishes or wants that a complete
    /// list of this node's pods, taken after it lost its last holder,
    /// confirmed unowned ([`crate::VolumeManager::confirm_unowned_stages`]):
    /// the server path's synced desired state for this volume (rc17 audit2
    /// RC16FC-05-D, r8 S1).
    pub unowned_confirmed: bool,
    /// Whether the completed stage is a mount point, as recorded when it
    /// was staged (or reconstructed as `Staged`, which implies one);
    /// `None` while unknown. Only `Some(false)` lets a stage go unobserved
    /// (rc17 audit2 r7 R1).
    pub(crate) stage_mounted: Option<bool>,
    /// What the staging path opened to when the stage completed.
    pub(crate) stage_root: Option<crate::observe::Root>,
    /// A `Staged` stage whose global record is absent (rc17 audit2 r8 S1,
    /// RC16FC-05-D-adopt / I3): `Some(pv_name)` (empty when unknown) from
    /// the pod journal or registration that proved its identity. The
    /// record is recreated from that proof and an intact stage before
    /// anything else runs on the volume; until then it is never unstaged
    /// and its publications are never torn down while the stage may
    /// still be there.
    pub(crate) unrecorded: Option<String>,
    /// A stage intent may exist for this volume (rc17 audit2 r9 R9-1,
    /// RC16FC-05-D-before-intent): its global record was renamed into
    /// place, a `NodeStageVolume` may have been sent, or it was found or
    /// staged before. Only a first stage that fails with neither (proven
    /// before any dispatch) rolls back to `NotStaged`; anything else stays
    /// staging (uncertain), reported until it is unstaged behind the
    /// synced desired state, as upstream treats an uncertain device mount.
    pub(crate) stage_dispatched: bool,
    /// Cleanup owed for an undispatched stage.
    pub(crate) stage_layout: StageLayout,
    /// The PV the stage was verified for (staged through, or found in its
    /// record; empty when unknown): kept for teardown and for recreating
    /// an absent record (rc17 audit2 r9 R9-4, RC16FC-05-D-identity).
    pub(crate) stage_pv: String,
    /// The PV UID the stage was verified for (empty when absent in older
    /// journals; never inferred).
    pub(crate) stage_pv_uid: String,
    /// Whether [`Self::stage_pv_uid`] came from a durable global stage record
    /// (or a completed stage/promotion), as opposed to being inferred from a
    /// recovered pod journal. An inferred UID is cleared if later scan/rescan
    /// evidence introduces a conflict or unnamed holder.
    pub(crate) stage_pv_uid_durable: bool,
    /// Conflicting or unnamed recovery evidence prevented attributing a single
    /// PV UID to a legacy stage: never promote a surviving pod's UID onto it.
    pub(crate) stage_uid_conflict: bool,
    /// The stage was once proven a mount point: a record saying so (the
    /// sticky `rkStageMountRequired`, or an older `rkStageMounted`), a mount
    /// observed at reconstruction or adoption, or a mounted completion
    /// (rc17 audit2 r9 R9-5, RC16FC-05-L-restage). Kept through demotion
    /// and every re-preparation (carried into the new intent record), so a
    /// re-stage completes only once a verifiable mount is observed again;
    /// it goes only with a successful unstage.
    pub(crate) mount_proven: bool,
    /// A foreign-format record of this volume was found (rc17 audit2 r10
    /// (E)): the volume is held, with this operator hint. Nothing is
    /// published, staged, unstaged, rewritten or removed for it; it stays
    /// reported in use.
    pub(crate) foreign: Option<String>,
    /// A mounted root that observation rejected as not this stage's (a
    /// root other than the recorded generation, or a mount where the
    /// completed stage recorded none; rc17 audit2 r10 (E),
    /// RC16FC-05-R9-11): kept through demotion, so a re-stage that finds
    /// that same mount at the staging path is held rather than adopted,
    /// whatever `NodeStageVolume` returned. Cleared by a completed stage
    /// of another root or a successful unstage.
    pub(crate) foreign_root: Option<crate::journal::StageGeneration>,
    /// Whether the volume is attachable, as last resolved for a stage
    /// ([`crate::CsiVolumeSpec::attachable`]): a desired volume known not
    /// to be attachable leaves the in-use report until something of it is
    /// actually on the node (rc17 audit2 r10 (A)).
    pub(crate) attachable: Option<bool>,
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
            block: false,
            global: GlobalMountState::NotStaged,
            stage_required: None,
            mount_group: None,
            pods: BTreeMap::new(),
            duplicates: BTreeMap::new(),
            reconstructed: false,
            stage_verify: false,
            unowned_confirmed: false,
            stage_mounted: None,
            stage_root: None,
            unrecorded: None,
            stage_dispatched: false,
            stage_layout: StageLayout::Clean,
            stage_pv: String::new(),
            stage_pv_uid: String::new(),
            stage_pv_uid_durable: false,
            stage_uid_conflict: false,
            mount_proven: false,
            foreign: None,
            foreign_root: None,
            attachable: None,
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
        // A recovered publication starts another ownership generation.
        // Even a previous complete inventory cannot release its stage.
        self.unowned_confirmed = false;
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

    /// Every actual volume, mutably.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&UniqueVolumeName, &mut ActualVolume)> {
        self.volumes.iter_mut()
    }

    /// Whether any actual state still holds `pod`: a publication of it in
    /// any state (each backed by its pod journal, which is what attributes
    /// a stage to the pod: rc17 audit2 r8 S1). A stage never holds a pod
    /// (rc17 audit2 r9 R9-1, upstream `podVolumesExist`): it stays
    /// reported by itself until its unstage and cleanup succeed.
    #[must_use]
    pub fn pod_has_volumes(&self, pod: &PodUid) -> bool {
        self.volumes.values().any(|v| v.holds_pod(pod))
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

/// Counts of volumes in the desired and actual states of world, keyed by the
/// full plugin label (`kubernetes.io/csi:<driver>` for CSI, `VolumePlugin::name()`
/// for built-in plugins).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumePluginCounts {
    /// Desired-state-of-world volume counts per plugin label.
    pub desired_state_of_world: BTreeMap<String, u64>,
    /// Actual-state-of-world volume counts per plugin label.
    pub actual_state_of_world: BTreeMap<String, u64>,
}

impl VolumePluginCounts {
    /// Aggregates DSW and ASW volume counts by full qualified plugin label.
    #[must_use]
    pub fn from_worlds(dsw: &DesiredStateOfWorld, asw: &ActualStateOfWorld) -> Self {
        fn csi_label(driver: &str) -> String {
            format!("kubernetes.io/csi:{driver}")
        }
        fn plugin_label(spec: &VolumeSpec) -> String {
            match spec.as_csi() {
                Some(csi) => csi_label(&csi.driver),
                None => spec.plugin().name().to_owned(),
            }
        }
        fn key_csi_driver(key: &UniqueVolumeName) -> Option<&str> {
            key.as_str()
                .strip_prefix("kubernetes.io/csi/")?
                .split_once('^')
                .map(|(driver, _)| driver)
        }
        let mut out = Self::default();
        for key in dsw.volume_keys() {
            let Some(desired) = dsw.volume(key) else {
                continue;
            };
            let label = plugin_label(&desired.spec);
            *out.desired_state_of_world.entry(label).or_insert(0) += 1;
        }
        for (key, actual) in asw.iter() {
            let label = match &actual.csi {
                Some(identity) => csi_label(&identity.driver),
                None if actual.plugin == VolumePlugin::Csi => key_csi_driver(key)
                    .map_or_else(|| VolumePlugin::Csi.name().to_owned(), csi_label),
                None => actual.plugin.name().to_owned(),
            };
            *out.actual_state_of_world.entry(label).or_insert(0) += 1;
        }
        out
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
    /// Pods the global stage is attributed to (derived, never journaled:
    /// rc17 audit2 r8 S1): its desired pods and every pod with a
    /// publication of it.
    pub consumers: BTreeSet<PodUid>,
    /// Why a stage nobody uses any more is kept staged without an error: a
    /// reconstructed stage waits for the synced desired state, or its
    /// confirmation as unowned, before its unstage (rc17 audit2 r8 item 5:
    /// no hold without a reported reason).
    pub held: Option<String>,
}
