//! Startup reconstruction of the Actual State of World from the kubelet
//! directory tree, `vol_data.json` journals and the mount table.
//!
//! | Journal state | Mounted? | Global stage | Pod publication |
//! | :--- | :--- | :--- | :--- |
//! | `complete` | yes | `Staged` | `Publishing`, *recovered*: `NodePublishVolume` runs again (idempotent; the driver verifies the target is still its publication of this volume) with current secrets / publish context before `Published`; never an ownership walk, the journal stays `complete`, a failure keeps the mount |
//! | `complete` | no | `Staging` (reboot: re-stage) | `Publishing` (reboot: re-publish) |
//! | `pending` | yes | `Staged` (mountinfo proves it) | `Publishing` (local `fsGroup` + journal finalization still due) **and an unresolved hold** until it is `Published` or unmounted |
//! | pre-RC17 RustKube (`bfe1f084d`, `rkFormat` absent, exact legacy `rk*` allowlist, `complete`/`tearingDown`) | verified | durably upgraded in place to `rkFormat = 1` (capturing `rkStageGeneration` when mounted; demoting unmounted `complete` stage to `pending` so it is never mistaken for mountless), then reconstructed normally | durably upgraded in place to `rkFormat = 1` (`rkEverCompleted = true`, `rkOwnershipOwed = false`), then reconstructed normally |
//! | foreign format (stock kubelet without `rkState`, explicit `rkFormat != 1` including `0` or `> 1`, partial RC17 fields without `rkFormat`, or pre-RC17 `pending`) | any | **held** (reported in use, never staged, unstaged or removed; operator hint) | **held** likewise (its live mount also stays an unresolved hold) |
//! | `pending` | no | `Staging` | `Publishing` |
//! | `tearingDown` | any | `Unstaging` | `Unpublishing` (a live mount is **also an unresolved hold**) |
//! | missing / corrupt | yes (pod: at the target, the volume dir itself, or beneath it) | leaked, untouched | leaked, untouched, **and an unresolved hold** |
//! | missing | no (nothing mounted at or beneath the volume dir) | removed only if the exact manager layout | removed only if the exact manager layout (also by a hold re-scan once the desired state is populated, unless that pod is desired / publishing at that directory; a desired one without a publication stays a *pending orphan* re-checked until a publication owns it or the pod stops wanting it) |
//! | pod journal unreadable (`EIO`, `EACCES`, ...; not corrupt JSON) | any | n/a | **unreadable-dir hold** on its volume dir, re-read by every hold re-scan until it loads |
//! | built-in payload dir (`Secret` / `ConfigMap` / `downwardAPI` / `projected`) | any | n/a | `Publishing` (setup re-establishes a memory-backed tmpfs and rewrites the payload) |
//! | built-in `emptyDir` | no (tmpfs gone, medium unknown) | n/a | `Publishing` (setup re-establishes the tmpfs) |
//! | built-in `emptyDir` | yes | n/a | `Published` |
//!
//! A pod journal whose publication is not `Published` (a `pending` intent
//! written before `NodePublishVolume`, or a `tearingDown` one) never
//! attributes a live mount at its target: the mount may belong to another
//! volume's stage (e.g. a corrupt journal later overwritten by a different
//! volume's intent), so it stays an unresolved hold across any number of
//! restarts until a driver-confirmed (`Published`) publication owns it or it
//! leaves the mount table.
//!
//! Two pod journals naming the same pod and volume at different
//! directories (alias-named and PV-named) are both kept: the second is a
//! [`crate::ActualVolume::duplicates`] entry that is unpublished before the
//! volume can be unstaged.
//!
//! Only `Published` releases `wait_for_pod_volumes_mounted`, so a journal
//! that outlived a reboot (or a crash before `fsGroup`) never short-circuits
//! the publish path.
//!
//! *Unresolved holds*: a live mount under `pods/` that no journal accounts
//! for (missing / corrupt `vol_data.json`), a `pods/` directory that could
//! not be enumerated, or a pod `vol_data.json` that could not be read, may
//! pin any staged volume, so every `NodeUnstageVolume` is blocked while such
//! a mount exists (see `VolumeManager::unresolved_mounts`). Enumeration and
//! journal read errors are never silently treated as empty directories;
//! unreadable ones are re-scanned by the manager's hold re-scanner until
//! they read cleanly and their publications are adopted.
//!
//! Stale-directory cleanup is restricted to validated manager-owned paths:
//! a 64-hex `sha256(volumeHandle)` directory of a driver (never
//! `volumeDevices/`) or a pod CSI volume directory, each containing nothing
//! but our empty `globalmount` / `mount` leaf and journal temp file.
//!
//! Reconstructed entries are never torn down before the desired state of
//! world has been populated (`VolumeManager::mark_desired_state_populated`),
//! so a restarting kubelet never unmounts volumes of still-running pods.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::journal::{DurableDirs, JournalState, LegacyPreRc17, LoadedJournal, VolData};
use crate::mountinfo::MountTable;
use crate::paths::{
    CSI_GLOBAL_MOUNT_DIR, CSI_MOUNT_DIR, KubeletPaths, VOL_DATA_TMP_FILE, sha256_hex,
};
use crate::state::{
    ActualPodMount, ActualStateOfWorld, CsiIdentity, GlobalMountState, PodMountState,
};
use crate::types::{PodUid, UniqueVolumeName, VolumePlugin};

/// Kubelet's raw-block CSI tree under `plugins/kubernetes.io/csi/` (never a
/// driver directory of ours).
const VOLUME_DEVICES_DIR: &str = "volumeDevices";

/// What reconstruction found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconstructionReport {
    /// Global CSI stages confirmed (`Staged`).
    pub staged: usize,
    /// Global CSI stages with uncertain outcome (`Staging` / `Unstaging`).
    pub uncertain_stages: usize,
    /// Pod publications whose `complete` journal is backed by a live
    /// mount (*recovered*: re-published before they count as mounted).
    pub published: usize,
    /// Pod publications with uncertain outcome (including journals whose
    /// mount is gone, and mounts whose local setup is unfinished).
    pub uncertain_publications: usize,
    /// Built-in volume directories adopted.
    pub builtin: usize,
    /// Journal-less, unmounted manager-owned directories that were removed.
    pub removed_stale_dirs: Vec<PathBuf>,
    /// Mount points under the kubelet tree no journal accounts for as a
    /// confirmed (`Published` / staged) mount: missing / corrupt journals,
    /// and live targets whose pod journal is only a `pending` /
    /// `tearingDown` intent (left untouched; never silently unmounted).
    pub leaked_mounts: Vec<PathBuf>,
    /// Unattributed live pod mounts and unreadable `pods/` directories:
    /// every `NodeUnstageVolume` is held while anything unattributed is
    /// mounted beneath one of these paths.
    pub unresolved_mounts: Vec<PathBuf>,
    /// The subset of [`Self::unresolved_mounts`] that are `pods/`
    /// directories which could not be enumerated, or pod CSI volume
    /// directories whose `vol_data.json` could not be read (I/O error, not
    /// malformed JSON): their hold stays until a
    /// re-scan of the directory succeeds (an empty mount table alone never
    /// clears it).
    pub unreadable_dirs: Vec<PathBuf>,
    /// Non-fatal problems (corrupt journals, unreadable dirs, unrecognized
    /// layouts left in place).
    pub errors: Vec<String>,
    /// Every PV-backed CSI volume found (stages and publications) with the
    /// PV names its journals record and the pods holding it, so a caller
    /// can reserve each recovered identity before accepting new work.
    pub volumes: Vec<RecoveredVolume>,
    /// Mounted global stage directories (`<driver>/<sha256(handle)>`) with
    /// no global journal (rc17 audit2 RC16FC-05-D-journal): unresolved.
    /// `NodeUnstageVolume` needs the volume handle, which only a later
    /// registration of the same driver and handle hash can prove; until
    /// then the stage is held and reserved by that hash.
    pub unrecorded_stages: Vec<PathBuf>,
    /// Record directories with a foreign format (rc17 audit2 r10 (E)):
    /// their volumes are held, never published, unstaged or removed.
    pub foreign_records: Vec<PathBuf>,
    /// Pre-RC17 (`bfe1f084d`) RustKube journal directories durably upgraded
    /// in place to the current record format (`rkFormat = 1`).
    pub upgraded_records: Vec<PathBuf>,
}

/// A recovered, non-ephemeral CSI volume ([`ReconstructionReport::volumes`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveredVolume {
    /// Driver.
    pub driver: String,
    /// Volume handle.
    pub volume_handle: String,
    /// PV names (`specVolumeName`) recorded by its journals.
    pub pv_names: BTreeSet<String>,
    /// PV UIDs (`rkPvUID`) recorded by its journals (when present on disk).
    pub pv_uids: BTreeSet<String>,
    /// Provisional PV UIDs (`rkPendingPvUID`) recorded on a legacy global stage
    /// while an active hold deferred promotion to `rkPvUID`.
    pub pending_pv_uids: BTreeSet<String>,
    /// Some journal recorded no PV name (written before it was recorded):
    /// the PV behind it is not known from disk.
    pub unnamed: bool,
    /// Pods whose journal recorded no PV name (unknown-PV holders).
    pub unnamed_pods: BTreeSet<PodUid>,
    /// Whether a global stage journal recorded no PV name.
    pub unnamed_stage: bool,
    /// Pods with a publication of it or a pin on its stage.
    pub pods: BTreeSet<PodUid>,
}

/// Subdirectory names of `dir` (`Ok(empty)` if `dir` does not exist).
/// Entry and file-type errors are errors, never silently skipped.
/// Non-UTF-8 names are skipped (a mount beneath one is still caught as a
/// leaked, unresolved mount).
fn read_dir_names(dir: &Path) -> io::Result<Vec<String>> {
    let it = match std::fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in it {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if let Ok(name) = entry.file_name().into_string() {
                out.push(name);
            }
        }
    }
    Ok(out)
}

fn is_sha256_hex(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn global_state(state: JournalState, mounted: bool) -> GlobalMountState {
    match (state, mounted) {
        (JournalState::Complete | JournalState::Pending, true) => GlobalMountState::Staged,
        (JournalState::Complete | JournalState::Pending, false) => GlobalMountState::Staging,
        (JournalState::TearingDown, _) => GlobalMountState::Unstaging,
    }
}

fn pod_state(state: JournalState, mounted: bool) -> PodMountState {
    match (state, mounted) {
        (JournalState::Complete, true) => PodMountState::Published,
        // `complete` without a mount (reboot) must be re-published, and a
        // `pending` mount still owes its fsGroup / journal finalization:
        // both re-run the (idempotent) publish path before `Published`.
        (JournalState::Complete | JournalState::Pending, _) => PodMountState::Publishing,
        (JournalState::TearingDown, _) => PodMountState::Unpublishing,
    }
}

struct Ctx<'a> {
    root: &'a File,
    paths: &'a KubeletPaths,
    durable: &'a DurableDirs,
    mounts: &'a MountTable,
    asw: ActualStateOfWorld,
    report: ReconstructionReport,
    accounted: BTreeSet<PathBuf>,
    /// Runtime re-scan of a previously unreadable `pods/` subtree: never
    /// removes anything, and records every staged publication's pod as a
    /// stage consumer (the caller keeps it only if the in-memory stage is
    /// still present).
    rescan: bool,
    /// Re-scan only: unmounted, journal-less pod CSI volume directories
    /// (see [`Rescan::orphans`]).
    orphans: Vec<(PodUid, String)>,
    mounted_gaps: Vec<PathBuf>,
    globals: Vec<(String, String)>,
    /// Recovered identities by `(driver, handle)`.
    volumes: BTreeMap<(String, String), RecoveredVolume>,
    /// Volumes with at least one conflicting pod journal during this scan.
    conflicting_volumes: BTreeSet<(String, String)>,
}

fn conflicting_pod_record(j: &VolData, pod: &PodUid, name: &str, ephemeral: bool) -> bool {
    !j.pending_pv_uid.is_empty()
        || (!j.pod_uid.is_empty() && j.pod_uid != pod.as_str())
        || (!j.spec_vol_id.is_empty() && j.spec_vol_id != name)
        || (!ephemeral
            && !j.volume_lifecycle_mode.is_empty()
            && j.volume_lifecycle_mode != "Persistent")
        || (ephemeral
            && (!j.pv_name.is_empty()
                || !j.pv_uid.is_empty()
                || j.volume_handle != crate::types::inline_handle(pod, name)))
        || j.driver_name.is_empty()
        || j.volume_handle.is_empty()
}

fn capture_root(path: &Path, report: &mut ReconstructionReport) -> Option<crate::observe::Root> {
    crate::csi_block::capture_any(path)
        .map_err(|e| {
            report
                .errors
                .push(format!("{}: root capture failed: {e}", path.display()));
        })
        .ok()
}

impl Ctx<'_> {
    fn record_volume(
        &mut self,
        j: &VolData,
        pods: impl IntoIterator<Item = PodUid>,
        is_stage: bool,
    ) {
        let pods: Vec<PodUid> = pods.into_iter().collect();
        let v = self
            .volumes
            .entry((j.driver_name.clone(), j.volume_handle.clone()))
            .or_insert_with(|| RecoveredVolume {
                driver: j.driver_name.clone(),
                volume_handle: j.volume_handle.clone(),
                ..RecoveredVolume::default()
            });
        if j.pv_name.is_empty() {
            v.unnamed = true;
            if is_stage {
                v.unnamed_stage = true;
            }
            v.unnamed_pods.extend(pods.iter().cloned());
        } else {
            v.pv_names.insert(j.pv_name.clone());
        }
        if !j.pv_uid.is_empty() {
            v.pv_uids.insert(j.pv_uid.clone());
        }
        if !j.pending_pv_uid.is_empty() {
            if !is_stage
                || j.pv_name.is_empty()
                || (!j.pv_uid.is_empty() && j.pv_uid != j.pending_pv_uid)
            {
                self.conflicting_volumes
                    .insert((j.driver_name.clone(), j.volume_handle.clone()));
            }
            if j.pv_uid.is_empty() || j.pv_uid != j.pending_pv_uid {
                v.pending_pv_uids.insert(j.pending_pv_uid.clone());
            }
        }
        v.pods.extend(pods);
    }

    fn remove_stale(&mut self, rel_parent: &str, name: &str, abs: PathBuf) {
        match crate::fsops::cleanup_dir(self.root, self.paths, self.mounts, rel_parent, name) {
            Ok(()) => self.report.removed_stale_dirs.push(abs),
            Err(e) => self.report.errors.push(e.to_string()),
        }
    }

    /// Removes a journal-less, unmounted directory only if it holds exactly
    /// the manager-owned layout (`leaf` empty dir + journal temp file).
    fn remove_if_manager_owned(&mut self, rel_parent: &str, name: &str, abs: PathBuf, leaf: &str) {
        if self.rescan {
            // A runtime re-scan may race a publish that has just created the
            // directory but not yet its journal: never remove anything.
            return;
        }
        match crate::fsops::has_only_manager_layout(&abs, &[leaf], &[VOL_DATA_TMP_FILE]) {
            Ok(true) => self.remove_stale(rel_parent, name, abs),
            Ok(false) => self.report.errors.push(format!(
                "{}: no journal and not a manager-owned layout; left untouched",
                abs.display()
            )),
            Err(e) => self
                .report
                .errors
                .push(format!("{}: {e}; left untouched", abs.display())),
        }
    }

    /// A `pods/` side directory that could not be enumerated (or a pod CSI
    /// volume directory whose `vol_data.json` could not be read): it may
    /// hide a live publication, so it becomes an unresolved hold.
    fn unreadable_pod_dir(&mut self, dir: PathBuf, e: &io::Error) {
        self.report.errors.push(format!(
            "{}: {e} (holding NodeUnstageVolume)",
            dir.display()
        ));
        self.report.unreadable_dirs.push(dir.clone());
        self.report.unresolved_mounts.push(dir);
    }

    fn scan_globals(&mut self) {
        let csi_dir = self.paths.csi_plugins_dir();
        let drivers = match read_dir_names(&csi_dir) {
            Ok(d) => d,
            Err(e) => {
                self.report
                    .errors
                    .push(format!("{}: {e}", csi_dir.display()));
                return;
            }
        };
        for driver in drivers {
            if driver == VOLUME_DEVICES_DIR {
                continue;
            }
            let driver_dir = csi_dir.join(&driver);
            let hashes = match read_dir_names(&driver_dir) {
                Ok(h) => h,
                Err(e) => {
                    self.report
                        .errors
                        .push(format!("{}: {e}", driver_dir.display()));
                    continue;
                }
            };
            for hash in hashes {
                if !is_sha256_hex(&hash) {
                    // Not a `sha256(volumeHandle)` directory: never ours.
                    continue;
                }
                self.scan_global(&driver, &hash, driver_dir.join(&hash));
            }
        }
    }

    /// Durably upgrades a verified pre-RC17 (`bfe1f084d`) global stage journal
    /// to `rkFormat = 1`. Fails closed (`hold_foreign`) if a live mount root
    /// cannot be captured or the durable write fails.
    fn upgrade_legacy_global(
        &mut self,
        j: &VolData,
        dir: &Path,
        staging: &Path,
        mounted: bool,
    ) -> Option<(VolData, Option<crate::observe::Root>)> {
        let root = if mounted {
            let Some(r) = capture_root(staging, &mut self.report) else {
                self.hold_foreign(j, dir, mounted);
                return None;
            };
            Some(r)
        } else {
            None
        };
        // When unmounted (e.g. host reboot during upgrade), demote legacy
        // `complete` to `pending` rather than `complete` with
        // `stage_mounted = false`: in `rkFormat = 1`, `complete && !mount_required`
        // certifies a mountless driver, which pre-RC17 never recorded.
        let upgraded_state = if !mounted && j.state == JournalState::Complete {
            JournalState::Pending
        } else {
            j.state
        };
        let candidate = VolData {
            format: crate::journal::RECORD_FORMAT,
            state: upgraded_state,
            ever_completed: false,
            stage_mounted: mounted,
            stage_mount_required: mounted,
            stage_generation: root.as_ref().map(crate::observe::Root::generation),
            ..j.clone()
        };
        match candidate.upgrade_legacy_durable(
            dir,
            LegacyPreRc17::GlobalStage,
            self.paths.root(),
            self.durable,
        ) {
            Ok((record, upgraded)) => {
                if upgraded {
                    self.report.upgraded_records.push(dir.to_path_buf());
                }
                Some((record, root))
            }
            Err(e) => {
                self.report.errors.push(format!(
                    "{}: legacy global journal upgrade failed: {e}",
                    dir.display()
                ));
                self.hold_foreign(j, dir, mounted);
                None
            }
        }
    }

    fn scan_global(&mut self, driver: &str, hash: &str, dir: PathBuf) {
        let staging = dir.join(CSI_GLOBAL_MOUNT_DIR);
        let mounted =
            self.mounts.is_mount_point(&staging) || crate::observe::is_block_path(&staging);
        let loaded = match VolData::load_for_reconstruct(&dir) {
            Ok(Ok(j)) => j,
            Ok(Err(corrupt)) => return self.report.errors.push(corrupt),
            Err(e) => return self.report.errors.push(format!("{}: {e}", dir.display())),
        };
        let matches =
            |j: &VolData| j.driver_name == driver && sha256_hex(j.volume_handle.as_bytes()) == hash;
        match loaded {
            Some(LoadedJournal::LegacyPreRc17(j, LegacyPreRc17::GlobalStage)) if matches(&j) => {
                if let Some((record, root)) =
                    self.upgrade_legacy_global(&j, &dir, &staging, mounted)
                {
                    self.adopt_global_record(record, staging, mounted, root);
                }
            }
            Some(LoadedJournal::Foreign(j) | LoadedJournal::LegacyPreRc17(j, _)) if matches(&j) => {
                self.hold_foreign(&j, &dir, mounted);
            }
            Some(LoadedJournal::Current(j)) if matches(&j) => {
                self.adopt_global_record(j, staging, mounted, None);
            }
            Some(_) => self.report.errors.push(format!(
                "{}: journal does not match its directory; left untouched",
                dir.display()
            )),
            // Held, reserved and reported once, as unrecorded (never also as
            // a leaked mount): a pod journal referencing it, or a later
            // registration, adopts it (rc17 audit2 r8 S1).
            None if mounted => {
                self.report.unrecorded_stages.push(dir);
                self.accounted.insert(staging);
            }
            None if self.rescan => self.globals.push((driver.to_owned(), hash.to_owned())),
            None => {
                let rel = self.paths.rel_csi_driver_dir(driver);
                self.remove_if_manager_owned(&rel, hash, dir, CSI_GLOBAL_MOUNT_DIR);
            }
        }
    }

    fn adopt_global_record(
        &mut self,
        j: VolData,
        staging: PathBuf,
        mounted: bool,
        pre_captured_root: Option<crate::observe::Root>,
    ) {
        let key = UniqueVolumeName::csi(&j.driver_name, &j.volume_handle);
        // Stage owners are never read from the record (rc17 audit2
        // r8 S1): the pod journals scanned next attribute it.
        self.record_volume(&j, [], true);
        // A record that proves a mount, or a mount observed there
        // now, makes the requirement sticky in actor state.
        let proven = j.mount_required() || mounted;
        let pv = j.pv_name.clone();
        let pv_uid = j.pv_uid.clone();
        let pending_pv_uid = j.pending_pv_uid.clone();
        let malformed_pending = !pending_pv_uid.is_empty()
            && (pv.is_empty() || (!pv_uid.is_empty() && pv_uid != pending_pv_uid));
        let mut global = global_state(j.state, mounted);
        if j.state == JournalState::Pending && j.mount_required() && j.stage_generation.is_none() {
            global = GlobalMountState::Staging;
        }
        let mut root = None;
        let mut foreign_root = None;
        if global == GlobalMountState::Staged
            || (global == GlobalMountState::Unstaging && mounted && j.stage_generation.is_some())
        {
            root = pre_captured_root.or_else(|| capture_root(&staging, &mut self.report));
            // rc17 audit2 r8 S3: another root than the recorded
            // generation is a lost stage (staged again first, never
            // trusted as the old one). r10 (E), RC16FC-05-R9-11: so
            // is a mount where the completed stage recorded none.
            // Its root is kept as rejected evidence: a re-stage that
            // finds that same mount there is held, never adopted.
            let moved = match (&j.stage_generation, &root) {
                (Some(g), Some(r)) => r.generation() != *g,
                (None, Some(_)) => j.state == JournalState::Complete && !j.mount_required(),
                _ => false,
            };
            if moved {
                foreign_root = root.take().map(|r| r.generation());
                if global == GlobalMountState::Staged {
                    global = GlobalMountState::Staging;
                }
            }
        }
        if global == GlobalMountState::Staged {
            self.report.staged += 1;
        } else {
            self.report.uncertain_stages += 1;
        }
        let block = j.block;
        let v = self.asw.entry(
            &key,
            VolumePlugin::Csi,
            Some(CsiIdentity {
                driver: j.driver_name,
                volume_handle: j.volume_handle,
                ephemeral: false,
            }),
        );
        v.block = block;
        v.global = global;
        v.stage_required = Some(true);
        v.reconstructed = true;
        v.stage_dispatched = true;
        v.mount_proven = proven;
        v.stage_pv = pv;
        if malformed_pending {
            self.conflicting_volumes.insert((
                v.csi
                    .as_ref()
                    .map_or_else(String::new, |c| c.driver.clone()),
                v.csi
                    .as_ref()
                    .map_or_else(String::new, |c| c.volume_handle.clone()),
            ));
            v.stage_uid_conflict = true;
            v.stage_pv_uid_durable = !pv_uid.is_empty();
            v.stage_pv_uid = pv_uid;
        } else if !pv_uid.is_empty() {
            v.stage_pv_uid_durable = true;
            v.stage_pv_uid = pv_uid;
        } else if !pending_pv_uid.is_empty() {
            v.stage_pv_uid_durable = false;
            v.stage_pv_uid = pending_pv_uid;
        } else {
            v.stage_pv_uid_durable = false;
            v.stage_pv_uid = String::new();
        }
        v.foreign_root = foreign_root;
        if global == GlobalMountState::Staged || root.is_some() {
            // A `Staged` stage is a live mount point of its recorded
            // generation: trusted, and its root recorded for every
            // later observation.
            v.stage_mounted = Some(true);
            v.stage_root = root;
        }
        self.accounted.insert(staging);
    }

    /// A global record with a foreign format (rc17 audit2 r10 (E)): its
    /// volume is held (reported in use; never staged, published, unstaged
    /// or removed) with an operator hint, and nothing is promoted from it.
    fn hold_foreign(&mut self, j: &VolData, dir: &Path, mounted: bool) {
        let key = UniqueVolumeName::csi(&j.driver_name, &j.volume_handle);
        self.record_volume(j, [], true);
        self.report.uncertain_stages += 1;
        let v = self.asw.entry(
            &key,
            VolumePlugin::Csi,
            Some(CsiIdentity {
                driver: j.driver_name.clone(),
                volume_handle: j.volume_handle.clone(),
                ephemeral: false,
            }),
        );
        v.block = j.block;
        v.global = if mounted {
            GlobalMountState::Staged
        } else {
            GlobalMountState::Staging
        };
        v.stage_required = Some(true);
        v.reconstructed = true;
        v.stage_dispatched = true;
        v.foreign = Some(crate::journal::foreign_record(dir, j.format).to_string());
        v.last_error.clone_from(&v.foreign);
        self.report.foreign_records.push(dir.to_path_buf());
        self.accounted.insert(dir.join(CSI_GLOBAL_MOUNT_DIR));
    }

    /// A pod journal with a foreign format (rc17 audit2 r10 (E)): its
    /// volume is held whole; its live mount stays unattributed (an
    /// unresolved hold).
    fn hold_foreign_publication(
        &mut self,
        j: &VolData,
        pod: &PodUid,
        name: &str,
        dir: PathBuf,
        mounted: bool,
    ) {
        let key = if j.volume_lifecycle_mode == "Ephemeral" {
            UniqueVolumeName::pod_scoped(VolumePlugin::Csi, pod, name)
        } else {
            UniqueVolumeName::csi(&j.driver_name, &j.volume_handle)
        };
        let v = self.asw.entry(
            &key,
            VolumePlugin::Csi,
            Some(CsiIdentity {
                driver: j.driver_name.clone(),
                volume_handle: j.volume_handle.clone(),
                ephemeral: j.volume_lifecycle_mode == "Ephemeral",
            }),
        );
        v.block = j.block;
        if v.global == GlobalMountState::NotStaged && !j.staging_path.is_empty() {
            v.global = GlobalMountState::Staging;
            v.stage_required = Some(true);
            v.stage_dispatched = true;
        }
        v.reconstructed = true;
        v.foreign = Some(crate::journal::foreign_record(&dir, j.format).to_string());
        v.last_error.clone_from(&v.foreign);
        v.adopt(
            pod.clone(),
            ActualPodMount {
                journal_pv: Some(j.pv_name.clone()),
                journal_pv_uid: Some(j.pv_uid.clone()),
                dir_name: name.to_owned(),
                spec_name: name.to_owned(),
                state: pod_state(j.state, mounted),
                applied: None,
                applied_payload_digest: None,
                reconstructed: true,
                recovered: false,
                remount: false,
                root: None,
                lost: false,
                refreshing: false,
                undispatched: false,
                completed_once: true,
            },
        );
        self.report.uncertain_publications += 1;
        self.report.foreign_records.push(dir);
    }

    /// Durably upgrades a verified pre-RC17 (`bfe1f084d`) pod journal to
    /// `rkFormat = 1`. Fails closed (`hold_foreign_publication`) if the volume
    /// is already held as foreign, directory/staging identity mismatches, a
    /// live `complete` mount root cannot be captured, or the durable write
    /// fails.
    fn upgrade_legacy_pod(
        &mut self,
        j: &VolData,
        pod: &PodUid,
        name: &str,
        dir: &Path,
        target: &Path,
        mounted: bool,
    ) -> Option<(VolData, Option<crate::observe::Root>)> {
        let ephemeral = j.volume_lifecycle_mode == "Ephemeral";
        let key = if ephemeral {
            UniqueVolumeName::pod_scoped(VolumePlugin::Csi, pod, name)
        } else {
            UniqueVolumeName::csi(&j.driver_name, &j.volume_handle)
        };
        // Never rewrite a pod journal whose volume is already held as foreign.
        if self.asw.volume(&key).is_some_and(|v| v.foreign.is_some()) {
            self.hold_foreign_publication(j, pod, name, dir.to_path_buf(), mounted);
            return None;
        }
        let staging_ok = if j.staging_path.is_empty() {
            true
        } else {
            !ephemeral
                && Path::new(&j.staging_path)
                    == self
                        .paths
                        .csi_staging_path(&j.driver_name, &j.volume_handle)
        };
        if conflicting_pod_record(j, pod, name, ephemeral)
            || j.pod_uid != pod.as_str()
            || j.spec_vol_id != name
            || j.alias.is_empty()
            || !staging_ok
        {
            self.hold_foreign_publication(j, pod, name, dir.to_path_buf(), mounted);
            return None;
        }
        // A live `complete` publication must yield a verifiable root before
        // we upgrade and attribute its mount.
        let root = if mounted && j.state == JournalState::Complete {
            let Some(r) = capture_root(target, &mut self.report) else {
                self.hold_foreign_publication(j, pod, name, dir.to_path_buf(), mounted);
                return None;
            };
            Some(r)
        } else {
            None
        };
        let candidate = VolData {
            format: crate::journal::RECORD_FORMAT,
            state: j.state,
            ownership_owed: false,
            ever_completed: true,
            stage_mounted: false,
            stage_mount_required: false,
            stage_generation: None,
            ..j.clone()
        };
        match candidate.upgrade_legacy_durable(
            dir,
            LegacyPreRc17::PodPublication,
            self.paths.root(),
            self.durable,
        ) {
            Ok((record, upgraded)) => {
                if upgraded {
                    self.report.upgraded_records.push(dir.to_path_buf());
                }
                Some((record, root))
            }
            Err(e) => {
                self.report.errors.push(format!(
                    "{}: legacy pod journal upgrade failed: {e}",
                    dir.display()
                ));
                self.hold_foreign_publication(j, pod, name, dir.to_path_buf(), mounted);
                None
            }
        }
    }

    fn scan_pod_csi(&mut self, pod: &PodUid, name: &str) {
        let dir = self.paths.pod_volume_dir(pod, VolumePlugin::Csi, name);
        let target = self.paths.csi_publish_target(pod, name);
        let mounted = self.mounts.is_mount_point(&target) || crate::observe::is_block_path(&target);
        // Any mount at the volume directory itself or anywhere beneath it
        // (not only at its `mount` target): without a readable journal such
        // a directory is an unattributed live mount, never an orphan.
        let mounted_any = mounted || !self.mounts.mounts_under(&dir).is_empty();
        let loaded = match VolData::load_for_reconstruct(&dir) {
            Ok(loaded) => loaded,
            // A `vol_data.json` that cannot be *read* (`EIO`, `EACCES`, ...)
            // may hide a live publication exactly like an unreadable
            // directory: hold its volume dir until a re-scan reads it.
            Err(e) => return self.unreadable_pod_dir(dir, &e),
        };
        match loaded {
            Ok(Some(LoadedJournal::LegacyPreRc17(j, LegacyPreRc17::PodPublication))) => {
                if let Some((record, root)) =
                    self.upgrade_legacy_pod(&j, pod, name, &dir, &target, mounted)
                {
                    self.adopt_pod_csi_record(&record, pod, name, &dir, target, mounted, root);
                }
            }
            // rc17 audit2 r10 (E): a foreign pod journal holds its volume;
            // its live mount stays unattributed (an unresolved hold).
            Ok(Some(LoadedJournal::Foreign(j) | LoadedJournal::LegacyPreRc17(j, _))) => {
                self.hold_foreign_publication(&j, pod, name, dir, mounted);
            }
            Ok(Some(LoadedJournal::Current(j))) => {
                self.adopt_pod_csi_record(&j, pod, name, &dir, target, mounted, None);
            }
            // Mounted (at `<dir>`, its target or any path beneath it) without
            // a (readable) journal: left untouched, reported as leaked and
            // held by `find_leaks` (a re-scan's hold sees the same mount).
            Ok(None) if mounted_any => {
                self.report.errors.push(format!(
                    "{}: unattributed live mount without a journal",
                    dir.display()
                ));
                if self.rescan {
                    self.mounted_gaps.push(dir);
                }
            }
            // A runtime re-scan may race a publish that has just created the
            // directory but not yet its journal: the caller decides under
            // the state lock (see [`Rescan::orphans`]).
            Ok(None) if self.rescan => self.orphans.push((pod.clone(), name.to_owned())),
            Ok(None) => {
                let rel = self.paths.rel_pod_plugin_dir(pod, VolumePlugin::Csi);
                self.remove_if_manager_owned(&rel, name, dir, CSI_MOUNT_DIR);
            }
            // Malformed JSON never heals by re-reading: reported once; a
            // live mount beneath it stays an unattributed hold (`find_leaks`).
            Err(corrupt) => self.report.errors.push(corrupt),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn adopt_pod_csi_record(
        &mut self,
        j: &VolData,
        pod: &PodUid,
        name: &str,
        dir: &Path,
        target: PathBuf,
        mounted: bool,
        pre_captured_root: Option<crate::observe::Root>,
    ) {
        let ephemeral = j.volume_lifecycle_mode == "Ephemeral";
        if !ephemeral {
            self.record_volume(j, [pod.clone()], false);
        }
        let key = if ephemeral {
            UniqueVolumeName::pod_scoped(VolumePlugin::Csi, pod, name)
        } else {
            UniqueVolumeName::csi(&j.driver_name, &j.volume_handle)
        };
        // Upstream reconstructs every mounted volume as uncertain and
        // runs `SetUp` again: a live `complete` publication is
        // re-published (and re-verified by its driver) before it
        // counts as `Published`, without any ownership change.
        let conflict = conflicting_pod_record(j, pod, name, ephemeral);
        if conflict {
            if !ephemeral {
                self.conflicting_volumes
                    .insert((j.driver_name.clone(), j.volume_handle.clone()));
            }
            self.report.errors.push(format!(
                "{}: conflicting pod journal identity",
                dir.display()
            ));
        }
        let recovered = !conflict && pod_state(j.state, mounted) == PodMountState::Published;
        // A live target reconstruction trusts: its root is recorded
        // for the republish's observation and later handoffs.
        let root = if recovered {
            pre_captured_root.or_else(|| capture_root(&target, &mut self.report))
        } else {
            None
        };
        let state = if recovered {
            self.report.published += 1;
            PodMountState::Publishing
        } else {
            self.report.uncertain_publications += 1;
            if conflict {
                PodMountState::Publishing
            } else {
                pod_state(j.state, mounted)
            }
        };
        let alias = if !j.alias.is_empty() {
            j.alias.clone()
        } else if !j.spec_vol_id.is_empty() {
            j.spec_vol_id.clone()
        } else {
            name.to_owned()
        };
        let v = self.asw.entry(
            &key,
            VolumePlugin::Csi,
            Some(CsiIdentity {
                driver: j.driver_name.clone(),
                // The path determines an inline identity even when
                // a deleted pod cannot run setup to repair it.
                volume_handle: if ephemeral {
                    crate::types::inline_handle(pod, name)
                } else {
                    j.volume_handle.clone()
                },
                ephemeral,
            }),
        );
        v.block = j.block;
        if v.stage_required.is_none() {
            v.stage_required = Some(!j.staging_path.is_empty());
        }
        if !ephemeral && conflict {
            v.stage_uid_conflict = true;
        }
        if !ephemeral && !j.staging_path.is_empty() {
            self.adopt_unrecorded_stage(&key, j, conflict);
        }
        // Never overwrites another publication of this pod (e.g. an
        // alias-named and a PV-named directory of the same volume):
        // the second one is kept as a duplicate to unpublish.
        if let Some(v) = self.asw.volume_mut(&key) {
            v.adopt(
                pod.clone(),
                ActualPodMount {
                    journal_pv: Some(j.pv_name.clone()),
                    journal_pv_uid: Some(j.pv_uid.clone()),
                    dir_name: name.to_owned(),
                    spec_name: alias,
                    state,
                    applied: None,
                    applied_payload_digest: None,
                    reconstructed: true,
                    recovered,
                    remount: false,
                    root,
                    lost: !conflict && !mounted && j.state == JournalState::Complete,
                    refreshing: false,
                    undispatched: false,
                    completed_once: j.completed_once(),
                },
            );
        }
        // Only a driver-confirmed publication attributes the live
        // mount: a `pending` / `tearingDown` journal may sit on a
        // mount of a different volume's stage (hold it instead).
        if recovered {
            self.accounted.insert(target);
        }
    }

    /// A surviving built-in volume directory.
    ///
    /// * Payload volumes (`Secret`, `ConfigMap`, `downwardAPI`, `projected`)
    ///   are always `Publishing`: a crash may have left a freshly mounted,
    ///   still empty tmpfs, and any of them may be memory-backed (the medium
    ///   is not recorded on disk) with the tmpfs gone after a reboot. Setup
    ///   must (re-)establish the tmpfs and atomically rewrite the payload
    ///   before `wait_for_pod_volumes_mounted` returns.
    /// * `emptyDir` is `Published` only while its mount is still in the
    ///   mount table (it has no payload); otherwise (reboot: a tmpfs is
    ///   gone) setup must re-establish it (or surface its error).
    fn scan_pod_builtin(&mut self, pod: &PodUid, plugin: VolumePlugin, name: &str) {
        let dir = self.paths.pod_volume_dir(pod, plugin, name);
        let state = if plugin == VolumePlugin::EmptyDir && self.mounts.is_mount_point(&dir) {
            PodMountState::Published
        } else {
            PodMountState::Publishing
        };
        let key = UniqueVolumeName::pod_scoped(plugin, pod, name);
        let v = self.asw.entry(&key, plugin, None);
        v.adopt(
            pod.clone(),
            ActualPodMount {
                journal_pv: None,
                journal_pv_uid: None,
                dir_name: name.to_owned(),
                spec_name: name.to_owned(),
                state,
                applied: None,
                applied_payload_digest: None,
                reconstructed: true,
                recovered: false,
                remount: false,
                root: None,
                lost: false,
                refreshing: false,
                undispatched: false,
                completed_once: false,
            },
        );
        self.report.builtin += 1;
        self.accounted.insert(dir);
    }

    fn scan_pods(&mut self) {
        let pods_dir = self.paths.pods_dir();
        let uids = match read_dir_names(&pods_dir) {
            Ok(u) => u,
            Err(e) => return self.unreadable_pod_dir(pods_dir, &e),
        };
        for uid in uids {
            let Ok(pod) = PodUid::new(uid) else {
                continue;
            };
            self.scan_pod_volumes(&pod);
        }
    }

    /// `pods/<uid>/volumes`.
    fn scan_pod_volumes(&mut self, pod: &PodUid) {
        let vols = self.paths.pod_volumes_dir(pod);
        let plugin_dirs = match read_dir_names(&vols) {
            Ok(p) => p,
            Err(e) => return self.unreadable_pod_dir(vols, &e),
        };
        for plugin_dir in plugin_dirs {
            let Some(plugin) = VolumePlugin::from_dir_name(&plugin_dir) else {
                continue;
            };
            self.scan_plugin_dir(pod, plugin, vols.join(&plugin_dir));
        }
    }

    /// `pods/<uid>/volumes/<plugin>`.
    fn scan_plugin_dir(&mut self, pod: &PodUid, plugin: VolumePlugin, plugin_path: PathBuf) {
        let names = match read_dir_names(&plugin_path) {
            Ok(n) => n,
            Err(e) => return self.unreadable_pod_dir(plugin_path, &e),
        };
        for name in names {
            if plugin == VolumePlugin::Csi {
                self.scan_pod_csi(pod, &name);
            } else {
                self.scan_pod_builtin(pod, plugin, &name);
            }
        }
    }

    fn find_leaks(&mut self) {
        let pods_dir = self.paths.pods_dir();
        for base in [pods_dir.clone(), self.paths.csi_plugins_dir()] {
            for point in self.mounts.mounts_under(&base) {
                if !self.accounted.contains(point) {
                    self.report.leaked_mounts.push(point.to_path_buf());
                    if point.starts_with(&pods_dir) {
                        // An unattributed live pod mount may pin a staged
                        // volume: hold every unstage until it is resolved.
                        self.report.unresolved_mounts.push(point.to_path_buf());
                    }
                }
            }
        }
    }

    fn adopt_unrecorded_stage(&mut self, key: &UniqueVolumeName, j: &VolData, conflict: bool) {
        let global = self.paths.csi_global_dir(&j.driver_name, &j.volume_handle);
        let unrecorded = self.report.unrecorded_stages.contains(&global);
        let Some(v) = self.asw.volume_mut(key) else {
            return;
        };
        // The pod journal attributes the stage (rc17 audit2 r8 S1): its volume
        // releases the stage only behind a synced desired state.
        v.reconstructed = true;
        // rc17 audit2 RC16FC-05-D-adopt: a mounted stage of this volume without
        // its global record merges into it; the journal's identity recreates
        // the record before anything else runs.
        if v.global == GlobalMountState::NotStaged && unrecorded {
            let staging = global.join(CSI_GLOBAL_MOUNT_DIR);
            v.global = GlobalMountState::Staged;
            v.stage_required = Some(true);
            v.stage_mounted = Some(true);
            v.stage_root = capture_root(&staging, &mut self.report);
            v.unrecorded = Some(j.pv_name.clone());
            v.stage_dispatched = true;
            v.mount_proven = true;
            v.stage_pv.clone_from(&j.pv_name);
            if !conflict && !j.pv_name.is_empty() {
                v.stage_pv_uid.clone_from(&j.pv_uid);
            }
        }
    }

    /// Conserves a single consistent, non-empty PV UID observed in recovered
    /// pod journals onto a legacy `rkFormat = 1` global stage naming the same
    /// PV, and flags disagreements/unnamed holders conservatively so teardown
    /// never picks one conflicting UID over another.
    fn propagate_stage_pv_uids(&mut self) {
        for ((driver, handle), rec) in &self.volumes {
            let key = UniqueVolumeName::csi(driver, handle);
            let Some(v) = self.asw.volume_mut(&key) else {
                continue;
            };
            if v.foreign.is_some()
                || v.global == GlobalMountState::NotStaged
                || v.csi.as_ref().is_none_or(|c| c.ephemeral)
            {
                continue;
            }
            let all_uids: BTreeSet<&String> = rec
                .pv_uids
                .iter()
                .chain(rec.pending_pv_uids.iter())
                .collect();
            let conflicting = rec.unnamed
                || rec.pv_names.len() > 1
                || all_uids.len() > 1
                || self
                    .conflicting_volumes
                    .contains(&(driver.clone(), handle.clone()));
            if conflicting {
                v.stage_uid_conflict = true;
                if !v.stage_pv_uid_durable {
                    v.stage_pv_uid.clear();
                }
                continue;
            }
            if v.stage_pv_uid.is_empty()
                && !v.stage_pv.is_empty()
                && rec.pv_names.len() == 1
                && rec.pv_names.contains(&v.stage_pv)
                && rec.pv_uids.len() == 1
            {
                if let Some(uid) = rec.pv_uids.first() {
                    v.stage_pv_uid.clone_from(uid);
                    v.stage_pv_uid_durable = false;
                }
            }
        }
    }
}

/// What [`rescan_pod_tree`] found.
#[derive(Debug, Default)]
pub(crate) struct Rescan {
    /// Publications (and stage consumers) of every journal that loaded.
    pub(crate) asw: ActualStateOfWorld,
    /// `unreadable_dirs` lists every directory / journal beneath (or equal
    /// to) the re-scanned one that still failed to read.
    pub(crate) report: ReconstructionReport,
    /// Unmounted pod CSI volume directories without a journal (e.g. a crash
    /// between creating the directory and writing `vol_data.json`, hidden
    /// at startup by an unreadable parent): nothing is removed here; the
    /// caller removes them like startup reconstruction does, under the
    /// state lock, only while no publication of that pod at that directory
    /// is desired or in flight.
    pub(crate) orphans: Vec<(PodUid, String)>,
    /// A mounted CSI directory with no journal on this pass. A hold
    /// scanner may be observing a repair between removal and replacement.
    /// Unlike a corrupt record, absence does not end a prior read retry.
    pub(crate) mounted_gaps: Vec<PathBuf>,
}

/// Re-scans the previously unreadable `pods/` side directory `dir` (`pods/`,
/// `pods/<uid>/volumes`, a plugin directory beneath it, or a pod CSI volume
/// directory whose `vol_data.json` could not be read) with reconstruction's
/// strictness, but *best-effort across siblings*: every journal beneath a
/// readable directory is loaded exactly like at startup (but nothing is
/// removed), so the caller can adopt the publications it was hiding (e.g. a
/// mounted publication of a deleted pod that must now be unpublished) even
/// while a sibling (`pods/B/volumes`) still fails to read.
///
/// [`Rescan::report`]`.unreadable_dirs` lists the directories that still
/// failed: `dir` itself when it cannot be enumerated at all, otherwise the
/// specific still-unreadable children the caller narrows its hold down to.
pub(crate) fn rescan_pod_tree(
    root: &File,
    paths: &KubeletPaths,
    durable: &DurableDirs,
    mounts: &MountTable,
    dir: &Path,
) -> Rescan {
    let mut ctx = Ctx {
        root,
        paths,
        durable,
        mounts,
        asw: ActualStateOfWorld::default(),
        report: ReconstructionReport::default(),
        accounted: BTreeSet::new(),
        rescan: true,
        orphans: Vec::new(),
        mounted_gaps: Vec::new(),
        globals: Vec::new(),
        volumes: BTreeMap::new(),
        conflicting_volumes: BTreeSet::new(),
    };
    let pods_dir = paths.pods_dir();
    let rel: Vec<&str> = dir
        .strip_prefix(&pods_dir)
        .map(|r| {
            r.components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect()
        })
        .unwrap_or_default();
    match rel.as_slice() {
        [] if dir == pods_dir => ctx.scan_pods(),
        [uid, _] => {
            if let Ok(pod) = PodUid::new((*uid).to_owned()) {
                if paths.pod_volumes_dir(&pod) == dir {
                    ctx.scan_pod_volumes(&pod);
                }
            }
        }
        [uid, _, plugin_dir] => {
            if let (Ok(pod), Some(plugin)) = (
                PodUid::new((*uid).to_owned()),
                VolumePlugin::from_dir_name(plugin_dir),
            ) {
                if paths.pod_volumes_dir(&pod).join(plugin_dir) == dir {
                    ctx.scan_plugin_dir(&pod, plugin, dir.to_path_buf());
                }
            }
        }
        // A pod CSI volume dir whose `vol_data.json` could not be read.
        [uid, _, plugin_dir, name] => {
            if let (Ok(pod), Some(VolumePlugin::Csi)) = (
                PodUid::new((*uid).to_owned()),
                VolumePlugin::from_dir_name(plugin_dir),
            ) {
                if paths.pod_volume_dir(&pod, VolumePlugin::Csi, name) == dir {
                    ctx.scan_pod_csi(&pod, name);
                }
            }
        }
        _ => {}
    }
    ctx.report.unreadable_dirs.sort();
    ctx.report.unreadable_dirs.dedup();
    ctx.report.volumes = ctx.volumes.into_values().collect();
    Rescan {
        asw: ctx.asw,
        report: ctx.report,
        orphans: ctx.orphans,
        mounted_gaps: ctx.mounted_gaps,
    }
}

/// Rebuilds the ASW from disk + `mounts`.
pub(crate) fn reconstruct(
    root: &File,
    paths: &KubeletPaths,
    durable: &DurableDirs,
    mounts: &MountTable,
    rescan: bool,
) -> (Rescan, Vec<(String, String)>) {
    let mut ctx = Ctx {
        root,
        paths,
        durable,
        mounts,
        asw: ActualStateOfWorld::default(),
        report: ReconstructionReport::default(),
        accounted: BTreeSet::new(),
        rescan,
        orphans: Vec::new(),
        mounted_gaps: Vec::new(),
        globals: Vec::new(),
        volumes: BTreeMap::new(),
        conflicting_volumes: BTreeSet::new(),
    };
    ctx.scan_globals();
    ctx.scan_pods();
    ctx.propagate_stage_pv_uids();
    ctx.find_leaks();
    ctx.report.unresolved_mounts.sort();
    ctx.report.unresolved_mounts.dedup();
    ctx.report.unreadable_dirs.sort();
    ctx.report.unreadable_dirs.dedup();
    ctx.report.volumes = ctx.volumes.into_values().collect();
    (
        Rescan {
            asw: ctx.asw,
            report: ctx.report,
            orphans: ctx.orphans,
            mounted_gaps: ctx.mounted_gaps,
        },
        ctx.globals,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_and_mountinfo_cross_check() {
        // Reboot: journal complete, mount gone -> re-stage / re-publish.
        assert_eq!(
            global_state(JournalState::Complete, false),
            GlobalMountState::Staging
        );
        assert_eq!(
            pod_state(JournalState::Complete, false),
            PodMountState::Publishing
        );
        // Crash before fsGroup / journal finalization -> not yet Published.
        assert_eq!(
            pod_state(JournalState::Pending, true),
            PodMountState::Publishing
        );
        assert_eq!(
            pod_state(JournalState::Complete, true),
            PodMountState::Published
        );
        assert_eq!(
            global_state(JournalState::Pending, true),
            GlobalMountState::Staged
        );
        assert_eq!(
            pod_state(JournalState::TearingDown, true),
            PodMountState::Unpublishing
        );
    }

    #[test]
    fn hash_dir_names() {
        assert!(is_sha256_hex(&sha256_hex(b"h")));
        assert!(!is_sha256_hex("staging"));
        assert!(!is_sha256_hex(&sha256_hex(b"h").to_uppercase()));
    }
}
