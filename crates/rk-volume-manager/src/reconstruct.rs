//! Startup reconstruction of the Actual State of World from the kubelet
//! directory tree, `vol_data.json` journals and the mount table.
//!
//! | Journal state | Mounted? | Global stage | Pod publication |
//! | :--- | :--- | :--- | :--- |
//! | `complete` | yes | `Staged` | `Published` |
//! | `complete` | no | `Staging` (reboot: re-stage) | `Publishing` (reboot: re-publish) |
//! | `pending` | yes | `Staged` (mountinfo proves it) | `Publishing` (local `fsGroup` + journal finalization still due) |
//! | `pending` | no | `Staging` | `Publishing` |
//! | `tearingDown` | any | `Unstaging` | `Unpublishing` |
//! | missing / corrupt | yes | leaked, untouched | leaked, untouched, **and an unresolved hold** |
//! | missing | no | removed only if the exact manager layout | removed only if the exact manager layout |
//! | built-in `Secret` / `emptyDir` / `projected` dir | no (tmpfs gone) | n/a | `Publishing` (setup re-establishes the tmpfs) |
//! | built-in dir | yes, or a disk-only plugin | n/a | `Published` |
//!
//! Only `Published` releases `wait_for_pod_volumes_mounted`, so a journal
//! that outlived a reboot (or a crash before `fsGroup`) never short-circuits
//! the publish path.
//!
//! *Unresolved holds*: a live mount under `pods/` that no journal accounts
//! for (missing / corrupt `vol_data.json`), or a `pods/` directory that could
//! not be enumerated, may pin any staged volume, so every
//! `NodeUnstageVolume` is blocked while such a mount exists (see
//! `VolumeManager::unresolved_mounts`). Enumeration errors are never
//! silently treated as empty directories.
//!
//! Stale-directory cleanup is restricted to validated manager-owned paths:
//! a 64-hex `sha256(volumeHandle)` directory of a driver (never
//! `volumeDevices/`) or a pod CSI volume directory, each containing nothing
//! but our empty `globalmount` / `mount` leaf and journal temp file.
//!
//! Reconstructed entries are never torn down before the desired state of
//! world has been populated (`VolumeManager::mark_desired_state_populated`),
//! so a restarting kubelet never unmounts volumes of still-running pods.

use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::journal::{JournalState, VolData};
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
    /// Pod publications confirmed (`Published`).
    pub published: usize,
    /// Pod publications with uncertain outcome (including journals whose
    /// mount is gone, and mounts whose local setup is unfinished).
    pub uncertain_publications: usize,
    /// Built-in volume directories adopted.
    pub builtin: usize,
    /// Journal-less, unmounted manager-owned directories that were removed.
    pub removed_stale_dirs: Vec<PathBuf>,
    /// Mount points under the kubelet tree no journal accounts for (left
    /// untouched for an operator; never silently unmounted).
    pub leaked_mounts: Vec<PathBuf>,
    /// Unattributed live pod mounts and unreadable `pods/` directories:
    /// every `NodeUnstageVolume` is held while anything unattributed is
    /// mounted beneath one of these paths.
    pub unresolved_mounts: Vec<PathBuf>,
    /// The subset of [`Self::unresolved_mounts`] that are `pods/`
    /// directories which could not be enumerated: their hold stays until a
    /// re-scan of the directory succeeds (an empty mount table alone never
    /// clears it).
    pub unreadable_dirs: Vec<PathBuf>,
    /// Non-fatal problems (corrupt journals, unreadable dirs, unrecognized
    /// layouts left in place).
    pub errors: Vec<String>,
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
    mounts: &'a MountTable,
    asw: ActualStateOfWorld,
    report: ReconstructionReport,
    accounted: BTreeSet<PathBuf>,
}

impl Ctx<'_> {
    fn remove_stale(&mut self, rel_parent: &str, name: &str, abs: PathBuf) {
        match crate::fsops::cleanup_dir(self.root, self.paths, self.mounts, rel_parent, name) {
            Ok(()) => self.report.removed_stale_dirs.push(abs),
            Err(e) => self.report.errors.push(e.to_string()),
        }
    }

    /// Removes a journal-less, unmounted directory only if it holds exactly
    /// the manager-owned layout (`leaf` empty dir + journal temp file).
    fn remove_if_manager_owned(&mut self, rel_parent: &str, name: &str, abs: PathBuf, leaf: &str) {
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

    /// A `pods/` side directory that could not be enumerated: it may hide a
    /// live publication, so it becomes an unresolved hold.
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

    fn scan_global(&mut self, driver: &str, hash: &str, dir: PathBuf) {
        let staging = dir.join(CSI_GLOBAL_MOUNT_DIR);
        let mounted = self.mounts.is_mount_point(&staging);
        match VolData::load(&dir) {
            Ok(Some(j))
                if j.driver_name == driver && sha256_hex(j.volume_handle.as_bytes()) == hash =>
            {
                let key = UniqueVolumeName::csi(&j.driver_name, &j.volume_handle);
                let global = global_state(j.state, mounted);
                if global == GlobalMountState::Staged {
                    self.report.staged += 1;
                } else {
                    self.report.uncertain_stages += 1;
                }
                let v = self.asw.entry(
                    &key,
                    VolumePlugin::Csi,
                    Some(CsiIdentity {
                        driver: j.driver_name,
                        volume_handle: j.volume_handle,
                        ephemeral: false,
                    }),
                );
                v.global = global;
                v.stage_required = Some(true);
                v.reconstructed = true;
                v.consumers
                    .extend(j.consumers.into_iter().filter_map(|c| PodUid::new(c).ok()));
                self.accounted.insert(staging);
            }
            Ok(Some(_)) => self.report.errors.push(format!(
                "{}: journal does not match its directory; left untouched",
                dir.display()
            )),
            Ok(None) if mounted => {}
            Ok(None) => {
                let rel = self.paths.rel_csi_driver_dir(driver);
                self.remove_if_manager_owned(&rel, hash, dir, CSI_GLOBAL_MOUNT_DIR);
            }
            Err(e) => self.report.errors.push(e.to_string()),
        }
    }

    fn scan_pod_csi(&mut self, pod: &PodUid, name: &str) {
        let dir = self.paths.pod_volume_dir(pod, VolumePlugin::Csi, name);
        let target = self.paths.csi_publish_target(pod, name);
        let mounted = self.mounts.is_mount_point(&target);
        match VolData::load(&dir) {
            Ok(Some(j)) => {
                let ephemeral = j.volume_lifecycle_mode == "Ephemeral";
                let key = if ephemeral {
                    UniqueVolumeName::pod_scoped(VolumePlugin::Csi, pod, name)
                } else {
                    UniqueVolumeName::csi(&j.driver_name, &j.volume_handle)
                };
                let state = pod_state(j.state, mounted);
                if state == PodMountState::Published {
                    self.report.published += 1;
                } else {
                    self.report.uncertain_publications += 1;
                }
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
                        volume_handle: j.volume_handle.clone(),
                        ephemeral,
                    }),
                );
                if v.stage_required.is_none() {
                    v.stage_required = Some(!j.staging_path.is_empty());
                }
                // A publication through a global stage pins that stage even
                // when the global journal predates `rkConsumers` (or lost the
                // entry): the pod is a consumer until the unstage succeeds.
                if !ephemeral
                    && !j.staging_path.is_empty()
                    && v.global != GlobalMountState::NotStaged
                {
                    v.consumers.insert(pod.clone());
                }
                v.pods.insert(
                    pod.clone(),
                    ActualPodMount {
                        dir_name: name.to_owned(),
                        spec_name: alias,
                        state,
                        applied: None,
                        reconstructed: true,
                    },
                );
                self.accounted.insert(target);
            }
            // Mounted without a (readable) journal: left untouched, reported
            // as leaked and held by `find_leaks`.
            Ok(None) if mounted => {}
            Ok(None) => {
                let rel = self.paths.rel_pod_plugin_dir(pod, VolumePlugin::Csi);
                self.remove_if_manager_owned(&rel, name, dir, CSI_MOUNT_DIR);
            }
            Err(e) => self.report.errors.push(e.to_string()),
        }
    }

    /// A surviving built-in volume directory. Volumes that may be
    /// memory-backed (`Secret`, `emptyDir.medium: Memory`, tmpfs-backed
    /// `projected`) are `Published` only while their mount is still in the
    /// mount table; otherwise (reboot: the tmpfs is gone) they stay
    /// `Publishing`, so setup must re-establish the tmpfs (or surface its
    /// error) before `wait_for_pod_volumes_mounted` returns.
    fn scan_pod_builtin(&mut self, pod: &PodUid, plugin: VolumePlugin, name: &str) {
        let dir = self.paths.pod_volume_dir(pod, plugin, name);
        let state = if self.mounts.is_mount_point(&dir) || !may_be_memory_backed(plugin) {
            PodMountState::Published
        } else {
            PodMountState::Publishing
        };
        let key = UniqueVolumeName::pod_scoped(plugin, pod, name);
        let v = self.asw.entry(&key, plugin, None);
        v.pods.insert(
            pod.clone(),
            ActualPodMount {
                dir_name: name.to_owned(),
                spec_name: name.to_owned(),
                state,
                applied: None,
                reconstructed: true,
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
            let vols = self.paths.pod_volumes_dir(&pod);
            let plugin_dirs = match read_dir_names(&vols) {
                Ok(p) => p,
                Err(e) => {
                    self.unreadable_pod_dir(vols, &e);
                    continue;
                }
            };
            for plugin_dir in plugin_dirs {
                let Some(plugin) = VolumePlugin::from_dir_name(&plugin_dir) else {
                    continue;
                };
                let plugin_path = vols.join(&plugin_dir);
                let names = match read_dir_names(&plugin_path) {
                    Ok(n) => n,
                    Err(e) => {
                        self.unreadable_pod_dir(plugin_path, &e);
                        continue;
                    }
                };
                for name in names {
                    if plugin == VolumePlugin::Csi {
                        self.scan_pod_csi(&pod, &name);
                    } else {
                        self.scan_pod_builtin(&pod, plugin, &name);
                    }
                }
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
}

/// Built-in plugins whose volume directory may be a `tmpfs` (the medium is
/// not recorded on disk, so every `emptyDir` counts).
fn may_be_memory_backed(plugin: VolumePlugin) -> bool {
    matches!(
        plugin,
        VolumePlugin::Secret | VolumePlugin::EmptyDir | VolumePlugin::Projected
    )
}

/// Re-runs reconstruction's enumeration of the `pods/` side directory `dir`
/// (`pods/`, `pods/<uid>/volumes` or a plugin directory beneath it) with
/// the same strictness: any entry / file-type error is an error.
///
/// # Errors
/// The first I/O error met (a missing directory is fine).
pub(crate) fn rescan_pod_tree(paths: &KubeletPaths, dir: &Path) -> io::Result<()> {
    fn volumes(vols: &Path) -> io::Result<()> {
        for plugin_dir in read_dir_names(vols)? {
            if VolumePlugin::from_dir_name(&plugin_dir).is_some() {
                read_dir_names(&vols.join(plugin_dir))?;
            }
        }
        Ok(())
    }
    let pods_dir = paths.pods_dir();
    let depth = dir
        .strip_prefix(&pods_dir)
        .map_or(usize::MAX, |rel| rel.components().count());
    match depth {
        0 => {
            for uid in read_dir_names(dir)? {
                if let Ok(pod) = PodUid::new(uid) {
                    volumes(&paths.pod_volumes_dir(&pod))?;
                }
            }
            Ok(())
        }
        2 => volumes(dir),
        _ => read_dir_names(dir).map(drop),
    }
}

/// Rebuilds the ASW from disk + `mounts`.
pub(crate) fn reconstruct(
    root: &File,
    paths: &KubeletPaths,
    mounts: &MountTable,
) -> (ActualStateOfWorld, ReconstructionReport) {
    let mut ctx = Ctx {
        root,
        paths,
        mounts,
        asw: ActualStateOfWorld::default(),
        report: ReconstructionReport::default(),
        accounted: BTreeSet::new(),
    };
    ctx.scan_globals();
    ctx.scan_pods();
    ctx.find_leaks();
    ctx.report.unresolved_mounts.sort();
    ctx.report.unresolved_mounts.dedup();
    ctx.report.unreadable_dirs.sort();
    ctx.report.unreadable_dirs.dedup();
    (ctx.asw, ctx.report)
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
