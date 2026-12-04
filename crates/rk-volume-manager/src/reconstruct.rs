//! Startup reconstruction of the Actual State of World from the kubelet
//! directory tree, `vol_data.json` journals and the mount table.
//!
//! | Journal state | Mounted? | Reconstructed as |
//! | :--- | :--- | :--- |
//! | `complete` | any | `Staged` / `Published` |
//! | `pending` | yes | `Staged` / `Published` (crash after the RPC succeeded) |
//! | `pending` | no | `Staging` / `Publishing` (uncertain: re-issue idempotently or tear down) |
//! | `tearingDown` | any | `Unstaging` / `Unpublishing` (re-issue teardown) |
//! | missing | yes | reported as a leaked mount, never touched |
//! | missing | no | stale directory, removed |
//!
//! Reconstructed entries are never torn down before the desired state of
//! world has been populated (`VolumeManager::mark_desired_state_populated`),
//! so a restarting kubelet never unmounts volumes of still-running pods.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};

use crate::journal::{JournalState, VolData};
use crate::mountinfo::MountTable;
use crate::paths::{CSI_GLOBAL_MOUNT_DIR, KubeletPaths, sha256_hex};
use crate::state::{
    ActualPodMount, ActualStateOfWorld, CsiIdentity, GlobalMountState, PodMountState,
};
use crate::types::{PodUid, UniqueVolumeName, VolumePlugin};

/// What reconstruction found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconstructionReport {
    /// Global CSI stages confirmed (`Staged`).
    pub staged: usize,
    /// Global CSI stages with uncertain outcome (`Staging` / `Unstaging`).
    pub uncertain_stages: usize,
    /// Pod publications confirmed (`Published`).
    pub published: usize,
    /// Pod publications with uncertain outcome.
    pub uncertain_publications: usize,
    /// Built-in volume directories adopted.
    pub builtin: usize,
    /// Journal-less, unmounted directories that were removed.
    pub removed_stale_dirs: Vec<PathBuf>,
    /// Mount points under the kubelet tree no journal accounts for (left
    /// untouched for an operator; never silently unmounted).
    pub leaked_mounts: Vec<PathBuf>,
    /// Non-fatal problems (corrupt journals, unreadable dirs).
    pub errors: Vec<String>,
}

fn read_dir_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|it| {
            it.filter_map(std::result::Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default()
}

fn global_state(state: JournalState, mounted: bool) -> GlobalMountState {
    match (state, mounted) {
        (JournalState::Complete, _) | (JournalState::Pending, true) => GlobalMountState::Staged,
        (JournalState::Pending, false) => GlobalMountState::Staging,
        (JournalState::TearingDown, _) => GlobalMountState::Unstaging,
    }
}

fn pod_state(state: JournalState, mounted: bool) -> PodMountState {
    match (state, mounted) {
        (JournalState::Complete, _) | (JournalState::Pending, true) => PodMountState::Published,
        (JournalState::Pending, false) => PodMountState::Publishing,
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

    fn scan_globals(&mut self) {
        let csi_dir = self.paths.csi_plugins_dir();
        for driver in read_dir_names(&csi_dir) {
            let driver_dir = csi_dir.join(&driver);
            for hash in read_dir_names(&driver_dir) {
                let dir = driver_dir.join(&hash);
                let staging = dir.join(CSI_GLOBAL_MOUNT_DIR);
                let mounted = self.mounts.is_mount_point(&staging);
                match VolData::load(&dir) {
                    Ok(Some(j))
                        if j.driver_name == driver
                            && sha256_hex(j.volume_handle.as_bytes()) == hash =>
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
                        self.accounted.insert(staging);
                    }
                    Ok(Some(_)) => self.report.errors.push(format!(
                        "{}: journal does not match its directory; left untouched",
                        dir.display()
                    )),
                    Ok(None) if mounted => {}
                    Ok(None) => {
                        let rel = self.paths.rel_csi_driver_dir(&driver);
                        self.remove_stale(&rel, &hash, dir);
                    }
                    Err(e) => self.report.errors.push(e.to_string()),
                }
            }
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
                v.pods.insert(
                    pod.clone(),
                    ActualPodMount {
                        spec_name: name.to_owned(),
                        state,
                        applied: None,
                        reconstructed: true,
                    },
                );
                self.accounted.insert(target);
            }
            Ok(None) if mounted => {}
            Ok(None) => {
                let rel = self.paths.rel_pod_plugin_dir(pod, VolumePlugin::Csi);
                self.remove_stale(&rel, name, dir);
            }
            Err(e) => self.report.errors.push(e.to_string()),
        }
    }

    fn scan_pods(&mut self) {
        let pods_dir = self.paths.pods_dir();
        for uid in read_dir_names(&pods_dir) {
            let Ok(pod) = PodUid::new(uid) else {
                continue;
            };
            let vols = self.paths.pod_volumes_dir(&pod);
            for plugin_dir in read_dir_names(&vols) {
                let Some(plugin) = VolumePlugin::from_dir_name(&plugin_dir) else {
                    continue;
                };
                for name in read_dir_names(&vols.join(&plugin_dir)) {
                    if plugin == VolumePlugin::Csi {
                        self.scan_pod_csi(&pod, &name);
                    } else {
                        let key = UniqueVolumeName::pod_scoped(plugin, &pod, &name);
                        let v = self.asw.entry(&key, plugin, None);
                        v.pods.insert(
                            pod.clone(),
                            ActualPodMount {
                                spec_name: name.clone(),
                                state: PodMountState::Published,
                                applied: None,
                                reconstructed: true,
                            },
                        );
                        self.report.builtin += 1;
                        self.accounted
                            .insert(self.paths.pod_volume_dir(&pod, plugin, &name));
                    }
                }
            }
        }
    }

    fn find_leaks(&mut self) {
        for base in [self.paths.pods_dir(), self.paths.csi_plugins_dir()] {
            for point in self.mounts.mounts_under(&base) {
                if !self.accounted.contains(point) {
                    self.report.leaked_mounts.push(point.to_path_buf());
                }
            }
        }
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
    (ctx.asw, ctx.report)
}
