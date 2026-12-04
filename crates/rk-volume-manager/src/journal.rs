//! `vol_data.json` intent journal (upstream field names + `rk*` extensions).
//!
//! Written *before* every CSI stage/publish/unpublish/unstage RPC (intent)
//! and updated after it succeeds (completion), atomically via
//! `vol_data.json.tmp` + `rename(2)`. Together with `/proc/self/mountinfo`
//! this lets a restarted kubelet tell "staged" from "maybe staged" without
//! re-issuing work or leaking mounts.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::paths::{VOL_DATA_FILE, VOL_DATA_TMP_FILE};

/// Progress of the operation the journal guards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JournalState {
    /// Stage/publish issued, completion not yet recorded (uncertain).
    #[default]
    Pending,
    /// Stage/publish succeeded.
    Complete,
    /// Unstage/unpublish issued (uncertain).
    TearingDown,
}

/// Contents of `vol_data.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolData {
    /// CSI driver.
    #[serde(rename = "driverName")]
    pub driver_name: String,
    /// Volume handle.
    #[serde(rename = "volumeHandle")]
    pub volume_handle: String,
    /// Pod volume name (pod journals only).
    #[serde(
        rename = "specVolID",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub spec_vol_id: String,
    /// Pod UID (pod journals only).
    #[serde(rename = "podUID", default, skip_serializing_if = "String::is_empty")]
    pub pod_uid: String,
    /// Node name.
    #[serde(rename = "nodeName", default, skip_serializing_if = "String::is_empty")]
    pub node_name: String,
    /// `Persistent` or `Ephemeral`.
    #[serde(
        rename = "volumeLifecycleMode",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub volume_lifecycle_mode: String,
    /// Backing PV (if any).
    #[serde(
        rename = "specVolumeName",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub pv_name: String,
    /// RustKube progress marker.
    #[serde(rename = "rkState", default)]
    pub state: JournalState,
    /// Staging path used for the publish (empty when unstaged driver).
    #[serde(
        rename = "rkStagingPath",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub staging_path: String,
    /// Pod journals: the pod's `pod.spec.volumes[].name` (the directory is
    /// named by the durable PV name, `specVolID`).
    #[serde(
        rename = "rkVolumeAlias",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub alias: String,
    /// Global journals: UIDs of every pod that consumed (or was about to
    /// consume) the stage. Recorded *before* `NodeStageVolume` and before
    /// each staged `NodePublishVolume`, so after a crash a pod still counts
    /// as mounted until the global unstage has completed. Grow-only on
    /// disk; consumers that no longer need the stage are pruned in memory
    /// once the desired state is populated.
    #[serde(rename = "rkConsumers", default, skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<String>,
}

impl VolData {
    /// Reads `<dir>/vol_data.json` (`Ok(None)` if absent).
    ///
    /// # Errors
    /// I/O failures other than `NotFound`, or malformed JSON.
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        match std::fs::read(dir.join(VOL_DATA_FILE)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| {
                crate::error::Error::new(
                    crate::error::ErrorKind::Io,
                    format!("corrupt {}: {e}", dir.join(VOL_DATA_FILE).display()),
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomically and durably (re)writes `<dir>/vol_data.json`: the temp
    /// file is `fsync`ed before the `rename(2)` and the directory after it,
    /// so a power loss leaves either the old or the new journal, never an
    /// empty or torn one.
    ///
    /// # Errors
    /// I/O failures.
    pub fn store(&self, dir: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| crate::error::Error::new(crate::error::ErrorKind::Io, e.to_string()))?;
        let tmp = dir.join(VOL_DATA_TMP_FILE);
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, dir.join(VOL_DATA_FILE))?;
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// [`Self::store`] plus a durable directory chain: every ancestor
    /// directory of `dir` up to and including `durable_root` is `fsync`ed
    /// through `dirs` (see [`DurableDirs::sync_ancestors`]), so the
    /// directory entries of freshly created ancestors (`pods/<uid>/volumes/...`,
    /// `plugins/kubernetes.io/csi/<driver>/...`) survive a power loss
    /// together with the journal inside them. Whether the journal already
    /// existed never decides that the chain is durable: an ancestor whose
    /// `fsync` failed on an earlier attempt is synced again on the retry.
    ///
    /// # Errors
    /// I/O failures.
    pub fn store_durable(&self, dir: &Path, durable_root: &Path, dirs: &DurableDirs) -> Result<()> {
        let fresh = match std::fs::symlink_metadata(dir.join(VOL_DATA_FILE)) {
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => return Err(e.into()),
        };
        self.store(dir)?;
        dirs.sync_ancestors(dir, durable_root, fresh)
    }

    /// Adds `pods` to the consumers of the global journal in `dir` (no-op
    /// when the journal is absent or already lists them).
    ///
    /// # Errors
    /// I/O failures.
    pub fn add_consumers(dir: &Path, pods: &[String]) -> Result<()> {
        if let Some(mut d) = Self::load(dir)? {
            if d.merge_consumers(pods) {
                d.store(dir)?;
            }
        }
        Ok(())
    }

    /// Merges `pods` into [`Self::consumers`] (sorted, deduplicated);
    /// returns whether anything was added.
    pub fn merge_consumers(&mut self, pods: &[String]) -> bool {
        let before = self.consumers.len();
        self.consumers.extend(pods.iter().cloned());
        self.consumers.sort();
        self.consumers.dedup();
        self.consumers.len() != before
    }

    /// Updates only the state.
    ///
    /// # Errors
    /// I/O failures.
    pub fn set_state(dir: &Path, state: JournalState) -> Result<()> {
        if let Some(mut d) = Self::load(dir)? {
            if d.state != state {
                d.state = state;
                d.store(dir)?;
            }
        }
        Ok(())
    }
}

/// In-process record of directories whose entries are known durable.
///
/// A directory is recorded only *after* its `fsync` succeeded, so a failed
/// ancestor `fsync` is retried by the next attempt (even though the journal
/// it guards now exists), while an already-synced chain costs no syscall.
#[derive(Debug, Default)]
pub struct DurableDirs {
    synced: Mutex<BTreeSet<PathBuf>>,
    /// Injected `fsync` failures (`dir -> remaining`), for fault tests.
    faults: Mutex<BTreeMap<PathBuf, u32>>,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl DurableDirs {
    /// Makes the directory chain of `dir` durable: `fsync`s every ancestor
    /// of `dir` (exclusive) up to and including `root` that is not yet
    /// recorded as synced. `fresh` (the journal in `dir` was just created)
    /// first forgets the whole chain: one of its directories may have been
    /// (re)created just now, adding an entry to a parent synced earlier.
    ///
    /// # Errors
    /// The first failed `fsync`; it and every ancestor above it stay
    /// unrecorded, so the next call syncs them again.
    pub fn sync_ancestors(&self, dir: &Path, root: &Path, fresh: bool) -> Result<()> {
        let chain: Vec<&Path> = dir
            .ancestors()
            .skip(1)
            .take_while(|a| a.starts_with(root))
            .collect();
        if fresh {
            let mut synced = locked(&self.synced);
            for a in &chain {
                synced.remove(*a);
            }
        }
        for a in chain {
            if locked(&self.synced).contains(a) {
                continue;
            }
            self.fsync(a)?;
            locked(&self.synced).insert(a.to_path_buf());
        }
        Ok(())
    }

    fn fsync(&self, dir: &Path) -> Result<()> {
        if let Some(left) = locked(&self.faults).get_mut(dir).filter(|n| **n > 0) {
            *left -= 1;
            return Err(crate::error::Error::new(
                crate::error::ErrorKind::Io,
                format!(
                    "fsync {}: Input/output error (EIO, injected)",
                    dir.display()
                ),
            ));
        }
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Fault injection: the next `times` `fsync`s of `dir` fail with `EIO`.
    #[doc(hidden)]
    pub fn inject_failure(&self, dir: &Path, times: u32) {
        locked(&self.faults).insert(dir.to_path_buf(), times);
    }

    /// Fault injection: injected failures not yet consumed.
    #[doc(hidden)]
    #[must_use]
    pub fn pending_failures(&self) -> u32 {
        locked(&self.faults).values().sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_field_names() {
        let d = VolData {
            driver_name: "d".into(),
            volume_handle: "h".into(),
            state: JournalState::Complete,
            ..VolData::default()
        };
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(
            json,
            r#"{"driverName":"d","volumeHandle":"h","rkState":"complete"}"#
        );
        // Upstream-written files (no rk fields) still parse.
        let up: VolData = serde_json::from_str(
            r#"{"driverName":"d","volumeHandle":"h","specVolID":"pv1","attachmentID":"x"}"#,
        )
        .unwrap();
        assert_eq!(up.state, JournalState::Pending);
        assert_eq!(up.spec_vol_id, "pv1");
    }

    #[test]
    fn durable_store_and_consumer_merge() {
        let tmp = tempfile::tempdir().unwrap();
        let mut d = VolData {
            driver_name: "d".into(),
            volume_handle: "h".into(),
            ..VolData::default()
        };
        assert!(d.merge_consumers(&["b".into(), "a".into()]));
        assert!(!d.merge_consumers(&["a".into()]));
        d.store(tmp.path()).unwrap();
        VolData::add_consumers(tmp.path(), &["c".into(), "a".into()]).unwrap();
        let back = VolData::load(tmp.path()).unwrap().unwrap();
        assert_eq!(back.consumers, ["a", "b", "c"]);
        assert!(!tmp.path().join(VOL_DATA_TMP_FILE).exists());
        // First-time durable creation below a not-yet-synced tree.
        let dirs = DurableDirs::default();
        let nested = tmp.path().join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        d.store_durable(&nested, tmp.path(), &dirs).unwrap();
        assert_eq!(VolData::load(&nested).unwrap().unwrap(), d);
        d.store_durable(&nested, tmp.path(), &dirs).unwrap();
        // A failed ancestor fsync is retried although the journal exists.
        let deeper = nested.join("c");
        std::fs::create_dir_all(&deeper).unwrap();
        dirs.inject_failure(&tmp.path().join("a"), 2);
        assert!(d.store_durable(&deeper, tmp.path(), &dirs).is_err());
        assert!(VolData::load(&deeper).unwrap().is_some());
        assert!(d.store_durable(&deeper, tmp.path(), &dirs).is_err());
        assert_eq!(dirs.pending_failures(), 0);
        d.store_durable(&deeper, tmp.path(), &dirs).unwrap();
        // Absent journal: no-op, never creates one.
        let empty = tempfile::tempdir().unwrap();
        VolData::add_consumers(empty.path(), &["a".into()]).unwrap();
        assert!(VolData::load(empty.path()).unwrap().is_none());
    }
}
