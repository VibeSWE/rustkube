//! `vol_data.json` intent journal (upstream field names + `rk*` extensions).
//!
//! Written *before* every CSI stage/publish/unpublish/unstage RPC (intent)
//! and updated after it succeeds (completion), atomically via
//! `vol_data.json.tmp` + `rename(2)`. Together with `/proc/self/mountinfo`
//! this lets a restarted kubelet tell "staged" from "maybe staged" without
//! re-issuing work or leaking mounts.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

use crate::error::{Error, ErrorKind, Result};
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
    /// Pod journals: the kubelet-applied ownership (`fsGroup`) of this
    /// publication is still owed. Set with the `pending` intent before the
    /// first `NodePublishVolume` of a target that was not mounted, cleared
    /// only by the `complete` record written once the walk finished (or was
    /// decided against because another verified user already shares the
    /// volume): a crash before or during the walk leaves it set, so the
    /// retry finishes the walk, and an uncertain sharing state holds the
    /// retry instead of completing without it.
    #[serde(rename = "rkOwnershipOwed", default, skip_serializing_if = "is_false")]
    pub ownership_owed: bool,
    /// Global journals: the completed stage was a mount point at the
    /// staging path. Only then is a missing mount there a *confirmed* loss
    /// of the stage (a driver may stage without a mount, e.g. a symlink);
    /// without it a target's `FAILED_PRECONDITION` only verifies the stage
    /// (rc17 audit2 RC16FC-05-L).
    #[serde(rename = "rkStageMounted", default, skip_serializing_if = "is_false")]
    pub stage_mounted: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` signature
const fn is_false(b: &bool) -> bool {
    !*b
}

impl VolData {
    /// Reads `<dir>/vol_data.json` (`Ok(None)` if absent).
    ///
    /// # Errors
    /// I/O failures other than `NotFound`, or malformed JSON.
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        match Self::load_classified(dir) {
            Ok(Ok(j)) => Ok(j),
            Ok(Err(corrupt)) => Err(crate::error::Error::new(
                crate::error::ErrorKind::Io,
                corrupt,
            )),
            Err(e) => Err(e.into()),
        }
    }

    /// [`Self::load`] keeping the two failure classes apart: the outer
    /// `Err` is an I/O error reading the file (`EIO`, `EACCES`, `EISDIR`,
    /// ...; never `NotFound`), which may be transient, while the inner
    /// `Err` describes malformed JSON, which a re-read never fixes.
    ///
    /// # Errors
    /// I/O failures other than `NotFound`.
    pub(crate) fn load_classified(
        dir: &Path,
    ) -> std::io::Result<core::result::Result<Option<Self>, String>> {
        match std::fs::read(dir.join(VOL_DATA_FILE)) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("corrupt {}: {e}", dir.join(VOL_DATA_FILE).display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Ok(None)),
            Err(e) => Err(e),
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
        self.write_renamed(dir)?;
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Writes + `fsync`s `vol_data.json.tmp` and renames it over the
    /// journal; the directory `fsync` is the caller's.
    fn write_renamed(&self, dir: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| crate::error::Error::new(crate::error::ErrorKind::Io, e.to_string()))?;
        let tmp = dir.join(VOL_DATA_TMP_FILE);
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, dir.join(VOL_DATA_FILE))?;
        Ok(())
    }

    /// [`Self::store`] plus a durable directory chain: `dir` itself and
    /// every ancestor of it up to and including `durable_root` are
    /// `fsync`ed through `dirs` on *every* call (see
    /// [`DurableDirs::sync_chain`]), so the directory entries of freshly
    /// created ancestors (`pods/<uid>/volumes/...`,
    /// `plugins/kubernetes.io/csi/<driver>/...`) survive a power loss
    /// together with the journal inside them. Nothing is cached: whether
    /// the journal already existed, or an earlier attempt (or another
    /// actor) synced a shared ancestor, never skips a `fsync`.
    ///
    /// # Errors
    /// I/O failures.
    pub fn store_durable(&self, dir: &Path, durable_root: &Path, dirs: &DurableDirs) -> Result<()> {
        self.write_renamed(dir)?;
        dirs.sync_chain(dir, durable_root)
    }

    /// Adds `pods` to the consumers of the global journal in `dir`. An
    /// absent journal is an error: the global journal is the only truth for
    /// stage ownership, so a credit never silently succeeds without it
    /// (rc17 audit2 RC16FC-05-D-journal). Whenever the journal exists, its
    /// directory chain up to `durable_root` is `fsync`ed through `dirs` —
    /// *also* when it already lists every pod: an earlier attempt may have
    /// renamed the updated journal into place and then failed its
    /// directory `fsync`, so a retry must never return before the rename
    /// is durable (the caller deletes the pod journal right after).
    ///
    /// # Errors
    /// I/O failures, or an absent journal.
    pub fn add_consumers(
        dir: &Path,
        pods: &[String],
        durable_root: &Path,
        dirs: &DurableDirs,
    ) -> Result<()> {
        let Some(mut d) = Self::load(dir)? else {
            return Err(absent_owner_record(dir));
        };
        if d.merge_consumers(pods) {
            d.write_renamed(dir)?;
        }
        dirs.sync_chain(dir, durable_root)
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

    /// Records a completed publication: `complete`, and no ownership owed
    /// any more.
    ///
    /// # Errors
    /// I/O failures.
    pub fn set_complete(dir: &Path) -> Result<()> {
        if let Some(mut d) = Self::load(dir)? {
            if d.state != JournalState::Complete || d.ownership_owed {
                d.state = JournalState::Complete;
                d.ownership_owed = false;
                d.store(dir)?;
            }
        }
        Ok(())
    }

    /// Records a completed stage (`complete`) and whether it is a mount
    /// point ([`Self::stage_mounted`]).
    ///
    /// # Errors
    /// I/O failures.
    pub fn set_stage_complete(dir: &Path, mounted: bool) -> Result<()> {
        if let Some(mut d) = Self::load(dir)? {
            if d.state != JournalState::Complete || d.stage_mounted != mounted {
                d.state = JournalState::Complete;
                d.stage_mounted = mounted;
                d.store(dir)?;
            }
        }
        Ok(())
    }

    /// Rewrites the stage owners of the global journal in `dir` as one
    /// atomic step: `(on disk ∪ keep) \ retire`, never written empty (an
    /// owner set that would be is left as it is). Growing and shrinking in
    /// one `rename(2)` leaves a crash with the old or the new set, so the
    /// durable owners are always a superset of the pods still holding the
    /// stage (rc17 audit2 RC16FC-05-D). The directory chain is `fsync`ed
    /// on every call. An absent journal is an error, never a silent
    /// success (rc17 audit2 RC16FC-05-D-journal): the caller holds.
    ///
    /// # Errors
    /// I/O failures, or an absent journal.
    pub fn record_owners(
        dir: &Path,
        keep: &[String],
        retire: &[String],
        durable_root: &Path,
        dirs: &DurableDirs,
    ) -> Result<()> {
        let Some(mut d) = Self::load(dir)? else {
            return Err(absent_owner_record(dir));
        };
        let before = d.consumers.clone();
        d.merge_consumers(keep);
        d.consumers.retain(|c| !retire.contains(c));
        if d.consumers.is_empty() {
            d.consumers = before.clone();
            d.merge_consumers(keep);
        }
        if d.consumers != before {
            d.write_renamed(dir)?;
        }
        dirs.sync_chain(dir, durable_root)
    }

    /// Removes `pods` from the consumers of the global journal in `dir`
    /// (no-op when the journal is absent or lists none of them), durably:
    /// a stage consumer that departed (deleted pod, released by the
    /// kubelet) never pins the stage again after a restart.
    ///
    /// # Errors
    /// I/O failures.
    pub fn remove_consumers(
        dir: &Path,
        pods: &[String],
        durable_root: &Path,
        dirs: &DurableDirs,
    ) -> Result<()> {
        if let Some(mut d) = Self::load(dir)? {
            let before = d.consumers.len();
            d.consumers.retain(|c| !pods.contains(c));
            if d.consumers.len() != before {
                d.write_renamed(dir)?;
            }
            dirs.sync_chain(dir, durable_root)?;
        }
        Ok(())
    }
}

/// An owner credit or retirement whose global journal is absent.
#[cold]
#[inline(never)]
fn absent_owner_record(dir: &Path) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "the global stage record in {} is absent: stage owners not recorded (held)",
            dir.display()
        ),
    )
}

/// Zero-cache durable directory-chain `fsync`er for journal directories.
///
/// [`Self::sync_chain`] `fsync`s the journal directory and *every* ancestor
/// up to the kubelet root unconditionally, on every stage / publish intent
/// (fresh journal or retry over an existing one). It records nothing that
/// could ever skip a later `fsync`, so neither a failed `fsync` (of the
/// journal directory after the `rename(2)` or of any ancestor) nor two
/// actors creating sibling directories under a shared parent can leave a
/// directory entry undurable when the CSI RPC is issued. The cost is a few
/// directory `fsync`s per (cold, per-mount) stage / publish.
///
/// It only holds test hooks: injected `fsync` failures and an optional
/// trace of every successful `fsync`.
#[derive(Debug, Default)]
pub struct DurableDirs {
    /// Injected `fsync` failures (`dir -> remaining`), for fault tests.
    faults: Mutex<BTreeMap<PathBuf, u32>>,
    /// Successful `fsync`s, recorded only while a test enabled tracing.
    trace: Mutex<Option<SyncTrace>>,
}

/// One traced directory `fsync` (test hook, see [`DurableDirs::trace_into`]).
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncRecord {
    /// The synced directory.
    pub dir: PathBuf,
    /// Its entry names right after the `fsync` (sorted).
    pub entries: Vec<OsString>,
}

/// Shared sink of [`SyncRecord`]s (test hook).
#[doc(hidden)]
pub type SyncTrace = Arc<Mutex<Vec<SyncRecord>>>;

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl DurableDirs {
    /// Makes the directory chain of `dir` durable: `fsync`s `dir` itself
    /// and then every ancestor of it up to and including `root`, always.
    ///
    /// # Errors
    /// The first failed `fsync` (the next call syncs the whole chain again).
    pub fn sync_chain(&self, dir: &Path, root: &Path) -> Result<()> {
        for a in dir.ancestors().take_while(|a| a.starts_with(root)) {
            self.fsync(a)?;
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
        let sink = locked(&self.trace).clone();
        if let Some(sink) = sink {
            let mut entries: Vec<OsString> = std::fs::read_dir(dir)?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<std::io::Result<_>>()?;
            entries.sort();
            locked(&sink).push(SyncRecord {
                dir: dir.to_path_buf(),
                entries,
            });
        }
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

    /// Test hook: records every later successful `fsync` into `sink`.
    #[doc(hidden)]
    pub fn trace_into(&self, sink: SyncTrace) {
        *locked(&self.trace) = Some(sink);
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
        VolData::add_consumers(
            tmp.path(),
            &["c".into(), "a".into()],
            tmp.path(),
            &DurableDirs::default(),
        )
        .unwrap();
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
        // Every call syncs the journal dir and the whole chain, always.
        let trace = SyncTrace::default();
        dirs.trace_into(Arc::clone(&trace));
        d.store_durable(&deeper, tmp.path(), &dirs).unwrap();
        d.store_durable(&deeper, tmp.path(), &dirs).unwrap();
        let synced: Vec<PathBuf> = locked(&trace).iter().map(|r| r.dir.clone()).collect();
        let chain = [
            deeper.clone(),
            nested.clone(),
            tmp.path().join("a"),
            tmp.path().to_path_buf(),
        ];
        assert_eq!(synced, [chain.clone(), chain].concat());
        // Absent journal: an error (held), never creates one.
        let empty = tempfile::tempdir().unwrap();
        assert!(VolData::add_consumers(empty.path(), &["a".into()], empty.path(), &dirs).is_err());
        assert!(
            VolData::record_owners(empty.path(), &["a".into()], &[], empty.path(), &dirs).is_err()
        );
        assert!(VolData::load(empty.path()).unwrap().is_none());
    }
}
