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
///
/// A *global* journal (`plugins/kubernetes.io/csi/<driver>/<sha256(handle)>`)
/// records stage state only: its identity (driver + volume handle, which
/// names its directory), progress ([`JournalState`]; `tearingDown` is the
/// durable unstage intent written before `NodeUnstageVolume`), whether the
/// stage is a mount point, whether it ever proved to need one
/// ([`Self::stage_mount_required`]) and the root it opened to
/// ([`Self::stage_generation`]). It never records stage owners (rc17
/// audit2 r8 S1): the owners of a stage are derived, as upstream does, from
/// the pod journals that reference it and the synced desired state.
///
/// Rollback: rc16 reads `rkConsumers` (rc16 `reconstruct.rs:273-274`) but
/// never for an unstage decision. Its unstage gate (rc16
/// `manager.rs:311-321`) is "no publication left" and then "desired state
/// populated, or not reconstructed"; the list only feeds its unpublish
/// `staged` hint and its pod mount-state reports. An in-use stage always
/// has a pod journal, so a rolled-back rc16 holds it through its
/// publication whatever the list says. Every write here therefore drops
/// `rkConsumers` ([`Self::consumers`] is read, never serialized), so rc16
/// sees an empty list rather than a stale one.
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
    /// Global journals written by rc16 .. rc17 r7: the stage owner list.
    /// Read for compatibility only and never written back (see the
    /// rollback note on [`VolData`]); nothing decides on it.
    #[serde(rename = "rkConsumers", default, skip_serializing)]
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
    /// Pod journals: this publication completed at least once (rc17 audit2
    /// r8 S2). Sticky: set by the `complete` record and carried into the
    /// `pending` journal of every later re-setup (repair of a lost target,
    /// rebind, republish), none of which ever walks ownership again. A
    /// `complete` journal implies it (an rc16 or r7 journal without the
    /// field), so only a publication's first-ever completion walks.
    #[serde(rename = "rkEverCompleted", default, skip_serializing_if = "is_false")]
    pub ever_completed: bool,
    /// Global journals: the completed stage was a mount point at the
    /// staging path. Only then is a missing mount there a *confirmed* loss
    /// of the stage (a driver may stage without a mount, e.g. a symlink);
    /// without it a target's `FAILED_PRECONDITION` only verifies the stage
    /// (rc17 audit2 RC16FC-05-L).
    #[serde(rename = "rkStageMounted", default, skip_serializing_if = "is_false")]
    pub stage_mounted: bool,
    /// Global journals: the stage was once proven a mount point. Sticky
    /// (never cleared by a later stage): a re-stage of such a volume
    /// completes only once a verifiable mount is observed again, so an
    /// idempotent `NodeStageVolume` that left the staging path bare never
    /// erases the proof (rc17 audit2 RC16FC-05-L-restage).
    #[serde(
        rename = "rkStageMountRequired",
        default,
        skip_serializing_if = "is_false"
    )]
    pub stage_mount_required: bool,
    /// Global journals: the root the staging path opened to when the stage
    /// last completed as a mount point.
    #[serde(
        rename = "rkStageGeneration",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub stage_generation: Option<StageGeneration>,
}

/// The identity of a completed stage's root (`statx` of the staging path
/// right after the stage): device, inode and mount id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageGeneration {
    /// Device major.
    pub major: u32,
    /// Device minor.
    pub minor: u32,
    /// Inode.
    pub ino: u64,
    /// Mount id.
    #[serde(rename = "mntId")]
    pub mnt_id: u64,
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

    /// Rewrites the record durably when `changed`, and otherwise still
    /// `fsync`s its directory chain (rc17 audit2 r9 R9-3,
    /// RC16FC-05-D-durability): an earlier attempt may have renamed the file
    /// into place and then failed its directory `fsync`, so a visible
    /// record is never trusted as durable without a successful sync now.
    fn commit(&self, changed: bool, dir: &Path, root: &Path, dirs: &DurableDirs) -> Result<()> {
        if changed {
            self.store_durable(dir, root, dirs)
        } else {
            dirs.sync_chain(dir, root)
        }
    }

    /// Updates only the state (pod journals: an absent journal is left
    /// absent), durably ([`Self::commit`]).
    ///
    /// # Errors
    /// I/O failures, a failed directory `fsync` included.
    pub fn set_state(
        dir: &Path,
        state: JournalState,
        root: &Path,
        dirs: &DurableDirs,
    ) -> Result<()> {
        if let Some(mut d) = Self::load(dir)? {
            let changed = d.state != state;
            d.state = state;
            d.commit(changed, dir, root, dirs)?;
        }
        Ok(())
    }

    /// Records a completed publication: `complete`, no ownership owed any
    /// more, and completed at least once ([`Self::ever_completed`]),
    /// durably. The pod journal must exist (rc17 audit2 r9 R9-6,
    /// RC16FC-05-I-complete): a first handoff never happens without the
    /// durable completion record that attributes the stage to the pod and
    /// keeps its ownership walk from ever repeating.
    ///
    /// # Errors
    /// I/O failures, or an absent journal.
    pub fn set_complete(dir: &Path, root: &Path, dirs: &DurableDirs) -> Result<()> {
        let Some(mut d) = Self::load(dir)? else {
            return Err(absent_pod_journal(dir));
        };
        let changed = d.state != JournalState::Complete || d.ownership_owed || !d.ever_completed;
        d.state = JournalState::Complete;
        d.ownership_owed = false;
        d.ever_completed = true;
        d.commit(changed, dir, root, dirs)
    }

    /// Whether this pod journal shows a completed publication (rc17 audit2
    /// r8 S2): `complete` now, or [`Self::ever_completed`].
    #[must_use]
    pub fn completed_once(&self) -> bool {
        self.state == JournalState::Complete || self.ever_completed
    }

    /// Whether this global record shows a stage once proven a mount point:
    /// the sticky [`Self::stage_mount_required`], or a record written
    /// before it existed that says the completed stage was a mount
    /// ([`Self::stage_mounted`], rc17 audit2 r9 R9-5, RC16FC-05-L-restage).
    #[must_use]
    pub fn mount_required(&self) -> bool {
        self.stage_mount_required || self.stage_mounted
    }

    /// Records a completed stage (`complete`), whether it is a mount point
    /// ([`Self::stage_mounted`]; a mount, or an earlier proof of one
    /// ([`Self::mount_required`]), sets the sticky
    /// [`Self::stage_mount_required`]) and its root generation, durably.
    /// The global journal must exist and name `want`'s volume (rc17 audit2
    /// RC16FC-05-D-unstage; r9 R9-4, RC16FC-05-D-identity): a record of
    /// another volume found here is refused unchanged, never completed.
    ///
    /// # Errors
    /// I/O failures, an absent journal, or one naming another volume.
    pub fn set_stage_complete(
        dir: &Path,
        want: &Self,
        mounted: bool,
        generation: Option<StageGeneration>,
        root: &Path,
        dirs: &DurableDirs,
    ) -> Result<()> {
        let Some(d) = Self::load(dir)? else {
            return Err(absent_record(dir));
        };
        crate::fsops::check_record_identity(dir, &d, want)?;
        let mut next = d.clone();
        next.state = JournalState::Complete;
        next.stage_mounted = mounted;
        next.stage_mount_required = d.mount_required() || mounted;
        next.stage_generation = if mounted { generation } else { None };
        let changed = next != d || !d.consumers.is_empty();
        next.commit(changed, dir, root, dirs)
    }

    /// The global journal's teardown intent (`tearingDown`), written
    /// durably before `NodeUnstageVolume`, and synced again on every retry
    /// that finds it already written ([`Self::commit`]). The journal must
    /// exist and name `want`'s volume (rc17 audit2 RC16FC-05-D-unstage):
    /// the caller recreates it from proof or holds.
    ///
    /// # Errors
    /// I/O failures, an absent journal, or one naming another volume.
    pub fn set_unstaging(dir: &Path, want: &Self, root: &Path, dirs: &DurableDirs) -> Result<()> {
        let Some(mut d) = Self::load(dir)? else {
            return Err(absent_record(dir));
        };
        crate::fsops::check_record_identity(dir, &d, want)?;
        let changed = d.state != JournalState::TearingDown || !d.consumers.is_empty();
        d.state = JournalState::TearingDown;
        d.commit(changed, dir, root, dirs)
    }
}

/// A pod journal that is absent where a completion must be recorded.
#[cold]
#[inline(never)]
fn absent_pod_journal(dir: &Path) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "the pod journal in {} is absent: completion withheld",
            dir.display()
        ),
    )
}

/// A global stage record that is absent where it must exist.
#[cold]
#[inline(never)]
fn absent_record(dir: &Path) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "the global stage record in {} is absent (held)",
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

    /// rc17 audit2 r8 S1 rollback rule: a global record written by r5 .. r7
    /// (`rkConsumers` listed) loses the list on every r8 rewrite, so a
    /// rolled-back rc16 never reads a stale owner list.
    #[test]
    fn every_rewrite_of_a_record_drops_its_inherited_owner_list() {
        let tmp = tempfile::tempdir().unwrap();
        let old = r#"{"driverName":"d","volumeHandle":"h","rkState":"complete","rkConsumers":["a","b"],"rkStageMounted":true}"#;
        std::fs::write(tmp.path().join(VOL_DATA_FILE), old).unwrap();
        let read = VolData::load(tmp.path()).unwrap().unwrap();
        assert_eq!(read.consumers, ["a", "b"], "still readable");
        let on_disk = || std::fs::read_to_string(tmp.path().join(VOL_DATA_FILE)).unwrap();
        // A plain store, a completion that changes nothing else, and the
        // unstage intent: none of them writes the list back.
        read.store(tmp.path()).unwrap();
        assert!(!on_disk().contains("rkConsumers"), "{}", on_disk());
        std::fs::write(tmp.path().join(VOL_DATA_FILE), old).unwrap();
        let (dirs, root) = (DurableDirs::default(), tmp.path());
        let want = VolData {
            driver_name: "d".into(),
            volume_handle: "h".into(),
            ..VolData::default()
        };
        VolData::set_stage_complete(tmp.path(), &want, true, None, root, &dirs).unwrap();
        assert!(!on_disk().contains("rkConsumers"), "{}", on_disk());
        assert!(on_disk().contains(r#""rkStageMountRequired":true"#));
        std::fs::write(tmp.path().join(VOL_DATA_FILE), old).unwrap();
        VolData::set_unstaging(tmp.path(), &want, root, &dirs).unwrap();
        assert!(!on_disk().contains("rkConsumers"), "{}", on_disk());
        assert!(on_disk().contains(r#""rkState":"tearingDown""#));
        // A mount requirement, once proven, survives a mountless completion.
        VolData::set_stage_complete(tmp.path(), &want, true, None, root, &dirs).unwrap();
        VolData::set_stage_complete(tmp.path(), &want, false, None, root, &dirs).unwrap();
        let back = VolData::load(tmp.path()).unwrap().unwrap();
        assert!(back.stage_mount_required && !back.stage_mounted);
        // r9 R9-5: an r7 record that says only `rkStageMounted` keeps the
        // requirement through a mountless completion.
        let r7 =
            r#"{"driverName":"d","volumeHandle":"h","rkState":"complete","rkStageMounted":true}"#;
        std::fs::write(tmp.path().join(VOL_DATA_FILE), r7).unwrap();
        assert!(VolData::load(tmp.path()).unwrap().unwrap().mount_required());
        VolData::set_stage_complete(tmp.path(), &want, false, None, root, &dirs).unwrap();
        assert!(
            VolData::load(tmp.path())
                .unwrap()
                .unwrap()
                .stage_mount_required
        );
    }

    #[test]
    fn durable_store_and_absent_records() {
        let tmp = tempfile::tempdir().unwrap();
        let d = VolData {
            driver_name: "d".into(),
            volume_handle: "h".into(),
            ..VolData::default()
        };
        d.store(tmp.path()).unwrap();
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
        // Absent global record: completion and unstage intent are errors
        // (held), never create one.
        let empty = tempfile::tempdir().unwrap();
        let root = empty.path();
        assert!(VolData::set_stage_complete(empty.path(), &d, true, None, root, &dirs).is_err());
        assert!(VolData::set_unstaging(empty.path(), &d, root, &dirs).is_err());
        assert!(VolData::set_complete(empty.path(), root, &dirs).is_err());
        assert!(VolData::load(empty.path()).unwrap().is_none());
        // r9 R9-4: a record of another volume is refused unchanged.
        let other = VolData {
            volume_handle: "other".into(),
            ..d.clone()
        };
        other.store(empty.path()).unwrap();
        let bytes = std::fs::read(empty.path().join(VOL_DATA_FILE)).unwrap();
        assert!(VolData::set_stage_complete(empty.path(), &d, true, None, root, &dirs).is_err());
        assert!(VolData::set_unstaging(empty.path(), &d, root, &dirs).is_err());
        assert_eq!(
            std::fs::read(empty.path().join(VOL_DATA_FILE)).unwrap(),
            bytes
        );
        // r9 R9-3: an equal-state retry still syncs the directory chain.
        d.store(empty.path()).unwrap();
        VolData::set_unstaging(empty.path(), &d, root, &dirs).unwrap();
        dirs.inject_failure(empty.path(), 1);
        assert!(VolData::set_unstaging(empty.path(), &d, root, &dirs).is_err());
        assert_eq!(dirs.pending_failures(), 0);
    }
}
