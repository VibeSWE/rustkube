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
/// Format (rc17 audit2 r10 (E)): every write stamps [`RECORD_FORMAT`]
/// ([`Self::format`]). A record with any other format (an rc16 .. r9
/// record, or an upstream-format `vol_data.json`) is *foreign*:
/// [`Self::load`] refuses it, so it is never published, completed,
/// unstaged, rewritten or removed, and reconstruction holds its volume
/// with an operator hint. Nothing is upgraded or promoted from it (no
/// production store has such records: rc16 was never rolled out).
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
    /// Backing PV UID (when known), persisted for cold-restart incarnation
    /// continuity; absent in older `rkFormat = 1` records and never invented.
    #[serde(rename = "rkPvUID", default, skip_serializing_if = "String::is_empty")]
    pub pv_uid: String,
    /// Provisional backing PV UID persisted on a legacy named stage-only global
    /// journal while an active recovery hold defers promotion to [`Self::pv_uid`].
    /// Never promotes unnamed/foreign records and never authorizes ambiguous
    /// non-holder publishing; cleared once established in [`Self::pv_uid`] or on
    /// conflicted teardown.
    #[serde(
        rename = "rkPendingPvUID",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub pending_pv_uid: String,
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
    /// The record format ([`RECORD_FORMAT`] for every record written now;
    /// `0` when absent).
    #[serde(rename = "rkFormat", default)]
    pub format: u32,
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
    /// Global teardown also retains whether staging completed.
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

/// The current `vol_data.json` format (`rkFormat`), stamped by every write;
/// a record with another one is foreign and held (see [`VolData`]).
pub(crate) const RECORD_FORMAT: u32 = 1;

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

/// How [`VolData::set_stage_complete_with`] handles PV UID fields on stage completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageUidMode {
    /// Promote a matching legacy or pending UID into established `rkPvUID`.
    Promote,
    /// Defer promotion of empty `rkPvUID` into `rkPendingPvUID`, preserving any
    /// preexisting established `rkPvUID` already durable on disk.
    HoldProvisional,
    /// Absent-stage rebuild that encountered an active hold before completion:
    /// demote an uncompleted `Pending` record's `rkPvUID` into `rkPendingPvUID`.
    DemoteUncompleted,
}

impl VolData {
    /// Reads `<dir>/vol_data.json` (`Ok(None)` if absent).
    ///
    /// # Errors
    /// I/O failures other than `NotFound`, malformed JSON, or a foreign
    /// record ([`Self::is_current`]: held, never used or rewritten).
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        Self::load_current(dir, ErrorKind::Io)
    }

    fn load_current(dir: &Path, malformed: ErrorKind) -> Result<Option<Self>> {
        match Self::load_classified(dir) {
            Ok(Ok(Some(j))) if !j.is_current() => Err(foreign_record(dir, j.format)),
            Ok(Ok(j)) => Ok(j),
            Ok(Err(corrupt)) => Err(Error::new(malformed, corrupt)),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether this record has the current format ([`RECORD_FORMAT`]).
    #[must_use]
    pub const fn is_current(&self) -> bool {
        self.format == RECORD_FORMAT
    }

    /// [`Self::load`] keeping the two failure classes apart: the outer
    /// `Err` is an I/O error reading the file (`EIO`, `EACCES`, `EISDIR`,
    /// ...; never `NotFound`), which may be transient, while the inner
    /// `Err` describes malformed JSON, which a re-read never fixes. A
    /// foreign record is returned as it is: the caller checks
    /// [`Self::is_current`].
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
    pub(crate) fn write_renamed(&self, dir: &Path) -> Result<()> {
        self.write_renamed_file(dir).map(drop)
    }

    /// Retain a handle to the exact inode renamed into place. An operation
    /// cancelled during the following directory sync must distinguish a
    /// replacement even when both records serialize to identical bytes.
    pub(crate) fn write_renamed_file(&self, dir: &Path) -> Result<std::fs::File> {
        let stamped = Self {
            format: RECORD_FORMAT,
            ..self.clone()
        };
        let bytes = serde_json::to_vec(&stamped)
            .map_err(|e| crate::error::Error::new(crate::error::ErrorKind::Io, e.to_string()))?;
        let tmp = dir.join(VOL_DATA_TMP_FILE);
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, dir.join(VOL_DATA_FILE))?;
        Ok(f)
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

    /// Updates only the state of an existing pod journal, durably ([`Self::commit`]).
    ///
    /// # Errors
    /// I/O failures (a failed directory `fsync` included) or an absent journal.
    pub fn set_state(
        dir: &Path,
        state: JournalState,
        root: &Path,
        dirs: &DurableDirs,
    ) -> Result<()> {
        let Some(mut d) = Self::load(dir)? else {
            return Err(absent_pod_journal(dir));
        };
        let changed = d.state != state;
        d.state = state;
        d.commit(changed, dir, root, dirs)?;
        Ok(())
    }

    /// Records a completed publication: `complete`, no ownership owed any
    /// more, and completed at least once ([`Self::ever_completed`]),
    /// durably. The pod journal must exist (rc17 audit2 r9 R9-6,
    /// RC16FC-05-I-complete): a first handoff never happens without the
    /// durable completion record that attributes the stage to the pod and
    /// keeps its ownership walk from ever repeating. It must name `want`'s
    /// pod and volume (driver, handle, and PV when both name one; rc17
    /// audit2 r10 (D), RC16FC-05-R9-08): a journal of another volume found
    /// here is refused unchanged, and the caller hands nothing off.
    ///
    /// # Errors
    /// I/O failures, an absent journal, or one naming another pod or volume.
    pub fn set_complete(dir: &Path, want: &Self, root: &Path, dirs: &DurableDirs) -> Result<()> {
        let Some(mut d) = Self::load(dir)? else {
            return Err(absent_pod_journal(dir));
        };
        crate::fsops::check_record_identity(dir, &d, want)?;
        let mut changed =
            d.state != JournalState::Complete || d.ownership_owed || !d.ever_completed;
        if can_promote_uid(&d, want) {
            d.pv_uid.clone_from(&want.pv_uid);
            d.pending_pv_uid.clear();
            changed = true;
        }
        d.state = JournalState::Complete;
        d.ownership_owed = false;
        d.ever_completed = true;
        d.commit(changed, dir, root, dirs)
    }

    /// Whether this pod journal shows a completed publication (rc17 audit2
    /// r8 S2): `complete` now, or [`Self::ever_completed`] (a current
    /// `complete` record always has both).
    #[must_use]
    pub fn completed_once(&self) -> bool {
        self.state == JournalState::Complete || self.ever_completed
    }

    /// Whether this global record shows a stage once proven a mount point:
    /// the sticky [`Self::stage_mount_required`], or a completion that was
    /// a mount ([`Self::stage_mounted`], rc17 audit2 RC16FC-05-L-restage).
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
        Self::set_stage_complete_with(
            dir,
            want,
            mounted,
            generation,
            StageUidMode::Promote,
            root,
            dirs,
        )
        .map(|_| ())
    }

    pub(crate) fn set_stage_complete_with(
        dir: &Path,
        want: &Self,
        mounted: bool,
        generation: Option<StageGeneration>,
        uid_mode: StageUidMode,
        root: &Path,
        dirs: &DurableDirs,
    ) -> Result<bool> {
        let Some(d) = Self::load(dir)? else {
            return Err(absent_record(dir));
        };
        crate::fsops::check_record_identity(dir, &d, want)?;
        let mut next = d.clone();
        if can_promote_uid(&next, want) {
            if uid_mode == StageUidMode::Promote {
                next.pv_uid.clone_from(&want.pv_uid);
                next.pending_pv_uid.clear();
            } else {
                next.pending_pv_uid.clone_from(&want.pv_uid);
            }
        } else if uid_mode == StageUidMode::DemoteUncompleted
            && !d.completed_once()
            && !next.pv_name.is_empty()
            && !next.pv_uid.is_empty()
            && next.pv_uid == want.pv_uid
        {
            next.pending_pv_uid = std::mem::take(&mut next.pv_uid);
        }
        next.state = JournalState::Complete;
        next.stage_mounted = mounted;
        next.stage_mount_required = d.mount_required() || mounted;
        next.stage_generation = if mounted { generation } else { None };
        let changed = next != d;
        next.commit(changed, dir, root, dirs)?;
        Ok(!next.pv_uid.is_empty())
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
        Self::set_unstaging_with(dir, want, false, root, dirs)
    }

    pub(crate) fn set_unstaging_with(
        dir: &Path,
        want: &Self,
        clear_pending_on_conflict: bool,
        root: &Path,
        dirs: &DurableDirs,
    ) -> Result<()> {
        let Some(mut d) = Self::load(dir)? else {
            return Err(absent_record(dir));
        };
        crate::fsops::check_record_identity(dir, &d, want)?;
        let mut changed = d.state != JournalState::TearingDown;
        if can_promote_uid(&d, want) {
            d.pv_uid.clone_from(&want.pv_uid);
            d.pending_pv_uid.clear();
            changed = true;
        } else if clear_pending_on_conflict
            && want.pv_uid.is_empty()
            && !d.pending_pv_uid.is_empty()
        {
            d.pending_pv_uid.clear();
            changed = true;
        }
        // Preserve negative mount evidence across retries and restart.
        d.ever_completed |= d.state == JournalState::Complete;
        d.state = JournalState::TearingDown;
        d.commit(changed, dir, root, dirs)
    }

    /// Checks an existing current-format record against `want`, and when it is
    /// a legacy `rkFormat = 1` record naming the same PV without `rkPvUID`
    /// while `want` carries a non-empty UID, durably writes `want.pv_uid`
    /// while preserving all other journal fields.
    ///
    /// Returns `Ok(false)` when no record exists at `dir`, `Ok(true)` when a
    /// valid record is present (promoted durably if eligible, or synced when
    /// `sync` is true). Refuses foreign formats, identity conflicts, and (when
    /// `require_complete`) non-`Complete` records unchanged.
    ///
    /// # Errors
    /// I/O or sync failures, foreign/corrupt records, identity conflicts, or
    /// an incomplete record when `require_complete` is true.
    pub fn check_and_promote_uid(
        dir: &Path,
        want: &Self,
        require_complete: bool,
        sync: bool,
        root: &Path,
        dirs: &DurableDirs,
    ) -> Result<bool> {
        let Some(mut d) = Self::load(dir)? else {
            return Ok(false);
        };
        crate::fsops::check_record_identity(dir, &d, want)?;
        if require_complete && d.state != JournalState::Complete {
            return Err(Error::new(
                ErrorKind::NotPublished,
                format!(
                    "the journal in {} is {:?}, not complete: held",
                    dir.display(),
                    d.state
                ),
            ));
        }
        if can_promote_uid(&d, want) {
            d.pv_uid.clone_from(&want.pv_uid);
            d.pending_pv_uid.clear();
            d.store_durable(dir, root, dirs)?;
        } else if sync {
            dirs.sync_chain(dir, root)?;
        }
        Ok(true)
    }

    /// Durably records a provisional `rkPendingPvUID` on an existing current-format
    /// named legacy global journal while an active recovery hold defers promotion to
    /// `rkPvUID`. Preserves all other fields and refuses foreign, corrupt, unnamed,
    /// contradictory, or conflicting-UID records unchanged.
    ///
    /// Returns `Ok(false)` when absent or ineligible (unnamed/empty UID), `Ok(true)`
    /// when a matching established or pending UID is now durable on disk.
    ///
    /// # Errors
    /// I/O or sync failures, foreign/corrupt records, or identity/UID conflicts.
    pub fn record_pending_pv_uid(
        dir: &Path,
        want: &Self,
        root: &Path,
        dirs: &DurableDirs,
    ) -> Result<bool> {
        let Some(mut d) = Self::load(dir)? else {
            return Ok(false);
        };
        crate::fsops::check_record_identity(dir, &d, want)?;
        if d.pv_name.is_empty() || d.pv_name != want.pv_name || want.pv_uid.is_empty() {
            return Ok(false);
        }
        if !d.pv_uid.is_empty() {
            dirs.sync_chain(dir, root)?;
            return Ok(true);
        }
        let changed = d.pending_pv_uid != want.pv_uid;
        d.pending_pv_uid.clone_from(&want.pv_uid);
        d.commit(changed, dir, root, dirs)?;
        Ok(true)
    }

    /// Durably promotes an already-recorded `rkPendingPvUID` to `rkPvUID` once
    /// recovery holds have cleared cleanly, preserving all other journal fields.
    ///
    /// Only a matching pending UID may be promoted. A previous attempt may
    /// already have renamed the record before a directory sync failed. In
    /// that case, re-sync the identical established record before success.
    ///
    /// # Errors
    /// I/O or sync failures, foreign/corrupt records, or identity/UID conflicts.
    pub fn promote_pending_pv_uid(
        dir: &Path,
        want: &Self,
        root: &Path,
        dirs: &DurableDirs,
    ) -> Result<bool> {
        // The hold rescanner retries I/O. Malformed bytes require repair
        // and must remain untouched without keeping the rescanner alive.
        let Some(mut d) = Self::load_current(dir, ErrorKind::NotPublished)? else {
            return Ok(false);
        };
        crate::fsops::check_record_identity(dir, &d, want)?;
        if d.pv_name.is_empty() || d.pv_name != want.pv_name || want.pv_uid.is_empty() {
            return Ok(false);
        }
        if d.pv_uid == want.pv_uid && d.pending_pv_uid.is_empty() {
            dirs.sync_chain(dir, root)?;
            return Ok(true);
        }
        if !d.pv_uid.is_empty() || d.pending_pv_uid != want.pv_uid {
            return Ok(false);
        }
        d.pv_uid.clone_from(&want.pv_uid);
        d.pending_pv_uid.clear();
        d.store_durable(dir, root, dirs)?;
        Ok(true)
    }
}

/// Whether an existing current-format record naming a known PV may durably
/// learn `want.pv_uid` without promoting an unnamed/unknown holder.
#[must_use]
pub(crate) fn can_promote_uid(have: &VolData, want: &VolData) -> bool {
    have.pv_uid.is_empty()
        && !want.pv_uid.is_empty()
        && !have.pv_name.is_empty()
        && have.pv_name == want.pv_name
        && (have.pending_pv_uid.is_empty() || have.pending_pv_uid == want.pv_uid)
}

/// A record with another format than [`RECORD_FORMAT`] (rc17 audit2 r10
/// (E)): held, never used, rewritten or removed.
#[cold]
#[inline(never)]
pub(crate) fn foreign_record(dir: &Path, format: u32) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "{} has record format {format}, not {RECORD_FORMAT} (an older RustKube release or \
             another kubelet wrote it): held, never published, unstaged or removed. Hint: drain \
             the pods using this volume, check and unmount anything mounted beneath this \
             directory by hand, then remove the directory",
            dir.join(VOL_DATA_FILE).display()
        ),
    )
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

#[cfg(test)]
type SyncPause = (
    PathBuf,
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);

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
    /// One-shot barrier on `fsync(dir)`, for deterministic concurrency tests.
    #[cfg(test)]
    pause: Mutex<Option<SyncPause>>,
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
    /// Returns [`crate::error::ErrorKind::InvalidSpec`] if `dir` is not inside
    /// `root` (never silently no-ops), or the first failed `fsync` (the next
    /// call syncs the whole chain again).
    pub fn sync_chain(&self, dir: &Path, root: &Path) -> Result<()> {
        if !dir.starts_with(root) {
            return Err(crate::error::Error::new(
                crate::error::ErrorKind::InvalidSpec,
                format!(
                    "sync_chain: `{}` is outside root `{}`",
                    dir.display(),
                    root.display()
                ),
            ));
        }
        for a in dir.ancestors().take_while(|a| a.starts_with(root)) {
            self.fsync(a)?;
        }
        Ok(())
    }

    fn fsync(&self, dir: &Path) -> Result<()> {
        #[cfg(test)]
        {
            let hit = {
                let mut slot = locked(&self.pause);
                if slot.as_ref().is_some_and(|(target, _, _)| target == dir) {
                    slot.take()
                } else {
                    None
                }
            };
            if let Some((_, arrived, release)) = hit {
                let _sent: bool = arrived.send(()).is_ok();
                let _released: bool = release.recv().is_ok();
            }
        }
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

    /// Test hook: blocks the next `fsync` of `dir`, signaling arrival and
    /// waiting for release.
    #[cfg(test)]
    pub(crate) fn pause_once(
        &self,
        dir: PathBuf,
    ) -> (
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::SyncSender<()>,
    ) {
        let (arrived_tx, arrived_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        *locked(&self.pause) = Some((dir, arrived_tx, release_rx));
        (arrived_rx, release_tx)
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
            r#"{"driverName":"d","volumeHandle":"h","rkState":"complete","rkFormat":0}"#
        );
        // Upstream-written files (no rk fields) still parse, as foreign
        // records (r10 (E)).
        let up: VolData = serde_json::from_str(
            r#"{"driverName":"d","volumeHandle":"h","specVolID":"pv1","attachmentID":"x"}"#,
        )
        .unwrap();
        assert_eq!(up.state, JournalState::Pending);
        assert_eq!(up.spec_vol_id, "pv1");
        assert!(!up.is_current());
    }

    /// rc17 audit2 r10 (E): a record without the current format (an r7
    /// one here) is refused by every reader and writer and never rewritten.
    #[test]
    fn a_foreign_record_is_refused_and_never_rewritten() {
        let tmp = tempfile::tempdir().unwrap();
        let old =
            r#"{"driverName":"d","volumeHandle":"h","rkState":"complete","rkStageMounted":true}"#;
        std::fs::write(tmp.path().join(VOL_DATA_FILE), old).unwrap();
        let err = VolData::load(tmp.path()).unwrap_err().to_string();
        assert!(
            err.contains("record format 0") && err.contains("Hint"),
            "{err}"
        );
        let (dirs, root) = (DurableDirs::default(), tmp.path());
        let want = VolData {
            driver_name: "d".into(),
            volume_handle: "h".into(),
            ..VolData::default()
        };
        assert!(VolData::set_stage_complete(tmp.path(), &want, true, None, root, &dirs).is_err());
        assert!(VolData::set_unstaging(tmp.path(), &want, root, &dirs).is_err());
        assert!(VolData::set_complete(tmp.path(), &want, root, &dirs).is_err());
        assert!(VolData::set_state(tmp.path(), JournalState::TearingDown, root, &dirs).is_err());
        let on_disk = std::fs::read_to_string(tmp.path().join(VOL_DATA_FILE)).unwrap();
        assert_eq!(on_disk, old, "a foreign record was rewritten");
        // A current record keeps a proven mount requirement through a
        // mountless completion.
        want.store(tmp.path()).unwrap();
        VolData::set_stage_complete(tmp.path(), &want, true, None, root, &dirs).unwrap();
        VolData::set_stage_complete(tmp.path(), &want, false, None, root, &dirs).unwrap();
        let back = VolData::load(tmp.path()).unwrap().unwrap();
        assert!(back.stage_mount_required && !back.stage_mounted && back.is_current());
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
        assert_eq!(
            VolData::load(&nested).unwrap().unwrap(),
            VolData {
                format: RECORD_FORMAT,
                ..d.clone()
            }
        );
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
            deeper,
            nested,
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
        assert!(VolData::set_complete(empty.path(), &d, root, &dirs).is_err());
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

    #[test]
    fn set_state_rejects_absent_journal_and_sync_chain_rejects_outside_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let dirs = DurableDirs::default();
        assert!(
            VolData::set_state(root.path(), JournalState::Complete, root.path(), &dirs).is_err()
        );
        assert!(dirs.sync_chain(outside.path(), root.path()).is_err());
    }
}
