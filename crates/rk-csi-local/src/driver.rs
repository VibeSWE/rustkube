//! [`LocalDriver`]: configuration, shared state, per-key operation locks,
//! ownership-checked storage removal and crash recovery. The CSI RPCs live
//! in `controller.rs` / `node.rs`.
//!
//! ## Ownership
//!
//! The driver only ever deletes a directory it can *prove* it owns: the
//! entry is opened through its pinned, confined parent directory, its
//! identity is compared with the persisted record ([`Expect`]), it is
//! atomically renamed to a per-record tombstone (`RENAME_NOREPLACE`),
//! re-verified under the tombstone name, moved into a private `0700` trash
//! slot created exclusively for this removal (under the driver's own
//! `<storage>/.trash`, or a `0700` sibling across filesystems), verified
//! again and only then removed through that very fd — the final
//! `rmdir` runs inside the private slot, never in a directory anyone else
//! can write to. Tombstone and slot names are deterministic per record,
//! so a replayed intent always finds and finishes an interrupted removal.
//! A record that fails validation at start-up (id / layout under the
//! *current* roots) is quarantined, never acted upon.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rk_csi_node::{Code, Status};
use rk_mount::rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, renameat_with, unlinkat};

use crate::btrfs::{Btrfs, CommandRunner, SystemRunner};
use crate::confine::{
    ConfinedRoot, InodeId, identity_of_fd, open_dir_no_follow, overlaps, validate_id,
};
use crate::error;
use crate::local_path::LocalPathDir;
use crate::publish::PublishMode;
use crate::state::{
    ConflictRecord, Origin, Phase, PublicationKind, PublicationRecord, RetainedRecord,
    SnapshotRecord, StateStore, VolumeRecord,
};
use crate::storage::{BackendKind, BackendSelection, QuotaMode, Storage};

/// The driver's CSI name.
pub const DRIVER_NAME: &str = "local.csi.rustkube.io";

/// Topology key advertised by `NodeGetInfo` and on every volume.
pub const TOPOLOGY_KEY: &str = "topology.local.csi.rustkube.io/node";

/// Default kubelet root: stage / publish targets must live beneath one of
/// [`LocalDriverConfig::allowed_target_roots`].
pub const DEFAULT_KUBELET_ROOT: &str = "/var/lib/kubelet";

/// Default bound on concurrently running blocking driver operations
/// (filesystem walks, `btrfs` CLI) started by the async adapters.
pub const DEFAULT_MAX_BLOCKING_OPS: usize = 16;

/// What `DeleteVolume` does to an adopted `rancher.io/local-path`
/// directory.
///
/// Defaults to [`Self::Retain`] so an adopted directory (potentially
/// originating from another orchestrator such as K3s `local-path-provisioner`)
/// is never destroyed unless [`Self::Delete`] is explicitly configured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AdoptedDeletePolicy {
    /// Remove the directory, like `local-path-provisioner` does for
    /// `reclaimPolicy: Delete` (the CO only calls `DeleteVolume` then).
    /// Must be opted into explicitly.
    Delete,
    /// Forget the record, keep the data (and never auto-re-adopt it).
    #[default]
    Retain,
}

/// Driver configuration.
#[derive(Clone, Debug)]
pub struct LocalDriverConfig {
    /// CSI driver name ([`DRIVER_NAME`]).
    pub driver_name: String,
    /// Node id (`NodeGetInfo`, topology segment value).
    pub node_id: String,
    /// Storage root: `volumes/`, `snapshots/` and `state/` live here.
    pub storage_root: PathBuf,
    /// Optional ancestor directory that [`Self::storage_root`] must live
    /// beneath without traversing any symlink (e.g. the server's `data_dir`).
    pub storage_base: Option<PathBuf>,
    /// `rancher.io/local-path` base directories whose PV directories may be
    /// adopted in place. Empty by default: callers must opt into any root
    /// explicitly (e.g. [`crate::local_path::DEFAULT_LOCAL_PATH_ROOT`]).
    /// Missing roots are ignored.
    pub local_path_roots: Vec<PathBuf>,
    /// Directories stage / publish targets must live beneath
    /// ([`DEFAULT_KUBELET_ROOT`]); any other target (relative, `..`,
    /// outside every root, or overlapping the driver's own storage) is
    /// refused before the filesystem is touched.
    pub allowed_target_roots: Vec<PathBuf>,
    /// Backend choice.
    pub backend: BackendSelection,
    /// Fail initialization unless kernel quotas are enforceable.
    pub require_quota: bool,
    /// Publication mechanism.
    pub publish_mode: PublishMode,
    /// Allow byte copies when snapshotting / restoring on a filesystem
    /// without reflink support (the copy is still fully isolated).
    pub snapshot_copy_fallback: bool,
    /// Advertise `STAGE_UNSTAGE_VOLUME` (stage = publication at the global
    /// staging path, publish = bind from the same inode).
    pub stage_unstage: bool,
    /// Logical pool size for provisioned volumes (`None`: the filesystem's
    /// free space). Makes capacity accounting deterministic.
    pub pool_capacity_bytes: Option<u64>,
    /// `NodeGetInfo.max_volumes_per_node` (`0` = unlimited).
    pub max_volumes_per_node: i64,
    /// `DeleteVolume` behaviour for adopted directories.
    pub adopted_delete_policy: AdoptedDeletePolicy,
    /// On start, adopt every `<pv>_<ns>_<pvc>` directory found under the
    /// local-path roots that has no record (and was not `Retain`-released).
    pub adopt_local_path_on_start: bool,
    /// The btrfs CLI.
    pub btrfs_program: String,
    /// Concurrent blocking operations of the async adapters.
    pub max_blocking_ops: usize,
}

impl LocalDriverConfig {
    /// Defaults for `node_id` / `storage_root`.
    #[must_use]
    pub fn new(node_id: &str, storage_root: impl Into<PathBuf>) -> Self {
        Self {
            driver_name: DRIVER_NAME.to_owned(),
            node_id: node_id.to_owned(),
            storage_root: storage_root.into(),
            storage_base: None,
            local_path_roots: Vec::new(),
            allowed_target_roots: vec![PathBuf::from(DEFAULT_KUBELET_ROOT)],
            backend: BackendSelection::Auto,
            require_quota: false,
            publish_mode: PublishMode::Auto,
            snapshot_copy_fallback: true,
            stage_unstage: true,
            pool_capacity_bytes: None,
            max_volumes_per_node: 0,
            adopted_delete_policy: AdoptedDeletePolicy::Retain,
            adopt_local_path_on_start: false,
            btrfs_program: "btrfs".to_owned(),
            max_blocking_ops: DEFAULT_MAX_BLOCKING_OPS,
        }
    }
}

/// What [`LocalDriver::open`] found and repaired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Half-created volumes rolled back (the CO retries `CreateVolume`).
    pub rolled_back_volumes: Vec<String>,
    /// Half-deleted volumes whose deletion was finished.
    pub completed_volume_deletes: Vec<String>,
    /// Half-created snapshots rolled back.
    pub rolled_back_snapshots: Vec<String>,
    /// Half-deleted snapshots whose deletion was finished.
    pub completed_snapshot_deletes: Vec<String>,
    /// Intents whose storage cleanup failed: the record is kept (phase
    /// unchanged) so the next start / retry cleans up again.
    pub pending_cleanups: Vec<(String, String)>,
    /// Volumes whose qgroup limit was re-applied.
    pub quotas_reapplied: Vec<String>,
    /// Volumes recovered from records.
    pub recovered_volumes: Vec<String>,
    /// Snapshots recovered from records.
    pub recovered_snapshots: Vec<String>,
    /// Records whose `st_dev` changed (reboot / remount) while the
    /// persistent identity (fsid + inode) matched: accepted and refreshed.
    pub identities_refreshed: Vec<String>,
    /// local-path directories newly adopted by the start-up scan.
    pub adopted: Vec<String>,
    /// Volumes flagged abnormal (missing / changed identity), with reason.
    pub abnormal: Vec<(String, String)>,
    /// Directories under `volumes/` / `snapshots/` without a record (left
    /// untouched for an operator).
    pub orphans: Vec<PathBuf>,
    /// Unreadable record files (left in place).
    pub corrupt_records: Vec<PathBuf>,
    /// Records failing validation (bad id, path outside the current
    /// layout), moved to `state/quarantine/` and never acted upon.
    pub quarantined: Vec<(PathBuf, String)>,
    /// Persisted publications still in place (re-adopted).
    pub publications: Vec<PathBuf>,
    /// Persisted publications no longer present (dropped).
    pub stale_publications: Vec<PathBuf>,
    /// Persisted publications whose target could not be inspected
    /// conclusively (permission / I/O error): kept, so `DeleteVolume`
    /// stays blocked, with the error.
    pub inconclusive_publications: Vec<(PathBuf, String)>,
    /// Conflict records written (and `fsync`ed) by this start before the
    /// conflicting volume records were quarantined.
    pub conflict_records: Vec<PathBuf>,
}

#[derive(Debug, Default)]
pub(crate) struct Tables {
    pub(crate) volumes: BTreeMap<String, VolumeRecord>,
    pub(crate) snapshots: BTreeMap<String, SnapshotRecord>,
    /// Abnormal-condition reasons by volume id.
    pub(crate) conditions: BTreeMap<String, String>,
    /// Snapshots whose identity recovery could not prove (missing /
    /// mismatched subvolume UUID, changed or unreadable identity), with
    /// the reason: never reported `ready_to_use` (`ListSnapshots`), and an
    /// idempotent `CreateSnapshot` of one fails `FAILED_PRECONDITION`.
    pub(crate) abnormal_snapshots: BTreeMap<String, String>,
    /// Node publications (stage + publish) by canonical target path.
    pub(crate) publications: BTreeMap<PathBuf, PublicationRecord>,
    /// `Retain`-released adopted volume ids.
    pub(crate) retained: BTreeSet<String>,
    /// Persisted conflict records (recovery and adoption exclusion).
    pub(crate) conflicts: Vec<ConflictRecord>,
}

#[derive(Debug)]
pub(crate) struct Inner {
    pub(crate) config: LocalDriverConfig,
    pub(crate) storage: Storage,
    pub(crate) store: StateStore,
    pub(crate) root: ConfinedRoot,
    /// The driver's private `0700` trash root (`<storage>/.trash`), pinned.
    pub(crate) trash: OwnedFd,
    pub(crate) volumes_dir: PathBuf,
    pub(crate) snapshots_dir: PathBuf,
    pub(crate) local_path_roots: Vec<ConfinedRoot>,
    pub(crate) publish_mode: PublishMode,
    pub(crate) tables: Mutex<Tables>,
    busy: Mutex<BTreeSet<String>>,
    /// Serializes adoption (check identity / overlap + insert).
    adopt_lock: Mutex<()>,
    /// Serializes pool capacity check-and-reserve.
    pub(crate) capacity_lock: Mutex<()>,
    /// Serializes writes of `publications.json`.
    pub_lock: Mutex<()>,
    /// Bounds blocking operations started by the async adapters.
    pub(crate) blocking: Arc<tokio::sync::Semaphore>,
    pub(crate) report: RecoveryReport,
}

/// The built-in `local.csi.rustkube.io` CSI v1 driver (Identity, Controller
/// and Node services). Cheap to clone; clones share state.
///
/// Every RPC has a synchronous method (filesystem + `btrfs` CLI work, run
/// on a bounded number of blocking threads by the async adapters in
/// `service.rs` / `backend.rs`). Every operation on a volume — controller
/// (`CreateVolume`, `DeleteVolume`, snapshots, expansion) *and* node
/// (stage / publish / unstage / unpublish / expand) — holds that volume's
/// lock, so e.g. a publish can never race a delete; a concurrent second
/// call gets `ABORTED` ("operation pending"), which CSI sidecars and the
/// kubelet retry.
#[derive(Clone, Debug)]
pub struct LocalDriver {
    pub(crate) inner: Arc<Inner>,
}

/// Holds per-key operation locks until dropped.
#[derive(Debug)]
pub(crate) struct OpGuard<'a> {
    busy: &'a Mutex<BTreeSet<String>>,
    keys: Vec<String>,
}

impl Drop for OpGuard<'_> {
    fn drop(&mut self) {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        for k in &self.keys {
            busy.remove(k);
        }
    }
}

pub(crate) fn now() -> (i64, i32) {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or((0, 0), |d| {
            (
                i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                i32::try_from(d.subsec_nanos()).unwrap_or(0),
            )
        })
}

/// The identity a removal must find before it deletes anything.
///
/// For a volume *and* a snapshot this includes its btrfs subvolume identity
/// ([`SubvolExpect`]): `(st_dev, st_ino)` and even `statvfs.f_fsid` can be
/// reproduced by a *replacement* subvolume (inode 256, reused anonymous
/// device and — after a remount — reused root object id), so emptying /
/// deleting a subvolume root additionally requires the recorded UUID to be
/// the one read through the very fd that is about to be removed. The same
/// check guards the live entry, its tombstone and its trash slot (crash
/// replay), all of which are matched against the persisted record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Expect {
    pub(crate) identity: InodeId,
    pub(crate) fsid: u64,
    /// The recorded subvolume identity (volume and snapshot records alike).
    pub(crate) subvol: SubvolExpect,
}

/// The persisted btrfs subvolume identity of a volume / snapshot record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SubvolExpect {
    /// The recorded subvolume UUID (`None`: none recorded).
    pub(crate) uuid: Option<String>,
    /// The record says its directory is a btrfs subvolume.
    pub(crate) subvolume: bool,
}

impl SubvolExpect {
    /// Whether the entry whose subvolume UUID read through the pinned fd is
    /// `observed` (`Ok(None)`: provably not a subvolume root) may be
    /// removed. Fail closed: a subvolume root — or a record that says
    /// subvolume — is only accepted with a recorded UUID equal to the
    /// observed one; a missing recorded UUID, a mismatch or an unreadable
    /// UUID refuses.
    ///
    /// # Errors
    /// The unreadable-UUID error itself (nothing is removed).
    pub(crate) fn accepts(&self, observed: Result<Option<String>, Status>) -> Result<bool, Status> {
        Ok(match (self.uuid.as_deref(), observed?) {
            (Some(want), Some(got)) => want == got,
            (Some(_), None) | (None, Some(_)) => false,
            (None, None) => !self.subvolume,
        })
    }
}

impl Expect {
    pub(crate) fn of_volume(rec: &VolumeRecord) -> Self {
        Self {
            identity: rec.identity,
            fsid: rec.fsid,
            subvol: SubvolExpect {
                uuid: rec.subvol_uuid.clone(),
                subvolume: rec.subvolume,
            },
        }
    }

    /// A snapshot's expected identity, including its recorded subvolume
    /// UUID: `DeleteSnapshot`, snapshot crash replay (live entry, tombstone,
    /// trash slot) and restores ([`Inner::open_snapshot`]) all verify it on
    /// the pinned fd, so a replacement subvolume reproducing `(fsid, ino)`
    /// after a remount — or a legacy subvolume snapshot recorded without a
    /// UUID — is never deleted or restored from.
    pub(crate) fn of_snapshot(rec: &SnapshotRecord) -> Self {
        Self {
            identity: rec.identity,
            fsid: rec.fsid,
            subvol: SubvolExpect {
                uuid: rec.subvol_uuid.clone(),
                subvolume: rec.subvolume,
            },
        }
    }

    /// `(fsid, ino)` and the subvolume UUID, all read through the single
    /// pinned `fd`.
    pub(crate) fn matches(&self, storage: &Storage, fd: BorrowedFd<'_>) -> Result<bool, Status> {
        let (id, fsid) = identity_of_fd(fd)?;
        if !id.matches_persistent(fsid, self.identity, self.fsid) {
            return Ok(false);
        }
        self.subvol.accepts(storage.subvolume_root_uuid(fd))
    }
}

/// Deterministic tombstone name of a record ([`crate::state::tombstone_name`]).
pub(crate) fn tomb_name(kind: char, id: &str) -> String {
    crate::state::tombstone_name(kind, id)
}

fn open_entry(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Status> {
    rk_mount::open_beneath(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
    )
    .map_err(|e| error::mount(&format!("open {name}"), &e))
}

#[cold]
#[inline(never)]
fn no_identity(kind: &str, id: &str) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!("{kind} {id} has no recorded identity; refusing to use its directory"),
    )
}

#[cold]
#[inline(never)]
fn identity_changed(rec: &VolumeRecord, why: &str) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "volume {} directory {} changed identity ({why}); refusing to use it",
            rec.id,
            rec.path.display(),
        ),
    )
}

#[cold]
#[inline(never)]
fn not_owned(abs: &Path, why: &str) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "refusing to delete {}: {why}; it is not the directory this driver recorded",
            abs.display()
        ),
    )
}

struct OpenedLocalPath<'a> {
    root: &'a ConfinedRoot,
    _fd: OwnedFd,
    canon: PathBuf,
    identity: InodeId,
    fsid: u64,
    subvol_uuid: Option<String>,
}

impl Inner {
    pub(crate) fn tables(&self) -> MutexGuard<'_, Tables> {
        self.tables.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Acquires every key or none (`ABORTED` if any is in flight).
    pub(crate) fn begin(&self, keys: &[String]) -> Result<OpGuard<'_>, Status> {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(k) = keys.iter().find(|k| busy.contains(*k)) {
            drop(busy);
            return Err(error::status(
                Code::Aborted,
                format!("an operation for {k} is already in progress"),
            ));
        }
        for k in keys {
            busy.insert(k.clone());
        }
        Ok(OpGuard {
            busy: &self.busy,
            keys: keys.to_vec(),
        })
    }

    pub(crate) fn local_path_root(&self, base: &Path) -> Option<&ConfinedRoot> {
        self.local_path_roots.iter().find(|r| r.path() == base)
    }

    /// The confining root a volume's directory lives under.
    pub(crate) fn root_of(&self, rec: &VolumeRecord) -> Result<&ConfinedRoot, Status> {
        match &rec.origin {
            Origin::Provisioned => Ok(&self.root),
            Origin::LocalPath { root, .. } => self.local_path_root(root).ok_or_else(|| {
                error::status(
                    Code::FailedPrecondition,
                    format!(
                        "volume {} lives under {} which is no longer a configured local-path root",
                        rec.id,
                        root.display()
                    ),
                )
            }),
        }
    }

    /// Checks the directory `fd` pins is exactly volume `rec`'s data: the
    /// live `(st_dev, st_ino)` (refreshed at start-up, so in-process TOCTOU
    /// checks stay exact) **and** the persistent identity on that fd — a
    /// recorded `statvfs.f_fsid` must not be contradicted
    /// ([`InodeId::matches_persistent`]) and a recorded btrfs subvolume
    /// UUID must be the live one (`BTRFS_IOC_GET_SUBVOL_INFO` on the fd).
    /// A replacement subvolume can reproduce `(st_dev, st_ino)` exactly
    /// (inode 256, reused anonymous `st_dev`), never its fsid / UUID.
    ///
    /// UUID verification is never skipped for a btrfs subvolume: a record
    /// without a UUID whose directory *is* a subvolume root, or which says
    /// it is a subvolume (a legacy record recovery could not upgrade, or
    /// anything else that slipped through), is refused, as is a root whose
    /// UUID cannot be read.
    pub(crate) fn check_volume_identity(
        &self,
        rec: &VolumeRecord,
        fd: BorrowedFd<'_>,
    ) -> Result<(), Status> {
        let (id, fsid) = identity_of_fd(fd)?;
        if id != rec.identity {
            return Err(identity_changed(
                rec,
                &format!("{id:?} != recorded {:?}", rec.identity),
            ));
        }
        if !id.matches_persistent(fsid, rec.identity, rec.fsid) {
            return Err(identity_changed(
                rec,
                &format!("filesystem id {fsid:#x} != recorded {:#x}", rec.fsid),
            ));
        }
        let live = self.storage.subvolume_root_uuid(fd)?;
        match (&rec.subvol_uuid, live) {
            (Some(want), live) if live.as_deref() != Some(want.as_str()) => Err(identity_changed(
                rec,
                &format!("subvolume UUID {live:?} != recorded {want}"),
            )),
            (None, Some(live)) => Err(identity_changed(
                rec,
                &format!(
                    "it is btrfs subvolume {live} but the record carries no subvolume UUID to \
                     verify it against"
                ),
            )),
            (None, None) if rec.subvolume => Err(identity_changed(
                rec,
                "it is recorded as a btrfs subvolume without a subvolume UUID to verify it \
                 against",
            )),
            _ => Ok(()),
        }
    }

    /// Opens a recorded volume's data directory through its confining root
    /// (`RESOLVE_BENEATH`, final `O_NOFOLLOW`) and verifies its full
    /// identity on the opened fd ([`Self::check_volume_identity`]).
    pub(crate) fn open_volume(&self, rec: &VolumeRecord) -> Result<OwnedFd, Status> {
        let fd = self.root_of(rec)?.open_abs(&rec.path)?.1;
        self.check_volume_identity(rec, fd.as_fd())?;
        Ok(fd)
    }

    /// [`Self::open_volume`] for `NodeStageVolume` / `NodePublishVolume` and
    /// qgroup updates (expansion, capacity backfill): additionally refuses a
    /// volume flagged abnormal (identity changed or unverifiable at
    /// start-up, quota no longer applied, ...): a pod is never handed — and
    /// no limit is ever applied to — data the driver could not prove is the
    /// volume's.
    pub(crate) fn open_volume_for_use(&self, rec: &VolumeRecord) -> Result<OwnedFd, Status> {
        if let Some(why) = self.tables().conditions.get(&rec.id).cloned() {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "volume {} is abnormal ({why}); refusing to stage, publish or resize it",
                    rec.id
                ),
            ));
        }
        self.open_volume(rec)
    }

    /// [`Self::open_volume`] for a volume used as a *content source*
    /// (snapshot / clone): additionally reached without crossing any mount
    /// point (`RESOLVE_NO_XDEV`) and required to carry a recorded identity
    /// whose persistent fsid does not contradict the live one. The returned
    /// fd is what the `btrfs` CLI is handed (`/proc/<pid>/fd/<n>`), so the
    /// copy is cut from exactly this inode.
    pub(crate) fn open_volume_source(&self, rec: &VolumeRecord) -> Result<OwnedFd, Status> {
        if !rec.owns_storage() {
            return Err(no_identity("volume", &rec.id));
        }
        let fd = self.root_of(rec)?.open_abs_no_xdev(&rec.path)?;
        self.check_volume_identity(rec, fd.as_fd())?;
        // The subvolume UUID was just verified on this fd; only the
        // persistent `(fsid, ino)` is re-checked here.
        let (id, fsid) = identity_of_fd(fd.as_fd())?;
        if !id.matches_persistent(fsid, rec.identity, rec.fsid) {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "volume {} directory {} is on a different filesystem than recorded",
                    rec.id,
                    rec.path.display()
                ),
            ));
        }
        Ok(fd)
    }

    /// Opens a snapshot directory (without crossing a mount point) and
    /// checks it is the one recorded. A snapshot record without an identity
    /// is never trusted: nothing proves the directory at its path is the
    /// one this driver cut.
    pub(crate) fn open_snapshot(&self, rec: &SnapshotRecord) -> Result<OwnedFd, Status> {
        if !rec.owns_storage() {
            return Err(no_identity("snapshot", &rec.id));
        }
        let fd = self.root.open_abs_no_xdev(&rec.path)?;
        if !Expect::of_snapshot(rec).matches(&self.storage, fd.as_fd())? {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "snapshot {} directory {} changed identity",
                    rec.id,
                    rec.path.display()
                ),
            ));
        }
        Ok(fd)
    }

    /// Removes the storage of a record whose creation was staged
    /// (`staging` = the private staging directory under `dir`): the entry
    /// is either still `<dir>/<stage>/d` or already installed as `abs` —
    /// or, after a crash *during* an earlier rollback, already renamed to
    /// the record's tombstone in `<dir>/<stage>` or `<dir>`, or moved into
    /// its private trash slot. Every one of those locations is searched
    /// (deterministic names) and removed only if it is the recorded inode,
    /// even when the final name itself is already gone; a *foreign* entry
    /// at the final path (one that blocked the install, or a swap) is left
    /// alone. The staging directory is removed last, and only if empty (an
    /// unrecorded leftover stays as an orphan).
    fn remove_staged(
        &self,
        dir: &Path,
        stage: &str,
        abs: &Path,
        expect: Option<Expect>,
        subvolume: bool,
        tomb: &str,
    ) -> Result<(), Status> {
        if let Some(expect) = expect {
            let staged = dir.join(stage).join("d");
            match self.remove_owned(&self.root, &staged, &expect, subvolume, tomb) {
                // No staging directory (already installed / cleaned up).
                Err(e) if e.code() == Code::NotFound => {}
                other => other?,
            }
            // Always visited (never skipped because the final name is
            // gone): finishes a tombstone / trash slot an interrupted
            // rollback left in `dir`.
            self.remove_owned_at(&self.root, abs, &expect, subvolume, tomb, true)?;
        }
        let parent = self.root.open_abs_no_xdev(dir)?;
        match unlinkat(&parent, stage, AtFlags::REMOVEDIR) {
            Ok(()) | Err(rk_mount::Errno::NOENT | rk_mount::Errno::NOTEMPTY) => Ok(()),
            Err(e) => Err(error::io("remove staging directory", &e.into())),
        }
    }

    /// Deletes the directory / subvolume `abs` beneath `root` only if it is
    /// the inode `expect` describes (see the module docs). Missing is
    /// success; an identity mismatch is `FAILED_PRECONDITION` and nothing
    /// is touched.
    pub(crate) fn remove_owned(
        &self,
        root: &ConfinedRoot,
        abs: &Path,
        expect: &Expect,
        subvolume: bool,
        tomb: &str,
    ) -> Result<(), Status> {
        self.remove_owned_at(root, abs, expect, subvolume, tomb, false)
    }

    /// [`Self::remove_owned`]; with `foreign_ok` an entry at `abs` that is
    /// not the recorded inode is left alone *successfully* (a staged
    /// rollback whose final name was taken by someone else).
    fn remove_owned_at(
        &self,
        root: &ConfinedRoot,
        abs: &Path,
        expect: &Expect,
        subvolume: bool,
        tomb: &str,
        foreign_ok: bool,
    ) -> Result<(), Status> {
        let rel = root.relative(abs)?;
        // The parent stays pinned for the whole removal and is reached
        // without crossing a mount point.
        let (parent, name) = root.open_parent_no_xdev(&rel)?;
        let parent_abs = abs.parent().unwrap_or_else(|| root.path());
        // A removal a crash interrupted inside its private trash slot
        // (identity re-verified before anything there is removed).
        self.storage.reap_trash(
            parent.as_fd(),
            tomb,
            Some(self.trash.as_fd()),
            subvolume,
            &|fd| expect.matches(&self.storage, fd),
        )?;
        // A tombstone left by an interrupted earlier attempt.
        match open_entry(parent.as_fd(), tomb) {
            Ok(fd) => {
                if !expect.matches(&self.storage, fd.as_fd())? {
                    return Err(not_owned(&parent_abs.join(tomb), "unknown tombstone"));
                }
                let sub = subvolume || self.storage.is_subvolume_root(fd.as_fd());
                // Removed through the verified fd itself (never reopened by
                // name).
                self.storage.delete_entry(
                    parent.as_fd(),
                    tomb,
                    fd.as_fd(),
                    &parent_abs.join(tomb),
                    sub,
                    Some(self.trash.as_fd()),
                )?;
            }
            Err(e) if e.code() == Code::NotFound => {}
            Err(e) => return Err(e),
        }
        let child = match open_entry(parent.as_fd(), name) {
            Ok(fd) => fd,
            Err(e) if e.code() == Code::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if !expect.matches(&self.storage, child.as_fd())? {
            if foreign_ok {
                return Ok(());
            }
            return Err(not_owned(abs, "identity changed"));
        }
        let sub = subvolume || self.storage.is_subvolume_root(child.as_fd());
        drop(child);
        // Atomically take the verified name out of reach, then verify again
        // what was actually moved (closes the check-then-delete window).
        match renameat_with(&parent, name, &parent, tomb, RenameFlags::NOREPLACE) {
            Ok(()) => {}
            Err(rk_mount::Errno::NOENT) => return Ok(()),
            Err(e) => return Err(error::io("rename to tombstone", &e.into())),
        }
        let moved = open_entry(parent.as_fd(), tomb)?;
        if !expect.matches(&self.storage, moved.as_fd())? {
            renameat_with(&parent, tomb, &parent, name, RenameFlags::NOREPLACE).ok();
            return Err(not_owned(abs, "swapped during deletion"));
        }
        // The verified tombstone fd stays open and anchors the removal.
        self.storage.delete_entry(
            parent.as_fd(),
            tomb,
            moved.as_fd(),
            &parent_abs.join(tomb),
            sub,
            Some(self.trash.as_fd()),
        )
    }

    /// Opens and verifies a candidate `rancher.io/local-path` directory `abs`
    /// strictly beneath one of the configured `local_path_roots` (without
    /// following escapes or touching the driver's own storage root), returning
    /// its pinned root, open fd, canonical path, persistent identity, and
    /// btrfs subvolume UUID (if any).
    fn open_local_path_source(&self, abs: &Path) -> Result<OpenedLocalPath<'_>, Status> {
        if !abs.is_absolute()
            || abs.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(error::invalid(format!(
                "local-path directory {} must be absolute without '.' or '..' components",
                abs.display()
            )));
        }
        let root = self
            .local_path_roots
            .iter()
            .find(|r| r.contains(abs))
            .ok_or_else(|| {
                error::status(
                    Code::PermissionDenied,
                    format!(
                        "{} is not beneath any configured local-path root ({:?})",
                        abs.display(),
                        self.config.local_path_roots
                    ),
                )
            })?;
        let fd = root.open_abs(abs)?.1;
        let (identity, fsid) = identity_of_fd(fd.as_fd())?;
        // An adopted btrfs subvolume root carries its subvolume UUID (read
        // through the pinned fd) like a provisioned one: every stage /
        // publish re-verifies it. A root whose UUID cannot be read is not
        // adopted.
        let subvol_uuid = self.storage.subvolume_root_uuid(fd.as_fd())?;
        let canon = crate::confine::real_path_unhooked(fd.as_fd())?;
        if !canon.starts_with(root.path()) || canon == root.path() {
            return Err(error::status(
                Code::PermissionDenied,
                format!(
                    "{} resolves outside {}",
                    abs.display(),
                    root.path().display()
                ),
            ));
        }
        if overlaps(&canon, self.root.path()) {
            return Err(error::status(
                Code::PermissionDenied,
                format!(
                    "{} overlaps the driver's storage root {}",
                    canon.display(),
                    self.root.path().display()
                ),
            ));
        }
        Ok(OpenedLocalPath {
            root,
            _fd: fd,
            canon,
            identity,
            fsid,
            subvol_uuid,
        })
    }

    /// Adopts an existing directory `abs` (beneath a configured local-path
    /// root) in place as volume `id`. Nothing is copied or modified: only a
    /// record carrying the directory's identity is written.
    ///
    /// Serialized by the adoption lock and exclusive: the directory must
    /// not be (or overlap — be an ancestor or descendant of) the directory
    /// of any other volume, nor overlap the driver's storage root. The
    /// record stores the canonical, symlink-free path of the pinned inode.
    pub(crate) fn adopt(
        &self,
        id: &str,
        abs: &Path,
        capacity_bytes: u64,
        from_scan: bool,
    ) -> Result<VolumeRecord, Status> {
        validate_id("volume id", id)?;
        let OpenedLocalPath {
            root,
            _fd,
            canon,
            identity,
            fsid,
            subvol_uuid,
        } = self.open_local_path_source(abs)?;
        let _adopting = self
            .adopt_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if from_scan && self.tables().retained.contains(id) {
            return Err(error::status(
                Code::FailedPrecondition,
                format!("volume {id} was released with Retain; adopt it explicitly"),
            ));
        }
        self.check_exclusive(id, &canon, identity)?;
        self.check_not_in_conflict(id, &canon, identity, fsid)?;
        let parsed = crate::local_path::parse_path(&canon);
        let (namespace, pvc_name) = parsed
            .map(|d: LocalPathDir| (d.namespace, d.pvc_name))
            .unwrap_or_default();
        let rec = VolumeRecord {
            id: id.to_owned(),
            path: canon,
            subvolume: false,
            raw_block: false,
            block_target: None,
            origin: Origin::LocalPath {
                root: root.path().to_path_buf(),
                namespace,
                pvc_name,
            },
            capacity_bytes,
            quota_enforced: false,
            source: None,
            identity,
            fsid,
            phase: Phase::Ready,
            created_unix: now().0,
            staging: None,
            subvol_uuid,
            claim_uid: None,
            pv_uid: None,
            uncommitted: false,
            publish_attempted: false,
            ownership_handed_off: false,
        };
        self.store.put_volume(&rec)?;
        let was_retained = {
            let mut t = self.tables();
            t.volumes.insert(rec.id.clone(), rec.clone());
            t.retained.remove(id)
        };
        if was_retained {
            self.store.remove_retained(id)?;
        }
        Ok(rec)
    }

    /// No other volume may own `canon` (same inode) or an overlapping
    /// subtree.
    fn check_exclusive(&self, id: &str, canon: &Path, identity: InodeId) -> Result<(), Status> {
        let t = self.tables();
        let clash = t
            .volumes
            .values()
            .find(|v| v.id != id && (v.identity == identity || overlaps(&v.path, canon)));
        match clash {
            Some(v) => Err(error::status(
                Code::AlreadyExists,
                format!(
                    "{} is already owned by volume {} ({}): two volumes can never share a \
                     directory or overlapping subtrees",
                    canon.display(),
                    v.id,
                    v.path.display()
                ),
            )),
            None => Ok(()),
        }
    }

    /// No persisted conflict record may cover the directory (or the id):
    /// data whose records contradicted each other is never re-adopted —
    /// not by the start-up scan, a node `volume_context`, `CreateVolume`
    /// parameters, nor explicitly — until an operator removes the record.
    fn check_not_in_conflict(
        &self,
        id: &str,
        canon: &Path,
        identity: InodeId,
        fsid: u64,
    ) -> Result<(), Status> {
        let t = self.tables();
        if t.conflicts
            .iter()
            .any(|c| c.covers_adoption(id, canon, identity, fsid))
        {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "{} (volume {id}) is covered by a persisted conflict record in \
                     state/conflicts/: its records contradicted each other and were \
                     quarantined; resolve the conflict and remove the record to adopt it",
                    canon.display()
                ),
            ));
        }
        Ok(())
    }

    /// `CreateVolume` of `id` (provisioned at `<volumes>/<id>`) is refused
    /// with `FAILED_PRECONDITION` — before any capacity is reserved, any
    /// storage provisioned or any directory adopted — while a persisted
    /// conflict record covers the id or that directory: its quarantined
    /// records (and their data) stay untouched until an operator resolves
    /// the conflict.
    pub(crate) fn check_create_not_in_conflict(&self, id: &str) -> Result<(), Status> {
        let path = self.volumes_dir.join(id);
        let t = self.tables();
        if t.conflicts.iter().any(|c| c.covers_create(id, &path)) {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "volume {id} ({}) is covered by a persisted conflict record in \
                     state/conflicts/: its records contradicted each other and were \
                     quarantined; resolve the conflict and remove the record before \
                     creating it",
                    path.display()
                ),
            ));
        }
        Ok(())
    }

    /// Whether `ctx` carries the explicit operator ownership handoff marker
    /// (`local.csi.rustkube.io/ownership-handoff == "true"`).
    pub(crate) fn ctx_has_ownership_handoff(ctx: &BTreeMap<String, String>) -> bool {
        ctx.get(crate::local_path::CTX_OWNERSHIP_HANDOFF)
            .map(String::as_str)
            == Some("true")
    }

    /// Refuses to stage or publish an adopted `rancher.io/local-path` directory
    /// unless an explicit ownership handoff has been recorded — either durably
    /// on the [`VolumeRecord`] via [`LocalDriver::handoff_adopted_volume`], or
    /// via `local.csi.rustkube.io/ownership-handoff = "true"` in the CSI
    /// request's `volume_context` (propagated by the kubelet from an
    /// operator-annotated cluster-scoped `PersistentVolume`).
    ///
    /// Prevents accidental two-writer corruption against a live K3s /
    /// `local-path-provisioner` workload when an imported PV's `volumeHandle`
    /// matches an adopted directory.
    pub(crate) fn require_adopted_ownership_handoff(
        rec: &VolumeRecord,
        ctx: &BTreeMap<String, String>,
    ) -> Result<(), Status> {
        if rec.origin.is_adopted()
            && !rec.ownership_handed_off
            && !Self::ctx_has_ownership_handoff(ctx)
        {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "adopted local-path volume {} ({}) has no explicit ownership handoff; \
                     refusing to publish to prevent two-writer corruption (annotate the PV \
                     with {}=true or call handoff_adopted_volume)",
                    rec.id,
                    rec.path.display(),
                    crate::local_path::OWNERSHIP_HANDOFF_ANNOTATION,
                ),
            ));
        }
        Ok(())
    }

    /// F-077: the node-side half of the export-marker check. A
    /// `provisioned` volume context names the directory its PV was created
    /// (or, re-imported from an `exported-local-pv` marker, exported) with;
    /// this node serves it only when its own Ready record for `id` is that
    /// same directory. The import cannot see another node's disk, so this is
    /// where a restored PV pinned here is verified; a missing record is
    /// `NOT_FOUND`, or re-seeded after verification for a restored PV
    /// (F-084, see `seed_restored`).
    fn check_provisioned_ctx_path(
        rec: &VolumeRecord,
        ctx: &BTreeMap<String, String>,
    ) -> Result<(), Status> {
        let origin = ctx.get(crate::local_path::CTX_ORIGIN).map(String::as_str);
        let Some(path) = ctx.get(crate::local_path::CTX_PATH) else {
            return Ok(());
        };
        if origin != Some("provisioned") || Path::new(path) == rec.path {
            return Ok(());
        }
        Err(error::status(
            Code::FailedPrecondition,
            format!(
                "volume {} is recorded on this node at {}, but its volume context names {path}; \
                 refusing to publish a different directory than the PV was created or \
                 exported with",
                rec.id,
                rec.path.display()
            ),
        ))
    }

    /// Volume `id` from the tables, or lazily adopted from a node call's
    /// `volume_context` (`local.csi.rustkube.io/path` beneath a local-path
    /// root) for statically migrated PVs.
    ///
    /// When `local.csi.rustkube.io/origin == "local-path"`, the requested
    /// directory is ALWAYS opened under an allowed local-path root and its
    /// canonical path + persistent identity verified against any existing
    /// record for `id`, so a restored same-name PV pointing to directory B
    /// can never silently mount retained directory A. Lazy adoption on a
    /// node call also requires `local.csi.rustkube.io/ownership-handoff=true`
    /// before writing any record.
    pub(crate) fn resolve_volume(
        &self,
        id: &str,
        ctx: &BTreeMap<String, String>,
    ) -> Result<VolumeRecord, Status> {
        let origin = ctx.get(crate::local_path::CTX_ORIGIN).map(String::as_str);
        if origin == Some("local-path") {
            let Some(path) = ctx.get(crate::local_path::CTX_PATH) else {
                return Err(error::invalid(format!(
                    "local-path volume {id} requires {}",
                    crate::local_path::CTX_PATH
                )));
            };
            let OpenedLocalPath {
                canon,
                identity,
                fsid,
                subvol_uuid,
                ..
            } = self.open_local_path_source(Path::new(path))?;
            if let Some(rec) = self.tables().volumes.get(id).cloned() {
                return match rec.phase {
                    Phase::Ready => {
                        let same_inode = identity.matches_persistent(fsid, rec.identity, rec.fsid);
                        let same_subvol = rec.subvol_uuid == subvol_uuid;
                        if !rec.origin.is_adopted()
                            || rec.path != canon
                            || !same_inode
                            || !same_subvol
                        {
                            return Err(error::status(
                                Code::FailedPrecondition,
                                format!(
                                    "volume {id} is already recorded at {} (origin {}, identity {:?}), \
                                     refusing to publish requested local-path {} (identity {:?})",
                                    rec.path.display(),
                                    rec.origin.as_str(),
                                    rec.identity,
                                    canon.display(),
                                    identity
                                ),
                            ));
                        }
                        Ok(rec)
                    }
                    Phase::Creating | Phase::Deleting => Err(error::status(
                        Code::Aborted,
                        format!("volume {id} is being created or deleted"),
                    )),
                };
            }
            if !Self::ctx_has_ownership_handoff(ctx) {
                return Err(error::status(
                    Code::FailedPrecondition,
                    format!(
                        "adopted local-path volume {id} ({}) has no explicit ownership handoff; \
                         refusing to adopt and publish to prevent two-writer corruption \
                         (annotate the PV with {}=true or call handoff_adopted_volume)",
                        canon.display(),
                        crate::local_path::OWNERSHIP_HANDOFF_ANNOTATION,
                    ),
                ));
            }
            let cap = ctx
                .get(crate::local_path::CTX_CAPACITY)
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            return self.adopt(id, Path::new(path), cap, false);
        }
        if let Some(rec) = self.tables().volumes.get(id).cloned() {
            return match rec.phase {
                Phase::Ready => {
                    Self::check_provisioned_ctx_path(&rec, ctx)?;
                    Ok(rec)
                }
                Phase::Creating | Phase::Deleting => Err(error::status(
                    Code::Aborted,
                    format!("volume {id} is being created or deleted"),
                )),
            };
        }
        if origin == Some("provisioned") && ctx.contains_key(crate::local_path::CTX_RESTORED_NODE) {
            if ctx
                .get("local.csi.rustkube.io/volume-mode")
                .is_some_and(|mode| mode == "Block")
            {
                return Err(error::status(
                    Code::FailedPrecondition,
                    "block device ownership requires the original volume record".to_owned(),
                ));
            }
            return self.seed_restored(id, ctx);
        }
        Err(error::not_found(format!("volume {id} does not exist")))
    }

    /// F-084: re-creates the record of a PV that `migrate import-snapshot`
    /// restored from an `exported-local-pv` marker, when this node has none
    /// (a re-cutover with a fresh store and driver state on the same data
    /// dir). The directory is verified HERE, on the node the marker named:
    ///
    /// - the volume context names this node
    ///   ([`crate::local_path::CTX_RESTORED_NODE`]) and a restored PV uid;
    /// - its path is exactly this driver's own `<storage root>/volumes/<id>`,
    ///   opened beneath the storage root without following symlinks, and
    ///   resolves to itself (a real directory, not a symlink);
    /// - its [`crate::stamp`] is present and names this volume id and PV uid
    ///   (F-103: an unstamped directory is never adopted automatically);
    /// - it is not another volume's directory, not in a recorded conflict,
    ///   and not released with `Retain`.
    ///
    /// Anything else leaves the PV pending: `FAILED_PRECONDITION` (the
    /// kubelet's `FailedMount` event carries the reason), nothing is written.
    fn seed_restored(
        &self,
        id: &str,
        ctx: &BTreeMap<String, String>,
    ) -> Result<VolumeRecord, Status> {
        use crate::local_path::{
            CTX_CAPACITY, CTX_CLAIM_UID, CTX_PATH, CTX_RESTORED_NODE, CTX_RESTORED_PV_UID,
        };
        use crate::stamp::{XATTR_PV_UID, XATTR_VOLUME, XATTR_VOLUME_LEGACY};
        let node_id = &self.config.node_id;
        let pending = |why: String| {
            error::status(
                Code::FailedPrecondition,
                format!(
                    "restored volume {id} is pending node verification and was not re-seeded \
                     on node {node_id}: {why}"
                ),
            )
        };
        validate_id("volume id", id)?;
        let node = ctx.get(CTX_RESTORED_NODE).map_or("", String::as_str);
        if node != node_id {
            return Err(pending(format!("its marker names node {node:?}")));
        }
        let pv_uid = ctx
            .get(CTX_RESTORED_PV_UID)
            .filter(|u| !u.is_empty())
            .ok_or_else(|| pending(format!("no {CTX_RESTORED_PV_UID}")))?;
        let expected = self.volumes_dir.join(id);
        let path = ctx.get(CTX_PATH).map_or("", String::as_str);
        if Path::new(path) != expected {
            return Err(pending(format!(
                "{path:?} is not this node's {}",
                expected.display()
            )));
        }
        let (_, fd) = self
            .root
            .open_abs(&expected)
            .map_err(|e| pending(format!("{}: {}", expected.display(), e.message())))?;
        let canon = crate::confine::real_path_unhooked(fd.as_fd())?;
        if canon != expected {
            return Err(pending(format!(
                "{} resolves to {}",
                expected.display(),
                canon.display()
            )));
        }
        // F-103: both stamps are required; a missing one leaves the PV
        // pending for an operator (see `crate::stamp`).
        for (names, want) in [
            (&[XATTR_VOLUME, XATTR_VOLUME_LEGACY][..], id),
            (&[XATTR_PV_UID][..], pv_uid.as_str()),
        ] {
            let mut found = None;
            for name in names {
                if let Some(got) = crate::stamp::read(fd.as_fd(), name).map_err(&pending)? {
                    found = Some((*name, got));
                    break;
                }
            }
            match found {
                Some((_, got)) if got == want => {}
                Some((name, got)) => {
                    return Err(pending(format!(
                        "its {name} stamp is {got:?}, not {want:?}"
                    )));
                }
                None => {
                    let name = names.first().copied().unwrap_or_default();
                    return Err(pending(format!(
                        "{} has no {name} stamp; verify its provenance and contents, then \
                         stamp it: setfattr -n {XATTR_VOLUME} -v {id} and setfattr -n \
                         {XATTR_PV_UID} -v {pv_uid}",
                        expected.display()
                    )));
                }
            }
        }
        let (identity, fsid) = identity_of_fd(fd.as_fd())?;
        let subvol_uuid = self.storage.subvolume_root_uuid(fd.as_fd())?;
        let _seeding = self
            .adopt_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(rec) = self.tables().volumes.get(id).cloned() {
            // Seeded concurrently: the ordinary checks apply.
            Self::check_provisioned_ctx_path(&rec, ctx)?;
            return Ok(rec);
        }
        if self.tables().retained.contains(id) {
            return Err(pending(
                "it was released with Retain on this node".to_owned(),
            ));
        }
        self.check_exclusive(id, &canon, identity)?;
        self.check_not_in_conflict(id, &canon, identity, fsid)?;
        let rec = VolumeRecord {
            id: id.to_owned(),
            path: canon,
            subvolume: subvol_uuid.is_some(),
            raw_block: false,
            block_target: None,
            origin: Origin::Provisioned,
            capacity_bytes: ctx
                .get(CTX_CAPACITY)
                .and_then(|c| c.parse().ok())
                .unwrap_or(0),
            quota_enforced: false,
            source: None,
            identity,
            fsid,
            phase: Phase::Ready,
            created_unix: now().0,
            staging: None,
            subvol_uuid,
            claim_uid: ctx.get(CTX_CLAIM_UID).filter(|u| !u.is_empty()).cloned(),
            pv_uid: Some(pv_uid.clone()),
            uncommitted: false,
            publish_attempted: false,
            ownership_handed_off: false,
        };
        self.store.put_volume(&rec)?;
        self.tables().volumes.insert(rec.id.clone(), rec.clone());
        Ok(rec)
    }

    /// Persists the current publication table.
    pub(crate) fn persist_publications(&self) -> Result<(), Status> {
        let _writing = self.pub_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let all: Vec<PublicationRecord> = self.tables().publications.values().cloned().collect();
        self.store.put_publications(&all)
    }

    /// Records (and persists) a publication.
    pub(crate) fn add_publication(&self, rec: PublicationRecord) -> Result<(), Status> {
        self.tables().publications.insert(rec.target.clone(), rec);
        self.persist_publications()
    }

    /// Forgets (and persists the removal of) the publication at `target`.
    pub(crate) fn remove_publication(&self, target: &Path) -> Result<(), Status> {
        self.tables().publications.remove(target);
        self.persist_publications()
    }

    /// The publications of volume `id`.
    pub(crate) fn publications_of(&self, id: &str) -> Vec<PathBuf> {
        self.tables()
            .publications
            .values()
            .filter(|p| p.volume_id == id)
            .map(|p| p.target.clone())
            .collect()
    }
}

impl LocalDriver {
    /// Opens the driver with the system `btrfs` CLI, running crash recovery.
    ///
    /// # Errors
    /// Initialization failures (unusable storage root, demanded btrfs /
    /// quotas unavailable, unreadable state directory), and
    /// `FAILED_PRECONDITION` from the pre-upgrade gate
    /// ([`crate::check_upgrade_ready`]) while an incomplete legacy
    /// publication / stage record remains — nothing is touched then.
    pub fn open(config: LocalDriverConfig) -> Result<Self, Status> {
        Self::open_with_runner(config, Arc::new(SystemRunner))
    }

    /// [`Self::open`] with an explicit [`CommandRunner`] (tests use
    /// [`crate::testing::FakeBtrfs`]).
    ///
    /// # Errors
    /// As [`Self::open`].
    pub fn open_with_runner(
        config: LocalDriverConfig,
        runner: Arc<dyn CommandRunner>,
    ) -> Result<Self, Status> {
        Self::open_gated(config, runner, true)
    }

    /// [`Self::open_with_runner`] **without** the pre-upgrade gate, so unit
    /// tests can exercise the defense-in-depth fail-closed handling of
    /// incomplete legacy records at run time. Test-only: production start-up
    /// always runs [`crate::check_upgrade_ready`].
    #[cfg(test)]
    pub(crate) fn open_allowing_incomplete_legacy_for_test(
        config: LocalDriverConfig,
        runner: Arc<dyn CommandRunner>,
    ) -> Result<Self, Status> {
        Self::open_gated(config, runner, false)
    }

    fn open_gated(
        config: LocalDriverConfig,
        runner: Arc<dyn CommandRunner>,
        upgrade_gate: bool,
    ) -> Result<Self, Status> {
        if config.driver_name.is_empty() || config.node_id.is_empty() {
            return Err(error::invalid("driver_name and node_id are required"));
        }
        if config.allowed_target_roots.is_empty()
            || config.allowed_target_roots.iter().any(|r| !r.is_absolute())
        {
            return Err(error::invalid(
                "allowed_target_roots must name at least one absolute directory",
            ));
        }
        // Read-only probe before anything is created, taken over or mutated:
        // refuses a symlinked storage root / state dir immediately, and lets
        // an incomplete legacy record keep the previous driver serving.
        match ConfinedRoot::open_no_follow(
            &config.storage_root,
            config.storage_base.as_deref(),
            false,
        ) {
            Ok(existing_root) => match open_dir_no_follow(existing_root.fd(), "state") {
                Ok(state_fd) => {
                    let state_path = existing_root.path().join("state");
                    let vol_dirs = vec![
                        config.storage_root.join("volumes"),
                        existing_root.path().join("volumes"),
                    ];
                    if upgrade_gate {
                        crate::recovery::check_upgrade_ready_at(state_fd.as_fd(), &state_path)?;
                    }
                    let data_dir = config
                        .storage_base
                        .as_deref()
                        .or_else(|| config.storage_root.parent());
                    crate::recovery::check_no_adopted_publications_outside_enabled_roots_at(
                        state_fd.as_fd(),
                        &state_path,
                        &vol_dirs,
                        data_dir,
                        &config.local_path_roots,
                    )?;
                }
                Err(e) if e.code() == Code::NotFound => {}
                Err(e) => return Err(e),
            },
            Err(e) if e.code() == Code::NotFound => {}
            Err(e) => return Err(e),
        }
        let root = ConfinedRoot::open_no_follow(
            &config.storage_root,
            config.storage_base.as_deref(),
            true,
        )?;
        let btrfs = Btrfs::new(runner, &config.btrfs_program);
        let storage = Storage::init(
            root.path(),
            config.backend,
            btrfs,
            config.require_quota,
            config.snapshot_copy_fallback,
        )?;
        let dir_mode = Mode::from_raw_mode(0o755);
        drop(root.ensure_subdir("volumes", dir_mode)?);
        drop(root.ensure_subdir("snapshots", dir_mode)?);
        let volumes_dir = root.path().join("volumes");
        let snapshots_dir = root.path().join("snapshots");
        let store = StateStore::open_at(root.fd(), "state")?;
        let trash = crate::storage::open_trash_root(root.fd())?;
        let local_path_roots = config
            .local_path_roots
            .iter()
            .filter_map(|p| ConfinedRoot::open_no_follow(p, None, false).ok())
            .collect();
        let publish_mode = config.publish_mode.resolve();
        let permits = config.max_blocking_ops.max(1);
        let mut inner = Inner {
            config,
            storage,
            store,
            root,
            trash,
            volumes_dir,
            snapshots_dir,
            local_path_roots,
            publish_mode,
            tables: Mutex::new(Tables::default()),
            busy: Mutex::new(BTreeSet::new()),
            adopt_lock: Mutex::new(()),
            capacity_lock: Mutex::new(()),
            pub_lock: Mutex::new(()),
            blocking: Arc::new(tokio::sync::Semaphore::new(permits)),
            report: RecoveryReport::default(),
        };
        inner.report = crate::recovery::recover(&inner)?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Driver name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inner.config.driver_name
    }

    /// Configuration.
    #[must_use]
    pub fn config(&self) -> &LocalDriverConfig {
        &self.inner.config
    }

    /// Backend in use.
    #[must_use]
    pub fn backend_kind(&self) -> BackendKind {
        self.inner.storage.kind()
    }

    /// Quota mode in use.
    #[must_use]
    pub fn quota_mode(&self) -> QuotaMode {
        self.inner.storage.quota().clone()
    }

    /// Resolved publication mechanism.
    #[must_use]
    pub fn publish_mode(&self) -> PublishMode {
        self.inner.publish_mode
    }

    /// What start-up recovery did.
    #[must_use]
    pub fn recovery_report(&self) -> &RecoveryReport {
        &self.inner.report
    }

    /// A volume record.
    #[must_use]
    pub fn volume(&self, id: &str) -> Option<VolumeRecord> {
        self.inner.tables().volumes.get(id).cloned()
    }

    /// A snapshot record.
    #[must_use]
    pub fn snapshot(&self, id: &str) -> Option<SnapshotRecord> {
        self.inner.tables().snapshots.get(id).cloned()
    }

    /// Every volume record (sorted by id), in any phase.
    #[must_use]
    pub fn volumes(&self) -> Vec<VolumeRecord> {
        self.inner.tables().volumes.values().cloned().collect()
    }

    /// Paths this driver currently has published or staged (persisted
    /// across restarts; also feeds a fake mount table in tests).
    #[must_use]
    pub fn publications(&self) -> BTreeSet<PathBuf> {
        self.inner.tables().publications.keys().cloned().collect()
    }

    /// The publication records (ownership proof of every stage / publish).
    #[must_use]
    pub fn publication_records(&self) -> Vec<PublicationRecord> {
        self.inner.tables().publications.values().cloned().collect()
    }

    /// The source of this driver's recorded symlink publication of
    /// `volume_id` at `target` (`target` as requested, or with its parent
    /// canonicalized the way the record stores it), `None` for a bind
    /// publication or none at all. The kubelet captures a symlink target as
    /// the publication only when its text is this source (rc17 audit2
    /// RC16FC-05-J-capture).
    #[must_use]
    pub fn symlink_publication_source(&self, volume_id: &str, target: &Path) -> Option<PathBuf> {
        let canonical = target.parent().and_then(|parent| {
            let name = target.file_name()?;
            std::fs::canonicalize(parent).ok().map(|p| p.join(name))
        });
        let tables = self.inner.tables();
        tables
            .publications
            .values()
            .find(|p| {
                p.volume_id == volume_id
                    && p.kind == PublicationKind::Publish
                    && p.symlink
                    && (p.target == target || canonical.as_deref() == Some(p.target.as_path()))
            })
            .map(|p| p.source.clone())
    }

    /// Adopts an existing `rancher.io/local-path` directory (or any
    /// directory beneath a configured local-path root) in place as volume
    /// `volume_id`. Idempotent for the same directory; explicit adoption
    /// also clears a `Retain` release marker.
    ///
    /// # Errors
    /// `ALREADY_EXISTS` if `volume_id` names a different directory or the
    /// directory (or an overlapping subtree) belongs to another volume;
    /// confinement / I/O failures.
    pub fn adopt_local_path(
        &self,
        volume_id: &str,
        path: &Path,
        capacity_bytes: u64,
    ) -> Result<VolumeRecord, Status> {
        let _g = self.inner.begin(&[format!("vol:{volume_id}")])?;
        if let Some(existing) = self.volume(volume_id) {
            let same = self
                .inner
                .local_path_roots
                .iter()
                .find_map(|r| r.open_abs(path).ok())
                .and_then(|(_, fd)| InodeId::of_fd(&fd).ok())
                == Some(existing.identity);
            return if same && existing.phase == Phase::Ready {
                Ok(existing)
            } else {
                Err(error::status(
                    Code::AlreadyExists,
                    format!(
                        "volume {volume_id} already exists at {}",
                        existing.path.display()
                    ),
                ))
            };
        }
        self.inner.adopt(volume_id, path, capacity_bytes, false)
    }

    /// Records an explicit operator ownership handoff for an already-adopted
    /// `rancher.io/local-path` volume so `NodeStageVolume` and
    /// `NodePublishVolume` may mount it read-write.
    ///
    /// Re-verifies the adopted directory's identity (refusing abnormal or
    /// replaced directories) and persists `ownership_handed_off = true` in the
    /// volume's state record. Idempotent.
    ///
    /// # Errors
    /// `NOT_FOUND` if `volume_id` does not exist; `INVALID_ARGUMENT` if the
    /// volume is not an adopted `rancher.io/local-path` directory; `ABORTED`
    /// while another operation or `Creating`/`Deleting` phase is active;
    /// `FAILED_PRECONDITION` if the directory's identity changed or is
    /// abnormal.
    pub fn handoff_adopted_volume(&self, volume_id: &str) -> Result<VolumeRecord, Status> {
        validate_id("volume id", volume_id)?;
        let _g = self.inner.begin(&[format!("vol:{volume_id}")])?;
        let mut rec = self
            .volume(volume_id)
            .ok_or_else(|| error::not_found(format!("volume {volume_id} does not exist")))?;
        if rec.phase != Phase::Ready {
            return Err(error::status(
                Code::Aborted,
                format!("volume {volume_id} is being created or deleted"),
            ));
        }
        if !rec.origin.is_adopted() {
            return Err(error::invalid(format!(
                "volume {volume_id} is not an adopted local-path volume"
            )));
        }
        // Re-verify the directory's identity before recording handoff.
        drop(self.inner.open_volume_for_use(&rec)?);
        if !rec.ownership_handed_off {
            rec.ownership_handed_off = true;
            self.inner.persist_volume(&rec)?;
        }
        Ok(rec)
    }

    /// Scans the local-path roots and adopts every `<pv>_<ns>_<pvc>`
    /// directory whose PV name has no record yet (skipping `Retain`-released
    /// ones and directories owned by another volume). Returns the adopted
    /// ids.
    ///
    /// # Errors
    /// Unreadable roots.
    pub fn adopt_all_local_path(&self) -> Result<Vec<String>, Status> {
        scan_local_path(&self.inner)
    }
}

pub(crate) fn scan_local_path(inner: &Inner) -> Result<Vec<String>, Status> {
    let mut adopted = Vec::new();
    for root in &inner.local_path_roots {
        let rd =
            std::fs::read_dir(root.path()).map_err(|e| error::io("scan local-path root", &e))?;
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))
            .collect();
        names.sort();
        for name in names {
            let Some(dir) = LocalPathDir::parse(&name) else {
                continue;
            };
            if inner.tables().volumes.contains_key(&dir.pv_name) {
                continue;
            }
            // Directories only (a final symlink is refused by `adopt`).
            if inner
                .adopt(&dir.pv_name, &root.path().join(&name), 0, true)
                .is_ok()
            {
                adopted.push(dir.pv_name);
            }
        }
    }
    Ok(adopted)
}

/// Removes a volume's data per its origin and the adopted-delete policy,
/// always through [`Inner::remove_owned`] (identity-checked, confined).
pub(crate) fn delete_volume_data(inner: &Inner, rec: &VolumeRecord) -> Result<(), Status> {
    match &rec.origin {
        Origin::Provisioned => {
            // Layout re-check: never delete anything but `volumes/<id>`.
            if rec.path != inner.volumes_dir.join(&rec.id) {
                return Err(not_owned(&rec.path, "not the volume's layout path"));
            }
            let tomb = tomb_name('v', &rec.id);
            let expect = rec.owns_storage().then(|| Expect::of_volume(rec));
            if let Some(stage) = &rec.staging {
                return inner.remove_staged(
                    &inner.volumes_dir,
                    stage,
                    &rec.path,
                    expect,
                    rec.subvolume,
                    &tomb,
                );
            }
            match expect {
                // An intent that never created anything owns nothing.
                None => Ok(()),
                Some(expect) => {
                    inner.remove_owned(&inner.root, &rec.path, &expect, rec.subvolume, &tomb)
                }
            }
        }
        Origin::LocalPath { root, .. } => match inner.config.adopted_delete_policy {
            AdoptedDeletePolicy::Retain => {
                let marker = RetainedRecord {
                    id: rec.id.clone(),
                    path: rec.path.clone(),
                    identity: rec.identity,
                    released_unix: now().0,
                };
                inner.store.put_retained(&marker)?;
                inner.tables().retained.insert(rec.id.clone());
                Ok(())
            }
            AdoptedDeletePolicy::Delete => {
                // Never delete an adopted directory during startup replay or a
                // `DeleteVolume` retry unless durable ownership handoff was
                // recorded on the volume record (`ownership_handed_off == true`).
                if !rec.ownership_handed_off {
                    return Err(error::status(
                        Code::FailedPrecondition,
                        format!(
                            "adopted local-path volume {} ({}) has no recorded ownership handoff; \
                             refusing to delete adopted directory even under AdoptedDeletePolicy::Delete",
                            rec.id,
                            rec.path.display(),
                        ),
                    ));
                }
                let Some(r) = inner.local_path_root(root) else {
                    // The root is no longer configured: forget, never delete.
                    return Ok(());
                };
                inner.remove_owned(
                    r,
                    &rec.path,
                    &Expect::of_volume(rec),
                    false,
                    &tomb_name('v', &rec.id),
                )
            }
        },
    }
}

/// Removes a snapshot's directory (identity-checked).
pub(crate) fn delete_snapshot_data(inner: &Inner, rec: &SnapshotRecord) -> Result<(), Status> {
    if rec.path != inner.snapshots_dir.join(&rec.id) {
        return Err(not_owned(&rec.path, "not the snapshot's layout path"));
    }
    let tomb = tomb_name('s', &rec.id);
    let expect = rec.owns_storage().then(|| Expect::of_snapshot(rec));
    if let Some(stage) = &rec.staging {
        return inner.remove_staged(
            &inner.snapshots_dir,
            stage,
            &rec.path,
            expect,
            rec.subvolume,
            &tomb,
        );
    }
    match expect {
        None => Ok(()),
        Some(expect) => inner.remove_owned(&inner.root, &rec.path, &expect, rec.subvolume, &tomb),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(s: &str) -> Result<Option<String>, Status> {
        Ok(Some(s.to_owned()))
    }

    /// Astra R5 P1-2: the removal-side subvolume verdict fails closed.
    #[test]
    fn subvolume_removal_requires_the_recorded_uuid() {
        let rec = |uuid: Option<&str>, subvolume| SubvolExpect {
            uuid: uuid.map(str::to_owned),
            subvolume,
        };
        let a = rec(Some("a"), true);
        assert!(a.accepts(uuid("a")).unwrap());
        assert!(!a.accepts(uuid("b")).unwrap(), "replacement subvolume");
        assert!(!a.accepts(Ok(None)).unwrap(), "no longer a subvolume root");
        let unreadable = Err(error::status(Code::PermissionDenied, "EPERM"));
        assert_eq!(
            a.accepts(unreadable).unwrap_err().code(),
            Code::PermissionDenied
        );
        // No recorded UUID: a subvolume root (or a record saying
        // subvolume) is never removed; a plain directory is.
        for subvolume in [false, true] {
            assert!(!rec(None, subvolume).accepts(uuid("a")).unwrap());
            assert!(
                rec(None, subvolume)
                    .accepts(Err(error::status(Code::Internal, "EIO")))
                    .is_err()
            );
        }
        assert!(!rec(None, true).accepts(Ok(None)).unwrap());
        assert!(rec(None, false).accepts(Ok(None)).unwrap());
    }
}
