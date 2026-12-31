//! Durable per-volume / per-snapshot records (`<state>/volumes/<id>.json`,
//! `<state>/snapshots/<id>.json`).
//!
//! Every mutating controller operation persists an *intent* record
//! ([`Phase::Creating`] / [`Phase::Deleting`]) before touching storage and
//! the final record after, with `write tmp → fsync → rename → fsync dir`
//! (every step's error is propagated: a record is only reported durable
//! once the directory entry is). A `Creating` intent only authorizes
//! cleanup once it carries the identity of the directory / subvolume the
//! operation itself created ([`VolumeRecord::identity`] /
//! [`SnapshotRecord::identity`] non-zero): a pre-existing directory at the
//! destination is never adopted into an intent and never deleted.
//! [`crate::LocalDriver::open`] replays intents after a crash: half-created
//! volumes are rolled back (the CO retries `CreateVolume` idempotently),
//! half-deleted ones are finished, adopted `rancher.io/local-path`
//! directories and their recorded identities / quotas survive.
//!
//! Besides volumes and snapshots the store keeps the node's active
//! publications (`publications.json`, so `DeleteVolume` keeps refusing a
//! published volume across driver restarts and teardown only ever touches
//! what this driver published), `Retain`-deleted adopted directories
//! (`retained/`, never re-adopted by the start-up scan), quarantined
//! records (`quarantine/`, records that fail validation are moved aside
//! and never acted upon) and durable conflict records (`conflicts/`,
//! [`ConflictRecord`]: written and `fsync`ed *before* conflicting records
//! are quarantined, consulted by every later recovery and adoption until
//! an operator removes them).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rk_csi_node::Status;
use rk_mount::rustix::fs::{self as rfs, AtFlags, Mode, OFlags};
use rk_mount::rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::confine::{ConfinedRoot, InodeId, TargetRootIdentity, ensure_dir_no_follow};
use crate::error;
use crate::storage::CloneMethod;

/// Lifecycle phase of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    /// Intent: storage is being created (rolled back on recovery).
    Creating,
    /// Usable.
    Ready,
    /// Intent: storage is being deleted (finished on recovery).
    Deleting,
}

/// Where a volume's data came from.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Origin {
    /// Created by this driver under its storage root.
    Provisioned,
    /// An existing `rancher.io/local-path` directory adopted in place.
    #[serde(rename_all = "camelCase")]
    LocalPath {
        /// The configured local-path base root the directory lives under.
        root: PathBuf,
        /// Namespace parsed from the directory name (if any).
        namespace: String,
        /// PVC name parsed from the directory name (if any).
        pvc_name: String,
    },
}

impl Origin {
    /// Whether the data was adopted rather than provisioned.
    #[must_use]
    pub fn is_adopted(&self) -> bool {
        matches!(self, Self::LocalPath { .. })
    }

    /// `provisioned` / `local-path`.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Provisioned => "provisioned",
            Self::LocalPath { .. } => "local-path",
        }
    }
}

/// What a volume was pre-populated from.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "id")]
pub enum SourceRef {
    /// Restored from a snapshot.
    Snapshot(String),
    /// Cloned from a volume.
    Volume(String),
}

/// A volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeRecord {
    /// Volume id (`volumeHandle`); equals the CO `name` for provisioned
    /// volumes and the PV name for adopted ones.
    pub id: String,
    /// Absolute data directory.
    pub path: PathBuf,
    /// btrfs subvolume (else a plain directory).
    pub subvolume: bool,
    /// Provenance.
    pub origin: Origin,
    /// A private loop backing image instead of an exposed directory.
    #[serde(default)]
    pub raw_block: bool,
    /// One outstanding raw device publication (including interrupted setup).
    #[serde(default)]
    pub block_target: Option<PathBuf>,
    /// Provisioned capacity (`0` = unlimited / unknown).
    pub capacity_bytes: u64,
    /// Whether `capacity_bytes` is applied as a kernel quota.
    pub quota_enforced: bool,
    /// Pre-population source.
    pub source: Option<SourceRef>,
    /// `(st_dev, st_ino)` of the data directory when created / adopted
    /// (zero while a `Creating` intent has not created anything yet).
    pub identity: InodeId,
    /// `statvfs.f_fsid` of the data directory: with `identity.ino` the
    /// reboot-stable identity ([`InodeId::matches_persistent`]).
    #[serde(default)]
    pub fsid: u64,
    /// Phase.
    pub phase: Phase,
    /// Unix seconds at creation / adoption.
    pub created_unix: i64,
    /// Private staging directory of a `Creating` intent (a
    /// `.rk-new-v-<nonce>` sibling of [`Self::path`]), persisted *before*
    /// it is created. The storage is created as `<staging>/d`, its exact
    /// identity persisted, and only then renamed to [`Self::path`]
    /// (`RENAME_NOREPLACE`): the final name is never occupied by storage
    /// whose identity is not durable yet. Recovery / rollback remove the
    /// staged or final entry only if it is that recorded identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging: Option<String>,
    /// btrfs subvolume UUID of the data directory (subvolumes only, read
    /// with `BTRFS_IOC_GET_SUBVOL_INFO` through the pinned fd): with
    /// [`Self::fsid`] the persistent identity every stage / publish
    /// re-verifies on the opened fd — a replacement subvolume can reproduce
    /// `(st_dev, st_ino)` (always inode 256, reused anonymous devices) but
    /// never the UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subvol_uuid: Option<String>,
    /// UID of the PersistentVolumeClaim this volume was provisioned for
    /// (`PARAM_CLAIM_UID`), persisted so a replacement PV for a different
    /// claim can never delete this volume's data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_uid: Option<String>,
    /// UID of the PersistentVolume object bound to this volume once published
    /// by the provisioner, persisted so deleting a `Retain` PV and creating a
    /// replacement PV with the same name/handle (and a fresh API UID) can
    /// never delete the retained backing data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pv_uid: Option<String>,
    /// `true` while the provisioner created the volume but has not yet
    /// committed the corresponding PersistentVolume object (cleared once
    /// `pv_uid` is bound). Never set on established, adopted, or retained
    /// volumes; enables safe rollback on PV creation failure or restart
    /// recovery.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub uncommitted: bool,
    /// `true` once the provisioner is about to attempt (or has attempted)
    /// creating the corresponding PersistentVolume in the API server, before
    /// `pv_uid` has been durably committed. Distinguishes definitely
    /// unpublished allocations (`publish_attempted == false`, safe to roll
    /// back if no PV exists) from allocations whose PV may have been
    /// published (e.g., lost create acknowledgement or failed owner commit on
    /// a `Retain` PV, which recovery must preserve when a live PV `GET`
    /// returns `404`). Cleared when `pv_uid` is committed.
    ///
    /// Always serialized (explicit `publishAttempted: false` included):
    /// only an explicit `false` proves the PV was never published. A record
    /// without the field was written by a release that could publish a PV
    /// without recording it (R2 published `Retain` PVs and could leave the
    /// record `uncommitted` when the owner commit failed), so an absent field
    /// decodes conservatively as `true` (possibly published: a `404` then
    /// preserves the backing directory). [`StateStore::load`] normalizes it
    /// back to `false` for records that are not `uncommitted`, where it has
    /// no meaning.
    #[serde(default = "legacy_publish_attempted")]
    pub publish_attempted: bool,
    /// Whether an operator has explicitly recorded ownership handoff of an
    /// adopted `rancher.io/local-path` directory to this driver (via
    /// [`crate::LocalDriver::handoff_adopted_volume`]).
    ///
    /// Always `false` when a directory is discovered/adopted by start-up scan,
    /// `CreateVolume`, `adopt_local_path`, or lazy `resolve_volume`: an adopted
    /// directory is never staged or published until either this flag is `true`
    /// or the CSI request carries
    /// `local.csi.rustkube.io/ownership-handoff = "true"` from an
    /// operator-annotated cluster-scoped `PersistentVolume`.
    ///
    /// Ignored for [`Origin::Provisioned`] volumes (created and exclusively
    /// owned by this driver). Decodes as `false` for legacy records (fail
    /// closed).
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub ownership_handed_off: bool,
}

/// Decoded value of an absent [`VolumeRecord::publish_attempted`]: a legacy
/// record cannot prove its PV was never published.
const fn legacy_publish_attempted() -> bool {
    true
}

impl VolumeRecord {
    /// Restores the `publish_attempted ⇒ uncommitted` invariant on a decoded
    /// record: the conservative legacy default only matters while the record
    /// is still `uncommitted` (an established, adopted or retained volume is
    /// never `publish_attempted`).
    fn normalize_loaded(&mut self) {
        if !self.uncommitted {
            self.publish_attempted = false;
        }
    }

    /// Whether this record proves the driver created its directory (a
    /// `Creating` intent without an identity never authorizes deletion).
    #[must_use]
    pub fn owns_storage(&self) -> bool {
        self.identity != InodeId::default()
    }
}

/// Deterministic tombstone name of a record of `kind` (`v` / `s`) with id
/// `id` (`.`-prefixed: never a valid id, never parsed as a local-path
/// directory). The same name keys the record's private trash slot, so an
/// interrupted removal is always found again by the record's replay.
#[must_use]
pub fn tombstone_name(kind: char, id: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in id.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!(".rk-del-{kind}-{h:016x}")
}

/// Whether `name` is a staging directory name this driver generates for
/// records of `kind` (`v` volume, `s` snapshot): `.rk-new-<kind>-` followed
/// by 16 lowercase hex digits.
#[must_use]
pub fn valid_staging_name(kind: char, name: &str) -> bool {
    let mut prefix = String::from(".rk-new-");
    prefix.push(kind);
    prefix.push('-');
    name.strip_prefix(prefix.as_str()).is_some_and(|h| {
        h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotRecord {
    /// Snapshot id (the CO `name`).
    pub id: String,
    /// Source volume id.
    pub source_volume_id: String,
    /// Restore only to the same volume mode.
    #[serde(default)]
    pub raw_block: bool,
    /// Absolute snapshot directory.
    pub path: PathBuf,
    /// btrfs subvolume (read-only) or a plain directory tree. Recorded in
    /// the `Creating` intent already (the *intended* storage type), so a
    /// rollback of a half-created read-only subvolume uses `btrfs
    /// subvolume delete` instead of failing with `EROFS`.
    pub subvolume: bool,
    /// How the copy was cut.
    pub method: CloneMethod,
    /// Bytes referenced at creation.
    pub size_bytes: u64,
    /// Unix seconds at creation.
    pub created_unix: i64,
    /// Nanoseconds within `created_unix`.
    pub created_nanos: i32,
    /// Phase.
    pub phase: Phase,
    /// `(st_dev, st_ino)` of the snapshot directory this driver created
    /// (zero until created: such an intent never authorizes deletion).
    #[serde(default)]
    pub identity: InodeId,
    /// `statvfs.f_fsid` of the snapshot directory (on btrfs: the
    /// filesystem UUID folded with the snapshot's subvolume id).
    #[serde(default)]
    pub fsid: u64,
    /// Private staging directory of a `Creating` intent (`.rk-new-s-<nonce>`
    /// in `snapshots/`), as [`VolumeRecord::staging`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging: Option<String>,
    /// btrfs subvolume UUID of a subvolume snapshot (read with
    /// `BTRFS_IOC_GET_SUBVOL_INFO` through the pinned staging fd and
    /// persisted together with [`Self::identity`]), as
    /// [`VolumeRecord::subvol_uuid`]: after a remount btrfs can reuse a
    /// deleted snapshot's root object id, so a replacement subvolume
    /// reproduces `(fsid, ino)` exactly — never the UUID. `DeleteSnapshot`,
    /// crash replay (live entry, tombstone, trash slot) and restores verify
    /// it on the pinned fd. A subvolume snapshot recorded without one
    /// (legacy) is refused by all of them and never backfilled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subvol_uuid: Option<String>,
}

impl SnapshotRecord {
    /// Whether this record proves the driver created its directory.
    #[must_use]
    pub fn owns_storage(&self) -> bool {
        self.identity != InodeId::default()
    }
}

/// Stage (global staging path) or publish (pod target path).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PublicationKind {
    /// `NodeStageVolume`.
    Stage,
    /// `NodePublishVolume`.
    Publish,
}

/// One node publication made by this driver: the proof of ownership that
/// `NodeUnstageVolume` / `NodeUnpublishVolume` check before touching a
/// target, and that `DeleteVolume` consults (across restarts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationRecord {
    /// Published volume.
    pub volume_id: String,
    /// Canonical target / staging path.
    pub target: PathBuf,
    /// Stage or publish.
    pub kind: PublicationKind,
    /// Kernel read-only bind.
    pub readonly: bool,
    /// Symlink (else bind mount); a symlink publication points at
    /// [`Self::source`].
    pub symlink: bool,
    /// Volume directory the publication resolves to.
    pub source: PathBuf,
    /// `(st_dev, st_ino)` of the volume directory at publication time
    /// (refreshed by recovery after a reboot / remount changed `st_dev`).
    pub identity: InodeId,
    /// btrfs subvolume UUID of the volume ([`VolumeRecord::subvol_uuid`],
    /// copied at publication time and by recovery onto every retained
    /// record): teardown only detaches a mount root that is this very
    /// subvolume — another subvolume can reproduce `(st_dev, st_ino = 256)`
    /// after a remount, never the UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subvol_uuid: Option<String>,
    /// Directory and mount identity of the allowed target root the target
    /// was resolved beneath, captured at publication time through the
    /// pinned root fd. Recovery only accepts a target as gone, and
    /// `NodeUnpublishVolume` / `NodeUnstageVolume` only tear it down, after
    /// the reopened root is proven to be this one
    /// ([`TargetRootIdentity::proves`]): a foreign mount covering the root
    /// itself would otherwise show the target missing or empty while the
    /// publication is still attached underneath. `None` (a record written
    /// before this field existed) never proves the root: such a record is
    /// kept (inconclusive) and its teardown fails `FAILED_PRECONDITION`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_root_identity: Option<TargetRootIdentity>,
    /// Directory and mount identity of the target's **parent directory**,
    /// captured at publication time through the pinned parent fd (same
    /// type and [`TargetRootIdentity::proves`] / reboot-refresh rules as
    /// [`Self::target_root_identity`]). If the parent is renamed away and
    /// a fresh directory is created at its path, the target looks missing
    /// while the bind mount is still attached inside the renamed
    /// directory: recovery, `NodePublishVolume` retries and
    /// `NodeUnpublishVolume` / `NodeUnstageVolume` therefore only trust the
    /// reopened parent when it proves to be this one. A missing parent, a
    /// different one, or `None` (a record written before this field
    /// existed) keeps the record (inconclusive / `FAILED_PRECONDITION`) and
    /// `DeleteVolume` blocked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_parent_identity: Option<TargetRootIdentity>,
    /// Every (normalized) target path the CO was accepted under for this
    /// publication — the first request and each retry's spelling (e.g. the
    /// canonical path, or a retry through a symlinked root) — as opposed to
    /// the canonical [`Self::target`] they resolved to. An alias is never
    /// overwritten or dropped while the record lives. Beneath an allowed
    /// target root that is a symlink, retargeting the root makes the same
    /// request path resolve to a different canonical path: a stage /
    /// publish / teardown request for **any** of these paths that now
    /// resolves elsewhere fails `FAILED_PRECONDITION` (record kept) before
    /// any record keyed by the new canonical path is accepted.
    ///
    /// Only a complete set ([`Self::requested_target_paths_complete`])
    /// lists every request path; a legacy record's (possibly empty,
    /// possibly backfilled) set does not. Loads the R10 single-path
    /// `requestedTargetPath` too.
    #[serde(
        default,
        alias = "requestedTargetPath",
        deserialize_with = "one_or_many_paths",
        skip_serializing_if = "BTreeSet::is_empty"
    )]
    pub requested_target_paths: BTreeSet<PathBuf>,
    /// `true` only for a record created by this driver, which tracked
    /// every request alias in [`Self::requested_target_paths`] from birth.
    /// A legacy record (written before this field existed — no aliases, or
    /// the R10 single-path `requestedTargetPath`) loads `false`, and stays
    /// `false` across retries, alias backfills, recovery refreshes and
    /// restarts (Astra R12 P1): a backfilled alias such as the canonical
    /// spelling never proves the original request path is among them, so
    /// its association with request paths keeps being resolved by
    /// root-relative suffix, failing closed.
    #[serde(default)]
    pub requested_target_paths_complete: bool,
}

/// [`PublicationRecord::requested_target_paths`]: a set, or the single
/// path (or `null`) an R10 record stored as `requestedTargetPath`.
fn one_or_many_paths<'de, D>(d: D) -> Result<BTreeSet<PathBuf>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(PathBuf),
        Many(BTreeSet<PathBuf>),
    }
    Ok(match Option::<OneOrMany>::deserialize(d)? {
        None => BTreeSet::new(),
        Some(OneOrMany::One(p)) => BTreeSet::from([p]),
        Some(OneOrMany::Many(s)) => s,
    })
}

/// An adopted directory released with `AdoptedDeletePolicy::Retain`: the
/// start-up scan never re-adopts it (explicit adoption clears the marker).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetainedRecord {
    /// The released volume id.
    pub id: String,
    /// The retained directory.
    pub path: PathBuf,
    /// Its identity at release.
    pub identity: InodeId,
    /// Unix seconds at release.
    pub released_unix: i64,
}

/// One identity claimed by a conflicting record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimedIdentity {
    /// `(st_dev, st_ino)` the record carried.
    pub identity: InodeId,
    /// Its `statvfs.f_fsid` (`0`: unknown).
    pub fsid: u64,
}

/// A durable record of volume records that contradicted each other at
/// start-up (same / nested directory, same inode): persisted and
/// `fsync`ed *before* any of them is moved to `quarantine/`, so a crash
/// mid-quarantine can never leave a lone record (say, a Delete-policy
/// `Deleting` intent) to be replayed against the shared data. While the
/// file exists, recovery quarantines every record it covers (never
/// replaying it) and no adoption — start-up scan, node `volume_context`,
/// `CreateVolume` parameters or explicit — takes a covered directory.
/// An operator resolves the conflict and removes the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictRecord {
    /// Every involved volume id.
    pub volume_ids: Vec<String>,
    /// Every involved data directory.
    pub paths: Vec<PathBuf>,
    /// Every non-zero identity the involved records carried.
    pub identities: Vec<ClaimedIdentity>,
    /// Why, per conflicting record.
    pub reasons: Vec<String>,
    /// Unix seconds when recorded.
    pub created_unix: i64,
}

impl ConflictRecord {
    /// Whether a persisted volume record is covered (its id is involved, or
    /// its directory overlaps an involved one): recovery must quarantine
    /// it instead of replaying it.
    #[must_use]
    pub fn covers_record(&self, rec: &VolumeRecord) -> bool {
        self.volume_ids.contains(&rec.id)
            || self
                .paths
                .iter()
                .any(|p| crate::confine::overlaps(p, &rec.path))
    }

    /// Whether creating volume `id` (provisioned at `path`) would touch
    /// covered state: an involved id or an overlapping directory.
    #[must_use]
    pub fn covers_create(&self, id: &str, path: &Path) -> bool {
        self.volume_ids.iter().any(|v| v.as_str() == id)
            || self.paths.iter().any(|p| crate::confine::overlaps(p, path))
    }

    /// Whether adopting directory `canon` (identity `identity` / `fsid`)
    /// as volume `id` would take covered data: an involved id, an
    /// overlapping directory, or the same inode (persistent identity).
    #[must_use]
    pub fn covers_adoption(&self, id: &str, canon: &Path, identity: InodeId, fsid: u64) -> bool {
        self.volume_ids.iter().any(|v| v.as_str() == id)
            || self
                .paths
                .iter()
                .any(|p| crate::confine::overlaps(p, canon))
            || self
                .identities
                .iter()
                .any(|c| identity.matches_persistent(fsid, c.identity, c.fsid))
    }
}

/// The on-disk record store.
///
/// Every subdirectory FD is pinned at open time (`O_PATH | O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC`) and all record reads, writes, renames, unlinks,
/// and `fsync`s execute strictly relative to those pinned FDs so a post-open
/// directory swap or symlink replacement can never escape confinement.
#[derive(Debug)]
pub struct StateStore {
    dir: PathBuf,
    dir_fd: OwnedFd,
    volumes: PathBuf,
    volumes_fd: OwnedFd,
    snapshots: PathBuf,
    snapshots_fd: OwnedFd,
    retained: PathBuf,
    retained_fd: OwnedFd,
    quarantine: PathBuf,
    quarantine_fd: OwnedFd,
    conflicts: PathBuf,
    conflicts_fd: OwnedFd,
}

/// Everything loaded from a store.
#[derive(Debug, Default)]
pub struct Loaded {
    /// Volume records with the file each was read from.
    pub volumes: Vec<(PathBuf, VolumeRecord)>,
    /// Snapshot records with the file each was read from.
    pub snapshots: Vec<(PathBuf, SnapshotRecord)>,
    /// Unreadable / corrupt record files (left in place for an operator).
    pub corrupt: Vec<(PathBuf, String)>,
}

/// `fsync` of a directory (durable renames / creates / unlinks), without
/// following a final symlink.
///
/// # Errors
/// Open / `fsync` failures (never discarded: a rename is not durable
/// until its directory is).
pub fn sync_dir(dir: &Path) -> Result<(), Status> {
    let fd = rfs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| error::io(&format!("fsync {}", dir.display()), &e.into()))?;
    rfs::fsync(&fd).map_err(|e| error::io(&format!("fsync {}", dir.display()), &e.into()))
}

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_SYNC_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

static SYNC_DIR_FAULT_ARMED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static SYNC_DIR_FAULT_PATH: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// RAII fault-injection guard for cross-crate durability tests (including
/// privileged runs where `chmod 0o300` is bypassed by `CAP_DAC_OVERRIDE`).
#[doc(hidden)]
pub struct SyncDirFaultGuard {
    _private: (),
}

impl Drop for SyncDirFaultGuard {
    fn drop(&mut self) {
        if let Ok(mut slot) = SYNC_DIR_FAULT_PATH.lock() {
            *slot = None;
        }
        SYNC_DIR_FAULT_ARMED.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Arms an injected `EIO` failure for [`sync_dir_fd`] on `path` until the
/// returned guard is dropped.
#[doc(hidden)]
#[must_use]
pub fn inject_sync_dir_failure(path: PathBuf) -> SyncDirFaultGuard {
    let mut slot = SYNC_DIR_FAULT_PATH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = Some(path);
    SYNC_DIR_FAULT_ARMED.store(true, std::sync::atomic::Ordering::Release);
    SyncDirFaultGuard { _private: () }
}

#[cold]
#[inline(never)]
fn check_sync_dir_fault(dir_path: &Path) -> Result<(), Status> {
    let hit = SYNC_DIR_FAULT_PATH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_deref()
        == Some(dir_path);
    if hit {
        return Err(error::io(
            &format!("fsync {} (injected)", dir_path.display()),
            &Errno::IO.into(),
        ));
    }
    Ok(())
}

pub(crate) fn sync_dir_fd(dir_fd: BorrowedFd<'_>, dir_path: &Path) -> Result<(), Status> {
    let rd = rfs::openat(
        dir_fd,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| error::io(&format!("fsync {}", dir_path.display()), &e.into()))?;
    #[cfg(test)]
    if FAIL_SYNC_DIR.with_borrow(|p| p.as_deref() == Some(dir_path)) {
        return Err(error::io("injected directory fsync", &Errno::IO.into()));
    }
    if SYNC_DIR_FAULT_ARMED.load(std::sync::atomic::Ordering::Acquire) {
        check_sync_dir_fault(dir_path)?;
    }
    rfs::fsync(&rd).map_err(|e| error::io(&format!("fsync {}", dir_path.display()), &e.into()))
}

pub(crate) fn open_state_dir_no_follow(state_dir: &Path) -> Result<Option<OwnedFd>, Status> {
    match rfs::open(
        state_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT)
            if std::fs::symlink_metadata(state_dir)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(Errno::LOOP) => Err(error::internal(
            "open state dir",
            format!(
                "{} is a symlink; refusing to follow it",
                state_dir.display()
            ),
        )),
        Err(Errno::NOTDIR)
            if std::fs::symlink_metadata(state_dir).is_ok_and(|m| m.file_type().is_symlink()) =>
        {
            Err(error::internal(
                "open state dir",
                format!(
                    "{} is a symlink; refusing to follow it",
                    state_dir.display()
                ),
            ))
        }
        Err(e) => Err(error::io(
            &format!("open state dir {}", state_dir.display()),
            &e.into(),
        )),
    }
}

pub(crate) fn read_publications_at(
    dir_fd: BorrowedFd<'_>,
    dir_path: &Path,
) -> Result<Vec<PublicationRecord>, Status> {
    let path = dir_path.join("publications.json");
    let fd = match rfs::openat(
        dir_fd,
        "publications.json",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT)
            if matches!(
                rfs::statat(dir_fd, "publications.json", AtFlags::SYMLINK_NOFOLLOW),
                Err(Errno::NOENT)
            ) =>
        {
            return Ok(Vec::new());
        }
        Err(Errno::LOOP) => {
            return Err(error::internal(
                "read publications",
                format!("{} is a symlink; refusing to follow it", path.display()),
            ));
        }
        Err(e) => return Err(error::io("read publications", &e.into())),
    };
    let mut b = Vec::new();
    std::fs::File::from(fd)
        .read_to_end(&mut b)
        .map_err(|e| error::io("read publications", &e))?;
    serde_json::from_slice(&b).map_err(|e| error::internal("decode publications", e))
}

pub(crate) fn write_publications_at(
    dir_fd: BorrowedFd<'_>,
    dir_path: &Path,
    pubs: &[PublicationRecord],
) -> Result<(), Status> {
    StateStore::write_atomic(dir_fd, dir_path, "publications.json", &pubs)
}

/// Reads `<state_dir>/publications.json` without creating or touching
/// anything (empty when the file — or the whole state directory — does not
/// exist yet). Every other failure is returned, never skipped.
///
/// Both `state_dir` and `publications.json` are opened with `O_NOFOLLOW`
/// (Astra R15 P1, D-7 R3 P2): a symlink at `state_dir` or `publications.json`
/// — dangling or not — fails with `INTERNAL` instead of being followed or read
/// as "no publications".
///
/// # Errors
/// A symlink, an unreadable (`open` / `read` error other than a truly
/// absent name) or corrupt file.
pub fn read_publications(state_dir: &Path) -> Result<Vec<PublicationRecord>, Status> {
    let Some(dir_fd) = open_state_dir_no_follow(state_dir)? else {
        return Ok(Vec::new());
    };
    read_publications_at(dir_fd.as_fd(), state_dir)
}

fn open_subdir_no_follow(
    state_fd: BorrowedFd<'_>,
    sub_path: &Path,
    subdir: &str,
) -> Result<Option<OwnedFd>, Status> {
    match rfs::openat(
        state_fd,
        subdir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT)
            if matches!(
                rfs::statat(state_fd, subdir, AtFlags::SYMLINK_NOFOLLOW),
                Err(Errno::NOENT)
            ) =>
        {
            Ok(None)
        }
        Err(Errno::LOOP) => Err(error::internal(
            &format!("read {subdir}"),
            format!("{} is a symlink; refusing to follow it", sub_path.display()),
        )),
        Err(Errno::NOTDIR)
            if rfs::statat(state_fd, subdir, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|st| (st.st_mode & 0o170_000) == 0o120_000) =>
        {
            Err(error::internal(
                &format!("read {subdir}"),
                format!("{} is a symlink; refusing to follow it", sub_path.display()),
            ))
        }
        Err(e) => Err(error::io(
            &format!("read {subdir} {}", sub_path.display()),
            &e.into(),
        )),
    }
}

fn read_volume_subdir_at(
    state_fd: BorrowedFd<'_>,
    state_path: &Path,
    subdir: &str,
    strict_decode: bool,
) -> Result<Vec<VolumeRecord>, Status> {
    let sub_path = state_path.join(subdir);
    let Some(dir_fd) = open_subdir_no_follow(state_fd, &sub_path, subdir)? else {
        return Ok(Vec::new());
    };
    let scan_fd = rfs::openat(
        dir_fd.as_fd(),
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| error::io(&format!("read state dir {}", sub_path.display()), &e.into()))?;
    let mut dir = rfs::Dir::new(scan_fd)
        .map_err(|e| error::io(&format!("read state dir {}", sub_path.display()), &e.into()))?;
    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let e = entry
            .map_err(|e| error::io(&format!("list state dir {}", sub_path.display()), &e.into()))?;
        let raw = e.file_name();
        if raw == c"." || raw == c".." {
            continue;
        }
        let name = raw.to_string_lossy();
        if name.starts_with('.') || !name.ends_with(".json") {
            continue;
        }
        names.push(name.into_owned());
    }
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let path = sub_path.join(&name);
        let fd = match rfs::openat(
            dir_fd.as_fd(),
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::LOOP) => {
                return Err(error::internal(
                    "read volume record",
                    format!("{} is a symlink; refusing to follow it", path.display()),
                ));
            }
            Err(e) => {
                return Err(error::io(
                    &format!("read volume record {}", path.display()),
                    &e.into(),
                ));
            }
        };
        let mut b = Vec::new();
        std::fs::File::from(fd)
            .read_to_end(&mut b)
            .map_err(|e| error::io(&format!("read volume record {}", path.display()), &e))?;
        match serde_json::from_slice::<VolumeRecord>(&b) {
            Ok(mut rec) => {
                rec.normalize_loaded();
                out.push(rec);
            }
            Err(e) if strict_decode => {
                return Err(error::internal(
                    &format!("decode volume record {}", path.display()),
                    e,
                ));
            }
            Err(_) => {
                // `quarantine/` may also hold SnapshotRecord or corrupt files;
                // skip non-VolumeRecord JSON files there because the fence
                // still evaluates every writable publication by its own fields.
            }
        }
    }
    Ok(out)
}

pub(crate) fn read_volumes_at(
    state_fd: BorrowedFd<'_>,
    state_path: &Path,
) -> Result<Vec<VolumeRecord>, Status> {
    read_volume_subdir_at(state_fd, state_path, "volumes", true)
}

pub(crate) fn read_quarantined_volumes_at(
    state_fd: BorrowedFd<'_>,
    state_path: &Path,
) -> Result<Vec<VolumeRecord>, Status> {
    read_volume_subdir_at(state_fd, state_path, "quarantine", false)
}

/// Reads every `<state_dir>/volumes/*.json` record without creating, unlinking,
/// or modifying anything on disk (used by read-only upgrade preflights).
///
/// Both `state_dir` and `volumes/` are opened with `O_NOFOLLOW` relative to
/// the pinned `state_dir` fd. A missing `state_dir` or `volumes/` directory
/// (fresh node) returns an empty list. Symlinks and unreadable or corrupt
/// `.json` files fail closed.
///
/// # Errors
/// I/O, symlink, or JSON decode failures.
pub fn read_volumes(state_dir: &Path) -> Result<Vec<VolumeRecord>, Status> {
    let Some(dir_fd) = open_state_dir_no_follow(state_dir)? else {
        return Ok(Vec::new());
    };
    read_volumes_at(dir_fd.as_fd(), state_dir)
}

static TMP_NONCE: AtomicU64 = AtomicU64::new(0);

impl StateStore {
    /// Store rooted at `dir` (created if missing, refusing symlinks on `dir`
    /// and its subdirectories).
    ///
    /// # Errors
    /// I/O failures or `FAILED_PRECONDITION` when a component is a symlink.
    pub fn open(dir: &Path) -> Result<Self, Status> {
        let root = ConfinedRoot::open_no_follow(dir, None, true)?;
        Self::open_pinned(root.fd())
    }

    /// Store rooted at single-component subdirectory `name` beneath `parent`,
    /// opened and created strictly with `O_PATH | O_DIRECTORY | O_NOFOLLOW`.
    ///
    /// # Errors
    /// I/O failures or `FAILED_PRECONDITION` when `name` or any subdirectory
    /// is a symlink.
    pub fn open_at(parent: BorrowedFd<'_>, name: &str) -> Result<Self, Status> {
        let state_fd = ensure_dir_no_follow(parent, name, Mode::from_raw_mode(0o755))?;
        Self::open_pinned(state_fd.as_fd())
    }

    fn open_pinned(state_fd: BorrowedFd<'_>) -> Result<Self, Status> {
        let mode = Mode::from_raw_mode(0o755);
        let dir_fd = rfs::openat(
            state_fd,
            c".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| error::io("pin state directory", &e.into()))?;
        let volumes_fd = ensure_dir_no_follow(dir_fd.as_fd(), "volumes", mode)?;
        let snapshots_fd = ensure_dir_no_follow(dir_fd.as_fd(), "snapshots", mode)?;
        let retained_fd = ensure_dir_no_follow(dir_fd.as_fd(), "retained", mode)?;
        let quarantine_fd = ensure_dir_no_follow(dir_fd.as_fd(), "quarantine", mode)?;
        let conflicts_fd = ensure_dir_no_follow(dir_fd.as_fd(), "conflicts", mode)?;
        let dir = crate::confine::real_path_unhooked(dir_fd.as_fd())?;
        Ok(Self {
            volumes: dir.join("volumes"),
            snapshots: dir.join("snapshots"),
            retained: dir.join("retained"),
            quarantine: dir.join("quarantine"),
            conflicts: dir.join("conflicts"),
            dir,
            dir_fd,
            volumes_fd,
            snapshots_fd,
            retained_fd,
            quarantine_fd,
            conflicts_fd,
        })
    }

    /// `openat(O_CREAT | O_EXCL | O_NOFOLLOW) → write → fsync → renameat → fsync dir`
    /// strictly relative to the pinned directory FD. The temporary starts with
    /// `.` (skipped and cleaned by [`Self::load`]).
    fn write_atomic(
        dir_fd: BorrowedFd<'_>,
        dir_path: &Path,
        name: &str,
        value: &impl Serialize,
    ) -> Result<(), Status> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\0')
        {
            return Err(error::invalid(format!(
                "state record name {name:?} must be a single path segment"
            )));
        }
        let dst = dir_path.join(name);
        let bytes =
            serde_json::to_vec_pretty(value).map_err(|e| error::internal("encode record", e))?;
        let tmp_flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let tmp_mode = Mode::from_raw_mode(0o600);
        let mut created: Option<(String, OwnedFd)> = None;
        for _ in 0..32 {
            let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed) % 1000;
            let tmp_name = format!(".{name}.tmp{nonce}");
            match rfs::openat(dir_fd, tmp_name.as_str(), tmp_flags, tmp_mode) {
                Ok(fd) => {
                    created = Some((tmp_name, fd));
                    break;
                }
                Err(Errno::EXIST) => continue,
                Err(e) => {
                    return Err(error::io(&format!("persist {}", dst.display()), &e.into()));
                }
            }
        }
        let Some((tmp_name, fd)) = created else {
            return Err(error::io(
                &format!("persist {}", dst.display()),
                &std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "exhausted temporary record names",
                ),
            ));
        };
        let write_and_rename = || -> std::io::Result<()> {
            let mut f = std::fs::File::from(fd);
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            rfs::renameat(dir_fd, tmp_name.as_str(), dir_fd, name).map_err(std::io::Error::from)
        };
        if let Err(e) = write_and_rename() {
            rfs::unlinkat(dir_fd, tmp_name.as_str(), AtFlags::empty()).ok();
            return Err(error::io(&format!("persist {}", dst.display()), &e));
        }
        sync_dir_fd(dir_fd, dir_path)
    }

    fn remove(dir_fd: BorrowedFd<'_>, dir_path: &Path, name: &str) -> Result<(), Status> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\0')
        {
            return Err(error::invalid(format!(
                "state record name {name:?} must be a single path segment"
            )));
        }
        match rfs::unlinkat(dir_fd, name, AtFlags::empty()) {
            Ok(()) => sync_dir_fd(dir_fd, dir_path),
            Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(error::io("remove record", &e.into())),
        }
    }

    fn file(id: &str) -> String {
        format!("{id}.json")
    }

    /// Persists `rec`.
    ///
    /// # Errors
    /// I/O failures.
    pub fn put_volume(&self, rec: &VolumeRecord) -> Result<(), Status> {
        Self::write_atomic(
            self.volumes_fd.as_fd(),
            &self.volumes,
            &Self::file(&rec.id),
            rec,
        )
    }

    /// Removes the record of volume `id`.
    ///
    /// # Errors
    /// I/O failures.
    pub fn remove_volume(&self, id: &str) -> Result<(), Status> {
        Self::remove(self.volumes_fd.as_fd(), &self.volumes, &Self::file(id))
    }

    /// Persists `rec`.
    ///
    /// # Errors
    /// I/O failures.
    pub fn put_snapshot(&self, rec: &SnapshotRecord) -> Result<(), Status> {
        Self::write_atomic(
            self.snapshots_fd.as_fd(),
            &self.snapshots,
            &Self::file(&rec.id),
            rec,
        )
    }

    /// Removes the record of snapshot `id`.
    ///
    /// # Errors
    /// I/O failures.
    pub fn remove_snapshot(&self, id: &str) -> Result<(), Status> {
        Self::remove(self.snapshots_fd.as_fd(), &self.snapshots, &Self::file(id))
    }

    /// Persists the node's active publications (the whole set, atomically).
    ///
    /// # Errors
    /// I/O failures.
    pub fn put_publications(&self, pubs: &[PublicationRecord]) -> Result<(), Status> {
        Self::write_atomic(self.dir_fd.as_fd(), &self.dir, "publications.json", &pubs)
    }

    /// Loads the persisted publications (empty when none were saved).
    ///
    /// # Errors
    /// Unreadable / corrupt file.
    pub fn load_publications(&self) -> Result<Vec<PublicationRecord>, Status> {
        read_publications_at(self.dir_fd.as_fd(), &self.dir)
    }

    /// Records a `Retain`-released adopted directory.
    ///
    /// # Errors
    /// I/O failures.
    pub fn put_retained(&self, rec: &RetainedRecord) -> Result<(), Status> {
        Self::write_atomic(
            self.retained_fd.as_fd(),
            &self.retained,
            &Self::file(&rec.id),
            rec,
        )
    }

    /// Clears the retained marker of `id`.
    ///
    /// # Errors
    /// I/O failures.
    pub fn remove_retained(&self, id: &str) -> Result<(), Status> {
        Self::remove(self.retained_fd.as_fd(), &self.retained, &Self::file(id))
    }

    /// Every retained marker.
    ///
    /// # Errors
    /// Unreadable directory.
    pub fn load_retained(&self) -> Result<Vec<RetainedRecord>, Status> {
        let mut out = Vec::new();
        let mut corrupt = Vec::new();
        Self::load_dir(
            self.retained_fd.as_fd(),
            &self.retained,
            &mut out,
            &mut corrupt,
        )?;
        Ok(out.into_iter().map(|(_, r)| r).collect())
    }

    /// Durably records a conflict (`write tmp → fsync → rename → fsync
    /// dir`) before any involved record is moved. Returns its file.
    ///
    /// # Errors
    /// I/O failures (the caller must then not quarantine anything).
    pub fn put_conflict(&self, rec: &ConflictRecord) -> Result<PathBuf, Status> {
        let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let (secs, nanos) = crate::driver::now();
        let name = format!("conflict-{secs}-{nanos:09}-{nonce}.json");
        Self::write_atomic(self.conflicts_fd.as_fd(), &self.conflicts, &name, rec)?;
        Ok(self.conflicts.join(name))
    }

    /// Every persisted conflict record.
    ///
    /// # Errors
    /// Unreadable directory or entry, or a corrupt / unreadable conflict
    /// record (fail closed:
    /// what it covered is unknown, so nothing may be replayed or adopted
    /// until an operator repairs or removes it).
    pub fn load_conflicts(&self) -> Result<Vec<ConflictRecord>, Status> {
        let mut out = Vec::new();
        let mut corrupt = Vec::new();
        Self::load_dir(
            self.conflicts_fd.as_fd(),
            &self.conflicts,
            &mut out,
            &mut corrupt,
        )?;
        if let Some((p, e)) = corrupt.first() {
            return Err(error::status(
                rk_csi_node::Code::FailedPrecondition,
                format!(
                    "conflict record {} is unreadable ({e}); repair or remove it after \
                     resolving the conflict it described",
                    p.display()
                ),
            ));
        }
        Ok(out.into_iter().map(|(_, r)| r).collect())
    }

    /// Moves a record file that failed validation into `quarantine/`
    /// (never deleted, never acted upon). Returns the new location.
    ///
    /// # Errors
    /// I/O failures.
    pub fn quarantine(&self, file: &Path) -> Result<PathBuf, Status> {
        let Some(name) = file.file_name().and_then(|n| n.to_str()) else {
            return Err(error::invalid(format!(
                "quarantine target {} has no valid file name",
                file.display()
            )));
        };
        let kind = file
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let (src_fd, src_dir) = match kind {
            "volumes" => (self.volumes_fd.as_fd(), &self.volumes),
            "snapshots" => (self.snapshots_fd.as_fd(), &self.snapshots),
            "retained" => (self.retained_fd.as_fd(), &self.retained),
            "conflicts" => (self.conflicts_fd.as_fd(), &self.conflicts),
            _ => {
                return Err(error::invalid(format!(
                    "quarantine target {} is not inside a known state subdirectory",
                    file.display()
                )));
            }
        };
        let dst_name = format!("{kind}-{}-{name}", crate::driver::now().0);
        rfs::renameat(src_fd, name, self.quarantine_fd.as_fd(), dst_name.as_str())
            .map_err(|e| error::io("quarantine record", &e.into()))?;
        sync_dir_fd(self.quarantine_fd.as_fd(), &self.quarantine)?;
        sync_dir_fd(src_fd, src_dir)?;
        Ok(self.quarantine.join(dst_name))
    }

    /// Loads every record file of `dir_fd`. Listing is all-or-nothing: an
    /// error opening the directory *or* reading any entry fails the load
    /// (never a silently shorter list — a skipped conflict record would let
    /// recovery replay the deletes it guards against).
    fn load_dir<T: for<'de> Deserialize<'de>>(
        dir_fd: BorrowedFd<'_>,
        dir_path: &Path,
        out: &mut Vec<(PathBuf, T)>,
        corrupt: &mut Vec<(PathBuf, String)>,
    ) -> Result<(), Status> {
        let scan_fd = rfs::openat(
            dir_fd,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| error::io(&format!("read state dir {}", dir_path.display()), &e.into()))?;
        let mut dir = rfs::Dir::new(scan_fd)
            .map_err(|e| error::io(&format!("read state dir {}", dir_path.display()), &e.into()))?;
        let mut raw_entries: Vec<std::io::Result<PathBuf>> = Vec::new();
        while let Some(entry) = dir.read() {
            match entry {
                Ok(e) => {
                    let name = e.file_name();
                    if name == c"." || name == c".." {
                        continue;
                    }
                    let name = name.to_string_lossy();
                    raw_entries.push(Ok(dir_path.join(name.as_ref())));
                }
                Err(e) => {
                    raw_entries.push(Err(e.into()));
                    break;
                }
            }
        }
        let paths = Self::list_entries(dir_path, raw_entries)?;
        Self::load_paths_at(dir_fd, paths, out, corrupt);
        Ok(())
    }

    /// Every path `entries` yields, sorted; the first iteration error is
    /// returned.
    fn list_entries(
        dir: &Path,
        entries: impl IntoIterator<Item = std::io::Result<PathBuf>>,
    ) -> Result<Vec<PathBuf>, Status> {
        let mut paths = Vec::new();
        for entry in entries {
            let path =
                entry.map_err(|e| error::io(&format!("list state dir {}", dir.display()), &e))?;
            paths.push(path);
        }
        paths.sort();
        Ok(paths)
    }

    fn load_paths_at<T: for<'de> Deserialize<'de>>(
        dir_fd: BorrowedFd<'_>,
        paths: Vec<PathBuf>,
        out: &mut Vec<(PathBuf, T)>,
        corrupt: &mut Vec<(PathBuf, String)>,
    ) {
        for p in paths {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if name.starts_with('.') {
                // Torn temporary from a crash mid-write: the rename never
                // happened, so the previous record (if any) is authoritative.
                rfs::unlinkat(dir_fd, name, AtFlags::empty()).ok();
                continue;
            }
            if !name.ends_with(".json") {
                continue;
            }
            let read = rfs::openat(
                dir_fd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| std::io::Error::from(e).to_string())
            .and_then(|fd| {
                let mut b = Vec::new();
                std::fs::File::from(fd)
                    .read_to_end(&mut b)
                    .map_err(|e| e.to_string())?;
                serde_json::from_slice::<T>(&b).map_err(|e| e.to_string())
            });
            match read {
                Ok(v) => out.push((p, v)),
                Err(e) => corrupt.push((p, e)),
            }
        }
    }

    /// Loads every record.
    ///
    /// # Errors
    /// Unreadable state directories (individual corrupt files are reported
    /// in [`Loaded::corrupt`] instead).
    pub fn load(&self) -> Result<Loaded, Status> {
        let mut loaded = Loaded::default();
        Self::load_dir(
            self.volumes_fd.as_fd(),
            &self.volumes,
            &mut loaded.volumes,
            &mut loaded.corrupt,
        )?;
        for (_, rec) in &mut loaded.volumes {
            rec.normalize_loaded();
        }
        Self::load_dir(
            self.snapshots_fd.as_fd(),
            &self.snapshots,
            &mut loaded.snapshots,
            &mut loaded.corrupt,
        )?;
        Ok(loaded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str) -> VolumeRecord {
        VolumeRecord {
            id: id.into(),
            path: PathBuf::from("/x").join(id),
            subvolume: true,
            raw_block: false,
            block_target: None,
            origin: Origin::LocalPath {
                root: "/opt/local-path-provisioner".into(),
                namespace: "default".into(),
                pvc_name: "data".into(),
            },
            capacity_bytes: 1 << 30,
            quota_enforced: true,
            source: Some(SourceRef::Snapshot("s".into())),
            identity: InodeId { dev: 1, ino: 2 },
            fsid: 9,
            phase: Phase::Ready,
            created_unix: 7,
            staging: None,
            subvol_uuid: None,
            claim_uid: None,
            pv_uid: None,
            uncommitted: false,
            publish_attempted: false,
            ownership_handed_off: false,
        }
    }

    #[test]
    fn publications_retained_and_quarantine() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        assert!(store.load_publications().unwrap().is_empty());
        let p = PublicationRecord {
            volume_id: "v".into(),
            target: "/var/lib/kubelet/x".into(),
            kind: PublicationKind::Publish,
            readonly: true,
            symlink: false,
            source: "/s/volumes/v".into(),
            identity: InodeId { dev: 1, ino: 2 },
            subvol_uuid: Some("00000000-0000-0000-0000-000000000101".into()),
            target_root_identity: Some(TargetRootIdentity {
                fs_id: 7,
                ino: 11,
                subvol_uuid: None,
                mnt_id: Some(42),
                boot_id: Some("b".into()),
            }),
            target_parent_identity: Some(TargetRootIdentity {
                fs_id: 7,
                ino: 12,
                subvol_uuid: None,
                mnt_id: Some(42),
                boot_id: Some("b".into()),
            }),
            requested_target_paths: BTreeSet::from(["/k/x".into()]),
            requested_target_paths_complete: true,
        };
        store.put_publications(std::slice::from_ref(&p)).unwrap();
        assert_eq!(store.load_publications().unwrap(), vec![p.clone()]);
        // A record written before `targetRootIdentity` existed still loads
        // (with no root proof).
        let legacy = br#"[{"volumeId":"v","target":"/var/lib/kubelet/x","kind":"publish","readonly":true,"symlink":false,"source":"/s/volumes/v","identity":{"dev":1,"ino":2}}]"#;
        std::fs::write(tmp.path().join("publications.json"), legacy).unwrap();
        let loaded = store.load_publications().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].target_root_identity, None);
        assert_eq!(loaded[0].target_parent_identity, None);
        assert_eq!(loaded[0].subvol_uuid, None);
        assert!(loaded[0].requested_target_paths.is_empty());
        assert!(!loaded[0].requested_target_paths_complete);
        // An R10 record with its single request path loads as one alias;
        // it is written back as the alias set.
        let r10 = br#"[{"volumeId":"v","target":"/var/lib/kubelet/x","kind":"publish","readonly":true,"symlink":false,"source":"/s/volumes/v","identity":{"dev":1,"ino":2},"requestedTargetPath":"/k/x"}]"#;
        std::fs::write(tmp.path().join("publications.json"), r10).unwrap();
        let loaded = store.load_publications().unwrap();
        assert_eq!(
            loaded[0].requested_target_paths,
            BTreeSet::from([PathBuf::from("/k/x")])
        );
        assert!(!loaded[0].requested_target_paths_complete, "R10: legacy");
        store.put_publications(&loaded).unwrap();
        let raw = std::fs::read_to_string(tmp.path().join("publications.json")).unwrap();
        assert!(raw.contains("\"requestedTargetPaths\""), "{raw}");
        assert!(!raw.contains("\"requestedTargetPath\""), "{raw}");
        assert_eq!(store.load_publications().unwrap(), loaded);
        store.put_publications(std::slice::from_ref(&p)).unwrap();
        let r = RetainedRecord {
            id: "pvc-r".into(),
            path: "/opt/x".into(),
            identity: InodeId::default(),
            released_unix: 1,
        };
        store.put_retained(&r).unwrap();
        assert_eq!(store.load_retained().unwrap(), vec![r]);
        store.remove_retained("pvc-r").unwrap();
        assert!(store.load_retained().unwrap().is_empty());
        store.put_volume(&rec("bad")).unwrap();
        let q = store
            .quarantine(&tmp.path().join("volumes/bad.json"))
            .unwrap();
        assert!(q.starts_with(tmp.path().join("quarantine")) && q.exists());
        assert!(store.load().unwrap().volumes.is_empty());
    }

    #[test]
    fn conflict_records_roundtrip_cover_and_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        assert!(store.load_conflicts().unwrap().is_empty());
        let c = ConflictRecord {
            volume_ids: vec!["a".into(), "b".into()],
            paths: vec!["/lp/a_ns_a".into()],
            identities: vec![ClaimedIdentity {
                identity: InodeId { dev: 1, ino: 2 },
                fsid: 9,
            }],
            reasons: vec!["same inode".into()],
            created_unix: 1,
        };
        let f = store.put_conflict(&c).unwrap();
        assert!(f.starts_with(tmp.path().join("conflicts")));
        assert_eq!(store.load_conflicts().unwrap(), vec![c.clone()]);
        let mut r = rec("other");
        r.path = "/lp/a_ns_a/sub".into();
        assert!(c.covers_record(&r));
        r.path = "/lp/zzz".into();
        assert!(!c.covers_record(&r));
        r.id = "b".into();
        assert!(c.covers_record(&r));
        assert!(c.covers_adoption("x", Path::new("/lp/a_ns_a"), InodeId::default(), 0));
        assert!(c.covers_adoption("x", Path::new("/lp/renamed"), InodeId { dev: 7, ino: 2 }, 9));
        assert!(!c.covers_adoption("x", Path::new("/lp/renamed"), InodeId { dev: 7, ino: 3 }, 9));
        std::fs::write(tmp.path().join("conflicts/broken.json"), b"{").unwrap();
        assert!(store.load_conflicts().is_err());
    }

    /// Astra R4 P1-5 (a): listing a state directory never drops entries
    /// it failed to read — the first iteration error fails the load — and
    /// an unreadable `conflicts/` directory fails `load_conflicts`.
    #[test]
    fn state_dir_listing_errors_fail_the_load() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Path::new("/state/conflicts");
        let entries = [
            Ok(dir.join("b.json")),
            Err(std::io::Error::from_raw_os_error(5)),
            Ok(dir.join("a.json")),
        ];
        let e = StateStore::list_entries(dir, entries).unwrap_err();
        assert!(e.message().contains("list state dir"), "{e}");
        assert_eq!(
            StateStore::list_entries(dir, [Ok(dir.join("b.json")), Ok(dir.join("a.json"))])
                .unwrap(),
            vec![dir.join("a.json"), dir.join("b.json")]
        );
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        let conflicts = tmp.path().join("conflicts");
        std::fs::set_permissions(&conflicts, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::read_dir(&conflicts).is_ok();
        let res = store.load_conflicts();
        std::fs::set_permissions(&conflicts, std::fs::Permissions::from_mode(0o755)).unwrap();
        if readable {
            eprintln!("SKIP: running with CAP_DAC_OVERRIDE, mode 000 does not hide conflicts/");
        } else {
            assert!(res.is_err(), "{res:?}");
        }
    }

    /// Astra R3 P1-1: only an explicit `publishAttempted: false` proves an
    /// uncommitted volume was never published. A legacy (R2) uncommitted
    /// record without the field loads as possibly-published; legacy records
    /// that are not uncommitted normalize back to `false`; and every record
    /// persists the field explicitly.
    #[test]
    fn absent_publish_attempted_decodes_conservatively_for_uncommitted_records() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        let mut fresh = rec("pvc-fresh");
        fresh.uncommitted = true;
        fresh.claim_uid = Some("c".into());
        store.put_volume(&fresh).unwrap();
        let json = std::fs::read_to_string(tmp.path().join("volumes/pvc-fresh.json")).unwrap();
        assert!(json.contains("\"publishAttempted\": false"), "{json}");

        let legacy = |id: &str, uncommitted: bool| {
            let mut r = rec(id);
            r.uncommitted = uncommitted;
            let mut v = serde_json::to_value(&r).unwrap();
            assert!(
                v.as_object_mut()
                    .unwrap()
                    .remove("publishAttempted")
                    .is_some()
            );
            std::fs::write(
                tmp.path().join(format!("volumes/{id}.json")),
                serde_json::to_vec_pretty(&v).unwrap(),
            )
            .unwrap();
        };
        legacy("pvc-legacy-uncommitted", true);
        legacy("pvc-legacy-committed", false);

        let loaded = store.load().unwrap();
        let get = |id: &str| {
            loaded
                .volumes
                .iter()
                .find(|(_, r)| r.id == id)
                .map(|(_, r)| r.clone())
                .unwrap()
        };
        let lu = get("pvc-legacy-uncommitted");
        assert!(lu.uncommitted && lu.publish_attempted);
        let lc = get("pvc-legacy-committed");
        assert!(!lc.uncommitted && !lc.publish_attempted);
        let f = get("pvc-fresh");
        assert!(f.uncommitted && !f.publish_attempted);
    }

    #[test]
    fn tombstone_names_are_deterministic_and_never_ids() {
        assert_eq!(tombstone_name('v', "pvc-a"), tombstone_name('v', "pvc-a"));
        assert_ne!(tombstone_name('v', "pvc-a"), tombstone_name('s', "pvc-a"));
        assert!(tombstone_name('v', "x").starts_with(".rk-del-v-"));
    }

    #[test]
    fn durability_errors_are_propagated() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        // The directory the record must land in is gone: the error surfaces.
        std::fs::remove_dir_all(tmp.path().join("volumes")).unwrap();
        assert!(store.put_volume(&rec("x")).is_err());
        assert!(sync_dir(&tmp.path().join("missing")).is_err());
    }

    #[test]
    fn roundtrip_and_torn_temporaries() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        store.put_volume(&rec("pvc-a")).unwrap();
        store.put_volume(&rec("pvc-b")).unwrap();
        store.remove_volume("pvc-b").unwrap();
        store.remove_volume("pvc-missing").unwrap();
        std::fs::write(tmp.path().join("volumes/.pvc-c.json.tmp"), b"{").unwrap();
        std::fs::write(tmp.path().join("volumes/pvc-d.json"), b"not json").unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(
            loaded.volumes,
            vec![(tmp.path().join("volumes/pvc-a.json"), rec("pvc-a"))]
        );
        assert_eq!(loaded.corrupt.len(), 1);
        assert!(!tmp.path().join("volumes/.pvc-c.json.tmp").exists());
        let json = std::fs::read_to_string(tmp.path().join("volumes/pvc-a.json")).unwrap();
        assert!(json.contains("\"kind\": \"localPath\""), "{json}");
    }

    /// Astra R2 P1-4: state writes stay confined to the pinned directory FDs
    /// even if `state/volumes` is renamed and replaced by a symlink after open,
    /// and exclusive `O_CREAT | O_EXCL | O_NOFOLLOW` temp creation never
    /// follows a planted symlink at a temporary filename.
    #[test]
    fn post_open_symlink_replacement_and_temp_symlinks_never_escape_confinement() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let sentinel = outside.join("sentinel");
        std::fs::write(&sentinel, b"untouched").unwrap();

        let store = StateStore::open(&state_dir).unwrap();
        let orig_volumes = state_dir.join("volumes.orig");
        std::fs::rename(state_dir.join("volumes"), &orig_volumes).unwrap();
        std::os::unix::fs::symlink(&outside, state_dir.join("volumes")).unwrap();

        // Subsequent record write stays anchored to the pinned original FD;
        // `outside` is completely untouched.
        store.put_volume(&rec("pvc-confined")).unwrap();
        assert!(orig_volumes.join("pvc-confined.json").is_file());
        assert!(!outside.join("pvc-confined.json").exists());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);

        // Plant symlinks at multiple `.tmp` names inside the pinned directory:
        // exclusive `O_CREAT | O_EXCL | O_NOFOLLOW` skips them and never writes
        // through to `outside`.
        let next = TMP_NONCE.load(Ordering::Relaxed) % 1000;
        for offset in 0..4 {
            let n = (next + offset) % 1000;
            std::os::unix::fs::symlink(
                &sentinel,
                orig_volumes.join(format!(".pvc-tmp-guard.json.tmp{n}")),
            )
            .unwrap();
        }
        store.put_volume(&rec("pvc-tmp-guard")).unwrap();
        assert!(orig_volumes.join("pvc-tmp-guard.json").is_file());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    }
}
