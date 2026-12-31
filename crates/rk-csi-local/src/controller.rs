//! CSI v1 Controller service of [`LocalDriver`] (node-deployed, like
//! external-provisioner `--node-deployment`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicU64, Ordering};

use rk_csi_node::csi::{CapacityRange, Topology, VolumeCapability, VolumeCondition};
use rk_csi_node::{Code, Status};
use rk_mount::rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, mkdirat, renameat_with, statat, unlinkat,
};

use crate::confine::{InodeId, identity_of_fd, proc_fd_path, validate_id};
use crate::driver::{
    Inner, LocalDriver, TOPOLOGY_KEY, delete_snapshot_data, delete_volume_data, now,
};
use crate::error;
use crate::local_path::{
    CTX_BACKEND, CTX_CLAIM_UID, CTX_ORIGIN, CTX_PATH, LocalPathDir, PARAM_CLAIM_UID,
    PARAM_PVC_NAME, PARAM_PVC_NAMESPACE, PARAM_UNCOMMITTED,
};
use crate::proto::{
    ContentSourceType, ControllerExpandVolumeRequest, ControllerExpandVolumeResponse,
    ControllerGetCapabilitiesResponse, ControllerRpcType, ControllerServiceCapability,
    CreateSnapshotRequest, CreateSnapshotResponse, CreateVolumeRequest, CreateVolumeResponse,
    DeleteSnapshotRequest, DeleteSnapshotResponse, DeleteVolumeRequest, DeleteVolumeResponse,
    GetCapacityRequest, GetCapacityResponse, Int64Value, ListSnapshotsEntry, ListSnapshotsRequest,
    ListSnapshotsResponse, ListVolumesEntry, ListVolumesRequest, ListVolumesResponse,
    ListVolumesVolumeStatus, Snapshot, Timestamp, ValidateVolumeCapabilitiesConfirmed,
    ValidateVolumeCapabilitiesRequest, ValidateVolumeCapabilitiesResponse, Volume,
    VolumeContentSource,
};
use crate::state::{Origin, Phase, SnapshotRecord, SourceRef, VolumeRecord};
use crate::storage::{BackendKind, CloneMethod, clone_tree_fd, fs_capacity, scan_tree_fd};

/// Why a capability is unsupported (`None` = supported). Local volumes are
/// filesystem (`mount`) volumes; every access mode is servable on the one
/// node they live on.
pub(crate) fn capability_error(cap: &VolumeCapability) -> Option<String> {
    if cap.is_block() {
        if crate::block::enabled() {
            return match cap.access_mode.as_ref().map(|m| m.mode) {
                Some(1 | 2 | 6 | 7) => None,
                _ => Some("raw block requires single node access".to_owned()),
            };
        }
        return Some("raw block volumes are not supported by local.csi.rustkube.io".to_owned());
    }
    let Some(mount) = cap.as_mount() else {
        return Some("volume_capability.access_type is required".to_owned());
    };
    if !mount.mount_flags.is_empty() {
        // Publications are binds / symlinks of a directory: mount options
        // cannot be honoured, so they are refused rather than ignored.
        return Some(format!(
            "mount_flags {:?} are not supported by local.csi.rustkube.io",
            mount.mount_flags
        ));
    }
    if !mount.fs_type.is_empty()
        && mount.fs_type != "btrfs"
        && mount.fs_type != "ext4"
        && mount.fs_type != "xfs"
    {
        return Some(format!("fs_type {:?} is not supported", mount.fs_type));
    }
    match cap.access_mode.as_ref().map(|m| m.mode) {
        None | Some(0) => Some("volume_capability.access_mode is required".to_owned()),
        Some(_) => None,
    }
}

/// Why `cap` cannot be served by `local.csi.rustkube.io` (`None` =
/// supported): the exact check `CreateVolume`, `NodeStageVolume` and
/// `NodePublishVolume` apply, exposed so a provisioner can re-validate a
/// live `StorageClass` (e.g. `mountOptions` added while a volume was being
/// allocated) before publishing a PV that could never be staged.
#[must_use]
pub fn volume_capability_error(cap: &VolumeCapability) -> Option<String> {
    capability_error(cap)
}

fn check_caps(caps: &[VolumeCapability]) -> Result<(), Status> {
    if caps.is_empty() {
        return Err(error::invalid("volume_capabilities are required"));
    }
    if caps.iter().any(VolumeCapability::is_block) && !caps.iter().all(VolumeCapability::is_block) {
        return Err(error::invalid("mixed volume capabilities"));
    }
    match caps.iter().find_map(capability_error) {
        Some(why) => Err(error::invalid(why)),
        None => Ok(()),
    }
}

/// `(required, limit)` → capacity to provision (`0` = unlimited). Shared
/// by `CreateVolume`, `ControllerExpandVolume` and `NodeExpandVolume`.
///
/// # Errors
/// `OUT_OF_RANGE` for negative bounds or `required > limit`.
pub(crate) fn capacity_of(range: Option<&CapacityRange>) -> Result<u64, Status> {
    let Some(r) = range else {
        return Ok(0);
    };
    let req = u64::try_from(r.required_bytes)
        .map_err(|_neg| error::status(Code::OutOfRange, "required_bytes must not be negative"))?;
    let lim = u64::try_from(r.limit_bytes)
        .map_err(|_neg| error::status(Code::OutOfRange, "limit_bytes must not be negative"))?;
    if lim > 0 && req > lim {
        return Err(error::status(
            Code::OutOfRange,
            format!("required_bytes {req} exceeds limit_bytes {lim}"),
        ));
    }
    Ok(if req > 0 { req } else { lim })
}

fn fits(existing: u64, range: Option<&CapacityRange>) -> bool {
    let Some(r) = range else {
        return true;
    };
    let req = u64::try_from(r.required_bytes).unwrap_or(0);
    let lim = u64::try_from(r.limit_bytes).unwrap_or(0);
    (existing == 0 && req == 0) || (existing >= req && (lim == 0 || existing <= lim))
}

fn i64_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn page<T: Clone>(items: &[T], max_entries: i32, token: &str) -> Result<(Vec<T>, String), Status> {
    let max = usize::try_from(max_entries)
        .map_err(|_neg| error::invalid("max_entries must not be negative"))?;
    let start = if token.is_empty() {
        0
    } else {
        token
            .parse::<usize>()
            .ok()
            .filter(|&s| s <= items.len())
            .ok_or_else(|| {
                error::status(Code::Aborted, format!("invalid starting_token {token:?}"))
            })?
    };
    let rest = items.get(start..).unwrap_or_default();
    let take = if max == 0 {
        rest.len()
    } else {
        max.min(rest.len())
    };
    let next = if start + take < items.len() {
        (start + take).to_string()
    } else {
        String::new()
    };
    Ok((rest.get(..take).unwrap_or_default().to_vec(), next))
}

/// A resolved content source, pinned (without crossing a mount point)
/// while the caller holds its operation lock.
struct Source {
    subvolume: bool,
    fd: OwnedFd,
    /// Minimum capacity of a volume made from it.
    floor: u64,
}

fn nonce() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let (secs, nanos) = now();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    u64::from(std::process::id()).rotate_left(40)
        ^ secs.unsigned_abs().rotate_left(20)
        ^ u64::from(nanos.unsigned_abs())
        ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

#[cold]
#[inline(never)]
fn exists_unrecorded(path: &Path) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "{} exists without a record; refusing to reuse (or ever delete) it",
            path.display()
        ),
    )
}

#[cold]
#[inline(never)]
fn source_changed(what: &str) -> Status {
    error::status(
        Code::Aborted,
        format!("{what} changed while it was being copied; retry for a consistent copy"),
    )
}

/// Refuses a destination that already exists (nothing is touched).
fn refuse_existing(inner: &Inner, path: &Path) -> Result<(), Status> {
    let rel = inner.root.relative(path)?;
    let (parent, name) = inner.root.open_parent(&rel)?;
    match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rk_mount::Errno::NOENT) => Ok(()),
        Ok(_) => Err(exists_unrecorded(path)),
        Err(e) => Err(error::io("stat destination", &e.into())),
    }
}

/// What a staged creation fills the new storage with.
enum Content<'a> {
    /// Nothing (an empty volume).
    Empty,
    /// A `btrfs subvolume snapshot` of the pinned source subvolume.
    Snapshot(BorrowedFd<'a>),
    /// A consistency-checked `FICLONE` tree of the pinned source.
    Clone(BorrowedFd<'a>),
}

/// A fresh private staging directory name `.rk-new-<kind>-<nonce>`.
fn staging_name(kind: char) -> String {
    format!(".rk-new-{kind}-{:016x}", nonce())
}

fn open_private(dir: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Status> {
    rk_mount::open_beneath(
        dir,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
    )
    .map_err(|e| error::mount(&format!("open {name}"), &e))
}

/// New storage created inside a private staging directory: `entry` is
/// `<stage>/d` of the pinned destination directory `dir`.
struct Staged {
    dir: OwnedFd,
    stage: OwnedFd,
    entry: OwnedFd,
    subvolume: bool,
}

/// Creates the staging directory `name` (exclusive `mkdirat`) in the
/// destination directory `dir_abs` (pinned without crossing a mount point)
/// and the new storage `<name>/d` in it: an empty subvolume / directory or
/// a *writable* snapshot of the pinned source (the kernel refuses to move a
/// read-only subvolume to a new parent, so read-only snapshots are sealed
/// once in place). The `btrfs` CLI is handed `/proc/<pid>/fd/<n>` paths for
/// both the source and the staging directory, so neither can be redirected
/// by a concurrent rename or swap of a path component. The caller persisted
/// `name` in its intent first; nothing here touches a pre-existing entry.
fn create_staged(
    inner: &Inner,
    dir_abs: &Path,
    name: &str,
    content: &Content<'_>,
) -> Result<Staged, Status> {
    let dir = inner.root.open_abs_no_xdev(dir_abs)?;
    mkdirat(&dir, name, Mode::from_raw_mode(0o700))
        .map_err(|e| error::io("create staging directory", &e.into()))?;
    let stage = open_private(dir.as_fd(), name)?;
    let dst = proc_fd_path(stage.as_fd()).join("d");
    let subvolume = match content {
        Content::Snapshot(src) => {
            inner
                .storage
                .snapshot_subvolume(&proc_fd_path(*src), &dst, false)?;
            true
        }
        Content::Empty | Content::Clone(_) => inner.storage.create_empty(&dst)?,
    };
    let entry = open_private(stage.as_fd(), "d")?;
    Ok(Staged {
        dir,
        stage,
        entry,
        subvolume,
    })
}

impl Staged {
    /// Fills the (already claimed) storage: proves a native snapshot's
    /// origin, or clones the source tree and checks it did not change.
    /// Returns how the copy was cut.
    fn fill(
        &self,
        inner: &Inner,
        content: &Content<'_>,
        what: &str,
    ) -> Result<Option<CloneMethod>, Status> {
        match content {
            Content::Empty => Ok(None),
            Content::Snapshot(src) => {
                inner
                    .storage
                    .verify_snapshot_origin(*src, self.entry.as_fd())?;
                Ok(Some(CloneMethod::BtrfsSnapshot))
            }
            Content::Clone(src) => {
                let stats = clone_tree_fd(*src, self.entry.as_fd(), inner.storage.allow_copy())?;
                if stats.skipped != 0 {
                    return Err(error::status(
                        Code::FailedPrecondition,
                        format!(
                            "incomplete clone of {what}: skipped {} entries",
                            stats.skipped
                        ),
                    ));
                }
                if scan_tree_fd(*src)?.fingerprint != stats.fingerprint {
                    return Err(source_changed(what));
                }
                Ok(Some(stats.method()))
            }
        }
    }

    /// Best-effort removal of storage this call created but never claimed
    /// (no identity persisted), anchored on the fds held since its
    /// creation; `path` is the final path, for messages only. The then
    /// empty staging directory is removed by the caller's rollback; a
    /// failure leaves the storage in it (reported as an orphan).
    fn discard(&self, inner: &Inner, path: &Path) {
        drop(inner.storage.delete_entry(
            self.stage.as_fd(),
            "d",
            self.entry.as_fd(),
            path,
            self.subvolume,
            Some(inner.trash.as_fd()),
        ));
    }

    /// Renames `<stage>/d` to its final name `id` (`RENAME_NOREPLACE`: an
    /// entry that appeared meanwhile is never replaced) and removes the
    /// then-empty staging directory `stage_name`.
    fn install(&self, stage_name: &str, id: &str, path: &Path) -> Result<(), Status> {
        match renameat_with(&self.stage, "d", &self.dir, id, RenameFlags::NOREPLACE) {
            Ok(()) => {}
            Err(rk_mount::Errno::EXIST) => return Err(exists_unrecorded(path)),
            Err(e) => return Err(error::io("move new storage into place", &e.into())),
        }
        unlinkat(&self.dir, stage_name, AtFlags::REMOVEDIR).ok();
        // Keep the Creating intent until the final name is durable. Reopen
        // the pinned O_PATH parent for fsync, never resolve it by name.
        crate::state::sync_dir_fd(self.dir.as_fd(), path.parent().unwrap_or(path))
    }
}

impl Inner {
    /// Reserves pool capacity and records the intent of `rec` atomically
    /// with respect to every other reservation (`capacity_lock`). The
    /// intent carries no identity: it authorizes no deletion yet.
    fn reserve_volume(&self, rec: &VolumeRecord) -> Result<(), Status> {
        let _reserving = self
            .capacity_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if rec.capacity_bytes > 0 {
            let available = self.available_capacity()?;
            if rec.capacity_bytes > available {
                return Err(error::status(
                    Code::ResourceExhausted,
                    format!(
                        "insufficient capacity: requested {} bytes, {available} available",
                        rec.capacity_bytes
                    ),
                ));
            }
        }
        self.store.put_volume(rec)?;
        self.tables().volumes.insert(rec.id.clone(), rec.clone());
        Ok(())
    }

    pub(crate) fn persist_volume(&self, rec: &VolumeRecord) -> Result<(), Status> {
        self.store.put_volume(rec)?;
        self.tables().volumes.insert(rec.id.clone(), rec.clone());
        Ok(())
    }

    fn persist_snapshot(&self, rec: &SnapshotRecord) -> Result<(), Status> {
        self.store.put_snapshot(rec)?;
        self.tables().snapshots.insert(rec.id.clone(), rec.clone());
        Ok(())
    }

    /// Rolls a failed creation back through the ownership-checked removal.
    /// If that fails the `Creating` intent is kept (persisted and in the
    /// tables, still reserving its capacity) for recovery / a retry.
    fn rollback_volume(&self, rec: &VolumeRecord) -> Result<(), Status> {
        match delete_volume_data(self, rec) {
            Ok(()) => {
                self.store.remove_volume(&rec.id)?;
                self.tables().volumes.remove(&rec.id);
                Ok(())
            }
            Err(e) => {
                let mut keep = rec.clone();
                keep.phase = Phase::Creating;
                drop(self.persist_volume(&keep));
                Err(e)
            }
        }
    }

    fn rollback_snapshot(&self, rec: &SnapshotRecord) -> Result<(), Status> {
        match delete_snapshot_data(self, rec) {
            Ok(()) => {
                self.store.remove_snapshot(&rec.id)?;
                self.tables().snapshots.remove(&rec.id);
                Ok(())
            }
            Err(e) => {
                let mut keep = rec.clone();
                keep.phase = Phase::Creating;
                drop(self.persist_snapshot(&keep));
                Err(e)
            }
        }
    }

    /// Bytes still available for new provisioned volumes: every
    /// provisioned record (in any phase — an in-flight creation holds its
    /// reservation) counts against the pool.
    pub(crate) fn available_capacity(&self) -> Result<u64, Status> {
        let fs = fs_capacity(&self.volumes_dir)?.available;
        Ok(match self.config.pool_capacity_bytes {
            Some(pool) => {
                let allocated: u64 = self
                    .tables()
                    .volumes
                    .values()
                    .filter(|v| v.origin == Origin::Provisioned)
                    .map(|v| v.capacity_bytes)
                    .sum();
                fs.min(pool.saturating_sub(allocated))
            }
            None => fs,
        })
    }
}

impl LocalDriver {
    pub(crate) fn topology(&self) -> Topology {
        Topology {
            segments: BTreeMap::from([(
                TOPOLOGY_KEY.to_owned(),
                self.inner.config.node_id.clone(),
            )]),
        }
    }

    fn topology_ok(&self, t: &Topology) -> bool {
        t.segments
            .get(TOPOLOGY_KEY)
            .is_none_or(|n| *n == self.inner.config.node_id)
    }

    pub(crate) fn volume_message(&self, rec: &VolumeRecord) -> Volume {
        let mut ctx = BTreeMap::new();
        if rec.raw_block {
            ctx.insert(
                "local.csi.rustkube.io/volume-mode".to_owned(),
                "Block".to_owned(),
            );
        }
        ctx.insert(CTX_PATH.to_owned(), rec.path.to_string_lossy().into_owned());
        ctx.insert(CTX_ORIGIN.to_owned(), rec.origin.as_str().to_owned());
        ctx.insert(
            CTX_BACKEND.to_owned(),
            self.inner.storage.kind().as_str().to_owned(),
        );
        if let Some(claim_uid) = &rec.claim_uid {
            ctx.insert(CTX_CLAIM_UID.to_owned(), claim_uid.clone());
        }
        Volume {
            capacity_bytes: i64_of(rec.capacity_bytes),
            volume_id: rec.id.clone(),
            volume_context: ctx,
            content_source: rec.source.as_ref().map(|s| match s {
                SourceRef::Snapshot(id) => VolumeContentSource::snapshot(id),
                SourceRef::Volume(id) => VolumeContentSource::volume(id),
            }),
            accessible_topology: vec![self.topology()],
        }
    }

    /// A snapshot not flagged abnormal: `ready_to_use` iff `Ready`
    /// ([`Self::snapshot_message_with`]).
    fn snapshot_message(rec: &SnapshotRecord) -> Snapshot {
        Self::snapshot_message_with(rec, false)
    }

    fn snapshot_message_with(rec: &SnapshotRecord, abnormal: bool) -> Snapshot {
        Snapshot {
            size_bytes: i64_of(rec.size_bytes),
            snapshot_id: rec.id.clone(),
            source_volume_id: rec.source_volume_id.clone(),
            creation_time: Some(Timestamp {
                seconds: rec.created_unix,
                nanos: rec.created_nanos,
            }),
            ready_to_use: rec.phase == Phase::Ready && !abnormal,
            group_snapshot_id: String::new(),
        }
    }

    /// Bytes still available for new provisioned volumes (in-flight
    /// creations hold their reservation).
    ///
    /// # Errors
    /// `statvfs` failures.
    pub fn available_capacity(&self) -> Result<u64, Status> {
        self.inner.available_capacity()
    }

    /// `ControllerGetCapabilities`.
    #[must_use]
    pub fn controller_get_capabilities(&self) -> ControllerGetCapabilitiesResponse {
        ControllerGetCapabilitiesResponse {
            capabilities: [
                ControllerRpcType::CreateDeleteVolume,
                ControllerRpcType::ListVolumes,
                ControllerRpcType::GetCapacity,
                ControllerRpcType::CreateDeleteSnapshot,
                ControllerRpcType::ListSnapshots,
                ControllerRpcType::CloneVolume,
                ControllerRpcType::ExpandVolume,
                ControllerRpcType::VolumeCondition,
                ControllerRpcType::SingleNodeMultiWriter,
            ]
            .into_iter()
            .map(ControllerServiceCapability::rpc)
            .collect(),
        }
    }

    /// `CreateVolume`: idempotent by `name`. Adopts an existing
    /// `rancher.io/local-path` directory `<name>_<ns>_<pvc>` in place when
    /// the request carries the PVC metadata (`--extra-create-metadata`);
    /// otherwise provisions a btrfs subvolume (qgroup `max_rfer` =
    /// capacity) or directory, optionally pre-populated from a snapshot /
    /// volume (`btrfs subvolume snapshot` or a consistency-checked
    /// `FICLONE` tree).
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` (missing name / capabilities, unsupported
    /// capability or mount flags), `OUT_OF_RANGE` (bad capacity range,
    /// source larger than requested), `ALREADY_EXISTS` (same name,
    /// incompatible request), `NOT_FOUND` (content source),
    /// `RESOURCE_EXHAUSTED` (insufficient pool capacity / topology not
    /// servable), `FAILED_PRECONDITION` (unrecorded data at the
    /// destination, or an id / directory covered by a persisted conflict
    /// record), `ABORTED` (concurrent call, volume being deleted,
    /// source mutated during the copy).
    pub fn create_volume(&self, req: &CreateVolumeRequest) -> Result<CreateVolumeResponse, Status> {
        validate_id("name", &req.name)?;
        check_caps(&req.volume_capabilities)?;
        let raw_block = req
            .volume_capabilities
            .iter()
            .any(VolumeCapability::is_block);
        let capacity = capacity_of(req.capacity_range.as_ref())?;
        if let Some(reqs) = &req.accessibility_requirements {
            if !reqs.requisite.is_empty() && !reqs.requisite.iter().any(|t| self.topology_ok(t)) {
                return Err(error::status(
                    Code::ResourceExhausted,
                    format!(
                        "requisite topology does not include node {}",
                        self.inner.config.node_id
                    ),
                ));
            }
        }
        let source = match req
            .volume_content_source
            .as_ref()
            .and_then(|s| s.r#type.as_ref())
        {
            Some(ContentSourceType::Snapshot(s)) => {
                Some(SourceRef::Snapshot(s.snapshot_id.clone()))
            }
            Some(ContentSourceType::Volume(v)) => Some(SourceRef::Volume(v.volume_id.clone())),
            None => None,
        };
        let mut keys = vec![format!("vol:{}", req.name)];
        match &source {
            Some(SourceRef::Snapshot(s)) => keys.push(format!("snap:{s}")),
            Some(SourceRef::Volume(v)) if *v != req.name => keys.push(format!("vol:{v}")),
            _ => {}
        }
        let _g = self.inner.begin(&keys)?;
        // Quarantined / conflicted ids: refused before anything is reserved,
        // provisioned or adopted.
        self.inner.check_create_not_in_conflict(&req.name)?;
        if let Some(existing) = self.volume(&req.name) {
            match existing.phase {
                Phase::Ready => {
                    if existing.raw_block != raw_block {
                        return Err(error::status(Code::AlreadyExists, "volume mode changed"));
                    }
                    let rec = self.existing_volume(req, existing, capacity, source.as_ref())?;
                    return Ok(CreateVolumeResponse {
                        volume: Some(self.volume_message(&rec)),
                    });
                }
                Phase::Deleting => {
                    return Err(error::status(
                        Code::Aborted,
                        format!("volume {} is being deleted", req.name),
                    ));
                }
                // A failed earlier attempt whose cleanup is pending: finish
                // it (ownership-checked) before trying again.
                Phase::Creating => self.inner.rollback_volume(&existing).map_err(|e| {
                    error::status(
                        Code::Aborted,
                        format!(
                            "volume {} has a pending cleanup that failed: {}",
                            req.name,
                            e.message()
                        ),
                    )
                })?,
            }
        }
        if let Some(rec) = if raw_block {
            None
        } else {
            self.try_adopt_for_create(req, capacity, source.as_ref())?
        } {
            return Ok(CreateVolumeResponse {
                volume: Some(self.volume_message(&rec)),
            });
        }
        let claim_uid = req
            .parameters
            .get(PARAM_CLAIM_UID)
            .filter(|s| !s.is_empty())
            .cloned();
        let uncommitted = req.parameters.get(PARAM_UNCOMMITTED).map(String::as_str) == Some("true");
        let rec = self.provision(
            &req.name,
            capacity,
            source,
            claim_uid,
            uncommitted,
            raw_block,
        )?;
        Ok(CreateVolumeResponse {
            volume: Some(self.volume_message(&rec)),
        })
    }

    /// Idempotency check of `CreateVolume` against a `Ready` record.
    fn existing_volume(
        &self,
        req: &CreateVolumeRequest,
        mut existing: VolumeRecord,
        capacity: u64,
        source: Option<&SourceRef>,
    ) -> Result<VolumeRecord, Status> {
        let req_claim_uid = req
            .parameters
            .get(PARAM_CLAIM_UID)
            .filter(|s| !s.is_empty())
            .map(String::as_str);
        if let (Some(have), Some(want)) = (existing.claim_uid.as_deref(), req_claim_uid) {
            if have != want {
                return Err(error::status(
                    Code::AlreadyExists,
                    format!(
                        "volume {} already belongs to claim UID {have}, not {want}",
                        req.name
                    ),
                ));
            }
        }
        if let Origin::LocalPath {
            namespace,
            pvc_name,
            ..
        } = &existing.origin
        {
            let (ns, pvc) = (
                req.parameters.get(PARAM_PVC_NAMESPACE),
                req.parameters.get(PARAM_PVC_NAME),
            );
            let differs = ns.is_some_and(|n| !namespace.is_empty() && n != namespace)
                || pvc.is_some_and(|p| !pvc_name.is_empty() && p != pvc_name);
            if differs {
                return Err(error::status(
                    Code::AlreadyExists,
                    format!(
                        "volume {} already adopts {} for PVC {namespace}/{pvc_name}",
                        req.name,
                        existing.path.display()
                    ),
                ));
            }
            if existing.capacity_bytes == 0 && capacity > 0 && source.is_none() {
                // Adopted at start-up (size unknown): the CO's request now
                // states the PV's size; record it (advisory for a plain
                // directory) instead of refusing the PV.
                // Applied through one verified, pinned fd (never by path).
                let fd = self.inner.open_volume_for_use(&existing)?;
                existing.capacity_bytes = capacity;
                existing.quota_enforced =
                    self.inner
                        .storage
                        .set_quota(fd.as_fd(), existing.subvolume, Some(capacity))?;
                self.inner.persist_volume(&existing)?;
                return Ok(existing);
            }
        }
        if fits(existing.capacity_bytes, req.capacity_range.as_ref())
            && (source.is_none() || existing.source.as_ref() == source)
        {
            return Ok(existing);
        }
        Err(error::status(
            Code::AlreadyExists,
            format!(
                "volume {} already exists with capacity {} and source {:?}",
                req.name, existing.capacity_bytes, existing.source
            ),
        ))
    }

    fn try_adopt_for_create(
        &self,
        req: &CreateVolumeRequest,
        capacity: u64,
        source: Option<&SourceRef>,
    ) -> Result<Option<VolumeRecord>, Status> {
        let (Some(ns), Some(pvc)) = (
            req.parameters.get(PARAM_PVC_NAMESPACE),
            req.parameters.get(PARAM_PVC_NAME),
        ) else {
            return Ok(None);
        };
        let dir = LocalPathDir {
            pv_name: req.name.clone(),
            namespace: ns.clone(),
            pvc_name: pvc.clone(),
        }
        .dir_name();
        let Some(path) = self
            .inner
            .local_path_roots
            .iter()
            .map(|r| r.path().join(&dir))
            .find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()))
        else {
            return Ok(None);
        };
        if source.is_some() {
            return Err(error::invalid(format!(
                "volume {} would adopt existing local-path data at {} and cannot also be \
                 pre-populated from a content source",
                req.name,
                path.display()
            )));
        }
        self.inner
            .adopt(&req.name, &path, capacity, false)
            .map(Some)
    }

    /// Resolves and pins a content source.
    fn resolve_source(
        &self,
        source: Option<&SourceRef>,
        raw_block: bool,
    ) -> Result<Option<Source>, Status> {
        let inner = &self.inner;
        Ok(match source {
            Some(SourceRef::Snapshot(s)) => {
                let snap = self
                    .snapshot(s)
                    .filter(|r| r.phase == Phase::Ready)
                    .ok_or_else(|| error::not_found(format!("snapshot {s} does not exist")))?;
                if snap.raw_block != raw_block {
                    return Err(error::invalid("snapshot mode mismatch"));
                }
                let fd = inner.open_snapshot(&snap)?;
                Some(Source {
                    subvolume: snap.subvolume,
                    fd,
                    floor: snap.size_bytes,
                })
            }
            Some(SourceRef::Volume(v)) => {
                let vol = self
                    .volume(v)
                    .filter(|r| r.phase == Phase::Ready)
                    .ok_or_else(|| error::not_found(format!("source volume {v} does not exist")))?;
                if vol.raw_block != raw_block {
                    return Err(error::invalid("clone mode mismatch"));
                }
                crate::block::idle(&vol)?;
                // CreateVolume holds vol:<source> through installation. No
                // stage or publish can appear between this check and the
                // copy. A paused writer could pass both fingerprint scans.
                if !inner.storage.snapshots_natively(vol.subvolume)
                    && inner
                        .tables()
                        .publications
                        .values()
                        .any(|p| p.volume_id == *v && !p.readonly)
                {
                    return Err(error::status(
                        Code::Aborted,
                        format!(
                            "source volume {v} has an active writable publication or stage; deferring non-atomic clone until quiescent"
                        ),
                    ));
                }
                let fd = inner.open_volume_source(&vol)?;
                let used = inner.storage.usage(fd.as_fd(), &vol.path, vol.subvolume)?.0;
                Some(Source {
                    subvolume: vol.subvolume,
                    fd,
                    floor: used.max(vol.capacity_bytes),
                })
            }
            None => None,
        })
    }

    fn provision(
        &self,
        id: &str,
        capacity: u64,
        source: Option<SourceRef>,
        claim_uid: Option<String>,
        uncommitted: bool,
        raw_block: bool,
    ) -> Result<VolumeRecord, Status> {
        let inner = &self.inner;
        let src = self.resolve_source(source.as_ref(), raw_block)?;
        if let Some(s) = &src {
            if capacity > 0 && capacity < s.floor {
                return Err(error::status(
                    Code::OutOfRange,
                    format!(
                        "requested capacity {capacity} is smaller than the source ({} bytes)",
                        s.floor
                    ),
                ));
            }
        }
        let path = inner.volumes_dir.join(id);
        refuse_existing(inner, &path)?;
        let native = src
            .as_ref()
            .is_some_and(|s| inner.storage.snapshots_natively(s.subvolume));
        let mut rec = VolumeRecord {
            id: id.to_owned(),
            path,
            // The intended storage type (rollback picks the right delete).
            subvolume: native || inner.storage.kind() == BackendKind::Btrfs,
            raw_block,
            block_target: None,
            origin: Origin::Provisioned,
            capacity_bytes: capacity,
            quota_enforced: false,
            source,
            identity: InodeId::default(),
            fsid: 0,
            phase: Phase::Creating,
            created_unix: now().0,
            staging: None,
            subvol_uuid: None,
            claim_uid,
            pv_uid: None,
            uncommitted,
            publish_attempted: false,
            ownership_handed_off: false,
        };
        inner.reserve_volume(&rec)?;
        match self.fill_volume(&mut rec, src.as_ref(), native) {
            Ok(()) => Ok(rec),
            Err(e) => {
                drop(inner.rollback_volume(&rec));
                Err(e)
            }
        }
    }

    /// Creates (exclusively, in a private staging directory whose name is
    /// persisted first), claims (the exact identity of the new storage
    /// persisted in the intent *before* anything else happens to it),
    /// fills, installs under its final name and finalizes a provisioned
    /// volume.
    fn fill_volume(
        &self,
        rec: &mut VolumeRecord,
        src: Option<&Source>,
        native: bool,
    ) -> Result<(), Status> {
        let inner = &self.inner;
        let content = match src {
            Some(s) if native => Content::Snapshot(s.fd.as_fd()),
            Some(s) => Content::Clone(s.fd.as_fd()),
            None => Content::Empty,
        };
        let stage = staging_name('v');
        rec.staging = Some(stage.clone());
        inner.persist_volume(rec)?;
        let staged = create_staged(inner, &inner.volumes_dir, &stage, &content)?;
        rec.subvolume = staged.subvolume;
        let (identity, fsid) = identity_of_fd(staged.entry.as_fd())?;
        // A subvolume's persistent identity (re-verified on every stage /
        // publish and before any removal), read through the pinned fd. The
        // identity is only claimed together with it: an intent naming the
        // inode but no UUID could never be rolled back (removal requires the
        // recorded UUID), so a failed read discards the storage this call
        // just created through the fds it has held since.
        let subvol_uuid = if staged.subvolume {
            match inner.storage.subvolume_uuid(staged.entry.as_fd()) {
                Ok(uuid) => uuid,
                Err(e) => {
                    staged.discard(inner, &rec.path);
                    return Err(e);
                }
            }
        } else {
            None
        };
        (rec.identity, rec.fsid, rec.subvol_uuid) = (identity, fsid, subvol_uuid);
        inner.persist_volume(rec)?;
        staged.fill(inner, &content, "the source volume")?;
        if rec.raw_block {
            crate::block::size_image(
                staged.entry.as_fd(),
                rec.capacity_bytes,
                rec.source.is_none(),
            )?;
        }
        // F-084: best-effort provisioning stamp (see `crate::stamp`).
        crate::stamp::write(staged.entry.as_fd(), crate::stamp::XATTR_VOLUME, &rec.id);
        staged.install(&stage, &rec.id, &rec.path)?;
        rec.staging = None;
        if rec.capacity_bytes > 0 {
            rec.quota_enforced = inner.storage.initial_limit(
                staged.entry.as_fd(),
                rec.subvolume,
                rec.capacity_bytes,
            )?;
        }
        rec.phase = Phase::Ready;
        inner.persist_volume(rec)
    }

    /// `DeleteVolume`: idempotent (unknown ids succeed). Refused while any
    /// stage / publish recorded by this driver (persisted, so also after a
    /// restart) still exists.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` (missing id), `FAILED_PRECONDITION` (still
    /// published by this node; data no longer the recorded inode), `ABORTED`,
    /// storage failures (the `Deleting` intent is kept for a retry).
    pub fn delete_volume(&self, req: &DeleteVolumeRequest) -> Result<DeleteVolumeResponse, Status> {
        self.delete_volume_inner(req, None)
    }

    /// `DeleteVolume` guarded by PV / claim ownership: refuses with
    /// `PERMISSION_DENIED` when the persisted volume record is bound to a
    /// different PV UID or claim UID (so a replacement PV reusing the same
    /// name/handle can never delete retained data).
    ///
    /// # Errors
    /// As [`Self::delete_volume`], plus `PERMISSION_DENIED` on ownership mismatch.
    pub fn delete_volume_owned(
        &self,
        req: &DeleteVolumeRequest,
        pv_uid: &str,
        claim_uid: Option<&str>,
    ) -> Result<DeleteVolumeResponse, Status> {
        if pv_uid.is_empty() {
            return Err(error::invalid("pv_uid is required"));
        }
        self.delete_volume_inner(req, Some((pv_uid, claim_uid)))
    }

    /// Binds a provisioned volume record to its published PersistentVolume UID
    /// and claim UID, clearing the `uncommitted` flag. Idempotent for the same
    /// owner; refuses to rebind a volume already bound to a different PV or
    /// claim UID.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `NOT_FOUND`, `PERMISSION_DENIED`, `ABORTED`, or
    /// state persistence errors.
    pub fn commit_volume_owner(
        &self,
        volume_id: &str,
        pv_uid: &str,
        claim_uid: &str,
    ) -> Result<(), Status> {
        if volume_id.is_empty() || pv_uid.is_empty() || claim_uid.is_empty() {
            return Err(error::invalid(
                "volume_id, pv_uid and claim_uid are required",
            ));
        }
        let _g = self.inner.begin(&[format!("vol:{volume_id}")])?;
        let Some(mut rec) = self.volume(volume_id) else {
            return Err(error::not_found(format!(
                "volume {volume_id} does not exist"
            )));
        };
        if rec.phase != Phase::Ready {
            return Err(error::status(
                Code::FailedPrecondition,
                format!("volume {volume_id} is not Ready"),
            ));
        }
        if let Some(existing_pv) = rec.pv_uid.as_deref() {
            if existing_pv != pv_uid {
                return Err(error::status(
                    Code::PermissionDenied,
                    format!(
                        "volume {volume_id} is already owned by PV UID {existing_pv}, not {pv_uid}"
                    ),
                ));
            }
        }
        match rec.claim_uid.as_deref() {
            Some(existing_claim) if existing_claim == claim_uid => {}
            Some(existing_claim) => {
                return Err(error::status(
                    Code::PermissionDenied,
                    format!(
                        "volume {volume_id} is already owned by claim UID {existing_claim}, not {claim_uid}"
                    ),
                ));
            }
            None => {
                return Err(error::status(
                    Code::PermissionDenied,
                    format!(
                        "volume {volume_id} has no recorded claim UID and cannot be bound to PV UID {pv_uid}"
                    ),
                ));
            }
        }
        if rec.pv_uid.as_deref() == Some(pv_uid)
            && rec.claim_uid.as_deref() == Some(claim_uid)
            && !rec.uncommitted
            && !rec.publish_attempted
        {
            return Ok(());
        }
        rec.pv_uid = Some(pv_uid.to_owned());
        rec.claim_uid = Some(claim_uid.to_owned());
        rec.uncommitted = false;
        rec.publish_attempted = false;
        self.inner.persist_volume(&rec)?;
        // F-084: best-effort PV stamp, written only through the verified
        // volume fd (see `crate::stamp`).
        if let Ok(fd) = self.inner.open_volume_source(&rec) {
            crate::stamp::write(fd.as_fd(), crate::stamp::XATTR_PV_UID, pv_uid);
        }
        Ok(())
    }

    /// Rebinds a committed volume record's `claim_uid` when the same
    /// PersistentVolume (`pv_uid`) is rebound to a different claim — e.g., a
    /// volume populator (`dataSourceRef`) rebinding a dynamically provisioned
    /// prime PV from the prime claim UID to the target claim UID.
    ///
    /// Idempotent when `rec.claim_uid == Some(new_claim_uid)`. Refuses to
    /// rebind an uncommitted volume, a non-`Ready` volume, a different `pv_uid`,
    /// or a volume whose recorded `claim_uid` does not match
    /// `expected_old_claim_uid`. Never exposed over CSI gRPC.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `NOT_FOUND`, `FAILED_PRECONDITION`,
    /// `PERMISSION_DENIED`, `ABORTED`, or state persistence errors.
    pub fn rebind_volume_claim_owner(
        &self,
        volume_id: &str,
        pv_uid: &str,
        expected_old_claim_uid: &str,
        new_claim_uid: &str,
    ) -> Result<(), Status> {
        if volume_id.is_empty()
            || pv_uid.is_empty()
            || expected_old_claim_uid.is_empty()
            || new_claim_uid.is_empty()
        {
            return Err(error::invalid(
                "volume_id, pv_uid, expected_old_claim_uid and new_claim_uid are required",
            ));
        }
        let _g = self.inner.begin(&[format!("vol:{volume_id}")])?;
        let Some(mut rec) = self.volume(volume_id) else {
            return Err(error::not_found(format!(
                "volume {volume_id} does not exist"
            )));
        };
        if rec.phase != Phase::Ready {
            return Err(error::status(
                Code::FailedPrecondition,
                format!("volume {volume_id} is not Ready"),
            ));
        }
        match rec.pv_uid.as_deref() {
            Some(existing_pv) if existing_pv == pv_uid => {}
            Some(existing_pv) => {
                return Err(error::status(
                    Code::PermissionDenied,
                    format!("volume {volume_id} is owned by PV UID {existing_pv}, not {pv_uid}"),
                ));
            }
            None => {
                return Err(error::status(
                    Code::PermissionDenied,
                    format!("volume {volume_id} has no committed PV UID and cannot be rebound"),
                ));
            }
        }
        match rec.claim_uid.as_deref() {
            Some(existing_claim) if existing_claim == new_claim_uid => return Ok(()),
            Some(existing_claim) if existing_claim == expected_old_claim_uid => {}
            Some(existing_claim) => {
                return Err(error::status(
                    Code::PermissionDenied,
                    format!(
                        "volume {volume_id} is owned by claim UID {existing_claim}, not expected {expected_old_claim_uid}"
                    ),
                ));
            }
            None => {
                return Err(error::status(
                    Code::PermissionDenied,
                    format!("volume {volume_id} has no recorded claim UID and cannot be rebound"),
                ));
            }
        }
        rec.claim_uid = Some(new_claim_uid.to_owned());
        self.inner.persist_volume(&rec)?;
        Ok(())
    }

    /// Durably marks an uncommitted provisioned volume as `publish_attempted`
    /// immediately before sending the PersistentVolume `Create` request to the
    /// API server. Returns `Ok(true)` if the volume was already marked
    /// `publish_attempted` (or already committed), and `Ok(false)` when this
    /// call performed the fresh transition from unpublished to
    /// `publish_attempted`.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `NOT_FOUND`, `PERMISSION_DENIED`,
    /// `FAILED_PRECONDITION`, `ABORTED`, or state persistence errors.
    pub fn mark_volume_publish_attempted(
        &self,
        volume_id: &str,
        claim_uid: &str,
    ) -> Result<bool, Status> {
        if volume_id.is_empty() || claim_uid.is_empty() {
            return Err(error::invalid("volume_id and claim_uid are required"));
        }
        let _g = self.inner.begin(&[format!("vol:{volume_id}")])?;
        let Some(mut rec) = self.volume(volume_id) else {
            return Err(error::not_found(format!(
                "volume {volume_id} does not exist"
            )));
        };
        if rec.phase != Phase::Ready {
            return Err(error::status(
                Code::FailedPrecondition,
                format!("volume {volume_id} is not Ready"),
            ));
        }
        if rec.claim_uid.as_deref() != Some(claim_uid) {
            return Err(error::status(
                Code::PermissionDenied,
                format!(
                    "volume {volume_id} is not owned by claim UID {claim_uid} (recorded {:?})",
                    rec.claim_uid
                ),
            ));
        }
        if !rec.uncommitted || rec.pv_uid.is_some() || rec.publish_attempted {
            return Ok(true);
        }
        rec.publish_attempted = true;
        self.inner.persist_volume(&rec)?;
        Ok(false)
    }

    /// Removes an uncommitted provisioned volume created for `claim_uid` whose
    /// PV was never attempted to be published (or whose rollback deletion is
    /// already in `Phase::Deleting`). Never deletes a `publish_attempted`,
    /// committed (`!uncommitted`), adopted, or differently-owned volume.
    /// Returns `true` when deleted.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `FAILED_PRECONDITION`, `ABORTED`, or storage errors.
    pub fn delete_uncommitted_volume(
        &self,
        volume_id: &str,
        claim_uid: &str,
    ) -> Result<bool, Status> {
        self.delete_uncommitted_inner(volume_id, claim_uid, false)
    }

    /// Removes an uncommitted provisioned volume whose PV `Create` was
    /// definitively rejected by the API server before persistence (so the
    /// caller proved no PV was published despite `publish_attempted` having
    /// been armed right before the `Create` call). Never deletes committed,
    /// adopted, or differently-owned volumes.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `FAILED_PRECONDITION`, `ABORTED`, or storage errors.
    pub fn delete_rejected_uncommitted_volume(
        &self,
        volume_id: &str,
        claim_uid: &str,
    ) -> Result<bool, Status> {
        self.delete_uncommitted_inner(volume_id, claim_uid, true)
    }

    fn delete_uncommitted_inner(
        &self,
        volume_id: &str,
        claim_uid: &str,
        allow_publish_attempted: bool,
    ) -> Result<bool, Status> {
        if volume_id.is_empty() || claim_uid.is_empty() {
            return Err(error::invalid("volume_id and claim_uid are required"));
        }
        let _g = self.inner.begin(&[format!("vol:{volume_id}")])?;
        let Some(mut rec) = self.volume(volume_id) else {
            return Ok(false);
        };
        if !rec.uncommitted
            || rec.pv_uid.is_some()
            || rec.origin != Origin::Provisioned
            || rec.claim_uid.as_deref() != Some(claim_uid)
        {
            return Ok(false);
        }
        if rec.publish_attempted && rec.phase != Phase::Deleting && !allow_publish_attempted {
            return Ok(false);
        }
        let published = self.inner.publications_of(volume_id);
        if let Some(target) = published.first() {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "uncommitted volume {volume_id} is still published at {}",
                    target.display()
                ),
            ));
        }
        if rec.phase == Phase::Ready {
            rec.phase = Phase::Deleting;
        }
        rec.publish_attempted = false;
        self.inner.persist_volume(&rec)?;
        delete_volume_data(&self.inner, &rec)?;
        self.inner.store.remove_volume(&rec.id)?;
        let mut t = self.inner.tables();
        t.volumes.remove(&rec.id);
        t.conditions.remove(&rec.id);
        Ok(true)
    }

    /// All `Ready` and `Deleting` volumes that were created as uncommitted and
    /// have not yet been bound to a PV UID (for restart orphan reconciliation
    /// and in-process retry of unfinished uncommitted rollback deletions).
    #[must_use]
    pub fn uncommitted_volumes(&self) -> Vec<VolumeRecord> {
        self.volumes()
            .into_iter()
            .filter(|v| {
                matches!(v.phase, Phase::Ready | Phase::Deleting)
                    && v.uncommitted
                    && v.pv_uid.is_none()
            })
            .collect()
    }

    fn delete_volume_inner(
        &self,
        req: &DeleteVolumeRequest,
        owner: Option<(&str, Option<&str>)>,
    ) -> Result<DeleteVolumeResponse, Status> {
        if req.volume_id.is_empty() {
            return Err(error::invalid("volume_id is required"));
        }
        let _g = self.inner.begin(&[format!("vol:{}", req.volume_id)])?;
        let Some(mut rec) = self.volume(&req.volume_id) else {
            return Ok(DeleteVolumeResponse {});
        };
        crate::block::idle(&rec)?;
        if let Some((pv_uid, claim_uid)) = owner {
            match rec.pv_uid.as_deref() {
                Some(owner_pv) if owner_pv == pv_uid => {}
                Some(owner_pv) => {
                    return Err(error::status(
                        Code::PermissionDenied,
                        format!(
                            "refusing to delete volume {}: owned by PV UID {owner_pv}, not {pv_uid}",
                            req.volume_id
                        ),
                    ));
                }
                None => {
                    return Err(error::status(
                        Code::PermissionDenied,
                        format!(
                            "refusing to delete volume {}: record has no committed PV UID ownership proof",
                            req.volume_id
                        ),
                    ));
                }
            }
            match rec.claim_uid.as_deref() {
                Some(owner_claim) if claim_uid == Some(owner_claim) => {}
                Some(owner_claim) => {
                    return Err(error::status(
                        Code::PermissionDenied,
                        format!(
                            "refusing to delete volume {}: owned by claim UID {owner_claim}, not {:?}",
                            req.volume_id, claim_uid
                        ),
                    ));
                }
                None => {
                    return Err(error::status(
                        Code::PermissionDenied,
                        format!(
                            "refusing to delete volume {}: record has no committed claim UID ownership proof",
                            req.volume_id
                        ),
                    ));
                }
            }
        }
        let published = self.inner.publications_of(&req.volume_id);
        if let Some(target) = published.first() {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "volume {} is still published at {}",
                    req.volume_id,
                    target.display()
                ),
            ));
        }
        if rec.phase == Phase::Ready {
            rec.phase = Phase::Deleting;
        }
        self.inner.persist_volume(&rec)?;
        delete_volume_data(&self.inner, &rec)?;
        self.inner.store.remove_volume(&rec.id)?;
        let mut t = self.inner.tables();
        t.volumes.remove(&rec.id);
        t.conditions.remove(&rec.id);
        Ok(DeleteVolumeResponse {})
    }

    /// `ValidateVolumeCapabilities`.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` (missing id / capabilities), `NOT_FOUND`.
    pub fn validate_volume_capabilities(
        &self,
        req: &ValidateVolumeCapabilitiesRequest,
    ) -> Result<ValidateVolumeCapabilitiesResponse, Status> {
        if req.volume_id.is_empty() {
            return Err(error::invalid("volume_id is required"));
        }
        if req.volume_capabilities.is_empty() {
            return Err(error::invalid("volume_capabilities are required"));
        }
        if self
            .volume(&req.volume_id)
            .is_none_or(|v| v.phase != Phase::Ready)
        {
            return Err(error::not_found(format!(
                "volume {} does not exist",
                req.volume_id
            )));
        }
        Ok(
            match req
                .volume_capabilities
                .iter()
                .find_map(capability_error)
                .or_else(|| {
                    let rec = self.volume(&req.volume_id)?;
                    req.volume_capabilities
                        .iter()
                        .any(|cap| cap.is_block() != rec.raw_block)
                        .then(|| "block/filesystem capability mismatch".to_owned())
                }) {
                Some(why) => ValidateVolumeCapabilitiesResponse {
                    confirmed: None,
                    message: why,
                },
                None => ValidateVolumeCapabilitiesResponse {
                    confirmed: Some(ValidateVolumeCapabilitiesConfirmed {
                        volume_context: req.volume_context.clone(),
                        volume_capabilities: req.volume_capabilities.clone(),
                        parameters: req.parameters.clone(),
                        mutable_parameters: req.mutable_parameters.clone(),
                    }),
                    message: String::new(),
                },
            },
        )
    }

    pub(crate) fn condition_of(&self, rec: &VolumeRecord) -> VolumeCondition {
        if let Some(why) = self.inner.tables().conditions.get(&rec.id).cloned() {
            return VolumeCondition {
                abnormal: true,
                message: why,
            };
        }
        match self.inner.open_volume(rec) {
            Ok(_) => VolumeCondition {
                abnormal: false,
                message: "volume is healthy".to_owned(),
            },
            Err(e) => VolumeCondition {
                abnormal: true,
                message: e.message().to_owned(),
            },
        }
    }

    /// `ListVolumes` (`Ready` volumes, stable id order; `starting_token`
    /// is an offset).
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` (negative `max_entries`), `ABORTED` (bad token).
    pub fn list_volumes(&self, req: &ListVolumesRequest) -> Result<ListVolumesResponse, Status> {
        let all: Vec<VolumeRecord> = self
            .volumes()
            .into_iter()
            .filter(|v| v.phase == Phase::Ready)
            .collect();
        let (items, next_token) = page(&all, req.max_entries, &req.starting_token)?;
        Ok(ListVolumesResponse {
            entries: items
                .iter()
                .map(|rec| ListVolumesEntry {
                    volume: Some(self.volume_message(rec)),
                    status: Some(ListVolumesVolumeStatus {
                        published_node_ids: Vec::new(),
                        volume_condition: Some(self.condition_of(rec)),
                    }),
                })
                .collect(),
            next_token,
        })
    }

    /// `GetCapacity`: `0` for unsupported capabilities or foreign topology.
    ///
    /// # Errors
    /// `statvfs` failures.
    pub fn get_capacity(&self, req: &GetCapacityRequest) -> Result<GetCapacityResponse, Status> {
        let unsupported =
            !req.volume_capabilities.is_empty() && check_caps(&req.volume_capabilities).is_err();
        let foreign = req
            .accessible_topology
            .as_ref()
            .is_some_and(|t| !self.topology_ok(t));
        let available = if unsupported || foreign {
            0
        } else {
            self.available_capacity()?
        };
        Ok(GetCapacityResponse {
            available_capacity: i64_of(available),
            maximum_volume_size: Some(Int64Value {
                value: i64_of(available),
            }),
            minimum_volume_size: None,
        })
    }

    /// `ControllerExpandVolume`: raises the qgroup limit (online, no node
    /// step). Shrinking is never performed: a smaller request succeeds
    /// with the current size.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` (missing id / range), `NOT_FOUND`, `OUT_OF_RANGE`
    /// (bad range / exceeds the pool), `ABORTED`, backend failures.
    pub fn controller_expand_volume(
        &self,
        req: &ControllerExpandVolumeRequest,
    ) -> Result<ControllerExpandVolumeResponse, Status> {
        if req.volume_id.is_empty() {
            return Err(error::invalid("volume_id is required"));
        }
        let Some(range) = req.capacity_range.as_ref() else {
            return Err(error::invalid("capacity_range is required"));
        };
        if let Some(cap) = &req.volume_capability {
            if let Some(why) = capability_error(cap) {
                return Err(error::invalid(why));
            }
        }
        let want = capacity_of(Some(range))?;
        let _g = self.inner.begin(&[format!("vol:{}", req.volume_id)])?;
        let rec = self.expand_locked(&req.volume_id, want, req.volume_capability.as_ref())?;
        Ok(ControllerExpandVolumeResponse {
            capacity_bytes: i64_of(rec.capacity_bytes),
            node_expansion_required: false,
        })
    }

    /// Applies a capacity increase to `id` (caller holds `vol:<id>`); the
    /// pool check and the new reservation are atomic (`capacity_lock`).
    ///
    /// The volume directory is opened once and verified on that pinned fd
    /// with the full identity check of every stage / publish (live
    /// `(st_dev, st_ino)`, persistent fsid, recorded subvolume UUID; an
    /// abnormal volume, a subvolume recorded without a UUID or a mismatched
    /// UUID is refused) *before* anything is changed, and the new qgroup
    /// limit is applied through `/proc/<pid>/fd/<n>` of that same fd while
    /// it is held: a replacement or abnormal subvolume at the recorded
    /// path never receives the limit.
    pub(crate) fn expand_locked(
        &self,
        id: &str,
        want: u64,
        capability: Option<&VolumeCapability>,
    ) -> Result<VolumeRecord, Status> {
        let mut rec = self
            .volume(id)
            .filter(|r| r.phase == Phase::Ready)
            .ok_or_else(|| error::not_found(format!("volume {id} does not exist")))?;
        if capability.is_some_and(|cap| cap.is_block() != rec.raw_block) {
            return Err(error::invalid("volume mode mismatch"));
        }
        if want == 0 || (rec.capacity_bytes != 0 && want <= rec.capacity_bytes) {
            return Ok(rec);
        }
        let fd = self.inner.open_volume_for_use(&rec)?;
        let _reserving = self
            .inner
            .capacity_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if rec.origin == Origin::Provisioned {
            let headroom = self.inner.available_capacity()?;
            let delta = want.saturating_sub(rec.capacity_bytes);
            if delta > headroom {
                return Err(error::status(
                    Code::OutOfRange,
                    format!(
                        "cannot expand volume {id} to {want} bytes: needs {delta} more, \
                         {headroom} available"
                    ),
                ));
            }
        }
        rec.quota_enforced = self
            .inner
            .storage
            .set_quota(fd.as_fd(), rec.subvolume, Some(want))?;
        if rec.raw_block {
            crate::block::grow(fd.as_fd(), want)?;
        }
        drop(fd);
        rec.capacity_bytes = want;
        self.inner.persist_volume(&rec)?;
        Ok(rec)
    }

    /// Apply a local VolumeAttributesClass to the verified volume root only.
    /// A volume adopted from local-path is never eligible. The claim and PV
    /// UIDs fence delayed reconciles across delete and recreate.
    ///
    /// # Errors
    /// Refuses unsupported modes, mismatched ownership and abnormal volumes.
    pub fn set_directory_mode(
        &self,
        id: &str,
        claim_uid: &str,
        pv_uid: Option<&str>,
        mode: u32,
    ) -> Result<(), Status> {
        use rk_mount::rustix::fs::{self, Mode, OFlags};
        if !matches!(mode, 0o700 | 0o750 | 0o770) {
            return Err(error::invalid("unsupported directoryMode"));
        }
        let _guard = self.inner.begin(&[format!("vol:{id}")])?;
        let rec = self
            .volume(id)
            .filter(|r| r.phase == Phase::Ready)
            .ok_or_else(|| error::not_found(format!("volume {id} does not exist")))?;
        if claim_uid.is_empty()
            || rec.origin.is_adopted()
            || rec.claim_uid.as_deref() != Some(claim_uid)
            || rec.pv_uid.as_deref() != pv_uid
            || rec.uncommitted != pv_uid.is_none()
        {
            return Err(error::status(
                Code::FailedPrecondition,
                "volume owner mismatch",
            ));
        }
        let pinned = self.inner.open_volume_for_use(&rec)?;
        let dir = fs::openat(
            &pinned,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| error::io("reopen volume root", &e.into()))?;
        fs::fchmod(&dir, Mode::from_raw_mode(mode))
            .map_err(|e| error::io("set volume directoryMode", &e.into()))
    }

    /// `CreateSnapshot`: idempotent by `name`. Subvolumes are snapshotted
    /// with `btrfs subvolume snapshot -r` (kernel read-only, staged and
    /// moved into place without replacing anything); adopted / portable
    /// directories with a consistency-checked `FICLONE` reflink tree in an
    /// exclusively created directory. A pre-existing entry at the
    /// destination is refused and never touched (also by rollback /
    /// recovery: an intent only owns the inode it recorded).
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `NOT_FOUND` (source), `ALREADY_EXISTS` (name used
    /// for another source), `FAILED_PRECONDITION` (unrecorded data at the
    /// destination; or an idempotent retry of a snapshot recovery flagged
    /// abnormal — never reported `ready_to_use`), `ABORTED`, backend
    /// failures.
    pub fn create_snapshot(
        &self,
        req: &CreateSnapshotRequest,
    ) -> Result<CreateSnapshotResponse, Status> {
        if req.source_volume_id.is_empty() {
            return Err(error::invalid("source_volume_id is required"));
        }
        validate_id("name", &req.name)?;
        let _g = self.inner.begin(&[
            format!("snap:{}", req.name),
            format!("vol:{}", req.source_volume_id),
        ])?;
        if let Some(existing) = self.snapshot(&req.name) {
            if existing.source_volume_id != req.source_volume_id {
                return Err(error::status(
                    Code::AlreadyExists,
                    format!(
                        "snapshot {} already exists for volume {}",
                        req.name, existing.source_volume_id
                    ),
                ));
            }
            match existing.phase {
                Phase::Ready => {
                    let abnormal = self
                        .inner
                        .tables()
                        .abnormal_snapshots
                        .get(&existing.id)
                        .cloned();
                    if let Some(why) = abnormal {
                        return Err(abnormal_snapshot(&existing.id, &why));
                    }
                    return Ok(CreateSnapshotResponse {
                        snapshot: Some(Self::snapshot_message(&existing)),
                    });
                }
                Phase::Deleting => {
                    return Err(error::status(
                        Code::Aborted,
                        format!("snapshot {} is being deleted", req.name),
                    ));
                }
                Phase::Creating => self.inner.rollback_snapshot(&existing).map_err(|e| {
                    error::status(
                        Code::Aborted,
                        format!(
                            "snapshot {} has a pending cleanup that failed: {}",
                            req.name,
                            e.message()
                        ),
                    )
                })?,
            }
        }
        let vol = self
            .volume(&req.source_volume_id)
            .filter(|r| r.phase == Phase::Ready)
            .ok_or_else(|| {
                error::not_found(format!("volume {} does not exist", req.source_volume_id))
            })?;
        let src = self.inner.open_volume_source(&vol)?;
        let path = self.inner.snapshots_dir.join(&req.name);
        refuse_existing(&self.inner, &path)?;
        let native = self.inner.storage.snapshots_natively(vol.subvolume);
        let (secs, nanos) = now();
        crate::block::idle(&vol)?;
        let mut rec = SnapshotRecord {
            raw_block: vol.raw_block,
            id: req.name.clone(),
            source_volume_id: vol.id.clone(),
            path,
            subvolume: native || self.inner.storage.kind() == BackendKind::Btrfs,
            method: if native {
                CloneMethod::BtrfsSnapshot
            } else {
                CloneMethod::Copy
            },
            size_bytes: 0,
            created_unix: secs,
            created_nanos: nanos,
            phase: Phase::Creating,
            identity: InodeId::default(),
            fsid: 0,
            staging: None,
            subvol_uuid: None,
        };
        self.inner.persist_snapshot(&rec)?;
        match self.fill_snapshot(&mut rec, &vol, &src, native) {
            Ok(()) => Ok(CreateSnapshotResponse {
                snapshot: Some(Self::snapshot_message(&rec)),
            }),
            Err(e) => {
                drop(self.inner.rollback_snapshot(&rec));
                Err(e)
            }
        }
    }

    /// Staged like [`Self::fill_volume`]: the snapshot is cut into a private
    /// staging directory, its exact identity (`(st_dev, st_ino)` + fsid +
    /// subvolume UUID) persisted in the `Creating` intent, its origin proven (native) or
    /// its copy checked (reflink), and only then is it renamed to its final
    /// name, sealed read-only (through its pinned fd) and marked `Ready`.
    fn fill_snapshot(
        &self,
        rec: &mut SnapshotRecord,
        vol: &VolumeRecord,
        src: &OwnedFd,
        native: bool,
    ) -> Result<(), Status> {
        let inner = &self.inner;
        rec.size_bytes = inner
            .storage
            .usage(src.as_fd(), &vol.path, vol.subvolume)?
            .0;
        let content = if native {
            Content::Snapshot(src.as_fd())
        } else {
            Content::Clone(src.as_fd())
        };
        let stage = staging_name('s');
        rec.staging = Some(stage.clone());
        inner.persist_snapshot(rec)?;
        let staged = create_staged(inner, &inner.snapshots_dir, &stage, &content)?;
        rec.subvolume = staged.subvolume;
        let (identity, fsid) = identity_of_fd(staged.entry.as_fd())?;
        // As in `fill_volume`: a subvolume snapshot's UUID is read through
        // the pinned staging fd and claimed together with its identity (a
        // claim without it could never be deleted or restored from, as
        // both verify the recorded UUID); a failed read discards the new
        // snapshot through the fds held since its creation.
        let subvol_uuid = if staged.subvolume {
            match inner.storage.subvolume_uuid(staged.entry.as_fd()) {
                Ok(uuid) => uuid,
                Err(e) => {
                    staged.discard(inner, &rec.path);
                    return Err(e);
                }
            }
        } else {
            None
        };
        (rec.identity, rec.fsid, rec.subvol_uuid) = (identity, fsid, subvol_uuid);
        inner.persist_snapshot(rec)?;
        if let Some(method) = staged.fill(inner, &content, &format!("volume {}", vol.id))? {
            rec.method = method;
        }
        staged.install(&stage, &rec.id, &rec.path)?;
        rec.staging = None;
        inner
            .storage
            .seal_readonly(&proc_fd_path(staged.entry.as_fd()), rec.subvolume)?;
        rec.phase = Phase::Ready;
        inner.persist_snapshot(rec)
    }

    /// `DeleteSnapshot`: idempotent; removes only the recorded inode.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `FAILED_PRECONDITION` (identity changed),
    /// `ABORTED`, backend failures (the `Deleting` intent is kept).
    pub fn delete_snapshot(
        &self,
        req: &DeleteSnapshotRequest,
    ) -> Result<DeleteSnapshotResponse, Status> {
        if req.snapshot_id.is_empty() {
            return Err(error::invalid("snapshot_id is required"));
        }
        let _g = self.inner.begin(&[format!("snap:{}", req.snapshot_id)])?;
        let Some(mut rec) = self.snapshot(&req.snapshot_id) else {
            return Ok(DeleteSnapshotResponse {});
        };
        if rec.phase == Phase::Ready {
            rec.phase = Phase::Deleting;
        }
        self.inner.persist_snapshot(&rec)?;
        delete_snapshot_data(&self.inner, &rec)?;
        self.inner.store.remove_snapshot(&rec.id)?;
        {
            let mut t = self.inner.tables();
            t.snapshots.remove(&rec.id);
            t.abnormal_snapshots.remove(&rec.id);
        }
        Ok(DeleteSnapshotResponse {})
    }

    /// `ListSnapshots` (filters by id / source; offset tokens).
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `ABORTED` (bad token).
    pub fn list_snapshots(
        &self,
        req: &ListSnapshotsRequest,
    ) -> Result<ListSnapshotsResponse, Status> {
        // `(record, abnormal)`: a snapshot recovery could not prove (e.g. a
        // missing / mismatched subvolume UUID) is never `ready_to_use`.
        let all: Vec<(SnapshotRecord, bool)> = {
            let t = self.inner.tables();
            t.snapshots
                .values()
                .filter(|s| s.phase != Phase::Deleting)
                .filter(|s| req.snapshot_id.is_empty() || s.id == req.snapshot_id)
                .filter(|s| {
                    req.source_volume_id.is_empty() || s.source_volume_id == req.source_volume_id
                })
                .map(|s| (s.clone(), t.abnormal_snapshots.contains_key(&s.id)))
                .collect()
        };
        let (items, next_token) = page(&all, req.max_entries, &req.starting_token)?;
        Ok(ListSnapshotsResponse {
            entries: items
                .iter()
                .map(|(s, abnormal)| ListSnapshotsEntry {
                    snapshot: Some(Self::snapshot_message_with(s, *abnormal)),
                })
                .collect(),
            next_token,
        })
    }
}

#[cold]
#[inline(never)]
fn abnormal_snapshot(id: &str, why: &str) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "snapshot {id} exists but is abnormal ({why}); it is not ready to use and cannot be \
             restored from — delete it (if its identity can be proven) or inspect it manually"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_clone_install_sync_failure_never_persists_ready() {
        use crate::state::{FAIL_SYNC_DIR, read_volumes};
        use crate::{BackendSelection, LocalDriverConfig};
        use rk_csi_node::csi::AccessModeKind;

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = LocalDriverConfig::new("node", tmp.path().join("storage"));
        cfg.backend = BackendSelection::Portable;
        let driver = LocalDriver::open(cfg).unwrap();
        let mut req = CreateVolumeRequest {
            name: "src".into(),
            volume_capabilities: vec![VolumeCapability::mount(
                "",
                vec![],
                AccessModeKind::SingleNodeWriter,
            )],
            ..CreateVolumeRequest::default()
        };
        driver.create_volume(&req).unwrap();
        let parent = &driver.inner.volumes_dir;
        let state = driver.config().storage_root.join("state");
        std::fs::write(parent.join("src/data"), b"contents").unwrap();
        req.name = "dst".into();
        req.volume_content_source = Some(VolumeContentSource::volume("src"));
        FAIL_SYNC_DIR.set(Some(parent.clone()));
        let err = driver.create_volume(&req).unwrap_err();
        FAIL_SYNC_DIR.set(None);
        assert!(err.message().contains("injected directory fsync"), "{err}");
        assert!(driver.volume("dst").is_none());
        assert!(!parent.join("dst").exists());
        assert!(read_volumes(&state).unwrap().iter().all(|v| v.id != "dst"));
        driver.create_volume(&req).unwrap();
        assert!(
            read_volumes(&state)
                .unwrap()
                .iter()
                .any(|v| v.id == "dst" && v.phase == Phase::Ready)
        );
        assert_eq!(std::fs::read(parent.join("dst/data")).unwrap(), b"contents");
    }

    #[test]
    fn capacity_ranges() {
        let r = |req, lim| CapacityRange {
            required_bytes: req,
            limit_bytes: lim,
        };
        assert_eq!(capacity_of(None).unwrap(), 0);
        assert_eq!(capacity_of(Some(&r(10, 0))).unwrap(), 10);
        assert_eq!(capacity_of(Some(&r(0, 20))).unwrap(), 20);
        assert_eq!(capacity_of(Some(&r(10, 20))).unwrap(), 10);
        assert_eq!(
            capacity_of(Some(&r(30, 20))).unwrap_err().code(),
            Code::OutOfRange
        );
        assert_eq!(
            capacity_of(Some(&r(-1, 0))).unwrap_err().code(),
            Code::OutOfRange
        );
        assert!(fits(10, Some(&r(10, 0))));
        assert!(fits(15, Some(&r(10, 20))));
        assert!(!fits(25, Some(&r(10, 20))));
        assert!(!fits(5, Some(&r(10, 0))));
    }

    #[test]
    fn paging() {
        let items: Vec<u32> = (0..5).collect();
        assert_eq!(page(&items, 2, "").unwrap(), (vec![0, 1], "2".to_owned()));
        assert_eq!(page(&items, 2, "4").unwrap(), (vec![4], String::new()));
        assert_eq!(page(&items, 0, "").unwrap().0.len(), 5);
        assert_eq!(page(&items, 0, "9").unwrap_err().code(), Code::Aborted);
        assert_eq!(
            page(&items, -1, "").unwrap_err().code(),
            Code::InvalidArgument
        );
    }
}
