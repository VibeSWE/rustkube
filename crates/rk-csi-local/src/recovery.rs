//! Start-up recovery: validates every persisted record against the
//! *current* layout and against each other (quarantining invalid and
//! conflicting records, never touching their data), replays intents through the
//! ownership-checked removal, re-verifies identities with the reboot-stable
//! persistent identity, re-applies quotas, re-adopts surviving
//! publications, adopts new local-path directories and reports orphans.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Component, Path, PathBuf};

use rk_csi_node::{Code, Status};

use crate::confine::{ConfinedRoot, open_dir_no_follow, overlaps, real_path_unhooked, validate_id};
use crate::driver::{
    Expect, Inner, RecoveryReport, delete_snapshot_data, delete_volume_data, scan_local_path,
};
use crate::publish::TargetMountState;
use crate::state::{
    ClaimedIdentity, ConflictRecord, Origin, Phase, PublicationKind, PublicationRecord,
    SnapshotRecord, VolumeRecord, open_state_dir_no_follow, read_publications_at,
    read_quarantined_volumes_at, read_volumes_at, valid_staging_name, write_publications_at,
};

/// Pre-upgrade gate (Astra R14 P1), run by [`crate::LocalDriver::open`]
/// before it takes over or mutates anything: refuses start-up while the
/// state directory `state_dir` (`<storage_root>/state`) still holds a
/// publication or stage record that is not
/// [`crate::PublicationRecord::requested_target_paths_complete`] — one an
/// older driver wrote without the field, or with the R10 single-path
/// `requestedTargetPath`.
///
/// Such a record cannot name every request path it was accepted under, so
/// this driver can only guard it by the fail-closed target-leaf check
/// (`node.rs`), which also blocks unrelated `.../mount` /
/// `.../globalmount` publications and the teardown of a second legacy
/// publication of the same volume. Refusing to start keeps the previous
/// driver serving while kubelet drains those records; once none is left
/// the gate passes.
///
/// Strictly read-only: nothing under `state_dir` is created, rewritten or
/// removed, whatever the outcome. A missing `state_dir` /
/// `publications.json` (a fresh node) passes.
///
/// # Errors
/// `FAILED_PRECONDITION` naming the count and the `kind target` of every
/// incomplete legacy record; an unreadable, symlinked, or corrupt
/// `publications.json` is returned as such (never skipped).
pub fn check_upgrade_ready(state_dir: &Path) -> Result<(), Status> {
    let Some(state_fd) = open_state_dir_no_follow(state_dir)? else {
        return Ok(());
    };
    check_upgrade_ready_at(state_fd.as_fd(), state_dir)
}

pub(crate) fn check_upgrade_ready_at(
    state_fd: BorrowedFd<'_>,
    state_path: &Path,
) -> Result<(), Status> {
    let legacy: Vec<String> = read_publications_at(state_fd, state_path)?
        .iter()
        .filter(|r| !r.requested_target_paths_complete)
        .map(|r| {
            let kind = match r.kind {
                PublicationKind::Stage => "stage",
                PublicationKind::Publish => "publish",
            };
            format!("{kind} {}", r.target.display())
        })
        .collect();
    if legacy.is_empty() {
        return Ok(());
    }
    Err(crate::error::status(
        Code::FailedPrecondition,
        format!(
            "upgrade blocked: {} incomplete legacy publication/stage record(s) in {} \
             ({}); keep the previous driver serving until kubelet has drained them",
            legacy.len(),
            state_path.join("publications.json").display(),
            legacy.join(", ")
        ),
    ))
}

/// State of the volume record paired with a blocking adopted publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptedRecordState {
    /// Active `VolumeRecord` in `state/volumes/` whose local-path root is not
    /// enabled (or whose source lies outside the enabled roots).
    ActiveDisabledRoot,
    /// The volume record was quarantined under `state/quarantine/`.
    Quarantined,
    /// No `VolumeRecord` exists in `state/volumes/` (or it disagrees with the
    /// publication's external source path).
    Missing,
}

impl AdoptedRecordState {
    /// Short diagnostic label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveDisabledRoot => "disabled-root",
            Self::Quarantined => "quarantined",
            Self::Missing => "missing-record",
        }
    }
}

/// One adopted (`Origin::LocalPath`) or external publication that still has at
/// least one recorded writable publication or stage outside the driver's
/// enabled roots (or whose volume record is quarantined or missing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptedPublicationOutsideRoot {
    /// Volume id (`PublicationRecord::volume_id`).
    pub volume_id: String,
    /// Recorded source directory (`PublicationRecord::source`).
    pub source_path: PathBuf,
    /// Recorded local-path root (`Origin::LocalPath::root`, or the source's
    /// parent when no volume record is available).
    pub local_path_root: PathBuf,
    /// Status of the corresponding `VolumeRecord`.
    pub record_state: AdoptedRecordState,
    /// Recorded writable publication and/or stage entries `(kind, target)`.
    pub targets: Vec<(PublicationKind, PathBuf)>,
}

const fn publication_kind_rank(kind: PublicationKind) -> u8 {
    match kind {
        PublicationKind::Stage => 0,
        PublicationKind::Publish => 1,
    }
}

fn is_clean_abs(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn collect_root_variants(roots: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for r in roots {
        set.insert(r.clone());
        if let Ok(confined) = ConfinedRoot::open_no_follow(r, None, false) {
            set.insert(confined.path().to_path_buf());
        }
    }
    set
}

fn path_matches_any(path: &Path, roots: &BTreeSet<PathBuf>) -> bool {
    roots.contains(path)
        || ConfinedRoot::open_no_follow(path, None, false).is_ok_and(|c| roots.contains(c.path()))
}

fn path_strictly_under_any(path: &Path, roots: &BTreeSet<PathBuf>) -> bool {
    if !is_clean_abs(path) {
        return false;
    }
    if roots.iter().any(|r| path != r && path.starts_with(r)) {
        return true;
    }
    if let Ok(confined) = ConfinedRoot::open_no_follow(path, None, false) {
        let canon = confined.path();
        if roots.iter().any(|r| canon != r && canon.starts_with(r)) {
            return true;
        }
    }
    false
}

/// Strictly read-only preflight check: iterates every recorded writable
/// publication (`!readonly`) or stage (`PublicationKind::Stage`) in
/// `<state_dir>/publications.json` and reports any that points at an adopted
/// local-path volume whose root is not in `enabled_roots`, or any external
/// publication whose volume record was quarantined or is missing.
///
/// Mutates nothing: no unmount, no delete, no record rewrite. Both `state_dir`
/// and its children are opened strictly with `O_NOFOLLOW` relative to the
/// pinned directory fd. A missing `state_dir` or `publications.json` returns an
/// empty list. Shared by startup preflight and the offline `preflight` command.
///
/// # Errors
/// Unreadable, symlinked, or corrupt `state_dir`, `publications.json`,
/// `volumes/`, or `quarantine/` (fail closed).
pub fn adopted_publications_outside_enabled_roots(
    state_dir: &Path,
    enabled_roots: &[PathBuf],
) -> Result<Vec<AdoptedPublicationOutsideRoot>, Status> {
    let Some(state_fd) = open_state_dir_no_follow(state_dir)? else {
        return Ok(Vec::new());
    };
    let mut vol_dirs = Vec::new();
    if let Some(parent) = state_dir.parent() {
        vol_dirs.push(parent.join("volumes"));
    }
    if let Some(parent) = real_path_unhooked(state_fd.as_fd())
        .ok()
        .as_deref()
        .and_then(Path::parent)
    {
        vol_dirs.push(parent.join("volumes"));
    }
    adopted_publications_outside_enabled_roots_at(
        state_fd.as_fd(),
        state_dir,
        &vol_dirs,
        enabled_roots,
    )
}

fn classify_writable_publication(
    p: &PublicationRecord,
    active_vols: &BTreeMap<String, VolumeRecord>,
    quarantined_vols: &BTreeMap<String, VolumeRecord>,
    enabled_set: &BTreeSet<PathBuf>,
    volumes_dir_set: &BTreeSet<PathBuf>,
) -> Option<(PathBuf, AdoptedRecordState)> {
    match active_vols.get(&p.volume_id) {
        Some(rec) => match &rec.origin {
            Origin::Provisioned => {
                if path_strictly_under_any(&p.source, volumes_dir_set) {
                    None
                } else {
                    Some((
                        p.source.parent().unwrap_or(&p.source).to_path_buf(),
                        AdoptedRecordState::Missing,
                    ))
                }
            }
            Origin::LocalPath { root, .. } => {
                if path_matches_any(root, enabled_set)
                    && path_strictly_under_any(&p.source, enabled_set)
                {
                    None
                } else {
                    Some((root.clone(), AdoptedRecordState::ActiveDisabledRoot))
                }
            }
        },
        None => match quarantined_vols.get(&p.volume_id) {
            Some(qrec) => match &qrec.origin {
                Origin::LocalPath { root, .. } => {
                    Some((root.clone(), AdoptedRecordState::Quarantined))
                }
                Origin::Provisioned => {
                    if path_strictly_under_any(&p.source, volumes_dir_set) {
                        None
                    } else {
                        Some((
                            p.source.parent().unwrap_or(&p.source).to_path_buf(),
                            AdoptedRecordState::Quarantined,
                        ))
                    }
                }
            },
            None => {
                if path_strictly_under_any(&p.source, volumes_dir_set) {
                    None
                } else {
                    Some((
                        p.source.parent().unwrap_or(&p.source).to_path_buf(),
                        AdoptedRecordState::Missing,
                    ))
                }
            }
        },
    }
}

pub(crate) fn adopted_publications_outside_enabled_roots_at(
    state_fd: BorrowedFd<'_>,
    state_path: &Path,
    volumes_dirs: &[PathBuf],
    enabled_roots: &[PathBuf],
) -> Result<Vec<AdoptedPublicationOutsideRoot>, Status> {
    let pubs = read_publications_at(state_fd, state_path)?;
    if pubs.is_empty() {
        return Ok(Vec::new());
    }
    let active_vols: BTreeMap<String, VolumeRecord> = read_volumes_at(state_fd, state_path)?
        .into_iter()
        .map(|rec| (rec.id.clone(), rec))
        .collect();
    let quarantined_vols: BTreeMap<String, VolumeRecord> =
        read_quarantined_volumes_at(state_fd, state_path)?
            .into_iter()
            .map(|rec| (rec.id.clone(), rec))
            .collect();
    let enabled_set = collect_root_variants(enabled_roots);
    let volumes_dir_set = collect_root_variants(volumes_dirs);

    // Group blocking publications by `(volume_id, source_path)` so every
    // writable publication is evaluated directly — even when its VolumeRecord
    // was quarantined or removed.
    let mut grouped: BTreeMap<(String, PathBuf), AdoptedPublicationOutsideRoot> = BTreeMap::new();
    for p in pubs {
        if p.readonly && p.kind != PublicationKind::Stage {
            continue;
        }
        let Some((local_path_root, record_state)) = classify_writable_publication(
            &p,
            &active_vols,
            &quarantined_vols,
            &enabled_set,
            &volumes_dir_set,
        ) else {
            continue;
        };
        let key = (p.volume_id.clone(), p.source.clone());
        let entry = grouped
            .entry(key)
            .or_insert_with(|| AdoptedPublicationOutsideRoot {
                volume_id: p.volume_id,
                source_path: p.source,
                local_path_root,
                record_state,
                targets: Vec::new(),
            });
        entry.targets.push((p.kind, p.target));
    }

    let mut out: Vec<AdoptedPublicationOutsideRoot> = grouped
        .into_values()
        .map(|mut entry| {
            entry.targets.sort_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| publication_kind_rank(a.0).cmp(&publication_kind_rank(b.0)))
            });
            entry
        })
        .collect();
    out.sort_by(|a, b| {
        a.volume_id
            .cmp(&b.volume_id)
            .then_with(|| a.source_path.cmp(&b.source_path))
    });
    Ok(out)
}

/// Formats the actionable startup refusal for blocking adopted publications.
#[must_use]
pub fn format_adopted_publications_refusal(
    active: &[AdoptedPublicationOutsideRoot],
    data_dir: Option<&Path>,
) -> String {
    let data_dir_arg =
        data_dir.map_or_else(|| "<DATA_DIR>".to_owned(), |p| p.display().to_string());
    let summary: Vec<String> = active
        .iter()
        .map(|entry| {
            let targets: Vec<String> = entry
                .targets
                .iter()
                .map(|(k, t)| {
                    let kind = match k {
                        PublicationKind::Stage => "stage",
                        PublicationKind::Publish => "publish",
                    };
                    format!("{kind} {}", t.display())
                })
                .collect();
            format!(
                "volume {} (state={}, source={}, disabled_root={}, targets=[{}])",
                entry.volume_id,
                entry.record_state.as_str(),
                entry.source_path.display(),
                entry.local_path_root.display(),
                targets.join(", "),
            )
        })
        .collect();
    let offline_hint = active
        .first()
        .and_then(|e| e.targets.first().map(|(_, t)| (&e.volume_id, t)))
        .map_or_else(
            || {
                format!(
                    "rustkube-server-single csi-clear-stale-publication --data-dir {data_dir_arg} \
                     --volume <VOLUME_ID> --target <TARGET_PATH> --confirm-consumers-stopped"
                )
            },
            |(vol, target)| {
                format!(
                    "rustkube-server-single csi-clear-stale-publication --data-dir {data_dir_arg} \
                     --volume {vol} --target {} --confirm-consumers-stopped",
                    target.display()
                )
            },
        );
    format!(
        "startup blocked: {} adopted local-path volume(s) whose root is no longer enabled \
         (or whose volume record is quarantined/missing) still have recorded writable \
         publication(s) or stage(s): {}; drain and unpublish those consumers (with the previous \
         binary, or by deleting the pods) and then restart; if a node rebooted or a stale \
         publication's target parent is already gone, verify all consumers are stopped across \
         all mount namespaces while the server is stopped and run: `{offline_hint}`",
        active.len(),
        summary.join("; "),
    )
}

/// Fails closed with an actionable `FAILED_PRECONDITION` error if
/// [`adopted_publications_outside_enabled_roots`] finds any blocking adopted
/// writable publication or stage.
///
/// Mutates nothing: no unmount, no delete, no record rewrite.
///
/// # Errors
/// `FAILED_PRECONDITION` naming each volume id, its source path, and every
/// recorded publication/stage target with drain and offline recovery commands;
/// or I/O/decode/symlink errors.
pub fn check_no_adopted_publications_outside_enabled_roots(
    state_dir: &Path,
    enabled_roots: &[PathBuf],
) -> Result<(), Status> {
    let active = adopted_publications_outside_enabled_roots(state_dir, enabled_roots)?;
    if active.is_empty() {
        return Ok(());
    }
    let data_dir = state_dir.parent().and_then(Path::parent);
    Err(crate::error::status(
        Code::FailedPrecondition,
        format_adopted_publications_refusal(&active, data_dir),
    ))
}

pub(crate) fn check_no_adopted_publications_outside_enabled_roots_at(
    state_fd: BorrowedFd<'_>,
    state_path: &Path,
    volumes_dirs: &[PathBuf],
    data_dir: Option<&Path>,
    enabled_roots: &[PathBuf],
) -> Result<(), Status> {
    let active = adopted_publications_outside_enabled_roots_at(
        state_fd,
        state_path,
        volumes_dirs,
        enabled_roots,
    )?;
    if active.is_empty() {
        return Ok(());
    }
    Err(crate::error::status(
        Code::FailedPrecondition,
        format_adopted_publications_refusal(&active, data_dir),
    ))
}

/// Read-only storage-root query returning every blocking adopted publication
/// under `<storage_root>/state` without following symlinks or creating
/// directories. Shared by startup preflight and the offline `preflight`
/// subcommand.
///
/// # Errors
/// Symlink / confinement errors on `storage_root` / `state`, or any I/O/decode
/// error reading `publications.json`, `volumes/`, or `quarantine/`.
pub fn adopted_publications_at_storage_root(
    storage_root: &Path,
    storage_base: Option<&Path>,
    enabled_roots: &[PathBuf],
) -> Result<Vec<AdoptedPublicationOutsideRoot>, Status> {
    let existing_root = match ConfinedRoot::open_no_follow(storage_root, storage_base, false) {
        Ok(r) => r,
        Err(e) if e.code() == Code::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let state_fd = match open_dir_no_follow(existing_root.fd(), "state") {
        Ok(fd) => fd,
        Err(e) if e.code() == Code::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let state_path = existing_root.path().join("state");
    let vol_dirs = vec![
        storage_root.join("volumes"),
        existing_root.path().join("volumes"),
    ];
    adopted_publications_outside_enabled_roots_at(
        state_fd.as_fd(),
        &state_path,
        &vol_dirs,
        enabled_roots,
    )
}

/// Read-only storage-root wrapper around
/// [`adopted_publications_at_storage_root`]: opens `<storage_root>/state`
/// without following symlinks or creating directories (a missing `storage_root`
/// or `state` directory passes cleanly as a fresh node) and fails closed if any
/// blocking adopted publication remains.
///
/// # Errors
/// Symlink / confinement errors on `storage_root` / `state`, or
/// `FAILED_PRECONDITION` when blocking adopted publications remain.
pub fn check_storage_root_adopted_publications(
    storage_root: &Path,
    storage_base: Option<&Path>,
    enabled_roots: &[PathBuf],
) -> Result<(), Status> {
    let active = adopted_publications_at_storage_root(storage_root, storage_base, enabled_roots)?;
    if active.is_empty() {
        return Ok(());
    }
    let data_dir = storage_base.or_else(|| storage_root.parent());
    Err(crate::error::status(
        Code::FailedPrecondition,
        format_adopted_publications_refusal(&active, data_dir),
    ))
}

fn verify_target_dir_unmounted_and_empty(target: &Path) -> Result<(), Status> {
    use rk_mount::rustix::fs::{self as rfs, Mode, OFlags};

    let Some(parent_path) = target.parent() else {
        return Err(crate::error::status(
            Code::FailedPrecondition,
            format!("target {} has no parent directory", target.display()),
        ));
    };
    let Some(leaf) = target.file_name().and_then(|n| n.to_str()) else {
        return Err(crate::error::status(
            Code::FailedPrecondition,
            format!("target {} has no valid leaf name", target.display()),
        ));
    };
    let parent_fd = rfs::open(
        parent_path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        crate::error::status(
            Code::FailedPrecondition,
            format!(
                "cannot open target parent {} ({e}); refusing to clear publication",
                parent_path.display()
            ),
        )
    })?;
    let child_fd = rfs::openat(
        parent_fd.as_fd(),
        leaf,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        crate::error::status(
            Code::FailedPrecondition,
            format!(
                "cannot open target directory {} ({e}); refusing to clear publication",
                target.display()
            ),
        )
    })?;
    let mounted = rk_mount::is_mount_root(&parent_fd, &child_fd).map_err(|e| {
        crate::error::status(
            Code::FailedPrecondition,
            format!(
                "mount-root check failed for {} ({e}); refusing to clear publication",
                target.display()
            ),
        )
    })?;
    if mounted {
        return Err(crate::error::status(
            Code::FailedPrecondition,
            format!(
                "target {} is still mounted; unmount it before clearing the publication record",
                target.display()
            ),
        ));
    }
    let mut dir = rfs::Dir::new(child_fd).map_err(|e| {
        crate::error::status(
            Code::FailedPrecondition,
            format!(
                "cannot read target directory {} ({e}); refusing to clear publication",
                target.display()
            ),
        )
    })?;
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|e| {
            crate::error::status(
                Code::FailedPrecondition,
                format!(
                    "cannot read target directory {} ({e}); refusing to clear publication",
                    target.display()
                ),
            )
        })?;
        let n = entry.file_name();
        if n != c"." && n != c".." {
            return Err(crate::error::status(
                Code::FailedPrecondition,
                format!(
                    "target {} is a non-empty directory; drain or unmount it before clearing the publication record",
                    target.display()
                ),
            ));
        }
    }
    Ok(())
}

fn verify_target_not_live(target: &Path) -> Result<(), Status> {
    match std::fs::symlink_metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(crate::error::status(
            Code::FailedPrecondition,
            format!(
                "cannot inspect target {} ({e}); refusing to clear publication",
                target.display()
            ),
        )),
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(crate::error::status(
                    Code::FailedPrecondition,
                    format!(
                        "target {} is still a live symlink on disk; drain/unpublish the consumer first",
                        target.display()
                    ),
                ));
            }
            if !md.file_type().is_dir() {
                return Err(crate::error::status(
                    Code::FailedPrecondition,
                    format!(
                        "target {} still exists as a non-directory entry; refusing to clear publication",
                        target.display()
                    ),
                ));
            }
            verify_target_dir_unmounted_and_empty(target)
        }
    }
}

/// Offline operator recovery (D-7b / R3 B2): removes ONE named stale
/// publication entry `(volume_id, target)` from
/// `<storage_root>/state/publications.json` while preserving every other
/// publication record, every volume/quarantine record, and all source data on
/// disk.
///
/// The caller MUST ensure the server is stopped and the operator has explicitly
/// confirmed that all consumers across every mount namespace are stopped.
///
/// Refuses (`FAILED_PRECONDITION`) if `target` still exists as a symlink, a
/// live mount point, a regular file, or a non-empty directory. A missing target
/// (including a missing target parent after reboot) or an unmounted empty
/// directory is allowed.
///
/// Returns `(removed_record, remaining_count)`.
///
/// # Errors
/// `INVALID_ARGUMENT`, `NOT_FOUND`, `FAILED_PRECONDITION`, or I/O errors.
pub fn clear_stale_publication(
    storage_root: &Path,
    storage_base: Option<&Path>,
    volume_id: &str,
    target: &Path,
) -> Result<(PublicationRecord, usize), Status> {
    validate_id("volume id", volume_id)?;
    if !is_clean_abs(target) {
        return Err(crate::error::invalid(format!(
            "target path {} must be a clean absolute path",
            target.display()
        )));
    }
    let existing_root = ConfinedRoot::open_no_follow(storage_root, storage_base, false)?;
    let state_fd = open_dir_no_follow(existing_root.fd(), "state")?;
    let state_path = existing_root.path().join("state");
    let mut pubs = read_publications_at(state_fd.as_fd(), &state_path)?;
    let Some(idx) = pubs
        .iter()
        .position(|p| p.volume_id == volume_id && p.target == target)
    else {
        return Err(crate::error::status(
            Code::NotFound,
            format!(
                "no publication record found in {} for volume {volume_id} at {}",
                state_path.join("publications.json").display(),
                target.display()
            ),
        ));
    };
    verify_target_not_live(target)?;
    let removed = pubs.remove(idx);
    write_publications_at(state_fd.as_fd(), &state_path, &pubs)?;
    Ok((removed, pubs.len()))
}

/// Recovery entry point (called once by `LocalDriver::open`).
pub(crate) fn recover(inner: &Inner) -> Result<RecoveryReport, Status> {
    let mut report = RecoveryReport::default();
    let loaded = inner.store.load()?;
    report.corrupt_records = loaded.corrupt.into_iter().map(|(p, _)| p).collect();
    let retained: BTreeSet<String> = inner
        .store
        .load_retained()?
        .into_iter()
        .map(|r| r.id)
        .collect();
    inner.tables().retained = retained;
    // Conflict records persisted by an earlier start (possibly one that
    // crashed mid-quarantine): consulted by replay and by every adoption.
    inner.tables().conflicts = inner.store.load_conflicts()?;
    // Phase 1: validate every record against the current layout, then
    // quarantine *all* volume records that conflict with another one
    // (same / nested directory, or the same inode) or that a persisted
    // conflict record covers: two records claiming the same data can never
    // both be right, and replaying either one's intent (a Delete-policy
    // `Deleting`, a `Creating` rollback) could destroy the other's data.
    // Quarantine keeps the data and the record file for an operator.
    let mut volumes = Vec::new();
    for (file, rec) in loaded.volumes {
        match invalid_volume(inner, &file, &rec) {
            Some(why) => quarantine(inner, &mut report, &file, why)?,
            None => volumes.push(Some((file, rec))),
        }
    }
    let conflicts = conflicting_volumes(inner, &volumes);
    quarantine_conflicts(inner, &mut report, &mut volumes, &conflicts)?;
    // Phase 2: replay / recover only the records nothing contradicts.
    for (_, rec) in volumes.into_iter().flatten() {
        recover_volume(inner, &mut report, rec)?;
    }
    for (file, rec) in loaded.snapshots {
        recover_snapshot(inner, &mut report, &file, rec)?;
    }
    recover_publications(inner, &mut report)?;
    if inner.config.adopt_local_path_on_start {
        report.adopted = scan_local_path(inner)?;
    }
    report.orphans = orphans(inner);
    Ok(report)
}

type Slot = Option<(PathBuf, VolumeRecord)>;

/// Indexes (into `volumes`) of every record that conflicts with another or
/// is covered by a persisted conflict record, with the reason.
fn conflicting_volumes(inner: &Inner, volumes: &[Slot]) -> BTreeMap<usize, String> {
    let mut out = BTreeMap::new();
    let recs: Vec<(usize, &VolumeRecord)> = volumes
        .iter()
        .enumerate()
        .filter_map(|(i, v)| v.as_ref().map(|(_, r)| (i, r)))
        .collect();
    for (n, (i, a)) in recs.iter().enumerate() {
        for (j, b) in recs.iter().skip(n + 1) {
            if let Some(why) = conflict(a, b) {
                out.entry(*i).or_insert_with(|| why.clone());
                out.entry(*j).or_insert(why);
            }
        }
    }
    let persisted = inner.tables().conflicts.clone();
    for (i, rec) in recs {
        if persisted.iter().any(|c| c.covers_record(rec)) {
            out.entry(i).or_insert_with(|| {
                format!(
                    "volume {} is covered by a persisted conflict record (an earlier \
                     quarantine); never replayed",
                    rec.id
                )
            });
        }
    }
    out
}

/// Replay priority of a conflicting record when it is quarantined:
/// destructive intents leave the live set first.
fn quarantine_rank(phase: Phase) -> u8 {
    match phase {
        Phase::Deleting => 0,
        Phase::Creating => 1,
        Phase::Ready => 2,
    }
}

/// Quarantines every conflicting record, crash-safely:
///
/// 1. a [`ConflictRecord`] naming every involved id, directory and
///    identity is written and `fsync`ed (file + directory) *first* — while
///    it exists, every later start quarantines whatever it covers and no
///    adoption takes the directory, so a crash at any later point leaves
///    nothing replayable;
/// 2. then the records move to `quarantine/` with `Deleting` intents
///    first, `Creating` next and `Ready` last, so even without the conflict
///    record no crash could leave only a destructive intent behind.
fn quarantine_conflicts(
    inner: &Inner,
    report: &mut RecoveryReport,
    volumes: &mut [Slot],
    conflicts: &BTreeMap<usize, String>,
) -> Result<(), Status> {
    if conflicts.is_empty() {
        return Ok(());
    }
    let mut order: Vec<(u8, usize)> = Vec::with_capacity(conflicts.len());
    let mut record = ConflictRecord {
        volume_ids: Vec::new(),
        paths: Vec::new(),
        identities: Vec::new(),
        reasons: Vec::new(),
        created_unix: crate::driver::now().0,
    };
    for (i, why) in conflicts {
        let Some(Some((_, rec))) = volumes.get(*i) else {
            continue;
        };
        order.push((quarantine_rank(rec.phase), *i));
        record.volume_ids.push(rec.id.clone());
        record.paths.push(rec.path.clone());
        if rec.owns_storage() {
            record.identities.push(ClaimedIdentity {
                identity: rec.identity,
                fsid: rec.fsid,
            });
        }
        record.reasons.push(why.clone());
    }
    let already = {
        let t = inner.tables();
        let covered = |id: &String, p: &PathBuf| {
            t.conflicts
                .iter()
                .any(|c| c.volume_ids.contains(id) || c.paths.iter().any(|q| overlaps(q, p)))
        };
        record
            .volume_ids
            .iter()
            .zip(&record.paths)
            .all(|(id, p)| covered(id, p))
    };
    if !already {
        report
            .conflict_records
            .push(inner.store.put_conflict(&record)?);
        inner.tables().conflicts.push(record);
    }
    order.sort_unstable();
    for (_, i) in order {
        let Some((file, rec)) = volumes.get_mut(i).and_then(Option::take) else {
            continue;
        };
        let why = conflicts.get(&i).cloned().unwrap_or_default();
        report.abnormal.push((rec.id, why.clone()));
        quarantine(inner, report, &file, why)?;
    }
    Ok(())
}

fn conflict(a: &VolumeRecord, b: &VolumeRecord) -> Option<String> {
    if a.id == b.id {
        return Some(format!("duplicate records for volume {}", a.id));
    }
    if overlaps(&a.path, &b.path) {
        return Some(format!(
            "volumes {} ({}) and {} ({}) claim the same or nested directories",
            a.id,
            a.path.display(),
            b.id,
            b.path.display()
        ));
    }
    let fsid_compatible = a.fsid == 0 || b.fsid == 0 || a.fsid == b.fsid;
    (a.owns_storage() && a.identity == b.identity && fsid_compatible).then(|| {
        format!(
            "volumes {} and {} claim the same inode {:?}",
            a.id, b.id, a.identity
        )
    })
}

/// Whether `staging` (if any) is a staging name this driver generates.
fn invalid_staging(staging: Option<&String>, kind: char, phase: Phase) -> Option<String> {
    let stage = staging?;
    if !valid_staging_name(kind, stage) {
        return Some(format!("{stage:?} is not a staging directory name"));
    }
    (phase == Phase::Ready).then(|| format!("a Ready record still names staging {stage:?}"))
}

fn stem_is(file: &Path, id: &str) -> bool {
    file.file_stem().and_then(|s| s.to_str()) == Some(id)
}

fn lexically_clean(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// Why a volume record cannot be trusted (`None`: valid).
fn invalid_volume(inner: &Inner, file: &Path, rec: &VolumeRecord) -> Option<String> {
    if let Err(e) = validate_id("volume id", &rec.id) {
        return Some(e.message().to_owned());
    }
    if !stem_is(file, &rec.id) {
        return Some(format!(
            "record file does not belong to volume {:?}",
            rec.id
        ));
    }
    if let Some(why) = invalid_staging(rec.staging.as_ref(), 'v', rec.phase) {
        return Some(why);
    }
    match &rec.origin {
        Origin::Provisioned => {
            let want = inner.volumes_dir.join(&rec.id);
            (rec.path != want).then(|| {
                format!(
                    "path {} is not {} under the current storage root",
                    rec.path.display(),
                    want.display()
                )
            })
        }
        Origin::LocalPath { root, .. } => {
            if rec.staging.is_some() {
                return Some("an adopted volume is never staged".to_owned());
            }
            if !lexically_clean(&rec.path) || overlaps(&rec.path, inner.root.path()) {
                return Some(format!(
                    "adopted path {} is not a clean path outside the storage root",
                    rec.path.display()
                ));
            }
            match inner.local_path_root(root) {
                Some(r) if !r.contains(&rec.path) => Some(format!(
                    "adopted path {} is not beneath its local-path root {}",
                    rec.path.display(),
                    root.display()
                )),
                // A root that is no longer configured keeps the record
                // (flagged abnormal, never deleted).
                _ => None,
            }
        }
    }
}

fn invalid_snapshot(inner: &Inner, file: &Path, rec: &SnapshotRecord) -> Option<String> {
    if let Err(e) = validate_id("snapshot id", &rec.id) {
        return Some(e.message().to_owned());
    }
    if !stem_is(file, &rec.id) {
        return Some(format!(
            "record file does not belong to snapshot {:?}",
            rec.id
        ));
    }
    if let Some(why) = invalid_staging(rec.staging.as_ref(), 's', rec.phase) {
        return Some(why);
    }
    if rec.phase == Phase::Ready && !rec.owns_storage() {
        // Nothing proves the directory at its path is the one this driver
        // cut: restoring from it could hand out foreign data.
        return Some(format!(
            "Ready snapshot {} has no recorded identity",
            rec.id
        ));
    }
    let want = inner.snapshots_dir.join(&rec.id);
    (rec.path != want).then(|| {
        format!(
            "path {} is not {} under the current storage root",
            rec.path.display(),
            want.display()
        )
    })
}

fn quarantine(
    inner: &Inner,
    report: &mut RecoveryReport,
    file: &Path,
    why: String,
) -> Result<(), Status> {
    let dst = inner.store.quarantine(file)?;
    report.quarantined.push((dst, why));
    Ok(())
}

fn recover_volume(
    inner: &Inner,
    report: &mut RecoveryReport,
    rec: VolumeRecord,
) -> Result<(), Status> {
    match rec.phase {
        Phase::Creating | Phase::Deleting => {
            // Creating: never returned to the CO, roll back (adopted data
            // is never touched, an intent without an identity owns
            // nothing). Deleting: finish.
            let cleanup = if rec.phase == Phase::Creating && rec.origin.is_adopted() {
                Ok(())
            } else {
                delete_volume_data(inner, &rec)
            };
            match cleanup {
                Ok(()) => {
                    inner.store.remove_volume(&rec.id)?;
                    if rec.phase == Phase::Creating {
                        report.rolled_back_volumes.push(rec.id);
                    } else {
                        report.completed_volume_deletes.push(rec.id);
                    }
                }
                Err(e) => {
                    // Keep the intent: the next start (or a CO retry) cleans
                    // up again; the record keeps its capacity reserved.
                    report
                        .pending_cleanups
                        .push((rec.id.clone(), e.message().to_owned()));
                    inner.tables().volumes.insert(rec.id.clone(), rec);
                }
            }
            Ok(())
        }
        Phase::Ready => recover_ready_volume(inner, report, rec),
    }
}

fn recover_ready_volume(
    inner: &Inner,
    report: &mut RecoveryReport,
    mut rec: VolumeRecord,
) -> Result<(), Status> {
    // One pinned fd: the directory is classified and its whole identity —
    // `(st_dev, st_ino)`, `f_fsid` and the subvolume UUID — read through
    // it, never by re-opening the path. The fd stays open until the qgroup
    // limit has been re-applied through it (`reapply_quota`), so a rename /
    // swap of the path after the verification can never redirect the limit.
    let live = inner
        .root_of(&rec)
        .and_then(|r| r.open_abs(&rec.path))
        .and_then(|(_, fd)| {
            let (id, fsid) = crate::confine::identity_of_fd(fd.as_fd())?;
            let uuid = inner.storage.subvolume_root_uuid(fd.as_fd());
            Ok((fd, id, fsid, uuid))
        });
    let mut dirty = false;
    let reason = match live {
        Ok((fd, id, fsid, uuid)) if id.matches_persistent(fsid, rec.identity, rec.fsid) => {
            if let Some(why) = unproven_subvolume(&rec, uuid) {
                // Not provably ours: nothing is refreshed, re-applied or
                // backfilled (no limit is enforced on it now), and it is
                // flagged abnormal, which blocks every stage / publish;
                // removal is refused by the UUID check of `Expect`.
                if rec.quota_enforced {
                    rec.quota_enforced = false;
                    inner.store.put_volume(&rec)?;
                }
                inner
                    .tables()
                    .conditions
                    .insert(rec.id.clone(), why.clone());
                report.abnormal.push((rec.id.clone(), why));
                report.recovered_volumes.push(rec.id.clone());
                inner.tables().volumes.insert(rec.id.clone(), rec);
                return Ok(());
            }
            let fsid = refreshed_fsid(rec.fsid, fsid);
            if id != rec.identity || fsid != rec.fsid {
                // Reboot / remount: anonymous st_dev changed, the persistent
                // identity did not. Refresh for exact in-process checks
                // (a recorded fsid is never replaced by a different one).
                rec.identity = id;
                rec.fsid = fsid;
                dirty = true;
                report.identities_refreshed.push(rec.id.clone());
            }
            reapply_quota(inner, report, &mut rec, &mut dirty, fd.as_fd())
        }
        Ok((_, id, _, _)) => Some(format!(
            "volume {} directory {} changed identity ({id:?} != recorded {:?})",
            rec.id,
            rec.path.display(),
            rec.identity
        )),
        Err(e) => Some(e.message().to_owned()),
    };
    if dirty {
        inner.store.put_volume(&rec)?;
    }
    if let Some(reason) = reason {
        // Keep the record (never forget an adopted PV); flag it.
        inner
            .tables()
            .conditions
            .insert(rec.id.clone(), reason.clone());
        report.abnormal.push((rec.id.clone(), reason));
    }
    report.recovered_volumes.push(rec.id.clone());
    inner.tables().volumes.insert(rec.id.clone(), rec);
    Ok(())
}

/// Why `rec`'s directory — whose subvolume UUID, read through the same
/// pinned fd that matched the persistent identity, is `live` (`Ok(None)`:
/// provably not a subvolume root) — cannot be proven to be the recorded
/// btrfs subvolume (`None`: proven, or a plain directory recorded as one).
///
/// A record **without** a subvolume UUID (legacy) whose directory is a
/// subvolume root, or which says it is a subvolume, is never upgraded:
/// btrfs can reuse a deleted subvolume's root object id after a remount,
/// so a replacement subvolume reproduces `f_fsid` *and* inode 256 exactly,
/// and backfilling its UUID would silently adopt it as the original. Such
/// a volume stays abnormal until it is explicitly re-adopted.
fn unproven_subvolume(rec: &VolumeRecord, live: Result<Option<String>, Status>) -> Option<String> {
    match (rec.subvol_uuid.as_deref(), live) {
        (Some(want), Ok(Some(got))) if got == want => None,
        (Some(want), Ok(other)) => Some(format!(
            "volume {} subvolume UUID {other:?} != recorded {want}",
            rec.id
        )),
        (Some(_), Err(e)) => Some(format!(
            "volume {} subvolume UUID could not be verified: {}",
            rec.id,
            e.message()
        )),
        (None, Ok(None)) if !rec.subvolume => None,
        (None, live) => Some(format!(
            "volume {} is a btrfs subvolume recorded without a subvolume UUID ({}); its \
             identity cannot be proven and the UUID is never backfilled — re-adopt it \
             explicitly",
            rec.id,
            match live {
                Ok(Some(uuid)) => format!("live subvolume {uuid}"),
                Ok(None) => "recorded as a subvolume".to_owned(),
                Err(e) => format!("its UUID could not be read: {}", e.message()),
            }
        )),
    }
}

/// The fsid to keep after a persistent-identity match: a recorded
/// non-zero fsid is authoritative (never overwritten — a match already
/// proved the live one equal or unknown); an unknown one is filled in.
fn refreshed_fsid(recorded: u64, live: u64) -> u64 {
    if recorded == 0 { live } else { recorded }
}

/// Why a `Ready` snapshot whose directory failed [`Expect::of_snapshot`]
/// (live `(id, fsid)`) is abnormal.
fn unproven_snapshot(rec: &SnapshotRecord, id: crate::confine::InodeId, fsid: u64) -> String {
    if !id.matches_persistent(fsid, rec.identity, rec.fsid) {
        return "snapshot directory changed identity".to_owned();
    }
    match &rec.subvol_uuid {
        Some(want) => format!(
            "snapshot {} subvolume UUID is not the recorded {want} (a replacement subvolume)",
            rec.id
        ),
        None => format!(
            "snapshot {} is a btrfs subvolume recorded without a subvolume UUID; its identity \
             cannot be proven and the UUID is never backfilled — it is neither restored from \
             nor deleted",
            rec.id
        ),
    }
}

/// Re-applies the qgroup limit and records whether it is enforced *now*
/// (an advisory restart clears `quota_enforced`). Returns an abnormal
/// reason when the limit could not be applied.
///
/// `fd` is the pinned volume directory the caller just verified (full
/// persistent identity + subvolume UUID): the limit is applied through
/// `/proc/<pid>/fd/<n>` of exactly that fd, never by re-resolving
/// `rec.path`.
fn reapply_quota(
    inner: &Inner,
    report: &mut RecoveryReport,
    rec: &mut VolumeRecord,
    dirty: &mut bool,
    fd: BorrowedFd<'_>,
) -> Option<String> {
    if rec.capacity_bytes == 0
        || (!rec.subvolume && (!inner.storage.uses_xfs() || rec.origin.is_adopted()))
    {
        return None;
    }
    let (enforced, reason) =
        match inner
            .storage
            .set_quota(fd, rec.subvolume, Some(rec.capacity_bytes))
        {
            Ok(enforced) => (enforced, None),
            Err(e) => (
                false,
                Some(format!("re-applying the qgroup limit failed: {e}")),
            ),
        };
    if enforced {
        report.quotas_reapplied.push(rec.id.clone());
    }
    if enforced != rec.quota_enforced {
        rec.quota_enforced = enforced;
        *dirty = true;
    }
    reason
}

fn recover_snapshot(
    inner: &Inner,
    report: &mut RecoveryReport,
    file: &Path,
    mut rec: SnapshotRecord,
) -> Result<(), Status> {
    if let Some(why) = invalid_snapshot(inner, file, &rec) {
        return quarantine(inner, report, file, why);
    }
    match rec.phase {
        Phase::Creating | Phase::Deleting => {
            match delete_snapshot_data(inner, &rec) {
                Ok(()) => {
                    inner.store.remove_snapshot(&rec.id)?;
                    if rec.phase == Phase::Creating {
                        report.rolled_back_snapshots.push(rec.id);
                    } else {
                        report.completed_snapshot_deletes.push(rec.id);
                    }
                }
                Err(e) => {
                    report
                        .pending_cleanups
                        .push((rec.id.clone(), e.message().to_owned()));
                    inner.tables().snapshots.insert(rec.id.clone(), rec);
                }
            }
            Ok(())
        }
        Phase::Ready => {
            if rec.owns_storage() {
                // One pinned fd: `(fsid, ino)` *and* the recorded subvolume
                // UUID are verified on it before anything is refreshed. A
                // replacement subvolume (same root object id after a
                // remount) or a legacy subvolume snapshot without a UUID is
                // flagged abnormal and never refreshed or backfilled; the
                // same `Expect` check refuses restoring from / deleting it.
                let live = inner.root.open_abs(&rec.path).and_then(|(_, fd)| {
                    let (id, fsid) = crate::confine::identity_of_fd(fd.as_fd())?;
                    let proven = Expect::of_snapshot(&rec).matches(&inner.storage, fd.as_fd());
                    Ok((id, fsid, proven))
                });
                let abnormal = match live {
                    Ok((id, fsid, Ok(true))) => {
                        let fsid = refreshed_fsid(rec.fsid, fsid);
                        if id != rec.identity || fsid != rec.fsid {
                            rec.identity = id;
                            rec.fsid = fsid;
                            inner.store.put_snapshot(&rec)?;
                            report.identities_refreshed.push(rec.id.clone());
                        }
                        None
                    }
                    Ok((id, fsid, Ok(false))) => Some(unproven_snapshot(&rec, id, fsid)),
                    Ok((_, _, Err(e))) | Err(e) => Some(e.message().to_owned()),
                };
                if let Some(why) = abnormal {
                    // Tracked by id, not only reported: `ListSnapshots`
                    // never calls it ready and an idempotent
                    // `CreateSnapshot` refuses it (restore refuses it too).
                    inner
                        .tables()
                        .abnormal_snapshots
                        .insert(rec.id.clone(), why.clone());
                    report.abnormal.push((rec.id.clone(), why));
                }
            }
            report.recovered_snapshots.push(rec.id.clone());
            inner.tables().snapshots.insert(rec.id.clone(), rec);
            Ok(())
        }
    }
}

/// Keeps every persisted publication that is still in place (the target
/// still resolves to its volume's current inode) and drops only those
/// *proven* gone: the target is definitively not a mount point at all
/// (missing, a plain directory, a dangling / foreign symlink)
/// ([`TargetMountState::NotMounted`]). An inconclusive inspection
/// (`EACCES`, `EPERM`, transient I/O) never discards the deletion guard:
/// the record stays live (so `DeleteVolume` keeps refusing) and is
/// reported. Neither does a **foreign mount** at the target
/// ([`TargetMountState::ForeignMount`]): it may be stacked over a live
/// lower mount of this volume that cannot be seen through it, so the
/// record is kept (reported as inconclusive) until the foreign mount is
/// gone and `NodeUnpublishVolume` proves the target unmounted.
///
/// The target is never resolved by pathname: its parent is pinned beneath
/// the allowed target root **without crossing a mount point**
/// ([`Inner::teardown_target_of`]) and the final component inspected relative
/// to that fd. A foreign mount covering the parent or any other ancestor
/// (where a path lookup would see the target "missing" or as a plain
/// directory of the covering filesystem while the original bind mount is
/// still attached underneath) is inconclusive too: the record is kept.
///
/// Before the reopened target root is trusted at all — in particular
/// before "missing" is accepted as "gone" — it must be proven to be the
/// root the publication was made under (directory, btrfs subvolume and,
/// within one boot, mount identity: [`Inner::recorded_target_of`]). A
/// foreign mount covering the target root *itself*, or a legacy record
/// without a root identity, is inconclusive: the record is kept. A
/// retained record whose root was proven across a reboot is rewritten with
/// the live root identity (this boot's mount id).
///
/// The target's **parent directory** is proven the same way against the
/// recorded parent identity: if the original parent was renamed away
/// (with the bind mount still attached inside it) the path either no
/// longer exists or names a fresh directory, and the target looks missing.
/// For a complete bind-mount publication (`!symlink` and
/// `requested_target_paths_complete`) whose target root is proven and whose
/// parent is missing (`ENOENT`) or replaced by an empty/missing-target
/// directory, `/proc/self/mountinfo` is checked: only when zero unaccounted
/// mounts of the volume remain anywhere in the mount namespace is the record
/// dropped as stale. A live mount anywhere (including in a renamed parent),
/// a symlink publication, a legacy record, or any unreadable/malformed
/// `mountinfo` stays inconclusive and keeps the record.
///
/// Every **retained** record — in place, foreign-covered or inconclusive
/// alike — is rewritten with its volume's start-up verified identity
/// (`st_dev` refreshed after a reboot / remount) and recorded subvolume
/// UUID, so a later teardown never matches a stale `(st_dev, st_ino)` that
/// another btrfs subvolume reproduces.
fn recover_publications(inner: &Inner, report: &mut RecoveryReport) -> Result<(), Status> {
    let persisted = inner.store.load_publications()?;
    let mut changed = false;
    for mut p in persisted.iter().cloned() {
        let vol = inner.tables().volumes.get(&p.volume_id).cloned();
        // The volume's current (start-up refreshed) inode; the recorded
        // one when the volume record is gone.
        let expected = vol.as_ref().map_or(p.identity, |v| v.identity);
        let (state, root) = match publication_state(inner, &p, expected, &persisted) {
            Ok((state, root)) => (Ok(state), root),
            Err(why) => (Err(why), None),
        };
        let retained = !matches!(state, Ok(TargetMountState::NotMounted));
        if let (Some(v), true) = (&vol, retained) {
            changed |= refresh_publication(&mut p, v);
        }
        if let (Some((root, parent)), true) = (root, retained) {
            if p.target_root_identity.as_ref() != Some(&root) {
                p.target_root_identity = Some(root);
                changed = true;
            }
            if p.target_parent_identity.as_ref() != Some(&parent) {
                p.target_parent_identity = Some(parent);
                changed = true;
            }
        }
        match state {
            Err(why) => {
                report
                    .inconclusive_publications
                    .push((p.target.clone(), why));
                inner.tables().publications.insert(p.target.clone(), p);
            }
            Ok(TargetMountState::ForeignMount { identity }) => {
                report.inconclusive_publications.push((
                    p.target.clone(),
                    format!(
                        "a foreign mount ({identity:?}) covers the target; a lower mount of \
                         volume {} cannot be ruled out, so the publication is kept",
                        p.volume_id
                    ),
                ));
                inner.tables().publications.insert(p.target.clone(), p);
            }
            Ok(TargetMountState::Ours) => {
                report.publications.push(p.target.clone());
                inner.tables().publications.insert(p.target.clone(), p);
            }
            Ok(TargetMountState::NotMounted) => {
                changed = true;
                report.stale_publications.push(p.target);
            }
        }
    }
    if changed {
        inner.persist_publications()?;
    }
    Ok(())
}

/// Live `(target root, target parent)` identities of a recorded target,
/// both proven to be the recorded ones.
type ProvenTarget = (
    crate::confine::TargetRootIdentity,
    crate::confine::TargetRootIdentity,
);

/// Classifies a recorded publication target (`Err`: inconclusive, why),
/// with the live target-root and target-parent identities once both were
/// proven to be the recorded ones. When a complete bind-mount publication's
/// parent is missing or replaced beneath a proven target root, consults
/// `/proc/self/mountinfo` (fail-closed) before concluding
/// [`TargetMountState::NotMounted`].
fn publication_state(
    inner: &Inner,
    p: &crate::state::PublicationRecord,
    expected: crate::confine::InodeId,
    persisted: &[crate::state::PublicationRecord],
) -> Result<(TargetMountState, Option<ProvenTarget>), String> {
    let Some(raw) = p.target.to_str() else {
        return Err(format!("{} is not UTF-8", p.target.display()));
    };
    match inner
        .teardown_target_of("publication target", raw, p)
        .map_err(|e| e.message().to_owned())?
    {
        crate::mountinfo::TeardownTarget::Proven(t) => crate::publish::target_state(&t, expected)
            .map(|state| (state, Some((t.root_identity, t.parent_identity))))
            .map_err(|e| e.message().to_owned()),
        crate::mountinfo::TeardownTarget::UnprovenParent(u) => {
            crate::mountinfo::verify_unproven_parent_detached_for_recovery(
                inner,
                "publication target",
                raw,
                &u,
                p,
                expected,
                persisted,
            )
            .map(|()| (TargetMountState::NotMounted, None))
            .map_err(|e| e.message().to_owned())
        }
    }
}

/// Carries the volume's verified identity and recorded subvolume UUID onto
/// a retained publication record; `true` when it changed. A recorded UUID
/// is never cleared.
fn refresh_publication(p: &mut crate::state::PublicationRecord, v: &VolumeRecord) -> bool {
    let mut changed = false;
    if p.identity != v.identity {
        p.identity = v.identity;
        changed = true;
    }
    if v.subvol_uuid.is_some() && p.subvol_uuid != v.subvol_uuid {
        p.subvol_uuid.clone_from(&v.subvol_uuid);
        changed = true;
    }
    changed
}

fn orphans(inner: &Inner) -> Vec<PathBuf> {
    // Collect under one short-lived guard: never hold `tables()` across
    // another `tables()` call (std mutexes are not re-entrant).
    let known: BTreeSet<PathBuf> = {
        let t = inner.tables();
        t.volumes
            .values()
            .map(|v| v.path.clone())
            .chain(t.snapshots.values().map(|s| s.path.clone()))
            // A pending staged intent's staging directory is accounted for.
            .chain(
                t.volumes
                    .values()
                    .filter_map(|v| v.staging.as_ref().map(|st| inner.volumes_dir.join(st))),
            )
            .chain(
                t.snapshots
                    .values()
                    .filter_map(|s| s.staging.as_ref().map(|st| inner.snapshots_dir.join(st))),
            )
            .collect()
    };
    let mut out = Vec::new();
    for dir in [&inner.volumes_dir, &inner.snapshots_dir] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut found: Vec<PathBuf> = rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| !known.contains(p))
                .collect();
            found.sort();
            out.extend(found);
        }
    }
    out
}
