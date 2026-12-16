//! CSI v1 Identity + Node services of [`LocalDriver`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use rk_csi_node::csi::{
    AccessModeKind, GetPluginCapabilitiesResponse, GetPluginInfoResponse, NodeExpandVolumeRequest,
    NodeExpandVolumeResponse, NodeGetCapabilitiesResponse, NodeGetInfoResponse,
    NodeGetVolumeStatsRequest, NodeGetVolumeStatsResponse, NodePublishVolumeRequest,
    NodePublishVolumeResponse, NodeRpcType, NodeServiceCapability, NodeStageVolumeRequest,
    NodeStageVolumeResponse, NodeUnpublishVolumeRequest, NodeUnpublishVolumeResponse,
    NodeUnstageVolumeRequest, NodeUnstageVolumeResponse, PluginCapability, PluginCapabilityType,
    PluginCapabilityVolumeExpansion, PluginServiceType, ProbeResponse, UsageUnit, VolumeCapability,
    VolumeCondition, VolumeExpansionType, VolumeUsage,
};
use rk_csi_node::{Code, Status};

use crate::confine::{ConfinedRoot, InodeId, TargetRootIdentity, overlaps, real_path};
use crate::controller::{capability_error, capacity_of};
use crate::driver::{Inner, LocalDriver};
use crate::error;
use crate::publish::{AtTarget, Owned, PublishMode, Target, inspect, publish, unpublish};
use crate::state::{PublicationKind, PublicationRecord, VolumeRecord};
use crate::storage::fs_capacity;

fn require(what: &str, v: &str) -> Result<(), Status> {
    if v.is_empty() {
        Err(error::invalid(format!("{what} is required")))
    } else {
        Ok(())
    }
}

fn require_cap(cap: Option<&VolumeCapability>) -> Result<(), Status> {
    let cap = cap.ok_or_else(|| error::invalid("volume_capability is required"))?;
    match capability_error(cap) {
        Some(why) => Err(error::invalid(why)),
        None => Ok(()),
    }
}

/// CSI `NodePublishVolume`: a `SINGLE_NODE_SINGLE_WRITER` volume
/// (`ReadWriteOncePod`) is published at one target path at most; a second
/// target is `FAILED_PRECONDITION` (a retry at the same target stays
/// idempotent). Runs under the volume's operation lock, so two concurrent
/// publishes of the volume cannot both pass it.
fn single_writer_elsewhere(
    cap: Option<&VolumeCapability>,
    publications: &BTreeMap<PathBuf, PublicationRecord>,
    volume_id: &str,
    target: &Path,
) -> Result<(), Status> {
    let mode = cap.and_then(|c| c.access_mode.as_ref()).map(|m| m.mode);
    if mode != Some(AccessModeKind::SingleNodeSingleWriter.as_i32()) {
        return Ok(());
    }
    match publications.iter().find(|(at, p)| {
        p.volume_id == volume_id && p.kind == PublicationKind::Publish && at.as_path() != target
    }) {
        None => Ok(()),
        Some((at, _)) => Err(error::status(
            Code::FailedPrecondition,
            format!(
                "volume {volume_id} has access mode SINGLE_NODE_SINGLE_WRITER and is already \
                 published at {}",
                at.display()
            ),
        )),
    }
}

fn i64_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn vol_key(id: &str) -> String {
    format!("vol:{id}")
}

fn node_key(t: &Target) -> String {
    format!("node:{}", t.path().display())
}

/// Lock key of the normalized CSI request path (its own `req:` namespace,
/// never colliding with a `vol:` / `node:` key).
fn req_key(t: &Target) -> String {
    format!("req:{}", t.requested.display())
}

/// The operation-lock keys of a stage / unstage / publish / unpublish of
/// `volume_id` at `t`: the volume, the canonical target **and** the
/// normalized request path, sorted and deduplicated (one deterministic
/// all-or-nothing set). Across a retargeted symlinked target root, two
/// requests for different volumes at the same request path resolve to
/// different canonical targets; the request-path key serializes them, so
/// the second one sees the first one's record (Astra R11 P1-4).
fn op_keys(volume_id: &str, t: &Target) -> Vec<String> {
    let mut keys = vec![vol_key(volume_id), node_key(t), req_key(t)];
    keys.sort_unstable();
    keys.dedup();
    keys
}

impl Inner {
    /// Confines a CO stage / publish path: absolute, no `.` / `..`, UTF-8,
    /// beneath one of the allowed target roots (configured or canonical
    /// spelling), not overlapping the driver's storage or a local-path
    /// root; its parent directory is pinned beneath that root without
    /// crossing a mount point (`RESOLVE_NO_XDEV`), so a target can never
    /// be created inside another volume's (bind-mounted) publication.
    pub(crate) fn target(&self, what: &str, raw: &str) -> Result<Target, Status> {
        self.resolve_target(what, raw, Resolve::Fresh)
    }

    /// [`Self::target`] for a `NodePublishVolume` target, which may be the
    /// retry of a recorded publication: when a publication is recorded at
    /// the path, its target root and parent directory are proven exactly
    /// as for [`Self::recorded_target`] (a missing or replaced parent fails
    /// `FAILED_PRECONDITION` and keeps the record); otherwise as
    /// [`Self::target`].
    pub(crate) fn publish_target(
        &self,
        what: &str,
        raw: &str,
        want: Want<'_>,
    ) -> Result<Target, Status> {
        self.resolve_target(what, raw, Resolve::Retry(want))
    }

    /// [`Self::target`] for tearing down (or re-verifying) a **recorded**
    /// publication: when the parent cannot be reached without crossing a
    /// mount point — a foreign mount covers the parent or another ancestor
    /// of the target, so the original publication may still be attached
    /// underneath, unobservable by path — this fails with
    /// `FAILED_PRECONDITION` (inconclusive) instead of `PERMISSION_DENIED`:
    /// the caller keeps the publication record and with it the
    /// `DeleteVolume` guard. A missing ancestor (`ENOENT` without any
    /// crossing) stays `NOT_FOUND`.
    ///
    /// Before anything beneath the reopened target root is trusted, the
    /// root itself must be proven to be the one the publication recorded at
    /// this path was made under ([`verify_target_root`]): a foreign
    /// mount covering the configured root *itself* (where `NO_XDEV` lookups
    /// start inside the covering mount, so the target looks missing or
    /// empty) fails `FAILED_PRECONDITION` and the record is kept.
    ///
    /// When a publication is recorded at this path, its target's **parent
    /// directory** must likewise be proven ([`verify_target_parent`]): a
    /// parent that was renamed away (and possibly replaced by a fresh
    /// directory at the same path) still holds the bind mount, while the
    /// target looks missing at the original path. A missing parent
    /// (`ENOENT`), a different one, or a record without a parent identity
    /// fails `FAILED_PRECONDITION` (never `NOT_FOUND`), so the record is
    /// kept. Without a record, a missing ancestor stays `NOT_FOUND`.
    ///
    /// The record is looked up by the canonical path, the request path,
    /// and its persisted [`PublicationRecord::requested_target_paths`]
    /// ([`Self::recorded_at`], `want`'s own record first) — but only after
    /// [`Self::check_request_conflicts`] found no record of `want`'s volume
    /// and kind that the request path names at another canonical target:
    /// beneath a symlinked target root that was retargeted since, the
    /// request path resolves elsewhere and this fails
    /// `FAILED_PRECONDITION` with the record kept, even when a record
    /// (e.g. a second live publication of the volume) sits at the new
    /// canonical target.
    pub(crate) fn recorded_target(
        &self,
        what: &str,
        raw: &str,
        want: Want<'_>,
    ) -> Result<Target, Status> {
        self.resolve_target(what, raw, Resolve::Recorded(want))
    }

    /// [`Self::recorded_target`] for the publication `p` (recovery: the
    /// persisted records are not in the in-memory table yet).
    pub(crate) fn recorded_target_of(
        &self,
        what: &str,
        raw: &str,
        p: &PublicationRecord,
    ) -> Result<Target, Status> {
        self.resolve_target(what, raw, Resolve::RecordedOf(p))
    }

    /// The publication record a request for `requested` (resolving to the
    /// canonical `keys[..]`) refers to: keyed by one of `keys`, or carrying
    /// `requested` among its [`PublicationRecord::requested_target_paths`]
    /// (its canonical target moved with a retargeted symlinked root).
    /// `want`'s own record (volume + kind) wins over another one. Callers
    /// run [`Self::check_request_conflicts`] first.
    pub(crate) fn recorded_at(
        &self,
        keys: &[&Path],
        requested: &Path,
        want: Want<'_>,
    ) -> Option<PublicationRecord> {
        let tables = self.tables();
        let candidates = || {
            keys.iter()
                .filter_map(|k| tables.publications.get(*k))
                .chain(
                    tables
                        .publications
                        .values()
                        .filter(|r| r.requested_target_paths.contains(requested)),
                )
        };
        candidates()
            .find(|r| r.volume_id == want.volume_id && r.kind == want.kind)
            .or_else(|| candidates().next())
            .cloned()
    }

    /// Fails `FAILED_PRECONDITION` — before any record is accepted by its
    /// canonical key — when a request for `requested` (confined as `rel`
    /// beneath its configured allowed target root, resolving to the
    /// canonical `canonical` now) may name a publication recorded at
    /// another canonical target (the symlinked target root was retargeted;
    /// that publication may still be attached there):
    ///
    /// * a record carrying `requested` among its accepted request aliases
    ///   (Astra R11 P1-1 / P1-2): a record keyed by `canonical` — even a
    ///   second live publication of the same volume — is not the one the
    ///   request named, so it is never torn down or retried in its place;
    /// * a legacy record (not
    ///   [`PublicationRecord::requested_target_paths_complete`] — even after
    ///   a retry backfilled aliases, Astra R12 P1) whose canonical target
    ///   has the same final component as `rel` (a whole component; Astra
    ///   R11 P1-3): its association with the request path cannot be
    ///   resolved. Only the leaf is compared — a retargeted *intermediate*
    ///   directory symlink (`link/pod/mount`: `old/pod/mount` then
    ///   `new/pod/mount`) changes every other component (Astra R13 P1).
    ///
    /// Teardown (`any_volume == false`) considers `want`'s volume and kind
    /// only; a stage / publish (`true`) considers every record, so one CSI
    /// request path never ends up published for two volumes.
    fn check_request_conflicts(
        &self,
        what: &str,
        canonical: &Path,
        requested: &Path,
        rel: &Path,
        want: Want<'_>,
        any_volume: bool,
    ) -> Result<(), Status> {
        let tables = self.tables();
        let mut elsewhere = tables.publications.values().filter(|r| {
            r.target != canonical
                && (any_volume || (r.volume_id == want.volume_id && r.kind == want.kind))
        });
        let raw = requested.to_string_lossy();
        if let Some(r) = elsewhere
            .clone()
            .find(|r| r.requested_target_paths.contains(requested))
        {
            return Err(moved_target(what, &raw, &r.target, canonical));
        }
        if let Some(r) = elsewhere.find(|r| {
            !r.requested_target_paths_complete
                && !rel.as_os_str().is_empty()
                && rel
                    .file_name()
                    .is_some_and(|leaf| r.target.file_name() == Some(leaf))
        }) {
            return Err(unresolved_legacy(what, &raw, &r.target, canonical));
        }
        Ok(())
    }

    /// [`Self::recorded_at`] under the operation lock, after
    /// [`Self::check_request_conflicts`] against the canonical target `t`
    /// resolved to: the record `t` was resolved against is looked up by its
    /// persisted key first, so it is never lost between resolution and the
    /// locked re-check.
    fn recorded_for(
        &self,
        t: &Target,
        want: Want<'_>,
        any_volume: bool,
    ) -> Result<Option<PublicationRecord>, Status> {
        self.check_request_conflicts(
            "target",
            t.path(),
            &t.requested,
            &t.requested_rel,
            want,
            any_volume,
        )?;
        let mut keys = Vec::with_capacity(2);
        keys.extend(t.record_key.as_deref());
        keys.push(t.path());
        Ok(self.recorded_at(&keys, &t.requested, want))
    }

    fn resolve_target(&self, what: &str, raw: &str, mode: Resolve<'_>) -> Result<Target, Status> {
        require(what, raw)?;
        let p = Path::new(raw);
        // Checked on the raw string: `Path::components` silently drops
        // `.` and repeated separators.
        let normalized = raw.strip_prefix('/').is_some_and(|rest| {
            rest.split('/')
                .all(|c| !c.is_empty() && c != "." && c != "..")
        });
        if !normalized {
            return Err(error::invalid(format!(
                "{what} {raw:?} must be a normalized absolute path (no '.', '..', '//' or trailing '/')"
            )));
        }
        for configured in &self.config.allowed_target_roots {
            let Ok(root) = ConfinedRoot::open(configured, false) else {
                continue;
            };
            let rel = p
                .strip_prefix(configured)
                .ok()
                .or_else(|| p.strip_prefix(root.path()).ok())
                .and_then(Path::to_str)
                .filter(|r| !r.is_empty());
            let Some(rel) = rel else {
                continue;
            };
            let root_identity = live_root_identity(&root);
            let lexical = root.path().join(rel);
            // Publish / stage retries check every volume's records,
            // teardown `want`'s own ([`Self::check_request_conflicts`]).
            let scope = match mode {
                Resolve::Retry(want) => Some((want, true)),
                Resolve::Recorded(want) => Some((want, false)),
                Resolve::Fresh | Resolve::RecordedOf(_) => None,
            };
            let conflicts = |canonical: &Path| {
                scope.map_or(Ok(()), |(want, any_volume)| {
                    self.check_request_conflicts(
                        what,
                        canonical,
                        p,
                        Path::new(rel),
                        want,
                        any_volume,
                    )
                })
            };
            let (recorded, record) = match mode {
                Resolve::Fresh => (false, None),
                Resolve::RecordedOf(record) => (true, Some(record.clone())),
                Resolve::Retry(want) | Resolve::Recorded(want) => {
                    let record = self.recorded_at(&[lexical.as_path(), p], p, want);
                    (
                        matches!(mode, Resolve::Recorded(_)) || record.is_some(),
                        record,
                    )
                }
            };
            if let Some(record) = &record {
                verify_target_root(what, raw, record, root_identity.as_ref())?;
            }
            let root_identity = root_identity?;
            let (parent, name) = open_target_parent(&root, rel).map_err(|e| {
                // Unresolvable target: a request path naming a publication
                // recorded elsewhere still fails closed (never `NOT_FOUND`,
                // which unstage takes for "already gone").
                if let Err(conflict) = conflicts(&lexical) {
                    conflict
                } else if recorded && e.is_escape() {
                    covered_ancestor(what, raw, &e)
                } else if record.is_some() && e.errno() == Some(rk_mount::Errno::NOENT) {
                    missing_parent(what, raw, &e)
                } else {
                    error::mount(
                        &format!(
                            "open the parent of {rel} beneath {} without crossing a mount point",
                            root.path().display()
                        ),
                        &e,
                    )
                }
            })?;
            let parent_identity = TargetRootIdentity::of_fd(parent.as_fd());
            if let Some(record) = &record {
                verify_target_parent(what, raw, record, parent_identity.as_ref())?;
            }
            let parent_identity = parent_identity?;
            let path = real_path(parent.as_fd())?.join(name);
            let foreign = overlaps(&path, self.root.path())
                || self
                    .local_path_roots
                    .iter()
                    .any(|r| overlaps(&path, r.path()));
            if foreign || !path.starts_with(root.path()) {
                return Err(error::status(
                    Code::PermissionDenied,
                    format!("{what} {raw:?} overlaps the driver's storage or a local-path root"),
                ));
            }
            // Checked against the canonical path before any record found by
            // it is accepted.
            conflicts(&path)?;
            if let Some(record) = &record {
                verify_same_target(what, raw, record, &path)?;
            }
            return Ok(Target {
                parent,
                name: name.to_owned(),
                path,
                root_identity,
                parent_identity,
                requested: p.to_path_buf(),
                requested_rel: PathBuf::from(rel),
                record_key: record.map(|r| r.target),
            });
        }
        Err(error::status(
            Code::PermissionDenied,
            format!(
                "{what} {raw:?} is outside the allowed target roots {:?}",
                self.config.allowed_target_roots
            ),
        ))
    }

    /// The record of publishing `rec` at `t`. Every request alias the
    /// `previous` record (an idempotent retry, proven against its root and
    /// parent) was accepted under is kept and `t`'s request path added: a
    /// retry under another spelling (e.g. the canonical path) never drops
    /// the original request path, and a proven retry of a legacy record
    /// backfills its first alias (Astra R11 P1-2 / P1-3). Only a brand-new
    /// record is [`PublicationRecord::requested_target_paths_complete`]; a
    /// retry keeps `previous`'s flag, so a legacy record never becomes
    /// complete by a backfill (Astra R12 P1).
    fn record_for(
        &self,
        rec: &VolumeRecord,
        t: &Target,
        kind: PublicationKind,
        readonly: bool,
        previous: Option<&PublicationRecord>,
    ) -> PublicationRecord {
        let mut requested_target_paths =
            previous.map_or_else(BTreeSet::new, |p| p.requested_target_paths.clone());
        requested_target_paths.insert(t.requested.clone());
        PublicationRecord {
            volume_id: rec.id.clone(),
            target: t.path().to_path_buf(),
            kind,
            readonly,
            symlink: self.publish_mode.resolve() == PublishMode::Symlink,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: rec.subvol_uuid.clone(),
            target_root_identity: Some(t.root_identity.clone()),
            target_parent_identity: Some(t.parent_identity.clone()),
            requested_target_paths,
            requested_target_paths_complete: previous
                .is_none_or(|p| p.requested_target_paths_complete),
        }
    }

    /// Publishes `rec` at `t`, **intent first**: the ownership record (the
    /// deletion guard `DeleteVolume` consults, and the proof teardown
    /// checks) is persisted *before* the bind mount / symlink is created,
    /// so a crash anywhere between creating the publication and returning
    /// always leaves the guard on disk (recovery drops a record whose
    /// publication never materialized).
    ///
    /// On an idempotent retry the existing record is never removed — not
    /// when re-persisting it fails, not when the retried publish fails —
    /// because the publication it guards may be live. A record created by
    /// this call is withdrawn only when nothing was published: persisting
    /// it failed (the publication was not attempted), or the publish failed
    /// and the target holds no publication of this volume.
    fn publish_recorded(
        &self,
        rec: &VolumeRecord,
        t: &Target,
        kind: PublicationKind,
        readonly: bool,
    ) -> Result<(), Status> {
        let want = Want {
            volume_id: &rec.id,
            kind,
        };
        let previous = self.recorded_for(t, want, true)?;
        if let Some(other) = &previous {
            // Re-proven under the operation lock: a record found by the
            // request path whose canonical target differs (the symlinked
            // target root moved) fails closed.
            verify_same_target("target", &t.requested.to_string_lossy(), other, t.path())?;
            if other.volume_id != rec.id || other.kind != kind {
                return Err(error::status(
                    Code::AlreadyExists,
                    format!(
                        "{} is already used by volume {} ({:?})",
                        t.path().display(),
                        other.volume_id,
                        other.kind
                    ),
                ));
            }
            // A retry must see the very root the earlier publication was
            // made under: over a covering mount it would publish a second
            // copy and overwrite the only record of the hidden first one.
            verify_target_root(
                "target",
                &t.path().to_string_lossy(),
                other,
                Ok(&t.root_identity),
            )?;
            // ... and in the very parent directory: in a replacement of a
            // renamed-away parent it would publish a second copy and
            // overwrite the only record of the first one.
            verify_target_parent(
                "target",
                &t.path().to_string_lossy(),
                other,
                Ok(&t.parent_identity),
            )?;
        }
        // Full identity (live pair + persistent fsid / subvolume UUID on the
        // opened fd) and no abnormal flag, before anything is recorded.
        let fd = self.open_volume_for_use(rec)?;
        // PR52-A2-08-R4-01: never weaken a recorded writable publication to
        // `readonly = true` before `publish` validates and succeeds (nor leave
        // it weakened if a conflicting retry fails or crashes mid-call).
        let effective_readonly = previous
            .as_ref()
            .map_or(readonly, |prev| prev.readonly && readonly);
        let record = self.record_for(rec, t, kind, effective_readonly, previous.as_ref());
        if let Err(e) = self.add_publication(record.clone()) {
            let mut tables = self.tables();
            match &previous {
                // Retry: the earlier record keeps guarding the (possibly
                // live) publication.
                Some(prev) => {
                    tables
                        .publications
                        .insert(prev.target.clone(), prev.clone());
                }
                // Fresh: nothing was published yet.
                None => {
                    tables.publications.remove(t.path());
                }
            }
            return Err(e);
        }
        match publish(self.publish_mode, &fd, &rec.path, rec.identity, t, readonly) {
            Ok(_created) => Ok(()),
            Err(e) => {
                if let Some(prev) = &previous {
                    // Restore the exact prior record when a conflicting retry
                    // (e.g. readonly=true over a live writable target) fails.
                    self.tables()
                        .publications
                        .insert(prev.target.clone(), prev.clone());
                    drop(self.persist_publications());
                } else if !holds_publication_of(t, &record) {
                    // Best effort: a record left on disk by a failed
                    // persist is dropped as stale by recovery.
                    self.tables().publications.remove(t.path());
                    drop(self.persist_publications());
                }
                Err(e)
            }
        }
    }

    /// Tears down the publication recorded at `t` if it belongs to
    /// `volume_id` (`kind`); anything else at `t` is left alone.
    fn unpublish_recorded(
        &self,
        volume_id: &str,
        t: &Target,
        kind: PublicationKind,
    ) -> Result<(), Status> {
        let recorded = self.recorded_for(t, Want { volume_id, kind }, false)?;
        if let Some(p) = &recorded {
            verify_same_target("target", &t.requested.to_string_lossy(), p, t.path())?;
        }
        match recorded {
            Some(p) if p.volume_id == volume_id && p.kind == kind => {
                // Re-proven under the operation lock: the root identity was
                // read when `t` was resolved.
                verify_target_root(
                    "target",
                    &t.path().to_string_lossy(),
                    &p,
                    Ok(&t.root_identity),
                )?;
                verify_target_parent(
                    "target",
                    &t.path().to_string_lossy(),
                    &p,
                    Ok(&t.parent_identity),
                )?;
                unpublish(t, owned(&p), kind == PublicationKind::Stage, &|fd| {
                    self.storage.subvolume_root_uuid(fd)
                })?;
                self.remove_publication(t.path())
            }
            // Another volume (or role) owns the target now: `volume_id` is
            // not published here, so there is nothing to tear down.
            Some(_) => Ok(()),
            None => {
                let known = self.tables().volumes.contains_key(volume_id);
                if !known && inspect(t)? == AtTarget::Missing {
                    return Err(error::not_found(format!(
                        "volume {volume_id} does not exist"
                    )));
                }
                Ok(())
            }
        }
    }
}

/// The publication a stage / publish request is about: its record is
/// preferred when several match a target ([`Inner::recorded_at`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Want<'a> {
    pub(crate) volume_id: &'a str,
    pub(crate) kind: PublicationKind,
}

/// How a target is resolved.
#[derive(Clone, Copy, Debug)]
enum Resolve<'a> {
    /// A new stage / publish target.
    Fresh,
    /// A publish target that may already hold a recorded publication
    /// (verified like [`Self::Recorded`] when it does).
    Retry(Want<'a>),
    /// Teardown of a recorded publication (looked up in the in-memory
    /// table).
    Recorded(Want<'a>),
    /// Re-verification of the publication `p` (recovery).
    RecordedOf(&'a PublicationRecord),
}

/// Fails `FAILED_PRECONDITION` — the record is kept, `DeleteVolume` stays
/// blocked — when the publication `p` found for a request is recorded at a
/// canonical target other than the one the request resolves to now
/// (`live`): the symlinked allowed target root was retargeted, and the
/// original publication may still be attached at `p.target`.
fn verify_same_target(
    what: &str,
    raw: &str,
    p: &PublicationRecord,
    live: &Path,
) -> Result<(), Status> {
    if p.target == live {
        return Ok(());
    }
    Err(moved_target(what, raw, &p.target, live))
}

#[cold]
#[inline(never)]
fn unresolved_legacy(what: &str, raw: &str, recorded: &Path, live: &Path) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "{what} {raw:?} now resolves to {} but a legacy publication record (written before \
             request paths were recorded) at {} has the same target name (the allowed target root \
             or a directory beneath it may have been retargeted); its association with this \
             request path cannot be resolved and it may still be attached there, so the \
             publication record is kept (DeleteVolume stays blocked)",
            live.display(),
            recorded.display()
        ),
    )
}

#[cold]
#[inline(never)]
fn moved_target(what: &str, raw: &str, recorded: &Path, live: &Path) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "{what} {raw:?} now resolves to {} but its publication was recorded at {} (the \
             allowed target root was retargeted); the publication may still be attached there, \
             so the publication record is kept (DeleteVolume stays blocked)",
            live.display(),
            recorded.display()
        ),
    )
}

/// [`TargetRootIdentity`] of the reopened target root (unit tests can
/// script a foreign root, e.g. a mount covering it).
fn live_root_identity(root: &ConfinedRoot) -> Result<TargetRootIdentity, Status> {
    #[cfg(test)]
    if let Some(scripted) = crate::publish::fault::next_root_identity() {
        return Ok(scripted);
    }
    TargetRootIdentity::of_fd(root.fd())
}

/// Proves that the live target root (`live`) is the one the publication
/// `p` recorded. Fails `FAILED_PRECONDITION` — the caller keeps the record
/// and with it the `DeleteVolume` guard — when the live root cannot be
/// read, when `p` predates root identities (legacy record: nothing to
/// prove against), or when [`TargetRootIdentity::proves`] rejects it (a
/// foreign mount covers the root).
fn verify_target_root(
    what: &str,
    raw: &str,
    p: &PublicationRecord,
    live: Result<&TargetRootIdentity, &Status>,
) -> Result<(), Status> {
    let why = match (&p.target_root_identity, live) {
        (_, Err(e)) => format!("its identity cannot be read ({})", e.message()),
        (None, Ok(_)) => {
            "the publication record predates target-root identities (legacy record), so the \
             root cannot be proven"
                .to_owned()
        }
        (Some(recorded), Ok(live)) => match recorded.proves(live) {
            Ok(()) => return Ok(()),
            Err(why) => why,
        },
    };
    Err(uncovered_root(what, raw, &why))
}

#[cold]
#[inline(never)]
fn uncovered_root(what: &str, raw: &str, why: &str) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "{what} {raw:?}: the allowed target root is not provably the one this publication \
             was made under ({why}); a foreign mount may cover the target root itself with \
             the publication still attached underneath, so the publication record is kept \
             (DeleteVolume stays blocked)"
        ),
    )
}

/// Proves that the live parent directory of a recorded target (`live`) is
/// the one the publication `p` was made in. Fails `FAILED_PRECONDITION` —
/// the caller keeps the record and with it the `DeleteVolume` guard — when
/// the live parent cannot be read (including an unreadable mount id), when
/// `p` predates parent identities (legacy record), or when
/// [`TargetRootIdentity::proves`] rejects it: the original parent was
/// renamed away (a fresh directory now sits at its path) with the
/// publication possibly still attached inside it.
fn verify_target_parent(
    what: &str,
    raw: &str,
    p: &PublicationRecord,
    live: Result<&TargetRootIdentity, &Status>,
) -> Result<(), Status> {
    let why = match (&p.target_parent_identity, live) {
        (_, Err(e)) => format!("its identity cannot be read ({})", e.message()),
        (None, Ok(_)) => {
            "the publication record predates target-parent identities (legacy record), so the \
             parent cannot be proven"
                .to_owned()
        }
        (Some(recorded), Ok(live)) => match recorded.proves(live) {
            Ok(()) => return Ok(()),
            Err(why) => why,
        },
    };
    Err(unproven_parent(what, raw, &why))
}

#[cold]
#[inline(never)]
fn unproven_parent(what: &str, raw: &str, why: &str) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "{what} {raw:?}: the target's parent directory is not provably the one this \
             publication was made in ({why}); the original parent may have been renamed away \
             with the publication still attached inside it, so the publication record is kept \
             (DeleteVolume stays blocked)"
        ),
    )
}

#[cold]
#[inline(never)]
fn missing_parent(what: &str, raw: &str, e: &rk_mount::Error) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "{what} {raw:?}: the target's parent directory is missing ({e}); it may have been \
             renamed away with the publication still attached inside it, so the publication \
             record is kept (DeleteVolume stays blocked) until the original parent is back"
        ),
    )
}

/// [`ConfinedRoot::open_parent_no_xdev_raw`] (unit tests can script a
/// mount crossing on the way to the parent).
fn open_target_parent<'r>(
    root: &ConfinedRoot,
    rel: &'r str,
) -> Result<(std::os::fd::OwnedFd, &'r str), rk_mount::Error> {
    #[cfg(test)]
    if crate::publish::fault::next_parent_crossing() {
        return Err(rk_mount::Error::Escape {
            path: rel.to_owned(),
        });
    }
    root.open_parent_no_xdev_raw(rel)
}

#[cold]
#[inline(never)]
fn covered_ancestor(what: &str, raw: &str, e: &rk_mount::Error) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "{what} {raw:?}: an ancestor directory is covered by a foreign mount (or leads out of \
             the target root) ({e}); whether this driver's publication is still attached \
             underneath cannot be verified, so the publication record is kept (DeleteVolume \
             stays blocked) until the covering mount is removed"
        ),
    )
}

/// Whether `t` currently holds a publication of `p`'s volume inode (a bind
/// mount whose root is it, or `p`'s symlink resolving to it). Unknown
/// (inspection failed) counts as held: the record is kept.
fn holds_publication_of(t: &Target, p: &PublicationRecord) -> bool {
    match inspect(t) {
        Ok(AtTarget::Mount { identity, .. }) => identity == p.identity,
        Ok(AtTarget::Symlink { link, identity }) => {
            link == p.source || identity == Some(p.identity)
        }
        Ok(AtTarget::Missing | AtTarget::EmptyDir | AtTarget::Occupied) => false,
        Err(_unknown) => true,
    }
}

fn owned(p: &PublicationRecord) -> Owned<'_> {
    Owned {
        identity: p.identity,
        symlink_source: p.symlink.then_some(p.source.as_path()),
        subvol_uuid: p.subvol_uuid.as_deref(),
    }
}

impl LocalDriver {
    // ------------------------------------------------------------ identity

    /// `GetPluginInfo` (manifest: backend, quota and publish modes).
    #[must_use]
    pub fn get_plugin_info(&self) -> GetPluginInfoResponse {
        let mut manifest = BTreeMap::new();
        manifest.insert(
            "backend".to_owned(),
            self.backend_kind().as_str().to_owned(),
        );
        manifest.insert(
            "quota".to_owned(),
            if self.inner.storage.quota().is_enforced() {
                "enforced"
            } else {
                "advisory"
            }
            .to_owned(),
        );
        manifest.insert(
            "publish".to_owned(),
            self.publish_mode().as_str().to_owned(),
        );
        GetPluginInfoResponse {
            name: self.name().to_owned(),
            vendor_version: env!("CARGO_PKG_VERSION").to_owned(),
            manifest,
        }
    }

    /// `GetPluginCapabilities`: controller service, topology constraints,
    /// online expansion.
    #[must_use]
    pub fn get_plugin_capabilities(&self) -> GetPluginCapabilitiesResponse {
        GetPluginCapabilitiesResponse {
            capabilities: vec![
                PluginCapability::service(PluginServiceType::ControllerService),
                PluginCapability::service(PluginServiceType::VolumeAccessibilityConstraints),
                PluginCapability {
                    r#type: Some(PluginCapabilityType::VolumeExpansion(
                        PluginCapabilityVolumeExpansion {
                            r#type: VolumeExpansionType::Online.as_i32(),
                        },
                    )),
                },
            ],
        }
    }

    /// `Probe`: ready while the storage root is reachable.
    #[must_use]
    pub fn probe(&self) -> ProbeResponse {
        ProbeResponse {
            ready: Some(rk_csi_node::csi::BoolValue {
                value: fs_capacity(self.inner.root.path()).is_ok(),
            }),
        }
    }

    // ------------------------------------------------------------ node

    /// `NodeGetCapabilities`.
    #[must_use]
    pub fn node_get_capabilities(&self) -> NodeGetCapabilitiesResponse {
        let mut caps = Vec::new();
        if self.inner.config.stage_unstage {
            caps.push(NodeRpcType::StageUnstageVolume);
        }
        caps.extend([
            NodeRpcType::GetVolumeStats,
            NodeRpcType::ExpandVolume,
            NodeRpcType::VolumeCondition,
            NodeRpcType::SingleNodeMultiWriter,
        ]);
        NodeGetCapabilitiesResponse {
            capabilities: caps.into_iter().map(NodeServiceCapability::rpc).collect(),
        }
    }

    /// `NodeGetInfo`.
    #[must_use]
    pub fn node_get_info(&self) -> NodeGetInfoResponse {
        NodeGetInfoResponse {
            node_id: self.inner.config.node_id.clone(),
            max_volumes_per_node: self.inner.config.max_volumes_per_node,
            accessible_topology: Some(self.topology()),
        }
    }

    /// `NodeStageVolume`: publishes the volume directory (same inode) at
    /// the global staging path. Idempotent.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` (missing fields, unconfined path),
    /// `PERMISSION_DENIED` (path outside the allowed roots), `NOT_FOUND`,
    /// `ALREADY_EXISTS` (staging path holds another volume),
    /// `FAILED_PRECONDITION` (identity changed), `ABORTED`.
    pub fn node_stage_volume(
        &self,
        req: &NodeStageVolumeRequest,
    ) -> Result<NodeStageVolumeResponse, Status> {
        require("volume_id", &req.volume_id)?;
        require_cap(req.volume_capability.as_ref())?;
        let t = self.inner.publish_target(
            "staging_target_path",
            &req.staging_target_path,
            Want {
                volume_id: &req.volume_id,
                kind: PublicationKind::Stage,
            },
        )?;
        let _g = self.inner.begin(&op_keys(&req.volume_id, &t))?;
        let rec = self
            .inner
            .resolve_volume(&req.volume_id, &req.volume_context)?;
        Inner::require_adopted_ownership_handoff(&rec, &req.volume_context)?;
        self.inner
            .publish_recorded(&rec, &t, PublicationKind::Stage, false)?;
        Ok(NodeStageVolumeResponse {})
    }

    /// `NodeUnstageVolume`: idempotent; only removes this volume's own
    /// staging publication.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `PERMISSION_DENIED`, `FAILED_PRECONDITION` (as
    /// for `NodeUnpublishVolume`: the staging record is kept), `ABORTED`,
    /// unmount failures.
    pub fn node_unstage_volume(
        &self,
        req: &NodeUnstageVolumeRequest,
    ) -> Result<NodeUnstageVolumeResponse, Status> {
        require("volume_id", &req.volume_id)?;
        let t = self.inner.recorded_target(
            "staging_target_path",
            &req.staging_target_path,
            Want {
                volume_id: &req.volume_id,
                kind: PublicationKind::Stage,
            },
        )?;
        let _g = self.inner.begin(&op_keys(&req.volume_id, &t))?;
        if self
            .inner
            .tables()
            .publications
            .values()
            .any(|p| p.volume_id == req.volume_id && p.kind == PublicationKind::Publish)
            && self.inner.config.stage_unstage
        {
            // Mirrors the kubelet's ordering guarantee; a staging path must
            // outlive the pod publications bound from it.
            let still = self.inner.publications_of(&req.volume_id);
            if still.iter().any(|p| p != t.path()) {
                return Err(error::status(
                    Code::FailedPrecondition,
                    format!(
                        "volume {} is still published at {:?}",
                        req.volume_id,
                        still.iter().filter(|p| *p != t.path()).collect::<Vec<_>>()
                    ),
                ));
            }
        }
        self.inner
            .unpublish_recorded(&req.volume_id, &t, PublicationKind::Stage)
            .or_else(|e| {
                if e.code() == Code::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
        Ok(NodeUnstageVolumeResponse {})
    }

    /// `NodePublishVolume`: bind (or symlink) the volume directory at the
    /// target — the very inode that was provisioned or adopted, never a
    /// copy. Read-only publications are `MOUNT_ATTR_RDONLY` binds (refused
    /// in symlink mode).
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `PERMISSION_DENIED`, `NOT_FOUND`,
    /// `FAILED_PRECONDITION` (not staged though `STAGE_UNSTAGE_VOLUME` is
    /// advertised; read-only in symlink mode; a `SINGLE_NODE_SINGLE_WRITER`
    /// volume already published at another target), `ALREADY_EXISTS`,
    /// `ABORTED`, mount failures.
    pub fn node_publish_volume(
        &self,
        req: &NodePublishVolumeRequest,
    ) -> Result<NodePublishVolumeResponse, Status> {
        require("volume_id", &req.volume_id)?;
        require_cap(req.volume_capability.as_ref())?;
        let t = self.inner.publish_target(
            "target_path",
            &req.target_path,
            Want {
                volume_id: &req.volume_id,
                kind: PublicationKind::Publish,
            },
        )?;
        let _g = self.inner.begin(&op_keys(&req.volume_id, &t))?;
        let rec = self
            .inner
            .resolve_volume(&req.volume_id, &req.volume_context)?;
        Inner::require_adopted_ownership_handoff(&rec, &req.volume_context)?;
        single_writer_elsewhere(
            req.volume_capability.as_ref(),
            &self.inner.tables().publications,
            &rec.id,
            t.path(),
        )?;
        if self.inner.config.stage_unstage {
            let staging = self
                .inner
                .target("staging_target_path", &req.staging_target_path)?;
            let staged = self
                .inner
                .tables()
                .publications
                .get(staging.path())
                .is_some_and(|p| p.volume_id == rec.id && p.kind == PublicationKind::Stage);
            let live = matches!(
                inspect(&staging)?,
                AtTarget::Mount { identity, .. } | AtTarget::Symlink { identity: Some(identity), .. }
                    if identity == rec.identity
            );
            if !staged || !live {
                return Err(error::status(
                    Code::FailedPrecondition,
                    format!(
                        "volume {} is not staged at {}",
                        rec.id, req.staging_target_path
                    ),
                ));
            }
        }
        self.inner
            .publish_recorded(&rec, &t, PublicationKind::Publish, req.readonly)?;
        Ok(NodePublishVolumeResponse {})
    }

    /// `NodeUnpublishVolume`: idempotent; removes only the publication this
    /// driver recorded for `volume_id` at the target (a target reused by
    /// another volume, a foreign symlink or mount is never touched).
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `PERMISSION_DENIED`, `NOT_FOUND` (unknown volume
    /// and nothing at the target), `FAILED_PRECONDITION` (a foreign mount
    /// at the target, covering one of its ancestors or the target root
    /// itself, or a legacy record whose target root cannot be proven: the
    /// publication record is kept), `ABORTED`, unmount failures.
    pub fn node_unpublish_volume(
        &self,
        req: &NodeUnpublishVolumeRequest,
    ) -> Result<NodeUnpublishVolumeResponse, Status> {
        require("volume_id", &req.volume_id)?;
        let t = self.inner.recorded_target(
            "target_path",
            &req.target_path,
            Want {
                volume_id: &req.volume_id,
                kind: PublicationKind::Publish,
            },
        )?;
        let _g = self.inner.begin(&op_keys(&req.volume_id, &t))?;
        self.inner
            .unpublish_recorded(&req.volume_id, &t, PublicationKind::Publish)?;
        Ok(NodeUnpublishVolumeResponse {})
    }

    /// The volume record whose inode `volume_path` resolves to.
    fn volume_at(&self, volume_id: &str, volume_path: &str) -> Result<VolumeRecord, Status> {
        let rec = self
            .volume(volume_id)
            .ok_or_else(|| error::not_found(format!("volume {volume_id} does not exist")))?;
        let at = InodeId::of_path(Path::new(volume_path))
            .map_err(|_e| error::not_found(format!("volume path {volume_path} does not exist")))?;
        if at != rec.identity {
            return Err(error::not_found(format!(
                "{volume_path} is not a publication of volume {}",
                rec.id
            )));
        }
        Ok(rec)
    }

    /// `NodeGetVolumeStats`: bytes (qgroup `rfer` on enforced btrfs —
    /// what the quota is enforced against —, apparent tree size otherwise)
    /// and inodes; the condition is abnormal when the data directory
    /// vanished / changed identity or usage exceeds the provisioned
    /// capacity.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `NOT_FOUND` (unknown volume, or `volume_path` not
    /// a publication of it), usage failures.
    pub fn node_get_volume_stats(
        &self,
        req: &NodeGetVolumeStatsRequest,
    ) -> Result<NodeGetVolumeStatsResponse, Status> {
        require("volume_id", &req.volume_id)?;
        require("volume_path", &req.volume_path)?;
        let rec = self.volume_at(&req.volume_id, &req.volume_path)?;
        let fd = self.inner.open_volume(&rec)?;
        let fs = fs_capacity(&rec.path)?;
        let (used, inodes_used) = self
            .inner
            .storage
            .usage(fd.as_fd(), &rec.path, rec.subvolume)?;
        let total = if rec.capacity_bytes > 0 {
            rec.capacity_bytes
        } else {
            fs.total
        };
        let available = total.saturating_sub(used).min(fs.available);
        let mut condition = self.condition_of(&rec);
        if !condition.abnormal && rec.capacity_bytes > 0 && used > rec.capacity_bytes {
            condition = VolumeCondition {
                abnormal: true,
                message: format!(
                    "capacity exceeded: {used} bytes used of {} provisioned ({} quota)",
                    rec.capacity_bytes,
                    if rec.quota_enforced {
                        "enforced"
                    } else {
                        "advisory"
                    }
                ),
            };
        }
        Ok(NodeGetVolumeStatsResponse {
            usage: vec![
                VolumeUsage {
                    available: i64_of(available),
                    total: i64_of(total),
                    used: i64_of(used),
                    unit: UsageUnit::Bytes.as_i32(),
                },
                VolumeUsage {
                    available: i64_of(fs.inodes_free),
                    total: i64_of(fs.inodes),
                    used: i64_of(inodes_used),
                    unit: UsageUnit::Inodes.as_i32(),
                },
            ],
            volume_condition: Some(condition),
        })
    }

    /// The volume record of `volume_id` if `volume_path` is one of *its
    /// recorded* stage / publish targets that still holds this driver's
    /// publication of the volume's inode. The raw data directory, an
    /// unrecorded symlink / bind or another volume's target never qualify,
    /// even if they resolve to the same inode.
    fn recorded_publication(
        &self,
        volume_id: &str,
        volume_path: &str,
    ) -> Result<VolumeRecord, Status> {
        let rec = self
            .volume(volume_id)
            .ok_or_else(|| error::not_found(format!("volume {volume_id} does not exist")))?;
        let not_published = || {
            error::not_found(format!(
                "{volume_path} is not a recorded stage or publish path of volume {volume_id}"
            ))
        };
        let t = self
            .inner
            .target("volume_path", volume_path)
            .map_err(|_unconfined| not_published())?;
        let recorded = self.inner.tables().publications.get(t.path()).cloned();
        let Some(p) = recorded.filter(|p| p.volume_id == rec.id) else {
            return Err(not_published());
        };
        let live = match inspect(&t)? {
            AtTarget::Mount { identity, .. } => !p.symlink && identity == rec.identity,
            AtTarget::Symlink { link, identity } => {
                p.symlink && link == p.source && identity == Some(rec.identity)
            }
            AtTarget::Missing | AtTarget::EmptyDir | AtTarget::Occupied => false,
        };
        if !live {
            return Err(not_published());
        }
        Ok(rec)
    }

    /// `NodeExpandVolume`: the quota is the size, so this only applies a
    /// still-missing increase (node-only expansion) and reports the size.
    /// `volume_path` must be a stage / publish path this driver *recorded*
    /// for `volume_id` and that still holds that publication; the capacity
    /// range is validated like `ControllerExpandVolume`.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT`, `NOT_FOUND` (unknown volume, or `volume_path`
    /// not a recorded publication of it), `OUT_OF_RANGE`, `ABORTED`.
    pub fn node_expand_volume(
        &self,
        req: &NodeExpandVolumeRequest,
    ) -> Result<NodeExpandVolumeResponse, Status> {
        require("volume_id", &req.volume_id)?;
        require("volume_path", &req.volume_path)?;
        if let Some(cap) = &req.volume_capability {
            if let Some(why) = capability_error(cap) {
                return Err(error::invalid(why));
            }
        }
        let want = capacity_of(req.capacity_range.as_ref())?;
        let _g = self.inner.begin(&[vol_key(&req.volume_id)])?;
        self.recorded_publication(&req.volume_id, &req.volume_path)?;
        let rec = self.expand_locked(&req.volume_id, want)?;
        Ok(NodeExpandVolumeResponse {
            capacity_bytes: i64_of(rec.capacity_bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_csi_node::csi::{AccessModeKind, CapacityRange};
    use rk_mount::Errno;

    use super::*;
    use crate::confine::fault::{
        pending_mount_id_probes, pending_real_path_errors, script_missing_mount_ids,
        script_real_path_errors,
    };
    use crate::driver::LocalDriverConfig;
    use crate::proto::{CreateVolumeRequest, DeleteVolumeRequest};
    use crate::publish::MAX_STACKED_UNMOUNTS;
    use crate::publish::fault::{
        pending_follow_stats, pending_inspect_identities, pending_mount_identities,
        pending_mount_root_checks, pending_parent_crossings, pending_root_identities,
        pending_unmounts, script_follow_stats, script_inspect_identities, script_mount_identities,
        script_mount_root_checks, script_parent_crossings, script_root_identities, script_unmounts,
    };
    use crate::storage::BackendSelection;
    use crate::testing::FakeBtrfs;

    /// The live identity of the allowed target root `base` (what a
    /// publication made now records).
    fn root_of(base: &Path) -> TargetRootIdentity {
        TargetRootIdentity::of_fd(ConfinedRoot::open(base, false).unwrap().fd()).unwrap()
    }

    /// The live identity of `target`'s parent directory (what a
    /// publication made now records).
    fn parent_of(target: &Path) -> TargetRootIdentity {
        TargetRootIdentity::of_fd(
            ConfinedRoot::open(target.parent().unwrap(), false)
                .unwrap()
                .fd(),
        )
        .unwrap()
    }

    /// Opens without the pre-upgrade gate (as every helper of this module
    /// does): these tests seed incomplete legacy records on purpose to
    /// exercise the run-time fail-closed checks a production start-up never
    /// reaches with such records ([`crate::check_upgrade_ready`]).
    fn driver(tmp: &Path) -> LocalDriver {
        LocalDriver::open_allowing_incomplete_legacy_for_test(
            config(tmp),
            Arc::new(FakeBtrfs::new()),
        )
        .unwrap()
    }

    fn config(tmp: &Path) -> LocalDriverConfig {
        let lp = tmp.join("local-path");
        std::fs::create_dir_all(&lp).unwrap();
        let mut c = LocalDriverConfig::new("node-a", tmp.join("storage"));
        c.backend = BackendSelection::Portable;
        c.publish_mode = PublishMode::BindMount;
        c.local_path_roots = vec![lp];
        c.allowed_target_roots = vec![tmp.to_path_buf()];
        c.adopt_local_path_on_start = false;
        c
    }

    fn create(d: &LocalDriver, id: &str) {
        d.create_volume(&CreateVolumeRequest {
            name: id.to_owned(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability::mount(
                "",
                Vec::new(),
                AccessModeKind::SingleNodeWriter,
            )],
            ..CreateVolumeRequest::default()
        })
        .unwrap();
    }

    fn unpublish(d: &LocalDriver, id: &str, target: &Path) -> Result<(), Status> {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: id.to_owned(),
            target_path: target.to_string_lossy().into_owned(),
        })
        .map(drop)
    }

    fn delete(d: &LocalDriver, id: &str) -> Result<(), Status> {
        d.delete_volume(&DeleteVolumeRequest {
            volume_id: id.to_owned(),
            ..DeleteVolumeRequest::default()
        })
        .map(drop)
    }

    /// Astra R4 P1-2: a mount-root check that fails while tearing down a
    /// recorded bind-mount publication — during the initial inspection or
    /// inside `detach` after the first unmount — fails
    /// `NodeUnpublishVolume` and keeps the durable publication record, so
    /// `DeleteVolume` stays blocked. Only a *conclusive* "no longer
    /// mounted" drops the record.
    #[test]
    fn inconclusive_mount_root_check_keeps_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = driver(&base);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        // A recorded bind mount whose root the (scripted) checks report at
        // the target: the target directory itself stands in for the mount
        // root, so `inspect` sees this volume's publication.
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: InodeId::of_path(&target).unwrap(),
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        let eio = Err(Errno::IO);
        for script in [
            // `detach`: the re-check after opening the target fails.
            vec![Ok(true), eio],
            // `inspect`: the very first check fails.
            vec![eio],
        ] {
            script_mount_root_checks(&script);
            let e = unpublish(&d, "v", &target).unwrap_err();
            assert_eq!(e.code(), Code::Internal, "{e}");
            assert_eq!(pending_mount_root_checks(), 0);
            assert_eq!(d.publication_records(), vec![publication.clone()]);
            assert_eq!(
                d.inner.store.load_publications().unwrap(),
                vec![publication.clone()],
                "the durable record survives the failed teardown"
            );
            let e = delete(&d, "v").unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(d.volume("v").is_some() && rec.path.is_dir());
        }
        // Conclusive: the target is a mount of the volume, then (after the
        // detach would have run) provably no longer a mount root.
        script_mount_root_checks(&[Ok(true), Ok(false)]);
        unpublish(&d, "v", &target).unwrap();
        assert_eq!(pending_mount_root_checks(), 0);
        assert!(d.publication_records().is_empty());
        assert!(d.inner.store.load_publications().unwrap().is_empty());
        delete(&d, "v").unwrap();
        assert!(d.volume("v").is_none());
    }

    /// Astra R5 P1-3: when more than [`MAX_STACKED_UNMOUNTS`] mounts of the
    /// volume are stacked at the target, `detach` stops with the retryable
    /// `ABORTED` — it never reports success while a matching mount is
    /// still exposed — so `NodeUnpublishVolume` keeps the durable
    /// publication record and `DeleteVolume` stays blocked. A retry
    /// finishes the teardown.
    #[test]
    fn stacked_mount_exhaustion_aborts_and_keeps_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = driver(&base);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: InodeId::of_path(&target).unwrap(),
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        // `inspect` + 16 unmount rounds + the 17th re-check: still mounted.
        script_mount_root_checks(&[Ok(true); MAX_STACKED_UNMOUNTS + 2]);
        script_unmounts(&[Ok(()); MAX_STACKED_UNMOUNTS]);
        let e = unpublish(&d, "v", &target).unwrap_err();
        assert_eq!(e.code(), Code::Aborted, "{e}");
        assert_eq!((pending_mount_root_checks(), pending_unmounts()), (0, 0));
        assert_eq!(d.publication_records(), vec![publication.clone()]);
        assert_eq!(
            d.inner.store.load_publications().unwrap(),
            vec![publication.clone()],
            "the durable record survives the exhausted teardown"
        );
        let e = delete(&d, "v").unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(d.volume("v").is_some() && rec.path.is_dir());
        // Retry: one more stacked mount, then the target is unmounted.
        script_mount_root_checks(&[Ok(true), Ok(true), Ok(false)]);
        script_unmounts(&[Ok(())]);
        unpublish(&d, "v", &target).unwrap();
        assert_eq!((pending_mount_root_checks(), pending_unmounts()), (0, 0));
        assert!(d.publication_records().is_empty());
        assert!(d.inner.store.load_publications().unwrap().is_empty());
        delete(&d, "v").unwrap();
        assert!(d.volume("v").is_none());
    }

    fn pending_scripts() -> (usize, usize, usize) {
        (
            pending_mount_root_checks(),
            pending_unmounts(),
            pending_mount_identities(),
        )
    }

    /// Astra R6 P1-3 (a): a **foreign** mount at a recorded publication's
    /// target is inconclusive, never "unmounted": stacked `[ours, foreign,
    /// ours]` (the foreign layer uncovered after popping our top layer) or
    /// a foreign mount on top fails `NodeUnpublishVolume` with
    /// `FAILED_PRECONDITION`, the durable publication record is kept and
    /// `DeleteVolume` stays blocked — a lower mount of the volume may still
    /// be attached beneath the foreign one. Once the foreign mount is gone
    /// the teardown completes.
    #[test]
    fn foreign_mount_at_the_target_keeps_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = driver(&base);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        let ours = InodeId::of_path(&target).unwrap();
        let foreign = InodeId {
            dev: ours.dev,
            ino: ours.ino ^ 0x5a5a,
        };
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: ours,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        let assert_kept = |d: &LocalDriver| {
            assert_eq!(d.publication_records(), vec![publication.clone()]);
            assert_eq!(
                d.inner.store.load_publications().unwrap(),
                vec![publication.clone()],
                "the durable record survives"
            );
            let e = delete(d, "v").unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(d.volume("v").is_some() && rec.path.is_dir());
        };
        // [ours, foreign, ours]: `inspect` sees our top layer, `detach`
        // unmounts it and then finds the foreign layer.
        script_mount_root_checks(&[Ok(true), Ok(true), Ok(true)]);
        script_mount_identities(&[ours, foreign]);
        script_unmounts(&[Ok(())]);
        let e = unpublish(&d, "v", &target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("foreign mount"), "{e}");
        assert_eq!(pending_scripts(), (0, 0, 0));
        assert_kept(&d);
        // [ours, foreign]: the foreign mount is on top from the start.
        let mut covered = publication.clone();
        covered.identity = foreign;
        d.inner.add_publication(covered.clone()).unwrap();
        script_mount_root_checks(&[Ok(true)]);
        let e = unpublish(&d, "v", &target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("foreign mount"), "{e}");
        assert_eq!(pending_scripts(), (0, 0, 0));
        assert_eq!(d.publication_records(), vec![covered]);
        assert_eq!(
            delete(&d, "v").unwrap_err().code(),
            Code::FailedPrecondition
        );
        // The foreign mount is gone: our last layer, then nothing.
        d.inner.add_publication(publication.clone()).unwrap();
        script_mount_root_checks(&[Ok(true), Ok(true), Ok(false)]);
        script_unmounts(&[Ok(())]);
        unpublish(&d, "v", &target).unwrap();
        assert_eq!(pending_scripts(), (0, 0, 0));
        assert!(d.publication_records().is_empty());
        assert!(d.inner.store.load_publications().unwrap().is_empty());
        delete(&d, "v").unwrap();
    }

    /// Astra R6 P1-3 (b): recovery that finds a foreign mount at a recorded
    /// publication's target keeps the record (reported as inconclusive) so
    /// `DeleteVolume` stays blocked; only a target that is provably not a
    /// mount point drops it.
    #[test]
    fn recovery_keeps_a_publication_covered_by_a_foreign_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = driver(&base);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        // Published as the volume's inode; the target directory itself (a
        // different inode) stands in for the foreign mount root.
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        drop(d);
        for _restart in 0..2 {
            script_mount_root_checks(&[Ok(true)]);
            let d = driver(&base);
            assert_eq!(pending_mount_root_checks(), 0);
            let r = d.recovery_report();
            assert!(r.stale_publications.is_empty(), "{r:?}");
            assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
            assert_eq!(r.inconclusive_publications[0].0, target);
            assert!(
                r.inconclusive_publications[0].1.contains("foreign mount"),
                "{r:?}"
            );
            assert_eq!(d.publication_records(), vec![publication.clone()]);
            assert_eq!(
                d.inner.store.load_publications().unwrap(),
                vec![publication.clone()]
            );
            let e = delete(&d, "v").unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(d.volume("v").is_some() && rec.path.is_dir());
        }
        // The foreign mount is gone (a plain directory): provably stale.
        let d = driver(&base);
        assert_eq!(d.recovery_report().stale_publications, vec![target]);
        assert!(d.publication_records().is_empty());
        delete(&d, "v").unwrap();
    }

    fn all_pending() -> [usize; 5] {
        [
            pending_mount_root_checks(),
            pending_unmounts(),
            pending_mount_identities(),
            pending_inspect_identities(),
            pending_parent_crossings(),
        ]
    }

    /// Astra R7 P1-1: a foreign mount covering the **parent** (or another
    /// ancestor) of a recorded publication's target hides the target from
    /// any path lookup — it looks missing, or like a plain directory of the
    /// covering filesystem — while the original bind mount may still be
    /// attached underneath. The parent is resolved beneath the target root
    /// without crossing a mount point, so the crossing (scripted here; real
    /// mounts in the `bind` suite) is inconclusive: `NodeUnpublishVolume`
    /// fails `FAILED_PRECONDITION` and recovery keeps the record (reported
    /// inconclusive), both keeping `DeleteVolume` blocked.
    #[test]
    fn foreign_mount_covering_a_target_ancestor_keeps_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = driver(&base);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: rec.subvol_uuid.clone(),
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        let assert_guarded = |d: &LocalDriver| {
            assert_eq!(d.publication_records(), vec![publication.clone()]);
            assert_eq!(
                d.inner.store.load_publications().unwrap(),
                vec![publication.clone()],
                "the durable record survives"
            );
            let e = delete(d, "v").unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(d.volume("v").is_some() && rec.path.is_dir());
        };
        script_parent_crossings(1);
        let e = unpublish(&d, "v", &target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("covered by a foreign mount"), "{e}");
        assert_eq!(all_pending(), [0; 5]);
        assert_guarded(&d);
        drop(d);
        for _restart in 0..2 {
            script_parent_crossings(1);
            let d = driver(&base);
            assert_eq!(all_pending(), [0; 5]);
            let r = d.recovery_report();
            assert!(r.stale_publications.is_empty(), "{r:?}");
            assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
            assert_eq!(r.inconclusive_publications[0].0, target);
            assert!(
                r.inconclusive_publications[0]
                    .1
                    .contains("covered by a foreign mount"),
                "{r:?}"
            );
            assert_guarded(&d);
        }
        // The covering mount is gone: the target is a plain directory.
        let d = driver(&base);
        assert_eq!(d.recovery_report().stale_publications, vec![target]);
        assert!(d.publication_records().is_empty());
        delete(&d, "v").unwrap();
    }

    /// Astra R7 P1-2: after a remount refreshed a btrfs volume's `st_dev`,
    /// recovery rewrites **every** retained publication record — here one
    /// kept only because a foreign mount covers its target — with the
    /// verified identity and the volume's subvolume UUID (a legacy record
    /// carried neither). `NodeUnpublishVolume` then refuses to detach a
    /// foreign mount that reproduces the stale pre-remount `(dev, ino)`,
    /// and a mount with the volume's `(dev, ino)` whose subvolume UUID is
    /// not the recorded one; the record and the `DeleteVolume` guard stay.
    #[test]
    fn remount_refresh_reaches_foreign_covered_publications_and_teardown_checks_the_uuid() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let fake = FakeBtrfs::new();
        let open = || {
            let mut c = config(&base);
            c.backend = BackendSelection::Btrfs;
            LocalDriver::open_allowing_incomplete_legacy_for_test(c, Arc::new(fake.clone()))
                .unwrap()
        };
        let d = open();
        create(&d, "v");
        let rec = d.volume("v").unwrap();
        assert!(rec.subvol_uuid.is_some() && rec.fsid != 0, "{rec:?}");
        let live = rec.identity;
        let stale = InodeId {
            dev: live.dev ^ 0x5a5a,
            ino: live.ino,
        };
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        // Before the remount: the volume and a legacy publication record
        // (no subvolume UUID) both carry the old anonymous st_dev.
        let mut before = rec.clone();
        before.identity = stale;
        d.inner.store.put_volume(&before).unwrap();
        let legacy = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: stale,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(legacy.clone()).unwrap();
        drop(d);
        // Restart: a foreign mount (the target directory's own inode)
        // covers the target.
        script_mount_root_checks(&[Ok(true)]);
        let d = open();
        assert_eq!(all_pending(), [0; 5]);
        let r = d.recovery_report();
        assert_eq!(r.identities_refreshed, ["v"], "{r:?}");
        assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
        assert!(
            r.inconclusive_publications[0].1.contains("foreign mount"),
            "{r:?}"
        );
        assert_eq!(d.volume("v").unwrap().identity, live);
        let refreshed = PublicationRecord {
            identity: live,
            subvol_uuid: rec.subvol_uuid.clone(),
            ..legacy.clone()
        };
        assert_eq!(d.publication_records(), vec![refreshed.clone()]);
        assert_eq!(
            d.inner.store.load_publications().unwrap(),
            vec![refreshed.clone()],
            "the refreshed identity is persisted on the retained record"
        );
        let assert_guarded = |d: &LocalDriver| {
            assert_eq!(d.publication_records(), vec![refreshed.clone()]);
            assert_eq!(
                d.inner.store.load_publications().unwrap(),
                vec![refreshed.clone()]
            );
            let e = delete(d, "v").unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(d.volume("v").is_some() && rec.path.is_dir());
        };
        assert_guarded(&d);
        // Another subvolume mounted at the target reproduces the stale
        // `(dev, ino = 256)`: never detached.
        script_mount_root_checks(&[Ok(true)]);
        script_inspect_identities(&[stale]);
        let e = unpublish(&d, "v", &target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("foreign mount"), "{e}");
        assert_eq!(all_pending(), [0; 5]);
        assert_guarded(&d);
        // A mount with the volume's current `(dev, ino)` that is not the
        // recorded subvolume (UUID read through the mount root differs):
        // never detached either.
        script_mount_root_checks(&[Ok(true), Ok(true)]);
        script_inspect_identities(&[live]);
        script_mount_identities(&[live]);
        let e = unpublish(&d, "v", &target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("is not btrfs subvolume"), "{e}");
        assert_eq!(all_pending(), [0; 5]);
        assert_guarded(&d);
        // Nothing is mounted any more: the teardown completes.
        unpublish(&d, "v", &target).unwrap();
        assert!(d.publication_records().is_empty());
        delete(&d, "v").unwrap();
    }

    fn r8_pending() -> [usize; 7] {
        let [a, b, c, d, e] = all_pending();
        [
            a,
            b,
            c,
            d,
            e,
            pending_root_identities(),
            pending_follow_stats(),
        ]
    }

    /// Asserts the publication record `p` is kept (in memory and on disk)
    /// and `DeleteVolume` of `id` stays blocked.
    fn assert_record_kept(d: &LocalDriver, id: &str, p: &PublicationRecord) {
        assert_eq!(d.publication_records(), vec![p.clone()]);
        assert_eq!(
            d.inner.store.load_publications().unwrap(),
            vec![p.clone()],
            "the durable record survives"
        );
        let e = delete(d, id).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(d.volume(id).is_some_and(|v| v.path.is_dir()));
    }

    /// Astra R8 P1-1: a foreign mount covering the configured target root
    /// **itself** makes every lookup start inside the covering mount, where
    /// the target looks empty (teardown would `rmdir` it and drop the
    /// record) or missing (recovery would drop the record as stale) while
    /// the original bind mount stays attached underneath. The reopened root
    /// is checked against the root identity recorded at publication
    /// (scripted here: a different directory, and a same-boot bind of the
    /// very directory with another mount id; real mounts in the `bind`
    /// suite): `NodeUnpublishVolume` fails `FAILED_PRECONDITION`, recovery
    /// keeps the record as inconclusive, `DeleteVolume` stays blocked.
    /// Across a reboot the directory identity alone proves the root and
    /// recovery records this boot's mount id.
    #[test]
    fn foreign_mount_covering_the_target_root_keeps_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = driver(&base);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        let live = root_of(&base);
        assert!(live.mnt_id.is_some() && live.boot_id.is_some(), "{live:?}");
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: Some(live.clone()),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        // The covering mount's root: another directory.
        let other_dir = TargetRootIdentity {
            ino: live.ino ^ 0x5a5a,
            ..live.clone()
        };
        // A same-filesystem bind of the root over itself: same directory,
        // new mount id, in the same boot.
        let self_bind = TargetRootIdentity {
            mnt_id: live.mnt_id.map(|m| m + 1),
            ..live.clone()
        };
        let other_subvol = TargetRootIdentity {
            subvol_uuid: Some("00000000-0000-0000-0000-00000000beef".into()),
            ..live.clone()
        };
        // The target looks like an empty directory through the cover.
        for covering in [&other_dir, &self_bind, &other_subvol] {
            script_root_identities(std::slice::from_ref(covering));
            let e = unpublish(&d, "v", &target).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains("not provably the one"), "{e}");
            assert_eq!(r8_pending(), [0; 7]);
            assert!(target.is_dir(), "the target is never removed");
            assert_record_kept(&d, "v", &publication);
        }
        // The target looks missing through the cover: recovery must not
        // take that for "unpublished".
        std::fs::remove_dir(&target).unwrap();
        drop(d);
        for covering in [&other_dir, &self_bind] {
            script_root_identities(std::slice::from_ref(covering));
            let d = driver(&base);
            assert_eq!(r8_pending(), [0; 7]);
            let r = d.recovery_report();
            assert!(r.stale_publications.is_empty(), "{r:?}");
            assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
            assert_eq!(r.inconclusive_publications[0].0, target);
            assert!(
                r.inconclusive_publications[0]
                    .1
                    .contains("not provably the one"),
                "{r:?}"
            );
            assert_record_kept(&d, "v", &publication);
            script_root_identities(std::slice::from_ref(covering));
            let e = unpublish(&d, "v", &target).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert_record_kept(&d, "v", &publication);
        }
        // Recorded in an earlier boot (other boot id and mount id): the
        // directory identity proves the root; a retained record (a foreign
        // mount at the target) is rewritten with this boot's root identity.
        std::fs::create_dir_all(&target).unwrap();
        let earlier = |id: &TargetRootIdentity| TargetRootIdentity {
            mnt_id: id.mnt_id.map(|m| m + 7),
            boot_id: Some("00000000-0000-0000-0000-0000000000b0".into()),
            ..id.clone()
        };
        let earlier_boot = PublicationRecord {
            target_root_identity: Some(earlier(&live)),
            target_parent_identity: Some(earlier(&parent_of(&target))),
            ..publication.clone()
        };
        put_publication(&base, &earlier_boot);
        script_mount_root_checks(&[Ok(true)]);
        let d = driver(&base);
        assert_eq!(r8_pending(), [0; 7]);
        let r = d.recovery_report();
        assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
        assert!(
            r.inconclusive_publications[0].1.contains("foreign mount"),
            "{r:?}"
        );
        assert_record_kept(&d, "v", &publication);
        drop(d);
        // The cover is gone and the root (and parent) proven: a missing
        // target is stale.
        std::fs::remove_dir(&target).unwrap();
        let d = driver(&base);
        assert_eq!(d.recovery_report().stale_publications, vec![target]);
        assert!(d.publication_records().is_empty());
        delete(&d, "v").unwrap();
    }

    /// Writes `publications.json` of the (stopped) driver at `base`.
    fn put_publication(base: &Path, p: &PublicationRecord) {
        crate::state::StateStore::open(&base.join("storage/state"))
            .unwrap()
            .put_publications(std::slice::from_ref(p))
            .unwrap();
    }

    /// Astra R8 P1-1: a legacy publication record without a target-root
    /// identity can never prove the root it was made under, so it is never
    /// accepted as gone nor torn down: recovery keeps it (inconclusive)
    /// even when the target looks missing, `NodeUnpublishVolume` and a
    /// `NodePublishVolume` retry fail `FAILED_PRECONDITION`, and
    /// `DeleteVolume` stays blocked.
    #[test]
    fn legacy_publication_without_root_identity_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let mut c = config(&base);
        c.stage_unstage = false;
        let d =
            LocalDriver::open_allowing_incomplete_legacy_for_test(c, Arc::new(FakeBtrfs::new()))
                .unwrap();
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        let legacy = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: None,
            target_parent_identity: None,
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(legacy.clone()).unwrap();
        let e = unpublish(&d, "v", &target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("legacy record"), "{e}");
        assert!(target.is_dir());
        assert_record_kept(&d, "v", &legacy);
        let e = d
            .node_publish_volume(&NodePublishVolumeRequest {
                volume_id: "v".into(),
                target_path: target.to_string_lossy().into_owned(),
                volume_capability: Some(VolumeCapability::mount(
                    "",
                    Vec::new(),
                    AccessModeKind::SingleNodeWriter,
                )),
                ..NodePublishVolumeRequest::default()
            })
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("legacy record"), "{e}");
        assert_record_kept(&d, "v", &legacy);
        std::fs::remove_dir_all(base.join("pods")).unwrap();
        drop(d);
        for _restart in 0..2 {
            let d = driver(&base);
            let r = d.recovery_report();
            assert!(r.stale_publications.is_empty(), "{r:?}");
            assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
            assert!(
                r.inconclusive_publications[0].1.contains("legacy record"),
                "{r:?}"
            );
            assert_record_kept(&d, "v", &legacy);
        }
    }

    /// Astra R8 P1-2: only `ENOENT` while following a symlink publication
    /// proves it dangling. `EACCES` / `EIO` on the symlink-following
    /// `statat` are inconclusive: recovery keeps the record (reported
    /// inconclusive), teardown fails without unlinking or dropping it, and
    /// `DeleteVolume` stays blocked.
    #[test]
    fn symlink_resolution_errors_keep_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = driver(&base);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let rec = d.volume("v").unwrap();
        std::os::unix::fs::symlink(&rec.path, &target).unwrap();
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: true,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        for errno in [Errno::ACCESS, Errno::IO] {
            script_follow_stats(&[errno]);
            let e = unpublish(&d, "v", &target).unwrap_err();
            assert!(e.message().contains("following the symlink"), "{e}");
            assert_eq!(r8_pending(), [0; 7]);
            assert!(target.is_symlink(), "never unlinked");
            assert_record_kept(&d, "v", &publication);
        }
        drop(d);
        for errno in [Errno::ACCESS, Errno::IO] {
            script_follow_stats(&[errno]);
            let d = driver(&base);
            assert_eq!(r8_pending(), [0; 7]);
            let r = d.recovery_report();
            assert!(r.stale_publications.is_empty(), "{r:?}");
            assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
            assert!(
                r.inconclusive_publications[0]
                    .1
                    .contains("following the symlink"),
                "{r:?}"
            );
            assert_record_kept(&d, "v", &publication);
        }
        // Resolvable again: in place, then torn down.
        let d = driver(&base);
        assert_eq!(d.recovery_report().publications, vec![target.clone()]);
        unpublish(&d, "v", &target).unwrap();
        assert!(!target.exists() && !target.is_symlink());
        assert!(d.publication_records().is_empty());
        delete(&d, "v").unwrap();
    }

    /// Astra R8 P1-3: the live btrfs subvolume UUID is probed on **every**
    /// `(st_dev, st_ino)` match, not only when the record carries one. A
    /// legacy record without a subvolume UUID whose `(dev, ino)` matches a
    /// btrfs subvolume root mounted at the target (e.g. a replacement
    /// subvolume reproducing `ino = 256` and a reused anonymous `st_dev`)
    /// is never detached: `FAILED_PRECONDITION`, record kept, `DeleteVolume`
    /// blocked. A UUID read failure (`EACCES`, `EIO`) is propagated
    /// (inconclusive) rather than treated as "not a subvolume".
    #[test]
    fn legacy_record_never_detaches_a_btrfs_subvolume_with_the_volume_inode() {
        use crate::btrfs::CommandRunner;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let fake = FakeBtrfs::new();
        let mut c = config(&base);
        c.backend = BackendSelection::Btrfs;
        let d = LocalDriver::open_allowing_incomplete_legacy_for_test(c, Arc::new(fake.clone()))
            .unwrap();
        create(&d, "v");
        let rec = d.volume("v").unwrap();
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        // A (simulated) btrfs subvolume root sits at the target.
        let out = fake
            .run(
                "btrfs",
                &[
                    "subvolume".into(),
                    "create".into(),
                    target.to_string_lossy().into_owned(),
                ],
            )
            .unwrap();
        assert_eq!(out.status, 0, "{out:?}");
        assert!(fake.is_subvolume(&target));
        let legacy = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(legacy.clone()).unwrap();
        let mounted_with_volume_inode = || {
            script_mount_root_checks(&[Ok(true), Ok(true)]);
            script_inspect_identities(&[rec.identity]);
            script_mount_identities(&[rec.identity]);
        };
        mounted_with_volume_inode();
        let e = unpublish(&d, "v", &target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("never detached"), "{e}");
        assert_eq!(r8_pending(), [0; 7], "nothing was unmounted");
        assert_record_kept(&d, "v", &legacy);
        for (errno, code) in [(13, Code::PermissionDenied), (5, Code::Internal)] {
            mounted_with_volume_inode();
            fake.fail_next_subvol_info(errno);
            let e = unpublish(&d, "v", &target).unwrap_err();
            assert_eq!(e.code(), code, "{e}");
            assert!(e.message().contains("BTRFS_IOC_GET_SUBVOL_INFO"), "{e}");
            assert_eq!(r8_pending(), [0; 7], "nothing was unmounted");
            assert_record_kept(&d, "v", &legacy);
        }
    }

    fn no_stage_driver(base: &Path, mode: PublishMode) -> LocalDriver {
        let mut c = config(base);
        c.stage_unstage = false;
        c.publish_mode = mode;
        LocalDriver::open_allowing_incomplete_legacy_for_test(c, Arc::new(FakeBtrfs::new()))
            .unwrap()
    }

    fn publish_req(id: &str, target: &Path) -> NodePublishVolumeRequest {
        NodePublishVolumeRequest {
            volume_id: id.into(),
            target_path: target.to_string_lossy().into_owned(),
            volume_capability: Some(VolumeCapability::mount(
                "",
                Vec::new(),
                AccessModeKind::SingleNodeWriter,
            )),
            ..NodePublishVolumeRequest::default()
        }
    }

    /// Astra R9 P1-1: the target's parent directory is renamed away (the
    /// bind mount would still be attached inside the renamed directory) —
    /// first leaving nothing at its path, then with a fresh directory
    /// recreated there, where the target simply looks missing and the
    /// unchanged target root proves nothing. The parent identity recorded
    /// at publication is re-proven: `NodeUnpublishVolume` and a
    /// `NodePublishVolume` retry fail `FAILED_PRECONDITION` (never
    /// `NOT_FOUND`, never "already gone"), recovery keeps the record as
    /// inconclusive and `DeleteVolume` stays blocked. Moving the original
    /// parent back lets the teardown complete. (Real mounts: the `bind`
    /// suite.)
    #[test]
    fn renamed_target_parent_keeps_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = no_stage_driver(&base, PublishMode::BindMount);
        create(&d, "v");
        let parent = base.join("pods/p1");
        let target = parent.join("mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        let moved = base.join("pods/p1-moved");
        std::fs::rename(&parent, &moved).unwrap();
        let mut d = d;
        for (recreated, why) in [
            (false, "parent directory is missing"),
            (true, "parent directory is not provably the one"),
        ] {
            if recreated {
                std::fs::create_dir(&parent).unwrap();
            }
            let e = unpublish(&d, "v", &target).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains(why), "{e}");
            assert_record_kept(&d, "v", &publication);
            let e = d
                .node_publish_volume(&publish_req("v", &target))
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains(why), "{e}");
            assert!(!target.exists(), "nothing is published in the replacement");
            assert_record_kept(&d, "v", &publication);
            for _restart in 0..2 {
                drop(d);
                d = no_stage_driver(&base, PublishMode::BindMount);
                let r = d.recovery_report();
                assert!(r.stale_publications.is_empty(), "{r:?}");
                assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
                assert_eq!(r.inconclusive_publications[0].0, target);
                assert!(r.inconclusive_publications[0].1.contains(why), "{r:?}");
                assert_record_kept(&d, "v", &publication);
            }
        }
        // The operator moves the original parent back: proven again.
        std::fs::remove_dir(&parent).unwrap();
        std::fs::rename(&moved, &parent).unwrap();
        unpublish(&d, "v", &target).unwrap();
        assert!(d.publication_records().is_empty());
        assert!(d.inner.store.load_publications().unwrap().is_empty());
        delete(&d, "v").unwrap();
    }

    /// Astra R9 P1-2: `readlink("/proc/self/fd/<n>")` of the pinned target
    /// parent failing with `ENOENT` (procfs unavailable) says nothing about
    /// the target: it is never `NOT_FOUND`. Recovery keeps the record as
    /// inconclusive (never stale) and teardown fails `INTERNAL` with the
    /// record kept; once the probe works the (plain-directory) target is
    /// stale as usual.
    #[test]
    fn real_path_probe_enoent_keeps_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = driver(&base);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        let publication = PublicationRecord {
            volume_id: "v".into(),
            target: target.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&base)),
            target_parent_identity: Some(parent_of(&target)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        d.inner.add_publication(publication.clone()).unwrap();
        drop(d);
        for _restart in 0..2 {
            script_real_path_errors(&[2]);
            let d = driver(&base);
            assert_eq!(pending_real_path_errors(), 0);
            let r = d.recovery_report();
            assert!(r.stale_publications.is_empty(), "{r:?}");
            assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
            assert!(
                r.inconclusive_publications[0]
                    .1
                    .contains("readlink /proc/self/fd"),
                "{r:?}"
            );
            assert_record_kept(&d, "v", &publication);
            script_real_path_errors(&[2]);
            let e = unpublish(&d, "v", &target).unwrap_err();
            assert_eq!(e.code(), Code::Internal, "{e}");
            assert_eq!(pending_real_path_errors(), 0);
            assert!(target.is_dir());
            assert_record_kept(&d, "v", &publication);
        }
        let d = driver(&base);
        assert_eq!(d.recovery_report().stale_publications, vec![target]);
        delete(&d, "v").unwrap();
    }

    /// Astra R9 P1-3: a live target-root or target-parent identity without
    /// a mount id is never persisted: `NodePublishVolume` fails (no record,
    /// nothing published) when either probe finds none, and recovery never
    /// overwrites a retained record from an earlier boot with one (the
    /// record is kept unchanged, inconclusive). With the probes back, the
    /// publish records — and the reboot refresh rewrites — real mount ids.
    #[test]
    fn missing_mount_id_is_never_persisted_or_refreshed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = no_stage_driver(&base, PublishMode::Symlink);
        create(&d, "v");
        let target = base.join("pods/p1/mount");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        for probes in [&[true][..], &[false, true]] {
            script_missing_mount_ids(probes);
            let e = d
                .node_publish_volume(&publish_req("v", &target))
                .unwrap_err();
            assert_eq!(pending_mount_id_probes(), 0);
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains("mount id"), "{e}");
            assert!(d.publication_records().is_empty());
            assert!(d.inner.store.load_publications().unwrap().is_empty());
            assert!(
                !target.exists() && !target.is_symlink(),
                "nothing published"
            );
        }
        d.node_publish_volume(&publish_req("v", &target)).unwrap();
        let [live] = <[PublicationRecord; 1]>::try_from(d.publication_records()).unwrap();
        let (root, parent) = (
            live.target_root_identity.clone().unwrap(),
            live.target_parent_identity.clone().unwrap(),
        );
        assert!(root.mnt_id.is_some() && parent.mnt_id.is_some(), "{live:?}");
        assert_eq!(parent, parent_of(&target));
        drop(d);
        // The same publication, recorded in an earlier boot.
        let earlier = |id: &TargetRootIdentity| TargetRootIdentity {
            mnt_id: id.mnt_id.map(|m| m + 7),
            boot_id: Some("00000000-0000-0000-0000-0000000000b0".into()),
            ..id.clone()
        };
        let earlier_boot = PublicationRecord {
            target_root_identity: Some(earlier(&root)),
            target_parent_identity: Some(earlier(&parent)),
            ..live.clone()
        };
        put_publication(&base, &earlier_boot);
        for probes in [&[true][..], &[false, true]] {
            script_missing_mount_ids(probes);
            let d = no_stage_driver(&base, PublishMode::Symlink);
            assert_eq!(pending_mount_id_probes(), 0);
            let r = d.recovery_report();
            assert!(r.stale_publications.is_empty(), "{r:?}");
            assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
            assert!(
                r.inconclusive_publications[0].1.contains("mount id"),
                "{r:?}"
            );
            assert_record_kept(&d, "v", &earlier_boot);
        }
        // Probes back: the reboot refresh records this boot's mount ids.
        let d = no_stage_driver(&base, PublishMode::Symlink);
        assert_eq!(d.recovery_report().publications, vec![target.clone()]);
        assert_eq!(d.publication_records(), vec![live.clone()]);
        assert_eq!(d.inner.store.load_publications().unwrap(), vec![live]);
        unpublish(&d, "v", &target).unwrap();
        delete(&d, "v").unwrap();
    }

    /// Atomically points the symlink `link` at `to`.
    fn retarget(link: &Path, to: &Path) {
        let next = link.with_extension("next");
        std::os::unix::fs::symlink(to, &next).unwrap();
        std::fs::rename(&next, link).unwrap();
    }

    /// Astra R10 P1: the allowed target root `k` is a symlink to `a`; a
    /// publication requested at `k/pod/mount` is recorded at the canonical
    /// `a/pod/mount` together with the request path. Once `k` is retargeted
    /// to `b` (with `b/pod` existing) the same request resolves to
    /// `b/pod/mount`, yet `NodeUnpublishVolume` and a `NodePublishVolume`
    /// retry still find the record by its request path: both fail
    /// `FAILED_PRECONDITION` (the recorded root no longer proves), nothing
    /// is published under `b`, the record is kept and `DeleteVolume` stays
    /// blocked — also when the root moves between resolution and the
    /// operation lock (the locked re-check compares canonical targets).
    /// Switching `k` back to `a` lets the teardown complete. (Real bind
    /// mounts: the `bind` suite.)
    #[test]
    fn retargeted_symlinked_target_root_keeps_the_publication_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (a, b, k) = (base.join("a"), base.join("b"), base.join("k"));
        std::fs::create_dir_all(a.join("pod")).unwrap();
        std::fs::create_dir_all(b.join("pod")).unwrap();
        std::os::unix::fs::symlink(&a, &k).unwrap();
        let mut c = config(&base);
        c.stage_unstage = false;
        c.publish_mode = PublishMode::Symlink;
        c.allowed_target_roots = vec![k.clone()];
        let d =
            LocalDriver::open_allowing_incomplete_legacy_for_test(c, Arc::new(FakeBtrfs::new()))
                .unwrap();
        create(&d, "v");
        let requested = k.join("pod/mount");
        let (live, moved) = (a.join("pod/mount"), b.join("pod/mount"));
        d.node_publish_volume(&publish_req("v", &requested))
            .unwrap();
        let [publication] = <[PublicationRecord; 1]>::try_from(d.publication_records()).unwrap();
        assert_eq!(publication.target, live);
        assert_eq!(
            publication.requested_target_paths,
            BTreeSet::from([requested.clone()])
        );
        assert!(live.is_symlink());

        retarget(&k, &b);
        for _retry in 0..2 {
            let e = unpublish(&d, "v", &requested).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert_record_kept(&d, "v", &publication);
            let e = d
                .node_publish_volume(&publish_req("v", &requested))
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(
                !moved.exists() && !moved.is_symlink(),
                "no second publication"
            );
            assert!(live.is_symlink(), "the original publication is untouched");
            assert_record_kept(&d, "v", &publication);
        }
        // The root moved after resolution (a target resolved without the
        // record, as before the lock): the locked re-check still finds the
        // record by its request path and fails closed.
        let t = d
            .inner
            .target("target_path", &requested.to_string_lossy())
            .unwrap();
        assert_eq!(t.path(), moved);
        let e = d
            .inner
            .unpublish_recorded("v", &t, PublicationKind::Publish)
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("retargeted"), "{e}");
        let rec = d.volume("v").unwrap();
        let e = d
            .inner
            .publish_recorded(&rec, &t, PublicationKind::Publish, false)
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("retargeted"), "{e}");
        assert!(!moved.exists() && !moved.is_symlink());
        assert_record_kept(&d, "v", &publication);

        retarget(&k, &a);
        d.node_publish_volume(&publish_req("v", &requested))
            .unwrap();
        assert_eq!(d.publication_records(), vec![publication]);
        unpublish(&d, "v", &requested).unwrap();
        assert!(!live.exists() && !live.is_symlink());
        assert!(d.publication_records().is_empty());
        assert!(d.inner.store.load_publications().unwrap().is_empty());
        delete(&d, "v").unwrap();
    }

    /// A driver publishing symlinks (no staging) beneath the allowed target
    /// roots `roots`.
    fn rooted_driver(base: &Path, roots: Vec<PathBuf>) -> LocalDriver {
        let mut c = config(base);
        c.stage_unstage = false;
        c.publish_mode = PublishMode::Symlink;
        c.allowed_target_roots = roots;
        LocalDriver::open_allowing_incomplete_legacy_for_test(c, Arc::new(FakeBtrfs::new()))
            .unwrap()
    }

    /// `base/{a,b}/pod` and the allowed target root `base/k -> a`.
    fn symlinked_roots(base: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let (a, b, k) = (base.join("a"), base.join("b"), base.join("k"));
        std::fs::create_dir_all(a.join("pod")).unwrap();
        std::fs::create_dir_all(b.join("pod")).unwrap();
        std::os::unix::fs::symlink(&a, &k).unwrap();
        (a, b, k)
    }

    /// Asserts exactly `records` are kept (in memory and on disk) and
    /// `DeleteVolume` of `id` stays blocked.
    fn assert_records_kept(d: &LocalDriver, id: &str, records: &[PublicationRecord]) {
        assert_eq!(d.publication_records(), records);
        assert_eq!(d.inner.store.load_publications().unwrap(), records);
        let e = delete(d, id).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(d.volume(id).is_some_and(|v| v.path.is_dir()));
    }

    /// Astra R11 P1-1: volume `v` is published twice — at `a/pod/mount`
    /// requested through the symlinked root `k -> a`, and directly at
    /// `b/pod/mount` (allowed root `b`). Once `k` is retargeted to `b`, an
    /// unpublish of `k/pod/mount` resolves to `b/pod/mount`, where the
    /// *second* live publication is recorded (same volume, kind, root and
    /// parent identities). The request path names the first publication,
    /// recorded elsewhere: `FAILED_PRECONDITION` before the canonical match
    /// is accepted — at resolution and again under the operation lock —
    /// and both publications and records are kept.
    #[test]
    fn retargeted_request_path_never_tears_down_a_second_live_publication() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (a, b, k) = symlinked_roots(&base);
        let d = rooted_driver(&base, vec![k.clone(), b.clone()]);
        create(&d, "v");
        let requested = k.join("pod/mount");
        let (first, second) = (a.join("pod/mount"), b.join("pod/mount"));
        d.node_publish_volume(&publish_req("v", &requested))
            .unwrap();
        d.node_publish_volume(&publish_req("v", &second)).unwrap();
        let records = d.publication_records();
        assert_eq!(
            records.iter().map(|r| &r.target).collect::<Vec<_>>(),
            [&first, &second]
        );
        let both_live = || {
            assert!(first.is_symlink() && second.is_symlink(), "both kept");
        };

        retarget(&k, &b);
        for _retry in 0..2 {
            let e = unpublish(&d, "v", &requested).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains("retargeted"), "{e}");
            both_live();
            assert_records_kept(&d, "v", &records);
        }
        // Resolved without the conflict check (as if the root moved after
        // resolution): the locked re-check still fails closed.
        let t = d
            .inner
            .target("target_path", &requested.to_string_lossy())
            .unwrap();
        assert_eq!(t.path(), second);
        let e = d
            .inner
            .unpublish_recorded("v", &t, PublicationKind::Publish)
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        both_live();
        assert_records_kept(&d, "v", &records);

        // Each publication is still torn down by its own request path.
        unpublish(&d, "v", &second).unwrap();
        assert!(!second.exists() && !second.is_symlink() && first.is_symlink());
        retarget(&k, &a);
        unpublish(&d, "v", &requested).unwrap();
        assert!(!first.exists() && !first.is_symlink());
        assert!(d.publication_records().is_empty());
        delete(&d, "v").unwrap();
    }

    /// Astra R11 P1-2: a publication requested at `k/pod/mount` (`k -> a`)
    /// and retried under its canonical spelling `a/pod/mount` keeps
    /// **both** request aliases: once `k` is retargeted to `b`, an unpublish
    /// or publish retry of `k/pod/mount` fails `FAILED_PRECONDITION` (the
    /// retry never dropped the original request path), nothing is
    /// published under `b` and the record is kept.
    #[test]
    fn retry_under_another_spelling_keeps_every_request_alias() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (a, b, k) = symlinked_roots(&base);
        let d = rooted_driver(&base, vec![k.clone()]);
        create(&d, "v");
        let requested = k.join("pod/mount");
        let (live, moved) = (a.join("pod/mount"), b.join("pod/mount"));
        d.node_publish_volume(&publish_req("v", &requested))
            .unwrap();
        d.node_publish_volume(&publish_req("v", &live)).unwrap();
        let [publication] = <[PublicationRecord; 1]>::try_from(d.publication_records()).unwrap();

        retarget(&k, &b);
        for _retry in 0..2 {
            let e = unpublish(&d, "v", &requested).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains("record is kept"), "{e}");
            let e = d
                .node_publish_volume(&publish_req("v", &requested))
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(!moved.exists() && !moved.is_symlink(), "nothing under b");
            assert!(live.is_symlink(), "the publication is untouched");
            assert_record_kept(&d, "v", &publication);
        }
        assert_eq!(publication.target, live);
        assert_eq!(
            publication.requested_target_paths,
            BTreeSet::from([requested.clone(), live.clone()])
        );

        retarget(&k, &a);
        unpublish(&d, "v", &requested).unwrap();
        assert!(!live.exists() && !live.is_symlink());
        delete(&d, "v").unwrap();
    }

    /// Astra R11 P1-3: a legacy record (no stored request aliases) loaded
    /// for `a/pod/mount`. While `k -> a`, its root-relative suffix
    /// `pod/mount` cannot tie it to `k/pod/mount` once `k` is retargeted to
    /// `b`: unpublish and publish retries of `k/pod/mount` (and the locked
    /// re-checks) fail `FAILED_PRECONDITION` and keep the record. Only the
    /// whole final component counts: `pod/ount` and `pod/other-mount` are
    /// not affected, while `od/mount` (same leaf `mount`; an intermediate
    /// directory may have been retargeted, Astra R13 P1) fails closed too.
    /// With `k` back at `a`, a proven retry backfills the alias
    /// `k/pod/mount`, which then guards the record by itself.
    #[test]
    fn legacy_record_without_request_aliases_fails_closed_after_a_retarget() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (a, b, k) = symlinked_roots(&base);
        let d = rooted_driver(&base, vec![k.clone()]);
        create(&d, "v");
        let rec = d.volume("v").unwrap();
        drop(d);
        let requested = k.join("pod/mount");
        let (live, moved) = (a.join("pod/mount"), b.join("pod/mount"));
        std::os::unix::fs::symlink(&rec.path, &live).unwrap();
        let legacy = PublicationRecord {
            volume_id: "v".into(),
            target: live.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: true,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&a)),
            target_parent_identity: Some(parent_of(&live)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        put_publication(&base, &legacy);
        let d = rooted_driver(&base, vec![k.clone()]);
        assert_eq!(d.recovery_report().publications, vec![live.clone()]);
        assert_eq!(d.publication_records(), vec![legacy.clone()]);

        retarget(&k, &b);
        let fails_closed = |d: &LocalDriver, p: &PublicationRecord, why: &str| {
            let e = unpublish(d, "v", &requested).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains(why), "{e}");
            let e = d
                .node_publish_volume(&publish_req("v", &requested))
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains(why), "{e}");
            // Under the operation lock too.
            let t = d
                .inner
                .target("target_path", &requested.to_string_lossy())
                .unwrap();
            assert_eq!(t.path(), moved);
            let e = d
                .inner
                .unpublish_recorded("v", &t, PublicationKind::Publish)
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            let e = d
                .inner
                .publish_recorded(&rec, &t, PublicationKind::Publish, false)
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(!moved.exists() && !moved.is_symlink(), "nothing under b");
            assert!(live.is_symlink(), "the publication is untouched");
            assert_record_kept(d, "v", p);
        };
        for _retry in 0..2 {
            fails_closed(&d, &legacy, "legacy publication record");
        }
        // The whole final component only: `ount` and `other-mount` never
        // name the legacy publication at `a/pod/mount` ...
        for other in ["pod/ount", "pod/other-mount"] {
            unpublish(&d, "v", &k.join(other)).unwrap();
            assert_record_kept(&d, "v", &legacy);
        }
        // ... but `od/mount` may (its leaf is `mount`): fails closed.
        std::fs::create_dir_all(b.join("od")).unwrap();
        let e = unpublish(&d, "v", &k.join("od/mount")).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("legacy publication record"), "{e}");
        assert_record_kept(&d, "v", &legacy);

        // Proven on its original root and parent: the retry backfills the
        // accepted request alias and persists it.
        retarget(&k, &a);
        d.node_publish_volume(&publish_req("v", &requested))
            .unwrap();
        let backfilled = PublicationRecord {
            requested_target_paths: BTreeSet::from([requested.clone()]),
            ..legacy.clone()
        };
        assert_eq!(d.publication_records(), vec![backfilled.clone()]);
        assert_eq!(
            d.inner.store.load_publications().unwrap(),
            vec![backfilled.clone()]
        );
        retarget(&k, &b);
        fails_closed(&d, &backfilled, "record is kept");

        retarget(&k, &a);
        unpublish(&d, "v", &requested).unwrap();
        assert!(!live.exists() && !live.is_symlink());
        delete(&d, "v").unwrap();
    }

    /// Writes `records` to `publications.json` of the (stopped) driver at
    /// `base` as a driver before Astra R12 did: without
    /// `requestedTargetPathsComplete` (and, `r10`, with the single-path
    /// `requestedTargetPath` an R10 driver stored instead of the alias set).
    fn put_legacy_publications(base: &Path, records: &[PublicationRecord], r10: bool) {
        let raw: Vec<serde_json::Value> = records
            .iter()
            .map(|r| {
                let mut v = serde_json::to_value(r).unwrap();
                let o = v.as_object_mut().unwrap();
                assert!(o.remove("requestedTargetPathsComplete").is_some());
                if r10 {
                    let one = o.remove("requestedTargetPaths").unwrap();
                    let [one] = <[serde_json::Value; 1]>::try_from(one.as_array().unwrap().clone())
                        .unwrap();
                    o.insert("requestedTargetPath".into(), one);
                }
                v
            })
            .collect();
        std::fs::write(
            base.join("storage/state/publications.json"),
            serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();
    }

    /// Astra R12 P1: a legacy record for `a/pod/mount` (loaded without
    /// request aliases, or with the R10 single-path `requestedTargetPath`
    /// naming its canonical path) is retried under its canonical spelling,
    /// which backfills the alias `a/pod/mount` — never the original
    /// request path `k/pod/mount` (`k -> a`). The record stays
    /// not-[`PublicationRecord::requested_target_paths_complete`] across
    /// the retry and a driver restart, so its root-relative suffix keeps
    /// failing closed: an independent publish of the same volume at
    /// `b/pod/mount` is refused, and with a second publication there left
    /// by an earlier driver, once `k` is retargeted to `b`,
    /// `NodeUnpublishVolume(k/pod/mount)` (and a publish retry) fail
    /// `FAILED_PRECONDITION` and leave both publications and records
    /// intact.
    #[test]
    fn backfilled_legacy_record_keeps_failing_closed_by_suffix() {
        for r10 in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = tmp.path().canonicalize().unwrap();
            let (a, b, k) = symlinked_roots(&base);
            let roots = vec![k.clone(), b.clone()];
            let d = rooted_driver(&base, roots.clone());
            create(&d, "v");
            let rec = d.volume("v").unwrap();
            drop(d);
            let requested = k.join("pod/mount");
            let (live, second) = (a.join("pod/mount"), b.join("pod/mount"));
            std::os::unix::fs::symlink(&rec.path, &live).unwrap();
            let legacy = PublicationRecord {
                volume_id: "v".into(),
                target: live.clone(),
                kind: PublicationKind::Publish,
                readonly: false,
                symlink: true,
                source: rec.path.clone(),
                identity: rec.identity,
                subvol_uuid: None,
                target_root_identity: Some(root_of(&a)),
                target_parent_identity: Some(parent_of(&live)),
                requested_target_paths: if r10 {
                    BTreeSet::from([live.clone()])
                } else {
                    BTreeSet::new()
                },
                requested_target_paths_complete: false,
            };
            put_legacy_publications(&base, std::slice::from_ref(&legacy), r10);
            let d = rooted_driver(&base, roots.clone());
            assert_eq!(d.publication_records(), vec![legacy.clone()], "r10={r10}");

            // The canonical retry backfills `a/pod/mount`; still legacy.
            d.node_publish_volume(&publish_req("v", &live)).unwrap();
            let backfilled = PublicationRecord {
                requested_target_paths: BTreeSet::from([live.clone()]),
                ..legacy.clone()
            };
            assert_eq!(d.publication_records(), vec![backfilled.clone()]);
            assert_eq!(
                d.inner.store.load_publications().unwrap(),
                vec![backfilled.clone()]
            );
            drop(d);
            let d = rooted_driver(&base, roots.clone());
            assert_eq!(d.recovery_report().publications, vec![live.clone()]);
            assert_eq!(d.publication_records(), vec![backfilled.clone()]);

            // `b/pod/mount` may be the request path the legacy publication
            // was made under (through a root since retargeted): refused.
            let e = d
                .node_publish_volume(&publish_req("v", &second))
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains("legacy publication record"), "{e}");
            assert!(!second.exists() && !second.is_symlink());
            assert_record_kept(&d, "v", &backfilled);
            drop(d);

            // The second publication as a pre-R12 driver left it.
            std::os::unix::fs::symlink(&rec.path, &second).unwrap();
            let other = PublicationRecord {
                target: second.clone(),
                target_root_identity: Some(root_of(&b)),
                target_parent_identity: Some(parent_of(&second)),
                requested_target_paths: BTreeSet::from([second.clone()]),
                ..legacy.clone()
            };
            let records = [backfilled.clone(), other];
            put_legacy_publications(&base, &records, r10);
            let d = rooted_driver(&base, roots.clone());
            assert_eq!(d.publication_records(), records);

            retarget(&k, &b);
            for _retry in 0..2 {
                let e = unpublish(&d, "v", &requested).unwrap_err();
                assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
                assert!(e.message().contains("legacy publication record"), "{e}");
                let e = d
                    .node_publish_volume(&publish_req("v", &requested))
                    .unwrap_err();
                assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
                assert!(live.is_symlink() && second.is_symlink(), "both kept");
                assert_records_kept(&d, "v", &records);
            }
            // Under the operation lock too.
            let t = d
                .inner
                .target("target_path", &requested.to_string_lossy())
                .unwrap();
            assert_eq!(t.path(), second);
            let e = d
                .inner
                .unpublish_recorded("v", &t, PublicationKind::Publish)
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(live.is_symlink() && second.is_symlink(), "both kept");
            assert_records_kept(&d, "v", &records);
        }
    }

    /// Astra R13 P1: the retargeted symlink is an *intermediate* directory
    /// beneath the allowed target root `r` (`r/link -> old`, later
    /// `-> new`), so the request path `r/link/pod/mount` and the legacy
    /// record's canonical target `r/old/pod/mount` share no root-relative
    /// suffix but their final component. A legacy record for
    /// `old/pod/mount` — backfilled by a canonical retry, so still not
    /// [`PublicationRecord::requested_target_paths_complete`] — keeps
    /// failing closed by that leaf name: with a second publication of the
    /// volume at `new/pod/mount` left by a pre-R12 driver, once `link` is
    /// retargeted to `new`, `NodeUnpublishVolume(r/link/pod/mount)` (and a
    /// publish retry, and the locked re-check) fail `FAILED_PRECONDITION`
    /// and leave both publications and records intact.
    #[test]
    fn legacy_record_fails_closed_across_a_retargeted_intermediate_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let r = base.join("r");
        let (old, new, link) = (r.join("old"), r.join("new"), r.join("link"));
        std::fs::create_dir_all(old.join("pod")).unwrap();
        std::fs::create_dir_all(new.join("pod")).unwrap();
        // Relative: resolved beneath the confined target root.
        std::os::unix::fs::symlink("old", &link).unwrap();
        let roots = vec![r.clone()];
        let d = rooted_driver(&base, roots.clone());
        create(&d, "v");
        let rec = d.volume("v").unwrap();
        drop(d);
        let requested = link.join("pod/mount");
        let (live, second) = (old.join("pod/mount"), new.join("pod/mount"));
        std::os::unix::fs::symlink(&rec.path, &live).unwrap();
        let legacy = PublicationRecord {
            volume_id: "v".into(),
            target: live.clone(),
            kind: PublicationKind::Publish,
            readonly: false,
            symlink: true,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: None,
            target_root_identity: Some(root_of(&r)),
            target_parent_identity: Some(parent_of(&live)),
            requested_target_paths: BTreeSet::new(),
            requested_target_paths_complete: false,
        };
        put_legacy_publications(&base, std::slice::from_ref(&legacy), false);
        let d = rooted_driver(&base, roots.clone());
        assert_eq!(d.publication_records(), vec![legacy.clone()]);

        // The canonical retry backfills `old/pod/mount`; still legacy.
        d.node_publish_volume(&publish_req("v", &live)).unwrap();
        let backfilled = PublicationRecord {
            requested_target_paths: BTreeSet::from([live.clone()]),
            ..legacy.clone()
        };
        assert_eq!(d.publication_records(), vec![backfilled.clone()]);
        drop(d);

        // The second publication as a pre-R12 driver left it.
        std::os::unix::fs::symlink(&rec.path, &second).unwrap();
        let other = PublicationRecord {
            target: second.clone(),
            target_parent_identity: Some(parent_of(&second)),
            requested_target_paths: BTreeSet::from([second.clone()]),
            ..legacy.clone()
        };
        // Sorted by target (`new/...` before `old/...`).
        let records = [other, backfilled];
        put_legacy_publications(&base, &records, false);
        let d = rooted_driver(&base, roots);
        assert_eq!(d.publication_records(), records);
        let both_live = || {
            assert!(live.is_symlink() && second.is_symlink(), "both kept");
        };

        retarget(&link, Path::new("new"));
        for _retry in 0..2 {
            let e = unpublish(&d, "v", &requested).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains("legacy publication record"), "{e}");
            let e = d
                .node_publish_volume(&publish_req("v", &requested))
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            both_live();
            assert_records_kept(&d, "v", &records);
        }
        // Under the operation lock too.
        let t = d
            .inner
            .target("target_path", &requested.to_string_lossy())
            .unwrap();
        assert_eq!(t.path(), second);
        let e = d
            .inner
            .unpublish_recorded("v", &t, PublicationKind::Publish)
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        both_live();
        assert_records_kept(&d, "v", &records);
    }

    /// Astra R11 P1-4: the operation lock covers the normalized request
    /// path (`req:` namespace) next to the volume and the canonical
    /// target, sorted and deduplicated. While a publish of `v1` at
    /// `k/pod/mount` (`k -> a`) holds its lock, `k` is retargeted to `b`
    /// and a publish of `v2` at the same request path — resolving to
    /// another canonical target — is refused (`ABORTED`) instead of binding
    /// a second volume for one CSI request path; retried after the first
    /// publish completed it sees `v1`'s record and fails
    /// `FAILED_PRECONDITION`.
    #[test]
    fn same_request_path_publishes_serialize_across_a_retarget() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (a, b, k) = symlinked_roots(&base);
        let d = rooted_driver(&base, vec![k.clone()]);
        create(&d, "v1");
        create(&d, "v2");
        let requested = k.join("pod/mount");
        let (live, moved) = (a.join("pod/mount"), b.join("pod/mount"));
        let t1 = d
            .inner
            .publish_target(
                "target_path",
                &requested.to_string_lossy(),
                Want {
                    volume_id: "v1",
                    kind: PublicationKind::Publish,
                },
            )
            .unwrap();
        let keys = op_keys("v1", &t1);
        assert_eq!(
            keys,
            [
                format!("node:{}", live.display()),
                format!("req:{}", requested.display()),
                "vol:v1".to_owned(),
            ]
        );
        let g1 = d.inner.begin(&keys).unwrap();

        retarget(&k, &b);
        let e = d
            .node_publish_volume(&publish_req("v2", &requested))
            .unwrap_err();
        assert_eq!(e.code(), Code::Aborted, "{e}");
        assert!(e.message().contains("req:"), "{e}");
        assert!(!moved.exists() && !moved.is_symlink(), "v2 not published");
        assert!(d.publication_records().is_empty());

        let rec1 = d.volume("v1").unwrap();
        d.inner
            .publish_recorded(&rec1, &t1, PublicationKind::Publish, false)
            .unwrap();
        drop(g1);
        let [p1] = <[PublicationRecord; 1]>::try_from(d.publication_records()).unwrap();
        assert_eq!(
            (p1.volume_id.as_str(), p1.target.as_path()),
            ("v1", live.as_path())
        );
        for _retry in 0..2 {
            let e = d
                .node_publish_volume(&publish_req("v2", &requested))
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(!moved.exists() && !moved.is_symlink(), "v2 not published");
            assert_record_kept(&d, "v1", &p1);
        }

        retarget(&k, &a);
        unpublish(&d, "v1", &requested).unwrap();
        delete(&d, "v1").unwrap();
        delete(&d, "v2").unwrap();
    }

    /// Every entry beneath `dir` with its kind, contents and modification
    /// time: equal snapshots prove nothing was created, rewritten, renamed
    /// or removed.
    fn tree_snapshot(dir: &Path) -> Vec<(PathBuf, bool, Vec<u8>, std::time::SystemTime)> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let path = e.unwrap().path();
                let md = std::fs::symlink_metadata(&path).unwrap();
                let bytes = if md.is_file() {
                    std::fs::read(&path).unwrap()
                } else {
                    Vec::new()
                };
                if md.is_dir() {
                    stack.push(path.clone());
                }
                out.push((path, md.is_dir(), bytes, md.modified().unwrap()));
            }
        }
        out.sort();
        out
    }

    /// `records` as a driver before Astra R12 stored them: the
    /// `legacy` ones without `requestedTargetPathsComplete` (with `r10`,
    /// with the single-path `requestedTargetPath` too); the others as now.
    fn put_mixed_publications(base: &Path, records: &[(PublicationRecord, bool)], r10: bool) {
        let raw: Vec<serde_json::Value> = records
            .iter()
            .map(|(r, legacy)| {
                let mut v = serde_json::to_value(r).unwrap();
                if *legacy {
                    let o = v.as_object_mut().unwrap();
                    assert!(o.remove("requestedTargetPathsComplete").is_some());
                    if r10 {
                        let one = o.remove("requestedTargetPaths").unwrap();
                        let [one] =
                            <[serde_json::Value; 1]>::try_from(one.as_array().unwrap().clone())
                                .unwrap();
                        o.insert("requestedTargetPath".into(), one);
                    }
                }
                v
            })
            .collect();
        std::fs::write(
            base.join("storage/state/publications.json"),
            serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();
    }

    /// Astra R14 P1: while the state directory holds an incomplete legacy
    /// publication or stage record — written without
    /// `requestedTargetPathsComplete`, or with the R10 single-path
    /// `requestedTargetPath` — the pre-upgrade gate
    /// ([`crate::check_upgrade_ready`]) and `LocalDriver::open` refuse
    /// start-up with `FAILED_PRECONDITION` naming the count and the records,
    /// before anything under the storage root is created, rewritten or
    /// removed. An unreadable or corrupt `publications.json` fails too
    /// (never skipped as "no records"). Once the previous driver has
    /// drained the legacy records, both succeed at once, and the remaining
    /// complete publication is torn down normally.
    #[test]
    fn pre_upgrade_gate_refuses_start_up_until_legacy_records_are_drained() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let mut c = config(&base);
        c.stage_unstage = false;
        c.publish_mode = PublishMode::Symlink;
        let state = base.join("storage/state");
        let d = LocalDriver::open(c.clone()).unwrap();
        create(&d, "v");
        let (modern, legacy_pub) = (
            base.join("pods/p1/pv1/mount"),
            base.join("pods/p2/pv1/mount"),
        );
        for t in [&modern, &legacy_pub] {
            std::fs::create_dir_all(t.parent().unwrap()).unwrap();
            d.node_publish_volume(&publish_req("v", t)).unwrap();
        }
        let records = d.publication_records();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r.requested_target_paths_complete));
        let modern_rec = records.iter().find(|r| r.target == modern).unwrap().clone();
        let legacy_rec = records
            .iter()
            .find(|r| r.target == legacy_pub)
            .unwrap()
            .clone();
        let stage_target = base.join("plugins/pv1/globalmount");
        let stage_rec = PublicationRecord {
            target: stage_target.clone(),
            kind: PublicationKind::Stage,
            requested_target_paths: BTreeSet::from([stage_target.clone()]),
            ..legacy_rec.clone()
        };
        drop(d);
        assert!(crate::check_upgrade_ready(&state).is_ok(), "all complete");

        let refused = |want: usize, names: &[&Path]| {
            let before = tree_snapshot(&base.join("storage"));
            let e = crate::check_upgrade_ready(&state).unwrap_err();
            let e2 = LocalDriver::open(c.clone()).unwrap_err();
            let e3 =
                LocalDriver::open_with_runner(c.clone(), Arc::new(FakeBtrfs::new())).unwrap_err();
            for e in [&e, &e2, &e3] {
                assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
                let m = e.message();
                assert!(m.contains(&format!("{want} incomplete legacy")), "{m}");
                for n in names {
                    assert!(m.contains(&*n.to_string_lossy()), "{m}");
                }
            }
            assert_eq!(tree_snapshot(&base.join("storage")), before, "untouched");
            assert!(modern.is_symlink() && legacy_pub.is_symlink(), "kept live");
        };
        // Absent field: a legacy publication and a legacy stage record next
        // to a complete publication.
        put_mixed_publications(
            &base,
            &[
                (modern_rec.clone(), false),
                (legacy_rec.clone(), true),
                (stage_rec.clone(), true),
            ],
            false,
        );
        refused(2, &[&legacy_pub, &stage_target]);
        // R10 single-path `requestedTargetPath`.
        put_mixed_publications(
            &base,
            &[(modern_rec.clone(), false), (legacy_rec.clone(), true)],
            true,
        );
        refused(1, &[&legacy_pub]);
        // A legacy stage record alone.
        put_mixed_publications(&base, &[(stage_rec, true)], false);
        refused(1, &[&stage_target]);

        // Unreadable / corrupt `publications.json`: the error, never "ready".
        let pubs = state.join("publications.json");
        std::fs::write(&pubs, b"[{\"volumeId\":").unwrap();
        let before = tree_snapshot(&base.join("storage"));
        assert_eq!(
            crate::check_upgrade_ready(&state).unwrap_err().code(),
            Code::Internal
        );
        assert_eq!(
            LocalDriver::open(c.clone()).unwrap_err().code(),
            Code::Internal
        );
        assert_eq!(tree_snapshot(&base.join("storage")), before, "untouched");
        std::fs::remove_file(&pubs).unwrap();
        std::fs::create_dir(&pubs).unwrap();
        assert!(
            crate::check_upgrade_ready(&state).is_err(),
            "EISDIR propagated"
        );
        assert!(LocalDriver::open(c.clone()).is_err());
        std::fs::remove_dir(&pubs).unwrap();

        // Drained: the previous driver unpublished the legacy publication
        // and its record; only the complete one remains.
        std::fs::remove_file(&legacy_pub).unwrap();
        put_mixed_publications(&base, &[(modern_rec.clone(), false)], false);
        crate::check_upgrade_ready(&state).unwrap();
        let d = LocalDriver::open(c.clone()).unwrap();
        assert_eq!(d.publication_records(), vec![modern_rec]);
        unpublish(&d, "v", &modern).unwrap();
        assert!(!modern.exists() && !modern.is_symlink());
        delete(&d, "v").unwrap();
        drop(d);
        // A fresh node (no state directory at all) passes too.
        crate::check_upgrade_ready(&base.join("no-such-storage/state")).unwrap();
    }

    /// Astra R15 P1: a `publications.json` that is a symlink — dangling, to
    /// an empty `[]` file, or even to a faithful copy of the live records —
    /// is never read as "no publications" (`std::fs::read` followed it, so a
    /// dangling one looked absent and `DeleteVolume` could erase a volume
    /// that is still published). Both the pre-upgrade gate and
    /// `LocalDriver::open` refuse with `INTERNAL`, nothing under the storage
    /// root changes, and once the real file is back the live publication
    /// still blocks `DeleteVolume`.
    #[test]
    fn publications_json_symlink_is_refused_never_read_as_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let mut c = config(&base);
        c.stage_unstage = false;
        c.publish_mode = PublishMode::Symlink;
        let state = base.join("storage/state");
        let pubs = state.join("publications.json");
        let d = LocalDriver::open(c.clone()).unwrap();
        create(&d, "v");
        let target = base.join("pods/p1/pv1/mount");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        d.node_publish_volume(&publish_req("v", &target)).unwrap();
        let live = d.publication_records();
        assert_eq!(live.len(), 1);
        drop(d);
        let real = std::fs::read(&pubs).unwrap();
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("empty.json"), b"[]").unwrap();
        std::fs::write(outside.join("copy.json"), &real).unwrap();
        for dest in [
            outside.join("missing.json"),
            outside.join("empty.json"),
            outside.join("copy.json"),
        ] {
            std::fs::remove_file(&pubs).unwrap();
            std::os::unix::fs::symlink(&dest, &pubs).unwrap();
            let before = tree_snapshot(&base.join("storage"));
            let e = crate::check_upgrade_ready(&state).unwrap_err();
            let e2 = LocalDriver::open(c.clone()).unwrap_err();
            let e3 =
                LocalDriver::open_with_runner(c.clone(), Arc::new(FakeBtrfs::new())).unwrap_err();
            for e in [&e, &e2, &e3] {
                assert_eq!(e.code(), Code::Internal, "{} -> {e}", dest.display());
                assert!(e.message().contains("symlink"), "{e}");
            }
            assert_eq!(tree_snapshot(&base.join("storage")), before, "untouched");
            assert!(target.is_symlink(), "publication kept live");
        }
        // The real file back: the live publication still blocks deletion.
        std::fs::remove_file(&pubs).unwrap();
        std::fs::write(&pubs, &real).unwrap();
        crate::check_upgrade_ready(&state).unwrap();
        let d = LocalDriver::open(c.clone()).unwrap();
        assert_eq!(d.publication_records(), live);
        assert_eq!(
            delete(&d, "v").unwrap_err().code(),
            Code::FailedPrecondition
        );
        unpublish(&d, "v", &target).unwrap();
        delete(&d, "v").unwrap();
    }

    /// Astra R14 P1: with only complete records (everything this driver
    /// writes), publications of two volumes at `.../pv1/mount` and
    /// `.../pv2/mount` — the same leaf `mount` the legacy fail-closed check
    /// keys on — never block each other: both publish, pass the
    /// pre-upgrade gate across a restart, and unpublish cleanly.
    #[test]
    fn complete_publications_of_two_volumes_never_block_each_other() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let mut c = config(&base);
        c.stage_unstage = false;
        c.publish_mode = PublishMode::Symlink;
        let open = || LocalDriver::open_with_runner(c.clone(), Arc::new(FakeBtrfs::new())).unwrap();
        let d = open();
        create(&d, "v1");
        create(&d, "v2");
        let pods = base.join("pods/p/volumes/kubernetes.io~csi");
        let (t1, t2) = (pods.join("pv1/mount"), pods.join("pv2/mount"));
        for _round in 0..2 {
            for (id, t) in [("v1", &t1), ("v2", &t2)] {
                std::fs::create_dir_all(t.parent().unwrap()).unwrap();
                d.node_publish_volume(&publish_req(id, t)).unwrap();
                d.node_publish_volume(&publish_req(id, t)).unwrap();
            }
            assert!(
                d.publication_records()
                    .iter()
                    .all(|r| r.requested_target_paths_complete)
            );
            assert!(t1.is_symlink() && t2.is_symlink());
        }
        drop(d);
        crate::check_upgrade_ready(&base.join("storage/state")).unwrap();
        let d = open();
        assert_eq!(d.publication_records().len(), 2);
        unpublish(&d, "v1", &t1).unwrap();
        assert!(!t1.is_symlink() && t2.is_symlink(), "v2 untouched");
        unpublish(&d, "v2", &t2).unwrap();
        assert!(!t2.is_symlink());
        // Re-publish both again (in the other order) and tear down.
        for (id, t) in [("v2", &t2), ("v1", &t1)] {
            d.node_publish_volume(&publish_req(id, t)).unwrap();
        }
        unpublish(&d, "v2", &t2).unwrap();
        unpublish(&d, "v1", &t1).unwrap();
        assert!(d.publication_records().is_empty());
        delete(&d, "v1").unwrap();
        delete(&d, "v2").unwrap();
    }
}
