//! Backup coverage, restore prerequisite, and offline-evidence-limit checks.
//!
//! Checking that a backup file or directory exists and is non-empty (or passes
//! a checksum) NEVER proves that it can be restored cleanly or that it is
//! crash-consistent with PV data; every artifact and check records
//! `restore_verified: false`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use rustkube_server_single::redact::redact_text;
use serde_json::json;

use crate::migrate::source;

use super::storage::{SnapshotInventory, path_within};
use super::{Check, Status};

/// Evidence that cannot be established by an offline, read-only preflight.
pub(super) const OFFLINE_LIMITS: [&str; 6] = [
    "restore drill not executed: checking backup presence or checksums does not prove the backup can be restored cleanly",
    "off-host durability not verified: confirm backups are replicated outside the target host failure domain",
    "point-in-time consistency between the control-plane snapshot and separate PV/hostPath backups is not verified",
    "live writer fencing is not verified: confirm K3s/k3s-agent, containerd, pods, and open mount namespaces are stopped on every node",
    "live image pullability from external or unprobed registries (including private credentials) is not verified",
    "external consumers of legacy ServiceAccount tokens (CI/CD, scripts, monitoring) cannot be discovered from cluster state",
];

/// Inputs for backup preflight checks.
pub(super) struct BackupInput<'a> {
    pub(super) source: Option<&'a Path>,
    pub(super) data_dir: Option<&'a Path>,
    pub(super) k3s_storage_root: Option<&'a Path>,
    pub(super) inv: Option<&'a SnapshotInventory>,
    pub(super) backup_snapshots: &'a [PathBuf],
    pub(super) pv_backups: &'a BTreeMap<String, PathBuf>,
    pub(super) k3s_token_file: Option<&'a Path>,
    pub(super) k3s_tls_backup: Option<&'a Path>,
    pub(super) k3s_encryption_config: Option<&'a Path>,
    pub(super) has_target_kms: bool,
}

/// Evaluates `backup.control_plane`, `backup.pv_data`,
/// `backup.restore_prerequisites`, and `backup.offline_evidence`.
pub(super) fn evaluate(input: &BackupInput<'_>) -> Vec<Check> {
    vec![
        eval_control_plane_backups(input),
        eval_pv_backups(input),
        eval_restore_prerequisites(input),
        eval_offline_evidence(),
    ]
}

#[allow(clippy::too_many_lines)]
fn eval_control_plane_backups(input: &BackupInput<'_>) -> Check {
    if input.backup_snapshots.is_empty() {
        return Check::unverified(
            "backup.control_plane",
            "backup",
            "no control-plane backup snapshot supplied; backup presence was not checked",
            "take a fresh off-host backup snapshot before cutover and pass --backup-snapshot PATH \
             (control-plane snapshots do NOT include PV or hostPath data)",
            json!({
                "supplied": 0,
                "restore_verified": false,
            }),
        );
    }

    let source_canon = input.source.and_then(|p| std::fs::canonicalize(p).ok());
    let data_canon = input.data_dir.and_then(|p| std::fs::canonicalize(p).ok());
    let k3s_canon = input
        .k3s_storage_root
        .and_then(|p| std::fs::canonicalize(p).ok());

    let mut artifacts = Vec::new();
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    let mut distinct_from_source = 0usize;

    let mut sorted = input.backup_snapshots.to_vec();
    sorted.sort();
    sorted.dedup();

    for path in &sorted {
        let p_str = path.display().to_string();
        match inspect_snapshot_backup(path) {
            Ok(info) => {
                let canon = std::fs::canonicalize(path).ok();
                let same_as_source = source_canon.is_some() && canon == source_canon;
                if !same_as_source {
                    distinct_from_source += 1;
                }
                let inside_data = match (&canon, &data_canon) {
                    (Some(c), Some(d)) => path_within(c, d),
                    _ => input.data_dir.is_some_and(|d| path_within(path, d)),
                };
                let inside_k3s = match (&canon, &k3s_canon) {
                    (Some(c), Some(k)) => path_within(c, k),
                    _ => input.k3s_storage_root.is_some_and(|k| path_within(path, k)),
                };
                if inside_data || inside_k3s {
                    warnings.push(format!(
                        "backup `{p_str}` lives inside the target data-dir or K3s storage root; copy it off-host"
                    ));
                }
                if let Some(w) = &info.warning {
                    warnings.push(format!("`{p_str}`: {w}"));
                }
                artifacts.push(json!({
                    "path": p_str,
                    "ok": true,
                    "format": info.format,
                    "bytes": info.bytes,
                    "same_as_source": same_as_source,
                    "inside_target_or_k3s_root": inside_data || inside_k3s,
                    "checksum_note": info.checksum_note,
                    "warning": info.warning,
                    "restore_verified": false,
                }));
            }
            Err(why) => {
                let safe = redact_text(&why).into_owned();
                failures.push(format!("`{p_str}`: {safe}"));
                artifacts.push(json!({
                    "path": p_str,
                    "ok": false,
                    "error": safe,
                    "restore_verified": false,
                }));
            }
        }
    }

    if failures.is_empty() && input.source.is_some() && distinct_from_source == 0 {
        warnings.push(
            "the only supplied --backup-snapshot points to the same file as <SOURCE>; keep an \
             independent off-host copy before cutover"
                .to_owned(),
        );
    }

    let details = json!({
        "supplied": sorted.len(),
        "artifacts": artifacts,
        "restore_verified": false,
    });

    if !failures.is_empty() {
        return Check::block(
            "backup.control_plane",
            "backup",
            format!(
                "{} control-plane backup snapshot(s) failed presence/readability checks: {}",
                failures.len(),
                failures.join("; ")
            ),
            "replace missing, empty, or corrupt backups with a fresh verified backup snapshot \
             (for SQLite, checkpoint a copy first so state.db-wal is empty)",
            details,
        );
    }
    if !warnings.is_empty() {
        return Check::new(
            Status::Warn,
            "backup.control_plane",
            "backup",
            format!(
                "control-plane backup snapshot(s) are present and readable (NOT restore-tested): {}",
                warnings.join("; ")
            ),
            "store at least one independent copy off-host and validate with a restore drill",
            details,
        );
    }
    Check::new(
        Status::Pass,
        "backup.control_plane",
        "backup",
        format!(
            "{} control-plane backup snapshot(s) are present and structurally readable \
             (NOT restore-tested; presence does not prove recoverability)",
            sorted.len()
        ),
        "",
        details,
    )
}

struct SnapshotBackupInfo {
    format: &'static str,
    bytes: u64,
    checksum_note: String,
    warning: Option<String>,
}

fn inspect_snapshot_backup(path: &Path) -> Result<SnapshotBackupInfo, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot stat: {e}"))?;
    if !meta.is_file() {
        return Err("is not a regular file".to_owned());
    }
    if meta.len() == 0 {
        return Err("file is empty (0 bytes)".to_owned());
    }
    let mut head = [0u8; 8];
    let n = std::fs::File::open(path)
        .and_then(|mut f| f.read(&mut head))
        .map_err(|e| format!("cannot read: {e}"))?;
    if n == 8 && head == rk_raft_store_snapshot::MAGIC {
        let rep = rk_raft_store_snapshot::verify_file(path)
            .map_err(|e| format!("rksnap verify failed: {e}"))?;
        return Ok(SnapshotBackupInfo {
            format: "rksnap",
            bytes: meta.len(),
            checksum_note: format!(
                "rksnap checksum verified (head_rev={}, keys={}); NOT restore-tested",
                rep.header.head_rev.get(),
                rep.header.key_count
            ),
            warning: None,
        });
    }
    let src = source::read(path, None).map_err(|e| format!("snapshot read failed: {e}"))?;
    let has_sha = src.notes.iter().any(|note| {
        note.to_ascii_lowercase().contains("sha-256")
            || note.to_ascii_lowercase().contains("sha256")
    });
    let warning = if src.format == source::Format::Etcd && !has_sha {
        Some("etcd snapshot has no SHA-256 trailer to verify".to_owned())
    } else if src.format == source::Format::Bundle {
        Some("JSON bundle backup has no embedded integrity checksum".to_owned())
    } else {
        None
    };
    Ok(SnapshotBackupInfo {
        format: src.format.name(),
        bytes: meta.len(),
        checksum_note: if has_sha {
            "SHA-256 trailer verified; NOT restore-tested".to_owned()
        } else {
            "readable structure; NOT restore-tested".to_owned()
        },
        warning,
    })
}

#[allow(clippy::too_many_lines)]
fn eval_pv_backups(input: &BackupInput<'_>) -> Check {
    let Some(inv) = input.inv else {
        return Check::unverified(
            "backup.pv_data",
            "backup",
            "source snapshot not loaded; PV data backup coverage could not be checked",
            "pass <SOURCE> and --pv-backup PV_NAME=PATH for each PersistentVolume",
            json!({
                "snapshot_loaded": false,
                "supplied_pv_backups": input.pv_backups.len(),
                "restore_verified": false,
            }),
        );
    };

    let data_pvs: Vec<(&str, &str)> = inv
        .pvs
        .iter()
        .filter(|pv| pv.holds_data)
        .map(|pv| (pv.name.as_str(), pv.path.as_str()))
        .collect();

    if data_pvs.is_empty() && input.pv_backups.is_empty() {
        return Check::new(
            Status::Pass,
            "backup.pv_data",
            "backup",
            "no PersistentVolumes in snapshot require separate PV data backups",
            "",
            json!({ "pv_count": 0, "restore_verified": false }),
        );
    }

    let pv_names: BTreeSet<&str> = data_pvs.iter().map(|(n, _)| *n).collect();
    let unknown: Vec<&str> = input
        .pv_backups
        .keys()
        .filter(|k| !pv_names.contains(k.as_str()))
        .map(String::as_str)
        .collect();

    let mut covered = Vec::new();
    let mut uncovered = Vec::new();
    let mut failures = Vec::new();

    for (pv_name, pv_path) in &data_pvs {
        let Some(backup_path) = input.pv_backups.get(*pv_name) else {
            uncovered.push(*pv_name);
            continue;
        };
        let b_str = backup_path.display().to_string();
        match inspect_non_empty_artifact(backup_path) {
            Ok((kind, size_note)) => {
                let overlapping =
                    !pv_path.is_empty() && paths_overlap(backup_path, Path::new(pv_path));
                if overlapping {
                    failures.push(format!(
                        "PV `{pv_name}` backup `{b_str}` overlaps the live PV path `{pv_path}`"
                    ));
                } else {
                    covered.push(json!({
                        "pv": pv_name,
                        "backup_path": b_str,
                        "kind": kind,
                        "size_note": size_note,
                        "contents_inspected": false,
                        "restore_verified": false,
                    }));
                }
            }
            Err(why) => {
                failures.push(format!("PV `{pv_name}` backup `{b_str}`: {why}"));
            }
        }
    }

    let details = json!({
        "pv_count": data_pvs.len(),
        "covered": covered,
        "uncovered": uncovered,
        "unknown_pv_backups": unknown,
        "failures": failures,
        "restore_verified": false,
    });

    if !failures.is_empty() {
        return Check::block(
            "backup.pv_data",
            "backup",
            format!(
                "{} PV data backup artifact(s) failed validation: {}",
                failures.len(),
                failures.join("; ")
            ),
            "supply an existing, non-empty backup file or directory separate from the live PV \
             path for every PersistentVolume (control-plane snapshots do NOT include PV data)",
            details,
        );
    }

    if !uncovered.is_empty() {
        if input.pv_backups.is_empty() {
            return Check::unverified(
                "backup.pv_data",
                "backup",
                format!(
                    "{} PersistentVolume(s) have no --pv-backup supplied (control-plane snapshots \
                     do NOT contain PV or hostPath data): {}",
                    uncovered.len(),
                    uncovered.join(", ")
                ),
                "back up each PV's data separately before cutover and pass --pv-backup PV_NAME=PATH",
                details,
            );
        }
        return Check::block(
            "backup.pv_data",
            "backup",
            format!(
                "incomplete PV data backup coverage: {} of {} PV(s) have no --pv-backup entry: {}",
                uncovered.len(),
                data_pvs.len(),
                uncovered.join(", ")
            ),
            "pass --pv-backup PV_NAME=PATH for every remaining PersistentVolume",
            details,
        );
    }

    if !unknown.is_empty() {
        return Check::new(
            Status::Warn,
            "backup.pv_data",
            "backup",
            format!(
                "all {} snapshot PV(s) have separate non-empty backup artifacts (NOT restore-tested), \
                 but --pv-backup also named unknown PV(s): {}",
                data_pvs.len(),
                unknown.join(", ")
            ),
            "remove stale --pv-backup names and confirm each backup with a restore drill",
            details,
        );
    }

    Check::new(
        Status::Pass,
        "backup.pv_data",
        "backup",
        format!(
            "all {} PersistentVolume(s) have separate non-empty backup artifacts \
             (contents NOT inspected; NOT restore-tested)",
            data_pvs.len()
        ),
        "",
        details,
    )
}

fn eval_restore_prerequisites(input: &BackupInput<'_>) -> Check {
    let encrypted_keys = input.inv.map_or(0, |i| i.encrypted_keys);
    let mut present = Vec::new();
    let mut missing_or_bad = Vec::new();
    let mut omitted = Vec::new();

    for (label, flag, opt_path, required_now) in [
        (
            "k3s_token_file",
            "--k3s-token-file",
            input.k3s_token_file,
            false,
        ),
        (
            "k3s_tls_backup",
            "--k3s-tls-backup",
            input.k3s_tls_backup,
            false,
        ),
        (
            "k3s_encryption_config",
            "--k3s-encryption-config",
            input.k3s_encryption_config,
            encrypted_keys > 0,
        ),
    ] {
        match opt_path {
            Some(p) => match inspect_non_empty_artifact(p) {
                Ok((kind, size_note)) => present.push(json!({
                    "name": label,
                    "flag": flag,
                    "path": p.display().to_string(),
                    "kind": kind,
                    "size_note": size_note,
                    "contents_inspected": false,
                    "restore_verified": false,
                })),
                Err(why) => missing_or_bad.push(format!("{flag} `{}`: {why}", p.display())),
            },
            None if required_now => {
                missing_or_bad.push(format!(
                    "{flag} is required because the snapshot contains {encrypted_keys} encrypted (k8s:enc:) key(s)"
                ));
            }
            None => omitted.push(format!("{label} ({flag})")),
        }
    }

    let details = json!({
        "present": present,
        "missing_or_invalid": missing_or_bad,
        "omitted": omitted,
        "encrypted_keys_in_snapshot": encrypted_keys,
        "has_target_kms": input.has_target_kms,
        "contents_inspected": false,
        "restore_verified": false,
    });

    if !missing_or_bad.is_empty() {
        return Check::block(
            "backup.restore_prerequisites",
            "backup",
            format!(
                "missing or invalid restore prerequisite(s): {}",
                missing_or_bad.join("; ")
            ),
            "supply existing, non-empty restore prerequisite files/archives (contents are never printed)",
            details,
        );
    }
    if !omitted.is_empty() {
        let mut fix = "pass the omitted prerequisite flags to verify their presence before cutover"
            .to_owned();
        if input.has_target_kms {
            fix.push_str("; also keep an off-host backup of your target RustKube KMS key/config");
        }
        return Check::unverified(
            "backup.restore_prerequisites",
            "backup",
            format!(
                "{} restore prerequisite(s) were not supplied: {}",
                omitted.len(),
                omitted.join(", ")
            ),
            fix,
            details,
        );
    }
    Check::new(
        Status::Pass,
        "backup.restore_prerequisites",
        "backup",
        "all supplied restore prerequisites exist and are non-empty \
         (contents NOT inspected; NOT restore-tested)",
        if input.has_target_kms {
            "also keep an off-host backup of your target RustKube KMS key/config"
        } else {
            ""
        },
        details,
    )
}

fn eval_offline_evidence() -> Check {
    Check::unverified(
        "backup.offline_evidence",
        "backup",
        "offline preflight cannot prove backup restorability, off-host durability, crash consistency, \
         or live writer fencing; run an independent restore drill before cutover",
        "verify each item in `offline_limits` manually (or on an isolated staging host) prior to cutover",
        json!({
            "offline_only_limit": true,
            "restore_verified": false,
            "items": OFFLINE_LIMITS,
        }),
    )
}

/// Checks that `path` exists and is a non-empty regular file or non-empty
/// directory. Never reads file contents.
fn inspect_non_empty_artifact(path: &Path) -> Result<(&'static str, String), String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot stat: {e}"))?;
    if meta.is_file() {
        if meta.len() == 0 {
            return Err("file is empty (0 bytes)".to_owned());
        }
        return Ok(("file", format!("{} bytes", meta.len())));
    }
    if meta.is_dir() {
        let mut rd = std::fs::read_dir(path).map_err(|e| format!("cannot read dir: {e}"))?;
        if rd.next().is_none() {
            return Err("directory is empty".to_owned());
        }
        return Ok(("dir", "non-empty directory".to_owned()));
    }
    Err("is neither a regular file nor a directory".to_owned())
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        return path_within(&ca, &cb) || path_within(&cb, &ca);
    }
    path_within(a, b) || path_within(b, a)
}
