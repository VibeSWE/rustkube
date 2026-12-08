//! Sidecar integrity manifest and restore-prep verification for exported K3s
//! etcd v3 snapshots (`<snapshot>.manifest.json`).
//!
//! Every export writes both the etcd v3 bbolt snapshot (with its 32-byte
//! SHA-256 trailer) and a deterministic JSON manifest recording the exact byte
//! length, whole-file SHA-256, database SHA-256 (matching the trailer), live
//! key count (`exported_keys`), head/compaction revisions, and Secrets
//! encryption expectation.
//!
//! [`verify_export_bytes`] and [`verify_export_files`] fail closed
//! ([`ErrorKind::Corrupt`]) on any missing/malformed manifest field (including
//! missing `exported_keys`), byte-length truncation or extension, SHA-256
//! mismatch, flipped trailer, corrupt bbolt structure, key-count mismatch,
//! revision mismatch, or undecrypted RustKube Secret ciphertext.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ring::digest;
use rustix::fs::RenameFlags;
use serde_json::{Map, Value};

use crate::json::{self, Obj};

use super::export_bolt::SHA_TRAILER_LEN;
use super::{Error, ErrorKind, bolt};

/// Sidecar manifest format version.
pub const MANIFEST_FORMAT_VERSION: u32 = 1;

/// Integrity sidecar written alongside an exported etcd v3 snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportManifest {
    /// Schema version (must equal [`MANIFEST_FORMAT_VERSION`]).
    pub format_version: u32,
    /// Hex SHA-256 of the source `RKSNAP` archive.
    pub source_rksnap_sha256: String,
    /// Hex SHA-256 of the entire exported etcd snapshot file (incl. 32-byte trailer).
    pub snapshot_sha256: String,
    /// Hex SHA-256 of the bbolt DB pages (must match the 32-byte trailer).
    pub snapshot_db_sha256: String,
    /// Exact byte length of the exported etcd snapshot file.
    pub snapshot_bytes: u64,
    /// Exact number of live keys in the etcd `key` bucket.
    pub exported_keys: u64,
    /// Recovered etcd head revision.
    pub head_rev: u64,
    /// Recovered etcd compaction floor.
    pub compacted_rev: u64,
    /// Target K3s Secrets encryption mode (`"identity"`, `"aescbc:v1:<k>"`, …).
    pub secrets_encryption_mode: String,
    /// Expected prefix on exported Secrets (`None` = plaintext).
    pub secrets_expected_prefix: Option<String>,
    /// F-048: storage key prefix -> expected `k8s:enc:` value prefix of every
    /// other resource the target encryption configuration encrypts (absent
    /// in a manifest = none).
    pub encrypted_prefixes: BTreeMap<String, String>,
    /// Per-resource object counts.
    pub resources: BTreeMap<String, u64>,
}

impl ExportManifest {
    /// Deterministic JSON encoding of this manifest.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut res = Obj::new();
        for (k, v) in &self.resources {
            res = res.num(k, *v);
        }
        let prefix_raw = match &self.secrets_expected_prefix {
            Some(p) => json::string(p),
            None => "null".to_owned(),
        };
        let mut enc = Obj::new();
        for (k, v) in &self.encrypted_prefixes {
            enc = enc.str(k, v);
        }
        Obj::new()
            .num("format_version", u64::from(self.format_version))
            .str("source_rksnap_sha256", &self.source_rksnap_sha256)
            .str("snapshot_sha256", &self.snapshot_sha256)
            .str("snapshot_db_sha256", &self.snapshot_db_sha256)
            .num("snapshot_bytes", self.snapshot_bytes)
            .num("exported_keys", self.exported_keys)
            .num("head_rev", self.head_rev)
            .num("compacted_rev", self.compacted_rev)
            .str("secrets_encryption_mode", &self.secrets_encryption_mode)
            .raw("secrets_expected_prefix", &prefix_raw)
            .raw("encrypted_prefixes", &enc.finish())
            .raw("resources", &res.finish())
            .finish()
    }

    /// Strictly parses a manifest JSON document, failing closed (`Corrupt`) if
    /// any mandatory field (including `exported_keys`) is missing or malformed.
    pub fn parse_strict(bytes: &[u8]) -> Result<Self, Error> {
        let doc: Value = serde_json::from_slice(bytes)
            .map_err(|e| corrupt_manifest(format!("invalid JSON: {e}")))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| corrupt_manifest("manifest root must be a JSON object"))?;

        let fv = req_u64(obj, "format_version")?;
        let format_version = u32::try_from(fv)
            .map_err(|_e| corrupt_manifest(format!("invalid format_version {fv}")))?;
        if format_version != MANIFEST_FORMAT_VERSION {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "unsupported export manifest format_version {format_version} (expected {MANIFEST_FORMAT_VERSION})"
                ),
            ));
        }

        let source_rksnap_sha256 = req_hex64(obj, "source_rksnap_sha256")?;
        let snapshot_sha256 = req_hex64(obj, "snapshot_sha256")?;
        let snapshot_db_sha256 = req_hex64(obj, "snapshot_db_sha256")?;
        let snapshot_bytes = req_u64(obj, "snapshot_bytes")?;
        let exported_keys = req_u64(obj, "exported_keys")?;
        let head_rev = req_u64(obj, "head_rev")?;
        let compacted_rev = req_u64(obj, "compacted_rev")?;
        let secrets_encryption_mode = req_nonempty_str(obj, "secrets_encryption_mode")?;
        let secrets_expected_prefix = match obj.get("secrets_expected_prefix") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(_) => {
                return Err(corrupt_manifest(
                    "field `secrets_expected_prefix` must be null or a non-empty string",
                ));
            }
        };
        let mut encrypted_prefixes = BTreeMap::new();
        if let Some(emap) = obj.get("encrypted_prefixes") {
            let map = emap.as_object().ok_or_else(|| {
                corrupt_manifest("field `encrypted_prefixes` must be a JSON object")
            })?;
            for (k, v) in map {
                let p = v
                    .as_str()
                    .filter(|p| k.starts_with("/registry/") && p.starts_with("k8s:enc:"))
                    .ok_or_else(|| {
                        corrupt_manifest(format!(
                            "encrypted_prefixes.{k} must map a /registry/ key prefix to a `k8s:enc:` prefix"
                        ))
                    })?;
                encrypted_prefixes.insert(k.clone(), p.to_owned());
            }
        }
        let mut resources = BTreeMap::new();
        if let Some(rmap) = obj.get("resources") {
            let map = rmap
                .as_object()
                .ok_or_else(|| corrupt_manifest("field `resources` must be a JSON object"))?;
            for (k, v) in map {
                let n = v.as_u64().ok_or_else(|| {
                    corrupt_manifest(format!("resources.{k} must be an unsigned integer"))
                })?;
                resources.insert(k.clone(), n);
            }
        }
        Ok(Self {
            format_version,
            source_rksnap_sha256,
            snapshot_sha256,
            snapshot_db_sha256,
            snapshot_bytes,
            exported_keys,
            head_rev,
            compacted_rev,
            secrets_encryption_mode,
            secrets_expected_prefix,
            encrypted_prefixes,
            resources,
        })
    }
}

/// Result of restore-prep verification ([`verify_export_bytes`] / [`verify_export_files`]).
#[derive(Debug)]
pub struct VerifiedExport {
    /// Verified manifest.
    pub manifest: ExportManifest,
    /// Live keys decoded from the etcd snapshot.
    pub key_count: usize,
    /// Verified head revision.
    pub head_rev: u64,
    /// Verified compaction floor.
    pub compacted_rev: u64,
    /// Count of `/registry/secrets/` keys verified against the expected prefix.
    pub secret_count: usize,
}

#[cold]
#[inline(never)]
fn corrupt_manifest(msg: impl Into<String>) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!("export manifest: {}", msg.into()),
    )
}

#[cold]
#[inline(never)]
pub(crate) fn corrupt_export(msg: impl Into<String>) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!("exported etcd snapshot: {}", msg.into()),
    )
}

fn req_u64(obj: &Map<String, Value>, field: &str) -> Result<u64, Error> {
    obj.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| corrupt_manifest(format!("missing or invalid integer field `{field}`")))
}

fn req_nonempty_str(obj: &Map<String, Value>, field: &str) -> Result<String, Error> {
    let s = obj
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| corrupt_manifest(format!("missing or invalid string field `{field}`")))?;
    if s.is_empty() {
        return Err(corrupt_manifest(format!(
            "field `{field}` must not be empty"
        )));
    }
    Ok(s.to_owned())
}

fn req_hex64(obj: &Map<String, Value>, field: &str) -> Result<String, Error> {
    let s = req_nonempty_str(obj, field)?;
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(corrupt_manifest(format!(
            "field `{field}` must be a 64-character hex SHA-256"
        )));
    }
    Ok(s.to_ascii_lowercase())
}

/// Restore-prep integrity verification on raw snapshot + manifest bytes.
pub fn verify_export_bytes(
    snapshot_bytes: &[u8],
    manifest_bytes: &[u8],
) -> Result<VerifiedExport, Error> {
    let manifest = ExportManifest::parse_strict(manifest_bytes)?;
    let actual_len = u64::try_from(snapshot_bytes.len()).unwrap_or(u64::MAX);
    if actual_len != manifest.snapshot_bytes {
        return Err(corrupt_export(format!(
            "byte length {actual_len} does not match manifest snapshot_bytes {} (truncated or partial export)",
            manifest.snapshot_bytes
        )));
    }
    let file_digest = digest::digest(&digest::SHA256, snapshot_bytes);
    let file_hex = rk_raft_store_snapshot::hex(file_digest.as_ref());
    if file_hex != manifest.snapshot_sha256 {
        return Err(corrupt_export(format!(
            "file SHA-256 {file_hex} does not match manifest snapshot_sha256 {} (tampered export)",
            manifest.snapshot_sha256
        )));
    }
    let Some(trailer_start) = snapshot_bytes.len().checked_sub(SHA_TRAILER_LEN) else {
        return Err(corrupt_export(
            "snapshot shorter than 32-byte etcd SHA-256 trailer",
        ));
    };
    let trailer = snapshot_bytes
        .get(trailer_start..)
        .ok_or_else(|| corrupt_export("missing 32-byte etcd SHA-256 trailer"))?;
    let trailer_hex = rk_raft_store_snapshot::hex(trailer);
    if trailer_hex != manifest.snapshot_db_sha256 {
        return Err(corrupt_export(format!(
            "32-byte SHA-256 trailer {trailer_hex} does not match manifest snapshot_db_sha256 {}",
            manifest.snapshot_db_sha256
        )));
    }

    let src = bolt::read_etcd(snapshot_bytes)?;
    if src.notes.is_empty() {
        return Err(corrupt_export(
            "missing 32-byte etcd SHA-256 trailer (unchecksummed raw bbolt DB)",
        ));
    }

    let key_count = src.kvs.len();
    if u64::try_from(key_count).unwrap_or(u64::MAX) != manifest.exported_keys {
        return Err(corrupt_export(format!(
            "live key count {key_count} does not match manifest exported_keys {} (partial export)",
            manifest.exported_keys
        )));
    }
    if src.head_rev != manifest.head_rev || src.compacted_rev != manifest.compacted_rev {
        return Err(corrupt_export(format!(
            "revisions (head={}, compacted={}) do not match manifest (head={}, compacted={})",
            src.head_rev, src.compacted_rev, manifest.head_rev, manifest.compacted_rev
        )));
    }

    // F-047: only Events may be lease-bound, and each to a written lease
    // with a positive TTL (etcd would otherwise keep the key forever).
    let leases = bolt::read_etcd_leases(snapshot_bytes)?;
    for kv in src.kvs.iter().filter(|kv| kv.lease != 0) {
        let key = String::from_utf8_lossy(&kv.key);
        if !kv.key.starts_with(b"/registry/events/") {
            return Err(corrupt_export(format!(
                "non-Event key `{key}` is bound to lease {}",
                kv.lease
            )));
        }
        if !leases.contains_key(&kv.lease) {
            return Err(corrupt_export(format!(
                "Event `{key}` is bound to lease {} missing from the `lease` bucket",
                kv.lease
            )));
        }
    }

    // F-048: every key the target encryption configuration encrypts carries
    // its rule's `k8s:enc:` prefix (never plaintext).
    for kv in &src.kvs {
        for (kp, vp) in &manifest.encrypted_prefixes {
            if kv.key.starts_with(kp.as_bytes()) && !kv.value.starts_with(vp.as_bytes()) {
                return Err(corrupt_export(format!(
                    "`{}` does not carry the target encryption prefix `{vp}`",
                    String::from_utf8_lossy(&kv.key)
                )));
            }
        }
    }

    let mut secret_count = 0usize;
    for kv in &src.kvs {
        if kv.key.starts_with(b"/registry/secrets/") {
            secret_count += 1;
            if manifest.secrets_encryption_mode == "none" {
                return Err(corrupt_export(format!(
                    "Secret `{}` present in snapshot whose manifest declares secrets_encryption_mode `none`",
                    String::from_utf8_lossy(&kv.key)
                )));
            }
            match &manifest.secrets_expected_prefix {
                None => {
                    if kv.value.starts_with(b"k8s:enc:") {
                        return Err(corrupt_export(format!(
                            "Secret `{}` still carries `k8s:enc:` ciphertext under identity mode",
                            String::from_utf8_lossy(&kv.key)
                        )));
                    }
                }
                Some(prefix) => {
                    if !kv.value.starts_with(prefix.as_bytes()) {
                        return Err(corrupt_export(format!(
                            "Secret `{}` does not carry expected encryption prefix `{prefix}`",
                            String::from_utf8_lossy(&kv.key)
                        )));
                    }
                }
            }
        }
    }

    Ok(VerifiedExport {
        manifest,
        key_count,
        head_rev: src.head_rev,
        compacted_rev: src.compacted_rev,
        secret_count,
    })
}

/// Default sidecar manifest path `<snapshot>.manifest.json`.
#[must_use]
pub fn default_manifest_path(snapshot_path: &Path) -> PathBuf {
    let mut os = snapshot_path.as_os_str().to_os_string();
    os.push(".manifest.json");
    PathBuf::from(os)
}

fn read_regular_not_symlink(path: &Path, label: &str) -> Result<Vec<u8>, Error> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("stat {label} `{}`: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "{label} `{}` is a symlink: pass the real file",
                path.display()
            ),
        ));
    }
    fs::read(path).map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("read {label} `{}`: {e}", path.display()),
        )
    })
}

/// Restore-prep integrity verification on snapshot + manifest files on disk.
pub fn verify_export_files(
    snapshot_path: &Path,
    manifest_path: &Path,
) -> Result<VerifiedExport, Error> {
    let manifest_bytes = read_regular_not_symlink(manifest_path, "export manifest")?;
    let snapshot_bytes = read_regular_not_symlink(snapshot_path, "exported snapshot")?;
    verify_export_bytes(&snapshot_bytes, &manifest_bytes)
}

fn write_atomic_file(dest: &Path, data: &[u8], force: bool) -> Result<(), Error> {
    if let Ok(m) = fs::symlink_metadata(dest) {
        if m.file_type().is_symlink() {
            return Err(Error::new(
                ErrorKind::Refused,
                format!("output `{}` is a symlink", dest.display()),
            ));
        }
        if !force {
            return Err(Error::new(
                ErrorKind::Refused,
                format!(
                    "output `{}` already exists (pass --force to replace)",
                    dest.display()
                ),
            ));
        }
    }
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_name = format!(".rk-export-{}-{nonce}.tmp", std::process::id());
    let tmp_path = parent.join(tmp_name);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| {
            Error::new(
                ErrorKind::Io,
                format!("create temp `{}`: {e}", tmp_path.display()),
            )
        })?;
    let write_res = f.write_all(data).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        drop(fs::remove_file(&tmp_path));
        return Err(Error::new(
            ErrorKind::Io,
            format!("write temp `{}`: {e}", tmp_path.display()),
        ));
    }
    let pub_res = if force {
        fs::rename(&tmp_path, dest)
    } else {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &tmp_path,
            rustix::fs::CWD,
            dest,
            RenameFlags::NOREPLACE,
        )
        .map_err(io::Error::from)
    };
    if let Err(e) = pub_res {
        drop(fs::remove_file(&tmp_path));
        let kind = if e.kind() == io::ErrorKind::AlreadyExists {
            ErrorKind::Refused
        } else {
            ErrorKind::Io
        };
        return Err(Error::new(
            kind,
            format!("publish `{}`: {e}", dest.display()),
        ));
    }
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| Error::new(ErrorKind::Io, format!("fsync `{}`: {e}", parent.display())))?;
    Ok(())
}

/// Atomically writes both the exported etcd snapshot and its integrity manifest
/// (`0600`, `fsync`ed, `RENAME_NOREPLACE` unless `force`), then re-verifies
/// both files from disk.
pub fn write_export_files(
    out_path: &Path,
    manifest_path: &Path,
    snapshot_bytes: &[u8],
    manifest: &ExportManifest,
    force: bool,
) -> Result<VerifiedExport, Error> {
    let manifest_json = format!("{}\n", manifest.to_json());
    write_atomic_file(out_path, snapshot_bytes, force)?;
    write_atomic_file(manifest_path, manifest_json.as_bytes(), force)?;
    verify_export_files(out_path, manifest_path)
}
