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
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ring::digest;
use rustix::fs::RenameFlags;
use serde_json::{Map, Value};

use crate::json::{self, Obj};

use super::export_bolt::SHA_TRAILER_LEN;
use super::export_convert::ConvertedLocalPv;
use super::rollback_nodes;
use super::source::SourceKv;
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
    /// RC16FA-11-B: every node-local volume the export hands K3s (mandatory
    /// field; cross-checked against the snapshot). Non-empty: the export is
    /// pending node verification until evidence from each owning node
    /// covers each one ([`super::rollback_nodes`]).
    pub node_volumes: Vec<ConvertedLocalPv>,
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
            .str(
                "node_verification",
                if self.node_volumes.is_empty() {
                    "none"
                } else {
                    "pending"
                },
            )
            .raw(
                "node_volumes",
                &json::array(self.node_volumes.iter().map(rollback_nodes::volume_json)),
            )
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
        let node_volumes = rollback_nodes::parse_volumes(obj)?;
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
            node_volumes,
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
    /// F-129/F-147: why the cleanup after a publication is incomplete (its
    /// `current` could not be confirmed, or named stale entries could not be
    /// removed); the published pair itself verified. Always `None`
    /// from [`verify_export_files`] / [`verify_export_bytes`].
    pub prune_error: Option<String>,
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

/// F-047 lease and F-048 encryption-prefix checks of [`verify_export_bytes`].
fn check_leases_and_prefixes(
    snapshot_bytes: &[u8],
    kvs: &[SourceKv],
    manifest: &ExportManifest,
) -> Result<(), Error> {
    // F-047: only Events may be lease-bound, and each to a written lease
    // with a positive TTL (etcd would otherwise keep the key forever).
    let leases = bolt::read_etcd_leases(snapshot_bytes)?;
    for kv in kvs.iter().filter(|kv| kv.lease != 0) {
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
    for kv in kvs {
        for (kp, vp) in &manifest.encrypted_prefixes {
            if kv.key.starts_with(kp.as_bytes()) && !kv.value.starts_with(vp.as_bytes()) {
                return Err(corrupt_export(format!(
                    "`{}` does not carry the target encryption prefix `{vp}`",
                    String::from_utf8_lossy(&kv.key)
                )));
            }
        }
    }
    Ok(())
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

    check_leases_and_prefixes(snapshot_bytes, &src.kvs, &manifest)?;
    rollback_nodes::check_listed(&src.kvs, &manifest.node_volumes)?;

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
        prune_error: None,
    })
}

/// Default sidecar manifest path `<snapshot>.manifest.json`.
#[must_use]
pub fn default_manifest_path(snapshot_path: &Path) -> PathBuf {
    let mut os = snapshot_path.as_os_str().to_os_string();
    os.push(".manifest.json");
    PathBuf::from(os)
}

/// Leaf names of the two files of one published generation.
const GEN_SNAPSHOT: &str = "snapshot.db";
const GEN_MANIFEST: &str = "snapshot.db.manifest.json";
/// The generation reference inside `<out>.d/`: the single commit point.
const CURRENT: &str = "current";

fn io_err(what: &str, path: &Path, e: &io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("{what} `{}`: {e}", path.display()))
}

fn fsync_dir(dir: &Path) -> Result<(), Error> {
    #[cfg(test)]
    if fsync_probe::hit(dir) {
        return Err(io_err(
            "fsync",
            dir,
            &io::Error::other("injected barrier failure"),
        ));
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err("fsync", dir, &e))
}

/// Unit-test barrier probe: records every directory [`fsync_dir`] syncs on
/// this thread and fails the one armed with [`fsync_probe::fail_once`].
#[cfg(test)]
pub(crate) mod fsync_probe {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static LOG: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static FAIL: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    pub(crate) fn hit(dir: &Path) -> bool {
        LOG.with(|l| l.borrow_mut().push(dir.to_path_buf()));
        FAIL.with(|f| {
            let mut f = f.borrow_mut();
            if f.as_deref() == Some(dir) {
                *f = None;
                true
            } else {
                false
            }
        })
    }

    pub(crate) fn fail_once(dir: &Path) {
        FAIL.with(|f| *f.borrow_mut() = Some(dir.to_path_buf()));
    }

    pub(crate) fn take_log() -> Vec<PathBuf> {
        LOG.with(|l| std::mem::take(&mut *l.borrow_mut()))
    }
}

/// F-169 (Astra rc5): makes a finished or recovered publication durable
/// before it is reported: the generation directory, `<out>.d/` (holding
/// `current`) and the directories of both stable links are synced again.
/// A retry after an interrupted or failed barrier therefore never reports
/// success for a pair that a power loss could still undo; every sync is
/// idempotent.
fn sync_publication(layout: &Layout, generation: &str) -> Result<(), Error> {
    fsync_dir(&layout.root.join(generation))?;
    fsync_dir(&layout.root)?;
    let [(out, _), (man, _)] = &layout.links;
    let (out_dir, man_dir) = (parent_dir(out), parent_dir(man));
    fsync_dir(out_dir)?;
    if man_dir != out_dir {
        fsync_dir(man_dir)?;
    }
    Ok(())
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

/// F-051: resolves a stable export link (`<out>` or its manifest, written by
/// [`write_export_files`]) to the file of the generation `<root>/current`
/// names, reading `current` once per root (`gens`) so a snapshot and its
/// manifest always come from the same generation. Anything else that is a
/// symlink is refused; a plain path is returned unchanged.
fn resolve_export_link(
    path: &Path,
    label: &str,
    gens: &mut Vec<(PathBuf, String)>,
) -> Result<PathBuf, Error> {
    let not_ours = || {
        Error::new(
            ErrorKind::Refused,
            format!(
                "{label} `{}` is a symlink that is not an export publication link: pass the real file",
                path.display()
            ),
        )
    };
    let is_link = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    if !is_link {
        return Ok(path.to_path_buf());
    }
    let target = fs::read_link(path).map_err(|e| io_err("readlink", path, &e))?;
    let leaf = target
        .file_name()
        .and_then(|l| l.to_str())
        .ok_or_else(not_ours)?;
    let cur = target.parent().ok_or_else(not_ours)?;
    if !(leaf == GEN_SNAPSHOT || leaf == GEN_MANIFEST)
        || cur.file_name().and_then(|c| c.to_str()) != Some(CURRENT)
    {
        return Err(not_ours());
    }
    let rel_root = cur.parent().ok_or_else(not_ours)?;
    let root = match path.parent() {
        Some(p) if rel_root.is_relative() => p.join(rel_root),
        _ => rel_root.to_path_buf(),
    };
    let generation = match gens.iter().find(|(r, _)| *r == root) {
        Some((_, g)) => g.clone(),
        None => {
            let cur_path = root.join(CURRENT);
            let g = fs::read_link(&cur_path).map_err(|e| io_err("readlink", &cur_path, &e))?;
            let g = g
                .to_str()
                .filter(|g| g.starts_with("gen-") && !g.contains('/'))
                .ok_or_else(not_ours)?
                .to_owned();
            gens.push((root.clone(), g.clone()));
            g
        }
    };
    Ok(root.join(generation).join(leaf))
}

/// Restore-prep integrity verification on snapshot + manifest files on disk.
/// Publication links ([`write_export_files`]) resolve to one generation.
pub fn verify_export_files(
    snapshot_path: &Path,
    manifest_path: &Path,
) -> Result<VerifiedExport, Error> {
    let mut gens = Vec::new();
    let snap = resolve_export_link(snapshot_path, "exported snapshot", &mut gens)?;
    let man = resolve_export_link(manifest_path, "export manifest", &mut gens)?;
    let manifest_bytes = read_regular_not_symlink(&man, "export manifest")?;
    let snapshot_bytes = read_regular_not_symlink(&snap, "exported snapshot")?;
    verify_export_bytes(&snapshot_bytes, &manifest_bytes)
}

/// Reads and strictly parses the manifest at `path` alone (a file, or a
/// publication link), for the node-local check of RC16FA-11-B: the node needs
/// only the manifest; `verify-export` binds the evidence to the snapshot.
///
/// # Errors
/// I/O, symlink or manifest schema failures.
pub fn read_manifest(path: &Path) -> Result<ExportManifest, Error> {
    let mut gens = Vec::new();
    let man = resolve_export_link(path, "export manifest", &mut gens)?;
    ExportManifest::parse_strict(&read_regular_not_symlink(&man, "export manifest")?)
}

/// A point between two publication steps (fault injection: the publication
/// returns there exactly as a terminated process would leave it, without any
/// cleanup).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublishStage {
    /// The new generation is complete and fsynced, `current` not switched.
    GenerationWritten,
    /// `current` switched, stable links and pruning not done.
    Switched,
    /// `current` switched and the `--manifest` link installed; the `--out`
    /// database link (always installed last, F-130) and pruning not done.
    ManifestLinked,
}

/// F-102 fault hook of the test binary (integration tests): names the
/// [`PublishStage`] at which `migrate export-snapshot` stops publishing
/// (`generation-written`, `switched`, `manifest-linked`), exiting 1 exactly
/// as a process terminated there would. It can only make an export fail
/// earlier than a `kill` could; it never skips a check. F-115: read only
/// with the test-only `export-fault-hook` feature; release builds ignore it.
pub const PUBLISH_FAULT_ENV: &str = "RK_TEST_EXPORT_PUBLISH_FAULT";

impl PublishStage {
    fn from_env() -> Option<Self> {
        Self::parse_hook(
            cfg!(feature = "export-fault-hook"),
            std::env::var(PUBLISH_FAULT_ENV).ok().as_deref(),
        )
    }

    /// The stage `value` names, only when the hook is `enabled` (F-115).
    pub(crate) fn parse_hook(enabled: bool, value: Option<&str>) -> Option<Self> {
        if !enabled {
            return None;
        }
        match value? {
            "generation-written" => Some(Self::GenerationWritten),
            "switched" => Some(Self::Switched),
            "manifest-linked" => Some(Self::ManifestLinked),
            _ => None,
        }
    }
}

/// F-102: the per-destination publisher lock file inside `<out>.d/`.
const LOCK: &str = ".publish.lock";

/// Exclusive `flock` on `<out>.d/.publish.lock`, held across preflight,
/// generation write, `current` switch, link install and prune. Dropping it
/// releases the lock.
struct PublishLock {
    _file: File,
}

/// Takes the publisher lock of `root` without waiting: a second, overlapping
/// publisher to the same destination fails clearly (`Refused`, exit 4) and
/// writes nothing. The lock file must still be the locked inode afterwards
/// (a failed first publication removes it with its root).
fn lock_root(root: &Path) -> Result<PublishLock, Error> {
    use std::os::unix::fs::MetadataExt as _;
    let path = root.join(LOCK);
    let busy = || {
        Error::new(
            ErrorKind::Refused,
            format!(
                "another export is publishing to `{}` (lock `{}` is held): wait for it to finish, then retry",
                root.display(),
                path.display()
            ),
        )
    };
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| io_err("open", &path, &e))?;
    match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(rustix::io::Errno::WOULDBLOCK) => return Err(busy()),
        Err(e) => return Err(io_err("flock", &path, &e.into())),
    }
    let held = f.metadata().map_err(|e| io_err("stat", &path, &e))?;
    let same = fs::symlink_metadata(&path)
        .is_ok_and(|m| m.file_type().is_file() && m.dev() == held.dev() && m.ino() == held.ino());
    if !same {
        return Err(busy());
    }
    Ok(PublishLock { _file: f })
}

/// The on-disk publication layout of one `--out` / `--manifest` pair.
struct Layout {
    /// `<out>.d/`: generations + `current`.
    root: PathBuf,
    /// `(stable path, link text)` of the snapshot and the manifest.
    links: [(PathBuf, PathBuf); 2],
}

impl Layout {
    fn new(out: &Path, manifest: &Path) -> Result<Self, Error> {
        let name = out
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.starts_with('.'))
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Refused,
                    format!("--out `{}` must name a file", out.display()),
                )
            })?;
        if out == manifest {
            return Err(Error::new(
                ErrorKind::Refused,
                "--out and --manifest must differ",
            ));
        }
        // F-102: both stable links need an existing parent directory before
        // anything is written (never a switched `current` with no manifest).
        for (flag, p) in [("--out", out), ("--manifest", manifest)] {
            let dir = parent_dir(p);
            if !fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
                return Err(Error::new(
                    ErrorKind::Refused,
                    format!(
                        "{flag} `{}`: parent directory `{}` does not exist (create it first)",
                        p.display(),
                        dir.display()
                    ),
                ));
            }
        }
        let parent = parent_dir(out);
        let root_name = format!("{name}.d");
        let root = parent.join(&root_name);
        let rel = Path::new(&root_name).join(CURRENT);
        // The manifest link is relative when it sits next to `<out>`.
        let man_target = if parent_dir(manifest) == parent {
            rel.join(GEN_MANIFEST)
        } else {
            fs::canonicalize(parent)
                .map_err(|e| io_err("resolve", parent, &e))?
                .join(&rel)
                .join(GEN_MANIFEST)
        };
        Ok(Self {
            links: [
                (out.to_path_buf(), rel.join(GEN_SNAPSHOT)),
                (manifest.to_path_buf(), man_target),
            ],
            root,
        })
    }

    /// Refuses (before anything is written) a destination that exists,
    /// unless `force`; a directory always. A partial installation of this
    /// layout (some stable links are this layout's own, the others absent)
    /// is recoverable without `force`:
    ///
    /// * F-130: only the `--manifest` link (the `--out` database link is
    ///   installed last, so the interrupted publication never made a
    ///   database reachable): `None`, a fresh publication whose `current`
    ///   switch the manifest link follows, whatever the new content;
    /// * F-102: the `--out` link without the manifest (left by an older
    ///   binary or a removed manifest) whose `current` generation holds
    ///   exactly `snap` + `man`: returns that generation, whose links the
    ///   retry finishes; different content needs `force`.
    fn preflight(&self, force: bool, snap: &[u8], man: &[u8]) -> Result<Option<String>, Error> {
        match fs::symlink_metadata(&self.root) {
            Ok(m) if !m.is_dir() => {
                return Err(Error::new(
                    ErrorKind::Refused,
                    format!("`{}` exists and is not a directory", self.root.display()),
                ));
            }
            _ => {}
        }
        let exists = |dest: &Path| {
            Error::new(
                ErrorKind::Refused,
                format!(
                    "output `{}` already exists (pass --force to replace)",
                    dest.display()
                ),
            )
        };
        let mut own = 0usize;
        let mut partial_dest = Path::new("");
        for (dest, target) in &self.links {
            let Ok(m) = fs::symlink_metadata(dest) else {
                continue;
            };
            if m.is_dir() {
                return Err(exists(dest));
            }
            if force {
                continue;
            }
            if fs::read_link(dest).ok().as_ref() != Some(target) {
                return Err(exists(dest));
            }
            own += 1;
            if partial_dest.as_os_str().is_empty() {
                partial_dest = dest;
            }
        }
        if force || own == 0 {
            return Ok(None);
        }
        // Even this publication's own complete pair is only replaced on --force.
        if own == self.links.len() {
            return Err(exists(partial_dest));
        }
        let [(out, _), _] = &self.links;
        if fs::symlink_metadata(out).is_err() {
            return Ok(None);
        }
        let differs = || {
            Error::new(
                ErrorKind::Refused,
                format!(
                    "output `{}` is an interrupted publication of different content: keep it as is \
                     with `rustkube migrate verify-export {} --manifest {} --finish-publication` \
                     (verifies and finishes it, nothing re-exported), or pass --force to replace it \
                     with this export",
                    partial_dest.display(),
                    self.links[0].0.display(),
                    self.links[1].0.display()
                ),
            )
        };
        let cur = fs::read_link(self.root.join(CURRENT)).map_err(|_e| differs())?;
        let generation = cur
            .to_str()
            .filter(|g| g.starts_with("gen-") && !g.contains('/'))
            .ok_or_else(differs)?
            .to_owned();
        let gen_dir = self.root.join(&generation);
        let same = |leaf: &str, want: &[u8]| {
            read_regular_not_symlink(&gen_dir.join(leaf), "generation file")
                .is_ok_and(|have| have == want)
        };
        if same(GEN_SNAPSHOT, snap) && same(GEN_MANIFEST, man) {
            Ok(Some(generation))
        } else {
            Err(differs())
        }
    }
}

fn parent_dir(p: &Path) -> &Path {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    }
}

fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{nanos:x}-{}", std::process::id())
}

fn write_new_file(path: &Path, data: &[u8]) -> Result<(), Error> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io_err("create", path, &e))?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(|e| io_err("write", path, &e))
}

/// Creates a fresh temporary symlink to `target` next to `link` (the
/// prepared half of [`install_symlink`]).
fn prepare_symlink(link: &Path, target: &Path) -> Result<PathBuf, Error> {
    let tmp = parent_dir(link).join(format!(".rk-export-link-{}.tmp", unique_suffix()));
    std::os::unix::fs::symlink(target, &tmp).map_err(|e| io_err("symlink", &tmp, &e))?;
    Ok(tmp)
}

/// Atomically renames the prepared `tmp` symlink onto `link`
/// (`RENAME_NOREPLACE` unless `replace`), then fsyncs its directory.
fn install_symlink(tmp: &Path, link: &Path, replace: bool) -> Result<(), Error> {
    let res = if replace {
        fs::rename(tmp, link)
    } else {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            tmp,
            rustix::fs::CWD,
            link,
            RenameFlags::NOREPLACE,
        )
        .map_err(io::Error::from)
    };
    if let Err(e) = res {
        drop(fs::remove_file(tmp));
        let kind = if e.kind() == io::ErrorKind::AlreadyExists {
            ErrorKind::Refused
        } else {
            ErrorKind::Io
        };
        return Err(Error::new(
            kind,
            format!("publish `{}`: {e}", link.display()),
        ));
    }
    fsync_dir(parent_dir(link))
}

/// Atomically points `link` at `target`.
fn place_symlink(link: &Path, target: &Path, replace: bool) -> Result<(), Error> {
    let tmp = prepare_symlink(link, target)?;
    install_symlink(&tmp, link, replace)
}

/// Publishes the exported etcd snapshot and its integrity manifest as ONE
/// generation under a single commit point (F-051, Astra rc1 #11; F-102,
/// Astra rc2 #5):
///
/// 1. Both stable paths need an existing parent directory. Publishers of one
///    destination are serialized by an exclusive `flock` on
///    `<out>.d/.publish.lock`, held to the end; an overlapping publisher is
///    refused (exit 4) and writes nothing.
/// 2. Preflight (under the lock): an existing `--out` / `--manifest` is
///    refused (exit 4) unless `force`, before anything is written, except a
///    partial installation of identical content, whose links are finished.
/// 3. Both files are written (`0600`, `fsync`ed) into a fresh
///    `<out>.d/gen-<id>/` and re-verified from disk; both missing stable
///    links are prepared as temporary symlinks in their directories.
/// 4. Commit: `<out>.d/current` is atomically renamed to point at the new
///    generation. Before this point the previous pair is untouched; after it
///    the new pair is complete.
/// 5. `<out>` and `--manifest` are (once) stable symlinks through `current`
///    (`<out>.d/current/snapshot.db[.manifest.json]`), so both always name
///    the same generation. F-130: the manifest link is installed first and
///    the `<out>` database link last, so a reachable database always has
///    its manifest. Only after the new pair verifies are the other
///    generations pruned, still under the lock, and only while `current`
///    still names the verified one (F-129).
///
/// A failure or termination at any point leaves either the complete old or
/// the complete new pair, and a retry at the same paths succeeds.
pub fn write_export_files(
    out_path: &Path,
    manifest_path: &Path,
    snapshot_bytes: &[u8],
    manifest: &ExportManifest,
    force: bool,
) -> Result<VerifiedExport, Error> {
    publish_pair(
        out_path,
        manifest_path,
        snapshot_bytes,
        manifest,
        force,
        PublishStage::from_env(),
    )
}

pub(crate) fn publish_pair(
    out_path: &Path,
    manifest_path: &Path,
    snapshot_bytes: &[u8],
    manifest: &ExportManifest,
    force: bool,
    stop_at: Option<PublishStage>,
) -> Result<VerifiedExport, Error> {
    let layout = Layout::new(out_path, manifest_path)?;
    let json = format!("{}\n", manifest.to_json());
    // Unlocked first pass: a collision writes nothing (not even `<out>.d`).
    layout.preflight(force, snapshot_bytes, json.as_bytes())?;
    let new_root = match fs::DirBuilder::new().mode(0o700).create(&layout.root) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(io_err("create", &layout.root, &e)),
    };
    let lock = lock_root(&layout.root)?;
    let mut publication = Publication {
        layout: &layout,
        new_root,
        stop_at,
        fresh_gen: None,
        tmps: Vec::new(),
    };
    let res = publication.run(force, snapshot_bytes, json.as_bytes());
    if res.is_err() {
        publication.discard();
    }
    drop(lock);
    res
}

/// One locked publication; [`Publication::discard`] undoes whatever is not
/// referenced yet (a fresh generation before the commit, prepared links).
struct Publication<'a> {
    layout: &'a Layout,
    /// This call created `<out>.d/`.
    new_root: bool,
    stop_at: Option<PublishStage>,
    /// The generation this call wrote, until `current` names it.
    fresh_gen: Option<PathBuf>,
    /// Prepared, not yet installed stable links (`(tmp, dest)`).
    tmps: Vec<(PathBuf, PathBuf)>,
}

impl Publication<'_> {
    fn stop(&mut self, stage: PublishStage) -> Result<(), Error> {
        if self.stop_at != Some(stage) {
            return Ok(());
        }
        // Terminated: leave everything exactly as a killed process would.
        self.fresh_gen = None;
        self.tmps.clear();
        self.new_root = false;
        Err(Error::new(
            ErrorKind::Io,
            format!("publication terminated at {stage:?} (fault injection)"),
        ))
    }

    fn run(&mut self, force: bool, snap: &[u8], man: &[u8]) -> Result<VerifiedExport, Error> {
        let layout = self.layout;
        // Authoritative pass under the lock.
        let generation = match layout.preflight(force, snap, man)? {
            Some(g) => g,
            None => {
                let generation = format!("gen-{}", unique_suffix());
                let gen_dir = layout.root.join(&generation);
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&gen_dir)
                    .map_err(|e| io_err("create", &gen_dir, &e))?;
                self.fresh_gen = Some(gen_dir.clone());
                write_new_file(&gen_dir.join(GEN_SNAPSHOT), snap)?;
                write_new_file(&gen_dir.join(GEN_MANIFEST), man)?;
                fsync_dir(&gen_dir)?;
                fsync_dir(&layout.root)?;
                verify_export_files(&gen_dir.join(GEN_SNAPSHOT), &gen_dir.join(GEN_MANIFEST))?;
                self.stop(PublishStage::GenerationWritten)?;
                generation
            }
        };

        // F-102: prepare every missing stable link before the commit, so a
        // destination that cannot take its link is refused with the old
        // pair intact.
        for (dest, target) in &layout.links {
            if fs::read_link(dest).ok().as_ref() != Some(target) {
                let tmp = prepare_symlink(dest, target)?;
                self.tmps.push((tmp, dest.clone()));
            }
        }

        // The single commit point (a recovered generation is already current).
        // From here on the generation may be referenced: never discard it (an
        // unreferenced leftover is pruned by the next publication).
        self.fresh_gen = None;
        self.new_root = false;
        place_symlink(&layout.root.join(CURRENT), Path::new(&generation), true)?;
        self.stop(PublishStage::Switched)?;

        let [(out, _), (man_path, _)] = &layout.links;
        // F-130: reverse preparation order, so the manifest link goes first
        // and the `--out` database link last; what is still queued on a
        // failure stays in `tmps` for `discard`.
        while let Some((tmp, dest)) = self.tmps.pop() {
            install_symlink(&tmp, &dest, force)?;
            if dest == *man_path {
                self.stop(PublishStage::ManifestLinked)?;
            }
        }
        // F-169: a recovered generation (or a `current` switched by an
        // interrupted run) was never re-synced by this run's own barriers.
        sync_publication(layout, &generation)?;
        let mut verified = verify_export_files(out, man_path)?;
        verified.prune_error = prune(&layout.root, &generation).err();
        Ok(verified)
    }

    fn discard(&mut self) {
        for (t, _) in self.tmps.drain(..) {
            drop(fs::remove_file(t));
        }
        if let Some(g) = self.fresh_gen.take() {
            drop(fs::remove_dir_all(g));
        }
        if self.new_root {
            drop(fs::remove_file(self.layout.root.join(LOCK)));
            drop(fs::remove_dir(&self.layout.root));
        }
    }
}

/// Prunes (under the publisher lock, after the new pair verified) every
/// generation but `keep`, the one this publication verified, and stale
/// temporary links. F-129: nothing is deleted unless `current` still names
/// `keep`; an unreadable or different `current` (or an unlistable root) is
/// returned instead, and every generation stays.
pub(crate) fn prune(root: &Path, keep: &str) -> Result<(), String> {
    prune_with(root, keep, remove_stale)
}

/// Removes one stale entry by its own type (a directory tree, or a file or
/// symlink); one that is already gone counts as removed (F-147).
pub(crate) fn remove_stale(path: &Path) -> io::Result<()> {
    let res = match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) => Err(e),
    };
    match res {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// [`prune`] with the entry remover injected (tests). F-147: every entry that
/// could not be listed or removed is named in the returned error; the
/// verified generation is never touched.
pub(crate) fn prune_with(
    root: &Path,
    keep: &str,
    remove: impl Fn(&Path) -> io::Result<()>,
) -> Result<(), String> {
    let cur = root.join(CURRENT);
    match fs::read_link(&cur) {
        Ok(t) if t == Path::new(keep) => {}
        Ok(t) => {
            return Err(format!(
                "`{}` names `{}`, not the verified `{keep}`: old generations kept",
                cur.display(),
                t.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "read `{}`: {e}: old generations kept",
                cur.display()
            ));
        }
    }
    let entries = fs::read_dir(root)
        .map_err(|e| format!("list `{}`: {e}: old generations kept", root.display()))?;
    let mut failed = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                failed.push(format!("an entry of `{}`: {e}", root.display()));
                continue;
            }
        };
        let name = entry.file_name();
        let stale = name.to_str().is_some_and(|n| {
            (n.starts_with("gen-") && n != keep) || n.starts_with(".rk-export-link-")
        });
        if !stale {
            continue;
        }
        if let Err(e) = remove(&entry.path()) {
            failed.push(format!("`{}`: {e}", entry.path().display()));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "could not remove {} stale entr{} ({}); the verified `{keep}` is kept",
            failed.len(),
            if failed.len() == 1 { "y" } else { "ies" },
            failed.join("; ")
        ))
    }
}

/// F-145 (Astra rc4): finishes an interrupted publication AS IS, without
/// re-exporting (so an encrypted generation is never re-encrypted or
/// replaced). Under the publisher lock: `out` must be this layout's own
/// database link; when the `manifest` link is missing, the generation
/// `current` names is verified from its own files and only then is the
/// manifest link installed (never over an existing file). An already
/// complete pair is just verified. Either way every directory of the pair is
/// synced before success (F-169). Returns the verification of the finished
/// pair.
///
/// # Errors
///
/// [`ErrorKind::Refused`] when `out` is not this layout's database link, the
/// manifest path holds something else, or `current` names no generation;
/// the verification errors of [`verify_export_files`].
pub fn finish_publication(out: &Path, manifest: &Path) -> Result<VerifiedExport, Error> {
    let layout = Layout::new(out, manifest)?;
    let refuse = |why: String| Error::new(ErrorKind::Refused, why);
    if !fs::symlink_metadata(&layout.root).is_ok_and(|m| m.is_dir()) {
        return Err(refuse(format!(
            "`{}` is not an export publication directory: nothing to finish",
            layout.root.display()
        )));
    }
    let _lock = lock_root(&layout.root)?;
    let [(out, out_target), (man, man_target)] = &layout.links;
    if fs::read_link(out).ok().as_ref() != Some(out_target) {
        return Err(refuse(format!(
            "`{}` is not this publication's database link (`{}`): nothing to finish",
            out.display(),
            out_target.display()
        )));
    }
    let linked = fs::symlink_metadata(man).is_ok();
    if linked && fs::read_link(man).ok().as_ref() != Some(man_target) {
        return Err(refuse(format!(
            "`{}` exists and is not this publication's manifest link (`{}`)",
            man.display(),
            man_target.display()
        )));
    }
    let cur = layout.root.join(CURRENT);
    let generation = fs::read_link(&cur)
        .ok()
        .and_then(|g| {
            g.to_str()
                .filter(|g| g.starts_with("gen-") && !g.contains('/'))
                .map(str::to_owned)
        })
        .ok_or_else(|| refuse(format!("`{}` names no generation", cur.display())))?;
    if !linked {
        let gen_dir = layout.root.join(&generation);
        verify_export_files(&gen_dir.join(GEN_SNAPSHOT), &gen_dir.join(GEN_MANIFEST))?;
        place_symlink(man, man_target, false)?;
    }
    // F-169: also on the already-linked branch (a retry after the link was
    // renamed but its barrier failed or never ran).
    sync_publication(&layout, &generation)?;
    verify_export_files(out, man)
}
