//! RC16FA-11-B: node-local verification of a rollback export's node-local
//! volumes.
//!
//! An export runs from a snapshot and cannot see the nodes, yet every
//! node-local PV it hands K3s (a `local.csi.rustkube.io` volume converted to
//! `hostPath`/`local`, or a stored `rancher.io/local-path` PV) names a
//! directory that only one node holds. A directory deleted and re-created at
//! the same path after RustKube wrote to it passes any path-only check, so:
//!
//! * the manifest lists each such volume ([`ConvertedLocalPv`]: PV name,
//!   uid, owning node, path, kind, rk-csi-local volume id) and
//!   [`verify_export_bytes`](super::export_manifest::verify_export_bytes)
//!   cross-checks that list against the snapshot's PVs both ways;
//! * `rustkube migrate verify-rollback-node` ([`verify_node`]) runs on each
//!   owning node: it opens each live directory without following symlinks
//!   and compares its filesystem identity (`st_dev` + inode, `f_fsid`, and
//!   the btrfs subvolume UUID where recorded) with the volume's durable
//!   rk-csi-local identity record. A missing record, a replaced or missing
//!   directory, or any identity it cannot establish is a refusal, never an
//!   override, and no evidence is written;
//! * on success it writes evidence binding the snapshot's SHA-256, the node
//!   and every volume's verified identity, and `verify-export` stays
//!   "pending node verification" (exit 4) until evidence covers every
//!   listed volume ([`check_evidence`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};

use rk_apiserver::ApiKind as _;
use rk_apiserver::kind::types::PersistentVolume;
use rk_csi_local::local_path::EXPORTED_LOCAL_PV_ANNOTATION;
use rk_csi_local::state::{Phase, VolumeRecord};
use rk_csi_local::{InodeId, btrfs, confine};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags};
use serde_json::{Map, Value};

use crate::json::{self, Obj};

use super::export_convert::{
    ConvertedLocalPv, LOCAL_PATH_PROVISIONER, PROVISIONED_BY_ANNOTATION, storage_opts,
};
use super::export_manifest::ExportManifest;
use super::source::SourceKv;
use super::{Error, ErrorKind};

/// Format tag of a node evidence file.
pub const EVIDENCE_FORMAT: &str = "rustkube.io/rollback-node-evidence/v1";

#[cold]
#[inline(never)]
fn refused(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Refused, msg.into())
}

#[cold]
#[inline(never)]
fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, msg.into())
}

/// The manifest's `node_volumes` entry for `v`.
#[must_use]
pub fn volume_json(v: &ConvertedLocalPv) -> String {
    Obj::new()
        .str("name", &v.name)
        .str("uid", &v.uid)
        .str("node", &v.node)
        .str("kind", &v.target_kind)
        .str("path", &v.path)
        .str("volume_id", &v.volume_id)
        .bool("rancher_local_path", v.rancher)
        .finish()
}

fn req_str<'a>(o: &'a Map<String, Value>, k: &str, what: &str) -> Result<&'a str, Error> {
    o.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() || k == "uid")
        .ok_or_else(|| corrupt(format!("{what}: field `{k}` must be a non-empty string")))
}

fn parse_volume(v: &Value, what: &str) -> Result<ConvertedLocalPv, Error> {
    let o = v
        .as_object()
        .ok_or_else(|| corrupt(format!("{what}: each volume must be a JSON object")))?;
    let kind = req_str(o, "kind", what)?;
    if kind != "hostPath" && kind != "local" {
        return Err(corrupt(format!("{what}: unknown volume kind {kind:?}")));
    }
    let path = req_str(o, "path", what)?;
    if !path.starts_with('/') || path.split('/').any(|s| s == "..") {
        return Err(corrupt(format!(
            "{what}: path {path:?} is not clean and absolute"
        )));
    }
    Ok(ConvertedLocalPv {
        name: req_str(o, "name", what)?.to_owned(),
        uid: req_str(o, "uid", what)?.to_owned(),
        target_kind: kind.to_owned(),
        path: path.to_owned(),
        node: req_str(o, "node", what)?.to_owned(),
        volume_id: req_str(o, "volume_id", what)?.to_owned(),
        rancher: o
            .get("rancher_local_path")
            .and_then(Value::as_bool)
            .ok_or_else(|| corrupt(format!("{what}: `rancher_local_path` must be a bool")))?,
    })
}

/// Parses the manifest's mandatory `node_volumes` array (absent or malformed
/// fails closed: an old or edited manifest cannot claim there are none).
///
/// # Errors
/// [`ErrorKind::Corrupt`].
pub fn parse_volumes(obj: &Map<String, Value>) -> Result<Vec<ConvertedLocalPv>, Error> {
    let what = "export manifest node_volumes";
    let arr = obj
        .get("node_volumes")
        .and_then(Value::as_array)
        .ok_or_else(|| corrupt(format!("{what}: missing (must be a JSON array)")))?;
    let vols = arr
        .iter()
        .map(|v| parse_volume(v, what))
        .collect::<Result<Vec<_>, _>>()?;
    let names: BTreeSet<&str> = vols.iter().map(|v| v.name.as_str()).collect();
    if names.len() != vols.len() {
        return Err(corrupt(format!("{what}: a volume is listed twice")));
    }
    Ok(vols)
}

/// `(kind, path)` of a `hostPath` / `local` PV source.
fn local_source(pv: &PersistentVolume) -> Option<(&'static str, &str)> {
    let src = &pv.spec.persistent_volume_source;
    if let Some(hp) = src.host_path.as_deref() {
        return Some(("hostPath", hp.path.as_str()));
    }
    src.local.as_deref().map(|l| ("local", l.path.as_str()))
}

/// Whether an exported PV is a node-local volume the export converted: the
/// stored `rancher.io/local-path` form (adopted CSI volumes carry it once
/// exported) or the F-036 `rustkube.io/exported-local-pv` marker.
fn is_node_local(pv: &PersistentVolume) -> bool {
    let anns = pv.metadata.annotations.as_ref();
    let rancher = anns
        .and_then(|a| a.get(PROVISIONED_BY_ANNOTATION))
        .is_some_and(|p| p == LOCAL_PATH_PROVISIONER)
        || pv.spec.storage_class_name == "local-path";
    let marked = anns.is_some_and(|a| a.contains_key(EXPORTED_LOCAL_PV_ANNOTATION));
    (rancher || marked) && local_source(pv).is_some()
}

/// Cross-checks the manifest's `listed` volumes against the snapshot's PVs:
/// each listed one must be stored with the same uid, kind and path, and every
/// stored node-local PV must be listed (an edited or stale list cannot drop a
/// volume from node verification).
///
/// # Errors
/// [`ErrorKind::Corrupt`] on any difference.
pub fn check_listed(kvs: &[SourceKv], listed: &[ConvertedLocalPv]) -> Result<(), Error> {
    let mut want: BTreeMap<&str, &ConvertedLocalPv> =
        listed.iter().map(|v| (v.name.as_str(), v)).collect();
    for kv in kvs {
        let Some(name) = kv.key.strip_prefix(b"/registry/persistentvolumes/") else {
            continue;
        };
        let name = String::from_utf8_lossy(name);
        let listed = want.remove(&*name);
        if kv.value.starts_with(b"k8s:enc:") {
            // Encrypted by the target configuration: present is all we can say.
            continue;
        }
        let pv = PersistentVolume::decode_from_storage(&kv.value, &storage_opts())
            .map_err(|e| corrupt(format!("exported PV `{name}` does not decode: {e}")))?;
        match listed {
            None if is_node_local(&pv) => {
                return Err(corrupt(format!(
                    "exported node-local PV `{name}` is missing from the manifest's node_volumes"
                )));
            }
            None => {}
            Some(v) => {
                let same = local_source(&pv)
                    .is_some_and(|(k, p)| k == v.target_kind && p == v.path)
                    && pv.metadata.uid == v.uid;
                if !same {
                    return Err(corrupt(format!(
                        "manifest node_volumes entry `{name}` ({} {} uid {}) does not match the \
                         exported PV",
                        v.target_kind, v.path, v.uid
                    )));
                }
            }
        }
    }
    if let Some(name) = want.keys().next() {
        return Err(corrupt(format!(
            "manifest node_volumes lists PV `{name}`, which the snapshot does not contain"
        )));
    }
    Ok(())
}

/// The exact command that verifies `node`'s volumes, run on that node
/// against its RustKube data directory.
#[must_use]
pub fn node_command(manifest: &Path, node: &str) -> String {
    format!(
        "rustkube migrate verify-rollback-node {} --node-name {node} --data-dir {} \
         --evidence-out {node}.rollback-evidence.json",
        manifest.display(),
        rustkube_server_single::config::DEFAULT_DATA_DIR
    )
}

/// One volume verified on its node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedVolume {
    /// The manifest entry.
    pub volume: ConvertedLocalPv,
    /// Live `(st_dev, st_ino)`, equal to the durable record's.
    pub identity: InodeId,
    /// Live `f_fsid`.
    pub fsid: u64,
    /// btrfs subvolume UUID (subvolume-backed volumes).
    pub subvol_uuid: Option<String>,
}

/// Checks `v`'s live directory against its durable record among `records`.
fn verify_one(v: &ConvertedLocalPv, records: &[VolumeRecord]) -> Result<VerifiedVolume, String> {
    check_live(v, find_record(v, records)?)
}

/// The one Ready durable record of `v`'s directory, owned by `v`.
fn find_record<'a>(
    v: &ConvertedLocalPv,
    records: &'a [VolumeRecord],
) -> Result<&'a VolumeRecord, String> {
    let path = Path::new(&v.path);
    let recs: Vec<&VolumeRecord> = records.iter().filter(|r| r.path == path).collect();
    let rec = match recs.as_slice() {
        [rec] => *rec,
        [] => {
            return Err(format!(
                "no rk-csi-local identity record for {} on this node: its data cannot be \
                 verified (a directory RustKube never served, a record path reached through a \
                 symlink, or the wrong --data-dir)",
                v.path
            ));
        }
        many => return Err(format!("{} identity records claim {}", many.len(), v.path)),
    };
    if rec.id != v.volume_id {
        return Err(format!(
            "the record for {} is volume `{}`, not `{}`",
            v.path, rec.id, v.volume_id
        ));
    }
    if rec.phase != Phase::Ready {
        return Err(format!(
            "the record for {} is {:?}, not Ready",
            v.path, rec.phase
        ));
    }
    if rec.pv_uid.as_deref().is_some_and(|u| u != v.uid) {
        return Err(format!(
            "the record for {} belongs to PV uid {:?}, not {}",
            v.path, rec.pv_uid, v.uid
        ));
    }
    if rec.identity == InodeId::default() {
        return Err(format!("the record for {} has no identity", v.path));
    }
    Ok(rec)
}

/// Compares `v`'s live directory (opened without following any symlink)
/// with the persistent identity of its record `rec`.
fn check_live(v: &ConvertedLocalPv, rec: &VolumeRecord) -> Result<VerifiedVolume, String> {
    let path = Path::new(&v.path);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let fd = rustix::fs::openat2(CWD, path, flags, Mode::empty(), resolve).map_err(|e| {
        format!(
            "cannot open {} as a directory without following symlinks ({e}): missing data",
            v.path
        )
    })?;
    let (live, fsid) = confine::identity_of_fd(fd.as_fd())
        .map_err(|e| format!("cannot read the identity of {}: {}", v.path, e.message()))?;
    if !live.matches_persistent(fsid, rec.identity, rec.fsid) {
        return Err(format!(
            "{} was replaced: live (dev {}, inode {}, fsid {fsid:#x}) is not the recorded \
             (dev {}, inode {}, fsid {:#x})",
            v.path, live.dev, live.ino, rec.identity.dev, rec.identity.ino, rec.fsid
        ));
    }
    if let Some(want) = rec.subvol_uuid.as_deref() {
        let got = btrfs::subvolume_info_of_fd(fd.as_fd())
            .map_err(|e| format!("cannot read the subvolume UUID of {}: {e}", v.path))?
            .uuid;
        if got != want {
            return Err(format!(
                "{} was replaced: subvolume {got} is not the recorded {want}",
                v.path
            ));
        }
    }
    Ok(VerifiedVolume {
        volume: v.clone(),
        identity: live,
        fsid,
        subvol_uuid: rec.subvol_uuid.clone(),
    })
}

/// `rustkube migrate verify-rollback-node`: verifies every manifest volume
/// owned by `node` against the durable records under
/// `<data_dir>/csi-local/state` (read only).
///
/// # Errors
/// [`ErrorKind::Refused`] when the node owns no listed volume or any of its
/// volumes is missing, replaced or unverifiable (all reasons listed);
/// [`ErrorKind::Io`] when the records cannot be read.
pub fn verify_node(
    manifest: &ExportManifest,
    node: &str,
    data_dir: &Path,
) -> Result<Vec<VerifiedVolume>, Error> {
    let mine: Vec<&ConvertedLocalPv> = manifest
        .node_volumes
        .iter()
        .filter(|v| v.node == node)
        .collect();
    if mine.is_empty() {
        let nodes: BTreeSet<&str> = manifest
            .node_volumes
            .iter()
            .map(|v| v.node.as_str())
            .collect();
        return Err(refused(format!(
            "the export lists no node-local volume on node `{node}` (owning nodes: {nodes:?})"
        )));
    }
    let state = data_dir.join("csi-local").join("state");
    let records = rk_csi_local::state::read_volumes(&state).map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("reading {}: {}", state.display(), e.message()),
        )
    })?;
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for v in mine {
        match verify_one(v, &records) {
            Ok(id) => ok.push(id),
            Err(why) => bad.push(format!("PV `{}` (uid {}): {why}", v.name, v.uid)),
        }
    }
    if !bad.is_empty() {
        return Err(refused(format!(
            "{} node-local volume(s) on node `{node}` failed verification; do not roll back \
             until the data is restored (this cannot be overridden): {}",
            bad.len(),
            bad.join("; ")
        )));
    }
    Ok(ok)
}

/// Evidence for `node`'s verified volumes, bound to the manifest's snapshot.
#[must_use]
pub fn evidence_json(manifest: &ExportManifest, node: &str, vols: &[VerifiedVolume]) -> String {
    Obj::new()
        .str("format", EVIDENCE_FORMAT)
        .str("snapshot_sha256", &manifest.snapshot_sha256)
        .str("node", node)
        .raw(
            "volumes",
            &json::array(vols.iter().map(|v| {
                let uuid = v
                    .subvol_uuid
                    .as_deref()
                    .map_or_else(|| "null".to_owned(), json::string);
                Obj::new()
                    .raw("volume", &volume_json(&v.volume))
                    .num("dev", v.identity.dev)
                    .num("ino", v.identity.ino)
                    .num("fsid", v.fsid)
                    .raw("subvol_uuid", &uuid)
                    .finish()
            })),
        )
        .finish()
}

/// Writes `body` to a new file `path` (never replacing one) and syncs it.
///
/// # Errors
/// [`ErrorKind::Io`].
pub fn write_evidence(path: &Path, body: &str) -> Result<(), Error> {
    let io = |e: std::io::Error| Error::new(ErrorKind::Io, format!("{}: {e}", path.display()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io)?;
    f.write_all(body.as_bytes()).map_err(io)?;
    f.write_all(b"\n").map_err(io)?;
    f.sync_all().map_err(io)
}

/// The node-verification state of a verified export.
#[derive(Debug, Default)]
pub struct NodeGate {
    /// Volumes evidence covers.
    pub verified: Vec<VerifiedVolume>,
    /// Volumes still pending node verification.
    pub pending: Vec<ConvertedLocalPv>,
}

/// Reads evidence `path`: one file, or every regular `*.json` file of a
/// directory (no symlinks).
///
/// # Errors
/// [`ErrorKind::Io`].
pub fn read_evidence(path: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, Error> {
    let io =
        |p: &Path, e: std::io::Error| Error::new(ErrorKind::Io, format!("{}: {e}", p.display()));
    let md = fs::symlink_metadata(path).map_err(|e| io(path, e))?;
    if md.is_file() {
        return Ok(vec![(
            path.to_owned(),
            fs::read(path).map_err(|e| io(path, e))?,
        )]);
    }
    if !md.is_dir() {
        return Err(refused(format!(
            "--node-evidence {} is neither a file nor a directory",
            path.display()
        )));
    }
    let mut out = Vec::new();
    for ent in fs::read_dir(path).map_err(|e| io(path, e))? {
        let p = ent.map_err(|e| io(path, e))?.path();
        let md = fs::symlink_metadata(&p).map_err(|e| io(&p, e))?;
        if md.is_file() && p.extension().is_some_and(|x| x == "json") {
            let body = fs::read(&p).map_err(|e| io(&p, e))?;
            out.push((p, body));
        }
    }
    out.sort();
    Ok(out)
}

fn parse_evidence(
    manifest: &ExportManifest,
    file: &Path,
    body: &[u8],
) -> Result<Vec<VerifiedVolume>, Error> {
    let what = format!("node evidence {}", file.display());
    let doc: Value =
        serde_json::from_slice(body).map_err(|e| corrupt(format!("{what}: invalid JSON: {e}")))?;
    let o = doc
        .as_object()
        .ok_or_else(|| corrupt(format!("{what}: must be a JSON object")))?;
    if o.get("format").and_then(Value::as_str) != Some(EVIDENCE_FORMAT) {
        return Err(corrupt(format!("{what}: format is not {EVIDENCE_FORMAT}")));
    }
    let sha = req_str(o, "snapshot_sha256", &what)?;
    if sha != manifest.snapshot_sha256 {
        return Err(refused(format!(
            "{what} verifies snapshot {sha}, not this export ({}): re-run the node check \
             against this export's manifest",
            manifest.snapshot_sha256
        )));
    }
    let node = req_str(o, "node", &what)?;
    let vols = o
        .get("volumes")
        .and_then(Value::as_array)
        .ok_or_else(|| corrupt(format!("{what}: `volumes` must be an array")))?;
    let num = |e: &Map<String, Value>, k: &str| {
        e.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| corrupt(format!("{what}: `{k}` must be an unsigned integer")))
    };
    let mut out = Vec::new();
    for e in vols {
        let e = e
            .as_object()
            .ok_or_else(|| corrupt(format!("{what}: each volume must be an object")))?;
        let vol = parse_volume(e.get("volume").unwrap_or(&Value::Null), &what)?;
        if vol.node != node || !manifest.node_volumes.contains(&vol) {
            return Err(refused(format!(
                "{what}: PV `{}` on node `{}` is not a node-local volume of this export as listed",
                vol.name, vol.node
            )));
        }
        out.push(VerifiedVolume {
            volume: vol,
            identity: InodeId {
                dev: num(e, "dev")?,
                ino: num(e, "ino")?,
            },
            fsid: num(e, "fsid")?,
            subvol_uuid: e
                .get("subvol_uuid")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    Ok(out)
}

/// Which of `manifest`'s node-local volumes the evidence `files` cover.
///
/// # Errors
/// [`ErrorKind::Corrupt`] for malformed evidence, [`ErrorKind::Refused`] for
/// evidence of another export or a volume this export does not list.
pub fn check_evidence(
    manifest: &ExportManifest,
    files: &[(PathBuf, Vec<u8>)],
) -> Result<NodeGate, Error> {
    let mut verified: BTreeMap<String, VerifiedVolume> = BTreeMap::new();
    for (file, body) in files {
        for v in parse_evidence(manifest, file, body)? {
            verified.insert(v.volume.name.clone(), v);
        }
    }
    let pending = manifest
        .node_volumes
        .iter()
        .filter(|v| !verified.contains_key(&v.name))
        .cloned()
        .collect();
    Ok(NodeGate {
        verified: verified.into_values().collect(),
        pending,
    })
}
