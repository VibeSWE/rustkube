//! The restored cluster's bootstrap manifest, `<data-dir>/rk-cluster.manifest`.
//!
//! Plain, operator-readable `key=value` lines sealed by a CRC32C line:
//!
//! ```text
//! # rustkube restored-cluster bootstrap manifest (generated; do not edit)
//! format=2
//! cluster_id=5d0c…            fresh identity, never the source cluster's
//! node_id=b                   this data dir's voter
//! voter=a=https://10.0.0.1:2380
//! voter=b=https://10.0.0.2:2380
//! voter=c=https://10.0.0.3:2380
//! restored_from_sha256=9f2e…  the archive's verified SHA-256
//! restored_head_rev=1000000000042
//! restored_compacted_rev=0
//! restore_term=1
//! restore_index=1
//! bootstrap_checkpoint_sha256=4c1e…  SHA-256 of the exact restore checkpoint file bytes
//! crc32c=1a2b3c4d             CRC32C of every byte above this line
//! ```
//!
//! Every voter of one restore gets the same file except `node_id`, and the same
//! checkpoint bytes, so all of them start from identical state at the same
//! `(term, index)` and know the full, explicit peer set: no voter can bootstrap a
//! divergent single-node cluster, and the fresh `cluster_id` keeps them from ever
//! talking to the source cluster's members.
//!
//! `bootstrap_checkpoint_sha256` cryptographically binds the restore checkpoint's
//! **contents** (not just its `(term, index, head, compaction floor)` header) to the
//! manifest: two snapshots with identical headers but different keys or values can
//! never have their bootstrap checkpoints swapped (Astra 6.2 R4 P1-4). Format 1
//! manifests (no digest) are refused as [`ErrorKind::Unsupported`]: re-run the restore.

use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use rk_store_api::Revision;
use rk_wal::crc32c;

use crate::error::{ErrorKind, Result, err, io_err};

/// Manifest file name inside a data dir.
pub const MANIFEST_FILE: &str = "rk-cluster.manifest";
/// Manifest format version.
pub const MANIFEST_FORMAT: u32 = 2;
/// RC16FA-02: the marker `rustkube migrate import-snapshot` keeps in a data dir while it
/// publishes the imported [`MANIFEST_FILE`] and store (two renames, the manifest first).
/// Every server mode and both snapshot save modes refuse a data dir carrying it, so an
/// interrupted publication is never started, opened or exported without its guard.
pub const IMPORT_PENDING_FILE: &str = "rk-import.pending";
/// Largest voter set a restore accepts.
pub const MAX_VOTERS: usize = 9;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

/// One voting member: a name (also its directory name under `--data-dir-root`) and
/// its peer URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voter {
    /// Node name: `[A-Za-z0-9._-]{1,63}`, not `.` / `..`.
    pub name: String,
    /// Peer URL (no whitespace, `,` or control characters).
    pub peer_url: String,
}

/// `true` for a safe node name (also used as a single path component).
#[must_use]
pub fn is_valid_node_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `true` for a safe cluster ID: `[A-Za-z0-9._-]{1,64}`.
#[must_use]
pub fn is_valid_cluster_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_url(url: &str) -> bool {
    (1..=512).contains(&url.len())
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b',' && b != b'=')
}

impl Voter {
    /// Parses `name=peer-url`.
    pub fn parse(raw: &str) -> Result<Self> {
        let (name, url) = raw.trim().split_once('=').ok_or_else(|| {
            err(
                ErrorKind::InvalidArgument,
                format!("voter `{raw}` is not `name=peer-url`"),
            )
        })?;
        let v = Voter {
            name: name.to_owned(),
            peer_url: url.to_owned(),
        };
        v.check()?;
        Ok(v)
    }

    fn check(&self) -> Result<()> {
        if !is_valid_node_name(&self.name) {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!(
                    "node name `{}` must match [A-Za-z0-9._-]{{1,63}} and not be `.`/`..`",
                    self.name
                ),
            ));
        }
        if !is_valid_url(&self.peer_url) {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!("peer URL of `{}` is empty or malformed", self.name),
            ));
        }
        Ok(())
    }
}

impl core::fmt::Display for Voter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}={}", self.name, self.peer_url)
    }
}

/// Parses an etcd-style `--initial-cluster` (`a=url,b=url,c=url`) and validates it
/// ([`validate_voters`]).
pub fn parse_initial_cluster(raw: &str) -> Result<Vec<Voter>> {
    let voters = raw
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(Voter::parse)
        .collect::<Result<Vec<_>>>()?;
    validate_voters(&voters)?;
    Ok(voters)
}

/// `1..=MAX_VOTERS` voters with valid, unique names and unique peer URLs.
pub fn validate_voters(voters: &[Voter]) -> Result<()> {
    if voters.is_empty() || voters.len() > MAX_VOTERS {
        return Err(err(
            ErrorKind::InvalidArgument,
            format!("a cluster needs 1..={MAX_VOTERS} voters"),
        ));
    }
    for (i, v) in voters.iter().enumerate() {
        v.check()?;
        let dup = voters
            .iter()
            .skip(i + 1)
            .any(|o| o.name == v.name || o.peer_url == v.peer_url);
        if dup {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!("duplicate voter name or peer URL `{v}`"),
            ));
        }
    }
    Ok(())
}

fn push_line(s: &mut String, k: &str, v: &str) {
    s.push_str(k);
    s.push('=');
    s.push_str(v);
    s.push('\n');
}

/// A restored data dir's cluster bootstrap identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterManifest {
    /// The fresh cluster ID shared by every restored voter.
    pub cluster_id: String,
    /// This data dir's voter.
    pub node_id: String,
    /// The explicit initial voter set (identical in every voter's manifest).
    pub voters: Vec<Voter>,
    /// Hex SHA-256 of the archive the state came from.
    pub restored_from_sha256: String,
    /// Head revision of the restored state.
    pub restored_head_rev: Revision,
    /// Replicated compaction floor of the restored state.
    pub restored_compacted_rev: Revision,
    /// Raft term of the restored checkpoint ([`crate::RESTORE_TERM`]).
    pub restore_term: u64,
    /// Raft log index of the restored checkpoint ([`crate::RESTORE_INDEX`]).
    pub restore_index: u64,
    /// SHA-256 of the restore checkpoint file's exact bytes (identical in every voter).
    pub bootstrap_checkpoint_sha256: [u8; 32],
}

impl ClusterManifest {
    /// `true` when this is a single-voter cluster.
    #[must_use]
    pub fn is_single_voter(&self) -> bool {
        self.voters.len() == 1
    }

    /// This node's voter entry.
    #[must_use]
    pub fn local_voter(&self) -> Option<&Voter> {
        self.voters.iter().find(|v| v.name == self.node_id)
    }

    /// The other voters (this node's peers).
    pub fn peers(&self) -> impl Iterator<Item = &Voter> {
        self.voters.iter().filter(move |v| v.name != self.node_id)
    }

    fn check(&self) -> Result<()> {
        validate_voters(&self.voters)?;
        if !is_valid_cluster_id(&self.cluster_id) {
            return Err(err(ErrorKind::InvalidArgument, "invalid cluster ID"));
        }
        if self.local_voter().is_none() {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!("node `{}` is not one of the voters", self.node_id),
            ));
        }
        Ok(())
    }

    /// The sealed text form.
    pub fn encode(&self) -> Result<String> {
        self.check()?;
        let mut s = String::with_capacity(512);
        s.push_str("# rustkube restored-cluster bootstrap manifest (generated; do not edit)\n");
        push_line(&mut s, "format", &MANIFEST_FORMAT.to_string());
        push_line(&mut s, "cluster_id", &self.cluster_id);
        push_line(&mut s, "node_id", &self.node_id);
        for v in &self.voters {
            push_line(&mut s, "voter", &v.to_string());
        }
        push_line(&mut s, "restored_from_sha256", &self.restored_from_sha256);
        push_line(
            &mut s,
            "restored_head_rev",
            &self.restored_head_rev.get().to_string(),
        );
        push_line(
            &mut s,
            "restored_compacted_rev",
            &self.restored_compacted_rev.get().to_string(),
        );
        push_line(&mut s, "restore_term", &self.restore_term.to_string());
        push_line(&mut s, "restore_index", &self.restore_index.to_string());
        push_line(
            &mut s,
            "bootstrap_checkpoint_sha256",
            &crate::format::hex(&self.bootstrap_checkpoint_sha256),
        );
        let crc = crc32c(s.as_bytes());
        push_line(&mut s, "crc32c", &format!("{crc:08x}"));
        Ok(s)
    }

    /// Parses and verifies (CRC32C, known keys, voter set, `node_id` membership).
    pub fn parse(text: &str) -> Result<Self> {
        let bad = |why: &str| err(ErrorKind::Corrupt, format!("cluster manifest: {why}"));
        let body_end = text
            .rfind("crc32c=")
            .filter(|&i| i == 0 || text.get(i - 1..i) == Some("\n"))
            .ok_or_else(|| bad("missing crc32c line"))?;
        let (body, crc_line) = text.split_at(body_end);
        let want = crc_line
            .trim_end_matches('\n')
            .strip_prefix("crc32c=")
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .ok_or_else(|| bad("malformed crc32c line"))?;
        if crc32c(body.as_bytes()) != want {
            return Err(bad("CRC32C mismatch"));
        }
        let mut m = ClusterManifest {
            cluster_id: String::new(),
            node_id: String::new(),
            voters: Vec::new(),
            restored_from_sha256: String::new(),
            restored_head_rev: Revision(0),
            restored_compacted_rev: Revision(0),
            restore_term: 0,
            restore_index: 0,
            bootstrap_checkpoint_sha256: [0; 32],
        };
        let mut format = None;
        let mut digest = false;
        for line in body.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| bad("line without `=`"))?;
            let num = || v.parse::<u64>().map_err(|_nan| bad("bad number"));
            match k {
                "format" => format = Some(num()?),
                "cluster_id" => v.clone_into(&mut m.cluster_id),
                "node_id" => v.clone_into(&mut m.node_id),
                "voter" => m.voters.push(Voter::parse(v)?),
                "restored_from_sha256" => v.clone_into(&mut m.restored_from_sha256),
                "restored_head_rev" => m.restored_head_rev = Revision(num()?),
                "restored_compacted_rev" => m.restored_compacted_rev = Revision(num()?),
                "restore_term" => m.restore_term = num()?,
                "restore_index" => m.restore_index = num()?,
                "bootstrap_checkpoint_sha256" => {
                    m.bootstrap_checkpoint_sha256 =
                        parse_sha256(v).ok_or_else(|| bad("bad bootstrap_checkpoint_sha256"))?;
                    digest = true;
                }
                _ => return Err(bad("unknown key")),
            }
        }
        match format {
            Some(f) if f == u64::from(MANIFEST_FORMAT) => {}
            Some(f) if f < u64::from(MANIFEST_FORMAT) => {
                return Err(err(
                    ErrorKind::Unsupported,
                    format!(
                        "cluster manifest format {f} predates the bootstrap checkpoint digest: re-run the restore with this build"
                    ),
                ));
            }
            Some(_) => {
                return Err(err(
                    ErrorKind::Unsupported,
                    "cluster manifest format is newer than this build",
                ));
            }
            None => return Err(bad("missing format")),
        }
        if !digest {
            return Err(bad("missing bootstrap_checkpoint_sha256"));
        }
        m.check()
            .map_err(|e| bad(&format!("invalid identity: {}", e.detail())))?;
        Ok(m)
    }

    /// Loads `<data_dir>/rk-cluster.manifest` (bounded read, `O_NOFOLLOW | O_NONBLOCK`).
    pub fn load(data_dir: &Path) -> Result<Self> {
        let dir = crate::fsx::open_dir_path(data_dir, false)
            .map_err(|e| io_err("open data dir", data_dir, e.into()))?;
        Self::load_at(dir.as_fd(), data_dir)
    }

    /// Loads the manifest relative to the already open data dir `dir` (`data_dir` only
    /// names it in errors): one `openat(O_NOFOLLOW | O_NONBLOCK)` and a bounded read from
    /// that descriptor, so a symlink, FIFO or oversized file is refused and a concurrent
    /// swap of the data dir path cannot substitute another cluster's manifest.
    pub(crate) fn load_at(dir: BorrowedFd<'_>, data_dir: &Path) -> Result<Self> {
        let path = data_dir.join(MANIFEST_FILE);
        let f = crate::fsx::open_file_at(dir, MANIFEST_FILE).map_err(|e| match e {
            rustix::io::Errno::LOOP => not_regular(&path),
            e => io_err("open", &path, e.into()),
        })?;
        let raw =
            crate::fsx::read_bounded(f, MAX_MANIFEST_BYTES).ok_or_else(|| not_regular(&path))?;
        let text = String::from_utf8(raw)
            .map_err(|_utf8| err(ErrorKind::Corrupt, "cluster manifest: not UTF-8"))?;
        Self::parse(&text)
    }
}

/// Parses exactly 64 lowercase-or-uppercase hex digits.
fn parse_sha256(v: &str) -> Option<[u8; 32]> {
    let raw = v.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(raw.chunks_exact(2)) {
        let s = core::str::from_utf8(pair).ok()?;
        *o = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[cold]
#[inline(never)]
fn not_regular(path: &Path) -> crate::Error {
    err(
        ErrorKind::Corrupt,
        format!("`{}` is not a regular file of sane size", path.display()),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn sample() -> ClusterManifest {
        ClusterManifest {
            cluster_id: "abc123".into(),
            node_id: "b".into(),
            voters: parse_initial_cluster("a=http://a:2380,b=http://b:2380,c=http://c:2380")
                .unwrap(),
            restored_from_sha256: "00ff".into(),
            restored_head_rev: Revision(1_000_000_000_042),
            restored_compacted_rev: Revision(0),
            restore_term: 1,
            restore_index: 1,
            bootstrap_checkpoint_sha256: [0xab; 32],
        }
    }

    #[test]
    fn round_trips_and_detects_tampering() {
        let m = sample();
        let text = m.encode().unwrap();
        assert_eq!(ClusterManifest::parse(&text).unwrap(), m);
        assert_eq!(m.peers().count(), 2);
        let tampered = text.replace("node_id=b", "node_id=c");
        assert_eq!(
            ClusterManifest::parse(&tampered).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }

    /// Astra 6.2 R4 P1-4: the digest is mandatory and sealed; a format-1 manifest (which
    /// never carried it) is refused as unsupported, never accepted without it.
    #[test]
    fn bootstrap_digest_is_required_and_sealed() {
        let text = sample().encode().unwrap();
        assert!(text.contains(&format!(
            "bootstrap_checkpoint_sha256={}\n",
            "ab".repeat(32)
        )));
        let reseal = |body: &str| {
            let crc = crc32c(body.as_bytes());
            format!("{body}crc32c={crc:08x}\n")
        };
        let body = text.split("crc32c=").next().unwrap();
        let mut without = String::new();
        for l in body
            .lines()
            .filter(|l| !l.starts_with("bootstrap_checkpoint_sha256="))
        {
            without.push_str(l);
            without.push('\n');
        }
        let e = ClusterManifest::parse(&reseal(&without)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        let v1 = reseal(&without.replace("format=2", "format=1"));
        assert_eq!(
            ClusterManifest::parse(&v1).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        let short = reseal(&body.replace(&"ab".repeat(32), &"ab".repeat(31)));
        assert_eq!(
            ClusterManifest::parse(&short).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn rejects_bad_voters() {
        for bad in [
            "",
            "a",
            "a=u,a=v",
            "a=u,b=u",
            "../x=u",
            "a=has space",
            "a=",
            "a=u,b=u2,c=u3,d=u4,e=u5,f=u6,g=u7,h=u8,i=u9,j=u10",
        ] {
            assert!(parse_initial_cluster(bad).is_err(), "{bad}");
        }
        let mut m = sample();
        m.node_id = "z".into();
        assert!(m.encode().is_err());
    }

    // Mutation-testing survivors (cargo-mutants, .github/workflows/mutants.yml).

    /// Older and newer formats are refused for different reasons (mutants: the
    /// `f < MANIFEST_FORMAT` guard → true, `<` → `>`).
    #[test]
    fn older_and_newer_formats_name_their_reason() {
        let text = sample().encode().unwrap();
        let body = text.split("crc32c=").next().unwrap();
        let reseal = |body: &str| format!("{body}crc32c={:08x}\n", crc32c(body.as_bytes()));
        let older =
            ClusterManifest::parse(&reseal(&body.replace("format=2", "format=1"))).unwrap_err();
        assert_eq!(older.kind(), ErrorKind::Unsupported);
        assert!(older.detail().contains("predates"), "{}", older.detail());
        let newer =
            ClusterManifest::parse(&reseal(&body.replace("format=2", "format=3"))).unwrap_err();
        assert_eq!(newer.kind(), ErrorKind::Unsupported);
        assert!(
            newer.detail().contains("newer than this build"),
            "{}",
            newer.detail()
        );
    }

    /// `MAX_VOTERS` voters are accepted, one more is not; cluster IDs need every
    /// byte in `[A-Za-z0-9._-]` and 1..=64 of them (mutants: `>` → `>=`, `&&` → `||`).
    #[test]
    fn voter_count_and_cluster_id_bounds() {
        let urls = |n: usize| {
            (0..n)
                .map(|i| format!("n{i}=http://n{i}:2380"))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert_eq!(
            parse_initial_cluster(&urls(MAX_VOTERS)).unwrap().len(),
            MAX_VOTERS
        );
        assert!(parse_initial_cluster(&urls(MAX_VOTERS + 1)).is_err());
        assert!(is_valid_cluster_id("abc-1.2_3"));
        assert!(is_valid_cluster_id(&"x".repeat(64)));
        for bad in ["", "a b", "a/b", "ü", &"x".repeat(65)] {
            assert!(!is_valid_cluster_id(bad), "{bad:?}");
        }
    }
}
