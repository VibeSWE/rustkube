//! Persisted HA voter identity (F-100, Astra rc2 #3).
//!
//! An HA voter's store (`<data-dir>/ha/`) does not otherwise record **which** member
//! it is: a filesystem copy of voter 1 is byte-for-byte another "voter 1", and an
//! offline save counting input stores would accept two copies of one member as two
//! votes. The server writes [`VOTER_ID_FILE`] (CRC-sealed `node_id` + `cluster_id`)
//! next to the replica's `wal/` and `checkpoints/` before the replica first opens
//! (F-120: before any replica state exists and before the transport starts). It
//! refuses to start a voter on a store recorded for another member or cluster, and on
//! a store with replica state but no identity (an older release's) until the operator
//! records it offline (`rustkube ctl snapshot voter-id`). An
//! offline save uses each member ID once ([`crate::ha::offline::check_distinct_members`])
//! and refuses a store that has no identity.
//!
//! The file lives outside the WAL and the checkpoint directory. An older release
//! never reads it, so a rollback in place stays possible.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::Path;

/// The identity file, in the replica's store directory (`<data-dir>/ha/`).
pub const VOTER_ID_FILE: &str = "rk-voter-id";
const MAGIC: &str = "rk-ha-voter v1";
const MAX_BYTES: u64 = 4096;

/// Which member of which cluster a replica store belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoterIdentity {
    /// The member's Raft node ID.
    pub node_id: u64,
    /// The HA cluster ID.
    pub cluster_id: u64,
}

impl VoterIdentity {
    /// Line-oriented text sealed by a trailing CRC32C line.
    #[must_use]
    pub fn encode(&self) -> String {
        let body = format!(
            "{MAGIC}\nnode_id={}\ncluster_id={:016x}\n",
            self.node_id, self.cluster_id
        );
        let crc = rk_wal::crc32c(body.as_bytes());
        format!("{body}crc32c={crc:08x}\n")
    }

    /// Parses and verifies [`Self::encode`]'s output.
    ///
    /// # Errors
    ///
    /// A description of the damage (truncated, CRC mismatch, unknown version, a bad
    /// field, node ID 0).
    pub fn decode(text: &str) -> Result<Self, String> {
        let (body, crc_line) = text
            .trim_end_matches('\n')
            .rsplit_once('\n')
            .ok_or("truncated")?;
        let body = format!("{body}\n");
        let crc = crc_line
            .strip_prefix("crc32c=")
            .and_then(|c| u32::from_str_radix(c, 16).ok())
            .ok_or("no CRC")?;
        if crc != rk_wal::crc32c(body.as_bytes()) {
            return Err("CRC mismatch".to_owned());
        }
        let mut lines = body.lines();
        if lines.next() != Some(MAGIC) {
            return Err("unknown version".to_owned());
        }
        let mut field = |name: &str| {
            lines
                .next()
                .and_then(|l| l.strip_prefix(name))
                .and_then(|l| l.strip_prefix('='))
                .map(str::to_owned)
                .ok_or_else(|| format!("bad {name}"))
        };
        let node_id: u64 = field("node_id")?.parse().map_err(|_e| "bad node_id")?;
        let cluster_id =
            u64::from_str_radix(&field("cluster_id")?, 16).map_err(|_e| "bad cluster_id")?;
        if node_id == 0 || lines.next().is_some() {
            return Err("bad node_id or trailing fields".to_owned());
        }
        Ok(VoterIdentity {
            node_id,
            cluster_id,
        })
    }
}

/// Reads `store_dir`'s [`VOTER_ID_FILE`]: `None` when there is none.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidData`] for a record that is not a regular file or does not
/// decode; any other read error.
pub fn read_voter_identity(store_dir: &Path) -> io::Result<Option<VoterIdentity>> {
    let path = store_dir.join(VOTER_ID_FILE);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let bad = |why: String| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {why}", path.display()),
        )
    };
    if !meta.is_file() {
        return Err(bad("not a regular file".to_owned()));
    }
    let mut text = String::new();
    fs::File::open(&path)?
        .take(MAX_BYTES)
        .read_to_string(&mut text)?;
    VoterIdentity::decode(&text).map(Some).map_err(bad)
}

/// Durably writes `id` as `store_dir`'s [`VOTER_ID_FILE`] (temp file, `fsync`,
/// rename, directory `fsync`).
///
/// # Errors
///
/// Any I/O error; the temp file is removed on failure.
pub fn write_voter_identity(store_dir: &Path, id: &VoterIdentity) -> io::Result<()> {
    let tmp = store_dir.join(format!(".{VOTER_ID_FILE}.tmp"));
    let res = write_durably(store_dir, &tmp, id);
    if res.is_err() {
        drop(fs::remove_file(&tmp));
    }
    res
}

fn write_durably(store_dir: &Path, tmp: &Path, id: &VoterIdentity) -> io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(tmp)?;
    f.write_all(id.encode().as_bytes())?;
    f.sync_all()?;
    fs::rename(tmp, store_dir.join(VOTER_ID_FILE))?;
    fs::File::open(store_dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn identity_round_trips_and_detects_damage() {
        let id = VoterIdentity {
            node_id: 2,
            cluster_id: 0x0123_4567_89ab_cdef,
        };
        let text = id.encode();
        assert_eq!(VoterIdentity::decode(&text).unwrap(), id);
        assert!(
            VoterIdentity::decode(&text.replace("node_id=2", "node_id=3"))
                .unwrap_err()
                .contains("CRC")
        );
        assert!(VoterIdentity::decode("rk-ha-voter v9\ncrc32c=0\n").is_err());

        let dir = std::env::temp_dir().join(format!("rk-voter-id-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_voter_identity(&dir).unwrap(), None);
        write_voter_identity(&dir, &id).unwrap();
        assert_eq!(read_voter_identity(&dir).unwrap(), Some(id));
        fs::write(dir.join(VOTER_ID_FILE), "garbage").unwrap();
        assert_eq!(
            read_voter_identity(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(fs::remove_dir_all(&dir));
    }
}
