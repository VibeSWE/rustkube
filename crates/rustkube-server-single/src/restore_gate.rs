//! Startup gate for a data dir produced by `rustkube ctl snapshot restore` (F-043,
//! Astra rc1 #3).
//!
//! A restored data dir carries [`MANIFEST_FILE`] next to `store/checkpoints/<restore
//! checkpoint>` and an empty `store/wal/`. Opening it like any other durable dir loses
//! the restore silently: with the checkpoint missing the generic open starts an empty
//! store, bootstrap writes a fresh cluster on top of it and `/readyz` turns green on an
//! empty history. So:
//!
//! - the **single-node** server opens a restored dir only through
//!   [`rk_raft_store_snapshot::open_restored_single_voter`] (one voter, the restore
//!   checkpoint's exact SHA-256, the recovered head at or above the restored one), and
//!   does so **before** PKI bootstrap or any directory creation, so a refused restore
//!   writes nothing;
//! - the **HA** server cannot consume a restored archive yet, so it refuses the dir
//!   before taking its init lock or creating `ha/`; an empty replica never serves in
//!   place of the archived history.
//!
//! **F-060 seeded HA dirs** (`rustkube ctl snapshot restore --ha-seed`) carry the
//! CRC-sealed [`SEED_FILE`] record next to `ha/` instead: the HA voter refuses to start
//! when its `--cluster-id` token, `--initial-cluster` voter set or `--node-id` differs
//! from the seed's ([`check_ha_seed`], before anything is written) and renames the record
//! to [`SEED_CONSUMED_FILE`] once the replica opened ([`consume_ha_seed`]); the
//! single-node server refuses a seeded dir either way ([`refuse_ha_seeded_for_single`]).

use std::io;
use std::path::Path;

use rk_raft_store::ha::lineage;
use rk_raft_store_snapshot::{HaSeedRecord, MANIFEST_FILE, SEED_CONSUMED_FILE, SEED_FILE};

use crate::error::{ServerError, err_config, err_io};

/// Largest [`SEED_FILE`] read (the record is a few hundred bytes).
const MAX_SEED_BYTES: u64 = 64 * 1024;

fn present(path: &Path) -> Result<bool, ServerError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(err_io(format!("inspect {}: {e}", path.display()))),
    }
}

/// F-060: for a data dir holding a pending [`SEED_FILE`], checks the seed against this
/// voter (`cluster_id` of its `--cluster-id` token, `voters`, `node_id`) and returns
/// `true`; `false` without one. Reads only.
///
/// # Errors
/// A configuration error naming the mismatch (or a damaged / symlinked record).
pub(crate) fn check_ha_seed(
    data_dir: &Path,
    cluster_id: u64,
    voters: &[u64],
    node_id: u64,
) -> Result<bool, ServerError> {
    use std::io::Read as _;
    let path = data_dir.join(SEED_FILE);
    if !present(&path)? {
        return Ok(false);
    }
    let refuse = |why: String| {
        err_config(format!(
            "refusing to start HA voter {node_id} on seeded data dir {}: {why}; nothing was \
             written (re-seed with `rustkube ctl snapshot restore --ha-seed` to change it)",
            data_dir.display()
        ))
    };
    let is_file = std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file());
    if !is_file {
        return Err(refuse(format!(
            "its {SEED_FILE} record is not a regular file"
        )));
    }
    let mut text = String::new();
    let file = std::fs::File::open(&path)
        .map_err(|e| refuse(format!("cannot open its {SEED_FILE} record: {e}")))?;
    file.take(MAX_SEED_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| refuse(format!("cannot read its {SEED_FILE} record: {e}")))?;
    let rec = HaSeedRecord::decode(&text).map_err(|e| refuse(e.to_string()))?;
    if rec.lineage != lineage::seeded(rec.cluster_id, &rec.voters, &rec.archive_sha256) {
        return Err(refuse(format!("its {SEED_FILE} record is inconsistent")));
    }
    if rec.cluster_id != cluster_id {
        return Err(refuse(format!(
            "it was seeded for cluster ID {:016x}, but this voter's --cluster-id token \
             gives {cluster_id:016x}: start every voter with the token the seed used",
            rec.cluster_id
        )));
    }
    if rec.voters != voters {
        return Err(refuse(format!(
            "it was seeded for voters {:?}, but --initial-cluster names {voters:?}",
            rec.voters
        )));
    }
    if rec.voter != node_id {
        return Err(refuse(format!(
            "it was seeded for voter {}, not --node-id {node_id}",
            rec.voter
        )));
    }
    if !present(&data_dir.join("ha"))? {
        return Err(refuse("its ha/ replica directory is missing".to_owned()));
    }
    Ok(true)
}

/// F-060: marks a checked seed consumed after the replica opened on it (rename +
/// directory `fsync`), so later starts are plain restarts fenced by the seeded lineage.
///
/// # Errors
/// An I/O error when the rename or the `fsync` fails.
pub(crate) fn consume_ha_seed(data_dir: &Path) -> Result<(), ServerError> {
    let from = data_dir.join(SEED_FILE);
    std::fs::rename(&from, data_dir.join(SEED_CONSUMED_FILE))
        .and_then(|()| std::fs::File::open(data_dir)?.sync_all())
        .map_err(|e| err_io(format!("mark HA seed {} consumed: {e}", from.display())))
}

/// F-060: refuses a single-node (or ephemeral) start on a seeded HA data dir.
///
/// # Errors
/// A configuration error for a seeded data dir, or an inspection error.
pub(crate) fn refuse_ha_seeded_for_single(data_dir: &Path) -> Result<(), ServerError> {
    for name in [SEED_FILE, SEED_CONSUMED_FILE] {
        if present(&data_dir.join(name))? {
            return Err(err_config(format!(
                "refusing to start a single-node server on data dir {}: it was seeded for an \
                 HA cluster ({name}); start it with --ha-cluster; nothing was written",
                data_dir.display()
            )));
        }
    }
    Ok(())
}

/// `true` when `data_dir` holds a restore manifest (any entry named [`MANIFEST_FILE`],
/// symlinks included: the restored-store opener refuses those itself). Fails closed on
/// any error other than `NotFound`.
///
/// # Errors
/// [`ServerError`] when the entry cannot be inspected.
pub(crate) fn is_restored(data_dir: &Path) -> Result<bool, ServerError> {
    let path = data_dir.join(MANIFEST_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(err_io(format!(
            "inspect restore manifest {}: {e}",
            path.display()
        ))),
    }
}

/// Refuses an HA start on a restored data dir before anything is written.
///
/// # Errors
/// A configuration error for a restored data dir, or the [`is_restored`] error.
pub(crate) fn refuse_restored_for_ha(data_dir: &Path) -> Result<(), ServerError> {
    if is_restored(data_dir)? {
        return Err(err_config(format!(
            "refusing to start an HA voter on restored data dir {}: it holds {MANIFEST_FILE} \
             from `rustkube ctl snapshot restore`, and the HA server cannot consume a \
             restored archive (it would serve an empty history); nothing was written",
            data_dir.display()
        )));
    }
    Ok(())
}

/// Refuses an ephemeral (in-memory) start on a restored data dir.
///
/// # Errors
/// A configuration error for a restored data dir, or the [`is_restored`] error.
pub(crate) fn refuse_restored_for_ephemeral(data_dir: &Path) -> Result<(), ServerError> {
    if is_restored(data_dir)? {
        return Err(err_config(format!(
            "refusing to start with ephemeral storage on restored data dir {}: its \
             {MANIFEST_FILE} declares durable restored state, which in-memory storage \
             would ignore",
            data_dir.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_presence_drives_every_gate() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(!is_restored(dir.path()).unwrap());
        refuse_restored_for_ha(dir.path()).unwrap();
        refuse_restored_for_ephemeral(dir.path()).unwrap();

        std::fs::write(dir.path().join(MANIFEST_FILE), b"x").unwrap();
        assert!(is_restored(dir.path()).unwrap());
        let ha = refuse_restored_for_ha(dir.path()).unwrap_err().to_string();
        assert!(ha.contains("cannot consume a restored archive"), "{ha}");
        assert!(refuse_restored_for_ephemeral(dir.path()).is_err());
        assert!(!dir.path().join("ha").exists());
    }

    #[test]
    fn ha_seed_is_checked_consumed_and_refused_for_single_node() {
        let dir = tempfile::TempDir::new().unwrap();
        let d = dir.path();
        assert!(!check_ha_seed(d, 7, &[1, 2, 3], 1).unwrap());
        refuse_ha_seeded_for_single(d).unwrap();
        let rec = HaSeedRecord {
            archive_sha256: [3; 32],
            cluster_id: 7,
            voters: vec![1, 2, 3],
            voter: 2,
            lineage: lineage::seeded(7, &[1, 2, 3], &[3; 32]),
            head_rev: 10,
        };
        std::fs::write(d.join(SEED_FILE), rec.encode()).unwrap();
        std::fs::create_dir(d.join("ha")).unwrap();
        let msg = |r: Result<bool, ServerError>| r.unwrap_err().to_string();
        assert!(msg(check_ha_seed(d, 8, &[1, 2, 3], 2)).contains("--cluster-id token"));
        assert!(msg(check_ha_seed(d, 7, &[1, 2, 4], 2)).contains("seeded for voters"));
        assert!(msg(check_ha_seed(d, 7, &[1, 2, 3], 1)).contains("not --node-id 1"));
        assert!(check_ha_seed(d, 7, &[1, 2, 3], 2).unwrap());
        assert!(refuse_ha_seeded_for_single(d).is_err());
        consume_ha_seed(d).unwrap();
        assert!(
            !check_ha_seed(d, 8, &[9], 9).unwrap(),
            "consumed: plain restart"
        );
        assert!(refuse_ha_seeded_for_single(d).is_err());
        std::fs::write(
            d.join(SEED_FILE),
            rec.encode().replace("voter=2", "voter=3"),
        )
        .unwrap();
        assert!(msg(check_ha_seed(d, 7, &[1, 2, 3], 3)).contains("CRC"));
    }

    #[test]
    fn a_dangling_manifest_symlink_still_counts_as_restored() {
        let dir = tempfile::TempDir::new().unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join(MANIFEST_FILE))
            .unwrap();
        assert!(is_restored(dir.path()).unwrap());
    }
}
