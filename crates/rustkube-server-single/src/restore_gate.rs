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

use std::io;
use std::path::Path;

use rk_raft_store_snapshot::MANIFEST_FILE;

use crate::error::{ServerError, err_config, err_io};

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
    fn a_dangling_manifest_symlink_still_counts_as_restored() {
        let dir = tempfile::TempDir::new().unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join(MANIFEST_FILE))
            .unwrap();
        assert!(is_restored(dir.path()).unwrap());
    }
}
