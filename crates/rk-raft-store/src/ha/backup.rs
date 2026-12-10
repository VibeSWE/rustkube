//! Cold backup / restore of an HA replica's snapshot store (`<ha-dir>/checkpoints`),
//! including the design-C hard-state mark file (`crate::ha::durability` §4).
//!
//! An HA replica is two stores: the WAL ring (`<ha-dir>/wal`, plain `seg-NNNN.wal`
//! files, copied whole) and the snapshot store. The snapshot store holds the published
//! snapshots, the hard-state sidecar (`"HL"` / `"HK"`) **and** `hard-state.marks`,
//! which is not a checkpoint: [`CheckpointStore::list`] never returns it. A copy of only
//! the listed checkpoints therefore loses the mark file, and an `"HK"` replica restored
//! from it refuses to start (`CheckpointCorrupt`, by design: it cannot prove which
//! acknowledgements it gave). [`copy_snapshot_store`] is the one code path that copies
//! every durable file ([`durable_file_names`]) in a crash-safe order:
//!
//! 1. the source must load ([`load_hard_state`]): a source that already fails closed
//!    (for example an `"HK"` sidecar whose mark file is gone) is never backed up as if
//!    it were healthy;
//! 2. the target must be empty (restore into a fresh staging directory, then rename it
//!    into place with the replica stopped);
//! 3. the mark file first (both 4 KiB slots, byte for byte), then every snapshot by
//!    ascending index, then the sidecar last: an `"HK"` sidecar is never visible
//!    without the mark file it requires;
//! 4. the target's `sync`, then the target must load the **same** hard state
//!    (`(term, vote, watermark, lineage, mark generation)`).
//!
//! A backup taken before design C (an `"HL"` sidecar, no mark file) restores unchanged:
//! nothing requires the mark file, and the replica writes one on its first watermark
//! advance. Run it only on stopped replicas (cold): a running writer may rewrite a mark
//! slot between the two slot reads of a live copy.

use crate::checkpoint::{CheckpointStore, MARK_SLOT_LEN, durable_file_names};
use crate::error::{ErrorKind, Result, err, io_err};
use crate::ha::persist::{Sidecar, load_hard_state};

/// What [`copy_snapshot_store`] copied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyReport {
    /// Every file copied, in copy order ([`durable_file_names`] of the source).
    pub files: Vec<String>,
    /// The mark file was among them.
    pub marks: bool,
    /// The hard state the source and the restored target both load.
    pub hard_state: Sidecar,
}

/// Copies every durable file of the stopped replica's snapshot store `src` into the
/// empty store `dst` (module docs), reading each checkpoint with the bound `max_len`.
///
/// # Errors
///
/// The source's own [`load_hard_state`] error when it does not load;
/// [`ErrorKind::InvalidConfig`] for a non-empty target or a target that cannot hold the
/// mark file the source has; [`ErrorKind::CheckpointIo`] for an I/O failure;
/// [`ErrorKind::CheckpointCorrupt`] when the restored target does not load the source's
/// hard state.
pub fn copy_snapshot_store(
    src: &mut dyn CheckpointStore,
    dst: &mut dyn CheckpointStore,
    max_len: u64,
) -> Result<CopyReport> {
    let hard_state = load_hard_state(&mut *src)?;
    let files = durable_file_names(&mut *src).map_err(|e| io_err("list backup source", e))?;
    let occupied = dst.list().map_err(|e| io_err("list restore target", e))?;
    let target_marks = dst
        .read_mark_slots()
        .map_err(|e| io_err("read restore target mark file", e))?;
    if !occupied.is_empty() || target_marks.is_some() {
        return Err(err(
            ErrorKind::InvalidConfig,
            "restore target snapshot store is not empty",
        ));
    }
    let marks = src
        .read_mark_slots()
        .map_err(|e| io_err("read backup source mark file", e))?;
    if let Some(file) = &marks {
        if !dst.supports_mark_slots() {
            return Err(err(
                ErrorKind::InvalidConfig,
                "restore target cannot hold the hard-state mark file",
            ));
        }
        let (first, second) = file.split_at_checked(MARK_SLOT_LEN).ok_or_else(|| {
            err(
                ErrorKind::CheckpointCorrupt,
                "backup source mark file is too short",
            )
        })?;
        dst.write_mark_slot(0, first)
            .map_err(|e| io_err("restore hard-state mark slot 0", e))?;
        dst.write_mark_slot(1, second)
            .map_err(|e| io_err("restore hard-state mark slot 1", e))?;
    }
    let mut indexes = src.list().map_err(|e| io_err("list backup source", e))?;
    // Ascending: the sidecar (`HARD_STATE_INDEX`, `u64::MAX`) is published last.
    indexes.sort_unstable();
    for index in indexes {
        let bytes = src
            .read(index, max_len)
            .map_err(|e| io_err("read backup source checkpoint", e))?;
        dst.publish(index, &bytes)
            .map_err(|e| io_err("restore checkpoint", e))?;
    }
    dst.sync().map_err(|e| io_err("sync restore target", e))?;
    if load_hard_state(&mut *dst)? != hard_state {
        return Err(err(
            ErrorKind::CheckpointCorrupt,
            "restored snapshot store does not load the source's hard state",
        ));
    }
    Ok(CopyReport {
        files,
        marks: marks.is_some(),
        hard_state,
    })
}
