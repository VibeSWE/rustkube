//! The checkpoint store a **restored** data dir's `RaftStore` recovers through.
//!
//! [`GuardedCheckpoints`] wraps the descriptor-pinned [`DirCheckpointStore`] and checks
//! every checkpoint the store itself reads during its open against the data dir's
//! [`ClusterManifest`] with [`crate::restore::continues_manifest`] — the restore
//! checkpoint by its exact SHA-256 (`bootstrap_checkpoint_sha256`, computed over the
//! very bytes handed to the store's decoder), a later one by header continuity (term,
//! head and a monotonic compaction floor). A checkpoint that fails is reported to the
//! store as unreadable (`InvalidData`); together with
//! `RaftConfig::strict_checkpoint_recovery` the open then fails **before** any
//! checkpoint is pruned or the WAL is written (Astra 6.2 R4 P1-1 / P1-4). So the pre-open
//! check and the store's own read can never disagree: a checkpoint swapped (or a read
//! that failed) between them is refused, never loaded or skipped.
//!
//! Every accepted read is recorded in a shared [`ServedLog`], which the post-open check
//! consults: the checkpoint the store reports as loaded must be one this guard verified.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use rk_raft_store::{CheckpointMeta, CheckpointStore, DirCheckpointStore};
use rk_store_api::Revision;

use crate::manifest::ClusterManifest;

/// Checkpoints a guard handed to the store, as `(index, SHA-256 when it is the restore
/// checkpoint)`.
#[derive(Clone, Debug, Default)]
pub(crate) struct ServedLog(Arc<Mutex<Vec<Served>>>);

/// One checkpoint a guard served: its index and, for the restore checkpoint, the
/// SHA-256 of the exact bytes the store decoded.
type Served = (u64, Option<[u8; 32]>);

impl ServedLog {
    fn push(&self, index: u64, sha: Option<[u8; 32]>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((index, sha));
    }

    /// What the guard verified for `index` (`None` if it never served it).
    pub(crate) fn get(&self, index: u64) -> Option<Option<[u8; 32]>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(i, _)| *i == index)
            .map(|(_, sha)| *sha)
    }
}

/// A [`DirCheckpointStore`] whose reads must continue the restored manifest.
#[derive(Debug)]
pub(crate) struct GuardedCheckpoints {
    inner: DirCheckpointStore,
    manifest: ClusterManifest,
    served: ServedLog,
}

impl GuardedCheckpoints {
    pub(crate) fn new(
        inner: DirCheckpointStore,
        manifest: ClusterManifest,
        served: ServedLog,
    ) -> Self {
        GuardedCheckpoints {
            inner,
            manifest,
            served,
        }
    }
}

/// The fixed header fields of an encoded checkpoint (`None` when too short; magic,
/// version and CRC are the store decoder's job).
fn header(raw: &[u8]) -> Option<CheckpointMeta> {
    let u = |at: usize| -> Option<u64> {
        let b: [u8; 8] = raw.get(at..at + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(b))
    };
    Some(CheckpointMeta {
        term: u(8)?,
        applied_index: u(16)?,
        current_rev: Revision(u(24)?),
        compacted_rev: Revision(u(32)?),
    })
}

pub(crate) fn sha256(raw: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, raw);
    let mut out = [0u8; 32];
    for (o, b) in out.iter_mut().zip(d.as_ref()) {
        *o = *b;
    }
    out
}

#[cold]
#[inline(never)]
fn refused(index: u64, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("checkpoint {index} does not continue the restored manifest: {why}"),
    )
}

impl CheckpointStore for GuardedCheckpoints {
    fn bind(&mut self, owner: u64) {
        self.inner.bind(owner);
    }
    fn bound_owner(&self) -> u64 {
        self.inner.bound_owner()
    }
    fn list(&mut self) -> io::Result<Vec<u64>> {
        self.inner.list()
    }
    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        // Test-only: an injected transient `EIO` exactly where the store reads.
        crate::fsx::fault::hit("guard:read", self.inner.dir())
            .map_err(|_injected| io::Error::from(rustix::io::Errno::IO))?;
        let raw = self.inner.read(index, max_len)?;
        let meta = header(&raw).ok_or_else(|| refused(index, "shorter than its header"))?;
        let sha = (index == self.manifest.restore_index).then(|| sha256(&raw));
        crate::restore::continues_manifest(index, &meta, sha.as_ref(), &self.manifest)
            .map_err(|why| refused(index, &why))?;
        self.served.push(index, sha);
        Ok(raw)
    }
    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
        self.inner.publish(index, bytes)
    }
    fn remove(&mut self, index: u64) -> io::Result<()> {
        self.inner.remove(index)
    }
    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }
    fn sweep_tmp(&mut self) -> io::Result<()> {
        self.inner.sweep_tmp()
    }
}
