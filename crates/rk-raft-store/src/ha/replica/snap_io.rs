//! Off-loop snapshot wire loading and follower snapshot install tasks for [`super::Replica`].

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, PoisonError};

use bytes::Bytes;
use rk_mvcc_cacher::{MvccCacher, MvccConfig, SecondaryIndexConfig};
use rk_store_api::Revision;

use crate::checkpoint::{CheckpointStager, CheckpointStore, is_ambiguous_publish};
use crate::ha::conf::Membership;
use crate::ha::snapshot::{
    SnapshotBlob, SnapshotInfo, carries_local_membership_flags, decode_snapshot_with_payload,
    envelope_with_payload_crc, publish_blob_unlocked, wire_blob_from_vec,
};
use crate::ttl::TtlIndex;

/// Off-loop task to load the newest local snapshot and convert it to wire form for
/// streaming to a lagging peer.
#[derive(Clone, Debug)]
pub struct SnapshotLoadTask {
    pub(super) index: u64,
    pub(super) read_limit: u64,
    pub(super) max_wire_bytes: u64,
    pub(super) owner: u64,
}

/// Result of running a [`SnapshotLoadTask`].
#[derive(Debug)]
pub struct SnapshotLoadResult {
    pub(super) index: u64,
    pub(super) blob: Option<Arc<SnapshotBlob>>,
}

impl SnapshotLoadTask {
    /// Reads the snapshot under `ckpts`, releases the mutex, and validates + converts it
    /// to wire form outside the lock.
    pub(crate) fn run<C: CheckpointStore>(self, ckpts: &std::sync::Mutex<C>) -> SnapshotLoadResult {
        let raw = {
            let mut store = ckpts.lock().unwrap_or_else(PoisonError::into_inner);
            if store.bound_owner() != self.owner {
                return SnapshotLoadResult {
                    index: self.index,
                    blob: None,
                };
            }
            store.read(self.index, self.read_limit).ok()
        };
        let blob = raw
            .and_then(|bytes| wire_blob_from_vec(bytes).ok())
            .filter(|w| u64::try_from(w.bytes.len()).unwrap_or(u64::MAX) <= self.max_wire_bytes)
            .map(Arc::new);
        SnapshotLoadResult {
            index: self.index,
            blob,
        }
    }
}

/// Off-loop task to decode, restore into a fresh `MvccCacher`, re-seal and durably
/// publish a snapshot received from the leader.
#[derive(Debug)]
pub struct SnapshotInstallTask {
    pub(super) index: u64,
    pub(super) term: u64,
    pub(super) data: Bytes,
    pub(super) cluster_id: u64,
    pub(super) own_lineage: u64,
    pub(super) may_adopt_lineage: bool,
    pub(super) max_snapshot_raw_bytes: u64,
    pub(super) max_snapshot_file_bytes: u64,
    pub(super) mvcc_cfg: MvccConfig,
    pub(super) secondary_index: Option<SecondaryIndexConfig>,
    pub(super) now_ms: u64,
    pub(super) floor: u64,
    pub(super) gate: Arc<AtomicU64>,
    pub(super) owner: u64,
}

pub(crate) enum SnapshotInstallOutcome {
    Installed {
        index: u64,
        term: u64,
        lineage_id: u64,
        membership: Membership,
        mvcc: MvccCacher,
        ttls: TtlIndex,
        compacted_rev: Revision,
        floor: u64,
        info: SnapshotInfo,
    },
    Rejected,
    AmbiguousPublish,
}

/// Result of running a [`SnapshotInstallTask`].
pub struct SnapshotInstallResult(pub(crate) SnapshotInstallOutcome);

impl core::fmt::Debug for SnapshotInstallResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.0 {
            SnapshotInstallOutcome::Installed { index, term, .. } => f
                .debug_struct("SnapshotInstallResult::Installed")
                .field("index", index)
                .field("term", term)
                .finish(),
            SnapshotInstallOutcome::Rejected => f.write_str("SnapshotInstallResult::Rejected"),
            SnapshotInstallOutcome::AmbiguousPublish => {
                f.write_str("SnapshotInstallResult::AmbiguousPublish")
            }
        }
    }
}

pub(super) struct PreparedInstall {
    pub(super) lineage_id: u64,
    pub(super) membership: Membership,
    pub(super) mvcc: MvccCacher,
    pub(super) ttls: TtlIndex,
    pub(super) compacted_rev: Revision,
    pub(super) blob: SnapshotBlob,
    pub(super) info: SnapshotInfo,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_snapshot_install(
    index: u64,
    term: u64,
    data: &Bytes,
    cluster_id: u64,
    own_lineage: u64,
    may_adopt_lineage: bool,
    max_snapshot_raw_bytes: u64,
    max_snapshot_file_bytes: u64,
    mvcc_cfg: MvccConfig,
    secondary_index: Option<SecondaryIndexConfig>,
    now_ms: u64,
    floor: u64,
) -> Option<PreparedInstall> {
    let (mut meta, raw_len, payload_crc, payload, ck) =
        decode_snapshot_with_payload(data, max_snapshot_raw_bytes)
            .ok()
            .filter(|(m, _, _, _, _)| {
                // The wire form never carries a local-only membership bit: only this
                // replica decides what it persists as authoritative. Every wire
                // snapshot carries its (mandatory) lineage; one of another history never
                // replaces ours, and only an unassigned joining learner takes one on.
                m.cluster_id == cluster_id
                    && m.index == index
                    && m.term == term
                    && !m.membership.voters().is_empty()
                    && !carries_local_membership_flags(data)
                    && m.lineage_id != 0
                    && (m.lineage_id == own_lineage || (own_lineage == 0 && may_adopt_lineage))
            })?;
    let mut ttls = TtlIndex::new();
    ttls.restore_from_checkpoint(&ck, now_ms);
    let builder = MvccCacher::builder().config(mvcc_cfg);
    let builder = match secondary_index {
        Some(idx) => builder.index_config(idx),
        None => builder,
    };
    let mvcc = builder.restore(ck.meta.current_rev, ck.entries).ok()?;
    let lineage_id = meta.lineage_id;
    meta.wal_floor = floor;
    meta.requires_reset = true;
    meta.min_replay_lsn = 0;
    meta.authoritative_membership = true;
    meta.lineage_id = lineage_id;
    let bytes = Bytes::from(envelope_with_payload_crc(
        &meta,
        raw_len,
        payload_crc,
        payload,
    ));
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_snapshot_file_bytes {
        return None;
    }
    let blob = SnapshotBlob {
        index,
        term,
        // Local-only publication blob (`publish_blob` / `publish_blob_unlocked` only
        // persists `bytes` and drops the blob); skip a redundant whole-blob CRC pass.
        crc: 0,
        bytes,
    };
    let info = SnapshotInfo {
        index,
        term,
        // Installed snapshot has `min_replay_lsn == 0`, so local and wire lengths match.
        wire_len: u64::try_from(blob.bytes.len()).unwrap_or(u64::MAX),
        streamable: !meta.membership.voters().is_empty() && lineage_id != 0,
    };
    Some(PreparedInstall {
        lineage_id,
        membership: meta.membership,
        mvcc,
        ttls,
        compacted_rev: ck.meta.compacted_rev,
        blob,
        info,
    })
}

impl SnapshotInstallTask {
    /// Decodes, restores the B+tree and secondary index, re-seals, and durably publishes
    /// the snapshot completely off the event loop (and `.tmp` write + `sync_all()` outside
    /// `ckpts`'s mutex when `stager` is available).
    pub(crate) fn run<C: CheckpointStore>(
        self,
        ckpts: &std::sync::Mutex<C>,
        stager: Option<&dyn CheckpointStager>,
    ) -> SnapshotInstallResult {
        let Some(prep) = prepare_snapshot_install(
            self.index,
            self.term,
            &self.data,
            self.cluster_id,
            self.own_lineage,
            self.may_adopt_lineage,
            self.max_snapshot_raw_bytes,
            self.max_snapshot_file_bytes,
            self.mvcc_cfg,
            self.secondary_index,
            self.now_ms,
            self.floor,
        ) else {
            return SnapshotInstallResult(SnapshotInstallOutcome::Rejected);
        };
        let outcome =
            match publish_blob_unlocked(ckpts, stager, &self.gate, self.owner, &prep.blob, &[]) {
                Ok(Some(())) => SnapshotInstallOutcome::Installed {
                    index: self.index,
                    term: self.term,
                    lineage_id: prep.lineage_id,
                    membership: prep.membership,
                    mvcc: prep.mvcc,
                    ttls: prep.ttls,
                    compacted_rev: prep.compacted_rev,
                    floor: self.floor,
                    info: prep.info,
                },
                Err(e) if e.io().is_some_and(is_ambiguous_publish) => {
                    SnapshotInstallOutcome::AmbiguousPublish
                }
                _ => SnapshotInstallOutcome::Rejected,
            };
        SnapshotInstallResult(outcome)
    }
}
