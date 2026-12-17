//! Atomic point-in-time capture of an HA replica's applied state (`HaCapture`).

use rk_store_api::StoreError;

use crate::ha::conf::{Membership, NodeId};
use crate::ha::node::Role;
use crate::ha::replica::{Replica, ReplicaStats};
use crate::ha::store::{HaRaftStore, ReadConsistency};

/// Atomic point-in-time capture of an HA replica's applied state and Raft provenance,
/// taken within one event-loop turn so `capture.snapshot`, `compacted_rev`, `ttls`,
/// `applied_index`, `term`, and `membership` all refer to the exact same applied state.
#[derive(Clone, Debug)]
pub struct HaCapture {
    /// Applied MVCC snapshot, replicated compaction floor, and active TTL table.
    pub capture: crate::StoreCapture,
    /// Cluster ID configured on the replica.
    pub cluster_id: u64,
    /// Cluster lineage ID (`0` only before an established lineage).
    pub lineage_id: u64,
    /// Producing replica's node ID.
    pub node_id: NodeId,
    /// Raft term of `applied_index` (`0` when `applied_index == 0`).
    pub term: u64,
    /// Last Raft log index applied to `capture.snapshot`.
    pub applied_index: u64,
    /// Membership in effect at `applied_index`.
    pub membership: Membership,
    /// `true` when a linearizable `ReadIndex` barrier completed before this capture.
    pub linearizable: bool,
}

/// Captures `replica`'s applied MVCC state, compaction floor, TTLs, and Raft provenance
/// atomically. Fails closed if poisoned or if the applied log term is unavailable.
pub(crate) fn capture_replica(
    replica: &Replica,
    cluster_id: u64,
    ttls: Option<std::sync::Arc<std::collections::BTreeMap<bytes::Bytes, u32>>>,
) -> core::result::Result<HaCapture, StoreError> {
    if replica.is_poisoned() {
        return Err(StoreError::Transient("replica is poisoned"));
    }
    let applied = replica.applied();
    let term = if applied == 0 {
        0
    } else {
        replica
            .node()
            .log()
            .term(applied)
            .ok_or(StoreError::Transient(
                "applied log index missing from Raft log",
            ))?
    };
    let capture = crate::StoreCapture {
        snapshot: replica.mvcc_internal().snapshot(),
        compacted_rev: replica.compacted_rev(),
        ttls,
    };
    Ok(HaCapture {
        capture,
        cluster_id,
        lineage_id: replica.node().lineage_id(),
        node_id: replica.node().id(),
        term,
        applied_index: applied,
        membership: replica.node().membership_at(applied),
        linearizable: false,
    })
}

/// Implements [`HaRaftStore::capture_with`]: optional `ReadIndex` barrier followed by an
/// atomic single-turn event-loop capture.
pub(crate) async fn capture_store(
    store: &HaRaftStore,
    consistency: ReadConsistency,
) -> core::result::Result<HaCapture, StoreError> {
    store.check_fence()?;
    let barrier_rev = match consistency {
        ReadConsistency::Linearizable => Some(store.read_barrier().await?),
        ReadConsistency::Serializable => None,
    };
    store.check_fence()?;
    let mut cap = store.capture_local_async().await?;
    if let Some(min_rev) = barrier_rev {
        if cap.capture.snapshot.revision() < min_rev {
            return Err(StoreError::Transient(
                "captured snapshot revision fell behind read barrier",
            ));
        }
        cap.linearizable = true;
    }
    Ok(cap)
}

/// A point-in-time view of the replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaStatus {
    /// This replica.
    pub id: NodeId,
    /// Role.
    pub role: Role,
    /// Current term.
    pub term: u64,
    /// Known leader (`0`: none).
    pub leader: NodeId,
    /// Commit index.
    pub commit: u64,
    /// Applied index.
    pub applied: u64,
    /// Membership in effect.
    pub membership: Membership,
    /// Stopped after a fatal error.
    pub poisoned: bool,
    /// Why it stopped (`None` while it runs).
    pub poison_reason: Option<String>,
    /// Configured members that have not advertised WAL v3 support: log entries over
    /// [`crate::ha::replica::LEGACY_WAL_ENTRY_BYTES`] are refused while non-empty (F-022).
    pub wal_v3_missing: Vec<NodeId>,
    /// Counters.
    pub stats: ReplicaStats,
}
