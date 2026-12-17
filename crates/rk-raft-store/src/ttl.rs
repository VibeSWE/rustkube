//! Bounded, deadline-indexed TTL tracking for keys written with
//! `WriteOp::Put::ttl_secs` (Kubernetes Events; upstream
//! `pkg/registry/core/event/storage/storage.go:42`).
//!
//! Expiry is always **leader-driven and replicated**:
//! * Both single-node [`crate::RaftCore`] and HA [`crate::ha::Replica`] keep a
//!   [`TtlIndex`] updated on every applied `Put` / `Delete` / `Batch` and
//!   rehydrated from checkpoints/snapshots (`CHECKPOINT_FLAG_TTLS`).
//! * Only the single-node writer or the confirmed HA Raft leader sweeps due
//!   keys, in bounded batches of at most [`MAX_TTL_EXPIRE_BATCH`] keys per
//!   replicated delete entry, so expiry never stalls writes and never causes
//!   follower divergence.
//! * Checking whether any key is due is `O(1)` (`by_deadline.first()`), and
//!   collecting one sweep is `O(min(due, MAX_TTL_EXPIRE_BATCH))` — independent
//!   of the total number of keys in the store.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use rk_mvcc_cacher::{CommittedBatchOp, CommittedEntry, CommittedPut};
use rk_store_api::{Revision, TxnReturnFlags};

use crate::checkpoint::Checkpoint;
use crate::codec::{BatchMutation, EntryKind};

/// Upper bound on expired keys deleted in one replicated sweep entry.
pub(crate) const MAX_TTL_EXPIRE_BATCH: usize = 64;

/// Active TTL metadata for one live key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeyLease {
    mod_rev: Revision,
    ttl_secs: u32,
    deadline_ms: u64,
}

/// Compact TTL side-effect extracted when moving an [`EntryKind`] into a
/// `CommittedEntry`, so non-TTL writes move `Bytes` keys and values without
/// cloning or retaining the value buffer.
#[derive(Debug)]
pub(crate) enum TtlUpdate {
    /// No TTL mutation required (empty index and no positive lease TTL).
    None,
    /// Single `Put` updating or detaching a TTL on `key`.
    Put {
        key: Bytes,
        mod_rev: Revision,
        ttl_secs: Option<u32>,
    },
    /// Single `Delete` detaching any TTL on `key`.
    Delete(Bytes),
    /// Multi-key batch TTL updates.
    Batch(Vec<TtlBatchOp>),
}

/// One TTL side-effect inside [`TtlUpdate::Batch`].
#[derive(Debug)]
pub(crate) enum TtlBatchOp {
    Put {
        key: Bytes,
        mod_rev: Revision,
        ttl_secs: Option<u32>,
    },
    Delete(Bytes),
}

/// Moves a store mutation [`EntryKind`] into a [`CommittedEntry`] plus its
/// minimal [`TtlUpdate`] side-effect without cloning `Bytes` values (and
/// without cloning `Bytes` keys when `!track_ttl` and the entry sets no TTL).
/// Returns `Err(kind)` unchanged for `Noop` and `Compact`.
pub(crate) fn into_committed_entry(
    kind: EntryKind,
    flags: TxnReturnFlags,
    track_ttl: bool,
) -> core::result::Result<(CommittedEntry, TtlUpdate, bool), EntryKind> {
    match kind {
        EntryKind::Put(p) => {
            let sets_ttl = p.lease_ttl_secs.is_some_and(|t| t > 0);
            let ttl_upd = if track_ttl || sets_ttl {
                TtlUpdate::Put {
                    key: p.key.clone(),
                    mod_rev: p.mod_rev,
                    ttl_secs: p.lease_ttl_secs,
                }
            } else {
                TtlUpdate::None
            };
            Ok((
                CommittedEntry::Put {
                    put: CommittedPut {
                        key: p.key,
                        value: p.value,
                        create_rev: p.create_rev,
                        mod_rev: p.mod_rev,
                        version: p.version,
                    },
                    flags,
                },
                ttl_upd,
                sets_ttl,
            ))
        }
        EntryKind::Delete { key, mod_rev } => {
            let ttl_upd = if track_ttl {
                TtlUpdate::Delete(key.clone())
            } else {
                TtlUpdate::None
            };
            Ok((
                CommittedEntry::Delete {
                    key,
                    mod_rev,
                    flags,
                },
                ttl_upd,
                false,
            ))
        }
        EntryKind::Batch { rev, ops } => {
            let any_ttl = ops.iter().any(
                |op| matches!(op, BatchMutation::Put(p) if p.lease_ttl_secs.is_some_and(|t| t > 0)),
            );
            let need_ttl = track_ttl || any_ttl;
            let mut ttl_ops = if need_ttl {
                Vec::with_capacity(ops.len())
            } else {
                Vec::new()
            };
            let mut committed_ops = Vec::with_capacity(ops.len());
            for op in ops {
                match op {
                    BatchMutation::Put(p) => {
                        if need_ttl {
                            ttl_ops.push(TtlBatchOp::Put {
                                key: p.key.clone(),
                                mod_rev: p.mod_rev,
                                ttl_secs: p.lease_ttl_secs,
                            });
                        }
                        committed_ops.push(CommittedBatchOp::Put(CommittedPut {
                            key: p.key,
                            value: p.value,
                            create_rev: p.create_rev,
                            mod_rev: p.mod_rev,
                            version: p.version,
                        }));
                    }
                    BatchMutation::Delete { key } => {
                        if need_ttl {
                            ttl_ops.push(TtlBatchOp::Delete(key.clone()));
                        }
                        committed_ops.push(CommittedBatchOp::Delete { key });
                    }
                }
            }
            let ttl_upd = if need_ttl {
                TtlUpdate::Batch(ttl_ops)
            } else {
                TtlUpdate::None
            };
            Ok((
                CommittedEntry::Batch {
                    rev,
                    ops: committed_ops,
                    flags,
                },
                ttl_upd,
                any_ttl,
            ))
        }
        other @ (EntryKind::Noop | EntryKind::Compact { .. }) => Err(other),
    }
}

/// Deadline-ordered index of live keys carrying a storage TTL.
#[derive(Clone, Debug, Default)]
pub(crate) struct TtlIndex {
    by_key: BTreeMap<Bytes, KeyLease>,
    by_deadline: BTreeSet<(u64, Bytes)>,
}

impl TtlIndex {
    /// Empty TTL index.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Removes all tracked TTL entries.
    pub(crate) fn clear(&mut self) {
        self.by_key.clear();
        self.by_deadline.clear();
    }

    /// `true` when no live keys currently carry a TTL.
    #[inline]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// Number of live keys currently carrying a TTL.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.by_key.len()
    }

    /// Records a committed `Put` of `key` at `mod_rev`.
    ///
    /// An overwrite without a TTL (or `Some(0)`) detaches any prior TTL; an
    /// overwrite with `Some(ttl > 0)` refreshes the deadline to
    /// `now_ms + ttl * 1000`.
    pub(crate) fn on_put(
        &mut self,
        key: &Bytes,
        mod_rev: Revision,
        ttl_secs: Option<u32>,
        now_ms: u64,
    ) {
        self.on_delete(key.as_ref());
        let Some(ttl) = ttl_secs.filter(|&t| t > 0) else {
            return;
        };
        let deadline_ms = now_ms.saturating_add(u64::from(ttl).saturating_mul(1_000));
        self.by_key.insert(
            key.clone(),
            KeyLease {
                mod_rev,
                ttl_secs: ttl,
                deadline_ms,
            },
        );
        self.by_deadline.insert((deadline_ms, key.clone()));
    }

    /// Removes `key` from the TTL index if tracked (zero-allocation).
    pub(crate) fn on_delete(&mut self, key: &[u8]) {
        if let Some((k, old)) = self.by_key.remove_entry(key) {
            self.by_deadline.remove(&(old.deadline_ms, k));
        }
    }

    /// Applies a pre-extracted [`TtlUpdate`] at `now_ms`.
    pub(crate) fn apply_update(&mut self, update: TtlUpdate, now_ms: u64) {
        match update {
            TtlUpdate::None => {}
            TtlUpdate::Put {
                key,
                mod_rev,
                ttl_secs,
            } => self.on_put(&key, mod_rev, ttl_secs, now_ms),
            TtlUpdate::Delete(key) => self.on_delete(key.as_ref()),
            TtlUpdate::Batch(ops) => {
                for op in ops {
                    match op {
                        TtlBatchOp::Put {
                            key,
                            mod_rev,
                            ttl_secs,
                        } => self.on_put(&key, mod_rev, ttl_secs, now_ms),
                        TtlBatchOp::Delete(key) => self.on_delete(key.as_ref()),
                    }
                }
            }
        }
    }

    /// Updates the index to reflect an applied [`EntryKind`] at `now_ms`.
    ///
    /// Keys written without a TTL (`lease_ttl_secs == None`) are never given a
    /// lease.
    pub(crate) fn apply_kind(&mut self, kind: &EntryKind, now_ms: u64) {
        match kind {
            EntryKind::Noop | EntryKind::Compact { .. } => {}
            EntryKind::Put(p) => {
                self.on_put(&p.key, p.mod_rev, p.lease_ttl_secs, now_ms);
            }
            EntryKind::Delete { key, .. } => self.on_delete(key.as_ref()),
            EntryKind::Batch { ops, .. } => {
                for op in ops {
                    match op {
                        BatchMutation::Put(p) => {
                            self.on_put(&p.key, p.mod_rev, p.lease_ttl_secs, now_ms);
                        }
                        BatchMutation::Delete { key } => self.on_delete(key.as_ref()),
                    }
                }
            }
        }
    }

    /// Replaces the index from a decoded [`Checkpoint`]'s TTL table, starting
    /// each restored lease at `now_ms` (so a restart or snapshot install never
    /// drops TTLs and never expires them prematurely across clock resets).
    ///
    /// Checkpoints without `CHECKPOINT_FLAG_TTLS` contain no TTLs; existing
    /// lease-less keys are never retroactively leased.
    pub(crate) fn restore_from_checkpoint(&mut self, ck: &Checkpoint, now_ms: u64) {
        self.clear();
        if ck.has_ttl_table() {
            for &(entry_idx, ttl_secs) in ck.ttls() {
                if let Some(entry) = usize::try_from(entry_idx)
                    .ok()
                    .and_then(|i| ck.entries.get(i))
                {
                    self.on_put(&entry.key, entry.mod_rev, Some(ttl_secs), now_ms);
                }
            }
        }
    }

    /// Shifts every currently tracked deadline forward by `delta_ms` (used once
    /// when attaching a non-zero monotonic clock after open-time recovery).
    pub(crate) fn shift_deadlines(&mut self, delta_ms: u64) {
        if delta_ms == 0 || self.by_key.is_empty() {
            return;
        }
        self.by_deadline.clear();
        for (key, lease) in &mut self.by_key {
            lease.deadline_ms = lease.deadline_ms.saturating_add(delta_ms);
            self.by_deadline.insert((lease.deadline_ms, key.clone()));
        }
    }

    /// Captures a deterministic `key -> ttl_secs` map for checkpoint/snapshot
    /// encoding (`None` when no live keys carry a TTL, avoiding allocation).
    #[must_use]
    pub(crate) fn snapshot_ttls(&self) -> Option<Arc<BTreeMap<Bytes, u32>>> {
        if self.by_key.is_empty() {
            return None;
        }
        let map: BTreeMap<Bytes, u32> = self
            .by_key
            .iter()
            .map(|(k, v)| (k.clone(), v.ttl_secs))
            .collect();
        Some(Arc::new(map))
    }

    /// Earliest expiry deadline in monotonic milliseconds (`O(1)`).
    #[must_use]
    pub(crate) fn next_deadline_ms(&self) -> Option<u64> {
        self.by_deadline.first().map(|(deadline, _)| *deadline)
    }

    /// `true` when at least one tracked key has `deadline_ms <= now_ms` (`O(1)`).
    #[must_use]
    pub(crate) fn has_due(&self, now_ms: u64) -> bool {
        self.next_deadline_ms()
            .is_some_and(|deadline| deadline <= now_ms)
    }

    /// Collects up to `limit` keys whose `deadline_ms <= now_ms`, in deadline
    /// order, along with the `mod_rev` each lease was attached to.
    ///
    /// Complexity: `O(min(due, limit))`, independent of total store size.
    #[must_use]
    pub(crate) fn collect_due(&self, now_ms: u64, limit: usize) -> Vec<(Bytes, Revision)> {
        let mut out = Vec::new();
        for (deadline, key) in &self.by_deadline {
            if *deadline > now_ms || out.len() >= limit {
                break;
            }
            if let Some(lease) = self.by_key.get(key) {
                out.push((key.clone(), lease.mod_rev));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn ttl_index_tracks_refresh_delete_and_bounded_due_collection() {
        let mut idx = TtlIndex::new();
        let k1 = Bytes::from_static(b"/registry/events/ns/e1");
        let k2 = Bytes::from_static(b"/registry/events/ns/e2");
        let k3 = Bytes::from_static(b"/registry/events/ns/e3");

        idx.on_put(&k1, Revision(10), Some(5), 1_000);
        idx.on_put(&k2, Revision(11), Some(2), 1_000);
        idx.on_put(&k3, Revision(12), Some(2), 1_000);
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.next_deadline_ms(), Some(3_000));
        assert!(!idx.has_due(2_999));
        assert!(idx.has_due(3_000));

        // Bounded collection returns at most `limit` due keys.
        let due_one = idx.collect_due(3_000, 1);
        assert_eq!(due_one.len(), 1);
        assert_eq!(due_one.first().map(|(k, _)| k), Some(&k2));

        // Refreshing k2 pushes its deadline out and updates its mod_rev.
        idx.on_put(&k2, Revision(13), Some(10), 2_000);
        assert_eq!(idx.next_deadline_ms(), Some(3_000));
        let due = idx.collect_due(3_000, 10);
        assert_eq!(due, vec![(k3.clone(), Revision(12))]);

        // Overwriting without TTL detaches the lease.
        idx.on_put(&k1, Revision(14), None, 2_500);
        assert_eq!(idx.len(), 2);

        // Delete removes tracked key.
        idx.on_delete(&k3);
        assert_eq!(idx.len(), 1);
        assert_eq!(idx.next_deadline_ms(), Some(12_000));
    }

    #[test]
    fn checkpoint_without_ttl_flag_leaves_events_unleased() {
        use crate::checkpoint::{CheckpointMeta, decode_checkpoint, encode_checkpoint};
        use rk_store_api::{INITIAL_REVISION, KvEntry};

        let r1 = Revision(INITIAL_REVISION + 1);
        let r2 = Revision(INITIAL_REVISION + 2);
        let r3 = Revision(INITIAL_REVISION + 3);
        let entries = [
            KvEntry {
                key: Bytes::from_static(b"/registry/configmaps/default/cm1"),
                value: Bytes::from_static(b"cm"),
                create_rev: r1,
                mod_rev: r1,
                version: 1,
            },
            KvEntry {
                key: Bytes::from_static(b"/registry/events.k8s.io/events/default/ev-legacy"),
                value: Bytes::from_static(b"ev1"),
                create_rev: r2,
                mod_rev: r2,
                version: 1,
            },
            KvEntry {
                key: Bytes::from_static(b"/registry/events/default/ev-core"),
                value: Bytes::from_static(b"ev2"),
                create_rev: r3,
                mod_rev: r3,
                version: 1,
            },
        ];
        let meta = CheckpointMeta {
            term: 1,
            applied_index: 4,
            current_rev: r3,
            compacted_rev: Revision(0),
        };
        let mut raw = Vec::new();
        encode_checkpoint(&meta, &mut entries.iter(), &mut raw).unwrap();
        let ck = decode_checkpoint(&raw).unwrap();
        assert!(!ck.has_ttl_table());

        let mut idx = TtlIndex::new();
        idx.restore_from_checkpoint(&ck, 1_000);
        assert_eq!(idx.len(), 0);
    }
}
