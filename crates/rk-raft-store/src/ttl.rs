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
use rk_store_api::Revision;

use crate::checkpoint::Checkpoint;
use crate::codec::{BatchMutation, EntryKind};

/// Upper bound on expired keys deleted in one replicated sweep entry.
pub(crate) const MAX_TTL_EXPIRE_BATCH: usize = 64;

/// Canonical and pre-unification Kubernetes Event key prefixes.
///
/// Mirrors `crates/rk-apiserver/src/registry.rs` (`EVENTS` / `EVENTS_V1`).
const LEGACY_EVENT_PREFIXES: [&[u8]; 2] =
    [b"/registry/events/", b"/registry/events.k8s.io/events/"];

/// `true` when `key` belongs to Kubernetes Events (`core/v1` or `events.k8s.io/v1`).
#[must_use]
pub(crate) fn is_event_key(key: &[u8]) -> bool {
    LEGACY_EVENT_PREFIXES
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

/// Active TTL metadata for one live key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeyLease {
    mod_rev: Revision,
    ttl_secs: u32,
    deadline_ms: u64,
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

    /// Updates the index to reflect an applied [`EntryKind`] at `now_ms`.
    ///
    /// When `legacy_event_ttl_secs > 0`, any Event `Put` whose entry carries
    /// `lease_ttl_secs == None` (pre-upgrade WAL replay or an older HA leader
    /// during a rolling upgrade) falls back to `legacy_event_ttl_secs`.
    pub(crate) fn apply_kind(&mut self, kind: &EntryKind, now_ms: u64, legacy_event_ttl_secs: u32) {
        let resolve = |key: &[u8], ttl: Option<u32>| -> Option<u32> {
            ttl.or_else(|| {
                (legacy_event_ttl_secs > 0 && is_event_key(key)).then_some(legacy_event_ttl_secs)
            })
        };
        match kind {
            EntryKind::Noop | EntryKind::Compact { .. } => {}
            EntryKind::Put(p) => {
                self.on_put(
                    &p.key,
                    p.mod_rev,
                    resolve(p.key.as_ref(), p.lease_ttl_secs),
                    now_ms,
                );
            }
            EntryKind::Delete { key, .. } => self.on_delete(key.as_ref()),
            EntryKind::Batch { ops, .. } => {
                for op in ops {
                    match op {
                        BatchMutation::Put(p) => {
                            self.on_put(
                                &p.key,
                                p.mod_rev,
                                resolve(p.key.as_ref(), p.lease_ttl_secs),
                                now_ms,
                            );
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
    /// When `ck` predates `CHECKPOINT_FLAG_TTLS` (`!ck.has_ttl_table()`) and
    /// `legacy_event_ttl_secs > 0`, every existing Event key
    /// (`/registry/events/` or `/registry/events.k8s.io/events/`) is seeded
    /// with `legacy_event_ttl_secs` starting at `now_ms` so pre-upgrade Events
    /// are bounded and swept after upgrade.
    pub(crate) fn restore_from_checkpoint(
        &mut self,
        ck: &Checkpoint,
        now_ms: u64,
        legacy_event_ttl_secs: u32,
    ) {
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
        } else if legacy_event_ttl_secs > 0 {
            for entry in &ck.entries {
                if is_event_key(entry.key.as_ref()) {
                    self.on_put(
                        &entry.key,
                        entry.mod_rev,
                        Some(legacy_event_ttl_secs),
                        now_ms,
                    );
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
    fn legacy_checkpoint_without_ttl_flag_seeds_only_event_keys() {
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

        // legacy_event_ttl_secs == 0 leaves old checkpoint keys unseeded.
        let mut idx = TtlIndex::new();
        idx.restore_from_checkpoint(&ck, 1_000, 0);
        assert_eq!(idx.len(), 0);

        // legacy_event_ttl_secs == 60 seeds both Event prefixes and skips ConfigMaps.
        idx.restore_from_checkpoint(&ck, 1_000, 60);
        assert_eq!(idx.len(), 2);
        assert_eq!(idx.next_deadline_ms(), Some(61_000));
        let due = idx.collect_due(61_000, 10);
        assert_eq!(
            due,
            vec![
                (
                    Bytes::from_static(b"/registry/events.k8s.io/events/default/ev-legacy"),
                    r2,
                ),
                (Bytes::from_static(b"/registry/events/default/ev-core"), r3),
            ]
        );
    }
}
