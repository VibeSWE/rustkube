//! In-memory etcd v3 lease manager with key attachment tracking and background expiry.
//!
//! `rk-store-api` intentionally omits etcd leases, so `rk-etcd-shim` synthesizes
//! full lease semantics (`LeaseGrant`, `LeaseRevoke`, `LeaseKeepAlive`,
//! `LeaseTimeToLive`, `LeaseLeases`) and maintains exact `KeyValue.lease`
//! metadata for live keys, historical reads, and `prev_kv` watch events.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Notify;
use tokio::time::Instant;
use tonic::Status;

use crate::error;

/// Maximum lease TTL accepted by etcd (`9_000_000_000` seconds, ~285 years).
pub const MAX_LEASE_TTL: i64 = 9_000_000_000;

#[cfg(test)]
thread_local! {
    /// Test-only probe: `LeaseManager` state-mutex acquisitions on this thread.
    static LEASE_STATE_LOCKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Compute `now + ttl_secs` without ever panicking if the monotonic clock would
/// overflow on very large TTLs (e.g. `MAX_LEASE_TTL`).
fn safe_deadline(now: Instant, ttl_secs: i64) -> Instant {
    let secs = u64::try_from(ttl_secs.max(1)).unwrap_or(1);
    if let Some(d) = now.checked_add(Duration::from_secs(secs)) {
        return d;
    }
    let mut fallback = secs / 2;
    while fallback > 0 {
        if let Some(d) = now.checked_add(Duration::from_secs(fallback)) {
            return d;
        }
        fallback /= 2;
    }
    now
}

/// Pending lease mutation to stage before commit and finalize on success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StagedLeaseOp {
    /// Key put with `lease_id` (`0` = unleased / detached).
    Put {
        /// Storage key.
        key: Bytes,
        /// Lease ID (`0` if none).
        lease_id: i64,
    },
    /// Key deleted.
    Delete {
        /// Storage key.
        key: Bytes,
    },
}

#[derive(Debug)]
struct LeaseRecord {
    granted_ttl: i64,
    deadline: Instant,
    keys: BTreeSet<Bytes>,
}

#[derive(Debug)]
struct LeaseState {
    next_id: i64,
    leases: BTreeMap<i64, LeaseRecord>,
    /// Current live key -> attached lease ID.
    key_to_lease: HashMap<Bytes, i64>,
    /// Per-key revision history: `key -> (mod_rev -> lease_id)`.
    ///
    /// Keyed by `(Key, Revision)` so multi-key single-revision transactions with
    /// different leases per key report the exact lease for each key. Unleased
    /// overwrites and deletes of previously leased keys record `0` so compaction
    /// pruning knows when an older leased version was superseded while preserving
    /// any version still visible at `compacted_rev` or needed as `prev_kv`.
    key_history: HashMap<Bytes, BTreeMap<u64, i64>>,
    /// Highest compaction floor already pruned to (fast-path skip).
    last_pruned_floor: u64,
}

impl Default for LeaseState {
    fn default() -> Self {
        Self {
            next_id: 1,
            leases: BTreeMap::new(),
            key_to_lease: HashMap::new(),
            key_history: HashMap::new(),
            last_pruned_floor: 0,
        }
    }
}

/// Thread-safe etcd v3 lease registry.
///
/// All internal locks are synchronous and never held across `.await` points.
#[derive(Debug)]
pub struct LeaseManager {
    state: Mutex<LeaseState>,
    /// Mirror of `state.key_history.len()`, stored with `Release` while holding
    /// the `state` lock at the end of every method that can add or remove a
    /// `key_history` key (`stage_batch_history`, `rollback_batch_history`,
    /// `commit_batch`, `prune_below`; `record_deletes` and `remove_lease` only
    /// extend existing chains), so its modification order follows the lock
    /// order. [`Self::lease_for_key_rev`] answers `0` without locking while it
    /// reads `0` (no key has any lease history).
    history_keys: AtomicUsize,
    wakeup: Arc<Notify>,
    min_ttl: i64,
}

impl LeaseManager {
    /// Create a new lease manager with the given minimum TTL clamp (`1..=MAX_LEASE_TTL`).
    pub fn new(min_ttl: i64) -> Self {
        Self {
            state: Mutex::new(LeaseState::default()),
            history_keys: AtomicUsize::new(0),
            wakeup: Arc::new(Notify::new()),
            min_ttl: min_ttl.clamp(1, MAX_LEASE_TTL),
        }
    }

    fn lock(&self) -> MutexGuard<'_, LeaseState> {
        #[cfg(test)]
        LEASE_STATE_LOCKS.with(|c| c.set(c.get() + 1));
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publish `st.key_history.len()` to [`Self::history_keys`]. Call while still
    /// holding the guard `st` came from, after the critical section's last
    /// `key_history` mutation.
    fn publish_history_len(&self, st: &LeaseState) {
        self.history_keys
            .store(st.key_history.len(), Ordering::Release);
    }

    /// Notification handle woken whenever a lease is granted with an earlier deadline.
    pub fn wakeup(&self) -> &Arc<Notify> {
        &self.wakeup
    }

    /// Grant a new lease with optional explicit `id` (`0` = auto-generate) and `ttl`.
    pub fn grant(&self, id: i64, ttl: i64) -> Result<(i64, i64), Box<Status>> {
        if ttl > MAX_LEASE_TTL {
            return Err(error::lease_ttl_too_large());
        }
        let granted_ttl = ttl.clamp(self.min_ttl, MAX_LEASE_TTL);
        let deadline = safe_deadline(Instant::now(), granted_ttl);

        let assigned_id = {
            let mut st = self.lock();
            let lease_id = if id == 0 {
                let mut candidate = st.next_id;
                while candidate <= 0 || st.leases.contains_key(&candidate) {
                    candidate = candidate.checked_add(1).unwrap_or(1);
                }
                st.next_id = candidate.checked_add(1).unwrap_or(1);
                candidate
            } else {
                if st.leases.contains_key(&id) {
                    return Err(error::lease_exist());
                }
                id
            };
            st.leases.insert(
                lease_id,
                LeaseRecord {
                    granted_ttl,
                    deadline,
                    keys: BTreeSet::new(),
                },
            );
            lease_id
        };

        self.wakeup.notify_one();
        Ok((assigned_id, granted_ttl))
    }

    /// Returns `true` if `id` refers to an active (non-expired) lease.
    pub fn exists(&self, id: i64) -> bool {
        if id == 0 {
            return false;
        }
        let st = self.lock();
        st.leases.contains_key(&id)
    }

    /// Renew `id` to `now + granted_ttl`. Returns `Some(granted_ttl)` if active,
    /// or `None` if not found / already expired.
    pub fn keep_alive(&self, id: i64) -> Option<i64> {
        let now = Instant::now();
        let mut st = self.lock();
        let rec = st.leases.get_mut(&id)?;
        if rec.deadline <= now {
            return None;
        }
        rec.deadline = safe_deadline(now, rec.granted_ttl);
        Some(rec.granted_ttl)
    }

    /// Inspect remaining TTL (seconds), granted TTL, and optional attached keys.
    /// Returns `None` if the lease does not exist.
    pub fn time_to_live(&self, id: i64, include_keys: bool) -> Option<(i64, i64, Vec<Vec<u8>>)> {
        let now = Instant::now();
        let st = self.lock();
        let rec = st.leases.get(&id)?;
        let remaining = rec
            .deadline
            .saturating_duration_since(now)
            .as_secs()
            .min(i64::MAX as u64) as i64;
        let keys = if include_keys {
            rec.keys.iter().map(|k| k.to_vec()).collect()
        } else {
            Vec::new()
        };
        Some((remaining, rec.granted_ttl, keys))
    }

    /// Return all active lease IDs.
    pub fn list_ids(&self) -> Vec<i64> {
        let st = self.lock();
        st.leases.keys().copied().collect()
    }

    /// Pre-stage `(key, expected_rev) -> lease_id` history entries BEFORE
    /// committing to `KvStore`, so watch consumers woken immediately on commit
    /// never race and observe `lease: 0` on a newly written leased key.
    pub fn stage_batch_history(&self, expected_rev: u64, ops: &[StagedLeaseOp]) {
        let mut st = self.lock();
        for op in ops {
            if let StagedLeaseOp::Put { key, lease_id } = op {
                if *lease_id != 0 {
                    st.key_history
                        .entry(key.clone())
                        .or_default()
                        .insert(expected_rev, *lease_id);
                } else if let Some(chain) = st.key_history.get_mut(key) {
                    chain.insert(expected_rev, 0);
                }
            }
        }
        self.publish_history_len(&st);
    }

    /// Roll back staged history entries for `expected_rev` if the store commit
    /// failed or was a no-op.
    pub fn rollback_batch_history(&self, expected_rev: u64, ops: &[StagedLeaseOp]) {
        let mut st = self.lock();
        for op in ops {
            if let StagedLeaseOp::Put { key, .. } = op {
                let remove_key = if let Some(chain) = st.key_history.get_mut(key) {
                    chain.remove(&expected_rev);
                    chain.is_empty()
                } else {
                    false
                };
                if remove_key {
                    st.key_history.remove(key);
                }
            }
        }
        self.publish_history_len(&st);
    }

    /// Commit live lease attachments and historical records for a batch that
    /// succeeded at `actual_rev` (re-keying staged entries if `actual_rev != expected_rev`).
    pub fn commit_batch(&self, expected_rev: u64, actual_rev: u64, ops: &[StagedLeaseOp]) {
        let mut st = self.lock();
        for op in ops {
            match op {
                StagedLeaseOp::Put { key, lease_id } => {
                    if actual_rev != expected_rev {
                        if let Some(chain) = st.key_history.get_mut(key) {
                            chain.remove(&expected_rev);
                        }
                        if *lease_id != 0 {
                            st.key_history
                                .entry(key.clone())
                                .or_default()
                                .insert(actual_rev, *lease_id);
                        } else if let Some(chain) = st.key_history.get_mut(key) {
                            chain.insert(actual_rev, 0);
                        }
                    }
                    if let Some(old_id) = st.key_to_lease.remove(key) {
                        if let Some(old_rec) = st.leases.get_mut(&old_id) {
                            old_rec.keys.remove(key);
                        }
                    }
                    if *lease_id != 0 {
                        if let Some(rec) = st.leases.get_mut(lease_id) {
                            rec.keys.insert(key.clone());
                            st.key_to_lease.insert(key.clone(), *lease_id);
                        }
                    }
                }
                StagedLeaseOp::Delete { key } => {
                    if let Some(old_id) = st.key_to_lease.remove(key) {
                        if let Some(old_rec) = st.leases.get_mut(&old_id) {
                            old_rec.keys.remove(key);
                        }
                    }
                    if let Some(chain) = st.key_history.get_mut(key) {
                        chain.insert(actual_rev, 0);
                    }
                }
            }
        }
        self.publish_history_len(&st);
    }

    /// Detach `keys` from any active leases and record their deletion at `del_rev`
    /// in lease history so compaction pruning can reclaim superseded entries.
    pub fn record_deletes(&self, keys: &[Bytes], del_rev: u64) {
        let mut st = self.lock();
        for key in keys {
            if let Some(old_id) = st.key_to_lease.remove(key) {
                if let Some(old_rec) = st.leases.get_mut(&old_id) {
                    old_rec.keys.remove(key);
                }
            }
            if let Some(chain) = st.key_history.get_mut(key) {
                chain.insert(del_rev, 0);
            }
        }
    }

    /// Current live lease ID attached to `key` (`0` if none).
    pub fn lease_for_key(&self, key: &[u8]) -> i64 {
        let st = self.lock();
        st.key_to_lease.get(key).copied().unwrap_or(0)
    }

    /// Lease ID attached to `(key, mod_rev)` (`0` if none).
    ///
    /// Answers `0` without taking the state lock while the `history_keys`
    /// mirror reads `0` (no key has lease history), the per-KV cost of every
    /// range and watch conversion on a store with no leased keys.
    ///
    /// Happens-before: a leased write calls [`Self::stage_batch_history`] (which
    /// stores a non-zero count with `Release` under the lock) before it commits
    /// the KV to the store, and a reader asks for that KV's lease only after it
    /// has observed the KV through the store's own synchronization, which
    /// happens-after the commit. The `Release` store therefore happens-before
    /// this `Acquire` load, so by coherence the load returns that count or a
    /// later one in the counter's modification order, and every later value is
    /// the map size at a later lock-ordered point. The staged entry stays in the
    /// map (re-keyed by [`Self::commit_batch`], kept by [`Self::prune_below`]
    /// while any retained version of the key is leased) until rolled back or
    /// superseded and pruned, so a later `0` means the locked lookup at that
    /// point would also return `0`. A `0` that races a concurrent first stage
    /// belongs to a write whose KV this reader has not observed, the same answer
    /// as the locked lookup ordered just before that stage.
    pub fn lease_for_key_rev(&self, key: &[u8], mod_rev: u64) -> i64 {
        if self.history_keys.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let st = self.lock();
        st.key_history
            .get(key)
            .and_then(|chain| chain.get(&mod_rev))
            .copied()
            .unwrap_or(0)
    }

    /// Inspect all keys currently attached to lease `id` without removing the lease.
    pub fn peek_lease_keys(&self, id: i64) -> Option<Vec<Bytes>> {
        let st = self.lock();
        let rec = st.leases.get(&id)?;
        Some(rec.keys.iter().cloned().collect())
    }

    /// Remove lease `id` after its attached keys have been durably deleted at
    /// `del_rev` (optional when no keys were deleted).
    pub fn remove_lease(&self, id: i64, del_rev: Option<u64>) -> bool {
        let mut st = self.lock();
        let Some(rec) = st.leases.remove(&id) else {
            return false;
        };
        for k in &rec.keys {
            if st.key_to_lease.get(k) == Some(&id) {
                st.key_to_lease.remove(k);
            }
            if let Some(rev) = del_rev {
                if let Some(chain) = st.key_history.get_mut(k) {
                    chain.insert(rev, 0);
                }
            }
        }
        true
    }

    /// Inspect all leases whose deadline has passed (`<= now`) along with their
    /// attached keys, WITHOUT removing them (callers commit key deletions first
    /// and then call [`Self::remove_lease`]).
    pub fn peek_expired(&self, now: Instant) -> Vec<(i64, Vec<Bytes>)> {
        let st = self.lock();
        st.leases
            .iter()
            .filter(|(_, rec)| rec.deadline <= now)
            .map(|(&id, rec)| (id, rec.keys.iter().cloned().collect()))
            .collect()
    }

    /// Earliest expiry deadline across all active leases, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        let st = self.lock();
        st.leases.values().map(|r| r.deadline).min()
    }

    /// Prune historical lease entries superseded at or before `store_floor`
    /// (`store.compacted_revision()`).
    ///
    /// For every key, preserves:
    /// - the newest version with `rev <= store_floor` (still visible at the
    ///   compaction floor AND potentially needed as `prev_kv` for the first
    ///   retained event `> store_floor`), and
    /// - every version with `rev > store_floor`.
    ///
    /// Drops any key whose retained chain contains only `lease_id == 0` entries,
    /// guaranteeing bounded memory under both explicit `Compact` and implicit
    /// `DeltaRing` eviction.
    pub fn prune_below(&self, store_floor: u64) {
        let mut st = self.lock();
        if store_floor <= st.last_pruned_floor {
            return;
        }
        st.last_pruned_floor = store_floor;

        st.key_history.retain(|_key, chain| {
            // Find the largest revision `<= store_floor`.
            let keep_floor_rev = chain.range(..=store_floor).next_back().map(|(&r, _)| r);
            if let Some(keep_rev) = keep_floor_rev {
                // Retain `keep_rev` and everything strictly after `store_floor`.
                let mut newer = chain.split_off(&keep_rev);
                std::mem::swap(chain, &mut newer);
            }
            // Drop keys that no longer have any non-zero lease in their retained history.
            chain.values().any(|&lease_id| lease_id != 0)
        });
        self.publish_history_len(&st);
    }

    /// Number of keys currently tracked in historical lease metadata (diagnostics/tests).
    pub fn history_key_count(&self) -> usize {
        self.lock().key_history.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_ttl_is_clamped_and_deadline_never_panics() {
        let lm = LeaseManager::new(i64::MAX);
        let (id, ttl) = lm.grant(0, 1).unwrap();
        assert_eq!(ttl, MAX_LEASE_TTL);
        assert!(lm.exists(id));
        assert_eq!(lm.keep_alive(id), Some(MAX_LEASE_TTL));

        let lm_neg = LeaseManager::new(-50);
        let (_, ttl2) = lm_neg.grant(0, -10).unwrap();
        assert_eq!(ttl2, 1);
    }

    #[test]
    fn prune_preserves_floor_visible_and_prev_kv_reclaims_superseded() {
        let lm = LeaseManager::new(1);
        let (l1, _) = lm.grant(77, 60).unwrap();
        let k = Bytes::from_static(b"/k");

        // Write k at rev 10 with lease 77.
        let op1 = [StagedLeaseOp::Put {
            key: k.clone(),
            lease_id: l1,
        }];
        lm.stage_batch_history(10, &op1);
        lm.commit_batch(10, 10, &op1);

        // Compact store to 15: k@10 is still visible at 15 -> preserved!
        lm.prune_below(15);
        assert_eq!(lm.lease_for_key_rev(&k, 10), 77);

        // Overwrite k at rev 20 with lease 0.
        let op2 = [StagedLeaseOp::Put {
            key: k.clone(),
            lease_id: 0,
        }];
        lm.stage_batch_history(20, &op2);
        lm.commit_batch(20, 20, &op2);

        // Compact store to 19 (etcd Compact(20)): k@10 is newest <= 19 (needed as prev_kv for rev 20!)
        lm.prune_below(19);
        assert_eq!(lm.lease_for_key_rev(&k, 10), 77);
        assert_eq!(lm.lease_for_key_rev(&k, 20), 0);

        // Compact store to 20 (etcd Compact(21)): k@20 supersedes k@10 and has lease 0 -> reclaimed!
        lm.prune_below(20);
        assert_eq!(lm.lease_for_key_rev(&k, 10), 0);
        assert_eq!(lm.history_key_count(), 0);
    }

    /// The lock-free `history_keys == 0` path never hides a staged or committed
    /// lease, including one staged on another thread before the read (the join is
    /// the happens-before edge the store commit provides in production), and it
    /// is taken again once rollback or pruning empties the history.
    #[test]
    fn lease_for_key_rev_fast_path_tracks_lease_history() {
        let lm = Arc::new(LeaseManager::new(1));
        let k = Bytes::from_static(b"/k");
        assert_eq!(lm.lease_for_key_rev(&k, 5), 0);
        let (l1, _) = lm.grant(0, 60).unwrap();
        let ops = [StagedLeaseOp::Put {
            key: k.clone(),
            lease_id: l1,
        }];

        let writer = Arc::clone(&lm);
        let staged = ops.clone();
        std::thread::spawn(move || writer.stage_batch_history(5, &staged))
            .join()
            .unwrap();
        assert_eq!(lm.lease_for_key_rev(&k, 5), l1);

        lm.rollback_batch_history(5, &ops);
        assert_eq!(lm.history_key_count(), 0);
        assert_eq!(lm.lease_for_key_rev(&k, 5), 0);

        // Staged at 6, committed at 7: the entry is re-keyed, never dropped.
        lm.stage_batch_history(6, &ops);
        lm.commit_batch(6, 7, &ops);
        assert_eq!(lm.lease_for_key_rev(&k, 6), 0);
        assert_eq!(lm.lease_for_key_rev(&k, 7), l1);
        assert_eq!(lm.lease_for_key(&k), l1);

        // An unleased overwrite at 8 compacted past reclaims the history.
        let unleased = [StagedLeaseOp::Put {
            key: k.clone(),
            lease_id: 0,
        }];
        lm.stage_batch_history(8, &unleased);
        lm.commit_batch(8, 8, &unleased);
        assert_eq!(lm.lease_for_key_rev(&k, 7), l1);
        lm.prune_below(8);
        assert_eq!(lm.history_key_count(), 0);
        let before = LEASE_STATE_LOCKS.with(std::cell::Cell::get);
        assert_eq!(lm.lease_for_key_rev(&k, 7), 0);
        assert_eq!(lm.lease_for_key_rev(&k, 8), 0);
        assert_eq!(LEASE_STATE_LOCKS.with(std::cell::Cell::get), before);
    }

    /// Probe: state-mutex acquisitions made by 256 `lease_for_key_rev` reads when
    /// no key has lease history (one lease is granted but never attached).
    #[test]
    #[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
    fn probe_lease_for_key_rev_locks_without_leased_keys() {
        let lm = LeaseManager::new(1);
        let (_id, _ttl) = lm.grant(0, 60).unwrap();
        let keys: Vec<Bytes> = (0..256u32)
            .map(|i| Bytes::from(format!("/registry/pods/p{i}")))
            .collect();
        let before = LEASE_STATE_LOCKS.with(std::cell::Cell::get);
        for (rev, k) in (2u64..).zip(&keys) {
            assert_eq!(lm.lease_for_key_rev(k, rev), 0);
        }
        let n = LEASE_STATE_LOCKS.with(std::cell::Cell::get) - before;
        const LEASE_FOR_KEY_REV_LOCKS_BUDGET: usize = usize::MAX; // owner pins after measuring
        assert!(
            n <= LEASE_FOR_KEY_REV_LOCKS_BUDGET,
            "LEASE_FOR_KEY_REV_LOCKS measured {n}"
        );
    }
}
