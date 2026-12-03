//! In-memory etcd v3 lease manager with key attachment tracking and background expiry.
//!
//! `rk-store-api` intentionally omits etcd leases, so `rk-etcd-shim` synthesizes
//! full lease semantics (`LeaseGrant`, `LeaseRevoke`, `LeaseKeepAlive`,
//! `LeaseTimeToLive`, `LeaseLeases`) and maintains exact `KeyValue.lease`
//! metadata for live keys, historical reads, and `prev_kv` watch events.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Notify;
use tokio::time::Instant;
use tonic::Status;

use crate::error;

/// Maximum lease TTL accepted by etcd (`9_000_000_000` seconds, ~285 years).
pub const MAX_LEASE_TTL: i64 = 9_000_000_000;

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
    /// Current live leased key -> latest `mod_rev` (used to avoid pruning live keys).
    key_live_rev: HashMap<Bytes, u64>,
    /// `mod_rev -> lease_id` for all non-zero leased writes, enabling exact
    /// historical `Range` and `prev_kv` lease reporting.
    rev_to_lease: BTreeMap<u64, i64>,
}

impl Default for LeaseState {
    fn default() -> Self {
        Self {
            next_id: 1,
            leases: BTreeMap::new(),
            key_to_lease: HashMap::new(),
            key_live_rev: HashMap::new(),
            rev_to_lease: BTreeMap::new(),
        }
    }
}

/// Thread-safe etcd v3 lease registry.
///
/// All internal locks are synchronous and never held across `.await` points.
#[derive(Debug)]
pub struct LeaseManager {
    state: Mutex<LeaseState>,
    wakeup: Arc<Notify>,
    min_ttl: i64,
}

impl LeaseManager {
    /// Create a new lease manager with the given minimum TTL clamp (at least 1s).
    pub fn new(min_ttl: i64) -> Self {
        Self {
            state: Mutex::new(LeaseState::default()),
            wakeup: Arc::new(Notify::new()),
            min_ttl: min_ttl.max(1),
        }
    }

    fn lock(&self) -> MutexGuard<'_, LeaseState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
        let granted_ttl = ttl.max(self.min_ttl);
        let deadline = Instant::now() + Duration::from_secs(granted_ttl as u64);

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
        rec.deadline = now + Duration::from_secs(rec.granted_ttl as u64);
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

    /// Record the lease attachment of `key` committed at `mod_rev`.
    ///
    /// Detaches `key` from any previous lease. If `lease_id != 0`, attaches
    /// `key` to `lease_id` and records `mod_rev -> lease_id`.
    pub fn record_put(&self, key: Bytes, lease_id: i64, mod_rev: u64) {
        let mut st = self.lock();
        if let Some(old_id) = st.key_to_lease.remove(&key) {
            if let Some(old_rec) = st.leases.get_mut(&old_id) {
                old_rec.keys.remove(&key);
            }
        }
        if lease_id != 0 {
            if let Some(rec) = st.leases.get_mut(&lease_id) {
                rec.keys.insert(key.clone());
                st.key_to_lease.insert(key.clone(), lease_id);
                st.key_live_rev.insert(key, mod_rev);
                st.rev_to_lease.insert(mod_rev, lease_id);
            } else {
                st.key_live_rev.remove(&key);
            }
        } else {
            st.key_live_rev.remove(&key);
        }
    }

    /// Detach `key` from any active lease (e.g. after deletion).
    pub fn record_delete(&self, key: &[u8]) {
        let mut st = self.lock();
        if let Some(old_id) = st.key_to_lease.remove(key) {
            if let Some(old_rec) = st.leases.get_mut(&old_id) {
                old_rec.keys.remove(key);
            }
        }
        st.key_live_rev.remove(key);
    }

    /// Current live lease ID attached to `key` (`0` if none).
    pub fn lease_for_key(&self, key: &[u8]) -> i64 {
        let st = self.lock();
        st.key_to_lease.get(key).copied().unwrap_or(0)
    }

    /// Lease ID that was attached to the version committed at `mod_rev` (`0` if none).
    pub fn lease_for_rev(&self, mod_rev: u64) -> i64 {
        let st = self.lock();
        st.rev_to_lease.get(&mod_rev).copied().unwrap_or(0)
    }

    /// Remove lease `id` and return all keys currently attached to it.
    pub fn take_lease(&self, id: i64) -> Option<Vec<Bytes>> {
        let mut st = self.lock();
        let rec = st.leases.remove(&id)?;
        let keys: Vec<Bytes> = rec.keys.into_iter().collect();
        for k in &keys {
            if st.key_to_lease.get(k) == Some(&id) {
                st.key_to_lease.remove(k);
                st.key_live_rev.remove(k);
            }
        }
        Some(keys)
    }

    /// Remove all leases whose deadline has passed (`<= now`) and return their
    /// attached keys for deletion.
    pub fn take_expired(&self, now: Instant) -> Vec<(i64, Vec<Bytes>)> {
        let mut st = self.lock();
        let expired_ids: Vec<i64> = st
            .leases
            .iter()
            .filter_map(|(&id, rec)| (rec.deadline <= now).then_some(id))
            .collect();
        let mut out = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(rec) = st.leases.remove(&id) {
                let keys: Vec<Bytes> = rec.keys.into_iter().collect();
                for k in &keys {
                    if st.key_to_lease.get(k) == Some(&id) {
                        st.key_to_lease.remove(k);
                        st.key_live_rev.remove(k);
                    }
                }
                out.push((id, keys));
            }
        }
        out
    }

    /// Earliest expiry deadline across all active leases, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        let st = self.lock();
        st.leases.values().map(|r| r.deadline).min()
    }

    /// Drop historical `rev_to_lease` entries below `compacted_rev` that do not
    /// belong to any currently live leased key.
    pub fn prune_below(&self, compacted_rev: u64) {
        let mut st = self.lock();
        let live_revs: HashSet<u64> = st.key_live_rev.values().copied().collect();
        st.rev_to_lease
            .retain(|&rev, _| rev >= compacted_rev || live_revs.contains(&rev));
    }
}
