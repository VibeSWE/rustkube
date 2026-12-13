//! Per-key `(uid, resourceVersion)` admission for informer events.
//!
//! After seeding from a lister snapshot listed at `list_rv`, live events are
//! applied idempotently: per key, an `Added` / `Modified` / `Resync` whose
//! numeric `resourceVersion` is not newer than the last applied one (or, for
//! unknown keys, not newer than the seed list's `resourceVersion` floor) is
//! dropped, and a `Deleted` only applies to the UID it names. Non-numeric
//! versions always apply.
//!
//! A delete keeps a **tombstone** (the key's deletion `resourceVersion`
//! watermark) instead of forgetting the key, so a replayed pre-delete upsert
//! (`Added(110)` after `Deleted(120)`) can never resurrect the deleted
//! object. Tombstones are bounded ([`MAX_TOMBSTONES`]); an evicted
//! tombstone's watermark is folded into the floor, which stays correct
//! because one kind's watch stream delivers events in `resourceVersion`
//! order (anything live after a delete at `rv` is newer than `rv`).
//!
//! The floor is enforced **alongside** every per-key watermark: a known key
//! (live or tombstoned) only admits an upsert newer than
//! `max(watermark, floor)`, and a delete of an unknown key at or below the
//! floor is ignored (the key was already absent from the seed list), so a
//! stale `Deleted(80)` + `Added(90)` replay after a seed at `100` can never
//! resurrect anything.
//!
//! A same-UID delete of a **live** key at or below the floor only applies
//! when it carries exactly the applied version (a relist's synthesized
//! `Deleted(last seen object)`); any other version at or below the floor
//! predates the seed list that still contained the object (a buffered
//! stale replay), so a seeded live object at `90` (list at `100`) is never
//! erased by a replayed `Deleted(80)`.

use std::collections::{HashMap, VecDeque};

/// Default tombstones retained per tracker before the oldest is folded into
/// the floor.
pub(crate) const MAX_TOMBSTONES: usize = 4096;

/// Smaller tombstone cap for low-cardinality resource kinds (Nodes,
/// Namespaces, StorageClasses, CSINodes, CSIDrivers, PriorityClasses, PDBs,
/// DeviceClasses, DeviceTaintRules).
pub(crate) const LOW_CARDINALITY_TOMBSTONES: usize = 256;

#[derive(Debug)]
struct Entry {
    uid: String,
    /// Last applied (or, when `deleted`, deletion watermark) numeric RV.
    rv: Option<u64>,
    deleted: bool,
    /// `true` while a copy of this key is already queued in `tombstones`
    /// (prevents duplicate queue entries across delete → recreate → delete
    /// cycles).
    in_tombstones: bool,
}

/// `(uid, resourceVersion)` tracker for one resource kind.
#[derive(Debug)]
pub(crate) struct RvTracker {
    floor: u64,
    max_tombstones: usize,
    known: HashMap<String, Entry>,
    /// Tombstoned keys in deletion order (at most one entry per key; revived
    /// keys clear `in_tombstones` when popped).
    tombstones: VecDeque<String>,
}

impl Default for RvTracker {
    fn default() -> Self {
        Self::with_max_tombstones(MAX_TOMBSTONES)
    }
}

impl RvTracker {
    /// Creates a tracker capping retained tombstones at `max_tombstones`
    /// (clamped to at least 1).
    pub(crate) fn with_max_tombstones(max_tombstones: usize) -> Self {
        Self {
            floor: 0,
            max_tombstones: max_tombstones.max(1),
            known: HashMap::new(),
            tombstones: VecDeque::new(),
        }
    }

    /// `true` when an upsert of `(key, uid, rv)` is newer than anything
    /// applied (or deleted) for `key` (and records it).
    pub(crate) fn admit_upsert(&mut self, key: &str, uid: &str, rv: &str) -> bool {
        let rv = rv.parse::<u64>().ok();
        match self.known.get_mut(key) {
            Some(entry) => {
                // The floor bounds every key: a tombstone (or seeded entry)
                // whose own watermark predates a later seed / eviction must
                // not admit anything the floor already covers.
                let old = entry.rv.map_or(self.floor, |old| old.max(self.floor));
                if rv.is_some_and(|new| new <= old) {
                    // Stale replay (also of a deleted key: never resurrected).
                    return false;
                }
                uid.clone_into(&mut entry.uid);
                entry.rv = rv;
                entry.deleted = false;
                true
            }
            None => {
                if rv.is_some_and(|rv| rv <= self.floor) {
                    // Older than the seed list and not in it: deleted since.
                    return false;
                }
                self.known.insert(
                    key.to_owned(),
                    Entry {
                        uid: uid.to_owned(),
                        rv,
                        deleted: false,
                        in_tombstones: false,
                    },
                );
                true
            }
        }
    }

    /// `true` when a delete of `(key, uid)` at `rv` applies (not a late
    /// delete of a previous incarnation, nor a repeated delete, nor a
    /// same-UID replay at or below the floor that does not carry the
    /// applied version). Records the
    /// deletion watermark `max(last applied rv, rv, floor)` as a tombstone. A
    /// delete of an unknown key at or below the floor is ignored (already
    /// absent from the seed list); a new tombstone never sits below the
    /// floor.
    pub(crate) fn admit_delete(&mut self, key: &str, uid: &str, rv: &str) -> bool {
        let rv = rv.parse::<u64>().ok();
        let floor = self.floor;
        let watermark = |old: Option<u64>| Some(old.unwrap_or(0).max(rv.unwrap_or(0)).max(floor));
        let queue_key = if let Some(entry) = self.known.get_mut(key) {
            let other_incarnation = !uid.is_empty() && !entry.uid.is_empty() && entry.uid != uid;
            if entry.deleted {
                entry.rv = watermark(entry.rv);
                return false;
            }
            if other_incarnation {
                return false;
            }
            if rv.is_some_and(|rv| rv <= floor && entry.rv != Some(rv)) {
                // Older than the seed list that still listed it: stale.
                return false;
            }
            entry.rv = watermark(entry.rv);
            entry.deleted = true;
            let push = !entry.in_tombstones;
            entry.in_tombstones = true;
            push
        } else {
            if rv.is_some_and(|rv| rv <= self.floor) {
                // Older than the seed list and not in it: already gone.
                return false;
            }
            self.known.insert(
                key.to_owned(),
                Entry {
                    uid: uid.to_owned(),
                    rv: watermark(None),
                    deleted: true,
                    in_tombstones: true,
                },
            );
            true
        };
        if queue_key {
            self.tombstones.push_back(key.to_owned());
            self.evict_tombstones();
        }
        true
    }

    /// Folds the oldest tombstones beyond `max_tombstones` into the floor and
    /// shrinks oversized internal buffers after eviction bursts.
    fn evict_tombstones(&mut self) {
        while self.tombstones.len() > self.max_tombstones {
            let Some(key) = self.tombstones.pop_front() else {
                break;
            };
            if let Some(entry) = self.known.get_mut(&key) {
                if entry.deleted {
                    let rv = entry.rv;
                    self.known.remove(&key);
                    self.floor = self.floor.max(rv.unwrap_or(0));
                } else {
                    entry.in_tombstones = false;
                }
            }
        }
        let max_q_cap = self.max_tombstones.saturating_mul(2).max(512);
        if self.tombstones.capacity() > max_q_cap {
            self.tombstones.shrink_to(self.max_tombstones.max(64));
        }
        if self.known.capacity() > 512 && self.known.capacity() > self.known.len().saturating_mul(4)
        {
            self.known
                .shrink_to(self.known.len().saturating_mul(2).max(64));
        }
    }

    /// Raises the floor to the seed list's `resourceVersion`.
    pub(crate) fn seal(&mut self, list_rv: &str) {
        if let Ok(rv) = list_rv.parse::<u64>() {
            self.floor = self.floor.max(rv);
        }
    }

    /// `true` when `(key, uid)` was already observed deleted by the informer
    /// (tombstoned with the same UID, or replaced by a live entry with a
    /// different UID).
    pub(crate) fn is_uid_deleted(&self, key: &str, uid: &str) -> bool {
        if uid.is_empty() {
            return false;
        }
        let Some(entry) = self.known.get(key) else {
            return false;
        };
        if entry.deleted {
            entry.uid == uid
        } else {
            !entry.uid.is_empty() && entry.uid != uid
        }
    }

    /// `true` when `(key, uid)` at `rv` is superseded by a deletion tombstone,
    /// the seed/eviction floor, or a newer incarnation/version already
    /// admitted by the informer.
    pub(crate) fn is_deleted_or_stale(&self, key: &str, uid: &str, rv: u64) -> bool {
        if rv > 0 && rv <= self.floor {
            return true;
        }
        let Some(entry) = self.known.get(key) else {
            return false;
        };
        if entry.deleted {
            if !uid.is_empty() && entry.uid == uid {
                return true;
            }
            if rv > 0 && entry.rv.is_some_and(|w| rv <= w) {
                return true;
            }
        } else {
            if !uid.is_empty() && !entry.uid.is_empty() && entry.uid != uid {
                return true;
            }
            if rv > 0 && entry.rv.is_some_and(|w| rv <= w) {
                return true;
            }
        }
        false
    }

    /// Retained tombstones (diagnostics / tests).
    #[cfg(test)]
    fn tombstones(&self) -> usize {
        self.known.values().filter(|e| e.deleted).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R4 P1.1: seed RV 100 -> `Added(110)` -> `Deleted(120)` -> replayed
    /// `Added(110)` is rejected (no resurrection); a newer re-create applies.
    #[test]
    fn deletion_watermark_blocks_stale_replay() {
        let mut t = RvTracker::default();
        t.seal("100");
        assert!(t.admit_upsert("ns/a", "u1", "110"));
        assert!(t.admit_delete("ns/a", "u1", "120"));
        assert!(!t.admit_upsert("ns/a", "u1", "110"), "replay resurrected");
        assert!(!t.admit_upsert("ns/a", "u1", "120"));
        assert!(!t.admit_delete("ns/a", "u1", "120"), "repeated delete");
        assert!(t.admit_upsert("ns/a", "u2", "121"), "newer re-create");
        // A delete without an RV still keeps the last applied RV.
        assert!(t.admit_delete("ns/a", "u2", ""));
        assert!(!t.admit_upsert("ns/a", "u2", "121"));
    }

    /// Tombstones are bounded; evicted watermarks raise the floor so the
    /// guarantee survives eviction.
    #[test]
    fn tombstones_are_bounded_and_folded_into_floor() {
        let mut t = RvTracker::default();
        let n = u64::try_from(MAX_TOMBSTONES).unwrap_or(u64::MAX) + 8;
        for i in 0..n {
            let key = format!("ns/p{i}");
            assert!(t.admit_upsert(&key, "u", &(2 * i + 1).to_string()));
            assert!(t.admit_delete(&key, "u", &(2 * i + 2).to_string()));
        }
        assert_eq!(t.tombstones(), MAX_TOMBSTONES);
        assert!(!t.admit_upsert("ns/p0", "u", "1"), "evicted key replay");
        assert!(t.admit_upsert("ns/fresh", "v", &(2 * n + 1).to_string()));
    }

    /// R5 P1.1: seed an empty list at RV 100 -> replayed `Deleted(80)` ->
    /// replayed `Added(90)`: the floor still rejects the upsert (the stale
    /// delete must not leave a tombstone below the floor that admits it).
    #[test]
    fn stale_delete_then_add_below_floor_is_rejected() {
        let mut t = RvTracker::default();
        t.seal("100");
        assert!(!t.admit_delete("ns/a", "u1", "80"), "stale delete applied");
        assert!(!t.admit_upsert("ns/a", "u1", "90"), "Added(90) resurrected");
        assert!(!t.admit_upsert("ns/a", "u1", "100"));
        // A non-numeric delete clamps its tombstone to the floor.
        assert!(t.admit_delete("ns/b", "u2", ""));
        assert!(!t.admit_upsert("ns/b", "u2", "90"));
        assert!(t.admit_upsert("ns/a", "u1", "101"), "newer create applies");
    }

    /// R5 P1.1: a tombstone whose watermark falls below a floor raised by
    /// tombstone eviction is compared against `max(tombstone, floor)`.
    #[test]
    fn tombstone_below_evicted_floor_rejects_replay() {
        let mut t = RvTracker::default();
        let n = u64::try_from(MAX_TOMBSTONES).unwrap_or(u64::MAX);
        for i in 0..n {
            assert!(t.admit_delete(&format!("ns/p{i}"), "u", &(1000 + i).to_string()));
        }
        // Tombstone at RV 50 (above the still-zero floor) evicts `p0`,
        // folding RV 1000 into the floor.
        assert!(t.admit_delete("ns/x", "ux", "50"));
        assert_eq!(t.tombstones(), MAX_TOMBSTONES);
        assert!(!t.admit_upsert("ns/x", "ux", "900"), "below raised floor");
        assert!(!t.admit_upsert("ns/x", "ux", "1000"));
        assert!(!t.admit_delete("ns/y", "uy", "999"), "stale unknown delete");
        assert!(!t.admit_upsert("ns/y", "uy", "999"));
        assert!(t.admit_upsert("ns/x", "ux2", "1001"), "newer re-create");
    }

    /// R6: deleting a known key (live or already tombstoned) clamps the
    /// stored tombstone watermark to at least `self.floor`, including for
    /// non-numeric delete RVs.
    #[test]
    fn known_key_delete_clamps_tombstone_watermark_to_floor() {
        let mut t = RvTracker::default();
        assert!(t.admit_upsert("ns/a", "u1", "70"));
        assert!(t.admit_upsert("ns/b", "u2", "70"));
        assert!(t.admit_upsert("ns/c", "u3", ""));
        assert!(t.admit_upsert("ns/d", "u4", "60"));
        assert!(t.admit_delete("ns/d", "u4", "70"));
        assert_eq!(
            t.known.get("ns/d").map(|e| (e.deleted, e.rv)),
            Some((true, Some(70)))
        );

        t.seal("100");

        // Live key at RV 70: a replayed delete at RV 80 (below the floor,
        // not the applied version) is stale; the relist-synthesized delete
        // of the applied version (70) stores watermark 100, never 70.
        assert!(!t.admit_delete("ns/a", "u1", "80"));
        assert!(t.admit_delete("ns/a", "u1", "70"));
        assert_eq!(
            t.known.get("ns/a").map(|e| (e.deleted, e.rv)),
            Some((true, Some(100)))
        );
        assert!(!t.admit_upsert("ns/a", "u1", "90"));
        assert!(!t.admit_upsert("ns/a", "u1", "100"));
        assert!(t.admit_upsert("ns/a", "u1", "101"));

        // Non-numeric RV delete on known keys (numeric or non-numeric prior RV)
        // also stores watermark 100.
        assert!(t.admit_delete("ns/b", "u2", ""));
        assert_eq!(
            t.known.get("ns/b").map(|e| (e.deleted, e.rv)),
            Some((true, Some(100)))
        );
        assert!(t.admit_delete("ns/c", "u3", "non-numeric"));
        assert_eq!(
            t.known.get("ns/c").map(|e| (e.deleted, e.rv)),
            Some((true, Some(100)))
        );

        // Repeated delete on an already-tombstoned key whose prior watermark
        // was below the sealed floor also clamps its stored watermark to 100.
        assert!(!t.admit_delete("ns/d", "u4", "80"));
        assert_eq!(
            t.known.get("ns/d").map(|e| (e.deleted, e.rv)),
            Some((true, Some(100)))
        );
    }

    /// R2 P2-1: a PV seeded live at RV 90 from a list at RV 100 is never
    /// erased by a stale same-UID `Deleted(80)` (nor `Deleted(95)`); the
    /// relist-synthesized delete of the applied version and any delete
    /// newer than the floor still apply.
    #[test]
    fn stale_same_uid_delete_below_floor_never_erases_a_seeded_object() {
        let mut t = RvTracker::default();
        assert!(t.admit_upsert("pv", "u1", "90"));
        assert!(t.admit_upsert("pv2", "u2", "90"));
        assert!(t.admit_upsert("pv3", "u3", "90"));
        t.seal("100");
        assert!(!t.admit_delete("pv", "u1", "80"), "stale delete erased pv");
        assert!(!t.admit_delete("pv", "u1", "95"), "stale delete erased pv");
        assert!(!t.admit_delete("pv", "u1", "100"));
        assert_eq!(
            t.known.get("pv").map(|e| (e.deleted, e.rv)),
            Some((false, Some(90)))
        );
        assert!(
            t.admit_upsert("pv", "u1", "101"),
            "still live, updates apply"
        );
        assert!(t.admit_delete("pv2", "u2", "90"), "relist delete applies");
        assert!(t.admit_delete("pv3", "u3", "150"), "live delete applies");
    }

    #[test]
    fn repeated_delete_recreate_cycles_do_not_duplicate_tombstones() {
        let mut t = RvTracker::default();
        for i in 0u64..1000 {
            let uid = format!("u{i}");
            assert!(t.admit_upsert("ns/flap", &uid, &(2 * i + 1).to_string()));
            assert!(t.admit_delete("ns/flap", &uid, &(2 * i + 2).to_string()));
        }
        assert_eq!(
            t.tombstones.len(),
            1,
            "repeated delete/recreate must not push duplicate tombstone entries"
        );
        assert_eq!(t.tombstones(), 1);
        assert!(!t.admit_upsert("ns/flap", "u999", "2000"));
        assert!(t.admit_upsert("ns/flap", "u1000", "2001"));

        // Reviving and filling past the cap clears `in_tombstones` when the
        // revived key's stale slot is popped; deleting it later queues once.
        let mut small = RvTracker::with_max_tombstones(4);
        assert!(small.admit_upsert("ns/a", "u1", "1"));
        assert!(small.admit_delete("ns/a", "u1", "2"));
        assert!(small.admit_upsert("ns/a", "u2", "3"));
        for i in 0u64..6 {
            let key = format!("ns/other-{i}");
            assert!(small.admit_delete(&key, "u", &(10 + i).to_string()));
        }
        assert!(small.admit_delete("ns/a", "u2", "30"));
        assert_eq!(small.tombstones.len(), 4);
        assert!(!small.admit_upsert("ns/a", "u2", "30"));
    }

    #[test]
    fn low_cardinality_cap_bounds_tombstones() {
        let mut t = RvTracker::with_max_tombstones(LOW_CARDINALITY_TOMBSTONES);
        let n = u64::try_from(LOW_CARDINALITY_TOMBSTONES).unwrap_or(u64::MAX) + 32;
        for i in 0..n {
            let key = format!("cls-{i}");
            assert!(t.admit_upsert(&key, "u", &(2 * i + 1).to_string()));
            assert!(t.admit_delete(&key, "u", &(2 * i + 2).to_string()));
        }
        assert_eq!(t.tombstones(), LOW_CARDINALITY_TOMBSTONES);
        assert_eq!(t.tombstones.len(), LOW_CARDINALITY_TOMBSTONES);
        assert!(!t.admit_upsert("cls-0", "u", "1"));
    }
}
