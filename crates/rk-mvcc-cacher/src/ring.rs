//! Bounded `DeltaRing` (a.k.a. `HistoryRing`, ADR-013 / ADR-021).
//!
//! One [`Delta`] per committed revision, referencing the *same* `Arc<KvEntry>`
//! buffers as the live tree (no object clones). Revisions are dense, so the delta
//! for revision `r` lives at index `r - floor - 1` (`O(1)` positioning).
//!
//! The ring always holds exactly the deltas in `(floor, head]`:
//! * explicit [`DeltaRing::compact`] drops everything `<= rev`;
//! * exceeding the event / byte budget evicts the oldest deltas and **advances the
//!   compaction floor** (implicit compaction), so a reader that needs evicted history
//!   deterministically receives `410 Gone` instead of a silently incomplete answer.
//!
//! Byte accounting charges what the ring alone keeps alive: the superseded `prev`
//! value/key (the live `cur` buffer is shared with the tree and charged when it is
//! itself superseded) plus a fixed per-delta overhead.

use std::collections::VecDeque;
use std::sync::Arc;

use bytes::Bytes;
use rk_store_api::{KvEntry, Revision, StoreError, WatchEvent};

/// Fixed bookkeeping cost charged per retained delta (Arc + slot + headers).
pub const DELTA_OVERHEAD_BYTES: usize = 96;

/// One committed mutation: `prev -> cur` at `rev`.
#[derive(Debug)]
pub struct Delta {
    /// Commit revision.
    pub rev: u64,
    /// Storage key.
    pub key: Bytes,
    /// Value before the write (`None` on create).
    pub prev: Option<Arc<KvEntry>>,
    /// Value after the write (`None` on delete).
    pub cur: Option<Arc<KvEntry>>,
}

impl Delta {
    /// Materialize the owned [`WatchEvent`] (two `Bytes` refcount bumps, no copies).
    pub fn to_event(&self) -> WatchEvent {
        match (&self.prev, &self.cur) {
            (None, Some(cur)) => WatchEvent::Added { entry: KvEntry::clone(cur) },
            (Some(prev), Some(cur)) => WatchEvent::Modified { entry: KvEntry::clone(cur), prev: KvEntry::clone(prev) },
            (Some(prev), None) => WatchEvent::Deleted { prev: KvEntry::clone(prev), rev: Revision(self.rev) },
            (None, None) => unreachable!("a delta always has prev or cur"),
        }
    }

    fn charge(&self) -> usize {
        DELTA_OVERHEAD_BYTES + self.key.len() + self.prev.as_ref().map_or(0, |p| p.value.len())
    }
}

/// Bounded, dense, revision-indexed delta history.
#[derive(Debug)]
pub struct DeltaRing {
    deltas: VecDeque<Arc<Delta>>,
    floor: u64,
    charged: usize,
    max_events: usize,
    max_bytes: usize,
}

/// Alias used by the storage track documents.
pub type HistoryRing = DeltaRing;

impl DeltaRing {
    /// Empty ring whose floor (and head) is `floor`.
    pub fn new(floor: u64, max_events: usize, max_bytes: usize) -> Self {
        DeltaRing { deltas: VecDeque::new(), floor, charged: 0, max_events: max_events.max(1), max_bytes }
    }

    /// Compaction floor: history `<= floor` is gone.
    pub fn floor(&self) -> u64 {
        self.floor
    }

    /// Newest revision recorded (`floor` when empty).
    pub fn head(&self) -> u64 {
        self.floor + self.deltas.len() as u64
    }

    /// Retained deltas.
    pub fn len(&self) -> usize {
        self.deltas.len()
    }

    /// `true` when no history is retained.
    pub fn is_empty(&self) -> bool {
        self.deltas.is_empty()
    }

    /// Charged bytes.
    pub fn charged_bytes(&self) -> usize {
        self.charged
    }

    /// Append the delta for revision `head + 1`, evicting (and implicitly compacting)
    /// the oldest history when over budget. Returns the new floor.
    pub fn push(&mut self, delta: Arc<Delta>) -> u64 {
        debug_assert_eq!(delta.rev, self.head() + 1, "revisions are dense");
        self.charged += delta.charge();
        self.deltas.push_back(delta);
        while self.deltas.len() > self.max_events || (self.charged > self.max_bytes && self.deltas.len() > 1) {
            self.evict_front();
        }
        self.floor
    }

    fn evict_front(&mut self) {
        if let Some(d) = self.deltas.pop_front() {
            self.charged -= d.charge();
            self.floor = d.rev;
        }
    }

    /// Drop all history `<= rev` (clamped to the head). Returns the new floor.
    pub fn compact(&mut self, rev: u64) -> u64 {
        let rev = rev.min(self.head());
        while self.floor < rev {
            self.evict_front();
        }
        if self.deltas.is_empty() {
            // Keep memory bounded after large bursts.
            self.deltas.shrink_to(64);
        }
        self.floor
    }

    /// The delta committed at `rev`, if retained.
    pub fn get(&self, rev: u64) -> Option<&Arc<Delta>> {
        let idx = rev.checked_sub(self.floor + 1)?;
        self.deltas.get(usize::try_from(idx).ok()?)
    }

    /// Deltas with revision in `(after, until]` (clamped to what is retained).
    pub fn range(&self, after: u64, until: u64) -> impl Iterator<Item = &Arc<Delta>> {
        let start = after.max(self.floor).saturating_sub(self.floor);
        let end = until.min(self.head()).saturating_sub(self.floor);
        let (start, end) = (start as usize, (end as usize).max(start as usize));
        self.deltas.range(start..end)
    }

    /// Fail with `410 Gone` if `rev` is below the floor.
    pub fn check(&self, rev: u64) -> Result<(), StoreError> {
        if rev < self.floor {
            Err(StoreError::Compacted { requested: Revision(rev), compacted: Revision(self.floor) })
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(rev: u64, prev_len: usize) -> Arc<Delta> {
        let entry = |n: usize| {
            Arc::new(KvEntry {
                key: Bytes::from_static(b"k"),
                value: Bytes::from(vec![b'x'; n]),
                create_rev: Revision(1),
                mod_rev: Revision(rev),
                version: 1,
            })
        };
        Arc::new(Delta { rev, key: Bytes::from_static(b"k"), prev: (prev_len > 0).then(|| entry(prev_len)), cur: Some(entry(1)) })
    }

    #[test]
    fn dense_indexing_compaction_and_budget_eviction() {
        let mut r = DeltaRing::new(100, 4, usize::MAX);
        for rev in 101..=104 {
            r.push(d(rev, 0));
        }
        assert_eq!((r.floor(), r.head(), r.len()), (100, 104, 4));
        assert_eq!(r.get(102).unwrap().rev, 102);
        assert!(r.get(100).is_none() && r.get(105).is_none());
        assert_eq!(r.range(101, 103).map(|d| d.rev).collect::<Vec<_>>(), [102, 103]);
        // Over the event budget: oldest evicted, floor advances implicitly.
        assert_eq!(r.push(d(105, 0)), 101);
        assert!(matches!(r.check(100), Err(StoreError::Compacted { .. })));
        assert!(r.check(101).is_ok());
        assert_eq!(r.compact(103), 103);
        assert_eq!(r.range(0, u64::MAX).map(|d| d.rev).collect::<Vec<_>>(), [104, 105]);
        assert_eq!(r.compact(999), 105, "clamped to head");
        assert!(r.is_empty());
        assert_eq!(r.charged_bytes(), 0);

        // Byte budget: superseded values are charged.
        let mut b = DeltaRing::new(0, 1_000, 3 * DELTA_OVERHEAD_BYTES + 3_000);
        for rev in 1..=10 {
            b.push(d(rev, 1_000));
        }
        assert!(b.charged_bytes() <= 3 * DELTA_OVERHEAD_BYTES + 3_000);
        assert!(b.floor() >= 7, "floor advanced to {}", b.floor());
    }
}
