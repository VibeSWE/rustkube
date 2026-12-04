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
//!   The byte budget is strict: a single delta whose charge alone exceeds it is
//!   evicted immediately (the floor advances to its revision) rather than kept
//!   resident above budget.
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
            (None, Some(cur)) => WatchEvent::Added {
                entry: KvEntry::clone(cur),
            },
            (Some(prev), Some(cur)) => WatchEvent::Modified {
                entry: KvEntry::clone(cur),
                prev: KvEntry::clone(prev),
            },
            (Some(prev), None) => WatchEvent::Deleted {
                prev: KvEntry::clone(prev),
                rev: Revision(self.rev),
            },
            (None, None) => {
                debug_assert!(false, "a delta always has prev or cur");
                WatchEvent::Bookmark {
                    rev: Revision(self.rev),
                    initial_events_end: false,
                }
            }
        }
    }

    fn charge(&self) -> usize {
        DELTA_OVERHEAD_BYTES + self.key.len() + self.prev.as_ref().map_or(0, |p| p.value.len())
    }
}

/// One revision slot in [`DeltaRing`]: either a single-key [`Delta`] or an atomic
/// multi-key batch committed at the same revision.
#[derive(Debug)]
enum RingEntry {
    Single(Arc<Delta>),
    Batch(Vec<Arc<Delta>>),
}

impl RingEntry {
    fn rev(&self) -> u64 {
        match self {
            RingEntry::Single(d) => d.rev,
            RingEntry::Batch(ds) => ds.first().map_or(0, |d| d.rev),
        }
    }

    fn charge(&self) -> usize {
        match self {
            RingEntry::Single(d) => d.charge(),
            RingEntry::Batch(ds) => ds.iter().map(|d| d.charge()).sum(),
        }
    }

    fn as_slice(&self) -> &[Arc<Delta>] {
        match self {
            RingEntry::Single(d) => std::slice::from_ref(d),
            RingEntry::Batch(ds) => ds.as_slice(),
        }
    }

    fn len(&self) -> usize {
        match self {
            RingEntry::Single(_) => 1,
            RingEntry::Batch(ds) => ds.len(),
        }
    }
}

/// Bounded, dense, revision-indexed delta history.
#[derive(Debug)]
pub struct DeltaRing {
    deltas: VecDeque<RingEntry>,
    floor: u64,
    events: usize,
    charged: usize,
    max_events: usize,
    max_bytes: usize,
}

/// Alias used by the storage track documents.
pub type HistoryRing = DeltaRing;

impl DeltaRing {
    /// Empty ring whose floor (and head) is `floor`.
    pub fn new(floor: u64, max_events: usize, max_bytes: usize) -> Self {
        DeltaRing {
            deltas: VecDeque::new(),
            floor,
            events: 0,
            charged: 0,
            max_events: max_events.max(1),
            max_bytes,
        }
    }

    /// Compaction floor: history `<= floor` is gone.
    pub fn floor(&self) -> u64 {
        self.floor
    }

    /// Newest revision recorded (`floor` when empty).
    pub fn head(&self) -> u64 {
        self.floor + self.deltas.len() as u64
    }

    /// Retained deltas (counting each individual key mutation across batches).
    pub fn len(&self) -> usize {
        self.events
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
        self.push_entry(RingEntry::Single(delta))
    }

    /// Append an atomic multi-key batch of deltas all sharing revision `head + 1`,
    /// evicting (and implicitly compacting) the oldest history when over budget.
    /// Returns the new floor.
    pub fn push_batch(&mut self, mut deltas: Vec<Arc<Delta>>) -> u64 {
        if deltas.is_empty() {
            return self.floor;
        }
        if deltas.len() == 1 {
            if let Some(d) = deltas.pop() {
                return self.push_entry(RingEntry::Single(d));
            }
        }
        self.push_entry(RingEntry::Batch(deltas))
    }

    fn push_entry(&mut self, entry: RingEntry) -> u64 {
        debug_assert_eq!(entry.rev(), self.head() + 1, "revisions are dense");
        debug_assert!(
            entry.as_slice().iter().all(|d| d.rev == entry.rev()),
            "all deltas in a batch must share the same revision"
        );
        self.charged += entry.charge();
        self.events += entry.len();
        self.deltas.push_back(entry);
        // Strict budgets: even the just-pushed delta/batch is evicted when it alone
        // exceeds the event or byte budget (its history is compacted away, floor == head).
        while self.events > self.max_events || self.charged > self.max_bytes {
            self.evict_front();
        }
        self.floor
    }

    fn evict_front(&mut self) {
        if let Some(entry) = self.deltas.pop_front() {
            self.charged -= entry.charge();
            self.events -= entry.len();
            self.floor = entry.rev();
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

    /// The first delta committed at `rev`, if retained.
    pub fn get(&self, rev: u64) -> Option<&Arc<Delta>> {
        self.get_rev(rev).and_then(|s| s.first())
    }

    /// All deltas committed at `rev`, if retained.
    pub fn get_rev(&self, rev: u64) -> Option<&[Arc<Delta>]> {
        let idx = rev.checked_sub(self.floor + 1)?;
        self.deltas
            .get(usize::try_from(idx).ok()?)
            .map(RingEntry::as_slice)
    }

    /// Revision-grouped deltas in `(after, until]` (clamped to what is retained;
    /// empty when `after >= head` or `until <= after`). Never panics.
    pub fn range_revs(&self, after: u64, until: u64) -> impl Iterator<Item = (u64, &[Arc<Delta>])> {
        let len = self.deltas.len();
        let offset = |rev: u64| {
            usize::try_from(rev.saturating_sub(self.floor))
                .unwrap_or(usize::MAX)
                .min(len)
        };
        let start = offset(after);
        let end = offset(until).max(start);
        self.deltas
            .range(start..end)
            .map(|entry| (entry.rev(), entry.as_slice()))
    }

    /// Deltas with revision in `(after, until]` (clamped to what is retained; empty
    /// when `after >= head` or `until <= after`). Never panics.
    pub fn range(&self, after: u64, until: u64) -> impl Iterator<Item = &Arc<Delta>> {
        self.range_revs(after, until).flat_map(|(_, ds)| ds.iter())
    }

    /// Fail with `410 Gone` if `rev` is below the floor.
    pub fn check(&self, rev: u64) -> Result<(), StoreError> {
        if rev < self.floor {
            Err(StoreError::Compacted {
                requested: Revision(rev),
                compacted: Revision(self.floor),
            })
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
        Arc::new(Delta {
            rev,
            key: Bytes::from_static(b"k"),
            prev: (prev_len > 0).then(|| entry(prev_len)),
            cur: Some(entry(1)),
        })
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
        assert_eq!(
            r.range(101, 103).map(|d| d.rev).collect::<Vec<_>>(),
            [102, 103]
        );
        // Over the event budget: oldest evicted, floor advances implicitly.
        assert_eq!(r.push(d(105, 0)), 101);
        assert!(matches!(r.check(100), Err(StoreError::Compacted { .. })));
        assert!(r.check(101).is_ok());
        assert_eq!(r.compact(103), 103);
        assert_eq!(
            r.range(0, u64::MAX).map(|d| d.rev).collect::<Vec<_>>(),
            [104, 105]
        );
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

    #[test]
    fn single_oversized_delta_is_not_retained_above_budget() {
        let budget = DELTA_OVERHEAD_BYTES + 100;
        let mut r = DeltaRing::new(0, 1_000, budget);
        assert_eq!(r.push(d(1, 10)), 0, "within budget: retained");
        assert_eq!(r.len(), 1);
        // One delta whose charge alone exceeds the budget: evicted, floor -> its rev.
        assert_eq!(r.push(d(2, 10_000)), 2);
        assert!(r.is_empty());
        assert_eq!((r.floor(), r.head(), r.charged_bytes()), (2, 2, 0));
        assert!(r.charged_bytes() <= budget);
        assert!(matches!(r.check(1), Err(StoreError::Compacted { .. })));
        // Dense indexing continues after the eviction.
        assert_eq!(r.push(d(3, 10)), 2);
        assert_eq!(r.get(3).unwrap().rev, 3);
        assert_eq!(r.range(0, u64::MAX).map(|d| d.rev).collect::<Vec<_>>(), [3]);
        // Zero byte budget never retains anything.
        let mut z = DeltaRing::new(0, 1_000, 0);
        assert_eq!(z.push(d(1, 0)), 1);
        assert_eq!((z.len(), z.charged_bytes()), (0, 0));
    }

    #[test]
    fn range_beyond_head_is_empty_not_a_panic() {
        let r = DeltaRing::new(9, 4, usize::MAX);
        assert_eq!(r.range(10, 11).count(), 0);
        assert_eq!(r.range(u64::MAX - 1, u64::MAX).count(), 0);
        assert_eq!(r.range(5, 3).count(), 0);
        let mut r = DeltaRing::new(9, 8, usize::MAX);
        for rev in 10..=12 {
            r.push(d(rev, 0));
        }
        assert_eq!(r.range(12, 20).count(), 0, "after == head");
        assert_eq!(r.range(15, 20).count(), 0, "after > head");
        assert_eq!(r.range(11, 11).count(), 0, "empty interval");
        assert_eq!(r.range(11, 9).count(), 0, "inverted interval");
        assert_eq!(r.range(0, 11).map(|d| d.rev).collect::<Vec<_>>(), [10, 11]);
    }

    #[test]
    fn batch_counts_individual_events_against_max_events_budget() {
        let mut r = DeltaRing::new(100, 1, usize::MAX);
        // A 2-event batch exceeds `max_events = 1` and must be evicted immediately.
        let floor = r.push_batch(vec![d(101, 0), d(101, 0)]);
        assert_eq!(floor, 101);
        assert!(r.is_empty());
        assert_eq!(
            (r.len(), r.floor(), r.head(), r.charged_bytes()),
            (0, 101, 101, 0)
        );
        assert!(matches!(r.check(100), Err(StoreError::Compacted { .. })));
        assert!(r.check(101).is_ok());

        // Subsequent single delta still indexes densely at 102.
        assert_eq!(r.push(d(102, 0)), 101);
        assert_eq!((r.len(), r.floor(), r.head()), (1, 101, 102));

        // With `max_events = 3`, a 2-event batch counts as 2 events; pushing a second
        // 2-event batch evicts the first (4 > 3 -> 2 retained).
        let mut r2 = DeltaRing::new(100, 3, usize::MAX);
        assert_eq!(r2.push_batch(vec![d(101, 0), d(101, 0)]), 100);
        assert_eq!((r2.len(), r2.head()), (2, 101));
        assert_eq!(r2.push_batch(vec![d(102, 0), d(102, 0)]), 101);
        assert_eq!((r2.len(), r2.floor(), r2.head()), (2, 101, 102));
    }
}
