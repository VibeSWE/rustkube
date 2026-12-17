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
//! The budget has two tiers ([`RingLimits`], F-075): over the **soft** budget only
//! deltas committed at least `min_age_ns` ago are evicted, so the floor never passes
//! a revision younger than that (the upstream watch cache keeps `>= 75 s`); the
//! **hard** budget bounds memory regardless of age, and every revision it evicts
//! while still younger than `min_age_ns` is counted
//! ([`DeltaRing::forced_evictions`]). A single delta/batch over the hard budget is
//! never retained (the floor advances to its revision). [`DeltaRing::new`] is the
//! single-tier ring (`min_age_ns = 0`, hard = soft).
//!
//! A per-key revision index (`key -> ascending (revision, first delta offset)`) is
//! maintained incrementally on push and trimmed on eviction, so it never outlives the
//! deltas it points at: [`DeltaRing::first_change_after`] answers "first change to
//! `key` after `rev`" in `O(1)` for an untouched key and `O(log k)` (k = retained
//! revisions touching it) otherwise, then jumps straight to the key's first delta in
//! that revision's batch: it never scans unrelated keys' history or batch members.
//!
//! Index memory stays proportional to what is retained: a batch that cannot fit the
//! budgets at all is never indexed, and the index map and its per-key deques are
//! shrunk once eviction / compaction leaves them mostly empty.
//!
//! Byte accounting charges what the ring alone keeps alive: the superseded `prev`
//! value/key (the live `cur` buffer is shared with the tree and charged when it is
//! itself superseded) plus a fixed per-delta overhead.

use std::collections::VecDeque;
use std::collections::hash_map::Entry;
use std::sync::Arc;

use bytes::Bytes;
use rk_store_api::{KvEntry, Revision, StoreError, WatchEvent};

use crate::err_compacted;
use crate::fxhash::FxHashMap;

/// Fixed bookkeeping cost charged per retained delta (Arc + slot + headers).
pub const DELTA_OVERHEAD_BYTES: usize = 96;

/// Fallback empty key returned only if a malformed [`Delta`] has neither `cur` nor `prev`.
static EMPTY_KEY: Bytes = Bytes::new();

/// One committed mutation: `prev -> cur` at `rev`.
#[derive(Debug)]
pub struct Delta {
    /// Commit revision.
    pub rev: u64,
    /// Value before the write (`None` on create).
    pub prev: Option<Arc<KvEntry>>,
    /// Value after the write (`None` on delete).
    pub cur: Option<Arc<KvEntry>>,
}

const _: () = assert!(core::mem::size_of::<Delta>() <= 24);

impl Delta {
    /// Storage key of this mutation (borrowed from `cur` or `prev`).
    #[inline]
    pub fn key(&self) -> &Bytes {
        if let Some(cur) = self.cur.as_ref() {
            &cur.key
        } else if let Some(prev) = self.prev.as_ref() {
            &prev.key
        } else {
            debug_assert!(false, "a delta always has prev or cur");
            &EMPTY_KEY
        }
    }

    /// Materialize the owned [`WatchEvent`] (refcount bumps only, no copies or
    /// allocations: `Modified::prev` shares this delta's `Arc<KvEntry>`).
    pub fn to_event(&self) -> WatchEvent {
        match (&self.prev, &self.cur) {
            (None, Some(cur)) => WatchEvent::Added {
                entry: KvEntry::clone(cur),
            },
            (Some(prev), Some(cur)) => WatchEvent::Modified {
                entry: KvEntry::clone(cur),
                prev: Arc::clone(prev),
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

    fn checked_charge(&self) -> Option<usize> {
        DELTA_OVERHEAD_BYTES
            .checked_add(self.key().len())?
            .checked_add(self.prev.as_ref().map_or(0, |p| p.value.len()))
    }

    /// Bytes a queued copy of this delta can keep alive once the ring and the
    /// tree no longer share them (F-106 watch-buffer budget): key, both values
    /// and the fixed overhead.
    pub(crate) fn queued_charge(&self) -> usize {
        DELTA_OVERHEAD_BYTES
            .saturating_add(self.key().len())
            .saturating_add(self.prev.as_ref().map_or(0, |p| p.value.len()))
            .saturating_add(self.cur.as_ref().map_or(0, |c| c.value.len()))
    }
}

/// One per-key index entry: the revision touching the key and the offset of the
/// key's *first* delta within that revision's batch (its `prev` is the pre-batch
/// value even when the batch writes the key several times).
type KeyRev = (u64, u32);
const _: () = assert!(core::mem::size_of::<KeyRev>() <= 16);

/// Per-key retained revisions: inline for the overwhelmingly common single-touch
/// key (zero heap allocation, 16 B inline) and boxed `VecDeque` when a key has
/// multiple retained revisions.
#[derive(Debug)]
#[allow(clippy::box_collection)] // Boxing `VecDeque` keeps `KeyRevs` at 16 B inline.
enum KeyRevs {
    One(u64, u32),
    Many(Box<VecDeque<KeyRev>>),
}

const _: () = assert!(core::mem::size_of::<KeyRevs>() == 16);

impl KeyRevs {
    #[inline]
    fn push_if_new_rev(&mut self, rev: u64, off: u32) {
        match self {
            KeyRevs::One(r, o) => {
                if *r != rev {
                    let mut dq = VecDeque::with_capacity(4);
                    dq.push_back((*r, *o));
                    dq.push_back((rev, off));
                    *self = KeyRevs::Many(Box::new(dq));
                }
            }
            KeyRevs::Many(dq) => {
                if dq.back().map(|&(r, _)| r) != Some(rev) {
                    dq.push_back((rev, off));
                }
            }
        }
    }

    /// Pop the front entry when its revision matches `rev`. Returns `true` when
    /// no revisions remain and the caller should remove the key from the map.
    fn pop_front_if_rev(&mut self, rev: u64) -> bool {
        match self {
            KeyRevs::One(r, _) => *r == rev,
            KeyRevs::Many(dq) => {
                if dq.front().map(|&(r, _)| r) == Some(rev) {
                    dq.pop_front();
                }
                let len = dq.len();
                if len == 0 {
                    return true;
                }
                if len == 1 && dq.capacity() > KEY_REVS_SHRINK_MIN_CAP {
                    // Demote back to inline `One` after draining a hot-key burst.
                    if let Some((r, o)) = dq.pop_front() {
                        *self = KeyRevs::One(r, o);
                    }
                } else if dq.capacity() > KEY_REVS_SHRINK_MIN_CAP
                    && dq.capacity() > len.saturating_mul(4)
                {
                    // A surviving key keeps no peak (hot-key burst) capacity.
                    dq.shrink_to_fit();
                }
                false
            }
        }
    }

    #[inline]
    fn first_after(&self, after: u64) -> Option<(u64, usize)> {
        match self {
            KeyRevs::One(r, o) => (*r > after).then_some((*r, *o as usize)),
            KeyRevs::Many(dq) => {
                let idx = dq.partition_point(|&(r, _)| r <= after);
                dq.get(idx).map(|&(r, o)| (r, o as usize))
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        match self {
            KeyRevs::One(_, _) => 1,
            KeyRevs::Many(dq) => dq.len(),
        }
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        match self {
            KeyRevs::One(_, _) => 0,
            KeyRevs::Many(dq) => dq.capacity(),
        }
    }
}

/// Per-key deques with capacity above this (and more than 4x their length) are
/// shrunk after eviction pops.
const KEY_REVS_SHRINK_MIN_CAP: usize = 16;
/// The key index map is shrunk once its capacity exceeds this and 4x its length.
const KEY_INDEX_SHRINK_MIN_CAP: usize = 64;
/// `deltas`/`times` deques are shrunk once capacity exceeds this and 4x their length.
const RING_SHRINK_MIN_CAP: usize = 1024;

/// One revision slot in [`DeltaRing`]: either a single-key [`Delta`] or an atomic
/// multi-key batch committed at the same revision.
#[derive(Debug)]
#[allow(clippy::box_collection)] // Boxing `Vec` keeps `RingEntry` at 16 B inline.
enum RingEntry {
    Single(Arc<Delta>),
    Batch(Box<Vec<Arc<Delta>>>),
}

const _: () = assert!(core::mem::size_of::<RingEntry>() == 16);

fn sum_charges(mut charges: impl Iterator<Item = Option<usize>>) -> Option<usize> {
    charges.try_fold(0usize, |acc, c| acc.checked_add(c?))
}

impl RingEntry {
    fn rev(&self) -> u64 {
        match self {
            RingEntry::Single(d) => d.rev,
            RingEntry::Batch(ds) => ds.first().map_or(0, |d| d.rev),
        }
    }

    fn checked_charge(&self) -> Option<usize> {
        match self {
            RingEntry::Single(d) => d.checked_charge(),
            RingEntry::Batch(ds) => sum_charges(ds.iter().map(|d| d.checked_charge())),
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

/// Two-tier budget of a [`DeltaRing`] (module docs).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RingLimits {
    /// Soft event budget: over it, deltas at least `min_age_ns` old are evicted.
    pub max_events: usize,
    /// Soft byte budget (charged bytes).
    pub max_bytes: usize,
    /// Hard event budget: over it, the oldest deltas go regardless of age.
    pub hard_max_events: usize,
    /// Hard byte budget.
    pub hard_max_bytes: usize,
    /// Minimum age (clock nanoseconds) before the soft budget may evict a delta.
    pub min_age_ns: u64,
}

/// Bounded, dense, revision-indexed delta history.
#[derive(Debug)]
pub struct DeltaRing {
    deltas: VecDeque<RingEntry>,
    /// Commit time of each entry of `deltas` (same order, same length).
    times: VecDeque<u64>,
    /// Retained revisions touching each key (ascending, deduplicated) with the
    /// key's first delta offset in that revision. Exactly the keys of the retained
    /// deltas: bounded by [`Self::len`].
    key_revs: FxHashMap<Bytes, KeyRevs>,
    floor: u64,
    events: usize,
    charged: usize,
    max_events: usize,
    max_bytes: usize,
    hard_max_events: usize,
    hard_max_bytes: usize,
    min_age_ns: u64,
    /// Revisions the hard budget evicted while younger than `min_age_ns`.
    forced: u64,
    /// Charged bytes of history that left the ring (evicted, compacted, or too
    /// large to retain at all; cumulative). F-106: what pinned snapshots may still
    /// keep alive beyond the ring's own budget.
    evicted_bytes: u64,
    /// Most keys ever indexed at once (test introspection of transient growth).
    #[cfg(test)]
    peak_indexed_keys: usize,
}

/// Alias used by the storage track documents.
pub type HistoryRing = DeltaRing;

impl DeltaRing {
    /// Empty single-tier ring whose floor (and head) is `floor`.
    pub fn new(floor: u64, max_events: usize, max_bytes: usize) -> Self {
        Self::with_limits(
            floor,
            RingLimits {
                max_events,
                max_bytes,
                hard_max_events: max_events,
                hard_max_bytes: max_bytes,
                min_age_ns: 0,
            },
        )
    }

    /// Empty two-tier ring whose floor (and head) is `floor` (a hard budget below
    /// the soft one is raised to it).
    pub fn with_limits(floor: u64, l: RingLimits) -> Self {
        let max_events = l.max_events.max(1);
        DeltaRing {
            deltas: VecDeque::new(),
            times: VecDeque::new(),
            key_revs: FxHashMap::default(),
            floor,
            events: 0,
            charged: 0,
            max_events,
            max_bytes: l.max_bytes,
            hard_max_events: l.hard_max_events.max(max_events),
            hard_max_bytes: l.hard_max_bytes.max(l.max_bytes),
            min_age_ns: l.min_age_ns,
            forced: 0,
            evicted_bytes: 0,
            #[cfg(test)]
            peak_indexed_keys: 0,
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

    /// Revisions the hard budget evicted while younger than the minimum age
    /// (cumulative; F-075 overflow metric).
    pub fn forced_evictions(&self) -> u64 {
        self.forced
    }

    /// Charged bytes of history that left the ring (cumulative): evicted over
    /// budget, compacted, or never retained because one entry alone exceeded
    /// the hard budget.
    pub fn evicted_bytes(&self) -> u64 {
        self.evicted_bytes
    }

    fn note_evicted(&mut self, bytes: Option<usize>) {
        let b = bytes.map_or(u64::MAX, |b| u64::try_from(b).unwrap_or(u64::MAX));
        self.evicted_bytes = self.evicted_bytes.saturating_add(b);
    }

    /// Append the delta for revision `head + 1`, evicting (and implicitly compacting)
    /// the oldest history when over budget. Returns the new floor.
    pub fn push(&mut self, delta: Arc<Delta>) -> u64 {
        self.push_at(delta, 0)
    }

    /// [`Self::push`] committed at clock time `now_ns`.
    pub fn push_at(&mut self, delta: Arc<Delta>, now_ns: u64) -> u64 {
        self.push_entry(RingEntry::Single(delta), now_ns)
    }

    /// Append an atomic multi-key batch of deltas all sharing revision `head + 1`,
    /// evicting (and implicitly compacting) the oldest history when over budget.
    /// Returns the new floor.
    pub fn push_batch(&mut self, deltas: Vec<Arc<Delta>>) -> u64 {
        self.push_batch_at(deltas, 0)
    }

    /// [`Self::push_batch`] committed at clock time `now_ns`.
    pub fn push_batch_at(&mut self, mut deltas: Vec<Arc<Delta>>, now_ns: u64) -> u64 {
        if deltas.is_empty() {
            return self.floor;
        }
        if deltas.len() == 1 {
            if let Some(d) = deltas.pop() {
                return self.push_entry(RingEntry::Single(d), now_ns);
            }
        }
        self.push_entry(RingEntry::Batch(Box::new(deltas)), now_ns)
    }

    /// `true` when the oldest retained entry is younger than the minimum age.
    fn front_is_young(&self, now_ns: u64) -> bool {
        self.times
            .front()
            .is_some_and(|&t| now_ns.saturating_sub(t) < self.min_age_ns)
    }

    fn push_entry(&mut self, entry: RingEntry, now_ns: u64) -> u64 {
        debug_assert_eq!(entry.rev(), self.head() + 1, "revisions are dense");
        debug_assert!(
            entry.as_slice().iter().all(|d| d.rev == entry.rev()),
            "all deltas in a batch must share the same revision"
        );
        let rev = entry.rev();
        let len = entry.len();
        let Some(charge) = entry.checked_charge() else {
            self.note_evicted(None);
            self.evict_all_through(rev, now_ns);
            return self.floor;
        };
        // Strict hard budget: a delta/batch that alone exceeds the hard event or byte
        // budget can never be retained. Every older entry would be evicted before it,
        // so drop all history and advance the floor to its revision (floor == head)
        // without ever indexing its keys.
        if len > self.hard_max_events || charge > self.hard_max_bytes || u32::try_from(len).is_err()
        {
            self.note_evicted(Some(charge));
            self.evict_all_through(rev, now_ns);
            return self.floor;
        }
        // Evict oldest entries before adding `charge` and `len` (saturating, so no
        // running total can overflow `usize` even when budgets approach `usize::MAX`):
        // past the hard budget always, past the soft budget only while the oldest
        // entry is at least `min_age_ns` old.
        let mut evicted = false;
        let mut forced_inc = 0u64;
        loop {
            let events = self.events.saturating_add(len);
            let bytes = self.charged.saturating_add(charge);
            let over_hard = events > self.hard_max_events || bytes > self.hard_max_bytes;
            let over_soft = events > self.max_events || bytes > self.max_bytes;
            if self.deltas.is_empty() || !(over_hard || over_soft) {
                break;
            }
            let young = self.front_is_young(now_ns);
            if young && !over_hard {
                break;
            }
            forced_inc = forced_inc.saturating_add(u64::from(young));
            self.evict_front();
            evicted = true;
        }
        if forced_inc > 0 {
            self.forced = self.forced.saturating_add(forced_inc);
        }
        if evicted {
            self.shrink_after_evict();
        }
        self.charged += charge;
        self.events += len;
        for (i, d) in entry.as_slice().iter().enumerate() {
            let Ok(off) = u32::try_from(i) else {
                continue;
            };
            // A key written several times in one batch is indexed once, at its
            // first offset (whose `prev` is the pre-batch value).
            match self.key_revs.entry(d.key().clone()) {
                Entry::Occupied(mut occ) => occ.get_mut().push_if_new_rev(d.rev, off),
                Entry::Vacant(vac) => {
                    vac.insert(KeyRevs::One(d.rev, off));
                }
            }
        }
        #[cfg(test)]
        {
            self.peak_indexed_keys = self.peak_indexed_keys.max(self.key_revs.len());
        }
        self.deltas.push_back(entry);
        self.times.push_back(now_ns);
        self.floor
    }

    /// Drop all retained history (releasing index memory) and set the floor to `rev`
    /// (an over-budget entry at `now_ns`: young history it drops is forced).
    #[cold]
    #[inline(never)]
    fn evict_all_through(&mut self, rev: u64, now_ns: u64) {
        let min_age = self.min_age_ns;
        let young = self
            .times
            .iter()
            .filter(|&&t| now_ns.saturating_sub(t) < min_age)
            .count();
        self.forced = self
            .forced
            .saturating_add(u64::try_from(young).unwrap_or(u64::MAX))
            .saturating_add(u64::from(min_age > 0));
        self.note_evicted(Some(self.charged));
        self.deltas.clear();
        self.deltas.shrink_to(64);
        self.times.clear();
        self.times.shrink_to(64);
        self.key_revs = FxHashMap::default();
        self.events = 0;
        self.charged = 0;
        self.floor = rev;
    }

    /// Release excess ring and key-index memory once eviction/compaction left them
    /// mostly empty.
    fn shrink_after_evict(&mut self) {
        let d_len = self.deltas.len();
        if d_len == 0 {
            if self.deltas.capacity() > 64 {
                self.deltas.shrink_to(64);
            }
            if self.times.capacity() > 64 {
                self.times.shrink_to(64);
            }
        } else {
            let target = d_len.saturating_mul(2).max(64);
            if self.deltas.capacity() > RING_SHRINK_MIN_CAP
                && self.deltas.capacity() > d_len.saturating_mul(4)
            {
                self.deltas.shrink_to(target);
            }
            if self.times.capacity() > RING_SHRINK_MIN_CAP
                && self.times.capacity() > d_len.saturating_mul(4)
            {
                self.times.shrink_to(target);
            }
        }
        let (len, cap) = (self.key_revs.len(), self.key_revs.capacity());
        if len == 0 {
            if cap > 0 {
                self.key_revs = FxHashMap::default();
            }
        } else if cap > KEY_INDEX_SHRINK_MIN_CAP && cap > len.saturating_mul(4) {
            self.key_revs.shrink_to_fit();
        }
    }

    fn evict_front(&mut self) {
        if let Some(entry) = self.deltas.pop_front() {
            self.times.pop_front();
            let charge = entry.checked_charge().unwrap_or(0);
            self.note_evicted(Some(charge));
            self.charged -= charge;
            self.events -= entry.len();
            let rev = entry.rev();
            for d in entry.as_slice() {
                if let Entry::Occupied(mut occ) = self.key_revs.entry(d.key().clone()) {
                    if occ.get_mut().pop_front_if_rev(rev) {
                        occ.remove();
                    }
                }
            }
            self.floor = rev;
        }
    }

    /// Drop all history `<= rev` (clamped to the head). Returns the new floor.
    pub fn compact(&mut self, rev: u64) -> u64 {
        let rev = rev.min(self.head());
        while self.floor < rev {
            self.evict_front();
        }
        self.shrink_after_evict();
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

    /// The earliest retained delta for `key` committed after `after` (its `prev` is
    /// the value of `key` as of `after`), or `None` when no retained revision in
    /// `(after, head]` touched `key`, plus the number of deltas examined.
    ///
    /// `O(1)` for a key with no retained history (one hash miss, zero deltas
    /// examined), otherwise `O(log k)` over the `k` retained revisions touching
    /// `key` plus one direct access to the key's first delta in that revision
    /// (exactly one delta examined): never a scan of unrelated keys' deltas, even
    /// inside a large multi-key batch.
    pub fn first_change_after(&self, key: &[u8], after: u64) -> (Option<&Arc<Delta>>, u64) {
        let Some(revs) = self.key_revs.get(key) else {
            return (None, 0);
        };
        let Some((rev, first)) = revs.first_after(after) else {
            return (None, 0);
        };
        let Some(batch) = self.get_rev(rev) else {
            return (None, 0);
        };
        match batch.get(first) {
            Some(d) if d.key().as_ref() == key => (Some(d), 1),
            _ => {
                debug_assert!(
                    false,
                    "key_revs offset must point to key's first delta in batch"
                );
                (None, 0)
            }
        }
    }

    /// Distinct keys in the per-key revision index (test / stats introspection).
    pub fn indexed_keys(&self) -> usize {
        self.key_revs.len()
    }

    /// Fail with `410 Gone` if `rev` is below the floor.
    pub fn check(&self, rev: u64) -> Result<(), StoreError> {
        if rev < self.floor {
            Err(err_compacted(rev, self.floor))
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
            prev: (prev_len > 0).then(|| entry(prev_len)),
            cur: Some(entry(1)),
        })
    }

    const SEC: u64 = 1_000_000_000;

    fn two_tier(min_age_ns: u64) -> DeltaRing {
        DeltaRing::with_limits(
            0,
            RingLimits {
                max_events: 4,
                max_bytes: usize::MAX,
                hard_max_events: 8,
                hard_max_bytes: usize::MAX,
                min_age_ns,
            },
        )
    }

    /// F-075: over the soft budget only deltas at least `min_age_ns` old are
    /// evicted; the floor never passes a younger revision below the hard budget.
    #[test]
    fn soft_budget_keeps_young_history() {
        let mut r = two_tier(75 * SEC);
        for rev in 1..=8 {
            assert_eq!(r.push_at(d(rev, 1), rev * SEC), 0, "young: no eviction");
        }
        assert_eq!((r.len(), r.forced_evictions()), (8, 0));
        // Revisions 1..=5 are now >= 75 s old: the soft budget trims back to 4 events.
        assert_eq!(r.push_at(d(9, 1), 80 * SEC), 5);
        assert_eq!((r.len(), r.floor(), r.forced_evictions()), (4, 5, 0));
        assert!(r.check(5).is_ok() && r.check(4).is_err());
    }

    /// F-075: the hard budget bounds memory regardless of age and counts every
    /// revision it evicts while still young.
    #[test]
    fn hard_budget_forces_and_counts_young_evictions() {
        let mut r = two_tier(75 * SEC);
        for rev in 1..=8 {
            r.push_at(d(rev, 1), SEC);
        }
        assert_eq!(r.push_at(d(9, 1), 2 * SEC), 1);
        assert_eq!(r.push_at(d(10, 1), 2 * SEC), 2);
        assert_eq!((r.len(), r.forced_evictions()), (8, 2));
        // `min_age_ns = 0` is the single-tier ring: nothing is ever "forced".
        let mut z = two_tier(0);
        for rev in 1..=10 {
            z.push_at(d(rev, 1), SEC);
        }
        assert_eq!((z.len(), z.floor(), z.forced_evictions()), (4, 6, 0));
    }

    /// An entry over the hard byte budget is never retained; the young history it
    /// displaces is counted.
    #[test]
    fn oversized_entry_drops_young_history_counted() {
        let mut r = DeltaRing::with_limits(
            0,
            RingLimits {
                max_events: 100,
                max_bytes: 2 * DELTA_OVERHEAD_BYTES + 200,
                hard_max_events: 100,
                hard_max_bytes: 4 * DELTA_OVERHEAD_BYTES + 400,
                min_age_ns: 75 * SEC,
            },
        );
        r.push_at(d(1, 100), SEC);
        r.push_at(d(2, 100), SEC);
        r.push_at(d(3, 100), SEC);
        assert_eq!((r.len(), r.forced_evictions()), (3, 0), "young, under hard");
        assert_eq!(r.push_at(d(4, 10_000), SEC), 4);
        assert_eq!((r.len(), r.forced_evictions()), (0, 4));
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

    fn kd(rev: u64, key: &'static [u8]) -> Arc<Delta> {
        Arc::new(Delta {
            rev,
            prev: None,
            cur: Some(Arc::new(KvEntry {
                key: Bytes::from_static(key),
                value: Bytes::new(),
                create_rev: Revision(rev),
                mod_rev: Revision(rev),
                version: 1,
            })),
        })
    }

    #[test]
    fn key_index_tracks_retained_history_exactly() {
        let mut r = DeltaRing::new(0, 4, usize::MAX);
        r.push(kd(1, b"a"));
        // One batch touching `a` twice and `b` once indexes `a` once.
        r.push_batch(vec![kd(2, b"a"), kd(2, b"b"), kd(2, b"a")]);
        assert_eq!(r.indexed_keys(), 2);
        assert_eq!(r.first_change_after(b"a", 0).0.map(|d| d.rev), Some(1));
        assert_eq!(r.first_change_after(b"a", 1).0.map(|d| d.rev), Some(2));
        assert_eq!(r.first_change_after(b"a", 2).1, 0);
        assert!(r.first_change_after(b"a", 2).0.is_none());
        assert_eq!(r.first_change_after(b"zz", 0).1, 0);
        // Budget eviction (4 events) drops rev 1 and its index entry.
        r.push(kd(3, b"c"));
        assert_eq!(r.floor(), 1);
        assert_eq!(r.first_change_after(b"a", 0).0.map(|d| d.rev), Some(2));
        r.compact(3);
        assert_eq!(r.indexed_keys(), 0, "index never outlives the ring");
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

    fn kv(key: &Bytes, value: Bytes, rev: u64) -> Arc<KvEntry> {
        Arc::new(KvEntry {
            key: key.clone(),
            value,
            create_rev: Revision(1),
            mod_rev: Revision(rev),
            version: 1,
        })
    }

    fn put_delta(rev: u64, key: &Bytes, prev: Option<Arc<KvEntry>>, cur: Bytes) -> Arc<Delta> {
        Arc::new(Delta {
            rev,
            prev,
            cur: Some(kv(key, cur, rev)),
        })
    }

    fn keys(n: usize) -> Vec<Bytes> {
        (0..n)
            .map(|i| Bytes::from(format!("/registry/k/{i:05}")))
            .collect()
    }

    /// R5 P1-1: a historical read of a key in a 1,024-key batch jumps straight to
    /// the key's first delta in that batch (1 examined per key, not 524,800 total),
    /// and a key written twice in the batch still reads its pre-batch value.
    #[test]
    fn intra_batch_lookup_is_o1_via_first_delta_offset() {
        const N: usize = 1024;
        const REPEATED: usize = 500;
        let ks = keys(N);
        let mut r = DeltaRing::new(0, usize::MAX, usize::MAX);
        let v1: Vec<Arc<KvEntry>> = ks
            .iter()
            .enumerate()
            .map(|(i, k)| kv(k, Bytes::from(format!("v1-{i}")), 1))
            .collect();
        r.push_batch(
            ks.iter()
                .zip(&v1)
                .map(|(k, v)| put_delta(1, k, None, v.value.clone()))
                .collect(),
        );
        let mut batch: Vec<Arc<Delta>> = ks
            .iter()
            .zip(&v1)
            .map(|(k, v)| put_delta(2, k, Some(Arc::clone(v)), Bytes::from_static(b"v2")))
            .collect();
        // The repeated write's `prev` is the in-batch value, not the pre-batch one.
        let rk = ks.get(REPEATED).unwrap();
        let in_batch = batch.get(REPEATED).unwrap().cur.clone();
        batch.push(put_delta(2, rk, in_batch, Bytes::from_static(b"v3")));
        r.push_batch(batch);
        assert_eq!(r.indexed_keys(), N);

        let mut examined = 0;
        for (k, v) in ks.iter().zip(&v1) {
            let (change, n) = r.first_change_after(k, 1);
            examined += n;
            let prev = change.and_then(|d| d.prev.as_ref()).unwrap();
            assert_eq!(prev.value, v.value, "pre-batch value of {k:?}");
        }
        assert_eq!(examined, N as u64, "exactly one delta examined per key");
    }

    /// R5 P1-2: a batch that cannot fit the ring at all is never indexed, and the
    /// key index releases its buckets once eviction empties (or mostly empties) it.
    #[test]
    fn oversized_batch_never_grows_the_key_index() {
        const N: usize = 65_536;
        let ks = keys(N);
        let mut r = DeltaRing::new(0, 1, 1024);
        r.push(put_delta(1, ks.first().unwrap(), None, Bytes::new()));
        assert_eq!(r.indexed_keys(), 1);
        let created: Vec<Arc<Delta>> = ks
            .iter()
            .map(|k| put_delta(2, k, None, Bytes::from_static(b"v")))
            .collect();
        assert_eq!(r.push_batch(created.clone()), 2);
        let deleted: Vec<Arc<Delta>> = created
            .iter()
            .map(|d| {
                Arc::new(Delta {
                    rev: 3,
                    prev: d.cur.clone(),
                    cur: None,
                })
            })
            .collect();
        assert_eq!(r.push_batch(deleted), 3);
        assert!(r.is_empty());
        assert_eq!(
            (r.floor(), r.head(), r.len(), r.charged_bytes()),
            (3, 3, 0, 0)
        );
        assert_eq!(r.indexed_keys(), 0);
        assert_eq!(
            r.peak_indexed_keys, 1,
            "oversized batches are never indexed"
        );
        assert!(
            r.key_revs.capacity() <= KEY_INDEX_SHRINK_MIN_CAP,
            "stale key-index capacity {}",
            r.key_revs.capacity()
        );
        // Dense indexing continues.
        r.push(put_delta(4, ks.first().unwrap(), None, Bytes::new()));
        assert_eq!((r.floor(), r.head(), r.indexed_keys()), (3, 4, 1));

        // A batch that fits is indexed, and evicting it shrinks the index map.
        let mut big = DeltaRing::new(1, N, usize::MAX);
        big.push_batch(created);
        assert_eq!(big.indexed_keys(), N);
        big.push(put_delta(3, ks.first().unwrap(), None, Bytes::new()));
        assert_eq!((big.floor(), big.indexed_keys()), (2, 1));
        assert!(
            big.key_revs.capacity() <= KEY_INDEX_SHRINK_MIN_CAP,
            "stale key-index capacity {}",
            big.key_revs.capacity()
        );
    }

    /// R5 P1-3: rotating a hot key through 512 keys (512 updates each, then an
    /// all-key batch) and partially compacting leaves no peak deque capacity on
    /// the surviving keys.
    #[test]
    fn partial_compaction_shrinks_surviving_key_deques() {
        const K: usize = 512;
        const UPDATES: usize = 512;
        let ks = keys(K);
        let mut r = DeltaRing::new(0, usize::MAX, 200 * 1024);
        let mut rev = 0;
        for hot in &ks {
            for _ in 0..UPDATES {
                rev += 1;
                r.push(put_delta(rev, hot, None, Bytes::new()));
            }
            rev += 1;
            r.push_batch(
                ks.iter()
                    .map(|k| put_delta(rev, k, None, Bytes::new()))
                    .collect(),
            );
        }
        assert_eq!(r.head(), rev);
        r.compact(rev - 1);
        assert_eq!(r.indexed_keys(), K);
        assert!(r.key_revs.values().all(|revs| revs.len() == 1));
        let retained: usize = r.key_revs.values().map(KeyRevs::capacity).sum();
        assert!(
            retained <= K * KEY_REVS_SHRINK_MIN_CAP,
            "retained deque capacity {retained} across {K} keys"
        );
    }

    /// R6 P1-2: batch byte-charge summation detects `usize` overflow instead of
    /// wrapping past a small byte budget, and pre-eviction prevents
    /// `self.charged + charge` overflow when approaching `usize::MAX`.
    #[test]
    fn checked_charge_overflow_and_pre_eviction_avoid_wrap() {
        assert_eq!(sum_charges([Some(10), Some(20)].into_iter()), Some(30));
        assert_eq!(
            sum_charges([Some(usize::MAX - 10), Some(11)].into_iter()),
            None
        );
        assert_eq!(sum_charges([Some(10), None, Some(20)].into_iter()), None);

        // 4,096 deltas sharing one 1 MiB `prev` entry (4 GiB + 397,312 B logical
        // charge; wraps past 2 MiB on 32-bit without checked accumulation).
        let shared_prev = kv(
            &Bytes::from_static(b"k"),
            Bytes::from(vec![b'x'; 1024 * 1024]),
            1,
        );
        let mut r = DeltaRing::new(0, 10_000, 2 * 1024 * 1024);
        r.push(put_delta(
            1,
            &Bytes::from_static(b"seed"),
            None,
            Bytes::new(),
        ));
        assert_eq!(r.indexed_keys(), 1);
        let huge_batch: Vec<Arc<Delta>> = (0..4096)
            .map(|_| {
                Arc::new(Delta {
                    rev: 2,
                    prev: Some(Arc::clone(&shared_prev)),
                    cur: None,
                })
            })
            .collect();
        assert_eq!(r.push_batch(huge_batch), 2);
        assert!(r.is_empty());
        assert_eq!((r.floor(), r.head(), r.charged_bytes()), (2, 2, 0));
        assert_eq!(r.peak_indexed_keys, 1, "oversized batch is never indexed");

        // Pre-eviction before adding charge ensures `self.charged + charge` never
        // exceeds `max_bytes` (so it cannot overflow `usize` even at `usize::MAX`)
        // and drops old keys before indexing the new entry.
        let small = put_delta(2, &Bytes::from_static(b"b"), None, Bytes::new());
        let small_charge = small.checked_charge().unwrap();
        let mut exact = DeltaRing::new(0, 10, small_charge);
        exact.push(put_delta(1, &Bytes::from_static(b"a"), None, Bytes::new()));
        assert_eq!(exact.charged_bytes(), small_charge);
        assert_eq!(exact.push(small), 1);
        assert_eq!(
            (exact.floor(), exact.head(), exact.charged_bytes()),
            (1, 2, small_charge)
        );
        assert_eq!(
            exact.peak_indexed_keys, 1,
            "old key evicted before new key indexed"
        );
    }

    /// Crate-perf item 14: materializing a `Modified` event per watcher shares
    /// the delta's `prev` (one refcount bump: no allocation, no copy).
    #[test]
    fn modified_event_shares_the_delta_prev() {
        let delta = d(2, 8);
        let prev = delta.prev.as_ref().unwrap();
        let before = Arc::strong_count(prev);
        match delta.to_event() {
            WatchEvent::Modified {
                entry,
                prev: shared,
            } => {
                assert!(Arc::ptr_eq(&shared, prev));
                assert_eq!(Arc::strong_count(prev), before + 1);
                assert_eq!(&entry, &**delta.cur.as_ref().unwrap());
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(Arc::strong_count(prev), before);
    }

    #[test]
    fn key_revs_one_to_many_and_soft_evict_shrinks_ring_deques() {
        assert!(core::mem::size_of::<Delta>() <= 24);
        assert_eq!(core::mem::size_of::<RingEntry>(), 16);
        assert_eq!(core::mem::size_of::<KeyRevs>(), 16);

        let mut r = DeltaRing::with_limits(
            0,
            RingLimits {
                max_events: 100,
                max_bytes: usize::MAX,
                hard_max_events: 4_096,
                hard_max_bytes: usize::MAX,
                min_age_ns: 75 * SEC,
            },
        );
        // Push 2,500 young single-touch keys so `deltas`/`times` grow past RING_SHRINK_MIN_CAP.
        for rev in 1..=2_500u64 {
            let k = Bytes::from(format!("/k/{rev:05}"));
            r.push_at(put_delta(rev, &k, None, Bytes::new()), SEC);
        }
        assert!(r.deltas.capacity() >= 2_500);
        assert!(r.times.capacity() >= 2_500);
        // Single-touch keys stay inline in `KeyRevs::One` with 0 heap deque capacity.
        assert!(matches!(
            r.key_revs.get(b"/k/00001".as_slice()),
            Some(KeyRevs::One(1, 0))
        ));
        assert_eq!(r.key_revs.values().map(KeyRevs::capacity).sum::<usize>(), 0);

        // Touching `/k/02500` a second time promotes it from `One` -> `Many` while still young.
        let hot = Bytes::from_static(b"/k/02500");
        r.push_at(put_delta(2_501, &hot, None, Bytes::new()), 2 * SEC);
        assert!(matches!(
            r.key_revs.get(hot.as_ref()),
            Some(KeyRevs::Many(_))
        ));
        assert_eq!(r.first_change_after(&hot, 0).0.map(|d| d.rev), Some(2_500));
        assert_eq!(
            r.first_change_after(&hot, 2_500).0.map(|d| d.rev),
            Some(2_501)
        );

        // Once old (>= 75 s), a single push triggers soft-budget age eviction down to 100
        // events and shrinks `deltas` and `times` back from >= 2,500 capacity.
        let peak_d_cap = r.deltas.capacity();
        let peak_t_cap = r.times.capacity();
        let tail_key = Bytes::from_static(b"/k/final");
        r.push_at(put_delta(2_502, &tail_key, None, Bytes::new()), 100 * SEC);
        assert_eq!(r.len(), 100);
        assert!(
            r.deltas.capacity() < peak_d_cap / 2,
            "deltas capacity should shrink after soft-budget age eviction: peak={peak_d_cap}, now={}",
            r.deltas.capacity()
        );
        assert!(
            r.times.capacity() < peak_t_cap / 2,
            "times capacity should shrink after soft-budget age eviction: peak={peak_t_cap}, now={}",
            r.times.capacity()
        );
    }
}
