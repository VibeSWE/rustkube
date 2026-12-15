//! Chunked copy-on-write namespace bucket.
//!
//! Every published snapshot shares the writer's namespace buckets through an
//! `Arc`, so the first write after a publish (i.e. every watch event) must
//! copy whatever the bucket `Arc` points at. With one `BTreeMap` per
//! namespace that copy is O(objects in the namespace) per event.
//!
//! [`ChunkedBucket`] keeps the namespace's `(name, object)` entries sorted by
//! name in `Arc`'d chunks of at most [`CHUNK_MAX`] entries. A write clones the
//! chunk spine (one pointer per chunk) and the single chunk that holds the
//! key; every other chunk stays shared with older snapshots, which therefore
//! never observe the write. Iteration yields entries in ascending UTF-8 name
//! order, exactly like the `BTreeMap<Arc<str>, Arc<T>>` it replaces.

use core::any::Any;
use std::sync::Arc;

/// Type-erased cached object handle shared across snapshots and buckets.
pub(crate) type ErasedObj = Arc<dyn Any + Send + Sync>;

/// Maximum number of entries per chunk. A full chunk is split in two halves
/// (or, for an append past the last key, a fresh chunk is opened), so the
/// work per write stays O(`CHUNK_MAX`) plus one pointer per chunk.
pub(crate) const CHUNK_MAX: usize = 64;

/// Size of the head half when a full chunk splits.
const SPLIT_AT: usize = CHUNK_MAX / 2;

/// A chunk shrunk below this length after a removal is merged into a
/// neighbour when the merged chunk still fits in [`CHUNK_MAX`].
const MERGE_BELOW: usize = CHUNK_MAX / 4;

type Entry<T> = (Arc<str>, Arc<T>);
type Chunk<T> = Vec<Entry<T>>;

/// Sorted `name -> Arc<T>` map for one namespace, stored as `Arc`'d sorted
/// chunks so a single write copies O(`CHUNK_MAX`) entries instead of the
/// whole namespace.
///
/// Invariants: every chunk is non-empty and holds at most [`CHUNK_MAX`]
/// entries, names are strictly ascending across the concatenation of all
/// chunks, and `len` equals the total number of entries.
pub(crate) struct ChunkedBucket<T: ?Sized> {
    chunks: Vec<Arc<Chunk<T>>>,
    len: usize,
}

const _: () = assert!(core::mem::size_of::<ChunkedBucket<()>>() <= 32);

impl<T: ?Sized> Default for ChunkedBucket<T> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }
}

impl<T: ?Sized> Clone for ChunkedBucket<T> {
    /// Clones the chunk spine only; every chunk stays shared.
    fn clone(&self) -> Self {
        Self {
            chunks: self.chunks.clone(),
            len: self.len,
        }
    }
}

/// Binary search for `name` inside one sorted chunk.
#[inline]
fn search<T: ?Sized>(chunk: &[Entry<T>], name: &str) -> Result<usize, usize> {
    chunk.binary_search_by(|entry| (*entry.0).cmp(name))
}

/// Uniquely owned access to the chunk in `slot`. When an older snapshot
/// still shares the chunk it is copied first (with `extra` spare capacity),
/// so the shared original is never mutated.
fn chunk_mut<T: ?Sized>(slot: &mut Arc<Chunk<T>>, extra: usize) -> &mut Chunk<T> {
    if Arc::get_mut(slot).is_none() {
        let mut owned = Vec::with_capacity(slot.len().saturating_add(extra));
        owned.extend_from_slice(slot.as_slice());
        *slot = Arc::new(owned);
    }
    Arc::make_mut(slot)
}

impl<T: ?Sized> ChunkedBucket<T> {
    /// Index of the first chunk whose last name is `>= name`
    /// (`chunks.len()` when `name` sorts after every stored name).
    #[inline]
    fn chunk_for(&self, name: &str) -> usize {
        self.chunks
            .partition_point(|chunk| chunk.last().is_some_and(|last| &*last.0 < name))
    }

    /// Number of entries.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// `true` when the bucket holds no entries.
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Looks up `name`, returning the stored key handle and object.
    pub(crate) fn get_key_value(&self, name: &str) -> Option<(&Arc<str>, &Arc<T>)> {
        let chunk = self.chunks.get(self.chunk_for(name))?;
        let entry = chunk.get(search(chunk, name).ok()?)?;
        Some((&entry.0, &entry.1))
    }

    /// Looks up the object stored under `name`.
    #[inline]
    pub(crate) fn get(&self, name: &str) -> Option<&Arc<T>> {
        self.get_key_value(name).map(|(_, obj)| obj)
    }

    /// `true` when `name` is present.
    #[inline]
    pub(crate) fn contains_key(&self, name: &str) -> bool {
        self.get_key_value(name).is_some()
    }

    /// All entries in ascending UTF-8 name order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&Arc<str>, &Arc<T>)> {
        self.chunks
            .iter()
            .flat_map(|chunk| chunk.iter().map(|entry| (&entry.0, &entry.1)))
    }

    /// All names in ascending UTF-8 order.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &Arc<str>> {
        self.chunks
            .iter()
            .flat_map(|chunk| chunk.iter().map(|entry| &entry.0))
    }

    /// All objects in ascending UTF-8 name order.
    pub(crate) fn values(&self) -> impl Iterator<Item = &Arc<T>> {
        self.chunks
            .iter()
            .flat_map(|chunk| chunk.iter().map(|entry| &entry.1))
    }

    /// Mutably visits all `(name, obj)` entries in ascending UTF-8 name order.
    ///
    /// Intended for uniquely-owned buckets (e.g. freshly staged relists); uses
    /// `Arc::make_mut` so shared snapshots remain immutable.
    pub(crate) fn for_each_mut(&mut self, mut f: impl FnMut(&Arc<str>, &mut Arc<T>)) {
        for chunk in &mut self.chunks {
            for entry in Arc::make_mut(chunk) {
                f(&entry.0, &mut entry.1);
            }
        }
    }

    /// Consumes the bucket, yielding `(name, obj)` entries in ascending UTF-8
    /// name order without cloning chunks when uniquely owned.
    pub(crate) fn into_entries(self) -> impl Iterator<Item = (Arc<str>, Arc<T>)> {
        self.chunks
            .into_iter()
            .flat_map(|chunk| Arc::unwrap_or_clone(chunk).into_iter())
    }

    /// Looks up the mutable value slot stored under `name`, cloning only the
    /// single chunk holding `name` when shared with older snapshots.
    pub(crate) fn get_mut(&mut self, name: &str) -> Option<&mut Arc<T>> {
        let idx = self.chunk_for(name);
        let pos = search(self.chunks.get(idx)?, name).ok()?;
        let entry = chunk_mut(self.chunks.get_mut(idx)?, 0).get_mut(pos)?;
        Some(&mut entry.1)
    }

    /// Looks up `name` or inserts `default()`, returning the interned key
    /// handle and a mutable reference to its value slot.
    pub(crate) fn get_or_insert_with(
        &mut self,
        name: &str,
        default: impl FnOnce() -> Arc<T>,
    ) -> Option<(Arc<str>, &mut Arc<T>)> {
        let Some(last) = self.chunks.len().checked_sub(1) else {
            let key: Arc<str> = Arc::from(name);
            self.chunks
                .push(Arc::new(vec![(Arc::clone(&key), default())]));
            self.len = 1;
            let entry = chunk_mut(self.chunks.get_mut(0)?, 0).get_mut(0)?;
            return Some((key, &mut entry.1));
        };
        let idx = self.chunk_for(name).min(last);
        let chunk = self.chunks.get(idx)?;
        match search(chunk, name) {
            Ok(pos) => {
                let entry = chunk_mut(self.chunks.get_mut(idx)?, 0).get_mut(pos)?;
                Some((Arc::clone(&entry.0), &mut entry.1))
            }
            Err(pos) => {
                let at_end = idx == last && pos == chunk.len();
                let key: Arc<str> = Arc::from(name);
                let (new_idx, new_pos) =
                    self.insert_new(idx, pos, at_end, (Arc::clone(&key), default()))?;
                let entry = chunk_mut(self.chunks.get_mut(new_idx)?, 0).get_mut(new_pos)?;
                Some((key, &mut entry.1))
            }
        }
    }

    /// Inserts or replaces `name -> obj`, returning the replaced object.
    ///
    /// Like `BTreeMap::insert`, replacing an existing entry keeps the stored
    /// key handle. Only the chunk that holds `name` is copied when shared.
    pub(crate) fn insert(&mut self, name: Arc<str>, obj: Arc<T>) -> Option<Arc<T>> {
        let Some(last) = self.chunks.len().checked_sub(1) else {
            self.chunks.push(Arc::new(vec![(name, obj)]));
            self.len = 1;
            return None;
        };
        let idx = self.chunk_for(&name).min(last);
        let chunk = self.chunks.get(idx)?;
        match search(chunk, &name) {
            Ok(pos) => {
                let entry = chunk_mut(self.chunks.get_mut(idx)?, 0).get_mut(pos)?;
                Some(core::mem::replace(&mut entry.1, obj))
            }
            Err(pos) => {
                let at_end = idx == last && pos == chunk.len();
                let _ = self.insert_new(idx, pos, at_end, (name, obj));
                None
            }
        }
    }

    /// Places a new entry at `pos` of chunk `idx` (`at_end`: past the last
    /// stored name), splitting the chunk when it is full. Returns the
    /// `(chunk_idx, entry_pos)` where `entry` was placed.
    fn insert_new(
        &mut self,
        idx: usize,
        pos: usize,
        at_end: bool,
        entry: Entry<T>,
    ) -> Option<(usize, usize)> {
        let slot = self.chunks.get_mut(idx)?;
        let placed = if slot.len() < CHUNK_MAX {
            chunk_mut(slot, 1).insert(pos, entry);
            (idx, pos)
        } else if at_end {
            // Append past the last name (e.g. a sorted relist build): open a
            // fresh chunk so the full one is neither split nor copied.
            let mut fresh = Vec::with_capacity(CHUNK_MAX);
            fresh.push(entry);
            self.chunks.push(Arc::new(fresh));
            (self.chunks.len().saturating_sub(1), 0)
        } else {
            let head = chunk_mut(slot, 0);
            let mut tail = head.split_off(SPLIT_AT);
            let placed = if pos <= SPLIT_AT {
                head.insert(pos, entry);
                (idx, pos)
            } else {
                let tail_pos = pos.saturating_sub(SPLIT_AT);
                tail.insert(tail_pos, entry);
                (idx.saturating_add(1), tail_pos)
            };
            self.chunks.insert(idx.saturating_add(1), Arc::new(tail));
            placed
        };
        self.len = self.len.saturating_add(1);
        Some(placed)
    }

    /// Removes `name`, returning its object. Only the chunk that held
    /// `name` (plus at most one neighbour it merges with) is copied when
    /// shared.
    pub(crate) fn remove(&mut self, name: &str) -> Option<Arc<T>> {
        let idx = self.chunk_for(name);
        let pos = search(self.chunks.get(idx)?, name).ok()?;
        let chunk = chunk_mut(self.chunks.get_mut(idx)?, 0);
        let (_, old) = chunk.remove(pos);
        let remaining = chunk.len();
        self.len = self.len.saturating_sub(1);
        if remaining == 0 {
            drop(self.chunks.remove(idx));
        } else if remaining < MERGE_BELOW {
            self.merge_small(idx);
        }
        Some(old)
    }

    /// Merges the undersized chunk at `idx` with its next (preferred) or
    /// previous neighbour when the result fits in [`CHUNK_MAX`].
    fn merge_small(&mut self, idx: usize) {
        let Some(chunk) = self.chunks.get(idx) else {
            return;
        };
        let len = chunk.len();
        let fits = |chunk: &Arc<Chunk<T>>| chunk.len().saturating_add(len) <= CHUNK_MAX;
        if self.chunks.get(idx.saturating_add(1)).is_some_and(fits) {
            self.absorb_next(idx);
            return;
        }
        let Some(prev) = idx.checked_sub(1) else {
            return;
        };
        if self.chunks.get(prev).is_some_and(fits) {
            self.absorb_next(prev);
        }
    }

    /// Appends every entry of chunk `left + 1` to chunk `left` and drops the
    /// emptied chunk from the spine.
    fn absorb_next(&mut self, left: usize) {
        let right = left.saturating_add(1);
        if right >= self.chunks.len() {
            return;
        }
        let moved = Arc::unwrap_or_clone(self.chunks.remove(right));
        if let Some(slot) = self.chunks.get_mut(left) {
            chunk_mut(slot, moved.len()).extend(moved);
        }
    }
}

type SetChunk<K> = Vec<K>;

/// Sorted copy-on-write set of `K` stored as `Arc`'d sorted chunks of at most
/// [`CHUNK_MAX`] items so updates to a shared secondary index bucket copy
/// O(`CHUNK_MAX`) keys instead of cloning a full `BTreeSet`.
pub(crate) struct ChunkedSet<K> {
    chunks: Vec<Arc<SetChunk<K>>>,
    len: usize,
}

const _: () = assert!(core::mem::size_of::<ChunkedSet<()>>() <= 32);

impl<K> Default for ChunkedSet<K> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }
}

impl<K> Clone for ChunkedSet<K> {
    /// Clones the chunk spine only; every chunk stays shared.
    fn clone(&self) -> Self {
        Self {
            chunks: self.chunks.clone(),
            len: self.len,
        }
    }
}

fn set_chunk_mut<K: Clone>(slot: &mut Arc<SetChunk<K>>, extra: usize) -> &mut SetChunk<K> {
    if Arc::get_mut(slot).is_none() {
        let mut owned = Vec::with_capacity(slot.len().saturating_add(extra));
        owned.extend_from_slice(slot.as_slice());
        *slot = Arc::new(owned);
    }
    Arc::make_mut(slot)
}

impl<K: Ord + Clone> ChunkedSet<K> {
    #[inline]
    fn chunk_for(&self, key: &K) -> usize {
        self.chunks
            .partition_point(|chunk| chunk.last().is_some_and(|last| last < key))
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &K> {
        self.chunks.iter().flat_map(|chunk| chunk.iter())
    }

    pub(crate) fn insert(&mut self, key: K) -> bool {
        let Some(last) = self.chunks.len().checked_sub(1) else {
            self.chunks.push(Arc::new(vec![key]));
            self.len = 1;
            return true;
        };
        let idx = self.chunk_for(&key).min(last);
        let Some(chunk) = self.chunks.get(idx) else {
            return false;
        };
        match chunk.binary_search(&key) {
            Ok(_) => false,
            Err(pos) => {
                let at_end = idx == last && pos == chunk.len();
                let Some(slot) = self.chunks.get_mut(idx) else {
                    return false;
                };
                if slot.len() < CHUNK_MAX {
                    set_chunk_mut(slot, 1).insert(pos, key);
                } else if at_end {
                    let mut fresh = Vec::with_capacity(CHUNK_MAX);
                    fresh.push(key);
                    self.chunks.push(Arc::new(fresh));
                } else {
                    let head = set_chunk_mut(slot, 0);
                    let mut tail = head.split_off(SPLIT_AT);
                    if pos <= SPLIT_AT {
                        head.insert(pos, key);
                    } else {
                        tail.insert(pos.saturating_sub(SPLIT_AT), key);
                    }
                    self.chunks.insert(idx.saturating_add(1), Arc::new(tail));
                }
                self.len = self.len.saturating_add(1);
                true
            }
        }
    }

    pub(crate) fn remove(&mut self, key: &K) -> bool {
        let idx = self.chunk_for(key);
        let Some(pos) = self.chunks.get(idx).and_then(|c| c.binary_search(key).ok()) else {
            return false;
        };
        let Some(slot) = self.chunks.get_mut(idx) else {
            return false;
        };
        let chunk = set_chunk_mut(slot, 0);
        let _ = chunk.remove(pos);
        let remaining = chunk.len();
        self.len = self.len.saturating_sub(1);
        if remaining == 0 {
            drop(self.chunks.remove(idx));
        } else if remaining < MERGE_BELOW {
            self.merge_small(idx);
        }
        true
    }

    fn merge_small(&mut self, idx: usize) {
        let Some(chunk) = self.chunks.get(idx) else {
            return;
        };
        let len = chunk.len();
        let fits = |chunk: &Arc<Vec<K>>| chunk.len().saturating_add(len) <= CHUNK_MAX;
        if self.chunks.get(idx.saturating_add(1)).is_some_and(fits) {
            self.absorb_next(idx);
            return;
        }
        let Some(prev) = idx.checked_sub(1) else {
            return;
        };
        if self.chunks.get(prev).is_some_and(fits) {
            self.absorb_next(prev);
        }
    }

    fn absorb_next(&mut self, left: usize) {
        let right = left.saturating_add(1);
        if right >= self.chunks.len() {
            return;
        }
        let moved = Arc::unwrap_or_clone(self.chunks.remove(right));
        if let Some(slot) = self.chunks.get_mut(left) {
            set_chunk_mut(slot, moved.len()).extend(moved);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::{CHUNK_MAX, ChunkedBucket};

    type Model = BTreeMap<Arc<str>, Arc<u32>>;

    /// Deterministic xorshift64* generator (no `rand` dependency).
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
        }
    }

    fn key(i: u64) -> Arc<str> {
        Arc::from(format!("obj-{i:04}"))
    }

    fn assert_invariants(bucket: &ChunkedBucket<u32>) {
        let mut total = 0;
        let mut prev: Option<&str> = None;
        for chunk in &bucket.chunks {
            assert!(!chunk.is_empty(), "empty chunk");
            assert!(chunk.len() <= CHUNK_MAX, "oversized chunk {}", chunk.len());
            for entry in chunk.as_slice() {
                if let Some(p) = prev {
                    assert!(p < &*entry.0, "order broken at {p} / {}", entry.0);
                }
                prev = Some(&*entry.0);
                total += 1;
            }
        }
        assert_eq!(total, bucket.len);
    }

    fn assert_same(bucket: &ChunkedBucket<u32>, model: &Model) {
        assert_invariants(bucket);
        assert_eq!(bucket.len(), model.len());
        assert_eq!(bucket.is_empty(), model.is_empty());
        let got: Vec<(&str, u32)> = bucket.iter().map(|(k, v)| (&**k, **v)).collect();
        let want: Vec<(&str, u32)> = model.iter().map(|(k, v)| (&**k, **v)).collect();
        assert_eq!(got, want);
        assert!(bucket.keys().map(|k| &**k).eq(model.keys().map(|k| &**k)));
        assert!(bucket.values().map(|v| **v).eq(model.values().map(|v| **v)));
    }

    /// One random write on the "writer" bucket, mirrored on the model.
    fn step(bucket: &mut Arc<ChunkedBucket<u32>>, model: &mut Model, rng: &mut Rng, n: u32) {
        let delete_pct = match n / 1500 {
            0 => 10,
            1 => 50,
            2 => 90,
            _ => 30,
        };
        let k = key(rng.below(700));
        if rng.below(100) < delete_pct {
            let got = Arc::make_mut(bucket).remove(&k);
            assert_eq!(got, model.remove(&k));
        } else {
            let got = Arc::make_mut(bucket).insert(Arc::clone(&k), Arc::new(n));
            assert_eq!(got, model.insert(Arc::clone(&k), Arc::new(n)));
            // Replacing keeps the original key handle, like `BTreeMap`.
            let (stored, _) = bucket.get_key_value(&k).unwrap();
            let (model_key, _) = model.get_key_value(&k).unwrap();
            assert!(Arc::ptr_eq(stored, model_key));
        }
        assert_eq!(bucket.get(&k), model.get(&k));
        assert_eq!(bucket.contains_key(&k), model.contains_key(&k));
    }

    #[test]
    fn random_ops_match_btreemap_and_snapshots_stay_frozen() {
        for seed in [1_u64, 7, 0x00C0_FFEE, 0xDEAD_BEEF] {
            let mut rng = Rng(seed);
            let mut bucket: Arc<ChunkedBucket<u32>> = Arc::default();
            let mut model = Model::new();
            let mut held: Vec<(Arc<ChunkedBucket<u32>>, Model)> = Vec::new();
            for n in 0..6000_u32 {
                // Like the store, the previous state is always published, so
                // every write hits a shared bucket.
                let published = Arc::clone(&bucket);
                step(&mut bucket, &mut model, &mut rng, n);
                assert_same(&bucket, &model);
                drop(published);
                if n % 97 == 0 {
                    held.push((Arc::clone(&bucket), model.clone()));
                    if held.len() > 8 {
                        drop(held.remove(0));
                    }
                }
                if n % 64 == 0 {
                    for (snap, frozen) in &held {
                        assert_same(snap, frozen);
                    }
                }
            }
            for (snap, frozen) in &held {
                assert_same(snap, frozen);
            }
        }
    }

    #[test]
    fn sorted_build_fills_chunks_and_drains_to_empty() {
        let mut bucket = ChunkedBucket::default();
        let mut model = Model::new();
        for i in 0..1000 {
            bucket.insert(key(i), Arc::new(0));
            model.insert(key(i), Arc::new(0));
        }
        assert_same(&bucket, &model);
        assert_eq!(bucket.chunks.len(), 1000_usize.div_ceil(CHUNK_MAX));
        let (last, full) = bucket.chunks.split_last().unwrap();
        assert!(full.iter().all(|c| c.len() == CHUNK_MAX));
        assert_eq!(last.len(), 1000 % CHUNK_MAX);

        // Reverse-order build splits instead of appending; same contents.
        let mut reversed = ChunkedBucket::default();
        for i in (0..1000).rev() {
            reversed.insert(key(i), Arc::new(0));
        }
        assert_same(&reversed, &model);

        for i in (0..1000).step_by(2).chain((1..1000).step_by(2)) {
            assert_eq!(bucket.remove(&key(i)), model.remove(&key(i)));
            assert_same(&bucket, &model);
        }
        assert!(bucket.is_empty());
        assert!(bucket.chunks.is_empty());
        assert_eq!(bucket.remove("obj-0000"), None);
    }

    /// Number of chunk positions at which `a` and `b` share the same chunk.
    fn shared_with(a: &ChunkedBucket<u32>, b: &ChunkedBucket<u32>) -> usize {
        a.chunks
            .iter()
            .zip(&b.chunks)
            .filter(|&(x, y)| Arc::ptr_eq(x, y))
            .count()
    }

    #[test]
    fn one_write_copies_one_chunk() {
        let mut bucket: Arc<ChunkedBucket<u32>> = Arc::default();
        for i in 0..4096 {
            Arc::make_mut(&mut bucket).insert(key(i), Arc::new(0));
        }

        let snapshot = Arc::clone(&bucket);
        let old = Arc::make_mut(&mut bucket).insert(key(2000), Arc::new(1));
        assert_eq!(old.as_deref(), Some(&0));
        assert_eq!(bucket.chunks.len(), snapshot.chunks.len());
        assert_eq!(shared_with(&bucket, &snapshot), bucket.chunks.len() - 1);
        assert_eq!(snapshot.get("obj-2000").map(|v| **v), Some(0));
        assert_eq!(bucket.get("obj-2000").map(|v| **v), Some(1));

        let snapshot = Arc::clone(&bucket);
        assert!(Arc::make_mut(&mut bucket).remove("obj-0100").is_some());
        assert_eq!(bucket.chunks.len(), snapshot.chunks.len());
        assert_eq!(shared_with(&bucket, &snapshot), bucket.chunks.len() - 1);
        assert!(snapshot.contains_key("obj-0100"));
        assert!(!bucket.contains_key("obj-0100"));
        assert_eq!(snapshot.len(), 4096);
        assert_eq!(bucket.len(), 4095);
    }

    #[test]
    fn chunked_set_random_ops_match_btreeset_and_cow_copies_one_chunk() {
        use std::collections::BTreeSet;

        use super::ChunkedSet;

        let mut rng = Rng(0x5EED_CAFE);
        let mut set: Arc<ChunkedSet<u64>> = Arc::default();
        let mut model: BTreeSet<u64> = BTreeSet::new();
        for n in 0..4000_u32 {
            let published = Arc::clone(&set);
            let k = rng.below(600);
            if rng.below(100) < 35 {
                let got = Arc::make_mut(&mut set).remove(&k);
                assert_eq!(got, model.remove(&k));
            } else {
                let got = Arc::make_mut(&mut set).insert(k);
                assert_eq!(got, model.insert(k));
            }
            assert_eq!(set.len(), model.len());
            assert_eq!(set.is_empty(), model.is_empty());
            assert!(set.iter().copied().eq(model.iter().copied()));
            drop(published);
            if n % 500 == 0 {
                for chunk in &set.chunks {
                    assert!(!chunk.is_empty());
                    assert!(chunk.len() <= CHUNK_MAX);
                }
            }
        }

        // Verify CoW copies only 1 chunk on write (even when splitting a full chunk).
        let mut large: Arc<ChunkedSet<u64>> = Arc::default();
        for i in 0..2048_u64 {
            assert!(Arc::make_mut(&mut large).insert(i * 2));
        }
        let snap = Arc::clone(&large);
        assert!(Arc::make_mut(&mut large).insert(1001));
        assert_eq!(large.chunks.len(), snap.chunks.len() + 1);
        let shared = snap
            .chunks
            .iter()
            .filter(|sc| large.chunks.iter().any(|lc| Arc::ptr_eq(lc, sc)))
            .count();
        assert_eq!(shared, snap.chunks.len() - 1);
        assert_eq!(snap.len(), 2048);
        assert_eq!(large.len(), 2049);

        // And a removal in a non-split chunk shares every other chunk at the same index.
        let snap2 = Arc::clone(&large);
        assert!(Arc::make_mut(&mut large).remove(&200));
        assert_eq!(large.chunks.len(), snap2.chunks.len());
        let shared2 = large
            .chunks
            .iter()
            .zip(&snap2.chunks)
            .filter(|&(a, b)| Arc::ptr_eq(a, b))
            .count();
        assert_eq!(shared2, snap2.chunks.len() - 1);
        assert_eq!(snap2.len(), 2049);
        assert_eq!(large.len(), 2048);
    }
}
