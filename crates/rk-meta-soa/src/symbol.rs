//! Epoch-swept `SymId(u32)` string interner (ADR-015 / ADR-020).
//!
//! Every namespace, name, label key and label value becomes a 4-byte [`SymId`].
//!
//! Layout:
//! * **Single flat UTF-8 arena (`Vec<u8>`)**: every unique string is stored once
//!   with zero per-symbol `Box<str>` heap allocations.
//! * **Open-addressed `Vec<u32>` hash index**: maps text to [`SymId`] without
//!   duplicating keys.
//! * **Epoch-fenced reclamation**: owners call [`SymbolTable::touch`] (mark) for
//!   every referenced symbol, then [`SymbolTable::sweep`] (or
//!   [`SymbolTable::sweep_before`] when concurrent readers/history hold an older
//!   watermark) frees untouched symbols, compacts fragmented arena bytes, and
//!   trims excess table capacity.

use std::fmt;

/// Interned string handle. `SymId(0)` is reserved for the empty string.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
#[repr(transparent)]
pub struct SymId(pub u32);

impl SymId {
    /// The empty string (always interned, never swept).
    pub const EMPTY: SymId = SymId(0);
}

impl fmt::Display for SymId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// Sentinel for an empty bucket in the open-addressed hash table.
const BUCKET_EMPTY: u32 = u32::MAX;
/// Sentinel for a deleted (tombstone) bucket in the open-addressed hash table.
const BUCKET_TOMBSTONE: u32 = u32::MAX - 1;
/// Minimum dead bytes in the UTF-8 arena before compacting.
const ARENA_COMPACT_MIN_DEAD: usize = 32 * 1024;

/// Epoch sentinel marking a dead (swept) slot. Live epochs start at `1`.
const SLOT_DEAD_EPOCH: u64 = 0;

#[derive(Copy, Clone, Debug)]
struct Slot {
    off: u32,
    len: u32,
    /// Last-touched epoch (`SLOT_DEAD_EPOCH` == `0` means dead/reclaimed).
    epoch: u64,
}

const _: () = assert!(core::mem::size_of::<Slot>() == 16);

impl Slot {
    #[inline]
    const fn is_live(self) -> bool {
        self.epoch != SLOT_DEAD_EPOCH
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only count of [`hash_bytes`] calls on the current thread (perf probe).
    static HASH_BYTES_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[inline]
fn hash_bytes(bytes: &[u8]) -> u64 {
    #[cfg(test)]
    HASH_BYTES_CALLS.with(|c| c.set(c.get() + 1));
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Single-arena string interner with epoch-based reclamation and compaction.
#[derive(Debug)]
pub struct SymbolTable {
    arena: Vec<u8>,
    slots: Vec<Slot>,
    /// Open-addressed hash table storing raw `SymId.0` indices.
    table: Vec<u32>,
    live_count: usize,
    tombstones: usize,
    dead_bytes: usize,
    free: Vec<u32>,
    epoch: u64,
}

impl Default for SymbolTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SymbolTable {
    /// New table containing only [`SymId::EMPTY`].
    pub fn new() -> Self {
        let mut t = SymbolTable {
            arena: Vec::new(),
            slots: vec![Slot {
                off: 0,
                len: 0,
                epoch: u64::MAX,
            }],
            table: vec![BUCKET_EMPTY; 16],
            live_count: 1,
            tombstones: 0,
            dead_bytes: 0,
            free: Vec::new(),
            epoch: 1,
        };
        t.insert_bucket(b"", SymId::EMPTY.0);
        t
    }

    #[inline]
    fn slot_bytes(&self, slot: Slot) -> &[u8] {
        let start = slot.off as usize;
        self.arena
            .get(start..start + slot.len as usize)
            .unwrap_or(&[])
    }

    #[inline]
    fn slot_str(&self, slot: Slot) -> &str {
        // Every slice pushed into `self.arena` came from a valid `&str`.
        #[allow(clippy::expect_used)]
        std::str::from_utf8(self.slot_bytes(slot)).expect("symbol arena holds valid UTF-8")
    }

    fn find_slot(&self, bytes: &[u8]) -> Option<SymId> {
        self.find_slot_hashed(bytes, hash_bytes(bytes))
    }

    /// [`Self::find_slot`] with the caller's precomputed `hash_bytes(bytes)`.
    ///
    /// The hash is the full 64-bit value (independent of table size), so it stays
    /// valid across [`Self::maybe_rehash`].
    fn find_slot_hashed(&self, bytes: &[u8], hash: u64) -> Option<SymId> {
        let mask = self.table.len() - 1;
        // Intentional: low bits of 64-bit hash index a power-of-two table.
        #[allow(clippy::cast_possible_truncation)]
        let mut idx = (hash as usize) & mask;
        while let Some(&entry) = self.table.get(idx) {
            if entry == BUCKET_EMPTY {
                return None;
            }
            if entry != BUCKET_TOMBSTONE {
                if let Some(&slot) = self.slots.get(entry as usize) {
                    if slot.is_live() && self.slot_bytes(slot) == bytes {
                        return Some(SymId(entry));
                    }
                }
            }
            idx = (idx + 1) & mask;
        }
        None
    }

    fn insert_bucket(&mut self, bytes: &[u8], raw_id: u32) {
        self.insert_bucket_hashed(hash_bytes(bytes), raw_id);
    }

    /// [`Self::insert_bucket`] with a precomputed `hash_bytes` of the symbol text.
    fn insert_bucket_hashed(&mut self, hash: u64, raw_id: u32) {
        let mask = self.table.len() - 1;
        // Intentional: low bits of 64-bit hash index a power-of-two table.
        #[allow(clippy::cast_possible_truncation)]
        let mut idx = (hash as usize) & mask;
        while let Some(bucket) = self.table.get_mut(idx) {
            let entry = *bucket;
            if entry == BUCKET_EMPTY || entry == BUCKET_TOMBSTONE {
                if entry == BUCKET_TOMBSTONE {
                    self.tombstones -= 1;
                }
                *bucket = raw_id;
                return;
            }
            idx = (idx + 1) & mask;
        }
    }

    fn remove_bucket(&mut self, bytes: &[u8], raw_id: u32) {
        let mask = self.table.len() - 1;
        // Intentional: low bits of 64-bit hash index a power-of-two table.
        #[allow(clippy::cast_possible_truncation)]
        let mut idx = (hash_bytes(bytes) as usize) & mask;
        while let Some(bucket) = self.table.get_mut(idx) {
            let entry = *bucket;
            if entry == BUCKET_EMPTY {
                return;
            }
            if entry == raw_id {
                *bucket = BUCKET_TOMBSTONE;
                self.tombstones += 1;
                return;
            }
            idx = (idx + 1) & mask;
        }
    }

    fn maybe_rehash(&mut self) {
        // Keep load factor (live + tombstones) <= 70%.
        if (self.live_count + self.tombstones) * 10 < self.table.len() * 7 {
            return;
        }
        let target = (self.live_count * 2).next_power_of_two().max(16);
        self.rehash(target);
    }

    fn rehash(&mut self, new_cap: usize) {
        let cap = new_cap.next_power_of_two().max(16);
        let mut next = vec![BUCKET_EMPTY; cap];
        let mask = cap - 1;
        for (raw_id, &slot) in self.slots.iter().enumerate() {
            if !slot.is_live() {
                continue;
            }
            let bytes = self.slot_bytes(slot);
            // Intentional: low bits of 64-bit hash index a power-of-two table.
            #[allow(clippy::cast_possible_truncation)]
            let mut idx = (hash_bytes(bytes) as usize) & mask;
            while next.get(idx).copied() != Some(BUCKET_EMPTY) {
                idx = (idx + 1) & mask;
            }
            if let Some(bucket) = next.get_mut(idx) {
                *bucket = u32::try_from(raw_id).unwrap_or(u32::MAX);
            }
        }
        self.table = next;
        self.tombstones = 0;
    }

    /// Intern `s`, marking it live in the current epoch.
    ///
    /// Hashes `s` exactly once: the lookup hash is reused for the insert probe.
    pub fn intern(&mut self, s: &str) -> SymId {
        let bytes = s.as_bytes();
        let hash = hash_bytes(bytes);
        if let Some(id) = self.find_slot_hashed(bytes, hash) {
            self.touch(id);
            return id;
        }
        self.maybe_rehash();
        #[allow(clippy::expect_used)]
        let off = u32::try_from(self.arena.len()).expect("symbol arena overflow");
        #[allow(clippy::expect_used)]
        let len = u32::try_from(bytes.len()).expect("symbol string too long");
        self.arena.extend_from_slice(bytes);
        let new_slot = Slot {
            off,
            len,
            epoch: self.epoch,
        };
        let id = if let Some(idx) = self.free.pop() {
            if let Some(dst) = self.slots.get_mut(idx as usize) {
                *dst = new_slot;
            }
            SymId(idx)
        } else {
            #[allow(clippy::expect_used)]
            let idx = u32::try_from(self.slots.len()).expect("SymId space exhausted");
            assert!(idx < BUCKET_TOMBSTONE, "SymId space exhausted");
            self.slots.push(new_slot);
            SymId(idx)
        };
        self.live_count += 1;
        self.insert_bucket_hashed(hash, id.0);
        id
    }

    /// Look up without interning.
    pub fn lookup(&self, s: &str) -> Option<SymId> {
        self.find_slot(s.as_bytes())
    }

    /// Resolve an id to its string (`None` if swept / never allocated).
    pub fn resolve(&self, id: SymId) -> Option<&str> {
        let slot = *self.slots.get(id.0 as usize)?;
        slot.is_live().then(|| self.slot_str(slot))
    }

    /// Mark `id` live in the current epoch.
    pub fn touch(&mut self, id: SymId) {
        if id == SymId::EMPTY {
            return;
        }
        if let Some(slot) = self.slots.get_mut(id.0 as usize) {
            if slot.is_live() {
                slot.epoch = self.epoch;
            }
        }
    }

    /// Start a new mark epoch. Returns the new epoch number.
    pub fn advance_epoch(&mut self) -> u64 {
        #[allow(clippy::expect_used)]
        {
            self.epoch = self.epoch.checked_add(1).expect("symbol epoch overflow");
        }
        self.epoch
    }

    /// Current epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Free every symbol not touched/interned during the current epoch.
    /// Returns the number of symbols reclaimed.
    pub fn sweep(&mut self) -> usize {
        self.sweep_before(self.epoch)
    }

    /// Epoch-fenced sweep: free every symbol whose last-touched epoch is strictly
    /// less than `watermark_epoch`. Passing the minimum active reader/history epoch
    /// prevents `SymId` ABA recycling while concurrent snapshots remain pinned.
    pub fn sweep_before(&mut self, watermark_epoch: u64) -> usize {
        let mut freed = 0;
        let Self {
            slots,
            arena,
            table,
            tombstones,
            live_count,
            dead_bytes,
            free,
            ..
        } = self;
        let mask = table.len() - 1;
        for (idx, slot) in slots.iter_mut().enumerate().skip(1) {
            if slot.is_live() && slot.epoch < watermark_epoch {
                // Remove from open-addressed table using arena bytes before marking dead.
                let start = slot.off as usize;
                let end = start + slot.len as usize;
                let h = hash_bytes(arena.get(start..end).unwrap_or(&[]));
                // Intentional: low bits of 64-bit hash index a power-of-two table.
                #[allow(clippy::cast_possible_truncation)]
                let mut pos = (h as usize) & mask;
                while let Some(bucket) = table.get_mut(pos) {
                    let entry = *bucket;
                    if entry == BUCKET_EMPTY {
                        break;
                    }
                    if usize::try_from(entry).ok() == Some(idx) {
                        *bucket = BUCKET_TOMBSTONE;
                        *tombstones += 1;
                        break;
                    }
                    pos = (pos + 1) & mask;
                }
                slot.epoch = SLOT_DEAD_EPOCH;
                *live_count -= 1;
                *dead_bytes += slot.len as usize;
                free.push(u32::try_from(idx).unwrap_or(u32::MAX));
                freed += 1;
            }
        }
        if freed > 0 {
            self.maybe_compact_and_shrink();
        }
        freed
    }

    /// Compact dead UTF-8 arena bytes and shrink oversized hash/free buffers.
    pub fn compact(&mut self) {
        if self.dead_bytes > 0 {
            let live_bytes = self.arena.len().saturating_sub(self.dead_bytes);
            let mut fresh = Vec::with_capacity(live_bytes);
            for slot in &mut self.slots {
                if !slot.is_live() || slot.len == 0 {
                    slot.off = 0;
                    continue;
                }
                let start = slot.off as usize;
                let end = start + slot.len as usize;
                let new_off = u32::try_from(fresh.len()).unwrap_or(u32::MAX);
                if let Some(slice) = self.arena.get(start..end) {
                    fresh.extend_from_slice(slice);
                }
                slot.off = new_off;
            }
            self.arena = fresh;
            self.dead_bytes = 0;
        }
        let target_table = (self.live_count * 2).next_power_of_two().max(16);
        if self.table.len() > target_table * 2 || self.tombstones * 4 >= self.table.len() {
            self.rehash(target_table);
        }
        self.trim_trailing_dead_slots();
    }

    /// Trim trailing dead slots when possible so `slots` and `free` don't stay
    /// permanently inflated after transient spikes.
    fn trim_trailing_dead_slots(&mut self) {
        let mut trimmed_tail = false;
        while self.slots.len() > 1 && self.slots.last().is_some_and(|s| !s.is_live()) {
            self.slots.pop();
            trimmed_tail = true;
        }
        if trimmed_tail {
            let limit = u32::try_from(self.slots.len()).unwrap_or(u32::MAX);
            self.free.retain(|&id| id < limit);
        }
        if self.slots.capacity() > self.slots.len().saturating_mul(2) + 64 {
            self.slots.shrink_to(self.slots.len() + 32);
        }
        if self.free.capacity() > self.free.len().saturating_mul(2) + 64 {
            self.free.shrink_to(self.free.len() + 32);
        }
    }

    fn maybe_compact_and_shrink(&mut self) {
        if self.dead_bytes >= ARENA_COMPACT_MIN_DEAD && self.dead_bytes * 2 >= self.arena.len() {
            self.compact();
            return;
        }
        let target_table = (self.live_count * 2).next_power_of_two().max(16);
        if (self.table.len() > target_table * 2 && self.table.len() >= 1024)
            || self.tombstones * 2 >= self.table.len()
        {
            self.rehash(target_table);
        }
        if self.slots.capacity() > 256 && self.live_count.saturating_mul(4) < self.slots.capacity()
        {
            self.trim_trailing_dead_slots();
        }
    }

    /// Number of live symbols (including the empty string).
    pub fn len(&self) -> usize {
        self.live_count
    }

    /// Always `false` (the empty string is permanently interned).
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Approximate heap bytes currently owned by the interner (ADR-024 accounting).
    pub fn memory_bytes(&self) -> usize {
        self.arena.capacity()
            + self.slots.capacity() * core::mem::size_of::<Slot>()
            + self.table.capacity() * core::mem::size_of::<u32>()
            + self.free.capacity() * core::mem::size_of::<u32>()
    }

    /// Dead (reclaimable) UTF-8 bytes currently sitting in the arena.
    pub fn dead_bytes(&self) -> usize {
        self.dead_bytes
    }

    // Keep unused helper quiet if only called in tests or internal paths.
    #[allow(dead_code)]
    fn _remove_bucket_unused(&mut self, bytes: &[u8], raw_id: u32) {
        self.remove_bucket(bytes, raw_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intern_resolve_and_sweep() {
        let mut t = SymbolTable::new();
        let a = t.intern("default");
        let b = t.intern("kube-system");
        assert_eq!(t.intern("default"), a);
        assert_eq!(t.resolve(a), Some("default"));
        t.advance_epoch();
        t.touch(a);
        assert_eq!(t.sweep(), 1);
        assert_eq!(t.resolve(b), None);
        assert_eq!(t.lookup("kube-system"), None);
        let c = t.intern("monitoring");
        assert_eq!(c, b, "freed id is recycled");
        assert_eq!(t.resolve(SymId::EMPTY), Some(""));
    }

    #[test]
    fn sweep_before_fences_active_epochs_and_compacts_arena() {
        let mut t = SymbolTable::new();
        assert_eq!(t.epoch(), 1);
        let e0 = t.intern("ephemeral-0");
        let pinned_epoch = t.advance_epoch();
        assert_eq!(pinned_epoch, 2);
        let e1 = t.intern("ephemeral-1");
        t.advance_epoch();
        // Watermark at 0 or 1 frees nothing (live epochs start at 1).
        assert_eq!(t.sweep_before(0), 0);
        assert_eq!(t.sweep_before(1), 0);
        // Reader still pinned at `pinned_epoch`: only epoch 1 may be freed.
        assert_eq!(t.sweep_before(pinned_epoch), 1);
        assert_eq!(t.resolve(e0), None);
        assert_eq!(t.resolve(e1), Some("ephemeral-1"));

        // Allocate > 40 KiB of transient symbols, sweep, and verify arena compacts.
        for i in 0..2000 {
            t.intern(&format!("transient-pod-name-{i:06}-abcdef"));
        }
        let peak_bytes = t.memory_bytes();
        t.advance_epoch();
        t.touch(e1);
        assert!(t.sweep() >= 2000);
        t.compact();
        assert_eq!(t.resolve(e1), Some("ephemeral-1"));
        assert!(
            t.memory_bytes() < peak_bytes / 2,
            "compaction should reclaim transient arena memory"
        );
    }

    #[test]
    fn slot_is_16_bytes_and_sweep_trims_trailing_dead_slots_below_arena_threshold() {
        assert_eq!(core::mem::size_of::<Slot>(), 16);
        let mut t = SymbolTable::new();
        let keeper = t.intern("k");
        // Intern 1,000 short symbols (< ARENA_COMPACT_MIN_DEAD = 32 KiB total bytes)
        // so `sweep()` hits the non-compacting `maybe_compact_and_shrink` path.
        for i in 0..1_000 {
            t.intern(&format!("s{i}"));
        }
        let peak_slots_cap = t.slots.capacity();
        assert!(peak_slots_cap >= 1_000);
        assert!(t.arena.len() < ARENA_COMPACT_MIN_DEAD);

        t.advance_epoch();
        t.touch(keeper);
        assert_eq!(t.sweep(), 1_000);
        assert_eq!(t.resolve(keeper), Some("k"));
        assert_eq!(t.len(), 2);
        assert!(
            t.slots.len() <= 2,
            "trailing dead slots must be popped: len={}",
            t.slots.len()
        );
        assert!(
            t.slots.capacity() < peak_slots_cap / 4,
            "slots capacity should shrink from {peak_slots_cap}, got {}",
            t.slots.capacity()
        );
        assert!(
            t.free.is_empty(),
            "popped trailing ids must be pruned from free list"
        );
    }

    /// Single-hash `intern` stays consistent with `lookup` / `resolve` across table
    /// growth rehashes, sweeps, tombstones and `SymId` recycling.
    #[test]
    fn intern_single_hash_consistent_across_growth_and_recycling() {
        let mut t = SymbolTable::new();
        let names: Vec<String> = (0..5_000).map(|i| format!("sym-{i}")).collect();
        let ids: Vec<SymId> = names.iter().map(|s| t.intern(s)).collect();
        for (s, &id) in names.iter().zip(&ids) {
            assert_eq!(t.lookup(s), Some(id));
            assert_eq!(t.intern(s), id, "re-intern returns the same id");
        }
        t.advance_epoch();
        for &id in ids.iter().step_by(2) {
            t.touch(id);
        }
        assert_eq!(t.sweep(), 2_500);
        let fresh: Vec<String> = (0..2_500).map(|i| format!("fresh-{i}")).collect();
        let fresh_ids: Vec<SymId> = fresh.iter().map(|s| t.intern(s)).collect();
        for (i, (s, &id)) in names.iter().zip(&ids).enumerate() {
            if i % 2 == 0 {
                assert_eq!(t.lookup(s), Some(id));
                assert_eq!(t.resolve(id), Some(s.as_str()));
            } else {
                assert_eq!(t.lookup(s), None);
            }
        }
        for (s, &id) in fresh.iter().zip(&fresh_ids) {
            assert_eq!(t.lookup(s), Some(id));
            assert_eq!(t.resolve(id), Some(s.as_str()));
        }
        assert_eq!(t.len(), 1 + 2_500 + 2_500);
    }

    fn hash_bytes_calls() -> usize {
        HASH_BYTES_CALLS.with(core::cell::Cell::get)
    }

    /// Perf probe: [`hash_bytes`] calls for interning ONE brand-new symbol into a
    /// table that needs no growth rehash.
    #[test]
    fn probe_intern_one_new_symbol_hash_calls() {
        let mut t = SymbolTable::new();
        let before = hash_bytes_calls();
        let id = t.intern("brand-new-symbol");
        let n = hash_bytes_calls() - before;
        assert_eq!(t.resolve(id), Some("brand-new-symbol"));
        const INTERN_ONE_NEW_HASH_CALLS_BUDGET: usize = 1;
        assert!(
            n <= INTERN_ONE_NEW_HASH_CALLS_BUDGET,
            "INTERN_ONE_NEW_HASH_CALLS measured {n}"
        );
    }

    /// Perf probe: [`hash_bytes`] calls for interning 10k brand-new symbols
    /// (includes the amortized growth rehashes, which this item does not change).
    #[test]
    fn probe_intern_10k_new_symbols_hash_calls() {
        let mut t = SymbolTable::new();
        let names: Vec<String> = (0..10_000).map(|i| format!("pod-{i:05}")).collect();
        let before = hash_bytes_calls();
        for s in &names {
            t.intern(s);
        }
        let n = hash_bytes_calls() - before;
        assert_eq!(t.len(), 10_001);
        const INTERN_10K_NEW_HASH_CALLS_BUDGET: usize = 21_463;
        assert!(
            n <= INTERN_10K_NEW_HASH_CALLS_BUDGET,
            "INTERN_10K_NEW_HASH_CALLS measured {n}"
        );
    }
}
