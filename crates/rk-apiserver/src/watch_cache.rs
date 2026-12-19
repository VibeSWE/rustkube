//! Sharded, bounded shared watch-frame serialization cache and fast FNV-1a
//! non-cryptographic hasher for internal trusted / SHA-256-keyed caches.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use bytes::Bytes;
use rk_wire::{EventType, IncludeObject, WireFormat};

use crate::registry::ResourceId;
use crate::rest::WatchOut;

/// Number of independent shards in [`WatchFrameCache`].
const WATCH_FRAME_CACHE_SHARDS: usize = 16;
/// Maximum entries per shard in [`WatchFrameCache`] (`16 * 256 = 4,096` total),
/// sized so a 1,000-pod WatchList does not evict every other resource.
const WATCH_FRAME_CACHE_SHARD_CAPACITY: usize = 256;
/// Default total byte budget across all [`WatchFrameCache`] shards (`8 MiB`,
/// `512 KiB` per shard), preventing large serialized frames from pinning
/// unbounded RSS in FIFO slots.
pub const DEFAULT_WATCH_FRAME_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Low-memory total byte budget across all [`WatchFrameCache`] shards (`2 MiB`,
/// `128 KiB` per shard) used under `--memory-profile=low`.
pub const LOW_MEM_WATCH_FRAME_CACHE_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Maximum size of a single cached frame (`64 KiB`): larger frames bypass the
/// cache instead of evicting dozens of warm Pod/Service/EndpointSlice frames.
const WATCH_FRAME_CACHE_MAX_ENTRY_BYTES: usize = 64 * 1024;
/// Power-of-two open-addressed bucket count per [`WatchFrameCache`] shard
/// (`<= 0.5` load factor for [`WATCH_FRAME_CACHE_SHARD_CAPACITY`] = 256).
const WATCH_FRAME_CACHE_BUCKETS: usize = WATCH_FRAME_CACHE_SHARD_CAPACITY * 2;
const WATCH_FRAME_CACHE_BUCKET_MASK: usize = WATCH_FRAME_CACHE_BUCKETS - 1;
const _: () = assert!(WATCH_FRAME_CACHE_SHARD_CAPACITY.is_power_of_two());
const _: () = assert!(WATCH_FRAME_CACHE_SHARD_CAPACITY < (u16::MAX as usize));
const _: () = assert!(WATCH_FRAME_CACHE_SHARDS.is_power_of_two());

/// One pre-framed watch event cached for O(1) zero-copy fanout across
/// concurrent watchers.
#[derive(Clone, Debug)]
pub(crate) struct CachedFrame {
    pub(crate) framed: Bytes,
    pub(crate) body_start: u32,
    pub(crate) body_end: u32,
}

impl CachedFrame {
    pub(crate) fn into_watch_out(
        self,
        event: EventType,
        resource_version: String,
        initial_events_end: bool,
    ) -> WatchOut {
        let body = self
            .framed
            .slice(self.body_start as usize..self.body_end as usize);
        WatchOut {
            event,
            body,
            framed: self.framed,
            resource_version,
            initial_events_end,
        }
    }

    pub(crate) fn from_parts(framed: Bytes, body_start: usize, body_end: usize) -> Option<Self> {
        Some(Self {
            framed,
            body_start: u32::try_from(body_start).ok()?,
            body_end: u32::try_from(body_end).ok()?,
        })
    }
}

/// Copies a short ASCII identifier (`uid` / version) into a fixed stack array
/// so watch-cache lookups allocate nothing.
pub(crate) fn copy_short<const N: usize>(s: &str) -> Option<([u8; N], u8)> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > N {
        return None;
    }
    let mut buf = [0u8; N];
    buf.get_mut(..b.len())?.copy_from_slice(b);
    Some((buf, u8::try_from(b.len()).ok()?))
}

/// Target discriminator for [`WatchCacheKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum WatchCacheTarget {
    Object,
    Partial(rk_wire::MetaVersion),
    Table {
        meta_version: rk_wire::MetaVersion,
        include_object: IncludeObject,
        no_headers: bool,
        now_unix: i64,
    },
}

/// Resource + object identity discriminator for [`WatchCacheKey`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum WatchCacheSubject {
    Builtin {
        resource: ResourceId,
        uid: [u8; 40],
        uid_len: u8,
        mod_rev: u64,
    },
    /// Pre-decode key for built-in objects (`sel.is_everything()`): keyed on
    /// `(resource, storage_key, entry_mod_rev, event_rev, service_ip_mode)` so
    /// `(N-1)/N` concurrent watchers hit the cached frame BEFORE calling
    /// `decode_stored::<K>`.
    BuiltinRaw {
        resource: ResourceId,
        key: Bytes,
        entry_mod_rev: u64,
        event_rev: u64,
        service_ip_mode: u8,
    },
    BuiltinBookmark {
        resource: ResourceId,
        rev: u64,
        initial_events_end: bool,
    },
    Crd {
        crd_uid: [u8; 40],
        crd_uid_len: u8,
        crd_mod_rev: u64,
        ver: [u8; 24],
        ver_len: u8,
        obj_uid: [u8; 40],
        obj_uid_len: u8,
        mod_rev: u64,
    },
    /// Pre-decode key for custom resources (`sel.is_everything()`): includes
    /// `crd_mod_rev` so any CRD schema/printer/conversion edit invalidates
    /// cached frames automatically.
    CrdRaw {
        crd_uid: [u8; 40],
        crd_uid_len: u8,
        crd_mod_rev: u64,
        ver: [u8; 24],
        ver_len: u8,
        key: Bytes,
        entry_mod_rev: u64,
        event_rev: u64,
    },
    CrdBookmark {
        crd_uid: [u8; 40],
        crd_uid_len: u8,
        crd_mod_rev: u64,
        ver: [u8; 24],
        ver_len: u8,
        rev: u64,
        initial_events_end: bool,
    },
}

/// Exact, collision-free cache key for a serialized watch event frame.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct WatchCacheKey {
    pub(crate) subject: WatchCacheSubject,
    pub(crate) event: EventType,
    pub(crate) format: WireFormat,
    pub(crate) target: WatchCacheTarget,
}

#[derive(Debug)]
struct WatchCacheSlot {
    hash: u64,
    key: WatchCacheKey,
    frame: CachedFrame,
}

/// Open-addressed FNV-1a index over a byte- and slot-bounded FIFO ring buffer:
/// avoids SipHash, never clones the `> 128 B` [`WatchCacheKey`] into a
/// separate eviction queue, and enforces a strict per-shard byte budget.
#[derive(Debug)]
struct WatchFrameCacheInner {
    slots: Vec<Option<WatchCacheSlot>>,
    /// `0` = empty; `1..=WATCH_FRAME_CACHE_SHARD_CAPACITY` = `slot_idx + 1`.
    buckets: Vec<u16>,
    /// Live slot indices in FIFO insertion order (oldest at front).
    order: VecDeque<u16>,
    /// Recycled vacant indices inside `slots`.
    free: Vec<u16>,
    /// Sum of `slot.frame.framed.len()` across all live slots in this shard.
    live_bytes: usize,
    /// Hard byte budget for this shard (`live_bytes <= max_bytes` invariant).
    max_bytes: usize,
    /// Maximum single-frame byte size admitted into this shard.
    max_entry_bytes: usize,
}

impl Default for WatchFrameCacheInner {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_WATCH_FRAME_CACHE_MAX_BYTES / WATCH_FRAME_CACHE_SHARDS,
            WATCH_FRAME_CACHE_MAX_ENTRY_BYTES,
        )
    }
}

impl WatchFrameCacheInner {
    const fn with_limits(max_bytes: usize, max_entry_bytes: usize) -> Self {
        Self {
            slots: Vec::new(),
            buckets: Vec::new(),
            order: VecDeque::new(),
            free: Vec::new(),
            live_bytes: 0,
            max_bytes,
            max_entry_bytes,
        }
    }

    #[inline]
    fn bucket_mask(&self) -> usize {
        self.buckets.len().saturating_sub(1)
    }

    #[inline]
    fn hash_key(key: &WatchCacheKey) -> u64 {
        use core::hash::{Hash as _, Hasher as _};
        let mut h = Fnv1aHasher(0xcbf2_9ce4_8422_2325);
        key.hash(&mut h);
        h.finish()
    }

    #[inline]
    fn get(&self, key: &WatchCacheKey) -> Option<CachedFrame> {
        if self.buckets.is_empty() {
            return None;
        }
        let hash = Self::hash_key(key);
        let mask = self.bucket_mask();
        let mut b = usize::try_from(hash & (mask as u64)).unwrap_or(0);
        loop {
            let entry = self.buckets.get(b).copied().unwrap_or(0);
            if entry == 0 {
                return None;
            }
            let slot_idx = usize::from(entry - 1);
            if let Some(Some(slot)) = self.slots.get(slot_idx) {
                if slot.hash == hash && slot.key == *key {
                    return Some(slot.frame.clone());
                }
            }
            b = (b + 1) & mask;
        }
    }

    /// Removes `target_slot` from `self.buckets` using backward-shift deletion
    /// so linear-probe chains stay tombstone-free.
    fn remove_bucket(&mut self, hash: u64, target_slot: usize) {
        let mask = self.bucket_mask();
        let want = u16::try_from(target_slot + 1).unwrap_or(0);
        let mut b = usize::try_from(hash & (mask as u64)).unwrap_or(0);
        let found = loop {
            let entry = self.buckets.get(b).copied().unwrap_or(0);
            if entry == 0 {
                return;
            }
            if entry == want {
                break b;
            }
            b = (b + 1) & mask;
        };
        let mut hole = found;
        let mut scan = (hole + 1) & mask;
        loop {
            let entry = self.buckets.get(scan).copied().unwrap_or(0);
            if entry == 0 {
                if let Some(slot) = self.buckets.get_mut(hole) {
                    *slot = 0;
                }
                return;
            }
            let slot_idx = usize::from(entry - 1);
            let home = self
                .slots
                .get(slot_idx)
                .and_then(Option::as_ref)
                .map_or(scan, |s| {
                    usize::try_from(s.hash & (mask as u64)).unwrap_or(0)
                });
            // Move `entry` back into `hole` iff `hole` lies cyclically in `[home, scan)`.
            let dist_hole = hole.wrapping_sub(home) & mask;
            let dist_scan = scan.wrapping_sub(home) & mask;
            if dist_hole < dist_scan {
                if let Some(slot) = self.buckets.get_mut(hole) {
                    *slot = entry;
                }
                hole = scan;
            }
            scan = (scan + 1) & mask;
        }
    }

    fn insert_bucket(&mut self, hash: u64, slot_idx: usize) {
        let mask = self.bucket_mask();
        let val = u16::try_from(slot_idx + 1).unwrap_or(0);
        let mut b = usize::try_from(hash & (mask as u64)).unwrap_or(0);
        loop {
            let entry = self.buckets.get(b).copied().unwrap_or(0);
            if entry == 0 {
                if let Some(slot) = self.buckets.get_mut(b) {
                    *slot = val;
                }
                return;
            }
            b = (b + 1) & mask;
        }
    }

    /// Evicts the oldest entry (skipping `preserve_slot` if provided). Returns
    /// `false` if no evictable entry exists.
    fn evict_oldest(&mut self, preserve_slot: Option<usize>) -> bool {
        let mut rotated = 0usize;
        let total = self.order.len();
        while rotated < total {
            let Some(slot_u16) = self.order.pop_front() else {
                return false;
            };
            let slot_idx = usize::from(slot_u16);
            if preserve_slot == Some(slot_idx) {
                self.order.push_back(slot_u16);
                rotated += 1;
                continue;
            }
            if let Some(slot_cell) = self.slots.get_mut(slot_idx) {
                if let Some(old) = slot_cell.take() {
                    self.live_bytes = self.live_bytes.saturating_sub(old.frame.framed.len());
                    self.remove_bucket(old.hash, slot_idx);
                    self.free.push(slot_u16);
                    return true;
                }
            }
            rotated += 1;
        }
        false
    }

    fn clear(&mut self) {
        self.slots.clear();
        self.slots.shrink_to_fit();
        self.buckets.clear();
        self.buckets.shrink_to_fit();
        self.order.clear();
        self.order.shrink_to_fit();
        self.free.clear();
        self.free.shrink_to_fit();
        self.live_bytes = 0;
    }

    fn insert(&mut self, key: WatchCacheKey, frame: CachedFrame) {
        let frame_bytes = frame.framed.len();
        if frame_bytes > self.max_entry_bytes || frame_bytes > self.max_bytes {
            return;
        }
        if self.buckets.is_empty() {
            self.slots.reserve_exact(WATCH_FRAME_CACHE_SHARD_CAPACITY);
            self.buckets = vec![0u16; WATCH_FRAME_CACHE_BUCKETS];
        }
        let hash = Self::hash_key(&key);
        let mask = WATCH_FRAME_CACHE_BUCKET_MASK;
        let mut b = usize::try_from(hash & (mask as u64)).unwrap_or(0);
        loop {
            let entry = self.buckets.get(b).copied().unwrap_or(0);
            if entry == 0 {
                break;
            }
            let slot_idx = usize::from(entry - 1);
            if let Some(Some(slot)) = self.slots.get(slot_idx) {
                if slot.hash == hash && slot.key == key {
                    let old_bytes = slot.frame.framed.len();
                    self.live_bytes = self.live_bytes.saturating_sub(old_bytes);
                    while self.live_bytes.saturating_add(frame_bytes) > self.max_bytes {
                        if !self.evict_oldest(Some(slot_idx)) {
                            break;
                        }
                    }
                    if let Some(Some(slot_mut)) = self.slots.get_mut(slot_idx) {
                        slot_mut.frame = frame;
                        self.live_bytes = self.live_bytes.saturating_add(frame_bytes);
                    }
                    return;
                }
            }
            b = (b + 1) & mask;
        }
        while self.order.len() >= WATCH_FRAME_CACHE_SHARD_CAPACITY
            || self.live_bytes.saturating_add(frame_bytes) > self.max_bytes
        {
            if !self.evict_oldest(None) {
                break;
            }
        }
        let slot_idx = if let Some(idx) = self.free.pop() {
            let slot_idx = usize::from(idx);
            if let Some(cell) = self.slots.get_mut(slot_idx) {
                *cell = Some(WatchCacheSlot { hash, key, frame });
            }
            slot_idx
        } else {
            let slot_idx = self.slots.len();
            self.slots.push(Some(WatchCacheSlot { hash, key, frame }));
            slot_idx
        };
        if let Ok(slot_u16) = u16::try_from(slot_idx) {
            self.order.push_back(slot_u16);
        }
        self.live_bytes = self.live_bytes.saturating_add(frame_bytes);
        self.insert_bucket(hash, slot_idx);
    }
}

pub(crate) struct Fnv1aHasher(u64);

impl core::hash::Hasher for Fnv1aHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
}

/// Fast non-cryptographic `BuildHasher` for internal caches whose keys are
/// trusted or already SHA-256 digests.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Fnv1aBuildHasher;

impl core::hash::BuildHasher for Fnv1aBuildHasher {
    type Hasher = Fnv1aHasher;
    #[inline]
    fn build_hasher(&self) -> Fnv1aHasher {
        Fnv1aHasher(0xcbf2_9ce4_8422_2325)
    }
}

/// Sharded, bounded shared serialization cache per `(resource, object/rev,
/// event, format, target)` so `N` concurrent watchers receiving the same event
/// clone one shared [`Bytes`] frame in O(1) with zero re-encoding and low lock
/// contention.
#[derive(Debug)]
pub(crate) struct WatchFrameCache {
    shards: [Mutex<WatchFrameCacheInner>; WATCH_FRAME_CACHE_SHARDS],
}

impl Default for WatchFrameCache {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchFrameCache {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::with_max_bytes(DEFAULT_WATCH_FRAME_CACHE_MAX_BYTES)
    }

    #[must_use]
    pub(crate) fn with_max_bytes(max_bytes: usize) -> Self {
        let per_shard = max_bytes / WATCH_FRAME_CACHE_SHARDS;
        Self {
            shards: core::array::from_fn(|_| {
                Mutex::new(WatchFrameCacheInner::with_limits(
                    per_shard,
                    WATCH_FRAME_CACHE_MAX_ENTRY_BYTES,
                ))
            }),
        }
    }

    /// Drops every cached frame across all shards and shrinks backing buffers.
    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            shard.lock().unwrap_or_else(PoisonError::into_inner).clear();
        }
    }

    #[inline]
    fn shard_for(&self, key: &WatchCacheKey) -> &Mutex<WatchFrameCacheInner> {
        use core::hash::{Hash as _, Hasher as _};
        let mut h = Fnv1aHasher(0xcbf2_9ce4_8422_2325);
        // Shard by revision-independent object identity so consecutive updates
        // to the same object reuse one warm shard while 1,000-pod WatchLists
        // spread uniformly across all 16 shards.
        match &key.subject {
            WatchCacheSubject::Builtin {
                resource,
                uid,
                uid_len,
                ..
            } => {
                resource.hash(&mut h);
                h.write(uid.get(..usize::from(*uid_len)).unwrap_or_default());
            }
            WatchCacheSubject::BuiltinRaw {
                resource,
                key: storage_key,
                ..
            } => {
                resource.hash(&mut h);
                h.write(storage_key);
            }
            WatchCacheSubject::BuiltinBookmark { resource, .. } => {
                resource.hash(&mut h);
            }
            WatchCacheSubject::Crd {
                crd_uid,
                crd_uid_len,
                obj_uid,
                obj_uid_len,
                ..
            } => {
                h.write(crd_uid.get(..usize::from(*crd_uid_len)).unwrap_or_default());
                h.write(obj_uid.get(..usize::from(*obj_uid_len)).unwrap_or_default());
            }
            WatchCacheSubject::CrdRaw {
                crd_uid,
                crd_uid_len,
                key: storage_key,
                ..
            } => {
                h.write(crd_uid.get(..usize::from(*crd_uid_len)).unwrap_or_default());
                h.write(storage_key);
            }
            WatchCacheSubject::CrdBookmark {
                crd_uid,
                crd_uid_len,
                ..
            } => {
                h.write(crd_uid.get(..usize::from(*crd_uid_len)).unwrap_or_default());
            }
        }
        let idx = usize::try_from(h.finish()).unwrap_or(0) & (WATCH_FRAME_CACHE_SHARDS - 1);
        let [first, ..] = &self.shards;
        self.shards.get(idx).unwrap_or(first)
    }

    pub(crate) fn get(&self, key: &WatchCacheKey) -> Option<CachedFrame> {
        self.shard_for(key)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
    }

    pub(crate) fn insert(&self, key: WatchCacheKey, frame: CachedFrame) {
        self.shard_for(&key)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, frame);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn watch_frame_cache_ring_eviction_and_backward_shift_integrity() {
        let mut inner = WatchFrameCacheInner::default();
        let make_key = |rev: u64| WatchCacheKey {
            subject: WatchCacheSubject::BuiltinRaw {
                resource: ResourceId::Pods,
                key: Bytes::from_static(b"/registry/pods/default/p0"),
                entry_mod_rev: rev,
                event_rev: rev,
                service_ip_mode: 0,
            },
            event: EventType::Modified,
            format: WireFormat::Json,
            target: WatchCacheTarget::Object,
        };
        let make_frame = |rev: u64| {
            let b = Bytes::from(format!("rev-{rev}"));
            let n = b.len();
            CachedFrame::from_parts(b, 0, n).unwrap()
        };

        // Insert >2x shard capacity to exercise wraparound FIFO eviction and
        // backward-shift deletion across overlapping probe chains.
        let total = u64::try_from(WATCH_FRAME_CACHE_SHARD_CAPACITY * 2 + 73).unwrap();
        for rev in 1..=total {
            inner.insert(make_key(rev), make_frame(rev));
        }
        let cap = u64::try_from(WATCH_FRAME_CACHE_SHARD_CAPACITY).unwrap();
        let first_live = total - cap + 1;
        for rev in 1..first_live {
            assert!(
                inner.get(&make_key(rev)).is_none(),
                "evicted rev {rev} should not be found"
            );
        }
        for rev in first_live..=total {
            let Some(got) = inner.get(&make_key(rev)) else {
                panic!("live rev {rev} missing after wraparound eviction");
            };
            assert_eq!(got.framed.as_ref(), format!("rev-{rev}").as_bytes());
        }
        // In-place overwrite preserves slot and updates frame without evicting neighbors.
        let overwrite_rev = first_live + 5;
        let updated = Bytes::from_static(b"updated");
        inner.insert(
            make_key(overwrite_rev),
            CachedFrame::from_parts(updated.clone(), 0, updated.len()).unwrap(),
        );
        let Some(got) = inner.get(&make_key(overwrite_rev)) else {
            panic!("overwritten entry missing");
        };
        assert_eq!(got.framed.as_ref(), b"updated");
        assert!(inner.get(&make_key(first_live)).is_some());
    }

    #[test]
    fn watch_frame_cache_enforces_byte_budget_and_skips_oversized_frames() {
        let mut inner = WatchFrameCacheInner::with_limits(100, 60);
        let make_key = |rev: u64| WatchCacheKey {
            subject: WatchCacheSubject::BuiltinRaw {
                resource: ResourceId::ConfigMaps,
                key: Bytes::from_static(b"/registry/configmaps/default/cm"),
                entry_mod_rev: rev,
                event_rev: rev,
                service_ip_mode: 0,
            },
            event: EventType::Modified,
            format: WireFormat::Json,
            target: WatchCacheTarget::Object,
        };
        let make_sized = |len: usize, fill: u8| {
            let b = Bytes::from(vec![fill; len]);
            CachedFrame::from_parts(b, 0, len).unwrap()
        };

        // Oversized single frame (> max_entry_bytes = 60) is skipped cleanly.
        inner.insert(make_key(1), make_sized(61, b'x'));
        assert!(inner.get(&make_key(1)).is_none());
        assert_eq!(inner.live_bytes, 0);

        // Two 40-byte entries fit inside the 100-byte shard budget.
        inner.insert(make_key(2), make_sized(40, b'a'));
        inner.insert(make_key(3), make_sized(40, b'b'));
        assert_eq!(inner.live_bytes, 80);

        // Inserting a 50-byte entry evicts key(2) (40B) so 40 + 50 = 90 <= 100.
        inner.insert(make_key(4), make_sized(50, b'c'));
        assert!(inner.get(&make_key(2)).is_none());
        assert!(inner.get(&make_key(3)).is_some());
        assert!(inner.get(&make_key(4)).is_some());
        assert_eq!(inner.live_bytes, 90);

        // Overwriting key(4) from 50B -> 60B brings total to 100B (fits without evicting key(3)).
        inner.insert(make_key(4), make_sized(60, b'd'));
        assert!(inner.get(&make_key(3)).is_some());
        assert_eq!(inner.get(&make_key(4)).unwrap().framed.len(), 60);
        assert_eq!(inner.live_bytes, 100);

        // Overwriting key(3) from 40B -> 50B evicts key(4) so 50 <= 100 holds.
        inner.insert(make_key(3), make_sized(50, b'e'));
        assert!(inner.get(&make_key(3)).is_some());
        assert!(inner.get(&make_key(4)).is_none());
        assert_eq!(inner.live_bytes, 50);

        inner.clear();
        assert_eq!(inner.live_bytes, 0);
        assert!(inner.get(&make_key(3)).is_none());
    }
}
