//! The I/O seam: [`BlockStore`] (static dispatch), [`AlignedBuf`] and the in-memory
//! [`MemStore`].
//!
//! The engine ([`crate::WalEngine`]) is generic over `S: BlockStore` and is monomorphised per
//! backend — no `dyn` anywhere on the commit path. The **same** recovery, rotation, recycling
//! and group-commit code therefore runs against:
//!
//! * [`crate::LinuxDirectStore`] — real files (`O_DIRECT`, `RWF_DSYNC` / `O_DSYNC` /
//!   `fdatasync`, `FS_NOCOW_FL`, `flock`), and
//! * the `SimWalStore` adapter in `tests/dst_wal_crash.rs` over `rk_dst::SimBlockDevice`
//!   (sector-granular power loss: torn, reordered and garbled unflushed sectors).
//!
//! ## `BlockStore` contract
//! * A store is a ring of `slots` files of exactly `segment_len` bytes each, reading as zeros
//!   when new (preallocated without writing data). Missing / never-written regions read as
//!   zeros.
//! * Every `offset` and every buffer length passed by the engine is a multiple of [`BLOCK`],
//!   and every buffer comes from an [`AlignedBuf`] (`O_DIRECT`-safe).
//! * [`BlockStore::write_durable`] returns `Ok` **only** once the bytes survive power loss; an
//!   `Err` means the bytes may or may not be durable (the engine poisons itself).
//! * Writes to distinct blocks are independent; a single call may tear at sector granularity on
//!   power loss (the frame CRC detects it).
//! * [`BlockStore::prepare_for_writes`] runs once, **after** recovery validated the ring and
//!   before the first write (recover-before-mutate): create missing slots, apply `FS_NOCOW_FL`,
//!   probe the sync mode.

use crate::error::{Result, WalErrorKind, err};
use crate::frame::{
    BLOCK, MAX_FRAME_BYTES, MAX_SEGMENT_LEN, MIN_SEGMENT_LEN, SCRATCH_KEEP, align_up,
};

/// Ring geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Bytes per segment (multiple of [`BLOCK`], `MIN_SEGMENT_LEN ..= MAX_SEGMENT_LEN`).
    pub segment_len: u64,
    /// Ring slots (`>= 2`).
    pub slots: u32,
}

const _: () = assert!(core::mem::size_of::<Geometry>() <= 16);
const _: () = assert!(core::mem::size_of::<AlignedBuf>() <= 48);

impl Geometry {
    /// Validates the geometry.
    pub fn validate(self) -> Result<Self> {
        if self.slots < 2
            || !self.segment_len.is_multiple_of(BLOCK as u64)
            || self.segment_len < MIN_SEGMENT_LEN
            || self.segment_len > MAX_SEGMENT_LEN
        {
            return Err(err(WalErrorKind::InvalidConfig, "invalid WAL geometry"));
        }
        Ok(self)
    }
}

/// A block device holding the segment ring (see the module docs for the contract).
pub trait BlockStore {
    /// Ring geometry (constant for the store's lifetime).
    fn geometry(&self) -> Geometry;

    /// Reads exactly `buf.len()` bytes at `offset` of `slot`.
    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> Result<()>;

    /// Writes `data` at `offset` of `slot` and returns only once it is durable.
    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> Result<()>;

    /// Writes `data` at `offset` of `slot` without waiting for a durability barrier
    /// yet. Callers MUST follow staged writes to `slot` with [`Self::sync_slot`]
    /// before treating them as durable (and before activating any newer segment).
    ///
    /// Default implementation falls back to [`Self::write_durable`].
    fn write_staged(&mut self, slot: u32, offset: u64, data: &[u8]) -> Result<()> {
        self.write_durable(slot, offset, data)
    }

    /// Flushes all prior [`Self::write_staged`] writes to `slot` to durable media.
    ///
    /// Default is a no-op (matching the default [`Self::write_staged`]).
    fn sync_slot(&mut self, _slot: u32) -> Result<()> {
        Ok(())
    }

    /// One-time transition from the read-only recovery phase to the write phase.
    fn prepare_for_writes(&mut self) -> Result<()> {
        Ok(())
    }

    /// `true` when `slot` was freshly preallocated as all-zero in this open and has not
    /// been written since, so next-slot preparation can skip re-reading its data region.
    fn is_slot_freshly_zero(&self, _slot: u32) -> bool {
        false
    }
}

/// A borrowed store is a store: tests and callers that must inspect the media after a refused
/// or failed [`crate::WalEngine::open`] pass `&mut store` and keep ownership.
impl<S: BlockStore + ?Sized> BlockStore for &mut S {
    fn geometry(&self) -> Geometry {
        (**self).geometry()
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read_at(slot, offset, buf)
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> Result<()> {
        (**self).write_durable(slot, offset, data)
    }

    fn write_staged(&mut self, slot: u32, offset: u64, data: &[u8]) -> Result<()> {
        (**self).write_staged(slot, offset, data)
    }

    fn sync_slot(&mut self, slot: u32) -> Result<()> {
        (**self).sync_slot(slot)
    }

    fn prepare_for_writes(&mut self) -> Result<()> {
        (**self).prepare_for_writes()
    }

    fn is_slot_freshly_zero(&self, slot: u32) -> bool {
        (**self).is_slot_freshly_zero(slot)
    }
}

/// Largest [`AlignedBuf`]: one maximal frame / read window.
pub const MAX_ALIGNED_BUF: usize = MAX_FRAME_BYTES;

/// A zeroed, [`BLOCK`]-aligned byte buffer usable for `O_DIRECT` I/O without `unsafe`
/// (over-allocate one block and window it at the aligned offset; the `Vec` is never resized in
/// place, so the window stays aligned when the struct moves).
#[derive(Debug)]
pub struct AlignedBuf {
    raw: Vec<u8>,
    off: usize,
    len: usize,
}

impl AlignedBuf {
    /// `len` zeroed bytes (rounded up to [`BLOCK`], clamped to `[BLOCK, MAX_ALIGNED_BUF]`).
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        let len = align_up(len.clamp(BLOCK, MAX_ALIGNED_BUF)).unwrap_or(BLOCK);
        let raw = vec![0u8; len + BLOCK];
        let off = raw.as_ptr().align_offset(BLOCK);
        // `align_offset` on a `u8` pointer is always computable at run time; an impossible
        // answer degrades to an unaligned window (O_DIRECT then fails with EINVAL, never UB).
        let off = if off < BLOCK { off } else { 0 };
        Self { raw, off, len }
    }

    /// Usable length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Always `false` (at least one block).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Grows (power-of-two up to [`SCRATCH_KEEP`], then [`SCRATCH_KEEP`] multiples) to at
    /// least `len` bytes, dropping the old buffer before allocating the replacement.
    pub fn ensure(&mut self, len: usize) -> Result<()> {
        if len > MAX_ALIGNED_BUF {
            return Err(err(
                WalErrorKind::InvalidConfig,
                "buffer request over the frame cap",
            ));
        }
        if len > self.len {
            let want = if len <= SCRATCH_KEEP {
                len.checked_next_power_of_two().unwrap_or(SCRATCH_KEEP)
            } else {
                let rem = len % SCRATCH_KEEP;
                if rem == 0 {
                    len
                } else {
                    len.saturating_add(SCRATCH_KEEP - rem)
                }
            };
            // Drop the old backing Vec before allocating the replacement so old + new are
            // never held simultaneously.
            self.raw = Vec::new();
            self.off = 0;
            self.len = 0;
            *self = Self::zeroed(want.min(MAX_ALIGNED_BUF));
        }
        Ok(())
    }

    /// Drops a grown buffer back to [`SCRATCH_KEEP`] (call when idle; template 4).
    pub fn shrink_idle(&mut self) {
        if self.len > SCRATCH_KEEP {
            self.raw = Vec::new();
            self.off = 0;
            self.len = 0;
            *self = Self::zeroed(SCRATCH_KEEP);
        }
    }

    /// The aligned bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.raw
            .get(self.off..self.off.saturating_add(self.len))
            .unwrap_or_default()
    }

    /// The aligned bytes, mutably.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let end = self.off.saturating_add(self.len);
        self.raw.get_mut(self.off..end).unwrap_or_default()
    }
}

/// Volatile in-memory store (unit tests, alloc tests, property tests). Not durable.
#[derive(Clone, Debug)]
pub struct MemStore {
    geo: Geometry,
    images: Vec<Vec<u8>>,
    writes: u64,
}

const _: () = assert!(core::mem::size_of::<MemStore>() <= 64);

impl MemStore {
    /// Zero-filled ring.
    pub fn new(geo: Geometry) -> Result<Self> {
        let geo = geo.validate()?;
        let len = usize::try_from(geo.segment_len)
            .map_err(|_e| err(WalErrorKind::InvalidConfig, "segment_len over usize"))?;
        let slots = usize::try_from(geo.slots)
            .map_err(|_e| err(WalErrorKind::InvalidConfig, "slots over usize"))?;
        Ok(Self {
            geo,
            images: vec![vec![0u8; len]; slots],
            writes: 0,
        })
    }

    /// Segment images in slot order.
    #[must_use]
    pub fn images(&self) -> &[Vec<u8>] {
        &self.images
    }

    /// Mutable segment image (corruption tests).
    pub fn image_mut(&mut self, slot: u32) -> Option<&mut Vec<u8>> {
        self.images.get_mut(usize::try_from(slot).ok()?)
    }

    /// Durable writes performed.
    #[must_use]
    pub fn writes(&self) -> u64 {
        self.writes
    }

    fn range(&mut self, slot: u32, offset: u64, len: usize) -> Result<&mut [u8]> {
        let img = usize::try_from(slot)
            .ok()
            .and_then(|s| self.images.get_mut(s))
            .ok_or_else(|| err(WalErrorKind::Io, "slot out of range"))?;
        let start = usize::try_from(offset).map_err(|_e| err(WalErrorKind::Io, "offset"))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| err(WalErrorKind::Io, "range overflow"))?;
        img.get_mut(start..end)
            .ok_or_else(|| err(WalErrorKind::Io, "range past segment end"))
    }
}

impl BlockStore for MemStore {
    fn geometry(&self) -> Geometry {
        self.geo
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> Result<()> {
        let src = self.range(slot, offset, buf.len())?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> Result<()> {
        self.range(slot, offset, data.len())?.copy_from_slice(data);
        self.writes += 1;
        Ok(())
    }
}
