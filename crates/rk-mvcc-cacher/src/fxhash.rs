//! Fast, deterministic, std-only FxHash-style hasher with a full-avalanche
//! `fmix64` finalizer for internal `rk-mvcc-cacher` hash maps (`DeltaRing`
//! per-key revision index and `Registry` watch prefix buckets).
//!
//! Deterministic across runs and platforms (no random seed), preserving
//! deterministic-simulation (`rk-dst`) replay stability while giving uniform
//! SwissTable bucket and top-7-bit tag spread on shared-prefix K8s keys.

use core::hash::{BuildHasherDefault, Hasher};
use std::collections::HashMap;

/// FxHash multiplier (`rustc-hash` 1.x).
const FX_K: u64 = 0x517c_c1b7_2722_0a95;

/// Deterministic word-oriented FxHash hasher with an `fmix64` finalizer.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct FxHasher {
    h: u64,
}

/// Stateless [`core::hash::BuildHasher`] for [`FxHasher`].
pub(crate) type FxBuildHasher = BuildHasherDefault<FxHasher>;

/// [`HashMap`] using [`FxBuildHasher`].
pub(crate) type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

const _: () = assert!(core::mem::size_of::<FxHasher>() == 8);

impl FxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.h = (self.h.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

/// Murmur3 64-bit finalizer (full avalanche for SwissTable low bucket bits
/// and top 7 H2 tag bits).
#[inline]
const fn fmix64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        fmix64(self.h)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                self.add(u64::from_le_bytes(arr));
            }
        }
        let mut rem = chunks.remainder();
        if rem.len() >= 4 {
            if let Some((head, tail)) = rem.split_at_checked(4) {
                if let Ok(arr) = <[u8; 4]>::try_from(head) {
                    self.add(u64::from(u32::from_le_bytes(arr)));
                }
                rem = tail;
            }
        }
        if rem.len() >= 2 {
            if let Some((head, tail)) = rem.split_at_checked(2) {
                if let Ok(arr) = <[u8; 2]>::try_from(head) {
                    self.add(u64::from(u16::from_le_bytes(arr)));
                }
                rem = tail;
            }
        }
        if let Some(&b) = rem.first() {
            self.add(u64::from(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(u64::try_from(i).unwrap_or(u64::MAX));
    }
}
