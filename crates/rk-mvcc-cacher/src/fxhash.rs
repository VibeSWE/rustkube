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

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_bytes(bytes: &[u8]) -> u64 {
        let mut h = FxHasher::default();
        h.write(bytes);
        h.finish()
    }

    #[test]
    fn fmix64_and_add_match_golden_vectors() {
        assert_eq!(fmix64(0xdead_beef_cafe_babe), 0x7082_9950_08f0_c48c);

        // Two words with overlapping set bits distinguish `^` from `|` and `&`.
        let mut h = FxHasher::default();
        h.write_u64(0x1234_5678_9abc_def0);
        h.write_u64(u64::MAX);
        assert_eq!(h.finish(), 0xddee_7977_fb22_d92c);
    }

    #[test]
    fn write_slices_and_int_methods_match_golden_vectors() {
        let sample: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let expected: [(usize, u64); 12] = [
            (0, 0x0000_0000_0000_0000),
            (1, 0x37e8_d294_6949_7cd2),
            (2, 0x602e_8ca8_338c_4484),
            (3, 0x1990_80cb_6793_5870),
            (4, 0xa4df_e4f8_294f_d94c),
            (5, 0xd9b7_8453_a807_21d1),
            (6, 0x60f9_2fad_11bd_cf63),
            (7, 0x7f9a_238f_0a8d_b627),
            (8, 0x6359_2af0_530d_e21e),
            (9, 0xc11f_3d61_d5f6_9dcd),
            (15, 0xcf38_f2fd_713b_33fd),
            (16, 0x10e3_14d1_f591_095d),
        ];
        for (len, want) in expected {
            let slice = sample.get(..len).expect("sample length in bounds");
            assert_eq!(hash_bytes(slice), want, "len={len}");
        }

        let mut h = FxHasher::default();
        h.write_u8(0x5a);
        assert_eq!(h.finish(), 0x020e_36b0_6382_1cce);

        let mut h = FxHasher::default();
        h.write_u16(0x5a3c);
        assert_eq!(h.finish(), 0xac59_a081_e013_21da);

        let mut h = FxHasher::default();
        h.write_u32(0x1234_5678);
        assert_eq!(h.finish(), 0x91f4_bd86_aa24_4b6e);

        let mut h = FxHasher::default();
        h.write_u64(0x1234_5678_9abc_def0);
        assert_eq!(h.finish(), 0x5483_f71e_308a_13e3);

        let mut h = FxHasher::default();
        h.write_usize(0x0012_3456);
        assert_eq!(h.finish(), 0x033f_9ead_5026_6090);
    }
}
