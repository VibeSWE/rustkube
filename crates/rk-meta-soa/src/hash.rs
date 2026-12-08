//! Std-only FxHash-style hasher with a full-avalanche finalizer.
//!
//! Used for small fixed-width keys built from interner-assigned integers
//! (e.g. [`crate::ObjectKey`] = `(gvk: u16, ns: SymId, name: SymId)`), where
//! SipHash's keyed DoS resistance buys nothing but costs a full SipHash-1-3
//! pass per lookup.
//!
//! **HashDoS model:** callers must only hash values the attacker cannot choose
//! directly. [`crate::SymId`]s are dense slot indices handed out by
//! [`crate::SymbolTable`] in allocation order (or recycled from its free list);
//! they never depend on string content, so a client controlling object names
//! controls *which* objects exist but not the hashed integers. Do not use this
//! hasher for attacker-supplied strings or bytes.
//!
//! Construction: per word, `h = (rotl(h, 5) ^ word) * K` (FxHash), then a
//! murmur3 `fmix64` finalizer in [`Hasher::finish`] so both the low bits
//! (SwissTable bucket index) and the top 7 bits (SwissTable tag) are well mixed.
//! Deterministic across runs and platforms (no random seed), which keeps
//! deterministic-simulation replays stable.

use core::hash::{BuildHasherDefault, Hasher};

/// FxHash multiplier (`rustc-hash` 1.x).
const FX_K: u64 = 0x517c_c1b7_2722_0a95;

/// FxHash-style word hasher with an `fmix64` finalizer. See the module docs for
/// the HashDoS model.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct FxMixHasher {
    h: u64,
}

/// [`core::hash::BuildHasher`] for [`FxMixHasher`] (stateless, deterministic).
pub(crate) type FxMixBuildHasher = BuildHasherDefault<FxMixHasher>;

impl FxMixHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.h = (self.h.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

/// murmur3 64-bit finalizer (a bijection with full avalanche).
#[inline]
const fn fmix64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

impl Hasher for FxMixHasher {
    #[inline]
    fn finish(&self) -> u64 {
        fmix64(self.h)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        // Little-endian 8-byte words; the tail word carries its length in the top
        // byte so `[1, 2]` and `[1, 2, 0]` hash differently.
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let mut word = [0u8; 8];
            for (dst, &src) in word.iter_mut().zip(chunk) {
                *dst = src;
            }
            self.add(u64::from_le_bytes(word));
        }
        let tail = chunks.remainder();
        if !tail.is_empty() {
            let mut word = [0u8; 8];
            for (dst, &src) in word.iter_mut().zip(tail) {
                *dst = src;
            }
            let len_tag = u64::from(u8::try_from(tail.len()).unwrap_or(u8::MAX)) << 56;
            self.add(u64::from_le_bytes(word) ^ len_tag);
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
    use core::hash::{BuildHasher, Hash};

    fn hash_of<T: Hash>(v: &T) -> u64 {
        FxMixBuildHasher::default().hash_one(v)
    }

    #[test]
    fn deterministic_and_order_sensitive() {
        assert_eq!(hash_of(&(1u16, 2u32, 3u32)), hash_of(&(1u16, 2u32, 3u32)));
        assert_ne!(hash_of(&(1u16, 2u32, 3u32)), hash_of(&(1u16, 3u32, 2u32)));
        assert_ne!(
            hash_of(&[1u8, 2].as_slice()),
            hash_of(&[1u8, 2, 0].as_slice())
        );
    }

    #[test]
    fn fmix64_fixes_zero_and_is_injective_on_sample() {
        assert_eq!(fmix64(0), 0);
        let mut h = FxMixHasher::default();
        h.write_u64(0);
        assert_eq!(h.finish(), 0, "rotl(0) ^ 0 * K = 0 and fmix64(0) = 0");
        // Bijection spot check: distinct inputs, distinct outputs.
        let outs: std::collections::BTreeSet<u64> = (0..4096u64).map(fmix64).collect();
        assert_eq!(outs.len(), 4096);
    }

    /// Dense interner-style keys spread evenly over SwissTable buckets (low bits)
    /// and tags (top 7 bits).
    #[test]
    fn dense_object_keys_spread_over_buckets_and_tags() {
        const N: u32 = 10_000;
        const BUCKETS: usize = 16_384;
        let mut buckets = vec![0u32; BUCKETS];
        let mut tags = [0u32; 128];
        let mut distinct = std::collections::BTreeSet::new();
        for i in 0..N {
            let key = (1u16, 1 + i % 10, 11 + i);
            let h = hash_of(&key);
            distinct.insert(h);
            let b = usize::try_from(h).unwrap() & (BUCKETS - 1);
            buckets[b] += 1;
            tags[usize::try_from(h >> 57).unwrap()] += 1;
        }
        assert_eq!(distinct.len(), 10_000, "no full 64-bit collisions");
        let max_bucket = buckets.iter().copied().max().unwrap();
        assert!(max_bucket <= 12, "bucket max load {max_bucket}");
        // Uniform expectation is 10_000 / 128 ~= 78 per tag.
        let (lo, hi) = (
            tags.iter().copied().min().unwrap(),
            tags.iter().copied().max().unwrap(),
        );
        assert!(lo >= 30 && hi <= 140, "tag spread {lo}..={hi}");
    }
}
