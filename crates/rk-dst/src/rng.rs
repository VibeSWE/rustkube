//! SplitMix64 deterministic RNG.
//!
//! Every random choice in a simulation flows from one `u64` seed, so a failing seed
//! replays bit-for-bit (`DST_SEED=<seed> DST_ITERS=1`). Replays require the same
//! source revision: adding or reordering RNG calls changes the corpus.

use core::ops::Range;

/// SplitMix64 generator (Steele, Lea & Flood 2014).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DstRng {
    state: u64,
}

impl DstRng {
    /// Seeded generator.
    pub const fn new(seed: u64) -> Self {
        DstRng { state: seed }
    }

    /// Next 64 random bits.
    pub fn gen_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform value in `range` (Lemire multiply-shift; `range` must be non-empty).
    pub fn gen_range(&mut self, range: Range<u64>) -> u64 {
        assert!(
            range.start < range.end,
            "gen_range on empty range {range:?}"
        );
        let span = range.end - range.start;
        range.start + ((u128::from(self.gen_u64()) * u128::from(span)) >> 64) as u64
    }

    /// Uniform index in `0..len` (`len > 0`).
    pub fn gen_index(&mut self, len: usize) -> usize {
        usize::try_from(self.gen_range(0..len as u64)).unwrap_or(0)
    }

    /// Fair coin.
    pub fn gen_bool(&mut self) -> bool {
        self.gen_u64() >> 63 == 1
    }

    /// `true` with probability `numerator / denominator`.
    pub fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        assert!(denominator > 0, "chance with zero denominator");
        numerator > 0 && self.gen_range(0..denominator) < numerator
    }

    /// Fisher–Yates shuffle.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.gen_index(i + 1);
            items.swap(i, j);
        }
    }

    /// Pick one element.
    pub fn choose<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            None
        } else {
            Some(&items[self.gen_index(items.len())])
        }
    }

    /// Derive an independent child stream (stable for a given `salt`).
    pub fn fork(&mut self, salt: u64) -> DstRng {
        DstRng::new(self.gen_u64() ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix_reference_vector() {
        // Reference output of SplitMix64 seeded with 0.
        let mut r = DstRng::new(0);
        assert_eq!(r.gen_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(r.gen_u64(), 0x6e78_9e6a_a1b9_65f4);
    }

    #[test]
    fn helpers_are_deterministic_and_in_range() {
        let (mut a, mut b) = (DstRng::new(7), DstRng::new(7));
        for _ in 0..1000 {
            let x = a.gen_range(3..9);
            assert!((3..9).contains(&x));
            assert_eq!(x, b.gen_range(3..9));
        }
        let mut v: Vec<u32> = (0..10).collect();
        a.shuffle(&mut v);
        let mut sorted = v.clone();
        sorted.sort();
        assert_eq!(sorted, (0..10).collect::<Vec<_>>());
        assert!(!a.chance(0, 5));
        assert!(a.chance(5, 5));
    }
}
