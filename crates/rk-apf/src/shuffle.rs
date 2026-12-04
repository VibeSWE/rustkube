//! Deterministic shuffle-sharding dealer (upstream
//! `k8s.io/apiserver/pkg/util/shufflesharding`).
//!
//! Deals `hand_size` distinct queue indices from `0..deck_size` without
//! replacement using mixed-radix extraction with SplitMix64 entropy refresh.
//! Hands up to [`MAX_STACK_HAND`] queues require zero heap allocation.

use crate::hash::splitmix64;

/// Maximum `hand_size` stored inline without heap allocation.
pub const MAX_STACK_HAND: usize = 32;

/// A dealt hand of distinct queue indices in `0..deck_size` (sorted ascending).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hand {
    inline: [usize; MAX_STACK_HAND],
    len: usize,
    overflow: Option<Vec<usize>>,
}

impl Hand {
    /// Returns the dealt queue indices as a slice (guaranteed strictly sorted,
    /// duplicate-free, and within `0..deck_size`).
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[usize] {
        if let Some(ref v) = self.overflow {
            v.as_slice()
        } else {
            self.inline.get(..self.len).unwrap_or(&[])
        }
    }

    /// Number of queues in the hand.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Returns `true` if the hand is empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Iterates over the queue indices in the hand.
    #[inline]
    pub fn iter(&self) -> core::slice::Iter<'_, usize> {
        self.as_slice().iter()
    }
}

/// Deterministic shuffle-sharding dealer choosing `hand_size` distinct queues
/// from `deck_size` total queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dealer {
    deck_size: usize,
    hand_size: usize,
}

const _: () = assert!(core::mem::size_of::<Dealer>() <= 16);

impl Dealer {
    /// Constructs a validated dealer.
    ///
    /// Returns `None` if `deck_size == 0`, `hand_size == 0`, or
    /// `hand_size > deck_size`.
    #[must_use]
    pub const fn try_new(deck_size: usize, hand_size: usize) -> Option<Self> {
        if deck_size == 0 || hand_size == 0 || hand_size > deck_size {
            return None;
        }
        Some(Self {
            deck_size,
            hand_size,
        })
    }

    /// Constructs a dealer clamping `deck_size >= 1` and `1 <= hand_size <= deck_size`.
    #[must_use]
    pub const fn new_clamped(deck_size: usize, hand_size: usize) -> Self {
        let deck = if deck_size == 0 { 1 } else { deck_size };
        let hand = if hand_size == 0 {
            1
        } else if hand_size > deck {
            deck
        } else {
            hand_size
        };
        Self {
            deck_size: deck,
            hand_size: hand,
        }
    }

    /// Total number of queues in the deck.
    #[inline]
    #[must_use]
    pub const fn deck_size(self) -> usize {
        self.deck_size
    }

    /// Number of queues dealt per flow.
    #[inline]
    #[must_use]
    pub const fn hand_size(self) -> usize {
        self.hand_size
    }

    /// Deterministically deals `hand_size` distinct queue indices in
    /// `0..deck_size` from a 64-bit flow hash.
    ///
    /// Uses sorted-insertion bijection over the shrinking remaining deck
    /// `deck_size - i`, guaranteeing zero duplicates and uniform distribution
    /// over all `C(deck_size, hand_size)` hands.
    #[must_use]
    pub fn deal(self, hash_value: u64) -> Hand {
        if self.hand_size <= MAX_STACK_HAND {
            self.deal_inline(hash_value)
        } else {
            self.deal_heap(hash_value)
        }
    }

    fn deal_inline(self, hash_value: u64) -> Hand {
        let mut slots = [0usize; MAX_STACK_HAND];
        let mut len = 0usize;
        let mut state = hash_value;
        let mut rem_entropy = hash_value;

        for step in 0..self.hand_size {
            let rem = self.deck_size - step;
            let rem_u64 = rem as u64;
            // Refresh entropy whenever remaining quotient gets small so every
            // draw stays uniform even for large decks/hands.
            if rem_entropy < rem_u64.saturating_mul(256) {
                state = splitmix64(state ^ (step as u64));
                rem_entropy = state;
            }
            let pick_u64 = rem_entropy % rem_u64;
            rem_entropy /= rem_u64;
            let mut card = usize::try_from(pick_u64).unwrap_or(0);

            // Map `card` in `0..rem` onto the `card`-th undealt index by
            // skipping every already-dealt card `<= card` (stored sorted).
            let mut insert_pos = len;
            for (idx, &prev) in slots.get(..len).unwrap_or(&[]).iter().enumerate() {
                if prev <= card {
                    card += 1;
                } else {
                    insert_pos = idx;
                    break;
                }
            }

            // Shift `[insert_pos..len]` right by one slot without indexing.
            if let Some(tail) = slots.get_mut(insert_pos..=len) {
                tail.rotate_right(1);
                if let Some(slot) = tail.first_mut() {
                    *slot = card;
                }
            }
            len += 1;
        }

        Hand {
            inline: slots,
            len,
            overflow: None,
        }
    }

    fn deal_heap(self, hash_value: u64) -> Hand {
        let mut chosen = Vec::with_capacity(self.hand_size);
        let mut state = hash_value;
        let mut rem_entropy = hash_value;

        for step in 0..self.hand_size {
            let rem = self.deck_size - step;
            let rem_u64 = rem as u64;
            if rem_entropy < rem_u64.saturating_mul(256) {
                state = splitmix64(state ^ (step as u64));
                rem_entropy = state;
            }
            let pick_u64 = rem_entropy % rem_u64;
            rem_entropy /= rem_u64;
            let mut card = usize::try_from(pick_u64).unwrap_or(0);

            let mut insert_pos = chosen.len();
            for (idx, &prev) in chosen.iter().enumerate() {
                if prev <= card {
                    card += 1;
                } else {
                    insert_pos = idx;
                    break;
                }
            }
            // Keep `chosen` sorted via push + tail rotate (avoids `Vec::insert`).
            chosen.push(card);
            if let Some(tail) = chosen.get_mut(insert_pos..) {
                tail.rotate_right(1);
            }
        }

        Hand {
            inline: [0; MAX_STACK_HAND],
            len: 0,
            overflow: Some(chosen),
        }
    }
}
