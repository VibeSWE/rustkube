//! Flat open-addressed string interner ([`StrTable`]) and `[u32; 3]`-keyed
//! index ([`KeyMap`]) — zero-dependency, allocation-free lookups.
//!
//! `StrTable::lookup3(a, b, c)` finds the symbol of the *concatenation*
//! `a + b + c` without materialising it, which lets the evaluator resolve
//! `resource + "/" + subresource` with zero heap allocations.

/// Interned string symbol (dense index into the table).
pub(crate) type Sym = u32;

const EMPTY_SLOT: u32 = 0;
const FNV_OFFSET: u32 = 0x811c_9dc5;
const FNV_PRIME: u32 = 0x0100_0193;

#[inline]
pub(crate) fn ix(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// `true` if `n` is addressable by a `u32` offset / length / index.
#[inline]
pub(crate) fn fits_u32(n: usize) -> bool {
    u32::try_from(n).is_ok()
}

/// `u32` view of a pool offset for [`crate::snapshot`] spans.
///
/// Saturates instead of panicking, but a saturated value can never be
/// *published*: `SnapshotBuilder::try_build` rejects the whole snapshot (via
/// [`fits_u32`] on every pool length) before any span is read, and pools only
/// grow, so every span recorded during compilation is exact whenever the
/// final extents fit.
#[inline]
pub(crate) fn span_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

/// Symbol returned by [`StrTable::intern`] once the table overflowed; never
/// resolvable (the snapshot is rejected before publication).
pub(crate) const OVERFLOW_SYM: Sym = u32::MAX;

#[inline]
fn fnv_extend(mut h: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

#[inline]
fn finish(h: u32) -> u32 {
    // Murmur3 fmix32 so low bits are well distributed for power-of-two masks.
    let mut h = h ^ (h >> 16);
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

/// Open-addressed (linear probing) string interner over one contiguous arena.
#[derive(Clone, Debug, Default)]
pub(crate) struct StrTable {
    arena: String,
    /// `(start, len)` byte span of each symbol inside `arena`.
    spans: Vec<(u32, u32)>,
    hashes: Vec<u32>,
    /// `0` = empty, otherwise `sym + 1`.
    slots: Vec<u32>,
    /// Set once a string could not be represented with `u32` offsets; the
    /// owning snapshot build then fails instead of aliasing symbols.
    overflow: bool,
    /// Test-only arena byte limit (`0` = the `u32::MAX` default).
    #[cfg(test)]
    byte_limit: usize,
}

impl StrTable {
    pub(crate) fn len(&self) -> usize {
        self.spans.len()
    }

    pub(crate) fn arena_bytes(&self) -> usize {
        self.arena.len()
    }

    /// Reclaims geometric growth slack once the table is frozen in a snapshot.
    pub(crate) fn shrink_to_fit(&mut self) {
        self.arena.shrink_to_fit();
        self.spans.shrink_to_fit();
        self.hashes.shrink_to_fit();
    }

    #[cfg(test)]
    pub(crate) fn spare_capacity_bytes(&self) -> usize {
        (self.arena.capacity() - self.arena.len())
            + (self.spans.capacity() - self.spans.len()) * core::mem::size_of::<(u32, u32)>()
            + (self.hashes.capacity() - self.hashes.len()) * core::mem::size_of::<u32>()
    }

    /// `true` if an [`StrTable::intern`] call could not be represented.
    pub(crate) fn overflowed(&self) -> bool {
        self.overflow
    }

    #[cfg(test)]
    pub(crate) fn set_byte_limit(&mut self, limit: usize) {
        self.byte_limit = limit;
    }

    fn max_arena_bytes(&self) -> usize {
        #[cfg(test)]
        if self.byte_limit != 0 {
            return self.byte_limit;
        }
        ix(u32::MAX)
    }

    /// Resolves a symbol back to its string (`""` for unknown symbols).
    pub(crate) fn resolve(&self, sym: Sym) -> &str {
        let Some(&(start, len)) = self.spans.get(ix(sym)) else {
            return "";
        };
        let start = ix(start);
        self.arena.get(start..start + ix(len)).unwrap_or("")
    }

    fn hash3(a: &str, b: &str, c: &str) -> u32 {
        let h = fnv_extend(FNV_OFFSET, a.as_bytes());
        let h = fnv_extend(h, b.as_bytes());
        finish(fnv_extend(h, c.as_bytes()))
    }

    /// Single-slice hash (the common `get` case): identical to
    /// `hash3(s, "", "")` without hashing two empty slices.
    #[inline]
    fn hash1(s: &str) -> u32 {
        finish(fnv_extend(FNV_OFFSET, s.as_bytes()))
    }

    fn eq3(&self, sym: Sym, a: &str, b: &str, c: &str) -> bool {
        let s = self.resolve(sym).as_bytes();
        let (la, lb) = (a.len(), b.len());
        s.len() == la + lb + c.len()
            && s.get(..la) == Some(a.as_bytes())
            && s.get(la..la + lb) == Some(b.as_bytes())
            && s.get(la + lb..) == Some(c.as_bytes())
    }

    /// Symbol of `a + b + c`, if interned. Allocation-free.
    pub(crate) fn lookup3(&self, a: &str, b: &str, c: &str) -> Option<Sym> {
        let mask = self.slots.len().checked_sub(1)?;
        let h = Self::hash3(a, b, c);
        let mut i = ix(h) & mask;
        for _ in 0..=mask {
            let slot = *self.slots.get(i)?;
            if slot == EMPTY_SLOT {
                return None;
            }
            let sym = slot - 1;
            if self.hashes.get(ix(sym)) == Some(&h) && self.eq3(sym, a, b, c) {
                return Some(sym);
            }
            i = (i + 1) & mask;
        }
        None
    }

    /// Symbol of `s`, if interned. Allocation-free.
    ///
    /// Specialised `lookup3(s, "", "")`: one slice hash and a plain string
    /// comparison instead of hashing / comparing two empty components.
    #[inline]
    pub(crate) fn get(&self, s: &str) -> Option<Sym> {
        let mask = self.slots.len().checked_sub(1)?;
        let h = Self::hash1(s);
        let mut i = ix(h) & mask;
        for _ in 0..=mask {
            let slot = *self.slots.get(i)?;
            if slot == EMPTY_SLOT {
                return None;
            }
            let sym = slot - 1;
            if self.hashes.get(ix(sym)) == Some(&h) && self.resolve(sym) == s {
                return Some(sym);
            }
            i = (i + 1) & mask;
        }
        None
    }

    fn place(slots: &mut [u32], mask: usize, h: u32, sym: Sym) {
        let mut i = ix(h) & mask;
        for _ in 0..=mask {
            let Some(slot) = slots.get_mut(i) else {
                return;
            };
            if *slot == EMPTY_SLOT {
                *slot = sym + 1;
                return;
            }
            i = (i + 1) & mask;
        }
    }

    fn grow(&mut self) {
        let cap = (self.slots.len() * 2).max(16);
        let mut slots = vec![EMPTY_SLOT; cap];
        let mask = cap - 1;
        for (sym, &h) in (0u32..).zip(self.hashes.iter()) {
            Self::place(&mut slots, mask, h, sym);
        }
        self.slots = slots;
    }

    /// Interns `s`, returning its (stable) symbol.
    ///
    /// Offsets are checked, never saturated: a string whose end offset, length
    /// or symbol would not fit in `u32` (or the `sym + 1` slot encoding) is not
    /// stored, [`StrTable::overflowed`] becomes `true` and [`OVERFLOW_SYM`] is
    /// returned, so two strings can never alias one span.
    pub(crate) fn intern(&mut self, s: &str) -> Sym {
        if let Some(sym) = self.get(s) {
            return sym;
        }
        let end = self.arena.len().checked_add(s.len());
        let (Some(end), Ok(start), Ok(len), Ok(sym)) = (
            end,
            u32::try_from(self.arena.len()),
            u32::try_from(s.len()),
            u32::try_from(self.spans.len()),
        ) else {
            self.overflow = true;
            return OVERFLOW_SYM;
        };
        // `sym + 1` must fit a slot and never collide with `OVERFLOW_SYM`.
        if end > self.max_arena_bytes() || sym >= OVERFLOW_SYM - 1 {
            self.overflow = true;
            return OVERFLOW_SYM;
        }
        if (self.spans.len() + 1) * 2 > self.slots.len() {
            self.grow();
        }
        let h = Self::hash1(s);
        self.spans.push((start, len));
        self.arena.push_str(s);
        self.hashes.push(h);
        let mask = self.slots.len() - 1;
        Self::place(&mut self.slots, mask, h, sym);
        sym
    }
}

const KEY_EMPTY: u64 = u64::MAX;

const _: () = assert!(core::mem::size_of::<KeyMap>() <= 32);
const _: () = assert!(core::mem::size_of::<([u32; 3], u64)>() <= 24);

/// Open-addressed `[u32; 3] -> u64` map built once from unique keys.
///
/// Key and value are interleaved so one probe touches one cache line instead
/// of two arrays.
#[derive(Clone, Debug, Default)]
pub(crate) struct KeyMap {
    entries: Vec<([u32; 3], u64)>,
}

#[inline]
fn hash_key(k: [u32; 3]) -> u32 {
    let mut h: u64 = 0;
    for x in k {
        h = (h.rotate_left(5) ^ u64::from(x)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    finish(u32::try_from(h >> 32).unwrap_or(0) ^ u32::try_from(h & 0xffff_ffff).unwrap_or(0))
}

impl KeyMap {
    /// Builds a map from `len` `(key, value)` pairs with unique keys, consumed
    /// straight from `entries` so callers never collect a transient `Vec`;
    /// `value` must not be `u64::MAX`.
    ///
    /// `len` must be the exact pair count: it sizes the table (`2 * len`
    /// rounded up to a power of two, at least 8 slots — the same table a
    /// slice of `len` pairs produced), so the load factor stays `<= 1/2` and
    /// every pair gets a slot.
    pub(crate) fn build<I>(len: usize, entries: I) -> Self
    where
        I: IntoIterator<Item = ([u32; 3], u64)>,
    {
        let cap = (len * 2).next_power_of_two().max(8);
        let mut slots = vec![([0u32; 3], KEY_EMPTY); cap];
        let mask = cap - 1;
        let mut inserted = 0usize;
        for (k, v) in entries {
            inserted += 1;
            let mut i = ix(hash_key(k)) & mask;
            for _ in 0..cap {
                let Some(slot) = slots.get_mut(i) else {
                    break;
                };
                if slot.1 == KEY_EMPTY || slot.0 == k {
                    *slot = (k, v);
                    break;
                }
                i = (i + 1) & mask;
            }
        }
        debug_assert!(
            inserted <= len,
            "KeyMap::build: {inserted} pairs > len {len}"
        );
        Self { entries: slots }
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.entries.len()
    }

    /// Looks up `k`. Allocation-free.
    pub(crate) fn get(&self, k: [u32; 3]) -> Option<u64> {
        let mask = self.entries.len().checked_sub(1)?;
        let mut i = ix(hash_key(k)) & mask;
        for _ in 0..=mask {
            let &(slot_k, v) = self.entries.get(i)?;
            if v == KEY_EMPTY {
                return None;
            }
            if slot_k == k {
                return Some(v);
            }
            i = (i + 1) & mask;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interner_roundtrip_and_concat_lookup() {
        let mut t = StrTable::default();
        let words: Vec<String> = (0..500).map(|i| format!("w{i}")).collect();
        let syms: Vec<Sym> = words.iter().map(|w| t.intern(w)).collect();
        for (w, &s) in words.iter().zip(&syms) {
            assert_eq!(t.get(w), Some(s));
            assert_eq!(t.resolve(s), w);
            assert_eq!(t.intern(w), s);
        }
        let pl = t.intern("pods/log");
        assert_eq!(t.lookup3("pods", "/", "log"), Some(pl));
        assert_eq!(t.lookup3("pod", "s/", "log"), Some(pl));
        assert_eq!(t.lookup3("pods", "/", "lo"), None);
        assert_eq!(t.get("missing"), None);
        let empty = t.intern("");
        assert_eq!(t.get(""), Some(empty));
        assert_eq!(t.resolve(empty), "");
        assert_eq!(StrTable::default().get("x"), None);
        assert!(!t.overflowed());
    }

    #[test]
    fn interner_rejects_unrepresentable_offsets_instead_of_aliasing() {
        let mut t = StrTable::default();
        t.set_byte_limit(8);
        let a = t.intern("abcd");
        let b = t.intern("efgh");
        assert_ne!(a, b);
        assert!(!t.overflowed());
        assert_eq!(t.intern("x"), OVERFLOW_SYM);
        assert!(t.overflowed());
        assert_eq!(t.get("x"), None, "overflowed string is never stored");
        assert_eq!(t.resolve(OVERFLOW_SYM), "");
        assert_eq!(t.resolve(a), "abcd");
        assert_eq!(t.resolve(b), "efgh");
        assert!(fits_u32(0) && !fits_u32(usize::MAX));
    }

    #[test]
    fn keymap_lookup() {
        let entries: Vec<([u32; 3], u64)> = (0..1000u32)
            .map(|i| ([i, i ^ 7, u32::MAX], u64::from(i) * 3))
            .collect();
        let m = KeyMap::build(entries.len(), entries.iter().copied());
        for &(k, v) in &entries {
            assert_eq!(m.get(k), Some(v));
        }
        assert_eq!(m.get([5000, 1, 2]), None);
        assert_eq!(KeyMap::default().get([1, 2, 3]), None);
        assert!(m.capacity() >= 2000);
    }
}
