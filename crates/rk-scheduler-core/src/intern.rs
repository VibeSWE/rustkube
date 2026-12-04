//! Deterministic string interner ([`Sym`]) plus a tiny `FxHash` hasher used by
//! every kernel index (no SipHash on trusted internal integer keys).
//!
//! Label keys/values, namespaces, node names, resource names, taint keys and
//! effects are interned once at ingest so the Filter/Score hot loops compare
//! `u32` symbols instead of strings. Every symbol also caches its Go
//! `strconv.ParseInt(s, 10, 64)` value so `Gt`/`Lt` node-selector requirements
//! never parse in the hot path.

use core::hash::{BuildHasherDefault, Hasher};
use std::collections::HashMap;
use std::sync::Arc;

/// Interned string handle (dense `u32` index into an [`Interner`]).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Sym(u32);

const _: () = assert!(core::mem::size_of::<Sym>() == 4);
const _: () = assert!(core::mem::size_of::<Option<Sym>>() <= 8);

impl Sym {
    /// The empty string `""` (always symbol 0).
    pub const EMPTY: Self = Self(0);
    /// `NoSchedule` taint effect.
    pub const NO_SCHEDULE: Self = Self(1);
    /// `PreferNoSchedule` taint effect.
    pub const PREFER_NO_SCHEDULE: Self = Self(2);
    /// `NoExecute` taint effect.
    pub const NO_EXECUTE: Self = Self(3);
    /// `node.kubernetes.io/unschedulable` taint key.
    pub const TAINT_UNSCHEDULABLE: Self = Self(4);
    /// `kubernetes.io/hostname` well-known node label.
    pub const LABEL_HOSTNAME: Self = Self(5);
    /// `cpu` resource name.
    pub const CPU: Self = Self(6);
    /// `memory` resource name.
    pub const MEMORY: Self = Self(7);
    /// `ephemeral-storage` resource name.
    pub const EPHEMERAL_STORAGE: Self = Self(8);
    /// `pods` resource name.
    pub const PODS: Self = Self(9);
    /// `0.0.0.0` (`DefaultBindAllHostIP`).
    pub const BIND_ALL_IP: Self = Self(10);
    /// `TCP` (default container port protocol).
    pub const TCP: Self = Self(11);

    /// Raw dense index.
    #[inline]
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0
    }

    /// `true` for [`Sym::EMPTY`].
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

const WELL_KNOWN: [&str; 12] = [
    "",
    "NoSchedule",
    "PreferNoSchedule",
    "NoExecute",
    "node.kubernetes.io/unschedulable",
    "kubernetes.io/hostname",
    "cpu",
    "memory",
    "ephemeral-storage",
    "pods",
    "0.0.0.0",
    "TCP",
];

/// `rustc-hash` style multiplicative hasher: fast, deterministic, adequate for
/// trusted internal keys (`Sym`, `u32`, `(Sym, Sym)`, interned `Arc<str>`).
#[derive(Copy, Clone, Debug, Default)]
pub struct FxHasher {
    hash: u64,
}

const FX_SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;

impl FxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let chunks = bytes.chunks_exact(8);
        let rem = chunks.remainder();
        for chunk in chunks {
            let mut word = [0u8; 8];
            word.copy_from_slice(chunk);
            self.add(u64::from_le_bytes(word));
        }
        let mut tail = 0u64;
        for &b in rem {
            tail = (tail << 8) | u64::from(b);
        }
        self.add(tail);
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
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
        self.add(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

/// `BuildHasher` for [`FxHasher`].
pub type FxBuildHasher = BuildHasherDefault<FxHasher>;

/// `HashMap` keyed with [`FxHasher`].
pub type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

/// Append-only string interner.
///
/// Symbols are never reclaimed: the table grows with the number of *distinct*
/// label keys/values, namespaces, node names, resource names and taint
/// strings ever observed (pod names and UIDs are deliberately **not** interned,
/// see [`crate::PodInfo::key`]), which is bounded for real clusters.
#[derive(Debug, Clone)]
pub struct Interner {
    map: FxHashMap<Arc<str>, Sym>,
    strings: Vec<Arc<str>>,
    ints: Vec<Option<i64>>,
}

impl Default for Interner {
    fn default() -> Self {
        Self::new()
    }
}

impl Interner {
    /// Creates an interner pre-seeded with the well-known [`Sym`] constants.
    #[must_use]
    pub fn new() -> Self {
        let mut this = Self {
            map: FxHashMap::default(),
            strings: Vec::with_capacity(256),
            ints: Vec::with_capacity(256),
        };
        for s in WELL_KNOWN {
            this.intern(s);
        }
        this
    }

    /// Interns `s`, returning its stable symbol.
    pub fn intern(&mut self, s: &str) -> Sym {
        if let Some(&sym) = self.map.get(s) {
            return sym;
        }
        let sym = Sym(u32::try_from(self.strings.len()).unwrap_or(u32::MAX));
        let arc: Arc<str> = Arc::from(s);
        self.strings.push(Arc::clone(&arc));
        self.ints.push(parse_go_int64(s));
        self.map.insert(arc, sym);
        sym
    }

    /// Looks up `s` without interning it.
    #[inline]
    #[must_use]
    pub fn get(&self, s: &str) -> Option<Sym> {
        self.map.get(s).copied()
    }

    /// Resolves a symbol back to its string (`""` for unknown symbols).
    #[inline]
    #[must_use]
    pub fn resolve(&self, sym: Sym) -> &str {
        self.strings.get(sym.0 as usize).map_or("", |s| s.as_ref())
    }

    /// Cached `strconv.ParseInt(s, 10, 64)` of the symbol's string.
    #[inline]
    #[must_use]
    pub fn int_value(&self, sym: Sym) -> Option<i64> {
        self.ints.get(sym.0 as usize).copied().flatten()
    }

    /// Number of interned symbols.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.strings.len()
    }

    /// Always `false` (the well-known symbols are pre-seeded).
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }
}

/// Go `strconv.ParseInt(s, 10, 64)`: optional `+`/`-` sign followed by at
/// least one ASCII digit, no whitespace, no underscores, range-checked.
#[must_use]
pub fn parse_go_int64(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    let (neg, digits) = match bytes.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        Some(_) => (false, bytes),
        None => return None,
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc: i64 = 0;
    for &d in digits {
        if !d.is_ascii_digit() {
            return None;
        }
        let v = i64::from(d - b'0');
        acc = acc.checked_mul(10)?;
        acc = if neg {
            acc.checked_sub(v)?
        } else {
            acc.checked_add(v)?
        };
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_symbols_are_stable() {
        let i = Interner::new();
        assert_eq!(i.resolve(Sym::EMPTY), "");
        assert_eq!(i.resolve(Sym::NO_EXECUTE), "NoExecute");
        assert_eq!(i.resolve(Sym::LABEL_HOSTNAME), "kubernetes.io/hostname");
        assert_eq!(i.resolve(Sym::TCP), "TCP");
        assert_eq!(i.get("cpu"), Some(Sym::CPU));
    }

    #[test]
    fn go_parse_int_semantics() {
        assert_eq!(parse_go_int64("42"), Some(42));
        assert_eq!(parse_go_int64("+7"), Some(7));
        assert_eq!(parse_go_int64("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_go_int64("9223372036854775808"), None);
        assert_eq!(parse_go_int64(""), None);
        assert_eq!(parse_go_int64("-"), None);
        assert_eq!(parse_go_int64(" 1"), None);
        assert_eq!(parse_go_int64("1_0"), None);
    }
}
