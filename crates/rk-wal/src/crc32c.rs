//! CRC32C (Castagnoli, reflected polynomial `0x82F6_3B78`) — slicing-by-8 over `const`-built
//! tables, zero `unsafe`, zero indexing panics.
//!
//! * The eight 256-entry tables are computed at compile time ([`TABLES`]).
//! * The hot loop follows `AGENTS.md` template 1: `chunks_exact(8)` hoists the bounds once per
//!   call, each lane is a `u8` and each lookup goes through [`lut`] on a `[u32; 256]`, so LLVM
//!   proves every table access in range — **zero inner bounds checks**, no `[]` indexing (the
//!   crate denies `clippy::indexing_slicing`).
//! * Values are the iSCSI / ext4 / btrfs CRC32C (RFC 3720 test vectors in the unit tests).
//! * [`crc32c`] / [`crc32c_append`] dispatch to the pinned `crc32c` crate (SSE4.2 `crc32` /
//!   ARMv8 CRC instructions, runtime-detected, software fallback). The slicing-by-8 kernel is
//!   kept as [`crc32c_append_soft`]: the unit tests and `tests/proptest_wal.rs` pin the
//!   hardware path to it bit-for-bit on fixed vectors and random input.
//! * Zero heap allocations (`tests/alloc.rs`).

const POLY: u32 = 0x82F6_3B78;

// PERF-ALLOW(unjustified-indexing-allow): const-evaluated at compile time over fixed-size
// `[[u32; 256]; 8]` tables with loop bounds 256 / 8 (an out-of-range index is a compile error).
#[allow(clippy::indexing_slicing)]
const fn build_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)] // i < 256 (loop bound): lossless.
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        let mut s = 1;
        while s < 8 {
            let prev = t[s - 1][i];
            t[s][i] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
            s += 1;
        }
        i += 1;
    }
    t
}

/// Slicing-by-8 tables: `TABLES[k][b]` is the CRC contribution of byte `b` followed by `k`
/// zero bytes.
pub static TABLES: [[u32; 256]; 8] = build_tables();

/// Table lookup with a `u8` lane: the index is provably `< 256`, so the `get` folds away.
#[inline]
fn lut(t: &[u32; 256], b: u8) -> u32 {
    t.get(usize::from(b)).copied().unwrap_or(0)
}

/// CRC32C of `data` (initial value `!0`, final xor `!0`).
#[must_use]
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// Continues a CRC32C: `crc32c_append(crc32c(a), b) == crc32c(a ++ b)`.
///
/// Hardware-accelerated where available; bit-identical to [`crc32c_append_soft`].
#[must_use]
#[inline]
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    crc32c_hw::crc32c_append(crc, data)
}

/// Portable slicing-by-8 CRC32C continuation: the reference the hardware path is tested
/// against (same contract as [`crc32c_append`]).
#[must_use]
pub fn crc32c_append_soft(crc: u32, data: &[u8]) -> u32 {
    let [t0, t1, t2, t3, t4, t5, t6, t7] = &TABLES;
    let mut c = !crc;
    let chunks = data.chunks_exact(8);
    let tail = chunks.remainder();
    for ch in chunks {
        let mut w = [0u8; 8];
        w.copy_from_slice(ch);
        let [a0, a1, a2, a3, b0, b1, b2, b3] = w;
        let [c0, c1, c2, c3] = c.to_le_bytes();
        c = lut(t7, a0 ^ c0)
            ^ lut(t6, a1 ^ c1)
            ^ lut(t5, a2 ^ c2)
            ^ lut(t4, a3 ^ c3)
            ^ lut(t3, b0)
            ^ lut(t2, b1)
            ^ lut(t1, b2)
            ^ lut(t0, b3);
    }
    for &b in tail {
        let [lo, ..] = c.to_le_bytes();
        c = (c >> 8) ^ lut(t0, lo ^ b);
    }
    !c
}
