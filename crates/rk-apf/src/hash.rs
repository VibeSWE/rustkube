//! Deterministic, zero-dependency SipHash-2-4 hashing for flow keys,
//! shuffle-sharding seeds, and deterministic RFC 4122 bootstrap UIDs.

use core::fmt::Write as _;

/// Fixed domain-separated SipHash-2-4 key for APF flow-distinguisher hashes.
const FLOW_KEY_0: u64 = 0x726b_5f61_7066_5f66; // "rk_apf_f"
const FLOW_KEY_1: u64 = 0x6c6f_775f_6861_7368; // "low_hash"

/// Fixed domain-separated SipHash-2-4 keys for deterministic bootstrap UIDs.
const UID_LO_KEY_0: u64 = 0x726b_5f61_7066_5f75; // "rk_apf_u"
const UID_LO_KEY_1: u64 = 0x6964_5f6c_6f77_3031; // "id_low01"
const UID_HI_KEY_0: u64 = 0x726b_5f61_7066_5f75; // "rk_apf_u"
const UID_HI_KEY_1: u64 = 0x6964_5f68_6967_3032; // "id_hig02"

/// Pure-Rust SipHash-2-4 incremental hasher (zero unsafe, zero indexing).
#[derive(Clone, Copy, Debug)]
struct Sip24 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    buf: u64,
    buf_len: u32,
    total_bytes: u64,
}

impl Sip24 {
    const fn new(k0: u64, k1: u64) -> Self {
        Self {
            v0: 0x736f_6d65_7073_6575 ^ k0,
            v1: 0x646f_7261_6e64_6f6d ^ k1,
            v2: 0x6c79_6765_6e65_7261 ^ k0,
            v3: 0x7465_6462_7974_6573 ^ k1,
            buf: 0,
            buf_len: 0,
            total_bytes: 0,
        }
    }

    #[inline]
    fn sip_round(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13) ^ self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16) ^ self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21) ^ self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17) ^ self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    #[inline]
    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        self.sip_round();
        self.sip_round();
        self.v0 ^= m;
    }

    /// Streams `data` into the hasher.
    ///
    /// Bit-identical to feeding the bytes one at a time: a partially filled
    /// block is topped up byte-wise first, whole 8-byte blocks are compressed
    /// straight from little-endian words, and the `< 8`-byte tail is buffered.
    fn write(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        let mut rest = data;
        if self.buf_len != 0 {
            while self.buf_len < 8 {
                let Some((&byte, tail)) = rest.split_first() else {
                    return;
                };
                self.push_byte(byte);
                rest = tail;
            }
            let block = self.buf;
            self.buf = 0;
            self.buf_len = 0;
            self.compress(block);
        }
        let mut words = rest.chunks_exact(8);
        for word in &mut words {
            let mut le = [0u8; 8];
            le.copy_from_slice(word);
            self.compress(u64::from_le_bytes(le));
        }
        for &byte in words.remainder() {
            self.push_byte(byte);
        }
    }

    /// Appends one byte to the pending block (caller guarantees `buf_len < 8`).
    #[inline]
    fn push_byte(&mut self, byte: u8) {
        self.buf |= u64::from(byte) << (self.buf_len * 8);
        self.buf_len += 1;
    }

    fn write_len_prefixed(&mut self, data: &[u8]) {
        let len_bytes = (data.len() as u64).to_le_bytes();
        self.write(&len_bytes);
        self.write(data);
    }

    fn finish(mut self) -> u64 {
        let last = self.buf | ((self.total_bytes & 0xff) << 56);
        self.compress(last);
        self.v2 ^= 0xff;
        self.sip_round();
        self.sip_round();
        self.sip_round();
        self.sip_round();
        self.v0 ^ self.v1 ^ self.v2 ^ self.v3
    }
}

/// Computes a deterministic 64-bit flow hash from `(flow_schema_uid, distinguisher)`.
///
/// Uses length-delimited SipHash-2-4 so distinct `(schema, distinguisher)` pairs
/// cannot suffer concatenation collisions.
#[must_use]
pub fn flow_hash(flow_schema_uid: &str, distinguisher: &str) -> u64 {
    let mut h = Sip24::new(FLOW_KEY_0, FLOW_KEY_1);
    h.write_len_prefixed(flow_schema_uid.as_bytes());
    h.write_len_prefixed(distinguisher.as_bytes());
    h.finish()
}

/// Generates a deterministic RFC 4122 (version 5 / variant 1 layout) UUID string
/// from a Kubernetes APF object `(kind, name)`.
#[must_use]
pub fn deterministic_uid(kind: &str, name: &str) -> String {
    let mut h_hi = Sip24::new(UID_HI_KEY_0, UID_HI_KEY_1);
    h_hi.write_len_prefixed(b"flowcontrol.apiserver.k8s.io/v1");
    h_hi.write_len_prefixed(kind.as_bytes());
    h_hi.write_len_prefixed(name.as_bytes());
    let hi = h_hi.finish();

    let mut h_lo = Sip24::new(UID_LO_KEY_0, UID_LO_KEY_1);
    h_lo.write_len_prefixed(b"flowcontrol.apiserver.k8s.io/v1");
    h_lo.write_len_prefixed(kind.as_bytes());
    h_lo.write_len_prefixed(name.as_bytes());
    let lo = h_lo.finish();

    let mut bytes = [0u8; 16];
    let hi_bytes = hi.to_be_bytes();
    let lo_bytes = lo.to_be_bytes();
    let (left, right) = bytes.split_at_mut(8);
    left.copy_from_slice(&hi_bytes);
    right.copy_from_slice(&lo_bytes);

    // Stamp RFC 4122 version 5 (bits 48..52 = 0101) and variant 1 (bits 64..66 = 10).
    if let Some(b6) = bytes.get_mut(6) {
        *b6 = (*b6 & 0x0f) | 0x50;
    }
    if let Some(b8) = bytes.get_mut(8) {
        *b8 = (*b8 & 0x3f) | 0x80;
    }

    format_uuid(&bytes)
}

/// SplitMix64 mixing step used to refresh entropy during shuffle-sharding when
/// `hand_size` exceeds the mixed-radix bits of a single 64-bit hash.
#[inline]
#[must_use]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (idx, byte) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        // Writing into a String is infallible.
        #[allow(clippy::let_underscore_must_use)]
        {
            let _ = write!(out, "{byte:02x}");
        }
    }
    out
}
