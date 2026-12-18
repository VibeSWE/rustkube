//! Pure-Rust FIPS 180-4 SHA-256, base64, and upstream Kustomize content hashing.
//!
//! This module has zero external dependencies and zero `unsafe` code.

#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Incremental SHA-256 hasher with a fixed stack buffer.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (slot, chunk) in w.iter_mut().take(16).zip(block.chunks_exact(4)) {
            if let [a, b, c, d] = chunk {
                *slot = u32::from_be_bytes([*a, *b, *c, *d]);
            }
        }
        for index in 16..64 {
            let w15 = w.get(index - 15).copied().unwrap_or(0);
            let w2 = w.get(index - 2).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            let w16 = w.get(index - 16).copied().unwrap_or(0);
            let w7 = w.get(index - 7).copied().unwrap_or(0);
            let value = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            if let Some(slot) = w.get_mut(index) {
                *slot = value;
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (index, w_i) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let k_i = K.get(index).copied().unwrap_or(0);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(*w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let deltas = [a, b, c, d, e, f, g, h];
        for (slot, delta) in state.iter_mut().zip(deltas) {
            *slot = slot.wrapping_add(delta);
        }
    }

    /// Feeds bytes into the hash state.
    pub fn update(&mut self, mut input: &[u8]) {
        self.total = self.total.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let space = 64usize.saturating_sub(self.buf_len);
            let (head, tail) = input.split_at(input.len().min(space));
            if let Some(dst) = self.buf.get_mut(self.buf_len..self.buf_len + head.len()) {
                dst.copy_from_slice(head);
            }
            self.buf_len += head.len();
            input = tail;
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let mut chunks = input.chunks_exact(64);
        for chunk in &mut chunks {
            let mut block = [0u8; 64];
            block.copy_from_slice(chunk);
            Self::compress(&mut self.state, &block);
        }
        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            if let Some(dst) = self.buf.get_mut(..remainder.len()) {
                dst.copy_from_slice(remainder);
            }
            self.buf_len = remainder.len();
        }
    }

    /// Finalizes the hash and returns the 32-byte digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        let pad_zeros = if self.buf_len <= 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        let zeros = [0u8; 128];
        let pad = zeros.get(..pad_zeros).unwrap_or(&[]);
        self.update(pad);
        let length_bytes = bit_len.to_be_bytes();
        self.total = 0;
        self.update(&length_bytes);
        let mut out = [0u8; 32];
        for (slot, word) in out.chunks_exact_mut(4).zip(self.state) {
            slot.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes the SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Encodes a digest as a 64-character lowercase hexadecimal string.
#[must_use]
pub fn hex_encode(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in digest {
        if let Some(&high) = HEX.get(usize::from(byte >> 4)) {
            out.push(char::from(high));
        }
        if let Some(&low) = HEX.get(usize::from(byte & 0x0f)) {
            out.push(char::from(low));
        }
    }
    out
}

/// Maps a first-10-hex prefix through the upstream Kustomize `encodeHash` alphabet.
///
/// `out` is cleared before appending the 10-character suffix.
pub fn encode_hash_into(hex: &str, out: &mut String) {
    out.clear();
    for ch in hex.chars().take(10) {
        let mapped = match ch {
            '0' => 'g',
            '1' => 'h',
            '3' => 'k',
            'a' => 'm',
            'e' => 't',
            other => other,
        };
        out.push(mapped);
    }
}

#[must_use]
pub(crate) fn encode_hash_from_digest(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(10);
    for &byte in digest.iter().take(5) {
        let mapped = |nibble: u8| -> char {
            let digit = HEX.get(usize::from(nibble)).copied().unwrap_or(b'0');
            match digit {
                b'0' => 'g',
                b'1' => 'h',
                b'3' => 'k',
                b'a' => 'm',
                b'e' => 't',
                other => char::from(other),
            }
        };
        out.push(mapped(byte >> 4));
        out.push(mapped(byte & 0x0f));
    }
    out
}

/// Encodes bytes using standard RFC 4648 base64 with padding.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        if let [a, b, c] = chunk {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8) | u32::from(*c);
            for shift in [18u32, 12, 6, 0] {
                let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
                if let Some(&ch) = TABLE.get(idx) {
                    out.push(char::from(ch));
                }
            }
        }
    }
    match chunks.remainder() {
        [a] => {
            let n = u32::from(*a) << 16;
            for (pos, shift) in [18u32, 12].into_iter().enumerate() {
                let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
                if let Some(&ch) = TABLE.get(idx) {
                    out.push(char::from(ch));
                }
                if pos == 1 {
                    out.push_str("==");
                }
            }
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for (pos, shift) in [18u32, 12, 6].into_iter().enumerate() {
                let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
                if let Some(&ch) = TABLE.get(idx) {
                    out.push(char::from(ch));
                }
                if pos == 2 {
                    out.push('=');
                }
            }
        }
        _ => {}
    }
    out
}

fn push_go_json_string(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str("\\u00");
                if let Some(&hi) = HEX.get(usize::try_from((code >> 4) & 0x0f).unwrap_or(0)) {
                    out.push(char::from(hi));
                }
                if let Some(&lo) = HEX.get(usize::try_from(code & 0x0f).unwrap_or(0)) {
                    out.push(char::from(lo));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_sorted_string_map(out: &mut String, map: &BTreeMap<String, String>) {
    out.push('{');
    for (index, (key, value)) in map.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_go_json_string(out, key);
        out.push(':');
        push_go_json_string(out, value);
    }
    out.push('}');
}

/// Computes the upstream Kustomize content-hash suffix for a ConfigMap.
///
/// The hash input is Go `json.Marshal` canonical JSON of the data map, kind,
/// name (empty in Kustomize v5.8+ hashing), and optional binaryData map.
#[must_use]
pub(crate) fn configmap_hash_suffix(
    data: &BTreeMap<String, String>,
    binary_data: &BTreeMap<String, String>,
) -> String {
    let mut input = String::new();
    input.push('{');
    if !binary_data.is_empty() {
        input.push_str("\"binaryData\":");
        push_sorted_string_map(&mut input, binary_data);
        input.push(',');
    }
    input.push_str("\"data\":");
    push_sorted_string_map(&mut input, data);
    input.push_str(",\"kind\":\"ConfigMap\",\"name\":\"\"}");
    encode_hash_from_digest(&sha256(input.as_bytes()))
}

/// Computes the upstream Kustomize content-hash suffix for a Secret.
#[must_use]
pub(crate) fn secret_hash_suffix(secret_type: &str, data: &BTreeMap<String, String>) -> String {
    let mut input = String::new();
    input.push_str("{\"data\":");
    push_sorted_string_map(&mut input, data);
    input.push_str(",\"kind\":\"Secret\",\"name\":\"\",\"type\":");
    push_go_json_string(&mut input, secret_type);
    input.push('}');
    encode_hash_from_digest(&sha256(input.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let long = vec![b'a'; 1000];
        assert_eq!(
            hex_encode(&sha256(&long)),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn base64_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn hash_suffix_matches_golden_vectors() {
        let mut data = BTreeMap::new();
        data.insert("FOO".to_owned(), "bar".to_owned());
        assert_eq!(configmap_hash_suffix(&data, &BTreeMap::new()), "59m54fbgh2");
        let mut out = String::with_capacity(10);
        encode_hash_into("0a3e1234560000", &mut out);
        assert_eq!(out, "gmkth2k456");
    }
}
