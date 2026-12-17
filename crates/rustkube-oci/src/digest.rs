//! Canonical OCI SHA-256 digests and streaming hardware-accelerated SHA-256 hasher.

use core::fmt;
use core::str::FromStr;

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};

/// Exact byte length of a SHA-256 digest.
pub const SHA256_BYTES: usize = 32;
/// Exact lowercase hex length of a SHA-256 digest.
pub const SHA256_HEX_LEN: usize = 64;
/// Canonical prefix for SHA-256 OCI digests.
pub const SHA256_PREFIX: &str = "sha256:";

/// Validated canonical OCI SHA-256 digest (`sha256:<64-lowercase-hex>`).
///
/// Stored compactly as `[u8; 32]` (`32 B`, `Copy`) so digest maps, singleflight
/// keys, and manifests avoid per-digest heap allocations.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Digest([u8; SHA256_BYTES]);

const _: () = assert!(core::mem::size_of::<Digest>() == 32);

impl Digest {
    /// Constructs a [`Digest`] directly from 32 raw SHA-256 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA256_BYTES]) -> Self {
        Self(bytes)
    }

    /// Parses a strict `sha256:<64-lowercase-hex>` digest string.
    ///
    /// Rejects uppercase hex, wrong algorithm prefixes, trailing whitespace,
    /// path separators, or wrong lengths.
    pub fn parse(input: &str) -> Result<Self> {
        let Some(hex) = input.strip_prefix(SHA256_PREFIX) else {
            return Err(Error::invalid_digest(
                input,
                "digest must start with `sha256:`",
            ));
        };
        Self::from_hex(hex, input)
    }

    /// Parses a raw 64-character lowercase hex string into a [`Digest`].
    pub fn parse_hex(hex: &str) -> Result<Self> {
        Self::from_hex(hex, hex)
    }

    fn from_hex(hex: &str, original: &str) -> Result<Self> {
        let bytes = hex.as_bytes();
        if bytes.len() != SHA256_HEX_LEN {
            return Err(Error::invalid_digest(
                original,
                "sha256 digest must have exactly 64 lowercase hex characters",
            ));
        }
        let mut out = [0u8; SHA256_BYTES];
        for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
            let Some(&hi_b) = pair.first() else {
                return Err(Error::invalid_digest(original, "truncated hex byte"));
            };
            let Some(&lo_b) = pair.get(1) else {
                return Err(Error::invalid_digest(original, "truncated hex byte"));
            };
            let Some(hi) = decode_lower_hex(hi_b) else {
                return Err(Error::invalid_digest(
                    original,
                    "digest hex must contain only lowercase [0-9a-f]",
                ));
            };
            let Some(lo) = decode_lower_hex(lo_b) else {
                return Err(Error::invalid_digest(
                    original,
                    "digest hex must contain only lowercase [0-9a-f]",
                ));
            };
            *dst = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Computes the SHA-256 [`Digest`] of an in-memory byte slice.
    #[must_use]
    pub fn sha256(data: &[u8]) -> Self {
        let mut hasher = Sha256Hasher::new();
        hasher.update(data);
        hasher.finalize()
    }

    /// Returns the raw 32-byte SHA-256 value.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA256_BYTES] {
        &self.0
    }

    /// Returns the algorithm name (`"sha256"`).
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        "sha256"
    }

    /// Formats the 64-character lowercase hex digest without the `sha256:` prefix.
    #[must_use]
    pub fn hex(&self) -> String {
        let mut buf = String::with_capacity(SHA256_HEX_LEN);
        encode_hex_into(&self.0, &mut buf);
        buf
    }

    /// Formats the canonical `sha256:<hex>` string.
    #[must_use]
    pub fn as_canonical_string(&self) -> String {
        let mut buf = String::with_capacity(SHA256_PREFIX.len() + SHA256_HEX_LEN);
        buf.push_str(SHA256_PREFIX);
        encode_hex_into(&self.0, &mut buf);
        buf
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SHA256_PREFIX)?;
        let mut hex = [0u8; SHA256_HEX_LEN];
        encode_hex_array(&self.0, &mut hex);
        let s = core::str::from_utf8(&hex).unwrap_or("");
        f.write_str(s)
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest(\"{self}\")")
    }
}

impl FromStr for Digest {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut buf = [0u8; SHA256_PREFIX.len() + SHA256_HEX_LEN];
        let (prefix_dst, hex_dst) = buf.split_at_mut(SHA256_PREFIX.len());
        prefix_dst.copy_from_slice(SHA256_PREFIX.as_bytes());
        encode_hex_array(&self.0, hex_dst);
        let s = core::str::from_utf8(&buf).unwrap_or("");
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        // Same `deserialize_string` hint as `String::deserialize`, but the
        // digest is parsed straight from the borrowed / scratch `&str`: no
        // intermediate `String` per manifest, config or record digest.
        deserializer.deserialize_string(DigestVisitor)
    }
}

/// Parses a [`Digest`] from the deserializer's string without allocating.
///
/// Mirrors serde's `String` visitor (`expecting` = `"a string"`, UTF-8 bytes
/// accepted, invalid bytes rejected as `Unexpected::Bytes`), so every type
/// and parse error message is byte-identical to `String::deserialize` +
/// [`Digest::parse`].
struct DigestVisitor;

impl<'de> serde::de::Visitor<'de> for DigestVisitor {
    type Value = Digest;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> core::result::Result<Digest, E> {
        Digest::parse(v).map_err(E::custom)
    }

    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> core::result::Result<Digest, E> {
        match core::str::from_utf8(v) {
            Ok(s) => self.visit_str(s),
            Err(_utf8) => Err(E::invalid_value(serde::de::Unexpected::Bytes(v), &self)),
        }
    }
}

/// Streaming SHA-256 hasher backed by `ring::digest::SHA256` (single ADR-020 crypto backend).
pub struct Sha256Hasher {
    ctx: Context,
    bytes_hashed: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    /// Creates a new streaming SHA-256 context.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ctx: Context::new(&SHA256),
            bytes_hashed: 0,
        }
    }

    /// Feeds a byte chunk into the running SHA-256 digest.
    pub fn update(&mut self, chunk: &[u8]) {
        self.ctx.update(chunk);
        self.bytes_hashed = self.bytes_hashed.saturating_add(chunk.len() as u64);
    }

    /// Total bytes fed into this hasher so far.
    #[must_use]
    pub const fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    /// Finalizes the digest into a canonical [`Digest`].
    #[must_use]
    pub fn finalize(self) -> Digest {
        let raw = self.ctx.finish();
        let mut bytes = [0u8; SHA256_BYTES];
        let src = raw.as_ref();
        let n = bytes.len().min(src.len());
        if let (Some(dst_slice), Some(src_slice)) = (bytes.get_mut(..n), src.get(..n)) {
            dst_slice.copy_from_slice(src_slice);
        }
        Digest(bytes)
    }
}

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

fn decode_lower_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn encode_hex_into(bytes: &[u8; SHA256_BYTES], out: &mut String) {
    let mut hex = [0u8; SHA256_HEX_LEN];
    encode_hex_array(bytes, &mut hex);
    if let Ok(s) = core::str::from_utf8(&hex) {
        out.push_str(s);
    }
}

fn encode_hex_array(bytes: &[u8; SHA256_BYTES], out: &mut [u8]) {
    for (&b, pair) in bytes.iter().zip(out.chunks_exact_mut(2)) {
        if let [hi_slot, lo_slot] = pair {
            *hi_slot = HEX_CHARS.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
            *lo_slot = HEX_CHARS
                .get(usize::from(b & 0x0f))
                .copied()
                .unwrap_or(b'0');
        }
    }
}
