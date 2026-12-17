//! Bounded little-endian binary codec primitives shared by the kubelet API frames
//! ([`crate::api`]) and the durable event journal ([`crate::journal`]).
//!
//! Decoding never panics, never allocates more than the remaining input could justify
//! (every length is checked against [`Reader::remaining`] before allocation), and
//! rejects trailing garbage via [`Reader::finish`].

use std::fmt;

/// Codec error (truncated or malformed input).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeError(pub &'static str);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "decode error: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

/// Max string length on the wire (argv element, env entry, path).
pub const MAX_STR: usize = 32 * 1024;
/// Max list length on the wire (argv, env, groups, statuses).
pub const MAX_LIST: usize = 4096;

/// Append-only encoder into a caller-owned buffer (reused across frames).
///
/// Over-limit strings/lists are clamped so the bytes always decode, but the clamp is
/// **recorded** ([`Self::overflowed`]): callers that persist or acknowledge what they
/// encoded (the journal, `CreateContainer`) must reject an overflowed encoding instead
/// of silently storing a truncated spec.
#[derive(Debug)]
pub struct Writer<'a> {
    out: &'a mut Vec<u8>,
    overflow: bool,
}

impl<'a> Writer<'a> {
    /// Wraps `out` (appends; does not clear).
    pub fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            overflow: false,
        }
    }

    /// `true` once any string or list had to be clamped (the encoding is lossy).
    #[must_use]
    pub fn overflowed(&self) -> bool {
        self.overflow
    }

    /// One byte.
    pub fn u8(&mut self, v: u8) {
        self.out.push(v);
    }

    /// `bool` as 0/1.
    pub fn bool(&mut self, v: bool) {
        self.out.push(u8::from(v));
    }

    /// `u16` LE.
    pub fn u16(&mut self, v: u16) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    /// `u32` LE.
    pub fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    /// `i32` LE.
    pub fn i32(&mut self, v: i32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    /// `u64` LE.
    pub fn u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    /// Length-prefixed (`u32`) bytes; longer inputs are clamped to [`MAX_STR`] (so the
    /// decoder never rejects the frame) and the clamp sets [`Self::overflowed`].
    pub fn bytes(&mut self, v: &[u8]) {
        self.overflow |= v.len() > MAX_STR;
        let v = v.get(..MAX_STR).unwrap_or(v);
        self.u32(u32::try_from(v.len()).unwrap_or(0));
        self.out.extend_from_slice(v);
    }

    /// Length-prefixed UTF-8 string.
    /// Truncation (at [`MAX_STR`]) never splits a UTF-8 sequence.
    pub fn str(&mut self, v: &str) {
        self.overflow |= v.len() > MAX_STR;
        let mut end = v.len().min(MAX_STR);
        while !v.is_char_boundary(end) {
            end -= 1;
        }
        self.bytes(v.as_bytes().get(..end).unwrap_or_default());
    }

    /// List length prefix (clamped to [`MAX_LIST`], which sets [`Self::overflowed`]);
    /// returns the clamped length.
    pub fn len(&mut self, n: usize) -> usize {
        self.overflow |= n > MAX_LIST;
        let n = n.min(MAX_LIST);
        self.u32(u32::try_from(n).unwrap_or(0));
        n
    }

    /// `Option` presence byte.
    pub fn opt<T>(&mut self, v: Option<T>, f: impl FnOnce(&mut Self, T)) {
        match v {
            None => self.u8(0),
            Some(x) => {
                self.u8(1);
                f(self, x);
            }
        }
    }
}

/// Bounds-checked decoder over a borrowed frame.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reads from `buf`.
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Unconsumed bytes.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, rest) = self
            .buf
            .split_at_checked(n)
            .ok_or(DecodeError("truncated"))?;
        self.buf = rest;
        Ok(head)
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.take(N)?
            .try_into()
            .map_err(|_err| DecodeError("truncated"))
    }

    /// One byte.
    ///
    /// # Errors
    /// Truncated input.
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_le_bytes(self.arr()?))
    }

    /// Canonical `bool` (only 0/1 accepted).
    ///
    /// # Errors
    /// Truncated input or a non-canonical byte.
    pub fn bool(&mut self) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError("bool")),
        }
    }

    /// `u16` LE.
    ///
    /// # Errors
    /// Truncated input.
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.arr()?))
    }

    /// `u32` LE.
    ///
    /// # Errors
    /// Truncated input.
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.arr()?))
    }

    /// `i32` LE.
    ///
    /// # Errors
    /// Truncated input.
    pub fn i32(&mut self) -> Result<i32, DecodeError> {
        Ok(i32::from_le_bytes(self.arr()?))
    }

    /// `u64` LE.
    ///
    /// # Errors
    /// Truncated input.
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.arr()?))
    }

    /// Length-prefixed bytes (≤ [`MAX_STR`]).
    ///
    /// # Errors
    /// Truncated input or an over-long length.
    pub fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = usize::try_from(self.u32()?).map_err(|_err| DecodeError("len"))?;
        if n > MAX_STR {
            return Err(DecodeError("string too long"));
        }
        self.take(n)
    }

    /// Length-prefixed UTF-8 string.
    ///
    /// # Errors
    /// Truncated input, over-long length or invalid UTF-8.
    pub fn str(&mut self) -> Result<&'a str, DecodeError> {
        std::str::from_utf8(self.bytes()?).map_err(|_err| DecodeError("utf8"))
    }

    /// Owned string.
    ///
    /// # Errors
    /// As [`Self::str`].
    pub fn string(&mut self) -> Result<String, DecodeError> {
        self.str().map(str::to_owned)
    }

    /// List length prefix (≤ [`MAX_LIST`] and ≤ remaining bytes / `min_item` so a
    /// hostile length can never trigger a large allocation).
    ///
    /// # Errors
    /// Truncated input or an impossible length.
    pub fn len(&mut self, min_item: usize) -> Result<usize, DecodeError> {
        let n = usize::try_from(self.u32()?).map_err(|_err| DecodeError("len"))?;
        if n > MAX_LIST || n.saturating_mul(min_item.max(1)) > self.remaining() {
            return Err(DecodeError("list too long"));
        }
        Ok(n)
    }

    /// `Option` presence byte.
    ///
    /// # Errors
    /// Truncated input, a non-canonical presence byte, or `f`'s error.
    pub fn opt<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Option<T>, DecodeError> {
        if self.bool()? {
            f(self).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Consumes and returns every unconsumed byte (for trailing sections whose
    /// layout is decided by trial-decoding the whole tail).
    pub fn take_rest(&mut self) -> &'a [u8] {
        let rest = self.buf;
        self.buf = &[];
        rest
    }

    /// Asserts the whole frame was consumed.
    ///
    /// # Errors
    /// Trailing bytes.
    pub fn finish(&self) -> Result<(), DecodeError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError("trailing bytes"))
        }
    }
}

/// CRC-32 (IEEE 802.3, reflected, as used by zlib/ethernet) for journal records.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            // `i < 256`: always fits (`TryFrom` is not `const`).
            #[allow(clippy::cast_possible_truncation)]
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            // BCE: `const` table builder with `i < 256 == t.len()`; OOB is a compile error.
            #[allow(clippy::indexing_slicing)]
            {
                t[i] = c;
            }
            i += 1;
        }
        t
    };
    let mut c = !0u32;
    for &b in data {
        let idx = usize::from(u8::try_from((c ^ u32::from(b)) & 0xFF).unwrap_or(0));
        c = TABLE.get(idx).copied().unwrap_or(0) ^ (c >> 8);
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_roundtrip_and_bounds() {
        let mut v = Vec::new();
        let mut w = Writer::new(&mut v);
        w.u8(7);
        w.bool(true);
        w.u16(0xBEEF);
        w.u32(1 << 31);
        w.i32(-5);
        w.u64(u64::MAX);
        w.str("héllo");
        w.opt(Some(9u32), Writer::u32);
        w.opt(None::<u32>, Writer::u32);
        let mut r = Reader::new(&v);
        assert_eq!(r.u8(), Ok(7));
        assert_eq!(r.bool(), Ok(true));
        assert_eq!(r.u16(), Ok(0xBEEF));
        assert_eq!(r.u32(), Ok(1 << 31));
        assert_eq!(r.i32(), Ok(-5));
        assert_eq!(r.u64(), Ok(u64::MAX));
        assert_eq!(r.str(), Ok("héllo"));
        assert_eq!(r.opt(Reader::u32), Ok(Some(9)));
        assert_eq!(r.opt(Reader::u32), Ok(None));
        assert_eq!(r.finish(), Ok(()));
        assert!(r.u8().is_err());

        // Hostile list length never allocates.
        let mut r = Reader::new(&[0xFF, 0xFF, 0xFF, 0x7F]);
        assert!(r.len(1).is_err());
        let mut r = Reader::new(&[2, 0, 0, 0, 1]);
        assert!(r.len(1).is_err(), "2 items cannot fit in 1 byte");
        assert!(Reader::new(&[2]).bool().is_err());
    }

    /// Clamping is never silent: the writer records it.
    #[test]
    fn overflow_is_recorded_not_silent() {
        let mut v = Vec::new();
        let mut w = Writer::new(&mut v);
        w.str("ok");
        assert!(!w.overflowed());
        w.str(&"x".repeat(MAX_STR + 1));
        assert!(w.overflowed());
        let mut v = Vec::new();
        let mut w = Writer::new(&mut v);
        assert_eq!(w.len(MAX_LIST + 5), MAX_LIST);
        assert!(w.overflowed());
    }

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }
}
