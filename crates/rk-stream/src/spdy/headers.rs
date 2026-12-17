//! SPDY/3 name/value header blocks and their zlib contexts.
//!
//! **Uncompressed layout (§2.6.10):** `u32 count`, then per pair `u32 name_len, name,
//! u32 value_len, value`, all big-endian; names are lowercase and multiple values of
//! one name are joined with NUL.
//!
//! **Compression.** One zlib stream per direction per connection, primed with
//! [`ZLIB_DICTIONARY`] and `Z_SYNC_FLUSH`ed after every header block.
//!
//! * *Outbound* ([`HeaderEncoder`]) emits **stored (uncompressed) deflate blocks** — legal
//!   zlib that every inflater (Go `compress/zlib`, Chromium, `spdystream`) accepts — so a
//!   session carries *zero* deflate state (ADR-021: ~300 KiB → 0 per session). Header
//!   blocks are a few hundred bytes per stream; compressing them buys nothing here.
//! * *Inbound* ([`HeaderDecoder`]) is a real inflater: a pure-Rust `miniz_oxide` raw
//!   inflate core over a 32 KiB wrapping window that is pre-seeded with the dictionary,
//!   which is exactly what zlib's `inflateSetDictionary` does. Decompressed output per
//!   block is capped, so a zlib bomb cannot balloon memory.

use bytes::{BufMut, BytesMut};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

use super::dictionary::{ZLIB_DICTIONARY, ZLIB_DICTIONARY_ID};
use crate::error::{Error, Result};

/// NUL separates multiple values of one header name.
pub const VALUE_SEPARATOR: char = '\0';

/// Most distinct header names accepted in one header block or [`Headers`] set. Bounds
/// both memory and the (linear) duplicate-name lookups.
pub const MAX_HEADER_COUNT: usize = 256;

/// An ordered SPDY header set. Names are stored lowercase and are unique; repeated
/// values for one name are NUL-joined, which is what the wire format requires (Go's
/// framer rejects duplicate names). At most [`MAX_HEADER_COUNT`] names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    entries: Vec<(String, String)>,
}

impl Headers {
    /// Empty header set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder form of [`Headers::insert`] for literal / pre-validated input.
    ///
    /// # Panics
    ///
    /// If [`Headers::insert`] would reject the pair (empty name, embedded NUL, or more
    /// than [`MAX_HEADER_COUNT`] names). Use [`Headers::insert`] for untrusted input.
    #[must_use]
    #[track_caller]
    #[allow(clippy::expect_used)] // documented panicking builder convenience; fallible callers use `insert`
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.insert(name, value).expect("invalid SPDY header");
        self
    }

    /// Add one `value` under `name` (lowercased); appends with a NUL if `name` exists.
    ///
    /// Rejects an empty name, a NUL inside the name or the value (a NUL would silently
    /// split the value into several on the wire), a new name beyond
    /// [`MAX_HEADER_COUNT`], and any append that would leave an empty NUL-separated
    /// segment — an empty value added to an existing name, or a second value added after
    /// an empty one — since the decoder rejects a leading, trailing or doubled NUL.
    pub fn insert(&mut self, name: &str, value: &str) -> Result<()> {
        if name.is_empty() {
            return Err(Error::HeaderBlock("empty header name"));
        }
        if name.contains(VALUE_SEPARATOR) || value.contains(VALUE_SEPARATOR) {
            return Err(Error::HeaderBlock("NUL in header name or single value"));
        }
        let name = name.to_ascii_lowercase();
        self.push_joined(name, value)
    }

    /// Whether appending `value` to `existing` with a NUL would create an empty segment.
    fn empty_segment(existing: &str, value: &str) -> bool {
        existing.is_empty() || value.is_empty()
    }

    /// Append an already NUL-joined, validated `value` list under lowercase `name`.
    fn push_joined(&mut self, name: String, value: &str) -> Result<()> {
        match self.entries.iter_mut().find(|(n, _)| *n == name) {
            Some((_, existing)) => {
                if Self::empty_segment(existing, value) {
                    return Err(Error::HeaderBlock("empty value segment around NUL"));
                }
                existing.push(VALUE_SEPARATOR);
                existing.push_str(value);
            }
            None => {
                if self.entries.len() >= MAX_HEADER_COUNT {
                    return Err(Error::HeaderBlock("too many header names"));
                }
                self.entries.push((name, value.to_owned()));
            }
        }
        Ok(())
    }

    /// Merge every pair of `other` into `self` (values of an existing name are appended).
    /// Fails without a partial merge beyond [`MAX_HEADER_COUNT`] names, or when appending
    /// would leave an empty NUL-separated segment (see [`Headers::insert`]).
    pub fn merge(&mut self, other: Self) -> Result<()> {
        let mut new_names = 0;
        for (name, value) in &other.entries {
            match self.entries.iter().find(|(m, _)| m == name) {
                Some((_, existing)) if Self::empty_segment(existing, value) => {
                    return Err(Error::HeaderBlock("empty value segment around NUL"));
                }
                Some(_) => {}
                None => new_names += 1,
            }
        }
        if self.entries.len() + new_names > MAX_HEADER_COUNT {
            return Err(Error::HeaderBlock("too many header names"));
        }
        for (name, value) in other.entries {
            self.push_joined(name, &value)?;
        }
        Ok(())
    }

    /// First value of `name` (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.get_all(name).next()
    }

    /// All values of `name` (case-insensitive).
    pub fn get_all<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> + 'a {
        self.entries
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .into_iter()
            .flat_map(|(_, v)| v.split(VALUE_SEPARATOR))
    }

    /// `(name, NUL-joined value)` pairs in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// Number of distinct names.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when there are no headers.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total bytes of all names and (NUL-joined) values.
    pub fn encoded_len(&self) -> usize {
        self.entries.iter().map(|(n, v)| n.len() + v.len()).sum()
    }

    /// Serialize the uncompressed name/value block.
    pub fn encode_block(&self, dst: &mut BytesMut) {
        dst.reserve(4 + 8 * self.entries.len() + self.encoded_len());
        dst.put_u32(u32::try_from(self.entries.len()).unwrap_or(u32::MAX));
        for (name, value) in &self.entries {
            dst.put_u32(u32::try_from(name.len()).unwrap_or(u32::MAX));
            dst.put_slice(name.as_bytes());
            dst.put_u32(u32::try_from(value.len()).unwrap_or(u32::MAX));
            dst.put_slice(value.as_bytes());
        }
    }

    /// Parse an uncompressed name/value block.
    ///
    /// Enforces SPDY/3 §2.6.10: at most [`MAX_HEADER_COUNT`] pairs, non-empty names
    /// without NUL, no duplicate names, and values whose NUL-separated parts are all
    /// non-empty (no leading, trailing or doubled NUL).
    pub fn decode_block(mut block: &[u8]) -> Result<Self> {
        let count = take_u32(&mut block)? as usize;
        if count > MAX_HEADER_COUNT {
            return Err(Error::HeaderBlock("too many header pairs"));
        }
        // Each pair needs ≥ 8 bytes: never trust `count` for pre-allocation.
        if count > block.len() / 8 {
            return Err(Error::HeaderBlock("pair count exceeds block size"));
        }
        let mut headers = Self {
            entries: Vec::with_capacity(count),
        };
        for _ in 0..count {
            let name = take_str(&mut block)?;
            if name.is_empty() {
                return Err(Error::HeaderBlock("empty header name"));
            }
            if name.contains(VALUE_SEPARATOR) {
                return Err(Error::HeaderBlock("NUL in header name"));
            }
            let value = take_str(&mut block)?;
            if value.contains(VALUE_SEPARATOR) && value.split(VALUE_SEPARATOR).any(str::is_empty) {
                return Err(Error::HeaderBlock("empty value segment around NUL"));
            }
            let name = name.to_ascii_lowercase();
            if headers.entries.iter().any(|(n, _)| *n == name) {
                return Err(Error::HeaderBlock("duplicate header name"));
            }
            headers.entries.push((name, value.to_owned()));
        }
        if !block.is_empty() {
            return Err(Error::HeaderBlock("trailing bytes after header pairs"));
        }
        Ok(headers)
    }
}

fn take_u32(buf: &mut &[u8]) -> Result<u32> {
    let Some((head, rest)) = buf.split_first_chunk::<4>() else {
        return Err(Error::HeaderBlock("truncated length"));
    };
    *buf = rest;
    Ok(u32::from_be_bytes(*head))
}

fn take_str<'a>(buf: &mut &'a [u8]) -> Result<&'a str> {
    let len = take_u32(buf)? as usize;
    if len > buf.len() {
        return Err(Error::HeaderBlock("truncated string"));
    }
    let (s, rest) = buf.split_at(len);
    *buf = rest;
    // Error::HeaderBlock intentionally carries a static wire-safe reason (keeps Error Clone+Eq).
    #[allow(clippy::map_err_ignore)]
    core::str::from_utf8(s).map_err(|_| Error::HeaderBlock("non-UTF-8 header"))
}

/// zlib `CMF` byte: deflate, 32 KiB window.
const ZLIB_CMF: u8 = 0x78;
/// zlib `FLG` byte: `FLEVEL=3`, `FDICT=1`, `FCHECK` so that `(CMF<<8 | FLG) % 31 == 0`.
const ZLIB_FLG_DICT: u8 = 0xF9;
/// Longest stored-block payload.
const STORED_MAX: usize = 0xFFFF;
/// The `Z_SYNC_FLUSH` marker: an empty, non-final stored block.
const SYNC_FLUSH: [u8; 5] = [0x00, 0x00, 0x00, 0xFF, 0xFF];
/// Reused scratch buffers above this capacity are dropped rather than pinned for the
/// connection's life: one oversized header block must not cost 64 KiB+ forever.
const MAX_RETAINED: usize = 64 * 1024;

/// Outbound header-block compressor: stored deflate blocks + sync flush, zero state.
#[derive(Debug, Default)]
pub struct HeaderEncoder {
    started: bool,
    /// Reused raw-block buffer: one allocation per connection, not per header block.
    scratch: BytesMut,
}

impl HeaderEncoder {
    /// Append the compressed form of `headers` to `dst`.
    pub fn encode(&mut self, headers: &Headers, dst: &mut BytesMut) {
        // Reuse the scratch buffer so steady-state header encoding allocates nothing.
        let mut raw = core::mem::take(&mut self.scratch);
        raw.clear();
        headers.encode_block(&mut raw);
        self.compress(&raw, dst);
        self.scratch = if raw.capacity() > MAX_RETAINED {
            BytesMut::new()
        } else {
            raw
        };
    }

    /// Append `raw` (an uncompressed header block) to `dst` as part of this connection's
    /// zlib stream.
    pub fn compress(&mut self, raw: &[u8], dst: &mut BytesMut) {
        let blocks = raw.len().div_ceil(STORED_MAX);
        dst.reserve(6 + raw.len() + 5 * blocks + SYNC_FLUSH.len());
        if !self.started {
            self.started = true;
            dst.put_u8(ZLIB_CMF);
            dst.put_u8(ZLIB_FLG_DICT);
            dst.put_u32(ZLIB_DICTIONARY_ID);
        }
        for chunk in raw.chunks(STORED_MAX) {
            let len = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
            // BFINAL=0, BTYPE=00 (stored); the block header is byte-aligned here because
            // every previous block also ended on a byte boundary.
            dst.put_u8(0x00);
            dst.put_u16_le(len);
            dst.put_u16_le(!len);
            dst.put_slice(chunk);
        }
        // The sync-flush marker is required, not cosmetic: Go's inflater only surfaces a
        // stored block's bytes once the *next* block header is seen.
        dst.put_slice(&SYNC_FLUSH);
    }
}

const WINDOW: usize = miniz_oxide::inflate::core::TINFL_LZ_DICT_SIZE;
const WINDOW_MASK: usize = WINDOW - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZlibHeader {
    /// Collecting the 2- or 6-byte zlib header.
    Pending { buf: [u8; 6], len: usize },
    /// Header verified; raw deflate follows.
    Done,
}

/// Combined inflate decoder and 32 KiB sliding window in a single heap allocation,
/// created lazily on the first inbound header block.
struct InflateState {
    decompressor: DecompressorOxide,
    window: [u8; WINDOW],
}

impl InflateState {
    // Cold once-per-connection allocation: keep the 32 KiB window inline in a single
    // `Box<InflateState>` (with `DecompressorOxide`) rather than two separate boxes,
    // isolated from the caller's stack frame via `#[inline(never)]`.
    #[cold]
    #[inline(never)]
    #[allow(clippy::large_stack_arrays)]
    fn new_boxed() -> Box<Self> {
        Box::new(Self {
            decompressor: DecompressorOxide::default(),
            window: [0u8; WINDOW],
        })
    }
}

/// Inbound header-block decompressor (one per connection).
pub struct HeaderDecoder {
    inflate: Option<Box<InflateState>>,
    pos: usize,
    header: ZlibHeader,
    finished: bool,
    max_block: usize,
    /// Reused decompression output: one allocation per connection, not per header block.
    raw: Vec<u8>,
}

impl core::fmt::Debug for HeaderDecoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeaderDecoder")
            .field("initialized", &self.inflate.is_some())
            .field("pos", &self.pos)
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

impl HeaderDecoder {
    /// New decoder; any single decompressed header block above `max_block` bytes is an error.
    pub fn new(max_block: usize) -> Self {
        Self {
            inflate: None,
            pos: 0,
            header: ZlibHeader::Pending {
                buf: [0; 6],
                len: 0,
            },
            finished: false,
            max_block,
            raw: Vec::new(),
        }
    }

    /// Decompress and parse one compressed header block.
    pub fn decode(&mut self, compressed: &[u8]) -> Result<Headers> {
        let mut raw = core::mem::take(&mut self.raw);
        raw.clear();
        let result = self
            .decompress(compressed, &mut raw)
            .and_then(|()| Headers::decode_block(&raw));
        self.raw = if raw.capacity() > MAX_RETAINED {
            Vec::new()
        } else {
            raw
        };
        result
    }

    /// Decompress one frame's worth of compressed bytes into `out`.
    pub fn decompress(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<()> {
        input = self.consume_zlib_header(input)?;
        if self.finished && !input.is_empty() {
            return Err(Error::HeaderBlock("data after end of zlib stream"));
        }
        if input.is_empty() {
            return Ok(());
        }
        let inflate = self.inflate.get_or_insert_with(InflateState::new_boxed);
        while !input.is_empty() {
            let (status, used, written) = decompress(
                &mut inflate.decompressor,
                input,
                &mut inflate.window,
                self.pos,
                inflate_flags::TINFL_FLAG_HAS_MORE_INPUT,
            );
            input = input.get(used..).unwrap_or_default();
            if out.len() + written > self.max_block {
                return Err(Error::HeaderBlock("decompressed header block too large"));
            }
            let Some(chunk) = inflate.window.get(self.pos..self.pos + written) else {
                return Err(Error::HeaderBlock("inflate output out of window bounds"));
            };
            out.extend_from_slice(chunk);
            self.pos = (self.pos + written) & WINDOW_MASK;
            match status {
                TINFLStatus::NeedsMoreInput | TINFLStatus::HasMoreOutput => {}
                TINFLStatus::Done => {
                    self.finished = true;
                    break;
                }
                _ => return Err(Error::HeaderBlock("corrupt deflate stream")),
            }
            if used == 0 && written == 0 {
                return Err(Error::HeaderBlock("inflate made no progress"));
            }
        }
        Ok(())
    }

    fn consume_zlib_header<'a>(&mut self, mut input: &'a [u8]) -> Result<&'a [u8]> {
        while let ZlibHeader::Pending { mut buf, mut len } = self.header {
            let Some((&byte, rest)) = input.split_first() else {
                return Ok(input);
            };
            input = rest;
            let Some(slot) = buf.get_mut(len) else {
                return Err(Error::HeaderBlock("bad zlib header"));
            };
            *slot = byte;
            len += 1;
            if len < 2 {
                self.header = ZlibHeader::Pending { buf, len };
                continue;
            }
            let (cmf, flg) = (buf[0], buf[1]);
            if cmf & 0x0F != 8 || cmf >> 4 > 7 || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 {
                return Err(Error::HeaderBlock("bad zlib header"));
            }
            let has_dict = flg & 0x20 != 0;
            let total = if has_dict { 6 } else { 2 };
            if len < total {
                self.header = ZlibHeader::Pending { buf, len };
                continue;
            }
            if has_dict {
                if u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) != ZLIB_DICTIONARY_ID {
                    return Err(Error::HeaderBlock("unknown zlib preset dictionary"));
                }
                // inflateSetDictionary: seed the history window with the dictionary.
                let inflate = self.inflate.get_or_insert_with(InflateState::new_boxed);
                let Some(dst) = inflate.window.get_mut(..ZLIB_DICTIONARY.len()) else {
                    return Err(Error::HeaderBlock("zlib dictionary exceeds window"));
                };
                dst.copy_from_slice(ZLIB_DICTIONARY);
                self.pos = ZLIB_DICTIONARY.len();
            }
            self.header = ZlibHeader::Done;
        }
        Ok(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use miniz_oxide::deflate::core::{
        CompressorOxide, TDEFLFlush, TDEFLStatus, compress, create_comp_flags_from_zip_params,
    };

    fn sample() -> Headers {
        Headers::new()
            .with("streamType", "stdout")
            .with("port", "8080")
            .with("requestid", "0")
            .with("x-multi", "a")
            .with("X-Multi", "b")
    }

    #[test]
    fn block_round_trip_and_multi_values() {
        let headers = sample();
        assert_eq!(headers.get("STREAMTYPE"), Some("stdout"));
        assert_eq!(headers.get_all("x-multi").collect::<Vec<_>>(), ["a", "b"]);
        let mut raw = BytesMut::new();
        headers.encode_block(&mut raw);
        assert_eq!(Headers::decode_block(&raw).unwrap(), headers);
    }

    #[allow(clippy::cast_possible_truncation)]
    fn raw_block(pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&(pairs.len() as u32).to_be_bytes());
        for (n, v) in pairs {
            raw.extend_from_slice(&(n.len() as u32).to_be_bytes());
            raw.extend_from_slice(n.as_bytes());
            raw.extend_from_slice(&(v.len() as u32).to_be_bytes());
            raw.extend_from_slice(v.as_bytes());
        }
        raw
    }

    #[test]
    fn header_pair_count_is_capped() {
        let names: Vec<String> = (0..=MAX_HEADER_COUNT).map(|i| format!("h{i}")).collect();
        let pairs: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "v")).collect();
        assert!(Headers::decode_block(&raw_block(&pairs[..MAX_HEADER_COUNT])).is_ok());
        assert_eq!(
            Headers::decode_block(&raw_block(&pairs)),
            Err(Error::HeaderBlock("too many header pairs"))
        );
        // A huge announced count is rejected before any per-pair work.
        let mut huge = 100_000u32.to_be_bytes().to_vec();
        huge.resize(4 + 100_000 * 8, 0);
        assert_eq!(
            Headers::decode_block(&huge),
            Err(Error::HeaderBlock("too many header pairs"))
        );
        // The in-memory set is capped too.
        let mut headers = Headers::new();
        for name in &names[..MAX_HEADER_COUNT] {
            headers.insert(name, "v").unwrap();
        }
        assert!(headers.insert("one-more", "v").is_err());
        assert!(
            headers.insert("h0", "appended").is_ok(),
            "existing names still append"
        );
        let mut other = Headers::new().with("brand-new", "x");
        assert!(headers.merge(core::mem::take(&mut other)).is_err());
    }

    #[test]
    fn nul_and_duplicate_names_are_rejected() {
        let mut headers = Headers::new();
        assert!(
            headers.insert("x", "a\0b").is_err(),
            "NUL in a single value"
        );
        assert!(headers.insert("x\0y", "a").is_err(), "NUL in a name");
        assert!(headers.insert("", "a").is_err());
        assert!(headers.is_empty());
        // Wire values: NUL-joined lists are fine, empty segments are not.
        assert_eq!(
            Headers::decode_block(&raw_block(&[("x", "a\0b")]))
                .unwrap()
                .get_all("x")
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        for bad in ["\0a", "a\0", "a\0\0b", "\0"] {
            assert!(
                Headers::decode_block(&raw_block(&[("x", bad)])).is_err(),
                "{bad:?}"
            );
        }
        assert!(Headers::decode_block(&raw_block(&[("x\0y", "a")])).is_err());
        assert_eq!(
            Headers::decode_block(&raw_block(&[("x", "a"), ("X", "b")])),
            Err(Error::HeaderBlock("duplicate header name"))
        );
    }

    /// Appending must never create an empty NUL-separated segment: whatever `insert` /
    /// `merge` accept has to survive our own decoder.
    #[test]
    fn insert_and_merge_never_create_empty_segments() {
        // An empty value on its own is fine...
        let mut headers = Headers::new();
        headers.insert("x", "").unwrap();
        // ...but nothing may be appended after it (would encode as "\0b").
        assert_eq!(
            headers.insert("x", "b"),
            Err(Error::HeaderBlock("empty value segment around NUL"))
        );
        assert_eq!(headers.get("x"), Some(""));
        // An empty value appended onto an existing name (would encode as "a\0").
        let mut headers = Headers::new().with("y", "a");
        assert!(headers.insert("y", "").is_err());
        assert!(headers.insert("Y", "").is_err(), "case-insensitive name");
        headers.insert("y", "b").unwrap();
        assert_eq!(headers.get_all("y").collect::<Vec<_>>(), ["a", "b"]);

        // merge: validated up-front, no partial merge.
        let mut base = Headers::new().with("a", "1").with("e", "");
        for bad in [
            Headers::new().with("new", "v").with("a", ""),
            Headers::new().with("new", "v").with("e", "x"),
        ] {
            let before = base.clone();
            assert_eq!(
                base.merge(bad),
                Err(Error::HeaderBlock("empty value segment around NUL"))
            );
            assert_eq!(base, before, "no partial merge");
        }
        base.merge(Headers::new().with("a", "2").with("e2", ""))
            .unwrap();

        // Everything that was accepted round-trips through the decoder.
        let mut block = BytesMut::new();
        base.encode_block(&mut block);
        assert_eq!(Headers::decode_block(&block).unwrap(), base);
    }

    #[test]
    fn hostile_blocks_are_rejected() {
        assert!(Headers::decode_block(&[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(Headers::decode_block(&[0, 0, 0, 1, 0, 0, 0, 9, b'a']).is_err());
        assert!(Headers::decode_block(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }

    /// The encoder and decoder keep their scratch buffers across blocks: steady-state
    /// header coding performs no allocation for them (same pointer and capacity).
    #[test]
    fn header_codec_scratch_buffers_are_reused() {
        let headers = sample();
        let mut enc = HeaderEncoder::default();
        let mut wire = BytesMut::new();
        enc.encode(&headers, &mut wire);
        let (ptr, cap) = (enc.scratch.as_ptr(), enc.scratch.capacity());
        assert!(cap > 0);
        for _ in 0..8 {
            wire.clear();
            enc.encode(&headers, &mut wire);
            assert_eq!(enc.scratch.as_ptr(), ptr);
            assert_eq!(enc.scratch.capacity(), cap);
        }

        // A fresh decoder needs the stream's leading zlib header, which only the
        // encoder's *first* block carries; later blocks continue the same stream.
        let mut enc = HeaderEncoder::default();
        let (mut first, mut one) = (BytesMut::new(), BytesMut::new());
        enc.encode(&headers, &mut first);
        enc.encode(&headers, &mut one);
        let mut dec = HeaderDecoder::new(1 << 20);
        assert_eq!(dec.decode(&first).unwrap(), headers);
        dec.decode(&one).unwrap();
        let (ptr, cap) = (dec.raw.as_ptr(), dec.raw.capacity());
        assert!(cap > 0);
        for _ in 0..8 {
            dec.decode(&one).unwrap();
            assert_eq!(dec.raw.as_ptr(), ptr);
            assert_eq!(dec.raw.capacity(), cap);
        }
    }

    /// A reused scratch buffer is dropped once it grows past the retention cap, so one
    /// oversized block does not pin its capacity for the connection's life.
    #[test]
    fn header_codec_scratch_buffers_do_not_pin_large_capacity() {
        let big = Headers::new().with("big", &"v".repeat(70_000));
        let mut enc = HeaderEncoder::default();
        let mut wire = BytesMut::new();
        enc.encode(&big, &mut wire);
        assert!(enc.scratch.capacity() <= MAX_RETAINED);

        let mut dec = HeaderDecoder::new(1 << 20);
        assert_eq!(dec.decode(&wire).unwrap(), big);
        assert!(dec.raw.capacity() <= MAX_RETAINED);
    }

    #[test]
    fn stored_encoder_round_trips_through_decoder_across_blocks() {
        let mut enc = HeaderEncoder::default();
        let mut dec = HeaderDecoder::new(1 << 20);
        let big = Headers::new().with("big", &"v".repeat(70_000));
        for headers in [sample(), Headers::new(), big, sample()] {
            let mut wire = BytesMut::new();
            enc.encode(&headers, &mut wire);
            assert_eq!(dec.decode(&wire).unwrap(), headers);
        }
    }

    /// A real deflater (Z_SYNC_FLUSH per block, preset dictionary emulated by priming the
    /// LZ window — what Go's `zlib.NewWriterLevelDict` produces) must decode correctly,
    /// including back-references into the dictionary.
    #[test]
    fn decodes_real_deflate_with_dictionary_back_references() {
        let mut comp = CompressorOxide::new(create_comp_flags_from_zip_params(9, -15, 0));
        // Prime the compressor history with the dictionary, then discard its output.
        let mut sink = vec![0u8; 8192];
        let (st, _, _) = compress(&mut comp, ZLIB_DICTIONARY, &mut sink, TDEFLFlush::Sync);
        assert_eq!(st, TDEFLStatus::Okay);
        let mut dec = HeaderDecoder::new(1 << 16);
        // Pretend the primed output never happened: a fresh decoder seeded by FDICT sees
        // only the post-dictionary blocks.
        let mut first = true;
        for headers in [
            sample(),
            Headers::new().with("content-type", "text/plain"),
            sample(),
        ] {
            let mut raw = BytesMut::new();
            headers.encode_block(&mut raw);
            let mut out = vec![0u8; 8192];
            let (st, used, n) = compress(&mut comp, &raw, &mut out, TDEFLFlush::Sync);
            assert_eq!((st, used), (TDEFLStatus::Okay, raw.len()));
            let mut wire = Vec::new();
            if first {
                wire.extend_from_slice(&[ZLIB_CMF, ZLIB_FLG_DICT]);
                wire.extend_from_slice(&ZLIB_DICTIONARY_ID.to_be_bytes());
                first = false;
            }
            wire.extend_from_slice(&out[..n]);
            assert_eq!(dec.decode(&wire).unwrap(), headers);
        }
    }

    #[test]
    fn decoder_rejects_wrong_dictionary_and_bombs() {
        let mut dec = HeaderDecoder::new(1024);
        assert!(dec.decode(&[ZLIB_CMF, ZLIB_FLG_DICT, 0, 0, 0, 1]).is_err());

        let mut enc = HeaderEncoder::default();
        let mut wire = BytesMut::new();
        enc.encode(&Headers::new().with("a", &"x".repeat(4096)), &mut wire);
        let mut dec = HeaderDecoder::new(1024);
        assert_eq!(
            dec.decode(&wire),
            Err(Error::HeaderBlock("decompressed header block too large"))
        );
    }

    #[test]
    fn zlib_header_constants_are_valid() {
        assert_eq!(
            (u16::from(ZLIB_CMF) << 8 | u16::from(ZLIB_FLG_DICT)) % 31,
            0
        );
        let (mut a, mut b) = (1u32, 0u32);
        for &x in ZLIB_DICTIONARY {
            a = (a + u32::from(x)) % 65521;
            b = (b + a) % 65521;
        }
        assert_eq!((b << 16) | a, ZLIB_DICTIONARY_ID);
    }

    #[test]
    fn header_decoder_initializes_inflate_state_lazily() {
        let mut dec = HeaderDecoder::new(1 << 16);
        assert!(
            dec.inflate.is_none(),
            "new HeaderDecoder must not eagerly allocate InflateState"
        );

        // A rejected zlib header does not allocate InflateState either.
        assert!(dec.decode(&[ZLIB_CMF, ZLIB_FLG_DICT, 0, 0, 0, 1]).is_err());
        assert!(dec.inflate.is_none());

        // First valid block allocates InflateState once and reuses it across blocks.
        let headers = sample();
        let mut enc = HeaderEncoder::default();
        let (mut first, mut second) = (BytesMut::new(), BytesMut::new());
        enc.encode(&headers, &mut first);
        enc.encode(&headers, &mut second);

        let mut dec = HeaderDecoder::new(1 << 16);
        assert!(dec.inflate.is_none());
        assert_eq!(dec.decode(&first).unwrap(), headers);
        let ptr = std::ptr::from_ref(dec.inflate.as_deref().expect("allocated on first decode"));
        assert_eq!(dec.decode(&second).unwrap(), headers);
        let ptr2 = std::ptr::from_ref(dec.inflate.as_deref().expect("reused on second decode"));
        assert_eq!(ptr, ptr2);
    }
}
