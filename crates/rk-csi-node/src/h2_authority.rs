//! Read-side HTTP/2 shim for the UDS gRPC servers in [`crate::server`].
//!
//! grpc-go clients that dial a socket *path* through the default
//! `passthrough` resolver send the percent-encoded path as `:authority`
//! (`%2Fvar%2Flib%2Fkubelet%2Fdevice-plugins%2Fkubelet.sock`). Every stock
//! device plugin registers on `kubelet.sock` that way (upstream
//! `pkg/kubelet/cm/devicemanager/plugin/v1beta1/stub.go`). `http::uri::Authority`
//! refuses `%` in a host, so `h2` resets each such request with
//! `RST_STREAM(PROTOCOL_ERROR)` before any handler runs, while the Go kubelet
//! never looks at `:authority`.
//!
//! [`AuthorityFix`] decodes the client's HPACK header blocks (tracking the
//! client's dynamic table). Bytes pass through untouched until the first block
//! whose `:authority` `http` would refuse. From that block on, every header
//! block is re-encoded as literals without indexing (so `h2`'s decoder table
//! is never consulted again), with such an `:authority` replaced by
//! `localhost`. Non-header frames always pass through unchanged.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const PREFACE_LEN: usize = 24;
const FRAME_HEADER_LEN: usize = 9;
const TYPE_HEADERS: u8 = 0x1;
const TYPE_CONTINUATION: u8 = 0x9;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;
/// RFC 9113 floor of `SETTINGS_MAX_FRAME_SIZE`: every peer accepts it.
const MAX_OUT_FRAME: usize = 16_384;
/// RFC 7541 default `SETTINGS_HEADER_TABLE_SIZE`; [`crate::server`] never
/// advertises another value.
const MAX_TABLE_SIZE: usize = 4_096;
/// Bound on one buffered header block, encoded or decoded.
const MAX_BLOCK: usize = 1 << 20;
const READ_CHUNK: usize = 16 * 1024;
const AUTHORITY: &[u8] = b":authority";
const REPLACEMENT_AUTHORITY: &[u8] = b"localhost";
const STATIC_LEN: usize = 61;

#[cold]
#[inline(never)]
fn bad(what: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("HTTP/2 header block: {what}"),
    )
}

/// RFC 7541 Appendix A static table (index 1..=61).
const STATIC_TABLE: [(&[u8], &[u8]); STATIC_LEN] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// RFC 7541 Appendix B code lengths, symbol 0..=255 then EOS (256). The code
/// is canonical (codes ordered by length, then symbol), so lengths suffice.
const HUFFMAN_LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, //
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, //
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, //
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, //
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, //
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, //
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, //
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, //
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, //
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, //
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, //
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, //
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, //
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, //
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, //
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, //
    30,
];
const HUFFMAN_MAX_LEN: usize = 30;

/// Canonical decoding tables: symbols per code length, symbols in code order.
struct Canon {
    counts: [u16; HUFFMAN_MAX_LEN + 1],
    symbols: [u16; 257],
}

// Every symbol (< 257) fits `u16` (`try_from` is not const).
// BCE: const evaluation only, an out-of-bounds index is a compile error.
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const fn build_canon() -> Canon {
    let mut counts = [0u16; HUFFMAN_MAX_LEN + 1];
    let mut symbols = [0u16; 257];
    let mut sym = 0;
    while sym < 257 {
        counts[HUFFMAN_LENGTHS[sym] as usize] += 1;
        sym += 1;
    }
    let mut next = 0;
    let mut len = 1;
    while len <= HUFFMAN_MAX_LEN {
        let mut s = 0;
        while s < 257 {
            if HUFFMAN_LENGTHS[s] as usize == len {
                symbols[next] = s as u16;
                next += 1;
            }
            s += 1;
        }
        len += 1;
    }
    Canon { counts, symbols }
}

const CANON: Canon = build_canon();

/// Decodes an RFC 7541 Huffman string (padding: at most 7 one bits).
fn huffman_decode(src: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    let (mut code, mut first, mut index, mut len) = (0u32, 0u32, 0usize, 0usize);
    let mut all_ones = true;
    for &byte in src {
        for shift in (0..8).rev() {
            let bit = u32::from((byte >> shift) & 1);
            all_ones &= bit == 1;
            code |= bit;
            len += 1;
            let count = u32::from(
                *CANON
                    .counts
                    .get(len)
                    .ok_or_else(|| bad("Huffman code too long"))?,
            );
            let offset = code.wrapping_sub(first);
            if offset < count {
                let at = index + usize::try_from(offset).map_err(|_e| bad("Huffman index"))?;
                let sym = *CANON.symbols.get(at).ok_or_else(|| bad("Huffman index"))?;
                // Symbol 256 is EOS, never valid inside a string.
                let byte = u8::try_from(sym).map_err(|_e| bad("Huffman EOS in string"))?;
                out.push(byte);
                (code, first, index, len, all_ones) = (0, 0, 0, 0, true);
                continue;
            }
            index += usize::try_from(count).map_err(|_e| bad("Huffman index"))?;
            first = (first + count) << 1;
            code <<= 1;
        }
    }
    if len > 7 || !all_ones {
        return Err(bad("invalid Huffman padding"));
    }
    Ok(())
}

/// Reads an HPACK integer with a `prefix_bits`-bit prefix at `*pos`.
fn read_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> io::Result<usize> {
    let first = *buf.get(*pos).ok_or_else(|| bad("truncated integer"))?;
    *pos += 1;
    let mask = 0xffu8 >> (8 - prefix_bits);
    let mut value = usize::from(first & mask);
    if value < usize::from(mask) {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or_else(|| bad("truncated integer"))?;
        *pos += 1;
        if shift > 21 {
            return Err(bad("integer overflow"));
        }
        value += usize::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
}

/// Reads an HPACK string literal (raw or Huffman) at `*pos`.
fn read_string(buf: &[u8], pos: &mut usize) -> io::Result<Vec<u8>> {
    let huffman = buf.get(*pos).is_some_and(|b| b & 0x80 != 0);
    let len = read_int(buf, pos, 7)?;
    if len > MAX_BLOCK {
        return Err(bad("string too long"));
    }
    let end = pos.checked_add(len).ok_or_else(|| bad("string too long"))?;
    let raw = buf.get(*pos..end).ok_or_else(|| bad("truncated string"))?;
    *pos = end;
    if !huffman {
        return Ok(raw.to_vec());
    }
    let mut out = Vec::with_capacity(len + len / 2);
    huffman_decode(raw, &mut out)?;
    Ok(out)
}

fn write_int(out: &mut Vec<u8>, prefix_bits: u8, flags: u8, mut value: usize) {
    let mask = 0xffu8 >> (8 - prefix_bits);
    let max = usize::from(mask);
    if value < max {
        out.push(flags | u8::try_from(value).unwrap_or(mask));
        return;
    }
    out.push(flags | mask);
    value -= max;
    while value >= 0x80 {
        out.push(u8::try_from(value & 0x7f).unwrap_or(0x7f) | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap_or(0x7f));
}

fn write_string(out: &mut Vec<u8>, s: &[u8]) {
    write_int(out, 7, 0, s.len());
    out.extend_from_slice(s);
}

/// The client encoder's dynamic table, as the server decoder sees it.
#[derive(Debug)]
struct DynTable {
    /// Newest first: HPACK index 62 is `entries[0]`.
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max: usize,
}

impl DynTable {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max: MAX_TABLE_SIZE,
        }
    }

    fn get(&self, index: usize) -> io::Result<(&[u8], &[u8])> {
        let found = match index.checked_sub(1) {
            Some(i) if i < STATIC_LEN => STATIC_TABLE.get(i).copied(),
            Some(i) => self
                .entries
                .get(i - STATIC_LEN)
                .map(|(n, v)| (n.as_slice(), v.as_slice())),
            None => None,
        };
        found.ok_or_else(|| bad("header index out of range"))
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            let Some((n, v)) = self.entries.pop_back() else {
                self.size = 0;
                break;
            };
            self.size -= n.len() + v.len() + 32;
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let size = name.len() + value.len() + 32;
        if size > self.max {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.evict_to(self.max - size);
        self.entries.push_front((name, value));
        self.size += size;
    }

    fn resize(&mut self, max: usize) -> io::Result<()> {
        if max > MAX_TABLE_SIZE {
            return Err(bad("dynamic table size update above the advertised limit"));
        }
        self.max = max;
        self.evict_to(max);
        Ok(())
    }
}

/// One decoded header field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Field {
    pub(crate) name: Vec<u8>,
    pub(crate) value: Vec<u8>,
    pub(crate) never_indexed: bool,
}

/// Stateful HPACK decoder (one per connection direction).
#[derive(Debug)]
pub(crate) struct Decoder(DynTable);

impl Decoder {
    pub(crate) fn new() -> Self {
        Self(DynTable::new())
    }

    /// Decodes one complete header block.
    pub(crate) fn decode(&mut self, block: &[u8]) -> io::Result<Vec<Field>> {
        let table = &mut self.0;
        let mut fields = Vec::new();
        let (mut pos, mut decoded) = (0usize, 0usize);
        while let Some(&b) = block.get(pos) {
            let field = if b & 0x80 != 0 {
                let (n, v) = table.get(read_int(block, &mut pos, 7)?)?;
                Field {
                    name: n.to_vec(),
                    value: v.to_vec(),
                    never_indexed: false,
                }
            } else if b & 0xe0 == 0x20 {
                let max = read_int(block, &mut pos, 5)?;
                table.resize(max)?;
                continue;
            } else {
                let (prefix, indexing, never_indexed) = match b & 0xf0 {
                    0x00 => (4, false, false),
                    0x10 => (4, false, true),
                    _ => (6, true, false),
                };
                let index = read_int(block, &mut pos, prefix)?;
                let name = if index == 0 {
                    read_string(block, &mut pos)?
                } else {
                    table.get(index)?.0.to_vec()
                };
                let value = read_string(block, &mut pos)?;
                if indexing {
                    table.insert(name.clone(), value.clone());
                }
                Field {
                    name,
                    value,
                    never_indexed,
                }
            };
            decoded += field.name.len() + field.value.len() + 32;
            if decoded > MAX_BLOCK {
                return Err(bad("decoded header list too large"));
            }
            fields.push(field);
        }
        Ok(fields)
    }
}

fn authority_needs_fix(field: &Field) -> bool {
    field.name == AUTHORITY && http::uri::Authority::try_from(field.value.as_slice()).is_err()
}

/// A header block being collected (HEADERS + CONTINUATION frames).
#[derive(Debug)]
struct Block {
    stream_id: u32,
    end_stream: bool,
    priority: Option<[u8; 5]>,
    fragment: Vec<u8>,
    /// The original frames, forwarded verbatim while not rewriting.
    raw: Vec<u8>,
}

/// The byte-level rewriter behind [`AuthorityFix`] (client → server).
#[derive(Debug)]
pub(crate) struct Rewriter {
    preface_left: usize,
    passthrough: usize,
    pending: Vec<u8>,
    block: Option<Block>,
    decoder: Decoder,
    rewriting: bool,
}

impl Rewriter {
    pub(crate) fn new() -> Self {
        Self {
            preface_left: PREFACE_LEN,
            passthrough: 0,
            pending: Vec::new(),
            block: None,
            decoder: Decoder::new(),
            rewriting: false,
        }
    }

    /// Feeds client bytes; appends what the server must read to `out`.
    ///
    /// # Errors
    /// Malformed or oversized header blocks (a connection error).
    pub(crate) fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if self.pending.is_empty() {
            let used = self.process(input, out)?;
            self.pending
                .extend_from_slice(input.get(used..).unwrap_or_default());
            return Ok(());
        }
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(input);
        let used = self.process(&buf, out)?;
        buf.drain(..used);
        self.pending = buf;
        Ok(())
    }

    /// Consumes whole units of `buf`; returns the bytes consumed.
    fn process(&mut self, buf: &[u8], out: &mut Vec<u8>) -> io::Result<usize> {
        let mut pos = 0;
        loop {
            let avail = buf.get(pos..).unwrap_or_default();
            if avail.is_empty() {
                return Ok(pos);
            }
            let budget = if self.preface_left > 0 {
                &mut self.preface_left
            } else {
                &mut self.passthrough
            };
            if *budget > 0 {
                let n = (*budget).min(avail.len());
                out.extend_from_slice(avail.get(..n).unwrap_or_default());
                *budget -= n;
                pos += n;
                continue;
            }
            let Some(hdr) = avail.first_chunk::<FRAME_HEADER_LEN>() else {
                return Ok(pos);
            };
            let len = usize::from(hdr[0]) << 16 | usize::from(hdr[1]) << 8 | usize::from(hdr[2]);
            let (kind, flags) = (hdr[3], hdr[4]);
            let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
            if kind != TYPE_HEADERS && kind != TYPE_CONTINUATION {
                if self.block.is_some() {
                    return Err(bad("frame interleaved with a header block"));
                }
                out.extend_from_slice(hdr);
                self.passthrough = len;
                pos += FRAME_HEADER_LEN;
                continue;
            }
            if len > MAX_BLOCK {
                return Err(bad("header frame too large"));
            }
            let Some(frame) = avail.get(..FRAME_HEADER_LEN + len) else {
                return Ok(pos);
            };
            let payload = frame.get(FRAME_HEADER_LEN..).unwrap_or_default();
            if kind == TYPE_HEADERS {
                self.start_block(stream_id, flags, frame, payload)?;
            } else {
                let block = self
                    .block
                    .as_mut()
                    .filter(|b| b.stream_id == stream_id)
                    .ok_or_else(|| bad("unexpected CONTINUATION frame"))?;
                block.fragment.extend_from_slice(payload);
                block.raw.extend_from_slice(frame);
                if block.raw.len() > MAX_BLOCK {
                    return Err(bad("header block too large"));
                }
            }
            pos += frame.len();
            if flags & FLAG_END_HEADERS != 0 {
                if let Some(block) = self.block.take() {
                    self.finish(&block, out)?;
                }
            }
        }
    }

    fn start_block(
        &mut self,
        stream_id: u32,
        flags: u8,
        frame: &[u8],
        payload: &[u8],
    ) -> io::Result<()> {
        if self.block.is_some() {
            return Err(bad("HEADERS frame inside a header block"));
        }
        let mut fragment = payload;
        if flags & FLAG_PADDED != 0 {
            let (&pad, rest) = fragment
                .split_first()
                .ok_or_else(|| bad("truncated padding"))?;
            let keep = rest
                .len()
                .checked_sub(usize::from(pad))
                .ok_or_else(|| bad("padding exceeds the frame"))?;
            fragment = rest.get(..keep).unwrap_or_default();
        }
        let priority = if flags & FLAG_PRIORITY != 0 {
            let (p, rest) = fragment
                .split_first_chunk::<5>()
                .ok_or_else(|| bad("truncated priority"))?;
            fragment = rest;
            Some(*p)
        } else {
            None
        };
        self.block = Some(Block {
            stream_id,
            end_stream: flags & FLAG_END_STREAM != 0,
            priority,
            fragment: fragment.to_vec(),
            raw: frame.to_vec(),
        });
        Ok(())
    }

    fn finish(&mut self, block: &Block, out: &mut Vec<u8>) -> io::Result<()> {
        let fields = self.decoder.decode(&block.fragment)?;
        if !self.rewriting && fields.iter().any(authority_needs_fix) {
            self.rewriting = true;
        }
        if !self.rewriting {
            out.extend_from_slice(&block.raw);
            return Ok(());
        }
        let mut enc = Vec::with_capacity(block.fragment.len() * 2);
        for f in &fields {
            let value = if authority_needs_fix(f) {
                REPLACEMENT_AUTHORITY
            } else {
                f.value.as_slice()
            };
            // Literal (never indexed / without indexing), new name.
            enc.push(if f.never_indexed { 0x10 } else { 0x00 });
            write_string(&mut enc, &f.name);
            write_string(&mut enc, value);
        }
        write_frames(block, &enc, out);
        Ok(())
    }
}

/// Emits `enc` as one HEADERS frame plus CONTINUATION frames as needed.
fn write_frames(block: &Block, enc: &[u8], out: &mut Vec<u8>) {
    let prio_len = if block.priority.is_some() { 5 } else { 0 };
    let mut rest = enc;
    let mut first = true;
    loop {
        let room = MAX_OUT_FRAME - if first { prio_len } else { 0 };
        let (chunk, tail) = rest.split_at(rest.len().min(room));
        let (kind, mut flags, extra) = if first {
            let mut flags = 0;
            if block.end_stream {
                flags |= FLAG_END_STREAM;
            }
            if block.priority.is_some() {
                flags |= FLAG_PRIORITY;
            }
            (TYPE_HEADERS, flags, prio_len)
        } else {
            (TYPE_CONTINUATION, 0, 0)
        };
        if tail.is_empty() {
            flags |= FLAG_END_HEADERS;
        }
        let len = u32::try_from(chunk.len() + extra)
            .unwrap_or(0)
            .to_be_bytes();
        out.extend_from_slice(&[len[1], len[2], len[3], kind, flags]);
        out.extend_from_slice(&block.stream_id.to_be_bytes());
        if first {
            if let Some(p) = &block.priority {
                out.extend_from_slice(p);
            }
        }
        out.extend_from_slice(chunk);
        if tail.is_empty() {
            return;
        }
        rest = tail;
        first = false;
    }
}

/// Wraps a server-side connection so client header blocks reach `h2` with an
/// `:authority` it accepts (see the module docs). Writes pass through.
#[derive(Debug)]
pub(crate) struct AuthorityFix<S> {
    inner: S,
    rewriter: Rewriter,
    out: Vec<u8>,
    out_pos: usize,
    scratch: Vec<u8>,
    eof: bool,
}

impl<S> AuthorityFix<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            rewriter: Rewriter::new(),
            out: Vec::new(),
            out_pos: 0,
            scratch: vec![0; READ_CHUNK],
            eof: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AuthorityFix<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let ready_out = this.out.get(this.out_pos..).unwrap_or_default();
            if !ready_out.is_empty() {
                let n = ready_out.len().min(buf.remaining());
                buf.put_slice(ready_out.get(..n).unwrap_or_default());
                this.out_pos += n;
                if this.out_pos == this.out.len() {
                    this.out.clear();
                    this.out_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut rb = ReadBuf::new(&mut this.scratch);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let filled = rb.filled();
            if filled.is_empty() {
                this.eof = true;
                continue;
            }
            this.rewriter.feed(filled, &mut this.out)?;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AuthorityFix<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "h2_authority_tests.rs"]
mod tests;
