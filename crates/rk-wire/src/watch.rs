//! Watch stream framing, both directions.
//!
//! * **JSON** (`application/json;stream=watch`): one compact
//!   `{"type":"ADDED","object":{...}}` per line, exactly what upstream's
//!   `json.Encoder` writes through the watch encoder (trailing `"\n"`).
//! * **Protobuf** (`application/vnd.kubernetes.protobuf;stream=watch`):
//!   upstream's `LengthDelimitedFramer` around the protobuf *raw* serializer
//!   (`StreamSerializer`): a 4-byte big-endian length followed by a bare
//!   `metav1.WatchEvent` body `{1: type, 2: RawExtension{1: raw}}` (no
//!   `k8s\0` on the event itself) whose `raw` is the object's full `k8s\0`
//!   envelope. The decoder also tolerates frames that do carry the magic.
//!
//! The incremental decoders ([`JsonWatchDecoder`], [`ProtoWatchDecoder`])
//! accept bytes in arbitrary chunks ([`JsonWatchDecoder::push`]), yield
//! borrowed [`WatchFrame`]s without copying object bytes, enforce a maximum
//! frame size on every frame, and compact consumed bytes lazily (amortised
//! O(1) per byte). The JSON decoder delimits events by the end of each
//! top-level object (like upstream's streaming `json.Decoder` framer) with a
//! persistent scanner, so any chunking costs O(n) in total.

use rk_api_meta::schema::Message;

use crate::error::{WireError, WireErrorKind, err, err_limit, err_value};
use crate::json::{encode_json, scan_string, skip_value, skip_ws};
use crate::protobuf::{
    MAGIC, WT_LEN, WireVal, encode_protobuf, encode_protobuf_len, next_field, parse_unknown,
    put_bytes, put_key, put_varint, varint_len,
};

/// Default maximum frame size accepted by the decoders (16 MiB).
pub const DEFAULT_MAX_FRAME: usize = 16 * 1024 * 1024;

/// `watch.EventType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventType {
    /// `ADDED`.
    Added,
    /// `MODIFIED`.
    Modified,
    /// `DELETED`.
    Deleted,
    /// `BOOKMARK`.
    Bookmark,
    /// `ERROR` (the object is a `metav1.Status`).
    Error,
}

impl EventType {
    /// The wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "ADDED",
            Self::Modified => "MODIFIED",
            Self::Deleted => "DELETED",
            Self::Bookmark => "BOOKMARK",
            Self::Error => "ERROR",
        }
    }

    /// Parses the wire string (case-sensitive).
    #[must_use]
    pub fn parse(s: &[u8]) -> Option<Self> {
        Some(match s {
            b"ADDED" => Self::Added,
            b"MODIFIED" => Self::Modified,
            b"DELETED" => Self::Deleted,
            b"BOOKMARK" => Self::Bookmark,
            b"ERROR" => Self::Error,
            _ => return None,
        })
    }
}

/// One decoded watch event, borrowing the decoder's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchFrame<'a> {
    /// The event type.
    pub event: EventType,
    /// The object: compact JSON for JSON streams, a `k8s\0` envelope for
    /// protobuf streams (decode with [`crate::codec::decode`]).
    pub object: &'a [u8],
}

const _: () = assert!(core::mem::size_of::<WatchFrame<'_>>() <= 24);

#[cold]
#[inline(never)]
fn frame_err(what: &str) -> WireError {
    err(WireErrorKind::Frame, format!("watch: {what}"))
}

#[cold]
#[inline(never)]
fn bad_type(t: &[u8]) -> WireError {
    err_value(
        WireErrorKind::Frame,
        "got invalid watch event type",
        &String::from_utf8_lossy(t),
    )
}

// ===========================================================================
// Encoding.
// ===========================================================================

/// Appends one JSON watch line for an already-encoded JSON object.
pub fn write_json_event_raw(event: EventType, object_json: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(b"{\"type\":\"");
    out.extend_from_slice(event.as_str().as_bytes());
    out.extend_from_slice(b"\",\"object\":");
    out.extend_from_slice(object_json);
    out.extend_from_slice(b"}\n");
}

/// Appends one JSON watch line `{"type":..,"object":..}\n` for `obj`.
pub fn write_json_event<M: Message>(
    event: EventType,
    obj: &M,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    out.extend_from_slice(b"{\"type\":\"");
    out.extend_from_slice(event.as_str().as_bytes());
    out.extend_from_slice(b"\",\"object\":");
    encode_json(obj, out)?;
    out.extend_from_slice(b"}\n");
    Ok(())
}

/// Appends one protobuf watch frame for an already-encoded `k8s\0` object
/// without any intermediate `copy_within` shifts.
pub fn write_proto_event_raw(
    event: EventType,
    envelope: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let ev_bytes = event.as_str().as_bytes();
    let ev_len_u64 = u64::try_from(ev_bytes.len()).unwrap_or(u64::MAX);
    let env_len_u64 = u64::try_from(envelope.len()).unwrap_or(u64::MAX);
    let raw_ext_len = 1 + varint_len(env_len_u64) + envelope.len();
    let raw_ext_len_u64 = u64::try_from(raw_ext_len).unwrap_or(u64::MAX);
    let frame_len = (1 + varint_len(ev_len_u64) + ev_bytes.len())
        + (1 + varint_len(raw_ext_len_u64) + raw_ext_len);
    let Ok(n32) = u32::try_from(frame_len) else {
        return Err(err_limit(
            WireErrorKind::TooLarge,
            "watch frame too large",
            usize::MAX,
            frame_len,
        ));
    };
    out.reserve(4 + frame_len);
    out.extend_from_slice(&n32.to_be_bytes());
    put_bytes(out, 1, ev_bytes);
    put_key(out, 2, WT_LEN);
    put_varint(out, raw_ext_len_u64);
    put_bytes(out, 1, envelope);
    Ok(())
}

/// Appends one protobuf watch frame (length + `WatchEvent`) for `obj` without
/// any intermediate `copy_within` shifts.
pub fn write_proto_event<M: Message>(
    event: EventType,
    obj: &M,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let env_len = encode_protobuf_len(obj)?;
    let ev_bytes = event.as_str().as_bytes();
    let ev_len_u64 = u64::try_from(ev_bytes.len()).unwrap_or(u64::MAX);
    let env_len_u64 = u64::try_from(env_len).unwrap_or(u64::MAX);
    let raw_ext_len = 1 + varint_len(env_len_u64) + env_len;
    let raw_ext_len_u64 = u64::try_from(raw_ext_len).unwrap_or(u64::MAX);
    let frame_len = (1 + varint_len(ev_len_u64) + ev_bytes.len())
        + (1 + varint_len(raw_ext_len_u64) + raw_ext_len);
    let Ok(n32) = u32::try_from(frame_len) else {
        return Err(err_limit(
            WireErrorKind::TooLarge,
            "watch frame too large",
            usize::MAX,
            frame_len,
        ));
    };
    out.reserve(4 + frame_len);
    out.extend_from_slice(&n32.to_be_bytes());
    put_bytes(out, 1, ev_bytes);
    put_key(out, 2, WT_LEN);
    put_varint(out, raw_ext_len_u64);
    put_key(out, 1, WT_LEN);
    put_varint(out, env_len_u64);
    encode_protobuf(obj, out)?;
    Ok(())
}

// ===========================================================================
// Decoding.
// ===========================================================================

/// Capacity of the stack buffer that unescapes the `"type"` / `"object"`
/// keys and the event type value (the longest of them is `"MODIFIED"`).
const SMALL_STR: usize = 16;

/// Appends `b` to the stack buffer; `None` when it would overflow.
fn push_small(out: &mut [u8; SMALL_STR], n: &mut usize, b: &[u8]) -> Option<()> {
    let end = n.checked_add(b.len())?;
    out.get_mut(*n..end)?.copy_from_slice(b);
    *n = end;
    Some(())
}

/// The 4 hex digits of a `\uXXXX` escape at `raw[at..]`.
fn hex4(raw: &[u8], at: usize) -> Option<u32> {
    let h = raw.get(at..at.checked_add(4)?)?;
    h.iter().try_fold(0_u32, |acc, &c| {
        let d = char::from(c).to_digit(16)?;
        Some((acc << 4) | d)
    })
}

/// Unescapes the contents of a JSON string token (quotes stripped) into
/// `out` like Go's `encoding/json` (`\uXXXX` with surrogate pairs; a lone
/// surrogate becomes U+FFFD). `None` when the text does not fit `out` or
/// holds a malformed escape. Never allocates.
fn unescape_small(raw: &[u8], out: &mut [u8; SMALL_STR]) -> Option<usize> {
    let mut n = 0;
    let mut i = 0;
    while let Some(&c) = raw.get(i) {
        if c != b'\\' {
            push_small(out, &mut n, &[c])?;
            i += 1;
            continue;
        }
        let e = *raw.get(i + 1)?;
        i += 2;
        let ch = match e {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let hi = hex4(raw, i)?;
                i += 4;
                let pair = if raw.get(i..i + 2) == Some(b"\\u".as_slice()) {
                    hex4(raw, i + 2)
                } else {
                    None
                };
                let lo = pair
                    .filter(|lo| (0xD800..0xDC00).contains(&hi) && (0xDC00..0xE000).contains(lo));
                match lo {
                    Some(lo) => {
                        i += 6;
                        char::from_u32(0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                            .unwrap_or('\u{FFFD}')
                    }
                    None => char::from_u32(hi).unwrap_or('\u{FFFD}'),
                }
            }
            _ => return None,
        };
        let mut tmp = [0_u8; 4];
        push_small(out, &mut n, ch.encode_utf8(&mut tmp).as_bytes())?;
    }
    Some(n)
}

/// Splits one JSON event object into `(type, object span)`. Keys and the
/// type value are compared after JSON unescaping (`"t\u0079pe"` is `type`),
/// duplicate keys keep the last value (Go `encoding/json`).
fn parse_json_event(frame: &[u8]) -> Result<WatchFrame<'_>, WireError> {
    let bad = || frame_err("malformed event object");
    let mut i = skip_ws(frame, 0);
    if frame.get(i) != Some(&b'{') {
        return Err(frame_err("event is not a JSON object"));
    }
    i = skip_ws(frame, i + 1);
    let (mut ty, mut obj) = (None, None);
    if frame.get(i) != Some(&b'}') {
        loop {
            let (key_raw, value, end) = json_member(frame, i)?;
            let mut kb = [0_u8; SMALL_STR];
            match unescape_small(key_raw, &mut kb).and_then(|n| kb.get(..n)) {
                Some(b"type") => ty = Some(value),
                Some(b"object") => obj = Some(value),
                _ => {}
            }
            i = skip_ws(frame, end);
            match frame.get(i) {
                Some(b',') => i = skip_ws(frame, i + 1),
                Some(b'}') => break,
                _ => return Err(bad()),
            }
        }
    }
    if skip_ws(frame, i + 1) != frame.len() {
        return Err(bad());
    }
    let ty = ty.ok_or_else(|| frame_err("event has no type"))?;
    let raw_ty = ty
        .strip_prefix(b"\"")
        .and_then(|t| t.strip_suffix(b"\""))
        .ok_or_else(|| bad_type(ty))?;
    let mut tb = [0_u8; SMALL_STR];
    let decoded = unescape_small(raw_ty, &mut tb)
        .and_then(|n| tb.get(..n))
        .unwrap_or(raw_ty);
    let event = EventType::parse(decoded).ok_or_else(|| bad_type(decoded))?;
    Ok(WatchFrame {
        event,
        object: obj.unwrap_or(b"null"),
    })
}

/// `"key": value` at `s[i]` → (raw key text, value span, end).
fn json_member(s: &[u8], i: usize) -> Result<(&[u8], &[u8], usize), WireError> {
    let bad = || frame_err("malformed event object");
    if s.get(i) != Some(&b'"') {
        return Err(bad());
    }
    let key_end = scan_string(s, i).ok_or_else(bad)?;
    let key = s.get(i + 1..key_end - 1).ok_or_else(bad)?;
    let colon = skip_ws(s, key_end);
    if s.get(colon) != Some(&b':') {
        return Err(bad());
    }
    let vstart = skip_ws(s, colon + 1);
    let vend =
        skip_value(s, vstart, usize::from(crate::json::MAX_DEPTH_LIMIT)).map_err(|_e| bad())?;
    Ok((key, s.get(vstart..vend).ok_or_else(bad)?, vend))
}

/// Shared buffer management of the incremental decoders.
#[derive(Debug, Default)]
struct FrameBuf {
    buf: Vec<u8>,
    /// First unconsumed byte.
    start: usize,
}

impl FrameBuf {
    /// Resets the buffer when all bytes have been consumed, dropping the
    /// allocation when it grew past [`crate::scratch::SCRATCH_SHRINK_THRESHOLD`].
    fn reclaim_if_empty(&mut self) {
        if self.start >= self.buf.len() {
            self.buf.clear();
            self.start = 0;
            if self.buf.capacity() > crate::scratch::SCRATCH_SHRINK_THRESHOLD {
                self.buf = Vec::new();
            }
        }
    }

    /// Appends `chunk`, first reclaiming an empty buffer or compacting the
    /// consumed prefix when it is at least half the buffer (each byte is moved
    /// at most once per byte consumed, so compaction is amortised O(1) per byte).
    fn push(&mut self, chunk: &[u8]) {
        if self.start >= self.buf.len() {
            self.reclaim_if_empty();
        } else if self.start > 0 && self.start * 2 >= self.buf.len() {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(chunk);
    }

    fn pending(&self) -> &[u8] {
        self.buf.get(self.start..).unwrap_or_default()
    }
}

#[inline]
fn is_json_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// Incremental decoder of a JSON watch stream, split at arbitrary byte
/// boundaries.
///
/// Like upstream's `framer.NewJSONFramedReader` (a streaming
/// `json.Decoder`), events are delimited by the end of each top-level JSON
/// object, so compact newline-delimited lines, pretty-printed multi-line
/// events and back-to-back objects all decode; a final event without a
/// trailing newline is complete as soon as its closing `}` arrives (and is
/// also returned by [`Self::finish`]).
///
/// The scanner state (nesting depth, in-string, escape, scan cursor)
/// persists across [`Self::push`] / [`Self::next_frame`] calls, so every
/// byte is scanned exactly once no matter how the stream is chunked
/// (strictly O(n)). The frame limit is checked on every complete event and
/// on the buffered prefix of an incomplete one.
#[derive(Debug)]
pub struct JsonWatchDecoder {
    fb: FrameBuf,
    /// Bytes of the current event (starting at `fb.start`) already scanned.
    scan: usize,
    max_frame: usize,
    /// Total bytes inspected by the scanner (O(n) regression gate).
    #[cfg(test)]
    work: usize,
    /// Lexical state at `scan`.
    st: ScanState,
}

/// Persistent lexical state of the incremental event scanner.
#[derive(Clone, Copy, Debug, Default)]
struct ScanState {
    /// Open `{` / `[` of the current event.
    depth: u32,
    /// The scan cursor is inside a JSON string.
    in_str: bool,
    /// The previous byte was a backslash inside a string.
    esc: bool,
    /// `fb.start` is the `{` of an event being scanned.
    in_frame: bool,
}

/// Scans `rest` (the next unscanned bytes of an event) from state `st`;
/// `Ok(Some(k))` when the event's closing brace is `rest[k - 1]`.
fn scan_event(rest: &[u8], st: &mut ScanState) -> Result<Option<usize>, WireError> {
    let max_depth = u32::from(crate::json::MAX_DEPTH_LIMIT);
    let ScanState {
        mut depth,
        mut in_str,
        mut esc,
        in_frame,
    } = *st;
    let mut done = None;
    for (k, &c) in rest.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(too_deep(depth));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    done = Some(k + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    *st = ScanState {
        depth,
        in_str,
        esc,
        in_frame,
    };
    Ok(done)
}

#[cold]
#[inline(never)]
fn too_deep(depth: u32) -> WireError {
    err_limit(
        WireErrorKind::TooDeep,
        "watch event nesting too deep",
        usize::from(crate::json::MAX_DEPTH_LIMIT),
        usize::try_from(depth).unwrap_or(usize::MAX),
    )
}

const _: () = assert!(core::mem::size_of::<JsonWatchDecoder>() <= 64);

impl Default for JsonWatchDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAME)
    }
}

/// Outcome of one incremental scan step.
enum Scan {
    /// The event `pending[..len]` is complete.
    Frame(usize),
    /// More bytes are needed (or only whitespace is buffered).
    More,
}

impl JsonWatchDecoder {
    /// A decoder refusing events larger than `max_frame` bytes.
    #[must_use]
    pub fn new(max_frame: usize) -> Self {
        Self {
            fb: FrameBuf::default(),
            scan: 0,
            max_frame,
            #[cfg(test)]
            work: 0,
            st: ScanState::default(),
        }
    }

    /// Appends received bytes.
    pub fn push(&mut self, chunk: &[u8]) {
        self.fb.push(chunk);
    }

    /// The next complete event, `Ok(None)` when more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<WatchFrame<'_>>, WireError> {
        match self.step()? {
            Scan::Frame(len) => self.take(len).map(Some),
            Scan::More => Ok(None),
        }
    }

    /// Ends the stream: returns the next complete buffered event (including
    /// a final event that has no trailing newline); call until `Ok(None)`.
    /// Fails only when a truncated partial event (or other non-whitespace
    /// garbage) is left.
    pub fn finish(&mut self) -> Result<Option<WatchFrame<'_>>, WireError> {
        match self.step()? {
            Scan::Frame(len) => self.take(len).map(Some),
            Scan::More if self.fb.pending().is_empty() => Ok(None),
            Scan::More => Err(frame_err("stream ended inside an event")),
        }
    }

    /// True when no buffered bytes are waiting in the decoder.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fb.pending().is_empty() && !self.st.in_frame
    }

    /// Consumes the complete event `pending[..len]` and parses it.
    fn take(&mut self, len: usize) -> Result<WatchFrame<'_>, WireError> {
        let begin = self.fb.start;
        self.fb.start = begin + len;
        (self.scan, self.st) = (0, ScanState::default());
        let frame = self.fb.buf.get(begin..begin + len).unwrap_or_default();
        parse_json_event(frame)
    }

    /// Advances the persistent scanner over the not-yet-scanned bytes.
    fn step(&mut self) -> Result<Scan, WireError> {
        let max_frame = self.max_frame;
        if !self.st.in_frame {
            let p = self.fb.pending();
            let Some(k) = p.iter().position(|&c| !is_json_ws(c)) else {
                #[cfg(test)]
                {
                    self.work += p.len();
                }
                self.fb.start = self.fb.buf.len();
                self.fb.reclaim_if_empty();
                return Ok(Scan::More);
            };
            #[cfg(test)]
            {
                self.work += k;
            }
            self.fb.start += k;
            if self.fb.pending().first() != Some(&b'{') {
                return Err(frame_err("event is not a JSON object"));
            }
            self.scan = 0;
            self.st = ScanState {
                in_frame: true,
                ..ScanState::default()
            };
        }
        let p = self.fb.pending();
        let from = self.scan;
        // Never scan past the frame limit: one byte beyond it already fails.
        let cap = p.len().min(max_frame.saturating_add(1));
        let rest = p.get(from..cap).unwrap_or_default();
        let done = scan_event(rest, &mut self.st)?.map(|k| from + k);
        let scanned_to = done.unwrap_or(from + rest.len());
        let pending = p.len();
        #[cfg(test)]
        {
            self.work += scanned_to - from;
        }
        self.scan = scanned_to;
        let size = done.unwrap_or(pending);
        if size > max_frame {
            return Err(err_limit(
                WireErrorKind::TooLarge,
                "watch frame too large",
                max_frame,
                size,
            ));
        }
        Ok(done.map_or(Scan::More, Scan::Frame))
    }
}

/// Incremental decoder of a length-delimited protobuf watch stream.
#[derive(Debug)]
pub struct ProtoWatchDecoder {
    fb: FrameBuf,
    max_frame: usize,
}

const _: () = assert!(core::mem::size_of::<ProtoWatchDecoder>() <= 64);

impl Default for ProtoWatchDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAME)
    }
}

impl ProtoWatchDecoder {
    /// A decoder refusing frames larger than `max_frame` bytes.
    #[must_use]
    pub fn new(max_frame: usize) -> Self {
        Self {
            fb: FrameBuf::default(),
            max_frame,
        }
    }

    /// Appends received bytes.
    pub fn push(&mut self, chunk: &[u8]) {
        self.fb.push(chunk);
    }

    /// The next complete frame, `Ok(None)` when more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<WatchFrame<'_>>, WireError> {
        self.fb.reclaim_if_empty();
        let pending = self.fb.pending();
        let Some(&[a, b, c, d]) = pending.get(..4) else {
            return Ok(None);
        };
        let n = usize::try_from(u32::from_be_bytes([a, b, c, d])).unwrap_or(usize::MAX);
        if n > self.max_frame {
            return Err(err_limit(
                WireErrorKind::TooLarge,
                "watch frame too large",
                self.max_frame,
                n,
            ));
        }
        if pending.len() - 4 < n {
            return Ok(None);
        }
        let begin = self.fb.start + 4;
        self.fb.start = begin + n;
        let frame = self.fb.buf.get(begin..begin + n).unwrap_or_default();
        parse_proto_event(frame).map(Some)
    }

    /// Fails when a partial frame is left at end of stream.
    pub fn finish(&self) -> Result<(), WireError> {
        if self.fb.pending().is_empty() {
            Ok(())
        } else {
            Err(frame_err("stream ended inside a frame"))
        }
    }

    /// True when no buffered bytes are waiting in the decoder.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fb.pending().is_empty()
    }
}

/// Parses one complete length-delimited protobuf watch frame directly from
/// `buf` without copying, returning `(frame, bytes_consumed)`. Returns
/// `Ok(None)` when `buf` holds fewer bytes than the full frame.
pub fn parse_proto_frame_slice(
    buf: &[u8],
    max_frame: usize,
) -> Result<Option<(WatchFrame<'_>, usize)>, WireError> {
    let Some(&[a, b, c, d]) = buf.get(..4) else {
        return Ok(None);
    };
    let n = usize::try_from(u32::from_be_bytes([a, b, c, d])).unwrap_or(usize::MAX);
    if n > max_frame {
        return Err(err_limit(
            WireErrorKind::TooLarge,
            "watch frame too large",
            max_frame,
            n,
        ));
    }
    if buf.len() - 4 < n {
        return Ok(None);
    }
    let frame = buf.get(4..4 + n).unwrap_or_default();
    let parsed = parse_proto_event(frame)?;
    Ok(Some((parsed, 4 + n)))
}

/// Parses one complete JSON watch frame directly from `buf` without copying,
/// returning `(frame, bytes_consumed)` (including leading whitespace). Returns
/// `Ok(None)` when `buf` holds only whitespace or an incomplete JSON object.
pub fn parse_json_frame_slice(
    buf: &[u8],
    max_frame: usize,
) -> Result<Option<(WatchFrame<'_>, usize)>, WireError> {
    let Some(ws) = buf.iter().position(|&c| !is_json_ws(c)) else {
        return Ok(None);
    };
    let rest = buf.get(ws..).unwrap_or_default();
    if rest.first() != Some(&b'{') {
        return Err(frame_err("event is not a JSON object"));
    }
    let cap = rest.len().min(max_frame.saturating_add(1));
    let mut st = ScanState {
        in_frame: true,
        ..ScanState::default()
    };
    let slice = rest.get(..cap).unwrap_or_default();
    let done = scan_event(slice, &mut st)?;
    let size = done.unwrap_or(rest.len());
    if size > max_frame {
        return Err(err_limit(
            WireErrorKind::TooLarge,
            "watch frame too large",
            max_frame,
            size,
        ));
    }
    let Some(len) = done else {
        return Ok(None);
    };
    let frame = rest.get(..len).unwrap_or_default();
    let parsed = parse_json_event(frame)?;
    Ok(Some((parsed, ws + len)))
}

fn len_val(v: WireVal<'_>) -> Result<&[u8], WireError> {
    match v {
        WireVal::Bytes(b) => Ok(b),
        _ => Err(frame_err("wrong wire type in WatchEvent")),
    }
}

/// `metav1.WatchEvent` body (optionally inside a `k8s\0` envelope).
fn parse_proto_event(frame: &[u8]) -> Result<WatchFrame<'_>, WireError> {
    let body = if frame.starts_with(&MAGIC) {
        parse_unknown(frame)?.raw
    } else {
        frame
    };
    let (mut ty, mut object): (&[u8], &[u8]) = (b"", b"");
    let mut i = 0;
    while i < body.len() {
        match next_field(body, &mut i).map_err(frame_err)? {
            (1, v) => ty = len_val(v)?,
            (2, v) => object = raw_extension(len_val(v)?)?,
            _ => {}
        }
    }
    let event = EventType::parse(ty).ok_or_else(|| bad_type(ty))?;
    Ok(WatchFrame { event, object })
}

/// `runtime.RawExtension{1: raw}` → raw.
fn raw_extension(b: &[u8]) -> Result<&[u8], WireError> {
    let mut raw: &[u8] = b"";
    let mut i = 0;
    while i < b.len() {
        if let (1, v) = next_field(b, &mut i).map_err(frame_err)? {
            raw = len_val(v)?;
        }
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{Status, TypeMeta};

    fn status() -> Status {
        Status {
            type_meta: TypeMeta::new("v1", "Status"),
            code: 410,
            reason: "Expired".into(),
            ..Status::default()
        }
    }

    #[test]
    fn json_lines_split_anywhere() {
        let mut out = Vec::new();
        write_json_event(EventType::Added, &status(), &mut out).unwrap();
        out.extend_from_slice(b"\n");
        write_json_event_raw(EventType::Bookmark, b"{\"a\":\"x\\ny\"}", &mut out);
        for split in 0..out.len() {
            let mut d = JsonWatchDecoder::default();
            let mut got = Vec::new();
            for part in [&out[..split], &out[split..]] {
                d.push(part);
                while let Some(f) = d.next_frame().unwrap() {
                    got.push((f.event, f.object.to_vec()));
                }
            }
            assert!(d.finish().unwrap().is_none());
            assert_eq!(got.len(), 2, "split {split}");
            assert_eq!(got[1], (EventType::Bookmark, b"{\"a\":\"x\\ny\"}".to_vec()));
        }
    }

    #[test]
    fn json_max_frame_applies_to_single_chunk_lines() {
        let line = b"{\"type\":\"ADDED\",\"object\":{\"kind\":\"Pod\",\"x\":\"0123456789\"}}\n";
        let n = line.len() - 1;
        // Exactly the limit passes; one byte less fails even though the
        // whole newline-terminated event arrives in one chunk.
        let mut ok = JsonWatchDecoder::new(n);
        ok.push(line);
        assert_eq!(ok.next_frame().unwrap().unwrap().event, EventType::Added);
        let mut d = JsonWatchDecoder::new(n - 1);
        d.push(line);
        let e = d.next_frame().unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::TooLarge);
        assert_eq!(e.http_status(), 413);
        // An oversized partial event fails before it completes.
        let mut d = JsonWatchDecoder::new(16);
        d.push(b"  \n{\"type\":\"ADDED\",\"object\":");
        assert_eq!(d.next_frame().unwrap_err().kind(), WireErrorKind::TooLarge);
        // Leading blank lines do not count towards the limit.
        let mut d = JsonWatchDecoder::new(n);
        d.push(b"\n\n\n   \r\n");
        d.push(line);
        assert!(d.next_frame().unwrap().is_some());
    }

    #[test]
    fn json_multiline_byte_chunks_scan_in_linear_time() {
        // ~1 MiB pretty-printed event, fed one byte at a time with a
        // `next_frame` poll after every byte (quadratic before).
        let mut ev = b"{\n  \"type\": \"MODIFIED\",\n  \"object\": {\n    \"items\": [\n".to_vec();
        let mut k = 0;
        while ev.len() < 1 << 20 {
            ev.extend_from_slice(
                b"      \"x\\\"{[\\\\\",\n      {\"a\": [1, 2, {\"b\": \"}]\"}]},\n",
            );
            k += 1;
        }
        ev.extend_from_slice(b"      null\n    ]\n  }\n}\n");
        let n = ev.len();
        let mut d = JsonWatchDecoder::default();
        let mut got = None;
        for b in &ev {
            d.push(std::slice::from_ref(b));
            if let Some(f) = d.next_frame().unwrap() {
                assert!(got.is_none());
                got = Some((f.event, f.object.len()));
            }
        }
        let (event, obj_len) = got.unwrap();
        assert_eq!(event, EventType::Modified);
        assert!(obj_len > n - 64 && k > 1000);
        assert!(d.finish().unwrap().is_none());
        assert!(
            d.work <= n,
            "scanned {} bytes for a {n}-byte stream",
            d.work
        );
        // Same stream in 4 KiB chunks.
        let mut d = JsonWatchDecoder::default();
        let mut frames = 0;
        for c in ev.chunks(4096) {
            d.push(c);
            while d.next_frame().unwrap().is_some() {
                frames += 1;
            }
        }
        assert_eq!(frames, 1);
        assert!(d.work <= n);
    }

    #[test]
    fn json_finish_delivers_unterminated_final_event() {
        let mut d = JsonWatchDecoder::default();
        d.push(b"{\"type\":\"ADDED\",\"object\":{\"a\":1}}\n{\"type\":\"DELETED\",");
        d.push(b"\n \"object\": {\"a\": 2}\n}");
        let f = d.finish().unwrap().unwrap();
        assert_eq!(
            (f.event, f.object),
            (EventType::Added, b"{\"a\":1}".as_slice())
        );
        let f = d.finish().unwrap().unwrap();
        assert_eq!(
            (f.event, f.object),
            (EventType::Deleted, b"{\"a\": 2}".as_slice())
        );
        assert!(d.finish().unwrap().is_none());
        // Trailing whitespace only is a clean end of stream.
        d.push(b" \r\n\t");
        assert!(d.finish().unwrap().is_none());
        // Back-to-back objects without newlines.
        let mut d = JsonWatchDecoder::default();
        d.push(b"{\"type\":\"ADDED\",\"object\":{}}{\"type\":\"BOOKMARK\",\"object\":{}}");
        assert_eq!(d.next_frame().unwrap().unwrap().event, EventType::Added);
        assert_eq!(d.next_frame().unwrap().unwrap().event, EventType::Bookmark);
        assert!(d.next_frame().unwrap().is_none());
    }

    #[test]
    fn json_finish_rejects_truncated_event() {
        for tail in [
            b"{\"type\":\"ADDED\",\"object\":{".as_slice(),
            b"{\"type\":\"ADDED\",\"object\":\"}",
            b"{\"type\":\"ADDED\",\"object\":\"\\",
            b"{",
        ] {
            let mut d = JsonWatchDecoder::default();
            d.push(tail);
            assert!(d.next_frame().unwrap().is_none());
            let e = d.finish().unwrap_err();
            assert_eq!(e.kind(), WireErrorKind::Frame);
        }
        let mut d = JsonWatchDecoder::default();
        d.push(b"null\n");
        assert_eq!(d.finish().unwrap_err().kind(), WireErrorKind::Frame);
    }

    #[test]
    fn json_event_keys_and_type_are_unescaped() {
        let mut d = JsonWatchDecoder::default();
        d.push(b"{\"t\\u0079pe\":\"ADD\\u0045D\",\"\\u006fbject\":{\"k\":1}}\n");
        d.push(b"{\"object\":{},\"type\":\"\\u004dODIFIED\",\"type\":\"DELETED\"}\n");
        d.push(b"{\"type\":\"BOOK\\u004dARK\"}\n");
        let f = d.next_frame().unwrap().unwrap();
        assert_eq!(
            (f.event, f.object),
            (EventType::Added, b"{\"k\":1}".as_slice())
        );
        // Duplicate keys: last wins (Go `encoding/json`).
        assert_eq!(d.next_frame().unwrap().unwrap().event, EventType::Deleted);
        let f = d.next_frame().unwrap().unwrap();
        assert_eq!(
            (f.event, f.object),
            (EventType::Bookmark, b"null".as_slice())
        );
        for bad in [
            b"{\"type\":\"ADDED\\n\",\"object\":{}}\n".as_slice(),
            b"{\"type\":\"\\u00c4DDED\",\"object\":{}}\n",
            b"{\"type\":1,\"object\":{}}\n",
            b"{\"type\":\"ADDED\" \"object\":{}}\n",
        ] {
            let mut d = JsonWatchDecoder::default();
            d.push(bad);
            assert_eq!(d.next_frame().unwrap_err().kind(), WireErrorKind::Frame);
        }
        let mut b = [0_u8; SMALL_STR];
        let n = unescape_small(b"\\ud83d\\ude00\\ud800x\\/", &mut b).unwrap();
        assert_eq!(&b[..n], "\u{1F600}\u{FFFD}x/".as_bytes());
        assert!(unescape_small(b"0123456789abcdefg", &mut b).is_none());
    }

    #[test]
    fn proto_frames_split_anywhere() {
        let mut out = Vec::new();
        write_proto_event(EventType::Error, &status(), &mut out).unwrap();
        write_proto_event_raw(EventType::Deleted, b"k8s\0xyz", &mut out).unwrap();
        for split in 0..out.len() {
            let mut d = ProtoWatchDecoder::default();
            let mut got = Vec::new();
            for part in [&out[..split], &out[split..]] {
                d.push(part);
                while let Some(f) = d.next_frame().unwrap() {
                    got.push((f.event, f.object.to_vec()));
                }
            }
            d.finish().unwrap();
            assert_eq!(got.len(), 2);
            assert_eq!(got[1], (EventType::Deleted, b"k8s\0xyz".to_vec()));
            assert!(got[0].1.starts_with(b"k8s\0"));
        }
        let mut d = ProtoWatchDecoder::new(8);
        d.push(&[0, 0, 1, 0]);
        assert!(d.next_frame().is_err());
    }

    #[test]
    fn frame_buf_shrinks_after_large_frame_and_keeps_small_warm() {
        let big_payload = format!(
            "{{\"data\":\"{}\"}}",
            "x".repeat(crate::scratch::SCRATCH_SHRINK_THRESHOLD + 1024)
        );
        // JSON decoder: >64 KiB frame grows buffer, draining it drops capacity.
        let mut jd = JsonWatchDecoder::default();
        let mut line = Vec::new();
        write_json_event_raw(EventType::Added, big_payload.as_bytes(), &mut line);
        jd.push(&line);
        assert!(jd.fb.buf.capacity() > crate::scratch::SCRATCH_SHRINK_THRESHOLD);
        assert_eq!(jd.next_frame().unwrap().unwrap().event, EventType::Added);
        assert!(jd.next_frame().unwrap().is_none());
        assert_eq!(jd.fb.buf.capacity(), 0);
        assert_eq!(jd.fb.start, 0);

        // Small frames keep their warm allocation across drains.
        let mut small = Vec::new();
        write_json_event_raw(EventType::Modified, b"{\"k\":1}", &mut small);
        jd.push(&small);
        let warm_cap = jd.fb.buf.capacity();
        assert!(warm_cap > 0 && warm_cap <= crate::scratch::SCRATCH_SHRINK_THRESHOLD);
        assert_eq!(jd.next_frame().unwrap().unwrap().event, EventType::Modified);
        assert!(jd.next_frame().unwrap().is_none());
        assert_eq!(jd.fb.buf.capacity(), warm_cap);

        // Protobuf decoder: >64 KiB frame drops capacity once drained.
        let mut pd = ProtoWatchDecoder::default();
        let mut pframe = Vec::new();
        let big_env = vec![b'a'; crate::scratch::SCRATCH_SHRINK_THRESHOLD + 1024];
        write_proto_event_raw(EventType::Added, &big_env, &mut pframe).unwrap();
        pd.push(&pframe);
        assert!(pd.fb.buf.capacity() > crate::scratch::SCRATCH_SHRINK_THRESHOLD);
        assert_eq!(pd.next_frame().unwrap().unwrap().event, EventType::Added);
        assert!(pd.next_frame().unwrap().is_none());
        assert_eq!(pd.fb.buf.capacity(), 0);
        assert_eq!(pd.fb.start, 0);
    }
}
