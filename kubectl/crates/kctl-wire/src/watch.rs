//! Streaming, split-tolerant watch decoders for NDJSON and `k8s\0` protobuf.

use std::fmt;

use kctl_dyndoc::ScratchBuf;

use crate::error::{WireError, WireErrorKind, err_cold};
use crate::proto::{ProtoReader, WireType, require_wire};

/// Default maximum buffered watch frame size (16 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Kubernetes watch event type.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum WatchEventType {
    /// Resource created (`ADDED`).
    Added,
    /// Resource updated (`MODIFIED`).
    Modified,
    /// Resource deleted (`DELETED`).
    Deleted,
    /// Bookmark event carrying only a resource version (`BOOKMARK`).
    Bookmark,
    /// Error event carrying a `Status` object (`ERROR`).
    Error,
}

impl WatchEventType {
    /// Parses a Kubernetes watch event type string (case-sensitive uppercase).
    ///
    /// # Errors
    /// Returns [`WireErrorKind::InvalidWatchEvent`] for unknown event names.
    pub fn parse(value: &str) -> Result<Self, WireError> {
        match value {
            "ADDED" => Ok(Self::Added),
            "MODIFIED" => Ok(Self::Modified),
            "DELETED" => Ok(Self::Deleted),
            "BOOKMARK" => Ok(Self::Bookmark),
            "ERROR" => Ok(Self::Error),
            _ => Err(err_cold(
                WireErrorKind::InvalidWatchEvent,
                0,
                "unknown watch event type",
            )),
        }
    }

    /// Returns the canonical uppercase Kubernetes event name.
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
}

impl fmt::Display for WatchEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Borrowed decoded watch frame referencing the decoder's buffer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WatchFrameRef<'a> {
    /// Decoded watch event type.
    pub event_type: WatchEventType,
    /// Raw event object bytes (JSON value or protobuf `RawExtension.raw`).
    pub object: &'a [u8],
}

const _: () = assert!(core::mem::size_of::<WatchFrameRef<'static>>() <= 32);

struct BufferedFrames {
    max_frame_size: usize,
    buf: ScratchBuf,
    consumed: usize,
}

impl BufferedFrames {
    fn new(max_frame_size: usize) -> Self {
        Self {
            max_frame_size,
            buf: ScratchBuf::new(),
            consumed: 0,
        }
    }

    fn compact(&mut self) {
        if self.consumed > 0 {
            let consumed = self.consumed.min(self.buf.len());
            self.buf.as_mut_vec().drain(..consumed);
            self.consumed = 0;
        }
    }

    fn feed(&mut self, chunk: &[u8]) {
        self.compact();
        self.buf.push_bytes(chunk);
    }

    fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.consumed)
    }

    fn clear(&mut self) {
        self.buf.reset();
        self.consumed = 0;
    }
}

/// Streaming NDJSON decoder for Kubernetes watch events.
///
/// Feed arbitrary byte chunks with [`Self::feed`] and drain complete frames
/// with [`Self::next_frame`] or [`Self::drain_frames`].
pub struct JsonWatchDecoder {
    frames: BufferedFrames,
}

impl Default for JsonWatchDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonWatchDecoder {
    /// Creates a decoder with [`DEFAULT_MAX_FRAME_SIZE`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_frame_size(DEFAULT_MAX_FRAME_SIZE)
    }

    /// Creates a decoder with a custom maximum frame size in bytes.
    #[must_use]
    pub fn with_max_frame_size(max_frame_size: usize) -> Self {
        Self {
            frames: BufferedFrames::new(max_frame_size),
        }
    }

    /// Returns the configured maximum frame size.
    #[must_use]
    pub const fn max_frame_size(&self) -> usize {
        self.frames.max_frame_size
    }

    /// Returns the number of unread buffered bytes.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.frames.buffered_len()
    }

    /// Drops all buffered bytes (retaining small capacities).
    pub fn clear(&mut self) {
        self.frames.clear();
    }

    /// Appends a chunk of bytes, preserving incomplete frame data.
    ///
    /// # Errors
    /// Returns an error only for unrecoverable buffer conditions.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), WireError> {
        self.frames.feed(chunk);
        Ok(())
    }

    /// Returns the next complete watch frame, or `None` when more bytes are needed.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::FrameTooLarge`] when an unterminated frame exceeds
    /// the configured limit, or [`WireErrorKind::InvalidJson`] on malformed events.
    pub fn next_frame(&mut self) -> Result<Option<WatchFrameRef<'_>>, WireError> {
        self.frames.compact();
        loop {
            let bytes = self.frames.buf.as_slice();
            let Some(newline) = bytes.iter().position(|&byte| byte == b'\n') else {
                if bytes.len() > self.frames.max_frame_size {
                    return Err(err_cold(
                        WireErrorKind::FrameTooLarge,
                        bytes.len(),
                        "JSON watch frame exceeds maximum size",
                    ));
                }
                return Ok(None);
            };
            let mut content_end = newline;
            if content_end > 0 && bytes.get(content_end.saturating_sub(1)).copied() == Some(b'\r') {
                content_end = content_end.saturating_sub(1);
            }
            if content_end > self.frames.max_frame_size {
                return Err(err_cold(
                    WireErrorKind::FrameTooLarge,
                    content_end,
                    "JSON watch frame exceeds maximum size",
                ));
            }
            let line = bytes.get(..content_end).unwrap_or(&[]);
            let parsed = parse_json_watch_line(line)?;
            let next_offset = newline.saturating_add(1);
            match parsed {
                None => {
                    self.frames.consumed = next_offset;
                    self.frames.compact();
                }
                Some((event_type, start, end)) => {
                    self.frames.consumed = next_offset;
                    let bytes = self.frames.buf.as_slice();
                    let object = bytes.get(start..end).unwrap_or(&[]);
                    return Ok(Some(WatchFrameRef { event_type, object }));
                }
            }
        }
    }

    /// Drains every currently complete frame, invoking `on_frame` for each.
    ///
    /// Returns the number of frames delivered.
    ///
    /// # Errors
    /// Propagates decoding errors from [`Self::next_frame`].
    pub fn drain_frames(
        &mut self,
        mut on_frame: impl FnMut(WatchFrameRef<'_>),
    ) -> Result<usize, WireError> {
        let mut count = 0usize;
        while let Some(frame) = self.next_frame()? {
            on_frame(frame);
            count += 1;
        }
        Ok(count)
    }

    /// Alias for [`Self::drain_frames`].
    ///
    /// # Errors
    /// Propagates decoding errors from [`Self::next_frame`].
    pub fn drain(&mut self, on_frame: impl FnMut(WatchFrameRef<'_>)) -> Result<usize, WireError> {
        self.drain_frames(on_frame)
    }

    /// Verifies that no partial frame bytes remain buffered.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::Truncated`] when trailing bytes remain without a newline.
    pub fn finish(&mut self) -> Result<(), WireError> {
        self.frames.compact();
        if self.frames.buf.as_slice().is_empty() {
            Ok(())
        } else {
            let offset = self.frames.buf.len();
            Err(err_cold(
                WireErrorKind::Truncated,
                offset,
                "unterminated JSON watch frame at end of stream",
            ))
        }
    }
}

/// Streaming length-prefixed protobuf decoder for Kubernetes watch events.
///
/// Frames are `u32` big-endian length prefixes followed by a protobuf
/// `WatchEvent { 1: type, 2: RawExtension { 1: raw } }`.
pub struct ProtoWatchDecoder {
    frames: BufferedFrames,
}

impl Default for ProtoWatchDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtoWatchDecoder {
    /// Creates a decoder with [`DEFAULT_MAX_FRAME_SIZE`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_frame_size(DEFAULT_MAX_FRAME_SIZE)
    }

    /// Creates a decoder with a custom maximum frame size in bytes.
    #[must_use]
    pub fn with_max_frame_size(max_frame_size: usize) -> Self {
        Self {
            frames: BufferedFrames::new(max_frame_size),
        }
    }

    /// Returns the configured maximum frame size.
    #[must_use]
    pub const fn max_frame_size(&self) -> usize {
        self.frames.max_frame_size
    }

    /// Returns the number of unread buffered bytes.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.frames.buffered_len()
    }

    /// Drops all buffered bytes (retaining small capacities).
    pub fn clear(&mut self) {
        self.frames.clear();
    }

    /// Appends a chunk of bytes, preserving incomplete frame data.
    ///
    /// # Errors
    /// Returns an error only for unrecoverable buffer conditions.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), WireError> {
        self.frames.feed(chunk);
        Ok(())
    }

    /// Returns the next complete watch frame, or `None` when more bytes are needed.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::FrameTooLarge`] when the declared frame length
    /// exceeds the configured limit, or [`WireError`] on malformed protobuf.
    pub fn next_frame(&mut self) -> Result<Option<WatchFrameRef<'_>>, WireError> {
        self.frames.compact();
        let bytes = self.frames.buf.as_slice();
        let Some(header_bytes) = bytes.get(..4) else {
            return Ok(None);
        };
        let mut header = [0u8; 4];
        header.copy_from_slice(header_bytes);
        let frame_len_u32 = u32::from_be_bytes(header);
        let frame_len = usize::try_from(frame_len_u32).unwrap_or(usize::MAX);
        if frame_len > self.frames.max_frame_size {
            return Err(err_cold(
                WireErrorKind::FrameTooLarge,
                frame_len,
                "protobuf watch frame exceeds maximum size",
            ));
        }
        let total = frame_len.checked_add(4).ok_or_else(|| {
            err_cold(
                WireErrorKind::FrameTooLarge,
                frame_len,
                "protobuf watch frame length overflow",
            )
        })?;
        if bytes.len() < total {
            return Ok(None);
        }
        let message = bytes.get(4..total).unwrap_or(&[]);
        let (event_type, object_start, object_end) = decode_watch_event(message)?;
        self.frames.consumed = total;
        let bytes = self.frames.buf.as_slice();
        let start = 4usize.saturating_add(object_start);
        let end = 4usize.saturating_add(object_end);
        let object = bytes.get(start..end).unwrap_or(&[]);
        Ok(Some(WatchFrameRef { event_type, object }))
    }

    /// Drains every currently complete frame, invoking `on_frame` for each.
    ///
    /// Returns the number of frames delivered.
    ///
    /// # Errors
    /// Propagates decoding errors from [`Self::next_frame`].
    pub fn drain_frames(
        &mut self,
        mut on_frame: impl FnMut(WatchFrameRef<'_>),
    ) -> Result<usize, WireError> {
        let mut count = 0usize;
        while let Some(frame) = self.next_frame()? {
            on_frame(frame);
            count += 1;
        }
        Ok(count)
    }

    /// Alias for [`Self::drain_frames`].
    ///
    /// # Errors
    /// Propagates decoding errors from [`Self::next_frame`].
    pub fn drain(&mut self, on_frame: impl FnMut(WatchFrameRef<'_>)) -> Result<usize, WireError> {
        self.drain_frames(on_frame)
    }

    /// Verifies that no partial frame bytes remain buffered.
    ///
    /// # Errors
    /// Returns [`WireErrorKind::Truncated`] when trailing bytes remain.
    pub fn finish(&mut self) -> Result<(), WireError> {
        self.frames.compact();
        if self.frames.buf.as_slice().is_empty() {
            Ok(())
        } else {
            let offset = self.frames.buf.len();
            Err(err_cold(
                WireErrorKind::Truncated,
                offset,
                "truncated protobuf watch frame at end of stream",
            ))
        }
    }
}

fn decode_watch_event(bytes: &[u8]) -> Result<(WatchEventType, usize, usize), WireError> {
    let mut reader = ProtoReader::new(bytes);
    let mut event_type: Option<WatchEventType> = None;
    let mut object_range: Option<(usize, usize)> = None;
    while let Some((field, wire)) = reader.next_field()? {
        match field {
            1 => {
                require_wire(wire, WireType::LengthDelimited, reader.position())?;
                let value = reader.read_string()?;
                event_type = Some(WatchEventType::parse(value)?);
            }
            2 => {
                require_wire(wire, WireType::LengthDelimited, reader.position())?;
                let length = reader.read_length()?;
                let extension_start = reader.position();
                let extension = reader.read_exact(length)?;
                if let Some((start, end)) = decode_raw_extension(extension)? {
                    object_range = Some((
                        extension_start.saturating_add(start),
                        extension_start.saturating_add(end),
                    ));
                }
            }
            _ => reader.skip_field(wire)?,
        }
    }
    let event_type = event_type.ok_or_else(|| {
        err_cold(
            WireErrorKind::MissingField,
            0,
            "WatchEvent is missing `type` field",
        )
    })?;
    let (start, end) = object_range.unwrap_or((0, 0));
    Ok((event_type, start, end))
}

fn decode_raw_extension(bytes: &[u8]) -> Result<Option<(usize, usize)>, WireError> {
    let mut reader = ProtoReader::new(bytes);
    let mut raw_range = None;
    while let Some((field, wire)) = reader.next_field()? {
        if field == 1 {
            require_wire(wire, WireType::LengthDelimited, reader.position())?;
            let length = reader.read_length()?;
            let payload_start = reader.position();
            let _payload = reader.read_exact(length)?;
            let payload_end = payload_start.saturating_add(length);
            raw_range = Some((payload_start, payload_end));
        } else {
            reader.skip_field(wire)?;
        }
    }
    Ok(raw_range)
}

struct JsonLineScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonLineScanner<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), WireError> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(err_cold(
                WireErrorKind::InvalidJson,
                self.pos,
                "unexpected byte in watch event JSON",
            ))
        }
    }

    fn scan_string_body(&mut self) -> Result<usize, WireError> {
        loop {
            let byte = self.peek().ok_or_else(|| {
                err_cold(
                    WireErrorKind::Truncated,
                    self.pos,
                    "unterminated JSON string in watch event",
                )
            })?;
            match byte {
                b'"' => {
                    let end = self.pos;
                    self.pos += 1;
                    return Ok(end);
                }
                b'\\' => {
                    self.pos += 1;
                    let escape = self.peek().ok_or_else(|| {
                        err_cold(
                            WireErrorKind::Truncated,
                            self.pos,
                            "truncated JSON escape in watch event",
                        )
                    })?;
                    match escape {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                            self.pos += 1;
                        }
                        b'u' => {
                            self.pos += 1;
                            self.skip_hex4()?;
                        }
                        _ => {
                            return Err(err_cold(
                                WireErrorKind::InvalidJson,
                                self.pos,
                                "invalid JSON escape in watch event",
                            ));
                        }
                    }
                }
                0..=0x1f => {
                    return Err(err_cold(
                        WireErrorKind::InvalidJson,
                        self.pos,
                        "unescaped control byte in JSON string",
                    ));
                }
                _ => self.pos += 1,
            }
        }
    }

    fn skip_hex4(&mut self) -> Result<(), WireError> {
        for _ in 0..4 {
            let Some(byte) = self.peek() else {
                return Err(err_cold(
                    WireErrorKind::Truncated,
                    self.pos,
                    "truncated unicode escape in watch event",
                ));
            };
            if !byte.is_ascii_hexdigit() {
                return Err(err_cold(
                    WireErrorKind::InvalidJson,
                    self.pos,
                    "invalid unicode escape in watch event",
                ));
            }
            self.pos += 1;
        }
        Ok(())
    }

    fn scan_string(&mut self) -> Result<&'a [u8], WireError> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        let end = self.scan_string_body()?;
        self.bytes.get(start..end).ok_or_else(|| {
            err_cold(
                WireErrorKind::InvalidJson,
                start,
                "invalid JSON string span",
            )
        })
    }

    fn skip_string(&mut self) -> Result<(), WireError> {
        self.expect_byte(b'"')?;
        let _end = self.scan_string_body()?;
        Ok(())
    }

    fn skip_literal(&mut self, literal: &[u8]) -> Result<(), WireError> {
        let end = self.pos.saturating_add(literal.len());
        if self.bytes.get(self.pos..end) == Some(literal) {
            self.pos = end;
            Ok(())
        } else {
            Err(err_cold(
                WireErrorKind::InvalidJson,
                self.pos,
                "invalid JSON literal in watch event",
            ))
        }
    }

    fn skip_number(&mut self) -> Result<(), WireError> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if matches!(byte, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(err_cold(
                WireErrorKind::InvalidJson,
                start,
                "expected JSON number in watch event",
            ));
        }
        let token = self.bytes.get(start..self.pos).unwrap_or(&[]);
        let Ok(text) = core::str::from_utf8(token) else {
            return Err(err_cold(
                WireErrorKind::InvalidJson,
                start,
                "JSON number is not valid UTF-8",
            ));
        };
        if text.parse::<f64>().is_err() {
            return Err(err_cold(
                WireErrorKind::InvalidJson,
                start,
                "invalid JSON number in watch event",
            ));
        }
        Ok(())
    }

    fn skip_container(&mut self) -> Result<(), WireError> {
        let mut stack = [0u8; 64];
        let mut depth = 0usize;
        loop {
            let byte = self.peek().ok_or_else(|| {
                err_cold(
                    WireErrorKind::Truncated,
                    self.pos,
                    "unterminated JSON container in watch event",
                )
            })?;
            match byte {
                b'"' => self.skip_string()?,
                b'{' | b'[' => {
                    let Some(slot) = stack.get_mut(depth) else {
                        return Err(err_cold(
                            WireErrorKind::InvalidJson,
                            self.pos,
                            "JSON nesting too deep in watch event",
                        ));
                    };
                    *slot = byte;
                    depth += 1;
                    self.pos += 1;
                }
                b'}' | b']' => {
                    let Some(inner) = depth.checked_sub(1) else {
                        return Err(err_cold(
                            WireErrorKind::InvalidJson,
                            self.pos,
                            "unexpected closing bracket in watch event",
                        ));
                    };
                    depth = inner;
                    let expected = match stack.get(inner).copied() {
                        Some(b'{') => b'}',
                        Some(b'[') => b']',
                        _ => {
                            return Err(err_cold(
                                WireErrorKind::InvalidJson,
                                self.pos,
                                "mismatched bracket in watch event",
                            ));
                        }
                    };
                    if byte != expected {
                        return Err(err_cold(
                            WireErrorKind::InvalidJson,
                            self.pos,
                            "mismatched bracket in watch event",
                        ));
                    }
                    self.pos += 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => self.pos += 1,
            }
        }
    }

    fn skip_value(&mut self) -> Result<(usize, usize), WireError> {
        self.skip_ws();
        let start = self.pos;
        let Some(byte) = self.peek() else {
            return Err(err_cold(
                WireErrorKind::Truncated,
                self.pos,
                "missing JSON value in watch event",
            ));
        };
        match byte {
            b'"' => {
                self.skip_string()?;
            }
            b'{' | b'[' => self.skip_container()?,
            b't' => self.skip_literal(b"true")?,
            b'f' => self.skip_literal(b"false")?,
            b'n' => self.skip_literal(b"null")?,
            b'-' | b'0'..=b'9' => self.skip_number()?,
            _ => {
                return Err(err_cold(
                    WireErrorKind::InvalidJson,
                    self.pos,
                    "unexpected byte in watch event value",
                ));
            }
        }
        Ok((start, self.pos))
    }
}

fn parse_json_watch_line(line: &[u8]) -> Result<Option<(WatchEventType, usize, usize)>, WireError> {
    let mut scanner = JsonLineScanner::new(line);
    scanner.skip_ws();
    if scanner.peek().is_none() {
        return Ok(None);
    }
    scanner.expect_byte(b'{')?;
    let mut event_type = None;
    let mut object_range = None;
    scanner.skip_ws();
    if scanner.peek() == Some(b'}') {
        scanner.pos += 1;
    } else {
        loop {
            scanner.skip_ws();
            let key = scanner.scan_string()?;
            if key.contains(&b'\\') {
                return Err(err_cold(
                    WireErrorKind::InvalidJson,
                    scanner.pos,
                    "escaped keys are not supported in watch events",
                ));
            }
            scanner.skip_ws();
            scanner.expect_byte(b':')?;
            let range = scanner.skip_value()?;
            if key == b"type" {
                let value = line.get(range.0..range.1).unwrap_or(&[]);
                let inner = json_string_content(value)?;
                if inner.contains(&b'\\') {
                    return Err(err_cold(
                        WireErrorKind::InvalidJson,
                        range.0,
                        "escaped watch event type is not supported",
                    ));
                }
                let text = core::str::from_utf8(inner).map_err(|_err| {
                    err_cold(
                        WireErrorKind::InvalidUtf8,
                        range.0,
                        "watch event type is not valid UTF-8",
                    )
                })?;
                event_type = Some(WatchEventType::parse(text)?);
            } else if key == b"object" {
                object_range = Some(range);
            }
            scanner.skip_ws();
            match scanner.peek() {
                Some(b',') => scanner.pos += 1,
                Some(b'}') => {
                    scanner.pos += 1;
                    break;
                }
                _ => {
                    return Err(err_cold(
                        WireErrorKind::InvalidJson,
                        scanner.pos,
                        "expected `,` or `}` in watch event",
                    ));
                }
            }
        }
    }
    scanner.skip_ws();
    if scanner.pos != line.len() {
        return Err(err_cold(
            WireErrorKind::InvalidJson,
            scanner.pos,
            "trailing bytes after watch event JSON",
        ));
    }
    let event_type = event_type.ok_or_else(|| {
        err_cold(
            WireErrorKind::MissingField,
            0,
            "watch event missing `type` field",
        )
    })?;
    let (start, end) = object_range.ok_or_else(|| {
        err_cold(
            WireErrorKind::MissingField,
            0,
            "watch event missing `object` field",
        )
    })?;
    Ok(Some((event_type, start, end)))
}

fn json_string_content(value: &[u8]) -> Result<&[u8], WireError> {
    if value.first() != Some(&b'"') || value.last() != Some(&b'"') || value.len() < 2 {
        return Err(err_cold(
            WireErrorKind::InvalidJson,
            0,
            "watch event `type` must be a JSON string",
        ));
    }
    let end = value.len().saturating_sub(1);
    value.get(1..end).ok_or_else(|| {
        err_cold(
            WireErrorKind::InvalidJson,
            0,
            "invalid watch event type string",
        )
    })
}
