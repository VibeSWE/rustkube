//! SPDY/3.1 frame codecs and zero-alloc stored-block SYN_STREAM encoder.

use kctl_dyndoc::ScratchBuf;

use crate::error::{StreamError, StreamErrorKind, err_cold};

/// Default maximum buffered SPDY frame payload size (16 MiB).
pub const DEFAULT_MAX_SPDY_FRAME_SIZE: usize = 16 * 1024 * 1024;
/// Maximum wire payload length representable in SPDY/3.1's 24-bit length field (`16_777_215` bytes).
pub const MAX_SPDY_PAYLOAD_LEN: usize = 0x00FF_FFFF;

/// SPDY/3.1 control frame type.
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SpdyControlType {
    /// Open a new stream (`SYN_STREAM`, `1`).
    SynStream = 1,
    /// Reply to a stream open (`SYN_REPLY`, `2`).
    SynReply = 2,
    /// Reset/abort a stream (`RST_STREAM`, `3`).
    RstStream = 3,
    /// Endpoint settings (`SETTINGS`, `4`).
    Settings = 4,
    /// Keepalive ping (`PING`, `6`).
    Ping = 6,
    /// Graceful connection shutdown (`GOAWAY`, `7`).
    GoAway = 7,
    /// Additional header block (`HEADERS`, `8`).
    Headers = 8,
    /// Flow-control window update (`WINDOW_UPDATE`, `9`).
    WindowUpdate = 9,
}

const _: () = assert!(core::mem::size_of::<SpdyControlType>() <= 2);

impl SpdyControlType {
    /// Returns the 16-bit control type wire value.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Decodes a 16-bit SPDY control type.
    ///
    /// # Errors
    /// Returns [`StreamErrorKind::InvalidFrame`] for unknown control types.
    pub fn from_u16(value: u16) -> Result<Self, StreamError> {
        match value {
            1 => Ok(Self::SynStream),
            2 => Ok(Self::SynReply),
            3 => Ok(Self::RstStream),
            4 => Ok(Self::Settings),
            6 => Ok(Self::Ping),
            7 => Ok(Self::GoAway),
            8 => Ok(Self::Headers),
            9 => Ok(Self::WindowUpdate),
            _ => Err(err_cold(
                StreamErrorKind::InvalidFrame,
                2,
                "unknown SPDY control frame type",
            )),
        }
    }
}

/// Borrowed decoded SPDY/3.1 data or control frame.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SpdyFrameRef<'a> {
    /// Data frame carrying stream bytes (`C = 0`).
    Data {
        /// 31-bit stream identifier.
        stream_id: u32,
        /// Final-frame flag (`FIN`).
        fin: bool,
        /// Frame payload bytes.
        payload: &'a [u8],
    },
    /// Control frame payload (`C = 1`, version `3`).
    Control {
        /// Decoded control frame type.
        control_type: SpdyControlType,
        /// Control flags byte.
        flags: u8,
        /// Frame payload bytes.
        payload: &'a [u8],
    },
}

const _: () = assert!(core::mem::size_of::<SpdyFrameRef<'static>>() <= 40);

/// Appends a SPDY/3.1 data frame (`C = 0`, stream id, `FIN`, payload).
pub fn encode_spdy_data_frame(stream_id: u32, fin: bool, payload: &[u8], out: &mut ScratchBuf) {
    let id = stream_id & 0x7FFF_FFFF;
    out.push_bytes(&id.to_be_bytes());
    out.push_byte(if fin { 0x01 } else { 0x00 });
    push_u24(payload.len(), out);
    out.push_bytes(payload);
}

/// Validates SPDY/3.1 wire bounds and appends a data frame (`C = 0`, stream id, `FIN`, payload).
///
/// # Errors
/// Returns [`StreamErrorKind::InvalidFrame`] when `stream_id` is `0` or exceeds
/// 31 bits, or [`StreamErrorKind::FrameTooLarge`] when `payload.len()` exceeds
/// [`MAX_SPDY_PAYLOAD_LEN`].
pub fn try_encode_spdy_data_frame(
    stream_id: u32,
    fin: bool,
    payload: &[u8],
    out: &mut ScratchBuf,
) -> Result<(), StreamError> {
    if stream_id == 0 || stream_id > 0x7FFF_FFFF {
        return Err(err_cold(
            StreamErrorKind::InvalidFrame,
            0,
            "SPDY data frame stream id must be in 1..=0x7FFF_FFFF",
        ));
    }
    if payload.len() > MAX_SPDY_PAYLOAD_LEN {
        return Err(err_cold(
            StreamErrorKind::FrameTooLarge,
            5,
            "SPDY data frame payload exceeds 24-bit wire length limit",
        ));
    }
    encode_spdy_data_frame(stream_id, fin, payload, out);
    Ok(())
}

/// Appends a SPDY/3.1 `WINDOW_UPDATE` control frame.
pub fn encode_spdy_window_update(stream_id: u32, delta: u32, out: &mut ScratchBuf) {
    push_control_header(SpdyControlType::WindowUpdate, 0, 8, out);
    out.push_bytes(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.push_bytes(&(delta & 0x7FFF_FFFF).to_be_bytes());
}

/// Validates SPDY/3.1 wire bounds and appends a `WINDOW_UPDATE` control frame.
///
/// # Errors
/// Returns [`StreamErrorKind::InvalidFrame`] when `stream_id` exceeds 31 bits
/// or `delta` is `0` or exceeds 31 bits.
pub fn try_encode_spdy_window_update(
    stream_id: u32,
    delta: u32,
    out: &mut ScratchBuf,
) -> Result<(), StreamError> {
    if stream_id > 0x7FFF_FFFF {
        return Err(err_cold(
            StreamErrorKind::InvalidFrame,
            0,
            "SPDY WINDOW_UPDATE stream id must fit in 31 bits",
        ));
    }
    if delta == 0 || delta > 0x7FFF_FFFF {
        return Err(err_cold(
            StreamErrorKind::InvalidFrame,
            4,
            "SPDY WINDOW_UPDATE delta must be in 1..=0x7FFF_FFFF",
        ));
    }
    encode_spdy_window_update(stream_id, delta, out);
    Ok(())
}

/// Appends a SPDY/3.1 `PING` control frame.
pub fn encode_spdy_ping(ping_id: u32, out: &mut ScratchBuf) {
    push_control_header(SpdyControlType::Ping, 0, 4, out);
    out.push_bytes(&ping_id.to_be_bytes());
}

/// Appends a SPDY/3.1 `RST_STREAM` control frame.
pub fn encode_spdy_rst_stream(stream_id: u32, status_code: u32, out: &mut ScratchBuf) {
    push_control_header(SpdyControlType::RstStream, 0, 8, out);
    out.push_bytes(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.push_bytes(&status_code.to_be_bytes());
}

/// Persistent per-connection SPDY/3.1 header-block encoder using uncompressed
/// DEFLATE stored blocks terminated with `Z_SYNC_FLUSH` (`00 00 00 ff ff`).
///
/// SPDY/3.1 §2.6.10 requires all `SYN_STREAM` header blocks on a connection to
/// share a single continuous zlib stream: the first frame emits the 2-byte zlib
/// header (`0x78 0x01`, `FDICT=0`), every data block uses `BFINAL=0`, and no
/// trailing Adler-32 footer is written between frames.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SpdyHeaderEncoder {
    header_written: bool,
}

const _: () = assert!(core::mem::size_of::<SpdyHeaderEncoder>() <= 1);

impl SpdyHeaderEncoder {
    /// Creates a fresh persistent encoder for a new SPDY/3.1 connection.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            header_written: false,
        }
    }

    /// Appends a SPDY/3.1 `SYN_STREAM` control frame carrying lowercase
    /// `streamtype`, `port`, and `requestid` headers onto the connection's
    /// persistent zlib stream (SPDY/3.1 §2.6.10 requires all-lowercase names).
    pub fn encode_syn_stream(
        &mut self,
        stream_id: u32,
        priority: u8,
        stream_type: &str,
        port: u16,
        request_id: u32,
        out: &mut ScratchBuf,
    ) {
        let mut port_buf = [0u8; 10];
        let port_digits = format_u32(u32::from(port), &mut port_buf);
        let mut request_buf = [0u8; 10];
        let request_digits = format_u32(request_id, &mut request_buf);

        // 4-byte pair count (3) + three (u32 name_len, name, u32 val_len, val) pairs.
        let raw_len = 4usize
            .saturating_add(header_pair_len("streamtype", stream_type))
            .saturating_add(header_pair_len("port", ""))
            .saturating_add(port_digits.len())
            .saturating_add(header_pair_len("requestid", ""))
            .saturating_add(request_digits.len());
        let include_zlib_header = !self.header_written;
        let block_len = zlib_sync_flush_len(raw_len, include_zlib_header);
        // SPDY/3.1 §2.6.1: 4B stream_id + 4B assoc_id + 1B (priority<<5|unused) + 1B slot = 10B.
        let payload_len = 10usize.saturating_add(block_len);

        push_control_header(SpdyControlType::SynStream, 0, payload_len, out);
        out.push_bytes(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
        out.push_bytes(&0u32.to_be_bytes());
        out.push_byte((priority & 0x07) << 5);
        out.push_byte(0u8);

        let mut zlib = StoredZlibWriter::new(out, raw_len, include_zlib_header);
        zlib.write_bytes(&3u32.to_be_bytes());
        zlib.write_header(b"streamtype", stream_type.as_bytes());
        zlib.write_header(b"port", port_digits);
        zlib.write_header(b"requestid", request_digits);
        zlib.finish();
        self.header_written = true;
    }
}

/// Appends a single SPDY/3.1 `SYN_STREAM` control frame with a stored-block zlib
/// header block carrying `streamType`, `port`, and `requestID` headers.
///
/// For connections that open multiple streams, reuse a single
/// [`SpdyHeaderEncoder`] so consecutive frames share one persistent zlib stream.
pub fn encode_spdy_syn_stream_stored(
    stream_id: u32,
    priority: u8,
    stream_type: &str,
    port: u16,
    request_id: u32,
    out: &mut ScratchBuf,
) {
    let mut encoder = SpdyHeaderEncoder::new();
    encoder.encode_syn_stream(stream_id, priority, stream_type, port, request_id, out);
}

fn header_pair_len(name: &str, value: &str) -> usize {
    8usize
        .saturating_add(name.len())
        .saturating_add(value.len())
}

fn zlib_sync_flush_len(raw_len: usize, include_zlib_header: bool) -> usize {
    let data_blocks = if raw_len == 0 {
        0
    } else {
        raw_len
            .saturating_add(65_534)
            .checked_div(65_535)
            .unwrap_or(1)
    };
    let header_len: usize = if include_zlib_header { 2 } else { 0 };
    // Data stored blocks (5B header + payload) + 5B Z_SYNC_FLUSH empty stored block.
    header_len
        .saturating_add(raw_len)
        .saturating_add(data_blocks.saturating_mul(5))
        .saturating_add(5)
}

fn push_control_header(
    control_type: SpdyControlType,
    flags: u8,
    payload_len: usize,
    out: &mut ScratchBuf,
) {
    out.push_byte(0x80);
    out.push_byte(0x03);
    out.push_bytes(&control_type.as_u16().to_be_bytes());
    out.push_byte(flags);
    push_u24(payload_len, out);
}

fn push_u24(length: usize, out: &mut ScratchBuf) {
    let value = u32::try_from(length).unwrap_or(0x00FF_FFFF) & 0x00FF_FFFF;
    let bytes = value.to_be_bytes();
    for &byte in bytes.iter().skip(1) {
        out.push_byte(byte);
    }
}

fn format_u32(value: u32, buf: &mut [u8; 10]) -> &[u8] {
    let mut remaining = value;
    let mut position = buf.len();
    loop {
        position = position.saturating_sub(1);
        let digit = u8::try_from(remaining % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(position) {
            *slot = b'0'.saturating_add(digit);
        }
        remaining /= 10;
        if remaining == 0 {
            break;
        }
    }
    buf.get(position..).unwrap_or(&[])
}

struct StoredZlibWriter<'a> {
    out: &'a mut ScratchBuf,
    total_remaining: usize,
    block_remaining: usize,
}

impl<'a> StoredZlibWriter<'a> {
    fn new(out: &'a mut ScratchBuf, total_len: usize, include_zlib_header: bool) -> Self {
        if include_zlib_header {
            out.push_byte(0x78);
            out.push_byte(0x01);
        }
        Self {
            out,
            total_remaining: total_len,
            block_remaining: 0,
        }
    }

    fn begin_block(&mut self) {
        let block_len = self.total_remaining.min(65_535);
        // Non-final uncompressed DEFLATE block (BFINAL=0, BTYPE=00).
        self.out.push_byte(0x00);
        let len = u16::try_from(block_len).unwrap_or(0);
        self.out.push_bytes(&len.to_le_bytes());
        self.out.push_bytes(&(!len).to_le_bytes());
        self.block_remaining = block_len;
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            if self.block_remaining == 0 {
                self.begin_block();
            }
            let take = rest.len().min(self.block_remaining);
            let chunk = rest.get(..take).unwrap_or(&[]);
            self.out.push_bytes(chunk);
            self.block_remaining = self.block_remaining.saturating_sub(take);
            self.total_remaining = self.total_remaining.saturating_sub(take);
            rest = rest.get(take..).unwrap_or(&[]);
        }
    }

    fn write_header(&mut self, name: &[u8], value: &[u8]) {
        let name_len = u32::try_from(name.len()).unwrap_or(u32::MAX);
        self.write_bytes(&name_len.to_be_bytes());
        self.write_bytes(name);
        let value_len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        self.write_bytes(&value_len.to_be_bytes());
        self.write_bytes(value);
    }

    fn finish(self) {
        // Z_SYNC_FLUSH marker: non-final empty stored block.
        self.out.push_bytes(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
    }
}

struct SpdyHeader {
    control_type: Option<SpdyControlType>,
    stream_id: u32,
    fin: bool,
    flags: u8,
    payload_len: usize,
}

fn validate_control_payload_len(
    control_type: SpdyControlType,
    length: usize,
) -> Result<(), StreamError> {
    let valid = match control_type {
        SpdyControlType::Ping => length == 4,
        SpdyControlType::RstStream | SpdyControlType::GoAway | SpdyControlType::WindowUpdate => {
            length == 8
        }
        SpdyControlType::SynStream => length >= 10,
        SpdyControlType::SynReply | SpdyControlType::Headers => length >= 4,
        SpdyControlType::Settings => length >= 4 && (length - 4).is_multiple_of(8),
    };
    if !valid {
        return Err(err_cold(
            StreamErrorKind::InvalidFrame,
            5,
            "invalid SPDY control frame payload length",
        ));
    }
    Ok(())
}

fn read_be_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let mut iter = slice.iter().copied();
    Some(u32::from_be_bytes([
        iter.next()?,
        iter.next()?,
        iter.next()?,
        iter.next()?,
    ]))
}

fn validate_control_payload(
    control_type: SpdyControlType,
    payload: &[u8],
) -> Result<(), StreamError> {
    match control_type {
        SpdyControlType::WindowUpdate => {
            let delta = read_be_u32_at(payload, 4).unwrap_or(0) & 0x7FFF_FFFF;
            if delta == 0 {
                return Err(err_cold(
                    StreamErrorKind::InvalidFrame,
                    12,
                    "SPDY WINDOW_UPDATE delta must be non-zero",
                ));
            }
        }
        SpdyControlType::Settings => {
            let num_entries = read_be_u32_at(payload, 0).unwrap_or(0);
            let expected = usize::try_from(num_entries)
                .ok()
                .and_then(|count| count.checked_mul(8))
                .and_then(|bytes| bytes.checked_add(4));
            if expected != Some(payload.len()) {
                return Err(err_cold(
                    StreamErrorKind::InvalidFrame,
                    8,
                    "SPDY SETTINGS entry count does not match frame payload length",
                ));
            }
        }
        SpdyControlType::SynStream
        | SpdyControlType::SynReply
        | SpdyControlType::Headers
        | SpdyControlType::RstStream => {
            let stream_id = read_be_u32_at(payload, 0).unwrap_or(0) & 0x7FFF_FFFF;
            if stream_id == 0 {
                return Err(err_cold(
                    StreamErrorKind::InvalidFrame,
                    8,
                    "SPDY control frame stream id must be non-zero",
                ));
            }
        }
        SpdyControlType::Ping | SpdyControlType::GoAway => {}
    }
    Ok(())
}

fn parse_spdy_header(
    bytes: &[u8],
    max_frame_size: usize,
) -> Result<Option<SpdyHeader>, StreamError> {
    let Some(header_bytes) = bytes.get(..8) else {
        return Ok(None);
    };
    let mut it = header_bytes.iter().copied();
    let b0 = it.next().unwrap_or(0);
    let b1 = it.next().unwrap_or(0);
    let b2 = it.next().unwrap_or(0);
    let b3 = it.next().unwrap_or(0);
    let b4 = it.next().unwrap_or(0);
    let b5 = it.next().unwrap_or(0);
    let b6 = it.next().unwrap_or(0);
    let b7 = it.next().unwrap_or(0);
    let is_control = b0 & 0x80 != 0;
    let length = (usize::from(b5) << 16) | (usize::from(b6) << 8) | usize::from(b7);
    if length > max_frame_size {
        return Err(err_cold(
            StreamErrorKind::FrameTooLarge,
            5,
            "SPDY frame exceeds maximum size",
        ));
    }
    if is_control {
        let version = (u16::from(b0 & 0x7F) << 8) | u16::from(b1);
        if version != 3 {
            return Err(err_cold(
                StreamErrorKind::InvalidFrame,
                0,
                "unsupported SPDY control frame version",
            ));
        }
        let raw_type = (u16::from(b2) << 8) | u16::from(b3);
        let control_type = SpdyControlType::from_u16(raw_type)?;
        validate_control_payload_len(control_type, length)?;
        Ok(Some(SpdyHeader {
            control_type: Some(control_type),
            stream_id: 0,
            fin: false,
            flags: b4,
            payload_len: length,
        }))
    } else {
        let stream_id =
            ((u32::from(b0) << 24) | (u32::from(b1) << 16) | (u32::from(b2) << 8) | u32::from(b3))
                & 0x7FFF_FFFF;
        if stream_id == 0 {
            return Err(err_cold(
                StreamErrorKind::InvalidFrame,
                0,
                "SPDY data frame stream id must be non-zero",
            ));
        }
        Ok(Some(SpdyHeader {
            control_type: None,
            stream_id,
            fin: b4 & 0x01 != 0,
            flags: b4,
            payload_len: length,
        }))
    }
}

/// Split-tolerant incremental SPDY/3.1 frame decoder with a reusable buffer.
pub struct SpdyDecoder {
    max_frame_size: usize,
    buf: ScratchBuf,
    consumed: usize,
}

impl Default for SpdyDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SpdyDecoder {
    /// Creates a decoder with [`DEFAULT_MAX_SPDY_FRAME_SIZE`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_frame_size(DEFAULT_MAX_SPDY_FRAME_SIZE)
    }

    /// Creates a decoder with a custom maximum frame payload size in bytes.
    #[must_use]
    pub fn with_max_frame_size(max_frame_size: usize) -> Self {
        Self {
            max_frame_size,
            buf: ScratchBuf::new(),
            consumed: 0,
        }
    }

    /// Returns the configured maximum frame payload size.
    #[must_use]
    pub const fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    /// Returns the number of unread buffered bytes.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.consumed)
    }

    /// Drops all buffered bytes (retaining small capacities).
    pub fn clear(&mut self) {
        self.buf.reset();
        self.consumed = 0;
    }

    /// Appends bytes from an arbitrary TCP chunk, preserving incomplete frames.
    ///
    /// # Errors
    /// Currently always returns `Ok(())`; frame limits are enforced while
    /// decoding the next frame header.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), StreamError> {
        self.compact();
        self.buf.push_bytes(chunk);
        Ok(())
    }

    /// Returns the next complete frame, or `None` when more bytes are needed.
    ///
    /// # Errors
    /// Returns [`StreamErrorKind::InvalidFrame`] or [`StreamErrorKind::FrameTooLarge`]
    /// on malformed frame headers.
    pub fn next_frame(&mut self) -> Result<Option<SpdyFrameRef<'_>>, StreamError> {
        self.compact();
        let bytes = self.buf.as_slice();
        let Some(header) = parse_spdy_header(bytes, self.max_frame_size)? else {
            return Ok(None);
        };
        let total = 8usize.checked_add(header.payload_len).ok_or_else(|| {
            err_cold(
                StreamErrorKind::FrameTooLarge,
                5,
                "SPDY frame size overflow",
            )
        })?;
        if bytes.len() < total {
            return Ok(None);
        }
        let payload = bytes.get(8..total).unwrap_or(&[]);
        if let Some(control_type) = header.control_type {
            validate_control_payload(control_type, payload)?;
        }
        self.consumed = total;
        let bytes = self.buf.as_slice();
        let payload = bytes.get(8..total).unwrap_or(&[]);
        let frame = match header.control_type {
            Some(control_type) => SpdyFrameRef::Control {
                control_type,
                flags: header.flags,
                payload,
            },
            None => SpdyFrameRef::Data {
                stream_id: header.stream_id,
                fin: header.fin,
                payload,
            },
        };
        Ok(Some(frame))
    }

    fn compact(&mut self) {
        if self.consumed > 0 {
            let consumed = self.consumed.min(self.buf.len());
            self.buf.as_mut_vec().drain(..consumed);
            self.consumed = 0;
        }
    }
}
