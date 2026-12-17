//! RFC 6455 WebSocket handshake helpers and zero-alloc frame codecs.

use kctl_dyndoc::ScratchBuf;

use crate::channel::ChannelId;
use crate::error::{StreamError, StreamErrorKind, err_cold};

/// Default maximum buffered WebSocket frame payload size (16 MiB).
pub const DEFAULT_MAX_WS_FRAME_SIZE: usize = 16 * 1024 * 1024;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// WebSocket frame opcode (RFC 6455 section 5.2).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum WsOpcode {
    /// Continuation of a fragmented message (`0x0`).
    Continuation = 0x0,
    /// UTF-8 text payload (`0x1`).
    Text = 0x1,
    /// Binary payload (`0x2`).
    Binary = 0x2,
    /// Connection close control frame (`0x8`).
    Close = 0x8,
    /// Ping control frame (`0x9`).
    Ping = 0x9,
    /// Pong control frame (`0xA`).
    Pong = 0xA,
}

const _: () = assert!(core::mem::size_of::<WsOpcode>() <= 1);

impl WsOpcode {
    /// Returns the low-nibble opcode wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a WebSocket opcode nibble.
    ///
    /// # Errors
    /// Returns [`StreamErrorKind::InvalidOpcode`] for reserved or unknown values.
    pub fn from_u8(value: u8) -> Result<Self, StreamError> {
        match value {
            0x0 => Ok(Self::Continuation),
            0x1 => Ok(Self::Text),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xA => Ok(Self::Pong),
            _ => Err(err_cold(
                StreamErrorKind::InvalidOpcode,
                0,
                "reserved or unknown WebSocket opcode",
            )),
        }
    }

    /// Returns `true` for Close, Ping, and Pong control opcodes.
    #[must_use]
    pub const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Borrowed decoded WebSocket frame referencing the decoder's buffer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WsFrameRef<'a> {
    /// Final-fragment bit (`FIN`).
    pub fin: bool,
    /// Decoded frame opcode.
    pub opcode: WsOpcode,
    /// Unmasked payload bytes.
    pub payload: &'a [u8],
}

const _: () = assert!(core::mem::size_of::<WsFrameRef<'static>>() <= 32);

/// Encodes 16 raw key bytes as a base64 WebSocket `Sec-WebSocket-Key`.
#[must_use]
pub fn encode_ws_key(nonce: &[u8; 16]) -> String {
    base64_string(nonce)
}

/// Generates a fresh base64 `Sec-WebSocket-Key` from process/time entropy.
///
/// This is a deterministic-free, zero-unsafe handshake helper suitable for
/// clients that do not need a cryptographic RNG crate dependency.
#[must_use]
pub fn generate_ws_key() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut seed = [0u8; 28];
    if let Some(dst) = seed.get_mut(..16) {
        dst.copy_from_slice(&nanos.to_le_bytes());
    }
    if let Some(dst) = seed.get_mut(16..24) {
        dst.copy_from_slice(&counter.to_le_bytes());
    }
    if let Some(dst) = seed.get_mut(24..28) {
        dst.copy_from_slice(&pid.to_le_bytes());
    }
    let digest = sha1(&seed);
    let mut nonce = [0u8; 16];
    for (dst, &src) in nonce.iter_mut().zip(digest.iter()) {
        *dst = src;
    }
    encode_ws_key(&nonce)
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` value for a client key.
#[must_use]
pub fn compute_ws_accept(key: &str) -> String {
    let mut input = ScratchBuf::with_capacity(key.len().saturating_add(WS_GUID.len()));
    input.push_str(key);
    input.push_str(WS_GUID);
    let digest = sha1(input.as_slice());
    base64_string(&digest)
}

/// Verifies a server `Sec-WebSocket-Accept` token against the client key.
#[must_use]
pub fn verify_ws_accept(key: &str, accept: &str) -> bool {
    let expected = compute_ws_accept(key);
    let (left, right) = (expected.as_bytes(), accept.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Appends a masked RFC 6455 client frame, optionally prefixed with a
/// Kubernetes channel byte.
///
/// The mask is applied to the concatenation of the optional channel prefix and
/// `payload`; the payload loop uses a hoisted-bounds 4-byte `chunks_exact`
/// kernel and performs no heap allocation once `out` has capacity.
pub fn encode_ws_client_frame(
    opcode: WsOpcode,
    fin: bool,
    mask_key: [u8; 4],
    channel: Option<ChannelId>,
    payload: &[u8],
    out: &mut ScratchBuf,
) {
    let prefix_len = usize::from(channel.is_some());
    let total_len = payload.len().saturating_add(prefix_len);
    let first_byte = (if fin { 0x80 } else { 0 }) | opcode.as_u8();
    out.push_byte(first_byte);
    push_client_length(total_len, out);
    out.push_bytes(&mask_key);
    let start = out.len();
    {
        let vec = out.as_mut_vec();
        vec.resize(start.saturating_add(total_len), 0);
    }
    let end = start.saturating_add(total_len);
    let Some(dest) = out.as_mut_vec().get_mut(start..end) else {
        return;
    };
    let payload_offset = prefix_len;
    if let (Some(id), Some(slot)) = (channel, dest.first_mut()) {
        let first_mask = mask_key.first().copied().unwrap_or(0);
        *slot = id.as_u8() ^ first_mask;
    }
    let Some(payload_dest) = dest.get_mut(payload_offset..) else {
        return;
    };
    mask_payload(payload, payload_dest, mask_key, payload_offset);
}

fn push_client_length(total_len: usize, out: &mut ScratchBuf) {
    if total_len <= 125 {
        let len = u8::try_from(total_len).unwrap_or(125);
        out.push_byte(0x80 | len);
    } else if total_len <= 0xFFFF {
        out.push_byte(0x80 | 126);
        let len = u16::try_from(total_len).unwrap_or(u16::MAX);
        out.push_bytes(&len.to_be_bytes());
    } else {
        out.push_byte(0x80 | 127);
        let len = u64::try_from(total_len).unwrap_or(u64::MAX);
        out.push_bytes(&len.to_be_bytes());
    }
}

fn mask_payload(payload: &[u8], dest: &mut [u8], mask: [u8; 4], phase: usize) {
    let shift = u32::try_from(phase & 3).unwrap_or(0).saturating_mul(8) & 31;
    let rotated = u32::from_be_bytes(mask).rotate_left(shift).to_be_bytes();
    let (pc, mut dc) = (payload.chunks_exact(4), dest.chunks_exact_mut(4));
    let rem = pc.remainder();
    for (chunk, out_chunk) in pc.zip(&mut dc) {
        for ((&value, &m), slot) in chunk.iter().zip(rotated.iter()).zip(out_chunk.iter_mut()) {
            *slot = value ^ m;
        }
    }
    for ((&value, &m), slot) in rem
        .iter()
        .zip(rotated.iter())
        .zip(dc.into_remainder().iter_mut())
    {
        *slot = value ^ m;
    }
}

struct WsHeader {
    fin: bool,
    opcode: WsOpcode,
    masked: bool,
    mask: [u8; 4],
    header_len: usize,
    payload_len: usize,
}

fn parse_ws_header(bytes: &[u8], max_frame_size: usize) -> Result<Option<WsHeader>, StreamError> {
    let (Some(&b0), Some(&b1)) = (bytes.first(), bytes.get(1)) else {
        return Ok(None);
    };
    if b0 & 0x70 != 0 {
        return Err(err_cold(
            StreamErrorKind::InvalidFrame,
            0,
            "WebSocket RSV bits must be zero",
        ));
    }
    let fin = b0 & 0x80 != 0;
    let opcode = WsOpcode::from_u8(b0 & 0x0F)?;
    let masked = b1 & 0x80 != 0;
    let len7 = b1 & 0x7F;
    let mut header_len = 2usize;
    let payload_len: u64 = if len7 <= 125 {
        u64::from(len7)
    } else if len7 == 126 {
        let Some(bytes_2) = bytes.get(2..4) else {
            return Ok(None);
        };
        let mut it = bytes_2.iter().copied();
        let hi = it.next().unwrap_or(0);
        let lo = it.next().unwrap_or(0);
        header_len = 4;
        u64::from(u16::from_be_bytes([hi, lo]))
    } else {
        let Some(bytes_8) = bytes.get(2..10) else {
            return Ok(None);
        };
        let mut arr = [0u8; 8];
        for (dst, &src) in arr.iter_mut().zip(bytes_8.iter()) {
            *dst = src;
        }
        header_len = 10;
        let len = u64::from_be_bytes(arr);
        if len & 0x8000_0000_0000_0000 != 0 {
            return Err(err_cold(
                StreamErrorKind::InvalidFrame,
                2,
                "WebSocket 64-bit length has MSB set",
            ));
        }
        len
    };
    if opcode.is_control() && (!fin || payload_len > 125) {
        return Err(err_cold(
            StreamErrorKind::InvalidFrame,
            0,
            "WebSocket control frame must be final and <= 125 bytes",
        ));
    }
    let payload_len = usize::try_from(payload_len).map_err(|_error| {
        err_cold(
            StreamErrorKind::FrameTooLarge,
            header_len,
            "WebSocket frame length exceeds address space",
        )
    })?;
    if payload_len > max_frame_size {
        return Err(err_cold(
            StreamErrorKind::FrameTooLarge,
            header_len,
            "WebSocket frame exceeds maximum size",
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        let Some(mask_bytes) = bytes.get(header_len..header_len.saturating_add(4)) else {
            return Ok(None);
        };
        for (dst, &src) in mask.iter_mut().zip(mask_bytes.iter()) {
            *dst = src;
        }
        header_len = header_len.saturating_add(4);
    }
    Ok(Some(WsHeader {
        fin,
        opcode,
        masked,
        mask,
        header_len,
        payload_len,
    }))
}

/// Split-tolerant incremental WebSocket frame decoder with a reusable buffer.
pub struct WsDecoder {
    max_frame_size: usize,
    buf: ScratchBuf,
    consumed: usize,
}

impl Default for WsDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl WsDecoder {
    /// Creates a decoder with [`DEFAULT_MAX_WS_FRAME_SIZE`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_frame_size(DEFAULT_MAX_WS_FRAME_SIZE)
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
    /// Returns [`StreamErrorKind::InvalidFrame`], [`StreamErrorKind::InvalidOpcode`],
    /// or [`StreamErrorKind::FrameTooLarge`] on malformed frames.
    pub fn next_frame(&mut self) -> Result<Option<WsFrameRef<'_>>, StreamError> {
        self.compact();
        let bytes = self.buf.as_slice();
        let Some(header) = parse_ws_header(bytes, self.max_frame_size)? else {
            return Ok(None);
        };
        let total = header
            .header_len
            .checked_add(header.payload_len)
            .ok_or_else(|| {
                err_cold(
                    StreamErrorKind::FrameTooLarge,
                    header.header_len,
                    "WebSocket frame size overflow",
                )
            })?;
        if bytes.len() < total {
            return Ok(None);
        }
        if header.masked {
            let slice = self.buf.as_mut_vec().get_mut(header.header_len..total);
            if let Some(slice) = slice {
                unmask_frame_payload(slice, header.mask);
            }
        }
        self.consumed = total;
        let bytes = self.buf.as_slice();
        let payload = bytes.get(header.header_len..total).unwrap_or(&[]);
        Ok(Some(WsFrameRef {
            fin: header.fin,
            opcode: header.opcode,
            payload,
        }))
    }

    fn compact(&mut self) {
        if self.consumed > 0 {
            let consumed = self.consumed.min(self.buf.len());
            self.buf.as_mut_vec().drain(..consumed);
            self.consumed = 0;
        }
    }
}

fn unmask_frame_payload(data: &mut [u8], mask: [u8; 4]) {
    let mut chunks = data.chunks_exact_mut(4);
    for chunk in &mut chunks {
        for (slot, &m) in chunk.iter_mut().zip(mask.iter()) {
            *slot ^= m;
        }
    }
    for (slot, &m) in chunks.into_remainder().iter_mut().zip(mask.iter()) {
        *slot ^= m;
    }
}

fn b64_char(index: u32) -> u8 {
    let idx = usize::try_from(index & 63).unwrap_or(0);
    BASE64_ALPHABET.get(idx).copied().unwrap_or(b'=')
}

fn write_base64(input: &[u8], out: &mut ScratchBuf) {
    let chunks = input.chunks_exact(3);
    let rem = chunks.remainder();
    for chunk in chunks {
        let mut it = chunk.iter().copied();
        let b0 = it.next().unwrap_or(0);
        let b1 = it.next().unwrap_or(0);
        let b2 = it.next().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push_byte(b64_char(n >> 18));
        out.push_byte(b64_char(n >> 12));
        out.push_byte(b64_char(n >> 6));
        out.push_byte(b64_char(n));
    }
    match rem {
        [b0] => {
            let n = u32::from(*b0) << 16;
            out.push_byte(b64_char(n >> 18));
            out.push_byte(b64_char(n >> 12));
            out.push_bytes(b"==");
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.push_byte(b64_char(n >> 18));
            out.push_byte(b64_char(n >> 12));
            out.push_byte(b64_char(n >> 6));
            out.push_byte(b'=');
        }
        _ => {}
    }
}

fn base64_string(input: &[u8]) -> String {
    let mut buf = ScratchBuf::with_capacity(input.len().saturating_mul(2).saturating_add(4));
    write_base64(input, &mut buf);
    buf.as_str().to_owned()
}

struct Sha1State {
    h0: u32,
    h1: u32,
    h2: u32,
    h3: u32,
    h4: u32,
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state = Sha1State {
        h0: 0x6745_2301,
        h1: 0xEFCD_AB89,
        h2: 0x98BA_DCFE,
        h3: 0x1032_5476,
        h4: 0xC3D2_E1F0,
    };
    let chunks = data.chunks_exact(64);
    let rem = chunks.remainder();
    for block in chunks {
        sha1_block(&mut state, block);
    }
    let rem_len = rem.len();
    let mut tail = [0u8; 128];
    if let Some(dst) = tail.get_mut(..rem_len) {
        dst.copy_from_slice(rem);
    }
    if let Some(slot) = tail.get_mut(rem_len) {
        *slot = 0x80;
    }
    let total_blocks = if rem_len < 56 { 1usize } else { 2usize };
    let len_offset = total_blocks.saturating_mul(64).saturating_sub(8);
    let bit_len = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let len_bytes = bit_len.to_be_bytes();
    for (dst, &src) in tail.iter_mut().skip(len_offset).zip(len_bytes.iter()) {
        *dst = src;
    }
    for block in tail.chunks_exact(64).take(total_blocks) {
        sha1_block(&mut state, block);
    }
    let words = [state.h0, state.h1, state.h2, state.h3, state.h4];
    let mut out = [0u8; 20];
    for (chunk, &word) in out.chunks_exact_mut(4).zip(words.iter()) {
        for (dst, &src) in chunk.iter_mut().zip(word.to_be_bytes().iter()) {
            *dst = src;
        }
    }
    out
}

fn sha1_block(state: &mut Sha1State, block: &[u8]) {
    let mut w = [0u32; 80];
    for (slot, bytes) in w.iter_mut().take(16).zip(block.chunks_exact(4)) {
        let mut it = bytes.iter().copied();
        *slot = u32::from_be_bytes([
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
        ]);
    }
    for i in 16usize..80 {
        let w3 = w.get(i.saturating_sub(3)).copied().unwrap_or(0);
        let w8 = w.get(i.saturating_sub(8)).copied().unwrap_or(0);
        let w14 = w.get(i.saturating_sub(14)).copied().unwrap_or(0);
        let w16 = w.get(i.saturating_sub(16)).copied().unwrap_or(0);
        let value = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
        if let Some(slot) = w.get_mut(i) {
            *slot = value;
        }
    }
    let (mut a, mut b, mut c, mut d, mut e) = (state.h0, state.h1, state.h2, state.h3, state.h4);
    for (i, &word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    state.h0 = state.h0.wrapping_add(a);
    state.h1 = state.h1.wrapping_add(b);
    state.h2 = state.h2.wrapping_add(c);
    state.h3 = state.h3.wrapping_add(d);
    state.h4 = state.h4.wrapping_add(e);
}
