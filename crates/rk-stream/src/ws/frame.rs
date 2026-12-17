//! Sans-I/O RFC 6455 WebSocket framing: masking, fragmentation, control frames.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::Role;
use crate::error::{Error, Result};

/// Frame opcodes.
pub mod opcode {
    /// Continuation of a fragmented message.
    pub const CONTINUATION: u8 = 0x0;
    /// UTF-8 text message.
    pub const TEXT: u8 = 0x1;
    /// Binary message.
    pub const BINARY: u8 = 0x2;
    /// Connection close.
    pub const CLOSE: u8 = 0x8;
    /// Ping.
    pub const PING: u8 = 0x9;
    /// Pong.
    pub const PONG: u8 = 0xA;
}

/// Close status: normal closure.
pub const CLOSE_NORMAL: u16 = 1000;
/// Close status: protocol error.
pub const CLOSE_PROTOCOL_ERROR: u16 = 1002;
/// Close status: message too big.
pub const CLOSE_TOO_BIG: u16 = 1009;
/// Close status: internal server error.
pub const CLOSE_INTERNAL_ERROR: u16 = 1011;

/// Largest control-frame payload (RFC 6455 §5.5).
const MAX_CONTROL_PAYLOAD: usize = 125;

/// Masking keys drawn per `/dev/urandom` read.
const MASK_POOL: usize = 64;

/// Whether `code` may appear in a Close frame on the wire (RFC 6455 §7.4): the defined
/// 1000–1003 and 1007–1014 codes, plus the registered/private 3000–4999 range. 1004 is
/// reserved, 1005/1006/1015 are local-only, and everything else is unassigned.
pub fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Largest `i <= max` that does not split a UTF-8 sequence in `bytes` (like
/// `str::floor_char_boundary`, which is unstable on Rust 1.85). Non-UTF-8 input is cut
/// before any trailing continuation bytes as well.
pub fn floor_char_boundary(bytes: &[u8], max: usize) -> usize {
    if bytes.len() <= max {
        return bytes.len();
    }
    let mut i = max;
    // A continuation byte (0b10xx_xxxx) never starts a character.
    while i > 0 && bytes.get(i).is_some_and(|&b| b & 0xC0 == 0x80) {
        i -= 1;
    }
    i
}

/// A complete (reassembled) WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Text message (validated UTF-8).
    Text(Bytes),
    /// Binary message.
    Binary(Bytes),
    /// Ping with application data.
    Ping(Bytes),
    /// Pong with application data.
    Pong(Bytes),
    /// Close with optional `(status, reason)`.
    Close(Option<(u16, Bytes)>),
}

impl Message {
    /// A validated Close message: fails with [`Error::Protocol`] for a status code that
    /// may not appear on the wire ([`is_valid_close_code`]) or a non-UTF-8 reason —
    /// exactly what [`WsCodec::decode`] would reject. The reason is truncated to fit a
    /// control frame on encode.
    pub fn close(code: u16, reason: impl Into<Bytes>) -> Result<Self> {
        if !is_valid_close_code(code) {
            return Err(Error::Protocol("invalid close status code"));
        }
        let reason = reason.into();
        // Error::Protocol carries a static wire-safe reason (keeps Error Clone+Eq).
        #[allow(clippy::map_err_ignore)]
        core::str::from_utf8(&reason).map_err(|_| Error::Protocol("invalid UTF-8 close reason"))?;
        Ok(Self::Close(Some((code, reason))))
    }
}

/// Incremental WebSocket codec for one connection end.
#[derive(Debug)]
pub struct WsCodec {
    role: Role,
    max_message: usize,
    fragment: Option<(u8, BytesMut)>,
    /// OS-random bytes for client masking keys (refilled lazily; servers never mask).
    mask_pool: [u8; MASK_POOL],
    mask_pos: usize,
}

impl WsCodec {
    /// Codec for `role`; data messages above `max_message` bytes are rejected.
    pub fn new(role: Role, max_message: usize) -> Self {
        Self {
            role,
            max_message,
            fragment: None,
            mask_pool: [0; MASK_POOL],
            mask_pos: MASK_POOL,
        }
    }

    /// Which end this codec encodes for (clients mask, servers do not).
    pub fn role(&self) -> Role {
        self.role
    }

    /// Decode the next complete message from `src`, or `Ok(None)` if more bytes are needed.
    pub fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Message>> {
        loop {
            let Some(header) = parse_header(src)? else {
                return Ok(None);
            };
            let masked = header.mask.is_some();
            match self.role {
                Role::Server if !masked => return Err(Error::Protocol("unmasked client frame")),
                Role::Client if masked => return Err(Error::Protocol("masked server frame")),
                _ => {}
            }
            let is_control = header.opcode & 0x8 != 0;
            if is_control && (!header.fin || header.len > MAX_CONTROL_PAYLOAD as u64) {
                return Err(Error::Protocol("fragmented or oversized control frame"));
            }
            let buffered = self.fragment.as_ref().map_or(0, |(_, b)| b.len());
            if header.len > (self.max_message.saturating_sub(buffered)) as u64 && !is_control {
                return Err(Error::FrameTooLarge {
                    len: usize::try_from(header.len).unwrap_or(usize::MAX),
                    max: self.max_message,
                });
            }
            let Ok(len) = usize::try_from(header.len) else {
                return Err(Error::FrameTooLarge {
                    len: usize::MAX,
                    max: self.max_message,
                });
            };
            if src.len() < header.header_len + len {
                src.reserve(header.header_len + len - src.len());
                return Ok(None);
            }
            src.advance(header.header_len);
            let mut payload = src.split_to(len);
            if let Some(key) = header.mask {
                apply_mask(&mut payload, key, 0);
            }
            match header.opcode {
                opcode::PING => return Ok(Some(Message::Ping(payload.freeze()))),
                opcode::PONG => return Ok(Some(Message::Pong(payload.freeze()))),
                opcode::CLOSE => return decode_close(payload.freeze()).map(Some),
                opcode::TEXT | opcode::BINARY => {
                    if self.fragment.is_some() {
                        return Err(Error::Protocol("new data message inside a fragmented one"));
                    }
                    if header.fin {
                        return finish(header.opcode, payload).map(Some);
                    }
                    self.fragment = Some((header.opcode, payload));
                }
                opcode::CONTINUATION => {
                    let Some((op, mut buf)) = self.fragment.take() else {
                        return Err(Error::Protocol("continuation without a started message"));
                    };
                    buf.unsplit(payload);
                    if header.fin {
                        return finish(op, buf).map(Some);
                    }
                    self.fragment = Some((op, buf));
                }
                _ => return Err(Error::Protocol("reserved opcode")),
            }
        }
    }

    /// Encode `msg` as a single (unfragmented) frame.
    ///
    /// Never emits a Close frame this codec's decoder would reject: a status code outside
    /// [`is_valid_close_code`] (e.g. the local-only 1005/1006/1015) is sent as a Close
    /// without status, and a reason that is not valid UTF-8 is dropped. Build Close
    /// messages with [`Message::close`] to catch such codes up front instead.
    pub fn encode(&mut self, msg: &Message, dst: &mut BytesMut) {
        match msg {
            Message::Text(b) => self.encode_frame(opcode::TEXT, &[b], dst),
            Message::Binary(b) => self.encode_frame(opcode::BINARY, &[b], dst),
            Message::Ping(b) => {
                let slice = b.get(..MAX_CONTROL_PAYLOAD).unwrap_or(b);
                self.encode_frame(opcode::PING, &[slice], dst);
            }
            Message::Pong(b) => {
                let slice = b.get(..MAX_CONTROL_PAYLOAD).unwrap_or(b);
                self.encode_frame(opcode::PONG, &[slice], dst);
            }
            Message::Close(None) => self.encode_frame(opcode::CLOSE, &[], dst),
            Message::Close(Some((code, _))) if !is_valid_close_code(*code) => {
                self.encode_frame(opcode::CLOSE, &[], dst);
            }
            Message::Close(Some((code, reason))) => {
                // Truncate on a character boundary: a cut UTF-8 sequence would make the
                // peer fail the connection (§5.5.1, §8.1).
                let boundary = floor_char_boundary(reason, MAX_CONTROL_PAYLOAD - 2);
                let mut reason = reason.get(..boundary).unwrap_or(reason);
                if core::str::from_utf8(reason).is_err() {
                    reason = &[];
                }
                self.encode_frame(opcode::CLOSE, &[&code.to_be_bytes(), reason], dst);
            }
        }
    }

    /// Encode one final frame whose payload is the concatenation of `parts` — e.g. a
    /// channel byte and a data slice — without assembling an intermediate buffer.
    pub fn encode_frame(&mut self, opcode: u8, parts: &[&[u8]], dst: &mut BytesMut) {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        dst.reserve(14 + len);
        dst.put_u8(0x80 | opcode);
        let mask_bit = if self.role == Role::Client { 0x80 } else { 0 };
        if len < 126 {
            dst.put_u8(mask_bit | u8::try_from(len).unwrap_or(0));
        } else if let Ok(mid) = u16::try_from(len) {
            dst.put_u8(mask_bit | 126);
            dst.put_u16(mid);
        } else {
            dst.put_u8(mask_bit | 127);
            dst.put_u64(len as u64);
        }
        if self.role == Role::Client {
            let key = self.next_mask();
            dst.put_slice(&key);
            let mut offset = 0;
            for part in parts {
                let start = dst.len();
                dst.put_slice(part);
                if let Some(slice) = dst.get_mut(start..) {
                    apply_mask(slice, key, offset);
                }
                offset += part.len();
            }
        } else {
            for part in parts {
                dst.put_slice(part);
            }
        }
    }

    /// Next masking key: fresh OS randomness (RFC 6455 §5.3 requires keys that are
    /// unpredictable, "derived from a strong source of entropy"), read in batches.
    fn next_mask(&mut self) -> [u8; 4] {
        if self.mask_pos + 4 > MASK_POOL {
            fill_random(&mut self.mask_pool);
            self.mask_pos = 0;
        }
        let key = self
            .mask_pool
            .get(self.mask_pos..self.mask_pos + 4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .unwrap_or([0; 4]);
        self.mask_pos += 4;
        key
    }
}

struct FrameHeader {
    fin: bool,
    opcode: u8,
    mask: Option<[u8; 4]>,
    len: u64,
    header_len: usize,
}

fn parse_header(src: &[u8]) -> Result<Option<FrameHeader>> {
    let [b0, b1, rest @ ..] = src else {
        return Ok(None);
    };
    if b0 & 0x70 != 0 {
        return Err(Error::Protocol(
            "RSV bits set without a negotiated extension",
        ));
    }
    // RFC 6455 §5.2: "the minimal number of bytes MUST be used to encode the length",
    // and the most significant bit of a 64-bit length MUST be 0.
    let (len, ext) = match b1 & 0x7F {
        126 => match rest {
            [a, b, ..] => {
                let len = u16::from_be_bytes([*a, *b]);
                if len < 126 {
                    return Err(Error::Protocol("non-minimal 16-bit payload length"));
                }
                (u64::from(len), 2)
            }
            _ => return Ok(None),
        },
        127 => match rest.first_chunk::<8>() {
            Some(bytes) => {
                let len = u64::from_be_bytes(*bytes);
                if len >> 63 != 0 {
                    return Err(Error::Protocol("64-bit payload length with MSB set"));
                }
                if len <= 0xFFFF {
                    return Err(Error::Protocol("non-minimal 64-bit payload length"));
                }
                (len, 8)
            }
            None => return Ok(None),
        },
        n => (u64::from(n), 0),
    };
    let masked = b1 & 0x80 != 0;
    let mut header_len = 2 + ext;
    let mask = if masked {
        let Some(&key) = src
            .get(header_len..header_len + 4)
            .and_then(|s| s.first_chunk::<4>())
        else {
            return Ok(None);
        };
        header_len += 4;
        Some(key)
    } else {
        None
    };
    Ok(Some(FrameHeader {
        fin: b0 & 0x80 != 0,
        opcode: b0 & 0x0F,
        mask,
        len,
        header_len,
    }))
}

fn finish(op: u8, payload: BytesMut) -> Result<Message> {
    let payload = payload.freeze();
    if op == opcode::TEXT {
        // Error::Protocol carries a static wire-safe reason (keeps Error Clone+Eq).
        #[allow(clippy::map_err_ignore)]
        core::str::from_utf8(&payload)
            .map_err(|_| Error::Protocol("invalid UTF-8 in text message"))?;
        Ok(Message::Text(payload))
    } else {
        Ok(Message::Binary(payload))
    }
}

fn decode_close(mut payload: Bytes) -> Result<Message> {
    match payload.len() {
        0 => Ok(Message::Close(None)),
        1 => Err(Error::Protocol("one-byte close payload")),
        _ => {
            let code = payload.get_u16();
            if !is_valid_close_code(code) {
                return Err(Error::Protocol("invalid close status code"));
            }
            // Error::Protocol carries a static wire-safe reason (keeps Error Clone+Eq).
            #[allow(clippy::map_err_ignore)]
            core::str::from_utf8(&payload)
                .map_err(|_| Error::Protocol("invalid UTF-8 close reason"))?;
            Ok(Message::Close(Some((code, payload))))
        }
    }
}

/// XOR `buf` with the 4-byte masking `key`, where `buf[0]` is payload byte `offset`.
/// Works a `u64` at a time (safe SWAR; no `unsafe`).
pub(crate) fn apply_mask(buf: &mut [u8], key: [u8; 4], offset: usize) {
    let mut k = key;
    k.rotate_left(offset & 3);
    // Little-endian on both load and store, so the word XOR is endianness-independent.
    let wide = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[0], k[1], k[2], k[3]]);
    let mut chunks = buf.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let mut word = [0u8; 8];
        word.copy_from_slice(chunk);
        chunk.copy_from_slice(&(u64::from_le_bytes(word) ^ wide).to_le_bytes());
    }
    for (&mask_byte, byte) in k.iter().cycle().zip(chunks.into_remainder()) {
        *byte ^= mask_byte;
    }
}

/// Fill `buf` from the OS CSPRNG (`/dev/urandom`, opened once per process) without an
/// RNG dependency or `unsafe`.
///
/// Fallback when `/dev/urandom` is unavailable (non-Unix targets, locked-down sandboxes):
/// SipHash-1-3 under a fresh, OS-seeded `RandomState` key per call over a counter — a
/// keyed PRF whose output is unpredictable without the key.
pub(crate) fn fill_random(buf: &mut [u8]) {
    use std::io::Read;
    use std::sync::OnceLock;
    static URANDOM: OnceLock<Option<std::fs::File>> = OnceLock::new();
    let file = URANDOM.get_or_init(|| std::fs::File::open("/dev/urandom").ok());
    if let Some(mut file) = file.as_ref() {
        if file.read_exact(buf).is_ok() {
            return;
        }
    }
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    for (i, chunk) in buf.chunks_mut(8).enumerate() {
        let mut hasher = state.build_hasher();
        hasher.write_usize(i);
        let word = hasher.finish().to_le_bytes();
        for (dst, src) in chunk.iter_mut().zip(word) {
            *dst = src;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (WsCodec, WsCodec) {
        (
            WsCodec::new(Role::Client, 1 << 20),
            WsCodec::new(Role::Server, 1 << 20),
        )
    }

    #[test]
    fn rfc6455_examples() {
        // §5.7: unmasked "Hello" from a server, masked "Hello" from a client.
        let mut client = WsCodec::new(Role::Client, 1024);
        let mut buf = BytesMut::from(&[0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f][..]);
        assert_eq!(
            client.decode(&mut buf).unwrap(),
            Some(Message::Text(Bytes::from_static(b"Hello")))
        );
        let mut server = WsCodec::new(Role::Server, 1024);
        let mut buf = BytesMut::from(
            &[
                0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
            ][..],
        );
        assert_eq!(
            server.decode(&mut buf).unwrap(),
            Some(Message::Text(Bytes::from_static(b"Hello")))
        );
        // Fragmented "Hel" + "lo".
        let mut buf = BytesMut::from(&[0x01, 0x03, 0x48, 0x65, 0x6c, 0x80, 0x02, 0x6c, 0x6f][..]);
        assert_eq!(
            client.decode(&mut buf).unwrap(),
            Some(Message::Text(Bytes::from_static(b"Hello")))
        );
    }

    #[test]
    fn round_trips_all_sizes_both_directions() {
        let (mut client, mut server) = pair();
        for len in [0usize, 1, 7, 8, 9, 125, 126, 127, 65_535, 65_536, 200_000] {
            let payload: Bytes = (0..len)
                .map(|i| u8::try_from(i * 31 % 251).unwrap_or(0))
                .collect::<Vec<_>>()
                .into();
            let mut wire = BytesMut::new();
            client.encode(&Message::Binary(payload.clone()), &mut wire);
            // Byte-at-a-time feed for small frames.
            if len < 200 {
                let mut partial = BytesMut::new();
                for (i, b) in wire.iter().enumerate() {
                    partial.put_u8(*b);
                    let got = server.decode(&mut partial).unwrap();
                    assert_eq!(got.is_some(), i + 1 == wire.len());
                    if let Some(msg) = got {
                        assert_eq!(msg, Message::Binary(payload.clone()));
                    }
                }
            } else {
                assert_eq!(
                    server.decode(&mut wire).unwrap(),
                    Some(Message::Binary(payload.clone()))
                );
            }
            let mut wire = BytesMut::new();
            server.encode(&Message::Binary(payload.clone()), &mut wire);
            assert_eq!(
                client.decode(&mut wire).unwrap(),
                Some(Message::Binary(payload))
            );
        }
    }

    #[test]
    fn multipart_masking_matches_single_part() {
        let mut client = WsCodec::new(Role::Client, 1024);
        let mut server = WsCodec::new(Role::Server, 1024);
        let mut wire = BytesMut::new();
        client.encode_frame(opcode::BINARY, &[&[3], b"abcdefghijk", b"lmn"], &mut wire);
        assert_eq!(
            server.decode(&mut wire).unwrap(),
            Some(Message::Binary(Bytes::from_static(b"\x03abcdefghijklmn")))
        );
    }

    #[test]
    fn control_frames_and_violations() {
        let (mut client, mut server) = pair();
        let mut wire = BytesMut::new();
        client.encode(&Message::Ping(Bytes::from_static(b"hb")), &mut wire);
        client.encode(
            &Message::Close(Some((CLOSE_NORMAL, Bytes::from_static(b"bye")))),
            &mut wire,
        );
        assert_eq!(
            server.decode(&mut wire).unwrap(),
            Some(Message::Ping(Bytes::from_static(b"hb")))
        );
        assert_eq!(
            server.decode(&mut wire).unwrap(),
            Some(Message::Close(Some((
                CLOSE_NORMAL,
                Bytes::from_static(b"bye")
            ))))
        );
        // Server must reject unmasked frames; client must reject masked ones.
        let mut buf = BytesMut::from(&[0x82, 0x01, 0x00][..]);
        assert!(server.decode(&mut buf).is_err());
        let mut buf = BytesMut::new();
        WsCodec::new(Role::Client, 16).encode(&Message::Binary(Bytes::from_static(b"x")), &mut buf);
        assert!(client.decode(&mut buf).is_err());
        // Oversized message.
        let mut small = WsCodec::new(Role::Client, 4);
        let mut buf = BytesMut::from(&[0x82, 0x05, 1, 2, 3, 4, 5][..]);
        assert!(matches!(
            small.decode(&mut buf),
            Err(Error::FrameTooLarge { .. })
        ));
        // Interleaved control frame inside a fragmented message.
        let mut buf = BytesMut::from(&[0x02, 0x01, b'a', 0x89, 0x00, 0x80, 0x01, b'b'][..]);
        assert_eq!(
            client.decode(&mut buf).unwrap(),
            Some(Message::Ping(Bytes::new()))
        );
        assert_eq!(
            client.decode(&mut buf).unwrap(),
            Some(Message::Binary(Bytes::from_static(b"ab")))
        );
    }

    #[test]
    fn non_minimal_and_oversized_lengths_are_rejected() {
        let mut client = WsCodec::new(Role::Client, 1 << 20);
        // 126-form carrying 5.
        let mut buf = BytesMut::from(&[0x82, 126, 0x00, 0x05, 1, 2, 3, 4, 5][..]);
        assert_eq!(
            client.decode(&mut buf),
            Err(Error::Protocol("non-minimal 16-bit payload length"))
        );
        // 127-form carrying 65535.
        let mut buf = BytesMut::from(&[0x82, 127, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF][..]);
        assert_eq!(
            client.decode(&mut buf),
            Err(Error::Protocol("non-minimal 64-bit payload length"))
        );
        // 64-bit length with the MSB set.
        let mut buf = BytesMut::from(&[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0][..]);
        assert_eq!(
            client.decode(&mut buf),
            Err(Error::Protocol("64-bit payload length with MSB set"))
        );
        // Minimal encodings at the boundaries still decode (126 and 65536 bytes).
        let mut server = WsCodec::new(Role::Server, 1 << 20);
        for len in [126usize, 65_536] {
            let mut wire = BytesMut::new();
            server.encode(&Message::Binary(vec![7u8; len].into()), &mut wire);
            assert!(
                matches!(client.decode(&mut wire), Ok(Some(Message::Binary(b))) if b.len() == len)
            );
        }
    }

    #[test]
    fn reserved_close_codes_are_rejected() {
        let mut client = WsCodec::new(Role::Client, 1024);
        for code in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65_535] {
            let [hi, lo] = code.to_be_bytes();
            let mut buf = BytesMut::from(&[0x88, 0x02, hi, lo][..]);
            assert_eq!(
                client.decode(&mut buf),
                Err(Error::Protocol("invalid close status code")),
                "code {code}"
            );
        }
        for code in [1000u16, 1001, 1002, 1003, 1007, 1011, 1014, 3000, 4999] {
            let [hi, lo] = code.to_be_bytes();
            let mut buf = BytesMut::from(&[0x88, 0x02, hi, lo][..]);
            assert_eq!(
                client.decode(&mut buf).unwrap(),
                Some(Message::Close(Some((code, Bytes::new())))),
                "code {code}"
            );
        }
    }

    /// Whatever the encoder emits for a Close, its own decoder accepts.
    #[test]
    fn outbound_close_codes_are_validated() {
        for code in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65_535] {
            assert_eq!(
                Message::close(code, Bytes::new()),
                Err(Error::Protocol("invalid close status code")),
                "code {code}"
            );
            for role in [Role::Client, Role::Server] {
                let mut tx = WsCodec::new(role, 1024);
                let mut rx = WsCodec::new(
                    if role == Role::Client {
                        Role::Server
                    } else {
                        Role::Client
                    },
                    1024,
                );
                let mut wire = BytesMut::new();
                tx.encode(
                    &Message::Close(Some((code, Bytes::from_static(b"why")))),
                    &mut wire,
                );
                assert_eq!(
                    rx.decode(&mut wire).unwrap(),
                    Some(Message::Close(None)),
                    "code {code} must not reach the wire"
                );
            }
        }
        for code in [1000u16, 1003, 1007, 1014, 3000, 4999] {
            let msg = Message::close(code, "bye").unwrap();
            let mut tx = WsCodec::new(Role::Server, 1024);
            let mut rx = WsCodec::new(Role::Client, 1024);
            let mut wire = BytesMut::new();
            tx.encode(&msg, &mut wire);
            assert_eq!(rx.decode(&mut wire).unwrap(), Some(msg), "code {code}");
        }
        // A non-UTF-8 reason is refused up front and dropped by the encoder.
        assert_eq!(
            Message::close(CLOSE_NORMAL, Bytes::from_static(&[0xFF, 0xFE])),
            Err(Error::Protocol("invalid UTF-8 close reason"))
        );
        let mut tx = WsCodec::new(Role::Server, 1024);
        let mut rx = WsCodec::new(Role::Client, 1024);
        let mut wire = BytesMut::new();
        tx.encode(
            &Message::Close(Some((CLOSE_NORMAL, Bytes::from_static(&[b'o', 0xFF])))),
            &mut wire,
        );
        assert_eq!(
            rx.decode(&mut wire).unwrap(),
            Some(Message::Close(Some((CLOSE_NORMAL, Bytes::new()))))
        );
    }

    #[test]
    fn close_reason_is_truncated_on_a_char_boundary() {
        // 122 ASCII bytes + a 4-byte emoji: a byte cut at 123 would split the emoji.
        let reason = format!("{}{}", "a".repeat(122), "\u{1F600}");
        let mut server = WsCodec::new(Role::Server, 1024);
        let mut client = WsCodec::new(Role::Client, 1024);
        let mut wire = BytesMut::new();
        server.encode(
            &Message::Close(Some((CLOSE_NORMAL, Bytes::from(reason)))),
            &mut wire,
        );
        let Some(Message::Close(Some((code, got)))) = client.decode(&mut wire).unwrap() else {
            panic!("expected a close frame");
        };
        assert_eq!(code, CLOSE_NORMAL);
        assert_eq!(&got[..], "a".repeat(122).as_bytes(), "emoji dropped whole");
        // Multi-byte characters straddling the limit.
        let text = "é".repeat(100); // 200 bytes, 2 per char
        let cut = floor_char_boundary(text.as_bytes(), 123);
        assert_eq!(cut, 122);
        assert!(text.is_char_boundary(cut));
        assert_eq!(floor_char_boundary(b"short", 123), 5);
    }

    #[test]
    fn masking_keys_come_from_os_randomness() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        fill_random(&mut a);
        fill_random(&mut b);
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 64]);
        // Consecutive frames use different keys (no fixed or counter-like key).
        let mut client = WsCodec::new(Role::Client, 1024);
        let keys: Vec<[u8; 4]> = (0..64).map(|_| client.next_mask()).collect();
        let distinct: std::collections::HashSet<_> = keys.iter().collect();
        assert!(
            distinct.len() > 60,
            "{} distinct keys of 64",
            distinct.len()
        );
    }

    #[test]
    fn mask_offsets() {
        let key = [1, 2, 3, 4];
        let mut whole: Vec<u8> = (0..37).collect();
        let original = whole.clone();
        apply_mask(&mut whole, key, 0);
        let mut split = original.clone();
        let (a, b) = split.split_at_mut(11);
        apply_mask(a, key, 0);
        apply_mask(b, key, 11);
        assert_eq!(whole, split);
        let naive: Vec<u8> = original
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % 4])
            .collect();
        assert_eq!(whole, naive);
    }
}
