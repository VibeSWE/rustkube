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

/// Largest control-frame payload (RFC 6455 §5.5).
const MAX_CONTROL_PAYLOAD: usize = 125;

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

/// Incremental WebSocket codec for one connection end.
#[derive(Debug)]
pub struct WsCodec {
    role: Role,
    max_message: usize,
    fragment: Option<(u8, BytesMut)>,
    rng: u64,
}

impl WsCodec {
    /// Codec for `role`; data messages above `max_message` bytes are rejected.
    pub fn new(role: Role, max_message: usize) -> Self {
        Self {
            role,
            max_message,
            fragment: None,
            rng: random_seed(),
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
            let len = header.len as usize;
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
    pub fn encode(&mut self, msg: &Message, dst: &mut BytesMut) {
        match msg {
            Message::Text(b) => self.encode_frame(opcode::TEXT, &[b], dst),
            Message::Binary(b) => self.encode_frame(opcode::BINARY, &[b], dst),
            Message::Ping(b) => {
                self.encode_frame(opcode::PING, &[&b[..b.len().min(MAX_CONTROL_PAYLOAD)]], dst)
            }
            Message::Pong(b) => {
                self.encode_frame(opcode::PONG, &[&b[..b.len().min(MAX_CONTROL_PAYLOAD)]], dst)
            }
            Message::Close(None) => self.encode_frame(opcode::CLOSE, &[], dst),
            Message::Close(Some((code, reason))) => {
                let reason = &reason[..reason.len().min(MAX_CONTROL_PAYLOAD - 2)];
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
            dst.put_u8(mask_bit | len as u8);
        } else if len <= 0xFFFF {
            dst.put_u8(mask_bit | 126);
            dst.put_u16(len as u16);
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
                apply_mask(&mut dst[start..], key, offset);
                offset += part.len();
            }
        } else {
            for part in parts {
                dst.put_slice(part);
            }
        }
    }

    fn next_mask(&mut self) -> [u8; 4] {
        // xorshift64*: masking keys only need to be unpredictable to page scripts and
        // proxies, not cryptographically strong (RFC 6455 §10.3).
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        let v = self.rng.wrapping_mul(0x2545_F491_4F6C_DD1D);
        ((v >> 32) as u32).to_be_bytes()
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
    let (len, ext) = match b1 & 0x7F {
        126 => match rest {
            [a, b, ..] => (u64::from(u16::from_be_bytes([*a, *b])), 2),
            _ => return Ok(None),
        },
        127 => match rest.first_chunk::<8>() {
            Some(bytes) => (u64::from_be_bytes(*bytes), 8),
            None => return Ok(None),
        },
        n => (u64::from(n), 0),
    };
    let masked = b1 & 0x80 != 0;
    let mut header_len = 2 + ext;
    let mask = if masked {
        let Some(key) = src.get(header_len..header_len + 4) else {
            return Ok(None);
        };
        header_len += 4;
        Some([key[0], key[1], key[2], key[3]])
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
            core::str::from_utf8(&payload)
                .map_err(|_| Error::Protocol("invalid UTF-8 close reason"))?;
            Ok(Message::Close(Some((code, payload))))
        }
    }
}

/// XOR `buf` with the 4-byte masking `key`, where `buf[0]` is payload byte `offset`.
/// Works a `u64` at a time (safe SWAR; no `unsafe`).
pub(crate) fn apply_mask(buf: &mut [u8], key: [u8; 4], offset: usize) {
    let k: [u8; 4] = core::array::from_fn(|i| key[(offset + i) & 3]);
    let wide = u64::from_ne_bytes([k[0], k[1], k[2], k[3], k[0], k[1], k[2], k[3]]);
    let mut chunks = buf.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let mut word = [0u8; 8];
        word.copy_from_slice(chunk);
        chunk.copy_from_slice(&(u64::from_ne_bytes(word) ^ wide).to_ne_bytes());
    }
    for (i, byte) in chunks.into_remainder().iter_mut().enumerate() {
        *byte ^= k[i & 3];
    }
}

/// A per-process random seed without an RNG dependency: `RandomState` keys are drawn from
/// the OS on first use and perturbed per instance.
pub(crate) fn random_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(0x6b38_2d73_7472_6561);
    hasher.finish() | 1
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
                .map(|i| (i * 31 % 251) as u8)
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
