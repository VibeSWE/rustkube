//! SPDY/3.1 frame layer (draft-mbelshe-httpbis-spdy-00 §2.2–2.6 + SPDY/3.1 session flow control).
//!
//! Sans-I/O: [`decode`] pulls one complete frame off a `BytesMut` (returning `None` until
//! enough bytes have arrived) and the `encode_*` functions append frames to an output
//! buffer. Header blocks are carried *compressed*; the session owns the zlib contexts
//! because they span every header-bearing frame of the connection in wire order.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::{Error, Result};

/// SPDY protocol version carried in every control frame.
pub const VERSION: u16 = 3;
/// Size of both control and data frame headers.
pub const FRAME_HEADER_LEN: usize = 8;
/// Largest length expressible in the 24-bit length field.
pub const MAX_FRAME_LEN: usize = 0x00FF_FFFF;
/// Largest stream id (31 bits).
pub const MAX_STREAM_ID: u32 = 0x7FFF_FFFF;
/// SPDY/3 default initial stream window and SPDY/3.1 session window (64 KiB).
pub const DEFAULT_WINDOW: u32 = 65_536;

/// `FLAG_FIN` on control and data frames: the sender half-closes the stream.
pub const FLAG_FIN: u8 = 0x01;
/// `FLAG_UNIDIRECTIONAL` on `SYN_STREAM`: the recipient must not send on the stream.
pub const FLAG_UNIDIRECTIONAL: u8 = 0x02;
/// `FLAG_SETTINGS_CLEAR_SETTINGS` on `SETTINGS`.
pub const FLAG_SETTINGS_CLEAR: u8 = 0x01;

/// `SETTINGS` id: initial per-stream window size.
pub const SETTINGS_INITIAL_WINDOW_SIZE: u32 = 7;
/// `SETTINGS` id: maximum concurrent streams.
pub const SETTINGS_MAX_CONCURRENT_STREAMS: u32 = 4;

/// Control frame types.
pub mod kind {
    /// `SYN_STREAM`
    pub const SYN_STREAM: u16 = 1;
    /// `SYN_REPLY`
    pub const SYN_REPLY: u16 = 2;
    /// `RST_STREAM`
    pub const RST_STREAM: u16 = 3;
    /// `SETTINGS`
    pub const SETTINGS: u16 = 4;
    /// `PING`
    pub const PING: u16 = 6;
    /// `GOAWAY`
    pub const GOAWAY: u16 = 7;
    /// `HEADERS`
    pub const HEADERS: u16 = 8;
    /// `WINDOW_UPDATE`
    pub const WINDOW_UPDATE: u16 = 9;
}

/// `RST_STREAM` status codes.
pub mod rst {
    /// `PROTOCOL_ERROR`
    pub const PROTOCOL_ERROR: u32 = 1;
    /// `INVALID_STREAM`
    pub const INVALID_STREAM: u32 = 2;
    /// `REFUSED_STREAM`
    pub const REFUSED_STREAM: u32 = 3;
    /// `UNSUPPORTED_VERSION`
    pub const UNSUPPORTED_VERSION: u32 = 4;
    /// `CANCEL`
    pub const CANCEL: u32 = 5;
    /// `INTERNAL_ERROR`
    pub const INTERNAL_ERROR: u32 = 6;
    /// `FLOW_CONTROL_ERROR`
    pub const FLOW_CONTROL_ERROR: u32 = 7;
    /// `STREAM_IN_USE`
    pub const STREAM_IN_USE: u32 = 8;
    /// `STREAM_ALREADY_CLOSED`
    pub const STREAM_ALREADY_CLOSED: u32 = 9;
    /// `FRAME_TOO_LARGE`
    pub const FRAME_TOO_LARGE: u32 = 11;
}

/// `GOAWAY` status codes.
pub mod goaway {
    /// `OK`
    pub const OK: u32 = 0;
    /// `PROTOCOL_ERROR`
    pub const PROTOCOL_ERROR: u32 = 1;
    /// `INTERNAL_ERROR`
    pub const INTERNAL_ERROR: u32 = 2;
}

/// One `SETTINGS` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    /// Entry flags (`FLAG_SETTINGS_PERSIST_VALUE` = 1, `FLAG_SETTINGS_PERSISTED` = 2).
    pub flags: u8,
    /// 24-bit setting id.
    pub id: u32,
    /// Value.
    pub value: u32,
}

/// A decoded SPDY/3.1 frame. Header blocks are still zlib-compressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// `SYN_STREAM`
    SynStream {
        /// Flags (`FLAG_FIN`, `FLAG_UNIDIRECTIONAL`).
        flags: u8,
        /// New stream id.
        stream_id: u32,
        /// Associated-to stream id (server push; 0 otherwise).
        associated_to: u32,
        /// 3-bit priority (0 = highest).
        priority: u8,
        /// Credential slot.
        slot: u8,
        /// Compressed header block.
        header_block: Bytes,
    },
    /// `SYN_REPLY`
    SynReply {
        /// Flags (`FLAG_FIN`).
        flags: u8,
        /// Stream id.
        stream_id: u32,
        /// Compressed header block.
        header_block: Bytes,
    },
    /// `RST_STREAM`
    RstStream {
        /// Stream id.
        stream_id: u32,
        /// Status code (see [`rst`]).
        status: u32,
    },
    /// `SETTINGS`
    Settings {
        /// Flags (`FLAG_SETTINGS_CLEAR`).
        flags: u8,
        /// Entries.
        entries: Vec<Setting>,
    },
    /// `PING`
    Ping {
        /// Opaque id; odd ids are client-initiated.
        id: u32,
    },
    /// `GOAWAY`
    GoAway {
        /// Last stream id the sender processed.
        last_good_stream_id: u32,
        /// Status (see [`goaway`]).
        status: u32,
    },
    /// `HEADERS`
    Headers {
        /// Flags (`FLAG_FIN`).
        flags: u8,
        /// Stream id.
        stream_id: u32,
        /// Compressed header block.
        header_block: Bytes,
    },
    /// `WINDOW_UPDATE` (stream id 0 = SPDY/3.1 session window).
    WindowUpdate {
        /// Stream id, or 0 for the session.
        stream_id: u32,
        /// 31-bit window delta.
        delta: u32,
    },
    /// `DATA`
    Data {
        /// Flags (`FLAG_FIN`).
        flags: u8,
        /// Stream id.
        stream_id: u32,
        /// Payload.
        data: Bytes,
    },
    /// A control frame type this implementation does not know; the spec requires
    /// receivers to ignore it.
    Unknown {
        /// Control frame type.
        kind: u16,
    },
}

/// Decode one frame from `buf`.
///
/// Returns `Ok(None)` when `buf` does not yet hold a complete frame; on success the frame's
/// bytes are removed from `buf`. Payloads above `max_len` are rejected *before* they are
/// buffered, which is what bounds per-connection read memory.
pub fn decode(buf: &mut BytesMut, max_len: usize) -> Result<Option<Frame>> {
    let Some(needed) = frame_len(buf, max_len)? else {
        return Ok(None);
    };
    if buf.len() < needed {
        buf.reserve(needed - buf.len());
        return Ok(None);
    }
    let mut frame = buf.split_to(needed);
    let word = frame.get_u32();
    let flags_len = frame.get_u32();
    let flags = (flags_len >> 24) as u8;
    let len = (flags_len & 0x00FF_FFFF) as usize;
    if word & 0x8000_0000 == 0 {
        let stream_id = word & MAX_STREAM_ID;
        if stream_id == 0 {
            return Err(Error::Protocol("DATA frame on stream 0"));
        }
        return Ok(Some(Frame::Data {
            flags,
            stream_id,
            data: frame.freeze(),
        }));
    }
    let version = ((word >> 16) & 0x7FFF) as u16;
    let kind = (word & 0xFFFF) as u16;
    if version != VERSION {
        return Err(Error::Protocol("unsupported SPDY version"));
    }
    Ok(Some(decode_control_frame(kind, flags, len, &mut frame)?))
}

fn decode_control_frame(kind: u16, flags: u8, len: usize, frame: &mut BytesMut) -> Result<Frame> {
    let need = |min: usize| {
        if len < min {
            Err(Error::Protocol("control frame too short"))
        } else {
            Ok(())
        }
    };
    let decoded = match kind {
        kind::SYN_STREAM => {
            need(10)?;
            let stream_id = frame.get_u32() & MAX_STREAM_ID;
            let associated_to = frame.get_u32() & MAX_STREAM_ID;
            let priority = frame.get_u8() >> 5;
            let slot = frame.get_u8();
            nonzero(stream_id)?;
            Frame::SynStream {
                flags,
                stream_id,
                associated_to,
                priority,
                slot,
                header_block: frame.split().freeze(),
            }
        }
        kind::SYN_REPLY | kind::HEADERS => {
            need(4)?;
            let stream_id = frame.get_u32() & MAX_STREAM_ID;
            nonzero(stream_id)?;
            let header_block = frame.split().freeze();
            if kind == kind::SYN_REPLY {
                Frame::SynReply {
                    flags,
                    stream_id,
                    header_block,
                }
            } else {
                Frame::Headers {
                    flags,
                    stream_id,
                    header_block,
                }
            }
        }
        kind::RST_STREAM => {
            exact(len, 8)?;
            let stream_id = frame.get_u32() & MAX_STREAM_ID;
            let status = frame.get_u32();
            nonzero(stream_id)?;
            if status == 0 {
                return Err(Error::Protocol("RST_STREAM with status 0"));
            }
            Frame::RstStream { stream_id, status }
        }
        kind::SETTINGS => {
            need(4)?;
            let count = frame.get_u32() as usize;
            if count.checked_mul(8) != Some(len - 4) {
                return Err(Error::Protocol("SETTINGS length mismatch"));
            }
            let entries = (0..count)
                .map(|_| {
                    let flag_id = frame.get_u32();
                    Setting {
                        flags: (flag_id >> 24) as u8,
                        id: flag_id & 0x00FF_FFFF,
                        value: frame.get_u32(),
                    }
                })
                .collect();
            Frame::Settings { flags, entries }
        }
        kind::PING => {
            exact(len, 4)?;
            Frame::Ping {
                id: frame.get_u32(),
            }
        }
        kind::GOAWAY => {
            exact(len, 8)?;
            Frame::GoAway {
                last_good_stream_id: frame.get_u32() & MAX_STREAM_ID,
                status: frame.get_u32(),
            }
        }
        kind::WINDOW_UPDATE => {
            exact(len, 8)?;
            let stream_id = frame.get_u32() & MAX_STREAM_ID;
            let delta = frame.get_u32() & 0x7FFF_FFFF;
            if delta == 0 {
                return Err(Error::Protocol("WINDOW_UPDATE with zero delta"));
            }
            Frame::WindowUpdate { stream_id, delta }
        }
        other => Frame::Unknown { kind: other },
    };
    Ok(decoded)
}

/// Total length (header + payload) of the frame at the front of `buf`, once its header has
/// arrived.
fn frame_len(buf: &[u8], max_len: usize) -> Result<Option<usize>> {
    let Some(&[_, _, _, _, _, b5, b6, b7]) = buf.first_chunk::<FRAME_HEADER_LEN>() else {
        return Ok(None);
    };
    let len = (usize::from(b5) << 16) | (usize::from(b6) << 8) | usize::from(b7);
    if len > max_len {
        return Err(Error::FrameTooLarge { len, max: max_len });
    }
    Ok(Some(FRAME_HEADER_LEN + len))
}

fn nonzero(stream_id: u32) -> Result<()> {
    if stream_id == 0 {
        Err(Error::Protocol("stream id 0"))
    } else {
        Ok(())
    }
}

fn exact(len: usize, want: usize) -> Result<()> {
    if len == want {
        Ok(())
    } else {
        Err(Error::Protocol("control frame has wrong length"))
    }
}

fn put_control_header(dst: &mut BytesMut, kind: u16, flags: u8, len: usize) {
    debug_assert!(len <= MAX_FRAME_LEN);
    let len_u32 = u32::try_from(len).unwrap_or(0x00FF_FFFF) & 0x00FF_FFFF;
    dst.put_u32(0x8000_0000 | (u32::from(VERSION) << 16) | u32::from(kind));
    dst.put_u32((u32::from(flags) << 24) | len_u32);
}

/// Append a `DATA` frame header; the caller appends exactly `len` payload bytes.
pub fn encode_data_header(dst: &mut BytesMut, stream_id: u32, flags: u8, len: usize) {
    debug_assert!(len <= MAX_FRAME_LEN && stream_id != 0);
    let len_u32 = u32::try_from(len).unwrap_or(0x00FF_FFFF) & 0x00FF_FFFF;
    dst.put_u32(stream_id & MAX_STREAM_ID);
    dst.put_u32((u32::from(flags) << 24) | len_u32);
}

/// Append a complete `DATA` frame.
pub fn encode_data(dst: &mut BytesMut, stream_id: u32, flags: u8, data: &[u8]) {
    dst.reserve(FRAME_HEADER_LEN + data.len());
    encode_data_header(dst, stream_id, flags, data.len());
    dst.put_slice(data);
}

/// Append a `SYN_STREAM` frame carrying an already-compressed header block.
pub fn encode_syn_stream(
    dst: &mut BytesMut,
    flags: u8,
    stream_id: u32,
    priority: u8,
    header_block: &[u8],
) {
    put_control_header(dst, kind::SYN_STREAM, flags, 10 + header_block.len());
    dst.put_u32(stream_id & MAX_STREAM_ID);
    dst.put_u32(0);
    dst.put_u8((priority & 0x07) << 5);
    dst.put_u8(0);
    dst.put_slice(header_block);
}

/// Append a `SYN_REPLY` (`kind::SYN_REPLY`) or `HEADERS` (`kind::HEADERS`) frame.
pub fn encode_reply_or_headers(
    dst: &mut BytesMut,
    kind: u16,
    flags: u8,
    stream_id: u32,
    header_block: &[u8],
) {
    debug_assert!(kind == kind::SYN_REPLY || kind == kind::HEADERS);
    put_control_header(dst, kind, flags, 4 + header_block.len());
    dst.put_u32(stream_id & MAX_STREAM_ID);
    dst.put_slice(header_block);
}

/// Append a `RST_STREAM` frame.
pub fn encode_rst_stream(dst: &mut BytesMut, stream_id: u32, status: u32) {
    put_control_header(dst, kind::RST_STREAM, 0, 8);
    dst.put_u32(stream_id & MAX_STREAM_ID);
    dst.put_u32(status);
}

/// Append a `SETTINGS` frame.
pub fn encode_settings(dst: &mut BytesMut, flags: u8, entries: &[Setting]) {
    put_control_header(dst, kind::SETTINGS, flags, 4 + 8 * entries.len());
    dst.put_u32(u32::try_from(entries.len()).unwrap_or(u32::MAX));
    for entry in entries {
        dst.put_u32((u32::from(entry.flags) << 24) | (entry.id & 0x00FF_FFFF));
        dst.put_u32(entry.value);
    }
}

/// Append a `PING` frame.
pub fn encode_ping(dst: &mut BytesMut, id: u32) {
    put_control_header(dst, kind::PING, 0, 4);
    dst.put_u32(id);
}

/// Append a `GOAWAY` frame.
pub fn encode_goaway(dst: &mut BytesMut, last_good_stream_id: u32, status: u32) {
    put_control_header(dst, kind::GOAWAY, 0, 8);
    dst.put_u32(last_good_stream_id & MAX_STREAM_ID);
    dst.put_u32(status);
}

/// Append a `WINDOW_UPDATE` frame (stream id 0 updates the session window).
pub fn encode_window_update(dst: &mut BytesMut, stream_id: u32, delta: u32) {
    put_control_header(dst, kind::WINDOW_UPDATE, 0, 8);
    dst.put_u32(stream_id & MAX_STREAM_ID);
    dst.put_u32(delta & 0x7FFF_FFFF);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(encode: impl FnOnce(&mut BytesMut)) -> Frame {
        let mut buf = BytesMut::new();
        encode(&mut buf);
        let total = buf.len();
        // Feed byte-by-byte to exercise the incremental path.
        let mut partial = BytesMut::new();
        for (i, byte) in buf.iter().enumerate() {
            partial.put_u8(*byte);
            let decoded = decode(&mut partial, MAX_FRAME_LEN).unwrap();
            if i + 1 < total {
                assert!(decoded.is_none());
            } else {
                assert!(partial.is_empty());
                return decoded.unwrap();
            }
        }
        panic!("frame buffer must not be empty");
    }

    #[test]
    fn control_frames_round_trip() {
        assert_eq!(
            round_trip(|b| encode_syn_stream(b, FLAG_FIN, 5, 3, b"hdr")),
            Frame::SynStream {
                flags: FLAG_FIN,
                stream_id: 5,
                associated_to: 0,
                priority: 3,
                slot: 0,
                header_block: Bytes::from_static(b"hdr")
            }
        );
        assert_eq!(
            round_trip(|b| encode_reply_or_headers(b, kind::SYN_REPLY, 0, 2, b"x")),
            Frame::SynReply {
                flags: 0,
                stream_id: 2,
                header_block: Bytes::from_static(b"x")
            }
        );
        assert_eq!(
            round_trip(|b| encode_reply_or_headers(b, kind::HEADERS, FLAG_FIN, 2, b"")),
            Frame::Headers {
                flags: FLAG_FIN,
                stream_id: 2,
                header_block: Bytes::new()
            }
        );
        assert_eq!(
            round_trip(|b| encode_rst_stream(b, 7, rst::CANCEL)),
            Frame::RstStream {
                stream_id: 7,
                status: rst::CANCEL
            }
        );
        let entries = vec![Setting {
            flags: 1,
            id: SETTINGS_INITIAL_WINDOW_SIZE,
            value: 1 << 20,
        }];
        assert_eq!(
            round_trip(|b| encode_settings(b, 0, &entries)),
            Frame::Settings {
                flags: 0,
                entries: entries.clone()
            }
        );
        assert_eq!(round_trip(|b| encode_ping(b, 9)), Frame::Ping { id: 9 });
        assert_eq!(
            round_trip(|b| encode_goaway(b, 11, goaway::OK)),
            Frame::GoAway {
                last_good_stream_id: 11,
                status: 0
            }
        );
        assert_eq!(
            round_trip(|b| encode_window_update(b, 0, 4096)),
            Frame::WindowUpdate {
                stream_id: 0,
                delta: 4096
            }
        );
        assert_eq!(
            round_trip(|b| encode_data(b, 3, FLAG_FIN, b"payload")),
            Frame::Data {
                flags: FLAG_FIN,
                stream_id: 3,
                data: Bytes::from_static(b"payload")
            }
        );
    }

    #[test]
    fn golden_bytes_match_spec_layout() {
        let mut buf = BytesMut::new();
        encode_ping(&mut buf, 1);
        assert_eq!(
            &buf[..],
            &[0x80, 0x03, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0, 0, 0, 1]
        );
        buf.clear();
        encode_data(&mut buf, 1, FLAG_FIN, b"ab");
        assert_eq!(&buf[..], &[0, 0, 0, 1, 0x01, 0, 0, 2, b'a', b'b']);
        buf.clear();
        encode_settings(
            &mut buf,
            0,
            &[Setting {
                flags: 0,
                id: 7,
                value: 0x10000,
            }],
        );
        assert_eq!(
            &buf[..],
            &[
                0x80, 3, 0, 4, 0, 0, 0, 12, 0, 0, 0, 1, 0, 0, 0, 7, 0, 1, 0, 0
            ]
        );
    }

    #[test]
    fn oversized_and_malformed_frames_are_rejected() {
        let mut buf = BytesMut::new();
        encode_data(&mut buf, 1, 0, &[0u8; 64]);
        assert_eq!(
            decode(&mut buf, 63),
            Err(Error::FrameTooLarge { len: 64, max: 63 })
        );

        let mut buf = BytesMut::from(&[0x80, 0x02, 0x00, 0x06, 0, 0, 0, 4, 0, 0, 0, 1][..]);
        assert!(matches!(
            decode(&mut buf, MAX_FRAME_LEN),
            Err(Error::Protocol(_))
        ));

        let mut buf = BytesMut::new();
        encode_rst_stream(&mut buf, 1, 0);
        assert!(matches!(
            decode(&mut buf, MAX_FRAME_LEN),
            Err(Error::Protocol(_))
        ));

        let mut buf = BytesMut::from(&[0x80, 0x03, 0x00, 0x0a, 0, 0, 0, 0][..]);
        assert_eq!(
            decode(&mut buf, MAX_FRAME_LEN),
            Ok(Some(Frame::Unknown { kind: 10 }))
        );
    }
}
