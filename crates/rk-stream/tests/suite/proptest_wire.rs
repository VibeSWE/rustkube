//! Deterministic property tests for every `rk-stream` wire parser that sees untrusted
//! bytes (`panic = "abort"`: a panic here is a remote crash of the API server).
//!
//! * **SPDY/3.1 frames** (`spdy::frame`): arbitrary bytes never panic and decode
//!   identically however they are split across reads; every valid frame round-trips;
//!   every structurally mutated control frame matches an independent spec oracle
//!   (`Err` for malformed lengths, zero ids/status/deltas and foreign versions).
//! * **SPDY header blocks** (`spdy::headers`): `Headers::insert` matches a spec model
//!   (empty/NUL/duplicate/empty-segment/count rules); valid sets round-trip through the
//!   raw block, the stored-deflate encoder and a real dictionary deflater; arbitrary
//!   compressed bytes never panic and never exceed the decompression cap; raw blocks
//!   match an independent acceptance oracle.
//! * **WebSocket** (`ws::frame`): arbitrary bytes never panic and are split-invariant;
//!   every message round-trips (with the documented control-frame truncation); single
//!   raw frames (RSV, opcodes, masking, non-minimal lengths, close codes, UTF-8) match a
//!   spec oracle; fragmented messages with interleaved control frames reassemble.
//! * **Handshake** (`ws::handshake`, `channel::negotiate`): base64 decodes back with an
//!   independent decoder, `Sec-WebSocket-Accept` is trim-invariant, and subprotocol
//!   negotiation over arbitrary header lists equals a first-match oracle. (The HTTP
//!   request/response exchange itself is parsed by `hyper` in `rk-apiserver`, not here.)
//! * **Channels** (`ws::channel`, `channel`, `spdy::portforward`): exec v1–v5 message
//!   sequences (data, resize JSON, status, v5 CLOSE) and v4 port-forward traffic match a
//!   direction/enablement model end to end through real WebSocket framing; arbitrary
//!   channel payloads never panic; resize JSON streams and `Status` payloads round-trip.
//!
//! Runs are deterministic (fixed RNG seed unless `PROPTEST_RNG_SEED` is set, no
//! regression files); `PROPTEST_CASES` scales every suite.

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

use bytes::{BufMut, Bytes, BytesMut};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::RngSeed;
use rk_stream::channel::status::{self, Outcome};
use rk_stream::channel::{
    CLOSE_CHANNEL, Channel, ChannelMsg, StreamOptions, StreamProtocol, TerminalSize, negotiate,
};
use rk_stream::spdy::frame::{self, Frame, MAX_FRAME_LEN, MAX_STREAM_ID, Setting, kind};
use rk_stream::spdy::headers::{HeaderDecoder, HeaderEncoder, Headers, MAX_HEADER_COUNT};
use rk_stream::spdy::portforward::{self, StreamKind};
use rk_stream::ws::channel::{ExecCodec, MAX_PORT_FORWARD_PORTS, PortForwardCodec, PortForwardMsg};
use rk_stream::ws::frame::{Message, WsCodec, floor_char_boundary, is_valid_close_code, opcode};
use rk_stream::ws::handshake::{
    PortForwardProtocol, WS_GUID, accept_key, base64, exec_offer, generate_key,
    negotiate_port_forward, sha1,
};
use rk_stream::{Error, Role};

/// Seed used when `PROPTEST_RNG_SEED` is not set.
const SEED: u64 = 0x5eed_0001_2026_1203;

/// Deterministic config; `div` scales `PROPTEST_CASES` down for heavier properties.
fn cfg(div: u32) -> ProptestConfig {
    let base = ProptestConfig::default();
    ProptestConfig {
        cases: (base.cases / div).max(1),
        failure_persistence: None,
        rng_seed: match base.rng_seed {
            RngSeed::Random => RngSeed::Fixed(SEED),
            fixed => fixed,
        },
        ..base
    }
}

fn bytes_vec(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..max)
}

/// Split `wire` at the (sorted, deduplicated) `cuts` into consecutive chunks.
fn chunks<'a>(wire: &'a [u8], cuts: &[Index]) -> Vec<&'a [u8]> {
    let mut points: Vec<usize> = cuts.iter().map(|i| i.index(wire.len() + 1)).collect();
    points.push(0);
    points.push(wire.len());
    points.sort_unstable();
    points.dedup();
    points.windows(2).map(|w| &wire[w[0]..w[1]]).collect()
}

fn peer(role: Role) -> Role {
    match role {
        Role::Client => Role::Server,
        Role::Server => Role::Client,
    }
}

// ============================================================================ SPDY frames

fn stream_id() -> impl Strategy<Value = u32> {
    prop_oneof![1u32..16, 1u32..=MAX_STREAM_ID, Just(MAX_STREAM_ID)]
}

fn arb_frame() -> impl Strategy<Value = Frame> {
    let block = || bytes_vec(48).prop_map(Bytes::from);
    let setting = (any::<u8>(), 0u32..=0x00FF_FFFF, any::<u32>())
        .prop_map(|(flags, id, value)| Setting { flags, id, value });
    prop_oneof![
        (any::<u8>(), stream_id(), 0u8..8, block()).prop_map(|(flags, stream_id, priority, b)| {
            Frame::SynStream {
                flags,
                stream_id,
                associated_to: 0,
                priority,
                slot: 0,
                header_block: b,
            }
        }),
        (any::<u8>(), stream_id(), block()).prop_map(|(flags, stream_id, header_block)| {
            Frame::SynReply {
                flags,
                stream_id,
                header_block,
            }
        }),
        (any::<u8>(), stream_id(), block()).prop_map(|(flags, stream_id, header_block)| {
            Frame::Headers {
                flags,
                stream_id,
                header_block,
            }
        }),
        (stream_id(), 1u32..=u32::MAX)
            .prop_map(|(stream_id, status)| Frame::RstStream { stream_id, status }),
        (any::<u8>(), prop::collection::vec(setting, 0..6))
            .prop_map(|(flags, entries)| Frame::Settings { flags, entries }),
        any::<u32>().prop_map(|id| Frame::Ping { id }),
        (0u32..=MAX_STREAM_ID, any::<u32>()).prop_map(|(last_good_stream_id, status)| {
            Frame::GoAway {
                last_good_stream_id,
                status,
            }
        }),
        (0u32..=MAX_STREAM_ID, 1u32..=0x7FFF_FFFF)
            .prop_map(|(stream_id, delta)| Frame::WindowUpdate { stream_id, delta }),
        (any::<u8>(), stream_id(), bytes_vec(64)).prop_map(|(flags, stream_id, data)| {
            Frame::Data {
                flags,
                stream_id,
                data: Bytes::from(data),
            }
        }),
    ]
}

fn encode_frame(f: &Frame, dst: &mut BytesMut) {
    match f {
        Frame::SynStream {
            flags,
            stream_id,
            priority,
            header_block,
            ..
        } => frame::encode_syn_stream(dst, *flags, *stream_id, *priority, header_block),
        Frame::SynReply {
            flags,
            stream_id,
            header_block,
        } => frame::encode_reply_or_headers(dst, kind::SYN_REPLY, *flags, *stream_id, header_block),
        Frame::Headers {
            flags,
            stream_id,
            header_block,
        } => frame::encode_reply_or_headers(dst, kind::HEADERS, *flags, *stream_id, header_block),
        Frame::RstStream { stream_id, status } => {
            frame::encode_rst_stream(dst, *stream_id, *status);
        }
        Frame::Settings { flags, entries } => frame::encode_settings(dst, *flags, entries),
        Frame::Ping { id } => frame::encode_ping(dst, *id),
        Frame::GoAway {
            last_good_stream_id,
            status,
        } => frame::encode_goaway(dst, *last_good_stream_id, *status),
        Frame::WindowUpdate { stream_id, delta } => {
            frame::encode_window_update(dst, *stream_id, *delta);
        }
        Frame::Data {
            flags,
            stream_id,
            data,
        } => frame::encode_data(dst, *stream_id, *flags, data),
        Frame::Unknown { .. } => unreachable!("not generated"),
    }
}

/// Decode everything decodable from one buffer, stopping at the first error.
/// Asserts the consumption invariant: a decoded frame removes exactly `8 + len` bytes.
fn spdy_decode_all(buf: &mut BytesMut, max_len: usize) -> Vec<Result<Frame, Error>> {
    let mut out = Vec::new();
    loop {
        let before = buf.len();
        let announced = buf
            .get(5..8)
            .map(|l| (usize::from(l[0]) << 16) | (usize::from(l[1]) << 8) | usize::from(l[2]));
        match frame::decode(buf, max_len) {
            Ok(Some(f)) => {
                assert_eq!(before - buf.len(), 8 + announced.unwrap(), "consumed {f:?}");
                out.push(Ok(f));
            }
            Ok(None) => {
                assert_eq!(buf.len(), before, "Ok(None) must not consume");
                assert!(announced.is_none_or(|len| before < 8 + len));
                return out;
            }
            Err(e) => {
                out.push(Err(e));
                return out;
            }
        }
    }
}

/// Same, but the bytes arrive in `parts` (one `decode` loop per read).
fn spdy_decode_chunked(parts: &[&[u8]], max_len: usize) -> Vec<Result<Frame, Error>> {
    let mut buf = BytesMut::new();
    let mut out = Vec::new();
    for part in parts {
        buf.put_slice(part);
        let got = spdy_decode_all(&mut buf, max_len);
        let failed = got.last().is_some_and(Result::is_err);
        out.extend(got);
        if failed {
            break;
        }
    }
    out
}

/// Invariants every successfully decoded frame satisfies (§2.2–2.6).
fn assert_frame_invariants(f: &Frame) {
    match f {
        Frame::SynStream {
            stream_id,
            associated_to,
            priority,
            ..
        } => {
            assert!(*stream_id != 0 && *stream_id <= MAX_STREAM_ID);
            assert!(*associated_to <= MAX_STREAM_ID && *priority < 8);
        }
        Frame::SynReply { stream_id, .. } | Frame::Headers { stream_id, .. } => {
            assert!(*stream_id != 0 && *stream_id <= MAX_STREAM_ID);
        }
        Frame::RstStream { stream_id, status } => {
            assert!(*stream_id != 0 && *stream_id <= MAX_STREAM_ID && *status != 0);
        }
        Frame::Settings { entries, .. } => {
            assert!(entries.iter().all(|e| e.id <= 0x00FF_FFFF));
        }
        Frame::GoAway {
            last_good_stream_id,
            ..
        } => assert!(*last_good_stream_id <= MAX_STREAM_ID),
        Frame::WindowUpdate { stream_id, delta } => {
            assert!(*stream_id <= MAX_STREAM_ID && *delta != 0 && *delta <= 0x7FFF_FFFF);
        }
        Frame::Data { stream_id, .. } => assert!(*stream_id != 0 && *stream_id <= MAX_STREAM_ID),
        Frame::Ping { .. } | Frame::Unknown { .. } => {}
    }
}

fn raw_control(version: u16, ty: u16, flags: u8, payload: &[u8]) -> BytesMut {
    let mut b = BytesMut::new();
    b.put_u32(0x8000_0000 | (u32::from(version & 0x7FFF) << 16) | u32::from(ty));
    b.put_u32((u32::from(flags) << 24) | payload.len() as u32);
    b.put_slice(payload);
    b
}

/// Independent SPDY/3.1 control-frame acceptance oracle (draft §2.6).
fn control_oracle(version: u16, ty: u16, flags: u8, p: &[u8]) -> Result<Frame, ()> {
    let word = |i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
    let sid = |i: usize| word(i) & 0x7FFF_FFFF;
    if version & 0x7FFF != 3 {
        return Err(());
    }
    Ok(match ty {
        1 => {
            if p.len() < 10 || sid(0) == 0 {
                return Err(());
            }
            Frame::SynStream {
                flags,
                stream_id: sid(0),
                associated_to: sid(4),
                priority: p[8] >> 5,
                slot: p[9],
                header_block: Bytes::copy_from_slice(&p[10..]),
            }
        }
        2 | 8 => {
            if p.len() < 4 || sid(0) == 0 {
                return Err(());
            }
            let header_block = Bytes::copy_from_slice(&p[4..]);
            if ty == 2 {
                Frame::SynReply {
                    flags,
                    stream_id: sid(0),
                    header_block,
                }
            } else {
                Frame::Headers {
                    flags,
                    stream_id: sid(0),
                    header_block,
                }
            }
        }
        3 => {
            if p.len() != 8 || sid(0) == 0 || word(4) == 0 {
                return Err(());
            }
            Frame::RstStream {
                stream_id: sid(0),
                status: word(4),
            }
        }
        4 => {
            if p.len() < 4 || u64::from(word(0)) * 8 != (p.len() - 4) as u64 {
                return Err(());
            }
            let entries = p[4..]
                .chunks_exact(8)
                .map(|e| Setting {
                    flags: e[0],
                    id: u32::from_be_bytes([0, e[1], e[2], e[3]]),
                    value: u32::from_be_bytes([e[4], e[5], e[6], e[7]]),
                })
                .collect();
            Frame::Settings { flags, entries }
        }
        6 => {
            if p.len() != 4 {
                return Err(());
            }
            Frame::Ping { id: word(0) }
        }
        7 => {
            if p.len() != 8 {
                return Err(());
            }
            Frame::GoAway {
                last_good_stream_id: sid(0),
                status: word(4),
            }
        }
        9 => {
            if p.len() != 8 || word(4) & 0x7FFF_FFFF == 0 {
                return Err(());
            }
            Frame::WindowUpdate {
                stream_id: sid(0),
                delta: word(4) & 0x7FFF_FFFF,
            }
        }
        other => Frame::Unknown { kind: other },
    })
}

/// Control payloads biased towards the interesting lengths of every frame type.
fn control_payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        bytes_vec(40),
        prop::sample::select(vec![0usize, 3, 4, 7, 8, 9, 10, 11, 12])
            .prop_flat_map(|n| prop::collection::vec(any::<u8>(), n..=n)),
        // SETTINGS-shaped: a count followed by 0–4 entries (count may lie).
        (0u32..6, prop::collection::vec(any::<[u8; 8]>(), 0..4)).prop_map(|(count, entries)| {
            let mut p = count.to_be_bytes().to_vec();
            entries.iter().for_each(|e| p.extend_from_slice(e));
            p
        }),
        // Zero stream id / status / delta.
        Just(vec![0u8; 8]),
        Just([0x80, 0, 0, 0, 0, 0, 0, 0].to_vec()),
    ]
}

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn spdy_arbitrary_bytes_never_panic_and_are_split_invariant(
        bytes in bytes_vec(600),
        max_len in prop_oneof![0usize..64, 0usize..2048, Just(MAX_FRAME_LEN)],
        cuts in prop::collection::vec(any::<Index>(), 0..8),
    ) {
        let whole = spdy_decode_all(&mut BytesMut::from(&bytes[..]), max_len);
        for f in whole.iter().flatten() {
            assert_frame_invariants(f);
        }
        prop_assert_eq!(spdy_decode_chunked(&chunks(&bytes, &cuts), max_len), whole);
    }

    #[test]
    fn spdy_valid_frames_round_trip_across_arbitrary_splits(
        frames in prop::collection::vec(arb_frame(), 1..6),
        cuts in prop::collection::vec(any::<Index>(), 0..10),
    ) {
        let mut wire = BytesMut::new();
        for f in &frames {
            encode_frame(f, &mut wire);
        }
        let wire = wire.freeze();
        let expect: Vec<Result<Frame, Error>> = frames.iter().cloned().map(Ok).collect();
        let mut buf = BytesMut::from(&wire[..]);
        prop_assert_eq!(&spdy_decode_all(&mut buf, MAX_FRAME_LEN), &expect);
        prop_assert!(buf.is_empty());
        prop_assert_eq!(&spdy_decode_chunked(&chunks(&wire, &cuts), MAX_FRAME_LEN), &expect);
    }

    #[test]
    fn spdy_control_frames_match_spec_oracle(
        version in prop_oneof![4 => Just(3u16), 1 => any::<u16>()],
        ty in prop_oneof![4 => 0u16..14, 1 => any::<u16>()],
        flags in any::<u8>(),
        payload in control_payload(),
    ) {
        let mut buf = raw_control(version, ty, flags, &payload);
        let got = frame::decode(&mut buf, MAX_FRAME_LEN);
        let want = control_oracle(version, ty, flags, &payload);
        match (got, want) {
            (Ok(Some(f)), Ok(w)) => {
                prop_assert_eq!(&f, &w);
                prop_assert!(buf.is_empty());
                assert_frame_invariants(&f);
            }
            (Err(Error::Protocol(_)), Err(())) => {}
            (got, want) => prop_assert!(false, "decode {got:?} but oracle {want:?}"),
        }
    }

    #[test]
    fn spdy_data_frames_reject_stream_zero_and_oversize(
        word in any::<u32>(),
        flags in any::<u8>(),
        data in bytes_vec(64),
        max_len in 0usize..80,
    ) {
        let stream_id = word & 0x7FFF_FFFF;
        let mut buf = BytesMut::new();
        buf.put_u32(stream_id);
        buf.put_u32((u32::from(flags) << 24) | data.len() as u32);
        buf.put_slice(&data);
        let got = frame::decode(&mut buf, max_len);
        if data.len() > max_len {
            prop_assert_eq!(got, Err(Error::FrameTooLarge { len: data.len(), max: max_len }));
        } else if stream_id == 0 {
            prop_assert!(matches!(got, Err(Error::Protocol(_))));
        } else {
            prop_assert_eq!(got, Ok(Some(Frame::Data { flags, stream_id, data: Bytes::from(data) })));
        }
    }

    #[test]
    fn spdy_announced_length_is_bounded_before_buffering(
        len in prop_oneof![0usize..32, 0usize..=MAX_FRAME_LEN, Just(MAX_FRAME_LEN)],
        max_len in prop_oneof![0usize..64, Just(MAX_FRAME_LEN), any::<usize>()],
        control in any::<bool>(),
    ) {
        // Only the 8-byte header has arrived.
        let mut buf = BytesMut::new();
        buf.put_u32(if control { 0x8003_0006 } else { 1 });
        buf.put_u32(len as u32);
        let got = frame::decode(&mut buf, max_len);
        if len > max_len {
            prop_assert_eq!(got, Err(Error::FrameTooLarge { len, max: max_len }));
        } else if len == 0 {
            // A complete empty frame: PING with len 0 is malformed, DATA is fine.
            prop_assert_eq!(got.is_ok(), !control);
        } else {
            prop_assert_eq!(got, Ok(None));
            prop_assert_eq!(buf.len(), 8);
        }
    }
}

// ============================================================================ SPDY headers

fn header_name() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => prop::sample::select(vec![
            "streamtype", "port", "requestid", "x-multi", "X-Multi", "Content-Type",
            "content-type", ":status", "ÉTAGE", "étage",
        ]).prop_map(str::to_owned),
        2 => "[a-zA-Z][a-zA-Z0-9-]{0,6}",
        1 => Just(String::new()),
        1 => "[a-z]{0,3}\\x00[a-z]{0,3}",
        1 => "\\PC{1,4}",
    ]
}

fn header_value() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => "[ -~]{0,12}",
        2 => Just(String::new()),
        1 => "[a-z]{0,3}\\x00[a-z]{0,3}",
        1 => "\\PC{0,6}",
    ]
}

/// Spec model of [`Headers::insert`] (SPDY/3 §2.6.10 + the empty-segment rule).
fn model_insert(model: &mut Vec<(String, String)>, name: &str, value: &str) -> bool {
    if name.is_empty() || name.contains('\0') || value.contains('\0') {
        return false;
    }
    let name = name.to_ascii_lowercase();
    match model.iter_mut().find(|(n, _)| *n == name) {
        Some((_, existing)) => {
            if existing.is_empty() || value.is_empty() {
                return false;
            }
            existing.push('\0');
            existing.push_str(value);
        }
        None => {
            if model.len() >= MAX_HEADER_COUNT {
                return false;
            }
            model.push((name, value.to_owned()));
        }
    }
    true
}

fn raw_block(pairs: &[(Vec<u8>, Vec<u8>)], count: u32) -> Vec<u8> {
    let mut raw = count.to_be_bytes().to_vec();
    for (n, v) in pairs {
        raw.extend_from_slice(&(n.len() as u32).to_be_bytes());
        raw.extend_from_slice(n);
        raw.extend_from_slice(&(v.len() as u32).to_be_bytes());
        raw.extend_from_slice(v);
    }
    raw
}

/// Independent acceptance oracle for an uncompressed name/value block.
fn block_oracle(pairs: &[(Vec<u8>, Vec<u8>)]) -> Option<Vec<(String, String)>> {
    if pairs.len() > MAX_HEADER_COUNT {
        return None;
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (n, v) in pairs {
        let n = std::str::from_utf8(n).ok()?;
        let v = std::str::from_utf8(v).ok()?;
        if n.is_empty() || n.contains('\0') {
            return None;
        }
        if v.contains('\0') && v.split('\0').any(str::is_empty) {
            return None;
        }
        let n = n.to_ascii_lowercase();
        if out.iter().any(|(m, _)| *m == n) {
            return None;
        }
        out.push((n, v.to_owned()));
    }
    Some(out)
}

fn header_set() -> impl Strategy<Value = Headers> {
    prop::collection::vec((header_name(), header_value()), 0..12).prop_map(|pairs| {
        let mut h = Headers::new();
        for (n, v) in pairs {
            drop(h.insert(&n, &v));
        }
        h
    })
}

/// SPDY/3 dictionary Adler-32 (spec constant, draft §2.6.10.1).
const SPDY_DICT_ID: u32 = 0xe3c6_a7c2;

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn headers_insert_matches_model_and_round_trips(
        pairs in prop::collection::vec((header_name(), header_value()), 0..24),
    ) {
        let mut headers = Headers::new();
        let mut model = Vec::new();
        for (n, v) in &pairs {
            let ok = headers.insert(n, v).is_ok();
            prop_assert_eq!(ok, model_insert(&mut model, n, v), "insert({:?}, {:?})", n, v);
        }
        let got: Vec<(String, String)> =
            headers.iter().map(|(n, v)| (n.to_owned(), v.to_owned())).collect();
        prop_assert_eq!(&got, &model);
        for (n, v) in &model {
            let upper = n.to_ascii_uppercase();
            prop_assert_eq!(headers.get_all(&upper).collect::<Vec<_>>(), v.split('\0').collect::<Vec<_>>());
        }
        let mut raw = BytesMut::new();
        headers.encode_block(&mut raw);
        prop_assert_eq!(Headers::decode_block(&raw), Ok(headers.clone()));
        // Merging into an empty set is the identity; merging a set into itself only
        // succeeds when no value is empty.
        let mut merged = Headers::new();
        prop_assert!(merged.merge(headers.clone()).is_ok());
        prop_assert_eq!(&merged, &headers);
        let mut twice = headers.clone();
        let res = twice.merge(headers.clone());
        prop_assert_eq!(res.is_ok(), headers.iter().all(|(_, v)| !v.is_empty()));
        if res.is_err() {
            prop_assert_eq!(&twice, &headers, "failed merge must not be partial");
        }
    }

    #[test]
    fn header_blocks_match_acceptance_oracle(
        pairs in prop::collection::vec(
            (prop_oneof![header_name().prop_map(String::into_bytes), bytes_vec(6)],
             prop_oneof![header_value().prop_map(String::into_bytes), bytes_vec(6)]),
            0..10,
        ),
        lie in prop_oneof![8 => Just(None), 1 => any::<u32>().prop_map(Some)],
        trailing in prop_oneof![8 => Just(Vec::new()), 1 => bytes_vec(5)],
    ) {
        let count = lie.unwrap_or(pairs.len() as u32);
        let mut raw = raw_block(&pairs, count);
        raw.extend_from_slice(&trailing);
        let got = Headers::decode_block(&raw);
        let want = if count as usize == pairs.len() && trailing.is_empty() {
            block_oracle(&pairs)
        } else {
            None
        };
        match (&got, &want) {
            (Ok(h), Some(w)) => {
                let h: Vec<(String, String)> =
                    h.iter().map(|(n, v)| (n.to_owned(), v.to_owned())).collect();
                prop_assert_eq!(&h, w);
            }
            (Err(Error::HeaderBlock(_)), None) => {}
            // A lying count/trailer can still describe a different valid block.
            (Ok(_), None) if lie.is_some() || !trailing.is_empty() => {}
            _ => prop_assert!(false, "decode {:?} vs oracle {:?}", got, want),
        }
    }

    #[test]
    fn arbitrary_raw_blocks_never_panic_and_reencode_stably(bytes in bytes_vec(256)) {
        if let Ok(h) = Headers::decode_block(&bytes) {
            let mut raw = BytesMut::new();
            h.encode_block(&mut raw);
            prop_assert_eq!(Headers::decode_block(&raw), Ok(h));
        }
    }

    #[test]
    fn stored_deflate_stream_round_trips_per_block_and_split(
        sets in prop::collection::vec(header_set(), 1..5),
        cuts in prop::collection::vec(any::<Index>(), 0..10),
    ) {
        let mut enc = HeaderEncoder::default();
        let mut dec = HeaderDecoder::new(1 << 20);
        let mut stream = Vec::new();
        let mut raw_all = Vec::new();
        for h in &sets {
            let mut wire = BytesMut::new();
            enc.encode(h, &mut wire);
            prop_assert_eq!(dec.decode(&wire), Ok(h.clone()));
            stream.extend_from_slice(&wire);
            let mut raw = BytesMut::new();
            h.encode_block(&mut raw);
            raw_all.extend_from_slice(&raw);
        }
        // The inflater is a stream: any re-chunking of the connection's bytes yields
        // the same decompressed output.
        let mut dec = HeaderDecoder::new(1 << 20);
        let mut out = Vec::new();
        for part in chunks(&stream, &cuts) {
            let mut piece = Vec::new();
            dec.decompress(part, &mut piece).unwrap();
            out.extend_from_slice(&piece);
        }
        prop_assert_eq!(out, raw_all);
    }

    #[test]
    fn real_dictionary_deflate_round_trips(
        sets in prop::collection::vec(header_set(), 1..5),
        level in 0u8..=10,
    ) {
        use miniz_oxide::deflate::core::{
            CompressorOxide, TDEFLFlush, TDEFLStatus, compress, create_comp_flags_from_zip_params,
        };
        let mut comp = CompressorOxide::new(create_comp_flags_from_zip_params(i32::from(level), -15, 0));
        let mut dec = HeaderDecoder::new(1 << 20);
        for (i, h) in sets.iter().enumerate() {
            let mut raw = BytesMut::new();
            h.encode_block(&mut raw);
            let mut out = vec![0u8; raw.len() * 2 + 1024];
            let (st, used, n) = compress(&mut comp, &raw, &mut out, TDEFLFlush::Sync);
            prop_assert_eq!((st, used), (TDEFLStatus::Okay, raw.len()));
            let mut wire = Vec::new();
            if i == 0 {
                wire.extend_from_slice(&[0x78, 0xF9]);
                wire.extend_from_slice(&SPDY_DICT_ID.to_be_bytes());
            }
            wire.extend_from_slice(&out[..n]);
            prop_assert_eq!(dec.decode(&wire), Ok(h.clone()));
        }
    }

    #[test]
    fn header_decoder_survives_arbitrary_compressed_bytes(
        prefix in prop_oneof![
            Just(Vec::new()),
            Just({ let mut p = vec![0x78, 0xF9]; p.extend_from_slice(&SPDY_DICT_ID.to_be_bytes()); p }),
            Just(vec![0x78, 0x9C]),
            bytes_vec(6),
        ],
        frames in prop::collection::vec(bytes_vec(96), 1..4),
        max_block in prop_oneof![0usize..64, Just(1usize << 16)],
    ) {
        let mut dec = HeaderDecoder::new(max_block);
        for (i, body) in frames.iter().enumerate() {
            let mut input = if i == 0 { prefix.clone() } else { Vec::new() };
            input.extend_from_slice(body);
            let mut out = Vec::new();
            let res = dec.decompress(&input, &mut out);
            prop_assert!(out.len() <= max_block, "cap exceeded: {} > {}", out.len(), max_block);
            if res.is_err() {
                break;
            }
            if let Ok(h) = Headers::decode_block(&out) {
                prop_assert!(h.len() <= MAX_HEADER_COUNT);
            }
        }
    }

    #[test]
    fn decompression_cap_fails_closed(value_len in 0usize..4096, max_block in 0usize..2048) {
        let h = Headers::new().with("v", &"x".repeat(value_len));
        let mut wire = BytesMut::new();
        HeaderEncoder::default().encode(&h, &mut wire);
        let raw_len = 4 + 8 + 1 + value_len;
        let got = HeaderDecoder::new(max_block).decode(&wire);
        if raw_len > max_block {
            prop_assert_eq!(got, Err(Error::HeaderBlock("decompressed header block too large")));
        } else {
            prop_assert_eq!(got, Ok(h));
        }
    }

    #[test]
    fn portforward_stream_headers_round_trip(
        port in any::<u16>(),
        request_id in prop_oneof!["[0-9]{1,6}", "\\PC{0,8}", "[a-z]{0,2}\\x00[a-z]{0,2}"],
        data in any::<bool>(),
    ) {
        let kind = if data { StreamKind::Data } else { StreamKind::Error };
        match portforward::stream_headers(kind, port, &request_id) {
            Ok(h) => {
                prop_assert!(!request_id.contains('\0'));
                prop_assert_eq!(h.get("streamType"), Some(kind.as_str()));
                prop_assert_eq!(h.get(portforward::PORT_HEADER).and_then(|p| p.parse::<u16>().ok()), Some(port));
                prop_assert_eq!(h.get(portforward::REQUEST_ID_HEADER), Some(request_id.as_str()));
                let mut wire = BytesMut::new();
                HeaderEncoder::default().encode(&h, &mut wire);
                prop_assert_eq!(HeaderDecoder::new(1 << 16).decode(&wire), Ok(h));
            }
            Err(e) => {
                prop_assert!(request_id.contains('\0'));
                prop_assert!(matches!(e, Error::HeaderBlock(_)));
            }
        }
    }
}

// ============================================================================ WebSocket

#[derive(Clone, Copy, Debug)]
enum LenForm {
    Minimal,
    Force16,
    Force64,
}

/// Hand-rolled RFC 6455 frame (independent of `WsCodec::encode_frame`).
fn raw_ws(
    fin: bool,
    rsv: u8,
    op: u8,
    mask: Option<[u8; 4]>,
    payload: &[u8],
    form: LenForm,
) -> Vec<u8> {
    let mut out = vec![(u8::from(fin) << 7) | ((rsv & 7) << 4) | (op & 0x0F)];
    let mbit = if mask.is_some() { 0x80 } else { 0 };
    let len = payload.len();
    match form {
        LenForm::Minimal if len < 126 => out.push(mbit | len as u8),
        LenForm::Minimal | LenForm::Force16 if len <= 0xFFFF => {
            out.push(mbit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(mbit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

/// Spec oracle for one complete raw frame fed to a fresh codec.
#[allow(clippy::too_many_arguments)]
fn ws_oracle(
    role: Role,
    max_message: usize,
    fin: bool,
    rsv: u8,
    op: u8,
    masked: bool,
    payload: &[u8],
    form: LenForm,
) -> Result<Option<Message>, ()> {
    let len = payload.len();
    let non_minimal = match form {
        LenForm::Minimal => false,
        LenForm::Force16 => len < 126,
        LenForm::Force64 => len <= 0xFFFF,
    };
    let control = op & 0x8 != 0;
    if rsv & 7 != 0
        || non_minimal
        || masked != (role == Role::Server)
        || (control && (!fin || len > 125))
        || (!control && len > max_message)
    {
        return Err(());
    }
    let b = Bytes::copy_from_slice(payload);
    match op & 0x0F {
        opcode::PING => Ok(Some(Message::Ping(b))),
        opcode::PONG => Ok(Some(Message::Pong(b))),
        opcode::CLOSE => match len {
            0 => Ok(Some(Message::Close(None))),
            1 => Err(()),
            _ => {
                let code = u16::from_be_bytes([payload[0], payload[1]]);
                if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
                    || std::str::from_utf8(&payload[2..]).is_err()
                {
                    return Err(());
                }
                Ok(Some(Message::Close(Some((code, b.slice(2..))))))
            }
        },
        opcode::TEXT if fin => std::str::from_utf8(payload)
            .ok()
            .map(|_| Some(Message::Text(b)))
            .ok_or(()),
        opcode::BINARY if fin => Ok(Some(Message::Binary(b))),
        opcode::TEXT | opcode::BINARY => Ok(None),
        _ => Err(()),
    }
}

fn arb_message() -> impl Strategy<Value = Message> {
    prop_oneof![
        "\\PC{0,40}".prop_map(|s| Message::Text(Bytes::from(s))),
        bytes_vec(300).prop_map(|b| Message::Binary(Bytes::from(b))),
        bytes_vec(160).prop_map(|b| Message::Ping(Bytes::from(b))),
        bytes_vec(160).prop_map(|b| Message::Pong(Bytes::from(b))),
        Just(Message::Close(None)),
        (
            any::<u16>(),
            prop_oneof!["\\PC{0,70}".prop_map(String::into_bytes), bytes_vec(20)]
        )
            .prop_map(|(c, r)| Message::Close(Some((c, Bytes::from(r))))),
        (prop_oneof![1000u16..=1003, 3000u16..=4999], "\\PC{0,70}")
            .prop_map(|(c, r)| Message::Close(Some((c, Bytes::from(r))))),
    ]
}

/// What the peer must decode for `msg` sent through [`WsCodec::encode`].
fn ws_expected(msg: &Message) -> Message {
    match msg {
        Message::Ping(b) => Message::Ping(b.slice(..b.len().min(125))),
        Message::Pong(b) => Message::Pong(b.slice(..b.len().min(125))),
        Message::Close(Some((code, _))) if !is_valid_close_code(*code) => Message::Close(None),
        Message::Close(Some((code, reason))) => {
            let cut = &reason[..floor_char_boundary(reason, 123)];
            let reason = if std::str::from_utf8(cut).is_ok() {
                Bytes::copy_from_slice(cut)
            } else {
                Bytes::new()
            };
            Message::Close(Some((*code, reason)))
        }
        other => other.clone(),
    }
}

fn ws_decode_all(codec: &mut WsCodec, buf: &mut BytesMut) -> Vec<Result<Message, Error>> {
    let mut out = Vec::new();
    loop {
        let before = buf.len();
        match codec.decode(buf) {
            Ok(Some(m)) => {
                assert!(buf.len() < before, "a message must consume bytes");
                out.push(Ok(m));
            }
            Ok(None) => return out,
            Err(e) => {
                out.push(Err(e));
                return out;
            }
        }
    }
}

fn role() -> impl Strategy<Value = Role> {
    prop_oneof![Just(Role::Client), Just(Role::Server)]
}

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn ws_arbitrary_bytes_never_panic_and_are_split_invariant(
        role in role(),
        max_message in prop_oneof![0usize..16, 0usize..512, Just(1usize << 20)],
        bytes in bytes_vec(700),
        cuts in prop::collection::vec(any::<Index>(), 0..8),
    ) {
        let whole = ws_decode_all(&mut WsCodec::new(role, max_message), &mut BytesMut::from(&bytes[..]));
        let mut codec = WsCodec::new(role, max_message);
        let mut buf = BytesMut::new();
        let mut split = Vec::new();
        for part in chunks(&bytes, &cuts) {
            buf.put_slice(part);
            let got = ws_decode_all(&mut codec, &mut buf);
            let failed = got.last().is_some_and(Result::is_err);
            split.extend(got);
            if failed {
                break;
            }
        }
        prop_assert_eq!(split, whole);
    }

    #[test]
    fn ws_messages_round_trip_between_roles(
        sender in role(),
        msgs in prop::collection::vec(arb_message(), 1..8),
        cuts in prop::collection::vec(any::<Index>(), 0..8),
    ) {
        let mut tx = WsCodec::new(sender, 1 << 20);
        let mut wire = BytesMut::new();
        for m in &msgs {
            tx.encode(m, &mut wire);
        }
        let expected: Vec<Result<Message, Error>> = msgs.iter().map(|m| Ok(ws_expected(m))).collect();
        let mut rx = WsCodec::new(peer(sender), 1 << 20);
        let mut buf = BytesMut::new();
        let mut got = Vec::new();
        for part in chunks(&wire, &cuts) {
            buf.put_slice(part);
            got.extend(ws_decode_all(&mut rx, &mut buf));
        }
        prop_assert_eq!(got, expected);
        prop_assert!(buf.is_empty());
    }

    #[test]
    fn ws_single_frames_match_spec_oracle(
        role in role(),
        max_message in prop_oneof![0usize..8, Just(1usize << 20)],
        fin in prop_oneof![3 => Just(true), 1 => Just(false)],
        rsv in prop_oneof![6 => Just(0u8), 1 => 1u8..8],
        op in prop_oneof![
            4 => prop::sample::select(vec![0u8, 1, 2, 8, 9, 10]),
            1 => 0u8..16,
        ],
        masked in any::<bool>(),
        key in any::<[u8; 4]>(),
        payload in prop_oneof![
            bytes_vec(140),
            "\\PC{0,30}".prop_map(String::into_bytes),
            (prop_oneof![any::<u16>(), 1000u16..=1003, 3000u16..=4999], prop_oneof![
                "\\PC{0,20}".prop_map(String::into_bytes), bytes_vec(8),
            ]).prop_map(|(c, r)| { let mut p = c.to_be_bytes().to_vec(); p.extend(r); p }),
            Just(vec![0x03]),
        ],
        form in prop_oneof![4 => Just(LenForm::Minimal), 1 => Just(LenForm::Force16), 1 => Just(LenForm::Force64)],
    ) {
        let raw = raw_ws(fin, rsv, op, masked.then_some(key), &payload, form);
        let mut codec = WsCodec::new(role, max_message);
        let mut buf = BytesMut::from(&raw[..]);
        let got = codec.decode(&mut buf).ok();
        let want = ws_oracle(role, max_message, fin, rsv, op, masked, &payload, form).ok();
        prop_assert_eq!(got, want);
    }

    #[test]
    fn ws_fragmented_messages_reassemble_around_control_frames(
        role in role(),
        text in any::<bool>(),
        body in prop_oneof!["\\PC{0,60}".prop_map(String::into_bytes), bytes_vec(120)],
        cuts in prop::collection::vec(any::<Index>(), 0..5),
        pings in prop::collection::vec(bytes_vec(20), 0..5),
        max_message in prop_oneof![Just(1usize << 20), 0usize..128],
    ) {
        // Fragments travel towards `role`; they are masked iff `role` is the server.
        let key = [0x11, 0x22, 0x33, 0x44];
        let mask = (role == Role::Server).then_some(key);
        let mut parts = chunks(&body, &cuts);
        if parts.is_empty() {
            parts.push(&body[..]);
        }
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            let op = if i == 0 { if text { opcode::TEXT } else { opcode::BINARY } } else { opcode::CONTINUATION };
            wire.extend(raw_ws(i + 1 == parts.len(), 0, op, mask, part, LenForm::Minimal));
            if let Some(p) = pings.get(i).filter(|_| i + 1 < parts.len()) {
                wire.extend(raw_ws(true, 0, opcode::PING, mask, p, LenForm::Minimal));
                expected.push(Ok(Message::Ping(Bytes::copy_from_slice(p))));
            }
        }
        let whole = Bytes::copy_from_slice(&body);
        let complete = if body.len() > max_message {
            Err(())
        } else if !text {
            Ok(Message::Binary(whole))
        } else if std::str::from_utf8(&body).is_ok() {
            Ok(Message::Text(whole))
        } else {
            Err(())
        };
        let got: Vec<Result<Message, ()>> =
            ws_decode_all(&mut WsCodec::new(role, max_message), &mut BytesMut::from(&wire[..]))
                .into_iter()
                .map(|r| r.ok().ok_or(()))
                .collect();
        match complete {
            Ok(m) => {
                expected.push(Ok(m));
                prop_assert_eq!(got, expected);
            }
            Err(()) => {
                // Oversized or invalid UTF-8: the stream fails closed, after at most the
                // interleaved pings that preceded the failure point.
                prop_assert_eq!(got.last(), Some(&Err(())));
                prop_assert!(got[..got.len() - 1].iter().all(|r| matches!(r, Ok(Message::Ping(_)))));
            }
        }
    }

    #[test]
    fn close_messages_validate_codes_and_reasons(code in any::<u16>(), reason in prop_oneof![
        "\\PC{0,200}".prop_map(String::into_bytes), bytes_vec(10),
    ]) {
        let valid = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
        prop_assert_eq!(is_valid_close_code(code), valid);
        let utf8 = std::str::from_utf8(&reason).is_ok();
        match Message::close(code, reason) {
            Ok(m) => {
                prop_assert!(valid && utf8);
                // Encode → decode keeps the code; the reason is cut on a char boundary.
                let mut wire = BytesMut::new();
                WsCodec::new(Role::Server, 1024).encode(&m, &mut wire);
                let got = WsCodec::new(Role::Client, 1024).decode(&mut wire);
                prop_assert_eq!(got, Ok(Some(ws_expected(&m))));
            }
            Err(e) => {
                prop_assert!(!(valid && utf8));
                prop_assert!(matches!(e, Error::Protocol(_)));
            }
        }
    }

    #[test]
    fn floor_char_boundary_is_the_largest_boundary(
        bytes in prop_oneof!["\\PC{0,40}".prop_map(String::into_bytes), bytes_vec(40)],
        max in 0usize..48,
    ) {
        let cut = floor_char_boundary(&bytes, max);
        prop_assert!(cut <= bytes.len());
        if bytes.len() <= max {
            prop_assert_eq!(cut, bytes.len());
        } else {
            prop_assert!(cut <= max);
            if let Ok(s) = std::str::from_utf8(&bytes) {
                prop_assert!(s.is_char_boundary(cut));
                prop_assert!(((cut + 1)..=max).all(|i| !s.is_char_boundary(i)));
                prop_assert!(std::str::from_utf8(&bytes[..cut]).is_ok());
            }
        }
    }
}

// ============================================================================ handshake

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::new();
    let quads: Vec<&[u8]> = s.as_bytes().chunks(4).collect();
    for (qi, quad) in quads.iter().enumerate() {
        let mut n = 0u32;
        let mut pad = 0usize;
        for &c in *quad {
            let v = if c == b'=' {
                pad += 1;
                0
            } else if pad > 0 {
                return None;
            } else {
                ALPHABET.iter().position(|&a| a == c)? as u32
            };
            n = (n << 6) | v;
        }
        if pad > 2 || (pad > 0 && qi + 1 != quads.len()) {
            return None;
        }
        out.extend_from_slice(&n.to_be_bytes()[1..4 - pad]);
    }
    Some(out)
}

const EXEC_NAMES: [&str; 6] = [
    "channel.k8s.io",
    "v1.channel.k8s.io",
    "v2.channel.k8s.io",
    "v3.channel.k8s.io",
    "v4.channel.k8s.io",
    "v5.channel.k8s.io",
];
const PF_NAMES: [&str; 2] = ["SPDY/3.1+portforward.k8s.io", "v4.channel.k8s.io"];

fn exec_of(name: &str) -> Option<StreamProtocol> {
    Some(match name {
        "channel.k8s.io" | "v1.channel.k8s.io" => StreamProtocol::V1,
        "v2.channel.k8s.io" => StreamProtocol::V2,
        "v3.channel.k8s.io" => StreamProtocol::V3,
        "v4.channel.k8s.io" => StreamProtocol::V4,
        "v5.channel.k8s.io" => StreamProtocol::V5,
        _ => return None,
    })
}

fn protocol_token() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => prop::sample::select(EXEC_NAMES.iter().chain(PF_NAMES.iter()).copied().collect::<Vec<_>>())
            .prop_map(str::to_owned),
        1 => Just("base64.channel.k8s.io".to_owned()),
        1 => "[ -~]{0,12}",
        1 => "\\PC{0,6}",
    ]
}

/// A raw header value: tokens joined by commas with random surrounding whitespace.
fn header_list() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(
        prop::collection::vec(
            (
                protocol_token(),
                prop::sample::select(vec!["", " ", "  ", "\t"]),
            ),
            0..4,
        )
        .prop_map(|toks| {
            toks.iter()
                .map(|(t, ws)| format!("{ws}{t}{ws}"))
                .collect::<Vec<_>>()
                .join(",")
        }),
        0..4,
    )
}

fn subset<T: Clone + std::fmt::Debug + 'static>(all: Vec<T>) -> impl Strategy<Value = Vec<T>> {
    let n = all.len();
    prop::collection::vec(any::<bool>(), n..=n).prop_map(move |keep| {
        all.iter()
            .zip(keep)
            .filter(|(_, k)| *k)
            .map(|(p, _)| p.clone())
            .collect()
    })
}

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn base64_and_accept_key_round_trip(input in bytes_vec(96), key in "[A-Za-z0-9+/=]{0,30}") {
        let enc = base64(&input);
        prop_assert_eq!(enc.len(), input.len().div_ceil(3) * 4);
        prop_assert_eq!(b64_decode(&enc), Some(input.clone()));
        let digest = sha1(&input);
        prop_assert_eq!(sha1(&input), digest, "SHA-1 must be deterministic");
        let accept = accept_key(&key);
        prop_assert_eq!(accept.len(), 28);
        let mut keyed = key.trim().as_bytes().to_vec();
        keyed.extend_from_slice(WS_GUID.as_bytes());
        prop_assert_eq!(b64_decode(&accept), Some(sha1(&keyed).to_vec()));
        prop_assert_eq!(accept_key(&format!(" \t{key}\t ")), accept);
        prop_assert_eq!(b64_decode(&generate_key()).map(|k| k.len()), Some(16));
    }

    #[test]
    fn sha1_handles_every_padding_boundary(len in 0usize..300, fill in any::<u8>()) {
        let data = vec![fill; len];
        let a = sha1(&data);
        let mut longer = data;
        longer.push(fill);
        prop_assert_ne!(a, sha1(&longer));
    }

    #[test]
    fn exec_negotiation_is_first_client_match(
        offered in header_list(),
        supported in subset(StreamProtocol::WEBSOCKET_PREFERENCE.to_vec()),
    ) {
        let want = offered
            .iter()
            .flat_map(|v| v.split(','))
            .filter_map(|t| exec_of(t.trim()))
            .find(|p| supported.contains(p));
        prop_assert_eq!(negotiate(offered.iter().map(String::as_str), &supported), want);
        for p in StreamProtocol::WEBSOCKET_PREFERENCE {
            prop_assert_eq!(StreamProtocol::from_name(p.name()), Some(p));
        }
    }

    #[test]
    fn exec_offer_parses_back_in_order(offer in subset(StreamProtocol::WEBSOCKET_PREFERENCE.to_vec())) {
        let header = exec_offer(&offer);
        prop_assert_eq!(negotiate([header.as_str()], &StreamProtocol::WEBSOCKET_PREFERENCE), offer.first().copied());
        let parsed: Vec<_> = header.split(',').filter_map(StreamProtocol::from_name).collect();
        prop_assert_eq!(parsed, offer);
    }

    #[test]
    fn port_forward_negotiation_is_first_client_match(
        offered in header_list(),
        supported in subset(PortForwardProtocol::PREFERENCE.to_vec()),
    ) {
        let want = offered
            .iter()
            .flat_map(|v| v.split(','))
            .filter_map(|t| match t.trim() {
                "SPDY/3.1+portforward.k8s.io" => Some(PortForwardProtocol::SpdyTunnel),
                "v4.channel.k8s.io" => Some(PortForwardProtocol::V4Channel),
                _ => None,
            })
            .find(|p| supported.contains(p));
        prop_assert_eq!(negotiate_port_forward(offered.iter().map(String::as_str), &supported), want);
    }
}

// ============================================================================ channels

const PROTOCOLS: [StreamProtocol; 5] = StreamProtocol::WEBSOCKET_PREFERENCE;

fn protocol() -> impl Strategy<Value = StreamProtocol> {
    prop::sample::select(PROTOCOLS.to_vec())
}

fn channel() -> impl Strategy<Value = Channel> {
    prop::sample::select(Channel::ALL.to_vec())
}

fn size() -> impl Strategy<Value = TerminalSize> {
    (any::<u16>(), any::<u16>()).prop_map(|(width, height)| TerminalSize { width, height })
}

fn status_payload() -> impl Strategy<Value = Bytes> {
    prop_oneof![
        Just(status::success()),
        any::<i32>().prop_map(status::exit_code),
        "\\PC{0,20}".prop_map(|m| status::failure(&m)),
        Just(Bytes::from_static(
            br#"{"status":"Failure","reason":"Forbidden"}"#
        )),
        bytes_vec(12).prop_map(Bytes::from),
    ]
}

fn channel_msg() -> impl Strategy<Value = ChannelMsg> {
    prop_oneof![
        3 => (channel(), bytes_vec(24)).prop_map(|(c, d)| ChannelMsg::Data(c, Bytes::from(d))),
        1 => channel().prop_map(ChannelMsg::Close),
        1 => size().prop_map(ChannelMsg::Resize),
        1 => status_payload().prop_map(ChannelMsg::Status),
    ]
}

fn opts() -> impl Strategy<Value = StreamOptions> {
    (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()).prop_map(
        |(stdin, stdout, stderr, tty)| StreamOptions {
            stdin,
            stdout,
            stderr,
            tty,
        },
    )
}

/// Direction/enablement model of one exec end.
#[derive(Clone, Copy)]
struct End {
    role: Role,
    protocol: StreamProtocol,
    opts: Option<StreamOptions>,
}

impl End {
    fn enabled(self, ch: Channel) -> bool {
        let defined = ch != Channel::Resize || self.protocol >= StreamProtocol::V3;
        defined && self.opts.is_none_or(|o| o.expects(ch))
    }
    fn outbound(self, ch: Channel) -> bool {
        matches!(ch, Channel::Stdin | Channel::Resize) == (self.role == Role::Client)
    }
    fn codec(self) -> ExecCodec {
        let c = ExecCodec::new(self.protocol, self.role);
        match self.opts {
            Some(o) => c.with_options(o),
            None => c,
        }
    }
}

/// Decode the next binary message the peer wrote into `wire` (real RFC 6455 framing).
fn via_ws(receiver: &mut WsCodec, wire: &mut BytesMut) -> Option<Bytes> {
    if wire.is_empty() {
        return None;
    }
    match receiver.decode(wire) {
        Ok(Some(Message::Binary(b))) => Some(b),
        other => panic!("unexpected {other:?}"),
    }
}

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn exec_channel_sequences_match_model(
        protocol in protocol(),
        sender_role in role(),
        sender_opts in prop::option::of(opts()),
        receiver_opts in prop::option::of(opts()),
        msgs in prop::collection::vec(channel_msg(), 0..24),
    ) {
        let s = End { role: sender_role, protocol, opts: sender_opts };
        let r = End { role: peer(sender_role), protocol, opts: receiver_opts };
        let tx = s.codec();
        let mut rx = r.codec();
        for ch in Channel::ALL {
            prop_assert_eq!(tx.is_enabled(ch), s.enabled(ch));
            prop_assert_eq!(rx.is_enabled(ch), r.enabled(ch));
        }
        let mut ws_tx = WsCodec::new(s.role, 1 << 16);
        let mut ws_rx = WsCodec::new(r.role, 1 << 16);
        let mut closed = [false; 5];
        for msg in &msgs {
            let mut wire = BytesMut::new();
            let res = tx.encode(msg, &mut ws_tx, &mut wire);
            // Sender model.
            let (ok, frame): (bool, Option<(u8, Bytes)>) = match msg {
                ChannelMsg::Data(ch, d) => (
                    s.outbound(*ch) && s.enabled(*ch) && !matches!(ch, Channel::Error | Channel::Resize),
                    Some((*ch as u8, d.clone())),
                ),
                ChannelMsg::Status(p) => (
                    s.outbound(Channel::Error),
                    status::encode_for(protocol, p).map(|b| (Channel::Error as u8, b)),
                ),
                ChannelMsg::Resize(sz) => (
                    s.outbound(Channel::Resize) && s.enabled(Channel::Resize),
                    Some((Channel::Resize as u8, sz.to_json())),
                ),
                ChannelMsg::Close(ch) => (
                    s.outbound(*ch) && s.enabled(*ch),
                    (protocol.supports_close() && s.role == Role::Client)
                        .then(|| (CLOSE_CHANNEL, Bytes::from(vec![*ch as u8]))),
                ),
            };
            prop_assert_eq!(res.is_ok(), ok, "encode {:?}", msg);
            if let Err(e) = res {
                prop_assert!(matches!(e, Error::InvalidChannel(_)));
                prop_assert!(wire.is_empty());
                continue;
            }
            let Some((id, body)) = frame else {
                prop_assert!(wire.is_empty());
                continue;
            };
            let payload = via_ws(&mut ws_rx, &mut wire).expect("a frame was written");
            let mut expect_payload = vec![id];
            expect_payload.extend_from_slice(&body);
            prop_assert_eq!(&payload[..], &expect_payload[..]);
            // Receiver model.
            let accepts = |ch: Channel, closed: &[bool; 5]| {
                r.enabled(ch) && s.outbound(ch) && !closed[ch as usize]
            };
            let want = if id == CLOSE_CHANNEL {
                let ch = Channel::from_u8(body[0]).unwrap();
                if accepts(ch, &closed) {
                    closed[ch as usize] = true;
                    Some(ChannelMsg::Close(ch))
                } else {
                    None
                }
            } else {
                let ch = Channel::from_u8(id).unwrap();
                if !accepts(ch, &closed) || body.is_empty() {
                    None
                } else {
                    Some(match ch {
                        Channel::Resize => ChannelMsg::Resize(TerminalSize::from_json(&body).unwrap()),
                        Channel::Error => ChannelMsg::Status(body.clone()),
                        data => ChannelMsg::Data(data, body.clone()),
                    })
                }
            };
            prop_assert_eq!(rx.decode(payload), Ok(want));
        }
    }

    #[test]
    fn exec_decode_arbitrary_payloads_never_panics(
        protocol in protocol(),
        local in role(),
        restrict in prop::option::of(opts()),
        payloads in prop::collection::vec(prop_oneof![
            bytes_vec(24),
            (0u8..6, bytes_vec(24)).prop_map(|(c, mut b)| { b.insert(0, c); b }),
            (any::<u8>()).prop_map(|c| vec![CLOSE_CHANNEL, c]),
            bytes_vec(3).prop_map(|mut b| { b.insert(0, CLOSE_CHANNEL); b }),
            "\\PC{0,30}".prop_map(|s| { let mut b = vec![Channel::Resize as u8]; b.extend(s.into_bytes()); b }),
        ], 0..16),
    ) {
        let end = End { role: local, protocol, opts: restrict };
        let mut codec = end.codec();
        let mut closed = [false; 5];
        for p in payloads {
            let res = codec.decode(Bytes::from(p.clone()));
            if p.first() == Some(&CLOSE_CHANNEL) && protocol.supports_close() {
                // `[255, ch]` exactly; ch must name a channel.
                match (p.len(), p.get(1).and_then(|&c| Channel::from_u8(c))) {
                    (2, Some(ch)) => {
                        let accepted = end.enabled(ch) && !end.outbound(ch) && !closed[ch as usize];
                        prop_assert_eq!(res, Ok(accepted.then_some(ChannelMsg::Close(ch))));
                        closed[ch as usize] |= accepted;
                    }
                    (2, None) => prop_assert_eq!(res, Err(Error::InvalidChannel(p[1]))),
                    _ => prop_assert!(matches!(res, Err(Error::Protocol(_)))),
                }
                continue;
            }
            match res {
                Ok(Some(ChannelMsg::Data(ch, d))) => {
                    prop_assert_eq!(Some(ch as u8), p.first().copied());
                    prop_assert!(!d.is_empty() && !end.outbound(ch) && !closed[ch as usize]);
                    prop_assert!(!matches!(ch, Channel::Error | Channel::Resize));
                }
                Ok(Some(ChannelMsg::Resize(_))) => {
                    prop_assert!(protocol.supports_resize() && !end.outbound(Channel::Resize));
                }
                Ok(Some(ChannelMsg::Status(_))) => prop_assert_eq!(local, Role::Client),
                Ok(Some(ChannelMsg::Close(_))) => prop_assert!(false, "close without [255, ch]"),
                Ok(None) => {}
                Err(e) => {
                    prop_assert_eq!(p.first(), Some(&(Channel::Resize as u8)));
                    prop_assert_eq!(e, Error::Json);
                }
            }
        }
    }

    #[test]
    fn resize_json_streams_round_trip(
        sizes in prop::collection::vec(size(), 0..6),
        partial in size(),
        cut in any::<Index>(),
        junk in bytes_vec(24),
    ) {
        let mut buf = Vec::new();
        for s in &sizes {
            prop_assert_eq!(TerminalSize::from_json(&s.to_json()), Ok(*s));
            buf.extend_from_slice(&s.to_json());
        }
        let complete = buf.len();
        let tail = partial.to_json();
        buf.extend_from_slice(&tail[..cut.index(tail.len())]);
        prop_assert_eq!(TerminalSize::decode_stream(&buf), Ok((sizes, complete)));
        if let Ok((_, used)) = TerminalSize::decode_stream(&junk) {
            prop_assert!(used <= junk.len());
        }
    }

    #[test]
    fn status_payloads_round_trip_per_protocol(
        code in any::<i32>(),
        message in "\\PC{0,40}",
        junk in bytes_vec(40),
    ) {
        prop_assert_eq!(status::parse(&status::success()), Ok(Outcome::Success));
        prop_assert_eq!(status::parse(&status::exit_code(code)), Ok(Outcome::ExitCode(code)));
        prop_assert_eq!(status::parse(&status::failure(&message)), Ok(Outcome::Failure(message.clone())));
        for p in PROTOCOLS {
            drop(status::parse_for(p, &junk));
            let _ = status::encode_for(p, &Bytes::from(junk.clone()));
            let wire = status::encode_for(p, &status::failure(&message));
            if p.json_status() {
                prop_assert_eq!(wire, Some(status::failure(&message)));
            } else {
                // v1–v3 send the plain-text message (or a non-empty fallback).
                let text = wire.expect("failures are always reported");
                prop_assert!(!text.is_empty());
                if !message.is_empty() {
                    prop_assert_eq!(&text[..], message.as_bytes());
                }
                prop_assert_eq!(status::encode_for(p, &status::success()), None);
                prop_assert!(matches!(status::parse_for(p, &text), Ok(Outcome::Failure(_))));
            }
        }
    }

    #[test]
    fn port_forward_traffic_matches_model(
        ports in prop::collection::vec(any::<u16>(), 0..5),
        initial in any::<bool>(),
        events in prop::collection::vec((0u8..4, 0usize..6, bytes_vec(12)), 0..20),
    ) {
        let mut server = PortForwardCodec::new(Role::Server, ports.clone()).unwrap();
        let mut client = PortForwardCodec::new(Role::Client, ports.clone()).unwrap();
        let mut ws_s = WsCodec::new(Role::Server, 1 << 16);
        let mut ws_c = WsCodec::new(Role::Client, 1 << 16);
        let mut wire = BytesMut::new();
        // Channels whose port prefix the client has already consumed.
        let mut prefixed = vec![false; ports.len() * 2];
        if initial {
            server.encode_initial(&mut ws_s, &mut wire);
            for ch in 0..ports.len() * 2 {
                let b = via_ws(&mut ws_c, &mut wire).unwrap();
                prop_assert_eq!(&b[..], &[&[ch as u8][..], &ports[ch / 2].to_le_bytes()[..]].concat()[..]);
                prop_assert_eq!(client.decode(b), Ok(None));
                prefixed[ch] = true;
            }
        }
        for (what, index, data) in events {
            let (from_server, error) = (what < 2, what % 2 == 1);
            let valid = index < ports.len();
            let res = match (from_server, error) {
                (true, false) => server.encode_data(index, &data, &mut ws_s, &mut wire),
                (true, true) => server.encode_error(index, &data, &mut ws_s, &mut wire),
                (false, false) => client.encode_data(index, &data, &mut ws_c, &mut wire),
                (false, true) => client.encode_error(index, &data, &mut ws_c, &mut wire),
            };
            if !valid || (!from_server && error) {
                prop_assert!(matches!(res, Err(Error::InvalidChannel(_))));
                prop_assert!(wire.is_empty());
                continue;
            }
            prop_assert!(res.is_ok());
            let ch = index * 2 + usize::from(error);
            let want = (!data.is_empty()).then(|| {
                let payload = Bytes::from(data.clone());
                if error {
                    PortForwardMsg::Error { index, payload }
                } else {
                    PortForwardMsg::Data { index, payload }
                }
            });
            if from_server {
                let b = via_ws(&mut ws_c, &mut wire).unwrap();
                prop_assert_eq!(b.len(), 1 + data.len() + if prefixed[ch] { 0 } else { 2 });
                prefixed[ch] = true;
                prop_assert_eq!(client.decode(b), Ok(want));
            } else {
                let b = via_ws(&mut ws_s, &mut wire).unwrap();
                prop_assert_eq!(server.decode(b), Ok(want));
            }
        }
    }

    #[test]
    fn port_forward_decode_arbitrary_payloads_never_panics(
        ports in prop::collection::vec(any::<u16>(), 0..4),
        local in role(),
        payloads in prop::collection::vec(prop_oneof![
            bytes_vec(10),
            (0u8..10, any::<u16>(), bytes_vec(6)).prop_map(|(c, p, d)| {
                let mut b = vec![c];
                b.extend_from_slice(&p.to_le_bytes());
                b.extend(d);
                b
            }),
        ], 0..16),
        extra_ports in MAX_PORT_FORWARD_PORTS..MAX_PORT_FORWARD_PORTS + 4,
    ) {
        prop_assert!(PortForwardCodec::new(local, vec![1; extra_ports + 1]).is_err());
        prop_assert!(PortForwardCodec::new(local, vec![1; MAX_PORT_FORWARD_PORTS]).is_ok());
        let mut codec = PortForwardCodec::new(local, ports.clone()).unwrap();
        for p in payloads {
            match codec.decode(Bytes::from(p.clone())) {
                Ok(Some(PortForwardMsg::Data { index, payload })) => {
                    prop_assert!(index < ports.len() && !payload.is_empty());
                    prop_assert_eq!(usize::from(p[0]), index * 2);
                }
                Ok(Some(PortForwardMsg::Error { index, payload })) => {
                    prop_assert!(index < ports.len() && !payload.is_empty());
                    prop_assert_eq!(local, Role::Client);
                }
                Ok(None) => {}
                Err(_) => prop_assert!(p.first().is_some_and(|&c| usize::from(c) >= ports.len() * 2) || local == Role::Client),
            }
        }
    }
}
