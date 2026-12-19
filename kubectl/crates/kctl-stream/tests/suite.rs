//! Comprehensive framing tests for `kctl-stream`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cognitive_complexity,
    clippy::too_many_lines
)]

use kctl_dyndoc::ScratchBuf;
use kctl_stream::{
    ChannelId, MAX_SPDY_PAYLOAD_LEN, ResizeEvent, SpdyControlType, SpdyDecoder, SpdyFrameRef,
    SpdyHeaderEncoder, StreamErrorKind, TarEntryKind, TarReader, WsDecoder, WsFrameRef, WsOpcode,
    compute_ws_accept, decode_error_channel_exit_code, decode_error_channel_status,
    decode_resize_frame, encode_resize_frame, encode_spdy_data_frame, encode_spdy_ping,
    encode_spdy_rst_stream, encode_spdy_syn_stream_stored, encode_spdy_window_update,
    encode_tar_end_of_archive, encode_tar_header, encode_tar_padding, encode_ws_client_frame,
    encode_ws_key, generate_ws_key, sanitize_tar_path, try_encode_spdy_data_frame,
    try_encode_spdy_window_update, verify_ws_accept,
};

#[test]
fn websocket_handshake_rfc6455_vector_and_key_generation() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    assert_eq!(compute_ws_accept(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert!(verify_ws_accept(key, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    assert!(!verify_ws_accept(key, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo!"));
    assert!(!verify_ws_accept(key, "short"));

    assert_eq!(encode_ws_key(&[0u8; 16]), "AAAAAAAAAAAAAAAAAAAAAA==");
    let generated = generate_ws_key();
    assert_eq!(generated.len(), 24);
    assert!(generated.ends_with("=="));
    assert_ne!(generate_ws_key(), generated);
}

#[test]
fn ws_client_frame_decodes_one_byte_at_a_time_with_channel() {
    let payload = b"hello world! 1234567890";
    let mut encoded = ScratchBuf::with_capacity(128);
    encode_ws_client_frame(
        WsOpcode::Binary,
        true,
        [0x12, 0x34, 0x56, 0x78],
        Some(ChannelId::Stdout),
        payload,
        &mut encoded,
    );
    assert_eq!(encoded.as_slice()[0] & 0x0F, WsOpcode::Binary.as_u8());
    assert_eq!(encoded.as_slice()[0] & 0x80, 0x80);
    assert_eq!(encoded.as_slice()[1] & 0x80, 0x80);

    let mut decoder = WsDecoder::new();
    let mut frames = 0usize;
    for byte in encoded.as_slice() {
        decoder.feed(&[*byte]).expect("feed byte");
        if let Some(frame) = decoder.next_frame().expect("decode frame") {
            assert!(frame.fin);
            assert_eq!(frame.opcode, WsOpcode::Binary);
            assert_eq!(frame.payload[0], ChannelId::Stdout.as_u8());
            assert_eq!(&frame.payload[1..], payload);
            frames += 1;
        }
    }
    assert_eq!(frames, 1);
    assert_eq!(decoder.buffered_len(), 0);
}

#[test]
fn ws_extended_lengths_and_unmasked_server_frame() {
    let long_payload = vec![0xABu8; 300];
    let mut encoded = ScratchBuf::with_capacity(512);
    encode_ws_client_frame(
        WsOpcode::Binary,
        false,
        [1, 2, 3, 4],
        None,
        &long_payload,
        &mut encoded,
    );
    assert_eq!(encoded.as_slice()[0], 0x02);
    assert_eq!(encoded.as_slice()[1], 0x80 | 126);
    let mut decoder = WsDecoder::new();
    decoder.feed(encoded.as_slice()).expect("feed extended");
    let frame = decoder
        .next_frame()
        .expect("decode extended")
        .expect("complete frame");
    assert!(!frame.fin);
    assert_eq!(frame.opcode, WsOpcode::Binary);
    assert_eq!(frame.payload, long_payload.as_slice());

    // Unmasked server ping frame with FIN set and 2-byte payload.
    decoder.clear();
    decoder.feed(&[0x89, 0x02, b'o', b'k']).expect("feed ping");
    let ping = decoder
        .next_frame()
        .expect("decode ping")
        .expect("complete ping");
    assert_eq!(ping.opcode, WsOpcode::Ping);
    assert_eq!(ping.payload, b"ok");

    // 64-bit length encoding path.
    let huge = vec![0x5Au8; 70_000];
    encoded.reset();
    encode_ws_client_frame(
        WsOpcode::Binary,
        true,
        [4, 3, 2, 1],
        None,
        &huge,
        &mut encoded,
    );
    assert_eq!(encoded.as_slice()[1], 0x80 | 127);
    let mut big_decoder = WsDecoder::new();
    big_decoder.feed(encoded.as_slice()).expect("feed huge");
    let big = big_decoder
        .next_frame()
        .expect("decode huge")
        .expect("complete huge");
    assert_eq!(big.payload.len(), huge.len());
    assert_eq!(big.payload.first().copied(), Some(0x5A));
}

#[test]
fn ws_decoder_rejects_invalid_frames_and_oversize() {
    let mut decoder = WsDecoder::with_max_frame_size(4);
    decoder
        .feed(&[0x82, 0x85, 0, 0, 0, 0, 1])
        .expect("feed oversize header");
    let err = decoder.next_frame().expect_err("must reject oversize");
    assert_eq!(err.kind(), StreamErrorKind::FrameTooLarge);

    decoder.clear();
    decoder
        .feed(&[0x83, 0x80, 0, 0, 0, 0])
        .expect("feed reserved opcode");
    let err = decoder.next_frame().expect_err("must reject opcode");
    assert_eq!(err.kind(), StreamErrorKind::InvalidOpcode);

    decoder.clear();
    decoder
        .feed(&[0x89, 0x7E, 0x00, 0x80])
        .expect("feed bad control");
    let err = decoder.next_frame().expect_err("must reject control");
    assert_eq!(err.kind(), StreamErrorKind::InvalidFrame);
    assert_eq!(
        WsFrameRef {
            fin: true,
            opcode: WsOpcode::Close,
            payload: &[]
        }
        .opcode,
        WsOpcode::Close
    );
}

#[test]
fn channel_resize_and_channel_ids() {
    let event = ResizeEvent {
        width: 132,
        height: 43,
    };
    let mut out = ScratchBuf::with_capacity(64);
    encode_resize_frame(event, &mut out);
    assert_eq!(out.as_slice(), b"\x04{\"Width\":132,\"Height\":43}");
    assert_eq!(
        decode_resize_frame(out.as_slice()).expect("decode resize"),
        event
    );

    let err = decode_resize_frame(b"1{\"Width\":1,\"Height\":1}").expect_err("wrong channel");
    assert_eq!(err.kind(), StreamErrorKind::InvalidChannel);
    let err = decode_resize_frame(b"\x04{\"Width\":70000,\"Height\":1}").expect_err("bad width");
    assert_eq!(err.kind(), StreamErrorKind::InvalidResize);

    assert_eq!(ChannelId::from_u8(0).expect("stdin"), ChannelId::Stdin);
    assert_eq!(ChannelId::from_u8(3).expect("err"), ChannelId::Error);
    assert_eq!(ChannelId::from_u8(4).expect("resize"), ChannelId::Resize);
    assert_eq!(ChannelId::from_u8(255).expect("close"), ChannelId::Close);
    assert_eq!(ChannelId::Close.as_u8(), 255);
    assert_eq!(
        ChannelId::from_u8(9).expect_err("unknown").kind(),
        StreamErrorKind::InvalidChannel
    );
}

#[test]
fn v5_close_channel_carries_exit_code_status() {
    let status_json = br#"{"metadata":{},"status":"Failure","message":"command terminated with non-zero exit code","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"137"}]}}"#;

    let status = decode_error_channel_status(status_json).expect("status decode");
    assert_eq!(status.status, "Failure");
    assert_eq!(status.reason, "NonZeroExitCode");
    assert_eq!(
        decode_error_channel_exit_code(status_json).expect("exit code"),
        Some(137)
    );

    let mut frame_buf = ScratchBuf::with_capacity(1024);
    encode_ws_client_frame(
        WsOpcode::Binary,
        true,
        [9, 8, 7, 6],
        Some(ChannelId::Close),
        status_json,
        &mut frame_buf,
    );
    let mut decoder = WsDecoder::new();
    decoder.feed(frame_buf.as_slice()).expect("feed close");
    let frame = decoder
        .next_frame()
        .expect("decode close")
        .expect("complete close");
    assert_eq!(frame.opcode, WsOpcode::Binary);
    let channel = ChannelId::from_u8(frame.payload[0]).expect("close channel");
    assert_eq!(channel, ChannelId::Close);
    let payload = &frame.payload[1..];
    let status = decode_error_channel_status(payload).expect("close status");
    assert_eq!(status.reason, "NonZeroExitCode");
    assert_eq!(
        decode_error_channel_exit_code(payload).expect("close exit code"),
        Some(137)
    );

    let other = br#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"Other","message":"no"}]}}"#;
    assert_eq!(
        decode_error_channel_exit_code(other).expect("no exit code"),
        None
    );
}

#[test]
fn spdy_data_and_control_round_trip_one_byte_at_a_time() {
    let mut wire = ScratchBuf::with_capacity(512);
    encode_spdy_data_frame(101, true, b"stream-data", &mut wire);
    encode_spdy_window_update(101, 65_536, &mut wire);
    encode_spdy_ping(42, &mut wire);
    encode_spdy_rst_stream(101, 3, &mut wire);
    encode_spdy_data_frame(7, false, b"", &mut wire);

    let mut decoder = SpdyDecoder::new();
    let mut frames = 0usize;
    for byte in wire.as_slice() {
        decoder.feed(&[*byte]).expect("feed spdy byte");
        while let Some(frame) = decoder.next_frame().expect("decode spdy frame") {
            match frames {
                0 => match frame {
                    SpdyFrameRef::Data {
                        stream_id,
                        fin,
                        payload,
                    } => {
                        assert_eq!(stream_id, 101);
                        assert!(fin);
                        assert_eq!(payload, b"stream-data");
                    }
                    other => panic!("expected data frame, got {other:?}"),
                },
                1 => match frame {
                    SpdyFrameRef::Control {
                        control_type,
                        flags,
                        payload,
                    } => {
                        assert_eq!(control_type, SpdyControlType::WindowUpdate);
                        assert_eq!(flags, 0);
                        assert_eq!(payload.len(), 8);
                        assert_eq!(&payload[..4], &101u32.to_be_bytes());
                        assert_eq!(&payload[4..], &65_536u32.to_be_bytes());
                    }
                    other => panic!("expected window update, got {other:?}"),
                },
                2 => match frame {
                    SpdyFrameRef::Control {
                        control_type,
                        payload,
                        ..
                    } => {
                        assert_eq!(control_type, SpdyControlType::Ping);
                        assert_eq!(payload, &42u32.to_be_bytes());
                    }
                    other => panic!("expected ping, got {other:?}"),
                },
                3 => match frame {
                    SpdyFrameRef::Control {
                        control_type,
                        payload,
                        ..
                    } => {
                        assert_eq!(control_type, SpdyControlType::RstStream);
                        assert_eq!(&payload[..4], &101u32.to_be_bytes());
                        assert_eq!(&payload[4..], &3u32.to_be_bytes());
                    }
                    other => panic!("expected rst, got {other:?}"),
                },
                _ => match frame {
                    SpdyFrameRef::Data {
                        stream_id,
                        fin,
                        payload,
                    } => {
                        assert_eq!(stream_id, 7);
                        assert!(!fin);
                        assert!(payload.is_empty());
                    }
                    other => panic!("expected empty data, got {other:?}"),
                },
            }
            frames += 1;
        }
    }
    assert_eq!(frames, 5);
}

#[test]
fn spdy_syn_stream_stored_block_headers_and_bounds() {
    let mut wire = ScratchBuf::with_capacity(512);
    encode_spdy_syn_stream_stored(5, 2, "request", 8080, 7, &mut wire);
    let mut decoder = SpdyDecoder::new();
    decoder.feed(wire.as_slice()).expect("feed syn");
    let frame = decoder
        .next_frame()
        .expect("decode syn")
        .expect("complete syn");
    let SpdyFrameRef::Control {
        control_type,
        flags,
        payload,
    } = frame
    else {
        panic!("expected control frame");
    };
    assert_eq!(control_type, SpdyControlType::SynStream);
    assert_eq!(flags, 0);
    assert_eq!(&payload[..4], &5u32.to_be_bytes());
    assert_eq!(&payload[4..8], &0u32.to_be_bytes());
    assert_eq!(payload[8], 2 << 5);
    assert_eq!(payload[9], 0);
    let block = &payload[10..];
    assert_eq!(&block[..2], &[0x78, 0x01]);
    assert_eq!(block[2], 0x00);
    let len = usize::from(block[3]) | (usize::from(block[4]) << 8);
    let nlen = usize::from(block[5]) | (usize::from(block[6]) << 8);
    assert_eq!(len, (!nlen) & 0xFFFF);
    let raw = &block[7..7 + len];
    assert_eq!(&block[7 + len..], &[0x00, 0x00, 0x00, 0xFF, 0xFF]);
    let pair_count = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    assert_eq!(pair_count, 3);
    let mut cursor = 4usize;
    let str_len = raw.len();
    let mut headers = Vec::new();
    while cursor < str_len {
        let name_len = u32::from_be_bytes([
            raw[cursor],
            raw[cursor + 1],
            raw[cursor + 2],
            raw[cursor + 3],
        ]) as usize;
        cursor += 4;
        let name = std::str::from_utf8(&raw[cursor..cursor + name_len]).expect("name");
        cursor += name_len;
        let value_len = u32::from_be_bytes([
            raw[cursor],
            raw[cursor + 1],
            raw[cursor + 2],
            raw[cursor + 3],
        ]) as usize;
        cursor += 4;
        let value = std::str::from_utf8(&raw[cursor..cursor + value_len]).expect("value");
        cursor += value_len;
        headers.push((name.to_owned(), value.to_owned()));
    }
    assert_eq!(
        headers,
        vec![
            ("streamtype".to_owned(), "request".to_owned()),
            ("port".to_owned(), "8080".to_owned()),
            ("requestid".to_owned(), "7".to_owned()),
        ]
    );

    // Persistent per-connection zlib stream: first frame writes 0x78 0x01,
    // subsequent frames continue directly with BFINAL=0 stored blocks + Z_SYNC_FLUSH.
    let mut enc = SpdyHeaderEncoder::new();
    let mut multi = ScratchBuf::with_capacity(512);
    enc.encode_syn_stream(1, 0, "error", 0, 0, &mut multi);
    enc.encode_syn_stream(3, 0, "stdin", 0, 0, &mut multi);
    let mut dec = SpdyDecoder::new();
    dec.feed(multi.as_slice()).expect("feed multi");
    let first = dec.next_frame().expect("first").expect("frame 1");
    let SpdyFrameRef::Control { payload: p1, .. } = first else {
        panic!("expected control 1");
    };
    assert_eq!(&p1[10..12], &[0x78, 0x01]);
    assert!(p1[10..].ends_with(&[0x00, 0x00, 0x00, 0xFF, 0xFF]));
    let second = dec.next_frame().expect("second").expect("frame 2");
    let SpdyFrameRef::Control { payload: p2, .. } = second else {
        panic!("expected control 2");
    };
    assert_eq!(
        p2[10], 0x00,
        "second SYN_STREAM must not emit a new zlib header"
    );
    assert!(p2[10..].ends_with(&[0x00, 0x00, 0x00, 0xFF, 0xFF]));

    let mut small = SpdyDecoder::with_max_frame_size(4);
    let mut oversize = ScratchBuf::with_capacity(64);
    encode_spdy_data_frame(1, true, b"12345", &mut oversize);
    small.feed(oversize.as_slice()).expect("feed oversize");
    assert_eq!(
        small.next_frame().expect_err("reject oversize").kind(),
        StreamErrorKind::FrameTooLarge
    );

    // Reject data frame with stream_id == 0 (SPDY/3.1 §2.2.2).
    let mut dec_zero = SpdyDecoder::new();
    dec_zero
        .feed(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'x'])
        .expect("feed zero stream");
    assert_eq!(
        dec_zero.next_frame().expect_err("reject stream 0").kind(),
        StreamErrorKind::InvalidFrame
    );

    // Reject truncated PING (length != 4).
    let mut dec_ping = SpdyDecoder::new();
    dec_ping
        .feed(&[0x80, 0x03, 0x00, 0x06, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01])
        .expect("feed bad ping");
    assert_eq!(
        dec_ping.next_frame().expect_err("reject bad ping").kind(),
        StreamErrorKind::InvalidFrame
    );

    // Reject WINDOW_UPDATE with delta == 0 (SPDY/3.1 §2.6.8).
    let mut dec_wu = SpdyDecoder::new();
    let mut wu_wire = ScratchBuf::with_capacity(32);
    encode_spdy_window_update(1, 0, &mut wu_wire);
    dec_wu.feed(wu_wire.as_slice()).expect("feed wu zero");
    assert_eq!(
        dec_wu.next_frame().expect_err("reject delta 0").kind(),
        StreamErrorKind::InvalidFrame
    );

    // Reject SETTINGS frame with num_entries exceeding payload (CVE-2026-35469).
    let mut dec_settings = SpdyDecoder::new();
    dec_settings
        .feed(&[
            0x80, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x0C, // SETTINGS len=12 (1 entry max)
            0x7F, 0xFF, 0xFF, 0xFF, // malicious num_entries
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        ])
        .expect("feed bad settings");
    assert_eq!(
        dec_settings
            .next_frame()
            .expect_err("reject settings mismatch")
            .kind(),
        StreamErrorKind::InvalidFrame
    );

    // Checked encoders reject stream_id == 0, delta == 0, and > 24-bit payloads.
    let mut checked = ScratchBuf::with_capacity(32);
    assert_eq!(
        try_encode_spdy_data_frame(0, false, b"a", &mut checked)
            .expect_err("reject data stream 0")
            .kind(),
        StreamErrorKind::InvalidFrame
    );
    assert_eq!(
        try_encode_spdy_window_update(1, 0, &mut checked)
            .expect_err("reject wu delta 0")
            .kind(),
        StreamErrorKind::InvalidFrame
    );
    assert_eq!(
        try_encode_spdy_window_update(1, 0x8000_0000, &mut checked)
            .expect_err("reject wu delta > 31-bit")
            .kind(),
        StreamErrorKind::InvalidFrame
    );
    let oversized = vec![0u8; MAX_SPDY_PAYLOAD_LEN + 1];
    assert_eq!(
        try_encode_spdy_data_frame(1, false, &oversized, &mut checked)
            .expect_err("reject >24-bit payload")
            .kind(),
        StreamErrorKind::FrameTooLarge
    );
}

struct ExpectedEntry {
    path: &'static str,
    kind: TarEntryKind,
    mode: u32,
    data: &'static [u8],
}

fn drain_entries(reader: &mut TarReader, expected: &[ExpectedEntry], index: &mut usize) {
    while let Some(entry) = reader.next_entry().expect("decode tar entry") {
        let want = &expected[*index];
        assert_eq!(entry.path, want.path);
        assert_eq!(entry.kind, want.kind);
        assert_eq!(entry.mode, want.mode);
        assert_eq!(entry.data, want.data);
        assert_eq!(entry.size, want.data.len() as u64);
        *index += 1;
    }
}

#[test]
fn tar_archive_round_trip_across_split_chunks() {
    let mut archive = ScratchBuf::with_capacity(4096);
    let file_data = b"127.0.0.1 localhost\n";
    encode_tar_header(
        "etc/hosts",
        file_data.len() as u64,
        0o644,
        false,
        &mut archive,
    )
    .expect("file header");
    archive.push_bytes(file_data);
    encode_tar_padding(file_data.len() as u64, &mut archive);
    encode_tar_header("usr/bin", 0, 0o755, true, &mut archive).expect("dir header");
    encode_tar_padding(0, &mut archive);
    encode_tar_end_of_archive(&mut archive);

    let expected = [
        ExpectedEntry {
            path: "etc/hosts",
            kind: TarEntryKind::File,
            mode: 0o644,
            data: file_data,
        },
        ExpectedEntry {
            path: "usr/bin/",
            kind: TarEntryKind::Directory,
            mode: 0o755,
            data: b"",
        },
    ];
    assert_eq!(archive.len(), 2 * 512 + 512 + 1024);

    let mut reader = TarReader::new();
    let mut index = 0usize;
    let bytes = archive.as_slice();
    for chunk in bytes.chunks(7) {
        reader.feed(chunk).expect("feed tar chunk");
        drain_entries(&mut reader, &expected, &mut index);
    }
    assert_eq!(index, 2);
    assert!(reader.is_finished());
    assert!(reader.next_entry().expect("after finished").is_none());

    reader.clear();
    reader.feed(bytes).expect("feed whole archive");
    let mut index = 0usize;
    drain_entries(&mut reader, &expected, &mut index);
    assert_eq!(index, 2);
    assert!(reader.is_finished());
}

#[test]
fn tar_long_ustar_prefix_path_round_trip() {
    let prefix = "p".repeat(110);
    let path = format!("{prefix}/file.txt");
    let mut archive = ScratchBuf::with_capacity(1024);
    encode_tar_header(&path, 0, 0o600, false, &mut archive).expect("long path header");
    assert_eq!(archive.as_slice()[345], b'p');
    assert_eq!(&archive.as_slice()[..10], b"file.txt\0\0");
    encode_tar_end_of_archive(&mut archive);
    let mut reader = TarReader::new();
    reader.feed(archive.as_slice()).expect("feed long path");
    let entry = reader
        .next_entry()
        .expect("decode long path")
        .expect("complete entry");
    assert_eq!(entry.path, path.as_str());
    assert_eq!(entry.kind, TarEntryKind::File);
    assert_eq!(entry.mode, 0o600);
}

#[test]
fn tar_rejects_checksum_corruption() {
    let mut archive = ScratchBuf::with_capacity(2048);
    encode_tar_header("etc/hosts", 0, 0o644, false, &mut archive).expect("header");
    archive.as_mut_vec()[10] ^= 0x01;
    encode_tar_padding(0, &mut archive);
    encode_tar_end_of_archive(&mut archive);
    let mut reader = TarReader::new();
    reader.feed(archive.as_slice()).expect("feed corrupt");
    let err = reader.next_entry().expect_err("reject checksum");
    assert_eq!(err.kind(), StreamErrorKind::InvalidTarChecksum);
}

fn append_malicious(out: &mut ScratchBuf, path: &str) {
    out.reset();
    encode_tar_header(path, 0, 0o644, false, out).expect("encode header");
    encode_tar_padding(0, out);
    encode_tar_end_of_archive(out);
}

#[test]
fn tar_rejects_cve_path_traversal_entries() {
    let bad_paths = ["../etc/passwd", "/etc/shadow", "a/../../escape"];
    let mut archive = ScratchBuf::with_capacity(1024);
    for bad in bad_paths {
        append_malicious(&mut archive, bad);
        let mut reader = TarReader::new();
        reader.feed(archive.as_slice()).expect("feed malicious");
        let err = reader.next_entry().expect_err("must reject path");
        assert_eq!(err.kind(), StreamErrorKind::InvalidTarPath, "path {bad}");
    }

    assert!(sanitize_tar_path("safe/dir/file.txt").is_ok());
    for bad in [
        "",
        "/abs",
        "../up",
        "a/../../escape",
        "nul\0byte",
        "..\\..\\escape",
        "C:\\Windows\\evil",
        "C:relative",
    ] {
        assert_eq!(
            sanitize_tar_path(bad).expect_err("reject path").kind(),
            StreamErrorKind::InvalidTarPath,
            "path {bad}"
        );
    }
}

fn retag_entry(out: &mut ScratchBuf, offset: usize, typeflag: u8, target: &str) {
    let header = &mut out.as_mut_vec()[offset..offset + 512];
    header[156] = typeflag;
    header[157..157 + target.len()].copy_from_slice(target.as_bytes());
    for byte in &mut header[148..156] {
        *byte = b' ';
    }
    let sum: u64 = header.iter().map(|&byte| u64::from(byte)).sum();
    let field = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(field.as_bytes());
}

fn retag_as_symlink(out: &mut ScratchBuf, target: &str) {
    retag_entry(out, 0, b'2', target);
}

fn build_symlink_archive(path: &str, target: &str) -> ScratchBuf {
    let mut out = ScratchBuf::with_capacity(2048);
    encode_tar_header(path, 0, 0o777, false, &mut out).expect("symlink header");
    retag_as_symlink(&mut out, target);
    encode_tar_padding(0, &mut out);
    encode_tar_end_of_archive(&mut out);
    out
}

#[test]
fn tar_symlink_safety_checks() {
    let safe = build_symlink_archive("usr/bin/sh", "busybox");
    let mut reader = TarReader::new();
    reader.feed(safe.as_slice()).expect("feed safe symlink");
    let entry = reader
        .next_entry()
        .expect("decode safe symlink")
        .expect("complete symlink");
    assert_eq!(entry.kind, TarEntryKind::Symlink);
    assert_eq!(entry.link_name, Some("busybox"));

    let cases = [
        ("link", "/etc/passwd"),
        ("link", "../outside"),
        ("dir/link", "../../outside"),
        ("dir/link", "..\\..\\outside"),
        ("dir/link", "C:outside"),
    ];
    for (path, target) in cases {
        let archive = build_symlink_archive(path, target);
        let mut reader = TarReader::new();
        reader
            .feed(archive.as_slice())
            .expect("feed escaping symlink");
        let err = reader
            .next_entry()
            .expect_err("must reject escaping symlink");
        assert_eq!(
            err.kind(),
            StreamErrorKind::InvalidTarPath,
            "{path} -> {target}"
        );
    }
}

#[test]
fn tar_rejects_chained_symlink_and_hardlink_escapes() {
    // 3-entry chained symlink escape (CVE-2019-1002101 / CVE-2021-25743 class):
    // 1. a/b/s1 -> ../..
    // 2. a/b/s1/s2 -> ../../etc  (traverses s1; must be rejected!)
    // 3. a/b/s1/s2/passwd
    let mut archive = ScratchBuf::with_capacity(4096);
    encode_tar_header("a/b/s1", 0, 0o777, false, &mut archive).expect("e1");
    retag_entry(&mut archive, 0, b'2', "../..");
    let off2 = archive.len();
    encode_tar_header("a/b/s1/s2", 0, 0o777, false, &mut archive).expect("e2");
    retag_entry(&mut archive, off2, b'2', "../../etc");
    encode_tar_header("a/b/s1/s2/passwd", 0, 0o644, false, &mut archive).expect("e3");
    encode_tar_end_of_archive(&mut archive);

    let mut reader = TarReader::new();
    reader.feed(archive.as_slice()).expect("feed chained");
    let first = reader
        .next_entry()
        .expect("first symlink within root")
        .expect("entry 1");
    assert_eq!(first.path, "a/b/s1");
    let err = reader
        .next_entry()
        .expect_err("must reject entry traversing earlier symlink");
    assert_eq!(err.kind(), StreamErrorKind::InvalidTarPath);

    // Symlink target chaining through an earlier symlink to escape root:
    // 1. a/b/s1 -> ../..
    // 2. s2 -> a/b/s1/../outside  (syntactically depth +2, resolves to ../outside!)
    let mut chain_target = ScratchBuf::with_capacity(4096);
    encode_tar_header("a/b/s1", 0, 0o777, false, &mut chain_target).expect("e1");
    retag_entry(&mut chain_target, 0, b'2', "../..");
    let off2 = chain_target.len();
    encode_tar_header("s2", 0, 0o777, false, &mut chain_target).expect("e2");
    retag_entry(&mut chain_target, off2, b'2', "a/b/s1/../outside");
    encode_tar_end_of_archive(&mut chain_target);

    let mut reader = TarReader::new();
    reader
        .feed(chain_target.as_slice())
        .expect("feed target chain");
    assert!(reader.next_entry().expect("e1").is_some());
    let err = reader
        .next_entry()
        .expect_err("must reject symlink chaining through earlier symlink above root");
    assert_eq!(err.kind(), StreamErrorKind::InvalidTarPath);

    // Hardlink referencing a symlink or traversing a symlink must be rejected.
    let mut hl = ScratchBuf::with_capacity(4096);
    encode_tar_header("dir/s1", 0, 0o777, false, &mut hl).expect("s1");
    retag_entry(&mut hl, 0, b'2', "..");
    let off2 = hl.len();
    encode_tar_header("hl", 0, 0o644, false, &mut hl).expect("hl");
    retag_entry(&mut hl, off2, b'1', "dir/s1/etc");
    encode_tar_end_of_archive(&mut hl);

    let mut reader = TarReader::new();
    reader.feed(hl.as_slice()).expect("feed hardlink");
    assert!(reader.next_entry().expect("s1").is_some());
    let err = reader
        .next_entry()
        .expect_err("must reject hardlink traversing symlink");
    assert_eq!(err.kind(), StreamErrorKind::InvalidTarPath);
}

#[test]
fn tar_supports_gnu_longlink_pax_oldgnu_and_base256_sizes() {
    fn finalize_checksum(header: &mut [u8]) {
        header[148..156].copy_from_slice(b"        ");
        let sum: u64 = header.iter().map(|&b| u64::from(b)).sum();
        let field = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(field.as_bytes());
    }

    // 1. GNU LongName ('L') with >120-byte path across split chunks.
    let long_path = format!("deep/{}/file.txt", "segment".repeat(20));
    let mut gnu_tar = ScratchBuf::with_capacity(4096);
    encode_tar_header(
        "././@LongLink",
        long_path.len() as u64,
        0o644,
        false,
        &mut gnu_tar,
    )
    .expect("longlink header");
    {
        let raw = gnu_tar.as_mut_vec();
        raw[156] = b'L';
        finalize_checksum(&mut raw[..512]);
    }
    gnu_tar.push_bytes(long_path.as_bytes());
    encode_tar_padding(long_path.len() as u64, &mut gnu_tar);
    encode_tar_header("truncated-name", 5, 0o644, false, &mut gnu_tar).expect("file header");
    gnu_tar.push_bytes(b"hello");
    encode_tar_padding(5, &mut gnu_tar);
    encode_tar_end_of_archive(&mut gnu_tar);

    let mut reader = TarReader::new();
    let mut got = None;
    for chunk in gnu_tar.as_slice().chunks(137) {
        reader.feed(chunk).expect("feed gnu");
        if let Some(entry) = reader.next_entry().expect("next gnu") {
            got = Some((entry.path.to_owned(), entry.data.to_vec()));
        }
    }
    assert_eq!(got, Some((long_path, b"hello".to_vec())));

    // 2. PAX ('x') header overrides path and size, and still enforces CVE path safety.
    let pax_path = "pax/nested/item.bin";
    let path_rec = {
        let base = format!(" path={pax_path}\n");
        let len = base.len() + 2;
        format!("{len}{base}")
    };
    let size_rec = "10 size=4\n";
    let pax_payload = format!("{path_rec}{size_rec}");
    let mut pax_tar = ScratchBuf::with_capacity(4096);
    encode_tar_header(
        "PaxHeaders/item",
        pax_payload.len() as u64,
        0o644,
        false,
        &mut pax_tar,
    )
    .expect("pax hdr");
    {
        let raw = pax_tar.as_mut_vec();
        raw[156] = b'x';
        finalize_checksum(&mut raw[..512]);
    }
    pax_tar.push_bytes(pax_payload.as_bytes());
    encode_tar_padding(pax_payload.len() as u64, &mut pax_tar);
    encode_tar_header("placeholder", 0, 0o644, false, &mut pax_tar).expect("pax file hdr");
    pax_tar.push_bytes(b"PAX!");
    encode_tar_padding(4, &mut pax_tar);
    encode_tar_end_of_archive(&mut pax_tar);

    let mut reader = TarReader::new();
    reader.feed(pax_tar.as_slice()).expect("feed pax");
    let entry = reader.next_entry().expect("pax entry").expect("some pax");
    assert_eq!(entry.path, pax_path);
    assert_eq!(entry.size, 4);
    assert_eq!(entry.data, b"PAX!");

    // PAX path traversal must still be rejected.
    let evil_pax = "16 path=../evil\n";
    let mut evil_tar = ScratchBuf::with_capacity(2048);
    encode_tar_header(
        "PaxHeaders/evil",
        evil_pax.len() as u64,
        0o644,
        false,
        &mut evil_tar,
    )
    .expect("evil pax hdr");
    {
        let raw = evil_tar.as_mut_vec();
        raw[156] = b'x';
        finalize_checksum(&mut raw[..512]);
    }
    evil_tar.push_bytes(evil_pax.as_bytes());
    encode_tar_padding(evil_pax.len() as u64, &mut evil_tar);
    encode_tar_header("safe.txt", 0, 0o644, false, &mut evil_tar).expect("safe hdr");
    encode_tar_end_of_archive(&mut evil_tar);
    let mut reader = TarReader::new();
    reader.feed(evil_tar.as_slice()).expect("feed evil pax");
    assert_eq!(
        reader
            .next_entry()
            .expect_err("reject pax traversal")
            .kind(),
        StreamErrorKind::InvalidTarPath
    );

    // 3. GNU oldgnu (`ustar  \0`) atime bytes at offset 345 must NOT corrupt path.
    let mut oldgnu = ScratchBuf::with_capacity(2048);
    encode_tar_header("gnufile.txt", 3, 0o644, false, &mut oldgnu).expect("oldgnu hdr");
    {
        let raw = oldgnu.as_mut_vec();
        raw[257..265].copy_from_slice(b"ustar  \0");
        raw[345..357].copy_from_slice(b"14567012345\0"); // GNU atime field
        finalize_checksum(&mut raw[..512]);
    }
    oldgnu.push_bytes(b"gnu");
    encode_tar_padding(3, &mut oldgnu);
    encode_tar_end_of_archive(&mut oldgnu);

    let mut reader = TarReader::new();
    reader.feed(oldgnu.as_slice()).expect("feed oldgnu");
    let entry = reader.next_entry().expect("oldgnu").expect("some oldgnu");
    assert_eq!(entry.path, "gnufile.txt");
    assert_eq!(entry.data, b"gnu");

    // 4. >= 8 GiB size uses GNU base-256 binary encoding (never silently truncates to 0).
    let mut big_hdr = ScratchBuf::with_capacity(1024);
    let eight_gib: u64 = 1u64 << 33;
    encode_tar_header("big.bin", eight_gib, 0o644, false, &mut big_hdr).expect("big hdr");
    assert_eq!(big_hdr.as_slice()[124], 0x80);
    assert_eq!(&big_hdr.as_slice()[128..136], &eight_gib.to_be_bytes());
    let mut reader = TarReader::new();
    reader.feed(big_hdr.as_slice()).expect("feed big");
    assert_eq!(
        reader
            .next_entry()
            .expect_err("reject >max_entry_size")
            .kind(),
        StreamErrorKind::FrameTooLarge
    );
}
