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
    ChannelId, ResizeEvent, SpdyControlType, SpdyDecoder, SpdyFrameRef, SpdyHeaderEncoder,
    StreamErrorKind, TarEntryKind, TarReader, WsDecoder, WsFrameRef, WsOpcode, compute_ws_accept,
    decode_error_channel_exit_code, decode_error_channel_status, decode_resize_frame,
    encode_resize_frame, encode_spdy_data_frame, encode_spdy_ping, encode_spdy_rst_stream,
    encode_spdy_syn_stream_stored, encode_spdy_window_update, encode_tar_end_of_archive,
    encode_tar_header, encode_tar_padding, encode_ws_client_frame, encode_ws_key, generate_ws_key,
    sanitize_tar_path, verify_ws_accept,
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
            ("streamType".to_owned(), "request".to_owned()),
            ("port".to_owned(), "8080".to_owned()),
            ("requestID".to_owned(), "7".to_owned()),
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
    for bad in ["", "/abs", "../up", "a/../../escape", "nul\0byte"] {
        assert_eq!(
            sanitize_tar_path(bad).expect_err("reject path").kind(),
            StreamErrorKind::InvalidTarPath
        );
    }
}

fn retag_as_symlink(out: &mut ScratchBuf, target: &str) {
    let header = out.as_mut_vec();
    header[156] = b'2';
    header[157..157 + target.len()].copy_from_slice(target.as_bytes());
    for byte in &mut header[148..156] {
        *byte = b' ';
    }
    let sum: u64 = header[..512].iter().map(|&byte| u64::from(byte)).sum();
    let field = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(field.as_bytes());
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
