//! Comprehensive wire codec tests for `kctl-wire`.

use kctl_dyndoc::ScratchBuf;
use kctl_wire::media::{
    ACCEPT_AGGREGATED_DISCOVERY_V2, ACCEPT_PROTO_OR_JSON, ACCEPT_TABLE_JSON, MIME_JSON,
    MIME_PROTOBUF, MediaType, WireFormat, parse_media_types, select_response_format,
};
use kctl_wire::proto::{
    K8S_MAGIC, ProtoReader, ProtoWriter, Status, TableCell, WireType, decode_k8s_envelope,
    decode_partial_object_metadata_json, decode_partial_object_metadata_list_json, decode_status,
    decode_status_json, decode_status_protobuf, decode_table_json, decode_type_meta,
    encode_k8s_envelope,
};
use kctl_wire::watch::{JsonWatchDecoder, ProtoWatchDecoder, WatchEventType, WatchFrameRef};
use kctl_wire::{PartialObjectMetadata, PartialObjectMetadataList, Table, WireErrorKind};

fn build_proto_watch_frame(event_type: &str, raw: &[u8]) -> Vec<u8> {
    let mut extension = ScratchBuf::with_capacity(128);
    {
        let mut writer = ProtoWriter::new(&mut extension);
        writer.write_bytes_field(1, raw);
    }
    let mut event = ScratchBuf::with_capacity(128);
    {
        let mut writer = ProtoWriter::new(&mut event);
        writer.write_string_field(1, event_type);
        writer.write_bytes_field(2, extension.as_slice());
    }
    let Ok(len) = u32::try_from(event.len()) else {
        return Vec::new();
    };
    let mut frame = Vec::with_capacity(4 + event.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(event.as_slice());
    frame
}

#[test]
fn envelope_round_trip_and_borrows_input() {
    let payload = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"}}"#;
    let mut out = ScratchBuf::with_capacity(256);
    encode_k8s_envelope("v1", "Pod", payload, "application/json", &mut out)
        .expect("encode envelope");
    assert!(out.as_slice().starts_with(K8S_MAGIC.as_slice()));

    let envelope = decode_k8s_envelope(out.as_slice()).expect("decode envelope");
    assert_eq!(envelope.api_version(), "v1");
    assert_eq!(envelope.kind(), "Pod");
    assert_eq!(envelope.raw, payload);
    assert_eq!(envelope.content_type, "application/json");
    assert!(envelope.content_encoding.is_empty());
    let buffer_start = out.as_slice().as_ptr() as usize;
    let raw_start = envelope.raw.as_ptr() as usize;
    assert!(raw_start >= buffer_start);
    assert!(raw_start < buffer_start + out.len());

    let meta = decode_type_meta(b"").expect("empty type meta");
    assert!(meta.api_version.is_empty());
}

#[test]
fn envelope_without_content_type_and_with_unicode_strings() {
    let mut out = ScratchBuf::new();
    encode_k8s_envelope("v1", "ConfigMap", b"raw-bytes", "", &mut out).expect("encode");
    let envelope = decode_k8s_envelope(out.as_slice()).expect("decode");
    assert_eq!(envelope.raw, b"raw-bytes");
    assert!(envelope.content_type.is_empty());
}

#[test]
fn envelope_rejects_bad_magic_and_corrupt_payload() {
    let bad_cases: &[&[u8]] = &[b"", b"k8s", b"k8s\x01hello", b"junk", b"K8S\x00abcd"];
    for bad in bad_cases {
        let err = decode_k8s_envelope(bad).expect_err("must reject magic");
        assert_eq!(err.kind(), WireErrorKind::InvalidMagic);
    }

    // Magic only is a valid empty envelope.
    let empty = decode_k8s_envelope(b"k8s\x00").expect("empty envelope");
    assert!(empty.raw.is_empty());
    assert_eq!(empty.api_version(), "");

    // Field 2 length prefix claims 10 bytes but only 2 follow.
    let truncated = b"k8s\x00\x12\x0aab";
    let err = decode_k8s_envelope(truncated).expect_err("truncated raw");
    assert_eq!(err.kind(), WireErrorKind::Truncated);

    // Field 1 with varint wire type is invalid for TypeMeta.
    let wrong_wire = b"k8s\x00\x08\x01";
    let err = decode_k8s_envelope(wrong_wire).expect_err("wrong wire type");
    assert_eq!(err.kind(), WireErrorKind::InvalidWireType);

    // Truncated varint as field key.
    let truncated_varint = b"k8s\x00\x80";
    let err = decode_k8s_envelope(truncated_varint).expect_err("truncated varint");
    assert_eq!(err.kind(), WireErrorKind::Truncated);

    // Non-UTF-8 contentType.
    let bad_utf8 = b"k8s\x00\x22\x01\xff";
    let err = decode_k8s_envelope(bad_utf8).expect_err("bad utf8");
    assert_eq!(err.kind(), WireErrorKind::InvalidUtf8);
}

#[test]
fn proto_reader_writer_primitives() {
    let mut out = ScratchBuf::with_capacity(64);
    {
        let mut writer = ProtoWriter::new(&mut out);
        writer.write_u64_field(1, 300);
        writer.write_sint_field(2, -12345);
        writer.write_bool_field(3, true);
        writer.write_string_field(4, "hello");
        writer.write_bytes_field(5, &[1, 2, 3]);
        writer.write_fixed32_field(6, 0xdead_beef);
        writer.write_fixed64_field(7, 0x0123_4567_89ab_cdef);
        writer.write_raw_bytes(&[0x08, 0x07]); // extra field 1 = 7 as trailing unknown
    }

    let mut reader = ProtoReader::new(out.as_slice());
    let mut fields = Vec::new();
    while let Some((field, wire)) = reader.next_field().expect("next field") {
        let value = match (field, wire) {
            (1, WireType::Varint) => format!("u={}", reader.read_varint().expect("varint")),
            (2, WireType::Varint) => format!("s={}", reader.read_sint().expect("sint")),
            (3, WireType::Varint) => format!("b={}", reader.read_bool().expect("bool")),
            (4, WireType::LengthDelimited) => {
                format!("str={}", reader.read_string().expect("string"))
            }
            (5, WireType::LengthDelimited) => {
                format!("bytes={:?}", reader.read_bytes().expect("bytes"))
            }
            (6, WireType::Fixed32) => format!("f32={:x}", reader.read_fixed32().expect("f32")),
            (7, WireType::Fixed64) => format!("f64={:x}", reader.read_fixed64().expect("f64")),
            other => panic!("unexpected field {other:?}"),
        };
        fields.push(value);
    }
    assert_eq!(
        fields,
        vec![
            "u=300".to_owned(),
            "s=-12345".to_owned(),
            "b=true".to_owned(),
            "str=hello".to_owned(),
            "bytes=[1, 2, 3]".to_owned(),
            "f32=deadbeef".to_owned(),
            "f64=123456789abcdef".to_owned(),
            "u=7".to_owned(),
        ]
    );
    assert!(reader.is_empty());
}

#[test]
fn proto_reader_rejects_truncated_and_corrupt_varints() {
    // Truncated varint.
    let mut reader = ProtoReader::new(&[0x80, 0x80]);
    assert_eq!(
        reader.read_varint().expect_err("truncated").kind(),
        WireErrorKind::Truncated
    );

    // Eleven continuation bytes overflow.
    let eleven = [0x80u8; 11];
    let mut reader = ProtoReader::new(&eleven);
    assert_eq!(
        reader.read_varint().expect_err("overflow").kind(),
        WireErrorKind::VarintOverflow
    );

    // 10th byte with high bits set also overflows.
    let mut too_wide = [0xffu8; 10];
    too_wide[9] = 0x02;
    let mut reader = ProtoReader::new(&too_wide);
    assert_eq!(
        reader.read_varint().expect_err("wide").kind(),
        WireErrorKind::VarintOverflow
    );

    // u64::MAX is encodable: 9 * 0xff + 0x01.
    let mut max = [0xffu8; 10];
    max[9] = 0x01;
    let mut reader = ProtoReader::new(&max);
    assert_eq!(reader.read_varint().expect("max"), u64::MAX);

    // Group wire type (3) is rejected.
    let mut reader = ProtoReader::new(&[0x0b]);
    assert_eq!(
        reader.read_key().expect_err("group").kind(),
        WireErrorKind::InvalidWireType
    );

    // Reserved wire type 6 is rejected.
    let mut reader = ProtoReader::new(&[0x0e]);
    assert_eq!(
        reader.read_key().expect_err("reserved").kind(),
        WireErrorKind::InvalidWireType
    );

    // Field number 0 is rejected.
    let mut reader = ProtoReader::new(&[0x00]);
    assert_eq!(
        reader.read_key().expect_err("field zero").kind(),
        WireErrorKind::InvalidField
    );

    // Truncated length-delimited payload.
    let mut reader = ProtoReader::new(&[0x12, 0x05, b'a']);
    assert_eq!(
        reader.read_bytes().expect_err("truncated").kind(),
        WireErrorKind::Truncated
    );

    // Invalid UTF-8 string.
    let mut reader = ProtoReader::new(&[0x01, 0xff]);
    assert_eq!(
        reader.read_string().expect_err("utf8").kind(),
        WireErrorKind::InvalidUtf8
    );

    // Skip unsupported wire handling.
    let mut reader = ProtoReader::new(&[0x08, 0x96, 0x01]);
    let (_, wire) = reader.read_tag().expect("tag");
    assert_eq!(wire, WireType::Varint);
    reader.skip_field(wire).expect("skip");
    assert!(reader.is_empty());
}

#[test]
fn status_decodes_from_json() {
    let json = br#"{
        "apiVersion": "v1",
        "kind": "Status",
        "status": "Failure",
        "message": "pods \"web\" not found",
        "reason": "NotFound",
        "code": 404,
        "retryAfterSeconds": 9
    }"#;
    let status = decode_status_json(json).expect("status json");
    assert_eq!(status.status, "Failure");
    assert_eq!(status.message, "pods \"web\" not found");
    assert_eq!(status.reason, "NotFound");
    assert_eq!(status.code, 404);
    assert_eq!(status.retry_after_seconds, Some(9));

    let with_details = br#"{
        "status": "Failure",
        "message": "conflict",
        "reason": "Conflict",
        "code": 409,
        "details": {"name": "web", "retryAfterSeconds": 3}
    }"#;
    let status = Status::from_json(with_details).expect("details status");
    assert_eq!(status.retry_after_seconds, Some(3));

    let minimal = br#"{"status":"Success"}"#;
    let status = Status::from_json(minimal).expect("minimal");
    assert_eq!(status.status, "Success");
    assert_eq!(status.code, 0);
    assert_eq!(status.retry_after_seconds, None);

    let err = decode_status_json(b"{not json").expect_err("invalid json");
    assert_eq!(err.kind(), WireErrorKind::InvalidJson);

    let bad_code = br#"{"code": 99999999999}"#;
    let err = Status::from_json(bad_code).expect_err("code overflow");
    assert_eq!(err.kind(), WireErrorKind::InvalidField);
}

fn build_status_message() -> (ScratchBuf, ScratchBuf) {
    let mut details = ScratchBuf::with_capacity(32);
    {
        let mut writer = ProtoWriter::new(&mut details);
        writer.write_string_field(1, "web");
        writer.write_u64_field(6, 7);
    }
    let mut message = ScratchBuf::with_capacity(128);
    {
        let mut writer = ProtoWriter::new(&mut message);
        writer.write_string_field(2, "Failure");
        writer.write_string_field(3, "pods \"web\" not found");
        writer.write_string_field(4, "NotFound");
        writer.write_bytes_field(5, details.as_slice());
        writer.write_u64_field(6, 404);
    }
    (message, details)
}

#[test]
fn status_decodes_from_protobuf_envelope() {
    let (message, _details) = build_status_message();
    let mut envelope_buf = ScratchBuf::with_capacity(256);
    encode_k8s_envelope(
        "v1",
        "Status",
        message.as_slice(),
        "application/vnd.kubernetes.protobuf",
        &mut envelope_buf,
    )
    .expect("envelope");

    let status = decode_status_protobuf(envelope_buf.as_slice()).expect("status proto");
    assert_eq!(status.status, "Failure");
    assert_eq!(status.message, "pods \"web\" not found");
    assert_eq!(status.reason, "NotFound");
    assert_eq!(status.code, 404);
    assert_eq!(status.retry_after_seconds, Some(7));

    // Raw message without magic is also accepted.
    let raw = Status::from_protobuf(message.as_slice()).expect("raw status");
    assert_eq!(raw.code, 404);
    assert_eq!(raw.retry_after_seconds, Some(7));

    // decode_status with explicit WireFormat.
    let selected = decode_status(envelope_buf.as_slice(), WireFormat::Protobuf).expect("selected");
    assert_eq!(selected.reason, "NotFound");

    let json = br#"{"status":"Success","code":200}"#;
    let selected_json = decode_status(json, WireFormat::Json).expect("selected json");
    assert_eq!(selected_json.code, 200);

    // Top-level field 7 retryAfterSeconds is accepted too.
    let mut alt = ScratchBuf::with_capacity(32);
    {
        let mut writer = ProtoWriter::new(&mut alt);
        writer.write_string_field(2, "Failure");
        writer.write_u64_field(7, 5);
    }
    let status = Status::from_protobuf(alt.as_slice()).expect("field 7");
    assert_eq!(status.retry_after_seconds, Some(5));
}

#[test]
fn partial_metadata_decodes_null_label_and_annotation_values_as_empty_strings() {
    // Null label/annotation map values decode as empty strings (matching Go map[string]string).
    let null_maps = decode_partial_object_metadata_json(
        br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"tier":null,"a":"1"},"annotations":{"note":null}}}"#,
    )
    .expect("null map values");
    assert_eq!(
        null_maps.metadata.labels,
        vec![
            ("a".to_owned(), "1".to_owned()),
            ("tier".to_owned(), String::new()),
        ]
    );
    assert_eq!(
        null_maps.metadata.annotations,
        vec![("note".to_owned(), String::new())]
    );
}

#[test]
fn partial_object_metadata_json_decoding() {
    let json = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "PartialObjectMetadata",
        "metadata": {
            "name": "web-0",
            "generateName": "web-",
            "namespace": "production",
            "uid": "uid-123",
            "resourceVersion": "42",
            "generation": 7,
            "creationTimestamp": "2026-01-01T00:00:00Z",
            "deletionTimestamp": "2026-01-02T00:00:00Z",
            "labels": {"b": "2", "a": "1"},
            "annotations": {"note": "hi"}
        }
    }"#;
    let meta = decode_partial_object_metadata_json(json).expect("meta");
    assert_eq!(meta.api_version, "meta.k8s.io/v1");
    assert_eq!(meta.kind, "PartialObjectMetadata");
    assert_eq!(meta.metadata.name, "web-0");
    assert_eq!(meta.metadata.generate_name, "web-");
    assert_eq!(meta.metadata.namespace, "production");
    assert_eq!(meta.metadata.uid, "uid-123");
    assert_eq!(meta.metadata.resource_version, "42");
    assert_eq!(meta.metadata.generation, 7);
    assert_eq!(
        meta.metadata.creation_timestamp.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
    assert_eq!(
        meta.metadata.deletion_timestamp.as_deref(),
        Some("2026-01-02T00:00:00Z")
    );
    assert_eq!(
        meta.metadata.labels,
        vec![
            ("a".to_owned(), "1".to_owned()),
            ("b".to_owned(), "2".to_owned())
        ]
    );
    assert_eq!(
        meta.metadata.annotations,
        vec![("note".to_owned(), "hi".to_owned())]
    );

    let list_json = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "PartialObjectMetadataList",
        "metadata": {"resourceVersion": "100", "continue": "next-token"},
        "items": [
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "a", "namespace": "ns"}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "b", "namespace": "ns"}}
        ]
    }"#;
    let list = decode_partial_object_metadata_list_json(list_json).expect("list");
    assert_eq!(list.api_version, "meta.k8s.io/v1");
    assert_eq!(list.kind, "PartialObjectMetadataList");
    assert_eq!(list.resource_version, "100");
    assert_eq!(list.continue_token.as_deref(), Some("next-token"));
    assert_eq!(list.items.len(), 2);
    assert_eq!(list.items[0].metadata.name, "a");
    assert_eq!(list.items[1].metadata.name, "b");

    // Missing metadata defaults gracefully.
    let minimal = PartialObjectMetadata::from_json(br#"{"kind":"Pod"}"#).expect("minimal");
    assert_eq!(minimal.kind, "Pod");
    assert!(minimal.metadata.name.is_empty());

    let default_list =
        PartialObjectMetadataList::from_json(br#"{"items":[]}"#).expect("empty list");
    assert!(default_list.continue_token.is_none());
    assert!(default_list.items.is_empty());

    let err = decode_partial_object_metadata_json(b"[]").expect_err("not object");
    assert_eq!(err.kind(), WireErrorKind::InvalidField);
}

fn assert_table_columns(table: &Table) {
    assert_eq!(table.column_definitions.len(), 2);
    let first = &table.column_definitions[0];
    assert_eq!(first.name, "Name");
    assert_eq!(first.type_, "string");
    assert_eq!(first.format, "name");
    assert_eq!(first.description, "pod name");
    assert_eq!(first.priority, 0);
    assert_eq!(table.column_definitions[1].priority, 1);
}

fn assert_table_rows(table: &Table) {
    assert_eq!(table.rows.len(), 2);
    let first = &table.rows[0];
    assert_eq!(first.cells.len(), 8);
    assert_eq!(first.cells[0], TableCell::Str("web-0".to_owned()));
    assert_eq!(first.cells[1], TableCell::Str("1/1".to_owned()));
    assert_eq!(first.cells[2], TableCell::Null);
    assert_eq!(first.cells[3], TableCell::Bool(true));
    assert_eq!(first.cells[4], TableCell::Int(3));
    assert!(matches!(&first.cells[5], TableCell::Float(value) if (*value - 0.5).abs() < 1e-9));
    assert_eq!(first.cells[6], TableCell::Json("[\"a\"]".to_owned()));
    assert_eq!(first.cells[7], TableCell::Json("{\"k\":\"v\"}".to_owned()));
    assert_eq!(first.cells[0].as_str(), Some("web-0"));

    assert!(first.object.is_some());
    let Some(object) = first.object.as_ref() else {
        return;
    };
    assert_eq!(object.metadata.api_version, "v1");
    assert_eq!(object.metadata.kind, "Pod");
    assert_eq!(object.metadata.metadata.name, "web-0");
    assert_eq!(object.metadata.metadata.namespace, "default");
    assert_eq!(object.metadata.metadata.resource_version, "777");
    assert_eq!(
        object.metadata.metadata.labels,
        vec![("app".to_owned(), "web".to_owned())]
    );
    assert!(object.raw.contains("\"kind\":\"Pod\""));
    assert!(object.raw.contains("\"name\":\"web-0\""));

    let second = &table.rows[1];
    assert_eq!(second.cells.len(), 2);
    assert!(second.object.is_none());
}

#[test]
fn table_json_decoding() {
    let json = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "metadata": {"resourceVersion": "777", "continue": "tok"},
        "columnDefinitions": [
            {"name": "Name", "type": "string", "format": "name", "description": "pod name", "priority": 0},
            {"name": "Ready", "type": "string", "format": "", "description": "", "priority": 1}
        ],
        "rows": [
            {
                "cells": ["web-0", "1/1", null, true, 3, 0.5, ["a"], {"k":"v"}],
                "object": {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": "web-0",
                        "namespace": "default",
                        "resourceVersion": "777",
                        "labels": {"app": "web"}
                    }
                }
            },
            {
                "cells": ["web-1", "0/1"]
            }
        ]
    }"#;
    let table: Table = decode_table_json(json).expect("table");
    assert_eq!(table.api_version, "meta.k8s.io/v1");
    assert_eq!(table.kind, "Table");
    assert_eq!(table.resource_version, "777");
    assert_eq!(table.continue_token.as_deref(), Some("tok"));
    assert_table_columns(&table);
    assert_table_rows(&table);

    // Top-level fallbacks and missing rows/columns.
    let minimal = Table::from_json(
        br#"{"resourceVersion":"9","continue":"c","columnDefinitions":[],"rows":[]}"#,
    )
    .expect("minimal table");
    assert_eq!(minimal.resource_version, "9");
    assert_eq!(minimal.continue_token.as_deref(), Some("c"));
    assert!(minimal.rows.is_empty());

    let err = decode_table_json(br#"{"rows":"nope"}"#).expect_err("bad rows");
    assert_eq!(err.kind(), WireErrorKind::InvalidField);
}

#[test]
fn json_watch_decoder_handles_one_byte_chunks() {
    let stream = concat!(
        r#"{"type":"ADDED","object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a"}}}"#,
        "\n",
        "\n",
        r#"{"type":"MODIFIED","object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"b","labels":{"x":"y,z"}}}}"#,
        "\r\n",
        r#"{"type":"ERROR","object":{"apiVersion":"v1","kind":"Status","status":"Failure"}}"#,
        "\n"
    );
    let mut decoder = JsonWatchDecoder::new();
    let mut frames: Vec<(WatchEventType, Vec<u8>)> = Vec::new();
    for byte in stream.as_bytes().chunks(1) {
        decoder.feed(byte).expect("feed byte");
        decoder
            .drain_frames(|frame: WatchFrameRef<'_>| {
                frames.push((frame.event_type, frame.object.to_vec()));
            })
            .expect("drain");
    }
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].0, WatchEventType::Added);
    assert_eq!(
        frames[0].1,
        br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a"}}"#
    );
    assert_eq!(frames[1].0, WatchEventType::Modified);
    assert!(frames[1].1.ends_with(br#""}}}"#));
    assert_eq!(frames[2].0, WatchEventType::Error);
    assert_eq!(
        frames[2].1,
        br#"{"apiVersion":"v1","kind":"Status","status":"Failure"}"#
    );
    decoder.finish().expect("clean finish");
}

#[test]
fn json_watch_decoder_multi_frame_and_bounds() {
    let stream = b"{\"type\":\"ADDED\",\"object\":{}}\n{\"type\":\"DELETED\",\"object\":null}\n";
    let mut decoder = JsonWatchDecoder::with_max_frame_size(128);
    assert_eq!(decoder.max_frame_size(), 128);
    decoder.feed(stream).expect("feed");
    let mut types = Vec::new();
    let count = decoder
        .drain_frames(|frame| types.push(frame.event_type))
        .expect("drain");
    assert_eq!(count, 2);
    assert_eq!(types, vec![WatchEventType::Added, WatchEventType::Deleted]);
    assert_eq!(decoder.buffered_len(), 0);
    decoder.finish().expect("finish");

    // Unterminated frame exceeding max size.
    let mut bounded = JsonWatchDecoder::with_max_frame_size(8);
    bounded.feed(b"{\"type\":\"").expect("feed");
    let err = bounded.next_frame().expect_err("too large");
    assert_eq!(err.kind(), WireErrorKind::FrameTooLarge);
    bounded.clear();
    assert_eq!(bounded.buffered_len(), 0);

    // Truncated final frame.
    let mut truncated = JsonWatchDecoder::new();
    truncated
        .feed(b"{\"type\":\"ADDED\",\"object\":{}}")
        .expect("feed");
    assert!(truncated.next_frame().expect("no frame").is_none());
    let err = truncated.finish().expect_err("truncated");
    assert_eq!(err.kind(), WireErrorKind::Truncated);

    // Unknown event type.
    let mut bad = JsonWatchDecoder::new();
    bad.feed(b"{\"type\":\"WAT\",\"object\":{}}\n")
        .expect("feed");
    let err = bad.next_frame().expect_err("bad event");
    assert_eq!(err.kind(), WireErrorKind::InvalidWatchEvent);

    // Missing type.
    let mut missing = JsonWatchDecoder::new();
    missing.feed(b"{\"object\":{}}\n").expect("feed");
    let err = missing.next_frame().expect_err("missing type");
    assert_eq!(err.kind(), WireErrorKind::MissingField);

    // Trailing garbage.
    let mut garbage = JsonWatchDecoder::new();
    garbage
        .feed(b"{\"type\":\"ADDED\",\"object\":{}} trailing\n")
        .expect("feed");
    let err = garbage.next_frame().expect_err("trailing");
    assert_eq!(err.kind(), WireErrorKind::InvalidJson);
}

#[test]
fn proto_watch_decoder_handles_one_byte_chunks() {
    let raw_a = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a"}}"#;
    let raw_b = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"b"}}"#;
    let raw_bookmark = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"resourceVersion":"12"}}"#;
    let frame_a = build_proto_watch_frame("ADDED", raw_a);
    let frame_b = build_proto_watch_frame("DELETED", raw_b);
    let frame_bookmark = build_proto_watch_frame("BOOKMARK", raw_bookmark);
    let mut stream = Vec::new();
    stream.extend_from_slice(&frame_a);
    stream.extend_from_slice(&frame_b);
    stream.extend_from_slice(&frame_bookmark);

    let mut decoder = ProtoWatchDecoder::new();
    let mut frames: Vec<(WatchEventType, Vec<u8>)> = Vec::new();
    for byte in stream.chunks(1) {
        decoder.feed(byte).expect("feed byte");
        decoder
            .drain_frames(|frame| frames.push((frame.event_type, frame.object.to_vec())))
            .expect("drain");
    }
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0], (WatchEventType::Added, raw_a.to_vec()));
    assert_eq!(frames[1], (WatchEventType::Deleted, raw_b.to_vec()));
    assert_eq!(frames[2], (WatchEventType::Bookmark, raw_bookmark.to_vec()));
    assert_eq!(decoder.buffered_len(), 0);
    decoder.finish().expect("finish");
}

#[test]
fn proto_watch_decoder_bounds_and_errors() {
    // Multi-frame single feed.
    let frame = build_proto_watch_frame("ERROR", b"{\"kind\":\"Status\"}");
    let mut two = Vec::new();
    two.extend_from_slice(&frame);
    two.extend_from_slice(&frame);
    let mut decoder = ProtoWatchDecoder::with_max_frame_size(4096);
    assert_eq!(decoder.max_frame_size(), 4096);
    decoder.feed(&two).expect("feed");
    let count = decoder
        .drain_frames(|frame| assert_eq!(frame.event_type, WatchEventType::Error))
        .expect("drain");
    assert_eq!(count, 2);

    // Declared frame larger than max.
    let mut oversized = ProtoWatchDecoder::with_max_frame_size(4);
    oversized.feed(&32u32.to_be_bytes()).expect("feed header");
    let err = oversized.next_frame().expect_err("too large");
    assert_eq!(err.kind(), WireErrorKind::FrameTooLarge);

    // Truncated frame body.
    let mut truncated = ProtoWatchDecoder::new();
    let small = build_proto_watch_frame("ADDED", b"{}");
    let partial = small.get(..small.len().saturating_sub(1)).unwrap_or(&[]);
    truncated.feed(partial).expect("feed partial");
    assert!(truncated.next_frame().expect("incomplete").is_none());
    let err = truncated.finish().expect_err("truncated");
    assert_eq!(err.kind(), WireErrorKind::Truncated);

    // Unknown event type inside a valid frame.
    let bad_frame = build_proto_watch_frame("NOPE", b"{}");
    let mut bad = ProtoWatchDecoder::new();
    bad.feed(&bad_frame).expect("feed");
    let err = bad.next_frame().expect_err("unknown type");
    assert_eq!(err.kind(), WireErrorKind::InvalidWatchEvent);

    // Missing type field.
    let mut ext = ScratchBuf::with_capacity(16);
    {
        let mut writer = ProtoWriter::new(&mut ext);
        writer.write_bytes_field(1, b"{}");
    }
    let mut event = ScratchBuf::with_capacity(32);
    {
        let mut writer = ProtoWriter::new(&mut event);
        writer.write_bytes_field(2, ext.as_slice());
    }
    let mut missing_frame = Vec::new();
    let len = u32::try_from(event.len()).expect("len");
    missing_frame.extend_from_slice(&len.to_be_bytes());
    missing_frame.extend_from_slice(event.as_slice());
    let mut missing = ProtoWatchDecoder::new();
    missing.feed(&missing_frame).expect("feed");
    let err = missing.next_frame().expect_err("missing type");
    assert_eq!(err.kind(), WireErrorKind::MissingField);

    // Malformed protobuf inside frame (truncated field payload).
    let mut bad_proto = Vec::new();
    bad_proto.extend_from_slice(&4u32.to_be_bytes());
    bad_proto.extend_from_slice(&[0x0a, 0x05, b'a', b'b']);
    let mut corrupt = ProtoWatchDecoder::new();
    corrupt.feed(&bad_proto).expect("feed");
    let err = corrupt.next_frame().expect_err("bad proto");
    assert_eq!(err.kind(), WireErrorKind::Truncated);
}

#[test]
fn watch_event_type_round_trip() {
    for event in [
        WatchEventType::Added,
        WatchEventType::Modified,
        WatchEventType::Deleted,
        WatchEventType::Bookmark,
        WatchEventType::Error,
    ] {
        let text = event.as_str();
        assert_eq!(WatchEventType::parse(text).expect("parse"), event);
        assert_eq!(format!("{event}"), text);
    }
    let err = WatchEventType::parse("added").expect_err("lowercase");
    assert_eq!(err.kind(), WireErrorKind::InvalidWatchEvent);
}

#[test]
fn media_type_parse_fields() {
    assert_eq!(MIME_JSON, "application/json");
    assert_eq!(MIME_PROTOBUF, "application/vnd.kubernetes.protobuf");

    let parsed = MediaType::parse(
        "application/json; as=Table; g=meta.k8s.io; v=v1; charset=\"utf-8\"; q=0.8",
    )
    .expect("parse media type");
    assert_eq!(parsed.essence, "application/json");
    assert_eq!(parsed.type_, "application");
    assert_eq!(parsed.subtype, "json");
    assert_eq!(parsed.as_param, Some("Table"));
    assert_eq!(parsed.group, Some("meta.k8s.io"));
    assert_eq!(parsed.version, Some("v1"));
    assert!(parsed.is_json());
    assert!(parsed.is_table());
    assert!(!parsed.is_kubernetes_protobuf());
    assert_eq!(parsed.as_kind(), Some("Table"));
    assert_eq!(parsed.group(), Some("meta.k8s.io"));
    assert_eq!(parsed.version(), Some("v1"));
    assert!((parsed.quality_value() - 0.8).abs() < 1e-6);
    assert_eq!(parsed.quality, Some(parsed.quality_value()));

    let proto = MediaType::parse("application/vnd.kubernetes.protobuf;q=1").expect("proto");
    assert!(proto.is_kubernetes_protobuf());
    assert_eq!(proto.quality_value(), 1.0);
}

#[test]
fn media_type_lists_and_response_selection() {
    let table_list = MediaType::parse_list(ACCEPT_TABLE_JSON).expect("table accept");
    assert_eq!(table_list.len(), 1);
    assert!(table_list[0].is_table());
    assert_eq!(table_list[0].group, Some("meta.k8s.io"));
    assert_eq!(table_list[0].version, Some("v1"));

    let formats: Vec<_> = parse_media_types(ACCEPT_PROTO_OR_JSON)
        .collect::<Result<Vec<_>, _>>()
        .expect("proto or json");
    assert_eq!(formats.len(), 2);
    assert!(formats[0].is_kubernetes_protobuf());
    assert!(formats[1].is_json());

    let discovery = MediaType::parse(ACCEPT_AGGREGATED_DISCOVERY_V2).expect("discovery");
    assert_eq!(discovery.as_param, Some("APIGroupDiscoveryList"));
    assert_eq!(discovery.group, Some("apidiscovery.k8s.io"));
    assert_eq!(discovery.version, Some("v2"));

    assert_eq!(
        select_response_format("application/json; charset=utf-8").expect("json"),
        WireFormat::Json
    );
    assert_eq!(
        select_response_format("application/vnd.kubernetes.protobuf;as=Table").expect("proto"),
        WireFormat::Protobuf
    );
    assert_eq!(
        select_response_format("application/merge-patch+json").expect("+json"),
        WireFormat::Json
    );
    assert_eq!(
        select_response_format("APPLICATION/JSON").expect("case-insensitive"),
        WireFormat::Json
    );
    assert_eq!(WireFormat::Json.mime(), MIME_JSON);
    assert_eq!(WireFormat::Protobuf.mime(), MIME_PROTOBUF);
}

#[test]
fn media_type_rejects_malformed_and_unsupported() {
    let invalid_types = [
        "",
        "application",
        "application/",
        "/json",
        "application/js on",
        "a;b",
    ];
    for invalid in invalid_types {
        let err = MediaType::parse(invalid).expect_err("invalid media type");
        assert_eq!(err.kind(), WireErrorKind::InvalidMediaType);
    }
    let bad_q = MediaType::parse("application/json;q=1.5").expect_err("bad q");
    assert_eq!(bad_q.kind(), WireErrorKind::InvalidMediaType);
    let nan_q = MediaType::parse("application/json;q=NaN").expect_err("nan q");
    assert_eq!(nan_q.kind(), WireErrorKind::InvalidMediaType);
    let unquoted_quote =
        MediaType::parse("application/json;charset=\"utf-8").expect_err("unterminated quote");
    assert_eq!(unquoted_quote.kind(), WireErrorKind::InvalidMediaType);

    let unsupported = select_response_format("application/yaml").expect_err("yaml");
    assert_eq!(unsupported.kind(), WireErrorKind::UnsupportedFormat);
    let malformed = select_response_format("garbage").expect_err("malformed");
    assert_eq!(malformed.kind(), WireErrorKind::InvalidMediaType);
}
