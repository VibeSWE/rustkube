#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;

const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The HEADERS block grpc-go 1.78 (`sample-device-plugin:1.8.0`, upstream
/// v1.37.3 e2e) sends for `Register` after dialing
/// `/var/lib/kubelet/device-plugins/kubelet.sock` with the passthrough
/// resolver (captured from the real image).
const GRPC_GO_REGISTER_BLOCK: &str = "8386459563b8632a4615f6966321360d263d4c6d2cc6424b6741a754587b8ec545868346a8b0f5b632d054aa2c3217b98855aba2d98d5215161eb6c65a0a95d072755f8b1d75d0620d263d4c4d65647a8a9acac8b4c7602bbaf2e040027465864d833505b11f";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut f = vec![len[1], len[2], len[3], kind, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Splits server-bound bytes back into frames: `(kind, flags, stream, payload)`.
fn frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let len = usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2]);
        let stream = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        out.push((bytes[3], bytes[4], stream, bytes[9..9 + len].to_vec()));
        bytes = &bytes[9 + len..];
    }
    out
}

fn field(name: &str, value: &str) -> (Vec<u8>, Vec<u8>) {
    (name.as_bytes().to_vec(), value.as_bytes().to_vec())
}

fn pairs(fields: &[Field]) -> Vec<(Vec<u8>, Vec<u8>)> {
    fields
        .iter()
        .map(|f| (f.name.clone(), f.value.clone()))
        .collect()
}

/// Canonical RFC 7541 Huffman encoder (test-only counterpart of the decoder).
fn huffman_encode(src: &[u8]) -> Vec<u8> {
    let mut codes = [(0u32, 0u8); 257];
    let (mut code, mut prev) = (0u32, 0u8);
    for &sym in &CANON.symbols {
        let len = HUFFMAN_LENGTHS[usize::from(sym)];
        code <<= len - prev;
        prev = len;
        codes[usize::from(sym)] = (code, len);
        code += 1;
    }
    let (mut acc, mut bits, mut out) = (0u64, 0u32, Vec::new());
    for &b in src {
        let (c, l) = codes[usize::from(b)];
        acc = acc << l | u64::from(c);
        bits += u32::from(l);
        while bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    if bits > 0 {
        let pad = 8 - bits;
        out.push(u8::try_from(((acc << pad) | ((1 << pad) - 1)) & 0xff).unwrap());
    }
    out
}

fn huff_literal(prefix_flags: u8, prefix_bits: u8, index: usize, value: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    write_int(&mut b, prefix_bits, prefix_flags, index);
    let h = huffman_encode(value);
    write_int(&mut b, 7, 0x80, h.len());
    b.extend_from_slice(&h);
    b
}

fn run(input: &[u8]) -> Vec<u8> {
    let mut r = Rewriter::new();
    let mut out = Vec::new();
    r.feed(input, &mut out).unwrap();
    out
}

#[test]
fn huffman_round_trips_every_byte_value() {
    let all: Vec<u8> = (0..=255u8).chain(b"%2Fvar%2Flib".iter().copied()).collect();
    for s in [
        &b""[..],
        b"a",
        b"localhost",
        b"%2Fvar%2Flib%2Fkubelet",
        &all,
    ] {
        let mut out = Vec::new();
        huffman_decode(&huffman_encode(s), &mut out).unwrap();
        assert_eq!(out, s);
    }
}

#[test]
fn huffman_rejects_bad_padding_and_eos() {
    // '0' is 00000 (5 bits): zero padding bits are invalid.
    assert!(huffman_decode(&[0b0000_0000], &mut Vec::new()).is_err());
    // A full byte of 1s is more than 7 padding bits.
    assert!(huffman_decode(&[0b0000_0111, 0xff], &mut Vec::new()).is_err());
    // EOS (30 ones) inside the string.
    assert!(huffman_decode(&[0xff, 0xff, 0xff, 0xfc], &mut Vec::new()).is_err());
    let mut ok = Vec::new();
    huffman_decode(&[0b0000_0111], &mut ok).unwrap();
    assert_eq!(ok, b"0");
}

#[test]
fn grpc_go_passthrough_authority_is_rewritten() {
    let block = unhex(GRPC_GO_REGISTER_BLOCK);
    let settings = frame(0x4, 0, 0, &[]);
    let headers = frame(TYPE_HEADERS, FLAG_END_HEADERS, 1, &block);
    let data = frame(0x0, FLAG_END_STREAM, 1, b"\0\0\0\0\x05hello");
    let mut input = PREFACE.to_vec();
    for f in [&settings, &headers, &data] {
        input.extend_from_slice(f);
    }

    // The original block is what makes `h2` reset the stream.
    let original = Decoder::new().decode(&block).unwrap();
    assert!(original.iter().any(authority_needs_fix), "{original:?}");

    let out = run(&input);
    assert_eq!(&out[..24], PREFACE);
    let got = frames(&out[24..]);
    assert_eq!(got.len(), 3);
    assert_eq!(got[0], (0x4, 0, 0, Vec::new()));
    assert_eq!(
        got[2],
        (0x0, FLAG_END_STREAM, 1, b"\0\0\0\0\x05hello".to_vec())
    );
    let (kind, flags, stream, payload) = &got[1];
    assert_eq!(
        (*kind, *flags, *stream),
        (TYPE_HEADERS, FLAG_END_HEADERS, 1)
    );
    let fields = Decoder::new().decode(payload).unwrap();
    assert_eq!(
        pairs(&fields),
        [
            field(":method", "POST"),
            field(":scheme", "http"),
            field(":path", "/v1beta1.Registration/Register"),
            field(":authority", "localhost"),
            field("content-type", "application/grpc"),
            field("user-agent", "grpc-go/1.78.0"),
            field("te", "trailers"),
        ]
    );
    assert!(!fields.iter().any(authority_needs_fix));
}

#[test]
fn valid_authority_passes_through_byte_for_byte() {
    let mut block = vec![0x83, 0x86, 0x84];
    block.extend(huff_literal(0x40, 6, 1, b"localhost"));
    let mut input = PREFACE.to_vec();
    input.extend(frame(
        TYPE_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &block,
    ));
    input.extend(frame(0x0, 0, 1, &[1, 2, 3]));
    assert_eq!(run(&input), input);
}

#[test]
fn dynamic_table_stays_consistent_across_the_switch() {
    let mut input = PREFACE.to_vec();
    // Block 1 (valid): indexes `x-a: 1` (becomes index 62); passes through.
    let mut b1 = vec![0x83, 0x86];
    b1.extend(huff_literal(0x40, 6, 1, b"localhost"));
    b1.push(0x40);
    write_string(&mut b1, b"x-a");
    write_string(&mut b1, b"1");
    let f1 = frame(TYPE_HEADERS, FLAG_END_HEADERS, 1, &b1);
    input.extend_from_slice(&f1);
    // Block 2: grpc-go authority (+ indexed `x-a`) -> rewriting starts.
    let mut b2 = vec![0x83, 0x86];
    b2.extend(huff_literal(0x40, 6, 1, b"%2Ftmp%2Fs.sock"));
    b2.push(0xbf); // index 63 = `x-a: 1` (the new authority entry is 62)
    input.extend(frame(TYPE_HEADERS, FLAG_END_HEADERS, 3, &b2));
    // Block 3: references only the dynamic table (62 = authority, 63 = x-a).
    let b3 = vec![0x83, 0x86, 0xbe, 0xbf];
    input.extend(frame(TYPE_HEADERS, FLAG_END_HEADERS, 5, &b3));

    let out = run(&input);
    assert_eq!(&out[24..24 + f1.len()], f1.as_slice(), "block 1 verbatim");
    let got = frames(&out[24 + f1.len()..]);
    assert_eq!(got.len(), 2);
    // The server keeps decoding with its own table, which saw only block 1.
    let mut server = Decoder::new();
    server.decode(&b1).unwrap();
    let want = [
        field(":method", "POST"),
        field(":scheme", "http"),
        field(":authority", "localhost"),
        field("x-a", "1"),
    ];
    assert_eq!(pairs(&server.decode(&got[0].3).unwrap()), want);
    assert_eq!(pairs(&server.decode(&got[1].3).unwrap()), want);
    assert_eq!((got[0].2, got[1].2), (3, 5));
}

#[test]
fn split_feeding_matches_whole_feeding() {
    let block = unhex(GRPC_GO_REGISTER_BLOCK);
    let mut input = PREFACE.to_vec();
    input.extend(frame(0x4, 0, 0, &[0, 3, 0, 0, 0, 100]));
    input.extend(frame(TYPE_HEADERS, FLAG_END_HEADERS, 1, &block));
    input.extend(frame(0x0, FLAG_END_STREAM, 1, &[7; 40]));
    let whole = run(&input);
    let mut r = Rewriter::new();
    let mut out = Vec::new();
    for b in &input {
        r.feed(std::slice::from_ref(b), &mut out).unwrap();
    }
    assert_eq!(out, whole);
}

#[test]
fn continuation_padding_priority_and_large_blocks() {
    let mut block = vec![0x83, 0x86];
    block.extend(huff_literal(0x40, 6, 1, b"%2Fa"));
    // A 20 KiB never-indexed value forces CONTINUATION on output too.
    let big = vec![b'v'; 20 * 1024];
    block.push(0x10);
    write_string(&mut block, b"x-big");
    write_string(&mut block, &big);
    let (head, tail) = block.split_at(10);
    let mut first = vec![3u8]; // pad length
    first.extend_from_slice(&[0x80, 0, 0, 0, 0x10]); // priority
    first.extend_from_slice(head);
    first.extend_from_slice(&[0, 0, 0]);
    let mut input = PREFACE.to_vec();
    input.extend(frame(
        TYPE_HEADERS,
        FLAG_PADDED | FLAG_PRIORITY | FLAG_END_STREAM,
        7,
        &first,
    ));
    input.extend(frame(TYPE_CONTINUATION, FLAG_END_HEADERS, 7, tail));

    let got = frames(&run(&input)[24..]);
    assert!(got.len() >= 2, "{}", got.len());
    assert_eq!(got[0].0, TYPE_HEADERS);
    assert_eq!(got[0].1, FLAG_END_STREAM | FLAG_PRIORITY);
    assert_eq!(&got[0].3[..5], &[0x80, 0, 0, 0, 0x10]);
    assert!(got.iter().all(|f| f.3.len() <= MAX_OUT_FRAME && f.2 == 7));
    assert!(got[1..].iter().all(|f| f.0 == TYPE_CONTINUATION));
    assert_eq!(got.last().unwrap().1 & FLAG_END_HEADERS, FLAG_END_HEADERS);
    let mut enc = got[0].3[5..].to_vec();
    for f in &got[1..] {
        enc.extend_from_slice(&f.3);
    }
    let fields = Decoder::new().decode(&enc).unwrap();
    assert_eq!(fields[2].value, b"localhost");
    assert_eq!(
        (fields[3].value.len(), fields[3].never_indexed),
        (big.len(), true)
    );
}

#[test]
fn malformed_sequences_are_connection_errors() {
    let mut input = PREFACE.to_vec();
    input.extend(frame(TYPE_HEADERS, 0, 1, &[0x83]));
    input.extend(frame(0x0, 0, 1, &[]));
    assert!(Rewriter::new().feed(&input, &mut Vec::new()).is_err());

    let mut input = PREFACE.to_vec();
    input.extend(frame(TYPE_CONTINUATION, FLAG_END_HEADERS, 1, &[0x83]));
    assert!(Rewriter::new().feed(&input, &mut Vec::new()).is_err());

    // Dynamic table size update above the advertised 4096.
    let mut block = Vec::new();
    write_int(&mut block, 5, 0x20, 8192);
    let mut input = PREFACE.to_vec();
    input.extend(frame(TYPE_HEADERS, FLAG_END_HEADERS, 1, &block));
    assert!(Rewriter::new().feed(&input, &mut Vec::new()).is_err());
}

#[tokio::test]
async fn adapter_rewrites_over_a_real_stream() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (mut client, server) = tokio::io::duplex(64);
    let block = unhex(GRPC_GO_REGISTER_BLOCK);
    let mut input = PREFACE.to_vec();
    input.extend(frame(TYPE_HEADERS, FLAG_END_HEADERS, 1, &block));
    let writer = tokio::spawn(async move {
        client.write_all(&input).await.unwrap();
        client.shutdown().await.unwrap();
        client
    });
    let mut fixed = AuthorityFix::new(server);
    let mut out = Vec::new();
    fixed.read_to_end(&mut out).await.unwrap();
    drop(writer.await.unwrap());
    let got = frames(&out[24..]);
    let fields = Decoder::new().decode(&got[0].3).unwrap();
    assert_eq!(
        fields[3],
        Field {
            name: b":authority".to_vec(),
            value: b"localhost".to_vec(),
            never_indexed: false,
        }
    );
}

/// Records the method of every call.
struct Recorder(std::sync::Mutex<Vec<String>>);

impl crate::server::GrpcHandler for Recorder {
    async fn call(
        &self,
        method: &str,
        _request: bytes::Bytes,
    ) -> Result<Vec<u8>, crate::status::Status> {
        self.0.lock().unwrap().push(method.to_owned());
        Ok(Vec::new())
    }
}

/// The served socket answers grpc-go's passthrough-dialed `Register` (the
/// stock device-plugin registration) instead of resetting the stream with
/// `PROTOCOL_ERROR`: upstream DRA e2e "supports extended resources together
/// with ResourceClaim" (sample-device-plugin crash-looped on `kubelet.sock`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_socket_answers_grpc_go_passthrough_register() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("kubelet.sock");
    let handler = std::sync::Arc::new(Recorder(std::sync::Mutex::new(Vec::new())));
    let srv = crate::server::serve_uds(&sock, std::sync::Arc::clone(&handler)).unwrap();
    let mut conn = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let mut req = PREFACE.to_vec();
    req.extend(frame(0x4, 0, 0, &[]));
    req.extend(frame(
        TYPE_HEADERS,
        FLAG_END_HEADERS,
        1,
        &unhex(GRPC_GO_REGISTER_BLOCK),
    ));
    req.extend(frame(0x0, FLAG_END_STREAM, 1, &[0, 0, 0, 0, 0]));
    conn.write_all(&req).await.unwrap();

    let mut decoder = Decoder::new();
    let mut fields = Vec::new();
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    'read: loop {
        let n = tokio::time::timeout_at(deadline, conn.read(&mut chunk))
            .await
            .expect("response before the deadline")
            .unwrap();
        assert_ne!(n, 0, "server closed the connection; got {fields:?}");
        buf.extend_from_slice(&chunk[..n]);
        while buf.len() >= 9 {
            let len = usize::from(buf[0]) << 16 | usize::from(buf[1]) << 8 | usize::from(buf[2]);
            if buf.len() < 9 + len {
                break;
            }
            let (kind, flags) = (buf[3], buf[4]);
            let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
            let payload = buf[9..9 + len].to_vec();
            buf.drain(..9 + len);
            match kind {
                0x3 => panic!("RST_STREAM {payload:02x?} on stream {stream}"),
                0x7 => panic!("GOAWAY {payload:02x?}"),
                0x4 if flags & 1 == 0 => conn.write_all(&frame(0x4, 1, 0, &[])).await.unwrap(),
                TYPE_HEADERS if stream == 1 => {
                    fields.extend(pairs(&decoder.decode(&payload).unwrap()));
                    if flags & FLAG_END_STREAM != 0 {
                        break 'read;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(fields.contains(&field(":status", "200")), "{fields:?}");
    assert!(fields.contains(&field("grpc-status", "0")), "{fields:?}");
    assert_eq!(
        *handler.0.lock().unwrap(),
        ["/v1beta1.Registration/Register"]
    );
    srv.shutdown(std::time::Duration::from_secs(1)).await;
}
