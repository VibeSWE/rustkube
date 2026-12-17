//! Minimal RFC 7541 HPACK for the gRPC KMS client: a complete decoder (static +
//! dynamic table, size updates, Huffman) for response headers / trailers sent by any
//! HTTP/2 server, and a literal-only encoder (never indexed, never Huffman) for the
//! handful of request headers. Header values carry no secrets.

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;

use crate::error::{KmsError, KmsErrorKind, err};
use crate::hpack_tables::{HUFFMAN_CODES, HUFFMAN_LENS, STATIC_TABLE};

/// Our `SETTINGS_HEADER_TABLE_SIZE` (the RFC default).
pub(crate) const TABLE_SIZE: usize = 4096;

/// One decoded header field: `(name, value)`.
type Field = (Vec<u8>, Vec<u8>);

#[cold]
#[inline(never)]
fn bad(detail: &'static str) -> KmsError {
    err(KmsErrorKind::ProtocolError, detail)
}

// ---------------------------------------------------------------------------------
// encoder

fn put_int(out: &mut Vec<u8>, prefix_bits: u32, flags: u8, mut v: usize) {
    let max = (1usize << prefix_bits) - 1;
    if v < max {
        out.push(flags | u8::try_from(v).unwrap_or(0));
        return;
    }
    out.push(flags | u8::try_from(max).unwrap_or(0));
    v -= max;
    while v >= 0x80 {
        out.push(u8::try_from(v & 0x7f).unwrap_or(0) | 0x80);
        v >>= 7;
    }
    out.push(u8::try_from(v).unwrap_or(0));
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    put_int(out, 7, 0, s.len());
    out.extend_from_slice(s);
}

/// Fully indexed static field (e.g. `:method: POST` = 3).
pub(crate) fn put_indexed(out: &mut Vec<u8>, index: usize) {
    put_int(out, 7, 0x80, index);
}

/// Literal without indexing; `name_index` = 0 for a new (literal) name.
pub(crate) fn put_literal(out: &mut Vec<u8>, name_index: usize, name: &[u8], value: &[u8]) {
    put_int(out, 4, 0x00, name_index);
    if name_index == 0 {
        put_str(out, name);
    }
    put_str(out, value);
}

// ---------------------------------------------------------------------------------
// decoder

fn get_int(buf: &mut &[u8], prefix_bits: u32) -> Result<usize, KmsError> {
    let (&first, rest) = buf
        .split_first()
        .ok_or_else(|| bad("truncated hpack int"))?;
    *buf = rest;
    let max = (1usize << prefix_bits) - 1;
    let mut v = usize::from(first) & max;
    if v < max {
        return Ok(v);
    }
    for shift in (0..=21).step_by(7) {
        let (&b, rest) = buf
            .split_first()
            .ok_or_else(|| bad("truncated hpack int"))?;
        *buf = rest;
        v += usize::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(bad("hpack int overflow"))
}

fn huffman_table() -> &'static HashMap<(u8, u32), u8> {
    static TABLE: OnceLock<HashMap<(u8, u32), u8>> = OnceLock::new();
    TABLE.get_or_init(|| {
        HUFFMAN_CODES
            .iter()
            .zip(HUFFMAN_LENS.iter())
            .zip(0u8..=255)
            .map(|((&code, &len), sym)| ((len, code), sym))
            .collect()
    })
}

/// RFC 7541 §5.2 Huffman decoding: padding must be < 8 bits of the EOS prefix (all
/// ones); the EOS symbol itself is an error.
pub(crate) fn huffman_decode(src: &[u8], out: &mut Vec<u8>) -> Result<(), KmsError> {
    let table = huffman_table();
    let mut code: u32 = 0;
    let mut len: u8 = 0;
    for &byte in src {
        for i in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> i) & 1);
            len += 1;
            if len >= 5 {
                if let Some(&sym) = table.get(&(len, code)) {
                    out.push(sym);
                    code = 0;
                    len = 0;
                    continue;
                }
            }
            if len >= 30 {
                return Err(bad("invalid huffman code (or EOS)"));
            }
        }
    }
    if len > 7 || code != (1u32 << len) - 1 {
        return Err(bad("invalid huffman padding"));
    }
    Ok(())
}

/// Stateful HPACK decoder (one per connection).
#[derive(Debug)]
pub(crate) struct Decoder {
    dynamic: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max_size: usize,
}

impl Decoder {
    pub(crate) fn new() -> Self {
        Self {
            dynamic: VecDeque::new(),
            size: 0,
            max_size: TABLE_SIZE,
        }
    }

    fn entry(&self, index: usize) -> Result<(Vec<u8>, Vec<u8>), KmsError> {
        if index == 0 {
            return Err(bad("hpack index 0"));
        }
        if let Some(&(n, v)) = STATIC_TABLE.get(index - 1) {
            return Ok((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        self.dynamic
            .get(index - 1 - STATIC_TABLE.len())
            .cloned()
            .ok_or_else(|| bad("hpack index out of range"))
    }

    fn evict(&mut self) {
        while self.size > self.max_size {
            match self.dynamic.pop_back() {
                Some((n, v)) => self.size -= n.len() + v.len() + 32,
                None => self.size = 0,
            }
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let sz = name.len() + value.len() + 32;
        if sz > self.max_size {
            self.dynamic.clear();
            self.size = 0;
            return;
        }
        self.size += sz;
        self.dynamic.push_front((name, value));
        self.evict();
    }

    fn string(buf: &mut &[u8]) -> Result<Vec<u8>, KmsError> {
        let huffman = buf.first().is_some_and(|b| b & 0x80 != 0);
        let len = get_int(buf, 7)?;
        let (raw, rest) = buf
            .split_at_checked(len)
            .ok_or_else(|| bad("truncated hpack string"))?;
        *buf = rest;
        if huffman {
            let mut out = Vec::with_capacity(len * 8 / 5 + 1);
            huffman_decode(raw, &mut out)?;
            Ok(out)
        } else {
            Ok(raw.to_vec())
        }
    }

    /// Decodes one complete header block, calling `f(name, value)` per field. The sum
    /// of `name + value + 32` over the block is capped at `max_list`.
    pub(crate) fn decode(
        &mut self,
        mut buf: &[u8],
        max_list: usize,
        mut f: impl FnMut(&[u8], &[u8]) -> Result<(), KmsError>,
    ) -> Result<(), KmsError> {
        let mut list = 0usize;
        let mut fields_seen = false;
        while !buf.is_empty() {
            let Some((name, value)) = self.next_field(&mut buf, fields_seen)? else {
                continue;
            };
            fields_seen = true;
            list = list.saturating_add(name.len() + value.len() + 32);
            if list > max_list {
                return Err(bad("response header list too large"));
            }
            f(&name, &value)?;
        }
        Ok(())
    }

    /// One representation; `None` for a dynamic table size update.
    fn next_field(
        &mut self,
        buf: &mut &[u8],
        fields_seen: bool,
    ) -> Result<Option<Field>, KmsError> {
        let b = buf.first().copied().unwrap_or(0);
        if b & 0x80 != 0 {
            let i = get_int(buf, 7)?;
            return self.entry(i).map(Some);
        }
        if b & 0xE0 == 0x20 {
            if fields_seen {
                return Err(bad("hpack table size update after a field"));
            }
            let sz = get_int(buf, 5)?;
            if sz > TABLE_SIZE {
                return Err(bad("hpack table size update above our limit"));
            }
            self.max_size = sz;
            self.evict();
            return Ok(None);
        }
        // 01xxxxxx incremental indexing; 0000xxxx without / 0001xxxx never indexed.
        let indexing = b & 0xC0 == 0x40;
        let i = get_int(buf, if indexing { 6 } else { 4 })?;
        let name = if i == 0 {
            Self::string(buf)?
        } else {
            self.entry(i)?.0
        };
        let value = Self::string(buf)?;
        if indexing {
            self.insert(name.clone(), value.clone());
        }
        Ok(Some((name, value)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_all(d: &mut Decoder, block: &[u8]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        d.decode(block, 16 * 1024, |n, v| {
            out.push((
                String::from_utf8(n.to_vec()).unwrap(),
                String::from_utf8(v.to_vec()).unwrap(),
            ));
            Ok(())
        })
        .unwrap();
        out
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc7541_c4_huffman_requests_with_dynamic_table() {
        // RFC 7541 Appendix C.4.1 - C.4.3 (Huffman, shared dynamic table).
        let mut d = Decoder::new();
        let r1 = decode_all(&mut d, &hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"));
        assert_eq!(r1[3], (":authority".into(), "www.example.com".into()));
        let r2 = decode_all(&mut d, &hex("8286 84be 5886 a8eb 1064 9cbf"));
        assert_eq!(r2[3], (":authority".into(), "www.example.com".into()));
        assert_eq!(r2[4], ("cache-control".into(), "no-cache".into()));
        let r3 = decode_all(
            &mut d,
            &hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"),
        );
        assert_eq!(r3[1], (":scheme".into(), "https".into()));
        assert_eq!(r3[2], (":path".into(), "/index.html".into()));
        assert_eq!(r3[4], ("custom-key".into(), "custom-value".into()));
        assert_eq!(d.dynamic.len(), 3);
        assert_eq!(d.size, 164);
    }

    #[test]
    fn rfc7541_c6_huffman_responses_with_eviction() {
        // RFC 7541 Appendix C.6.1 - C.6.2 (256-byte table, eviction).
        let mut d = Decoder::new();
        d.max_size = 256;
        let r1 = decode_all(
            &mut d,
            &hex(
                "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 \
                 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
            ),
        );
        assert_eq!(r1[0], (":status".into(), "302".into()));
        assert_eq!(r1[2].1, "Mon, 21 Oct 2013 20:13:21 GMT");
        assert_eq!(r1[3].1, "https://www.example.com");
        let r2 = decode_all(&mut d, &hex("4883 640e ff c1 c0 bf"));
        assert_eq!(r2[0], (":status".into(), "307".into()));
        assert_eq!(d.size, 222);
    }

    #[test]
    fn literal_encoder_roundtrips_and_bad_input_fails() {
        let mut block = Vec::new();
        put_indexed(&mut block, 3);
        put_literal(&mut block, 4, b"", b"/v2.KeyManagementService/Status");
        put_literal(&mut block, 31, b"", b"application/grpc");
        put_literal(&mut block, 0, b"grpc-timeout", b"2999m");
        put_literal(&mut block, 0, b"x".repeat(300).as_slice(), b"y");
        let fields = decode_all(&mut Decoder::new(), &block);
        assert_eq!(fields[0], (":method".into(), "POST".into()));
        assert_eq!(fields[1].1, "/v2.KeyManagementService/Status");
        assert_eq!(
            fields[2],
            ("content-type".into(), "application/grpc".into())
        );
        assert_eq!(fields[3], ("grpc-timeout".into(), "2999m".into()));
        assert_eq!(fields[4].0.len(), 300);

        let mut d = Decoder::new();
        assert!(d.decode(&[0x80], 1024, |_, _| Ok(())).is_err()); // index 0
        assert!(d.decode(&[0xFF, 0x00], 1024, |_, _| Ok(())).is_err()); // out of range
        assert!(d.decode(&[0x3F, 0xE2, 0x1F], 1024, |_, _| Ok(())).is_err()); // > 4096
        // Bad huffman padding (a zero bit in the padding).
        assert!(huffman_decode(&[0x1E], &mut Vec::new()).is_err());
        // Header-list cap.
        assert!(d.decode(&block, 64, |_, _| Ok(())).is_err());
    }

    #[test]
    fn put_int_exact_prefix_max_emits_zero_continuation() {
        // RFC 7541 §5.1: values equal to 2^N - 1 must set all prefix bits and append a 0x00 byte.
        let mut out = Vec::new();
        put_int(&mut out, 7, 0x80, 127);
        assert_eq!(out, [0xff, 0x00]);
        out.clear();
        put_int(&mut out, 4, 0x00, 15);
        assert_eq!(out, [0x0f, 0x00]);
        out.clear();
        put_int(&mut out, 7, 0x80, 126);
        assert_eq!(out, [0xfe]);
    }
}
