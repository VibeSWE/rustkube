//! RFC 8949 CBOR → JSON transcoding for protobuf-carried [`FieldsV1`] and
//! [`RawExtension`] payloads, mirroring what apimachinery v0.37.3 does in
//! their `MarshalJSON`: `cbor/direct.Unmarshal` (decode mode
//! `modes.Decode`) into `map[string]interface{}` / `interface{}`, then
//! `encoding/json.Marshal`.
//!
//! Accepted (as upstream): unsigned/negative integers that fit `int64`, byte
//! strings (decoded to Go `string`, so invalid UTF-8 becomes U+FFFD; tags
//! 21/22/23 apply base64url/base64/base16 to every byte string in the item
//! they enclose, including inside nested arrays and maps, with an inner tag
//! 21–23 overriding it for its own subtree — RFC 8949 §3.4.5.2), UTF-8 text
//! strings, arrays, maps with string or byte-string keys (sorted; duplicates
//! rejected), `false` / `true` / `null`, finite half/single/double floats,
//! indefinite-length strings/arrays/maps, the self-described tag 55799 and any
//! other unrecognised tag (its content is used).
//!
//! Rejected (as upstream): ill-formed or truncated items, trailing bytes,
//! integers outside `int64`, invalid UTF-8 text, non-string map keys,
//! duplicate keys, `undefined` and other simple values, NaN/±Inf, bignum tags
//! 2/3, more than 2 097 152 map pairs or 2 147 483 647 array elements
//! (definite **or** indefinite length), nesting beyond
//! [`MAX_DEPTH`](super::json::MAX_DEPTH) levels, where every container and
//! every tag (so `tag(tag(…(x)))` chains too) is one level.
//!
//! Documented divergence: the time tags 0/1 (which upstream re-renders as
//! RFC 3339 strings) are rejected here with an `unsupported CBOR` error;
//! RustKube never produces them.
//!
//! The decoder is iterative (explicit stack, no recursion), every length is
//! checked against the remaining input before use (no pre-allocation from
//! attacker-controlled counts), and the JSON is built with the same
//! linear-time [`Tree`] as `interface{}` re-encoding.
//!
//! [`FieldsV1`]: super::FieldsV1
//! [`RawExtension`]: super::RawExtension

use super::error::{Error, ErrorKind, err};
use super::json::{Dups, MAX_DEPTH, Tree, write_bytes_str, write_go_float, write_str};

/// apimachinery `modes.Decode` `MaxMapPairs`.
const MAX_MAP_PAIRS: u64 = 2_097_152;
/// apimachinery `modes.Decode` `MaxArrayElements`.
const MAX_ARRAY_ELEMENTS: u64 = 2_147_483_647;

/// The Go destination type of the top-level item.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Top {
    /// `map[string]interface{}` (`FieldsV1`): a map, or `null` (nil map).
    Map,
    /// `interface{}` (`RawExtension`): any item.
    Any,
}

#[cold]
#[inline(never)]
fn bad(what: &'static str) -> Error {
    err(ErrorKind::Cbor, what)
}

/// Text encoding requested by an "expected later encoding" tag (RFC 8949
/// §3.4.5.2) for the byte string it encloses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Later {
    None,
    Base64Url,
    Base64,
    Base16,
}

/// An open array or map: items left (`None` = indefinite length), elements
/// (arrays) or pairs (maps) seen so far, for maps whether the next item is a
/// key, the expected-later-encoding conversion its byte strings inherit from
/// the nearest enclosing tag 21–23, and its nesting depth (containers and
/// tags enclosing it, itself included).
struct Frame {
    map: bool,
    left: Option<u64>,
    seen: u64,
    want_key: bool,
    later: Later,
    depth: usize,
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

/// One item head: major type, additional info, argument.
struct Head {
    major: u8,
    info: u8,
    arg: u64,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, Error> {
        let c = *self
            .b
            .get(self.i)
            .ok_or_else(|| bad("cbor: unexpected EOF"))?;
        self.i += 1;
        Ok(c)
    }

    fn take(&mut self, n: u64) -> Result<&[u8], Error> {
        let Ok(n) = usize::try_from(n) else {
            return Err(bad("cbor: unexpected EOF"));
        };
        let end = self
            .i
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| bad("cbor: unexpected EOF"))?;
        let s = self.b.get(self.i..end).unwrap_or_default();
        self.i = end;
        Ok(s)
    }

    fn head(&mut self) -> Result<Head, Error> {
        let c = self.byte()?;
        let (major, info) = (c >> 5, c & 0x1f);
        let arg = match info {
            0..=23 => u64::from(info),
            24..=27 => {
                let n = 1u64 << (info - 24);
                self.take(n)?
                    .iter()
                    .fold(0u64, |a, &x| (a << 8) | u64::from(x))
            }
            28..=30 => return Err(bad("cbor: invalid additional information")),
            _ => {
                if matches!(major, 0 | 1 | 6) {
                    return Err(bad("cbor: invalid indefinite length"));
                }
                0
            }
        };
        Ok(Head { major, info, arg })
    }

    /// The content of a (possibly indefinite-length) string whose head was
    /// just read; text chunks must each be valid UTF-8.
    fn string(&mut self, h: &Head, scratch: &mut Vec<u8>) -> Result<(), Error> {
        scratch.clear();
        let text = h.major == 3;
        if h.info != 31 {
            let s = self.take(h.arg)?;
            if text && std::str::from_utf8(s).is_err() {
                return Err(bad("cbor: invalid UTF-8 string"));
            }
            scratch.extend_from_slice(s);
            return Ok(());
        }
        loop {
            if self.b.get(self.i) == Some(&0xff) {
                self.i += 1;
                return Ok(());
            }
            let c = self.head()?;
            if c.major != h.major || c.info == 31 {
                return Err(bad("cbor: wrong element type for indefinite-length string"));
            }
            let s = self.take(c.arg)?;
            if text && std::str::from_utf8(s).is_err() {
                return Err(bad("cbor: invalid UTF-8 string"));
            }
            scratch.extend_from_slice(s);
        }
    }
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64(src: &[u8], alphabet: &[u8; 64], pad: bool) -> Vec<u8> {
    let sym = |v: u32| alphabet.get((v & 63) as usize).copied().unwrap_or(b'A');
    let mut out = Vec::with_capacity(src.len().div_ceil(3) * 4);
    let chunks = src.chunks_exact(3);
    let rest = chunks.remainder();
    for c in chunks {
        let v = c.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x));
        out.extend([sym(v >> 18), sym(v >> 12), sym(v >> 6), sym(v)]);
    }
    let v = rest.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x)) << (8 * (3 - rest.len()));
    match rest.len() {
        1 => {
            out.extend([sym(v >> 18), sym(v >> 12)]);
            if pad {
                out.extend(*b"==");
            }
        }
        2 => {
            out.extend([sym(v >> 18), sym(v >> 12), sym(v >> 6)]);
            if pad {
                out.push(b'=');
            }
        }
        _ => {}
    }
    out
}

fn apply_later(src: &[u8], later: Later) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    match later {
        Later::None => src.to_vec(),
        Later::Base64Url => base64(src, B64_URL, false),
        Later::Base64 => base64(src, B64_STD, true),
        Later::Base16 => src
            .iter()
            .flat_map(|&c| {
                [
                    HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'),
                    HEX.get(usize::from(c & 0xf)).copied().unwrap_or(b'0'),
                ]
            })
            .collect(),
    }
}

/// IEEE 754 binary16 → f64 (exact).
fn half(bits: u16) -> f64 {
    let sign = if bits & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = i32::from((bits >> 10) & 0x1f);
    let frac = f64::from(bits & 0x3ff);
    sign * match exp {
        0 => frac * 2f64.powi(-24),
        31 if bits & 0x3ff == 0 => f64::INFINITY,
        31 => f64::NAN,
        e => (1.0 + frac / 1024.0) * 2f64.powi(e - 15),
    }
}

/// Iterative decoder state: one [`Frame`] per open container, the pending
/// "expected later encoding" tag, and the [`Tree`] being built.
struct Decoder<'a> {
    r: Reader<'a>,
    t: Tree,
    frames: Vec<Frame>,
    scratch: Vec<u8>,
    /// Innermost tag 21–23 of the pending tag chain (`None` = inherit).
    later: Later,
    /// Tag heads read whose content item is still due (a `tag(tag(…))` chain).
    tags: usize,
    root: bool,
    top: Top,
    max_pairs: u64,
    max_elems: u64,
}

impl Decoder<'_> {
    /// Closes every finished definite-length container; true once the
    /// top-level item is complete.
    fn close_finished(&mut self) -> Result<bool, Error> {
        while self.frames.last().is_some_and(|f| f.left == Some(0)) {
            self.frames.pop();
            self.t.close(Dups::Reject)?;
        }
        Ok(self.frames.is_empty() && !self.root)
    }

    /// Consumes a `break` (0xff) that ends an indefinite-length container;
    /// false when the next byte is not a break.
    fn take_break(&mut self) -> Result<bool, Error> {
        if self.r.b.get(self.r.i) != Some(&0xff) {
            return Ok(false);
        }
        match self.frames.last() {
            Some(f) if f.left.is_none() && (!f.map || f.want_key) && self.tags == 0 => {
                self.r.i += 1;
                self.frames.pop();
                self.t.close(Dups::Reject)?;
                Ok(true)
            }
            _ => Err(bad("cbor: unexpected break")),
        }
    }

    /// Nesting depth of the innermost open container (0 at the top level).
    fn depth(&self) -> usize {
        self.frames.last().map_or(0, |f| f.depth)
    }

    /// A tag head: bignums are forbidden, time tags unsupported, 21–23 select
    /// a text encoding for every byte string in the enclosed item, the rest
    /// are transparent. Each tag is one nesting level, so a chain of more than
    /// [`MAX_DEPTH`] tags is rejected without recursion.
    fn tag(&mut self, number: u64) -> Result<(), Error> {
        if self.depth() + self.tags >= MAX_DEPTH {
            return Err(bad("cbor: exceeded max nested level"));
        }
        match number {
            0 | 1 => return Err(bad("unsupported CBOR: time tags 0/1")),
            2 | 3 => return Err(bad("cbor: bignum tags are forbidden")),
            21 => self.later = Later::Base64Url,
            22 => self.later = Later::Base64,
            23 => self.later = Later::Base16,
            _ => {}
        }
        self.tags += 1;
        if self.r.i == self.r.b.len() {
            return Err(bad("cbor: unexpected EOF"));
        }
        Ok(())
    }

    /// One non-tag item: a map key or a value.
    fn item(&mut self, h: &Head) -> Result<(), Error> {
        // An enclosing tag 21–23 of this item overrides the one inherited
        // from the enclosing container.
        let enc = match std::mem::replace(&mut self.later, Later::None) {
            Later::None => self.frames.last().map_or(Later::None, |f| f.later),
            tagged => tagged,
        };
        let tags = std::mem::take(&mut self.tags);
        if self.root {
            self.root = false;
            if self.top == Top::Map && !(h.major == 5 || (h.major == 7 && h.info == 22)) {
                return Err(bad("cbor: cannot unmarshal into map[string]interface {}"));
            }
        }
        let mut is_key = false;
        if let Some(f) = self.frames.last_mut() {
            is_key = f.map && f.want_key;
            if f.map {
                f.want_key = !f.want_key;
            }
            match f.left.as_mut() {
                Some(n) => *n -= 1,
                // Indefinite length: count elements (arrays) or pairs (maps,
                // on each key) against the same limits as definite lengths.
                None if is_key || !f.map => {
                    f.seen += 1;
                    let max = if f.map {
                        self.max_pairs
                    } else {
                        self.max_elems
                    };
                    if f.seen > max {
                        return Err(bad("cbor: container exceeds the maximum length"));
                    }
                }
                None => {}
            }
        }
        if is_key {
            if !matches!(h.major, 2 | 3) {
                return Err(bad("cbor: cannot unmarshal non-string map key into string"));
            }
            self.r.string(h, &mut self.scratch)?;
            let k = if h.major == 2 {
                apply_later(&self.scratch, enc)
            } else {
                std::mem::take(&mut self.scratch)
            };
            return self.t.key(&k);
        }
        self.value(h, enc, tags)
    }

    fn value(&mut self, h: &Head, enc: Later, tags: usize) -> Result<(), Error> {
        match h.major {
            0 => {
                let Ok(v) = i64::try_from(h.arg) else {
                    return Err(bad("cbor: cannot unmarshal positive integer into int64"));
                };
                self.t
                    .leaf(|o| o.extend_from_slice(v.to_string().as_bytes()))
            }
            1 => {
                let Ok(n) = i64::try_from(h.arg) else {
                    return Err(bad("cbor: cannot unmarshal negative integer into int64"));
                };
                self.t
                    .leaf(|o| o.extend_from_slice((-1 - n).to_string().as_bytes()))
            }
            2 => {
                self.r.string(h, &mut self.scratch)?;
                let s = apply_later(&self.scratch, enc);
                self.t.leaf(|o| write_bytes_str(&s, o))
            }
            3 => {
                self.r.string(h, &mut self.scratch)?;
                let Ok(s) = std::str::from_utf8(&self.scratch) else {
                    return Err(bad("cbor: invalid UTF-8 string"));
                };
                self.t.leaf(|o| write_str(s, o))
            }
            4 | 5 => self.open(h, enc, tags),
            _ => self.simple(h),
        }
    }

    /// Opens an array or map enclosed by `tags` tags; its byte strings
    /// inherit `enc` unless an inner tag 21–23 overrides it.
    fn open(&mut self, h: &Head, enc: Later, tags: usize) -> Result<(), Error> {
        let map = h.major == 5;
        let left = (h.info != 31).then_some(h.arg);
        let max = if map { self.max_pairs } else { self.max_elems };
        if left.is_some_and(|n| n > max) {
            return Err(bad("cbor: container exceeds the maximum length"));
        }
        let depth = self.depth() + tags + 1;
        if depth > MAX_DEPTH {
            return Err(bad("cbor: exceeded max nested level"));
        }
        self.t.open(map);
        self.frames.push(Frame {
            map,
            left: left.map(|n| if map { n * 2 } else { n }),
            seen: 0,
            want_key: true,
            later: enc,
            depth,
        });
        Ok(())
    }

    /// Major type 7: `false`, `true`, `null` and finite floats.
    fn simple(&mut self, h: &Head) -> Result<(), Error> {
        let lit: &[u8] = match h.info {
            20 => b"false",
            21 => b"true",
            22 => b"null",
            24 if h.arg < 32 => return Err(bad("cbor: invalid simple value")),
            25..=27 => {
                let f = match h.info {
                    25 => {
                        let Ok(bits) = u16::try_from(h.arg) else {
                            return Err(bad("cbor: invalid float16"));
                        };
                        half(bits)
                    }
                    26 => {
                        let Ok(bits) = u32::try_from(h.arg) else {
                            return Err(bad("cbor: invalid float32"));
                        };
                        f64::from(f32::from_bits(bits))
                    }
                    _ => f64::from_bits(h.arg),
                };
                if !f.is_finite() {
                    return Err(bad(
                        "cbor: floating-point NaN and infinities are not accepted",
                    ));
                }
                return self.t.leaf(|o| write_go_float(f, o));
            }
            _ => return Err(bad("cbor: simple value is not accepted")),
        };
        self.t.leaf(|o| o.extend_from_slice(lit))
    }
}

/// Transcodes one complete CBOR data item to the JSON upstream's
/// `json.Marshal(cbor.Unmarshal(raw))` produces for destination `top`.
pub(crate) fn to_json(raw: &[u8], top: Top, out: &mut Vec<u8>) -> Result<(), Error> {
    to_json_limited(raw, top, out, MAX_MAP_PAIRS, MAX_ARRAY_ELEMENTS)
}

/// [`to_json`] with explicit map-pair / array-element limits (tests use small
/// ones to exercise the array limit without a multi-gigabyte input).
fn to_json_limited(
    raw: &[u8],
    top: Top,
    out: &mut Vec<u8>,
    max_pairs: u64,
    max_elems: u64,
) -> Result<(), Error> {
    let mut d = Decoder {
        r: Reader { b: raw, i: 0 },
        t: Tree::with_capacity(raw.len()),
        frames: Vec::new(),
        scratch: Vec::new(),
        later: Later::None,
        tags: 0,
        root: true,
        top,
        max_pairs,
        max_elems,
    };
    loop {
        if d.close_finished()? {
            if d.r.i != raw.len() {
                return Err(bad("cbor: extraneous data after the top-level item"));
            }
            return d.t.finish(out);
        }
        if d.take_break()? {
            continue;
        }
        let h = d.r.head()?;
        if h.major == 6 {
            d.tag(h.arg)?;
        } else {
            d.item(&h)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn j(raw: &[u8], top: Top) -> Result<String, Error> {
        let mut o = Vec::new();
        to_json(raw, top, &mut o).map(|()| String::from_utf8(o).unwrap())
    }

    #[test]
    fn maps_and_scalars() {
        assert_eq!(j(&[0xa0], Top::Map).unwrap(), "{}");
        assert_eq!(j(&[0xd9, 0xd9, 0xf7, 0xa0], Top::Any).unwrap(), "{}");
        assert_eq!(j(&[0xf6], Top::Map).unwrap(), "null");
        // {"b": [1, -2, true, null, 1.5], "a": {"x<": ""}}
        let m = [
            0xa2, 0x61, b'b', 0x85, 0x01, 0x21, 0xf5, 0xf6, 0xf9, 0x3e, 0x00, 0x61, b'a', 0xa1,
            0x62, b'x', b'<', 0x60,
        ];
        assert_eq!(
            j(&m, Top::Map).unwrap(),
            r#"{"a":{"x\u003c":""},"b":[1,-2,true,null,1.5]}"#
        );
        // Indefinite-length map with a chunked text key and a byte-string value.
        let m = [
            0xbf, 0x7f, 0x61, b'k', 0x61, b'1', 0xff, 0x42, 0xff, b'a', 0xff,
        ];
        assert_eq!(j(&m, Top::Map).unwrap(), "{\"k1\":\"\u{fffd}a\"}");
        // Tag 22 (base64) around a byte string, an unknown tag around an int.
        assert_eq!(
            j(&[0x82, 0xd6, 0x42, 0x01, 0x02, 0xd8, 0x20, 0x05], Top::Any).unwrap(),
            r#"["AQI=",5]"#
        );
        assert_eq!(
            j(
                &[0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Top::Any
            )
            .unwrap(),
            "-9223372036854775808"
        );
        assert_eq!(
            j(&[0xfb, 0x80, 0, 0, 0, 0, 0, 0, 0], Top::Any).unwrap(),
            "-0"
        );
    }

    #[test]
    fn rejects_like_upstream() {
        for bad in [
            &[][..],
            &[0x80],                                              // array into map
            &[0xa1, 0x01, 0x02],                                  // int key
            &[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02],          // duplicate key
            &[0xa1, 0x61, b'a'],                                  // truncated
            &[0xa0, 0x00],                                        // trailing data
            &[0xa1, 0x61, b'a', 0xf7],                            // undefined
            &[0xa1, 0x61, b'a', 0xf9, 0x7e, 0x00],                // NaN
            &[0xa1, 0x61, b'a', 0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0], // > int64
            &[0xa1, 0x61, b'a', 0x61, 0xff],                      // invalid UTF-8 text
            &[0xa1, 0x61, b'a', 0xc2, 0x41, 0x01],                // bignum
            &[0xa1, 0x61, b'a', 0xff],                            // break in a definite map
            &[0xbf, 0x61, b'a', 0xff],                            // break between key and value
            &[0xa1, 0x61, b'a', 0x1c],                            // reserved additional info
            &[0x9f, 0xd8, 0x20, 0xff], // tag without content before a break
        ] {
            assert!(j(bad, Top::Map).is_err(), "{bad:02x?}");
        }
        assert!(
            j(&[0xc1, 0x01], Top::Any)
                .unwrap_err()
                .detail()
                .starts_with("unsupported")
        );
    }

    #[test]
    fn expected_later_encoding_tags_scope_over_containers() {
        // tag(22, [h'61']) → ["YQ=="].
        assert_eq!(
            j(&[0xd6, 0x81, 0x41, b'a'], Top::Any).unwrap(),
            r#"["YQ=="]"#
        );
        // tag(21, {h'fbff': [h'ff', tag(23, [h'ab', {"k": h'01'}]), tag(22, h'ff')]}):
        // byte keys and values inherit 21 (base64url, unpadded); the inner 23
        // (hex) and 22 (base64) override it for their own subtrees only.
        let m = [
            0xd5, 0xa1, 0x42, 0xfb, 0xff, 0x83, 0x41, 0xff, 0xd7, 0x82, 0x41, 0xab, 0xa1, 0x61,
            b'k', 0x41, 0x01, 0xd6, 0x41, 0xff,
        ];
        assert_eq!(
            j(&m, Top::Any).unwrap(),
            r#"{"-_8":["_w",["ab",{"k":"01"}],"/w=="]}"#
        );
        // Indefinite-length containers inherit too, and an unrelated tag
        // between them does not reset the conversion.
        assert_eq!(
            j(
                &[
                    0xd7, 0x9f, 0xd8, 0x20, 0xbf, 0x61, b'x', 0x41, 0x0f, 0xff, 0xff
                ],
                Top::Any
            )
            .unwrap(),
            r#"[{"x":"0f"}]"#
        );
        // The scope ends with the tagged item: a sibling outside it is plain.
        assert_eq!(
            j(&[0x82, 0xd6, 0x81, 0x41, b'a', 0x41, b'a'], Top::Any).unwrap(),
            r#"[["YQ=="],"a"]"#
        );
    }

    #[test]
    fn indefinite_length_containers_obey_the_length_limits() {
        let lim = |raw: &[u8], pairs: u64, elems: u64| {
            let mut o = Vec::new();
            to_json_limited(raw, Top::Any, &mut o, pairs, elems).map(|()| o)
        };
        let too_long = |r: Result<Vec<u8>, Error>| {
            r.is_err_and(|e| e.detail().contains("exceeds the maximum length"))
        };
        // Arrays: 3 elements pass a limit of 3 and fail a limit of 2, exactly
        // like the definite-length form.
        let indef = [0x9f, 0x01, 0x02, 0x03, 0xff];
        let def = [0x83, 0x01, 0x02, 0x03];
        assert_eq!(lim(&indef, 8, 3).unwrap(), b"[1,2,3]");
        assert!(too_long(lim(&indef, 8, 2)));
        assert!(too_long(lim(&def, 8, 2)));
        // Maps count pairs, not keys and values.
        let indef = [0xbf, 0x61, b'a', 0x01, 0x61, b'b', 0x02, 0xff];
        let def = [0xa2, 0x61, b'a', 0x01, 0x61, b'b', 0x02];
        assert_eq!(lim(&indef, 2, 8).unwrap(), br#"{"a":1,"b":2}"#);
        assert!(too_long(lim(&indef, 1, 8)));
        assert!(too_long(lim(&def, 1, 8)));
        // The real map limit on an indefinite-length map of MAX_MAP_PAIRS + 1
        // pairs (rejected before duplicate-key detection could run).
        let n = usize::try_from(MAX_MAP_PAIRS).unwrap() + 1;
        let mut big = Vec::with_capacity(2 * n + 2);
        big.push(0xbf);
        for _ in 0..n {
            big.extend([0x60, 0x00]);
        }
        big.push(0xff);
        assert!(too_long(lim(&big, MAX_MAP_PAIRS, MAX_ARRAY_ELEMENTS)));
    }

    #[test]
    fn tag_chains_count_towards_the_depth_limit() {
        let chain = |n: usize, content: &[u8]| {
            let mut v = [0xd8u8, 0x20].repeat(n);
            v.extend_from_slice(content);
            v
        };
        let deep = |r: Result<String, Error>| {
            r.is_err_and(|e| e.detail().contains("exceeded max nested level"))
        };
        assert_eq!(j(&chain(MAX_DEPTH, &[0x01]), Top::Any).unwrap(), "1");
        assert!(deep(j(&chain(MAX_DEPTH + 1, &[0x01]), Top::Any)));
        // Tags and containers share one budget.
        assert_eq!(j(&chain(MAX_DEPTH - 1, &[0x80]), Top::Any).unwrap(), "[]");
        assert!(deep(j(&chain(MAX_DEPTH, &[0x80]), Top::Any)));
        let mut nested = vec![0x81; MAX_DEPTH / 2];
        nested.extend(chain(MAX_DEPTH / 2, &[0x01]));
        assert!(j(&nested, Top::Any).is_ok());
        let mut nested = vec![0x81; MAX_DEPTH / 2];
        nested.extend(chain(MAX_DEPTH / 2 + 1, &[0x01]));
        assert!(deep(j(&nested, Top::Any)));
    }

    #[test]
    fn deep_nesting_is_iterative_and_bounded() {
        let mut ok = vec![0x81; MAX_DEPTH - 1];
        ok.push(0xa0);
        assert!(j(&ok, Top::Any).is_ok());
        let mut deep = vec![0x81; MAX_DEPTH];
        deep.push(0xa0);
        assert!(j(&deep, Top::Any).is_err());
    }
}
