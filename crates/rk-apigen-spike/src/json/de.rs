//! Table-driven streaming JSON decoder with `sigs.k8s.io/json` semantics.
//!
//! * case-sensitive member matching (`"Kind"` is an unknown field, not `kind`);
//! * strict findings collected in encounter order with upstream paths
//!   (`unknown field "spec.containers[0].foo"`, `duplicate field "metadata.labels.x"`),
//!   deduplicated by `(kind, path)` and capped at 100 like `saveStrictError`, including
//!   duplicates inside `x-kubernetes-preserve-unknown-fields` subtrees;
//! * Go `null` rules: no-op for value types, nil for pointers/slices/maps, zero for
//!   `metav1.Time` / `Quantity`, `Type=Int` for `IntOrString`;
//! * duplicate members decode again into the same Go value: structs and maps merge,
//!   slices are overwritten element-by-element in place and truncated;
//! * invalid UTF-8 becomes U+FFFD per bad byte, lone surrogates become U+FFFD.
//!
//! The decoder never recurses on input-controlled depth outside the (bounded) schema:
//! unknown subtrees are skipped by the iterative validator in [`super::scan`].

use std::collections::HashSet;

use super::canon::{self, Track};
use super::scan::{
    MAX_DEPTH, find_string_special, skip_number, skip_string, skip_value_at, skip_ws,
};
use super::{Issues, JsonError, StrictKind, StrictPath};
use crate::model::{FieldMut, FieldRef, FieldsV1, IntOrString, Message, Quantity, Time};
use crate::quantity::QuantityError;
use crate::schema::INLINE;

/// Decoder state over one input document.
pub(crate) struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    /// Current JSON path (`spec.containers[0]`) — maintained only when `track`.
    path: StrictPath,
    /// Containers open in the document at `pos` (Go's scanner caps the whole document at
    /// [`MAX_DEPTH`]; skipped and preserved subtrees continue counting from here).
    depth: usize,
    track: bool,
    pub(crate) issues: Issues,
    /// Reusable bracket stack for [`skip_value_at`].
    stack: Vec<u8>,
    key_buf: String,
}

/// Where a JSON member lives: field-index path through inline structs + a dup-detection slot.
#[derive(Clone, Copy)]
struct Loc {
    path: [u8; 4],
    depth: u8,
    slot: u16,
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(buf: &'a [u8], track: bool) -> Self {
        Self {
            buf,
            pos: 0,
            path: StrictPath::default(),
            depth: 0,
            track,
            issues: Issues::default(),
            stack: Vec::new(),
            key_buf: String::new(),
        }
    }

    fn err(&self, what: &'static str) -> JsonError {
        JsonError {
            offset: self.pos,
            what,
        }
    }

    #[inline]
    fn ws(&mut self) {
        self.pos = skip_ws(self.buf, self.pos);
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn expect(&mut self, c: u8, what: &'static str) -> Result<(), JsonError> {
        self.ws();
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(what))
        }
    }

    /// Decodes a whole document (one object + optional whitespace) into `msg`.
    pub(crate) fn document(&mut self, msg: &mut dyn Message) -> Result<(), JsonError> {
        self.ws();
        if self.peek() != Some(b'{') {
            return Err(self.err("expected object"));
        }
        self.object(msg)?;
        self.ws();
        if self.pos != self.buf.len() {
            return Err(self.err("invalid character after top-level value"));
        }
        Ok(())
    }

    /// Records a finding at the current path (deduplicated, capped at 100).
    fn issue(&mut self, kind: StrictKind) {
        self.issues.push(kind, self.path.as_str());
    }

    /// Enters a container (`{` / `[`) at `pos`; Go rejects the 10 001st nesting level.
    fn enter(&mut self) -> Result<(), JsonError> {
        if self.depth >= MAX_DEPTH {
            return Err(self.err("exceeded max depth"));
        }
        self.depth += 1;
        Ok(())
    }

    /// Decodes `{...}` (at `{`) into `msg`, merging into existing field values.
    fn object(&mut self, msg: &mut dyn Message) -> Result<(), JsonError> {
        self.enter()?;
        self.pos += 1;
        let mut seen = [0u64; 4];
        // Unknown members kept by a preserve-unknown message (duplicate detection, lazily).
        let mut preserved: Option<HashSet<String>> = None;
        self.ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected object key"));
            }
            let mut key = std::mem::take(&mut self.key_buf);
            self.string_into(&mut key)?;
            self.expect(b':', "expected ':' after object key")?;
            self.ws();
            let saved = self.path.mark();
            if self.track {
                self.path.push_key(&key);
            }
            match lookup(msg, key.as_bytes()) {
                Some(loc) => {
                    if self.track {
                        let (w, b) = ((loc.slot / 64) as usize, loc.slot % 64);
                        if seen[w] & (1 << b) != 0 {
                            self.issue(StrictKind::Duplicate);
                        }
                        seen[w] |= 1 << b;
                    }
                    self.key_buf = key;
                    self.field_at(msg, &loc.path[..loc.depth as usize])?;
                }
                None => {
                    if let Some(unknown) = msg.unknown_mut() {
                        // Upstream decodes preserved content as `map[string]interface{}`, so a
                        // repeated unknown key is a duplicate and nested duplicates are found too.
                        if self.track
                            && !preserved
                                .get_or_insert_with(HashSet::new)
                                .insert(key.clone())
                        {
                            self.issues.push(StrictKind::Duplicate, self.path.as_str());
                        }
                        let track = self.track.then_some(Track {
                            path: &mut self.path,
                            issues: &mut self.issues,
                        });
                        let mut v = Vec::new();
                        self.pos =
                            canon::canonical_value(self.buf, self.pos, &mut v, self.depth, track)
                                .map_err(|offset| JsonError {
                                offset,
                                what: "invalid value",
                            })?;
                        unknown.set(key.clone(), v);
                        self.key_buf = key;
                    } else {
                        if self.track {
                            self.issue(StrictKind::Unknown);
                        }
                        self.key_buf = key;
                        self.skip()?;
                    }
                }
            }
            self.path.reset(saved);
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => return Err(self.err("expected ',' or '}' after object member")),
            }
        }
    }

    fn skip(&mut self) -> Result<(), JsonError> {
        self.pos =
            skip_value_at(self.buf, self.pos, &mut self.stack, self.depth).map_err(|offset| {
                JsonError {
                    offset,
                    what: "invalid value",
                }
            })?;
        Ok(())
    }

    fn field_at(&mut self, msg: &mut dyn Message, path: &[u8]) -> Result<(), JsonError> {
        let f = msg.field_mut(path[0] as usize);
        if path.len() > 1 {
            match f {
                FieldMut::Msg(inner) => self.field_at(inner, &path[1..]),
                _ => Err(self.err("inline field is not a struct")),
            }
        } else {
            self.value(f)
        }
    }

    fn at_null(&self) -> bool {
        self.buf.get(self.pos..self.pos + 4) == Some(b"null")
    }

    /// Decodes one value into `f` (Go `encoding/json` semantics per kind).
    #[allow(clippy::too_many_lines)]
    fn value(&mut self, f: FieldMut<'_>) -> Result<(), JsonError> {
        if self.at_null() {
            self.pos += 4;
            match f {
                // Value types without a custom unmarshaler: `null` is a no-op.
                FieldMut::Str(_)
                | FieldMut::Bool(_)
                | FieldMut::I32(_)
                | FieldMut::I64(_)
                | FieldMut::Msg(_) => {}
                FieldMut::OptStr(x) => *x = None,
                FieldMut::OptBool(x) => *x = None,
                FieldMut::OptI32(x) => *x = None,
                FieldMut::OptI64(x) => *x = None,
                FieldMut::OptTime(x) => *x = None,
                FieldMut::OptQty(x) => *x = None,
                FieldMut::OptIntStr(x) => *x = None,
                FieldMut::OptFields(x) => *x = None,
                FieldMut::OptMsg(x) => x.set_none(),
                // Custom unmarshalers called with `null`.
                FieldMut::Time(t) => *t = Time::ZERO,
                FieldMut::Qty(q) => q.unmarshal_json_null(),
                FieldMut::IntStr(x) => x.type_ = 0,
                FieldMut::StrList(mut s) => s.set_nil(),
                FieldMut::I32List(mut s) => s.set_nil(),
                FieldMut::I64List(mut s) => s.set_nil(),
                FieldMut::StrMap(mut s) => s.set_nil(),
                FieldMut::QtyMap(mut s) => s.set_nil(),
                FieldMut::MsgList(l) => l.set_nil(),
                FieldMut::Absent => return Err(self.err("unknown field index")),
            }
            return Ok(());
        }
        match f {
            FieldMut::Str(s) => self.string_value(s)?,
            FieldMut::OptStr(x) => self.string_value(x.get_or_insert_with(String::new))?,
            FieldMut::Bool(b) => *b = self.bool()?,
            FieldMut::OptBool(x) => *x = Some(self.bool()?),
            FieldMut::I32(v) => *v = self.int32()?,
            FieldMut::OptI32(x) => *x = Some(self.int32()?),
            FieldMut::I64(v) => *v = self.int64()?,
            FieldMut::OptI64(x) => *x = Some(self.int64()?),
            FieldMut::Time(t) => *t = self.time()?,
            FieldMut::OptTime(x) => *x = Some(self.time()?),
            FieldMut::Qty(q) => *q = self.quantity()?,
            FieldMut::OptQty(x) => *x = Some(self.quantity()?),
            FieldMut::IntStr(v) => self.int_or_string(v)?,
            FieldMut::OptIntStr(x) => {
                self.int_or_string(x.get_or_insert_with(IntOrString::default))?;
            }
            FieldMut::OptFields(x) => {
                let start = self.pos;
                self.skip()?;
                // `FieldsV1.UnmarshalJSON` keeps the value bytes verbatim (whitespace included).
                let raw = x
                    .get_or_insert_with(FieldsV1::default)
                    .raw
                    .get_or_insert_with(Vec::new);
                raw.clear();
                raw.extend_from_slice(&self.buf[start..self.pos]);
            }
            FieldMut::Msg(m) => {
                if self.peek() != Some(b'{') {
                    return Err(self.err("cannot unmarshal non-object into struct"));
                }
                self.object(m)?;
            }
            FieldMut::OptMsg(x) => {
                if self.peek() != Some(b'{') {
                    return Err(self.err("cannot unmarshal non-object into struct"));
                }
                self.object(x.get_or_insert())?;
            }
            FieldMut::StrList(mut s) => {
                let v = s.get();
                let n = self.array(|d, i| {
                    if i == v.len() {
                        v.push(String::new());
                    }
                    if !d.at_null() {
                        d.string_value(&mut v[i])?;
                    } else {
                        d.pos += 4;
                    }
                    Ok(())
                })?;
                v.truncate(n);
            }
            FieldMut::I32List(mut s) => {
                let v = s.get();
                let n = self.array(|d, i| {
                    if i == v.len() {
                        v.push(0);
                    }
                    if d.at_null() {
                        d.pos += 4;
                    } else {
                        v[i] = d.int32()?;
                    }
                    Ok(())
                })?;
                v.truncate(n);
            }
            FieldMut::I64List(mut s) => {
                let v = s.get();
                let n = self.array(|d, i| {
                    if i == v.len() {
                        v.push(0);
                    }
                    if d.at_null() {
                        d.pos += 4;
                    } else {
                        v[i] = d.int64()?;
                    }
                    Ok(())
                })?;
                v.truncate(n);
            }
            FieldMut::MsgList(l) => {
                if self.peek() != Some(b'[') {
                    return Err(self.err("cannot unmarshal non-array into slice"));
                }
                l.ensure();
                let mut n = 0;
                self.enter()?;
                self.pos += 1;
                self.ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                } else {
                    loop {
                        self.ws();
                        let saved = self.path.mark();
                        if self.track {
                            self.path.push_index(n);
                        }
                        let elem = l.elem(n);
                        if self.at_null() {
                            self.pos += 4;
                        } else if self.peek() == Some(b'{') {
                            self.object(elem)?;
                        } else {
                            return Err(self.err("cannot unmarshal non-object into struct"));
                        }
                        self.path.reset(saved);
                        n += 1;
                        self.ws();
                        match self.peek() {
                            Some(b',') => self.pos += 1,
                            Some(b']') => {
                                self.pos += 1;
                                break;
                            }
                            _ => return Err(self.err("expected ',' or ']' in array")),
                        }
                    }
                }
                self.depth -= 1;
                l.truncate(n);
            }
            FieldMut::StrMap(mut s) => {
                let m = s.get();
                self.map(|d, k| {
                    let mut v = String::new();
                    if d.at_null() {
                        d.pos += 4;
                    } else {
                        d.string_value(&mut v)?;
                    }
                    m.insert(k, v);
                    Ok(())
                })?;
            }
            FieldMut::QtyMap(mut s) => {
                let m = s.get();
                self.map(|d, k| {
                    let v = if d.at_null() {
                        d.pos += 4;
                        Quantity::default()
                    } else {
                        d.quantity()?
                    };
                    m.insert(k, v);
                    Ok(())
                })?;
            }
            FieldMut::Absent => return Err(self.err("unknown field index")),
        }
        Ok(())
    }

    /// Scalar-array driver: elements are decoded in place (`elem(d, i)` with `i <= len`);
    /// returns the element count so the caller truncates (Go reuses the slice).
    fn array(
        &mut self,
        mut elem: impl FnMut(&mut Self, usize) -> Result<(), JsonError>,
    ) -> Result<usize, JsonError> {
        if self.peek() != Some(b'[') {
            return Err(self.err("cannot unmarshal non-array into slice"));
        }
        self.enter()?;
        self.pos += 1;
        self.ws();
        let mut n = 0;
        if self.peek() == Some(b']') {
            self.pos += 1;
        } else {
            loop {
                self.ws();
                elem(self, n)?;
                n += 1;
                self.ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => {
                        self.pos += 1;
                        break;
                    }
                    _ => return Err(self.err("expected ',' or ']' in array")),
                }
            }
        }
        self.depth -= 1;
        Ok(n)
    }

    /// Map-literal driver: merges into the existing map; reports duplicate keys within
    /// this literal as `duplicate field "path.key"`.
    fn map(
        &mut self,
        mut entry: impl FnMut(&mut Self, String) -> Result<(), JsonError>,
    ) -> Result<(), JsonError> {
        if self.peek() != Some(b'{') {
            return Err(self.err("cannot unmarshal non-object into map"));
        }
        self.enter()?;
        self.pos += 1;
        // Keys of this literal (`O(1)` duplicate checks; only allocated when tracking).
        let mut seen: HashSet<String> = HashSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected object key"));
            }
            let mut key = String::new();
            self.string_into(&mut key)?;
            self.expect(b':', "expected ':' after object key")?;
            self.ws();
            if self.track && !seen.insert(key.clone()) {
                let saved = self.path.mark();
                self.path.push_key(&key);
                self.issue(StrictKind::Duplicate);
                self.path.reset(saved);
            }
            entry(self, key)?;
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or '}' after object member")),
            }
        }
        self.depth -= 1;
        Ok(())
    }

    fn bool(&mut self) -> Result<bool, JsonError> {
        let rest = &self.buf[self.pos..];
        if rest.starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if rest.starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(self.err("cannot unmarshal into bool"))
        }
    }

    fn int64(&mut self) -> Result<i64, JsonError> {
        let Ok((end, int)) = skip_number(self.buf, self.pos) else {
            return Err(self.err("cannot unmarshal into integer"));
        };
        if !int {
            return Err(self.err("cannot unmarshal non-integer number into integer"));
        }
        let digits = &self.buf[self.pos..end];
        let (neg, digits) = match digits {
            [b'-', d @ ..] => (true, d),
            d => (false, d),
        };
        let mut v: u64 = 0;
        for &c in digits {
            v = v
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(c - b'0')))
                .ok_or_else(|| self.err("integer overflow"))?;
        }
        let r = if neg {
            if v > i64::MAX as u64 + 1 {
                return Err(self.err("integer overflow"));
            }
            (v as i64).wrapping_neg()
        } else {
            let Ok(signed) = i64::try_from(v) else {
                return Err(self.err("integer overflow"));
            };
            signed
        };
        self.pos = end;
        Ok(r)
    }

    fn int32(&mut self) -> Result<i32, JsonError> {
        let at = self.pos;
        let v = self.int64()?;
        let Ok(v32) = i32::try_from(v) else {
            return Err(JsonError {
                offset: at,
                what: "int32 overflow",
            });
        };
        Ok(v32)
    }

    fn string_value(&mut self, out: &mut String) -> Result<(), JsonError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("cannot unmarshal non-string into string"));
        }
        out.clear();
        self.string_into(out)
    }

    /// Unquotes the string at `"` into `out` (appending) with Go `unquote` semantics.
    fn string_into(&mut self, out: &mut String) -> Result<(), JsonError> {
        out.clear();
        let start = self.pos + 1;
        let end = find_string_special(self.buf, start);
        if self.buf.get(end) == Some(&b'"') {
            push_lossy(out, &self.buf[start..end]);
            self.pos = end + 1;
            return Ok(());
        }
        let (close, _) = skip_string(self.buf, self.pos).map_err(|offset| JsonError {
            offset,
            what: "invalid string",
        })?;
        unescape(&self.buf[start..close - 1], out);
        self.pos = close;
        Ok(())
    }

    fn time(&mut self) -> Result<Time, JsonError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("metav1.Time must be a string"));
        }
        let mut s = String::new();
        self.string_into(&mut s)?;
        crate::time::parse_rfc3339(s.as_bytes()).ok_or_else(|| self.err("invalid RFC 3339 time"))
    }

    /// `Quantity.UnmarshalJSON`: strips the quotes (no unescaping), trims Unicode white
    /// space (`strings.TrimSpace`), then `ParseQuantity` + canonical `String()`.
    fn quantity(&mut self) -> Result<Quantity, JsonError> {
        let start = self.pos;
        self.skip()?;
        let mut raw = &self.buf[start..self.pos];
        if raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"' {
            raw = &raw[1..raw.len() - 1];
        }
        let err = |e: QuantityError| JsonError {
            offset: start,
            what: match e {
                QuantityError::FormatWrong => "quantities must match the regular expression",
                QuantityError::Numeric => "unable to parse numeric part of quantity",
                QuantityError::Suffix => "unable to parse quantity's suffix",
            },
        };
        let Ok(s) = std::str::from_utf8(raw) else {
            return Err(err(QuantityError::FormatWrong));
        };
        Quantity::parse(s.trim()).map_err(err)
    }

    fn int_or_string(&mut self, x: &mut IntOrString) -> Result<(), JsonError> {
        if self.peek() == Some(b'"') {
            x.type_ = 1;
            let mut s = std::mem::take(&mut x.str_val);
            self.string_value(&mut s)?;
            x.str_val = s;
        } else {
            x.type_ = 0;
            x.int_val = self.int32()?;
        }
        Ok(())
    }
}

/// Finds a member by JSON name, descending into inline structs.
fn lookup(msg: &dyn Message, key: &[u8]) -> Option<Loc> {
    let mut loc = Loc {
        path: [0; 4],
        depth: 0,
        slot: 0,
    };
    let mut slot = 0u16;
    lookup_in(msg, key, &mut loc, 0, &mut slot).then_some(loc)
}

fn lookup_in(msg: &dyn Message, key: &[u8], loc: &mut Loc, depth: usize, slot: &mut u16) -> bool {
    if depth >= loc.path.len() {
        return false;
    }
    let schema = msg.schema();
    for (i, fd) in schema.fields.iter().enumerate() {
        if fd.has(INLINE) {
            if let FieldRef::Msg(inner) = msg.field(i) {
                loc.path[depth] = i as u8;
                if lookup_in(inner, key, loc, depth + 1, slot) {
                    return true;
                }
            }
            continue;
        }
        if fd.name_len as usize == key.len() && schema.json_name(i) == key {
            loc.path[depth] = i as u8;
            loc.depth = depth as u8 + 1;
            loc.slot = *slot;
            return true;
        }
        *slot += 1;
    }
    false
}

/// Appends `b` to `out`, replacing each invalid UTF-8 byte with U+FFFD (Go `DecodeRune`).
pub(crate) fn push_lossy(out: &mut String, mut b: &[u8]) {
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => {
                out.push_str(s);
                return;
            }
            Err(e) => {
                let (valid, rest) = b.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(valid).unwrap_or_default());
                out.push('\u{FFFD}');
                b = &rest[1..];
            }
        }
    }
}

fn hex4(b: &[u8]) -> u32 {
    b.iter().fold(0, |acc, &c| {
        acc * 16 + (c as char).to_digit(16).unwrap_or(0)
    })
}

/// Unescapes a validated JSON string body (Go `unquote`).
pub(crate) fn unescape(b: &[u8], out: &mut String) {
    let mut i = 0;
    while i < b.len() {
        let j = b[i..]
            .iter()
            .position(|&c| c == b'\\')
            .map_or(b.len(), |p| i + p);
        push_lossy(out, &b[i..j]);
        if j >= b.len() {
            break;
        }
        i = j + 2;
        match b[j + 1] {
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let mut r = hex4(&b[j + 2..j + 6]);
                i = j + 6;
                if (0xD800..0xE000).contains(&r) {
                    // Combine a valid surrogate pair, else U+FFFD (the next escape is re-read).
                    let lo = (b.len() >= i + 6 && b[i] == b'\\' && b[i + 1] == b'u')
                        .then(|| hex4(&b[i + 2..i + 6]));
                    match lo {
                        Some(lo)
                            if (0xD800..0xDC00).contains(&r) && (0xDC00..0xE000).contains(&lo) =>
                        {
                            r = 0x10000 + ((r - 0xD800) << 10) + (lo - 0xDC00);
                            i += 6;
                        }
                        _ => r = 0xFFFD,
                    }
                }
                out.push(char::from_u32(r).unwrap_or('\u{FFFD}'));
            }
            c => out.push(c as char),
        }
    }
}
