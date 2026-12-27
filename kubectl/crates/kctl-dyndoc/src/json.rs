//! Iterative RFC 8259 JSON parser and canonical JSON encoder.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::fmt::{self, Write as _};

use crate::doc::{DynDoc, DynNode, ObjectEntry, StrSpan};
use crate::error::{Error, ErrorKind, err_cold};
use crate::scratch::{
    EncodeTask, FrameKind, FrameState, ParseFrame, ParseLimits, ParseScratch, ScratchEntry,
    reset_vec,
};
use crate::{NodeId, ScratchBuf};

thread_local! {
    static ENCODE_TASKS: RefCell<Vec<EncodeTask>> = const { RefCell::new(Vec::new()) };
}

/// Parses a single RFC 8259 JSON document into a fresh [`DynDoc`].
///
/// # Errors
/// Returns a cold boxed [`Error`] on malformed input or limit violations.
pub fn parse_json(input: &[u8], limits: ParseLimits) -> Result<DynDoc, Error> {
    let mut doc = DynDoc::new_null();
    let mut scratch = ParseScratch::new();
    parse_json_into(input, limits, &mut doc, &mut scratch)?;
    Ok(doc)
}

/// Parses JSON into `doc`, reusing `doc` arena capacity and `scratch` stacks.
///
/// # Errors
/// Returns a cold boxed [`Error`] on malformed input or limit violations.
pub fn parse_json_into(
    input: &[u8],
    limits: ParseLimits,
    doc: &mut DynDoc,
    scratch: &mut ParseScratch,
) -> Result<(), Error> {
    doc.clear_arena();
    scratch.reset();
    if input.len() > limits.max_bytes {
        return Err(err_cold(
            ErrorKind::MaxBytesExceeded,
            input.len(),
            format!(
                "input length {} exceeds limit {}",
                input.len(),
                limits.max_bytes
            ),
        ));
    }
    if u32::try_from(input.len()).is_err() {
        return Err(err_cold(
            ErrorKind::MaxBytesExceeded,
            input.len(),
            "input exceeds 4 GiB span address space",
        ));
    }
    let input_str = core::str::from_utf8(input).map_err(|e| {
        err_cold(
            ErrorKind::InvalidUtf8,
            e.valid_up_to(),
            "input is not valid UTF-8",
        )
    })?;
    let root = {
        let mut parser = Parser {
            input: input_str,
            bytes: input_str.as_bytes(),
            pos: 0,
            limits,
            doc: &mut *doc,
            scratch: &mut *scratch,
        };
        parser.run()?
    };
    doc.root = root;
    Ok(())
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    limits: ParseLimits,
    doc: &'a mut DynDoc,
    scratch: &'a mut ParseScratch,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eof_error(&self) -> Error {
        err_cold(
            ErrorKind::UnexpectedEof,
            self.pos,
            "unexpected end of input",
        )
    }

    fn expected(&self, offset: usize, what: &str) -> Error {
        match self.bytes.get(offset).copied() {
            Some(byte) => err_cold(
                ErrorKind::UnexpectedByte,
                offset,
                format!("expected {what}, found byte 0x{byte:02x}"),
            ),
            None => self.eof_error(),
        }
    }

    fn state_error(&self, message: &str) -> Error {
        err_cold(ErrorKind::State, self.pos, message)
    }

    fn check_depth(&self, offset: usize) -> Result<(), Error> {
        if self.scratch.frames.len() >= self.limits.max_depth {
            return Err(err_cold(
                ErrorKind::MaxDepthExceeded,
                offset,
                format!("nesting depth exceeds limit {}", self.limits.max_depth),
            ));
        }
        Ok(())
    }

    fn push_node(&mut self, node: DynNode, offset: usize) -> Result<NodeId, Error> {
        if self.doc.nodes.len() >= self.limits.max_nodes {
            return Err(err_cold(
                ErrorKind::MaxNodesExceeded,
                offset,
                format!("node count exceeds limit {}", self.limits.max_nodes),
            ));
        }
        let raw = u32::try_from(self.doc.nodes.len()).map_err(|_err| {
            err_cold(
                ErrorKind::MaxNodesExceeded,
                offset,
                "node index exceeds u32 arena address space",
            )
        })?;
        self.doc.nodes.push(node);
        Ok(NodeId(raw))
    }

    fn run(&mut self) -> Result<NodeId, Error> {
        self.skip_ws();
        let mut root = self.parse_value_start()?;
        loop {
            if let Some(id) = root {
                self.skip_ws();
                if let Some(byte) = self.peek() {
                    return Err(err_cold(
                        ErrorKind::TrailingCharacters,
                        self.pos,
                        format!("unexpected byte 0x{byte:02x} after top-level value"),
                    ));
                }
                return Ok(id);
            }
            let Some(frame) = self.scratch.frames.last().copied() else {
                return Err(self.state_error("parser reached end without root value"));
            };
            match frame.state {
                FrameState::ArrayStart => self.step_array_value(&mut root, true)?,
                FrameState::ArrayNext => self.step_array_value(&mut root, false)?,
                FrameState::ArrayAfter => self.step_array_after(&mut root)?,
                FrameState::ObjectStart => self.step_object_key(&mut root, true)?,
                FrameState::ObjectKey => self.step_object_key(&mut root, false)?,
                FrameState::ObjectColon => self.step_object_colon()?,
                FrameState::ObjectValue => self.step_object_value(&mut root)?,
                FrameState::ObjectAfter => self.step_object_after(&mut root)?,
            }
        }
    }

    fn parse_value_start(&mut self) -> Result<Option<NodeId>, Error> {
        self.skip_ws();
        let offset = self.pos;
        let Some(byte) = self.peek() else {
            return Err(self.eof_error());
        };
        match byte {
            b'{' => {
                self.check_depth(offset)?;
                self.pos += 1;
                self.scratch.frames.push(ParseFrame {
                    kind: FrameKind::Object {
                        start: self.scratch.entries.len(),
                    },
                    state: FrameState::ObjectStart,
                    pending_key: None,
                });
                Ok(None)
            }
            b'[' => {
                self.check_depth(offset)?;
                self.pos += 1;
                self.scratch.frames.push(ParseFrame {
                    kind: FrameKind::Array {
                        start: self.scratch.items.len(),
                    },
                    state: FrameState::ArrayStart,
                    pending_key: None,
                });
                Ok(None)
            }
            b'"' => {
                let span = self.parse_string()?;
                self.push_node(DynNode::Str(span), offset).map(Some)
            }
            b't' => self
                .parse_literal(b"true", DynNode::Bool(true), offset)
                .map(Some),
            b'f' => self
                .parse_literal(b"false", DynNode::Bool(false), offset)
                .map(Some),
            b'n' => self.parse_literal(b"null", DynNode::Null, offset).map(Some),
            b'-' | b'0'..=b'9' => self.scan_number().map(Some),
            _ => Err(self.expected(offset, "JSON value")),
        }
    }

    fn parse_literal(
        &mut self,
        literal: &[u8],
        node: DynNode,
        offset: usize,
    ) -> Result<NodeId, Error> {
        let Some(rest) = self.bytes.get(self.pos..) else {
            return Err(self.eof_error());
        };
        if !rest.starts_with(literal) {
            return Err(self.expected(offset, "literal token"));
        }
        self.pos += literal.len();
        self.push_node(node, offset)
    }

    fn step_array_value(&mut self, root: &mut Option<NodeId>, is_start: bool) -> Result<(), Error> {
        self.skip_ws();
        if self.peek() == Some(b']') {
            if !is_start {
                return Err(err_cold(
                    ErrorKind::UnexpectedByte,
                    self.pos,
                    "trailing comma in array",
                ));
            }
            let offset = self.pos;
            self.pos += 1;
            let id = self.close_container(offset)?;
            if let Some(done) = self.deliver(id, offset)? {
                *root = Some(done);
            }
            return Ok(());
        }
        if let Some(id) = self.parse_value_start()? {
            let offset = self.pos;
            if let Some(done) = self.deliver(id, offset)? {
                *root = Some(done);
            }
        }
        Ok(())
    }

    fn step_array_after(&mut self, root: &mut Option<NodeId>) -> Result<(), Error> {
        self.skip_ws();
        let offset = self.pos;
        match self.peek() {
            Some(b',') => {
                self.pos += 1;
                self.set_top_state(FrameState::ArrayNext)
            }
            Some(b']') => {
                self.pos += 1;
                let id = self.close_container(offset)?;
                if let Some(done) = self.deliver(id, offset)? {
                    *root = Some(done);
                }
                Ok(())
            }
            Some(_) => Err(self.expected(offset, "`,` or `]`")),
            None => Err(self.eof_error()),
        }
    }

    fn step_object_key(&mut self, root: &mut Option<NodeId>, is_start: bool) -> Result<(), Error> {
        self.skip_ws();
        if self.peek() == Some(b'}') {
            if !is_start {
                return Err(err_cold(
                    ErrorKind::UnexpectedByte,
                    self.pos,
                    "trailing comma in object",
                ));
            }
            let offset = self.pos;
            self.pos += 1;
            let id = self.close_container(offset)?;
            if let Some(done) = self.deliver(id, offset)? {
                *root = Some(done);
            }
            return Ok(());
        }
        if self.peek() != Some(b'"') {
            return Err(self.expected(self.pos, "object key string"));
        }
        let span = self.parse_string()?;
        let Some(frame) = self.scratch.frames.last_mut() else {
            return Err(self.state_error("missing object frame"));
        };
        frame.pending_key = Some(span);
        frame.state = FrameState::ObjectColon;
        Ok(())
    }

    fn step_object_colon(&mut self) -> Result<(), Error> {
        self.skip_ws();
        let offset = self.pos;
        if self.peek() != Some(b':') {
            return Err(self.expected(offset, "`:`"));
        }
        self.pos += 1;
        self.set_top_state(FrameState::ObjectValue)
    }

    fn step_object_value(&mut self, root: &mut Option<NodeId>) -> Result<(), Error> {
        if let Some(id) = self.parse_value_start()? {
            let offset = self.pos;
            if let Some(done) = self.deliver(id, offset)? {
                *root = Some(done);
            }
        }
        Ok(())
    }

    fn step_object_after(&mut self, root: &mut Option<NodeId>) -> Result<(), Error> {
        self.skip_ws();
        let offset = self.pos;
        match self.peek() {
            Some(b',') => {
                self.pos += 1;
                self.set_top_state(FrameState::ObjectKey)
            }
            Some(b'}') => {
                self.pos += 1;
                let id = self.close_container(offset)?;
                if let Some(done) = self.deliver(id, offset)? {
                    *root = Some(done);
                }
                Ok(())
            }
            Some(_) => Err(self.expected(offset, "`,` or `}`")),
            None => Err(self.eof_error()),
        }
    }

    fn set_top_state(&mut self, state: FrameState) -> Result<(), Error> {
        let Some(frame) = self.scratch.frames.last_mut() else {
            return Err(self.state_error("missing parser frame"));
        };
        frame.state = state;
        Ok(())
    }

    fn deliver(&mut self, id: NodeId, offset: usize) -> Result<Option<NodeId>, Error> {
        let scratch = &mut *self.scratch;
        let Some(frame) = scratch.frames.last_mut() else {
            return Ok(Some(id));
        };
        let kind = frame.kind;
        let state = frame.state;
        match (kind, state) {
            (FrameKind::Array { .. }, FrameState::ArrayStart | FrameState::ArrayNext) => {
                frame.state = FrameState::ArrayAfter;
                scratch.items.push(id);
            }
            (FrameKind::Object { start }, FrameState::ObjectValue) => {
                let Some(key) = frame.pending_key.take() else {
                    return Err(err_cold(
                        ErrorKind::State,
                        offset,
                        "object value completed without a key",
                    ));
                };
                frame.state = FrameState::ObjectAfter;
                let seq =
                    u32::try_from(scratch.entries.len().saturating_sub(start)).map_err(|_err| {
                        err_cold(ErrorKind::MaxNodesExceeded, offset, "object entry overflow")
                    })?;
                scratch.entries.push(ScratchEntry {
                    entry: ObjectEntry { key, val: id },
                    seq,
                });
            }
            _ => {
                return Err(err_cold(
                    ErrorKind::State,
                    offset,
                    "value completed in an unexpected container state",
                ));
            }
        }
        Ok(None)
    }

    fn close_container(&mut self, offset: usize) -> Result<NodeId, Error> {
        let Some(frame) = self.scratch.frames.pop() else {
            return Err(err_cold(
                ErrorKind::State,
                offset,
                "closing token without an open container",
            ));
        };
        match frame.kind {
            FrameKind::Array { start } => {
                let len = self.scratch.items.len().saturating_sub(start);
                let Some(slice) = self.scratch.items.get(start..) else {
                    return Err(err_cold(
                        ErrorKind::State,
                        offset,
                        "array scratch range is invalid",
                    ));
                };
                let doc_start = u32::try_from(self.doc.items.len()).map_err(|_err| {
                    err_cold(
                        ErrorKind::MaxNodesExceeded,
                        offset,
                        "array item arena overflow",
                    )
                })?;
                let doc_len = u32::try_from(len).map_err(|_err| {
                    err_cold(
                        ErrorKind::MaxNodesExceeded,
                        offset,
                        "array item count overflow",
                    )
                })?;
                self.doc.items.extend_from_slice(slice);
                self.scratch.items.truncate(start);
                self.push_node(
                    DynNode::Array {
                        start: doc_start,
                        len: doc_len,
                    },
                    offset,
                )
            }
            FrameKind::Object { start } => self.close_object(start, offset),
        }
    }

    fn close_object(&mut self, start: usize, offset: usize) -> Result<NodeId, Error> {
        let reject = self.limits.reject_duplicate_keys;
        let doc_start_usize = self.doc.entries.len();
        let doc_start = u32::try_from(doc_start_usize).map_err(|_err| {
            err_cold(
                ErrorKind::MaxNodesExceeded,
                offset,
                "object entry arena overflow",
            )
        })?;
        let unique_len = {
            let scratch = &mut *self.scratch;
            let doc = &mut *self.doc;
            let strings: &str = &doc.strings;
            let Some(slice) = scratch.entries.get_mut(start..) else {
                return Err(err_cold(
                    ErrorKind::State,
                    offset,
                    "object scratch range is invalid",
                ));
            };
            slice.sort_unstable_by(|left, right| compare_entries(strings, left, right));
            let mut last_key: Option<&str> = None;
            let mut count = 0usize;
            for item in slice.iter() {
                let key = span_str(strings, item.entry.key);
                if last_key == Some(key) {
                    if reject {
                        return Err(err_cold(
                            ErrorKind::DuplicateKey,
                            offset,
                            format!("duplicate object key `{key}`"),
                        ));
                    }
                    continue;
                }
                doc.entries.push(item.entry);
                last_key = Some(key);
                count += 1;
            }
            count
        };
        self.scratch.entries.truncate(start);
        let len = u32::try_from(unique_len).map_err(|_err| {
            err_cold(
                ErrorKind::MaxNodesExceeded,
                offset,
                "object entry count overflow",
            )
        })?;
        self.push_node(
            DynNode::Object {
                start: doc_start,
                len,
            },
            offset,
        )
    }

    fn parse_string(&mut self) -> Result<StrSpan, Error> {
        let quote_offset = self.pos;
        if self.peek() != Some(b'"') {
            return Err(self.expected(quote_offset, "string"));
        }
        self.pos += 1;
        let start = self.doc.strings.len();
        let mut chunk_start = self.pos;
        loop {
            let Some(byte) = self.peek() else {
                return Err(self.eof_error());
            };
            match byte {
                b'"' => {
                    self.append_input_chunk(chunk_start, self.pos)?;
                    self.pos += 1;
                    let len = self.doc.strings.len().saturating_sub(start);
                    let start_u32 = u32::try_from(start).map_err(|_err| {
                        err_cold(
                            ErrorKind::MaxBytesExceeded,
                            quote_offset,
                            "string arena overflow",
                        )
                    })?;
                    let len_u32 = u32::try_from(len).map_err(|_err| {
                        err_cold(
                            ErrorKind::MaxBytesExceeded,
                            quote_offset,
                            "string length overflow",
                        )
                    })?;
                    return Ok(StrSpan {
                        start: start_u32,
                        len: len_u32,
                    });
                }
                b'\\' => {
                    self.append_input_chunk(chunk_start, self.pos)?;
                    self.pos += 1;
                    let escape_offset = self.pos;
                    let Some(escape) = self.peek() else {
                        return Err(self.eof_error());
                    };
                    self.pos += 1;
                    self.append_escape(escape, escape_offset)?;
                    chunk_start = self.pos;
                }
                0..=0x1f => {
                    return Err(err_cold(
                        ErrorKind::InvalidControlChar,
                        self.pos,
                        format!("unescaped control byte 0x{byte:02x} in string"),
                    ));
                }
                _ => self.pos += 1,
            }
        }
    }

    fn append_input_chunk(&mut self, start: usize, end: usize) -> Result<(), Error> {
        if start == end {
            return Ok(());
        }
        let Some(chunk) = self.input.get(start..end) else {
            return Err(err_cold(
                ErrorKind::InvalidUtf8,
                start,
                "string slice is not on UTF-8 boundaries",
            ));
        };
        self.doc.strings.push_str(chunk);
        Ok(())
    }

    fn append_escape(&mut self, escape: u8, offset: usize) -> Result<(), Error> {
        let byte = match escape {
            b'"' => b'"',
            b'\\' => b'\\',
            b'/' => b'/',
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                self.append_unicode_escape(offset)?;
                return Ok(());
            }
            _ => {
                return Err(err_cold(
                    ErrorKind::InvalidEscape,
                    offset,
                    format!("invalid escape byte 0x{escape:02x}"),
                ));
            }
        };
        self.doc.strings.push(char::from(byte));
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, Error> {
        let mut value = 0u16;
        for _ in 0..4 {
            let Some(byte) = self.peek() else {
                return Err(self.eof_error());
            };
            let Some(digit) = hex_value(byte) else {
                return Err(err_cold(
                    ErrorKind::InvalidUnicode,
                    self.pos,
                    "expected four hexadecimal digits after `\\u`",
                ));
            };
            value = (value << 4) | u16::from(digit);
            self.pos += 1;
        }
        Ok(value)
    }

    fn append_unicode_escape(&mut self, offset: usize) -> Result<(), Error> {
        let high = self.parse_hex4()?;
        let scalar = if (0xD800..=0xDBFF).contains(&high) {
            if self.peek() != Some(b'\\') {
                return Err(err_cold(
                    ErrorKind::InvalidUnicode,
                    self.pos,
                    "high surrogate must be followed by a low surrogate escape",
                ));
            }
            self.pos += 1;
            if self.peek() != Some(b'u') {
                return Err(err_cold(
                    ErrorKind::InvalidUnicode,
                    self.pos,
                    "high surrogate must be followed by a `\\u` escape",
                ));
            }
            self.pos += 1;
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(err_cold(
                    ErrorKind::InvalidUnicode,
                    self.pos,
                    "high surrogate followed by a non-low surrogate",
                ));
            }
            let high_part = u32::from(high - 0xD800);
            let low_part = u32::from(low - 0xDC00);
            0x1_0000 + (high_part << 10) + low_part
        } else if (0xDC00..=0xDFFF).contains(&high) {
            return Err(err_cold(
                ErrorKind::InvalidUnicode,
                offset,
                "unpaired low surrogate in unicode escape",
            ));
        } else {
            u32::from(high)
        };
        let Some(ch) = char::from_u32(scalar) else {
            return Err(err_cold(
                ErrorKind::InvalidUnicode,
                offset,
                "unicode escape is not a valid scalar value",
            ));
        };
        let mut buffer = [0u8; 4];
        let encoded = ch.encode_utf8(&mut buffer);
        self.doc.strings.push_str(encoded);
        Ok(())
    }

    fn scan_number(&mut self) -> Result<NodeId, Error> {
        let start = self.pos;
        let bytes = self.bytes;
        let mut pos = start;
        let Some(&first) = bytes.get(pos) else {
            return Err(self.eof_error());
        };
        if first == b'-' {
            pos += 1;
        }
        let Some(digit) = bytes.get(pos).copied() else {
            return Err(err_cold(ErrorKind::InvalidNumber, start, "expected digit"));
        };
        match digit {
            b'0' => {
                pos += 1;
                if matches!(bytes.get(pos).copied(), Some(b'0'..=b'9')) {
                    return Err(err_cold(
                        ErrorKind::InvalidNumber,
                        start,
                        "leading zero in number",
                    ));
                }
            }
            b'1'..=b'9' => {
                pos += 1;
                while matches!(bytes.get(pos).copied(), Some(b'0'..=b'9')) {
                    pos += 1;
                }
            }
            _ => return Err(err_cold(ErrorKind::InvalidNumber, start, "expected digit")),
        }
        let mut is_float = false;
        if bytes.get(pos).copied() == Some(b'.') {
            is_float = true;
            pos += 1;
            if !matches!(bytes.get(pos).copied(), Some(b'0'..=b'9')) {
                return Err(err_cold(
                    ErrorKind::InvalidNumber,
                    pos,
                    "expected digit after decimal point",
                ));
            }
            while matches!(bytes.get(pos).copied(), Some(b'0'..=b'9')) {
                pos += 1;
            }
        }
        if matches!(bytes.get(pos).copied(), Some(b'e' | b'E')) {
            is_float = true;
            pos += 1;
            if matches!(bytes.get(pos).copied(), Some(b'+' | b'-')) {
                pos += 1;
            }
            if !matches!(bytes.get(pos).copied(), Some(b'0'..=b'9')) {
                return Err(err_cold(
                    ErrorKind::InvalidNumber,
                    pos,
                    "expected digit in exponent",
                ));
            }
            while matches!(bytes.get(pos).copied(), Some(b'0'..=b'9')) {
                pos += 1;
            }
        }
        if let Some(next) = bytes.get(pos).copied() {
            if !matches!(next, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}') {
                return Err(err_cold(
                    ErrorKind::InvalidNumber,
                    pos,
                    format!("unexpected byte 0x{next:02x} after number"),
                ));
            }
        }
        let Some(slice) = self.input.get(start..pos) else {
            return Err(err_cold(
                ErrorKind::InvalidNumber,
                start,
                "number slice is not on UTF-8 boundaries",
            ));
        };
        self.pos = pos;
        let node = if is_float {
            DynNode::Float(parse_finite_f64(slice, start)?)
        } else {
            match slice.parse::<i64>() {
                Ok(value) => DynNode::Int(value),
                Err(_) => DynNode::Float(parse_finite_f64(slice, start)?),
            }
        };
        self.push_node(node, start)
    }
}

fn parse_finite_f64(slice: &str, offset: usize) -> Result<f64, Error> {
    let Ok(value) = slice.parse::<f64>() else {
        return Err(err_cold(
            ErrorKind::InvalidNumber,
            offset,
            "number cannot be represented as f64",
        ));
    };
    if !value.is_finite() {
        return Err(err_cold(
            ErrorKind::InvalidNumber,
            offset,
            "number overflows finite f64 range",
        ));
    }
    Ok(value)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn span_str(strings: &str, span: StrSpan) -> &str {
    let Ok(start) = usize::try_from(span.start) else {
        return "";
    };
    let Ok(len) = usize::try_from(span.len) else {
        return "";
    };
    let Some(end) = start.checked_add(len) else {
        return "";
    };
    strings.get(start..end).unwrap_or("")
}

fn compare_entries(strings: &str, left: &ScratchEntry, right: &ScratchEntry) -> Ordering {
    span_str(strings, left.entry.key)
        .cmp(span_str(strings, right.entry.key))
        .then_with(|| right.seq.cmp(&left.seq))
}

/// Encodes the document root as compact canonical JSON (sorted object keys).
///
/// Appends to `out` without clearing it.
///
/// # Errors
/// Returns a cold boxed [`Error`] for invalid arena IDs, spans, or non-finite floats.
pub fn encode_json(doc: &DynDoc, out: &mut ScratchBuf) -> Result<(), Error> {
    with_encode_stack(|tasks| encode_impl(doc, doc.root(), out, tasks, JsonStyle::COMPACT))
}

/// Encodes the document root as canonical JSON with two-space indentation.
///
/// Appends to `out` without clearing it.
///
/// # Errors
/// Returns a cold boxed [`Error`] for invalid arena IDs, spans, or non-finite floats.
pub fn encode_json_pretty(doc: &DynDoc, out: &mut ScratchBuf) -> Result<(), Error> {
    with_encode_stack(|tasks| encode_impl(doc, doc.root(), out, tasks, JsonStyle::PRETTY))
}

/// Encodes a document exactly as `kubectl -o json` prints it: four-space indentation, Go's HTML-safe
/// string escapes, and Go's number formatting. No trailing newline is written.
///
/// # Errors
/// Returns an error for non-finite floats or corrupt documents.
pub fn encode_json_kubectl(doc: &DynDoc, out: &mut ScratchBuf) -> Result<(), Error> {
    with_encode_stack(|stack| encode_impl(doc, doc.root(), out, stack, JsonStyle::KUBECTL))
}

/// Encodes one node as compact canonical JSON (sorted object keys).
///
/// Appends to `out` without clearing it.
///
/// # Errors
/// Returns a cold boxed [`Error`] for invalid arena IDs, spans, or non-finite floats.
pub fn encode_node_json(doc: &DynDoc, id: NodeId, out: &mut ScratchBuf) -> Result<(), Error> {
    with_encode_stack(|tasks| encode_impl(doc, id, out, tasks, JsonStyle::COMPACT))
}

/// Encodes the document root as compact canonical JSON using explicit scratch stacks.
///
/// # Errors
/// Returns a cold boxed [`Error`] for invalid arena IDs, spans, or non-finite floats.
pub fn encode_json_with_scratch(
    doc: &DynDoc,
    out: &mut ScratchBuf,
    scratch: &mut ParseScratch,
) -> Result<(), Error> {
    encode_impl(
        doc,
        doc.root(),
        out,
        &mut scratch.encode_tasks,
        JsonStyle::COMPACT,
    )
}

/// Encodes the document root as pretty canonical JSON using explicit scratch stacks.
///
/// # Errors
/// Returns a cold boxed [`Error`] for invalid arena IDs, spans, or non-finite floats.
pub fn encode_json_pretty_with_scratch(
    doc: &DynDoc,
    out: &mut ScratchBuf,
    scratch: &mut ParseScratch,
) -> Result<(), Error> {
    encode_impl(
        doc,
        doc.root(),
        out,
        &mut scratch.encode_tasks,
        JsonStyle::PRETTY,
    )
}

/// Encodes one node as compact canonical JSON using explicit scratch stacks.
///
/// # Errors
/// Returns a cold boxed [`Error`] for invalid arena IDs, spans, or non-finite floats.
pub fn encode_node_json_with_scratch(
    doc: &DynDoc,
    id: NodeId,
    out: &mut ScratchBuf,
    scratch: &mut ParseScratch,
) -> Result<(), Error> {
    encode_impl(doc, id, out, &mut scratch.encode_tasks, JsonStyle::COMPACT)
}

fn with_encode_stack(
    f: impl FnOnce(&mut Vec<EncodeTask>) -> Result<(), Error>,
) -> Result<(), Error> {
    ENCODE_TASKS.with(|cell| {
        let mut guard = cell
            .try_borrow_mut()
            .map_err(|_err| err_cold(ErrorKind::State, 0, "encoder stack is already borrowed"))?;
        f(&mut guard)
    })
}

/// How encoded JSON is laid out.
#[derive(Clone, Copy)]
struct JsonStyle {
    /// Spaces per nesting level; `0` writes everything on one line.
    indent: u32,
    /// Escape and format scalars the way Go's `encoding/json` does.
    go_text: bool,
}

impl JsonStyle {
    const COMPACT: Self = Self {
        indent: 0,
        go_text: false,
    };
    const PRETTY: Self = Self {
        indent: 2,
        go_text: false,
    };
    const KUBECTL: Self = Self {
        indent: 4,
        go_text: true,
    };
}

fn encode_impl(
    doc: &DynDoc,
    root: NodeId,
    out: &mut ScratchBuf,
    tasks: &mut Vec<EncodeTask>,
    style: JsonStyle,
) -> Result<(), Error> {
    reset_vec(tasks);
    tasks.push(EncodeTask::Value { id: root, depth: 0 });
    while let Some(task) = tasks.pop() {
        match task {
            EncodeTask::Value { id, depth } => {
                encode_value(doc, id, out, tasks, style, depth)?;
            }
            EncodeTask::Array {
                start,
                len,
                index,
                depth,
            } => encode_array_task(doc, out, tasks, style, start, len, index, depth)?,
            EncodeTask::Object {
                start,
                len,
                index,
                depth,
            } => encode_object_task(doc, out, tasks, style, start, len, index, depth)?,
        }
    }
    reset_vec(tasks);
    Ok(())
}

fn encode_value(
    doc: &DynDoc,
    id: NodeId,
    out: &mut ScratchBuf,
    tasks: &mut Vec<EncodeTask>,
    style: JsonStyle,
    depth: u32,
) -> Result<(), Error> {
    let Some(node) = doc.node(id).copied() else {
        return Err(err_cold(
            ErrorKind::InvalidNode,
            0,
            format!("node id {} is out of bounds", id.index()),
        ));
    };
    match node {
        DynNode::Null => {
            out.push_str("null");
        }
        DynNode::Bool(true) => out.push_str("true"),
        DynNode::Bool(false) => out.push_str("false"),
        DynNode::Int(value) => write_i64(out, value),
        DynNode::Float(value) => {
            if !value.is_finite() {
                return Err(err_cold(
                    ErrorKind::NonFiniteFloat,
                    0,
                    "float node is NaN or infinite",
                ));
            }
            let mut writer = FmtBuf { out };
            if style.go_text {
                write_go_f64(&mut writer, value)
            } else {
                write!(writer, "{value:?}")
            }
            .map_err(|_err| err_cold(ErrorKind::State, 0, "float formatting failed"))?;
        }
        DynNode::Str(span) => {
            let Some(value) = doc.try_str_span(span) else {
                return Err(err_cold(
                    ErrorKind::InvalidSpan,
                    0,
                    "string span out of bounds",
                ));
            };
            write_json_string(out, value, style.go_text);
        }
        DynNode::Array { start, len } => {
            let start_usize = usize::try_from(start)
                .map_err(|_err| err_cold(ErrorKind::InvalidNode, 0, "array start overflow"))?;
            let len_usize = usize::try_from(len)
                .map_err(|_err| err_cold(ErrorKind::InvalidNode, 0, "array length overflow"))?;
            let Some(end) = start_usize.checked_add(len_usize) else {
                return Err(err_cold(ErrorKind::InvalidNode, 0, "array slice overflow"));
            };
            if doc.items.get(start_usize..end).is_none() {
                return Err(err_cold(
                    ErrorKind::InvalidNode,
                    0,
                    "array slice is out of bounds",
                ));
            }
            if len_usize == 0 {
                out.push_bytes(b"[]");
            } else {
                out.push_byte(b'[');
                tasks.push(EncodeTask::Array {
                    start,
                    len,
                    index: 0,
                    depth,
                });
            }
        }
        DynNode::Object { start, len } => {
            let start_usize = usize::try_from(start)
                .map_err(|_err| err_cold(ErrorKind::InvalidNode, 0, "object start overflow"))?;
            let len_usize = usize::try_from(len)
                .map_err(|_err| err_cold(ErrorKind::InvalidNode, 0, "object length overflow"))?;
            let Some(end) = start_usize.checked_add(len_usize) else {
                return Err(err_cold(ErrorKind::InvalidNode, 0, "object slice overflow"));
            };
            if doc.entries.get(start_usize..end).is_none() {
                return Err(err_cold(
                    ErrorKind::InvalidNode,
                    0,
                    "object slice is out of bounds",
                ));
            }
            if len_usize == 0 {
                out.push_bytes(b"{}");
            } else {
                out.push_byte(b'{');
                tasks.push(EncodeTask::Object {
                    start,
                    len,
                    index: 0,
                    depth,
                });
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encode_array_task(
    doc: &DynDoc,
    out: &mut ScratchBuf,
    tasks: &mut Vec<EncodeTask>,
    style: JsonStyle,
    start: u32,
    len: u32,
    index: u32,
    depth: u32,
) -> Result<(), Error> {
    if index == len {
        if style.indent != 0 {
            out.push_byte(b'\n');
            write_indent(out, style.indent, depth);
        }
        out.push_byte(b']');
        return Ok(());
    }
    if index != 0 {
        out.push_byte(b',');
    }
    if style.indent != 0 {
        out.push_byte(b'\n');
        write_indent(out, style.indent, depth.saturating_add(1));
    }
    let start_usize = usize::try_from(start)
        .map_err(|_err| err_cold(ErrorKind::InvalidNode, 0, "array start overflow"))?;
    let index_usize = usize::try_from(index)
        .map_err(|_err| err_cold(ErrorKind::InvalidNode, 0, "array index overflow"))?;
    let Some(position) = start_usize.checked_add(index_usize) else {
        return Err(err_cold(ErrorKind::InvalidNode, 0, "array index overflow"));
    };
    let Some(&child) = doc.items.get(position) else {
        return Err(err_cold(
            ErrorKind::InvalidNode,
            0,
            "array item index is out of bounds",
        ));
    };
    let next = index
        .checked_add(1)
        .ok_or_else(|| err_cold(ErrorKind::InvalidNode, 0, "array index overflow"))?;
    let child_depth = depth
        .checked_add(1)
        .ok_or_else(|| err_cold(ErrorKind::InvalidNode, 0, "array depth overflow"))?;
    tasks.push(EncodeTask::Array {
        start,
        len,
        index: next,
        depth,
    });
    tasks.push(EncodeTask::Value {
        id: child,
        depth: child_depth,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encode_object_task(
    doc: &DynDoc,
    out: &mut ScratchBuf,
    tasks: &mut Vec<EncodeTask>,
    style: JsonStyle,
    start: u32,
    len: u32,
    index: u32,
    depth: u32,
) -> Result<(), Error> {
    if index == len {
        if style.indent != 0 {
            out.push_byte(b'\n');
            write_indent(out, style.indent, depth);
        }
        out.push_byte(b'}');
        return Ok(());
    }
    if index != 0 {
        out.push_byte(b',');
    }
    if style.indent != 0 {
        out.push_byte(b'\n');
        write_indent(out, style.indent, depth.saturating_add(1));
    }
    let start_usize = usize::try_from(start)
        .map_err(|_err| err_cold(ErrorKind::InvalidNode, 0, "object start overflow"))?;
    let index_usize = usize::try_from(index)
        .map_err(|_err| err_cold(ErrorKind::InvalidNode, 0, "object index overflow"))?;
    let Some(position) = start_usize.checked_add(index_usize) else {
        return Err(err_cold(ErrorKind::InvalidNode, 0, "object index overflow"));
    };
    let Some(entry) = doc.entries.get(position) else {
        return Err(err_cold(
            ErrorKind::InvalidNode,
            0,
            "object entry index is out of bounds",
        ));
    };
    let Some(key) = doc.try_str_span(entry.key) else {
        return Err(err_cold(
            ErrorKind::InvalidSpan,
            0,
            "object key span out of bounds",
        ));
    };
    write_json_string(out, key, style.go_text);
    out.push_byte(b':');
    if style.indent != 0 {
        out.push_byte(b' ');
    }
    let next = index
        .checked_add(1)
        .ok_or_else(|| err_cold(ErrorKind::InvalidNode, 0, "object index overflow"))?;
    let child_depth = depth
        .checked_add(1)
        .ok_or_else(|| err_cold(ErrorKind::InvalidNode, 0, "object depth overflow"))?;
    tasks.push(EncodeTask::Object {
        start,
        len,
        index: next,
        depth,
    });
    tasks.push(EncodeTask::Value {
        id: entry.val,
        depth: child_depth,
    });
    Ok(())
}

fn write_indent(out: &mut ScratchBuf, width: u32, depth: u32) {
    const SPACES: &str = "                                                                ";
    let mut left = usize::try_from(width.saturating_mul(depth)).unwrap_or(0);
    while left > 0 {
        let run = left.min(SPACES.len());
        out.push_str(SPACES.get(..run).unwrap_or(SPACES));
        left -= run;
    }
}

/// Formats a finite float the way Go's `encoding/json` does.
fn write_go_f64(out: &mut impl fmt::Write, value: f64) -> fmt::Result {
    let magnitude = value.abs();
    if magnitude == 0.0 || (1e-6..1e21).contains(&magnitude) {
        write!(out, "{value}")
    } else if magnitude < 1.0 {
        write!(out, "{value:e}")
    } else {
        let text = format!("{value:e}");
        out.write_str(&text.replacen('e', "e+", 1))
    }
}

struct FmtBuf<'a> {
    out: &'a mut ScratchBuf,
}

impl fmt::Write for FmtBuf<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.out.push_str(value);
        Ok(())
    }
}

fn write_i64(out: &mut ScratchBuf, value: i64) {
    let mut buffer = [0u8; 20];
    let negative = value < 0;
    let mut magnitude = value.unsigned_abs();
    let mut index = buffer.len();
    if magnitude == 0 {
        index -= 1;
        if let Some(slot) = buffer.get_mut(index) {
            *slot = b'0';
        }
    }
    while magnitude > 0 {
        index -= 1;
        let digit = u8::try_from(magnitude % 10).unwrap_or(0);
        if let Some(slot) = buffer.get_mut(index) {
            *slot = b'0' + digit;
        }
        magnitude /= 10;
    }
    if negative {
        index -= 1;
        if let Some(slot) = buffer.get_mut(index) {
            *slot = b'-';
        }
    }
    if let Some(slice) = buffer.get(index..) {
        out.push_bytes(slice);
    }
}

fn write_json_string(out: &mut ScratchBuf, value: &str, html_safe: bool) {
    out.push_byte(b'"');
    let mut rest = value.as_bytes();
    while let Some(at) = rest.iter().position(|&byte| {
        byte < 0x20
            || matches!(byte, b'"' | b'\\')
            || (html_safe && matches!(byte, b'<' | b'>' | b'&' | 0xe2))
    }) {
        let (plain, tail) = rest.split_at(at);
        out.push_bytes(plain);
        let Some((&byte, mut after)) = tail.split_first() else {
            break;
        };
        match byte {
            b'"' => out.push_bytes(b"\\\""),
            b'\\' => out.push_bytes(b"\\\\"),
            0x08 => out.push_bytes(b"\\b"),
            0x0c => out.push_bytes(b"\\f"),
            b'\n' => out.push_bytes(b"\\n"),
            b'\r' => out.push_bytes(b"\\r"),
            b'\t' => out.push_bytes(b"\\t"),
            // U+2028 and U+2029 start with 0xe2; other characters that do are plain text.
            0xe2 => match after {
                [0x80, last @ (0xa8 | 0xa9), more @ ..] => {
                    out.push_bytes(b"\\u202");
                    out.push_byte(hex_nibble(*last));
                    after = more;
                }
                _ => out.push_byte(byte),
            },
            _ => {
                out.push_bytes(b"\\u00");
                out.push_byte(hex_nibble(byte >> 4));
                out.push_byte(hex_nibble(byte));
            }
        }
        rest = after;
    }
    out.push_bytes(rest);
    out.push_byte(b'"');
}

fn hex_nibble(value: u8) -> u8 {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    HEX.get(usize::from(value & 0x0f)).copied().unwrap_or(b'0')
}
