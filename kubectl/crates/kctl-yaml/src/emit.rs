//! Deterministic canonical Kubernetes YAML emitter over `DynDoc`.

#![allow(clippy::too_many_lines, clippy::too_many_arguments)]

use std::cell::RefCell;
use std::fmt::{self, Write as _};

use kctl_dyndoc::{DynDoc, DynNode, NodeId, ScratchBuf};

use crate::error::{YamlError, YamlErrorKind, err_cold};
use crate::scalar::{is_digits_only_with_sign, string_needs_quotes};

thread_local! {
    static EMIT_TASKS: RefCell<Vec<EmitTask>> = const { RefCell::new(Vec::new()) };
}

#[derive(Copy, Clone, Debug)]
enum EmitTask {
    Block {
        id: NodeId,
        indent: u32,
    },
    MapEntries {
        start: u32,
        len: u32,
        index: u32,
        indent: u32,
        inline_first: bool,
    },
    SeqItems {
        start: u32,
        len: u32,
        index: u32,
        indent: u32,
        inline_first: bool,
    },
}

/// Encodes one document root as canonical Kubernetes YAML (append to `out`).
///
/// # Errors
/// Returns a cold boxed [`YamlError`] for invalid arena IDs, spans, or non-finite floats.
pub(crate) fn encode_impl(
    doc: &DynDoc,
    root: NodeId,
    out: &mut ScratchBuf,
) -> Result<(), YamlError> {
    EMIT_TASKS.with(|cell| {
        let mut guard = cell.try_borrow_mut().map_err(|_err| {
            err_cold(
                YamlErrorKind::State,
                0,
                0,
                "YAML emitter stack is already borrowed",
            )
        })?;
        let tasks = &mut *guard;
        tasks.clear();
        tasks.push(EmitTask::Block {
            id: root,
            indent: 0,
        });
        while let Some(task) = tasks.pop() {
            match task {
                EmitTask::Block { id, indent } => emit_block(doc, id, indent, out, tasks)?,
                EmitTask::MapEntries {
                    start,
                    len,
                    index,
                    indent,
                    inline_first,
                } => emit_map_entry(doc, start, len, index, indent, inline_first, out, tasks)?,
                EmitTask::SeqItems {
                    start,
                    len,
                    index,
                    indent,
                    inline_first,
                } => emit_seq_item(doc, start, len, index, indent, inline_first, out, tasks)?,
            }
        }
        tasks.clear();
        Ok(())
    })
}

fn emit_block(
    doc: &DynDoc,
    id: NodeId,
    indent: u32,
    out: &mut ScratchBuf,
    tasks: &mut Vec<EmitTask>,
) -> Result<(), YamlError> {
    let Some(node) = doc.node(id).copied() else {
        return Err(err_cold(
            YamlErrorKind::InvalidNode,
            0,
            0,
            format!("node id {} is out of bounds", id.index()),
        ));
    };
    match node {
        DynNode::Null => out.push_str("null\n"),
        DynNode::Bool(true) => out.push_str("true\n"),
        DynNode::Bool(false) => out.push_str("false\n"),
        DynNode::Int(value) => {
            write_i64(out, value);
            out.push_byte(b'\n');
        }
        DynNode::Float(value) => {
            write_float(out, value)?;
            out.push_byte(b'\n');
        }
        DynNode::Str(span) => {
            let Some(value) = doc.try_str_span(span) else {
                return Err(err_cold(
                    YamlErrorKind::InvalidSpan,
                    0,
                    0,
                    "string span is out of bounds",
                ));
            };
            if needs_block_literal(value) {
                write_block_header(out, value);
                out.push_byte(b'\n');
                write_block_body(out, value, indent.saturating_add(2));
            } else {
                write_string_inline(out, value);
                out.push_byte(b'\n');
            }
        }
        DynNode::Array { start, len } => {
            if doc.array(id).is_none() {
                return Err(err_cold(
                    YamlErrorKind::InvalidNode,
                    0,
                    0,
                    "array slice is out of bounds",
                ));
            }
            if len == 0 {
                out.push_str("[]\n");
            } else {
                tasks.push(EmitTask::SeqItems {
                    start,
                    len,
                    index: 0,
                    indent,
                    inline_first: false,
                });
            }
        }
        DynNode::Object { start, len } => {
            if doc.object(id).is_none() {
                return Err(err_cold(
                    YamlErrorKind::InvalidNode,
                    0,
                    0,
                    "object slice is out of bounds",
                ));
            }
            if len == 0 {
                out.push_str("{}\n");
            } else {
                tasks.push(EmitTask::MapEntries {
                    start,
                    len,
                    index: 0,
                    indent,
                    inline_first: false,
                });
            }
        }
    }
    Ok(())
}

fn emit_map_entry(
    doc: &DynDoc,
    start: u32,
    len: u32,
    index: u32,
    indent: u32,
    inline_first: bool,
    out: &mut ScratchBuf,
    tasks: &mut Vec<EmitTask>,
) -> Result<(), YamlError> {
    if index >= len {
        return Ok(());
    }
    let start_usize = usize::try_from(start).map_err(|_err| bad_node("object start"))?;
    let index_usize = usize::try_from(index).map_err(|_err| bad_node("object index"))?;
    let position = start_usize
        .checked_add(index_usize)
        .ok_or_else(|| bad_node("object entry index overflow"))?;
    let Some(entry) = doc.entries.get(position).copied() else {
        return Err(err_cold(
            YamlErrorKind::InvalidNode,
            0,
            0,
            "object entry index is out of bounds",
        ));
    };
    let Some(key) = doc.try_str_span(entry.key) else {
        return Err(err_cold(
            YamlErrorKind::InvalidSpan,
            0,
            0,
            "object key span is out of bounds",
        ));
    };
    if !(inline_first && index == 0) {
        write_indent(out, indent);
    }
    write_string_inline(out, key);
    out.push_byte(b':');
    let next_index = index.saturating_add(1);
    let Some(value_node) = doc.node(entry.val).copied() else {
        return Err(err_cold(
            YamlErrorKind::InvalidNode,
            0,
            0,
            format!("node id {} is out of bounds", entry.val.index()),
        ));
    };
    match value_node {
        DynNode::Null => out.push_str(" null\n"),
        DynNode::Bool(true) => out.push_str(" true\n"),
        DynNode::Bool(false) => out.push_str(" false\n"),
        DynNode::Int(value) => {
            out.push_byte(b' ');
            write_i64(out, value);
            out.push_byte(b'\n');
        }
        DynNode::Float(value) => {
            out.push_byte(b' ');
            write_float(out, value)?;
            out.push_byte(b'\n');
        }
        DynNode::Str(span) => {
            let Some(value) = doc.try_str_span(span) else {
                return Err(err_cold(
                    YamlErrorKind::InvalidSpan,
                    0,
                    0,
                    "string span is out of bounds",
                ));
            };
            out.push_byte(b' ');
            if needs_block_literal(value) {
                write_block_header(out, value);
                out.push_byte(b'\n');
                write_block_body(out, value, indent.saturating_add(2));
            } else {
                write_string_inline(out, value);
                out.push_byte(b'\n');
            }
        }
        DynNode::Array {
            start: child_start,
            len: child_len,
        } => {
            if doc.array(entry.val).is_none() {
                return Err(err_cold(
                    YamlErrorKind::InvalidNode,
                    0,
                    0,
                    "array slice is out of bounds",
                ));
            }
            if child_len == 0 {
                out.push_str(" []\n");
            } else {
                out.push_byte(b'\n');
                if next_index < len {
                    tasks.push(EmitTask::MapEntries {
                        start,
                        len,
                        index: next_index,
                        indent,
                        inline_first,
                    });
                }
                tasks.push(EmitTask::SeqItems {
                    start: child_start,
                    len: child_len,
                    index: 0,
                    indent,
                    inline_first: false,
                });
                return Ok(());
            }
        }
        DynNode::Object {
            start: child_start,
            len: child_len,
        } => {
            if doc.object(entry.val).is_none() {
                return Err(err_cold(
                    YamlErrorKind::InvalidNode,
                    0,
                    0,
                    "object slice is out of bounds",
                ));
            }
            if child_len == 0 {
                out.push_str(" {}\n");
            } else {
                out.push_byte(b'\n');
                if next_index < len {
                    tasks.push(EmitTask::MapEntries {
                        start,
                        len,
                        index: next_index,
                        indent,
                        inline_first,
                    });
                }
                tasks.push(EmitTask::MapEntries {
                    start: child_start,
                    len: child_len,
                    index: 0,
                    indent: indent.saturating_add(2),
                    inline_first: false,
                });
                return Ok(());
            }
        }
    }
    if next_index < len {
        tasks.push(EmitTask::MapEntries {
            start,
            len,
            index: next_index,
            indent,
            inline_first,
        });
    }
    Ok(())
}

fn emit_seq_item(
    doc: &DynDoc,
    start: u32,
    len: u32,
    index: u32,
    indent: u32,
    inline_first: bool,
    out: &mut ScratchBuf,
    tasks: &mut Vec<EmitTask>,
) -> Result<(), YamlError> {
    if index >= len {
        return Ok(());
    }
    let start_usize = usize::try_from(start).map_err(|_err| bad_node("array start"))?;
    let index_usize = usize::try_from(index).map_err(|_err| bad_node("array index"))?;
    let position = start_usize
        .checked_add(index_usize)
        .ok_or_else(|| bad_node("array index overflow"))?;
    let Some(&item_id) = doc.items.get(position) else {
        return Err(err_cold(
            YamlErrorKind::InvalidNode,
            0,
            0,
            "array item index is out of bounds",
        ));
    };
    if !(inline_first && index == 0) {
        write_indent(out, indent);
    }
    out.push_str("- ");
    let next_index = index.saturating_add(1);
    let Some(item_node) = doc.node(item_id).copied() else {
        return Err(err_cold(
            YamlErrorKind::InvalidNode,
            0,
            0,
            format!("node id {} is out of bounds", item_id.index()),
        ));
    };
    match item_node {
        DynNode::Null => out.push_str("null\n"),
        DynNode::Bool(true) => out.push_str("true\n"),
        DynNode::Bool(false) => out.push_str("false\n"),
        DynNode::Int(value) => {
            write_i64(out, value);
            out.push_byte(b'\n');
        }
        DynNode::Float(value) => {
            write_float(out, value)?;
            out.push_byte(b'\n');
        }
        DynNode::Str(span) => {
            let Some(value) = doc.try_str_span(span) else {
                return Err(err_cold(
                    YamlErrorKind::InvalidSpan,
                    0,
                    0,
                    "string span is out of bounds",
                ));
            };
            if needs_block_literal(value) {
                write_block_header(out, value);
                out.push_byte(b'\n');
                write_block_body(out, value, indent.saturating_add(2));
            } else {
                write_string_inline(out, value);
                out.push_byte(b'\n');
            }
        }
        DynNode::Array {
            start: child_start,
            len: child_len,
        } => {
            if doc.array(item_id).is_none() {
                return Err(err_cold(
                    YamlErrorKind::InvalidNode,
                    0,
                    0,
                    "array slice is out of bounds",
                ));
            }
            if child_len == 0 {
                out.push_str("[]\n");
            } else {
                if next_index < len {
                    tasks.push(EmitTask::SeqItems {
                        start,
                        len,
                        index: next_index,
                        indent,
                        inline_first,
                    });
                }
                tasks.push(EmitTask::SeqItems {
                    start: child_start,
                    len: child_len,
                    index: 0,
                    indent: indent.saturating_add(2),
                    inline_first: true,
                });
                return Ok(());
            }
        }
        DynNode::Object {
            start: child_start,
            len: child_len,
        } => {
            if doc.object(item_id).is_none() {
                return Err(err_cold(
                    YamlErrorKind::InvalidNode,
                    0,
                    0,
                    "object slice is out of bounds",
                ));
            }
            if child_len == 0 {
                out.push_str("{}\n");
            } else {
                if next_index < len {
                    tasks.push(EmitTask::SeqItems {
                        start,
                        len,
                        index: next_index,
                        indent,
                        inline_first,
                    });
                }
                tasks.push(EmitTask::MapEntries {
                    start: child_start,
                    len: child_len,
                    index: 0,
                    indent: indent.saturating_add(2),
                    inline_first: true,
                });
                return Ok(());
            }
        }
    }
    if next_index < len {
        tasks.push(EmitTask::SeqItems {
            start,
            len,
            index: next_index,
            indent,
            inline_first,
        });
    }
    Ok(())
}

fn bad_node(what: &str) -> YamlError {
    err_cold(
        YamlErrorKind::InvalidNode,
        0,
        0,
        format!("{what} is out of bounds"),
    )
}

fn write_indent(out: &mut ScratchBuf, indent: u32) {
    let mut remaining = indent;
    while remaining >= 2 {
        out.push_str("  ");
        remaining -= 2;
    }
    if remaining == 1 {
        out.push_byte(b' ');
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

struct FmtBuf<'a> {
    out: &'a mut ScratchBuf,
}

impl fmt::Write for FmtBuf<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.out.push_str(value);
        Ok(())
    }
}

fn write_float(out: &mut ScratchBuf, value: f64) -> Result<(), YamlError> {
    if !value.is_finite() {
        return Err(err_cold(
            YamlErrorKind::NonFiniteFloat,
            0,
            0,
            "float node is NaN or infinite",
        ));
    }
    let mut writer = FmtBuf { out };
    write!(writer, "{value:?}")
        .map_err(|_err| err_cold(YamlErrorKind::State, 0, 0, "float formatting failed"))
}

fn write_string_inline(out: &mut ScratchBuf, value: &str) {
    if plain_scalar_safe(value) {
        out.push_str(value);
    } else {
        write_double_quoted(out, value);
    }
}

fn plain_scalar_safe(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let bytes = value.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    if matches!(first, b' ' | b'\t' | b'\n' | b'\r') || matches!(last, b' ' | b'\t' | b'\n' | b'\r')
    {
        return false;
    }
    for &byte in bytes {
        if byte < 0x20 || byte == 0x7f || byte == b'#' {
            return false;
        }
    }
    if value.chars().any(|ch| {
        matches!(
            ch,
            '\u{0080}'..='\u{009F}' | '\u{2028}' | '\u{2029}' | '\u{FEFF}'
        )
    }) {
        return false;
    }
    match first {
        b'-' | b'?' | b':' => {
            if bytes.len() == 1 || matches!(bytes.get(1), Some(b' ' | b'\t')) {
                return false;
            }
        }
        b',' | b'[' | b']' | b'{' | b'}' | b'&' | b'*' | b'!' | b'|' | b'>' | b'\'' | b'"'
        | b'%' | b'@' | b'`' => return false,
        _ => {}
    }
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b':'
            && (index.saturating_add(1) == bytes.len()
                || matches!(bytes.get(index.saturating_add(1)), Some(b' ' | b'\t')))
        {
            return false;
        }
    }
    !string_needs_quotes(value) && !is_digits_only_with_sign(value)
}

fn write_double_quoted(out: &mut ScratchBuf, value: &str) {
    out.push_byte(b'"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\0' => out.push_str("\\0"),
            other => {
                let code = u32::from(other);
                if code < 0x20
                    || code == 0x7f
                    || (0x80..=0x9f).contains(&code)
                    || matches!(code, 0x2028 | 0x2029 | 0xfeff)
                {
                    out.push_str("\\u");
                    write_hex4(out, code & 0xffff);
                } else {
                    let mut buffer = [0u8; 4];
                    let encoded = other.encode_utf8(&mut buffer);
                    out.push_str(encoded);
                }
            }
        }
    }
    out.push_byte(b'"');
}

fn write_hex4(out: &mut ScratchBuf, value: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in [12u32, 8u32, 4u32, 0u32] {
        let nibble = usize::try_from((value >> shift) & 0x0f).unwrap_or(0);
        if let Some(&byte) = HEX.get(nibble) {
            out.push_byte(byte);
        }
    }
}

fn needs_block_literal(value: &str) -> bool {
    if !value.contains('\n') {
        return false;
    }
    let mut has_non_whitespace = false;
    for line in value.split('\n') {
        if line.is_empty() {
            continue;
        }
        if line.trim_matches([' ', '\t']).is_empty() {
            return false;
        }
        has_non_whitespace = true;
    }
    if !has_non_whitespace {
        return false;
    }
    !value
        .bytes()
        .any(|byte| (byte < 0x20 && byte != b'\n' && byte != b'\t') || byte == 0x7f)
}

fn count_trailing_newlines(value: &str) -> usize {
    value
        .bytes()
        .rev()
        .take_while(|&byte| byte == b'\n')
        .count()
}

fn first_nonempty_line_indented(value: &str) -> bool {
    for line in value.split('\n') {
        if line.is_empty() {
            continue;
        }
        return line.starts_with(' ') || line.starts_with('\t');
    }
    false
}

fn write_block_header(out: &mut ScratchBuf, value: &str) {
    out.push_byte(b'|');
    if first_nonempty_line_indented(value) {
        out.push_byte(b'2');
    }
    match count_trailing_newlines(value) {
        0 => out.push_byte(b'-'),
        1 => {}
        _ => out.push_byte(b'+'),
    }
}

fn write_block_body(out: &mut ScratchBuf, value: &str, content_indent: u32) {
    let body = value.strip_suffix('\n').unwrap_or(value);
    for line in body.split('\n') {
        if !line.is_empty() {
            write_indent(out, content_indent);
            out.push_str(line);
        }
        out.push_byte(b'\n');
    }
}
