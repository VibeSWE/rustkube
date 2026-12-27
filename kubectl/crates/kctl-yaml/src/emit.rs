//! Deterministic canonical Kubernetes YAML emitter over `DynDoc`.

#![allow(clippy::too_many_lines, clippy::too_many_arguments)]

use std::cell::RefCell;
use std::fmt;

use kctl_dyndoc::{DynDoc, DynNode, NodeId, ObjectEntry, ScratchBuf};

use crate::error::{YamlError, YamlErrorKind, err_cold};
use crate::key_order;
use crate::scalar::string_needs_quotes;

thread_local! {
    static EMIT_TASKS: RefCell<Tasks> = const { RefCell::new(Tasks { stack: Vec::new(), orders: Vec::new() }) };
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
        /// From [`Tasks::order_of`].
        order: Option<usize>,
    },
    SeqItems {
        start: u32,
        len: u32,
        index: u32,
        indent: u32,
        inline_first: bool,
    },
}

struct Tasks {
    stack: Vec<EmitTask>,
    /// Entry positions of the maps whose keys are written in another order than they are stored.
    orders: Vec<u32>,
}

impl Tasks {
    fn push(&mut self, task: EmitTask) {
        self.stack.push(task);
    }

    fn clear(&mut self) {
        self.stack.clear();
        self.orders.clear();
    }

    /// Decides the order of a map's entries. Returns where it is in `orders`, or `None` for the
    /// stored order, which is by byte value and nearly always right.
    fn order_of(&mut self, doc: &DynDoc, start: u32, len: u32) -> Option<usize> {
        let end = start.checked_add(len)?;
        let entries = doc
            .entries
            .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)?;
        let key = |entry: &ObjectEntry| doc.try_str_span(entry.key).unwrap_or("");
        let in_order = entries
            .iter()
            .zip(entries.iter().skip(1))
            .all(|(entry, next)| key_order::compare(key(entry), key(next)).is_le());
        if in_order {
            return None;
        }
        let mut keyed: Vec<(u32, &str)> = (start..end).zip(entries.iter().map(key)).collect();
        key_order::sort(&mut keyed, |a, b| key_order::compare(a.1, b.1));
        let at = self.orders.len();
        self.orders
            .extend(keyed.iter().map(|&(position, _)| position));
        Some(at)
    }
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
        while let Some(task) = tasks.stack.pop() {
            match task {
                EmitTask::Block { id, indent } => emit_block(doc, id, indent, out, tasks)?,
                EmitTask::MapEntries {
                    start,
                    len,
                    index,
                    indent,
                    inline_first,
                    order,
                } => emit_map_entry(
                    doc,
                    start,
                    len,
                    index,
                    indent,
                    inline_first,
                    order,
                    out,
                    tasks,
                )?,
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
    tasks: &mut Tasks,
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
            write_string_value(out, value, indent.saturating_add(2));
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
                let order = tasks.order_of(doc, start, len);
                tasks.push(EmitTask::MapEntries {
                    start,
                    len,
                    index: 0,
                    indent,
                    inline_first: false,
                    order,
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
    order: Option<usize>,
    out: &mut ScratchBuf,
    tasks: &mut Tasks,
) -> Result<(), YamlError> {
    if index >= len {
        return Ok(());
    }
    let start_usize = usize::try_from(start).map_err(|_err| bad_node("object start"))?;
    let index_usize = usize::try_from(index).map_err(|_err| bad_node("object index"))?;
    let position = start_usize
        .checked_add(index_usize)
        .ok_or_else(|| bad_node("object entry index overflow"))?;
    let position = match order {
        None => position,
        Some(order) => order
            .checked_add(index_usize)
            .and_then(|at| tasks.orders.get(at))
            .and_then(|&position| usize::try_from(position).ok())
            .ok_or_else(|| bad_node("object entry order"))?,
    };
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
    write_key(out, key);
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
            write_string_value(out, value, indent.saturating_add(2));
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
                        order,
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
                        order,
                    });
                }
                let order = tasks.order_of(doc, child_start, child_len);
                tasks.push(EmitTask::MapEntries {
                    start: child_start,
                    len: child_len,
                    index: 0,
                    indent: indent.saturating_add(2),
                    inline_first: false,
                    order,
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
            order,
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
    tasks: &mut Tasks,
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
            write_string_value(out, value, indent.saturating_add(2));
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
                let order = tasks.order_of(doc, child_start, child_len);
                tasks.push(EmitTask::MapEntries {
                    start: child_start,
                    len: child_len,
                    index: 0,
                    indent: indent.saturating_add(2),
                    inline_first: true,
                    order,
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
    write_go_float(&mut writer, value)
        .map_err(|_err| err_cold(YamlErrorKind::State, 0, 0, "float formatting failed"))
}

/// Formats a number the way it leaves upstream, which turns JSON numbers into Go's `int` or
/// `float64` first: whole numbers print as integers and the rest like `strconv`'s `'g'` format.
fn write_go_float(out: &mut impl fmt::Write, value: f64) -> fmt::Result {
    /// Whole numbers in this range fit Go's `int64` or `uint64`.
    const I64_START: f64 = -9_223_372_036_854_776_000.0;
    const U64_END: f64 = 18_446_744_073_709_552_000.0;
    let magnitude = value.abs();
    if magnitude == 0.0
        || (1e-4..1e6).contains(&magnitude)
        || (value.fract() == 0.0 && (I64_START..U64_END).contains(&value))
    {
        return write!(out, "{value}");
    }
    let text = format!("{value:e}");
    let (digits, exponent) = text.split_once('e').unwrap_or((&text, "0"));
    let (sign, exponent) = match exponent.strip_prefix('-') {
        Some(rest) => ('-', rest),
        None => ('+', exponent),
    };
    write!(out, "{digits}e{sign}{exponent:0>2}")
}

/// Column after which upstream continues a long string on the next line.
const FOLD_COLUMN: usize = 80;

/// How a string is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Style {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    Literal,
}

/// Picks the style that upstream's YAML library picks.
fn select_style(value: &str, is_key: bool) -> Style {
    let bytes = value.as_bytes();
    let multiline = bytes.contains(&b'\n');
    if value.is_empty() || (!multiline && string_needs_quotes(value)) || (multiline && is_key) {
        return Style::DoubleQuoted;
    }
    // A space next to a line break, or a character that has to be escaped.
    let mut previous = 0u8;
    let mut space_before_break = false;
    for &byte in bytes {
        // Below 0xc2 0xa0 only `\n` and printable ASCII may appear as they are, and characters
        // of four bytes may not.
        if (byte < 0x20 && byte != b'\n')
            || byte == 0x7f
            || byte >= 0xf0
            || (previous == 0xc2 && byte < 0xa0)
        {
            return Style::DoubleQuoted;
        }
        space_before_break |= previous == b' ' && byte == b'\n';
        previous = byte;
    }
    if space_before_break || value.contains(['\u{2028}', '\u{2029}', '\u{feff}']) {
        return Style::DoubleQuoted;
    }
    if multiline {
        return if previous == b' ' {
            Style::DoubleQuoted
        } else {
            Style::Literal
        };
    }
    if plain_allowed(bytes) && !(is_key && value == "<<") {
        Style::Plain
    } else {
        Style::SingleQuoted
    }
}

/// Whether a printable string on one line can go without quotes.
fn plain_allowed(bytes: &[u8]) -> bool {
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    if first == b' ' || last == b' ' || bytes.starts_with(b"---") || bytes.starts_with(b"...") {
        return false;
    }
    if b"#,[]{}&*!|>'\"%@`".contains(&first) {
        return false;
    }
    // Tabs never get here, so the only blank is a space.
    let blank_after = |index: usize| {
        bytes
            .get(index.saturating_add(1))
            .is_none_or(|&byte| byte == b' ')
    };
    if matches!(first, b'?' | b'-') && blank_after(0) {
        return false;
    }
    let mut previous = b' ';
    for (index, &byte) in bytes.iter().enumerate() {
        if (byte == b':' && blank_after(index)) || (byte == b'#' && previous == b' ') {
            return false;
        }
        previous = byte;
    }
    true
}

fn write_key(out: &mut ScratchBuf, key: &str) {
    match select_style(key, true) {
        Style::Plain => out.push_str(key),
        Style::SingleQuoted => write_folded(out, key, Style::SingleQuoted, None),
        Style::DoubleQuoted | Style::Literal => write_folded(out, key, Style::DoubleQuoted, None),
    }
}

/// Writes a string and the line break after it. Further lines start at `content_indent`.
fn write_string_value(out: &mut ScratchBuf, value: &str, content_indent: u32) {
    match select_style(value, false) {
        Style::Literal => {
            write_block_header(out, value);
            out.push_byte(b'\n');
            write_block_body(out, value, content_indent);
            return;
        }
        // Most strings are short and plain.
        Style::Plain if value.len() < 8 => out.push_str(value),
        style => write_folded(out, value, style, Some(content_indent)),
    }
    out.push_byte(b'\n');
}

/// Writes a plain or quoted string, breaking it at spaces past [`FOLD_COLUMN`] when it may fold.
fn write_folded(out: &mut ScratchBuf, value: &str, style: Style, fold_indent: Option<u32>) {
    let quote = match style {
        Style::SingleQuoted => Some(b'\''),
        Style::DoubleQuoted => Some(b'"'),
        Style::Plain | Style::Literal => None,
    };
    if let Some(quote) = quote {
        out.push_byte(quote);
    }
    let mut line_start = out
        .as_slice()
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |at| at.saturating_add(1));
    let mut previous_space = false;
    let mut chunks = value.split(' ').peekable();
    let mut first = true;
    while let Some(chunk) = chunks.next() {
        if !first {
            // `chunk` follows a space. Upstream never breaks at the ends of a quoted string or,
            // outside double quotes, before another space.
            let next_is_space = chunk.is_empty() && chunks.peek().is_some();
            let at_end = chunk.is_empty() && chunks.peek().is_none();
            let may_fold =
                !previous_space && !at_end && (style == Style::DoubleQuoted || !next_is_space);
            match fold_indent {
                Some(indent) if may_fold && column_past_limit(out, line_start) => {
                    out.push_byte(b'\n');
                    line_start = out.len();
                    write_indent(out, indent);
                    if next_is_space {
                        out.push_byte(b'\\');
                    }
                }
                _ => out.push_byte(b' '),
            }
        }
        match style {
            Style::SingleQuoted => {
                for (index, part) in chunk.split('\'').enumerate() {
                    if index > 0 {
                        out.push_str("''");
                    }
                    out.push_str(part);
                }
            }
            Style::DoubleQuoted => write_escaped(out, chunk),
            Style::Plain | Style::Literal => out.push_str(chunk),
        }
        previous_space = !first && chunk.is_empty();
        first = false;
    }
    if let Some(quote) = quote {
        out.push_byte(quote);
    }
}

/// Whether the line that starts at `line_start` has more than [`FOLD_COLUMN`] characters.
fn column_past_limit(out: &ScratchBuf, line_start: usize) -> bool {
    let line = out.as_slice().get(line_start..).unwrap_or(&[]);
    // Continuation bytes do not start a character.
    line.len() > FOLD_COLUMN
        && line.iter().filter(|&&byte| byte & 0xc0 != 0x80).count() > FOLD_COLUMN
}

fn write_escaped(out: &mut ScratchBuf, value: &str) {
    for ch in value.chars() {
        let short = match ch {
            '\0' => '0',
            '\u{7}' => 'a',
            '\u{8}' => 'b',
            '\t' => 't',
            '\n' => 'n',
            '\u{b}' => 'v',
            '\u{c}' => 'f',
            '\r' => 'r',
            '\u{1b}' => 'e',
            '"' => '"',
            '\\' => '\\',
            '\u{85}' => 'N',
            '\u{2028}' => 'L',
            '\u{2029}' => 'P',
            '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{feff}' | '\u{10000}'.. => {
                let code = u32::from(ch);
                let (marker, digits) = match code {
                    0..=0xff => (b'x', 2),
                    0x100..=0xffff => (b'u', 4),
                    _ => (b'U', 8),
                };
                out.push_byte(b'\\');
                out.push_byte(marker);
                write_hex(out, code, digits);
                continue;
            }
            _ => {
                out.push_str(ch.encode_utf8(&mut [0u8; 4]));
                continue;
            }
        };
        out.push_byte(b'\\');
        out.push_str(short.encode_utf8(&mut [0u8; 4]));
    }
}

fn write_hex(out: &mut ScratchBuf, value: u32, digits: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for position in (0..digits).rev() {
        let nibble = usize::try_from((value >> (position * 4)) & 0x0f).unwrap_or(0);
        if let Some(&byte) = HEX.get(nibble) {
            out.push_byte(byte);
        }
    }
}

fn count_trailing_newlines(value: &str) -> usize {
    value
        .bytes()
        .rev()
        .take_while(|&byte| byte == b'\n')
        .count()
}

fn write_block_header(out: &mut ScratchBuf, value: &str) {
    out.push_byte(b'|');
    if value.starts_with([' ', '\n']) {
        out.push_byte(b'2');
    }
    match count_trailing_newlines(value) {
        0 => out.push_byte(b'-'),
        1 if value.len() > 1 => {}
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
