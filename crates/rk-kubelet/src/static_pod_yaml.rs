//! Zero-dependency YAML / JSON to JSON-bytes converter for static Pod manifests.
//!
//! Converts standard Kubernetes YAML (block mappings/sequences, flow
//! collections, single/double-quoted strings, literal/folded block scalars
//! `|` / `>` with chomping and indent indicators, comments, multi-doc `---`)
//! or raw JSON into UTF-8 JSON documents ready for [`rk_wire::decode_json`].

use crate::error::{ErrorKind, Result, err};

/// Converts a YAML or JSON manifest into one or more JSON document byte buffers.
///
/// # Errors
/// Returns [`ErrorKind::Config`] on malformed YAML syntax, invalid escapes,
/// or truncated/unclosed quoted strings or flow collections.
pub(crate) fn yaml_or_json_to_json_docs(raw: &str) -> Result<Vec<Vec<u8>>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err(ErrorKind::Config, "empty static pod manifest"));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Ok(vec![trimmed.as_bytes().to_vec()]);
    }
    let raw_lines: Vec<&str> = raw.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let doc_ranges = split_yaml_documents(&raw_lines);
    let mut docs = Vec::with_capacity(doc_ranges.len());
    for (start, end) in doc_ranges {
        let Some(slice) = raw_lines.get(start..end) else {
            continue;
        };
        let mut cursor = Cursor {
            lines: slice,
            idx: 0,
            line_offset: start,
        };
        cursor.skip_ignorable();
        if cursor.is_eof() {
            continue;
        }
        let min_indent = cursor.current_indent().unwrap_or(0);
        let mut out = Vec::with_capacity(raw.len().min(4096));
        parse_node(&mut cursor, min_indent, &mut out)?;
        cursor.skip_ignorable();
        if !cursor.is_eof() {
            return Err(yaml_err(
                cursor.line_no(),
                "unexpected trailing content in YAML document",
            ));
        }
        docs.push(out);
    }
    if docs.is_empty() {
        return Err(err(ErrorKind::Config, "empty static pod manifest"));
    }
    Ok(docs)
}

#[cold]
#[inline(never)]
fn yaml_err(line: usize, msg: impl core::fmt::Display) -> crate::error::Error {
    err(ErrorKind::Config, format!("YAML line {line}: {msg}"))
}

fn split_yaml_documents(lines: &[&str]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut in_block_scalar_indent: Option<usize> = None;
    for (i, &line) in lines.iter().enumerate() {
        if let Some(min_ind) = in_block_scalar_indent {
            if line.trim().is_empty() || leading_spaces(line) >= min_ind {
                continue;
            }
            in_block_scalar_indent = None;
        }
        let trimmed = line.trim();
        if (trimmed == "---" || trimmed.starts_with("--- ")) && leading_spaces(line) == 0 {
            if i > start {
                ranges.push((start, i));
            }
            start = i + 1;
            continue;
        }
        if (trimmed == "..." || trimmed.starts_with("... ")) && leading_spaces(line) == 0 {
            if i > start {
                ranges.push((start, i));
            }
            start = i + 1;
            continue;
        }
        // Detect block scalar header so `---` inside a literal script doesn't split docs.
        let stripped = strip_comment(line).trim_end();
        if let Some((_, val)) = split_kv(stripped.trim_start()) {
            if parse_block_scalar_header(val).is_some() {
                in_block_scalar_indent = Some(leading_spaces(line) + 1);
            }
        } else if let Some(rest) = stripped.trim_start().strip_prefix("- ") {
            if parse_block_scalar_header(rest.trim()).is_some() {
                in_block_scalar_indent = Some(leading_spaces(line) + 1);
            }
        }
    }
    if start < lines.len() {
        ranges.push((start, lines.len()));
    }
    ranges
}

struct Cursor<'a> {
    lines: &'a [&'a str],
    idx: usize,
    line_offset: usize,
}

impl<'a> Cursor<'a> {
    fn is_eof(&self) -> bool {
        self.idx >= self.lines.len()
    }

    fn line_no(&self) -> usize {
        self.line_offset + self.idx + 1
    }

    fn peek(&self) -> Option<&'a str> {
        self.lines.get(self.idx).copied()
    }

    fn skip_ignorable(&mut self) {
        while let Some(line) = self.peek() {
            let stripped = strip_comment(line);
            if stripped.trim().is_empty() {
                self.idx += 1;
            } else {
                break;
            }
        }
    }

    fn current_indent(&self) -> Option<usize> {
        let line = self.peek()?;
        Some(leading_spaces(line))
    }

    fn current_trimmed(&self) -> Option<&'a str> {
        let line = self.peek()?;
        Some(strip_comment(line).trim())
    }
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => {
                let prev = idx
                    .checked_sub(1)
                    .and_then(|p| line.as_bytes().get(p))
                    .copied();
                if idx == 0 || matches!(prev, Some(b' ' | b'\t')) {
                    return line.get(..idx).unwrap_or(line);
                }
            }
            _ => {}
        }
    }
    line
}

fn is_seq_entry(trimmed: &str) -> bool {
    trimmed == "-" || trimmed.starts_with("- ")
}

fn parse_node(cur: &mut Cursor<'_>, indent: usize, out: &mut Vec<u8>) -> Result<()> {
    cur.skip_ignorable();
    let Some(trimmed) = cur.current_trimmed() else {
        out.extend_from_slice(b"null");
        return Ok(());
    };
    if is_seq_entry(trimmed) {
        parse_seq(cur, indent, out)
    } else if split_kv(trimmed).is_some() {
        parse_map(cur, indent, out)
    } else {
        let line_no = cur.line_no();
        cur.idx += 1;
        emit_scalar_or_flow(trimmed, line_no, out)
    }
}

fn parse_seq(cur: &mut Cursor<'_>, seq_indent: usize, out: &mut Vec<u8>) -> Result<()> {
    out.push(b'[');
    let mut first = true;
    loop {
        cur.skip_ignorable();
        let Some(ind) = cur.current_indent() else {
            break;
        };
        if ind < seq_indent {
            break;
        }
        if ind > seq_indent {
            return Err(yaml_err(
                cur.line_no(),
                "unexpected indentation in sequence",
            ));
        }
        let trimmed = cur.current_trimmed().unwrap_or("");
        if !is_seq_entry(trimmed) {
            break;
        }
        if !first {
            out.push(b',');
        }
        first = false;
        let line_no = cur.line_no();
        let rest = trimmed.strip_prefix("- ").map_or("", str::trim);
        let item_indent = ind + 2;
        cur.idx += 1;
        if rest.is_empty() {
            cur.skip_ignorable();
            match cur.current_indent() {
                Some(next_ind) if next_ind > seq_indent => parse_node(cur, next_ind, out)?,
                _ => out.extend_from_slice(b"null"),
            }
        } else if let Some(header) = parse_block_scalar_header(rest) {
            let text = read_block_scalar(cur, ind, header)?;
            write_json_str(&text, out);
        } else if is_seq_entry(rest) {
            // Nested inline sequence: `- - item`
            parse_inline_nested_seq(cur, rest, item_indent, line_no, out)?;
        } else if let Some((k, v_str)) = split_kv(rest) {
            parse_inline_seq_map(cur, k, v_str, item_indent, line_no, out)?;
        } else {
            emit_scalar_or_flow(rest, line_no, out)?;
        }
    }
    out.push(b']');
    Ok(())
}

fn parse_inline_nested_seq(
    cur: &mut Cursor<'_>,
    first_rest: &str,
    nested_indent: usize,
    line_no: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    out.push(b'[');
    let inner = first_rest.strip_prefix("- ").map_or("", str::trim);
    if inner.is_empty() {
        out.extend_from_slice(b"null");
    } else if let Some(header) = parse_block_scalar_header(inner) {
        let text = read_block_scalar(cur, nested_indent, header)?;
        write_json_str(&text, out);
    } else if let Some((k, v_str)) = split_kv(inner) {
        parse_inline_seq_map(cur, k, v_str, nested_indent + 2, line_no, out)?;
    } else {
        emit_scalar_or_flow(inner, line_no, out)?;
    }
    loop {
        cur.skip_ignorable();
        let Some(ind) = cur.current_indent() else {
            break;
        };
        if ind < nested_indent {
            break;
        }
        if ind > nested_indent {
            return Err(yaml_err(
                cur.line_no(),
                "unexpected indentation in nested sequence",
            ));
        }
        let trimmed = cur.current_trimmed().unwrap_or("");
        if !is_seq_entry(trimmed) {
            break;
        }
        out.push(b',');
        let lno = cur.line_no();
        let rest = trimmed.strip_prefix("- ").map_or("", str::trim);
        cur.idx += 1;
        if rest.is_empty() {
            out.extend_from_slice(b"null");
        } else if let Some(header) = parse_block_scalar_header(rest) {
            let text = read_block_scalar(cur, ind, header)?;
            write_json_str(&text, out);
        } else if let Some((k, v_str)) = split_kv(rest) {
            parse_inline_seq_map(cur, k, v_str, ind + 2, lno, out)?;
        } else {
            emit_scalar_or_flow(rest, lno, out)?;
        }
    }
    out.push(b']');
    Ok(())
}

fn parse_inline_seq_map(
    cur: &mut Cursor<'_>,
    first_k: &str,
    first_v: &str,
    item_indent: usize,
    line_no: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    out.push(b'{');
    write_json_str(&unquote_key(first_k, line_no)?, out);
    out.push(b':');
    parse_field_value(cur, first_v, item_indent, line_no, out)?;
    loop {
        cur.skip_ignorable();
        let Some(ind) = cur.current_indent() else {
            break;
        };
        if ind < item_indent {
            break;
        }
        if ind > item_indent {
            return Err(yaml_err(
                cur.line_no(),
                "unexpected indentation in sequence map",
            ));
        }
        let trimmed = cur.current_trimmed().unwrap_or("");
        if is_seq_entry(trimmed) {
            break;
        }
        let lno = cur.line_no();
        let Some((nk, nv)) = split_kv(trimmed) else {
            return Err(yaml_err(lno, "expected key: value"));
        };
        cur.idx += 1;
        out.push(b',');
        write_json_str(&unquote_key(nk, lno)?, out);
        out.push(b':');
        parse_field_value(cur, nv, item_indent, lno, out)?;
    }
    out.push(b'}');
    Ok(())
}

fn parse_map(cur: &mut Cursor<'_>, map_indent: usize, out: &mut Vec<u8>) -> Result<()> {
    out.push(b'{');
    let mut first = true;
    loop {
        cur.skip_ignorable();
        let Some(ind) = cur.current_indent() else {
            break;
        };
        if ind < map_indent {
            break;
        }
        if ind > map_indent {
            return Err(yaml_err(cur.line_no(), "unexpected indentation in mapping"));
        }
        let trimmed = cur.current_trimmed().unwrap_or("");
        if is_seq_entry(trimmed) {
            break;
        }
        let line_no = cur.line_no();
        let Some((k, v_str)) = split_kv(trimmed) else {
            return Err(yaml_err(line_no, "expected key: value"));
        };
        cur.idx += 1;
        if !first {
            out.push(b',');
        }
        first = false;
        write_json_str(&unquote_key(k, line_no)?, out);
        out.push(b':');
        parse_field_value(cur, v_str, map_indent, line_no, out)?;
    }
    out.push(b'}');
    Ok(())
}

fn parse_field_value(
    cur: &mut Cursor<'_>,
    v_str: &str,
    parent_indent: usize,
    line_no: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    if !v_str.is_empty() {
        if let Some(header) = parse_block_scalar_header(v_str) {
            let text = read_block_scalar(cur, parent_indent, header)?;
            write_json_str(&text, out);
            return Ok(());
        }
        return emit_scalar_or_flow(v_str, line_no, out);
    }
    cur.skip_ignorable();
    if let Some(next_ind) = cur.current_indent() {
        let next_trimmed = cur.current_trimmed().unwrap_or("");
        if next_ind > parent_indent || (next_ind == parent_indent && is_seq_entry(next_trimmed)) {
            return parse_node(cur, next_ind, out);
        }
    }
    out.extend_from_slice(b"null");
    Ok(())
}

#[derive(Clone, Copy)]
enum BlockStyle {
    Literal,
    Folded,
}

#[derive(Clone, Copy)]
enum Chomping {
    Clip,
    Strip,
    Keep,
}

#[derive(Clone, Copy)]
struct BlockScalarHeader {
    style: BlockStyle,
    chomp: Chomping,
    explicit_indent: Option<usize>,
}

fn parse_block_scalar_header(raw: &str) -> Option<BlockScalarHeader> {
    let s = raw.trim();
    let mut chars = s.chars();
    let style = match chars.next()? {
        '|' => BlockStyle::Literal,
        '>' => BlockStyle::Folded,
        _ => return None,
    };
    let mut chomp = Chomping::Clip;
    let mut explicit_indent = None;
    for ch in chars {
        match ch {
            '-' => chomp = Chomping::Strip,
            '+' => chomp = Chomping::Keep,
            '1'..='9' => explicit_indent = Some((ch as u32 - '0' as u32) as usize),
            _ => return None,
        }
    }
    Some(BlockScalarHeader {
        style,
        chomp,
        explicit_indent,
    })
}

fn read_block_scalar(
    cur: &mut Cursor<'_>,
    parent_indent: usize,
    header: BlockScalarHeader,
) -> Result<String> {
    let mut block_indent: Option<usize> = header.explicit_indent.map(|d| parent_indent + d);
    let mut raw_lines: Vec<&str> = Vec::new();
    while let Some(line) = cur.peek() {
        let is_blank = line.bytes().all(|b| b == b' ');
        let ind = leading_spaces(line);
        if is_blank {
            raw_lines.push(line);
            cur.idx += 1;
            continue;
        }
        if ind <= parent_indent {
            break;
        }
        let target_indent = match block_indent {
            Some(bi) => {
                if ind < bi {
                    break;
                }
                bi
            }
            None => {
                block_indent = Some(ind);
                ind
            }
        };
        let content = line.get(target_indent..).unwrap_or("");
        raw_lines.push(content);
        cur.idx += 1;
    }
    let bi = block_indent.unwrap_or(parent_indent + 1);
    let mut stripped: Vec<&str> = raw_lines
        .into_iter()
        .map(|l| {
            if l.bytes().all(|b| b == b' ') {
                l.get(bi.min(l.len())..).unwrap_or("")
            } else {
                l
            }
        })
        .collect();
    let mut trailing_empty = 0usize;
    while stripped.last().is_some_and(|l| l.is_empty()) {
        stripped.pop();
        trailing_empty += 1;
    }
    if stripped.is_empty() {
        return Ok(match header.chomp {
            Chomping::Keep => "\n".repeat(trailing_empty),
            Chomping::Clip | Chomping::Strip => String::new(),
        });
    }
    let mut result = String::new();
    match header.style {
        BlockStyle::Literal => {
            for (i, line) in stripped.iter().enumerate() {
                if i > 0 {
                    result.push('\n');
                }
                result.push_str(line);
            }
        }
        BlockStyle::Folded => {
            let mut prev_more_indented = false;
            let mut empty_run = 0usize;
            for (i, line) in stripped.iter().enumerate() {
                if line.is_empty() {
                    empty_run += 1;
                    continue;
                }
                let more_indented = line.starts_with([' ', '\t']);
                if i > 0 {
                    if empty_run > 0 {
                        for _ in 0..empty_run {
                            result.push('\n');
                        }
                        if prev_more_indented || more_indented {
                            result.push('\n');
                        }
                    } else if prev_more_indented || more_indented {
                        result.push('\n');
                    } else {
                        result.push(' ');
                    }
                }
                empty_run = 0;
                prev_more_indented = more_indented;
                result.push_str(line);
            }
        }
    }
    match header.chomp {
        Chomping::Strip => {}
        Chomping::Clip => result.push('\n'),
        Chomping::Keep => {
            result.push('\n');
            for _ in 0..trailing_empty {
                result.push('\n');
            }
        }
    }
    Ok(result)
}

fn split_kv(text: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '[' | '{' if !in_single && !in_double => depth += 1,
            ']' | '}' if !in_single && !in_double => depth = depth.saturating_sub(1),
            ':' if !in_single && !in_double && depth == 0 => {
                let rest = text.get(idx + 1..)?;
                if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                    let key = text.get(..idx)?.trim();
                    if !key.is_empty() {
                        return Some((key, rest.trim()));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_key(k: &str, line_no: usize) -> Result<String> {
    if k.starts_with('"') {
        decode_double_quoted(k, line_no)
    } else if k.starts_with('\'') {
        decode_single_quoted(k, line_no)
    } else {
        Ok(k.to_owned())
    }
}

fn emit_scalar_or_flow(raw: &str, line_no: usize, out: &mut Vec<u8>) -> Result<()> {
    let s = raw.trim();
    if s.is_empty() {
        out.extend_from_slice(b"null");
        return Ok(());
    }
    if s.starts_with('[') {
        let Some(inner) = s.strip_prefix('[').and_then(|t| t.strip_suffix(']')) else {
            return Err(yaml_err(line_no, "unterminated flow sequence '['"));
        };
        out.push(b'[');
        let items = split_flow_items(inner, line_no)?;
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            emit_scalar_or_flow(item, line_no, out)?;
        }
        out.push(b']');
        return Ok(());
    }
    if s.starts_with('{') {
        let Some(inner) = s.strip_prefix('{').and_then(|t| t.strip_suffix('}')) else {
            return Err(yaml_err(line_no, "unterminated flow mapping '{'"));
        };
        out.push(b'{');
        let items = split_flow_items(inner, line_no)?;
        for (i, item) in items.iter().enumerate() {
            let Some((k, v)) = split_kv(item) else {
                return Err(yaml_err(line_no, "expected key: value in flow mapping"));
            };
            if i > 0 {
                out.push(b',');
            }
            write_json_str(&unquote_key(k, line_no)?, out);
            out.push(b':');
            emit_scalar_or_flow(v, line_no, out)?;
        }
        out.push(b'}');
        return Ok(());
    }
    if s.starts_with('"') {
        let decoded = decode_double_quoted(s, line_no)?;
        write_json_str(&decoded, out);
        return Ok(());
    }
    if s.starts_with('\'') {
        let decoded = decode_single_quoted(s, line_no)?;
        write_json_str(&decoded, out);
        return Ok(());
    }
    match s {
        "true" | "True" | "TRUE" => out.extend_from_slice(b"true"),
        "false" | "False" | "FALSE" => out.extend_from_slice(b"false"),
        "null" | "Null" | "NULL" | "~" => out.extend_from_slice(b"null"),
        _ => {
            if is_yaml_json_number(s) {
                out.extend_from_slice(s.as_bytes());
            } else {
                write_json_str(s, out);
            }
        }
    }
    Ok(())
}

fn is_yaml_json_number(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    // Reject leading-zero integers like `0644` (octal/mode strings) or `+1`.
    let body = s.strip_prefix('-').unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    if body.len() > 1 && body.starts_with('0') && !body.starts_with("0.") {
        return false;
    }
    if s.parse::<i64>().is_ok() || s.parse::<u64>().is_ok() {
        return true;
    }
    if (s.contains('.') || s.contains('e') || s.contains('E'))
        && !s.ends_with('.')
        && !body.starts_with('.')
        && s.parse::<f64>().is_ok_and(f64::is_finite)
    {
        return true;
    }
    false
}

fn split_flow_items(inner: &str, line_no: usize) -> Result<Vec<&str>> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '[' | '{' if !in_single && !in_double => depth += 1,
            ']' | '}' if !in_single && !in_double => {
                if depth == 0 {
                    return Err(yaml_err(line_no, "unbalanced closing bracket"));
                }
                depth -= 1;
            }
            ',' if !in_single && !in_double && depth == 0 => {
                if let Some(part) = trimmed.get(start..idx).map(str::trim) {
                    if !part.is_empty() {
                        items.push(part);
                    }
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_single || in_double || depth != 0 {
        return Err(yaml_err(line_no, "unterminated flow collection or string"));
    }
    if let Some(tail) = trimmed.get(start..).map(str::trim) {
        if !tail.is_empty() {
            items.push(tail);
        }
    }
    Ok(items)
}

fn decode_single_quoted(s: &str, line_no: usize) -> Result<String> {
    if s.len() < 2 {
        return Err(yaml_err(line_no, "unterminated single-quoted string"));
    }
    let Some(inner) = s.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) else {
        return Err(yaml_err(line_no, "unterminated single-quoted string"));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.next() == Some('\'') {
                out.push('\'');
            } else {
                return Err(yaml_err(line_no, "unescaped single quote"));
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn decode_double_quoted(s: &str, line_no: usize) -> Result<String> {
    if s.len() < 2 {
        return Err(yaml_err(line_no, "unterminated double-quoted string"));
    }
    let Some(inner) = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')) else {
        return Err(yaml_err(line_no, "unterminated double-quoted string"));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            if ch == '"' {
                return Err(yaml_err(line_no, "unescaped double quote"));
            }
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(yaml_err(line_no, "trailing backslash in string"));
        };
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000C}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            'a' => out.push('\u{0007}'),
            'v' => out.push('\u{000B}'),
            'e' => out.push('\u{001B}'),
            ' ' => out.push(' '),
            'x' => out.push(parse_hex_char(&mut chars, 2, line_no)?),
            'u' => {
                let code = parse_hex_u32(&mut chars, 4, line_no)?;
                if (0xD800..=0xDBFF).contains(&code) {
                    if chars.next() != Some('\\') || chars.next() != Some('u') {
                        return Err(yaml_err(line_no, "unpaired UTF-16 high surrogate"));
                    }
                    let low = parse_hex_u32(&mut chars, 4, line_no)?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(yaml_err(line_no, "invalid UTF-16 low surrogate"));
                    }
                    let cp = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                    let Some(c) = char::from_u32(cp) else {
                        return Err(yaml_err(line_no, "invalid Unicode scalar"));
                    };
                    out.push(c);
                } else {
                    let Some(c) = char::from_u32(code) else {
                        return Err(yaml_err(line_no, "invalid Unicode escape"));
                    };
                    out.push(c);
                }
            }
            'U' => out.push(parse_hex_char(&mut chars, 8, line_no)?),
            other => return Err(yaml_err(line_no, format!("unsupported escape \\{other}"))),
        }
    }
    Ok(out)
}

fn parse_hex_u32(chars: &mut core::str::Chars<'_>, n: usize, line_no: usize) -> Result<u32> {
    let mut val = 0u32;
    for _ in 0..n {
        let Some(ch) = chars.next() else {
            return Err(yaml_err(line_no, "truncated hex escape"));
        };
        let Some(d) = ch.to_digit(16) else {
            return Err(yaml_err(line_no, "invalid hex digit"));
        };
        val = (val << 4) | d;
    }
    Ok(val)
}

fn parse_hex_char(chars: &mut core::str::Chars<'_>, n: usize, line_no: usize) -> Result<char> {
    let code = parse_hex_u32(chars, n, line_no)?;
    char::from_u32(code).ok_or_else(|| yaml_err(line_no, "invalid Unicode code point"))
}

fn write_json_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = |n: u32| -> u8 {
                    let d = (n & 0xF) as u8;
                    if d < 10 { b'0' + d } else { b'a' + (d - 10) }
                };
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hex(code >> 4), hex(code)]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}
