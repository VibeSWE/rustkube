//! Built-in Go `text/template` and Kubernetes `kubectl` template functions.
//!
//! This module holds the function registry plus pure helpers (escaping, base64,
//! JSON encoding, and `printf` formatting) used by the evaluator.

use kctl_dyndoc::{DynDoc, ScratchBuf, encode_node_json};

use crate::error::{TemplateError, TemplateErrorKind, err_cold};
use crate::value::{
    Resolved, Value, as_str, format_float, format_go, push_args, resolve, type_name, write_go,
};

/// Identifiers for all supported template built-in functions.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum Builtin {
    /// `index`: map/array/string indexing.
    Index,
    /// `len`: length of string, array, object, or list.
    Len,
    /// `print`: Go `fmt.Sprint`-style concatenation.
    Print,
    /// `printf`: Go `fmt.Sprintf`-style formatting.
    Printf,
    /// `println`: Go `fmt.Sprintln`-style concatenation with trailing newline.
    Println,
    /// `and`: short-circuiting logical AND returning an operand.
    And,
    /// `or`: short-circuiting logical OR returning an operand.
    Or,
    /// `not`: logical negation of truthiness.
    Not,
    /// `eq`: equality comparison.
    Eq,
    /// `ne`: inequality comparison.
    Ne,
    /// `lt`: less-than comparison.
    Lt,
    /// `le`: less-than-or-equal comparison.
    Le,
    /// `gt`: greater-than comparison.
    Gt,
    /// `ge`: greater-than-or-equal comparison.
    Ge,
    /// `slice`: slice arrays, lists, or strings.
    Slice,
    /// `call`: invoke a function value.
    Call,
    /// `js`: JavaScript string escaping.
    Js,
    /// `html`: HTML string escaping.
    Html,
    /// `urlquery`: URL query escaping.
    Urlquery,
    /// `base64decode`: Kubernetes helper decoding standard base64 to a string.
    Base64Decode,
    /// `json`: encode a value as compact JSON.
    Json,
}

impl Builtin {
    /// Looks up a built-in function by its template identifier.
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "index" => Some(Self::Index),
            "len" => Some(Self::Len),
            "print" => Some(Self::Print),
            "printf" => Some(Self::Printf),
            "println" => Some(Self::Println),
            "and" => Some(Self::And),
            "or" => Some(Self::Or),
            "not" => Some(Self::Not),
            "eq" => Some(Self::Eq),
            "ne" => Some(Self::Ne),
            "lt" => Some(Self::Lt),
            "le" => Some(Self::Le),
            "gt" => Some(Self::Gt),
            "ge" => Some(Self::Ge),
            "slice" => Some(Self::Slice),
            "call" => Some(Self::Call),
            "js" => Some(Self::Js),
            "html" => Some(Self::Html),
            "urlquery" => Some(Self::Urlquery),
            "base64decode" => Some(Self::Base64Decode),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    /// Returns the canonical template name of a built-in.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Len => "len",
            Self::Print => "print",
            Self::Printf => "printf",
            Self::Println => "println",
            Self::And => "and",
            Self::Or => "or",
            Self::Not => "not",
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Lt => "lt",
            Self::Le => "le",
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::Slice => "slice",
            Self::Call => "call",
            Self::Js => "js",
            Self::Html => "html",
            Self::Urlquery => "urlquery",
            Self::Base64Decode => "base64decode",
            Self::Json => "json",
        }
    }
}

/// Formats arguments using Go `fmt.Sprint` spacing rules.
pub(crate) fn join_print(doc: &DynDoc, args: &[Value<'_>]) -> String {
    let mut out = String::new();
    let mut prev_string = false;
    for (index, arg) in args.iter().enumerate() {
        let current_string = matches!(resolve(doc, arg), Resolved::Str(_));
        if index > 0 && !prev_string && !current_string {
            out.push(' ');
        }
        write_go(doc, arg, &mut out);
        prev_string = current_string;
    }
    out
}

/// Formats arguments using Go `fmt.Sprintln` spacing and trailing newline.
pub(crate) fn join_println(doc: &DynDoc, args: &[Value<'_>]) -> String {
    let mut out = String::new();
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        write_go(doc, arg, &mut out);
    }
    out.push('\n');
    out
}

/// Escapes a string using Go `text/template` HTML escaping.
pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes a string using Go `text/template` JavaScript escaping.
pub(crate) fn js_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'"' => out.push_str("\\\""),
            b'<' => out.push_str("\\u003C"),
            b'>' => out.push_str("\\u003E"),
            b'&' => out.push_str("\\u0026"),
            b'=' => out.push_str("\\u003D"),
            0x00..=0x1F | 0x7F => push_args(&mut out, format_args!("\\u00{byte:02X}")),
            _ => out.push(char::from(byte)),
        }
    }
    out
}

/// Escapes a string using Go `net/url.QueryEscape` semantics.
pub(crate) fn url_query_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b' ' => out.push('+'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => push_args(&mut out, format_args!("%{byte:02X}")),
        }
    }
    out
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes standard padded base64 into a UTF-8 string, ignoring `\r` and `\n`.
pub(crate) fn base64_decode(input: &str) -> Result<String, &'static str> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    if !clean.len().is_multiple_of(4) {
        return Err("illegal base64 data length");
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    let chunks = clean.chunks_exact(4);
    let total = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        let (Some(&c0), Some(&c1), Some(&c2), Some(&c3)) =
            (chunk.first(), chunk.get(1), chunk.get(2), chunk.get(3))
        else {
            return Err("invalid base64 chunk");
        };
        let v0 = base64_value(c0).ok_or("invalid base64 character")?;
        let v1 = base64_value(c1).ok_or("invalid base64 character")?;
        out.push((v0 << 2) | (v1 >> 4));
        if c2 == b'=' {
            if c3 != b'=' || index + 1 != total {
                return Err("invalid base64 padding");
            }
            continue;
        }
        let v2 = base64_value(c2).ok_or("invalid base64 character")?;
        out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
        if c3 == b'=' {
            if index + 1 != total {
                return Err("invalid base64 padding");
            }
            continue;
        }
        let v3 = base64_value(c3).ok_or("invalid base64 character")?;
        out.push(((v2 & 0x03) << 6) | v3);
    }
    String::from_utf8(out).map_err(|_error| "base64 decoded bytes are not valid UTF-8")
}

/// Encodes a template value as compact JSON.
pub(crate) fn json_encode_value(
    doc: &DynDoc,
    value: &Value<'_>,
    offset: usize,
) -> Result<String, TemplateError> {
    let mut out = String::new();
    write_json_value(doc, value, &mut out, offset)?;
    Ok(out)
}

fn write_json_value(
    doc: &DynDoc,
    value: &Value<'_>,
    out: &mut String,
    offset: usize,
) -> Result<(), TemplateError> {
    match value {
        Value::Missing | Value::Nil => out.push_str("null"),
        Value::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        Value::Int(v) => push_args(out, format_args!("{v}")),
        Value::Float(v) => {
            if !v.is_finite() {
                return Err(err_cold(
                    TemplateErrorKind::Execution,
                    offset,
                    "json: unsupported non-finite float",
                ));
            }
            out.push_str(&format_float(*v));
        }
        Value::Str(v) => write_json_string(v.as_ref(), out),
        Value::Node(id) => {
            let mut buffer = ScratchBuf::new();
            encode_node_json(doc, *id, &mut buffer).map_err(|err| {
                err_cold(TemplateErrorKind::Execution, offset, format!("json: {err}"))
            })?;
            out.push_str(buffer.as_str());
        }
        Value::List(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_json_value(doc, item, out, offset)?;
            }
            out.push(']');
        }
        Value::Func(_) => {
            return Err(err_cold(
                TemplateErrorKind::Unsupported,
                offset,
                "json: cannot encode a function value",
            ));
        }
    }
    Ok(())
}

fn write_json_string(input: &str, out: &mut String) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => push_args(out, format_args!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses and formats a Go `fmt.Sprintf` format string over template values.
pub(crate) fn format_printf(doc: &DynDoc, format: &str, args: &[Value<'_>]) -> String {
    let mut out = String::new();
    let mut arg_index = 0usize;
    let bytes = format.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(&byte) = bytes.get(pos) else {
            break;
        };
        if byte != b'%' {
            let ch = format
                .get(pos..)
                .and_then(|text| text.chars().next())
                .unwrap_or('\u{FFFD}');
            out.push(ch);
            pos += ch.len_utf8();
            continue;
        }
        pos += 1;
        if bytes.get(pos) == Some(&b'%') {
            out.push('%');
            pos += 1;
            continue;
        }
        let Some(spec) = parse_spec(bytes, &mut pos) else {
            out.push_str("%!(NOVERB)");
            break;
        };
        let arg = args.get(arg_index);
        if arg.is_some() {
            arg_index += 1;
        }
        out.push_str(&format_one(doc, &spec, arg));
    }
    out
}

struct Spec {
    plus: bool,
    minus: bool,
    sharp: bool,
    space: bool,
    zero: bool,
    width: Option<usize>,
    precision: Option<usize>,
    verb: char,
}

fn parse_spec(bytes: &[u8], pos: &mut usize) -> Option<Spec> {
    let mut spec = Spec {
        plus: false,
        minus: false,
        sharp: false,
        space: false,
        zero: false,
        width: None,
        precision: None,
        verb: '\0',
    };
    loop {
        match bytes.get(*pos).copied() {
            Some(b'+') => spec.plus = true,
            Some(b'-') => spec.minus = true,
            Some(b'#') => spec.sharp = true,
            Some(b' ') => spec.space = true,
            Some(b'0') => spec.zero = true,
            _ => break,
        }
        *pos += 1;
    }
    let width_start = *pos;
    while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
        *pos += 1;
    }
    if *pos > width_start {
        let text = core::str::from_utf8(bytes.get(width_start..*pos)?).ok()?;
        spec.width = text.parse::<usize>().ok();
    }
    if bytes.get(*pos) == Some(&b'.') {
        *pos += 1;
        let prec_start = *pos;
        while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
            *pos += 1;
        }
        if *pos == prec_start {
            spec.precision = Some(0);
        } else {
            let text = core::str::from_utf8(bytes.get(prec_start..*pos)?).ok()?;
            spec.precision = text.parse::<usize>().ok();
        }
    }
    let verb_byte = bytes.get(*pos).copied()?;
    *pos += 1;
    spec.verb = char::from(verb_byte);
    Some(spec)
}

fn format_one(doc: &DynDoc, spec: &Spec, arg: Option<&Value<'_>>) -> String {
    if spec.verb == '%' {
        return "%".to_owned();
    }
    let Some(arg) = arg else {
        let mut out = String::new();
        push_args(&mut out, format_args!("%!{}(MISSING)", spec.verb));
        return out;
    };
    let Ok((content, numeric)) = format_verb(doc, spec, arg) else {
        let mut out = String::new();
        push_args(
            &mut out,
            format_args!("%!{}({}=", spec.verb, type_name(doc, arg)),
        );
        out.push_str(&format_go(doc, arg));
        out.push(')');
        return out;
    };
    apply_width(content, spec, numeric)
}

fn format_verb(doc: &DynDoc, spec: &Spec, arg: &Value<'_>) -> Result<(String, bool), ()> {
    match spec.verb {
        's' => {
            let text = as_str(doc, arg).ok_or(())?;
            let truncated = truncate_precision(text.as_ref(), spec.precision);
            Ok((truncated, false))
        }
        'q' => Ok((quote_value(doc, arg, spec.precision)?, false)),
        'v' => {
            let text = format_go(doc, arg);
            let content = if spec.sharp {
                format_go(doc, arg)
            } else {
                text
            };
            Ok((truncate_precision(&content, spec.precision), false))
        }
        'd' => Ok((format_signed_int(doc, arg, spec, 10)?, true)),
        'b' => Ok((format_signed_int(doc, arg, spec, 2)?, true)),
        'o' => {
            let mut text = format_signed_int(doc, arg, spec, 8)?;
            if spec.sharp && !text.starts_with('0') && !text.starts_with('-') {
                text.insert(0, '0');
            }
            Ok((text, true))
        }
        'x' | 'X' => Ok((format_hex(doc, arg, spec, spec.verb == 'X')?, true)),
        'c' => Ok((format_char(doc, arg)?, false)),
        't' => match resolve(doc, arg) {
            Resolved::Bool(v) => Ok(((if v { "true" } else { "false" }).to_owned(), false)),
            _ => Err(()),
        },
        'f' | 'F' | 'e' | 'E' | 'g' | 'G' => Ok((format_float_verb(doc, arg, spec)?, true)),
        'T' => Ok((type_name(doc, arg).to_owned(), false)),
        _ => Err(()),
    }
}

fn truncate_precision(text: &str, precision: Option<usize>) -> String {
    match precision {
        Some(limit) => text.chars().take(limit).collect(),
        None => text.to_owned(),
    }
}

fn quote_value(doc: &DynDoc, arg: &Value<'_>, _precision: Option<usize>) -> Result<String, ()> {
    match resolve(doc, arg) {
        Resolved::Str(text) => Ok(quote_str(text.as_ref())),
        Resolved::Int(value) => {
            let code = u32::try_from(value)
                .ok()
                .and_then(char::from_u32)
                .ok_or(())?;
            Ok(quote_char(code))
        }
        _ => Err(()),
    }
}

fn quote_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 => {
                push_args(&mut out, format_args!("\\x{:02x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn quote_char(ch: char) -> String {
    let mut out = String::new();
    out.push('\'');
    match ch {
        '\'' => out.push_str("\\'"),
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c => out.push(c),
    }
    out.push('\'');
    out
}

fn format_signed_int(doc: &DynDoc, arg: &Value<'_>, spec: &Spec, radix: u32) -> Result<String, ()> {
    let Resolved::Int(value) = resolve(doc, arg) else {
        return Err(());
    };
    let magnitude = value.unsigned_abs();
    let mut digits = String::new();
    match radix {
        2 => push_args(&mut digits, format_args!("{magnitude:b}")),
        8 => push_args(&mut digits, format_args!("{magnitude:o}")),
        _ => push_args(&mut digits, format_args!("{magnitude}")),
    }
    Ok(add_sign(value < 0, &digits, spec))
}

fn add_sign(negative: bool, digits: &str, spec: &Spec) -> String {
    if negative {
        let mut out = String::with_capacity(digits.len() + 1);
        out.push('-');
        out.push_str(digits);
        out
    } else if spec.plus {
        let mut out = String::with_capacity(digits.len() + 1);
        out.push('+');
        out.push_str(digits);
        out
    } else if spec.space {
        let mut out = String::with_capacity(digits.len() + 1);
        out.push(' ');
        out.push_str(digits);
        out
    } else {
        digits.to_owned()
    }
}

fn format_hex(doc: &DynDoc, arg: &Value<'_>, spec: &Spec, upper: bool) -> Result<String, ()> {
    match resolve(doc, arg) {
        Resolved::Str(text) => {
            let mut out = String::new();
            for &byte in text.as_bytes() {
                if upper {
                    push_args(&mut out, format_args!("{byte:02X}"));
                } else {
                    push_args(&mut out, format_args!("{byte:02x}"));
                }
            }
            Ok(out)
        }
        Resolved::Int(value) => {
            let magnitude = value.unsigned_abs();
            let mut digits = String::new();
            if upper {
                push_args(&mut digits, format_args!("{magnitude:X}"));
            } else {
                push_args(&mut digits, format_args!("{magnitude:x}"));
            }
            let mut out = add_sign(value < 0, &digits, spec);
            if spec.sharp && value >= 0 {
                let mut prefixed = String::from(if upper { "0X" } else { "0x" });
                prefixed.push_str(&out);
                out = prefixed;
            }
            Ok(out)
        }
        _ => Err(()),
    }
}

fn format_char(doc: &DynDoc, arg: &Value<'_>) -> Result<String, ()> {
    match resolve(doc, arg) {
        Resolved::Int(value) => {
            let code = u32::try_from(value)
                .ok()
                .and_then(char::from_u32)
                .ok_or(())?;
            Ok(code.to_string())
        }
        Resolved::Str(text) => text.chars().next().map(String::from).ok_or(()),
        _ => Err(()),
    }
}

fn format_float_verb(doc: &DynDoc, arg: &Value<'_>, spec: &Spec) -> Result<String, ()> {
    let value = match resolve(doc, arg) {
        Resolved::Float(v) => v,
        Resolved::Int(v) => v as f64,
        _ => return Err(()),
    };
    let mut out = String::new();
    let precision = spec.precision;
    match spec.verb {
        'f' | 'F' => {
            let prec = precision.unwrap_or(6);
            push_args(&mut out, format_args!("{:.*}", prec, value));
        }
        'e' | 'E' => {
            let prec = precision.unwrap_or(6);
            let raw = format!("{:.*e}", prec, value.abs());
            out.push_str(&format_scientific(&raw, spec.verb == 'E'));
        }
        _ => {
            if let Some(prec) = precision {
                push_args(&mut out, format_args!("{:.*}", prec, value));
            } else {
                out.push_str(&format_float(value));
            }
        }
    }
    if value.is_sign_negative() && !out.starts_with('-') {
        out.insert(0, '-');
    } else if !value.is_sign_negative() && spec.plus && !out.starts_with('+') {
        out.insert(0, '+');
    } else if !value.is_sign_negative() && spec.space && !out.starts_with('-') {
        out.insert(0, ' ');
    }
    Ok(out)
}

fn format_scientific(raw: &str, upper: bool) -> String {
    let Some((mantissa, exponent)) = raw.split_once('e') else {
        return raw.to_owned();
    };
    let mut out = String::new();
    out.push_str(mantissa);
    out.push(if upper { 'E' } else { 'e' });
    if exponent.starts_with('-') {
        out.push('-');
    } else {
        out.push('+');
    }
    let digits = exponent.trim_start_matches(['-', '+']);
    if digits.len() < 2 {
        out.push('0');
    }
    out.push_str(digits);
    out
}

fn apply_width(content: String, spec: &Spec, numeric: bool) -> String {
    let Some(width) = spec.width else {
        return content;
    };
    let length = content.chars().count();
    if length >= width {
        return content;
    }
    let padding = width - length;
    let mut out = String::with_capacity(width);
    if spec.minus {
        out.push_str(&content);
        for _ in 0..padding {
            out.push(' ');
        }
    } else if spec.zero && numeric {
        if let Some(rest) = content
            .strip_prefix('-')
            .or_else(|| content.strip_prefix('+'))
        {
            out.push(if content.starts_with('-') { '-' } else { '+' });
            for _ in 0..padding {
                out.push('0');
            }
            out.push_str(rest);
        } else {
            for _ in 0..padding {
                out.push('0');
            }
            out.push_str(&content);
        }
    } else {
        for _ in 0..padding {
            out.push(' ');
        }
        out.push_str(&content);
    }
    out
}
