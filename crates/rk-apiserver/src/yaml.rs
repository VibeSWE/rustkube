//! Upstream-compatible JSON-to-YAML encoder and YAML-to-JSON decoder for
//! `application/yaml` responses and request bodies
//! (`staging/src/k8s.io/apimachinery/pkg/runtime/serializer/codec_factory.go:71-78`,
//! `staging/src/k8s.io/apimachinery/pkg/runtime/serializer/json/json.go:228-239,277-285`).
//!
//! Encoding mirrors `sigs.k8s.io/yaml.JSONToYAML` (backed by
//! `go.yaml.in/yaml/v2@v2.4.4`):
//! * mapping keys sorted with `keyList.Less` (`sorter.go:39-77`);
//! * 2-space indentation with compact sequences under mapping keys (`items:\n- ...`);
//! * empty maps `{}` and empty sequences `[]`;
//! * YAML 1.1 plain-scalar resolution (`resolve.go`) and `base60` / timestamp
//!   quoting (`encode.go:283-335`);
//! * `yaml_emitter_analyze_scalar` / `yaml_emitter_select_scalar_style`
//!   (`emitterc.go:798-844,984-1130`), including `best_width = 80` wrapping,
//!   literal block scalars (`|`, `|-`, `|+`, `|2`, `|2-`, `|2+`), single-quoted
//!   fallback, and double-quoted escaping.
//!
//! Decoding delegates to [`rk_ssa::yaml::parse`] (bounded, fail-closed YAML 1.1)
//! and converts the resulting [`rk_ssa::smd::Value`] to JSON bytes, forwarding
//! duplicate-key diagnostics according to `fieldValidation`.

use core::cmp::Ordering;

use rk_ssa::smd::Value as SsaValue;
use rk_ssa::yaml::{self as ssa_yaml, YamlLimits};
use rk_wire::FieldValidation;
use serde_json::Value;

use crate::error::{ApiError, ApiResult};

const BEST_INDENT: usize = 2;
const BEST_WIDTH: usize = 80;
const SIMPLE_KEY_MAX: usize = 128;

/// Converts a JSON payload to YAML matching `sigs.k8s.io/yaml.JSONToYAML`.
pub(crate) fn json_to_yaml(json_bytes: &[u8]) -> ApiResult<Vec<u8>> {
    let val: Value = serde_json::from_slice(json_bytes)
        .map_err(|e| ApiError::internal(format!("failed to convert JSON to YAML: {e}")))?;
    Ok(value_to_yaml(&val))
}

/// Encodes a [`serde_json::Value`] as YAML matching `sigs.k8s.io/yaml.JSONToYAML`.
#[must_use]
pub(crate) fn value_to_yaml(val: &Value) -> Vec<u8> {
    let mut e = Emitter::new();
    e.emit_root(val);
    e.out
}

/// Converts a YAML request body to JSON bytes, honouring `fieldValidation`
/// duplicate-key diagnostics like upstream `json.Serializer.unmarshal`
/// (`staging/src/k8s.io/apimachinery/pkg/runtime/serializer/json/json.go:277-285`).
pub(crate) fn yaml_to_json(
    body: &[u8],
    fv: FieldValidation,
    warnings: &mut Vec<String>,
) -> ApiResult<Vec<u8>> {
    let limits = YamlLimits {
        max_duplicates: if fv == FieldValidation::Ignore {
            0
        } else {
            ssa_yaml::MAX_DUPLICATE_DIAGNOSTICS
        },
        ..YamlLimits::default()
    };
    let doc = ssa_yaml::parse(body, &limits)
        .map_err(|e| ApiError::bad_request(format!("error converting YAML to JSON: {e}")))?;
    if !doc.duplicates.is_empty() {
        let joined: Vec<String> = doc
            .duplicates
            .iter()
            .map(ssa_yaml::Duplicate::message)
            .collect();
        let detail = format!(
            "error strict decoding YAML: error converting YAML to JSON: yaml: unmarshal errors:\n  {}",
            joined.join("\n  ")
        );
        match fv {
            FieldValidation::Strict => return Err(ApiError::bad_request(detail)),
            FieldValidation::Warn => warnings.push(detail),
            FieldValidation::Ignore => {}
        }
    }
    let mut out = Vec::with_capacity(body.len().min(64 * 1024));
    write_ssa_json(&doc.value, &mut out);
    Ok(out)
}

fn write_ssa_json(v: &SsaValue, out: &mut Vec<u8>) {
    match v {
        SsaValue::Null => out.extend_from_slice(b"null"),
        SsaValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        SsaValue::Int(i) => {
            out.extend_from_slice(i.to_string().as_bytes());
        }
        SsaValue::Float(f) => {
            if !f.is_finite() {
                out.extend_from_slice(b"null");
            } else if f.fract() == 0.0 && f.abs() < 1e21 {
                // Go `encoding/json` (`floatEncoder`, used by
                // `sigs.k8s.io/yaml@v1.6.0/yaml.go:174`) emits integral finite
                // floats without a trailing `.0` (`2.0` -> `2`), so integer
                // fields like Scale `spec.replicas: 2.0` decode cleanly.
                if *f == 0.0 {
                    out.extend_from_slice(if f.is_sign_negative() { b"-0" } else { b"0" });
                } else {
                    let s = format!("{f:.0}");
                    out.extend_from_slice(s.as_bytes());
                }
            } else if let Ok(s) = serde_json::to_string(f) {
                out.extend_from_slice(s.as_bytes());
            } else {
                out.extend_from_slice(b"null");
            }
        }
        SsaValue::Str(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                out.extend_from_slice(encoded.as_bytes());
            } else {
                out.extend_from_slice(b"\"\"");
            }
        }
        SsaValue::List(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_ssa_json(item, out);
            }
            out.push(b']');
        }
        SsaValue::Map(map) => {
            out.push(b'{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                if let Ok(encoded) = serde_json::to_string(k) {
                    out.extend_from_slice(encoded.as_bytes());
                } else {
                    out.extend_from_slice(b"\"\"");
                }
                out.push(b':');
                write_ssa_json(val, out);
            }
            out.push(b'}');
        }
    }
}

// ---------------------------------------------------------------------------
// go-yaml/v2 key ordering (sorter.go:39-77)
// ---------------------------------------------------------------------------

fn yaml_key_cmp(a: &str, b: &str) -> Ordering {
    let ar: Vec<char> = a.chars().collect();
    let br: Vec<char> = b.chars().collect();
    let mut i = 0;
    while i < ar.len() && i < br.len() {
        let ac = ar[i];
        let bc = br[i];
        if ac == bc {
            i += 1;
            continue;
        }
        let al = ac.is_alphabetic();
        let bl = bc.is_alphabetic();
        if al && bl {
            return ac.cmp(&bc);
        }
        if al || bl {
            return if bl {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        let mut an: i64 = 0;
        let mut bn: i64 = 0;
        if ac == '0' || bc == '0' {
            let mut j = i;
            while j > 0 && ar[j - 1].is_ascii_digit() {
                j -= 1;
                if ar[j] != '0' {
                    an = 1;
                    bn = 1;
                    break;
                }
            }
        }
        let mut ai = i;
        while ai < ar.len() && ar[ai].is_ascii_digit() {
            an = an
                .wrapping_mul(10)
                .wrapping_add(i64::from(ar[ai].to_digit(10).unwrap_or(0)));
            ai += 1;
        }
        let mut bi = i;
        while bi < br.len() && br[bi].is_ascii_digit() {
            bn = bn
                .wrapping_mul(10)
                .wrapping_add(i64::from(br[bi].to_digit(10).unwrap_or(0)));
            bi += 1;
        }
        if an != bn {
            return an.cmp(&bn);
        }
        if ai != bi {
            return ai.cmp(&bi);
        }
        return ac.cmp(&bc);
    }
    ar.len().cmp(&br.len())
}

// ---------------------------------------------------------------------------
// go-yaml/v2 plain scalar resolution (resolve.go + encode.go:283-335)
// ---------------------------------------------------------------------------

fn is_resolve_map_keyword(s: &str) -> bool {
    matches!(
        s,
        "y" | "Y"
            | "yes"
            | "Yes"
            | "YES"
            | "true"
            | "True"
            | "TRUE"
            | "on"
            | "On"
            | "ON"
            | "n"
            | "N"
            | "no"
            | "No"
            | "NO"
            | "false"
            | "False"
            | "FALSE"
            | "off"
            | "Off"
            | "OFF"
            | ""
            | "~"
            | "null"
            | "Null"
            | "NULL"
            | ".nan"
            | ".NaN"
            | ".NAN"
            | ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
            | "<<"
    )
}

/// `isBase60Float` (`encode.go:283-298`):
/// `^[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?$`
fn is_base60_float(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || !b.contains(&b':') {
        return false;
    }
    let mut i = usize::from(matches!(b[0], b'+' | b'-'));
    if i >= b.len() || !b[i].is_ascii_digit() {
        return false;
    }
    i += 1;
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
        i += 1;
    }
    let mut groups = 0usize;
    while i < b.len() && b[i] == b':' {
        i += 1;
        if i >= b.len() || !b[i].is_ascii_digit() {
            return false;
        }
        let d1 = b[i];
        i += 1;
        if i < b.len() && b[i].is_ascii_digit() {
            if d1 > b'5' {
                return false;
            }
            i += 1;
        }
        groups += 1;
    }
    if groups == 0 {
        return false;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
            i += 1;
        }
    }
    i == b.len()
}

/// `yamlStyleFloat` (`resolve.go:84`):
/// `^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`
fn is_yaml_style_float(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return false;
    }
    let mut i = usize::from(matches!(b[0], b'+' | b'-'));
    if i >= b.len() {
        return false;
    }
    if b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    } else if b[i].is_ascii_digit() {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
        }
    } else {
        return false;
    }
    if i < b.len() && matches!(b[i], b'e' | b'E') {
        i += 1;
        if i < b.len() && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == b.len()
}

/// Go `strconv.ParseInt(s, 0, 64)` / `ParseUint(s, 0, 64)` / `0b` binary.
fn parses_as_go_int(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return false;
    }
    let (radix, digits) =
        if let Some(r) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            (16, r)
        } else if let Some(r) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
            (8, r)
        } else if let Some(r) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
            (2, r)
        } else if rest.len() > 1 && rest.starts_with('0') {
            (8, &rest[1..])
        } else {
            (10, rest)
        };
    if digits.is_empty() {
        return false;
    }
    if neg {
        let signed = format!("-{digits}");
        if i64::from_str_radix(&signed, radix).is_ok() {
            return true;
        }
    } else if i64::from_str_radix(digits, radix).is_ok()
        || u64::from_str_radix(digits, radix).is_ok()
    {
        return true;
    }
    false
}

/// `parseTimestamp` (`resolve.go:203-258`) for Go's `allowedTimestampFormats`.
#[allow(clippy::too_many_lines)]
fn is_yaml_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    // Minimum: "2006-1-2" (8 bytes). Must start with 4 ASCII digits + '-'.
    if b.len() < 8
        || !b[0].is_ascii_digit()
        || !b[1].is_ascii_digit()
        || !b[2].is_ascii_digit()
        || !b[3].is_ascii_digit()
        || b[4] != b'-'
    {
        return false;
    }
    let mut i = 5;
    let m_start = i;
    while i < b.len() && b[i].is_ascii_digit() && i - m_start < 2 {
        i += 1;
    }
    let m_len = i - m_start;
    if m_len == 0 || i >= b.len() || b[i] != b'-' {
        return false;
    }
    let Ok(month) = s[m_start..i].parse::<u32>() else {
        return false;
    };
    if !(1..=12).contains(&month) {
        return false;
    }
    i += 1;
    let d_start = i;
    while i < b.len() && b[i].is_ascii_digit() && i - d_start < 2 {
        i += 1;
    }
    let d_len = i - d_start;
    if d_len == 0 {
        return false;
    }
    let Ok(day) = s[d_start..i].parse::<u32>() else {
        return false;
    };
    if !(1..=31).contains(&day) {
        return false;
    }
    if i == b.len() {
        return true;
    }
    // Optional time part: 'T', 't', or spaces.
    if matches!(b[i], b'T' | b't') {
        i += 1;
    } else if b[i] == b' ' {
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
    } else {
        return false;
    }
    // HH:MM:SS (hour may be 1-2 digits in yaml.v2 formats)
    let h_start = i;
    while i < b.len() && b[i].is_ascii_digit() && i - h_start < 2 {
        i += 1;
    }
    if i == h_start || i >= b.len() || b[i] != b':' {
        return false;
    }
    let Ok(hour) = s[h_start..i].parse::<u32>() else {
        return false;
    };
    if hour > 23 {
        return false;
    }
    i += 1;
    if i + 5 > b.len()
        || !b[i].is_ascii_digit()
        || !b[i + 1].is_ascii_digit()
        || b[i + 2] != b':'
        || !b[i + 3].is_ascii_digit()
        || !b[i + 4].is_ascii_digit()
    {
        return false;
    }
    let Ok(min) = s[i..i + 2].parse::<u32>() else {
        return false;
    };
    let Ok(sec) = s[i + 3..i + 5].parse::<u32>() else {
        return false;
    };
    if min > 59 || sec > 59 {
        return false;
    }
    i += 5;
    // Optional fractional seconds
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let f_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == f_start {
            return false;
        }
    }
    if i == b.len() {
        return true;
    }
    // Optional space before timezone
    while i < b.len() && b[i] == b' ' {
        i += 1;
    }
    if i == b.len() {
        return false;
    }
    if matches!(b[i], b'Z' | b'z') {
        return i + 1 == b.len();
    }
    if matches!(b[i], b'+' | b'-') {
        i += 1;
        let zh_start = i;
        while i < b.len() && b[i].is_ascii_digit() && i - zh_start < 2 {
            i += 1;
        }
        if i == zh_start {
            return false;
        }
        if i == b.len() {
            return true;
        }
        if b[i] == b':' {
            i += 1;
        }
        return i + 2 == b.len() && b[i].is_ascii_digit() && b[i + 1].is_ascii_digit();
    }
    false
}

/// Whether `go-yaml/v2`'s `resolve("", s)` resolves `s` as `!!str` AND
/// `!isBase60Float(s)` (`encode.go:320-321`).
fn can_use_plain(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if is_resolve_map_keyword(s) {
        return false;
    }
    let first = s.as_bytes()[0];
    match first {
        b'.' => s.parse::<f64>().is_err(),
        b'0'..=b'9' | b'+' | b'-' => {
            if is_base60_float(s) || is_yaml_timestamp(s) {
                return false;
            }
            let plain = if s.contains('_') {
                s.replace('_', "")
            } else {
                s.to_owned()
            };
            if parses_as_go_int(&plain) {
                return false;
            }
            if is_yaml_style_float(&plain) && plain.parse::<f64>().is_ok() {
                return false;
            }
            true
        }
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// go-yaml/v2 scalar analysis & style selection (emitterc.go:798-844,984-1130)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScalarStyle {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    Literal,
}

#[derive(Clone, Copy, Debug)]
struct ScalarAnalysis {
    multiline: bool,
    block_plain_allowed: bool,
    single_quoted_allowed: bool,
    block_allowed: bool,
}

/// `is_printable` (`yamlprivateh.go:63-73`).
fn is_yaml_v2_printable(ch: char) -> bool {
    let cp = ch as u32;
    cp == 0x0A
        || (0x20..=0x7E).contains(&cp)
        || (0xA0..=0xD7FF).contains(&cp)
        || ((0xE000..=0xFFFD).contains(&cp) && cp != 0xFEFF)
}

fn is_yaml_break(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}')
}

fn is_yaml_blank(ch: char) -> bool {
    matches!(ch, ' ' | '\t')
}

fn analyze_scalar(s: &str) -> ScalarAnalysis {
    if s.is_empty() {
        return ScalarAnalysis {
            multiline: false,
            block_plain_allowed: true,
            single_quoted_allowed: true,
            block_allowed: false,
        };
    }

    let mut block_indicators = s.starts_with("---") || s.starts_with("...");
    let mut line_breaks = false;
    let mut special_characters = false;

    let mut leading_space = false;
    let mut leading_break = false;
    let mut trailing_space = false;
    let mut trailing_break = false;
    let mut break_space = false;
    let mut space_break = false;

    let mut preceded_by_whitespace = true;
    let mut previous_space = false;
    let mut previous_break = false;

    let mut iter = s.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let next = iter.peek().map(|&(_, c)| c);
        let followed_by_whitespace = next.is_none_or(|c| is_yaml_blank(c) || is_yaml_break(c));

        if idx == 0 {
            match ch {
                '#' | ',' | '[' | ']' | '{' | '}' | '&' | '*' | '!' | '|' | '>' | '\'' | '"'
                | '%' | '@' | '`' => {
                    block_indicators = true;
                }
                '?' | ':' | '-' if followed_by_whitespace => {
                    block_indicators = true;
                }
                _ => {}
            }
        } else {
            match ch {
                ':' if followed_by_whitespace => {
                    block_indicators = true;
                }
                '#' if preceded_by_whitespace => {
                    block_indicators = true;
                }
                _ => {}
            }
        }

        if !is_yaml_v2_printable(ch) {
            special_characters = true;
        }
        if ch == ' ' {
            if idx == 0 {
                leading_space = true;
            }
            if next.is_none() {
                trailing_space = true;
            }
            if previous_break {
                break_space = true;
            }
            previous_space = true;
            previous_break = false;
        } else if is_yaml_break(ch) {
            line_breaks = true;
            if idx == 0 {
                leading_break = true;
            }
            if next.is_none() {
                trailing_break = true;
            }
            if previous_space {
                space_break = true;
            }
            previous_space = false;
            previous_break = true;
        } else {
            previous_space = false;
            previous_break = false;
        }

        preceded_by_whitespace = is_yaml_blank(ch) || is_yaml_break(ch) || ch == '\0';
    }

    let mut block_plain_allowed = true;
    let mut single_quoted_allowed = true;
    let mut block_allowed = true;

    if leading_space || leading_break || trailing_space || trailing_break {
        block_plain_allowed = false;
    }
    if trailing_space {
        block_allowed = false;
    }
    if break_space {
        block_plain_allowed = false;
        single_quoted_allowed = false;
    }
    if space_break || special_characters {
        block_plain_allowed = false;
        single_quoted_allowed = false;
        block_allowed = false;
    }
    if line_breaks {
        block_plain_allowed = false;
    }
    if block_indicators {
        block_plain_allowed = false;
    }

    ScalarAnalysis {
        multiline: line_breaks,
        block_plain_allowed,
        single_quoted_allowed,
        block_allowed,
    }
}

fn select_string_style(s: &str, simple_key: bool) -> (ScalarStyle, ScalarAnalysis) {
    let analysis = analyze_scalar(s);
    // `encode.go:326-333`: requested style from encoder.stringv
    let mut style = if s.contains('\n') {
        ScalarStyle::Literal
    } else if can_use_plain(s) {
        ScalarStyle::Plain
    } else {
        ScalarStyle::DoubleQuoted
    };
    // `emitterc.go:812-837`
    if simple_key && analysis.multiline {
        style = ScalarStyle::DoubleQuoted;
    }
    if style == ScalarStyle::Plain
        && (!analysis.block_plain_allowed || (s.is_empty() && simple_key))
    {
        style = ScalarStyle::SingleQuoted;
    }
    if style == ScalarStyle::SingleQuoted && !analysis.single_quoted_allowed {
        style = ScalarStyle::DoubleQuoted;
    }
    if style == ScalarStyle::Literal && (!analysis.block_allowed || simple_key) {
        style = ScalarStyle::DoubleQuoted;
    }
    (style, analysis)
}

// ---------------------------------------------------------------------------
// Emitter
// ---------------------------------------------------------------------------

struct Emitter {
    out: Vec<u8>,
    column: usize,
}

impl Emitter {
    fn new() -> Self {
        Self {
            out: Vec::with_capacity(256),
            column: 0,
        }
    }

    fn push_byte(&mut self, b: u8) {
        self.out.push(b);
        if b == b'\n' {
            self.column = 0;
        } else {
            self.column += 1;
        }
    }

    fn push_str(&mut self, s: &str) {
        for ch in s.chars() {
            self.push_char(ch);
        }
    }

    fn push_char(&mut self, ch: char) {
        let mut buf = [0u8; 4];
        let encoded = ch.encode_utf8(&mut buf);
        self.out.extend_from_slice(encoded.as_bytes());
        if ch == '\n' {
            self.column = 0;
        } else {
            self.column += 1;
        }
    }

    fn write_indent(&mut self, indent: usize) {
        if self.column > 0 {
            self.push_byte(b'\n');
        }
        for _ in 0..indent {
            self.push_byte(b' ');
        }
    }

    fn emit_root(&mut self, v: &Value) {
        match v {
            Value::Object(map) if !map.is_empty() => {
                self.emit_map(map, 0, false);
            }
            Value::Array(items) if !items.is_empty() => {
                self.emit_seq(items, 0, false);
            }
            _ => {
                self.emit_inline_value(v, 0);
                self.push_byte(b'\n');
            }
        }
    }

    /// Emits a non-empty mapping at `indent`. When `first_inline` is `true`,
    /// the first entry starts at the current cursor (e.g. right after `- `).
    fn emit_map(
        &mut self,
        map: &serde_json::Map<String, Value>,
        indent: usize,
        first_inline: bool,
    ) {
        let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
        keys.sort_unstable_by(|a, b| yaml_key_cmp(a, b));

        for (idx, key) in keys.into_iter().enumerate() {
            let Some(val) = map.get(key) else {
                continue;
            };
            if idx > 0 || !first_inline {
                self.write_indent(indent);
            }
            let analysis = analyze_scalar(key);
            let is_simple = !analysis.multiline && key.len() <= SIMPLE_KEY_MAX;
            if is_simple {
                let (style, _) = select_string_style(key, true);
                self.write_scalar(key, style, indent + BEST_INDENT, false);
                self.push_byte(b':');
            } else {
                // Complex mapping key (`? <key>\n<indent>: <val>`)
                self.push_str("? ");
                let (style, _) = select_string_style(key, false);
                self.write_scalar(key, style, indent + BEST_INDENT, true);
                self.write_indent(indent);
                self.push_byte(b':');
            }

            match val {
                Value::Object(child) if !child.is_empty() => {
                    self.push_byte(b'\n');
                    self.emit_map(child, indent + BEST_INDENT, false);
                }
                Value::Array(items) if !items.is_empty() => {
                    // Compact sequence under a mapping key: same indentation level.
                    self.push_byte(b'\n');
                    self.emit_seq(items, indent, false);
                }
                _ => {
                    self.push_byte(b' ');
                    self.emit_inline_value(val, indent + BEST_INDENT);
                    if self.column > 0 {
                        self.push_byte(b'\n');
                    }
                }
            }
        }
    }

    /// Emits a non-empty sequence at `indent`.
    fn emit_seq(&mut self, items: &[Value], indent: usize, first_inline: bool) {
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 || !first_inline {
                self.write_indent(indent);
            }
            self.push_str("- ");
            match item {
                Value::Object(map) if !map.is_empty() => {
                    self.emit_map(map, indent + BEST_INDENT, true);
                }
                Value::Array(sub) if !sub.is_empty() => {
                    self.emit_seq(sub, indent + BEST_INDENT, true);
                }
                _ => {
                    self.emit_inline_value(item, indent + BEST_INDENT);
                    if self.column > 0 {
                        self.push_byte(b'\n');
                    }
                }
            }
        }
    }

    fn emit_inline_value(&mut self, v: &Value, block_indent: usize) {
        match v {
            Value::Null => self.push_str("null"),
            Value::Bool(b) => self.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    let s = i.to_string();
                    self.push_str(&s);
                } else if let Some(u) = n.as_u64() {
                    let s = u.to_string();
                    self.push_str(&s);
                } else if let Some(f) = n.as_f64() {
                    let s = format_go_float64(f);
                    self.push_str(&s);
                } else {
                    self.push_str(&n.to_string());
                }
            }
            Value::String(s) => {
                let (style, _) = select_string_style(s, false);
                self.write_scalar(s, style, block_indent, true);
            }
            Value::Object(_) => self.push_str("{}"),
            Value::Array(_) => self.push_str("[]"),
        }
    }

    fn write_scalar(&mut self, s: &str, style: ScalarStyle, indent: usize, allow_breaks: bool) {
        match style {
            ScalarStyle::Plain => self.write_plain(s, indent, allow_breaks),
            ScalarStyle::SingleQuoted => self.write_single_quoted(s, indent, allow_breaks),
            ScalarStyle::DoubleQuoted => self.write_double_quoted(s, indent, allow_breaks),
            ScalarStyle::Literal => self.write_literal(s, indent),
        }
    }

    fn write_plain(&mut self, s: &str, indent: usize, allow_breaks: bool) {
        let mut spaces = false;
        let mut iter = s.char_indices().peekable();
        while let Some((_, ch)) = iter.next() {
            let next_is_space = iter.peek().is_some_and(|&(_, c)| c == ' ');
            if ch == ' ' {
                if allow_breaks && !spaces && self.column > BEST_WIDTH && !next_is_space {
                    self.write_indent(indent);
                } else {
                    self.push_byte(b' ');
                }
                spaces = true;
            } else {
                self.push_char(ch);
                spaces = false;
            }
        }
    }

    fn write_single_quoted(&mut self, s: &str, indent: usize, allow_breaks: bool) {
        self.push_byte(b'\'');
        let mut spaces = false;
        let mut iter = s.char_indices().peekable();
        while let Some((idx, ch)) = iter.next() {
            let next = iter.peek().map(|&(_, c)| c);
            if ch == ' ' {
                if allow_breaks
                    && !spaces
                    && self.column > BEST_WIDTH
                    && idx > 0
                    && next.is_some()
                    && next != Some(' ')
                {
                    self.write_indent(indent);
                } else {
                    self.push_byte(b' ');
                }
                spaces = true;
            } else if ch == '\'' {
                self.push_str("''");
                spaces = false;
            } else {
                self.push_char(ch);
                spaces = false;
            }
        }
        self.push_byte(b'\'');
    }

    fn write_double_quoted(&mut self, s: &str, indent: usize, allow_breaks: bool) {
        self.push_byte(b'"');
        let mut spaces = false;
        let mut iter = s.char_indices().peekable();
        while let Some((idx, ch)) = iter.next() {
            let next = iter.peek().map(|&(_, c)| c);
            if !is_yaml_v2_printable(ch)
                || ch == '\u{FEFF}'
                || is_yaml_break(ch)
                || ch == '"'
                || ch == '\\'
            {
                self.write_double_escape(ch);
                spaces = false;
            } else if ch == ' ' {
                if allow_breaks && !spaces && self.column > BEST_WIDTH && idx > 0 && next.is_some()
                {
                    self.write_indent(indent);
                    if next == Some(' ') {
                        self.push_byte(b'\\');
                    }
                } else {
                    self.push_byte(b' ');
                }
                spaces = true;
            } else {
                self.push_char(ch);
                spaces = false;
            }
        }
        self.push_byte(b'"');
    }

    fn write_double_escape(&mut self, ch: char) {
        self.push_byte(b'\\');
        match ch as u32 {
            0x00 => self.push_byte(b'0'),
            0x07 => self.push_byte(b'a'),
            0x08 => self.push_byte(b'b'),
            0x09 => self.push_byte(b't'),
            0x0A => self.push_byte(b'n'),
            0x0B => self.push_byte(b'v'),
            0x0C => self.push_byte(b'f'),
            0x0D => self.push_byte(b'r'),
            0x1B => self.push_byte(b'e'),
            0x22 => self.push_byte(b'"'),
            0x5C => self.push_byte(b'\\'),
            0x85 => self.push_byte(b'N'),
            0xA0 => self.push_byte(b'_'),
            0x2028 => self.push_byte(b'L'),
            0x2029 => self.push_byte(b'P'),
            cp if cp <= 0xFF => {
                let s = format!("x{cp:02X}");
                self.push_str(&s);
            }
            cp if cp <= 0xFFFF => {
                let s = format!("u{cp:04X}");
                self.push_str(&s);
            }
            cp => {
                let s = format!("U{cp:08X}");
                self.push_str(&s);
            }
        }
    }

    fn write_literal(&mut self, s: &str, indent: usize) {
        self.push_byte(b'|');
        // Block scalar hints (`emitterc.go:1550-1590`)
        if s.starts_with(' ') || s.starts_with('\n') {
            self.push_byte(b'2');
        }
        if !s.ends_with('\n') {
            self.push_byte(b'-');
        } else if s.len() == 1 || s.ends_with("\n\n") {
            self.push_byte(b'+');
        }
        self.push_byte(b'\n');

        let mut at_line_start = true;
        for ch in s.chars() {
            if ch == '\n' {
                self.push_byte(b'\n');
                at_line_start = true;
            } else {
                if at_line_start {
                    for _ in 0..indent {
                        self.push_byte(b' ');
                    }
                    at_line_start = false;
                }
                self.push_char(ch);
            }
        }
        if !at_line_start {
            self.push_byte(b'\n');
        }
    }
}

/// Formats `f` like Go's `strconv.FormatFloat(f, 'g', -1, 64)` (`encode.go:370`).
fn format_go_float64(f: f64) -> String {
    if f.is_nan() {
        return ".nan".to_owned();
    }
    if f.is_infinite() {
        return if f.is_sign_negative() {
            "-.inf".to_owned()
        } else {
            ".inf".to_owned()
        };
    }
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0".to_owned()
        } else {
            "0".to_owned()
        };
    }
    // Go 'g' uses scientific notation when exponent < -4 or exponent >= 6.
    let raw = format!("{f:e}");
    let Some((mant, exp_str)) = raw.split_once('e') else {
        return raw;
    };
    let Ok(e) = exp_str.parse::<i32>() else {
        return raw;
    };
    if (-4..6).contains(&e) {
        return f.to_string();
    }
    // Scientific notation matching Go: e.g. `1e+06`, `1.5e-05`
    let sign = if e < 0 { '-' } else { '+' };
    let e_abs = e.unsigned_abs();
    if e_abs < 10 {
        format!("{mant}e{sign}0{e_abs}")
    } else {
        format!("{mant}e{sign}{e_abs}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_to_yaml_matches_sigs_k8s_io_yaml_fixtures() {
        let obj = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "demo",
                "creationTimestamp": "2026-12-06T05:35:00Z",
                "annotations": {},
                "finalizers": []
            },
            "data": {
                "bool_str": "true",
                "yes_str": "yes",
                "null_str": "null",
                "tilde": "~",
                "int_str": "42",
                "octal_str": "0755",
                "base60": "10:20",
                "empty": "",
                "colon": "a: b",
                "hash": "a # b",
                "leading_space": " hi",
                "multiline_clip": "a\nb\n",
                "multiline_strip": "a\nb",
                "multiline_keep": "a\n\n",
                "multiline_indent": "  a\nb\n",
                "tabbed": "a\tb",
                "quote": "it's"
            },
            "nums": [0, -1, 42, 1.5, 1000000.0, true, false, null]
        });
        let y = core::str::from_utf8(&value_to_yaml(&obj))
            .unwrap()
            .to_owned();
        let expected = concat!(
            "apiVersion: v1\n",
            "data:\n",
            "  base60: \"10:20\"\n",
            "  bool_str: \"true\"\n",
            "  colon: 'a: b'\n",
            "  empty: \"\"\n",
            "  hash: 'a # b'\n",
            "  int_str: \"42\"\n",
            "  leading_space: ' hi'\n",
            "  multiline_clip: |\n",
            "    a\n",
            "    b\n",
            "  multiline_indent: |2\n",
            "      a\n",
            "    b\n",
            "  multiline_keep: |+\n",
            "    a\n",
            "\n",
            "  multiline_strip: |-\n",
            "    a\n",
            "    b\n",
            "  null_str: \"null\"\n",
            "  octal_str: \"0755\"\n",
            "  quote: it's\n",
            "  tabbed: \"a\\tb\"\n",
            "  tilde: \"~\"\n",
            "  yes_str: \"yes\"\n",
            "kind: ConfigMap\n",
            "metadata:\n",
            "  annotations: {}\n",
            "  creationTimestamp: \"2026-12-06T05:35:00Z\"\n",
            "  finalizers: []\n",
            "  name: demo\n",
            "nums:\n",
            "- 0\n",
            "- -1\n",
            "- 42\n",
            "- 1.5\n",
            "- 1e+06\n",
            "- true\n",
            "- false\n",
            "- null\n",
        );
        assert_eq!(y, expected);
    }

    #[test]
    fn key_sort_matches_go_yaml_v2_natural_order() {
        let obj = json!({"a10": 1, "a2": 2, "a": 3, "_x": 4});
        let y = core::str::from_utf8(&value_to_yaml(&obj))
            .unwrap()
            .to_owned();
        assert_eq!(y, "_x: 4\na: 3\na2: 2\na10: 1\n");
    }

    #[test]
    fn yaml_to_json_reports_duplicate_keys_by_field_validation() {
        let dup = b"a: 1\na: 2\n";
        let mut w = Vec::new();
        let j = yaml_to_json(dup, FieldValidation::Warn, &mut w).unwrap();
        assert_eq!(j, br#"{"a":2}"#);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("already set in map"), "{w:?}");
        let mut w2 = Vec::new();
        let err = yaml_to_json(dup, FieldValidation::Strict, &mut w2).unwrap_err();
        assert_eq!(err.code(), 400);
    }
}
