//! Kubernetes wire JSON: one table-driven decoder and one encoder for every generated type.

mod canon;
mod de;
mod isprint;
pub mod scan;
mod ser;

use std::collections::HashSet;
use std::fmt;

pub use canon::{MAX_CANON_DEPTH, go_float};
pub use ser::{compact, encode, write_str};

use crate::model::{Message, Object};

/// Malformed JSON or a value of the wrong JSON type (upstream: 400 Bad Request).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    /// Byte offset of the problem.
    pub offset: usize,
    /// What went wrong.
    pub what: &'static str,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "json: {} at offset {}", self.what, self.offset)
    }
}

impl std::error::Error for JsonError {}

/// Encoder failure (only reachable from protobuf-sourced data Go would also refuse).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// A generated accessor returned `FieldRef::Absent` (descriptor/accessor mismatch).
    Absent,
    /// `IntOrString.Type` other than 0/1 (Go: "impossible IntOrString.Type").
    ImpossibleIntOrString,
    /// `FieldsV1.Raw` is not valid JSON (Go: "error calling MarshalJSON").
    InvalidRawJson,
    /// NaN or ±Inf float (Go: `json: unsupported value`).
    UnsupportedFloat,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EncodeError::Absent => "field accessor out of range",
            EncodeError::ImpossibleIntOrString => "impossible IntOrString.Type",
            EncodeError::InvalidRawJson => "FieldsV1 is not valid JSON",
            EncodeError::UnsupportedFloat => "unsupported float value (NaN or Inf)",
        })
    }
}

impl std::error::Error for EncodeError {}

/// Kind of a strict-decoding finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StrictKind {
    /// Member not in the schema (and not preserved).
    Unknown,
    /// Member (or map key) repeated within one object literal.
    Duplicate,
}

/// One `fieldValidation` finding, formatted exactly like `sigs.k8s.io/json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrictIssue {
    /// Unknown or duplicate.
    pub kind: StrictKind,
    /// Dotted path with `[i]` list indexes, e.g. `spec.containers[0].foo` (unquoted; the
    /// `Display` form quotes it like Go's `strconv.Quote`).
    pub path: String,
}

impl fmt::Display for StrictIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            StrictKind::Unknown => "unknown",
            StrictKind::Duplicate => "duplicate",
        };
        write!(f, "{kind} field ")?;
        go_quote(&self.path, f)
    }
}

/// Go `strconv.Quote` (what `sigs.k8s.io/json`'s `strictError.Error` applies to the path):
/// `"` and `\` backslash-escaped, printable runes (`unicode.IsPrint`: letters, marks,
/// numbers, punctuation, symbols, ASCII space) kept, `\a\b\f\n\r\t\v`, other bytes below
/// 0x20 and DEL as `\xHH`, other non-printable runes as `\uHHHH` / `\UHHHHHHHH`.
pub fn go_quote(s: &str, f: &mut impl fmt::Write) -> fmt::Result {
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                f.write_char('\\')?;
                f.write_char(c)?;
            }
            ' '..='~' => f.write_char(c)?,
            '\u{7}' => f.write_str("\\a")?,
            '\u{8}' => f.write_str("\\b")?,
            '\u{c}' => f.write_str("\\f")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            '\u{b}' => f.write_str("\\v")?,
            '\0'..='\u{1f}' | '\u{7f}' => write!(f, "\\x{:02x}", c as u32)?,
            c if isprint::is_print(c) => f.write_char(c)?,
            c if (c as u32) < 0x10000 => write!(f, "\\u{:04x}", c as u32)?,
            c => write!(f, "\\U{:08x}", c as u32)?,
        }
    }
    f.write_char('"')
}

/// A `sigs.k8s.io/json` strict field path. Upstream keeps a stack of segments and joins a
/// key with `.` whenever the stack is non-empty, so empty keys are real segments:
/// `{"":{"a":1,"a":2}}` reports `.a`, not `a`. The rendered text alone cannot tell "no
/// segment" from "one empty segment", hence the explicit count.
#[derive(Debug, Default)]
pub(crate) struct StrictPath {
    text: String,
    segments: usize,
}

/// A saved [`StrictPath`] position ([`StrictPath::mark`] / [`StrictPath::reset`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PathMark {
    len: usize,
    segments: usize,
}

impl StrictPath {
    /// `appendStrictFieldStackKey`.
    pub(crate) fn push_key(&mut self, key: &str) {
        if self.segments > 0 {
            self.text.push('.');
        }
        self.text.push_str(key);
        self.segments += 1;
    }

    /// `appendStrictFieldStackIndex`.
    pub(crate) fn push_index(&mut self, i: usize) {
        use std::fmt::Write as _;
        // `fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(self.text, "[{i}]");
        self.segments += 1;
    }

    pub(crate) fn mark(&self) -> PathMark {
        PathMark {
            len: self.text.len(),
            segments: self.segments,
        }
    }

    pub(crate) fn reset(&mut self, m: PathMark) {
        self.text.truncate(m.len);
        self.segments = m.segments;
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }
}

/// `sigs.k8s.io/json` stops recording strict findings after this many (`saveStrictError`).
pub const MAX_STRICT_ISSUES: usize = 100;

/// Strict findings in encounter order, deduplicated by `(kind, path)` and capped at
/// [`MAX_STRICT_ISSUES`], exactly like `sigs.k8s.io/json`'s `saveStrictError`.
#[derive(Debug, Default)]
pub(crate) struct Issues {
    pub(crate) list: Vec<StrictIssue>,
    seen: HashSet<(StrictKind, String)>,
}

impl Issues {
    pub(crate) fn push(&mut self, kind: StrictKind, path: &str) {
        if self.list.len() >= MAX_STRICT_ISSUES {
            return;
        }
        if self.seen.insert((kind, path.to_owned())) {
            self.list.push(StrictIssue {
                kind,
                path: path.to_owned(),
            });
        }
    }
}

/// `?fieldValidation=` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FieldValidation {
    /// Drop unknown fields silently, last duplicate wins.
    Ignore,
    /// Same decode result; findings returned as warnings (`Warning:` headers).
    #[default]
    Warn,
    /// Any finding rejects the request.
    Strict,
}

/// JSON decode failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Malformed JSON / type mismatch.
    Json(JsonError),
    /// `fieldValidation=Strict` findings.
    Strict(Vec<StrictIssue>),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Json(e) => e.fmt(f),
            DecodeError::Strict(issues) => {
                f.write_str("strict decoding error: ")?;
                for (i, issue) in issues.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    issue.fmt(f)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for DecodeError {}

impl From<JsonError> for DecodeError {
    fn from(e: JsonError) -> Self {
        DecodeError::Json(e)
    }
}

/// Decodes `input` into `msg` (merging into its current contents, like Go).
/// Returns the findings to surface as warnings (always empty for `Ignore`/`Strict`).
pub fn decode(
    input: &[u8],
    msg: &mut dyn Message,
    mode: FieldValidation,
) -> Result<Vec<StrictIssue>, DecodeError> {
    let mut d = de::Decoder::new(input, mode != FieldValidation::Ignore);
    d.document(msg)?;
    let issues = d.issues.list;
    match mode {
        FieldValidation::Ignore => Ok(Vec::new()),
        FieldValidation::Warn => Ok(issues),
        FieldValidation::Strict if issues.is_empty() => Ok(Vec::new()),
        FieldValidation::Strict => Err(DecodeError::Strict(issues)),
    }
}

/// [`decode`] for a top-level object.
pub fn decode_object(
    input: &[u8],
    obj: &mut dyn Object,
    mode: FieldValidation,
) -> Result<Vec<StrictIssue>, DecodeError> {
    decode(input, obj.as_message_mut(), mode)
}

/// [`encode`] for a top-level object.
pub fn encode_object(obj: &dyn Object, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    encode(obj.as_message(), out)
}

/// Formats `v` into `buf`, returning the digits (no allocation).
pub fn itoa_u64(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &buf[i..];
        }
    }
}

/// Signed [`itoa_u64`].
pub fn itoa_i64(v: i64, buf: &mut [u8; 20]) -> &[u8] {
    if v >= 0 {
        return itoa_u64(v as u64, buf);
    }
    let mut tmp = [0u8; 20];
    let digits = itoa_u64(v.unsigned_abs(), &mut tmp);
    let n = digits.len();
    buf[0] = b'-';
    buf[1..=n].copy_from_slice(digits);
    &buf[..=n]
}

pub(crate) use de::push_lossy as de_push_lossy;
