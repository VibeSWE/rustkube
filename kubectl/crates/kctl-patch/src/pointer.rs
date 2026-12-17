//! RFC 6901 JSON Pointer parsing, RFC 6902 operation classification, and
//! allocation-free scratch helpers.

use std::borrow::Cow;

use kctl_dyndoc::ScratchBuf;

use crate::error::{PatchError, PatchErrorKind, err_cold};

/// RFC 6902 JSON Patch operation kind.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum PatchOp {
    /// Add a value at the target location.
    Add,
    /// Remove the value at the target location.
    Remove,
    /// Replace the value at the target location.
    Replace,
    /// Move a value from `from` to the target location.
    Move,
    /// Copy a value from `from` to the target location.
    Copy,
    /// Assert that the target location equals `value`.
    Test,
}

const _: () = assert!(core::mem::size_of::<PatchOp>() <= 1);

/// Classifies an RFC 6902 `op` string without allocating.
///
/// # Errors
/// Returns a cold [`PatchError`] when `op` is not one of the six RFC 6902 operations.
pub fn classify_patch_op(op: &str) -> Result<PatchOp, PatchError> {
    match op {
        "add" => Ok(PatchOp::Add),
        "remove" => Ok(PatchOp::Remove),
        "replace" => Ok(PatchOp::Replace),
        "move" => Ok(PatchOp::Move),
        "copy" => Ok(PatchOp::Copy),
        "test" => Ok(PatchOp::Test),
        other => Err(err_cold(
            PatchErrorKind::InvalidOperation,
            format!("unknown JSON Patch operation `{other}`"),
        )),
    }
}

/// Iterator over unescaped RFC 6901 JSON Pointer reference tokens.
///
/// Tokens without `~` escapes borrow directly from the input path; escaped
/// tokens allocate an owned unescaped string.
#[derive(Clone, Debug)]
pub struct PointerSegments<'a> {
    rest: &'a str,
    done: bool,
}

impl<'a> Iterator for PointerSegments<'a> {
    type Item = Result<Cow<'a, str>, PatchError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let (token, next_rest) = match self.rest.find('/') {
            Some(index) => {
                let token = self.rest.get(..index).unwrap_or("");
                let rest = self.rest.get(index.saturating_add(1)..).unwrap_or("");
                (token, Some(rest))
            }
            None => (self.rest, None),
        };
        match next_rest {
            Some(rest) => self.rest = rest,
            None => self.done = true,
        }
        Some(unescape_token(token))
    }
}

/// Parses an RFC 6901 JSON Pointer into a lazy token iterator.
///
/// An empty pointer yields zero tokens; a non-empty pointer must start with `/`.
///
/// # Errors
/// Returns a cold [`PatchError`] when `path` does not start with `/`.
pub fn parse_pointer(path: &str) -> Result<PointerSegments<'_>, PatchError> {
    if path.is_empty() {
        return Ok(PointerSegments {
            rest: "",
            done: true,
        });
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(err_cold(
            PatchErrorKind::InvalidPointer,
            format!("JSON Pointer `{path}` must start with `/`"),
        ));
    };
    validate_pointer_escapes(rest)?;
    Ok(PointerSegments { rest, done: false })
}

fn validate_pointer_escapes(path: &str) -> Result<(), PatchError> {
    let bytes = path.as_bytes();
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'~' {
            let Some(&escaped) = bytes.get(index.saturating_add(1)) else {
                return Err(err_cold(
                    PatchErrorKind::InvalidPointer,
                    "truncated `~` escape in JSON Pointer token",
                ));
            };
            if escaped != b'0' && escaped != b'1' {
                return Err(err_cold(
                    PatchErrorKind::InvalidPointer,
                    format!(
                        "invalid `~{}` escape in JSON Pointer token",
                        escaped as char
                    ),
                ));
            }
            index = index.saturating_add(2);
        } else {
            index = index.saturating_add(1);
        }
    }
    Ok(())
}

/// Parses an RFC 6901 JSON Pointer into an owned token vector.
pub(crate) fn parse_pointer_tokens(path: &str) -> Result<Vec<Cow<'_, str>>, PatchError> {
    let mut tokens = Vec::new();
    for segment in parse_pointer(path)? {
        tokens.push(segment?);
    }
    Ok(tokens)
}

fn unescape_token(token: &str) -> Result<Cow<'_, str>, PatchError> {
    if !token.contains('~') {
        return Ok(Cow::Borrowed(token));
    }
    let mut out = String::with_capacity(token.len());
    let bytes = token.as_bytes();
    let mut segment_start = 0usize;
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'~' {
            let Some(prefix) = token.get(segment_start..index) else {
                return Err(err_cold(
                    PatchErrorKind::InvalidPointer,
                    "invalid UTF-8 boundary in JSON Pointer token",
                ));
            };
            out.push_str(prefix);
            let Some(&escaped) = bytes.get(index.saturating_add(1)) else {
                return Err(err_cold(
                    PatchErrorKind::InvalidPointer,
                    "truncated `~` escape in JSON Pointer token",
                ));
            };
            match escaped {
                b'0' => out.push('~'),
                b'1' => out.push('/'),
                other => {
                    return Err(err_cold(
                        PatchErrorKind::InvalidPointer,
                        format!("invalid `~{}` escape in JSON Pointer token", other as char),
                    ));
                }
            }
            index = index.saturating_add(2);
            segment_start = index;
        } else {
            index = index.saturating_add(1);
        }
    }
    let Some(tail) = token.get(segment_start..) else {
        return Err(err_cold(
            PatchErrorKind::InvalidPointer,
            "invalid UTF-8 boundary in JSON Pointer token",
        ));
    };
    out.push_str(tail);
    Ok(Cow::Owned(out))
}

/// Unescapes a single RFC 6901 reference token into `out` without allocating
/// once `out` has sufficient retained capacity.
///
/// `out` is reset before the decoded token bytes are appended.
///
/// # Errors
/// Returns a cold [`PatchError`] when the token contains a truncated or invalid
/// `~` escape sequence.
pub fn unescape_pointer_token_into(raw: &str, out: &mut ScratchBuf) -> Result<(), PatchError> {
    out.reset();
    let bytes = raw.as_bytes();
    let mut segment_start = 0usize;
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'~' {
            let Some(prefix) = raw.get(segment_start..index) else {
                return Err(err_cold(
                    PatchErrorKind::InvalidPointer,
                    "invalid UTF-8 boundary in JSON Pointer token",
                ));
            };
            out.push_str(prefix);
            let Some(&escaped) = bytes.get(index.saturating_add(1)) else {
                return Err(err_cold(
                    PatchErrorKind::InvalidPointer,
                    "truncated `~` escape in JSON Pointer token",
                ));
            };
            match escaped {
                b'0' => out.push_str("~"),
                b'1' => out.push_str("/"),
                other => {
                    return Err(err_cold(
                        PatchErrorKind::InvalidPointer,
                        format!("invalid `~{}` escape in JSON Pointer token", other as char),
                    ));
                }
            }
            index = index.saturating_add(2);
            segment_start = index;
        } else {
            index = index.saturating_add(1);
        }
    }
    let Some(tail) = raw.get(segment_start..) else {
        return Err(err_cold(
            PatchErrorKind::InvalidPointer,
            "invalid UTF-8 boundary in JSON Pointer token",
        ));
    };
    out.push_str(tail);
    Ok(())
}
