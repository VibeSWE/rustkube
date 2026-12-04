//! [`LabelSelector`] evaluation with `metav1.LabelSelectorAsSelector` +
//! `labels.NewRequirement` semantics: `matchLabels` are `=` requirements,
//! `matchExpressions` support `In`, `NotIn`, `Exists` and `DoesNotExist`,
//! keys and values are validated like upstream, and an empty selector
//! matches everything (a nil one, via [`matches_opt`], matches nothing).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use crate::generated::meta_v1::{LabelSelector, LabelSelectorRequirement};

/// Why a selector could not be converted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectorErrorKind {
    /// `"%q is not a valid label selector operator"`.
    InvalidOperator,
    /// Label key is not a qualified name.
    InvalidKey,
    /// Label value is not a valid label value.
    InvalidValue,
    /// Wrong number of values for the operator.
    InvalidValueCount,
}

/// A selector conversion error: one boxed pointer (`AGENTS.md` template 2).
pub struct SelectorError(Box<(SelectorErrorKind, String)>);

const _: () = assert!(core::mem::size_of::<SelectorError>() <= 24);

#[cold]
#[inline(never)]
fn sel_err(kind: SelectorErrorKind, msg: String) -> SelectorError {
    SelectorError(Box::new((kind, msg)))
}

impl SelectorError {
    /// The failure class.
    #[must_use]
    pub fn kind(&self) -> SelectorErrorKind {
        self.0.0
    }
}

impl fmt::Debug for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SelectorError({:?}, {:?})", self.0.0, self.0.1)
    }
}

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.1)
    }
}

impl std::error::Error for SelectorError {}

#[inline]
fn alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

/// `([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]` (non-empty).
fn is_qualified_name_part(s: &[u8]) -> bool {
    match (s.first(), s.last()) {
        (Some(&a), Some(&z)) => {
            alnum(a)
                && alnum(z)
                && s.iter()
                    .all(|&c| alnum(c) || c == b'-' || c == b'_' || c == b'.')
        }
        _ => false,
    }
}

/// `IsDNS1123Subdomain`: `<= 253` bytes of dot-separated
/// `[a-z0-9]([-a-z0-9]*[a-z0-9])?` labels.
fn is_dns1123_subdomain(s: &[u8]) -> bool {
    s.len() <= 253
        && s.split(|&c| c == b'.').all(|label| {
            let lower_alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
            match (label.first(), label.last()) {
                (Some(&a), Some(&z)) => {
                    lower_alnum(a)
                        && lower_alnum(z)
                        && label.iter().all(|&c| lower_alnum(c) || c == b'-')
                }
                _ => false,
            }
        })
}

/// `validation.IsQualifiedName`: `[prefix/]name`, name `<= 63`.
fn is_qualified_name(key: &str) -> bool {
    let mut parts = key.as_bytes().split(|&c| c == b'/');
    let (first, second, third) = (parts.next(), parts.next(), parts.next());
    let name = match (first, second, third) {
        (Some(name), None, _) => name,
        (Some(prefix), Some(name), None) => {
            if !is_dns1123_subdomain(prefix) {
                return false;
            }
            name
        }
        _ => return false,
    };
    name.len() <= 63 && is_qualified_name_part(name)
}

/// `validation.IsValidLabelValue`: empty, or a qualified-name part `<= 63`.
fn is_valid_label_value(v: &str) -> bool {
    v.is_empty() || (v.len() <= 63 && is_qualified_name_part(v.as_bytes()))
}

/// Longest key/value (in bytes) echoed into an error message.
const MAX_ECHO_BYTES: usize = 256;
/// Most values echoed into an error message.
const MAX_ECHO_VALUES: usize = 16;

/// `{s:?}`, truncated at a char boundary past [`MAX_ECHO_BYTES`] so a hostile
/// multi-megabyte key or value cannot blow up the error message.
fn echo(s: &str) -> String {
    if s.len() <= MAX_ECHO_BYTES {
        return format!("{s:?}");
    }
    let mut end = MAX_ECHO_BYTES;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{:?}...(+{} bytes)",
        s.get(..end).unwrap_or_default(),
        s.len() - end
    )
}

/// `{values:?}` with at most [`MAX_ECHO_VALUES`] entries, each [`echo`]ed.
fn echo_values(values: &[String]) -> String {
    let mut out = String::from("[");
    for (i, v) in values.iter().take(MAX_ECHO_VALUES).enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&echo(v));
    }
    if values.len() > MAX_ECHO_VALUES {
        // `fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(out, ", ...(+{} more)", values.len() - MAX_ECHO_VALUES);
    }
    out.push(']');
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Equals,
    In,
    NotIn,
    Exists,
    DoesNotExist,
}

fn check_requirement(key: &str, op: Op, values: &[String]) -> Result<(), SelectorError> {
    if !is_qualified_name(key) {
        return Err(sel_err(
            SelectorErrorKind::InvalidKey,
            format!(
                "key: Invalid value: {}: name part must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character",
                echo(key)
            ),
        ));
    }
    let count_ok = match op {
        Op::In | Op::NotIn => !values.is_empty(),
        Op::Equals => values.len() == 1,
        Op::Exists | Op::DoesNotExist => values.is_empty(),
    };
    if !count_ok {
        let why = match op {
            Op::In | Op::NotIn => "for 'in', 'notin' operators, values set can't be empty",
            Op::Equals => "exact-match compatibility requires one single value",
            Op::Exists | Op::DoesNotExist => {
                "values set must be empty for exists and does not exist"
            }
        };
        return Err(sel_err(
            SelectorErrorKind::InvalidValueCount,
            format!("values: Invalid value: {}: {why}", echo_values(values)),
        ));
    }
    if let Some(bad) = values.iter().find(|v| !is_valid_label_value(v)) {
        return Err(sel_err(
            SelectorErrorKind::InvalidValue,
            format!(
                "values: Invalid value: {}: a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character",
                echo(bad)
            ),
        ));
    }
    Ok(())
}

fn parse_op(r: &LabelSelectorRequirement) -> Result<Op, SelectorError> {
    Ok(match r.operator.as_str() {
        "In" => Op::In,
        "NotIn" => Op::NotIn,
        "Exists" => Op::Exists,
        "DoesNotExist" => Op::DoesNotExist,
        other => {
            return Err(sel_err(
                SelectorErrorKind::InvalidOperator,
                format!("{} is not a valid label selector operator", echo(other)),
            ));
        }
    })
}

#[inline]
fn eval(op: Op, key: &str, values: &[String], labels: &BTreeMap<String, String>) -> bool {
    let got = labels.get(key);
    match op {
        Op::Equals | Op::In => got.is_some_and(|v| values.iter().any(|x| x == v)),
        Op::NotIn => got.is_none_or(|v| values.iter().all(|x| x != v)),
        Op::Exists => got.is_some(),
        Op::DoesNotExist => got.is_none(),
    }
}

impl LabelSelector {
    /// True when the selector has no requirements (`labels.Everything()`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.match_labels.as_ref().is_none_or(BTreeMap::is_empty)
            && self.match_expressions.is_empty()
    }

    /// Validates the selector like `LabelSelectorAsSelector`.
    pub fn validate(&self) -> Result<(), SelectorError> {
        for (k, v) in self.match_labels.iter().flatten() {
            check_requirement(k, Op::Equals, std::slice::from_ref(v))?;
        }
        for r in &self.match_expressions {
            check_requirement(&r.key, parse_op(r)?, &r.values)?;
        }
        Ok(())
    }

    /// `LabelSelectorAsSelector(ps).Matches(labels.Set(labels))`.
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> Result<bool, SelectorError> {
        self.validate()?;
        let labels_ok = self
            .match_labels
            .iter()
            .flatten()
            .all(|(k, v)| eval(Op::Equals, k, std::slice::from_ref(v), labels));
        if !labels_ok {
            return Ok(false);
        }
        for r in &self.match_expressions {
            if !eval(parse_op(r)?, &r.key, &r.values, labels) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// `LabelSelectorAsSelector` on a possibly-nil selector: `None` matches nothing.
pub fn matches_opt(
    selector: Option<&LabelSelector>,
    labels: &BTreeMap<String, String>,
) -> Result<bool, SelectorError> {
    selector.map_or(Ok(false), |s| s.matches(labels))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn expr(key: &str, op: &str, values: &[&str]) -> LabelSelectorRequirement {
        LabelSelectorRequirement {
            key: key.to_owned(),
            operator: op.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }
    }

    fn sel(ml: &[(&str, &str)], exprs: Vec<LabelSelectorRequirement>) -> LabelSelector {
        LabelSelector {
            match_labels: Some(labels(ml)),
            match_expressions: exprs,
        }
    }

    #[test]
    fn operators() {
        let l = labels(&[("app", "web"), ("tier", "fe")]);
        assert!(LabelSelector::default().matches(&l).unwrap());
        assert!(!matches_opt(None, &l).unwrap());
        assert!(sel(&[("app", "web")], vec![]).matches(&l).unwrap());
        assert!(!sel(&[("app", "db")], vec![]).matches(&l).unwrap());
        assert!(
            sel(&[], vec![expr("tier", "In", &["fe", "be"])])
                .matches(&l)
                .unwrap()
        );
        assert!(
            !sel(&[], vec![expr("zone", "In", &["a"])])
                .matches(&l)
                .unwrap()
        );
        assert!(
            sel(&[], vec![expr("zone", "NotIn", &["a"])])
                .matches(&l)
                .unwrap()
        );
        assert!(
            !sel(&[], vec![expr("tier", "NotIn", &["fe"])])
                .matches(&l)
                .unwrap()
        );
        assert!(
            sel(&[], vec![expr("app", "Exists", &[])])
                .matches(&l)
                .unwrap()
        );
        assert!(
            sel(&[], vec![expr("zone", "DoesNotExist", &[])])
                .matches(&l)
                .unwrap()
        );
        assert!(
            !sel(&[], vec![expr("app", "DoesNotExist", &[])])
                .matches(&l)
                .unwrap()
        );
    }

    #[test]
    fn rejects_invalid() {
        let l = labels(&[]);
        let kind = |s: LabelSelector| s.matches(&l).unwrap_err().kind();
        assert_eq!(
            kind(sel(&[], vec![expr("a", "Gt", &["1"])])),
            SelectorErrorKind::InvalidOperator
        );
        assert_eq!(
            kind(sel(&[], vec![expr("a", "in", &["1"])])),
            SelectorErrorKind::InvalidOperator
        );
        assert_eq!(
            kind(sel(&[], vec![expr("a", "In", &[])])),
            SelectorErrorKind::InvalidValueCount
        );
        assert_eq!(
            kind(sel(&[], vec![expr("a", "Exists", &["x"])])),
            SelectorErrorKind::InvalidValueCount
        );
        assert_eq!(
            kind(sel(&[("-a", "x")], vec![])),
            SelectorErrorKind::InvalidKey
        );
        assert_eq!(
            kind(sel(&[("a", "x y")], vec![])),
            SelectorErrorKind::InvalidValue
        );
        assert_eq!(
            kind(sel(&[("Example.com/a", "x")], vec![])),
            SelectorErrorKind::InvalidKey
        );
        assert_eq!(
            kind(sel(&[("a/b/c", "x")], vec![])),
            SelectorErrorKind::InvalidKey
        );
        assert_eq!(
            kind(sel(&[(&"a".repeat(64), "x")], vec![])),
            SelectorErrorKind::InvalidKey
        );
        assert!(sel(&[("example.com/a_b.c", "")], vec![]).validate().is_ok());
        assert!(sel(&[("k", &"v".repeat(63))], vec![]).validate().is_ok());
        assert!(sel(&[("k", &"v".repeat(64))], vec![]).validate().is_err());
    }

    #[test]
    fn oversized_inputs_are_truncated_in_messages() {
        let l = labels(&[]);
        let huge = "x".repeat(1 << 20);
        let many: Vec<&str> = std::iter::repeat_n("v", 10_000).collect();
        for s in [
            sel(&[], vec![expr("a", "Exists", &many)]),
            sel(&[], vec![expr(&huge, "In", &["v"])]),
            sel(&[("a", huge.as_str())], vec![]),
            sel(&[], vec![expr("a", &huge, &["v"])]),
        ] {
            let msg = s.matches(&l).unwrap_err().to_string();
            assert!(msg.len() < 1024, "{} bytes", msg.len());
        }
        let msg = sel(&[], vec![expr("a", "Exists", &many)])
            .matches(&l)
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains(r#"["v", "v""#) && msg.contains("...(+9984 more)"),
            "{msg}"
        );
        assert_eq!(echo("ab"), r#""ab""#);
        assert_eq!(
            echo(&"é".repeat(200)),
            format!("{:?}...(+144 bytes)", "é".repeat(128))
        );
    }
}
