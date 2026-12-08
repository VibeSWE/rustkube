//! Access-review field / label selector handling (upstream
//! `pkg/apis/authorization/validation` + `pkg/registry/authorization/util`).
//!
//! * [`validate_field_selector`] / [`validate_label_selector`]: upstream
//!   `validateFieldSelectorAttributes` / `validateLabelSelectorAttributes`
//!   (`rawSelector` xor `requirements`, per-requirement checks with
//!   `AllowUnknownOperatorInRequirement`).
//! * [`field_selector_status`] / [`label_selector_status`]: upstream
//!   `ResourceAttributesFrom` parsing (`fields.ParseSelector`,
//!   `labels.Parse`, `fieldSelectorAsSelector`, `labelSelectorAsSelector`)
//!   reduced to what authorizers and `status.evaluationError` need — how many
//!   requirements survived and whether a parse error dropped some or all.
//! * [`selector_evaluation_errors`]: upstream `BuildEvaluationError` suffixes.

pub use rk_api_authorization::{FieldSelectorAttributes, LabelSelectorAttributes};
use rk_api_meta::validation::{is_qualified_name, is_valid_label_value};

use crate::sar::{FieldError, FieldErrorKind};

/// Outcome of parsing one access-review selector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SelectorStatus {
    /// No selector supplied.
    #[default]
    Absent,
    /// Parsed cleanly into `n` requirements.
    Parsed(usize),
    /// A parse error dropped some requirements; `n` remain.
    PartiallyIgnored(usize),
    /// A parse error dropped every requirement.
    Ignored,
}

impl SelectorStatus {
    fn from_parts(requirements: usize, error: bool) -> Self {
        match (error, requirements) {
            (false, n) => Self::Parsed(n),
            (true, 0) => Self::Ignored,
            (true, n) => Self::PartiallyIgnored(n),
        }
    }

    /// Upstream `BuildEvaluationError` message for selector `which`
    /// (`fieldSelector` / `labelSelector`), if any.
    #[must_use]
    pub fn evaluation_error(self, which: &str) -> Option<String> {
        let verdict = match self {
            Self::Absent | Self::Parsed(_) => return None,
            Self::PartiallyIgnored(_) => "partially ignored",
            Self::Ignored => "ignored",
        };
        Some(
            [
                "spec.resourceAttributes.",
                which,
                " ",
                verdict,
                " due to parse error",
            ]
            .concat(),
        )
    }
}

fn push(errs: &mut Vec<FieldError>, kind: FieldErrorKind, field: String, detail: &str) {
    errs.push(FieldError {
        kind,
        field,
        detail: detail.to_owned(),
    });
}

fn validate_raw_xor_requirements(
    path: &str,
    raw: &str,
    has_requirements: bool,
    errs: &mut Vec<FieldError>,
) {
    if !raw.is_empty() && has_requirements {
        push(
            errs,
            FieldErrorKind::Invalid,
            [path, ".rawSelector"].concat(),
            "may not specified at the same time as requirements",
        );
    }
    if raw.is_empty() && !has_requirements {
        push(
            errs,
            FieldErrorKind::Required,
            [path, ".requirements"].concat(),
            &[
                "when ",
                path,
                " is specified, requirements or rawSelector is required",
            ]
            .concat(),
        );
    }
}

fn validate_operator_values(
    path: &str,
    operator: &str,
    values: &[String],
    errs: &mut Vec<FieldError>,
) {
    match operator {
        "In" | "NotIn" if values.is_empty() => push(
            errs,
            FieldErrorKind::Required,
            [path, ".values"].concat(),
            "must be specified when `operator` is 'In' or 'NotIn'",
        ),
        "Exists" | "DoesNotExist" if !values.is_empty() => push(
            errs,
            FieldErrorKind::Forbidden,
            [path, ".values"].concat(),
            "may not be specified when `operator` is 'Exists' or 'DoesNotExist'",
        ),
        // `AllowUnknownOperatorInRequirement: true`.
        _ => {}
    }
}

/// Upstream `validateFieldSelectorAttributes` at `path`
/// (`spec.resourceAttributes.fieldSelector`).
pub fn validate_field_selector(
    selector: &FieldSelectorAttributes,
    path: &str,
    errs: &mut Vec<FieldError>,
) {
    validate_raw_xor_requirements(
        path,
        &selector.raw_selector,
        !selector.requirements.is_empty(),
        errs,
    );
    for (i, r) in selector.requirements.iter().enumerate() {
        let rp = [path, ".requirements[", &i.to_string(), "]"].concat();
        if r.key.is_empty() {
            push(
                errs,
                FieldErrorKind::Required,
                [&rp, ".key"].concat(),
                "must be specified",
            );
        }
        validate_operator_values(&rp, &r.operator, &r.values, errs);
    }
}

/// Upstream `validateLabelSelectorAttributes` at `path`
/// (`spec.resourceAttributes.labelSelector`).
pub fn validate_label_selector(
    selector: &LabelSelectorAttributes,
    path: &str,
    errs: &mut Vec<FieldError>,
) {
    validate_raw_xor_requirements(
        path,
        &selector.raw_selector,
        !selector.requirements.is_empty(),
        errs,
    );
    for (i, r) in selector.requirements.iter().enumerate() {
        let rp = [path, ".requirements[", &i.to_string(), "]"].concat();
        validate_operator_values(&rp, &r.operator, &r.values, errs);
        for msg in is_qualified_name(&r.key) {
            push(errs, FieldErrorKind::Invalid, [&rp, ".key"].concat(), &msg);
        }
        for (vi, v) in r.values.iter().enumerate() {
            for msg in is_valid_label_value(v) {
                let vp = [&rp, ".values[", &vi.to_string(), "]"].concat();
                push(errs, FieldErrorKind::Invalid, vp, &msg);
            }
        }
    }
}

/// Upstream `ResourceAttributesFrom` field-selector handling.
#[must_use]
pub fn field_selector_status(selector: Option<&FieldSelectorAttributes>) -> SelectorStatus {
    let Some(sel) = selector else {
        return SelectorStatus::Absent;
    };
    if !sel.raw_selector.is_empty() {
        return match parse_raw_field_selector(&sel.raw_selector) {
            Ok(n) => SelectorStatus::Parsed(n),
            Err(()) => SelectorStatus::Ignored,
        };
    }
    if sel.requirements.is_empty() {
        return SelectorStatus::Parsed(0);
    }
    // `fieldSelectorAsSelector`.
    let mut ok = 0usize;
    let mut error = false;
    for r in &sel.requirements {
        match (r.operator.as_str(), r.values.len()) {
            (_, n) if n > 1 => error = true,
            ("In" | "NotIn", 1) => ok += 1,
            _ => error = true,
        }
    }
    SelectorStatus::from_parts(ok, error)
}

/// `true` iff `selector` parses cleanly and one of its requirements pins
/// `key` to exactly `value`: a raw `key=value` / `key==value` term, or an
/// `In` requirement whose only value is `value`. The Node authorizer uses it
/// to scope node `list` / `watch` requests (upstream
/// `AuthorizeNodeWithSelectors`); anything else (absent, unparsable,
/// `!=`, `NotIn`, multi-valued) pins nothing, failing closed.
#[must_use]
pub fn field_selector_pins(
    selector: Option<&FieldSelectorAttributes>,
    key: &str,
    value: &str,
) -> bool {
    let Some(sel) = selector else {
        return false;
    };
    if !sel.raw_selector.is_empty() {
        if parse_raw_field_selector(&sel.raw_selector).is_err() {
            return false;
        }
        return split_escaped_terms(&sel.raw_selector).any(|term| {
            let Some((lhs, rhs)) = split_field_operator(term) else {
                return false;
            };
            let negated = term.get(lhs.len()..).is_some_and(|op| op.starts_with("!="));
            lhs == key && !negated && rhs == value
        });
    }
    if !matches!(field_selector_status(Some(sel)), SelectorStatus::Parsed(_)) {
        return false;
    }
    sel.requirements.iter().any(|r| {
        r.key == key
            && r.operator == "In"
            && r.values.len() == 1
            && r.values.first().is_some_and(|v| v == value)
    })
}

/// Upstream `ResourceAttributesFrom` label-selector handling.
#[must_use]
pub fn label_selector_status(selector: Option<&LabelSelectorAttributes>) -> SelectorStatus {
    let Some(sel) = selector else {
        return SelectorStatus::Absent;
    };
    if !sel.raw_selector.is_empty() {
        return match parse_raw_label_selector(&sel.raw_selector) {
            Ok(n) => SelectorStatus::Parsed(n),
            Err(()) => SelectorStatus::Ignored,
        };
    }
    if sel.requirements.is_empty() {
        return SelectorStatus::Parsed(0);
    }
    // `labelSelectorAsSelector` + `labels.NewRequirement`.
    let mut ok = 0usize;
    let mut error = false;
    for r in &sel.requirements {
        let values_ok = match r.operator.as_str() {
            "In" | "NotIn" => !r.values.is_empty(),
            "Exists" | "DoesNotExist" => r.values.is_empty(),
            _ => false,
        };
        let valid = values_ok
            && is_qualified_name(&r.key).is_empty()
            && r.values.iter().all(|v| is_valid_label_value(v).is_empty());
        if valid {
            ok += 1;
        } else {
            error = true;
        }
    }
    SelectorStatus::from_parts(ok, error)
}

/// Upstream `BuildEvaluationError` selector suffixes (field, then label).
#[must_use]
pub fn selector_evaluation_errors(field: SelectorStatus, label: SelectorStatus) -> Vec<String> {
    field
        .evaluation_error("fieldSelector")
        .into_iter()
        .chain(label.evaluation_error("labelSelector"))
        .collect()
}

/// `fields.ParseSelector`: comma-separated `key=value` / `key==value` /
/// `key!=value` terms with `\` escapes (`\\`, `\,`, `\=`). Returns the number
/// of requirements.
fn parse_raw_field_selector(raw: &str) -> Result<usize, ()> {
    let mut count = 0usize;
    for term in split_escaped_terms(raw) {
        if term.is_empty() {
            continue;
        }
        let (_, rhs) = split_field_operator(term).ok_or(())?;
        unescape_field_value(rhs)?;
        count += 1;
    }
    Ok(count)
}

fn split_escaped_terms(raw: &str) -> impl Iterator<Item = &str> {
    let mut escaped = false;
    raw.split(move |c: char| {
        if escaped {
            escaped = false;
            return false;
        }
        if c == '\\' {
            escaped = true;
            return false;
        }
        c == ','
    })
}

/// Upstream `splitTerm`: the term splits at the **first** position where any
/// operator starts (`!=`, then `==`, then `=` tried at that position); the
/// left-hand side supports no escaping. The right-hand side is returned
/// literally for [`unescape_field_value`], which rejects any further unescaped
/// `=` (so `a=b!=c` fails).
fn split_field_operator(term: &str) -> Option<(&str, &str)> {
    for (i, _) in term.char_indices() {
        let rest = term.get(i..)?;
        for op in ["!=", "==", "="] {
            if rest.starts_with(op) {
                return Some((term.get(..i)?, rest.get(op.len()..)?));
            }
        }
    }
    None
}

fn unescape_field_value(v: &str) -> Result<(), ()> {
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('\\' | ',' | '=') => {}
                _ => return Err(()),
            },
            ',' | '=' => return Err(()),
            _ => {}
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a str),
    Comma,
    Open,
    Close,
    Bang,
    Eq,
    DoubleEq,
    NotEq,
    Gt,
    Lt,
}

fn lex_label_selector(raw: &str) -> Result<Vec<Tok<'_>>, ()> {
    const SPECIAL: &[char] = &[',', '(', ')', '!', '=', '<', '>'];
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(c) = rest.chars().next() {
        if c.is_whitespace() {
            rest = rest.get(c.len_utf8()..).ok_or(())?;
            continue;
        }
        let (tok, len) = match c {
            ',' => (Tok::Comma, 1),
            '(' => (Tok::Open, 1),
            ')' => (Tok::Close, 1),
            '<' => (Tok::Lt, 1),
            '>' => (Tok::Gt, 1),
            '!' if rest.starts_with("!=") => (Tok::NotEq, 2),
            '!' => (Tok::Bang, 1),
            '=' if rest.starts_with("==") => (Tok::DoubleEq, 2),
            '=' => (Tok::Eq, 1),
            _ => {
                let end = rest
                    .find(|ch: char| ch.is_whitespace() || SPECIAL.contains(&ch))
                    .unwrap_or(rest.len());
                (Tok::Ident(rest.get(..end).ok_or(())?), end)
            }
        };
        out.push(tok);
        rest = rest.get(len..).ok_or(())?;
    }
    Ok(out)
}

fn label_key_ok(key: &str) -> bool {
    is_qualified_name(key).is_empty()
}

fn label_value_ok(value: &str) -> bool {
    is_valid_label_value(value).is_empty()
}

/// `labels.Parse`: `key`, `!key`, `key=v`, `key==v`, `key!=v`,
/// `key in (a,b)`, `key notin (a,b)`, `key>N`, `key<N`, comma-separated.
/// Returns the number of requirements.
fn parse_raw_label_selector(raw: &str) -> Result<usize, ()> {
    let toks = lex_label_selector(raw)?;
    let mut it = toks.into_iter().peekable();
    let mut count = 0usize;
    loop {
        match it.next() {
            // Empty selector, or a dangling trailing comma (an error upstream).
            None if count == 0 => return Ok(0),
            #[allow(clippy::match_same_arms)] // dangling trailing comma vs. unexpected token
            None => return Err(()),
            Some(Tok::Bang) => {
                let Some(Tok::Ident(key)) = it.next() else {
                    return Err(());
                };
                if !label_key_ok(key) {
                    return Err(());
                }
            }
            Some(Tok::Ident(key)) => {
                if !label_key_ok(key) {
                    return Err(());
                }
                match it.peek().copied() {
                    None | Some(Tok::Comma) => {}
                    Some(Tok::Eq | Tok::DoubleEq | Tok::NotEq) => {
                        it.next();
                        let value = match it.peek().copied() {
                            Some(Tok::Ident(v)) => {
                                it.next();
                                v
                            }
                            None | Some(Tok::Comma) => "",
                            Some(_) => return Err(()),
                        };
                        if !label_value_ok(value) {
                            return Err(());
                        }
                    }
                    Some(Tok::Gt | Tok::Lt) => {
                        it.next();
                        let Some(Tok::Ident(v)) = it.next() else {
                            return Err(());
                        };
                        if v.parse::<i64>().is_err() {
                            return Err(());
                        }
                    }
                    Some(Tok::Ident("in" | "notin")) => {
                        it.next();
                        if it.next() != Some(Tok::Open) {
                            return Err(());
                        }
                        // Upstream `parseValues` / `parseIdentifiersList`:
                        // `()` is the set `{""}`, empty items between commas
                        // are `""`, and two identifiers must be separated by
                        // a comma (`(b c)` is an error).
                        let mut after_ident = false;
                        loop {
                            match it.next() {
                                Some(Tok::Ident(v)) if !after_ident => {
                                    if !label_value_ok(v) {
                                        return Err(());
                                    }
                                    after_ident = true;
                                }
                                Some(Tok::Comma) => after_ident = false,
                                Some(Tok::Close) => break,
                                _ => return Err(()),
                            }
                        }
                    }
                    Some(_) => return Err(()),
                }
            }
            Some(_) => return Err(()),
        }
        count += 1;
        match it.next() {
            None => return Ok(count),
            Some(Tok::Comma) => {}
            Some(_) => return Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{FieldSelectorRequirement, LabelSelectorRequirement};

    #[test]
    fn raw_label_selectors() {
        for (raw, n) in [
            ("a=b", 1),
            ("a==b,c!=d", 2),
            ("app in (web, api),!legacy,tier", 3),
            ("x notin (a)", 1),
            ("n>3, m<10", 2),
            ("k=", 1),
            ("example.com/key=v", 1),
            // Upstream `parseValues`: `()` is the set `{""}`.
            ("a in ()", 1),
            ("a notin ()", 1),
            ("a in (,b,,c,)", 1),
            ("a in (b),c notin ()", 2),
        ] {
            assert_eq!(parse_raw_label_selector(raw), Ok(n), "{raw}");
        }
        for raw in [
            "a in (b c)",
            "a notin (b c,d)",
            "a in (b,c d)",
            "a in (b,=)",
            "=b",
            "a=b=c",
            "a>x",
            "a in (b",
            "bad key=1",
            "a=b,",
            "!",
        ] {
            assert_eq!(parse_raw_label_selector(raw), Err(()), "{raw}");
        }
    }

    #[test]
    fn raw_field_selectors() {
        assert_eq!(parse_raw_field_selector("metadata.name=x"), Ok(1));
        assert_eq!(parse_raw_field_selector("a==b,c!=d"), Ok(2));
        assert_eq!(parse_raw_field_selector(r"a=b\,c"), Ok(1));
        assert_eq!(parse_raw_field_selector("a=b,"), Ok(1));
        assert_eq!(parse_raw_field_selector("nonsense"), Err(()));
        // Upstream `splitTerm` splits at the first operator position: the
        // rhs `b!=c` then holds an unescaped `=`.
        assert_eq!(parse_raw_field_selector("a=b!=c"), Err(()));
        assert_eq!(parse_raw_field_selector("a==b=c"), Err(()));
        assert_eq!(parse_raw_field_selector(r"a=b!\=c"), Ok(1));
        assert_eq!(parse_raw_field_selector("a!=b"), Ok(1));
        assert_eq!(parse_raw_field_selector("a!==b"), Err(()));
        assert_eq!(split_field_operator("a!=b"), Some(("a", "b")));
        assert_eq!(split_field_operator("a==b"), Some(("a", "b")));
        assert_eq!(split_field_operator("a=b!=c"), Some(("a", "b!=c")));
        assert_eq!(split_field_operator(r"a\=b=c"), Some(("a\\", "b=c")));
        assert_eq!(parse_raw_field_selector(r"a=b\x"), Err(()));
    }

    #[test]
    fn field_selector_pins_only_exact_equality() {
        let raw = |r: &str| FieldSelectorAttributes {
            raw_selector: r.into(),
            requirements: Vec::new(),
        };
        let req = |op: &str, vs: &[&str]| FieldSelectorAttributes {
            raw_selector: String::new(),
            requirements: vec![FieldSelectorRequirement {
                key: "spec.nodeName".into(),
                operator: op.into(),
                values: vs.iter().map(|v| (*v).to_owned()).collect(),
            }],
        };
        let pins = |s: &FieldSelectorAttributes| field_selector_pins(Some(s), "spec.nodeName", "a");
        assert!(pins(&raw("spec.nodeName=a")));
        assert!(pins(&raw("spec.nodeName==a")));
        assert!(pins(&raw("metadata.name=x,spec.nodeName=a")));
        assert!(pins(&req("In", &["a"])));
        for bad in [
            "spec.nodeName!=a",
            "spec.nodeName=b",
            "spec.nodeName=ab",
            "metadata.name=a",
            "spec.nodeName=a,nonsense",
        ] {
            assert!(!pins(&raw(bad)), "{bad}");
        }
        assert!(!pins(&req("NotIn", &["a"])));
        assert!(!pins(&req("In", &["a", "b"])));
        assert!(!pins(&req("In", &["b"])));
        assert!(!field_selector_pins(None, "spec.nodeName", "a"));
    }

    #[test]
    fn requirement_conversion_statuses() {
        let field = |reqs: Vec<(&str, &str, Vec<&str>)>| FieldSelectorAttributes {
            raw_selector: String::new(),
            requirements: reqs
                .into_iter()
                .map(|(k, op, vs)| FieldSelectorRequirement {
                    key: k.into(),
                    operator: op.into(),
                    values: vs.into_iter().map(Into::into).collect(),
                })
                .collect(),
        };
        assert_eq!(
            field_selector_status(Some(&field(vec![("a", "In", vec!["x"])]))),
            SelectorStatus::Parsed(1)
        );
        let partial = field(vec![("a", "In", vec!["x"]), ("b", "Exists", vec![])]);
        assert_eq!(
            field_selector_status(Some(&partial)),
            SelectorStatus::PartiallyIgnored(1)
        );
        assert_eq!(
            field_selector_status(Some(&field(vec![("b", "Bogus", vec![])]))),
            SelectorStatus::Ignored
        );
        let label = LabelSelectorAttributes {
            raw_selector: String::new(),
            requirements: vec![LabelSelectorRequirement {
                key: "bad key".into(),
                operator: "Exists".into(),
                values: vec![],
            }],
        };
        assert_eq!(label_selector_status(Some(&label)), SelectorStatus::Ignored);
        assert_eq!(
            selector_evaluation_errors(
                SelectorStatus::PartiallyIgnored(1),
                SelectorStatus::Ignored
            ),
            [
                "spec.resourceAttributes.fieldSelector partially ignored due to parse error",
                "spec.resourceAttributes.labelSelector ignored due to parse error"
            ]
        );
    }

    #[test]
    fn selector_validation() {
        let mut errs = Vec::new();
        validate_field_selector(
            &FieldSelectorAttributes {
                raw_selector: "a=b".into(),
                requirements: vec![FieldSelectorRequirement {
                    key: String::new(),
                    operator: "In".into(),
                    values: vec![],
                }],
            },
            "spec.resourceAttributes.fieldSelector",
            &mut errs,
        );
        let fields: Vec<&str> = errs.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(
            fields,
            [
                "spec.resourceAttributes.fieldSelector.rawSelector",
                "spec.resourceAttributes.fieldSelector.requirements[0].key",
                "spec.resourceAttributes.fieldSelector.requirements[0].values",
            ]
        );
        errs.clear();
        validate_label_selector(
            &LabelSelectorAttributes::default(),
            "spec.resourceAttributes.labelSelector",
            &mut errs,
        );
        assert_eq!(errs[0].kind, FieldErrorKind::Required);
        assert_eq!(
            errs[0].field,
            "spec.resourceAttributes.labelSelector.requirements"
        );
    }
}
