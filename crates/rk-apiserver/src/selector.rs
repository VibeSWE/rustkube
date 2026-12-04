//! Label and field selectors (`labels.Parse` / `fields.ParseSelector`).

use rk_meta_soa::LabelSelector;

use crate::error::{ApiError, ApiResult};
use crate::kind::{ApiKind, field_value, label_lookup};

/// One `fields.Selector` term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldTerm {
    /// Field label (e.g. `spec.nodeName`).
    pub field: String,
    /// Expected value.
    pub value: String,
    /// `!=` instead of `=` / `==`.
    pub negate: bool,
}

/// Parsed `fieldSelector` (ANDed terms).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldSelector {
    /// Terms.
    pub terms: Vec<FieldTerm>,
}

impl FieldSelector {
    /// Parses `raw` (`a=b,c!=d`, with `\` escapes for `\`, `,`, `=` and `!`).
    pub fn parse(raw: &str) -> ApiResult<Self> {
        let mut terms = Vec::new();
        for part in split_unescaped(raw, ',') {
            if part.trim().is_empty() {
                continue;
            }
            terms.push(parse_term(&part)?);
        }
        Ok(Self { terms })
    }

    /// Matches everything.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Rejects labels `K` cannot select on (upstream `is not a known field selector`).
    pub fn check_supported<K: ApiKind>(&self) -> ApiResult<()> {
        for t in &self.terms {
            if !K::DEF.supports_field(&t.field) {
                return Err(unknown_field_selector::<K>(&t.field));
            }
        }
        Ok(())
    }

    /// Whether `obj` matches.
    pub fn matches<K: ApiKind>(&self, obj: &K) -> bool {
        self.terms.iter().all(|t| {
            let v = field_value(obj, &t.field);
            let eq = v.as_deref() == Some(t.value.as_str());
            eq != t.negate
        })
    }
}

#[cold]
#[inline(never)]
fn unknown_field_selector<K: ApiKind>(field: &str) -> ApiError {
    let mut allowed = String::from("\"metadata.name\"");
    if K::DEF.namespaced {
        allowed.push_str(", \"metadata.namespace\"");
    }
    for extra in K::DEF.field_labels {
        allowed.push_str(", \"");
        allowed.push_str(extra);
        allowed.push('"');
    }
    ApiError::bad_request(format!(
        "\"{field}\" is not a known field selector: only {allowed}"
    ))
}

/// Splits on unescaped `sep`, keeping escapes for the term parser.
fn split_unescaped(raw: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            cur.push(c);
            if let Some(n) = chars.next() {
                cur.push(n);
            }
        } else if c == sep {
            out.push(core::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

fn parse_term(raw: &str) -> ApiResult<FieldTerm> {
    let mut field = String::new();
    let mut chars = raw.chars().peekable();
    let mut op: Option<bool> = None;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    field.push(n);
                }
            }
            '!' if chars.peek() == Some(&'=') => {
                chars.next();
                op = Some(true);
                break;
            }
            '=' => {
                if chars.peek() == Some(&'=') {
                    chars.next();
                }
                op = Some(false);
                break;
            }
            _ => field.push(c),
        }
    }
    let Some(negate) = op else {
        return Err(ApiError::bad_request(format!(
            "invalid selector: '{raw}'; can't understand '{raw}'"
        )));
    };
    let mut value = String::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(n @ ('\\' | ',' | '=' | '!')) => value.push(n),
                _ => {
                    return Err(ApiError::bad_request(format!(
                        "invalid field selector: '{raw}': invalid escape sequence"
                    )));
                }
            }
        } else if matches!(c, ',' | '=' | '!') {
            return Err(ApiError::bad_request(format!(
                "invalid field selector: '{raw}': unescaped '{c}'"
            )));
        } else {
            value.push(c);
        }
    }
    Ok(FieldTerm {
        field: field.trim().to_owned(),
        value,
        negate,
    })
}

/// Label + field selector pair of one list / watch.
#[derive(Clone, Debug, Default)]
pub struct Selectors {
    /// Parsed label selector (`None` = everything).
    pub labels: Option<LabelSelector>,
    /// Parsed field selector.
    pub fields: FieldSelector,
}

impl Selectors {
    /// Parses both selectors for kind `K`.
    pub fn parse<K: ApiKind>(label: &str, field: &str) -> ApiResult<Self> {
        let labels = if label.trim().is_empty() {
            None
        } else {
            let sel = LabelSelector::parse(label)
                .map_err(|e| ApiError::bad_request(format!("unable to parse requirement: {e}")))?;
            (!sel.is_everything()).then_some(sel)
        };
        let fields = FieldSelector::parse(field)?;
        fields.check_supported::<K>()?;
        Ok(Self { labels, fields })
    }

    /// Selects everything.
    #[must_use]
    pub fn is_everything(&self) -> bool {
        self.labels.is_none() && self.fields.is_empty()
    }

    /// Whether `obj` matches both selectors.
    pub fn matches<K: ApiKind>(&self, obj: &K) -> bool {
        self.labels
            .as_ref()
            .is_none_or(|l| l.matches_with(label_lookup(obj.meta())))
            && self.fields.matches(obj)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{ConfigMap, Node, Pod};

    #[test]
    fn field_selector_terms() {
        let s = FieldSelector::parse("spec.nodeName=n1,status.phase!=Failed").unwrap();
        assert_eq!(s.terms.len(), 2);
        assert!(s.terms[1].negate);
        let s = FieldSelector::parse(r"metadata.name==a\,b").unwrap();
        assert_eq!(s.terms[0].value, "a,b");
        assert!(FieldSelector::parse("nonsense").is_err());
        assert!(FieldSelector::parse("").unwrap().is_empty());
    }

    #[test]
    fn selectors_match_pods() {
        let mut p = Pod::default();
        p.metadata.name = "a".into();
        p.metadata.labels = Some([("tier".to_owned(), "be".to_owned())].into());
        p.spec.node_name = "n1".into();
        let s = Selectors::parse::<Pod>("tier in (be),!legacy", "spec.nodeName=n1").unwrap();
        assert!(s.matches(&p));
        let s = Selectors::parse::<Pod>("tier=fe", "").unwrap();
        assert!(!s.matches(&p));
        assert!(Selectors::parse::<Pod>("", "spec.bogus=x").is_err());
        let s = Selectors::parse::<Pod>("", "metadata.name!=a").unwrap();
        assert!(!s.matches(&p));
    }

    #[test]
    fn unknown_field_selector_matches_upstream_message() {
        let err = Selectors::parse::<ConfigMap>("", "data.a=1").unwrap_err();
        assert_eq!(err.code(), 400);
        assert_eq!(err.reason(), "BadRequest");
        assert_eq!(
            err.message(),
            "\"data.a\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\""
        );

        let pod_err = Selectors::parse::<Pod>("", "spec.bogus=x").unwrap_err();
        assert_eq!(pod_err.code(), 400);
        assert!(
            pod_err
                .message()
                .starts_with("\"spec.bogus\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\", \"spec.nodeName\""),
            "unexpected pod message: {}",
            pod_err.message()
        );

        let node_err = Selectors::parse::<Node>("", "spec.bogus=x").unwrap_err();
        assert_eq!(node_err.code(), 400);
        assert_eq!(
            node_err.message(),
            "\"spec.bogus\" is not a known field selector: only \"metadata.name\", \"spec.unschedulable\""
        );
    }
}
