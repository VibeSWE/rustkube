//! Kubernetes label selectors (`=`, `==`, `!=`, `in`, `notin`, `>`, `<`, `exists`, `!exists`)
//! and the 64-bit label Bloom filter used to pre-filter [`crate::HotMetaRow`]s.
//!
//! Semantics follow `k8s.io/apimachinery/pkg/labels` (`staging/src/k8s.io/apimachinery/pkg/labels/selector.go`):
//! requirements are ANDed, `!=` / `notin` / `!key` match when the key is absent,
//! `>` / `<` require the key to exist and both the label value and selector value
//! to parse as base-10 64-bit signed integers, and an empty selector matches everything.

use std::fmt;

/// Selector operator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Op {
    /// `key=value` / `key==value`
    Eq,
    /// `key!=value`
    NotEq,
    /// `key in (a,b)`
    In,
    /// `key notin (a,b)`
    NotIn,
    /// `key`
    Exists,
    /// `!key`
    DoesNotExist,
    /// `key>N` (`selection.GreaterThan`, `staging/src/k8s.io/apimachinery/pkg/labels/selector.go:206-214,265-293`)
    Gt,
    /// `key<N` (`selection.LessThan`, `staging/src/k8s.io/apimachinery/pkg/labels/selector.go:206-214,265-293`)
    Lt,
}

/// One selector requirement.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Requirement {
    /// Label key.
    pub key: String,
    /// Operator.
    pub op: Op,
    /// Values (sorted, deduplicated). One value for `Eq`/`NotEq`, none for existence ops.
    pub values: Vec<String>,
}

impl Requirement {
    /// Build a requirement, normalising the value list.
    pub fn new(
        key: impl Into<String>,
        op: Op,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let mut values: Vec<String> = values.into_iter().map(Into::into).collect();
        values.sort();
        values.dedup();
        Requirement {
            key: key.into(),
            op,
            values,
        }
    }

    /// Evaluate against the label value for `self.key` (`None` = absent).
    ///
    /// Follows `Requirement.Matches` (`staging/src/k8s.io/apimachinery/pkg/labels/selector.go:247-297`).
    pub fn matches_value(&self, value: Option<&str>) -> bool {
        match self.op {
            Op::Eq | Op::In => value.is_some_and(|v| self.values.iter().any(|x| x == v)),
            Op::NotEq | Op::NotIn => value.is_none_or(|v| !self.values.iter().any(|x| x == v)),
            Op::Exists => value.is_some(),
            Op::DoesNotExist => value.is_none(),
            Op::Gt | Op::Lt => {
                let Some(v) = value else {
                    return false;
                };
                let Ok(ls_val) = v.parse::<i64>() else {
                    return false;
                };
                let [raw] = self.values.as_slice() else {
                    return false;
                };
                let Ok(r_val) = raw.parse::<i64>() else {
                    return false;
                };
                if self.op == Op::Gt {
                    ls_val > r_val
                } else {
                    ls_val < r_val
                }
            }
        }
    }
}

/// A conjunction of [`Requirement`]s.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct LabelSelector {
    /// ANDed requirements.
    pub requirements: Vec<Requirement>,
}

/// Selector parse error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectorParseError(pub String);

const _: () = assert!(core::mem::size_of::<SelectorParseError>() <= 24);

impl fmt::Display for SelectorParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid label selector: {}", self.0)
    }
}

impl std::error::Error for SelectorParseError {}

#[cold]
#[inline(never)]
fn err_unbalanced(ch: char, input: &str) -> SelectorParseError {
    SelectorParseError(format!("unbalanced '{ch}' in {input:?}"))
}

#[cold]
#[inline(never)]
fn err_non_integer(value: &str) -> SelectorParseError {
    SelectorParseError(format!(
        "values[0]: Invalid value: {value:?}: for 'Gt', 'Lt' operators, the value must be an integer"
    ))
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn valid_label_segment(s: &str) -> bool {
    let bytes = s.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    bytes.len() <= 63
        && is_alnum(first)
        && is_alnum(last)
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_dns_subdomain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|part| {
        let bytes = part.as_bytes();
        let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
            return false;
        };
        // IsDNS1123Subdomain limits the entire prefix, not each component.
        (first.is_ascii_lowercase() || first.is_ascii_digit())
            && (last.is_ascii_lowercase() || last.is_ascii_digit())
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn valid_key(s: &str) -> bool {
    match s.split_once('/') {
        Some((prefix, name)) => {
            !name.contains('/') && valid_dns_subdomain(prefix) && valid_label_segment(name)
        }
        None => valid_label_segment(s),
    }
}

/// Upstream `isWhitespace` (`staging/src/k8s.io/apimachinery/pkg/labels/selector.go:517-519`):
/// only ASCII space, tab, CR, and LF are delimiters (not NBSP `\u{00a0}` or other Unicode spaces).
#[inline]
fn is_k8s_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

#[inline]
fn trim_k8s_ws(s: &str) -> &str {
    s.trim_matches(is_k8s_whitespace)
}

fn valid_value(s: &str) -> bool {
    s.is_empty() || valid_label_segment(s)
}

impl LabelSelector {
    /// The selector that matches everything.
    pub fn everything() -> Self {
        Self::default()
    }

    /// Build from requirements, sorted stably by key like upstream `sort.Sort(ByKey(...))`
    /// (`staging/src/k8s.io/apimachinery/pkg/labels/selector.go:152-158,415,928`).
    pub fn new(mut requirements: Vec<Requirement>) -> Self {
        requirements.sort_by(|a, b| a.key.cmp(&b.key));
        LabelSelector { requirements }
    }

    /// Parse the Kubernetes string form, e.g. `app=web,env in (prod,qa),!legacy`.
    pub fn parse(input: &str) -> Result<Self, SelectorParseError> {
        let mut parts = Vec::new();
        let (mut depth, mut start) = (0i32, 0usize);
        for (i, c) in input.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(&input[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
            if depth < 0 {
                return Err(err_unbalanced(')', input));
            }
        }
        if depth != 0 {
            return Err(err_unbalanced('(', input));
        }
        let last = trim_k8s_ws(&input[start..]);
        if parts.is_empty() {
            return if last.is_empty() {
                Ok(Self::everything())
            } else {
                Ok(Self {
                    requirements: vec![Self::parse_requirement(last)?],
                })
            };
        }
        let mut reqs = Vec::with_capacity(parts.len() + 1);
        for raw in parts {
            reqs.push(Self::parse_requirement(trim_k8s_ws(raw))?);
        }
        reqs.push(Self::parse_requirement(last)?);
        Ok(Self::new(reqs))
    }

    fn parse_requirement(s: &str) -> Result<Requirement, SelectorParseError> {
        let err = || SelectorParseError(format!("bad requirement {s:?}"));
        if let Some(open) = s.find('(') {
            let close = s.rfind(')').ok_or_else(err)?;
            if close != s.len() - 1 {
                return Err(err());
            }
            let mut head = s[..open].split(is_k8s_whitespace).filter(|t| !t.is_empty());
            let key = head.next().ok_or_else(err)?;
            let op = match head.next() {
                Some("in") => Op::In,
                Some("notin") => Op::NotIn,
                _ => return Err(err()),
            };
            if head.next().is_some() || !valid_key(key) {
                return Err(err());
            }
            // Upstream treats `key in ()` as the set {""}.
            let values = s[open + 1..close].split(',').map(trim_k8s_ws);
            if !values.clone().all(valid_value) {
                return Err(err());
            }
            return Ok(Requirement::new(key, op, values));
        }
        if let Some(rest) = s.strip_prefix('!') {
            let key = trim_k8s_ws(rest);
            return if valid_key(key) {
                Ok(Requirement::new(
                    key,
                    Op::DoesNotExist,
                    Vec::<String>::new(),
                ))
            } else {
                Err(err())
            };
        }
        let (key, op, value) = if let Some((k, v)) = s.split_once("!=") {
            (k, Op::NotEq, v)
        } else if let Some((k, v)) = s.split_once("==") {
            (k, Op::Eq, v)
        } else if let Some((k, v)) = s.split_once('=') {
            (k, Op::Eq, v)
        } else if let Some((k, v)) = s.split_once('>') {
            (k, Op::Gt, v)
        } else if let Some((k, v)) = s.split_once('<') {
            (k, Op::Lt, v)
        } else {
            return if valid_key(s) {
                Ok(Requirement::new(s, Op::Exists, Vec::<String>::new()))
            } else {
                Err(err())
            };
        };
        let (key, value) = (trim_k8s_ws(key), trim_k8s_ws(value));
        if !valid_key(key) {
            return Err(err());
        }
        if matches!(op, Op::Gt | Op::Lt) && value.parse::<i64>().is_err() {
            return Err(err_non_integer(value));
        }
        if !valid_value(value) {
            return Err(err());
        }
        Ok(Requirement::new(key, op, [value]))
    }

    /// `true` when there are no requirements.
    pub fn is_everything(&self) -> bool {
        self.requirements.is_empty()
    }

    /// Exact evaluation given a label lookup function.
    pub fn matches_with<'a>(&self, lookup: impl Fn(&str) -> Option<&'a str>) -> bool {
        self.requirements
            .iter()
            .all(|r| r.matches_value(lookup(&r.key)))
    }

    /// Exact evaluation against `(key, value)` pairs.
    pub fn matches_pairs<K: AsRef<str>, V: AsRef<str>>(&self, labels: &[(K, V)]) -> bool {
        self.requirements.iter().all(|r| {
            let v = labels
                .iter()
                .find(|(k, _)| k.as_ref() == r.key)
                .map(|(_, v)| v.as_ref());
            r.matches_value(v)
        })
    }

    /// Bloom bits every matching object **must** have set. Derived only from
    /// positive requirements (`=`, single-value `in`, `exists`), so pre-filtering
    /// with it has zero false negatives.
    pub fn required_bloom(&self) -> u64 {
        let mut mask = 0;
        for r in &self.requirements {
            match r.op {
                Op::Eq | Op::In => {
                    mask |= bloom_key_bit(&r.key);
                    if let [val] = r.values.as_slice() {
                        mask |= bloom_pair_bits(&r.key, val);
                    }
                }
                Op::Exists | Op::Gt | Op::Lt => mask |= bloom_key_bit(&r.key),
                _ => {}
            }
        }
        mask
    }
}

impl fmt::Display for LabelSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, r) in self.requirements.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            match r.op {
                Op::Eq => write!(
                    f,
                    "{}={}",
                    r.key,
                    r.values.first().map_or("", String::as_str)
                )?,
                Op::NotEq => {
                    write!(
                        f,
                        "{}!={}",
                        r.key,
                        r.values.first().map_or("", String::as_str)
                    )?;
                }
                Op::In | Op::NotIn => {
                    let op = if r.op == Op::In { "in" } else { "notin" };
                    write!(f, "{} {op} (", r.key)?;
                    for (index, value) in r.values.iter().enumerate() {
                        if index != 0 {
                            f.write_str(",")?;
                        }
                        f.write_str(value)?;
                    }
                    f.write_str(")")?;
                }
                Op::Exists => write!(f, "{}", r.key)?,
                Op::DoesNotExist => write!(f, "!{}", r.key)?,
                Op::Gt => write!(
                    f,
                    "{}>{}",
                    r.key,
                    r.values.first().map_or("", String::as_str)
                )?,
                Op::Lt => write!(
                    f,
                    "{}<{}",
                    r.key,
                    r.values.first().map_or("", String::as_str)
                )?,
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 64-bit label Bloom filter
// ---------------------------------------------------------------------------

#[inline]
fn fnv1a(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            h ^= 0xff;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for &b in *p {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    // SplitMix64 finaliser for good bit dispersion.
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Bloom bit recording that `key` is present.
#[inline]
pub fn bloom_key_bit(key: &str) -> u64 {
    1u64 << (fnv1a(&[b"k", key.as_bytes()]) & 63)
}

/// Bloom bits (k = 2, split across low/high 32-bit halves to guarantee 2 distinct bits)
/// recording `key=value`.
#[inline]
pub fn bloom_pair_bits(key: &str, value: &str) -> u64 {
    let h = fnv1a(&[b"p", key.as_bytes(), value.as_bytes()]);
    (1u64 << (h & 31)) | (1u64 << (32 + ((h >> 5) & 31)))
}

/// Full Bloom word for a label set: key bits plus pair bits for every label.
pub fn label_bloom<K: AsRef<str>, V: AsRef<str>>(labels: &[(K, V)]) -> u64 {
    labels.iter().fold(0, |acc, (k, v)| {
        acc | bloom_key_bit(k.as_ref()) | bloom_pair_bits(k.as_ref(), v.as_ref())
    })
}

/// Bloom pre-filter: may return false positives, never false negatives.
#[inline]
pub fn bloom_may_match(row_bloom: u64, required: u64) -> bool {
    row_bloom & required == required
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualified_key_lengths_agree_with_upstream_parser() {
        for (prefix, name, accepted) in [
            ("a".repeat(64), "key".into(), true),
            ("a".repeat(253), "k".repeat(63), true),
            ("a".repeat(254), "key".into(), false),
            ("a".repeat(63), "k".repeat(64), false),
            ("a..b".into(), "key".into(), false),
        ] {
            let key = format!("{prefix}/{name}");
            let raw = format!("{key}=prod");
            assert_eq!(crate::label_parse_error(&raw).is_none(), accepted, "{raw}");
            let parsed = LabelSelector::parse(&raw);
            assert_eq!(parsed.is_ok(), accepted, "{raw}");
            if let Ok(selector) = parsed {
                assert!(selector.matches_pairs(&[(&key, "prod")]));
            }
        }
    }

    #[test]
    fn parse_and_match_all_ops() {
        let s = LabelSelector::parse(
            "app=web, tier!=db,env in (prod, qa),release notin (canary),team,!legacy",
        )
        .unwrap();
        assert_eq!(s.requirements.len(), 6);
        let ok = [
            ("app", "web"),
            ("env", "qa"),
            ("team", "x"),
            ("release", "stable"),
        ];
        assert!(s.matches_pairs(&ok));
        assert!(!s.matches_pairs(&[
            ("app", "web"),
            ("env", "qa"),
            ("team", "x"),
            ("legacy", "1")
        ]));
        assert!(!s.matches_pairs(&[("app", "web"), ("env", "dev"), ("team", "x")]));
        assert!(s.matches_pairs(&[("app", "web"), ("env", "prod"), ("team", "")]));
        assert!(bloom_may_match(label_bloom(&ok), s.required_bloom()));
        assert_eq!(
            LabelSelector::parse("").unwrap(),
            LabelSelector::everything()
        );
        assert!(LabelSelector::parse("a in (b").is_err());
        assert_eq!(
            LabelSelector::parse("a in ()").unwrap().requirements[0].values,
            vec![String::new()]
        );
        assert!(LabelSelector::parse("a=b c").is_err());
        let round = LabelSelector::parse(&s.to_string()).unwrap();
        assert_eq!(round, s);
    }

    #[test]
    fn parse_and_match_gt_lt() {
        let gt = LabelSelector::parse("num>3").unwrap();
        assert_eq!(gt.requirements.len(), 1);
        assert_eq!(gt.requirements[0].op, Op::Gt);
        assert_eq!(gt.to_string(), "num>3");
        assert_eq!(LabelSelector::parse(&gt.to_string()).unwrap(), gt);
        assert!(!gt.matches_pairs(&[("num", "1")]));
        assert!(!gt.matches_pairs(&[("num", "3")]));
        assert!(gt.matches_pairs(&[("num", "5")]));
        assert!(gt.matches_pairs(&[("num", "10")]));
        assert!(!gt.matches_pairs(&[("num", "abc")]));
        assert!(!gt.matches_pairs(&[("other", "10")]));
        assert!(bloom_may_match(
            label_bloom(&[("num", "10")]),
            gt.required_bloom()
        ));

        let range = LabelSelector::parse("num > 3, num<6 ").unwrap();
        assert_eq!(range.requirements.len(), 2);
        assert_eq!(range.requirements[0].op, Op::Gt);
        assert_eq!(range.requirements[1].op, Op::Lt);
        assert!(!range.matches_pairs(&[("num", "1")]));
        assert!(range.matches_pairs(&[("num", "5")]));
        assert!(!range.matches_pairs(&[("num", "6")]));
        assert!(!range.matches_pairs(&[("num", "10")]));
        assert!(!range.matches_pairs(&[("num", "abc")]));

        // `!num,num>1` is syntactically valid and matches nothing.
        let contra = LabelSelector::parse("!num,num>1").unwrap();
        assert!(!contra.matches_pairs(&[("num", "5")]));
        assert!(!contra.matches_pairs(&[("other", "5")]));

        // Canonical String() sorts requirements by key like upstream `selector.go:928`.
        assert_eq!(
            LabelSelector::parse("z>3,a<6").unwrap().to_string(),
            "a<6,z>3"
        );
        assert_eq!(
            LabelSelector::parse("z>3,m=1,a<6").unwrap().to_string(),
            "a<6,m=1,z>3"
        );
        assert_eq!(
            LabelSelector::parse("num\t>\n3\r").unwrap().to_string(),
            "num>3"
        );
    }

    #[test]
    fn reject_invalid_gt_lt() {
        // Non-integer values return upstream's exact inner field.Invalid message.
        for (bad, val) in [
            ("num>abc", "abc"),
            ("num>1.5", "1.5"),
            ("num>", ""),
            ("num<xyz", "xyz"),
            ("num>99999999999999999999", "99999999999999999999"),
            // Upstream `isWhitespace` (`selector.go:517`) only skips ' ', '\t', '\r', '\n';
            // non-breaking space U+00A0 is part of the value and rejected.
            ("num>\u{00a0}3", "\u{00a0}3"),
        ] {
            let err = LabelSelector::parse(bad).unwrap_err();
            assert_eq!(
                err.0,
                format!(
                    "values[0]: Invalid value: {val:?}: for 'Gt', 'Lt' operators, the value must be an integer"
                ),
                "{bad}"
            );
        }
        // Negative values fail Kubernetes label value validation (`-` is not alnum);
        // non-ASCII whitespace around keys/operators is also rejected.
        for bad in [
            "num>-1",
            "num gt 3",
            "num>=3",
            "num<=3",
            "!num>1",
            "num\u{00a0}>3",
            "\u{00a0}",
        ] {
            assert!(LabelSelector::parse(bad).is_err(), "{bad}");
        }
    }
}
