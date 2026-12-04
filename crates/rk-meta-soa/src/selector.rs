//! Kubernetes label selectors (`=`, `==`, `!=`, `in`, `notin`, `exists`, `!exists`)
//! and the 64-bit label Bloom filter used to pre-filter [`crate::HotMetaRow`]s.
//!
//! Semantics follow `k8s.io/apimachinery/pkg/labels`: requirements are ANDed,
//! `!=` / `notin` / `!key` match when the key is absent, and an empty selector
//! matches everything.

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
    pub fn matches_value(&self, value: Option<&str>) -> bool {
        match self.op {
            Op::Eq | Op::In => value.is_some_and(|v| self.values.iter().any(|x| x == v)),
            Op::NotEq | Op::NotIn => value.is_none_or(|v| !self.values.iter().any(|x| x == v)),
            Op::Exists => value.is_some(),
            Op::DoesNotExist => value.is_none(),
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
        bytes.len() <= 63
            && (first.is_ascii_lowercase() || first.is_ascii_digit())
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

fn valid_value(s: &str) -> bool {
    s.is_empty() || valid_label_segment(s)
}

impl LabelSelector {
    /// The selector that matches everything.
    pub fn everything() -> Self {
        Self::default()
    }

    /// Build from requirements.
    pub fn new(requirements: Vec<Requirement>) -> Self {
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
        parts.push(&input[start..]);
        if parts.len() == 1 && parts.first().is_some_and(|p| p.trim().is_empty()) {
            return Ok(Self::everything());
        }
        let mut reqs = Vec::with_capacity(parts.len());
        for raw in parts {
            reqs.push(Self::parse_requirement(raw.trim())?);
        }
        Ok(LabelSelector { requirements: reqs })
    }

    fn parse_requirement(s: &str) -> Result<Requirement, SelectorParseError> {
        let err = || SelectorParseError(format!("bad requirement {s:?}"));
        if let Some(open) = s.find('(') {
            let close = s.rfind(')').ok_or_else(err)?;
            if close != s.len() - 1 {
                return Err(err());
            }
            let mut head = s[..open].split_whitespace();
            let key = head.next().ok_or_else(err)?;
            let op = match head.next() {
                Some("in") => Op::In,
                Some("notin") => Op::NotIn,
                _ => return Err(err()),
            };
            if head.next().is_some() || !valid_key(key) {
                return Err(err());
            }
            let values: Vec<&str> = s[open + 1..close].split(',').map(str::trim).collect();
            // Upstream `labels.Parse` treats `key in ()` as the set `{""}`.
            if values.iter().any(|v| !valid_value(v)) {
                return Err(err());
            }
            return Ok(Requirement::new(key, op, values));
        }
        if let Some(rest) = s.strip_prefix('!') {
            let key = rest.trim();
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
        } else {
            return if valid_key(s) {
                Ok(Requirement::new(s, Op::Exists, Vec::<String>::new()))
            } else {
                Err(err())
            };
        };
        let (key, value) = (key.trim(), value.trim());
        if !valid_key(key) || !valid_value(value) {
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
                Op::Exists => mask |= bloom_key_bit(&r.key),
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
                Op::In => write!(f, "{} in ({})", r.key, r.values.join(","))?,
                Op::NotIn => write!(f, "{} notin ({})", r.key, r.values.join(","))?,
                Op::Exists => write!(f, "{}", r.key)?,
                Op::DoesNotExist => write!(f, "!{}", r.key)?,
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
}
