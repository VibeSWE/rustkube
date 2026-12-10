//! Kubernetes CEL `semver` library value (`k8s.io/apiserver/pkg/cel/library/semverlib.go`,
//! backed upstream by `github.com/blang/semver/v4`).
//!
//! * `semver(s)` parses a strict [Semantic Versioning 2.0.0](https://semver.org) string
//!   (`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`, no leading zeros in numeric fields).
//! * `semver(s, true)` first normalizes `s` (optional leading `v`, missing minor / patch
//!   filled with `0`, leading zeros stripped from the numeric core).
//! * Equality and ordering follow SemVer precedence: build metadata is ignored and a
//!   pre-release sorts before its release.
//!
//! DRA `DeviceAttribute.version` values are surfaced to device selectors as this type.

use core::cmp::Ordering;
use core::fmt;

/// A parsed semantic version.
#[derive(Clone, Debug)]
pub struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    /// Dot-separated pre-release identifiers (empty = release).
    pre: Box<str>,
    /// Dot-separated build metadata (ignored for precedence).
    build: Box<str>,
}

const _: () = assert!(core::mem::size_of::<SemVer>() <= 64);

impl SemVer {
    /// Parses a strict SemVer 2.0.0 string (`blang/semver` `Parse`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (rest, build) = match s.split_once('+') {
            Some((r, b)) => {
                if !valid_identifiers(b, false) {
                    return None;
                }
                (r, b)
            }
            None => (s, ""),
        };
        let (core, pre) = match rest.split_once('-') {
            Some((c, p)) => {
                if !valid_identifiers(p, true) {
                    return None;
                }
                (c, p)
            }
            None => (rest, ""),
        };
        let mut parts = core.split('.');
        let major = strict_numeric(parts.next()?)?;
        let minor = strict_numeric(parts.next()?)?;
        let patch = strict_numeric(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre: pre.into(),
            build: build.into(),
        })
    }

    /// Parses after normalization (`semver(s, true)`): strips an optional leading
    /// `v`, fills a missing minor / patch with `0` and strips leading zeros from
    /// the numeric core; the pre-release / build suffix must still be strict.
    #[must_use]
    pub fn parse_normalized(s: &str) -> Option<Self> {
        let s = s.strip_prefix('v').unwrap_or(s);
        let split = s.find(['-', '+']).unwrap_or(s.len());
        let (core, suffix) = s.split_at(split);
        let mut nums = [0u64; 3];
        let mut count = 0usize;
        for part in core.split('.') {
            let slot = nums.get_mut(count)?;
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = part.parse().ok()?;
            count += 1;
        }
        if count == 0 || (!suffix.is_empty() && count != 3) {
            return None;
        }
        let [major, minor, patch] = nums;
        Self::parse(&format!("{major}.{minor}.{patch}{suffix}"))
    }

    /// `true` when `s` is a valid version (optionally after normalization).
    #[must_use]
    pub fn is_valid(s: &str, normalize: bool) -> bool {
        if normalize {
            Self::parse_normalized(s).is_some()
        } else {
            Self::parse(s).is_some()
        }
    }

    /// Major version.
    #[must_use]
    pub const fn major(&self) -> u64 {
        self.major
    }

    /// Minor version.
    #[must_use]
    pub const fn minor(&self) -> u64 {
        self.minor
    }

    /// Patch version.
    #[must_use]
    pub const fn patch(&self) -> u64 {
        self.patch
    }

    /// Pre-release identifiers (`""` for a release).
    #[must_use]
    pub fn pre(&self) -> &str {
        &self.pre
    }

    /// SemVer 2.0.0 precedence (build metadata ignored).
    #[must_use]
    pub fn precedence(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then(self.minor.cmp(&other.minor))
            .then(self.patch.cmp(&other.patch))
            .then_with(|| cmp_pre(&self.pre, &other.pre))
    }
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.precedence(other) == Ordering::Equal
    }
}

impl Eq for SemVer {}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.precedence(other)
    }
}

impl core::hash::Hash for SemVer {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.major.hash(state);
        self.minor.hash(state);
        self.patch.hash(state);
        self.pre.hash(state);
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre)?;
        }
        if !self.build.is_empty() {
            write!(f, "+{}", self.build)?;
        }
        Ok(())
    }
}

fn strict_numeric(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

/// Dot-separated identifiers of a pre-release or build suffix. A numeric
/// pre-release identifier must have no leading zero and fit `u64`, as
/// `blang/semver`'s `NewPRVersion` (`strconv.ParseUint(s, 10, 64)`); build
/// identifiers are never read as numbers.
fn valid_identifiers(s: &str, pre_release: bool) -> bool {
    !s.is_empty()
        && s.split('.').all(|id| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !(pre_release
                    && id.bytes().all(|b| b.is_ascii_digit())
                    && ((id.len() > 1 && id.starts_with('0')) || id.parse::<u64>().is_err()))
        })
}

/// Pre-release precedence: a release (empty) sorts after any pre-release;
/// identifiers compare numerically when both numeric, numeric < alphanumeric,
/// otherwise ASCII order; a shorter prefix sorts first.
fn cmp_pre(a: &str, b: &str) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let xn = x.bytes().all(|c| c.is_ascii_digit());
                let yn = y.bytes().all(|c| c.is_ascii_digit());
                let ord = match (xn, yn) {
                    (true, true) => x.len().cmp(&y.len()).then_with(|| x.cmp(y)),
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    (false, false) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SemVer;
    use core::cmp::Ordering;

    #[test]
    fn strict_parse_and_precedence() {
        assert!(SemVer::parse("1.2.3").is_some());
        assert!(SemVer::parse("1.2").is_none());
        assert!(SemVer::parse("01.2.3").is_none());
        assert!(SemVer::parse("v1.2.3").is_none());
        assert!(SemVer::parse("1.2.3-01").is_none());
        let order = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.10.0",
        ];
        for w in order.windows(2) {
            let (Some(a), Some(b)) = (w.first(), w.get(1)) else {
                continue;
            };
            let (Some(a), Some(b)) = (SemVer::parse(a), SemVer::parse(b)) else {
                panic!("parse failed");
            };
            assert_eq!(a.precedence(&b), Ordering::Less, "{a} < {b}");
        }
        assert_eq!(SemVer::parse("1.0.0+a"), SemVer::parse("1.0.0+b"));
        // A numeric pre-release identifier must fit `u64` (`blang/semver`
        // `NewPRVersion`); alphanumeric and build identifiers are not numbers.
        assert!(SemVer::parse("1.0.0-18446744073709551615").is_some());
        assert!(SemVer::parse("1.0.0-18446744073709551616").is_none());
        assert!(SemVer::parse("1.0.0-rc.99999999999999999999").is_none());
        assert!(!SemVer::is_valid("v1.0.0-99999999999999999999", true));
        assert!(SemVer::parse("1.0.0-99999999999999999999a").is_some());
        assert!(SemVer::parse("1.0.0+99999999999999999999").is_some());
        assert_eq!(
            SemVer::parse_normalized("v01.2").map(|v| v.to_string()),
            Some("1.2.0".to_owned())
        );
        // Normalized parsing requires all three numeric components when a
        // prerelease (`-...`) or build (`+...`) suffix is present (upstream
        // `blang/semver` / Kubernetes CEL `isSemver`).
        assert!(!SemVer::is_valid("1.2-rc", true));
        assert!(!SemVer::is_valid("1.2+build", true));
        assert!(!SemVer::is_valid("v1-rc", true));
        assert!(!SemVer::is_valid("v1+build", true));
        assert!(SemVer::is_valid("1.2.3-rc", true));
        assert!(SemVer::is_valid("1.2.3+build", true));
        assert_eq!(
            SemVer::parse_normalized("v01.02.03-rc.1+build").map(|v| v.to_string()),
            Some("1.2.3-rc.1+build".to_owned())
        );
    }
}
