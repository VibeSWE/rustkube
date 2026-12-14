//! The text formats: ports of the strfmt / govalidator checkers that are
//! regular expressions or small parsers (`strfmt/default.go`, `date.go`,
//! `time.go`, `duration.go`, `bson.go`, `kubernetes-extensions.go`,
//! `internal/third_party/govalidator`). The patterns are upstream's, with Go's
//! ASCII-only `\d` / `\s` spelled out because Rust's are Unicode-aware.

use std::sync::LazyLock;

use regex::Regex;

type Rx = LazyLock<Option<Regex>>;

fn matches(rx: &Rx, s: &str) -> bool {
    rx.as_ref().is_some_and(|r| r.is_match(s))
}

/// Go's `\s` (RE2, ASCII only): `[\t\n\f\r ]`.
macro_rules! go_space {
    () => {
        r"[\t\n\x0C\r ]"
    };
}

// strfmt/default.go:39-48 (verbatim).
static RX_UUID: Rx = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$").ok()
});
static RX_UUID3: Rx = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?3[0-9a-f]{3}-?[0-9a-f]{4}-?[0-9a-f]{12}$").ok()
});
static RX_UUID4: Rx = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?4[0-9a-f]{3}-?[89ab][0-9a-f]{3}-?[0-9a-f]{12}$")
        .ok()
});
static RX_UUID5: Rx = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?5[0-9a-f]{3}-?[89ab][0-9a-f]{3}-?[0-9a-f]{12}$")
        .ok()
});
// govalidator/patterns.go:7-13 with `\d` → `[0-9]`, `\s` → Go's ASCII set.
static RX_CREDIT_CARD: Rx = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|6(?:011|5[0-9][0-9])[0-9]{12}",
        r"|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|(?:2131|1800|35[0-9]{3})[0-9]{11})$"
    ))
    .ok()
});
static RX_HEXCOLOR: Rx = LazyLock::new(|| Regex::new(r"^#?([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$").ok());
static RX_RGBCOLOR: Rx = LazyLock::new(|| {
    Regex::new(concat!(
        r"^rgb\(",
        go_space!(),
        r"*(0|[1-9][0-9]?|1[0-9][0-9]?|2[0-4][0-9]|25[0-5])",
        go_space!(),
        r"*,",
        go_space!(),
        r"*(0|[1-9][0-9]?|1[0-9][0-9]?|2[0-4][0-9]|25[0-5])",
        go_space!(),
        r"*,",
        go_space!(),
        r"*(0|[1-9][0-9]?|1[0-9][0-9]?|2[0-4][0-9]|25[0-5])",
        go_space!(),
        r"*\)$"
    ))
    .ok()
});
static RX_BASE64: Rx = LazyLock::new(|| {
    Regex::new(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4})$")
        .ok()
});
static RX_SSN: Rx = LazyLock::new(|| Regex::new(r"^[0-9]{3}[- ]?[0-9]{2}[- ]?[0-9]{4}$").ok());
// strfmt/time.go DateTimePattern (verbatim; `.` is any rune but `\n`, as in Go).
static RX_DATE_TIME: Rx = LazyLock::new(|| {
    Regex::new(r"^([0-9]{2}):([0-9]{2}):([0-9]{2})(.[0-9]+)?(z|([+-][0-9]{2}:[0-9]{2}))$").ok()
});
// strfmt/duration.go durationMatcher with `\d`/`\s` spelled out.
static RX_DURATION: Rx =
    LazyLock::new(|| Regex::new(concat!(r"(([0-9]+)", go_space!(), r"*([A-Za-zµ]+))")).ok());
// strfmt/kubernetes-extensions.go shortNameFmt / longNameFmt.
static RX_SHORT_NAME: Rx = LazyLock::new(|| Regex::new(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$").ok());
static RX_LONG_NAME: Rx = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$").ok()
});
// Single non-ASCII characters for the hostname classes.
static RX_LETTER_OR_SYMBOL: Rx = LazyLock::new(|| Regex::new(r"^[\p{L}\p{S}]$").ok());
static RX_LETTER: Rx = LazyLock::new(|| Regex::new(r"^\p{L}$").ok());

/// govalidator `IsCreditCard`: drop every non-digit, match the pattern, Luhn.
pub(crate) fn is_credit_card(s: &str) -> bool {
    let digits: String = s.chars().filter(char::is_ascii_digit).collect();
    if !matches(&RX_CREDIT_CARD, &digits) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d >= 10 {
                d = d % 10 + 1;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

/// govalidator `IsISBN` sanitizer: removes `[\s-]+` (Go's ASCII `\s`).
fn isbn_digits(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(|b| !matches!(b, b'\t' | b'\n' | 0x0C | b'\r' | b' ' | b'-'))
        .collect()
}

pub(crate) fn is_isbn10(s: &str) -> bool {
    let d = isbn_digits(s);
    let [head @ .., last] = d.as_slice() else {
        return false;
    };
    if head.len() != 9 || !head.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let last = match last {
        b'X' => 10,
        b'0'..=b'9' => u32::from(last - b'0'),
        _ => return false,
    };
    let mut sum = 10 * last;
    for (i, b) in (1u32..).zip(head) {
        sum += i * u32::from(b - b'0');
    }
    sum % 11 == 0
}

pub(crate) fn is_isbn13(s: &str) -> bool {
    let d = isbn_digits(s);
    if d.len() != 13 || !d.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let [head @ .., last] = d.as_slice() else {
        return false;
    };
    let mut sum = 0u32;
    for (i, b) in head.iter().enumerate() {
        let factor = if i % 2 == 0 { 1 } else { 3 };
        sum += factor * u32::from(b - b'0');
    }
    u32::from(last - b'0') == (10 - sum % 10) % 10
}

/// strfmt `IsDate`: Go `time.Parse("2006-01-02", s)`, which needs exactly
/// four year digits, two month digits (1-12) and two day digits within the
/// month, and nothing else.
pub(crate) fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    let digit = |i: usize| {
        b.get(i)
            .filter(|c| c.is_ascii_digit())
            .map(|c| u32::from(c - b'0'))
    };
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return false;
    }
    let (Some(y0), Some(y1), Some(y2), Some(y3), Some(m0), Some(m1), Some(d0), Some(d1)) = (
        digit(0),
        digit(1),
        digit(2),
        digit(3),
        digit(5),
        digit(6),
        digit(8),
        digit(9),
    ) else {
        return false;
    };
    let year = y0 * 1000 + y1 * 100 + y2 * 10 + y3;
    let month = m0 * 10 + m1;
    let day = d0 * 10 + d1;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// strfmt `IsDateTime` (`time.go:30-46`): lower-cases the input, splits it on
/// `t`, needs a date before the first `t` and the time pattern after it
/// (anything after a second `t` is ignored), hours <= 23, minutes and seconds
/// <= 59. Only ASCII case matters: no other character lower-cases to a
/// character the pattern names.
pub(crate) fn is_date_time(s: &str) -> bool {
    if s.len() < 4 {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    let mut parts = lower.split('t');
    let (Some(date), Some(time)) = (parts.next(), parts.next()) else {
        return false;
    };
    if !is_date(date) {
        return false;
    }
    let Some(caps) = RX_DATE_TIME.as_ref().and_then(|r| r.captures(time)) else {
        return false;
    };
    let field = |i: usize| caps.get(i).map_or("", |m| m.as_str());
    field(1) <= "23" && field(2) <= "59" && field(3) <= "59"
}

/// strfmt `ParseDuration` (`duration.go:84-120`): Go `time.ParseDuration`,
/// else every `<digits><space*><letters>` match whose unit is known. A
/// digit run that overflows `int` fails the whole value.
pub(crate) fn is_duration(s: &str) -> bool {
    if go_parse_duration(s.as_bytes()) {
        return true;
    }
    const UNITS: [&[&str]; 8] = [
        &["ns", "nano"],
        &["us", "µs", "micro"],
        &["ms", "milli"],
        &["s", "sec"],
        &["m", "min"],
        &["h", "hr", "hour"],
        &["d", "day"],
        &["w", "wk", "week"],
    ];
    let Some(rx) = RX_DURATION.as_ref() else {
        return false;
    };
    let mut ok = false;
    for caps in rx.captures_iter(s) {
        let digits = caps.get(2).map_or("", |m| m.as_str());
        if digits.parse::<i64>().is_err() {
            return false;
        }
        let unit = caps.get(3).map_or("", |m| m.as_str()).to_ascii_lowercase();
        for variants in UNITS {
            let last = variants.len() - 1;
            for (i, v) in variants.iter().enumerate() {
                if (i == last && unit.starts_with(v)) || unit == *v {
                    ok = true;
                }
            }
        }
    }
    ok
}

/// Go `time.ParseDuration` (`time/format.go:1631-1728`), including its
/// wrap-around when two maximal components sum past `u64`.
fn go_parse_duration(orig: &[u8]) -> bool {
    const LIMIT: u64 = 1 << 63;
    let mut s = orig;
    let mut neg = false;
    if let Some((&c, rest)) = s.split_first() {
        if c == b'-' || c == b'+' {
            neg = c == b'-';
            s = rest;
        }
    }
    if s == b"0" {
        return true;
    }
    if s.is_empty() {
        return false;
    }
    let mut d: u64 = 0;
    while let Some(&c0) = s.first() {
        if !(c0 == b'.' || c0.is_ascii_digit()) {
            return false;
        }
        let pl = s.len();
        let Some((mut v, rest)) = leading_int(s) else {
            return false;
        };
        s = rest;
        let pre = pl != s.len();
        let mut post = false;
        let (mut f, mut scale) = (0u64, 1f64);
        if let Some(rest) = s.strip_prefix(b".") {
            let pl = rest.len();
            let (ff, sc, rest) = leading_fraction(rest);
            (f, scale, s) = (ff, sc, rest);
            post = pl != s.len();
        }
        if !pre && !post {
            return false;
        }
        let i = s
            .iter()
            .position(|&c| c == b'.' || c.is_ascii_digit())
            .unwrap_or(s.len());
        if i == 0 {
            return false;
        }
        let (u, rest) = s.split_at(i);
        s = rest;
        let unit: u64 = match u {
            b"ns" => 1,
            b"us" | b"\xC2\xB5s" | b"\xCE\xBCs" => 1_000,
            b"ms" => 1_000_000,
            b"s" => 1_000_000_000,
            b"m" => 60_000_000_000,
            b"h" => 3_600_000_000_000,
            _ => return false,
        };
        if v > LIMIT / unit {
            return false;
        }
        v *= unit;
        if f > 0 {
            v += go_float_to_u64(f as f64 * (unit as f64 / scale));
            if v > LIMIT {
                return false;
            }
        }
        d = d.wrapping_add(v);
        if d > LIMIT {
            return false;
        }
    }
    neg || d < LIMIT
}

/// Go `uint64(float64)` for the in-range, non-negative values
/// `go_parse_duration` produces (`f/scale < 1`, so the product is below the
/// unit).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn go_float_to_u64(x: f64) -> u64 {
    x as u64
}

fn leading_int(s: &[u8]) -> Option<(u64, &[u8])> {
    let mut x: u64 = 0;
    let mut i = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            break;
        }
        if x > (1 << 63) / 10 {
            return None;
        }
        x = x * 10 + u64::from(c - b'0');
        if x > 1 << 63 {
            return None;
        }
        i += 1;
    }
    Some((x, s.get(i..).unwrap_or_default()))
}

fn leading_fraction(s: &[u8]) -> (u64, f64, &[u8]) {
    let mut x: u64 = 0;
    let mut scale = 1f64;
    let mut overflow = false;
    let mut i = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            break;
        }
        i += 1;
        if overflow {
            continue;
        }
        if x > ((1u64 << 63) - 1) / 10 {
            overflow = true;
            continue;
        }
        let y = x * 10 + u64::from(c - b'0');
        if y > 1 << 63 {
            overflow = true;
            continue;
        }
        x = y;
        scale *= 10.0;
    }
    (x, scale, s.get(i..).unwrap_or_default())
}

/// strfmt `IsHostname` (`default.go:52-70`): the `HostnamePattern` match, at
/// most 255 bytes, and every `.`-separated part at most 63 bytes.
///
/// The pattern is `^(X(-?X{0,62})?|(X(Z{0,61}X)?\.){1,}T{2,63})$` with
/// `X = [a-zA-Z0-9\p{S}\p{L}]`, `Z = X | -` and `T = [a-zA-Z\p{L}]`, counted
/// in characters. None of the classes contains `.`, so the second branch is
/// exactly "two or more parts, the last a TLD". It is matched by hand: the
/// repetitions of large Unicode classes would make a very large automaton.
pub(crate) fn is_hostname(s: &str) -> bool {
    (hostname_single_label(s) || hostname_dotted(s))
        && s.len() <= 255
        && s.split('.').all(|p| p.len() <= 63)
}

fn hostname_x(c: char) -> bool {
    if c.is_ascii() {
        // ASCII members of \p{S}: Sc `$`, Sk `^` and `` ` ``, Sm `+<=>|~`.
        c.is_ascii_alphanumeric()
            || matches!(c, '$' | '+' | '<' | '=' | '>' | '^' | '`' | '|' | '~')
    } else {
        let mut buf = [0u8; 4];
        matches(&RX_LETTER_OR_SYMBOL, c.encode_utf8(&mut buf))
    }
}

fn hostname_t(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_alphabetic()
    } else {
        let mut buf = [0u8; 4];
        matches(&RX_LETTER, c.encode_utf8(&mut buf))
    }
}

/// `X(-?X{0,62})?`
fn hostname_single_label(s: &str) -> bool {
    let mut chars = s.chars();
    if !chars.next().is_some_and(hostname_x) {
        return false;
    }
    let rest = chars.as_str();
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    rest.chars().count() <= 62 && rest.chars().all(hostname_x)
}

/// `(X(Z{0,61}X)?\.){1,}T{2,63}`
fn hostname_dotted(s: &str) -> bool {
    let Some((labels, tld)) = s.rsplit_once('.') else {
        return false;
    };
    let tld_len = tld.chars().count();
    (2..=63).contains(&tld_len)
        && tld.chars().all(hostname_t)
        && labels.split('.').all(|label| {
            let n = label.chars().count();
            let mut chars = label.chars();
            let first = chars.next();
            let last = chars.next_back();
            (1..=63).contains(&n)
                && first.is_some_and(hostname_x)
                && last.is_none_or(hostname_x)
                && chars.all(|c| c == '-' || hostname_x(c))
        })
}

/// strfmt `IsBSONObjectID`: hex-decodes to exactly 12 bytes.
pub(crate) fn is_bson_object_id(s: &str) -> bool {
    s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// strfmt `IsUUID`.
pub(crate) fn is_uuid(s: &str) -> bool {
    matches(&RX_UUID, s)
}

/// strfmt `IsUUID3`.
pub(crate) fn is_uuid3(s: &str) -> bool {
    matches(&RX_UUID3, s)
}

/// strfmt `IsUUID4`.
pub(crate) fn is_uuid4(s: &str) -> bool {
    matches(&RX_UUID4, s)
}

/// strfmt `IsUUID5`.
pub(crate) fn is_uuid5(s: &str) -> bool {
    matches(&RX_UUID5, s)
}

/// govalidator `IsSSN`: 11 bytes and the pattern.
pub(crate) fn is_ssn(s: &str) -> bool {
    s.len() == 11 && matches(&RX_SSN, s)
}

/// govalidator `IsHexcolor`.
pub(crate) fn is_hexcolor(s: &str) -> bool {
    matches(&RX_HEXCOLOR, s)
}

/// govalidator `IsRGBcolor`.
pub(crate) fn is_rgbcolor(s: &str) -> bool {
    matches(&RX_RGBCOLOR, s)
}

/// govalidator `IsBase64` (the `byte` format).
pub(crate) fn is_base64(s: &str) -> bool {
    matches(&RX_BASE64, s)
}

/// strfmt `IsShortName` (`k8s-short-name`): an RFC 1123 label.
pub(crate) fn is_short_name(s: &str) -> bool {
    s.len() <= 63 && matches(&RX_SHORT_NAME, s)
}

/// strfmt `IsLongName` (`k8s-long-name`): an RFC 1123 subdomain.
pub(crate) fn is_long_name(s: &str) -> bool {
    s.len() <= 253 && matches(&RX_LONG_NAME, s)
}
