//! OpenAPI v3 `format` validation exactly as upstream v1.37.3 applies it to
//! custom resources (F-333).
//!
//! # Which formats upstream validates
//!
//! `k8s.io/apiextensions-apiserver/pkg/apiserver/validation/formats.go:33-82`
//! (`supportedVersionedFormats`) lists the string formats a CRD may use:
//! `bsonobjectid uri email hostname ipv4 ipv6 cidr mac uuid uuid3 uuid4 uuid5
//! isbn isbn10 isbn13 creditcard ssn hexcolor rgbcolor byte password date
//! duration datetime` (since 1.0) and `k8s-short-name k8s-long-name` (since
//! 1.34). `NewSchemaValidator` (`validation.go:96-118`) runs
//! `StripUnsupportedFormatsPostProcessorForVersion` (`formats.go:93-124`) over
//! every schema node first:
//!
//! * a node typed `string`, or untyped (an `x-kubernetes-int-or-string` union
//!   has two types and counts as untyped), keeps its format only when the name
//!   with every `-` removed is in that set (`formats.go:105`); the lookup is
//!   case-sensitive, so `date-time`, `datetime` and `d-a-t-e` count but `Date`
//!   does not;
//! * an `integer` node keeps only `int32`/`int64` and a `number` node only
//!   `float`/`double`; no validator checks either (they are hints);
//! * any other format is dropped: unknown and custom formats never reject a
//!   value.
//!
//! kube-openapi then validates a kept format only for a string value
//! (`pkg/validation/validate/formats.go:35-49`: `kind == reflect.String`), with
//! the checker that `strfmt.Default` registers under that name
//! (`pkg/validation/strfmt/default.go:149-206`, `date.go:25`, `time.go:26`,
//! `duration.go:29`, `bson.go:24`, `kubernetes-extensions.go:29-32`). A failure
//! reads `<path> in body must be of type <format as written>: "<value>"`.
//!
//! # Unknown formats on the CRD itself
//!
//! The CRD is accepted and keeps the format; create warns
//! `unrecognized format "<f>"` for every unsupported one and update only for a
//! newly introduced one (`registry/customresourcedefinition/strategy.go:126-197`,
//! `formats.go:126-155` `GetUnrecognizedFormats`). See [`is_unrecognized_format`].
//!
//! # Ratcheting
//!
//! CR updates go through the ratcheting validator (`validation.go:120-126`,
//! `CRDValidationRatcheting`, GA and locked on): a format error on a value
//! that is unchanged from the stored object is dropped. `rk-schema` already
//! ratchets every value error in `CompiledSchema::validate_update`, so format
//! errors follow the same rule.
//!
//! # Fidelity notes
//!
//! Each checker is a port of the Go code it names: the `govalidator`/`strfmt`
//! regular expressions are used verbatim with Go's ASCII-only `\d`/`\s`
//! spelled out; `net.ParseIP`, `k8s.io/utils/net.ParseIPSloppy`/
//! `ParseCIDRSloppy`, `net.ParseMAC` and `url.ParseRequestURI` are in
//! [`net`]; `net/mail.ParseAddress` is in [`mail`]. The one source of drift is
//! the Unicode tables behind `\p{L}`/`\p{S}` in `hostname` (Go 1.26 ships
//! Unicode 15, the `regex` crate a later version): characters assigned after
//! Unicode 15 can differ.

mod mail;
mod net;

use std::sync::LazyLock;

use regex::Regex;

/// Recognized OpenAPI v3 `format` values (upstream `supportedVersionedFormats`
/// plus the numeric hints).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FormatKind {
    /// `bsonobjectid`: 24 hex digits (12 bytes).
    BsonObjectId,
    /// `uri`: Go `url.ParseRequestURI`.
    Uri,
    /// `email`: Go `net/mail.ParseAddress`.
    Email,
    /// `hostname`: the strfmt RFC 1034 pattern plus length limits.
    Hostname,
    /// `ipv4`: `ParseIPSloppy` (leading zeros allowed) and a `.`.
    Ipv4,
    /// `ipv6`: Go `net.ParseIP` and a `:`.
    Ipv6,
    /// `cidr`: `ParseCIDRSloppy`.
    Cidr,
    /// `mac`: Go `net.ParseMAC`.
    Mac,
    /// `uuid`: any-version UUID, dashes optional, any case.
    Uuid,
    /// `uuid3`.
    Uuid3,
    /// `uuid4`.
    Uuid4,
    /// `uuid5`.
    Uuid5,
    /// `isbn`: ISBN-10 or ISBN-13.
    Isbn,
    /// `isbn10`.
    Isbn10,
    /// `isbn13`.
    Isbn13,
    /// `creditcard`: card-number pattern and Luhn checksum.
    CreditCard,
    /// `ssn`: US social security number pattern.
    Ssn,
    /// `hexcolor`: `#RGB` / `#RRGGBB`, `#` optional.
    HexColor,
    /// `rgbcolor`: `rgb(r, g, b)`.
    RgbColor,
    /// `byte`: standard padded base64.
    Byte,
    /// `password`: any string.
    Password,
    /// `date`: RFC 3339 full-date.
    Date,
    /// `duration`: Go `time.ParseDuration` or the strfmt unit fallback.
    Duration,
    /// `datetime` / `date-time`: strfmt `IsDateTime`.
    DateTime,
    /// `k8s-short-name`: an RFC 1123 label.
    K8sShortName,
    /// `k8s-long-name`: an RFC 1123 subdomain.
    K8sLongName,
    /// `int32` hint (never validated).
    Int32,
    /// `int64` hint (never validated).
    Int64,
    /// `float` hint (never validated).
    Float,
    /// `double` hint (never validated).
    Double,
    /// Unknown or custom format: ignored, as upstream strips it.
    Other,
}

impl FormatKind {
    /// Parses an OpenAPI v3 `format` the way upstream looks it up: the numeric
    /// hints by exact name, string formats with every `-` removed
    /// (`formats.go:105`), case-sensitively.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "int32" => return Self::Int32,
            "int64" => return Self::Int64,
            "float" => return Self::Float,
            "double" => return Self::Double,
            _ => {}
        }
        match s.replace('-', "").as_str() {
            "bsonobjectid" => Self::BsonObjectId,
            "uri" => Self::Uri,
            "email" => Self::Email,
            "hostname" => Self::Hostname,
            "ipv4" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            "cidr" => Self::Cidr,
            "mac" => Self::Mac,
            "uuid" => Self::Uuid,
            "uuid3" => Self::Uuid3,
            "uuid4" => Self::Uuid4,
            "uuid5" => Self::Uuid5,
            "isbn" => Self::Isbn,
            "isbn10" => Self::Isbn10,
            "isbn13" => Self::Isbn13,
            "creditcard" => Self::CreditCard,
            "ssn" => Self::Ssn,
            "hexcolor" => Self::HexColor,
            "rgbcolor" => Self::RgbColor,
            "byte" => Self::Byte,
            "password" => Self::Password,
            "date" => Self::Date,
            "duration" => Self::Duration,
            "datetime" => Self::DateTime,
            "k8sshortname" => Self::K8sShortName,
            "k8slongname" => Self::K8sLongName,
            _ => Self::Other,
        }
    }

    /// Whether upstream keeps this format on a `string`, untyped or
    /// int-or-string node (`formats.go:103-108`).
    #[must_use]
    pub const fn is_string_format(self) -> bool {
        !matches!(
            self,
            Self::Int32 | Self::Int64 | Self::Float | Self::Double | Self::Other
        )
    }

    /// Whether `s` passes this format's upstream checker. Formats upstream
    /// strips from string nodes (numeric hints, unknown names) accept
    /// everything.
    #[must_use]
    pub fn accepts(self, s: &str) -> bool {
        match self {
            Self::BsonObjectId => s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit()),
            Self::Uri => net::is_request_uri(s),
            Self::Email => mail::is_email(s),
            Self::Hostname => is_hostname(s),
            Self::Ipv4 => net::sloppy_parse_ip(s.as_bytes()) && s.contains('.'),
            Self::Ipv6 => net::std_parse_ip(s.as_bytes()) && s.contains(':'),
            Self::Cidr => net::sloppy_parse_cidr(s.as_bytes()),
            Self::Mac => net::is_mac(s.as_bytes()),
            Self::Uuid => matches(&RX_UUID, s),
            Self::Uuid3 => matches(&RX_UUID3, s),
            Self::Uuid4 => matches(&RX_UUID4, s),
            Self::Uuid5 => matches(&RX_UUID5, s),
            Self::Isbn => is_isbn10(s) || is_isbn13(s),
            Self::Isbn10 => is_isbn10(s),
            Self::Isbn13 => is_isbn13(s),
            Self::CreditCard => is_credit_card(s),
            Self::Ssn => s.len() == 11 && matches(&RX_SSN, s),
            Self::HexColor => matches(&RX_HEXCOLOR, s),
            Self::RgbColor => matches(&RX_RGBCOLOR, s),
            Self::Byte => matches(&RX_BASE64, s),
            Self::Date => is_date(s),
            Self::Duration => is_duration(s),
            Self::DateTime => is_date_time(s),
            Self::K8sShortName => s.len() <= 63 && matches(&RX_SHORT_NAME, s),
            Self::K8sLongName => s.len() <= 253 && matches(&RX_LONG_NAME, s),
            Self::Password
            | Self::Int32
            | Self::Int64
            | Self::Float
            | Self::Double
            | Self::Other => true,
        }
    }
}

/// Upstream `GetUnrecognizedFormats` for one schema node (`formats.go:126-155`):
/// whether a CRD write warns `unrecognized format "<format>"`. `schema_type` is
/// the node's `type` (empty when absent, as for int-or-string).
#[must_use]
pub fn is_unrecognized_format(schema_type: &str, format: &str) -> bool {
    if format.is_empty() {
        return false;
    }
    match schema_type {
        "" | "string" => !FormatKind::parse(format).is_string_format(),
        "integer" => format != "int32" && format != "int64",
        "number" => format != "float" && format != "double",
        _ => true,
    }
}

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
fn is_credit_card(s: &str) -> bool {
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

fn is_isbn10(s: &str) -> bool {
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

fn is_isbn13(s: &str) -> bool {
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
fn is_date(s: &str) -> bool {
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
fn is_date_time(s: &str) -> bool {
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
fn is_duration(s: &str) -> bool {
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
fn is_hostname(s: &str) -> bool {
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

#[cfg(test)]
mod tests;
