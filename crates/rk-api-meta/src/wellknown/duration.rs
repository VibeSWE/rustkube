//! `metav1.Duration`: Go `time.Duration` (signed nanoseconds) that marshals to
//! `Duration.String()` in JSON and to `optional int64 duration = 1` in
//! protobuf (`k8s.io/apimachinery/pkg/apis/meta/v1/generated.proto`).

use std::fmt;
use std::time::Duration as StdDuration;

use super::error::{Error, ErrorKind, err};
use super::json;
use super::pb;

const NS: u64 = 1;
const US: u64 = 1_000 * NS;
const MS: u64 = 1_000 * US;
const S: u64 = 1_000 * MS;
const S_I64: i64 = 1_000_000_000;
const _: () = assert!(S_I64.unsigned_abs() == S);
const MIN: u64 = 60 * S;
const H: u64 = 60 * MIN;

/// Go `time.Duration` unit table (`unitMap`).
fn unit(u: &[u8]) -> Option<u64> {
    Some(match u {
        b"ns" => NS,
        b"us" | [0xc2, 0xb5, b's'] | [0xce, 0xbc, b's'] => US, // "µs" (U+00B5), "μs" (U+03BC)
        b"ms" => MS,
        b"s" => S,
        b"m" => MIN,
        b"h" => H,
        _ => return None,
    })
}

/// Go `leadingInt`: `[0-9]*` with overflow detection.
fn leading_int(s: &[u8]) -> Option<(u64, &[u8])> {
    let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
    let mut x = 0u64;
    for &c in s.get(..n).unwrap_or_default() {
        if x > (1 << 63) / 10 {
            return None;
        }
        x = x * 10 + u64::from(c - b'0');
        if x > 1 << 63 {
            return None;
        }
    }
    Some((x, s.get(n..).unwrap_or_default()))
}

/// Go `leadingFraction`: `[0-9]*`, silently dropping precision on overflow.
fn leading_fraction(s: &[u8]) -> (u64, f64, &[u8]) {
    let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
    let (mut x, mut scale, mut overflow) = (0u64, 1f64, false);
    for &c in s.get(..n).unwrap_or_default() {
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
    (x, scale, s.get(n..).unwrap_or_default())
}

/// `time.ParseDuration` (`[-+]?([0-9]*(\.[0-9]*)?[a-z]+)+`).
fn parse_go(orig: &[u8]) -> Option<i64> {
    let mut s = orig;
    let mut neg = false;
    if let Some((&c, rest)) = s.split_first() {
        if c == b'-' || c == b'+' {
            neg = c == b'-';
            s = rest;
        }
    }
    if s == b"0" {
        return Some(0);
    }
    if s.is_empty() {
        return None;
    }
    let mut d = 0u64;
    while let Some(&c) = s.first() {
        if !(c == b'.' || c.is_ascii_digit()) {
            return None;
        }
        let pl = s.len();
        let (v, rest) = leading_int(s)?;
        s = rest;
        let pre = pl != s.len();
        let (mut f, mut scale, mut post) = (0u64, 1f64, false);
        if let Some(rest) = s.strip_prefix(b".") {
            let pl = rest.len();
            let (ff, sc, r) = leading_fraction(rest);
            (f, scale, s) = (ff, sc, r);
            post = pl != s.len();
        }
        if !pre && !post {
            return None;
        }
        let i = s
            .iter()
            .take_while(|&&c| !(c == b'.' || c.is_ascii_digit()))
            .count();
        if i == 0 {
            return None;
        }
        let u = unit(s.get(..i).unwrap_or_default())?;
        s = s.get(i..).unwrap_or_default();
        if v > (1 << 63) / u {
            return None;
        }
        let mut v = v * u;
        if f > 0 {
            // float64 keeps fractions of hours nanosecond-accurate (as upstream).
            // `leading_fraction` guarantees `0 <= f < scale`, and `u <= H (3.6e12)`,
            // so `frac_ns` is finite and within `[0, H] << u64::MAX`.
            let frac_ns = (f as f64) * (u as f64 / scale);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let frac_ns = frac_ns as u64;
            v = v.checked_add(frac_ns)?;
            if v > 1 << 63 {
                return None;
            }
        }
        // Both terms are <= 2^63, so the sum can reach 2^64: check the add
        // itself before the bound. (Go's unchecked `uint64` add wraps
        // `2^63 + 2^63` to 0 and then *accepts* e.g.
        // "9223372036854775808ns9223372036854775808ns" as 0s; RustKube rejects
        // it, a documented divergence pinned by the differential replay.)
        d = d.checked_add(v).filter(|&d| d <= 1 << 63)?;
    }
    if neg {
        return match i64::try_from(d) {
            Ok(v) => Some(-v),
            Err(_) if d == i64::MIN.unsigned_abs() => Some(i64::MIN),
            Err(_) => None,
        };
    }
    i64::try_from(d).ok()
}

/// Go `fmtFrac`: `prec` fractional digits of `v`, trailing zeros (and the dot) omitted.
fn fmt_frac(buf: &mut Vec<u8>, mut v: u64, prec: u32) -> u64 {
    let mut print = false;
    for _ in 0..prec {
        let digit = (v % 10) as u8;
        print = print || digit != 0;
        if print {
            buf.push(b'0' + digit);
        }
        v /= 10;
    }
    if print {
        buf.push(b'.');
    }
    v
}

/// Go `fmtInt` (reversed digits).
fn fmt_int(buf: &mut Vec<u8>, mut v: u64) {
    if v == 0 {
        buf.push(b'0');
    }
    while v > 0 {
        buf.push(b'0' + (v % 10) as u8);
        v /= 10;
    }
}

/// `metav1.Duration` (signed nanoseconds).
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(i64);

const _: () = assert!(core::mem::size_of::<Duration>() == 8);

impl Duration {
    /// The zero duration.
    pub const ZERO: Duration = Duration(0);

    /// From signed nanoseconds.
    #[must_use]
    pub const fn from_nanos(nanos: i64) -> Self {
        Self(nanos)
    }

    /// From whole seconds (`None` on overflow).
    #[must_use]
    pub const fn from_secs(secs: i64) -> Option<Self> {
        match secs.checked_mul(S_I64) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// Signed nanoseconds.
    #[must_use]
    pub const fn as_nanos(&self) -> i64 {
        self.0
    }

    /// True for `0`.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }

    /// From a [`std::time::Duration`] (`None` past `i64::MAX` nanoseconds).
    #[must_use]
    pub fn from_std(d: StdDuration) -> Option<Self> {
        i64::try_from(d.as_nanos()).ok().map(Self)
    }

    /// To a [`std::time::Duration`] (`None` when negative).
    #[must_use]
    pub fn to_std(&self) -> Option<StdDuration> {
        u64::try_from(self.0).ok().map(StdDuration::from_nanos)
    }

    /// `time.ParseDuration(s)`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::parse_bytes(s.as_bytes())
    }

    fn parse_bytes(s: &[u8]) -> Result<Self, Error> {
        parse_go(s).map(Self).ok_or_else(|| bad_duration(s))
    }

    /// Appends `time.Duration.String()` (`"1h0m0s"`, `"1.5s"`, `"250µs"`, `"0s"`).
    pub fn write_go_string(&self, out: &mut Vec<u8>) {
        let mut buf = Vec::with_capacity(32);
        let neg = self.0 < 0;
        let u = self.0.unsigned_abs();
        if u < S {
            // Sub-second: smaller units, `1.2ms`.
            buf.push(b's');
            let prec = match u {
                0 => {
                    out.extend_from_slice(b"0s");
                    return;
                }
                _ if u < US => {
                    buf.push(b'n');
                    0
                }
                _ if u < MS => {
                    // U+00B5 MICRO SIGN, reversed.
                    buf.extend_from_slice(&[0xb5, 0xc2]);
                    3
                }
                _ => {
                    buf.push(b'm');
                    6
                }
            };
            let v = fmt_frac(&mut buf, u, prec);
            fmt_int(&mut buf, v);
        } else {
            buf.push(b's');
            let mut v = fmt_frac(&mut buf, u, 9);
            fmt_int(&mut buf, v % 60);
            v /= 60;
            if v > 0 {
                buf.push(b'm');
                fmt_int(&mut buf, v % 60);
                v /= 60;
                if v > 0 {
                    buf.push(b'h');
                    fmt_int(&mut buf, v);
                }
            }
        }
        if neg {
            buf.push(b'-');
        }
        out.extend(buf.iter().rev());
    }

    /// `metav1.Duration.MarshalJSON`: `json.Marshal(d.String())`.
    pub fn write_json(&self, out: &mut Vec<u8>) {
        out.push(b'"');
        self.write_go_string(out);
        out.push(b'"');
    }

    /// `metav1.Duration.UnmarshalJSON(raw)`: a JSON string parsed by
    /// `time.ParseDuration`. JSON `null` decodes to `""`, which upstream
    /// rejects (`time: invalid duration ""`), so it is an error here too.
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        if raw == b"null" {
            return Err(bad_duration(b""));
        }
        *self = Self::parse_bytes(&json::str_token(raw)?)?;
        Ok(())
    }

    /// Size of the protobuf body (`duration = 1`, always written).
    #[must_use]
    pub fn proto_len(&self) -> usize {
        1 + pb::varint_i64_len(self.0)
    }

    /// `metav1.Duration.Marshal`: field 1 = nanoseconds as a varint.
    pub fn write_proto(&self, out: &mut Vec<u8>) {
        out.push(0x08);
        pb::put_varint_i64(out, self.0);
    }

    /// `metav1.Duration.Unmarshal` (merging: absent field keeps the value).
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        pb::fields(body, |tag, wt, i| match tag {
            1 => {
                pb::expect(wt, pb::WT_VARINT)?;
                self.0 = pb::read_varint_i64(body, i)?;
                Ok(())
            }
            _ => pb::skip_field(body, i, wt),
        })
    }
}

#[cold]
#[inline(never)]
fn bad_duration(s: &[u8]) -> Error {
    err(
        ErrorKind::Duration,
        format!("time: invalid duration {:?}", String::from_utf8_lossy(s)),
    )
}

impl fmt::Debug for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Duration({self})")
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut b = Vec::with_capacity(32);
        self.write_go_string(&mut b);
        f.write_str(&String::from_utf8_lossy(&b))
    }
}

impl From<i64> for Duration {
    fn from(nanos: i64) -> Self {
        Self(nanos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(n: i64) -> String {
        Duration(n).to_string()
    }

    fn p(s: &str) -> Option<i64> {
        Duration::parse(s).ok().map(|d| d.0)
    }

    #[test]
    fn go_string() {
        assert_eq!(st(0), "0s");
        assert_eq!(st(1), "1ns");
        assert_eq!(st(1_100), "1.1µs");
        assert_eq!(st(2_200_000), "2.2ms");
        assert_eq!(st(3_300_000_000), "3.3s");
        assert_eq!(st(-(4 * 60 + 5) * 1_000_000_000), "-4m5s");
        assert_eq!(st(3600 * 1_000_000_000), "1h0m0s");
        assert_eq!(st(i64::MAX), "2562047h47m16.854775807s");
        assert_eq!(st(i64::MIN), "-2562047h47m16.854775808s");
    }

    /// Two maximal `2^63 ns` terms overflow `u64`: must be a clean rejection
    /// (never an overflow panic in debug builds, never a wrapped `0s`).
    #[test]
    fn accumulation_overflow_is_rejected() {
        assert_eq!(p("9223372036854775808ns"), None);
        assert_eq!(p("-9223372036854775808ns"), Some(i64::MIN));
        assert_eq!(p("9223372036854775808ns9223372036854775808ns"), None);
        assert_eq!(p("-9223372036854775808ns9223372036854775808ns"), None);
        assert_eq!(p("-2562047h47m16.854775808s2562047h47m16.854775808s"), None);
        assert_eq!(
            p("-4611686018427387904ns4611686018427387904ns"),
            Some(i64::MIN)
        );
    }

    #[test]
    fn go_parse() {
        assert_eq!(p("0"), Some(0));
        assert_eq!(p("-0"), Some(0));
        assert_eq!(p("1h2m3.5s"), Some(3_723_500_000_000));
        assert_eq!(p("1.5h"), Some(5_400_000_000_000));
        assert_eq!(p(".5s"), Some(500_000_000));
        assert_eq!(p("5.s"), Some(5_000_000_000));
        assert_eq!(p("1µs"), Some(1000));
        assert_eq!(p("1μs"), Some(1000));
        assert_eq!(p("-9223372036854775808ns"), Some(i64::MIN));
        assert_eq!(p("0.5h"), Some(1_800_000_000_000));
        for bad in [
            "",
            "1",
            "s",
            ".s",
            "1x",
            "-",
            "+",
            "1.2.3s",
            "9223372036854775808ns",
            "1 s",
        ] {
            assert_eq!(p(bad), None, "{bad}");
        }
    }

    #[test]
    fn wire() {
        let mut d = Duration::ZERO;
        d.read_json(br#""1m30s""#).unwrap();
        assert_eq!(d.as_nanos(), 90_000_000_000);
        let mut out = Vec::new();
        d.write_json(&mut out);
        assert_eq!(out, br#""1m30s""#);
        assert!(d.read_json(b"null").is_err());
        assert!(d.read_json(b"5").is_err());
        let mut b = Vec::new();
        d.write_proto(&mut b);
        assert_eq!(b.len(), d.proto_len());
        let mut back = Duration::ZERO;
        back.read_proto(&b).unwrap();
        assert_eq!(back, d);
        let mut z = Vec::new();
        Duration::ZERO.write_proto(&mut z);
        assert_eq!(z, [0x08, 0x00]);
    }
}
