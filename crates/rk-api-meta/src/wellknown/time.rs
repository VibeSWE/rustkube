//! `metav1.Time`: RFC 3339 with Go `time` semantics, no allocation on the
//! hot path. Also hosts the civil-calendar and RFC 3339 helpers shared with
//! [`MicroTime`](super::MicroTime).

use std::fmt;
use std::time::{Duration as StdDuration, SystemTime, UNIX_EPOCH};

use super::error::{Error, ErrorKind, err};
use super::json;
use super::pb;

/// Seconds of Go's zero `time.Time` (0001-01-01T00:00:00Z) relative to the Unix epoch.
pub const GO_ZERO_TIME_SECS: i64 = -62_135_596_800;

const NANOS_PER_SEC: i64 = 1_000_000_000;

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * i64::from(mp) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u32::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_in(m: u32, y: i64) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn push2(out: &mut Vec<u8>, v: u32) {
    out.push(b'0' + (v / 10 % 10) as u8);
    out.push(b'0' + (v % 10) as u8);
}

/// Appends the decimal digits of `v` without allocating (the RFC 3339
/// writers are on the zero-allocation encode path of `rk-wire`).
fn push_uint(out: &mut Vec<u8>, mut v: u64) {
    let mut buf = [0_u8; 20];
    let mut at = buf.len();
    while at > 0 {
        at -= 1;
        if let Some(slot) = buf.get_mut(at) {
            *slot = b'0' + (v % 10) as u8;
        }
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(buf.get(at..).unwrap_or_default());
}

/// Appends `t.UTC().Format(layout)` for `RFC3339` (`micros == None`) or
/// `RFC3339Micro` (`Some(µs)`, exactly six digits).
pub(crate) fn format_rfc3339(secs: i64, micros: Option<u32>, out: &mut Vec<u8>) {
    let days = secs.div_euclid(86_400);
    let sod = u32::try_from(secs.rem_euclid(86_400)).unwrap_or(0);
    let (y, m, d) = civil_from_days(days);
    // Go's stdLongYear: '-' for negative years, then at least 4 digits.
    if y < 0 {
        out.push(b'-');
    }
    let ya = y.unsigned_abs();
    let width = if ya < 10 {
        3
    } else if ya < 100 {
        2
    } else {
        usize::from(ya < 1000)
    };
    out.extend(std::iter::repeat_n(b'0', width));
    push_uint(out, ya);
    out.push(b'-');
    push2(out, m);
    out.push(b'-');
    push2(out, d);
    out.push(b'T');
    push2(out, sod / 3600);
    out.push(b':');
    push2(out, sod / 60 % 60);
    out.push(b':');
    push2(out, sod % 60);
    if let Some(us) = micros {
        out.push(b'.');
        let mut div = 100_000;
        while div > 0 {
            out.push(b'0' + (us / div % 10) as u8);
            div /= 10;
        }
    }
    out.push(b'Z');
}

/// Consumes exactly `n` ASCII digits.
fn digits(s: &mut &[u8], n: usize) -> Option<u32> {
    let (d, rest) = (s.get(..n)?, s.get(n..)?);
    let mut v = 0u32;
    for &c in d {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(c - b'0');
    }
    *s = rest;
    Some(v)
}

/// Go `getnum(s, false)`: one or two digits.
fn one_or_two_digits(s: &mut &[u8]) -> Option<u32> {
    let n = match s {
        [a, b, ..] if a.is_ascii_digit() && b.is_ascii_digit() => 2,
        [a, ..] if a.is_ascii_digit() => 1,
        _ => return None,
    };
    digits(s, n)
}

fn literal(s: &mut &[u8], c: u8) -> Option<()> {
    let (&first, rest) = s.split_first()?;
    (first == c).then(|| *s = rest)
}

/// Fractional-second grammar of the layout being parsed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Frac {
    /// `time.RFC3339`: no fraction in the layout, so Go's "fractional second
    /// but no fractional second in the format" special case accepts `.`/`,`
    /// plus one or more digits (digits past the ninth are truncated).
    Optional,
    /// `RFC3339Micro` (`.000000`): exactly `.`/`,` plus six characters parsed
    /// by Go's `atoi` (so a leading `+`, or `-` on an all-zero field, is
    /// accepted), mandatory.
    Micro,
}

/// Go `parseNanoseconds` + `atoi` on the six-character `RFC3339Micro` field.
fn micro_field(p: &mut &[u8]) -> Option<i32> {
    let (sep, rest) = p.split_first()?;
    if *sep != b'.' && *sep != b',' {
        return None;
    }
    let field = rest.get(..6)?;
    let (neg, body) = match field.split_first() {
        Some((b'-', b)) => (true, b),
        Some((b'+', b)) => (false, b),
        _ => (false, field),
    };
    let mut v = 0i32;
    for &c in body {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + i32::from(c - b'0');
    }
    if neg && v != 0 {
        return None;
    }
    *p = rest.get(6..)?;
    Some(v * 1000)
}

/// `time.Parse(layout, s)` for `RFC3339` / `RFC3339Micro`, as `(unix seconds, nanos)`.
///
/// Go tries the strict `parseRFC3339` fast path first (for `RFC3339`) and falls
/// back to the generic layout parser, so the accepted language is the generic
/// one for layout `2006-01-02T15:04:05[.000000]Z07:00`:
///
/// * 4-digit year, 2-digit month (1-12) and day (valid for the month), `T`;
/// * a **1- or 2-digit** hour (0-23), 2-digit minute and second (0-59);
/// * the fraction per [`Frac`];
/// * `Z`, or `±hh:mm` with offset hour 0-24 and minute 0-60 (Go's range test uses `>`).
pub(crate) fn parse_rfc3339(s: &[u8], frac: Frac) -> Option<(i64, i32)> {
    let mut p = s;
    let year = i64::from(digits(&mut p, 4)?);
    literal(&mut p, b'-')?;
    let month = digits(&mut p, 2)?;
    literal(&mut p, b'-')?;
    let day = digits(&mut p, 2)?;
    literal(&mut p, b'T')?;
    let hour = i64::from(one_or_two_digits(&mut p)?);
    literal(&mut p, b':')?;
    let min = i64::from(digits(&mut p, 2)?);
    literal(&mut p, b':')?;
    let sec = i64::from(digits(&mut p, 2)?);
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let mut nanos = 0i32;
    match frac {
        Frac::Optional => {
            if let [b'.' | b',', d, ..] = p {
                if d.is_ascii_digit() {
                    let body = p.get(1..).unwrap_or_default();
                    let n = body.iter().take_while(|c| c.is_ascii_digit()).count();
                    let mut scale = 100_000_000i32;
                    for &c in body.iter().take(n.min(9)) {
                        nanos += i32::from(c - b'0') * scale;
                        scale /= 10;
                    }
                    p = body.get(n..).unwrap_or_default();
                }
            }
        }
        Frac::Micro => nanos = micro_field(&mut p)?,
    }
    if day < 1 || day > days_in(month, year) {
        return None;
    }
    let mut secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
    if p != b"Z" {
        let [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] = *p else {
            return None;
        };
        let oh = i64::from(digits(&mut &[h1, h2][..], 2)?);
        let om = i64::from(digits(&mut &[m1, m2][..], 2)?);
        if oh > 24 || om > 60 {
            return None;
        }
        let off = (oh * 60 + om) * 60;
        secs -= if sign == b'-' { -off } else { off };
    }
    Some((secs, nanos))
}

/// `time.Unix(secs, nanos)` normalisation (nanos folded into `[0, 1e9)`,
/// second arithmetic wrapping like Go's `int64`).
pub(crate) fn normalise(secs: i64, nanos: i64) -> (i64, i32) {
    (
        secs.wrapping_add(nanos.div_euclid(NANOS_PER_SEC)),
        i32::try_from(nanos.rem_euclid(NANOS_PER_SEC)).unwrap_or(0),
    )
}

/// Reads a `metav1.Timestamp` body: `(seconds, nanos)` with gogo's `int32`
/// truncation of `nanos`.
pub(crate) fn read_timestamp(body: &[u8]) -> Result<(i64, i32), Error> {
    let (mut secs, mut nanos) = (0i64, 0i32);
    pb::fields(body, |tag, wt, i| match tag {
        1 => {
            pb::expect(wt, pb::WT_VARINT)?;
            secs = pb::read_varint_i64(body, i)?;
            Ok(())
        }
        2 => {
            pb::expect(wt, pb::WT_VARINT)?;
            nanos = pb::read_varint_i32(body, i)?;
            Ok(())
        }
        _ => pb::skip_field(body, i, wt),
    })?;
    Ok((secs, nanos))
}

/// `metav1.Time`: second precision on both wires (`ProtoTime()` always writes
/// `nanos: 0` and `Unmarshal` ignores them). Sub-second JSON input is kept
/// because it affects [`Time::is_zero`], but it is never re-emitted.
///
/// The default value is Go's zero time (JSON `null`, empty protobuf message).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time {
    secs: i64,
    nanos: i32,
}

const _: () = assert!(core::mem::size_of::<Time>() <= 16);

impl Default for Time {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Time {
    /// Go's zero `time.Time` (`0001-01-01T00:00:00Z`).
    pub const ZERO: Time = Time {
        secs: GO_ZERO_TIME_SECS,
        nanos: 0,
    };

    /// `time.Unix(secs, nanos)` (nanos outside `[0, 1e9)` carry into seconds).
    #[must_use]
    pub fn from_unix(secs: i64, nanos: i64) -> Self {
        let (secs, nanos) = normalise(secs, nanos);
        Self { secs, nanos }
    }

    /// `time.Unix(secs, 0)`.
    #[must_use]
    pub const fn from_unix_seconds(secs: i64) -> Self {
        Self { secs, nanos: 0 }
    }

    /// `time.Time.Unix()`: seconds since the Unix epoch (floor).
    #[must_use]
    pub const fn unix_seconds(&self) -> i64 {
        self.secs
    }

    /// `time.Time.Nanosecond()`, in `[0, 1e9)`.
    #[must_use]
    pub const fn nanos(&self) -> i32 {
        self.nanos
    }

    /// `time.Time.IsZero()`.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.secs == GO_ZERO_TIME_SECS && self.nanos == 0
    }

    /// Go `time.Second * time.Duration(secs)`: `secs` seconds as `int64`
    /// nanoseconds, wrapping like Go (`MaxInt64` seconds is `-1s`). F-332:
    /// upstream applies user-set grace periods this way
    /// (`apiserver/pkg/registry/rest/delete.go:132-133,163`).
    #[must_use]
    pub const fn go_duration_secs(secs: i64) -> i64 {
        secs.wrapping_mul(NANOS_PER_SEC)
    }

    /// Go `time.Time.Add(d)` for a `time.Duration` of `d` nanoseconds.
    /// Go saturates its internal (year-1-based) seconds on overflow; this
    /// saturates the Unix seconds at the `i64` range (F-332).
    #[must_use]
    pub fn add_go_duration(&self, d: i64) -> Self {
        let n = i128::from(NANOS_PER_SEC);
        let total = i128::from(self.secs) * n + i128::from(self.nanos) + i128::from(d);
        match i64::try_from(total.div_euclid(n)) {
            Ok(secs) => Self {
                secs,
                nanos: i32::try_from(total.rem_euclid(n)).unwrap_or(0),
            },
            Err(_) if total > 0 => Self {
                secs: i64::MAX,
                nanos: 999_999_999,
            },
            Err(_) => Self {
                secs: i64::MIN,
                nanos: 0,
            },
        }
    }

    /// `metav1.Time.Rfc3339Copy()`: drops sub-second precision.
    #[must_use]
    pub const fn truncate_to_seconds(&self) -> Self {
        Self::from_unix_seconds(self.secs)
    }

    /// Converts a [`SystemTime`] (saturating at the `i64` second range).
    #[must_use]
    pub fn from_system_time(t: SystemTime) -> Self {
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Self::from_unix(
                i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                i64::from(d.subsec_nanos()),
            ),
            Err(e) => {
                let d = e.duration();
                Self::from_unix(
                    i64::try_from(d.as_secs()).map_or(i64::MIN, |s| -s),
                    -i64::from(d.subsec_nanos()),
                )
            }
        }
    }

    /// Converts to a [`SystemTime`] (`None` when the platform cannot represent it).
    #[must_use]
    pub fn to_system_time(&self) -> Option<SystemTime> {
        let base = if self.secs >= 0 {
            UNIX_EPOCH.checked_add(StdDuration::from_secs(self.secs.unsigned_abs()))?
        } else {
            UNIX_EPOCH.checked_sub(StdDuration::from_secs(self.secs.unsigned_abs()))?
        };
        base.checked_add(StdDuration::from_nanos(self.nanos.unsigned_abs().into()))
    }

    /// `time.Parse(time.RFC3339, s)`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::parse_bytes(s.as_bytes())
    }

    fn parse_bytes(s: &[u8]) -> Result<Self, Error> {
        parse_rfc3339(s, Frac::Optional)
            .map(|(secs, nanos)| Self { secs, nanos })
            .ok_or_else(|| bad_time(s))
    }

    /// Appends `t.UTC().Format(time.RFC3339)` (no quotes; zero is formatted too).
    pub fn write_rfc3339(&self, out: &mut Vec<u8>) {
        format_rfc3339(self.secs, None, out);
    }

    /// `metav1.Time.MarshalJSON`: `null` when zero, else the quoted RFC 3339 seconds.
    pub fn write_json(&self, out: &mut Vec<u8>) {
        if self.is_zero() {
            out.extend_from_slice(b"null");
        } else {
            out.push(b'"');
            self.write_rfc3339(out);
            out.push(b'"');
        }
    }

    /// `metav1.Time.UnmarshalJSON(raw)`: `null` is the zero time; otherwise a
    /// JSON string parsed by `time.Parse(time.RFC3339, s)`.
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        if raw == b"null" {
            *self = Self::ZERO;
            return Ok(());
        }
        *self = Self::parse_bytes(&json::str_token(raw)?)?;
        Ok(())
    }

    /// Size of the protobuf body (`Timestamp{seconds, nanos: 0}`, empty when zero).
    #[must_use]
    pub fn proto_len(&self) -> usize {
        if self.is_zero() {
            0
        } else {
            3 + pb::varint_i64_len(self.secs)
        }
    }

    /// `metav1.Time.Marshal`: empty when zero, else `{seconds, nanos: 0}`.
    pub fn write_proto(&self, out: &mut Vec<u8>) {
        if !self.is_zero() {
            out.push(0x08);
            pb::put_varint_i64(out, self.secs);
            out.extend_from_slice(&[0x10, 0x00]);
        }
    }

    /// `metav1.Time.Unmarshal`: an empty body is the zero time; otherwise
    /// `time.Unix(seconds, 0)` (upstream discards `nanos`).
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        if body.is_empty() {
            *self = Self::ZERO;
            return Ok(());
        }
        let (secs, _) = read_timestamp(body)?;
        *self = Self::from_unix_seconds(secs);
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn bad_time(s: &[u8]) -> Error {
    err(
        ErrorKind::Time,
        format!(
            "parsing time {:?} as \"2006-01-02T15:04:05Z07:00\": cannot parse",
            String::from_utf8_lossy(s)
        ),
    )
}

impl fmt::Debug for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Time({self})")
    }
}

impl fmt::Display for Time {
    /// RFC 3339 with nanoseconds when non-zero (diagnostics only; the wire
    /// format is [`Time::write_json`]).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut b = Vec::with_capacity(32);
        format_rfc3339(self.secs, None, &mut b);
        if self.nanos != 0 {
            b.pop();
            b.extend_from_slice(format!(".{:09}Z", self.nanos).as_bytes());
        }
        f.write_str(&String::from_utf8_lossy(&b))
    }
}

impl From<SystemTime> for Time {
    fn from(t: SystemTime) -> Self {
        Self::from_system_time(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-332: Go's wrapping `time.Second * time.Duration(n)` and `Time.Add`.
    #[test]
    fn go_duration_wraps_and_add_saturates() {
        assert_eq!(Time::go_duration_secs(5), 5_000_000_000);
        assert_eq!(Time::go_duration_secs(i64::MAX), -1_000_000_000);
        assert_eq!(Time::go_duration_secs(-i64::MAX), 1_000_000_000);
        assert_eq!(Time::go_duration_secs(i64::MIN), 0);
        assert_eq!(
            Time::go_duration_secs(9_223_372_037),
            -9_223_372_036_709_551_616
        );
        let t = Time::from_unix_seconds(1_800_000_000);
        assert_eq!(
            t.add_go_duration(Time::go_duration_secs(i64::MAX)),
            Time::from_unix_seconds(1_799_999_999)
        );
        assert_eq!(
            t.add_go_duration(-1),
            Time::from_unix(1_799_999_999, 999_999_999)
        );
        assert_eq!(
            t.add_go_duration(i64::MAX).unix_seconds(),
            1_800_000_000 + 9_223_372_036
        );
        assert_eq!(
            Time::from_unix_seconds(i64::MAX).add_go_duration(i64::MAX),
            Time::from_unix(i64::MAX, 999_999_999)
        );
        assert_eq!(
            Time::from_unix_seconds(i64::MIN).add_go_duration(i64::MIN),
            Time::from_unix_seconds(i64::MIN)
        );
        assert_eq!(
            Time::from_unix_seconds(i64::MIN)
                .add_go_duration(i64::MAX)
                .unix_seconds(),
            i64::MIN + 9_223_372_036
        );
    }

    fn fmt(t: Time) -> String {
        let mut v = Vec::new();
        t.write_rfc3339(&mut v);
        String::from_utf8(v).unwrap()
    }

    fn p(s: &str) -> Option<Time> {
        Time::parse(s).ok()
    }

    /// Go's `time.Parse` accepts `,` as the fractional separator (and, via its generic
    /// fallback, 1-digit hours and offsets up to `24:00` / `xx:60`). Expected instants
    /// were printed by Go 1.27 `time.Parse(time.RFC3339, s)`.
    #[test]
    fn go_parse_fallback_grammar() {
        let jan1 = 1_704_067_200;
        assert_eq!(
            p("2024-01-01T00:00:00,5Z"),
            Some(Time::from_unix(jan1, 500_000_000))
        );
        assert_eq!(
            p("2024-01-01T00:00:00,123456789123+01:00"),
            Some(Time::from_unix(jan1 - 3600, 123_456_789))
        );
        assert_eq!(
            p("2024-01-01T1:00:00Z"),
            Some(Time::from_unix_seconds(jan1 + 3600))
        );
        assert_eq!(
            p("2024-01-01T00:00:00+24:00"),
            Some(Time::from_unix_seconds(jan1 - 86_400))
        );
        assert_eq!(
            p("2024-01-01T00:00:00+01:60"),
            Some(Time::from_unix_seconds(jan1 - 7200))
        );
    }

    #[test]
    fn roundtrip_known_instants() {
        assert_eq!(fmt(Time::from_unix_seconds(0)), "1970-01-01T00:00:00Z");
        assert_eq!(fmt(Time::ZERO), "0001-01-01T00:00:00Z");
        assert_eq!(
            fmt(Time::from_unix_seconds(1_709_251_199)),
            "2024-02-29T23:59:59Z"
        );
        assert_eq!(fmt(Time::from_unix_seconds(-1)), "1969-12-31T23:59:59Z");
        assert_eq!(p("0001-01-01T00:00:00Z"), Some(Time::ZERO));
        assert_eq!(
            p("2024-03-01T05:29:59+05:30"),
            Some(Time::from_unix_seconds(1_709_251_199))
        );
        assert_eq!(
            p("1970-01-01T00:00:00.123456789123Z"),
            Some(Time::from_unix(0, 123_456_789))
        );
        for bad in [
            "2023-02-29T00:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00,Z",
            "2024-01-01T00:00:00.5,5Z",
            "2024-01-01T00:00:00+0100",
            "2024-01-01T00:00:00+25:00",
            "2024-01-01T24:00:00Z",
            "2024-01-01t00:00:00Z",
            "2024-01-01T00:00:00z",
        ] {
            assert_eq!(p(bad), None, "{bad}");
        }
        for secs in [
            -62_135_596_800i64,
            -86_401,
            0,
            951_782_400,
            4_102_444_800,
            253_402_300_799,
        ] {
            let t = Time::from_unix_seconds(secs);
            assert_eq!(p(&fmt(t)), Some(t), "{secs}");
        }
    }

    #[test]
    fn wire_codecs() {
        let mut t = Time::default();
        assert!(t.is_zero());
        let mut out = Vec::new();
        t.write_json(&mut out);
        assert_eq!(out, b"null");
        t.read_json(br#""2024-01-01T00:00:00.5Z""#).unwrap();
        assert_eq!((t.unix_seconds(), t.nanos()), (1_704_067_200, 500_000_000));
        out.clear();
        t.write_json(&mut out);
        assert_eq!(out, br#""2024-01-01T00:00:00Z""#);
        t.read_json(br#""2024-01-01T00:00:00Z""#).unwrap();
        assert_eq!(t, Time::from_unix_seconds(1_704_067_200));
        assert!(t.read_json(b"1").is_err());
        let mut pbb = Vec::new();
        t.write_proto(&mut pbb);
        assert_eq!(pbb.len(), t.proto_len());
        let mut back = Time::ZERO;
        back.read_proto(&pbb).unwrap();
        assert_eq!(back, t);
        back.read_proto(&[]).unwrap();
        assert!(back.is_zero());
        // Nanos on the protobuf wire are discarded.
        back.read_proto(&[0x08, 0x00, 0x10, 0x05]).unwrap();
        assert_eq!(back, Time::from_unix_seconds(0));
        t.read_json(b"null").unwrap();
        assert!(t.is_zero());
    }

    #[test]
    fn system_time_roundtrip() {
        let t = Time::from_unix(-5, 250);
        assert_eq!(Time::from_system_time(t.to_system_time().unwrap()), t);
        assert_eq!((t.unix_seconds(), t.nanos()), (-5, 250));
        assert_eq!(Time::from_unix(1, -1), Time::from_unix(0, 999_999_999));
    }

    /// `seconds` varint whose terminal 10th byte overflows 64 bits (`> 1`)
    /// is rejected rather than silently truncated.
    #[test]
    fn rejects_overflowing_tenth_varint_byte() {
        // field 1 (seconds), varint: nine 0xff continuation bytes + a 10th byte.
        let body = |last: u8| {
            let mut b = vec![0x08];
            b.extend_from_slice(&[0xff; 9]);
            b.push(last);
            b
        };
        let mut t = Time::default();
        assert!(t.read_proto(&body(0x02)).is_err());
        assert!(t.read_proto(&body(0x7f)).is_err());
        // Bit 63 alone is fine: -1 seconds.
        let mut t = Time::default();
        t.read_proto(&body(0x01)).unwrap();
        assert_eq!(t.unix_seconds(), -1);
    }
}
