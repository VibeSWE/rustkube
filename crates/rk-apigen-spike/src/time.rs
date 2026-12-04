//! `metav1.Time` RFC 3339 formatting/parsing with Go `time` semantics, no allocation.

use crate::model::Time;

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
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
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
    out.push(b'0' + (v / 10) as u8);
    out.push(b'0' + (v % 10) as u8);
}

/// Appends `t.UTC().Format(time.RFC3339)` (seconds precision, `Z` suffix).
pub fn format_rfc3339(t: &Time, out: &mut Vec<u8>) {
    let days = t.secs.div_euclid(86_400);
    let sod = t.secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    // Go's stdLongYear: '-' for negative years, then at least 4 digits.
    if y < 0 {
        out.push(b'-');
    }
    let ya = y.unsigned_abs();
    if ya < 1000 {
        out.extend(std::iter::repeat_n(
            b'0',
            if ya < 10 {
                3
            } else if ya < 100 {
                2
            } else {
                1
            },
        ));
    }
    let mut buf = [0u8; 20];
    out.extend_from_slice(crate::json::itoa_u64(ya, &mut buf));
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

/// `time.Parse(time.RFC3339, s)`.
///
/// Go tries the strict `parseRFC3339` fast path first and falls back to the generic layout
/// parser, so the accepted language is the generic one for layout
/// `2006-01-02T15:04:05Z07:00`:
///
/// * 4-digit year, 2-digit month (1-12) and day (valid for the month), `T`;
/// * a **1- or 2-digit** hour (0-23), 2-digit minute and second (0-59);
/// * an optional fraction introduced by `.` **or `,`** with at least one digit (digits after
///   the 9th are truncated);
/// * `Z`, or `±hh:mm` with offset hour 0-24 and minute 0-60 (Go's range test uses `>`).
pub fn parse_rfc3339(s: &[u8]) -> Option<Time> {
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
    if day < 1 || day > days_in(month, year) {
        return None;
    }
    let mut nanos = 0i32;
    if p.len() >= 2 && (p[0] == b'.' || p[0] == b',') && p[1].is_ascii_digit() {
        let n = 1 + p[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        let mut scale = 100_000_000i32;
        for &c in p[1..n].iter().take(9) {
            nanos += i32::from(c - b'0') * scale;
            scale /= 10;
        }
        p = &p[n..];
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
    Some(Time { secs, nanos })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt(t: Time) -> String {
        let mut v = Vec::new();
        format_rfc3339(&t, &mut v);
        String::from_utf8(v).unwrap()
    }

    /// Regression (finding 9): Go's `time.Parse` accepts `,` as the fractional separator
    /// (and, via its generic fallback, 1-digit hours and offsets up to `24:00` / `xx:60`).
    /// Expected instants were printed by Go 1.27 `time.Parse(time.RFC3339, s)`.
    #[test]
    fn go_parse_fallback_grammar() {
        let t = |s: &str| parse_rfc3339(s.as_bytes());
        let jan1 = 1_704_067_200;
        assert_eq!(
            t("2024-01-01T00:00:00,5Z"),
            Some(Time {
                secs: jan1,
                nanos: 500_000_000
            })
        );
        assert_eq!(
            t("2024-01-01T00:00:00,123456789123+01:00"),
            Some(Time {
                secs: jan1 - 3600,
                nanos: 123_456_789
            })
        );
        assert_eq!(
            t("2024-01-01T1:00:00Z"),
            Some(Time {
                secs: jan1 + 3600,
                nanos: 0
            })
        );
        assert_eq!(
            t("2024-01-01T00:00:00+24:00"),
            Some(Time {
                secs: jan1 - 86_400,
                nanos: 0
            })
        );
        assert_eq!(
            t("2024-01-01T00:00:00+01:60"),
            Some(Time {
                secs: jan1 - 7200,
                nanos: 0
            })
        );
    }

    #[test]
    fn roundtrip_known_instants() {
        assert_eq!(fmt(Time { secs: 0, nanos: 0 }), "1970-01-01T00:00:00Z");
        assert_eq!(fmt(Time::ZERO), "0001-01-01T00:00:00Z");
        assert_eq!(
            fmt(Time {
                secs: 1_709_251_199,
                nanos: 0
            }),
            "2024-02-29T23:59:59Z"
        );
        assert_eq!(fmt(Time { secs: -1, nanos: 0 }), "1969-12-31T23:59:59Z");
        assert_eq!(parse_rfc3339(b"0001-01-01T00:00:00Z"), Some(Time::ZERO));
        assert_eq!(
            parse_rfc3339(b"2024-03-01T05:29:59+05:30"),
            Some(Time {
                secs: 1_709_251_199,
                nanos: 0
            })
        );
        assert_eq!(
            parse_rfc3339(b"1970-01-01T00:00:00.123456789123Z"),
            Some(Time {
                secs: 0,
                nanos: 123_456_789
            })
        );
        assert_eq!(parse_rfc3339(b"2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01T00:00:00"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01T00:00:00.Z"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01T00:00:00,Z"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01T00:00:00.5,5Z"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01T00:00:00+0100"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01T00:00:00+25:00"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01T24:00:00Z"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01t00:00:00Z"), None);
        assert_eq!(parse_rfc3339(b"2024-01-01T00:00:00z"), None);
        for secs in [
            -62_135_596_800i64,
            -86_401,
            0,
            951_782_400,
            4_102_444_800,
            253_402_300_799,
        ] {
            let t = Time { secs, nanos: 0 };
            assert_eq!(parse_rfc3339(fmt(t).as_bytes()), Some(t), "{secs}");
        }
    }
}
