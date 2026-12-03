//! `metav1.Time` RFC 3339 formatting/parsing with Go `time` semantics, no allocation.

use crate::model::Time;

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp as i64 + 2) / 5 + d as i64 - 1;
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

fn num(s: &[u8], lo: u32, hi: u32) -> Option<u32> {
    let mut v = 0u32;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    (lo..=hi).contains(&v).then_some(v)
}

/// `time.Parse(time.RFC3339, s)` (Go's fast path: `YYYY-MM-DDTHH:MM:SS[.frac](Z|±hh:mm)`,
/// fractional digits beyond 9 truncated).
pub fn parse_rfc3339(s: &[u8]) -> Option<Time> {
    if s.len() < 20
        || s[4] != b'-'
        || s[7] != b'-'
        || s[10] != b'T'
        || s[13] != b':'
        || s[16] != b':'
    {
        return None;
    }
    let year = num(&s[0..4], 0, 9999)? as i64;
    let month = num(&s[5..7], 1, 12)?;
    let day = num(&s[8..10], 1, days_in(month, year))?;
    let hour = num(&s[11..13], 0, 23)? as i64;
    let min = num(&s[14..16], 0, 59)? as i64;
    let sec = num(&s[17..19], 0, 59)? as i64;
    let mut rest = &s[19..];
    let mut nanos = 0i32;
    if rest.len() >= 2 && rest[0] == b'.' && rest[1].is_ascii_digit() {
        let mut n = 1;
        while n < rest.len() && rest[n].is_ascii_digit() {
            n += 1;
        }
        let digits = &rest[1..n];
        let mut scale = 100_000_000i32;
        for &c in digits.iter().take(9) {
            nanos += (c - b'0') as i32 * scale;
            scale /= 10;
        }
        rest = &rest[n..];
    }
    let mut secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
    if rest != b"Z" {
        if rest.len() != 6 || rest[3] != b':' || !(rest[0] == b'+' || rest[0] == b'-') {
            return None;
        }
        let off = (num(&rest[1..3], 0, 23)? as i64 * 60 + num(&rest[4..6], 0, 59)? as i64) * 60;
        secs -= if rest[0] == b'-' { -off } else { off };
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
