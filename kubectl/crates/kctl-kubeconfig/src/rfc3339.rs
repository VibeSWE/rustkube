//! Zero-dependency RFC 3339 timestamp parsing for exec credential expiration checks.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{KubeconfigError, KubeconfigErrorKind, err_cold};

fn invalid_expiration(detail: &str) -> KubeconfigError {
    err_cold(KubeconfigErrorKind::InvalidExpiration, detail)
}

fn slice(input: &str, start: usize, end: usize) -> Result<&str, KubeconfigError> {
    input
        .get(start..end)
        .ok_or_else(|| invalid_expiration("malformed RFC 3339 timestamp"))
}

fn expect_byte(bytes: &[u8], index: usize, expected: u8) -> Result<(), KubeconfigError> {
    if bytes.get(index).copied() == Some(expected) {
        Ok(())
    } else {
        Err(invalid_expiration("malformed RFC 3339 timestamp separator"))
    }
}

fn parse_digits(input: &str, start: usize, end: usize) -> Result<u32, KubeconfigError> {
    let text = slice(input, start, end)?;
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(invalid_expiration(
            "RFC 3339 timestamp field is not numeric",
        ));
    }
    text.parse::<u32>()
        .map_err(|_err| invalid_expiration("RFC 3339 timestamp field is out of range"))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)`) into [`SystemTime`].
///
/// # Errors
/// Returns [`KubeconfigErrorKind::InvalidExpiration`] for malformed or out-of-range timestamps.
pub fn parse_rfc3339(input: &str) -> Result<SystemTime, KubeconfigError> {
    let bytes = input.as_bytes();
    if bytes.len() < 20 {
        return Err(invalid_expiration("RFC 3339 timestamp is too short"));
    }
    let year = parse_digits(input, 0, 4)?;
    expect_byte(bytes, 4, b'-')?;
    let month = parse_digits(input, 5, 7)?;
    expect_byte(bytes, 7, b'-')?;
    let day = parse_digits(input, 8, 10)?;
    match bytes.get(10).copied() {
        Some(b'T' | b't' | b' ') => {}
        _ => {
            return Err(invalid_expiration(
                "RFC 3339 timestamp must contain a time separator",
            ));
        }
    }
    let hour = parse_digits(input, 11, 13)?;
    expect_byte(bytes, 13, b':')?;
    let minute = parse_digits(input, 14, 16)?;
    expect_byte(bytes, 16, b':')?;
    let second = parse_digits(input, 17, 19)?;
    if !(1..=12).contains(&month) {
        return Err(invalid_expiration("RFC 3339 month is out of range"));
    }
    let year_i64 = i64::from(year);
    let max_day = days_in_month(year_i64, month);
    if day == 0 || day > max_day {
        return Err(invalid_expiration("RFC 3339 day is out of range"));
    }
    if hour > 23 || minute > 59 || second > 60 {
        return Err(invalid_expiration("RFC 3339 time is out of range"));
    }

    let mut pos = 19usize;
    let mut nanos: u32 = 0;
    if bytes.get(pos).copied() == Some(b'.') {
        pos += 1;
        let frac_start = pos;
        while let Some(byte) = bytes.get(pos).copied() {
            if byte.is_ascii_digit() {
                pos += 1;
            } else {
                break;
            }
        }
        if pos == frac_start {
            return Err(invalid_expiration("RFC 3339 fractional seconds are empty"));
        }
        let digits = slice(input, frac_start, pos)?;
        let mut scale: u32 = 100_000_000;
        for byte in digits.bytes().take(9) {
            nanos = nanos.saturating_add(u32::from(byte.saturating_sub(b'0')) * scale);
            scale /= 10;
        }
    }

    let timezone = slice(input, pos, bytes.len())?;
    let offset_seconds: i64 = if timezone.len() == 1
        && matches!(timezone.as_bytes().first().copied(), Some(b'Z' | b'z'))
    {
        0
    } else if timezone.len() == 6 {
        let sign = match timezone.as_bytes().first().copied() {
            Some(b'+') => 1i64,
            Some(b'-') => -1i64,
            _ => {
                return Err(invalid_expiration(
                    "RFC 3339 timezone offset must start with `+` or `-`",
                ));
            }
        };
        expect_byte(timezone.as_bytes(), 3, b':')?;
        let offset_hour = parse_digits(timezone, 1, 3)?;
        let offset_minute = parse_digits(timezone, 4, 6)?;
        if offset_hour > 23 || offset_minute > 59 {
            return Err(invalid_expiration(
                "RFC 3339 timezone offset is out of range",
            ));
        }
        sign * (i64::from(offset_hour) * 3600 + i64::from(offset_minute) * 60)
    } else {
        return Err(invalid_expiration("RFC 3339 timezone is malformed"));
    };

    let days = days_from_civil(year_i64, i64::from(month), i64::from(day));
    let total_seconds =
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
            - offset_seconds;
    let total_nanos = i128::from(total_seconds) * 1_000_000_000 + i128::from(nanos);
    let epoch = UNIX_EPOCH;
    if total_nanos >= 0 {
        let abs = total_nanos.unsigned_abs();
        let secs = u64::try_from(abs / 1_000_000_000)
            .map_err(|_err| invalid_expiration("RFC 3339 timestamp overflows SystemTime"))?;
        let subsec = u32::try_from(abs % 1_000_000_000)
            .map_err(|_err| invalid_expiration("RFC 3339 timestamp overflows SystemTime"))?;
        epoch
            .checked_add(Duration::new(secs, subsec))
            .ok_or_else(|| invalid_expiration("RFC 3339 timestamp overflows SystemTime"))
    } else {
        let abs = total_nanos.unsigned_abs();
        let secs = u64::try_from(abs / 1_000_000_000)
            .map_err(|_err| invalid_expiration("RFC 3339 timestamp overflows SystemTime"))?;
        let subsec = u32::try_from(abs % 1_000_000_000)
            .map_err(|_err| invalid_expiration("RFC 3339 timestamp overflows SystemTime"))?;
        epoch
            .checked_sub(Duration::new(secs, subsec))
            .ok_or_else(|| invalid_expiration("RFC 3339 timestamp overflows SystemTime"))
    }
}
