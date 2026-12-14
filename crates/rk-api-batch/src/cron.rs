//! Cron schedules for `CronJob.spec.schedule`: a port of the
//! `github.com/robfig/cron/v3` standard parser (`cron.ParseStandard`) and
//! `SpecSchedule.Next` / `ConstantDelaySchedule.Next` that Kubernetes v1.37.3
//! vendors (`pkg/util/parsers.ParseCronScheduleWithPanicRecovery`).
//!
//! * Five fields (`minute hour day-of-month month day-of-week`), `*` / `?`,
//!   ranges, lists, steps, month / weekday names, the `@yearly` ..
//!   `@hourly` descriptors and `@every <duration>`.
//! * An optional `TZ=<zone> ` / `CRON_TZ=<zone> ` prefix; without one the
//!   schedule runs in the caller's local zone ([`Location::local`] for the
//!   controller, as Go's `time.Local`).
//! * [`Schedule::next`] reproduces Go's wall-clock arithmetic (`time.Date`
//!   normalisation and its choice of offset around DST gaps and overlaps),
//!   including the "no activation within five years" zero result
//!   (`None`).
//!
//! Error strings are upstream's: they surface verbatim in
//! `spec.schedule` validation failures and in `UnparseableSchedule` events.

use crate::tz::{Location, civil_from_days, days_from_civil};

/// Set on a field parsed from `*` or `?` (robfig `starBit`).
const STAR_BIT: u64 = 1 << 63;

const SECS_PER_DAY: i64 = 86_400;
/// `0001-01-01T00:00:00Z`: the first second RFC 3339 / `time.Parse` reads.
const RFC3339_MIN_SECS: i64 = -62_135_596_800;
/// `10000-01-01T00:00:00Z`: one past the last second RFC 3339 can carry.
const RFC3339_MAX_SECS: i64 = 253_402_300_800;

/// A field's inclusive bounds and optional value names.
#[derive(Clone, Copy)]
struct Bounds {
    min: u32,
    max: u32,
    names: &'static [(&'static str, u32)],
}

const SECONDS: Bounds = Bounds {
    min: 0,
    max: 59,
    names: &[],
};
const MINUTES: Bounds = SECONDS;
const HOURS: Bounds = Bounds {
    min: 0,
    max: 23,
    names: &[],
};
const DOM: Bounds = Bounds {
    min: 1,
    max: 31,
    names: &[],
};
const MONTHS: Bounds = Bounds {
    min: 1,
    max: 12,
    names: &[
        ("jan", 1),
        ("feb", 2),
        ("mar", 3),
        ("apr", 4),
        ("may", 5),
        ("jun", 6),
        ("jul", 7),
        ("aug", 8),
        ("sep", 9),
        ("oct", 10),
        ("nov", 11),
        ("dec", 12),
    ],
};
const DOW: Bounds = Bounds {
    min: 0,
    max: 6,
    names: &[
        ("sun", 0),
        ("mon", 1),
        ("tue", 2),
        ("wed", 3),
        ("thu", 4),
        ("fri", 5),
        ("sat", 6),
    ],
};

/// A field-based schedule (robfig `SpecSchedule`): one bit per allowed value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecSchedule {
    second: u64,
    minute: u64,
    hour: u64,
    dom: u64,
    month: u64,
    dow: u64,
    /// `None` is Go's `time.Local`: the zone of the time passed to `next`.
    location: Option<Location>,
}

/// A parsed schedule (robfig `cron.Schedule`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Schedule {
    /// Field-based schedule.
    Spec(SpecSchedule),
    /// `@every <duration>`: a constant delay in whole seconds (at least 1).
    Every(i64),
}

#[cold]
#[inline(never)]
fn err(msg: String) -> String {
    msg
}

/// Go `strconv.Atoi` + `mustParseInt`.
fn must_parse_int(expr: &str) -> Result<u32, String> {
    let num: i64 = expr.parse().map_err(|_e: core::num::ParseIntError| {
        let why = if expr.is_empty()
            || !expr
                .trim_start_matches(['+', '-'])
                .bytes()
                .all(|b| b.is_ascii_digit())
            || expr.trim_start_matches(['+', '-']).is_empty()
        {
            "invalid syntax"
        } else {
            "value out of range"
        };
        err(format!(
            "failed to parse int from {expr}: strconv.Atoi: parsing {expr:?}: {why}"
        ))
    })?;
    if num < 0 {
        return Err(err(format!("negative number ({num}) not allowed: {expr}")));
    }
    u32::try_from(num).map_err(|_e: core::num::TryFromIntError| {
        err(format!(
            "failed to parse int from {expr}: strconv.Atoi: parsing {expr:?}: value out of range"
        ))
    })
}

fn parse_int_or_name(expr: &str, names: &[(&str, u32)]) -> Result<u32, String> {
    let lower = expr.to_lowercase();
    if let Some((_, v)) = names.iter().find(|(n, _)| *n == lower) {
        return Ok(*v);
    }
    must_parse_int(expr)
}

/// robfig `getBits`: bits `min..=max` stepping by `step`.
fn get_bits(min: u32, max: u32, step: u32) -> u64 {
    let mut bits = 0u64;
    let mut i = min;
    while i <= max && i < 64 {
        bits |= 1u64 << i;
        let Some(next) = i.checked_add(step) else {
            break;
        };
        i = next;
    }
    bits
}

fn all(r: Bounds) -> u64 {
    get_bits(r.min, r.max, 1) | STAR_BIT
}

/// robfig `getRange`: `number | number "-" number [ "/" number ]`.
fn get_range(expr: &str, r: Bounds) -> Result<u64, String> {
    let range_and_step: Vec<&str> = expr.split('/').collect();
    let low_and_high: Vec<&str> = range_and_step
        .first()
        .copied()
        .unwrap_or("")
        .split('-')
        .collect();
    let single_digit = low_and_high.len() == 1;
    let first = low_and_high.first().copied().unwrap_or("");
    let (start, mut end, mut extra) = if first == "*" || first == "?" {
        (r.min, r.max, STAR_BIT)
    } else {
        let start = parse_int_or_name(first, r.names)?;
        let end = match low_and_high.as_slice() {
            [_] => start,
            [_, high] => parse_int_or_name(high, r.names)?,
            _ => return Err(err(format!("too many hyphens: {expr}"))),
        };
        (start, end, 0)
    };
    let step = match range_and_step.as_slice() {
        [_] => 1,
        [_, step] => {
            let step = must_parse_int(step)?;
            // Special handling: "N/step" means "N-max/step".
            if single_digit {
                end = r.max;
            }
            if step > 1 {
                extra = 0;
            }
            step
        }
        _ => return Err(err(format!("too many slashes: {expr}"))),
    };
    if start < r.min {
        return Err(err(format!(
            "beginning of range ({start}) below minimum ({}): {expr}",
            r.min
        )));
    }
    if end > r.max {
        return Err(err(format!(
            "end of range ({end}) above maximum ({}): {expr}",
            r.max
        )));
    }
    if start > end {
        return Err(err(format!(
            "beginning of range ({start}) beyond end of range ({end}): {expr}"
        )));
    }
    if step == 0 {
        return Err(err(format!(
            "step of range should be a positive number: {expr}"
        )));
    }
    Ok(get_bits(start, end, step) | extra)
}

/// robfig `getField`: a comma-separated list of ranges.
fn get_field(field: &str, r: Bounds) -> Result<u64, String> {
    let mut bits = 0u64;
    for expr in field.split(',').filter(|s| !s.is_empty()) {
        bits |= get_range(expr, r)?;
    }
    Ok(bits)
}

/// Go `time.ParseDuration` in nanoseconds.
fn parse_duration(orig: &str) -> Result<i128, String> {
    let invalid = || err(format!("time: invalid duration {orig:?}"));
    let mut s = orig;
    let neg = if let Some(rest) = s.strip_prefix('-') {
        s = rest;
        true
    } else {
        s = s.strip_prefix('+').unwrap_or(s);
        false
    };
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid());
    }
    let mut total: i128 = 0;
    while !s.is_empty() {
        let int_len = s.bytes().take_while(u8::is_ascii_digit).count();
        let (int_part, rest) = s.split_at_checked(int_len).ok_or_else(invalid)?;
        let (frac_part, rest) = match rest.strip_prefix('.') {
            Some(r) => {
                let n = r.bytes().take_while(u8::is_ascii_digit).count();
                r.split_at_checked(n).ok_or_else(invalid)?
            }
            None => ("", rest),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(invalid());
        }
        let unit_len = rest
            .bytes()
            .take_while(|b| *b != b'.' && !b.is_ascii_digit())
            .count();
        let (unit, rest) = rest.split_at_checked(unit_len).ok_or_else(invalid)?;
        if unit.is_empty() {
            return Err(err(format!("time: missing unit in duration {orig:?}")));
        }
        let scale: i128 = match unit {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => {
                return Err(err(format!(
                    "time: unknown unit {unit:?} in duration {orig:?}"
                )));
            }
        };
        let int: i128 = if int_part.is_empty() {
            0
        } else {
            int_part
                .parse()
                .map_err(|_e: core::num::ParseIntError| invalid())?
        };
        // F-332 (R4-6): Go's `leadingInt` rejects an integer part above
        // `1<<63` and every step is overflow-checked (`time/format.go`
        // `ParseDuration`); an unchecked fraction add used to wrap a huge
        // value into a small positive one (`Every(1)`) in release builds.
        if int > i128::from(i64::MAX) {
            return Err(invalid());
        }
        let mut v = int.checked_mul(scale).ok_or_else(invalid)?;
        let mut frac_scale = scale;
        for d in frac_part.bytes() {
            frac_scale /= 10;
            v = v
                .checked_add(i128::from(d - b'0') * frac_scale)
                .ok_or_else(invalid)?;
        }
        if v > i128::from(i64::MAX) {
            return Err(invalid());
        }
        total = total.checked_add(v).ok_or_else(invalid)?;
        if total > i128::from(i64::MAX) {
            return Err(invalid());
        }
        s = rest;
    }
    Ok(if neg { -total } else { total })
}

/// robfig `parseDescriptor`.
#[allow(clippy::needless_pass_by_value)]
fn parse_descriptor(descriptor: &str, location: Option<Location>) -> Result<Schedule, String> {
    let one = |r: Bounds| 1u64 << r.min;
    let spec = |hour: u64, dom: u64, month: u64, dow: u64| {
        Ok(Schedule::Spec(SpecSchedule {
            second: one(SECONDS),
            minute: one(MINUTES),
            hour,
            dom,
            month,
            dow,
            location: location.clone(),
        }))
    };
    match descriptor {
        "@yearly" | "@annually" => return spec(one(HOURS), one(DOM), one(MONTHS), all(DOW)),
        "@monthly" => return spec(one(HOURS), one(DOM), all(MONTHS), all(DOW)),
        "@weekly" => return spec(one(HOURS), all(DOM), all(MONTHS), one(DOW)),
        "@daily" | "@midnight" => return spec(one(HOURS), all(DOM), all(MONTHS), all(DOW)),
        "@hourly" => return spec(all(HOURS), all(DOM), all(MONTHS), all(DOW)),
        _ => {}
    }
    if let Some(d) = descriptor.strip_prefix("@every ") {
        let nanos = parse_duration(d)
            .map_err(|e| err(format!("failed to parse duration {descriptor}: {e}")))?;
        // robfig `Every`: at least one second, truncated to whole seconds.
        let secs = i64::try_from(nanos / 1_000_000_000).unwrap_or(i64::MAX);
        return Ok(Schedule::Every(secs.max(1)));
    }
    Err(err(format!("unrecognized descriptor: {descriptor}")))
}

/// `cron.ParseStandard` under `ParseCronScheduleWithPanicRecovery`.
///
/// # Errors
/// The upstream error string (a Go panic in the vendored parser is reported
/// as `invalid schedule format: ...`, exactly like the recovery wrapper).
pub fn parse_standard(spec: &str) -> Result<Schedule, String> {
    if spec.is_empty() {
        return Err(err("empty spec string".to_owned()));
    }
    let mut spec = spec;
    let mut location = None;
    if spec.starts_with("TZ=") || spec.starts_with("CRON_TZ=") {
        let eq = spec.find('=').unwrap_or(0);
        // Go slices `spec[eq+1 : i]` with `i == -1` when there is no space
        // and panics; the recovery wrapper turns that into this error.
        let Some(i) = spec.find(' ') else {
            return Err(err(format!(
                "invalid schedule format: runtime error: slice bounds out of range [{}:-1]",
                eq + 1
            )));
        };
        let name = spec.get(eq + 1..i).unwrap_or("");
        location = Some(
            Location::load(name).map_err(|e| err(format!("provided bad location {name}: {e}")))?,
        );
        spec = spec.get(i..).unwrap_or("").trim();
    }
    if spec.starts_with('@') {
        return parse_descriptor(spec, location);
    }
    let fields: Vec<&str> = spec.split_whitespace().collect();
    let [minute, hour, dom, month, dow] = fields.as_slice() else {
        return Err(err(format!(
            "expected exactly 5 fields, found {}: [{}]",
            fields.len(),
            fields.join(" ")
        )));
    };
    Ok(Schedule::Spec(SpecSchedule {
        second: get_field("0", SECONDS)?,
        minute: get_field(minute, MINUTES)?,
        hour: get_field(hour, HOURS)?,
        dom: get_field(dom, DOM)?,
        month: get_field(month, MONTHS)?,
        dow: get_field(dow, DOW)?,
        location,
    }))
}

/// Wall-clock fields of an instant in some zone.
#[derive(Clone, Copy, Debug)]
struct Civil {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    /// `0` = Sunday.
    weekday: i64,
}

fn civil(loc: &Location, unix: i64) -> Civil {
    let local = unix + i64::from(loc.offset_at(unix));
    let days = local.div_euclid(SECS_PER_DAY);
    let rem = local.rem_euclid(SECS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    Civil {
        year,
        month,
        day,
        hour: rem / 3600,
        minute: rem % 3600 / 60,
        second: rem % 60,
        weekday: (days + 4).rem_euclid(7),
    }
}

/// Go `time.Date(year, month, day, hour, min, sec, 0, loc)`: out-of-range
/// values normalise, and around a zone transition the offset is the one Go
/// picks (the zone in force at the wall-clock reading taken as UTC, re-read
/// at the resulting instant when that falls outside the zone's period).
fn date(loc: &Location, year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64) -> i64 {
    let m0 = month - 1;
    let year = year + m0.div_euclid(12);
    let month = m0.rem_euclid(12) + 1;
    let wall =
        (days_from_civil(year, month, 1) + day - 1) * SECS_PER_DAY + hour * 3600 + min * 60 + sec;
    let offset = i64::from(loc.offset_at(wall));
    if offset == 0 {
        return wall;
    }
    wall - i64::from(loc.offset_at(wall - offset))
}

fn bit(bits: u64, value: i64) -> bool {
    u32::try_from(value).is_ok_and(|v| v < 64 && bits & (1u64 << v) != 0)
}

impl SpecSchedule {
    /// robfig `dayMatches`.
    fn day_matches(&self, t: &Civil) -> bool {
        let dom = bit(self.dom, t.day);
        let dow = bit(self.dow, t.weekday);
        if self.dom & STAR_BIT != 0 || self.dow & STAR_BIT != 0 {
            dom && dow
        } else {
            dom || dow
        }
    }

    /// robfig `SpecSchedule.Next`; `None` is Go's zero `time.Time` (no
    /// activation within five years).
    fn next(&self, secs: i64, local: &Location) -> Option<i64> {
        let loc = self.location.as_ref().unwrap_or(local);
        debug_assert!((RFC3339_MIN_SECS..RFC3339_MAX_SECS).contains(&secs));
        // Start at the earliest possible time (the upcoming second).
        let mut t = secs + 1;
        let mut added = false;
        let year_limit = civil(loc, t).year + 5;
        'wrap: loop {
            let mut c = civil(loc, t);
            if c.year > year_limit {
                return None;
            }
            while !bit(self.month, c.month) {
                if !added {
                    added = true;
                    t = date(loc, c.year, c.month, 1, 0, 0, 0);
                    c = civil(loc, t);
                }
                // `t.AddDate(0, 1, 0)`.
                t = date(loc, c.year, c.month + 1, c.day, c.hour, c.minute, c.second);
                c = civil(loc, t);
                if c.month == 1 {
                    continue 'wrap;
                }
            }
            while !self.day_matches(&c) {
                if !added {
                    added = true;
                    t = date(loc, c.year, c.month, c.day, 0, 0, 0);
                    c = civil(loc, t);
                }
                let (before, from) = (t, c);
                // `t.AddDate(0, 0, 1)`.
                t = date(loc, c.year, c.month, c.day + 1, c.hour, c.minute, c.second);
                c = civil(loc, t);
                // Midnight may not exist (or exist twice) on a DST day.
                if c.hour != 0 {
                    t += if c.hour > 12 {
                        (24 - c.hour) * 3600
                    } else {
                        -c.hour * 3600
                    };
                    c = civil(loc, t);
                }
                if t <= before {
                    // F-332-R7-5 (deliberate divergence from robfig): the
                    // whole next local date does not exist (Pacific/Apia
                    // skipped 2011-12-30), so Go's `AddDate` lands on the
                    // same instant again and robfig loops forever. Step to
                    // the first later date that exists instead.
                    t = (2..=7)
                        .map(|k| date(loc, from.year, from.month, from.day + k, 0, 0, 0))
                        .find(|&n| n > before)
                        .unwrap_or(before + SECS_PER_DAY);
                    c = civil(loc, t);
                }
                debug_assert!(t > before, "cron Next: the day step made no progress");
                // A skip can also cross a month end; re-check the month then.
                if c.day == 1 || c.month != from.month {
                    continue 'wrap;
                }
            }
            while !bit(self.hour, c.hour) {
                if !added {
                    added = true;
                    t = date(loc, c.year, c.month, c.day, c.hour, 0, 0);
                }
                t += 3600;
                c = civil(loc, t);
                if c.hour == 0 {
                    continue 'wrap;
                }
            }
            while !bit(self.minute, c.minute) {
                if !added {
                    added = true;
                    // `t.Truncate(time.Minute)` (absolute, not wall-clock).
                    t -= t.rem_euclid(60);
                }
                t += 60;
                c = civil(loc, t);
                if c.minute == 0 {
                    continue 'wrap;
                }
            }
            while !bit(self.second, c.second) {
                added = true;
                t += 1;
                c = civil(loc, t);
                if c.second == 0 {
                    continue 'wrap;
                }
            }
            return Some(t);
        }
    }
}

impl Schedule {
    /// The next activation strictly after the instant `secs` + `nanos`
    /// (Unix time), as whole Unix seconds. `local` is the zone of a schedule
    /// without a `TZ=` prefix. `None` is Go's zero `time.Time`: the
    /// schedule has no activation within five years (e.g. `0 0 31 2 *`).
    ///
    /// F-332: `secs` is a user-settable status / metadata time (any `i64`
    /// over protobuf). Outside years 0001..=9999 (what RFC 3339 JSON can
    /// carry) nothing is scheduled, for both variants, instead of
    /// overflowing the civil calendar math or the `@every` addition.
    #[must_use]
    pub fn next(&self, secs: i64, nanos: u32, local: &Location) -> Option<i64> {
        if !(RFC3339_MIN_SECS..RFC3339_MAX_SECS).contains(&secs) {
            return None;
        }
        match self {
            Self::Spec(s) => s.next(secs, local),
            // `t.Add(Delay - t.Nanosecond())`: the nanoseconds are dropped.
            Self::Every(delay) => {
                let _whole_second = nanos;
                secs.checked_add(*delay)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::cognitive_complexity)]
mod tests {
    use super::*;
    use crate::tz::Location;

    fn utc(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> i64 {
        days_from_civil(y, mo, d) * SECS_PER_DAY + h * 3600 + mi * 60 + s
    }

    /// F-332: a schedule base time outside years 0001..=9999 (any i64 over
    /// protobuf) schedules nothing instead of overflowing the calendar math.
    #[test]
    fn out_of_range_base_time_schedules_nothing() {
        let s = parse_standard("*/5 * * * *").unwrap();
        let utc = Location::utc();
        for secs in [
            i64::MAX,
            i64::MAX - 1,
            RFC3339_MAX_SECS,
            i64::MIN,
            RFC3339_MIN_SECS - 1,
        ] {
            assert_eq!(s.next(secs, 0, &utc), None, "{secs}");
        }
        assert!(s.next(RFC3339_MAX_SECS - 86_400 * 400, 0, &utc).is_some());
        // R3-2: `@every` goes through the same guard.
        let every = parse_standard("@every 1s").unwrap();
        for secs in [
            i64::MAX,
            i64::MAX - 1,
            RFC3339_MAX_SECS,
            i64::MIN,
            i64::MIN + 1,
            RFC3339_MIN_SECS - 1,
        ] {
            assert_eq!(every.next(secs, 0, &utc), None, "{secs}");
        }
        assert_eq!(
            every.next(RFC3339_MIN_SECS, 0, &utc),
            Some(RFC3339_MIN_SECS + 1)
        );
        assert_eq!(
            every.next(RFC3339_MAX_SECS - 1, 0, &utc),
            Some(RFC3339_MAX_SECS)
        );
        // R4-6: the duration parser's upper bound (Go `maxDuration`) and
        // the overflowing inputs that used to wrap to `Every(1)`.
        assert!(matches!(
            parse_standard("@every 9223372036.854775807s"),
            Ok(Schedule::Every(9_223_372_036))
        ));
        assert!(matches!(
            parse_standard("@every 2562047h47m16.854775807s"),
            Ok(Schedule::Every(9_223_372_036))
        ));
        for bad in [
            "@every 9223372036.854775808s",
            "@every 2562047h47m16.854775808s",
            "@every 9223372037s",
            "@every 170141183460469231731687303715.884105728s",
            "@every 170141183460469231731687303715.9999999999s",
            "@every 9223372036854775808ns",
            "@every 99999999999999999999999999999999999999999h",
        ] {
            assert!(parse_standard(bad).is_err(), "{bad}");
        }
        let longest = parse_standard("@every 2562047h").unwrap();
        assert_eq!(
            longest.next(RFC3339_MAX_SECS - 1, 0, &utc),
            Some(RFC3339_MAX_SECS - 1 + 2_562_047 * 3600)
        );
    }

    fn next(spec: &str, from: i64) -> Option<i64> {
        parse_standard(spec)
            .unwrap()
            .next(from, 0, &Location::utc())
    }

    /// robfig `spec_test.go` `TestNext` rows (UTC subset) plus the upstream
    /// CronJob schedules used in `utils_test.go`.
    #[test]
    fn next_matches_upstream_rows() {
        let mon = utc(2012, 7, 9, 14, 45, 0);
        // Simple cases.
        assert_eq!(next("0/15 * * * *", mon), Some(utc(2012, 7, 9, 15, 0, 0)));
        assert_eq!(
            next("0/15 * * * *", utc(2012, 7, 9, 14, 59, 0)),
            Some(utc(2012, 7, 9, 15, 0, 0))
        );
        assert_eq!(
            next("0/15 * * * *", utc(2012, 7, 9, 14, 59, 59)),
            Some(utc(2012, 7, 9, 15, 0, 0))
        );
        // Wrap around hours.
        assert_eq!(
            next("20-35/15 * * * *", utc(2012, 7, 9, 15, 45, 0)),
            Some(utc(2012, 7, 9, 16, 20, 0))
        );
        // Wrap around days.
        assert_eq!(
            next("*/15 * * * *", utc(2012, 7, 9, 23, 46, 0)),
            Some(utc(2012, 7, 10, 0, 0, 0))
        );
        assert_eq!(
            next("20-35/15 * * * *", utc(2012, 7, 9, 23, 45, 0)),
            Some(utc(2012, 7, 10, 0, 20, 0))
        );
        // Wrap around months.
        assert_eq!(
            next("0 0 9 Apr-Oct ?", utc(2012, 7, 9, 23, 35, 0)),
            Some(utc(2012, 8, 9, 0, 0, 0))
        );
        assert_eq!(
            next("0 0 */5 Apr,Aug,Oct Mon", utc(2012, 7, 9, 23, 35, 0)),
            Some(utc(2012, 8, 1, 0, 0, 0))
        );
        assert_eq!(
            next("0 0 */5 Oct Mon", utc(2012, 7, 9, 23, 35, 0)),
            Some(utc(2012, 10, 1, 0, 0, 0))
        );
        // Wrap around years.
        assert_eq!(
            next("0 0 * Feb Mon", utc(2012, 7, 9, 23, 35, 0)),
            Some(utc(2013, 2, 4, 0, 0, 0))
        );
        assert_eq!(
            next("0 0 * Feb Mon/2", utc(2012, 7, 9, 23, 35, 0)),
            Some(utc(2013, 2, 1, 0, 0, 0))
        );
        // Wrap around minute, hour, day, month, and year.
        assert_eq!(
            next("* * * * *", utc(2012, 12, 31, 23, 59, 45)),
            Some(utc(2013, 1, 1, 0, 0, 0))
        );
        // Leap year.
        assert_eq!(
            next("0 0 29 Feb ?", utc(2012, 7, 9, 23, 35, 0)),
            Some(utc(2016, 2, 29, 0, 0, 0))
        );
        // Unsatisfiable: February 30 / 31 never exist.
        assert_eq!(next("0 0 30 Feb ?", mon), None);
        assert_eq!(next("59 23 31 2 *", mon), None);
        // Day-of-month OR day-of-week when both are restricted.
        assert_eq!(
            next("0 0 13 * 5", utc(2026, 11, 1, 0, 0, 0)),
            Some(utc(2026, 11, 6, 0, 0, 0))
        );
        // Descriptors.
        assert_eq!(next("@hourly", mon), Some(utc(2012, 7, 9, 15, 0, 0)));
        assert_eq!(next("@daily", mon), Some(utc(2012, 7, 10, 0, 0, 0)));
        assert_eq!(next("@weekly", mon), Some(utc(2012, 7, 15, 0, 0, 0)));
        assert_eq!(next("@monthly", mon), Some(utc(2012, 8, 1, 0, 0, 0)));
        assert_eq!(next("@yearly", mon), Some(utc(2013, 1, 1, 0, 0, 0)));
        assert_eq!(next("@every 5m", mon), Some(mon + 300));
        assert_eq!(next("@every 1h30m", mon), Some(mon + 5400));
        assert_eq!(next("@every 100ms", mon), Some(mon + 1));
        assert_eq!(next("@every 1.5h", mon), Some(mon + 5400));
    }

    /// robfig `TestNext` DST rows: `TZ=America/New_York` across the 2012
    /// spring-forward (02:00 does not exist) and fall-back (01:00 twice).
    #[test]
    fn next_follows_go_dst_arithmetic() {
        let ny = |spec: &str| format!("TZ=America/New_York {spec}");
        if Location::load("America/New_York").is_err() {
            return;
        }
        // EST = UTC-5 before 2012-03-11 07:00 UTC, EDT = UTC-4 after.
        let est = |d: i64, h: i64, mi: i64| utc(2012, 3, d, h + 5, mi, 0);
        let edt = |mo: i64, d: i64, h: i64, mi: i64| utc(2012, mo, d, h + 4, mi, 0);
        // Daily 03:30 the night of the gap.
        assert_eq!(
            next(&ny("30 3 11 Mar ?"), est(11, 0, 0)),
            Some(edt(3, 11, 3, 30))
        );
        // Hourly job across the gap: 01:00 EST -> 03:00 EDT.
        assert_eq!(next(&ny("0 * * * ?"), est(11, 0, 0)), Some(est(11, 1, 0)));
        assert_eq!(
            next(&ny("0 * * * ?"), est(11, 1, 0)),
            Some(edt(3, 11, 3, 0))
        );
        assert_eq!(
            next(&ny("0 * * * ?"), edt(3, 11, 3, 0)),
            Some(edt(3, 11, 4, 0))
        );
        // 02:00 does not exist on the 11th: the job runs on the 12th.
        assert_eq!(
            next(&ny("0 2 * * ?"), est(10, 3, 0)),
            Some(edt(3, 12, 2, 0))
        );
        // Fall back (2012-11-04 06:00 UTC): 01:00 happens twice; the hourly
        // job fires at both.
        let first_one = edt(11, 4, 1, 0);
        assert_eq!(next(&ny("0 * * * ?"), edt(11, 4, 0, 0)), Some(first_one));
        assert_eq!(next(&ny("0 * * * ?"), first_one), Some(first_one + 3600));
        // Midnight daily across the fall-back day stays at local midnight.
        assert_eq!(
            next(&ny("0 0 * * ?"), edt(11, 4, 0, 0)),
            Some(utc(2012, 11, 5, 5, 0, 0))
        );
        // A schedule without a prefix runs in the caller's local zone.
        let local = Location::load("America/New_York").unwrap();
        assert_eq!(
            parse_standard("30 3 11 Mar ?")
                .unwrap()
                .next(est(11, 0, 0), 0, &local),
            Some(edt(3, 11, 3, 30))
        );
    }

    /// F-332-R7-5: Pacific/Apia skipped the whole local date 2011-12-30
    /// (UTC-10 to UTC+14). From local Thursday 2011-12-29 00:00
    /// (1325152800), a Saturday schedule's day step used to land on the same
    /// instant again forever (robfig does too); it now skips to Saturday
    /// 2011-12-31 00:00 local (1325239200). Run on its own thread so the old
    /// endless loop fails the test instead of hanging it.
    #[test]
    fn next_steps_over_a_skipped_local_date() {
        if Location::load("Pacific/Apia").is_err() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let s = parse_standard("TZ=Pacific/Apia * * * * 6").unwrap();
            let utc = Location::utc();
            let next = s.next(1_325_152_800, 0, &utc);
            let after = next.and_then(|t| s.next(t, 0, &utc));
            let _sent = tx.send((next, after));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("Next made no progress across Pacific/Apia 2011-12-30");
        assert_eq!(got, (Some(1_325_239_200), Some(1_325_239_260)));
        // The day before the skip is untouched: Thursday 2011-12-29 local
        // is found from Wednesday.
        let thu = parse_standard("TZ=Pacific/Apia 0 0 * * 4").unwrap();
        assert_eq!(
            thu.next(1_325_152_800 - 86_400, 0, &Location::utc()),
            Some(1_325_152_800)
        );
    }

    /// robfig `parser_test.go` `TestParseSchedule` / `TestRange` errors and
    /// the `ParseStandard` field-count rule.
    #[test]
    fn parse_errors_carry_upstream_text() {
        let e = |s: &str| parse_standard(s).unwrap_err();
        assert_eq!(e(""), "empty spec string");
        assert_eq!(
            e("* * * *"),
            "expected exactly 5 fields, found 4: [* * * *]"
        );
        assert_eq!(
            e("* * * * * *"),
            "expected exactly 5 fields, found 6: [* * * * * *]"
        );
        assert_eq!(e("60 * * * *"), "end of range (60) above maximum (59): 60");
        assert_eq!(
            e("* * 0 * *"),
            "beginning of range (0) below minimum (1): 0"
        );
        assert_eq!(
            e("5-3 * * * *"),
            "beginning of range (5) beyond end of range (3): 5-3"
        );
        assert_eq!(e("1-2-3 * * * *"), "too many hyphens: 1-2-3");
        assert_eq!(e("*/1/2 * * * *"), "too many slashes: */1/2");
        assert_eq!(
            e("*/0 * * * *"),
            "step of range should be a positive number: */0"
        );
        assert_eq!(
            e("a * * * *"),
            "failed to parse int from a: strconv.Atoi: parsing \"a\": invalid syntax"
        );
        assert_eq!(
            e("-1 * * * *"),
            "failed to parse int from : strconv.Atoi: parsing \"\": invalid syntax"
        );
        assert_eq!(e("@unknown"), "unrecognized descriptor: @unknown");
        assert_eq!(
            e("@every 5x"),
            "failed to parse duration @every 5x: time: unknown unit \"x\" in duration \"5x\""
        );
        assert_eq!(
            e("@every 5"),
            "failed to parse duration @every 5: time: missing unit in duration \"5\""
        );
        assert_eq!(
            e("TZ=Not/AZone * * * * *"),
            "provided bad location Not/AZone: unknown time zone Not/AZone"
        );
        assert!(e("TZ=UTC").starts_with("invalid schedule format: "));
        // Names are case-insensitive; `?` equals `*`.
        assert_eq!(
            parse_standard("0 0 * JAN SUN").unwrap(),
            parse_standard("0 0 ? 1 0").unwrap()
        );
        assert!(parse_standard("CRON_TZ=UTC 0 0 * * *").is_ok());
    }
}
