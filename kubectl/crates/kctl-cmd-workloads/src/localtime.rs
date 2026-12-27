//! Timestamps in the user's time zone, formatted like Go's `time.RFC1123Z`.

use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::util::CivilTime;

const ZONE_DIRS: [&str; 4] = [
    "/usr/share/zoneinfo",
    "/usr/share/lib/zoneinfo",
    "/usr/lib/locale/TZ",
    "/etc/zoneinfo",
];

/// What Go prints for a time that was never set.
const ZERO_TIME: &str = "Mon, 01 Jan 0001 00:00:00 +0000";

/// The offsets from UTC that a time zone has used and will use.
#[derive(Debug, Default)]
pub(crate) struct Zone {
    /// When each offset starts, oldest first.
    changes: Vec<(i64, i64)>,
    /// Offset before the first change.
    first: i64,
    /// Rule for times after the last change.
    rule: Option<Rule>,
}

/// A POSIX `TZ` rule such as `CST6CDT,M3.2.0,M11.1.0`.
#[derive(Clone, Copy, Debug)]
struct Rule {
    standard: i64,
    /// Daylight offset, and when it starts and ends.
    daylight: Option<(i64, Switch, Switch)>,
}

#[derive(Clone, Copy, Debug)]
struct Switch {
    day: Day,
    /// Seconds after local midnight.
    time: i64,
}

#[derive(Clone, Copy, Debug)]
enum Day {
    /// `Jn`: day 1 to 365, never counting February 29.
    Julian(i64),
    /// `n`: day 0 to 365, counting February 29.
    Ordinal(i64),
    /// `Mm.w.d`: weekday `d` of week `w` in month `m`; week 5 is the last.
    Weekday(i64, i64, i64),
}

impl Zone {
    /// Reads the zone Go would use: `TZ` when set, else `/etc/localtime`, else UTC.
    pub(crate) fn local() -> Self {
        let data = match std::env::var("TZ") {
            Err(_) => fs::read("/etc/localtime").ok(),
            Ok(name) => {
                let name = name.strip_prefix(':').unwrap_or(&name);
                if name.is_empty() || name.split('/').any(|part| part == "..") {
                    None
                } else if name.starts_with('/') {
                    fs::read(name).ok()
                } else {
                    ZONE_DIRS
                        .iter()
                        .find_map(|dir| fs::read(Path::new(dir).join(name)).ok())
                }
            }
        };
        data.and_then(|data| Self::parse(&data)).unwrap_or_default()
    }

    /// Parses a TZif file.
    fn parse(data: &[u8]) -> Option<Self> {
        let header = Header::read(data)?;
        if header.version == 0 {
            return header.zone(data.get(44..)?, 4).map(|(zone, _)| zone);
        }
        let second = data.get(44 + header.len(4)..)?;
        let header = Header::read(second)?;
        let (mut zone, footer) = header.zone(second.get(44..)?, 8)?;
        zone.rule = std::str::from_utf8(footer)
            .ok()
            .and_then(|text| Rule::parse(text.trim_matches('\n')));
        Some(zone)
    }

    fn offset(&self, unix: i64) -> i64 {
        let after = self.changes.partition_point(|&(start, _)| start <= unix);
        match self.rule {
            Some(rule) if after == self.changes.len() => rule.offset(unix),
            _ => after
                .checked_sub(1)
                .and_then(|index| self.changes.get(index))
                .map_or(self.first, |&(_, offset)| offset),
        }
    }

    /// Formats an RFC 3339 timestamp in this zone. A missing one prints as Go's zero time.
    pub(crate) fn rfc1123z(&self, timestamp: Option<&str>) -> String {
        const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let Some(unix) = timestamp.and_then(unix_seconds) else {
            return ZERO_TIME.to_owned();
        };
        let offset = self.offset(unix);
        let time = CivilTime::from_unix(unix + offset);
        let name = |names: &[&'static str], index: i64| {
            usize::try_from(index)
                .ok()
                .and_then(|index| names.get(index).copied())
                .unwrap_or("")
        };
        let minutes = offset.abs() / 60;
        format!(
            "{}, {:02} {} {:04} {:02}:{:02}:{:02} {}{:02}{:02}",
            name(&DAYS, time.weekday),
            time.day,
            name(&MONTHS, time.month - 1),
            time.year,
            time.hour,
            time.minute,
            time.second,
            if offset < 0 { '-' } else { '+' },
            minutes / 60,
            minutes % 60,
        )
    }
}

/// Seconds since the Unix epoch of an RFC 3339 timestamp.
pub(crate) fn unix_seconds(timestamp: &str) -> Option<i64> {
    let time = kctl_kubeconfig::parse_rfc3339(timestamp).ok()?;
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).ok(),
        Err(before) => i64::try_from(before.duration().as_secs())
            .ok()
            .map(|seconds| -seconds),
    }
}

/// The counts at the start of each TZif block.
struct Header {
    version: u8,
    utc_flags: usize,
    standard_flags: usize,
    leaps: usize,
    changes: usize,
    kinds: usize,
    names: usize,
}

impl Header {
    fn read(data: &[u8]) -> Option<Self> {
        if data.get(..4)? != b"TZif" {
            return None;
        }
        let count = |index: usize| {
            data.get(20 + index * 4..24 + index * 4)
                .and_then(big_endian)
                .and_then(|value| usize::try_from(value).ok())
        };
        Some(Self {
            version: *data.get(4)?,
            utc_flags: count(0)?,
            standard_flags: count(1)?,
            leaps: count(2)?,
            changes: count(3)?,
            kinds: count(4)?,
            names: count(5)?,
        })
    }

    /// Bytes in the block after its header.
    fn len(&self, time_size: usize) -> usize {
        self.changes * (time_size + 1)
            + self.kinds * 6
            + self.names
            + self.leaps * (time_size + 4)
            + self.standard_flags
            + self.utc_flags
    }

    /// Reads the block's offsets, and returns what follows it.
    fn zone<'a>(&self, block: &'a [u8], time_size: usize) -> Option<(Zone, &'a [u8])> {
        let (body, rest) = block.split_at_checked(self.len(time_size))?;
        let (times, body) = body.split_at_checked(self.changes * time_size)?;
        let (indexes, body) = body.split_at_checked(self.changes)?;
        let offset = |kind: usize| body.get(kind * 6..kind * 6 + 4).and_then(big_endian);
        let changes = times
            .chunks_exact(time_size)
            .zip(indexes)
            .map(|(time, &kind)| Some((big_endian(time)?, offset(usize::from(kind))?)))
            .collect::<Option<Vec<_>>>()?;
        let zone = Zone {
            changes,
            first: offset(0)?,
            rule: None,
        };
        Some((zone, rest))
    }
}

fn big_endian(bytes: &[u8]) -> Option<i64> {
    match *bytes {
        [a, b, c, d] => Some(i64::from(i32::from_be_bytes([a, b, c, d]))),
        [a, b, c, d, e, f, g, h] => Some(i64::from_be_bytes([a, b, c, d, e, f, g, h])),
        _ => None,
    }
}

impl Rule {
    fn parse(text: &str) -> Option<Self> {
        let rest = skip_name(text)?;
        let (west, rest) = take_time(rest)?;
        let standard = -west;
        if rest.is_empty() {
            return Some(Self {
                standard,
                daylight: None,
            });
        }
        let rest = skip_name(rest)?;
        let (offset, rest) = if rest.starts_with(',') {
            (standard + 3600, rest)
        } else {
            let (west, rest) = take_time(rest)?;
            (-west, rest)
        };
        let (start, end) = rest.strip_prefix(',')?.split_once(',')?;
        Some(Self {
            standard,
            daylight: Some((offset, Switch::parse(start)?, Switch::parse(end)?)),
        })
    }

    fn offset(&self, unix: i64) -> i64 {
        let Some((daylight, start, end)) = self.daylight else {
            return self.standard;
        };
        let year = CivilTime::from_unix(unix + self.standard).year;
        let start = start.unix(year) - self.standard;
        let end = end.unix(year) - daylight;
        let in_daylight = if start < end {
            (start..end).contains(&unix)
        } else {
            !(end..start).contains(&unix)
        };
        if in_daylight { daylight } else { self.standard }
    }
}

impl Switch {
    fn parse(text: &str) -> Option<Self> {
        let (day, time) = match text.split_once('/') {
            Some((day, time)) => (day, take_time(time)?.0),
            None => (text, 7200),
        };
        let day = if let Some(day) = day.strip_prefix('J') {
            Day::Julian(day.parse().ok()?)
        } else if let Some(day) = day.strip_prefix('M') {
            let mut parts = day.split('.').map(str::parse);
            Day::Weekday(
                parts.next()?.ok()?,
                parts.next()?.ok()?,
                parts.next()?.ok()?,
            )
        } else {
            Day::Ordinal(day.parse().ok()?)
        };
        Some(Self { day, time })
    }

    /// Unix time of the switch in `year`, as if local time were UTC.
    fn unix(&self, year: i64) -> i64 {
        let new_year = days_from_civil(year, 1);
        let day = match self.day {
            Day::Julian(day) => {
                let leap = days_from_civil(year, 3) - new_year == 60;
                new_year + day - 1 + i64::from(leap && day >= 60)
            }
            Day::Ordinal(day) => new_year + day,
            Day::Weekday(month, week, weekday) => {
                let first = days_from_civil(year, month);
                let next = if month == 12 {
                    days_from_civil(year + 1, 1)
                } else {
                    days_from_civil(year, month + 1)
                };
                // 1970-01-01 was a Thursday.
                let mut day = first + (weekday - (first + 4)).rem_euclid(7) + (week - 1) * 7;
                while day >= next {
                    day -= 7;
                }
                day
            }
        };
        day * 86_400 + self.time
    }
}

/// Days from the Unix epoch to the first of a month.
fn days_from_civil(year: i64, month: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted + 2) / 5;
    year * 365 + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + day_of_year
        - 719_468
}

/// Drops a zone abbreviation, either letters or `<...>`.
fn skip_name(text: &str) -> Option<&str> {
    if let Some(quoted) = text.strip_prefix('<') {
        return quoted.split_once('>').map(|(_, rest)| rest);
    }
    let rest = text.trim_start_matches(|ch: char| ch.is_ascii_alphabetic());
    (rest.len() < text.len()).then_some(rest)
}

/// Reads `[+-]hh[:mm[:ss]]` as seconds.
fn take_time(text: &str) -> Option<(i64, &str)> {
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    let end = digits
        .find(|ch: char| !ch.is_ascii_digit() && ch != ':')
        .unwrap_or(digits.len());
    let (clock, rest) = digits.split_at_checked(end)?;
    let mut seconds = 0;
    for (part, unit) in clock.split(':').zip([3600, 60, 1]) {
        seconds += part.parse::<i64>().ok()? * unit;
    }
    Some((sign * seconds, rest))
}

#[cfg(test)]
mod tests {
    use super::{Rule, Zone};

    fn zone(rule: &str) -> Zone {
        Zone {
            rule: Rule::parse(rule),
            ..Zone::default()
        }
    }

    #[test]
    fn formats_like_go_rfc1123z() {
        let utc = Zone::default();
        assert_eq!(
            utc.rfc1123z(Some("2026-12-17T08:00:00Z")),
            "Thu, 17 Dec 2026 08:00:00 +0000"
        );
        assert_eq!(utc.rfc1123z(None), "Mon, 01 Jan 0001 00:00:00 +0000");
    }

    #[test]
    fn follows_daylight_saving_rules() {
        let chicago = zone("CST6CDT,M3.2.0,M11.1.0");
        for (utc, local) in [
            ("2026-03-08T07:59:59Z", "Sun, 08 Mar 2026 01:59:59 -0600"),
            ("2026-03-08T08:00:00Z", "Sun, 08 Mar 2026 03:00:00 -0500"),
            ("2026-11-01T06:59:59Z", "Sun, 01 Nov 2026 01:59:59 -0500"),
            ("2026-11-01T07:00:00Z", "Sun, 01 Nov 2026 01:00:00 -0600"),
            ("2027-01-01T00:00:00Z", "Thu, 31 Dec 2026 18:00:00 -0600"),
        ] {
            assert_eq!(chicago.rfc1123z(Some(utc)), local);
        }
        // Summer spans the new year south of the equator.
        let sydney = zone("AEST-10AEDT,M10.1.0,M4.1.0/3");
        assert_eq!(
            sydney.rfc1123z(Some("2026-01-15T00:00:00Z")),
            "Thu, 15 Jan 2026 11:00:00 +1100"
        );
        assert_eq!(
            sydney.rfc1123z(Some("2026-07-15T00:00:00Z")),
            "Wed, 15 Jul 2026 10:00:00 +1000"
        );
        let kathmandu = zone("<+0545>-5:45");
        assert_eq!(
            kathmandu.rfc1123z(Some("2026-07-15T00:00:00Z")),
            "Wed, 15 Jul 2026 05:45:00 +0545"
        );
    }

    #[test]
    fn reads_zone_files_and_rejects_damaged_ones() {
        let mut file = Vec::new();
        for time_size in [4usize, 8] {
            file.extend_from_slice(b"TZif2");
            file.extend_from_slice(&[0; 15]);
            for count in [0u32, 0, 0, 1, 2, 4] {
                file.extend_from_slice(&count.to_be_bytes());
            }
            let time = 1_000_000_000i64.to_be_bytes();
            file.extend_from_slice(time.get(8 - time_size..).expect("time"));
            file.push(1);
            for offset in [3600i32, 7200] {
                file.extend_from_slice(&offset.to_be_bytes());
                file.extend_from_slice(&[0, 0]);
            }
            file.extend_from_slice(b"ABC\0");
        }
        file.extend_from_slice(b"\nXYZ-3\n");
        let zone = Zone::parse(&file).expect("zone");
        assert_eq!(zone.offset(999_999_999), 3600);
        assert_eq!(zone.offset(1_000_000_000), 10_800);
        for end in 0..file.len() - 7 {
            assert!(Zone::parse(file.get(..end).expect("prefix")).is_none());
        }
    }
}
