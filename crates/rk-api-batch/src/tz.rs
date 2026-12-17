//! IANA time-zone lookups for `CronJob.spec.timeZone` (Go `time.LoadLocation`
//! semantics, Kubernetes v1.37.3).
//!
//! Upstream links `time/tzdata` into `kube-apiserver` and
//! `kube-controller-manager`; RustKube reads the host's compiled TZif
//! database instead (`$ZONEINFO`, then `/usr/share/zoneinfo`,
//! `/usr/share/lib/zoneinfo`, `/usr/lib/locale/TZ`, `/etc/zoneinfo` — Go's
//! `platformZoneSources`). On a host without tzdata only `UTC` resolves and
//! every other zone is `unknown time zone <name>`, exactly the error a Go
//! binary without embedded tzdata reports.
//!
//! [`Location::offset_at`] is Go's `Location.lookup`: the transition table of
//! the 64-bit TZif body, and past its last transition the POSIX `TZ` footer
//! rule (Go `tzset`), so zones whose files carry no future transitions
//! ("slim" TZif) still switch DST correctly.

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Go's `platformZoneSources` (directories only).
const ZONE_DIRS: [&str; 4] = [
    "/usr/share/zoneinfo",
    "/usr/share/lib/zoneinfo",
    "/usr/lib/locale/TZ",
    "/etc/zoneinfo",
];

/// Largest TZif file read (the biggest IANA zone is a few KiB).
const MAX_TZIF_BYTES: u64 = 1024 * 1024;

const SECS_PER_DAY: i64 = 86_400;

/// One `M`/`J`/day-of-year rule of a POSIX `TZ` string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleKind {
    /// `Jn`: 1..=365, February 29 never counted.
    Julian,
    /// `n`: 0..=365, February 29 counted.
    DayOfYear,
    /// `Mm.w.d`.
    MonthWeekDay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    kind: RuleKind,
    day: i64,
    week: i64,
    mon: i64,
    /// Transition time of day in seconds (may be negative or beyond 24 h).
    time: i64,
}

/// The parsed POSIX `TZ` footer of a TZif file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PosixTz {
    std_offset: i32,
    /// `(dst offset, start rule, end rule)` when the zone observes DST.
    dst: Option<(i32, Rule, Rule)>,
}

#[derive(Debug, PartialEq, Eq)]
struct Inner {
    name: String,
    /// `(first UTC second, UTC offset in seconds)`, ascending.
    transitions: Vec<(i64, i32)>,
    /// Offset before the first transition.
    first_offset: i32,
    /// Rule in force after the last transition.
    extend: Option<PosixTz>,
}

/// A time zone (Go `*time.Location`); cheap to clone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location(Arc<Inner>);

/// Why a zone could not be loaded (Go `time.LoadLocation` error text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocationError(String);

impl core::fmt::Display for LocationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LocationError {}

#[cold]
#[inline(never)]
fn loc_err(msg: impl Into<String>) -> LocationError {
    LocationError(msg.into())
}

fn is_leap(year: i64) -> bool {
    year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0)
}

fn days_in_month(mon: i64, year: i64) -> i64 {
    match mon {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to `year-mon-day` (proleptic Gregorian).
#[must_use]
pub fn days_from_civil(year: i64, mon: i64, day: i64) -> i64 {
    let y = if mon <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (mon + 9).rem_euclid(12);
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `(year, month 1..=12, day 1..=31)` of `days` since 1970-01-01.
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(mon <= 2);
    (year, mon, day)
}

/// Go `tzruleTime`: seconds from the start of `year` (UTC) at which `r`
/// takes effect for a zone currently `off` seconds east of UTC.
fn rule_time(year: i64, r: &Rule, off: i32) -> i64 {
    let s = match r.kind {
        RuleKind::Julian => {
            let mut s = (r.day - 1) * SECS_PER_DAY;
            if is_leap(year) && r.day >= 60 {
                s += SECS_PER_DAY;
            }
            s
        }
        RuleKind::DayOfYear => r.day * SECS_PER_DAY,
        RuleKind::MonthWeekDay => {
            // Day of week of the first day of the month, then the `week`th
            // `day` (the last one when `week == 5`).
            let first = days_from_civil(year, r.mon, 1);
            let dow = (first + 4).rem_euclid(7);
            let mut d = (r.day - dow).rem_euclid(7);
            let mut i = 1;
            while i < r.week {
                if d + 7 >= days_in_month(r.mon, year) {
                    break;
                }
                d += 7;
                i += 1;
            }
            (first - days_from_civil(year, 1, 1) + d) * SECS_PER_DAY
        }
    };
    s + r.time - i64::from(off)
}

impl PosixTz {
    /// Go `tzset`: the offset in force at UTC second `sec`.
    fn offset_at(&self, sec: i64) -> i32 {
        let Some((dst_offset, start, end)) = &self.dst else {
            return self.std_offset;
        };
        let days = sec.div_euclid(SECS_PER_DAY);
        let (year, _, _) = civil_from_days(days);
        let ysec =
            (days - days_from_civil(year, 1, 1)) * SECS_PER_DAY + sec.rem_euclid(SECS_PER_DAY);
        let mut start_sec = rule_time(year, start, self.std_offset);
        let mut end_sec = rule_time(year, end, *dst_offset);
        let (mut in_window, mut outside) = (*dst_offset, self.std_offset);
        if end_sec < start_sec {
            // Southern hemisphere: DST spans the year boundary.
            core::mem::swap(&mut start_sec, &mut end_sec);
            core::mem::swap(&mut in_window, &mut outside);
        }
        if ysec < start_sec || ysec >= end_sec {
            outside
        } else {
            in_window
        }
    }
}

/// Byte cursor over a POSIX `TZ` string.
struct TzCursor<'a>(&'a [u8]);

impl TzCursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn bump(&mut self) {
        self.0 = self.0.get(1..).unwrap_or(&[]);
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.peek() == Some(b) {
            self.bump();
            true
        } else {
            false
        }
    }

    /// Go `tzsetName`: `<...>` quoted, or three or more letters.
    fn name(&mut self) -> Option<()> {
        if self.eat(b'<') {
            let mut n = 0usize;
            loop {
                match self.peek()? {
                    b'>' => {
                        self.bump();
                        return Some(());
                    }
                    _ => {
                        self.bump();
                        n += 1;
                    }
                }
                if n > 64 {
                    return None;
                }
            }
        }
        let mut n = 0usize;
        while self.peek().is_some_and(|b| b.is_ascii_alphabetic()) {
            self.bump();
            n += 1;
        }
        (n >= 3).then_some(())
    }

    /// Go `tzsetNum`: a decimal in `min..=max`.
    fn num(&mut self, min: i64, max: i64) -> Option<i64> {
        let mut v: i64 = 0;
        let mut any = false;
        while let Some(b) = self.peek().filter(u8::is_ascii_digit) {
            v = v * 10 + i64::from(b - b'0');
            if v > max {
                return None;
            }
            any = true;
            self.bump();
        }
        (any && v >= min).then_some(v)
    }

    /// Go `tzsetOffset`: `[+-]hh[:mm[:ss]]` in seconds (hours up to 168).
    fn offset(&mut self) -> Option<i64> {
        let neg = if self.eat(b'+') {
            false
        } else {
            self.eat(b'-')
        };
        let mut off = self.num(0, 24 * 7)? * 3600;
        if self.eat(b':') {
            off += self.num(0, 59)? * 60;
            if self.eat(b':') {
                off += self.num(0, 59)?;
            }
        }
        Some(if neg { -off } else { off })
    }

    /// Go `tzsetRule`.
    fn rule(&mut self) -> Option<Rule> {
        let (kind, day, week, mon) = if self.eat(b'J') {
            (RuleKind::Julian, self.num(1, 365)?, 0, 0)
        } else if self.eat(b'M') {
            let mon = self.num(1, 12)?;
            if !self.eat(b'.') {
                return None;
            }
            let week = self.num(1, 5)?;
            if !self.eat(b'.') {
                return None;
            }
            (RuleKind::MonthWeekDay, self.num(0, 6)?, week, mon)
        } else {
            (RuleKind::DayOfYear, self.num(0, 365)?, 0, 0)
        };
        let time = if self.eat(b'/') {
            self.offset()?
        } else {
            2 * 3600
        };
        Some(Rule {
            kind,
            day,
            week,
            mon,
            time,
        })
    }
}

/// Parses a POSIX `TZ` string (`EST5EDT,M3.2.0,M11.1.0`); `None` when it is
/// malformed (Go then keeps the last transition's zone).
fn parse_posix_tz(s: &str) -> Option<PosixTz> {
    let mut c = TzCursor(s.as_bytes());
    c.name()?;
    // POSIX offsets count west of UTC; Go (and this module) count east.
    let std_offset = i32::try_from(-c.offset()?).ok()?;
    if c.peek().is_none() {
        return Some(PosixTz {
            std_offset,
            dst: None,
        });
    }
    c.name()?;
    let dst_offset = match c.peek() {
        None | Some(b',') => std_offset + 3600,
        Some(_) => i32::try_from(-c.offset()?).ok()?,
    };
    let (start, end) = if c.peek().is_none() {
        // Default US rules, as Go's `tzset`.
        (
            Rule {
                kind: RuleKind::MonthWeekDay,
                day: 0,
                week: 2,
                mon: 3,
                time: 2 * 3600,
            },
            Rule {
                kind: RuleKind::MonthWeekDay,
                day: 0,
                week: 1,
                mon: 11,
                time: 2 * 3600,
            },
        )
    } else {
        if !c.eat(b',') {
            return None;
        }
        let start = c.rule()?;
        if !c.eat(b',') {
            return None;
        }
        let end = c.rule()?;
        if c.peek().is_some() {
            return None;
        }
        (start, end)
    };
    Some(PosixTz {
        std_offset,
        dst: Some((dst_offset, start, end)),
    })
}

/// Big-endian reader over a TZif body.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.buf.split_at_checked(n)?;
        self.buf = tail;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
}

struct Header {
    version: u8,
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

fn header(r: &mut Reader<'_>) -> Option<Header> {
    if r.take(4)? != b"TZif" {
        return None;
    }
    let version = *r.take(1)?.first()?;
    r.take(15)?;
    let mut n = || r.u32().and_then(|v| usize::try_from(v).ok());
    Some(Header {
        version,
        isutcnt: n()?,
        isstdcnt: n()?,
        leapcnt: n()?,
        timecnt: n()?,
        typecnt: n()?,
        charcnt: n()?,
    })
}

/// Parses TZif `data` (RFC 8536) into a [`Location`] named `name`.
fn parse_tzif(name: &str, data: &[u8]) -> Option<Location> {
    let mut r = Reader { buf: data };
    let mut h = header(&mut r)?;
    let mut wide = false;
    if h.version >= b'2' {
        // Skip the 32-bit body; the 64-bit one follows with its own header.
        let skip = h
            .timecnt
            .checked_mul(5)?
            .checked_add(h.typecnt.checked_mul(6)?)?
            .checked_add(h.charcnt)?
            .checked_add(h.leapcnt.checked_mul(8)?)?
            .checked_add(h.isstdcnt)?
            .checked_add(h.isutcnt)?;
        r.take(skip)?;
        h = header(&mut r)?;
        wide = true;
    }
    let width = if wide { 8 } else { 4 };
    let times = r.take(h.timecnt.checked_mul(width)?)?;
    let idx = r.take(h.timecnt)?;
    let types = r.take(h.typecnt.checked_mul(6)?)?;
    r.take(h.charcnt)?;
    r.take(h.leapcnt.checked_mul(width + 4)?)?;
    r.take(h.isstdcnt)?;
    r.take(h.isutcnt)?;
    // `(utoff, isdst)` per local time type.
    let zones: Vec<(i32, bool)> = types
        .chunks_exact(6)
        .filter_map(|t| {
            let off = i32::from_be_bytes(t.get(..4)?.try_into().ok()?);
            Some((off, *t.get(4)? != 0))
        })
        .collect();
    if zones.is_empty() {
        return None;
    }
    let mut transitions = Vec::with_capacity(h.timecnt);
    for (t, i) in times.chunks_exact(width).zip(idx) {
        let when = if wide {
            i64::from_be_bytes(t.try_into().ok()?)
        } else {
            i64::from(i32::from_be_bytes(t.try_into().ok()?))
        };
        transitions.push((when, zones.get(usize::from(*i))?.0));
    }
    // Go `lookupFirstZone`.
    let first_used = idx.contains(&0);
    let first_offset = if first_used {
        let first_idx = idx.first().map_or(0, |i| usize::from(*i));
        let before = zones
            .get(..first_idx)
            .filter(|_| zones.get(first_idx).is_some_and(|z| z.1))
            .and_then(|z| z.iter().rev().find(|z| !z.1));
        before
            .or_else(|| zones.iter().find(|z| !z.1))
            .or_else(|| zones.first())?
            .0
    } else {
        zones.first()?.0
    };
    let extend = if wide {
        let rest = r.buf;
        let rest = rest.strip_prefix(b"\n")?;
        let end = rest.iter().position(|b| *b == b'\n')?;
        core::str::from_utf8(rest.get(..end)?)
            .ok()
            .and_then(parse_posix_tz)
    } else {
        None
    };
    Some(Location(Arc::new(Inner {
        name: name.to_owned(),
        transitions,
        first_offset,
        extend,
    })))
}

fn read_zone_file(dir: &Path, name: &str) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let path: PathBuf = dir.join(name);
    let file = std::fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut data = Vec::new();
    file.take(MAX_TZIF_BYTES + 1).read_to_end(&mut data).ok()?;
    (u64::try_from(data.len()).ok()? <= MAX_TZIF_BYTES).then_some(data)
}

impl Location {
    /// `time.UTC`.
    #[must_use]
    pub fn utc() -> Self {
        Self::fixed("UTC", 0)
    }

    /// A zone with one constant offset (seconds east of UTC).
    #[must_use]
    pub fn fixed(name: &str, offset: i32) -> Self {
        Self(Arc::new(Inner {
            name: name.to_owned(),
            transitions: Vec::new(),
            first_offset: offset,
            extend: None,
        }))
    }

    /// Go `time.LoadLocation(name)` against the host's zoneinfo directories
    /// (`""` and `"UTC"` are UTC, `"Local"` is [`Self::local`]).
    ///
    /// # Errors
    /// `time: invalid location name` for a name containing `..` or starting
    /// with `/` or `\`; `unknown time zone <name>` when no directory has it.
    pub fn load(name: &str) -> Result<Self, LocationError> {
        let env = std::env::var_os("ZONEINFO").filter(|v| !v.is_empty());
        let env_dir = env.as_ref().map(Path::new);
        let dirs = env_dir.into_iter().chain(ZONE_DIRS.iter().map(Path::new));
        Self::load_from(name, dirs)
    }

    /// [`Self::load`] searching `dirs` in order.
    ///
    /// # Errors
    /// See [`Self::load`].
    pub fn load_from<'a>(
        name: &str,
        dirs: impl IntoIterator<Item = &'a Path>,
    ) -> Result<Self, LocationError> {
        if name.is_empty() || name == "UTC" {
            return Ok(Self::utc());
        }
        if name == "Local" {
            return Ok(Self::local());
        }
        if name.contains("..")
            || name.starts_with('/')
            || name.starts_with('\\')
            || name.contains('\0')
        {
            return Err(loc_err("time: invalid location name"));
        }
        dirs.into_iter()
            .find_map(|dir| parse_tzif(name, &read_zone_file(dir, name)?))
            .ok_or_else(|| loc_err(format!("unknown time zone {name}")))
    }

    /// Go `time.Local`: `$TZ` when set (empty is UTC, an unloadable name is
    /// UTC), otherwise `/etc/localtime`, otherwise UTC.
    #[must_use]
    pub fn local() -> Self {
        match std::env::var("TZ") {
            Ok(tz) => {
                let tz = tz.strip_prefix(':').unwrap_or(&tz);
                if tz.is_empty() || tz == "Local" {
                    Self::utc()
                } else {
                    Self::load(tz).unwrap_or_else(|_| Self::utc())
                }
            }
            Err(_) => read_zone_file(Path::new("/etc"), "localtime")
                .and_then(|d| parse_tzif("Local", &d))
                .unwrap_or_else(Self::utc),
        }
    }

    /// Zone name (`UTC`, `America/New_York`, `Local`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0.name
    }

    /// Go `Location.lookup`: seconds east of UTC in force at UTC second
    /// `unix`.
    #[must_use]
    pub fn offset_at(&self, unix: i64) -> i32 {
        let tx = &self.0.transitions;
        let n = tx.partition_point(|(when, _)| *when <= unix);
        let Some(i) = n.checked_sub(1) else {
            return self.0.first_offset;
        };
        if n == tx.len() {
            if let Some(rule) = &self.0.extend {
                return rule.offset_at(unix);
            }
        }
        tx.get(i).map_or(self.0.first_offset, |t| t.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a version-2 TZif file from `(when, type index)` transitions,
    /// `(utoff, isdst)` types and a footer.
    pub(crate) fn tzif(transitions: &[(i64, u8)], types: &[(i32, bool)], footer: &str) -> Vec<u8> {
        let head = |timecnt: u32, typecnt: u32| {
            let mut h = b"TZif2".to_vec();
            h.extend_from_slice(&[0; 15]);
            for n in [0, 0, 0, timecnt, typecnt, 0] {
                h.extend_from_slice(&n.to_be_bytes());
            }
            h
        };
        // Empty 32-bit body, then the 64-bit one.
        let mut out = head(0, 0);
        out.extend(head(
            u32::try_from(transitions.len()).unwrap(),
            u32::try_from(types.len()).unwrap(),
        ));
        for (when, _) in transitions {
            out.extend_from_slice(&when.to_be_bytes());
        }
        out.extend(transitions.iter().map(|t| t.1));
        for (off, dst) in types {
            out.extend_from_slice(&off.to_be_bytes());
            out.push(u8::from(*dst));
            out.push(0);
        }
        out.push(b'\n');
        out.extend_from_slice(footer.as_bytes());
        out.push(b'\n');
        out
    }

    fn unix(y: i64, mo: i64, d: i64, h: i64, mi: i64) -> i64 {
        days_from_civil(y, mo, d) * SECS_PER_DAY + h * 3600 + mi * 60
    }

    #[test]
    fn civil_round_trips() {
        for days in [
            -719_468, -1, 0, 1, 59, 60, 365, 11_016, 19_723, 20_819, 2_932_896,
        ] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "{y}-{m}-{d}");
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(days_from_civil(2024, 2, 29)), (2024, 2, 29));
        assert_eq!(days_from_civil(2026, 12, 5), 20_792);
    }

    /// The footer rule alone (no transitions past 2007, like a "slim"
    /// `America/New_York`) switches DST on the second Sunday of March and the
    /// first Sunday of November.
    #[test]
    fn posix_footer_drives_dst_after_the_last_transition() {
        let data = tzif(
            &[(unix(2007, 3, 11, 7, 0), 1), (unix(2007, 11, 4, 6, 0), 0)],
            &[(-18_000, false), (-14_400, true)],
            "EST5EDT,M3.2.0,M11.1.0",
        );
        let loc = parse_tzif("America/New_York", &data).unwrap();
        // 2026: DST starts 2026-03-08 07:00 UTC, ends 2026-11-01 06:00 UTC.
        assert_eq!(loc.offset_at(unix(2026, 3, 8, 6, 59)), -18_000);
        assert_eq!(loc.offset_at(unix(2026, 3, 8, 7, 0)), -14_400);
        assert_eq!(loc.offset_at(unix(2026, 11, 1, 5, 59)), -14_400);
        assert_eq!(loc.offset_at(unix(2026, 11, 1, 6, 0)), -18_000);
        // Inside the table.
        assert_eq!(loc.offset_at(unix(2007, 6, 1, 0, 0)), -14_400);
        // Before the first transition: the first standard-time type.
        assert_eq!(loc.offset_at(unix(1990, 1, 1, 0, 0)), -18_000);
    }

    /// Southern-hemisphere rules (DST spans the new year) and rule times
    /// other than 02:00.
    #[test]
    fn posix_rules_cover_southern_dst_julian_and_plain_days() {
        let syd = parse_posix_tz("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();
        assert_eq!(syd.offset_at(unix(2026, 1, 15, 0, 0)), 39_600);
        assert_eq!(syd.offset_at(unix(2026, 7, 15, 0, 0)), 36_000);
        // Ends 2026-04-05 03:00 AEDT = 2026-04-04 16:00 UTC.
        assert_eq!(syd.offset_at(unix(2026, 4, 4, 15, 59)), 39_600);
        assert_eq!(syd.offset_at(unix(2026, 4, 4, 16, 0)), 36_000);
        let fixed = parse_posix_tz("<+0530>-5:30").unwrap();
        assert_eq!(fixed.offset_at(0), 19_800);
        assert!(fixed.dst.is_none());
        // `Jn` never counts February 29: J60 is always March 1.
        let j = parse_posix_tz("AAA0BBB,J60/0,J300/0").unwrap();
        assert_eq!(j.offset_at(unix(2024, 2, 29, 23, 59)), 0);
        assert_eq!(j.offset_at(unix(2024, 3, 1, 0, 0)), 3600);
        // Plain `n` counts it: day 59 (zero-based) is February 29 in 2024.
        let n = parse_posix_tz("AAA0BBB,59/0,300/0").unwrap();
        assert_eq!(n.offset_at(unix(2024, 2, 29, 0, 0)), 3600);
        assert_eq!(n.offset_at(unix(2023, 2, 28, 23, 59)), 0);
        for bad in [
            "",
            "A5",
            "EST5EDT,M13.1.0,M11.1.0",
            "EST5EDT,M3.2.0",
            "EST5EDT,M3.2.0,M11.1.0x",
        ] {
            assert!(parse_posix_tz(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn load_rejects_escaping_names_and_unknown_zones() {
        let dir = std::env::temp_dir().join(format!("rk-tz-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("Area")).unwrap();
        std::fs::write(dir.join("Area/City"), tzif(&[], &[(3600, false)], "CET-1")).unwrap();
        std::fs::write(dir.join("Area/Junk"), b"not a tzif file").unwrap();
        let dirs = || [dir.as_path()];
        let loc = Location::load_from("Area/City", dirs()).unwrap();
        assert_eq!((loc.name(), loc.offset_at(0)), ("Area/City", 3600));
        assert_eq!(Location::load_from("", dirs()).unwrap(), Location::utc());
        assert_eq!(Location::load_from("UTC", dirs()).unwrap(), Location::utc());
        for bad in ["../etc/passwd", "/etc/passwd", "Area/../Area/City", "\\x"] {
            assert_eq!(
                Location::load_from(bad, dirs()).unwrap_err().to_string(),
                "time: invalid location name",
                "{bad}"
            );
        }
        for missing in ["Area/Nowhere", "Area", "Area/Junk"] {
            assert_eq!(
                Location::load_from(missing, dirs())
                    .unwrap_err()
                    .to_string(),
                format!("unknown time zone {missing}")
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The host database, when present, agrees with the well-known 2026 US
    /// and EU switch instants.
    #[test]
    fn host_zoneinfo_matches_known_transitions() {
        let Ok(ny) = Location::load("America/New_York") else {
            return;
        };
        assert_eq!(ny.offset_at(unix(2026, 3, 8, 6, 59)), -18_000);
        assert_eq!(ny.offset_at(unix(2026, 3, 8, 7, 0)), -14_400);
        assert_eq!(ny.offset_at(unix(2031, 11, 2, 6, 0)), -18_000);
        let berlin = Location::load("Europe/Berlin").unwrap();
        assert_eq!(berlin.offset_at(unix(2026, 3, 29, 0, 59)), 3600);
        assert_eq!(berlin.offset_at(unix(2026, 3, 29, 1, 0)), 7200);
        assert_eq!(Location::load("Asia/Kolkata").unwrap().offset_at(0), 19_800);
    }
}
