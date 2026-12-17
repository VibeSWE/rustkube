//! # `rk-crilog`: how rotated CRI container logs are named
//!
//! A container attempt logs to `<attempt>.log`. Rotation renames that file to
//! `<attempt>.log.<stamp>` and starts a fresh `<attempt>.log`. Two components have to
//! agree on `<stamp>`:
//!
//! * the **writer** that rotates (`rustkube-rt`) formats it, and prunes old
//!   generations by it;
//! * the **follower** behind `kubectl logs -f` (`rk-kubelet-streaming`) recognises
//!   generations by it and reads them in stamp order.
//!
//! Both use [`RotationStamp`], so there is exactly one formatter and one parser:
//!
//! | Writer | Suffix | [`Resolution`] |
//! | :--- | :--- | :--- |
//! | `rustkube-rt` | `YYYYMMDD-HHMMSS.nnnnnnnnn` | [`Resolution::Nanos`] |
//! | upstream kubelet (`timestampFormat = "20060102-150405"`) | `YYYYMMDD-HHMMSS` | [`Resolution::Seconds`] |
//!
//! [`RotationStamp::parse`] accepts both and nothing else (`.gz`, `.tmp`, logrotate's
//! `.1` are not generations). [`RotationStamp`]'s `Ord` is chronological, and the
//! writer keeps it equal to *rotation order* even when the wall clock steps back, by
//! never issuing a stamp that is not greater than the newest one on disk
//! ([`RotationStamp::after`]).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

use core::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Length of the upstream kubelet suffix `YYYYMMDD-HHMMSS`.
pub const SECONDS_SUFFIX_LEN: usize = 15;
/// Length of the `rustkube-rt` suffix `YYYYMMDD-HHMMSS.nnnnnnnnn`.
pub const NANOS_SUFFIX_LEN: usize = 25;

const NANOS_PER_SEC: u32 = 1_000_000_000;
/// Last second that still formats with a four-digit year (`9999-12-31T23:59:59Z`).
const MAX_SECS: u64 = 253_402_300_799;

/// Howard Hinnant's `civil_from_days` for non-negative day counts since 1970-01-01:
/// `(year, month, day)`.
#[must_use]
pub const fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

/// Inverse of [`civil_from_days`]: days since 1970-01-01 of a calendar date, `None`
/// before the epoch or for a month outside `1..=12`. The day is not range-checked;
/// [`RotationStamp::parse`] rejects impossible dates by converting back.
#[must_use]
pub const fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    if month < 1 || month > 12 || day < 1 {
        return None;
    }
    let y = if month <= 2 {
        match year.checked_sub(1) {
            Some(y) => y,
            None => return None,
        }
    } else {
        year
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe).checked_sub(719_468)
}

/// Which writer's format a [`RotationStamp`] was read from, or is written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resolution {
    /// `YYYYMMDD-HHMMSS` (upstream kubelet).
    Seconds,
    /// `YYYYMMDD-HHMMSS.nnnnnnnnn` (`rustkube-rt`).
    Nanos,
}

/// The `<stamp>` of a rotated generation `<attempt>.log.<stamp>`.
///
/// `Ord` is chronological (seconds, then nanoseconds, then [`Resolution`] as a
/// tie-break so the order is total); for names issued through [`Self::after`] it is
/// also the order in which the generations were rotated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RotationStamp {
    secs: u64,
    nanos: u32,
    resolution: Resolution,
}

impl RotationStamp {
    /// The nanosecond-resolution stamp of `secs` + `nanos` since the Unix epoch
    /// (`nanos` beyond one second and years beyond 9999 saturate).
    #[must_use]
    pub const fn from_unix(secs: u64, nanos: u32) -> Self {
        Self {
            secs: if secs > MAX_SECS { MAX_SECS } else { secs },
            nanos: if nanos >= NANOS_PER_SEC {
                NANOS_PER_SEC - 1
            } else {
                nanos
            },
            resolution: Resolution::Nanos,
        }
    }

    /// The nanosecond-resolution stamp of `t` (a time before the epoch is the epoch).
    #[must_use]
    pub fn from_system_time(t: SystemTime) -> Self {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self::from_unix(d.as_secs(), d.subsec_nanos())
    }

    /// The stamp a writer gives the generation it rotates at `now`: `now` itself, or,
    /// when a generation stamped `newest` or later already exists (the wall clock
    /// stepped back, or two rotations fell into one clock tick), the smallest stamp
    /// after `newest`. Stamps issued this way strictly increase in rotation order.
    ///
    /// `None`: no four-digit-year stamp is left after `newest`.
    #[must_use]
    pub fn after(now: SystemTime, newest: Option<Self>) -> Option<Self> {
        let candidate = Self::from_system_time(now);
        match newest {
            Some(newest) if candidate <= newest => newest.checked_next(),
            _ => Some(candidate),
        }
    }

    /// The smallest nanosecond-resolution stamp greater than `self`.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        let (secs, nanos) = if self.nanos + 1 < NANOS_PER_SEC {
            (self.secs, self.nanos + 1)
        } else {
            (self.secs + 1, 0)
        };
        if secs > MAX_SECS {
            return None;
        }
        Some(Self {
            secs,
            nanos,
            resolution: Resolution::Nanos,
        })
    }

    /// Parse a suffix in either format; anything else (wrong length, a non-digit, an
    /// impossible date or time of day) is `None`.
    #[must_use]
    pub fn parse(suffix: &[u8]) -> Option<Self> {
        let (resolution, nanos) = match suffix.len() {
            SECONDS_SUFFIX_LEN => (Resolution::Seconds, 0),
            NANOS_SUFFIX_LEN => {
                if suffix.get(SECONDS_SUFFIX_LEN) != Some(&b'.') {
                    return None;
                }
                let nanos = digits(suffix.get(SECONDS_SUFFIX_LEN + 1..)?)?;
                (Resolution::Nanos, u32::try_from(nanos).ok()?)
            }
            _ => return None,
        };
        if suffix.get(8) != Some(&b'-') {
            return None;
        }
        let year = digits(suffix.get(..4)?)?;
        let month = digits(suffix.get(4..6)?)?;
        let day = digits(suffix.get(6..8)?)?;
        let hour = digits(suffix.get(9..11)?)?;
        let minute = digits(suffix.get(11..13)?)?;
        let second = digits(suffix.get(13..15)?)?;
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        let days = days_from_civil(year, month, day)?;
        if civil_from_days(days) != (year, month, day) {
            return None; // e.g. February 30th
        }
        Some(Self {
            secs: days * 86_400 + hour * 3600 + minute * 60 + second,
            nanos,
            resolution,
        })
    }

    /// The stamp of `candidate` if it is a rotated generation of the log `live`
    /// (`<live>.<stamp>`, either format), else `None`.
    #[must_use]
    pub fn of_rotated(live: &[u8], candidate: &[u8]) -> Option<Self> {
        Self::parse(candidate.strip_prefix(live)?.strip_prefix(b".")?)
    }

    /// The format this stamp is written in.
    #[must_use]
    pub const fn resolution(self) -> Resolution {
        self.resolution
    }

    /// Whole seconds since the Unix epoch.
    #[must_use]
    pub const fn unix_secs(self) -> u64 {
        self.secs
    }

    /// Nanoseconds within the second (always `0` for [`Resolution::Seconds`]).
    #[must_use]
    pub const fn subsec_nanos(self) -> u32 {
        self.nanos
    }
}

/// Formats the suffix exactly as [`RotationStamp::parse`] reads it.
impl fmt::Display for RotationStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = civil_from_days(self.secs / 86_400);
        let sod = self.secs % 86_400;
        write!(
            f,
            "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
            sod / 3600,
            (sod / 60) % 60,
            sod % 60
        )?;
        match self.resolution {
            Resolution::Seconds => Ok(()),
            Resolution::Nanos => write!(f, ".{:09}", self.nanos),
        }
    }
}

/// A run of ASCII digits as a number (`None` if empty or any byte is not a digit).
fn digits(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0u64, |acc, b| {
        b.is_ascii_digit().then(|| acc * 10 + u64::from(b - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(secs: u64, nanos: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, nanos)
    }

    #[test]
    fn formats_and_parses_both_writers_formats() {
        let rt = RotationStamp::from_system_time(at(1_796_299_200, 5));
        assert_eq!(rt.to_string(), "20261203-120000.000000005");
        assert_eq!(RotationStamp::parse(b"20261203-120000.000000005"), Some(rt));
        assert_eq!(rt.resolution(), Resolution::Nanos);

        let kubelet = RotationStamp::parse(b"20261203-120000").unwrap();
        assert_eq!(kubelet.resolution(), Resolution::Seconds);
        assert_eq!(kubelet.to_string(), "20261203-120000");
        assert_eq!(
            (kubelet.unix_secs(), kubelet.subsec_nanos()),
            (1_796_299_200, 0)
        );
        // Leap day round-trips; the epoch is the smallest stamp.
        let leap = RotationStamp::from_unix(951_782_400, 0);
        assert_eq!(leap.to_string(), "20000229-000000.000000000");
        assert_eq!(
            RotationStamp::parse(leap.to_string().as_bytes()),
            Some(leap)
        );
        assert_eq!(
            RotationStamp::from_system_time(UNIX_EPOCH).to_string(),
            "19700101-000000.000000000"
        );
    }

    #[test]
    fn rejects_everything_that_is_not_a_stamp() {
        for bad in [
            &b""[..],
            b"20261203-120000.00000000",   // 8 fractional digits
            b"20261203-120000.0000000051", // 10
            b"2026120a-120000.000000005",
            b"20261203_120000.000000005",
            b"20261203-120000,000000005",
            b"20261203-120000.gz",
            b"20261203-120000.tmp",
            b"1",
            b"20261303-120000", // month 13
            b"20260230-120000", // February 30th
            b"20261203-240000",
            b"20261203-126000",
            b"20261203-120060",
            b"19691231-235959", // before the epoch
        ] {
            assert_eq!(
                RotationStamp::parse(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(RotationStamp::of_rotated(b"0.log", b"0.log.20261203-120000").is_some());
        assert!(RotationStamp::of_rotated(b"0.log", b"0.log.20261203-120000.000000005").is_some());
        for not_of in [
            &b"0.log"[..],
            b"0.log.",
            b"0.log.20261203-120000.gz",
            b"0.logX.20261203-120000",
            b"1.log.20261203-120000",
            b"10.log.20261203-120000",
        ] {
            assert_eq!(RotationStamp::of_rotated(b"0.log", not_of), None);
        }
    }

    #[test]
    fn order_is_chronological_across_formats() {
        let mut stamps: Vec<RotationStamp> = [
            &b"20261203-120001"[..],
            b"20261203-120000.999999999",
            b"20261203-120000",
            b"20261203-120000.000000000",
            b"20261203-120000.000000001",
            b"20251231-235959.999999999",
        ]
        .iter()
        .map(|s| RotationStamp::parse(s).unwrap())
        .collect();
        stamps.sort_unstable();
        let sorted: Vec<String> = stamps.iter().map(ToString::to_string).collect();
        assert_eq!(
            sorted,
            [
                "20251231-235959.999999999",
                "20261203-120000",
                "20261203-120000.000000000",
                "20261203-120000.000000001",
                "20261203-120000.999999999",
                "20261203-120001",
            ]
        );
    }

    /// The writer's rule: stamps strictly increase in rotation order whatever the
    /// wall clock does.
    #[test]
    fn after_never_goes_back_and_carries_into_the_next_second() {
        let newest = RotationStamp::from_unix(1_796_299_200, 999_999_999);
        // Clock ahead of the newest generation: the clock wins.
        let ahead = RotationStamp::after(at(1_796_299_300, 7), Some(newest)).unwrap();
        assert_eq!(ahead, RotationStamp::from_unix(1_796_299_300, 7));
        // Same tick, or stepped back an hour: one nanosecond after the newest, carrying.
        for now in [at(1_796_299_200, 999_999_999), at(1_796_295_600, 0)] {
            let next = RotationStamp::after(now, Some(newest)).unwrap();
            assert_eq!(next.to_string(), "20261203-120001.000000000");
            assert!(next > newest);
        }
        assert_eq!(
            RotationStamp::after(at(5, 0), None),
            Some(RotationStamp::from_unix(5, 0))
        );
        // A second-resolution neighbour is honoured too.
        let kubelet = RotationStamp::parse(b"20261203-120000").unwrap();
        let next = RotationStamp::after(at(0, 0), Some(kubelet)).unwrap();
        assert!(next > kubelet);
        assert_eq!(next.resolution(), Resolution::Nanos);
        // Nothing is left after the last four-digit-year nanosecond.
        let last = RotationStamp::from_unix(u64::MAX, u32::MAX);
        assert_eq!(last.to_string(), "99991231-235959.999999999");
        assert_eq!(last.checked_next(), None);
        assert_eq!(RotationStamp::after(at(0, 0), Some(last)), None);
    }

    #[test]
    fn civil_conversions_are_inverse_over_the_supported_range() {
        for days in (0..2_932_897u64).step_by(97) {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), Some(days));
        }
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(days_from_civil(1969, 12, 31), None);
        assert_eq!(days_from_civil(2026, 13, 1), None);
        assert_eq!(days_from_civil(2026, 0, 1), None);
    }
}
