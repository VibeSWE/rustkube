//! Wire formatting shared by every `metrics.k8s.io` document: canonical
//! `resource.Quantity` strings, Go `time.Duration.String()` windows and
//! `metav1.Time` RFC 3339 timestamps.

use core::fmt::Write as _;

use rk_api_meta::{Format, Quantity};

/// Nanoseconds per second.
pub const NANOS_PER_SEC: u64 = 1_000_000_000;

/// The canonical CPU quantity of `nanocores`, exactly as metrics-server
/// writes it: `resource.NewScaledQuantity(nanocores, -9)` (`DecimalSI`) then
/// `Quantity.String()` — trailing zeros are folded into the largest SI
/// suffix whose exponent is a multiple of three (`1500000` → `"1500u"`,
/// `2000000` → `"2m"`, `1000000000` → `"1"`, `123456` → `"123456n"`).
#[must_use]
pub fn cpu_quantity(nanocores: u64) -> String {
    if nanocores == 0 {
        return "0".to_owned();
    }
    // `int64Amount.AsCanonicalBytes`: strip factors of ten, then round the
    // exponent down to a multiple of three.
    let mut mantissa = nanocores;
    let mut exp: i32 = -9;
    while mantissa.is_multiple_of(10) {
        mantissa /= 10;
        exp += 1;
    }
    let shift = exp.rem_euclid(3);
    for _ in 0..shift {
        // Never overflows: `shift` <= the number of zeros just stripped.
        mantissa = mantissa.saturating_mul(10);
    }
    exp -= shift;
    let suffix = match exp {
        -9 => "n",
        -6 => "u",
        -3 => "m",
        0 => "",
        3 => "k",
        6 => "M",
        9 => "G",
        12 => "T",
        15 => "P",
        _ => "E",
    };
    let mut s = String::with_capacity(24);
    let _infallible = write!(s, "{mantissa}{suffix}");
    s
}

/// The canonical memory quantity of `bytes`, exactly as metrics-server
/// writes it: `resource.NewQuantity(bytes, BinarySI).String()` (`"15828Ki"`,
/// `"3Mi"`, `"1536"`, `"1k"` below 1024 — upstream's `DecimalSI` fallback).
#[must_use]
pub fn memory_quantity(bytes: u64) -> String {
    let v = i64::try_from(bytes).unwrap_or(i64::MAX);
    Quantity::new(v, Format::BinarySI).as_str().to_owned()
}

/// Go `time.Duration.String()` of a non-negative duration in nanoseconds
/// (`"15s"`, `"1m0s"`, `"1.5s"`, `"500ms"`, `"1.25µs"`, `"0s"`) — the
/// `metav1.Duration` JSON form of `window`.
#[must_use]
pub fn go_duration(ns: u64) -> String {
    let mut out = String::with_capacity(16);
    if ns == 0 {
        out.push_str("0s");
        return out;
    }
    if ns < NANOS_PER_SEC {
        let (prec, unit) = if ns < 1_000 {
            (0, "ns")
        } else if ns < 1_000_000 {
            (3, "µs")
        } else {
            (6, "ms")
        };
        push_frac_number(&mut out, ns, prec);
        out.push_str(unit);
        return out;
    }
    let secs = ns / NANOS_PER_SEC;
    let frac = ns % NANOS_PER_SEC;
    let (h, m, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if h > 0 {
        let _infallible = write!(out, "{h}h");
    }
    if h > 0 || m > 0 {
        let _infallible = write!(out, "{m}m");
    }
    push_frac_number(&mut out, s * NANOS_PER_SEC + frac, 9);
    out.push('s');
    out
}

/// Appends `v / 10^prec` with the fractional part's trailing zeros (and the
/// point, when it is zero) omitted (Go `fmtFrac` + `fmtInt`).
fn push_frac_number(out: &mut String, v: u64, prec: u32) {
    let div = 10u64.pow(prec);
    let (int, mut frac) = (v / div, v % div);
    let _infallible = write!(out, "{int}");
    if frac == 0 {
        return;
    }
    let mut digits = prec;
    while frac % 10 == 0 {
        frac /= 10;
        digits -= 1;
    }
    let width = usize::try_from(digits).unwrap_or(9);
    let _infallible = write!(out, ".{frac:0width$}");
}

/// `metav1.Time` JSON (`time.RFC3339`, UTC, whole seconds) of a Unix
/// timestamp in nanoseconds: `"2026-12-05T10:00:00Z"`.
#[must_use]
pub fn rfc3339(unix_ns: u64) -> String {
    let secs = unix_ns / NANOS_PER_SEC;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, mo, d) = civil_from_days(days);
    let mut s = String::with_capacity(20);
    let _infallible = write!(
        s,
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    );
    s
}

/// `(year, month, day)` of `days` since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`, non-negative domain).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_quantities_are_canonical() {
        for (n, want) in [
            (0, "0"),
            (1, "1n"),
            (123_456, "123456n"),
            (1_500_000, "1500u"),
            (2_000_000, "2m"),
            (250_000_000, "250m"),
            (1_000_000_000, "1"),
            (1_500_000_000, "1500m"),
            (10_000_000_000, "10"),
            (1_000_000_000_000, "1k"),
            (142_931_447, "142931447n"),
            (10, "10n"),
            (100, "100n"),
            (1000, "1u"),
        ] {
            assert_eq!(cpu_quantity(n), want, "{n}");
        }
    }

    /// Every rendered CPU string is already canonical for `rk-api-meta`'s
    /// upstream `Quantity` port (parse + `String()` round trip) and equals
    /// the exact amount.
    #[test]
    fn cpu_quantities_round_trip_through_the_upstream_port() {
        let mut n: u64 = 1;
        while n < u64::MAX / 7 {
            let candidates = [
                Some(n),
                n.checked_mul(3),
                n.checked_mul(10),
                n.checked_mul(1000),
                n.checked_mul(1_000_000).and_then(|x| x.checked_add(1)),
            ];
            for v in candidates.into_iter().flatten() {
                let s = cpu_quantity(v);
                let q = Quantity::parse(&s).unwrap();
                assert_eq!(q.as_str(), s, "{v}");
                let exact = Quantity::parse(&format!("{v}n")).unwrap();
                assert_eq!(q, exact, "{v}");
            }
            n = n * 7 + 1;
        }
    }

    #[test]
    fn memory_quantities_match_binary_si() {
        assert_eq!(memory_quantity(0), "0");
        assert_eq!(memory_quantity(512), "512");
        assert_eq!(memory_quantity(1000), "1k");
        assert_eq!(memory_quantity(1536), "1536");
        assert_eq!(memory_quantity(2048), "2Ki");
        assert_eq!(memory_quantity(16_207_872), "15828Ki");
        assert_eq!(memory_quantity(3 << 20), "3Mi");
        assert_eq!(memory_quantity(12_345_679), "12345679");
    }

    #[test]
    fn go_durations() {
        for (ns, want) in [
            (0, "0s"),
            (1, "1ns"),
            (999, "999ns"),
            (1_250, "1.25µs"),
            (1_000_000, "1ms"),
            (1_234_567, "1.234567ms"),
            (500_000_000, "500ms"),
            (NANOS_PER_SEC, "1s"),
            (1_500_000_000, "1.5s"),
            (15 * NANOS_PER_SEC, "15s"),
            (15_042_000_000, "15.042s"),
            (60 * NANOS_PER_SEC, "1m0s"),
            (61_500_000_000, "1m1.5s"),
            (3600 * NANOS_PER_SEC, "1h0m0s"),
            (3_723_000_000_001, "1h2m3.000000001s"),
        ] {
            assert_eq!(go_duration(ns), want, "{ns}");
        }
    }

    #[test]
    fn rfc3339_timestamps() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400 * NANOS_PER_SEC), "2000-02-29T00:00:00Z");
        assert_eq!(
            rfc3339(1_796_464_799 * NANOS_PER_SEC + 999_999_999),
            "2026-12-05T09:59:59Z"
        );
    }
}
