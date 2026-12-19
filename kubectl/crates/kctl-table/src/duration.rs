//! Human-readable duration formatting matching upstream `k8s.io/apimachinery/pkg/util/duration`.

use kctl_dyndoc::ScratchBuf;

use crate::fmt_util::push_u64;

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 60 * SECONDS_PER_MINUTE;
const SECONDS_PER_DAY: u64 = 24 * SECONDS_PER_HOUR;
const DAYS_PER_YEAR: u64 = 365;

/// Formats a signed duration in whole seconds using upstream Kubernetes `HumanDuration` rules.
///
/// Negative durations below `-1s` render as `<invalid>`, `-1s` renders as `0s`,
/// and non-negative durations delegate to [`format_duration_human`].
/// Appends to `out` without clearing it.
pub fn format_duration_human_signed(seconds: i64, out: &mut ScratchBuf) {
    if seconds < -1 {
        out.push_str("<invalid>");
    } else if seconds < 0 {
        out.push_str("0s");
    } else {
        format_duration_human(seconds.unsigned_abs(), out);
    }
}

/// Formats a duration in whole seconds using upstream Kubernetes `HumanDuration` thresholds.
///
/// Cutoffs match `k8s.io/apimachinery/pkg/util/duration.HumanDuration`:
/// `< 120s` → `Xs`, `< 10m` → `Xm[Ys]`, `< 180m` → `Xm`, `< 8h` → `Xh[Ym]`,
/// `< 48h` → `Xh`, `< 8d` → `Xd[Yh]`, `< 2y` → `Xd`, `< 8y` → `Xy[Yd]`, `>= 8y` → `Xy`.
/// Appends to `out` without clearing it.
pub fn format_duration_human(seconds: u64, out: &mut ScratchBuf) {
    if seconds < 2 * SECONDS_PER_MINUTE {
        push_u64(seconds, out);
        out.push_byte(b's');
        return;
    }
    let minutes = seconds / SECONDS_PER_MINUTE;
    if minutes < 10 {
        push_u64(minutes, out);
        out.push_byte(b'm');
        let remainder = seconds % SECONDS_PER_MINUTE;
        if remainder != 0 {
            push_u64(remainder, out);
            out.push_byte(b's');
        }
        return;
    }
    if minutes < 60 * 3 {
        push_u64(minutes, out);
        out.push_byte(b'm');
        return;
    }
    let hours = seconds / SECONDS_PER_HOUR;
    if hours < 8 {
        push_u64(hours, out);
        out.push_byte(b'h');
        let remainder = (seconds % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE;
        if remainder != 0 {
            push_u64(remainder, out);
            out.push_byte(b'm');
        }
        return;
    }
    if hours < 48 {
        push_u64(hours, out);
        out.push_byte(b'h');
        return;
    }
    let days = seconds / SECONDS_PER_DAY;
    if hours < 24 * 8 {
        push_u64(days, out);
        out.push_byte(b'd');
        let remainder = hours % 24;
        if remainder != 0 {
            push_u64(remainder, out);
            out.push_byte(b'h');
        }
        return;
    }
    if days < 2 * DAYS_PER_YEAR {
        push_u64(days, out);
        out.push_byte(b'd');
        return;
    }
    let years = days / DAYS_PER_YEAR;
    push_u64(years, out);
    out.push_byte(b'y');
    if days < 8 * DAYS_PER_YEAR {
        let remainder = days % DAYS_PER_YEAR;
        if remainder != 0 {
            push_u64(remainder, out);
            out.push_byte(b'd');
        }
    }
}
