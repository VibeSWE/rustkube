//! Human-readable duration formatting matching `kubectl`'s `HumanDuration` thresholds.

use kctl_dyndoc::ScratchBuf;

use crate::fmt_util::push_u64;

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 60 * SECONDS_PER_MINUTE;
const SECONDS_PER_DAY: u64 = 24 * SECONDS_PER_HOUR;
const DAYS_PER_YEAR: u64 = 365;

/// Formats a duration in whole seconds using Kubernetes `HumanDuration` thresholds.
///
/// Output examples: `0s`, `45s`, `3m12s`, `2h5m`, `4d3h`, `12d`, `2y30d`.
/// Appends to `out` without clearing it.
pub fn format_duration_human(seconds: u64, out: &mut ScratchBuf) {
    if seconds < 2 * SECONDS_PER_MINUTE {
        push_u64(seconds, out);
        out.push_byte(b's');
        return;
    }
    let minutes = seconds / SECONDS_PER_MINUTE;
    if minutes < 2 * SECONDS_PER_MINUTE {
        push_u64(minutes, out);
        out.push_byte(b'm');
        let remainder = seconds % SECONDS_PER_MINUTE;
        if remainder != 0 {
            push_u64(remainder, out);
            out.push_byte(b's');
        }
        return;
    }
    let hours = seconds / SECONDS_PER_HOUR;
    if hours < 2 * 24 {
        push_u64(hours, out);
        out.push_byte(b'h');
        let remainder = (seconds % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE;
        if remainder != 0 {
            push_u64(remainder, out);
            out.push_byte(b'm');
        }
        return;
    }
    let days = seconds / SECONDS_PER_DAY;
    if days < 2 * DAYS_PER_YEAR {
        push_u64(days, out);
        out.push_byte(b'd');
        let remainder = (seconds % SECONDS_PER_DAY) / SECONDS_PER_HOUR;
        if remainder != 0 {
            push_u64(remainder, out);
            out.push_byte(b'h');
        }
        return;
    }
    let years = days / DAYS_PER_YEAR;
    push_u64(years, out);
    out.push_byte(b'y');
    let remainder = days % DAYS_PER_YEAR;
    if remainder != 0 {
        push_u64(remainder, out);
        out.push_byte(b'd');
    }
}
