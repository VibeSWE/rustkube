//! `timeoutSeconds` handling of [`watch_timeout`].

use super::watch_timeout;
use std::time::Duration;

#[test]
fn zero_and_unset_are_the_randomised_default_negative_is_expired() {
    let min = Duration::from_secs(1800);
    for unset in [None, Some(0)] {
        assert_eq!(watch_timeout(unset, 0), min);
        assert_eq!(watch_timeout(unset, 1 << 63), min + min / 2);
        let max = watch_timeout(unset, u64::MAX);
        assert!(
            max > min * 2 - Duration::from_micros(1) && max < min * 2,
            "{max:?}"
        );
    }
    assert_eq!(watch_timeout(Some(-1), 7), Duration::ZERO);
    assert_eq!(watch_timeout(Some(1), 7), Duration::from_secs(1));
    // Upstream `get.go:274`: `time.Duration(s) * time.Second` wraps int64.
    assert_eq!(
        watch_timeout(Some(9_223_372_036), 7),
        Duration::from_secs(9_223_372_036)
    );
    assert_eq!(watch_timeout(Some(9_223_372_037), 7), Duration::ZERO);
    assert_eq!(
        watch_timeout(Some(-9_223_372_037), 7),
        Duration::from_nanos(
            u64::try_from((-9_223_372_037_i64).wrapping_mul(1_000_000_000)).unwrap_or(0)
        )
    );
    assert_eq!(watch_timeout(Some(i64::MAX), 7), Duration::ZERO);
    // `i64::MIN * 1e9 == 0` mod 2^64, hitting the `timeout == 0` default.
    assert_eq!(watch_timeout(Some(i64::MIN), 0), min);
}
