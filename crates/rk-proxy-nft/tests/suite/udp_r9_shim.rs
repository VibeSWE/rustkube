//! RC16FC-07-R9: the few cleaner calls [`super::udp_r9`] makes that differ
//! between releases, so its scenarios also run (as a negative control)
//! against an earlier cleanup design with only this file swapped.

#![allow(clippy::panic, clippy::unwrap_used)]

use std::time::Duration;

use rk_proxy_nft::{FakeConntrackCleaner, NftError, NftErrorKind, UDP_RECONCILE_MIN_INTERVAL};

/// A node address of the host under test.
pub(crate) const NODE: &str = "192.0.2.10";

/// An IPv6 node address of the host under test.
pub(crate) const NODE6: &str = "2001:db8::10";

/// The least time between two cleanups.
pub(crate) const SPACING: Duration = UDP_RECONCILE_MIN_INTERVAL;

/// A cleaner for one scenario; [`NODE`] and [`NODE6`] are local.
pub(crate) fn cleaner() -> FakeConntrackCleaner {
    let cleaner = FakeConntrackCleaner::new();
    set_local(&cleaner, &[NODE, NODE6]);
    cleaner
}

/// Makes exactly `addrs` the host's local addresses.
pub(crate) fn set_local(cleaner: &FakeConntrackCleaner, addrs: &[&str]) {
    cleaner.set_local_addrs(addrs.iter().filter_map(|a| a.parse().ok()).collect());
}

/// Makes the next local route snapshot fail.
pub(crate) fn fail_next_local_routes(cleaner: &FakeConntrackCleaner) {
    cleaner.inject_local_routes_error(NftError::new(
        NftErrorKind::Io,
        "RTM_GETROUTE",
        "injected route dump failure",
    ));
}

/// Makes the next cleanup dump fail.
pub(crate) fn fail_next_dump(cleaner: &FakeConntrackCleaner) {
    cleaner.inject_reconcile_error(NftError::new(
        NftErrorKind::Io,
        "ctnetlink",
        "injected dump failure",
    ));
}

/// The family (`true`: IPv6) of every completed cleanup dump, in order.
pub(crate) fn dumps(cleaner: &FakeConntrackCleaner) -> Vec<bool> {
    cleaner
        .reconciles()
        .iter()
        .map(|f| f.has_family(true))
        .collect()
}

/// Makes `cleaner` enforce [`SPACING`] between cleanups.
pub(crate) fn space_cleanups(cleaner: &FakeConntrackCleaner) {
    cleaner.set_min_reconcile_interval(SPACING);
}

/// Moves the cleanup clock forward by `by`.
pub(crate) fn advance(cleaner: &FakeConntrackCleaner, by: Duration) {
    cleaner.advance_clock(by);
}

/// Makes every cleanup of the family (`is_ipv6`) fail.
pub(crate) fn fail_family(cleaner: &FakeConntrackCleaner, is_ipv6: bool) {
    cleaner.set_family_failing(is_ipv6, true);
}
