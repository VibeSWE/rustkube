//! RC16FC-07-R8: the fake-cleaner calls of [`super::udp_r8`], kept in one
//! place so the same scenarios can run against an earlier cleaner API.

use std::net::IpAddr;

use rk_proxy_nft::{FakeConntrackCleaner, NftError, NftErrorKind};

/// The node's local addresses in these scenarios.
pub(crate) const NODE: [&str; 3] = ["192.0.2.10", "192.0.2.20", "2001:db8::10"];

/// A fake cleaner whose host has the local addresses [`NODE`] plus `extra`.
pub(crate) fn cleaner(extra: &[&str]) -> FakeConntrackCleaner {
    let c = FakeConntrackCleaner::new();
    set_local(&c, extra);
    c
}

/// The host's local addresses become [`NODE`] plus `extra`.
pub(crate) fn set_local(c: &FakeConntrackCleaner, extra: &[&str]) {
    let addrs: Vec<IpAddr> = NODE
        .iter()
        .chain(extra)
        .filter_map(|a| a.parse().ok())
        .collect();
    c.set_local_addrs(&addrs);
}

/// Successful UDP reconcile dumps so far.
pub(crate) fn dumps(c: &FakeConntrackCleaner) -> usize {
    c.udp_dumps().len()
}

/// The next UDP reconcile dump fails.
pub(crate) fn fail_next_dump(c: &FakeConntrackCleaner) {
    c.inject_evict_error(NftError::new(NftErrorKind::Io, "ctnetlink", "dump failed"));
}

/// The next local route read fails.
pub(crate) fn fail_next_route_read(c: &FakeConntrackCleaner) {
    c.inject_route_error(NftError::new(
        NftErrorKind::Io,
        "rtnetlink",
        "route dump failed",
    ));
}
