//! DO NOT LAND. RC16FC-07-R9 negative control: [`super::udp_r9`]'s cleaner
//! calls mapped onto the r8 cleaner API (r8 judges NodePort flows against the
//! host's local addresses, here [`NODE`] and `192.0.2.11`, the second node
//! address R8-8's scenario uses).

#![allow(clippy::panic, clippy::unwrap_used)]

use std::net::IpAddr;

use rk_proxy_nft::{FakeConntrackCleaner, NftError, NftErrorKind};

/// A node address of the host under test.
pub(crate) const NODE: &str = "192.0.2.10";

/// A cleaner for one scenario.
pub(crate) fn cleaner() -> FakeConntrackCleaner {
    let c = FakeConntrackCleaner::new();
    let addrs: Vec<IpAddr> = [NODE, "192.0.2.11"].iter().filter_map(|a| a.parse().ok()).collect();
    c.set_local_addrs(&addrs);
    c
}

/// Makes the next cleanup dump fail.
pub(crate) fn fail_next_dump(cleaner: &FakeConntrackCleaner) {
    cleaner.inject_evict_error(NftError::new(
        NftErrorKind::Io,
        "ctnetlink",
        "injected dump failure",
    ));
}

/// The family (`true`: IPv6) of every completed cleanup dump, in order.
pub(crate) fn dumps(cleaner: &FakeConntrackCleaner) -> Vec<bool> {
    cleaner.udp_dumps()
}
