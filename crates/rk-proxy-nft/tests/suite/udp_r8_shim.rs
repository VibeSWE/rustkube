//! DO-NOT-LAND negative control: the r8 scenario shim over the r7 fake
//! cleaner API (no route model: every address counts as the r7 cleaner
//! judges it).

#![allow(clippy::panic, clippy::unwrap_used)]

use rk_proxy_nft::{FakeConntrackCleaner, NftError, NftErrorKind};

pub(crate) fn cleaner(_extra: &[&str]) -> FakeConntrackCleaner {
    FakeConntrackCleaner::new()
}

pub(crate) fn set_local(_c: &FakeConntrackCleaner, _extra: &[&str]) {}

pub(crate) fn dumps(c: &FakeConntrackCleaner) -> usize {
    c.reconciles().len() + c.revalidations().len()
}

pub(crate) fn fail_next_dump(c: &FakeConntrackCleaner) {
    c.inject_reconcile_error(NftError::new(NftErrorKind::Io, "ctnetlink", "dump failed"));
    c.inject_revalidate_error(NftError::new(NftErrorKind::Io, "ctnetlink", "dump failed"));
}

pub(crate) fn fail_next_route_read(c: &FakeConntrackCleaner) {
    fail_next_dump(c);
}
