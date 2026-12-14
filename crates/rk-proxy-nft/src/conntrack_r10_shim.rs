//! RC16FC-07-R10/R11: the cleaner hooks [`super::r10_tests`] uses, apart so
//! the same tests also run against the previous round.

use std::time::Duration;

use rustix::fd::OwnedFd;

use super::NetlinkConntrackCleaner;
use crate::error::NftError;

/// Whether `err` reports a pass that did not see or clean the whole table.
pub(super) fn is_incomplete(err: &NftError) -> bool {
    err.is_incomplete()
}

/// `cleaner` with a pass deadline of `deadline`.
pub(super) fn with_deadline(
    mut cleaner: NetlinkConntrackCleaner,
    deadline: Duration,
) -> NetlinkConntrackCleaner {
    cleaner.pass_deadline = deadline;
    cleaner
}

/// r10 cannot replace its socket.
pub(super) fn with_replacement(_cleaner: &mut NetlinkConntrackCleaner, _fresh: OwnedFd) {}
