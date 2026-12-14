//! RC16FC-07-R10: the cleaner hooks [`super::r10_tests`] uses, apart so the
//! same tests also run against r9.

use std::time::Duration;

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
