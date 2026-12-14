//! RC16FC-07-R10/R11: the cleaner hooks [`super::r10_tests`] uses, apart so
//! the same tests also run against the previous round.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::fd::OwnedFd;

use super::NetlinkConntrackCleaner;
use crate::error::{NftError, NftErrorKind};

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

/// RC16FC-07-R11: `cleaner` replaces a socket a pass left mid-reply with
/// `fresh` (once).
pub(super) fn with_replacement(cleaner: &mut NetlinkConntrackCleaner, fresh: OwnedFd) {
    let slot = Mutex::new(Some(fresh));
    cleaner.set_opener(Arc::new(move || {
        slot.lock()
            .ok()
            .and_then(|mut fresh| fresh.take())
            .ok_or_else(|| NftError::new(NftErrorKind::Io, "test opener", "used up"))
    }));
}
