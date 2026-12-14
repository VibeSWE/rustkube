//! RC16FC-07-R10 negative control: the r9 cleaner has no incomplete pass
//! and no pass deadline.

use std::time::Duration;

use super::NetlinkConntrackCleaner;
use crate::error::NftError;

/// r9 never reports an incomplete pass.
pub(super) fn is_incomplete(_err: &NftError) -> bool {
    false
}

/// r9 has no pass deadline.
pub(super) fn with_deadline(
    cleaner: NetlinkConntrackCleaner,
    _deadline: Duration,
) -> NetlinkConntrackCleaner {
    cleaner
}
