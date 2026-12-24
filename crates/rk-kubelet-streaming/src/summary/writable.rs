//! Container writable layers: `rootfs.usedBytes` / `inodesUsed` and their
//! share of the pod's `ephemeral-storage`.
//!
//! Source per runtime:
//!
//! * `rustkube-rt` (managed or external): the container's overlay upper
//!   directory `<state dir>/containers/<runtime id>/upper`
//!   ([`super::HostPaths::writable_layers`]), walked like containerd's snapshotter
//!   walks its own upper directory. The image's lower layers and everything
//!   mounted into the container are not part of it.
//! * a CRI runtime: nothing. Its layers belong to its snapshotter, and the
//!   RPC that would report them is not wrapped here: the values are omitted.
//! * the fake runtime: nothing, there is no layer.
//!
//! The walks run after everything else of the request, so they never take
//! the entry budget from the logs and volumes. They draw from the same
//! request budget and the same per-walk entry and depth limits, and together
//! they may take [`MAX_LAYER_WALK_TIME`], or half of what is left of the
//! request's deadline when that is less. Whatever is not measured within
//! those bounds is omitted; the request itself still succeeds.

use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use super::{
    CollectCtx, DiskUsage, MAX_DU_ENTRIES, PodStats, SummaryError, SummaryPod, du_fd_until,
    open_beneath,
};

/// Longest all writable-layer walks of one request may take together.
pub const MAX_LAYER_WALK_TIME: Duration = Duration::from_secs(2);

/// The usage of one container's writable layer, `None` when it cannot be
/// measured within the bounds (missing, too large, out of budget or time).
fn layer_usage(
    layers: BorrowedFd<'_>,
    runtime_id: &str,
    until: Instant,
    ctx: &CollectCtx,
) -> Result<Option<DiskUsage>, SummaryError> {
    if Instant::now() >= until {
        return Ok(None);
    }
    let Some(upper) = open_beneath(layers, &[runtime_id, "upper"]) else {
        return Ok(None);
    };
    du_fd_until(upper.as_fd(), MAX_DU_ENTRIES, Some(until), ctx)
}

/// Fill the writable-layer usage of every container of `out` (the stats of
/// `pods`, in the same order) and add it to its pod's `ephemeral-storage`. A
/// layer that cannot be measured leaves the pod total unknown too: a total
/// without it would be an undercount.
///
/// # Errors
/// [`SummaryError::DeadlineExceeded`].
pub(super) fn add_writable_layers(
    layers: BorrowedFd<'_>,
    pods: &[SummaryPod],
    out: &mut [PodStats],
    ctx: &CollectCtx,
) -> Result<(), SummaryError> {
    let until = ctx.soft_deadline(MAX_LAYER_WALK_TIME);
    for (pod, stats) in pods.iter().zip(out) {
        for (ctr, ctr_stats) in pod.containers.iter().zip(&mut stats.containers) {
            let Some(id) = ctr.runtime_id.as_deref() else {
                continue;
            };
            let usage = layer_usage(layers, id, until, ctx)?;
            if let Some(rootfs) = &mut ctr_stats.rootfs {
                rootfs.used_bytes = usage.map(|u| u.bytes);
                rootfs.inodes_used = usage.map(|u| u.inodes);
            }
            if let Some(eph) = &mut stats.ephemeral_storage {
                let add = |total: Option<u64>, part: Option<u64>| {
                    total.zip(part).map(|(t, p)| t.saturating_add(p))
                };
                eph.used_bytes = add(eph.used_bytes, usage.map(|u| u.bytes));
                eph.inodes_used = add(eph.inodes_used, usage.map(|u| u.inodes));
            }
        }
    }
    Ok(())
}
