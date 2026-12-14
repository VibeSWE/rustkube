//! F-321 r7 (R6-4, R6-5): settlement of the sync's compare-and-swap
//! writes, across process restarts.
//!
//! Every write the sync issues on this node's `Node` (a `nodes/status`
//! merge patch carrying `metadata.resourceVersion`) or `CSINode` (a `PUT`
//! carrying `resourceVersion`, a `DELETE` with UID + `resourceVersion`
//! preconditions) is a compare-and-swap against the revision `r` it was
//! planned from: it can commit only while the object is still at `r`.
//! The apiserver turns the request's `resourceVersion` / UID into an
//! exact-revision compare-and-swap on the entry it read (`rk-apiserver`
//! `pipeline.rs` `check_update_rv` + `commit_update`'s
//! `ExpectRev::Exact(entry.mod_rev)`, `check_preconditions` for `DELETE`;
//! `rest.rs` `check_apply_rv` for a merge patch's `resourceVersion`), and
//! the store evaluates it on the one thread that orders writes, against
//! the committed state plus every write already queued: `rk-raft-store`
//! `RaftCore::stage` (`raft.rs`), on the HA leader `plan_txn`
//! (`ha/replica.rs`) with the pinned revision re-checked at apply. A write
//! still in flight after its caller left (`ha/store.rs`
//! `cancel_abandoned_forwards` never cancels one) commits only under that
//! check. A write is therefore *settled*, unable to commit any
//! more, once the object is observed at any other revision, or deleted.
//! One whose answer was lost (a `5xx`, a timeout, a dropped caller) stays
//! *unsettled* until then, and so does every write a previous process
//! issued: at process start nothing is known about them.
//!
//! An acknowledgement (and the end of start-up recovery) requires every
//! write on both objects settled. When an object has not moved past such
//! a write, one guarded write advances it (any write of the pass, or
//! [`EPOCH_ANNOTATION`] alone): at most once per object per process start,
//! and once after each own uncertain write.
//!
//! Parity: topology labels a predecessor's write committed before the
//! fence stay, as upstream (installing a driver never removes topology
//! labels; an admin may).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use rk_client_api::ClientError;

/// Annotation the fence write sets on the `Node` and the `CSINode`:
/// `<boot id>.<n>`, a new value for every fence write of a process.
pub(crate) const EPOCH_ANNOTATION: &str = "rustkube.io/csi-sync-epoch";

/// The settlement state of one object's writes (see the module docs).
#[derive(Debug, Default)]
pub(crate) struct WriteFence {
    /// This process advanced the object past every write issued before it
    /// started (or saw it deleted).
    fenced: bool,
    /// `resourceVersion`s of own writes whose outcome is unknown.
    unsettled: BTreeSet<String>,
}

impl WriteFence {
    /// The object was read at `rv` (`None`: absent). A write against any
    /// other revision can no longer commit; an absent object holds no
    /// predecessor's revision either.
    pub(crate) fn observe(&mut self, rv: Option<&str>) {
        match rv {
            Some(rv) => self.unsettled.retain(|r| r == rv),
            None => {
                self.unsettled.clear();
                self.fenced = true;
            }
        }
    }

    /// A write against `rv` is about to be issued: unsettled until its
    /// answer arrives (and for good if its caller is dropped first).
    pub(crate) fn issue(&mut self, rv: &str) {
        self.unsettled.insert(rv.to_owned());
    }

    /// The write against `rv` was answered `answer`.
    pub(crate) fn answered<T>(&mut self, rv: &str, answer: &Result<T, ClientError>) {
        match answer {
            // The object moved past `rv`: every write against `rv` or an
            // older revision, the predecessor's included, is settled.
            Ok(_) => {
                self.unsettled.clear();
                self.fenced = true;
            }
            Err(e) if refused(e) => {
                self.unsettled.remove(rv);
            }
            Err(_) => {}
        }
    }

    /// Whether a guarded write must advance the object before an
    /// acknowledgement (or the end of start-up recovery).
    #[must_use]
    pub(crate) fn needs_write(&self) -> bool {
        !self.fenced || !self.unsettled.is_empty()
    }
}

/// Whether `e` is a definite refusal: the request was not applied (a
/// `4xx` other than `408`); a `5xx`, timeout or transport error may still
/// commit.
fn refused(e: &ClientError) -> bool {
    e.status()
        .is_some_and(|s| (400..500).contains(&s.code) && s.code != 408)
}

/// The fence values of one process: `<boot id>.<n>`.
#[derive(Debug)]
pub(crate) struct Epoch {
    boot: String,
    next: AtomicU64,
}

impl Epoch {
    /// A new boot id (process id and start time).
    #[must_use]
    pub(crate) fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Self {
            boot: format!("{:x}-{nanos:x}", std::process::id()),
            next: AtomicU64::new(0),
        }
    }

    /// The next fence value (never repeated within the process).
    #[must_use]
    pub(crate) fn next_value(&self) -> String {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        format!("{}.{n}", self.boot)
    }
}

impl Default for Epoch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: i32) -> ClientError {
        ClientError::from_status(rk_api_meta::Status {
            code,
            ..rk_api_meta::Status::default()
        })
    }

    /// A new process fences every object once; an own uncertain write is
    /// settled by any other revision, by deletion, or by a write that
    /// committed; a refused write is settled at once.
    #[test]
    fn writes_settle_by_revision_deletion_or_commit() {
        let mut f = WriteFence::default();
        assert!(f.needs_write(), "a predecessor's writes are unknown");
        f.observe(Some("5"));
        assert!(f.needs_write(), "observing alone does not fence");
        f.issue("5");
        f.answered::<()>("5", &Ok(()));
        assert!(!f.needs_write());

        f.issue("6");
        f.answered::<()>("6", &Err(status(504)));
        assert!(f.needs_write(), "504: may still commit");
        f.observe(Some("6"));
        assert!(f.needs_write(), "still at the write's revision");
        f.observe(Some("7"));
        assert!(!f.needs_write(), "moved past: settled");

        f.issue("7");
        f.answered::<()>("7", &Err(ClientError::transport("reset")));
        f.observe(None);
        assert!(!f.needs_write(), "deleted: settled");

        f.issue("8");
        f.answered::<()>("8", &Err(status(409)));
        assert!(!f.needs_write(), "refused: settled");
        f.issue("9");
        assert!(f.needs_write(), "a dropped caller leaves it unsettled");
        f.observe(Some("10"));
        assert!(!f.needs_write());

        let mut fresh = WriteFence::default();
        fresh.observe(None);
        assert!(!fresh.needs_write(), "nothing to fence on an absent object");
    }

    #[test]
    fn epoch_values_never_repeat() {
        let e = Epoch::new();
        let (a, b) = (e.next_value(), e.next_value());
        assert_ne!(a, b);
        assert!(a.starts_with(&e.boot));
    }
}
