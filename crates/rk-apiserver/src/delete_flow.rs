//! The storage state machine of one named DELETE, shared by built-in kinds
//! ([`crate::ApiPipeline::delete`]) and custom resources (`cr_delete`).
//!
//! It mirrors upstream v1.37.3 `Store.Delete`
//! (`staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:1203-1301`)
//! over a watch-cached storage:
//!
//! * the first read is the registry's: `rest.BeforeDelete` checks the
//!   client's preconditions as the registry does (`rest/delete.go:84-103`)
//!   and the storage operation is chosen ONCE (`store.go:1236-1247`): the
//!   graceful / finalizer update ([`Phase::Update`]), a Namespace / CRD's
//!   conditional update ([`Phase::Terminate`]) or the direct removal
//!   ([`Phase::Remove`]);
//! * each storage operation starts from the watch cache's copy, the
//!   suggested state (`storage/cacher/delegator.go:81-94,193-206`). A
//!   failure on a suggested state (a precondition, admission, `errDeleteNow`,
//!   `errAlreadyDeleting`) refreshes it: on the same revision the failure
//!   stands, on a newer one the step runs again on the fresh object
//!   (`storage/etcd3/store.go:495-552` `GuaranteedUpdate`,
//!   `etcd3/store.go:382-446` `conditionalDelete`). A failure on a current
//!   state (after a refresh or a lost write, `etcd3/store.go:544,624`)
//!   stands at once;
//! * every later read checks the client's preconditions as storage does
//!   (`storage/interfaces.go:155-170`);
//! * `errDeleteNow` ends the update without a write. A dry run returns the
//!   empty output (`store.go:1272-1277`); a live one goes on to
//!   `Storage.Delete` (`store.go:1278-1288`) from a fresh suggested state,
//!   whose `resourceVersion` precondition, if the client gave one, is the
//!   empty output's `""` (`store.go:1257-1265`).
//!
//! In RustKube every read is a consistent read, so a suggested state is the
//! read that starts a storage operation, as a caught-up watch cache gives
//! it. The one deviation: a removal finding finalizers (after the request's
//! GC policy) returns to the update instead of removing the object.

use rk_store_api::Revision;

use crate::error::{ApiError, ApiResult};

/// The storage operation of a named DELETE, chosen from the first read.
#[derive(Debug)]
pub(crate) enum Phase<O> {
    /// Nothing read yet.
    First,
    /// A first Namespace / CRD DELETE's conditional update (namespace
    /// `storage.go:174-237`, CRD `customresourcedefinition/etcd.go:119-159`).
    Terminate,
    /// `Store.updateForGracefulDeletionAndFinalizers`
    /// (`store.go:1116-1199`); `initial` is the first read after the initial
    /// `rest.BeforeDelete` (`in`, returned on `errAlreadyDeleting`).
    Update { initial: O },
    /// `Storage.Delete`: `last` is the object a zero-period graceful update
    /// wrote (`ignoreNotFound`), `rv` the `resourceVersion` precondition
    /// replacing the client's (`""` after `errDeleteNow`, the written
    /// revision after that update), and `recount` a quota recount that
    /// update still owes.
    Remove {
        last: Option<O>,
        rv: Option<String>,
        recount: bool,
    },
}

/// A step's failure on a suggested state, kept until the refresh decides.
#[derive(Debug)]
enum Stashed {
    Err(ApiError),
    DeleteNow,
    AlreadyDeleting,
}

/// What a round does with the object just read.
#[derive(Debug)]
pub(crate) enum Begin<O> {
    /// Run the current phase on it.
    Run,
    /// A refreshed failure stands.
    Fail(ApiError),
    /// `errAlreadyDeleting` stands: reply with the first read
    /// (`finalizeDelete(in)`, `store.go:1191-1193`).
    AlreadyDeleting(O),
    /// A dry-run `errDeleteNow` stands: reply with the empty output.
    Unfilled,
}

/// How [`DeleteFlow::delete_now`] or [`DeleteFlow::already_deleting`] ends.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next<T> {
    /// Read again.
    Retry,
    /// The request's result.
    Done(T),
}

/// The per-request storage state of a named DELETE.
#[derive(Debug)]
pub(crate) struct DeleteFlow<O> {
    pub(crate) phase: Phase<O>,
    /// `origStateIsCurrent` of the running storage operation.
    current: bool,
    /// A failure on a suggested state, at that state's revision.
    stash: Option<(Revision, Stashed)>,
    /// The client gave a `resourceVersion` precondition.
    pinned_rv: bool,
    dry_run: bool,
}

impl<O: Clone> DeleteFlow<O> {
    pub(crate) const fn new(pinned_rv: bool, dry_run: bool) -> Self {
        Self {
            phase: Phase::First,
            current: false,
            stash: None,
            pinned_rv,
            dry_run,
        }
    }

    /// Whether this is the registry's first read.
    pub(crate) const fn is_first(&self) -> bool {
        matches!(self.phase, Phase::First)
    }

    /// Starts a storage operation from a suggested state.
    pub(crate) fn enter(&mut self, phase: Phase<O>) {
        self.phase = phase;
        self.current = false;
    }

    /// A round's read of the object at `rev`: a refreshed failure is
    /// decided on it (same revision: it stands; newer: the step runs again
    /// on this object, now current).
    pub(crate) fn begin(&mut self, rev: Revision) -> Begin<O> {
        let Some((at, stashed)) = self.stash.take() else {
            return Begin::Run;
        };
        if at != rev {
            return Begin::Run;
        }
        match stashed {
            Stashed::Err(e) => Begin::Fail(e),
            Stashed::AlreadyDeleting => match &self.phase {
                Phase::Update { initial } => Begin::AlreadyDeleting(initial.clone()),
                _ => Begin::Run,
            },
            Stashed::DeleteNow if self.dry_run => Begin::Unfilled,
            Stashed::DeleteNow => {
                // `Storage.Delete` starts from the cache's copy, this same
                // revision.
                self.enter_removal_after_delete_now();
                Begin::Run
            }
        }
    }

    /// The `resourceVersion` precondition storage checks, given the
    /// client's.
    pub(crate) fn storage_rv<'a>(&'a self, client: Option<&'a str>) -> Option<&'a str> {
        match &self.phase {
            Phase::Remove { rv: Some(rv), .. } => Some(rv.as_str()),
            _ => client,
        }
    }

    /// A step failed (a precondition or admission) on the state read at
    /// `rev`. On the first read or a current state the failure stands
    /// (`Err`); on a suggested one it is kept for the refresh (`Ok`: read
    /// again).
    pub(crate) fn failed(&mut self, rev: Revision, err: ApiError) -> ApiResult<()> {
        if self.current || self.is_first() {
            return Err(err);
        }
        self.refresh(rev, Stashed::Err(err));
        Ok(())
    }

    /// The update ended in `errDeleteNow` on the state read at `rev`.
    /// `Done(())`: a dry run's empty output.
    pub(crate) fn delete_now(&mut self, rev: Revision) -> Next<()> {
        if !self.current {
            self.refresh(rev, Stashed::DeleteNow);
            return Next::Retry;
        }
        if self.dry_run {
            return Next::Done(());
        }
        // `Storage.Delete` reads the cache again.
        self.enter_removal_after_delete_now();
        Next::Retry
    }

    /// The update ended in `errAlreadyDeleting` on the state read at `rev`.
    /// `Done(in)`: reply with the first read.
    pub(crate) fn already_deleting(&mut self, rev: Revision) -> Next<O> {
        if !self.current {
            self.refresh(rev, Stashed::AlreadyDeleting);
            return Next::Retry;
        }
        match &self.phase {
            Phase::Update { initial } => Next::Done(initial.clone()),
            _ => Next::Retry,
        }
    }

    /// A write lost its revision check: the next read is current
    /// (`etcd3/store.go:617-625`, `conditionalDelete`'s retry).
    pub(crate) fn write_conflict(&mut self) {
        self.current = true;
    }

    /// The removal found finalizers on the object read: back to the update
    /// on that object, which is current (RustKube's one deviation).
    pub(crate) fn back_to_update(&mut self, initial: O) {
        self.phase = Phase::Update { initial };
        self.current = true;
    }

    /// The object a zero-period graceful update wrote, when the removal
    /// finds the object gone (`ignoreNotFound`, `store.go:1180-1186,1281-1287`).
    pub(crate) fn last_existing(&self) -> Option<&O> {
        match &self.phase {
            Phase::Remove { last, .. } => last.as_ref(),
            _ => None,
        }
    }

    fn refresh(&mut self, rev: Revision, stashed: Stashed) {
        self.stash = Some((rev, stashed));
        self.current = true;
    }

    fn enter_removal_after_delete_now(&mut self) {
        let rv = self.pinned_rv.then(String::new);
        self.enter(Phase::Remove {
            last: None,
            rv,
            recount: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(n: u64) -> Revision {
        Revision(n)
    }

    fn denied() -> ApiError {
        ApiError::forbidden(
            rk_api_meta::GroupResource {
                group: "",
                resource: "configmaps",
            },
            "x",
            "denied",
        )
    }

    fn removing<O>(f: &DeleteFlow<O>) -> Option<&Option<String>> {
        match &f.phase {
            Phase::Remove { rv, .. } => Some(rv),
            _ => None,
        }
    }

    #[test]
    fn stale_delete_now_refreshes_once_then_removes() {
        // Two relabels: v1 during the update on v0, v2 during the update on
        // v1. The second errDeleteNow is on a current state: removal.
        let mut f = DeleteFlow::new(false, false);
        f.enter(Phase::Update { initial: 0 });
        assert_eq!(f.delete_now(rev(1)), Next::Retry);
        assert!(matches!(f.begin(rev(2)), Begin::Run), "moved: update again");
        assert!(removing(&f).is_none());
        assert_eq!(f.delete_now(rev(2)), Next::Retry);
        assert_eq!(removing(&f), Some(&None), "current: removal");
        assert!(matches!(f.begin(rev(3)), Begin::Run));
        assert_eq!(removing(&f), Some(&None), "even if it moved again");
    }

    #[test]
    fn unchanged_delete_now_removes_on_the_same_read_with_empty_rv() {
        let mut f = DeleteFlow::new(true, false);
        f.enter(Phase::Update { initial: 0 });
        assert_eq!(f.delete_now(rev(1)), Next::Retry);
        assert!(matches!(f.begin(rev(1)), Begin::Run));
        assert_eq!(removing(&f), Some(&Some(String::new())));
        assert_eq!(f.storage_rv(Some("1")), Some(""));
        // The removal starts from a suggested state again.
        assert!(f.failed(rev(1), denied()).is_ok());
        assert!(matches!(f.begin(rev(1)), Begin::Fail(_)), "stands");
    }

    #[test]
    fn dry_run_delete_now_is_unfilled() {
        let mut f = DeleteFlow::<u8>::new(false, true);
        f.enter(Phase::Update { initial: 0 });
        assert_eq!(f.delete_now(rev(1)), Next::Retry);
        assert!(matches!(f.begin(rev(1)), Begin::Unfilled));
        let mut f = DeleteFlow::<u8>::new(false, true);
        f.enter(Phase::Update { initial: 0 });
        f.write_conflict();
        assert_eq!(f.delete_now(rev(2)), Next::Done(()));
    }

    #[test]
    fn failures_stand_on_first_and_current_reads_only() {
        let mut f = DeleteFlow::<u8>::new(false, false);
        assert!(f.failed(rev(1), denied()).is_err(), "registry read");
        f.enter(Phase::Remove {
            last: None,
            rv: None,
            recount: false,
        });
        assert!(f.failed(rev(1), denied()).is_ok(), "suggested");
        assert!(matches!(f.begin(rev(2)), Begin::Run), "moved: again");
        assert!(f.failed(rev(2), denied()).is_err(), "current");
    }

    #[test]
    fn already_deleting_returns_the_first_read_once_current() {
        let mut f = DeleteFlow::new(false, false);
        f.enter(Phase::Update { initial: 7 });
        assert_eq!(f.already_deleting(rev(1)), Next::Retry);
        assert!(matches!(f.begin(rev(1)), Begin::AlreadyDeleting(7)));
        let mut f = DeleteFlow::new(false, false);
        f.enter(Phase::Update { initial: 7 });
        f.write_conflict();
        assert_eq!(f.already_deleting(rev(2)), Next::Done(7));
    }
}
