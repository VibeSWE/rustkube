//! etcd-native revision numbering over RustKube's fixed-width revisions.
//!
//! RustKube stores start at [`INITIAL_REVISION`] (`10^12`, ADR-013): an empty store
//! reports `10^12` and its first write commits at `10^12 + 1`. A stock etcd starts
//! at revision `1` (empty store) and its first write commits at `2`, and upstream
//! clients rely on that: the Kubernetes storage correctness suite
//! (`test/integration/apiserver/storage`, `TestCorrectness`) picks "past"
//! `resourceVersion`s uniformly from `[1, current)` and expects every one of them
//! to be a readable, never-compacted revision of a fresh etcd. With raw `10^12`
//! revisions, the whole `[1, 10^12)` range is unreadable, so Exact lists and
//! watches there fail with `410` instead of serving the empty initial state.
//!
//! [`EtcdRevisions`] wraps any [`KvStore`] and shifts every revision crossing the
//! seam by [`REVISION_OFFSET`] (`INITIAL_REVISION - 1`): store revision
//! `INITIAL_REVISION + k` is etcd revision `1 + k`, in both directions, for read
//! snapshots, entries (`create_rev` / `mod_rev`), CAS preconditions, transaction
//! outcomes, batch results, watch events, bookmarks and compaction errors. The
//! translation is a constant add/subtract on owned values (no allocation, except
//! the copy-on-write of a `prev` the store still shares behind an `Arc`), so the
//! shim's etcd logic sees exactly the numbering a real etcd member would produce.

use core::future::Future;
use core::task::{Context, Poll};
use std::sync::Arc;

use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, ExpectRev, INITIAL_REVISION, KvEntry, KvStore, ListPage,
    ListPageOpts, Revision, StoreError, TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
};

/// Revision of an empty store in etcd numbering (stock etcd starts at `1`).
pub const ETCD_INITIAL_REVISION: u64 = 1;

/// Store revision `INITIAL_REVISION + k` maps to etcd revision `ETCD_INITIAL_REVISION + k`.
pub const REVISION_OFFSET: u64 = INITIAL_REVISION - ETCD_INITIAL_REVISION;

const _: () = assert!(INITIAL_REVISION - REVISION_OFFSET == ETCD_INITIAL_REVISION);

/// Store revision → etcd revision (`0` stays `0`).
#[inline]
#[must_use]
pub const fn to_etcd(rev: Revision) -> Revision {
    Revision(rev.0.saturating_sub(REVISION_OFFSET))
}

/// etcd revision → store revision.
///
/// etcd revision `0` (never a committed revision) maps to the empty-store revision:
/// nothing ever commits at or below it, so reads and watch cursors there are
/// equivalent.
#[inline]
#[must_use]
pub const fn to_store(rev: Revision) -> Revision {
    let r = if rev.0 < ETCD_INITIAL_REVISION {
        ETCD_INITIAL_REVISION
    } else {
        rev.0
    };
    Revision(r.saturating_add(REVISION_OFFSET))
}

#[inline]
fn entry_to_etcd(mut e: KvEntry) -> KvEntry {
    e.create_rev = to_etcd(e.create_rev);
    e.mod_rev = to_etcd(e.mod_rev);
    e
}

#[inline]
fn opt_entry_to_etcd(e: Option<KvEntry>) -> Option<KvEntry> {
    e.map(entry_to_etcd)
}

/// [`entry_to_etcd`] on a shared `prev` (copy-on-write: clones only while the
/// store still shares it, e.g. with its watch history).
#[inline]
fn shared_entry_to_etcd(e: &mut Arc<KvEntry>) {
    let e = Arc::make_mut(e);
    e.create_rev = to_etcd(e.create_rev);
    e.mod_rev = to_etcd(e.mod_rev);
}

/// Translates revisions carried by a store error into etcd numbering.
#[must_use]
pub fn error_to_etcd(err: StoreError) -> StoreError {
    match err {
        StoreError::Conflict { current } => StoreError::Conflict {
            current: current.map(to_etcd),
        },
        StoreError::Compacted {
            requested,
            compacted,
        } => StoreError::Compacted {
            requested: to_etcd(requested),
            compacted: to_etcd(compacted),
        },
        other => other,
    }
}

fn event_to_etcd(ev: &mut WatchEvent) {
    match ev {
        WatchEvent::Added { entry } => {
            entry.create_rev = to_etcd(entry.create_rev);
            entry.mod_rev = to_etcd(entry.mod_rev);
        }
        WatchEvent::Modified { entry, prev } => {
            entry.create_rev = to_etcd(entry.create_rev);
            entry.mod_rev = to_etcd(entry.mod_rev);
            shared_entry_to_etcd(prev);
        }
        WatchEvent::Deleted { prev, rev } => {
            prev.create_rev = to_etcd(prev.create_rev);
            prev.mod_rev = to_etcd(prev.mod_rev);
            *rev = to_etcd(*rev);
        }
        WatchEvent::Bookmark { rev, .. } => *rev = to_etcd(*rev),
    }
}

fn txn_outcome_to_etcd(o: TxnOutcome) -> TxnOutcome {
    match o {
        TxnOutcome::Committed { rev, prev, current } => TxnOutcome::Committed {
            rev: to_etcd(rev),
            prev: opt_entry_to_etcd(prev),
            current: opt_entry_to_etcd(current),
        },
        TxnOutcome::Conflict { rev, current } => TxnOutcome::Conflict {
            rev: to_etcd(rev),
            current: opt_entry_to_etcd(current),
        },
    }
}

fn batch_to_etcd(mut b: BatchTxnResponse) -> BatchTxnResponse {
    b.rev = to_etcd(b.rev);
    for r in &mut b.results {
        if let Some(prev) = r.prev.as_mut() {
            shared_entry_to_etcd(prev);
        }
        r.current = r.current.take().map(entry_to_etcd);
    }
    b
}

fn page_to_etcd(mut p: ListPage) -> ListPage {
    p.rev = to_etcd(p.rev);
    for e in &mut p.entries {
        e.create_rev = to_etcd(e.create_rev);
        e.mod_rev = to_etcd(e.mod_rev);
    }
    p
}

/// A [`KvStore`] exposing `inner` with etcd-native revision numbering.
#[derive(Debug)]
pub struct EtcdRevisions<S> {
    inner: std::sync::Arc<S>,
}

impl<S> EtcdRevisions<S> {
    /// Wraps `inner`.
    pub fn new(inner: std::sync::Arc<S>) -> Self {
        Self { inner }
    }

    /// The wrapped store (raw RustKube revisions).
    pub fn inner(&self) -> &std::sync::Arc<S> {
        &self.inner
    }
}

/// [`WatchCursor`] translating every event and error to etcd numbering.
#[derive(Debug)]
pub struct EtcdWatch<W>(W);

impl<W: WatchCursor> WatchCursor for EtcdWatch<W> {
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        self.0.poll_event(cx).map(|r| {
            r.map(|mut ev| {
                event_to_etcd(&mut ev);
                ev
            })
            .map_err(error_to_etcd)
        })
    }

    fn rev_has_more(&self) -> bool {
        self.0.rev_has_more()
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    fn confirmed_progress(&self, store_progress: Revision) -> Option<Revision> {
        self.0
            .confirmed_progress(to_store(store_progress))
            .map(|r| to_etcd(r).min(store_progress))
    }

    fn try_next_batch(
        &mut self,
        out: &mut Vec<WatchEvent>,
        max_events: usize,
    ) -> Result<usize, StoreError> {
        let start = out.len();
        let res = self.0.try_next_batch(out, max_events);
        // Translate whatever was appended, including events drained before an error.
        for ev in out.iter_mut().skip(start) {
            event_to_etcd(ev);
        }
        res.map_err(error_to_etcd)
    }
}

impl<S: KvStore> KvStore for EtcdRevisions<S> {
    type Watch = EtcdWatch<S::Watch>;

    fn current_revision(&self) -> Revision {
        to_etcd(self.inner.current_revision())
    }

    fn watch_progress_revision(&self) -> Revision {
        to_etcd(self.inner.watch_progress_revision())
    }

    fn compacted_revision(&self) -> Revision {
        to_etcd(self.inner.compacted_revision())
    }

    fn durable_compacted_revision(&self) -> Revision {
        to_etcd(self.inner.durable_compacted_revision())
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        let fut = self.inner.read_index();
        async move { fut.await.map(to_etcd).map_err(error_to_etcd) }
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let fut = self.inner.get(key, at.map(to_store));
        async move {
            fut.await
                .map(|(e, r)| (opt_entry_to_etcd(e), to_etcd(r)))
                .map_err(error_to_etcd)
        }
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let fut = self
            .inner
            .list_page(prefix, start_after, limit, at.map(to_store));
        async move { fut.await.map(page_to_etcd).map_err(error_to_etcd) }
    }

    fn list_page_opts(
        &self,
        prefix: &[u8],
        mut opts: ListPageOpts<'_>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        opts.at = opts.at.map(to_store);
        let fut = self.inner.list_page_opts(prefix, opts);
        async move { fut.await.map(page_to_etcd).map_err(error_to_etcd) }
    }

    fn txn(
        &self,
        mut req: TxnRequest,
    ) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        if let ExpectRev::Exact(rev) = &mut req.expect {
            *rev = to_store(*rev);
        }
        let fut = self.inner.txn(req);
        async move { fut.await.map(txn_outcome_to_etcd).map_err(error_to_etcd) }
    }

    /// Every op's `ExpectRev::Exact(r)` precondition is translated with
    /// [`to_store`] (like [`KvStore::txn`]): a pre-genesis etcd revision
    /// (`< 1`) maps onto the empty-store revision, at which nothing ever
    /// commits, so it fails as a `Conflict`. A `Conflict { current }` is
    /// mapped back to etcd numbering.
    fn batch_txn(
        &self,
        mut req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        for op in &mut req.ops {
            if let ExpectRev::Exact(rev) = &mut op.expect {
                *rev = to_store(*rev);
            }
        }
        req.expect_head = req.expect_head.map(to_store);
        let fut = self.inner.batch_txn(req);
        async move { fut.await.map(batch_to_etcd).map_err(error_to_etcd) }
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        let fut = self.inner.compact(to_store(rev));
        async move { fut.await.map(to_etcd).map_err(error_to_etcd) }
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe(prefix, to_store(from_rev))
            .map(EtcdWatch)
            .map_err(error_to_etcd)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner
            .watch_list(prefix)
            .map(EtcdWatch)
            .map_err(error_to_etcd)
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes(prefixes, to_store(from_rev))
            .map(EtcdWatch)
            .map_err(error_to_etcd)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, to_store(from_rev))
            .map(EtcdWatch)
            .map_err(error_to_etcd)
    }

    fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
        self.inner
            .watch_list_prefixes(prefixes)
            .map(EtcdWatch)
            .map_err(error_to_etcd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_is_an_exact_shift_with_etcd_origin() {
        assert_eq!(to_etcd(Revision(INITIAL_REVISION)), Revision(1));
        assert_eq!(to_etcd(Revision(INITIAL_REVISION + 1)), Revision(2));
        assert_eq!(to_store(Revision(1)), Revision(INITIAL_REVISION));
        assert_eq!(to_store(Revision(2)), Revision(INITIAL_REVISION + 1));
        // etcd revision 0 is never committed: it maps onto the empty-store revision.
        assert_eq!(to_store(Revision(0)), Revision(INITIAL_REVISION));
        assert_eq!(to_etcd(Revision(0)), Revision(0));
        for k in [0_u64, 1, 7, 1 << 20, 8_999_999_999_998] {
            let store = Revision(INITIAL_REVISION + k);
            assert_eq!(to_store(to_etcd(store)), store);
        }
    }

    #[test]
    fn errors_translate_revisions() {
        let e = error_to_etcd(StoreError::Compacted {
            requested: Revision(INITIAL_REVISION + 3),
            compacted: Revision(INITIAL_REVISION + 9),
        });
        assert_eq!(
            e,
            StoreError::Compacted {
                requested: Revision(4),
                compacted: Revision(10)
            }
        );
        let c = error_to_etcd(StoreError::Conflict {
            current: Some(Revision(INITIAL_REVISION + 5)),
        });
        assert_eq!(
            c,
            StoreError::Conflict {
                current: Some(Revision(6))
            }
        );
        assert_eq!(error_to_etcd(StoreError::NotFound), StoreError::NotFound);
    }

    /// R7 regression: `batch_txn` preconditions are etcd revisions and must
    /// be shifted into the store's `10^12` revision space (and `Conflict`
    /// shifted back), exactly like `txn`.
    #[tokio::test]
    async fn batch_txn_translates_expect_and_conflict_revisions() {
        use rk_store_api::BatchOp;
        let store = EtcdRevisions::new(std::sync::Arc::new(rk_mvcc_cacher::MvccCacher::new()));
        let put = |k: &'static [u8], v: &'static [u8], e: ExpectRev| {
            BatchTxnRequest::new(vec![BatchOp::put(k, v).with_expect(e)])
        };
        // First write commits at etcd revision 2.
        let r = store
            .batch_txn(put(b"/k", b"v1", ExpectRev::Absent))
            .await
            .unwrap();
        assert_eq!(r.rev, Revision(2));
        // A stale revision conflicts and reports the current one in etcd numbering.
        for stale in [0, 1] {
            let err = store
                .batch_txn(put(b"/k", b"x", ExpectRev::Exact(Revision(stale))))
                .await
                .unwrap_err();
            assert_eq!(
                err,
                StoreError::Conflict {
                    current: Some(Revision(2))
                }
            );
        }
        // The current revision (etcd numbering) satisfies `Exact`.
        let r = store
            .batch_txn(BatchTxnRequest::new(vec![
                BatchOp::put(&b"/k"[..], &b"v2"[..]).with_expect(ExpectRev::Exact(Revision(2))),
                BatchOp::put(&b"/other"[..], &b"x"[..]).with_expect(ExpectRev::Absent),
            ]))
            .await
            .unwrap();
        assert_eq!(r.rev, Revision(3));
        let err = store
            .batch_txn(BatchTxnRequest::new(vec![
                BatchOp::delete(&b"/k"[..]).with_expect(ExpectRev::Exact(Revision(2))),
            ]))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            StoreError::Conflict {
                current: Some(Revision(3))
            }
        );
        let (e, _) = store.get(b"/k", None).await.unwrap();
        assert_eq!(e.unwrap().mod_rev, Revision(3));
    }

    /// R3 P1-4: `EtcdRevisions<MvccCacher>` must forward
    /// `subscribe_prefixes_from_or_future` with the translated future revision
    /// floor so oversized batches `<= future_rev` never overflow bounded watch
    /// queues with `410 Compacted`.
    #[tokio::test]
    async fn r3_p1_4_etcd_revisions_future_watch_skips_oversized_batches_without_410() {
        use rk_mvcc_cacher::{MvccCacher, MvccConfig};
        use rk_store_api::{BatchOp, WatchCursor};

        let cacher = MvccCacher::with_config(MvccConfig {
            watch_queue_capacity: 2,
            ..MvccConfig::default()
        });
        let store = EtcdRevisions::new(std::sync::Arc::new(cacher));
        let head = store.current_revision();
        let floor = Revision(head.get() + 2);

        let mut watch = store
            .subscribe_prefixes_from_or_future(&[b"/p/", b"/q/"], floor)
            .expect("subscribe_prefixes_from_or_future");

        // Commit an oversized 6-key batch strictly below `floor` (cap=2).
        let ops: Vec<BatchOp> = (0..6)
            .map(|i| BatchOp::put(format!("/p/pre-{i}").into_bytes(), b"v".to_vec()))
            .collect();
        let batch1 = store.batch_txn(BatchTxnRequest::new(ops)).await.unwrap();
        assert_eq!(batch1.rev, Revision(head.get() + 1));

        // Commit another oversized batch right at `floor` (still `<= floor`).
        let ops2: Vec<BatchOp> = (0..6)
            .map(|i| BatchOp::put(format!("/q/at-{i}").into_bytes(), b"v".to_vec()))
            .collect();
        let batch2 = store.batch_txn(BatchTxnRequest::new(ops2)).await.unwrap();
        assert_eq!(batch2.rev, floor);

        // Must NOT have overflowed with 410!
        assert_eq!(
            watch.try_next(),
            Ok(None),
            "writes <= future floor must be skipped without 410 overflow"
        );

        // Now commit an eligible write strictly above `floor` and verify delivery
        // with etcd-numbered revision.
        let after = store
            .txn(TxnRequest::put(&b"/p/after"[..], &b"ok"[..]))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        assert_eq!(after, Revision(floor.get() + 1));
        match watch.try_next().expect("eligible event must not 410") {
            Some(WatchEvent::Added { entry }) => {
                assert_eq!(entry.key.as_ref(), b"/p/after");
                assert_eq!(entry.mod_rev, after);
            }
            other => panic!("expected Added(/p/after), got {other:?}"),
        }
    }
}
