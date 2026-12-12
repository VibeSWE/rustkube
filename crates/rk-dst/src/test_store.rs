//! Type erasure for fault-injection tests. Share a single monomorphization
//! of the API pipeline and HTTP server across different store wrappers.
//! Each request still goes through its real store and watch cursor.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, ListPageOpts, Revision,
    StoreError, TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
};

/// A test-only store that preserves the concrete backend's optional operations.
pub struct TestStore(Arc<dyn Backend>);

/// The underlying test store's watch, including its progress and batching behavior.
pub struct TestWatch(Box<dyn WatchCursor>);

impl TestStore {
    /// Wrap a fault-injection store for use by a test server.
    pub fn new<S: KvStore>(store: S) -> Self
    where
        S::Watch: 'static,
    {
        Self::shared(Arc::new(store))
    }

    /// Keep a typed handle in the test to trigger faults or check counters.
    pub fn shared<S: KvStore>(store: Arc<S>) -> Self
    where
        S::Watch: 'static,
    {
        Self(store)
    }
}

impl WatchCursor for TestWatch {
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        self.0.poll_event(cx)
    }
    fn rev_has_more(&self) -> bool {
        self.0.rev_has_more()
    }
    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
    fn confirmed_progress(&self, progress: Revision) -> Option<Revision> {
        self.0.confirmed_progress(progress)
    }
    fn try_next(&mut self) -> Result<Option<WatchEvent>, StoreError> {
        self.0.try_next()
    }
    fn try_next_batch(
        &mut self,
        out: &mut Vec<WatchEvent>,
        max: usize,
    ) -> Result<usize, StoreError> {
        self.0.try_next_batch(out, max)
    }
}

type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

// KvStore has opaque future return types and an associated cursor. Keep
// the object-safe shim and both sides of its forwarding in lockstep,
// including the optional methods with store-specific optimizations.
macro_rules! forward_store {
    (
        revisions: $($rev:ident),+;
        futures: { $( $op:ident($($arg:ident: $ty:ty),*) -> $out:ty; )+ }
        watches: $( $watch:ident($($param:ident: $pt:ty),*); )+
    ) => {
        trait Backend: Send + Sync {
            $( fn $rev(&self) -> Revision; )+
            $( fn $op<'a>(&'a self, $($arg: $ty),*) -> StoreFuture<'a, $out>; )+
            $( fn $watch(&self, $($param: $pt),*) -> Result<TestWatch, StoreError>; )+
        }
        impl<S: KvStore> Backend for S where S::Watch: 'static {
            $( fn $rev(&self) -> Revision { KvStore::$rev(self) } )+
            $( fn $op<'a>(&'a self, $($arg: $ty),*) -> StoreFuture<'a, $out> {
                Box::pin(KvStore::$op(self, $($arg),*))
            } )+
            $( fn $watch(&self, $($param: $pt),*) -> Result<TestWatch, StoreError> {
                KvStore::$watch(self, $($param),*).map(|cursor| TestWatch(Box::new(cursor)))
            } )+
        }
        impl KvStore for TestStore {
            type Watch = TestWatch;
            $( fn $rev(&self) -> Revision { self.0.$rev() } )+
            // Each input borrow in KvStore is independent. The boxed
            // future only needs them for their common lifetime.
            fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
                self.0.read_index()
            }
            async fn get(&self, key: &[u8], at: Option<Revision>) -> Result<(Option<KvEntry>, Revision), StoreError> {
                self.0.get(key, at).await
            }
            async fn list_page(&self, prefix: &[u8], start: Option<&[u8]>, limit: usize, at: Option<Revision>) -> Result<ListPage, StoreError> {
                self.0.list_page(prefix, start, limit, at).await
            }
            async fn list_page_opts(&self, prefix: &[u8], opts: ListPageOpts<'_>) -> Result<ListPage, StoreError> {
                self.0.list_page_opts(prefix, opts).await
            }
            fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
                self.0.txn(req)
            }
            fn batch_txn(&self, req: BatchTxnRequest) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
                self.0.batch_txn(req)
            }
            fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
                self.0.compact(rev)
            }
            $( fn $watch(&self, $($param: $pt),*) -> Result<Self::Watch, StoreError> {
                self.0.$watch($($param),*)
            } )+
        }
    };
}

forward_store! {
    revisions: current_revision, watch_progress_revision, compacted_revision, durable_compacted_revision;
    futures: {
        read_index() -> Revision;
        get(key: &'a [u8], at: Option<Revision>) -> (Option<KvEntry>, Revision);
        list_page(prefix: &'a [u8], start: Option<&'a [u8]>, limit: usize, at: Option<Revision>) -> ListPage;
        list_page_opts(prefix: &'a [u8], opts: ListPageOpts<'a>) -> ListPage;
        txn(req: TxnRequest) -> TxnOutcome;
        batch_txn(req: BatchTxnRequest) -> BatchTxnResponse;
        compact(rev: Revision) -> Revision;
    }
    watches:
        subscribe(prefix: &[u8], from: Revision);
        watch_list(prefix: &[u8]);
        subscribe_prefixes(prefixes: &[&[u8]], from: Revision);
        watch_list_prefixes(prefixes: &[&[u8]]);
        subscribe_prefixes_from_or_future(prefixes: &[&[u8]], from: Revision);
}
