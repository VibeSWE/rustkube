//! Per-request linearizable read barrier for HA read-only API requests.
//!
//! An HA voter runs a quorum Raft `ReadIndex` in [`crate::ha_server::RbacFreshness`]
//! before authorizing a read-only request (`GET`/`HEAD`/`LIST`/`WATCH`). Once that
//! linearizable revision `rev` is confirmed and applied locally, scoping the
//! request's eligible data reads to `with_data_read_barrier` lets `HaStoreHandle`'s
//! `get` / `list_page` / `list_page_opts` read directly from the already-applied
//! MVCC snapshot instead of issuing a second sequential quorum `ReadIndex`.
//!
//! Invariants preserved:
//! - [`rk_store_api::KvStore::read_index`] is NEVER overridden: every direct
//!   `read_index()` call strictly runs a genuine Raft `ReadIndex` obeying
//!   `rk-store-api`'s contract.
//! - RBAC storage prefixes are NEVER served via the cached barrier so any nested
//!   dirty-RBAC reload always executes a genuine linearizable read.
//! - Barriers are bound to the exact `Arc<HaRaftStore>` pointer and require
//!   `current_revision() >= rev`, and `HaRaftStore::get_with` / `list_page*_with`
//!   still check `fence()` so closed/poisoned replicas always fail closed.

use core::future::Future;
use std::sync::Arc;

use rk_raft_store::ha::HaRaftStore;
use rk_store_api::{KvStore as _, Revision};

tokio::task_local! {
    /// Linearizable `Revision` already established for the current read-only
    /// HTTP request on one specific [`HaRaftStore`] (identified by its `Arc`
    /// allocation address).
    static REQUEST_DATA_BARRIER: (usize, Revision);
}

/// Runs `fut` knowing that a quorum-backed linearizable `ReadIndex` has already
/// completed on `ha` after this read-only request arrived and the local MVCC
/// state machine has applied through at least `rev`.
pub(crate) async fn with_data_read_barrier<F: Future>(
    ha: &Arc<HaRaftStore>,
    rev: Revision,
    fut: F,
) -> F::Output {
    let key = Arc::as_ptr(ha) as usize;
    REQUEST_DATA_BARRIER.scope((key, rev), fut).await
}

/// Serves one pre-authorized request through `pipeline`, reusing `barrier`
/// (when present and RBAC is not dirty) for both data reads and watch/get
/// read barriers.
pub(crate) async fn handle_preauth_with_barrier<S>(
    pipeline: &rk_apiserver::ApiPipeline<S>,
    raw_method: &str,
    rest: &rk_apiserver::RestRequest<'_>,
    pre_auth: &rk_apiserver::PreAuthToken,
    barrier: Option<(&Arc<HaRaftStore>, Revision)>,
) -> rk_apiserver::RestReply
where
    S: rk_store_api::KvStore + 'static,
    S::Watch: 'static,
{
    if let Some((ha, rev)) = barrier.filter(|_| !pipeline.rbac_is_dirty()) {
        let pre_auth = pre_auth.clone().with_confirmed_read_index(rev);
        with_data_read_barrier(
            ha,
            rev,
            pipeline.handle_with_preauth_shared(raw_method, rest, &pre_auth),
        )
        .await
    } else {
        pipeline
            .handle_with_preauth_shared(raw_method, rest, pre_auth)
            .await
    }
}

/// Returns `true` for Kubernetes RBAC storage prefixes so dirty-RBAC reloads
/// never reuse an earlier request barrier.
#[inline]
fn is_rbac_storage_key(key_or_prefix: &[u8]) -> bool {
    const RBAC_PREFIXES: &[&[u8]] = &[
        b"/registry/clusterroles",
        b"/registry/clusterrolebindings",
        b"/registry/roles",
        b"/registry/rolebindings",
    ];
    RBAC_PREFIXES.iter().any(|p| {
        key_or_prefix.starts_with(p) && matches!(key_or_prefix.get(p.len()), None | Some(b'/'))
    })
}

/// Returns `true` when `key_or_prefix` on `ha` may read from the locally
/// applied MVCC snapshot under an active request-scoped read barrier.
#[inline]
pub(crate) fn active_for_data_key(ha: &Arc<HaRaftStore>, key_or_prefix: &[u8]) -> bool {
    if is_rbac_storage_key(key_or_prefix) {
        return false;
    }
    let key = Arc::as_ptr(ha) as usize;
    REQUEST_DATA_BARRIER
        .try_with(|&(barrier_key, rev)| barrier_key == key && ha.current_revision() >= rev)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use rk_store_api::{ListBound, ListPageOpts, TxnRequest};

    use super::*;

    #[tokio::test]
    async fn data_read_barrier_reuses_single_raft_read_index_and_protects_rbac_and_read_index() {
        let store = crate::store::tests::mem_ha();
        let other = crate::store::tests::mem_ha();
        store
            .txn(TxnRequest::put("/registry/configmaps/default/a", "val-a"))
            .await
            .unwrap();
        store
            .txn(TxnRequest::put("/registry/clusterroles/admin", "role-a"))
            .await
            .unwrap();

        let rev = store.read_index().await.unwrap();
        let confirmed_before = store
            .inner()
            .status()
            .expect("status")
            .stats
            .node
            .reads_confirmed;

        // Data-plane GET, LIST, and list_page_opts serve locally with 0 extra
        // Raft ReadIndex rounds.
        with_data_read_barrier(store.inner(), rev, async {
            let (entry, at_rev) = store
                .get(b"/registry/configmaps/default/a", None)
                .await
                .unwrap();
            assert_eq!(entry.unwrap().value.as_ref(), b"val-a");
            assert!(at_rev >= rev);

            let page = store
                .list_page(b"/registry/configmaps/default/", None, 10, None)
                .await
                .unwrap();
            assert_eq!(page.entries.len(), 1);
            assert!(page.rev >= rev);

            let opts_page = store
                .list_page_opts(
                    b"/registry/configmaps/default/",
                    ListPageOpts {
                        bound: ListBound::Prefix,
                        limit: 10,
                        at: None,
                        require_lease: false,
                    },
                )
                .await
                .unwrap();
            assert_eq!(opts_page.entries.len(), 1);
        })
        .await;

        let confirmed_after_data = store
            .inner()
            .status()
            .expect("status")
            .stats
            .node
            .reads_confirmed;
        assert_eq!(
            confirmed_after_data, confirmed_before,
            "data reads inside with_data_read_barrier must not issue a second Raft ReadIndex"
        );

        // RBAC storage prefixes and direct `read_index()` calls MUST still
        // execute genuine Raft ReadIndex barriers.
        with_data_read_barrier(store.inner(), rev, async {
            let _ = store
                .get(b"/registry/clusterroles/admin", None)
                .await
                .unwrap();
            let _ = store.read_index().await.unwrap();
        })
        .await;
        let confirmed_after_rbac_and_idx = store
            .inner()
            .status()
            .expect("status")
            .stats
            .node
            .reads_confirmed;
        assert!(
            confirmed_after_rbac_and_idx >= confirmed_after_data + 2,
            "RBAC reads and direct read_index() must always run genuine Raft ReadIndex"
        );

        // A barrier scoped to `other` must NOT bypass `store`'s ReadIndex.
        let other_rev = other.read_index().await.unwrap();
        with_data_read_barrier(other.inner(), other_rev, async {
            let _ = store
                .get(b"/registry/configmaps/default/a", None)
                .await
                .unwrap();
        })
        .await;
        let confirmed_cross = store
            .inner()
            .status()
            .expect("status")
            .stats
            .node
            .reads_confirmed;
        assert!(
            confirmed_cross > confirmed_after_rbac_and_idx,
            "barrier from another HaRaftStore must never satisfy this store"
        );

        // Closed replica still fails closed inside `with_data_read_barrier`.
        store.inner().shutdown();
        with_data_read_barrier(store.inner(), rev, async {
            assert!(
                store
                    .get(b"/registry/configmaps/default/a", None)
                    .await
                    .is_err()
            );
        })
        .await;
        other.inner().shutdown();
    }
}
