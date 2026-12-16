//! Upstream `ttl-controller` (`pkg/controller/ttl/ttl_controller.go`):
//! stamps `node.alpha.kubernetes.io/ttl` on every `Node` according to cluster
//! size so kubelets scale their object cache TTL smoothly in large clusters.

use core::future::Future;
use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::Node;
use rk_client_api::{RkClient, UpdateOptions};
use rk_controller_runtime::{
    ControllerError, ReconcileAction, ReconcileContext, Reconciler, WriteSink,
};
use rk_informer::{Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{ControllerContext, is_conflict, is_not_found};

/// Upstream controller name.
pub const CONTROLLER_NAME: &str = "ttl-controller";
/// Node annotation set by the TTL controller.
pub const NODE_TTL_ANNOTATION: &str = "node.alpha.kubernetes.io/ttl";

type NodeObj = Kube<Node>;

/// Upstream `getTTLSeconds` cluster-size step table (seconds).
#[must_use]
pub const fn desired_ttl_seconds(node_count: usize) -> u64 {
    match node_count {
        0..=100 => 0,
        101..=500 => 15,
        501..=1000 => 30,
        1001..=2000 => 60,
        2001..=4000 => 120,
        _ => 300,
    }
}

/// Returns `Some(updated_node)` when `node`'s `node.alpha.kubernetes.io/ttl`
/// annotation differs from `desired_ttl_seconds(node_count)`.
#[must_use]
pub fn desired_node_ttl_update(node: &Node, node_count: usize) -> Option<Node> {
    let want = desired_ttl_seconds(node_count).to_string();
    let have = node
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(NODE_TTL_ANNOTATION))
        .map(String::as_str);
    if have == Some(want.as_str()) {
        return None;
    }
    let mut updated = node.clone();
    updated
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(NODE_TTL_ANNOTATION.to_owned(), want);
    Some(updated)
}

/// Controller maintaining `node.alpha.kubernetes.io/ttl` across cluster Nodes.
pub struct TtlController<C, S> {
    ctx: ControllerContext<C, S>,
    nodes: Lister<NodeObj>,
}

impl<C, S> core::fmt::Debug for TtlController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TtlController").finish_non_exhaustive()
    }
}

impl<C, S> TtlController<C, S>
where
    C: RkClient + 'static,
    S: WriteSink + 'static,
{
    /// Constructs a [`TtlController`] backed by the shared `Node` informer.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, node_informer: &SharedIndexInformer<NodeObj>) -> Self {
        Self {
            ctx,
            nodes: node_informer.lister(),
        }
    }

    async fn reconcile_impl(&self, key: ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let name = key.name();
        let Some(node_obj) = self.nodes.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        let node_count = self.nodes.list_all().len();
        let Some(updated) = desired_node_ttl_update(&node_obj.0, node_count) else {
            return Ok(ReconcileAction::Done);
        };
        match self
            .ctx
            .sink
            .update_typed(
                &self.ctx.request,
                &Kube::new(updated),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
            Err(e) if is_conflict(&e) => {
                Ok(ReconcileAction::RequeueAfter(Duration::from_millis(50)))
            }
            Err(e) => Err(ControllerError::reconcile(format!(
                "update Node {name} TTL annotation: {e}"
            ))),
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for TtlController<C, S>
where
    C: RkClient + 'static,
    S: WriteSink + 'static,
{
    fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> impl Future<Output = Result<ReconcileAction, ControllerError>> + Send {
        self.reconcile_impl(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_step_table_and_node_annotation_update() {
        assert_eq!(desired_ttl_seconds(1), 0);
        assert_eq!(desired_ttl_seconds(100), 0);
        assert_eq!(desired_ttl_seconds(101), 15);
        assert_eq!(desired_ttl_seconds(501), 30);
        assert_eq!(desired_ttl_seconds(1500), 60);
        assert_eq!(desired_ttl_seconds(3000), 120);
        assert_eq!(desired_ttl_seconds(5000), 300);

        let mut node = Node::default();
        node.metadata.name = "n1".to_owned();
        let updated = desired_node_ttl_update(&node, 250).unwrap();
        assert_eq!(
            updated
                .metadata
                .annotations
                .as_ref()
                .unwrap()
                .get(NODE_TTL_ANNOTATION)
                .map(String::as_str),
            Some("15")
        );
        assert!(desired_node_ttl_update(&updated, 250).is_none());
        let grown = desired_node_ttl_update(&updated, 2500).unwrap();
        assert_eq!(
            grown
                .metadata
                .annotations
                .as_ref()
                .unwrap()
                .get(NODE_TTL_ANNOTATION)
                .map(String::as_str),
            Some("120")
        );
    }
}
