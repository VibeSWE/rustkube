//! `ResourceClaim`s of a pod (DRA): preparation, and what an older pod of the
//! same name still holds.

use std::sync::Arc;
use std::time::Duration;

use super::Worker;
use crate::context::KubeletEnv;
use crate::error::Result;
use crate::events::{EventType, reason};

/// How often a pod waiting for its same-name predecessor checks (and reports)
/// whether a `ResourceClaim` of that predecessor is what holds it back.
const PREDECESSOR_CHECK: Duration = Duration::from_secs(10);

impl<E: KubeletEnv> Worker<E> {
    /// Prepares the pod's claims, reporting a failure as upstream does.
    pub(super) async fn prepare_claims(&self) -> Result<()> {
        let Some(dra) = &self.sh.dra else {
            return Ok(());
        };
        let prepared =
            Box::pin(dra.prepare_pod(&*self.sh.deps.client, &self.sh.ctx, &self.pod)).await;
        if let Err(e) = &prepared {
            self.record_prepare_failure(e).await;
        }
        prepared
    }

    /// Waits until every older pod of the same name finished its cleanup
    /// (`false`: the kubelet shuts down). When what holds the pod back is a
    /// claim the older pod still has prepared, that is reported as upstream
    /// does: its cleanup can wait on a DRA driver for a long time.
    pub(super) async fn wait_for_predecessor(&mut self) -> bool {
        let sh = Arc::clone(&self.sh);
        while sh.registry.is_gated(&self.uid) {
            if let Some(dra) = &sh.dra {
                if let Some(e) =
                    Box::pin(dra.predecessor_conflict(&*sh.deps.client, &sh.ctx, &self.api_pod))
                        .await
                {
                    self.record_prepare_failure(&e).await;
                }
            }
            tokio::select! {
                () = sh.registry.wait_ungated(&self.uid) => {}
                () = tokio::time::sleep(PREDECESSOR_CHECK) => {}
                _ = self.shutdown.changed() => return false,
            }
        }
        true
    }

    async fn record_prepare_failure(&self, e: &crate::error::Error) {
        let msg = format!("Failed to prepare dynamic resources: {}", e.detail());
        self.record(
            "",
            EventType::Warning,
            reason::FAILED_PREPARE_DYNAMIC_RESOURCES,
            &msg,
        )
        .await;
    }
}
