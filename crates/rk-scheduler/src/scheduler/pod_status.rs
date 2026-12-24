//! `pods/status` patches of the report tasks.

use std::time::SystemTime;

use rk_api_core::core_v1::Pod;
use rk_client_api::{
    ObjectRef, PatchBody, PatchOptions, RequestContext, ResourceObject, RkClient, Subresource,
};

use super::{PatchResult, patch_retry_delay};
use crate::objects::PodObject;
use crate::report::{NotScheduled, not_scheduled_patch};

/// Records in `p`'s status that it was not scheduled, on the condition that it
/// still has the resourceVersion the decision was made on.
pub(super) async fn patch_not_scheduled<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    p: &Pod,
    change: &NotScheduled<'_>,
    attempts: u32,
) -> (PatchResult, Option<u64>) {
    let m = &p.metadata;
    let id = (m.uid.as_str(), m.resource_version.as_str(), m.generation);
    let body = not_scheduled_patch(id, change, SystemTime::now());
    patch_status(client, ctx, p, body, attempts).await
}

/// Sends the strategic-merge patch `body` to `p`'s status, retried on
/// transient errors. Returns the acknowledged resourceVersion with the result.
pub(super) async fn patch_status<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    p: &Pod,
    body: Vec<u8>,
    attempts: u32,
) -> (PatchResult, Option<u64>) {
    let target = ObjectRef::namespaced(PodObject::gvr(), &p.metadata.namespace, &p.metadata.name);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let res = client
            .patch_subresource(
                ctx,
                &target,
                &Subresource::Status,
                PatchBody::strategic_merge_patch(body.clone()),
                &PatchOptions::default(),
            )
            .await;
        match res {
            Ok(raw) => {
                let rv = if raw.resource_version.is_empty() {
                    PodObject::decode(&raw.body)
                        .ok()
                        .and_then(|o| o.0.metadata.resource_version.parse().ok())
                } else {
                    raw.resource_version.parse().ok()
                };
                break (PatchResult::Patched, rv);
            }
            Err(e) if e.is_conflict() || e.is_not_found() => break (PatchResult::Obsolete, None),
            Err(e) if e.is_retryable() && attempt < attempts => {
                tokio::time::sleep(patch_retry_delay(attempt)).await;
            }
            Err(e) => break (PatchResult::Failed(e.message().to_owned()), None),
        }
    }
}
