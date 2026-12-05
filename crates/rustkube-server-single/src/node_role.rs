//! `ClusterRole/system:node` and `storage.k8s.io` VolumeAttachments.
//!
//! Upstream's `NodeRules()` carry `get volumeattachments`, but upstream never
//! binds `system:node` to a kubelet: the Node authorizer decides the request
//! along the attachment -> node edge (`node_authorizer.go`, `vaResource`).
//! This server binds `ClusterRole/system:node` to `system:node:<node-name>`,
//! so the rule would let the local kubelet `get` **every** attachment,
//! another node's driver-supplied `status.attachmentMetadata` included.
//!
//! * Fresh installs: [`crate::authz::bootstrap_cluster_roles`] strips the
//!   resource ([`crate::authz::strip_node_scoped_resources`]), and
//!   [`rk_authz::NodeAuthorizer`] allows a named `get` only of an attachment
//!   whose `spec.nodeName` is the caller's node.
//! * Upgrades: [`migrate_node_role`] removes the shipped default rule from
//!   the persisted role exactly once, recorded under
//!   [`KEY_NODE_ROLE_MIGRATION_MARKER`]. The step is self-contained (its own
//!   marker key, one call at the end of
//!   [`crate::bootstrap::bootstrap_cluster`]); the role edit itself is
//!   [`narrow_persisted_node_role`], which another migration framework can
//!   call directly.

use rk_api_rbac::PolicyRule;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions};
use rk_raft_store::RaftStore;
use rk_store_api::{KvStore, TxnOutcome, TxnRequest};

use crate::bootstrap::ClusterRoleObj;
use crate::error::{ServerError, err_bootstrap, err_storage};

/// The `storage.k8s.io` API group.
pub const STORAGE_GROUP: &str = "storage.k8s.io";

/// Server-private key recording the one-time `ClusterRole/system:node`
/// narrowing steps applied to this store (outside all Kubernetes API
/// prefixes, so no API caller can read, modify or delete it).
pub const KEY_NODE_ROLE_MIGRATION_MARKER: &[u8] =
    b"/registry/rustkube.internal/single-node-node-role-migration";

/// Marker payload: the shipped default `get volumeattachments` rule was
/// removed from `ClusterRole/system:node` once (or the role was created
/// without it). Present ⇒ never removed again, so an administrator who later
/// re-adds a grant keeps that decision across restarts.
pub const NODE_ROLE_V1_VOLUME_ATTACHMENTS: &[u8] = b"v1-volumeattachments";

/// `true` for `volumeattachments` and every `volumeattachments/*`
/// subresource.
#[must_use]
pub fn is_volume_attachment_resource(resource: &str) -> bool {
    resource
        .split_once('/')
        .map_or(resource, |(base, _)| base)
        == "volumeattachments"
}

/// The default `ClusterRole/system:node` rule every earlier server shipped:
/// `get` on `storage.k8s.io` `volumeattachments`, unrestricted.
#[must_use]
pub fn default_volume_attachment_rule() -> PolicyRule {
    PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec![STORAGE_GROUP.to_owned()],
        resources: vec!["volumeattachments".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    }
}

/// Removes from `rules` IN PLACE every rule EXACTLY equal to
/// [`default_volume_attachment_rule`]; every other (possibly
/// administrator-edited or -widened) rule is kept verbatim. Returns `true`
/// when anything was removed.
pub fn narrow_volume_attachment_rule(rules: &mut Vec<PolicyRule>) -> bool {
    let shipped = default_volume_attachment_rule();
    let before = rules.len();
    rules.retain(|r| *r != shipped);
    rules.len() != before
}

/// What [`narrow_persisted_node_role`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeRoleNarrowing {
    /// The shipped default rule was removed (`resourceVersion`-guarded).
    Narrowed,
    /// The role carries no shipped default rule (already narrow, or only
    /// administrator-written rules): left untouched.
    AlreadyNarrow,
    /// The role does not exist (an administrator's deletion): not recreated.
    Absent,
}

/// Removes the shipped default `get volumeattachments` rule
/// ([`narrow_volume_attachment_rule`]) from the PERSISTED
/// `ClusterRole/system:node`, with the GET's `resourceVersion` as
/// precondition (a conflict re-reads and re-decides), so a concurrent or
/// earlier administrator edit of any other rule is preserved verbatim.
/// Idempotent; never creates the role.
///
/// # Errors
/// [`ServerError`] on API failure or a role that kept changing under us.
pub async fn narrow_persisted_node_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
) -> Result<NodeRoleNarrowing, ServerError> {
    for _ in 0..8 {
        let mut existing = match client
            .get_typed::<ClusterRoleObj>(
                ctx,
                NamespaceScope::Cluster,
                "system:node",
                &GetOptions::default(),
            )
            .await
        {
            Ok(cr) => cr,
            Err(e) if e.is_not_found() => return Ok(NodeRoleNarrowing::Absent),
            Err(e) => return Err(err_bootstrap(format!("get ClusterRole/system:node: {e}"))),
        };
        let Some(rules) = existing.0.rules.as_mut() else {
            return Ok(NodeRoleNarrowing::AlreadyNarrow);
        };
        if !narrow_volume_attachment_rule(rules) {
            return Ok(NodeRoleNarrowing::AlreadyNarrow);
        }
        // `update_typed` carries `metadata.resourceVersion` from the GET:
        // the write only lands on exactly the version that was inspected.
        match client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(NodeRoleNarrowing::Narrowed),
            Err(e) if e.is_conflict() => {}
            Err(e) if e.is_not_found() => return Ok(NodeRoleNarrowing::Absent),
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "narrow ClusterRole/system:node (volumeattachments): {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(
        "narrow ClusterRole/system:node (volumeattachments): too many resourceVersion conflicts",
    ))
}

/// Reads [`KEY_NODE_ROLE_MIGRATION_MARKER`] (`None` when never written).
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn read_node_role_marker(store: &RaftStore) -> Result<Option<Vec<u8>>, ServerError> {
    store
        .get(KEY_NODE_ROLE_MIGRATION_MARKER, None)
        .await
        .map(|(entry, _)| entry.map(|e| e.value.to_vec()))
        .map_err(|e| err_storage(format!("read node-role migration marker: {e}")))
}

async fn write_node_role_marker(store: &RaftStore, payload: &[u8]) -> Result<(), ServerError> {
    match store
        .txn(TxnRequest::put(
            KEY_NODE_ROLE_MIGRATION_MARKER,
            payload.to_vec(),
        ))
        .await
        .map_err(|e| err_storage(format!("write node-role migration marker: {e}")))?
    {
        TxnOutcome::Committed { .. } => Ok(()),
        TxnOutcome::Conflict { .. } => Err(err_storage(
            "unexpected conflict writing node-role migration marker",
        )),
    }
}

/// One-time, idempotent `v1-volumeattachments` migration of
/// `ClusterRole/system:node`.
///
/// * **Any recorded marker** — [`NODE_ROLE_V1_VOLUME_ATTACHMENTS`] or a value
///   this build does not know (written by a newer server): nothing is read or
///   written, the marker is preserved as is.
/// * **No marker** — unless the role was just created narrow by a full
///   bootstrap (`created_by_full_bootstrap`), the shipped default rule is
///   removed from the persisted role ([`narrow_persisted_node_role`]); THEN
///   the marker is committed. A crash in between re-runs the idempotent
///   step.
///
/// # Errors
/// [`ServerError`] on API or storage failure.
pub async fn migrate_node_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    created_by_full_bootstrap: bool,
) -> Result<(), ServerError> {
    if read_node_role_marker(store).await?.is_some() {
        return Ok(());
    }
    if !created_by_full_bootstrap {
        narrow_persisted_node_role(client, ctx).await?;
    }
    write_node_role_marker(store, NODE_ROLE_V1_VOLUME_ATTACHMENTS).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(verbs: &[&str], groups: &[&str], resources: &[&str]) -> PolicyRule {
        PolicyRule {
            verbs: Some(verbs.iter().map(|s| (*s).to_owned()).collect()),
            api_groups: groups.iter().map(|s| (*s).to_owned()).collect(),
            resources: resources.iter().map(|s| (*s).to_owned()).collect(),
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }
    }

    #[test]
    fn only_the_exact_shipped_rule_is_removed() {
        let custom = rule(&["get", "list"], &[STORAGE_GROUP], &["volumeattachments"]);
        let other = rule(&["get"], &[STORAGE_GROUP], &["csidrivers"]);
        let mut rules = vec![
            other.clone(),
            default_volume_attachment_rule(),
            custom.clone(),
        ];
        assert!(narrow_volume_attachment_rule(&mut rules));
        assert_eq!(rules, vec![other, custom]);
        assert!(!narrow_volume_attachment_rule(&mut rules));
    }

    #[test]
    fn the_shipped_rule_is_the_upstream_node_rule() {
        assert!(rk_authz::bootstrap::node_rules().contains(&default_volume_attachment_rule()));
        assert!(is_volume_attachment_resource("volumeattachments"));
        assert!(is_volume_attachment_resource("volumeattachments/status"));
        assert!(!is_volume_attachment_resource("csinodes"));
    }
}
