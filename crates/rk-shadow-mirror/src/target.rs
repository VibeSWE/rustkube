//! Target RustKube API server replay client (`TargetClient`).
//!
//! Handles idempotent create/update (with `409 AlreadyExists` and `409 Conflict`
//! RV-refresh retries), `/status` subresource replay, finalizer-stripping
//! deletion (preventing stuck terminating zombies), CRD `Established=True`
//! readiness polling, and target discovery/list reads for orphan pruning and
//! verification.

use core::time::Duration;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use rk_api_meta::Preconditions;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody,
    GetOptions, GroupVersionResource, ListOptions, NamespaceScope, ObjectRef, RequestContext,
    RkClient as _, Subresource, UpdateOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
use rk_informer::BackoffConfig;
use serde_json::Value;

use crate::discovery::{DiscoveredResource, DiscoveryFilter, crd_gvr};
use crate::error::MirrorError;
use crate::metrics::MirrorMetrics;
use crate::normalize::{
    extract_identity, main_body_equal, object_uid, prepare_clear_finalizers, prepare_for_create,
    prepare_for_update, prepare_status_update, source_uid_annotation, status_equal,
};
use crate::pager::{ListEndpoint, Pager};
use crate::source::{ListPage, ListedCollection};

/// Maximum `409 Conflict` / optimistic-concurrency retries per replay write.
const MAX_CONFLICT_RETRIES: usize = 6;
/// Maximum delete/finalizer-strip rounds before returning an error.
const MAX_DELETE_ROUNDS: usize = 6;

/// Outcome of replaying one source object into the target cluster.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    /// Object was created on target.
    Created,
    /// A stale target incarnation (different source UID, or terminating on
    /// target while live on source, or an immutable-field `422`) was deleted
    /// with a target `uid` precondition and the new incarnation created.
    Replaced,
    /// Existing target object was updated.
    Updated,
    /// Only the `/status` subresource was updated.
    StatusUpdated,
    /// Target object was already semantically identical (no-op).
    Unchanged,
}

/// Result of [`TargetClient::apply_object`].
#[derive(Clone, Debug)]
pub struct Applied {
    /// Replay outcome.
    pub outcome: ApplyOutcome,
    /// Latest known target object after the replay (target `uid`,
    /// `resourceVersion`, lifecycle state).
    pub target: Value,
}

impl Applied {
    /// Target object `metadata.uid` (`""` if unknown).
    #[must_use]
    pub fn target_uid(&self) -> &str {
        object_uid(&self.target)
    }

    /// Whether the target object has `metadata.deletionTimestamp` set.
    #[must_use]
    pub fn target_deleting(&self) -> bool {
        is_deleting(&self.target)
    }
}

/// Which target incarnation a confirmed-removal delete may touch.
#[derive(Copy, Clone, Debug)]
pub enum DeletePin<'a> {
    /// Only the target object with exactly this `metadata.uid`.
    TargetUid(&'a str),
    /// Only a target object mirrored from this source UID (or a legacy object
    /// with no source-UID annotation); pinned to the observed target `uid`.
    SourceUid(&'a str),
    /// Whatever target object is currently observed (pinned to its `uid`).
    Observed,
}

/// Target RustKube API server client used by the shadow mirror for replays and
/// read-only reconciliation/verification checks.
#[derive(Clone, Debug)]
pub struct TargetClient {
    client: RemoteClient,
    ctx: RequestContext,
}

impl TargetClient {
    /// Constructs a [`TargetClient`] from a [`RemoteClientConfig`] (forcing JSON).
    pub fn from_config(mut config: RemoteClientConfig) -> Result<Self, MirrorError> {
        config.wire_format = WirePreference::JsonOnly;
        let client = RemoteClient::from_config(config)
            .map_err(|e| MirrorError::config(format!("target client config: {e}")))?;
        Ok(Self {
            client,
            ctx: RequestContext::default().with_user_agent("rk-shadow-mirror/0.0.1"),
        })
    }

    /// Loads a [`TargetClient`] from a kubeconfig file on disk (optional context override).
    pub fn from_kubeconfig_file(
        path: impl AsRef<Path>,
        context: Option<&str>,
    ) -> Result<Self, MirrorError> {
        let cfg = match context {
            Some(ctx) if !ctx.is_empty() => {
                RemoteClientConfig::from_kubeconfig_file_with_context(path, ctx)
            }
            _ => RemoteClientConfig::from_kubeconfig_file(path),
        }
        .map_err(|e| MirrorError::config(format!("load target kubeconfig: {e}")))?;
        Self::from_config(cfg)
    }

    /// Loads a [`TargetClient`] from an inline kubeconfig YAML document.
    pub fn from_kubeconfig_yaml(yaml: &str, context: Option<&str>) -> Result<Self, MirrorError> {
        let cfg = RemoteClientConfig::from_kubeconfig_yaml_with_options(yaml, None, context)
            .map_err(|e| MirrorError::config(format!("parse target kubeconfig YAML: {e}")))?;
        Self::from_config(cfg)
    }

    /// Returns the normalized target API server base URL.
    #[inline]
    #[must_use]
    pub fn server_url(&self) -> &str {
        self.client.server_url()
    }

    /// Discovers served GVRs on the target API server (read-only).
    pub async fn discover_served_gvrs(
        &self,
        filter: &DiscoveryFilter,
    ) -> Result<BTreeSet<GroupVersionResource>, MirrorError> {
        let mut out = BTreeSet::new();
        let api_root = self.get_discovery_json("/api").await?;
        if let Some(versions) = api_root.get("versions").and_then(Value::as_array) {
            for v in versions.iter().filter_map(Value::as_str) {
                if let Ok(doc) = self.get_discovery_json(&format!("/api/{v}")).await {
                    collect_served_gvrs("", v, &doc, filter, &mut out);
                }
            }
        }
        let apis_root = self.get_discovery_json("/apis").await?;
        if let Some(groups) = apis_root.get("groups").and_then(Value::as_array) {
            for g in groups {
                let Some(group_name) = g.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let Some(versions) = g.get("versions").and_then(Value::as_array) else {
                    continue;
                };
                for ver in versions {
                    let Some(v) = ver.get("version").and_then(Value::as_str) else {
                        continue;
                    };
                    if let Ok(doc) = self
                        .get_discovery_json(&format!("/apis/{group_name}/{v}"))
                        .await
                    {
                        collect_served_gvrs(group_name, v, &doc, filter, &mut out);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Fetches a JSON discovery document from the target API server.
    pub async fn get_discovery_json(&self, path: &str) -> Result<Value, MirrorError> {
        let (_fmt, bytes) = self
            .client
            .get_path(&self.ctx, path)
            .await
            .map_err(|e| MirrorError::target_api(&format!("GET {path}"), e))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| MirrorError::codec(format!("decode target discovery {path}: {e}")))
    }

    /// Fetches one target list page (cluster-wide).
    pub async fn list_page_json(
        &self,
        gvr: &GroupVersionResource,
        opts: &ListOptions,
    ) -> Result<ListPage, MirrorError> {
        let col = CollectionRef::cluster(gvr.clone());
        let listed = self
            .client
            .list(&self.ctx, &col, opts)
            .await
            .map_err(|e| MirrorError::target_api(&format!("LIST {gvr}"), e))?;
        let mut items = Vec::with_capacity(listed.items.len());
        for raw in listed.items {
            let val: Value = serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                MirrorError::codec(format!("decode target list item for {gvr}: {e}"))
            })?;
            items.push(val);
        }
        Ok(ListPage {
            resource_version: listed.metadata.resource_version,
            continue_token: listed.metadata.continue_,
            items,
        })
    }

    /// Lists all objects of `gvr` from the target API server with bounded caps
    /// and adaptive page halving.
    pub async fn list_all_json(
        &self,
        gvr: &GroupVersionResource,
        page_limit: i64,
        max_objects: usize,
    ) -> Result<ListedCollection, MirrorError> {
        let pager = Pager::new(ListEndpoint::Target(self), gvr, page_limit, max_objects);
        let (resource_version, items) = Box::pin(pager.collect_all()).await?;
        Ok(ListedCollection {
            resource_version,
            items,
        })
    }

    /// Gets a single object from target (`Ok(None)` on `404 NotFound`).
    pub async fn get_json_optional(
        &self,
        target: &ObjectRef,
    ) -> Result<Option<Value>, MirrorError> {
        match self
            .client
            .get(&self.ctx, target, &GetOptions::default())
            .await
        {
            Ok(raw) => {
                let val = serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                    MirrorError::codec(format!("decode target GET {target:?}: {e}"))
                })?;
                Ok(Some(val))
            }
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(MirrorError::target_api(&format!("GET {target:?}"), err)),
        }
    }

    /// Replays a desired object (source object with the source-UID
    /// annotation set and ownerReferences already translated to target UIDs)
    /// into target idempotently: create or update, incarnation replacement,
    /// and `/status` subresource replay (including clearing a status that
    /// disappeared on source).
    pub async fn apply_object(
        &self,
        res: &DiscoveredResource,
        desired: &Value,
        prefer_update: bool,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<Applied, MirrorError> {
        let id = extract_identity(desired, res.namespaced)?;
        let obj_ref = id.object_ref(res.gvr.clone());

        let existing = if prefer_update {
            self.get_json_optional(&obj_ref).await?
        } else {
            None
        };
        let (mut outcome, current) = match existing {
            Some(existing) => {
                Box::pin(self.reconcile_existing(res, &obj_ref, desired, existing, metrics)).await?
            }
            None => Box::pin(self.create_or_update(res, &obj_ref, desired, metrics)).await?,
        };

        // Replay `/status` subresource when supported and divergent.
        let current = if res.has_status && !res.is_crd() && !status_equal(desired, &current, res) {
            let (status_updated, latest) = self
                .update_status_loop(res, &obj_ref, desired, current, metrics)
                .await?;
            if status_updated && outcome == ApplyOutcome::Unchanged {
                outcome = ApplyOutcome::StatusUpdated;
            }
            latest
        } else {
            current
        };

        Ok(Applied {
            outcome,
            target: current,
        })
    }

    async fn create_or_update(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<(ApplyOutcome, Value), MirrorError> {
        match self.create_raw(res, obj_ref, desired, metrics).await? {
            Ok(created) => Ok((ApplyOutcome::Created, created)),
            Err(err) => {
                let existing = self.get_json_optional(obj_ref).await?.ok_or_else(|| {
                    MirrorError::target_api(
                        &format!("GET after 409 AlreadyExists for {obj_ref:?}"),
                        err,
                    )
                })?;
                self.reconcile_existing(res, obj_ref, desired, existing, metrics)
                    .await
            }
        }
    }

    /// `POST`s `desired`; `Ok(Err(e))` carries a `409 AlreadyExists`.
    async fn create_raw(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<Result<Value, ClientError>, MirrorError> {
        let create_body = prepare_for_create(desired, res)?;
        let encoded = encode_json_body(&create_body)?;
        let scope = match obj_ref.namespace.as_deref() {
            Some(ns) if !ns.is_empty() => NamespaceScope::Namespaced(ns.to_owned()),
            _ => NamespaceScope::Cluster,
        };
        let col = CollectionRef::new(res.gvr.clone(), scope);
        match self
            .client
            .create(&self.ctx, &col, encoded, &CreateOptions::default())
            .await
        {
            Ok(raw) => {
                metrics.creates_total.inc();
                let created: Value = serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                    MirrorError::codec(format!("decode target CREATE {obj_ref:?}: {e}"))
                })?;
                Ok(Ok(created))
            }
            Err(err) if err.is_already_exists() => Ok(Err(err)),
            Err(err) => Err(MirrorError::target_api(&format!("CREATE {obj_ref:?}"), err)),
        }
    }

    /// Updates an existing target object, replacing it first when it is a
    /// stale incarnation (P1-6).
    async fn reconcile_existing(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        existing: Value,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<(ApplyOutcome, Value), MirrorError> {
        if needs_replacement(desired, &existing) {
            return Box::pin(self.replace_incarnation(res, obj_ref, desired, &existing, metrics))
                .await;
        }
        let legacy = source_uid_annotation(&existing).is_none();
        match self
            .update_existing_loop(res, obj_ref, desired, existing.clone(), metrics)
            .await
        {
            Ok((updated, latest)) => {
                let out = if updated {
                    ApplyOutcome::Updated
                } else {
                    ApplyOutcome::Unchanged
                };
                Ok((out, latest))
            }
            // Fallback for target objects without incarnation tracking: ONLY
            // a `422 Invalid` that explicitly reports an immutable-field
            // violation means source replaced the object (R2 P1-7). Any
            // other validation error is returned WITHOUT touching the
            // existing target object.
            Err(err) if legacy && err.client_error().is_some_and(is_immutable_field_rejection) => {
                Box::pin(self.replace_incarnation(res, obj_ref, desired, &existing, metrics)).await
            }
            Err(err) => Err(err),
        }
    }

    /// Deletes the exact stale target incarnation (target `uid`
    /// precondition; finalizers stripped only on that uid) and creates the
    /// new incarnation.
    async fn replace_incarnation(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        stale: &Value,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<(ApplyOutcome, Value), MirrorError> {
        let stale_uid = object_uid(stale).to_owned();
        let _deleted = Box::pin(self.delete_confirmed(
            res,
            obj_ref.namespace.as_deref(),
            &obj_ref.name,
            DeletePin::TargetUid(&stale_uid),
            metrics,
        ))
        .await?;
        match self.create_raw(res, obj_ref, desired, metrics).await? {
            Ok(created) => Ok((ApplyOutcome::Replaced, created)),
            Err(err) => Err(MirrorError::target_api(
                &format!("re-CREATE replaced incarnation {obj_ref:?}"),
                err,
            )),
        }
    }

    async fn update_existing_loop(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        source_obj: &Value,
        mut existing: Value,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<(bool, Value), MirrorError> {
        // R2 P1-6: every retry is pinned to the incarnation observed on the
        // first attempt; a refetch showing a different uid means a
        // replacement appeared and the stale desired state must not be
        // applied to it.
        let pinned_uid = object_uid(&existing).to_owned();
        for _attempt in 0..MAX_CONFLICT_RETRIES {
            if main_body_equal(source_obj, &existing, res) {
                return Ok((false, existing));
            }
            let payload = prepare_for_update(source_obj, &existing, res)?;
            let encoded = encode_json_body(&payload)?;
            match self
                .client
                .update(&self.ctx, obj_ref, encoded, &UpdateOptions::default())
                .await
            {
                Ok(raw) => {
                    metrics.updates_total.inc();
                    let updated: Value =
                        serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                            MirrorError::codec(format!("decode target UPDATE {obj_ref:?}: {e}"))
                        })?;
                    return Ok((true, updated));
                }
                Err(err) if err.is_conflict() => {
                    let Some(refreshed) = self.get_json_optional(obj_ref).await? else {
                        return Err(MirrorError::target_api(
                            &format!("UPDATE {obj_ref:?} vanished during conflict retry"),
                            err,
                        ));
                    };
                    if object_uid(&refreshed) != pinned_uid {
                        return Err(replaced_during_retry(obj_ref, &pinned_uid, &refreshed, err));
                    }
                    existing = refreshed;
                }
                Err(err) => {
                    return Err(MirrorError::target_api(&format!("UPDATE {obj_ref:?}"), err));
                }
            }
        }
        Err(MirrorError::codec(format!(
            "exceeded {MAX_CONFLICT_RETRIES} conflict retries updating {obj_ref:?}"
        )))
    }

    async fn update_status_loop(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        source_obj: &Value,
        mut current: Value,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<(bool, Value), MirrorError> {
        let pinned_uid = object_uid(&current).to_owned();
        for _attempt in 0..MAX_CONFLICT_RETRIES {
            if status_equal(source_obj, &current, res) {
                return Ok((false, current));
            }
            let Some(payload) = prepare_status_update(source_obj, &current, res)? else {
                return Ok((false, current));
            };
            let encoded = encode_json_body(&payload)?;
            match self
                .client
                .update_subresource(
                    &self.ctx,
                    obj_ref,
                    &Subresource::Status,
                    encoded,
                    &UpdateOptions::default(),
                )
                .await
            {
                Ok(raw) => {
                    metrics.status_updates_total.inc();
                    let latest = serde_json::from_slice(raw.body.as_slice()).unwrap_or(current);
                    return Ok((true, latest));
                }
                Err(err) if err.is_conflict() => {
                    let Some(refreshed) = self.get_json_optional(obj_ref).await? else {
                        return Ok((false, current));
                    };
                    if object_uid(&refreshed) != pinned_uid {
                        return Err(replaced_during_retry(obj_ref, &pinned_uid, &refreshed, err));
                    }
                    current = refreshed;
                }
                Err(err) => {
                    return Err(MirrorError::target_api(
                        &format!("UPDATE {obj_ref:?}/status"),
                        err,
                    ));
                }
            }
        }
        Err(MirrorError::codec(format!(
            "exceeded {MAX_CONFLICT_RETRIES} conflict retries updating {obj_ref:?}/status"
        )))
    }

    /// Issues a normal (finalizer-preserving) target `DELETE` pinned to
    /// `target_uid` so the target object enters the same terminating state as
    /// a finalizer-held terminating source object (P1-8). Never strips
    /// finalizers. `404` / uid-precondition `409` are treated as no-ops.
    pub async fn mark_terminating(
        &self,
        obj_ref: &ObjectRef,
        target_uid: &str,
    ) -> Result<(), MirrorError> {
        let opts = DeleteOptions {
            preconditions: Some(Box::new(Preconditions {
                uid: Some(target_uid.to_owned()),
                resource_version: None,
            })),
            ..DeleteOptions::default()
        };
        match self.client.delete(&self.ctx, obj_ref, &opts).await {
            Ok(_) => Ok(()),
            Err(err) if err.is_not_found() || err.is_conflict() => Ok(()),
            Err(err) => Err(MirrorError::target_api(
                &format!("DELETE (mark terminating) {obj_ref:?}"),
                err,
            )),
        }
    }

    /// Deletes a target object whose source counterpart is CONFIRMED gone
    /// (watch `DELETED`, `404`-rechecked orphan, or replaced incarnation),
    /// stripping target finalizers (`metadata.finalizers` and, for
    /// `Namespace`, `spec.finalizers` via `/finalize`) so it never stalls in
    /// `Terminating`.
    ///
    /// EVERY write is pinned to the exact target incarnation selected by
    /// `pin`: the `DELETE`s carry a `uid` precondition and the finalizer-strip
    /// `PUT`s carry the pinned `uid` plus the observed `resourceVersion`. If a
    /// same-name replacement with a different `uid` appears at any point, the
    /// delete/strip is aborted and the replacement is left untouched.
    ///
    /// Returns `Ok(true)` if the pinned incarnation was removed, `Ok(false)`
    /// if it was already absent or a different incarnation now holds the name.
    pub async fn delete_confirmed(
        &self,
        res: &DiscoveredResource,
        namespace: Option<&str>,
        name: &str,
        pin: DeletePin<'_>,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<bool, MirrorError> {
        let obj_ref = match namespace {
            Some(ns) if !ns.is_empty() => ObjectRef::namespaced(res.gvr.clone(), ns, name),
            _ => ObjectRef::cluster(res.gvr.clone(), name),
        };
        let Some(observed) = self.get_json_optional(&obj_ref).await? else {
            return Ok(false);
        };
        let observed_uid = object_uid(&observed).to_owned();
        let pinned_uid = match pin {
            DeletePin::TargetUid(uid) => {
                if uid != observed_uid {
                    return Ok(false);
                }
                observed_uid
            }
            DeletePin::SourceUid(src_uid) => {
                if source_uid_annotation(&observed).is_some_and(|tagged| tagged != src_uid) {
                    return Ok(false);
                }
                observed_uid
            }
            DeletePin::Observed => observed_uid,
        };
        let delete_opts = DeleteOptions {
            grace_period_seconds: Some(0),
            propagation_policy: Some("Orphan".to_owned()),
            preconditions: Some(Box::new(Preconditions {
                uid: Some(pinned_uid.clone()),
                resource_version: None,
            })),
            ..DeleteOptions::default()
        };

        match self.client.delete(&self.ctx, &obj_ref, &delete_opts).await {
            Ok(_) => {}
            Err(err) if err.is_not_found() => return Ok(false),
            // uid precondition failed: a replacement holds the name.
            Err(err) if err.is_conflict() => return Ok(false),
            Err(err) => {
                return Err(MirrorError::target_api(&format!("DELETE {obj_ref:?}"), err));
            }
        }

        for _round in 0..MAX_DELETE_ROUNDS {
            match Box::pin(self.strip_round(res, &obj_ref, &pinned_uid, &delete_opts)).await? {
                StripRound::Gone => {
                    metrics.deletes_total.inc();
                    return Ok(true);
                }
                StripRound::Replaced => return Ok(false),
                StripRound::Again => {}
            }
        }

        match self.get_json_optional(&obj_ref).await? {
            None => {
                metrics.deletes_total.inc();
                Ok(true)
            }
            Some(obj) if object_uid(&obj) != pinned_uid => Ok(false),
            Some(_) => Err(MirrorError::codec(format!(
                "target object {obj_ref:?} remained present after {MAX_DELETE_ROUNDS} finalizer-strip rounds"
            ))),
        }
    }

    /// One uid-pinned finalizer-strip / re-delete round.
    async fn strip_round(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        pinned_uid: &str,
        delete_opts: &DeleteOptions,
    ) -> Result<StripRound, MirrorError> {
        let Some(remaining) = self.get_json_optional(obj_ref).await? else {
            return Ok(StripRound::Gone);
        };
        if object_uid(&remaining) != pinned_uid {
            return Ok(StripRound::Replaced);
        }
        let has_meta_fin = remaining
            .get("metadata")
            .and_then(|m| m.get("finalizers"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let has_spec_fin = res.has_finalize
            && remaining
                .get("spec")
                .and_then(|s| s.get("finalizers"))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());

        if has_meta_fin {
            // `prepare_clear_finalizers` keeps the observed `uid` and
            // `resourceVersion`, so this PUT can only land on the pinned
            // incarnation at exactly the observed revision.
            let cleared = prepare_clear_finalizers(&remaining, res, false)?;
            let encoded = encode_json_body(&cleared)?;
            return match self
                .client
                .update(&self.ctx, obj_ref, encoded, &UpdateOptions::default())
                .await
            {
                Ok(_) => Ok(StripRound::Again),
                Err(err) if err.is_not_found() => Ok(StripRound::Gone),
                Err(err) if err.is_conflict() || err.is_invalid() => Ok(StripRound::Again),
                Err(err) => Err(MirrorError::target_api(
                    &format!("strip metadata.finalizers on {obj_ref:?}"),
                    err,
                )),
            };
        }

        if has_spec_fin {
            let cleared = prepare_clear_finalizers(&remaining, res, true)?;
            let encoded = encode_json_body(&cleared)?;
            let finalize_sub = Subresource::Custom("finalize".to_owned());
            return match self
                .client
                .update_subresource(
                    &self.ctx,
                    obj_ref,
                    &finalize_sub,
                    encoded,
                    &UpdateOptions::default(),
                )
                .await
            {
                Ok(_) => Ok(StripRound::Again),
                Err(err) if err.is_not_found() => Ok(StripRound::Gone),
                Err(err) if err.is_conflict() || err.is_invalid() => Ok(StripRound::Again),
                Err(err) => Err(MirrorError::target_api(
                    &format!("finalize {obj_ref:?}"),
                    err,
                )),
            };
        }

        match self.client.delete(&self.ctx, obj_ref, delete_opts).await {
            Ok(_) => Ok(StripRound::Again),
            Err(err) if err.is_not_found() => Ok(StripRound::Gone),
            Err(err) if err.is_conflict() => Ok(StripRound::Replaced),
            Err(err) => Err(MirrorError::target_api(
                &format!("re-DELETE {obj_ref:?}"),
                err,
            )),
        }
    }

    /// Waits until CRD `name` reports `Established=True` on target and its
    /// served group/version discovery document lists `plural`.
    pub async fn wait_crd_established(
        &self,
        name: &str,
        expected_resource: Option<&DiscoveredResource>,
        timeout: Duration,
    ) -> Result<(), MirrorError> {
        let crd_ref = ObjectRef::cluster(crd_gvr(), name);
        let deadline = Instant::now() + timeout;
        let mut backoff = BackoffConfig {
            initial: Duration::from_millis(25),
            max: Duration::from_millis(250),
            multiplier_x100: 200,
            jitter_percent: 10,
            seed: 0x51a7_0001,
        }
        .state();

        loop {
            if let Some(crd) = self.get_json_optional(&crd_ref).await? {
                if crd_is_established(&crd) {
                    if let Some(res) = expected_resource {
                        if self.target_serves_resource(res).await {
                            return Ok(());
                        }
                    } else {
                        return Ok(());
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(MirrorError::crd_not_established(format!(
                    "CRD {name:?} did not become Established & discoverable within {timeout:?}"
                )));
            }
            let delay = backoff
                .next_delay(None)
                .min(deadline.saturating_duration_since(Instant::now()));
            tokio::time::sleep(delay).await;
        }
    }

    async fn target_serves_resource(&self, res: &DiscoveredResource) -> bool {
        let path = if res.gvr.group.is_empty() {
            format!("/api/{}", res.gvr.version)
        } else {
            format!("/apis/{}/{}", res.gvr.group, res.gvr.version)
        };
        let Ok(doc) = self.get_discovery_json(&path).await else {
            return false;
        };
        doc.get("resources")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|r| {
                    r.get("name").and_then(Value::as_str) == Some(res.gvr.resource.as_str())
                })
            })
    }
}

enum StripRound {
    Gone,
    Replaced,
    Again,
}

/// Aborts a stale conflict retry: the target object was replaced by a
/// different incarnation (`uid`) while the update was being retried.
#[cold]
#[inline(never)]
fn replaced_during_retry(
    obj_ref: &ObjectRef,
    pinned_uid: &str,
    refreshed: &Value,
    err: ClientError,
) -> MirrorError {
    MirrorError::target_api(
        &format!(
            "UPDATE {obj_ref:?} aborted: target incarnation uid {pinned_uid:?} was replaced by {:?} during conflict retry",
            object_uid(refreshed)
        ),
        err,
    )
}

/// `true` only for a `422 Invalid` whose Status explicitly reports an
/// immutable-field violation (message or any `details.causes[]` entry
/// mentioning `immutable`, e.g. `field is immutable`). Ordinary schema /
/// validation `422`s are NOT immutable-field rejections.
#[must_use]
pub fn is_immutable_field_rejection(err: &ClientError) -> bool {
    if !err.is_invalid() {
        return false;
    }
    let mentions_immutable = |text: &str| text.to_ascii_lowercase().contains("immutable");
    let Some(status) = err.status() else {
        return false;
    };
    mentions_immutable(&status.message)
        || status.details.as_ref().is_some_and(|d| {
            d.causes
                .iter()
                .any(|c| mentions_immutable(&c.message) || mentions_immutable(&c.reason))
        })
}

fn is_deleting(obj: &Value) -> bool {
    obj.get("metadata")
        .and_then(|m| m.get("deletionTimestamp"))
        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
}

/// `true` when `existing` (target) is a stale incarnation of `desired`:
/// tagged with a different source UID, or terminating on target while the
/// source object is live.
fn needs_replacement(desired: &Value, existing: &Value) -> bool {
    let different_incarnation = match (
        source_uid_annotation(desired),
        source_uid_annotation(existing),
    ) {
        (Some(want), Some(have)) => want != have,
        _ => false,
    };
    different_incarnation || (is_deleting(existing) && !is_deleting(desired))
}

/// Checks whether a CRD JSON document has condition `Established` = `"True"`.
#[must_use]
pub fn crd_is_established(crd: &Value) -> bool {
    crd.get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .is_some_and(|conds| {
            conds.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some(rk_crd::condition::ESTABLISHED)
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

fn encode_json_body(val: &Value) -> Result<EncodedBody, MirrorError> {
    let bytes = serde_json::to_vec(val)
        .map_err(|e| MirrorError::codec(format!("encode replay JSON: {e}")))?;
    Ok(EncodedBody::new(ContentFormat::Json, bytes))
}

fn collect_served_gvrs(
    group: &str,
    version: &str,
    doc: &Value,
    filter: &DiscoveryFilter,
    out: &mut BTreeSet<GroupVersionResource>,
) {
    let Some(resources) = doc.get("resources").and_then(Value::as_array) else {
        return;
    };
    for entry in resources {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name.is_empty() || name.contains('/') {
            continue;
        }
        let gvr = GroupVersionResource::new(group, version, name);
        if !filter.is_excluded(&gvr) {
            out.insert(gvr);
        }
    }
}
