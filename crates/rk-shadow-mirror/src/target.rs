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
/// Maximum rounds waiting for the target API server's own CRD cleanup
/// finalizer (`customresourcecleanup.apiextensions.k8s.io`) to remove a
/// deleted CRD (R3 P1-3); each waiting round sleeps [`CRD_CLEANUP_POLL`].
const MAX_CRD_CLEANUP_ROUNDS: usize = 200;
/// Poll period while waiting for server-side CRD cleanup.
const CRD_CLEANUP_POLL: Duration = Duration::from_millis(50);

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

/// Which target incarnation a replay write may touch (R5 P1-1).
#[derive(Copy, Clone, Debug)]
pub enum ApplyPin<'a> {
    /// Create-or-update whatever is observed (`prefer_update`: `GET` first
    /// instead of `POST` first).
    Unpinned {
        /// `GET` the existing object before deciding create vs update.
        prefer_update: bool,
    },
    /// The provenance check observed NO target object: only `POST`; a
    /// `409 AlreadyExists` is a changed target.
    Absent,
    /// Only the provenance-checked target object with exactly this `uid`.
    TargetUid(&'a str),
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
        Box::pin(self.apply_object_pinned(
            res,
            desired,
            ApplyPin::Unpinned { prefer_update },
            metrics,
        ))
        .await
    }

    /// [`Self::apply_object`] restricted to ONE provenance-checked target
    /// incarnation (R5 P1-1): with [`ApplyPin::TargetUid`] the write only
    /// ever touches that exact target `uid`, with [`ApplyPin::Absent`] it
    /// only ever creates. Observing anything else (another uid, the object
    /// vanished, or a `409 AlreadyExists`) fails with
    /// [`MirrorErrorKind::TargetChanged`](crate::MirrorErrorKind::TargetChanged)
    /// WITHOUT writing, so the caller re-runs its provenance validation.
    pub async fn apply_object_pinned(
        &self,
        res: &DiscoveredResource,
        desired: &Value,
        pin: ApplyPin<'_>,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<Applied, MirrorError> {
        let id = extract_identity(desired, res.namespaced)?;
        let obj_ref = id.object_ref(res.gvr.clone());

        let (mut outcome, current) = match pin {
            ApplyPin::Unpinned { prefer_update } => {
                // R10 P1-4: Pod CREATE rejects non-empty
                // `spec.ephemeralContainers` with `422` before checking `409
                // AlreadyExists`, so force GET-first reconciliation even on
                // bootstrap / full relist (`prefer_update == false`).
                let get_first =
                    prefer_update || (is_core_pod(res) && has_ephemeral_containers(desired));
                let existing = if get_first {
                    self.get_json_optional(&obj_ref).await?
                } else {
                    None
                };
                match existing {
                    Some(existing) => {
                        Box::pin(self.reconcile_existing(res, &obj_ref, desired, existing, metrics))
                            .await?
                    }
                    None => {
                        Box::pin(self.create_or_update(res, &obj_ref, desired, metrics)).await?
                    }
                }
            }
            ApplyPin::Absent => match self.create_raw(res, &obj_ref, desired, metrics).await? {
                Ok(created) => (ApplyOutcome::Created, created),
                Err(err) => {
                    return Err(MirrorError::target_changed(format!(
                        "CREATE {obj_ref:?}: a target incarnation appeared after the provenance check: {err}"
                    )));
                }
            },
            ApplyPin::TargetUid(expected) => match self.get_json_optional(&obj_ref).await? {
                Some(existing) if !expected.is_empty() && object_uid(&existing) == expected => {
                    Box::pin(self.reconcile_existing(res, &obj_ref, desired, existing, metrics))
                        .await?
                }
                other => {
                    let seen = other.as_ref().map_or("<absent>", object_uid).to_owned();
                    return Err(MirrorError::target_changed(format!(
                        "{obj_ref:?}: target incarnation changed from verified uid {expected:?} to {seen:?}"
                    )));
                }
            },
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
            if res.is_crd() {
                // R3 P1-3: a CRD incarnation is never replaced here (that
                // would bypass instance draining); the engine routes it
                // through its pinned CRD teardown first.
                return Err(crd_replacement_required(obj_ref, &existing));
            }
            // R9 P1-4: a Pod CREATE rejects `spec.ephemeralContainers`, so
            // deleting a stale target Pod could never converge on re-CREATE.
            if is_core_pod(res) && has_ephemeral_containers(desired) {
                return Err(ephemeral_pod_not_recreatable(obj_ref, None));
            }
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
            // violation for `res` means source replaced the object (R2 P1-7,
            // R10 P1-5). Any other validation error is returned WITHOUT
            // touching the existing target object.
            Err(err)
                if legacy
                    && err
                        .client_error()
                        .is_some_and(|e| is_immutable_field_rejection_for(res, e)) =>
            {
                if res.is_crd() {
                    // R4 P1-2: a legacy CRD is NEVER replaced here (that
                    // would skip stopping its CR watcher and draining its
                    // instances); the engine runs the pinned teardown on
                    // exactly this target uid, then retries the create.
                    return Err(crd_replacement_required(obj_ref, &existing));
                }
                // R9 P1-4: a Pod CREATE rejects `spec.ephemeralContainers`
                // (they are only ever added through `/ephemeralcontainers`),
                // so delete + recreate could never converge: the existing
                // target Pod is preserved and the object reported pending.
                if is_core_pod(res) && has_ephemeral_containers(desired) {
                    return Err(ephemeral_pod_not_recreatable(obj_ref, Some(&err)));
                }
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
                        return Err(MirrorError::target_changed(format!(
                            "UPDATE {obj_ref:?} vanished during conflict retry: {err}"
                        )));
                    };
                    if object_uid(&refreshed) != pinned_uid {
                        return Err(replaced_during_retry(
                            obj_ref,
                            &pinned_uid,
                            &refreshed,
                            &err,
                        ));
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
                    // R3 P1-9: a target that vanished during the `/status`
                    // conflict retry is an error, never the stale object.
                    let Some(refreshed) = self.get_json_optional(obj_ref).await? else {
                        return Err(MirrorError::target_api(
                            &format!("UPDATE {obj_ref:?}/status vanished during conflict retry"),
                            err,
                        ));
                    };
                    if object_uid(&refreshed) != pinned_uid {
                        return Err(replaced_during_retry(
                            obj_ref,
                            &pinned_uid,
                            &refreshed,
                            &err,
                        ));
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
    /// For a CRD (R3 P1-3) the server-owned
    /// `customresourcecleanup.apiextensions.k8s.io` finalizer is NEVER
    /// stripped: only foreign finalizers are removed and the target API
    /// server's own cleanup removes any instance created after the caller's
    /// final empty `LIST` before the CRD itself goes away.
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

        let rounds = if res.is_crd() {
            MAX_CRD_CLEANUP_ROUNDS
        } else {
            MAX_DELETE_ROUNDS
        };
        for _round in 0..rounds {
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
                "target object {obj_ref:?} remained present after {rounds} finalizer-strip rounds"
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
        if res.is_crd() {
            return Box::pin(self.crd_strip_round(res, obj_ref, &remaining)).await;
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

    /// CRD variant of [`Self::strip_round`] (R3 P1-3): strips only foreign
    /// finalizers, preserving the server-owned cleanup finalizer, and
    /// otherwise waits for the target API server's CRD finalization.
    async fn crd_strip_round(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        remaining: &Value,
    ) -> Result<StripRound, MirrorError> {
        let finalizers: Vec<Value> = remaining
            .get("metadata")
            .and_then(|m| m.get("finalizers"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let kept: Vec<Value> = finalizers
            .iter()
            .filter(|f| f.as_str() == Some(rk_crd::CLEANUP_FINALIZER))
            .cloned()
            .collect();
        if kept.len() == finalizers.len() {
            // Only the server's own cleanup finalizer (or none) remains: the
            // target API server finishes the deletion.
            tokio::time::sleep(CRD_CLEANUP_POLL).await;
            return Ok(StripRound::Again);
        }
        let mut cleared = remaining.clone();
        crate::normalize::ensure_type_meta(&mut cleared, res);
        if let Some(meta) = cleared.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("finalizers".to_owned(), Value::Array(kept));
        }
        let encoded = encode_json_body(&cleared)?;
        match self
            .client
            .update(&self.ctx, obj_ref, encoded, &UpdateOptions::default())
            .await
        {
            Ok(_) => Ok(StripRound::Again),
            Err(err) if err.is_not_found() => Ok(StripRound::Gone),
            Err(err) if err.is_conflict() || err.is_invalid() => Ok(StripRound::Again),
            Err(err) => Err(MirrorError::target_api(
                &format!("strip foreign CRD finalizers on {obj_ref:?}"),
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
    err: &ClientError,
) -> MirrorError {
    MirrorError::target_changed(format!(
        "UPDATE {obj_ref:?} aborted: target incarnation uid {pinned_uid:?} was replaced by {:?} during conflict retry: {err}",
        object_uid(refreshed)
    ))
}

/// A CRD incarnation replacement must go through the engine's pinned CRD
/// teardown (R3 P1-3, R4 P1-2): the error carries the exact observed target
/// CRD `uid` the teardown is pinned to.
#[cold]
#[inline(never)]
fn crd_replacement_required(obj_ref: &ObjectRef, existing: &Value) -> MirrorError {
    let target_uid = object_uid(existing);
    MirrorError::replacement_required(
        format!(
            "target CRD {obj_ref:?} (uid {target_uid:?}) is a stale incarnation; it must be torn down (instances drained) before the replacement is created"
        ),
        target_uid,
    )
}

/// `true` for the core `v1` `pods` collection.
fn is_core_pod(res: &DiscoveredResource) -> bool {
    res.gvr.group.is_empty() && res.gvr.resource == "pods"
}

/// `true` for the core `v1` `nodes` collection.
fn is_core_node(res: &DiscoveredResource) -> bool {
    res.gvr.group.is_empty() && res.gvr.resource == "nodes"
}

/// `true` for the core `v1` `persistentvolumeclaims` collection.
fn is_core_pvc(res: &DiscoveredResource) -> bool {
    res.gvr.group.is_empty() && res.gvr.resource == "persistentvolumeclaims"
}

/// `true` for the core `v1` `services` collection.
fn is_core_service(res: &DiscoveredResource) -> bool {
    res.gvr.group.is_empty() && res.gvr.resource == "services"
}

/// `true` for the `scheduling.k8s.io` `priorityclasses` collection.
fn is_priority_class(res: &DiscoveredResource) -> bool {
    res.gvr.group == "scheduling.k8s.io" && res.gvr.resource == "priorityclasses"
}

/// `true` when a Pod body carries a non-empty `spec.ephemeralContainers`.
fn has_ephemeral_containers(pod: &Value) -> bool {
    pod.pointer("/spec/ephemeralContainers")
        .and_then(Value::as_array)
        .is_some_and(|c| !c.is_empty())
}

/// R9 P1-4: a target Pod needing replacement whose desired state carries
/// `spec.ephemeralContainers` (which `rk-apiserver` / Kubernetes reject on
/// Pod CREATE) is never deleted; the mirror reports the object as
/// incomplete instead.
#[cold]
#[inline(never)]
fn ephemeral_pod_not_recreatable(obj_ref: &ObjectRef, err: Option<&MirrorError>) -> MirrorError {
    let detail = err.map_or_else(String::new, |e| format!(": {e}"));
    MirrorError::incomplete(format!(
        "target Pod {obj_ref:?} requires replacement, but the source Pod carries spec.ephemeralContainers, which a Pod CREATE rejects: the existing target Pod is preserved (not deleted) and left divergent{detail}"
    ))
}

/// `true` only for a `422 Invalid` whose STRUCTURED Status reports a generic
/// (resource-independent) immutable-field violation (R3 P1-8, R4 P1-7, R5
/// P1-2, R6 P1-1, R10 P1-5): `details.causes[]` must be NON-EMPTY and EVERY
/// cause must have reason `FieldValueInvalid` or `FieldValueForbidden` and a
/// message whose diagnostic — after stripping ONLY the standard Kubernetes
/// validation prefixes (a leading object-name prefix, a field path, and the
/// `Forbidden: ` / `Invalid value: <value>: ` error-type prefix) — is
/// EXACTLY one of [`IMMUTABLE_FIELD_DIAGNOSTICS`].
///
/// Resource-specific diagnostics (Pod, Node, PriorityClass, PVC, Service) are
/// NOT matched here; use [`is_immutable_field_rejection_for`] with the target
/// [`DiscoveredResource`] so custom-resource CEL transition rules with generic
/// wording can never trigger delete-and-recreate (R10 P1-5).
///
/// * There is no substring matching (R6 P1-1): an arbitrary CEL /
///   validation message that merely mentions `immutable` (e.g. `replicas
///   must be positive when the profile is immutable`) is an ordinary
///   validation failure.
/// * A mixed `422` (one immutable cause plus any other invalid field) is NOT
///   an immutable-field rejection, so the target object is never deleted
///   for it.
/// * A `422` WITHOUT causes is ambiguous (its free-form message may join
///   several field errors, e.g. `spec.selector: field is immutable,
///   spec.replicas: must be nonnegative`) and is NEVER an immutable-field
///   rejection: there is no message fallback.
///
/// The object name is never removed from the middle of a message (an
/// object named `a` must not corrupt `field is immutable`).
#[must_use]
pub fn is_immutable_field_rejection(err: &ClientError) -> bool {
    is_immutable_field_rejection_inner(None, err)
}

/// [`is_immutable_field_rejection`] scoped to `res` (R10 P1-5, R11 P1-1):
/// STRICTLY restricted to verified built-in Kubernetes resources (never custom
/// resources, so a CR's CEL transition rule emitting `"may not change once
/// set"` or `"field is immutable"` always propagates `422` without deleting
/// the existing CR). For verified built-ins, accepts both
/// [`IMMUTABLE_FIELD_DIAGNOSTICS`] and resource-and-field-scoped diagnostics
/// (Pod, Node, PriorityClass, PVC, Service).
#[must_use]
pub fn is_immutable_field_rejection_for(res: &DiscoveredResource, err: &ClientError) -> bool {
    is_builtin_resource(res) && is_immutable_field_rejection_inner(Some(res), err)
}

/// `true` iff `res` is a verified built-in Kubernetes resource (never a custom
/// resource, even one registered inside a built-in API group; R11 P1-1).
///
/// R12 P1-3: the EXACT `(group, version, resource)` triple must be one the
/// upstream `k8s.io/api` packages define (the triples generated into the
/// `rk-api-*` crates). An aggregated extension API reusing a built-in group
/// and plural at another version (e.g. `networking.k8s.io/v2` `ingresses`)
/// is NOT built-in and never takes the built-in `422` fallback path.
fn is_builtin_resource(res: &DiscoveredResource) -> bool {
    let gvr = &res.gvr;
    matches!(
        (
            gvr.group.as_str(),
            gvr.version.as_str(),
            gvr.resource.as_str()
        ),
        (
            "",
            "v1",
            "configmaps"
                | "endpoints"
                | "events"
                | "limitranges"
                | "namespaces"
                | "nodes"
                | "persistentvolumeclaims"
                | "persistentvolumes"
                | "pods"
                | "podtemplates"
                | "replicationcontrollers"
                | "resourcequotas"
                | "secrets"
                | "serviceaccounts"
                | "services"
        ) | (
            "apps",
            "v1",
            "controllerrevisions" | "daemonsets" | "deployments" | "replicasets" | "statefulsets"
        ) | ("batch", "v1", "cronjobs" | "jobs")
            | (
                "rbac.authorization.k8s.io",
                "v1",
                "clusterrolebindings" | "clusterroles" | "rolebindings" | "roles"
            )
            | (
                "networking.k8s.io",
                "v1",
                "ingressclasses" | "ingresses" | "ipaddresses" | "networkpolicies" | "servicecidrs"
            )
            | (
                "storage.k8s.io",
                "v1",
                "csidrivers"
                    | "csinodes"
                    | "csistoragecapacities"
                    | "storageclasses"
                    | "volumeattachments"
                    | "volumeattributesclasses"
            )
            | ("scheduling.k8s.io", "v1", "priorityclasses")
            | ("policy", "v1", "poddisruptionbudgets")
            | ("autoscaling", "v1" | "v2", "horizontalpodautoscalers")
            | ("coordination.k8s.io", "v1", "leases")
            | (
                "coordination.k8s.io",
                "v1beta1" | "v1alpha2",
                "leasecandidates"
            )
            | ("discovery.k8s.io", "v1", "endpointslices")
            | ("node.k8s.io", "v1", "runtimeclasses")
            | ("events.k8s.io", "v1", "events")
            | ("apiextensions.k8s.io", "v1", "customresourcedefinitions")
            | ("apiregistration.k8s.io", "v1", "apiservices")
            | (
                "admissionregistration.k8s.io",
                "v1",
                "mutatingwebhookconfigurations"
                    | "validatingadmissionpolicies"
                    | "validatingadmissionpolicybindings"
                    | "validatingwebhookconfigurations"
            )
            | ("certificates.k8s.io", "v1", "certificatesigningrequests")
            | (
                "flowcontrol.apiserver.k8s.io",
                "v1",
                "flowschemas" | "prioritylevelconfigurations"
            )
            | (
                "resource.k8s.io",
                "v1" | "v1beta2" | "v1beta1",
                "deviceclasses" | "resourceclaims" | "resourceclaimtemplates" | "resourceslices"
            )
    )
}

fn is_immutable_field_rejection_inner(res: Option<&DiscoveredResource>, err: &ClientError) -> bool {
    if !err.is_invalid() {
        return false;
    }
    let Some(status) = err.status() else {
        return false;
    };
    let Some(details) = status.details.as_ref() else {
        return false;
    };
    let object_name = details.name.as_str();
    let causes = details.causes.as_slice();
    // R5 P1-2: no causes = ambiguous = never an immutable-field rejection.
    !causes.is_empty()
        && causes.iter().all(|c| {
            matches!(
                c.reason.as_str(),
                "FieldValueInvalid" | "FieldValueForbidden"
            ) && cause_is_immutable(res, c, object_name)
        })
}

/// One cause reports a known immutable-field diagnostic: its
/// [`cause_diagnostic`] detail is EXACTLY one of
/// [`IMMUTABLE_FIELD_DIAGNOSTICS`] or a resource-and-field-scoped diagnostic
/// for `res` (R10 P1-5). An `Invalid value: ` cause whose value was OMITTED
/// (`field.Invalid(path, omitValue, detail)`, e.g. node-affinity mutations of
/// a gated Pod) carries the detail directly after the prefix, so that exact
/// text is checked too (R9 P1-5).
fn cause_is_immutable(
    res: Option<&DiscoveredResource>,
    cause: &rk_api_meta::StatusCause,
    object_name: &str,
) -> bool {
    let field = cause_field(cause, object_name);
    let known = |d: &str| {
        IMMUTABLE_FIELD_DIAGNOSTICS.contains(&d)
            || res.is_some_and(|r| resource_specific_immutable_diagnostic(r, field, d))
    };
    if cause_diagnostic(&cause.message, object_name).is_some_and(known) {
        return true;
    }
    let text = strip_field_path(strip_name_prefix(cause.message.trim(), object_name).trim());
    text.strip_prefix("Invalid value: ")
        .is_some_and(|omitted| known(omitted.trim()))
}

/// Extracts the cause's field path: `cause.field` when populated (real
/// Kubernetes / `rk-apiserver` `StatusCause`), otherwise a leading
/// `<field>: ` prefix parsed from `cause.message` if present.
fn cause_field<'a>(cause: &'a rk_api_meta::StatusCause, object_name: &str) -> &'a str {
    let f = cause.field.trim();
    if !f.is_empty() {
        return f;
    }
    let text = strip_name_prefix(cause.message.trim(), object_name).trim();
    if let Some((head, _rest)) = text.split_once(": ") {
        if is_field_path(head) {
            return head;
        }
    }
    ""
}

/// Resource- and field-scoped immutable-field diagnostics (R8 P1-5, R9 P1-5,
/// R10 P1-5). Scoping every resource-specific message to its exact built-in
/// resource and validator field path ensures a custom-resource CEL transition
/// rule with generic wording (e.g. `must be less than or equal to previous
/// value`, `may not be updated`) can never trigger delete-and-recreate.
fn resource_specific_immutable_diagnostic(
    res: &DiscoveredResource,
    field: &str,
    detail: &str,
) -> bool {
    if is_core_pod(res) {
        return pod_immutable_diagnostic(field, detail);
    }
    if is_core_node(res) {
        return node_immutable_diagnostic(field, detail);
    }
    if is_core_pvc(res) {
        return field == "spec"
            && detail
                == "spec is immutable after creation except resources.requests and volumeAttributesClassName for bound claims";
    }
    if is_core_service(res) {
        return service_immutable_diagnostic(field, detail);
    }
    if is_priority_class(res) {
        return field == "value" && detail == "may not be changed in an update.";
    }
    false
}

/// Pod-only update-immutability diagnostics (`ValidatePodUpdate`, R9 P1-5,
/// R10 P1-5), each restricted to its validator field path.
const POD_UPDATE_SPEC_DIAGNOSTIC: &str = "pod updates may not change fields other than `spec.containers[*].image`,`spec.initContainers[*].image`,`spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations),`spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative)";

fn pod_immutable_diagnostic(field: &str, detail: &str) -> bool {
    match detail {
        POD_UPDATE_SPEC_DIAGNOSTIC => field == "spec",
        "pod updates may not add or remove containers" => {
            matches!(field, "spec.containers" | "spec.initContainers")
        }
        "must be less than or equal to previous value"
        | "must not update from a positive integer to nil value" => {
            field == "spec.activeDeadlineSeconds"
        }
        "existing toleration can not be modified except its tolerationSeconds" => {
            field == "spec.tolerations"
        }
        "only additions to spec.nodeSelector are allowed (no mutations or deletions)" => {
            field == "spec.nodeSelector"
        }
        "no additions/deletions to non-empty NodeSelectorTerms list are allowed"
        | "only additions are allowed (no mutations or deletions)" => {
            field.starts_with("spec.affinity.")
        }
        "may not remove or update AppArmor annotations"
        | "may not add AppArmor annotations"
        | "may not remove or update mirror pod annotation"
        | "may not add mirror pod annotation" => {
            field == "metadata.annotations" || field.starts_with("metadata.annotations[")
        }
        _ => {
            is_added_scheduling_gate(detail)
                && (field == "spec.schedulingGates" || field.starts_with("spec.schedulingGates["))
        }
    }
}

/// Node-only update-immutability diagnostics (`ValidateNodeUpdate`, R8 P1-5,
/// R10 P1-5).
fn node_immutable_diagnostic(field: &str, detail: &str) -> bool {
    match detail {
        "node updates may not change podCIDR except from \"\" to valid" => {
            matches!(field, "spec.podCIDRs" | "spec.podCIDR")
        }
        "field cannot be modified once set" | "field cannot be cleared once set" => {
            field == "spec.providerID"
        }
        "may not be updated" => field == "spec.externalID",
        _ => false,
    }
}

/// Service-only set-once primary IP / IP-family diagnostics (R8 P1-5, R10 P1-5).
fn service_immutable_diagnostic(field: &str, detail: &str) -> bool {
    match detail {
        "primary clusterIP can not be unset" => {
            field == "spec.clusterIP"
                || field == "spec.clusterIPs"
                || field.starts_with("spec.clusterIPs[")
        }
        "primary ipFamily can not be unset" => {
            field == "spec.ipFamilies" || field.starts_with("spec.ipFamilies[")
        }
        _ => false,
    }
}

/// R9 P1-5: `validateOnlyDeletedSchedulingGates` — `only deletion is
/// allowed, but found new scheduling gate '<name>'` (a Pod update may only
/// remove scheduling gates; a create may set any). `<name>` is a non-empty
/// qualified name, so it never contains `'`.
fn is_added_scheduling_gate(detail: &str) -> bool {
    detail
        .strip_prefix("only deletion is allowed, but found new scheduling gate '")
        .and_then(|rest| rest.strip_suffix('\''))
        .is_some_and(|gate| !gate.is_empty() && !gate.contains('\''))
}

/// Generic (resource-independent) Kubernetes immutable-field diagnostics
/// compared by EXACT equality after prefix stripping and trimming (R6 P1-1,
/// R10 P1-5). Resource-specific diagnostics (Pod, Node, PriorityClass, PVC,
/// Service) are scoped to their exact built-in resource and field path in
/// [`is_immutable_field_rejection_for`].
pub const IMMUTABLE_FIELD_DIAGNOSTICS: [&str; 7] = [
    // apimachinery `validation.FieldImmutableErrorMsg`.
    "field is immutable",
    // Immutable ConfigMaps / Secrets.
    "field is immutable when `immutable` is set",
    // RBAC (Cluster)RoleBinding.
    "cannot change roleRef",
    // Service `clusterIPs` / `ipFamilies` / `loadBalancerClass`, ...
    "may not change once set",
    "may not be changed once set",
    "cannot be changed",
    "may not be changed",
];

/// The diagnostic detail of one cause `message`: strips (in order) a
/// leading object-name prefix ([`strip_name_prefix`]), ONE leading field
/// path (`spec.selector: `, `data[bad key]: `), and the error-type prefix
/// (`Forbidden: ` or `Invalid value: <value>: `, `<value>` either an
/// escape-aware double-quoted string or an unquoted Go value). `None` when
/// an `Invalid value: ` prefix carries no detail.
fn cause_diagnostic<'a>(message: &'a str, object_name: &str) -> Option<&'a str> {
    let text = strip_name_prefix(message.trim(), object_name).trim();
    let text = strip_field_path(text);
    let detail = if let Some(rest) = text.strip_prefix("Forbidden: ") {
        rest
    } else if let Some(rest) = text.strip_prefix("Invalid value: ") {
        skip_invalid_value(rest)?
    } else {
        text
    };
    Some(detail.trim())
}

/// Strips ONE leading Kubernetes field path followed by `": "` (segments of
/// `[A-Za-z0-9_$-]` joined by `.`, each optionally subscripted `[...]`);
/// anything else is returned unchanged.
fn strip_field_path(text: &str) -> &str {
    let Some((head, rest)) = text.split_once(": ") else {
        return text;
    };
    if is_field_path(head) { rest } else { text }
}

fn is_field_path(head: &str) -> bool {
    let mut chars = head.chars();
    let mut segment_len = 0_usize;
    let mut saw_any = false;
    while let Some(ch) = chars.next() {
        match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '$' | '-' => segment_len += 1,
            '.' => {
                if segment_len == 0 {
                    return false;
                }
                segment_len = 0;
            }
            '[' => {
                if segment_len == 0 {
                    return false;
                }
                // Subscript: any text up to the closing bracket.
                if !chars.by_ref().any(|c| c == ']') {
                    return false;
                }
            }
            _ => return false,
        }
        saw_any = true;
    }
    saw_any && !head.ends_with('.')
}

/// Skips the rejected value of an `Invalid value: ` prefix and the `": "`
/// that follows it; returns the detail (`None` when there is none).
fn skip_invalid_value(rest: &str) -> Option<&str> {
    let mut in_quote = false;
    let mut escaped = false;
    let mut depth = 0_usize;
    for (idx, ch) in rest.char_indices() {
        if in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quote = false;
            }
            continue;
        }
        match ch {
            '"' => in_quote = true,
            '{' | '[' | '(' => depth = depth.saturating_add(1),
            '}' | ']' | ')' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => {
                if let Some(detail) = rest.get(idx..).and_then(|t| t.strip_prefix(": ")) {
                    return Some(detail);
                }
            }
            _ => {}
        }
    }
    None
}

/// Strips a leading diagnostic prefix naming `object_name` — `<name>: `,
/// `"<name>": `, or `<Kind> [\"]<name>[\"] is invalid: ` — and nothing else
/// (R4 P1-7). The name is never removed from anywhere else in `text`.
fn strip_name_prefix<'a>(text: &'a str, object_name: &str) -> &'a str {
    if object_name.is_empty() {
        return text;
    }
    let Some((head, rest)) = text.split_once(": ") else {
        return text;
    };
    let head = head.trim();
    let names_object = |h: &str| {
        h == object_name
            || h.strip_prefix('"')
                .and_then(|q| q.strip_suffix('"'))
                .is_some_and(|q| q == object_name)
    };
    let prefixed = names_object(head)
        || head.strip_suffix(" is invalid").is_some_and(|subject| {
            let subject = subject.trim();
            names_object(subject)
                || subject
                    .rsplit_once(' ')
                    .is_some_and(|(_kind, name)| names_object(name))
        });
    if prefixed { rest } else { text }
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

#[cfg(test)]
mod tests {
    use rk_api_meta::{Status, StatusCause, StatusDetails};
    use rk_client_api::ClientError;

    use crate::target::is_immutable_field_rejection;

    fn invalid(name: &str, message: &str, causes: &[(&str, &str)]) -> ClientError {
        ClientError::from_status(Status {
            status: "Failure".to_owned(),
            reason: "Invalid".to_owned(),
            code: 422,
            message: message.to_owned(),
            details: Some(Box::new(StatusDetails {
                name: name.to_owned(),
                kind: "ConfigMap".to_owned(),
                causes: causes
                    .iter()
                    .map(|&(reason, msg)| StatusCause {
                        reason: reason.to_owned(),
                        message: msg.to_owned(),
                        field: "data".to_owned(),
                    })
                    .collect(),
                ..StatusDetails::default()
            })),
            ..Status::default()
        })
    }

    /// R3 P1-8: only STRUCTURED immutable-field wording counts; object
    /// names and rejected values never do.
    #[test]
    fn immutable_classification_uses_structured_causes_only() {
        // Object name containing `immutable`, ordinary validation failure.
        assert!(!is_immutable_field_rejection(&invalid(
            "immutable-config",
            "ConfigMap \"immutable-config\" is invalid: data[bad key]: Invalid value: \"bad key\": a valid config key must consist of alphanumeric characters",
            &[(
                "FieldValueInvalid",
                "Invalid value: \"bad key\": a valid config key must consist of alphanumeric characters"
            )],
        )));
        // Rejected VALUE containing the phrase.
        assert!(!is_immutable_field_rejection(&invalid(
            "cfg",
            "ConfigMap \"cfg\" is invalid",
            &[(
                "FieldValueInvalid",
                "Invalid value: \"field is immutable\": must be a DNS label"
            )],
        )));
        // Right wording but the wrong cause type.
        assert!(!is_immutable_field_rejection(&invalid(
            "cfg",
            "ConfigMap \"cfg\" is invalid",
            &[("FieldValueRequired", "field is immutable")],
        )));
        // Genuine structured immutable-field causes.
        assert!(is_immutable_field_rejection(&invalid(
            "immutable-config",
            "ConfigMap \"immutable-config\" is invalid: data: Forbidden: field is immutable when `immutable` is set",
            &[(
                "FieldValueForbidden",
                "Forbidden: field is immutable when `immutable` is set"
            )],
        )));
        assert!(is_immutable_field_rejection(&invalid(
            "svc",
            "Service \"svc\" is invalid",
            &[(
                "FieldValueInvalid",
                "Invalid value: \"10.0.0.9\": field is immutable"
            )],
        )));
        // No causes: ambiguous, NEVER immutable (R5 P1-2), even with the
        // exact phrase in the top-level message.
        assert!(!is_immutable_field_rejection(&invalid(
            "job",
            "Job \"job\" is invalid: spec.selector: field is immutable",
            &[],
        )));
        assert!(!is_immutable_field_rejection(&invalid(
            "field is immutable",
            "ConfigMap \"field is immutable\" is invalid: data: too long",
            &[],
        )));
        assert!(!is_immutable_field_rejection(&invalid(
            "immutable-config",
            "ConfigMap \"immutable-config\" is invalid: something immutable-ish happened",
            &[],
        )));
    }

    /// R4 P1-7 (a): a MIXED `422` — one immutable cause plus one ordinary
    /// invalid-field cause — is NOT an immutable-field rejection, so the
    /// target object is never deleted for it.
    #[test]
    fn mixed_422_with_one_immutable_cause_is_not_immutable() {
        assert!(!is_immutable_field_rejection(&invalid(
            "svc",
            "Service \"svc\" is invalid: [spec.clusterIP: Invalid value: \"10.0.0.9\": field is immutable, spec.ports[0].port: Invalid value: 0: must be between 1 and 65535]",
            &[
                (
                    "FieldValueInvalid",
                    "Invalid value: \"10.0.0.9\": field is immutable"
                ),
                (
                    "FieldValueInvalid",
                    "Invalid value: 0: must be between 1 and 65535, inclusive"
                ),
            ],
        )));
        // Order-independent.
        assert!(!is_immutable_field_rejection(&invalid(
            "svc",
            "Service \"svc\" is invalid",
            &[
                ("FieldValueRequired", "Required value"),
                ("FieldValueForbidden", "Forbidden: field is immutable"),
            ],
        )));
        // Every cause immutable: still a genuine immutable rejection.
        assert!(is_immutable_field_rejection(&invalid(
            "svc",
            "Service \"svc\" is invalid",
            &[
                (
                    "FieldValueInvalid",
                    "Invalid value: \"10.0.0.9\": field is immutable"
                ),
                (
                    "FieldValueInvalid",
                    "Invalid value: \"x\": field is immutable"
                ),
            ],
        )));
    }

    /// R4 P1-7 (b): the object name is stripped ONLY from the diagnostic
    /// prefix — an object named `a` must not corrupt `field is immutable`
    /// (a global replace would yield `field is immut ble`).
    #[test]
    fn single_letter_object_name_never_corrupts_immutable_phrase() {
        assert!(is_immutable_field_rejection(&invalid(
            "a",
            "ConfigMap \"a\" is invalid: data: Forbidden: field is immutable when `immutable` is set",
            &[(
                "FieldValueForbidden",
                "Forbidden: field is immutable when `immutable` is set"
            )],
        )));
        // Name-prefixed CAUSE messages: only the leading prefix is stripped.
        assert!(is_immutable_field_rejection(&invalid(
            "a",
            "Job \"a\" is invalid: spec.selector: field is immutable",
            &[("FieldValueInvalid", "a: field is immutable")],
        )));
        assert!(is_immutable_field_rejection(&invalid(
            "e",
            "e: field is immutable",
            &[(
                "FieldValueInvalid",
                "Job e is invalid: spec.selector: field is immutable"
            )],
        )));
        // The same messages WITHOUT causes are ambiguous (R5 P1-2).
        for message in [
            "Job \"a\" is invalid: spec.selector: field is immutable",
            "Job a is invalid: spec.selector: field is immutable",
            "a: field is immutable",
        ] {
            assert!(
                !is_immutable_field_rejection(&invalid("a", message, &[])),
                "{message}"
            );
        }
        // A prefix that does not name the object is kept (and never
        // matches on its own).
        assert!(!is_immutable_field_rejection(&invalid(
            "a",
            "ConfigMap \"b\" is invalid: data: too long",
            &[],
        )));
    }

    /// R5 P1-2: a `422` with EMPTY `details.causes` is never an
    /// immutable-field rejection — in particular a comma-joined message
    /// mixing an immutable field with an ordinary validation failure (the
    /// removed substring fallback matched it and deleted the target).
    #[test]
    fn empty_causes_422_is_never_immutable_even_when_mixed() {
        assert!(!is_immutable_field_rejection(&invalid(
            "job",
            "spec.selector: field is immutable, spec.replicas: must be nonnegative",
            &[],
        )));
        assert!(!is_immutable_field_rejection(&invalid(
            "job",
            "Job \"job\" is invalid: [spec.selector: field is immutable, spec.replicas: must be nonnegative]",
            &[],
        )));
        // No details at all: also ambiguous.
        let bare = ClientError::from_status(Status {
            status: "Failure".to_owned(),
            reason: "Invalid".to_owned(),
            code: 422,
            message: "spec.selector: field is immutable".to_owned(),
            details: None,
            ..Status::default()
        });
        assert!(!is_immutable_field_rejection(&bare));
        // The structured equivalent (every cause immutable) still counts.
        assert!(is_immutable_field_rejection(&invalid(
            "job",
            "Job \"job\" is invalid: spec.selector: field is immutable",
            &[("FieldValueInvalid", "field is immutable")],
        )));
    }

    /// R6 P1-1: only EXACT known immutable-field diagnostics count, after
    /// stripping the standard validation prefixes; a CEL / validation
    /// message that merely MENTIONS `immutable` is an ordinary validation
    /// failure (no substring match).
    #[test]
    fn r6_p1_1_immutable_diagnostic_requires_exact_known_message() {
        // The review's counterexample: a CEL rule message mentioning
        // `immutable` (with and without the standard prefixes).
        for message in [
            "replicas must be positive when the profile is immutable",
            "Invalid value: \"object\": replicas must be positive when the profile is immutable",
            "spec.replicas: Invalid value: 0: replicas must be positive when the profile is immutable",
            "spec: Forbidden: replicas must be positive when the profile is immutable",
            "Invalid value: \"x\": field is immutable unless the profile is mutable",
            "Invalid value: \"x\": the field is immutable",
            "Invalid value: \"x\": spec.selector is immutable",
            "Forbidden: is immutable",
            "Invalid value: \"field is immutable\"",
        ] {
            assert!(
                !is_immutable_field_rejection(&invalid(
                    "cfg",
                    "Widget \"cfg\" is invalid",
                    &[("FieldValueInvalid", message)],
                )),
                "{message}"
            );
            assert!(
                !is_immutable_field_rejection(&invalid(
                    "cfg",
                    "Widget \"cfg\" is invalid",
                    &[("FieldValueForbidden", message)],
                )),
                "{message}"
            );
        }
        // Exact known diagnostics behind every standard prefix form.
        for message in [
            "field is immutable",
            "  field is immutable  ",
            "Forbidden: field is immutable",
            "Invalid value: \"10.0.0.9\": field is immutable",
            "Invalid value: \"a \\\": b\": field is immutable",
            "Invalid value: 3: field is immutable",
            "Invalid value: rbac.RoleRef{APIGroup:\"rbac.authorization.k8s.io\", Kind:\"Role\", Name:\"r: x\"}: cannot change roleRef",
            "spec.selector: Invalid value: v1.LabelSelector{MatchLabels:map[string]string{\"a\":\"b\"}}: field is immutable",
            "data[bad key]: Forbidden: field is immutable when `immutable` is set",
            "spec.ports[0].nodePort: Invalid value: 30000: may not change once set",
            "cfg: spec.claimRef: Forbidden: cannot be changed",
        ] {
            assert!(
                is_immutable_field_rejection(&invalid(
                    "cfg",
                    "Widget \"cfg\" is invalid",
                    &[("FieldValueInvalid", message)],
                )),
                "{message}"
            );
        }
    }

    fn test_resource(
        group: &str,
        version: &str,
        resource: &str,
        kind: &str,
    ) -> crate::discovery::DiscoveredResource {
        crate::discovery::DiscoveredResource {
            gvr: rk_client_api::GroupVersionResource::new(group, version, resource),
            kind: kind.to_owned(),
            namespaced: true,
            has_status: false,
            has_finalize: false,
        }
    }

    fn invalid_with_fields(
        name: &str,
        message: &str,
        causes: &[(&str, &str, &str)],
    ) -> ClientError {
        let details = StatusDetails {
            name: name.to_owned(),
            causes: causes
                .iter()
                .map(|(reason, field, msg)| StatusCause {
                    reason: (*reason).to_owned(),
                    message: (*msg).to_owned(),
                    field: (*field).to_owned(),
                })
                .collect(),
            ..StatusDetails::default()
        };
        ClientError::from_status(Status {
            status: "Failure".to_owned(),
            reason: "Invalid".to_owned(),
            code: 422,
            message: message.to_owned(),
            details: Some(Box::new(details)),
            ..Status::default()
        })
    }

    /// R8 P1-5 & R10 P1-5: every set-once / immutable diagnostic RustKube's
    /// own validators emit is classified ONLY for its exact built-in resource
    /// AND expected field path — never on a custom resource, never without a
    /// resource, and never on an unrelated field path.
    #[test]
    fn r8_p1_5_rustkube_immutable_diagnostics_are_classified() {
        use crate::target::is_immutable_field_rejection_for;

        let pvc = test_resource("", "v1", "persistentvolumeclaims", "PersistentVolumeClaim");
        let pod = test_resource("", "v1", "pods", "Pod");
        let pc = test_resource(
            "scheduling.k8s.io",
            "v1",
            "priorityclasses",
            "PriorityClass",
        );
        let node = test_resource("", "v1", "nodes", "Node");
        let svc = test_resource("", "v1", "services", "Service");
        let cr = test_resource("example.io", "v1", "widgets", "Widget");

        for (res, reason, field, message) in [
            (
                &pvc,
                "FieldValueForbidden",
                "spec",
                "Forbidden: spec is immutable after creation except resources.requests and volumeAttributesClassName for bound claims",
            ),
            (
                &pod,
                "FieldValueForbidden",
                "spec",
                "Forbidden: pod updates may not change fields other than `spec.containers[*].image`,`spec.initContainers[*].image`,`spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations),`spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative)",
            ),
            (
                &pod,
                "FieldValueForbidden",
                "spec.tolerations",
                "Forbidden: existing toleration can not be modified except its tolerationSeconds",
            ),
            (
                &pc,
                "FieldValueForbidden",
                "value",
                "Forbidden: may not be changed in an update.",
            ),
            (
                &node,
                "FieldValueForbidden",
                "spec.podCIDRs",
                "Forbidden: node updates may not change podCIDR except from \"\" to valid",
            ),
            (
                &node,
                "FieldValueInvalid",
                "spec.providerID",
                "Invalid value: null: field cannot be modified once set",
            ),
            (
                &node,
                "FieldValueInvalid",
                "spec.providerID",
                "Invalid value: null: field cannot be cleared once set",
            ),
            (
                &node,
                "FieldValueForbidden",
                "spec.externalID",
                "Forbidden: may not be updated",
            ),
            (
                &svc,
                "FieldValueInvalid",
                "spec.clusterIPs[0]",
                "Invalid value: []string{}: primary clusterIP can not be unset",
            ),
            (
                &svc,
                "FieldValueInvalid",
                "spec.ipFamilies[0]",
                "Invalid value: []string{}: primary ipFamily can not be unset",
            ),
        ] {
            let err = invalid_with_fields(
                "cfg",
                "Object \"cfg\" is invalid",
                &[(reason, field, message)],
            );
            assert!(
                is_immutable_field_rejection_for(res, &err),
                "{} {field}: {message}",
                res.gvr
            );
            assert!(
                !is_immutable_field_rejection(&err),
                "resource-specific diagnostic must not match resource-agnostic check: {field}: {message}"
            );
            assert!(
                !is_immutable_field_rejection_for(&cr, &err),
                "resource-specific diagnostic must never match a CRD: {field}: {message}"
            );
            let wrong_field = invalid_with_fields(
                "cfg",
                "Object \"cfg\" is invalid",
                &[(reason, "spec.unrelatedField", message)],
            );
            assert!(
                !is_immutable_field_rejection_for(res, &wrong_field),
                "wrong field must not match for {}: {message}",
                res.gvr
            );
        }
    }

    fn test_pod_container(name: &str) -> rk_api_core::core_v1::Container {
        rk_api_core::core_v1::Container {
            name: name.to_owned(),
            image: "busybox:1.36".to_owned(),
            ..rk_api_core::core_v1::Container::default()
        }
    }

    fn test_pod_base() -> rk_api_core::Pod {
        let mut pod = rk_api_core::Pod::default();
        pod.metadata.name = "p".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.metadata.resource_version = "1".to_owned();
        pod.spec.containers = Some(vec![test_pod_container("c")]);
        pod.spec.node_name = "node-1".to_owned();
        rk_api_core::defaults::apply_defaults_pod(&mut pod);
        pod
    }

    fn test_pod_gated() -> rk_api_core::Pod {
        let mut pod = test_pod_base();
        pod.spec.node_name.clear();
        pod.spec.scheduling_gates = vec![rk_api_core::core_v1::PodSchedulingGate {
            name: "example.com/gate".to_owned(),
        }];
        pod
    }

    fn test_pod_with_terms(mut pod: rk_api_core::Pod, keys: &[&str]) -> rk_api_core::Pod {
        use rk_api_core::core_v1::{
            Affinity, NodeAffinity, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
        };
        let terms = keys
            .iter()
            .map(|&key| NodeSelectorTerm {
                match_expressions: vec![NodeSelectorRequirement {
                    key: key.to_owned(),
                    operator: "In".to_owned(),
                    values: vec!["a".to_owned()],
                }],
                ..NodeSelectorTerm::default()
            })
            .collect();
        pod.spec.affinity = Some(Box::new(Affinity {
            node_affinity: Some(Box::new(NodeAffinity {
                required_during_scheduling_ignored_during_execution: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(terms),
                })),
                ..NodeAffinity::default()
            })),
            ..Affinity::default()
        }));
        pod
    }

    fn test_pod_annotated(mut pod: rk_api_core::Pod, key: &str, val: &str) -> rk_api_core::Pod {
        pod.metadata.annotations = Some(std::collections::BTreeMap::from([(
            key.to_owned(),
            val.to_owned(),
        )]));
        pod
    }

    fn assert_pod_update_classified(cases: Vec<(&str, rk_api_core::Pod, rk_api_core::Pod)>) {
        use rk_api_core::{defaults::apply_defaults_pod, validation::validate_pod_update};
        use rk_api_meta::GroupResource;
        use rk_client_api::ClientError;

        use crate::target::is_immutable_field_rejection_for;

        let pod_res = test_resource("", "v1", "pods", "Pod");
        let cr_res = test_resource("example.io", "v1", "widgets", "Widget");

        for (want, mut old, mut new) in cases {
            apply_defaults_pod(&mut old);
            apply_defaults_pod(&mut new);
            let errs = validate_pod_update(&new, &old);
            assert!(
                errs.iter().any(|e| e.detail == want),
                "{want}: validator branch not exercised: {errs:?}"
            );
            let status = errs.to_status(
                GroupResource {
                    group: "",
                    resource: "pods",
                },
                "p",
            );
            let err = ClientError::from_status(status);
            assert!(
                is_immutable_field_rejection_for(&pod_res, &err),
                "{want}: real Pod 422 not classified: {errs:?}"
            );
            assert!(
                !is_immutable_field_rejection(&err),
                "{want}: Pod-only diagnostic must not match resource-agnostic check"
            );
            assert!(
                !is_immutable_field_rejection_for(&cr_res, &err),
                "{want}: Pod-only diagnostic must never match a custom resource"
            );
        }
    }

    /// R9 P1-5 & R10 P1-5: EVERY update-only `forbidden` / `invalid` branch of
    /// the real `rk-api-core` `validate_pod_update` — driven through the
    /// validator itself and rendered into the `422` Status `rk-apiserver`
    /// returns — is classified for core Pods ONLY (never for custom resources)
    /// and ONLY on its expected field path.
    #[test]
    fn r9_p1_5_every_pod_update_immutability_diagnostic_is_classified() {
        use std::collections::BTreeMap;

        use rk_api_core::core_v1::{PodSchedulingGate, Toleration};

        let mirror = rk_api_core::validation::MIRROR_POD_ANNOTATION_KEY;
        let apparmor = format!(
            "{}c",
            rk_api_core::validation::APPARMOR_BETA_CONTAINER_ANNOTATION_PREFIX
        );
        let mut cases = Vec::new();

        let mut grown = test_pod_base();
        if let Some(cs) = grown.spec.containers.as_mut() {
            cs.push(test_pod_container("d"));
        }
        cases.push((
            "pod updates may not add or remove containers",
            test_pod_base(),
            grown,
        ));
        let mut init_old = test_pod_base();
        init_old.spec.init_containers = vec![test_pod_container("i")];
        cases.push((
            "pod updates may not add or remove containers",
            init_old,
            test_pod_base(),
        ));
        let mut dl_old = test_pod_base();
        dl_old.spec.active_deadline_seconds = Some(10);
        let mut dl_raised = dl_old.clone();
        dl_raised.spec.active_deadline_seconds = Some(20);
        cases.push((
            "must be less than or equal to previous value",
            dl_old.clone(),
            dl_raised,
        ));
        let mut dl_unset = dl_old.clone();
        dl_unset.spec.active_deadline_seconds = None;
        cases.push((
            "must not update from a positive integer to nil value",
            dl_old,
            dl_unset,
        ));
        let mut tol_old = test_pod_base();
        tol_old.spec.tolerations = vec![Toleration {
            key: "k".to_owned(),
            operator: "Exists".to_owned(),
            effect: "NoSchedule".to_owned(),
            ..Toleration::default()
        }];
        let mut tol_new = tol_old.clone();
        tol_new.spec.tolerations = vec![];
        cases.push((
            "existing toleration can not be modified except its tolerationSeconds",
            tol_old,
            tol_new,
        ));
        let mut gate_new = test_pod_gated();
        gate_new.spec.scheduling_gates.push(PodSchedulingGate {
            name: "example.com/new".to_owned(),
        });
        cases.push((
            "only deletion is allowed, but found new scheduling gate 'example.com/new'",
            test_pod_gated(),
            gate_new,
        ));
        let mut ns_old = test_pod_gated();
        ns_old.spec.node_selector = Some(BTreeMap::from([("zone".to_owned(), "a".to_owned())]));
        let mut ns_new = ns_old.clone();
        ns_new.spec.node_selector = Some(BTreeMap::from([("zone".to_owned(), "b".to_owned())]));
        cases.push((
            "only additions to spec.nodeSelector are allowed (no mutations or deletions)",
            ns_old,
            ns_new,
        ));
        cases.push((
            "no additions/deletions to non-empty NodeSelectorTerms list are allowed",
            test_pod_with_terms(test_pod_gated(), &["zone"]),
            test_pod_with_terms(test_pod_gated(), &["zone", "rack"]),
        ));
        cases.push((
            "only additions are allowed (no mutations or deletions)",
            test_pod_with_terms(test_pod_gated(), &["zone"]),
            test_pod_with_terms(test_pod_gated(), &["rack"]),
        ));
        cases.push((
            "may not add mirror pod annotation",
            test_pod_base(),
            test_pod_annotated(test_pod_base(), mirror, "v"),
        ));
        cases.push((
            "may not remove or update mirror pod annotation",
            test_pod_annotated(test_pod_base(), mirror, "v"),
            test_pod_base(),
        ));
        cases.push((
            "may not add AppArmor annotations",
            test_pod_base(),
            test_pod_annotated(test_pod_base(), &apparmor, "runtime/default"),
        ));
        cases.push((
            "may not remove or update AppArmor annotations",
            test_pod_annotated(test_pod_base(), &apparmor, "runtime/default"),
            test_pod_base(),
        ));
        let mut node_new = test_pod_base();
        node_new.spec.node_name = "node-2".to_owned();
        cases.push((super::POD_UPDATE_SPEC_DIAGNOSTIC, test_pod_base(), node_new));

        assert_pod_update_classified(cases);
    }

    /// R10 P1-5: even on a core Pod, every Pod-specific diagnostic is rejected
    /// when reported on an unexpected field path.
    #[test]
    fn r10_p1_5_pod_diagnostics_require_expected_field_paths() {
        use crate::target::is_immutable_field_rejection_for;

        let pod_res = test_resource("", "v1", "pods", "Pod");
        for (reason, bad_field, message) in [
            (
                "FieldValueInvalid",
                "spec.terminationGracePeriodSeconds",
                "Invalid value: 20: must be less than or equal to previous value",
            ),
            (
                "FieldValueInvalid",
                "spec.terminationGracePeriodSeconds",
                "Invalid value: null: must not update from a positive integer to nil value",
            ),
            (
                "FieldValueInvalid",
                "spec.volumes",
                "Invalid value: only additions are allowed (no mutations or deletions)",
            ),
            (
                "FieldValueInvalid",
                "metadata.labels",
                "Invalid value: {}: only additions to spec.nodeSelector are allowed (no mutations or deletions)",
            ),
            (
                "FieldValueForbidden",
                "spec.volumes[0].name",
                "Forbidden: only deletion is allowed, but found new scheduling gate 'example.com/g'",
            ),
            (
                "FieldValueForbidden",
                "metadata.labels[a]",
                "Forbidden: may not add AppArmor annotations",
            ),
            (
                "FieldValueForbidden",
                "spec.ephemeralContainers",
                "Forbidden: pod updates may not add or remove containers",
            ),
        ] {
            let err =
                invalid_with_fields("p", "Pod \"p\" is invalid", &[(reason, bad_field, message)]);
            assert!(
                !is_immutable_field_rejection_for(&pod_res, &err),
                "unexpected field {bad_field} must not match: {message}"
            );
        }
    }

    /// The parameterized scheduling-gate diagnostic is matched exactly:
    /// an empty or malformed gate name never is.
    #[test]
    fn r9_p1_5_scheduling_gate_diagnostic_is_exact() {
        assert!(super::is_added_scheduling_gate(
            "only deletion is allowed, but found new scheduling gate 'g'"
        ));
        for bad in [
            "only deletion is allowed, but found new scheduling gate ''",
            "only deletion is allowed, but found new scheduling gate 'a' and 'b'",
            "only deletion is allowed, but found new scheduling gate 'g' extra",
            "only deletion is allowed",
        ] {
            assert!(!super::is_added_scheduling_gate(bad), "{bad}");
        }
    }

    /// R11 P1-1: `is_immutable_field_rejection_for` is strictly restricted to
    /// verified built-in Kubernetes resources; ANY custom resource (even one
    /// emitting `"may not change once set"` or `"field is immutable"`, or even
    /// registered inside a built-in API group) MUST return `false`.
    #[test]
    fn r11_p1_1_immutable_rejection_for_rejects_all_custom_resources() {
        use crate::target::{IMMUTABLE_FIELD_DIAGNOSTICS, is_immutable_field_rejection_for};

        let custom_resources = [
            test_resource("example.io", "v1", "widgets", "Widget"),
            test_resource("cert-manager.io", "v1", "certificates", "Certificate"),
            test_resource("scheduling.k8s.io", "v1", "widgets", "Widget"),
        ];
        let builtin_resources = [
            test_resource("", "v1", "pods", "Pod"),
            test_resource("", "v1", "services", "Service"),
            test_resource("", "v1", "persistentvolumeclaims", "PersistentVolumeClaim"),
            test_resource("", "v1", "configmaps", "ConfigMap"),
            test_resource("", "v1", "secrets", "Secret"),
            test_resource("batch", "v1", "jobs", "Job"),
            test_resource("apps", "v1", "statefulsets", "StatefulSet"),
            test_resource("apps", "v1", "daemonsets", "DaemonSet"),
            test_resource(
                "rbac.authorization.k8s.io",
                "v1",
                "rolebindings",
                "RoleBinding",
            ),
            test_resource(
                "rbac.authorization.k8s.io",
                "v1",
                "clusterrolebindings",
                "ClusterRoleBinding",
            ),
            test_resource("", "v1", "nodes", "Node"),
            test_resource(
                "scheduling.k8s.io",
                "v1",
                "priorityclasses",
                "PriorityClass",
            ),
            test_resource("storage.k8s.io", "v1", "storageclasses", "StorageClass"),
            test_resource(
                "storage.k8s.io",
                "v1",
                "volumeattachments",
                "VolumeAttachment",
            ),
            test_resource("networking.k8s.io", "v1", "ingressclasses", "IngressClass"),
            test_resource(
                "apiextensions.k8s.io",
                "v1",
                "customresourcedefinitions",
                "CustomResourceDefinition",
            ),
        ];

        for diag in IMMUTABLE_FIELD_DIAGNOSTICS {
            let msg = format!("Invalid value: \"x\": {diag}");
            let err = invalid_with_fields(
                "obj",
                "Object \"obj\" is invalid",
                &[("FieldValueInvalid", "spec.field", &msg)],
            );
            for cr in &custom_resources {
                assert!(
                    !is_immutable_field_rejection_for(cr, &err),
                    "custom resource {} must NEVER match generic diagnostic {diag:?}",
                    cr.gvr
                );
            }
            for builtin in &builtin_resources {
                assert!(
                    is_immutable_field_rejection_for(builtin, &err),
                    "built-in resource {} must continue matching {diag:?}",
                    builtin.gvr
                );
            }
        }
    }

    /// Every verified built-in `(group, version, resources)` triple set
    /// (R12 P1-3): the upstream `k8s.io/api` versions of each resource.
    const BUILTIN_TRIPLES: &[(&str, &str, &[&str])] = &[
        (
            "",
            "v1",
            &[
                "configmaps",
                "endpoints",
                "events",
                "limitranges",
                "namespaces",
                "nodes",
                "persistentvolumeclaims",
                "persistentvolumes",
                "pods",
                "podtemplates",
                "replicationcontrollers",
                "resourcequotas",
                "secrets",
                "serviceaccounts",
                "services",
            ],
        ),
        (
            "apps",
            "v1",
            &[
                "controllerrevisions",
                "daemonsets",
                "deployments",
                "replicasets",
                "statefulsets",
            ],
        ),
        ("batch", "v1", &["cronjobs", "jobs"]),
        (
            "rbac.authorization.k8s.io",
            "v1",
            &[
                "clusterrolebindings",
                "clusterroles",
                "rolebindings",
                "roles",
            ],
        ),
        (
            "networking.k8s.io",
            "v1",
            &[
                "ingressclasses",
                "ingresses",
                "ipaddresses",
                "networkpolicies",
                "servicecidrs",
            ],
        ),
        (
            "storage.k8s.io",
            "v1",
            &[
                "csidrivers",
                "csinodes",
                "csistoragecapacities",
                "storageclasses",
                "volumeattachments",
                "volumeattributesclasses",
            ],
        ),
        ("scheduling.k8s.io", "v1", &["priorityclasses"]),
        ("policy", "v1", &["poddisruptionbudgets"]),
        ("autoscaling", "v1", &["horizontalpodautoscalers"]),
        ("autoscaling", "v2", &["horizontalpodautoscalers"]),
        ("coordination.k8s.io", "v1", &["leases"]),
        ("coordination.k8s.io", "v1beta1", &["leasecandidates"]),
        ("coordination.k8s.io", "v1alpha2", &["leasecandidates"]),
        ("discovery.k8s.io", "v1", &["endpointslices"]),
        ("node.k8s.io", "v1", &["runtimeclasses"]),
        ("events.k8s.io", "v1", &["events"]),
        ("apiextensions.k8s.io", "v1", &["customresourcedefinitions"]),
        ("apiregistration.k8s.io", "v1", &["apiservices"]),
        (
            "admissionregistration.k8s.io",
            "v1",
            &[
                "mutatingwebhookconfigurations",
                "validatingadmissionpolicies",
                "validatingadmissionpolicybindings",
                "validatingwebhookconfigurations",
            ],
        ),
        ("certificates.k8s.io", "v1", &["certificatesigningrequests"]),
        (
            "flowcontrol.apiserver.k8s.io",
            "v1",
            &["flowschemas", "prioritylevelconfigurations"],
        ),
        ("resource.k8s.io", "v1", DRA_RESOURCES),
        ("resource.k8s.io", "v1beta2", DRA_RESOURCES),
        ("resource.k8s.io", "v1beta1", DRA_RESOURCES),
    ];

    const DRA_RESOURCES: &[&str] = &[
        "deviceclasses",
        "resourceclaims",
        "resourceclaimtemplates",
        "resourceslices",
    ];

    /// R12 P1-3: a built-in is an EXACT verified `(group, version, resource)`
    /// triple. An aggregated extension API that reuses a built-in group and
    /// plural at ANOTHER version is not built-in: it never takes the
    /// built-in `422` fallback (delete + recreate) path.
    #[test]
    fn r12_p1_3_builtin_resource_requires_exact_group_version_resource() {
        use crate::target::{IMMUTABLE_FIELD_DIAGNOSTICS, is_immutable_field_rejection_for};

        let not_builtin = [
            ("networking.k8s.io", "v2", "ingresses"),
            ("", "v2", "pods"),
            ("apps", "v2", "deployments"),
            ("batch", "v2", "jobs"),
            ("", "", "pods"),
            ("apps", "", "deployments"),
            ("autoscaling", "v3", "horizontalpodautoscalers"),
            ("coordination.k8s.io", "v1", "leasecandidates"),
            ("coordination.k8s.io", "v1beta1", "leases"),
            ("resource.k8s.io", "v2", "resourceclaims"),
            ("apiextensions.k8s.io", "v2", "customresourcedefinitions"),
        ];
        for diag in IMMUTABLE_FIELD_DIAGNOSTICS {
            let msg = format!("Invalid value: \"x\": {diag}");
            let err = invalid_with_fields(
                "obj",
                "Object \"obj\" is invalid",
                &[("FieldValueInvalid", "spec.field", &msg)],
            );
            for (group, version, resource) in not_builtin {
                let res = test_resource(group, version, resource, "Kind");
                assert!(
                    !super::is_builtin_resource(&res),
                    "{group:?}/{version:?}/{resource} is NOT a verified built-in triple"
                );
                assert!(
                    !is_immutable_field_rejection_for(&res, &err),
                    "{group:?}/{version:?}/{resource} must never take the built-in 422 fallback ({diag:?})"
                );
            }
            for &(group, version, resources) in BUILTIN_TRIPLES {
                for resource in resources {
                    let res = test_resource(group, version, resource, "Kind");
                    assert!(
                        super::is_builtin_resource(&res),
                        "{group:?}/{version}/{resource} is a verified built-in triple"
                    );
                    assert!(
                        is_immutable_field_rejection_for(&res, &err),
                        "built-in {group:?}/{version}/{resource} must keep matching {diag:?}"
                    );
                }
            }
        }
    }
}
