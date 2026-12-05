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

use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GetOptions,
    GroupVersionResource, ListOptions, NamespaceScope, ObjectRef, RequestContext, RkClient as _,
    Subresource, UpdateOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
use rk_informer::BackoffConfig;
use serde_json::Value;

use crate::discovery::{DiscoveredResource, DiscoveryFilter, crd_gvr};
use crate::error::MirrorError;
use crate::metrics::MirrorMetrics;
use crate::normalize::{
    extract_identity, main_body_equal, prepare_clear_finalizers, prepare_for_create,
    prepare_for_update, prepare_status_update, status_equal,
};
use crate::source::{DEFAULT_MAX_LIST_PAGES, ListedCollection};

/// Maximum `409 Conflict` / optimistic-concurrency retries per replay write.
const MAX_CONFLICT_RETRIES: usize = 6;
/// Maximum delete/finalizer-strip rounds before returning an error.
const MAX_DELETE_ROUNDS: usize = 6;

/// Outcome of replaying one source object into the target cluster.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    /// Object was created on target.
    Created,
    /// Existing target object was updated.
    Updated,
    /// Only the `/status` subresource was updated.
    StatusUpdated,
    /// Target object was already semantically identical (no-op).
    Unchanged,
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

    /// Lists all objects of `gvr` from the target API server with bounded caps.
    pub async fn list_all_json(
        &self,
        gvr: &GroupVersionResource,
        page_limit: i64,
        max_objects: usize,
    ) -> Result<ListedCollection, MirrorError> {
        let col = CollectionRef::cluster(gvr.clone());
        let mut all_items = Vec::new();
        let mut first_rv = String::new();
        let mut continue_token = String::new();

        for page_idx in 0..DEFAULT_MAX_LIST_PAGES {
            let opts = ListOptions {
                limit: page_limit.max(0),
                continue_: continue_token,
                ..ListOptions::default()
            };
            let listed = self
                .client
                .list(&self.ctx, &col, &opts)
                .await
                .map_err(|e| MirrorError::target_api(&format!("LIST {gvr}"), e))?;
            if page_idx == 0 {
                first_rv = listed.metadata.resource_version;
            }
            if all_items.len().saturating_add(listed.items.len()) > max_objects {
                return Err(MirrorError::codec(format!(
                    "target list for {gvr} exceeded max_objects cap ({max_objects})"
                )));
            }
            for raw in listed.items {
                let val: Value = serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                    MirrorError::codec(format!("decode target list item for {gvr}: {e}"))
                })?;
                all_items.push(val);
            }
            if listed.metadata.continue_.is_empty() {
                return Ok(ListedCollection {
                    resource_version: first_rv,
                    items: all_items,
                });
            }
            continue_token = listed.metadata.continue_;
        }

        Err(MirrorError::codec(format!(
            "target list for {gvr} exceeded max page cap ({DEFAULT_MAX_LIST_PAGES})"
        )))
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

    /// Replays a source object into target idempotently (create or update +
    /// `/status` subresource replay when applicable).
    pub async fn apply_object(
        &self,
        res: &DiscoveredResource,
        source_obj: &Value,
        prefer_update: bool,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<ApplyOutcome, MirrorError> {
        let id = extract_identity(source_obj, res.namespaced)?;
        let obj_ref = id.object_ref(res.gvr.clone());

        let (mut outcome, mut current_target) = if prefer_update {
            match self.get_json_optional(&obj_ref).await? {
                Some(existing) => {
                    let (updated, latest) = self
                        .update_existing_loop(res, &obj_ref, source_obj, existing, metrics)
                        .await?;
                    let out = if updated {
                        ApplyOutcome::Updated
                    } else {
                        ApplyOutcome::Unchanged
                    };
                    (out, latest)
                }
                None => {
                    self.create_or_update(res, &obj_ref, &id.namespace, source_obj, metrics)
                        .await?
                }
            }
        } else {
            self.create_or_update(res, &obj_ref, &id.namespace, source_obj, metrics)
                .await?
        };

        // Replay `/status` subresource when supported and divergent.
        if res.has_status && !res.is_crd() && !status_equal(source_obj, &current_target, res) {
            let status_updated = self
                .update_status_loop(res, &obj_ref, source_obj, current_target, metrics)
                .await?;
            if status_updated && outcome == ApplyOutcome::Unchanged {
                outcome = ApplyOutcome::StatusUpdated;
            }
        } else {
            let _ = &mut current_target;
        }

        Ok(outcome)
    }

    async fn create_or_update(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        namespace: &Option<String>,
        source_obj: &Value,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<(ApplyOutcome, Value), MirrorError> {
        let create_body = prepare_for_create(source_obj, res)?;
        let encoded = encode_json_body(&create_body)?;
        let scope = match namespace.as_deref() {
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
                Ok((ApplyOutcome::Created, created))
            }
            Err(err) if err.is_already_exists() => {
                let existing = self.get_json_optional(obj_ref).await?.ok_or_else(|| {
                    MirrorError::target_api(
                        &format!("GET after 409 AlreadyExists for {obj_ref:?}"),
                        err,
                    )
                })?;
                let (updated, latest) = self
                    .update_existing_loop(res, obj_ref, source_obj, existing, metrics)
                    .await?;
                let outcome = if updated {
                    ApplyOutcome::Updated
                } else {
                    ApplyOutcome::Unchanged
                };
                Ok((outcome, latest))
            }
            Err(err) => Err(MirrorError::target_api(&format!("CREATE {obj_ref:?}"), err)),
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
    ) -> Result<bool, MirrorError> {
        for _attempt in 0..MAX_CONFLICT_RETRIES {
            if status_equal(source_obj, &current, res) {
                return Ok(false);
            }
            let Some(payload) = prepare_status_update(source_obj, &current, res)? else {
                return Ok(false);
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
                Ok(_) => {
                    metrics.status_updates_total.inc();
                    return Ok(true);
                }
                Err(err) if err.is_conflict() => {
                    let Some(refreshed) = self.get_json_optional(obj_ref).await? else {
                        return Ok(false);
                    };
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

    /// Idempotently deletes an object from target, stripping any target
    /// finalizers (`metadata.finalizers` and, for `Namespace`, `spec.finalizers`
    /// via `/finalize`) so objects deleted on source never remain stuck in
    /// `Terminating` on target.
    ///
    /// Returns `Ok(true)` if the object existed and was deleted, `Ok(false)` if
    /// already absent (`404 NotFound`).
    pub async fn delete_object(
        &self,
        res: &DiscoveredResource,
        namespace: Option<&str>,
        name: &str,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<bool, MirrorError> {
        let obj_ref = match namespace {
            Some(ns) if !ns.is_empty() => ObjectRef::namespaced(res.gvr.clone(), ns, name),
            _ => ObjectRef::cluster(res.gvr.clone(), name),
        };
        let delete_opts = DeleteOptions {
            grace_period_seconds: Some(0),
            propagation_policy: Some("Orphan".to_owned()),
            ..DeleteOptions::default()
        };

        let existed = match self.client.delete(&self.ctx, &obj_ref, &delete_opts).await {
            Ok(_) => true,
            Err(err) if err.is_not_found() => return Ok(false),
            Err(err) => {
                return Err(MirrorError::target_api(&format!("DELETE {obj_ref:?}"), err));
            }
        };

        // If the object had finalizers, DELETE only set deletionTimestamp.
        // Strip finalizers and confirm complete removal.
        for _round in 0..MAX_DELETE_ROUNDS {
            let Some(remaining) = self.get_json_optional(&obj_ref).await? else {
                metrics.deletes_total.inc();
                return Ok(existed);
            };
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
                let cleared = prepare_clear_finalizers(&remaining, res, false)?;
                let encoded = encode_json_body(&cleared)?;
                match self
                    .client
                    .update(&self.ctx, &obj_ref, encoded, &UpdateOptions::default())
                    .await
                {
                    Ok(_) => {}
                    Err(err) if err.is_not_found() => {
                        metrics.deletes_total.inc();
                        return Ok(existed);
                    }
                    Err(err) if err.is_conflict() => continue,
                    Err(err) => {
                        return Err(MirrorError::target_api(
                            &format!("strip metadata.finalizers on {obj_ref:?}"),
                            err,
                        ));
                    }
                }
            }

            if has_spec_fin {
                let Some(latest) = self.get_json_optional(&obj_ref).await? else {
                    metrics.deletes_total.inc();
                    return Ok(existed);
                };
                let cleared = prepare_clear_finalizers(&latest, res, true)?;
                let encoded = encode_json_body(&cleared)?;
                let finalize_sub = Subresource::Custom("finalize".to_owned());
                match self
                    .client
                    .update_subresource(
                        &self.ctx,
                        &obj_ref,
                        &finalize_sub,
                        encoded,
                        &UpdateOptions::default(),
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(err) if err.is_not_found() => {
                        metrics.deletes_total.inc();
                        return Ok(existed);
                    }
                    Err(err) if err.is_conflict() => continue,
                    Err(err) => {
                        return Err(MirrorError::target_api(
                            &format!("finalize {obj_ref:?}"),
                            err,
                        ));
                    }
                }
            }

            if !has_meta_fin && !has_spec_fin {
                match self.client.delete(&self.ctx, &obj_ref, &delete_opts).await {
                    Ok(_) => {}
                    Err(err) if err.is_not_found() => {
                        metrics.deletes_total.inc();
                        return Ok(existed);
                    }
                    Err(err) => {
                        return Err(MirrorError::target_api(
                            &format!("re-DELETE {obj_ref:?}"),
                            err,
                        ));
                    }
                }
            }
        }

        if self.get_json_optional(&obj_ref).await?.is_none() {
            metrics.deletes_total.inc();
            return Ok(existed);
        }

        Err(MirrorError::codec(format!(
            "target object {obj_ref:?} remained present after {MAX_DELETE_ROUNDS} finalizer-strip rounds"
        )))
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
