//! Target RustKube API server replay client (`TargetClient`).
//!
//! Handles idempotent create/update (with `409 AlreadyExists` and `409 Conflict`
//! RV-refresh retries), `/status` subresource replay, finalizer-stripping
//! deletion (preventing stuck terminating zombies), CRD `Established=True`
//! readiness polling, and target discovery/list reads for orphan pruning and
//! verification.

use core::future::Future;
use core::net::IpAddr;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use rk_api_meta::Preconditions;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody,
    GroupVersionResource, ListOptions, NamespaceScope, ObjectRef, RequestContext, Subresource,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
use rk_informer::BackoffConfig;
use serde_json::Value;

use crate::discovery::{
    DiscoveredResource, DiscoveryFilter, crd_gvr, crd_served_resources, is_event_alias_gvr,
    is_non_storing_gvr, namespace_gvr,
};
use crate::engine::DEFAULT_LIST_PAGE_LIMIT;
use crate::error::{MirrorError, MirrorErrorKind};
use crate::gate::{SourceRecheck, TargetGate};
use crate::metrics::MirrorMetrics;
use crate::normalize::{
    ensure_type_meta, extract_identity, main_body_equal, object_uid, prepare_clear_finalizers,
    prepare_for_create, prepare_for_update, prepare_status_update, source_uid_annotation,
    status_equal,
};
use crate::pager::{ListEndpoint, Pager};
use crate::source::{
    DEFAULT_MAX_LIST_PAGES, DEFAULT_MAX_OBJECTS_PER_GVR, ListPage, ListedCollection,
};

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
    /// `Some(reason)` when the object was written as far as the target
    /// allows but is NOT fully mirrored yet (R16 P1-6: a Pod whose
    /// ephemeral containers await a target that serves
    /// `pods/ephemeralcontainers`). The engine records the object pending.
    pub pending: Option<String>,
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
    /// Exactly this target object as the provenance check OBSERVED it (R16
    /// P0-1): no second `GET`; every write carries its `resourceVersion`
    /// (conflict retries are pinned to its `uid`) and every delete its
    /// `uid`, so nothing lands on another incarnation.
    Observed(&'a Value),
}

/// Which target incarnation a confirmed-removal delete may touch.
///
/// There is deliberately no "by source uid" or "whatever is there" pin
/// (R16 P0-1): deciding WHICH target incarnation belongs to a deleted
/// source object is a provenance decision the engine makes against the
/// current source; the delete itself is always bound to the target object
/// that decision observed.
#[derive(Copy, Clone, Debug)]
pub enum DeletePin<'a> {
    /// Only the target object with exactly this `metadata.uid`, whatever its
    /// provenance. For deletes that do NOT depend on which source object the
    /// target mirrors (draining every instance of a CRD under teardown).
    TargetUid(&'a str),
    /// Exactly the target object a provenance decision OBSERVED (R18 P0-1):
    /// same `uid` AND same source-uid annotation ([`Witness`]); every
    /// `DELETE` and finalizer strip additionally carries the latest
    /// `resourceVersion` read under that check, so an in-place adoption for
    /// another source object between the check and the write is a `409`,
    /// never a delete.
    Observed(&'a Value),
}

/// # The retry rule (R18 P0-1)
///
/// A write or delete is DECIDED against one observed target object: the
/// provenance rule read its `uid` and its source-uid annotation. A conflict
/// (`409`) only says "the object changed"; the retry may go on only when
/// the change left that decision intact, i.e. when the re-read object has
/// the same `uid` AND the same source-uid annotation. A different `uid` is
/// a replacement; the same `uid` with another annotation is an in-place
/// adoption for a different source object (a concurrent writer, another
/// mirror, the relist of a same-name source replacement) — in both cases
/// the caller's decision is void, nothing is written and
/// [`MirrorErrorKind::TargetChanged`](crate::MirrorErrorKind::TargetChanged)
/// sends the engine back to its provenance rule.
///
/// EVERY retry loop of this client re-reads through [`Witness::compare`]
/// (`update_existing_loop`, `update_status_loop`,
/// `sync_ephemeral_containers`, `mark_terminating`, `delete_confirmed` and
/// its finalizer-strip rounds); there is no other "is this still my object"
/// test in this file.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Witness {
    uid: String,
    source_uid: Option<String>,
}

/// What a re-read found, relative to a [`Witness`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Seen {
    /// Same `uid`, same provenance: the decision still holds.
    Same,
    /// No object under the key any more.
    Gone,
    /// Another `uid` holds the key.
    Replaced,
    /// Same `uid`, but its source-uid annotation changed.
    Adopted,
}

impl Witness {
    fn of(obj: &Value) -> Self {
        Self {
            uid: object_uid(obj).to_owned(),
            source_uid: source_uid_annotation(obj).map(str::to_owned),
        }
    }

    fn compare(&self, seen: Option<&Value>) -> Seen {
        match seen {
            None => Seen::Gone,
            Some(obj) if object_uid(obj) != self.uid => Seen::Replaced,
            Some(obj) if source_uid_annotation(obj) != self.source_uid.as_deref() => Seen::Adopted,
            Some(_) => Seen::Same,
        }
    }

    #[cold]
    #[inline(never)]
    fn changed(
        &self,
        what: &str,
        obj_ref: &ObjectRef,
        seen: Option<&Value>,
        why: &dyn core::fmt::Display,
    ) -> MirrorError {
        let now = match seen {
            None => "vanished".to_owned(),
            Some(obj) if object_uid(obj) != self.uid => {
                format!("was replaced by uid {:?}", object_uid(obj))
            }
            Some(obj) => format!(
                "was adopted in place and now mirrors source uid {:?}",
                source_uid_annotation(obj)
            ),
        };
        MirrorError::target_changed(format!(
            "{what} {obj_ref:?} aborted: the target object it was decided against (uid {:?}, mirroring source uid {:?}) {now} during conflict retry: {why}",
            self.uid, self.source_uid
        ))
    }
}

/// Target RustKube API server client used by the shadow mirror for replays and
/// read-only reconciliation/verification checks.
#[derive(Clone, Debug)]
pub struct TargetClient {
    /// The ONLY path to the target API: reads pass through, every mutation
    /// is checked against the exclusion filter first (R16 P0-2).
    gate: TargetGate,
    /// Configured initial page size for paginated reads including the owner
    /// cascade guard (R19 F14).
    list_page_limit: i64,
    /// Maximum objects inspected per collection in paginated target scans
    /// including the owner cascade guard (R20 P1-16).
    max_objects_per_gvr: usize,
    /// `true` ONLY when the operator explicitly attested exclusive passive
    /// target isolation (no active GC / no concurrent external target mutators;
    /// default `false` = fail-closed, R19 F2 / F7).
    exclusive_passive_target: bool,
    /// Live source re-check a `POST` of this handle runs under the dispatch
    /// fence right before dispatch (R27 P1-1 / P1-2) — set per replay by the
    /// engine ([`Self::with_source_recheck`]), so a replacement re-`CREATE`
    /// after a successful `DELETE` / finalizer strip, or a provenance-retry
    /// `CREATE`, never resurrects a source object that finalized meanwhile.
    source_recheck: Option<Arc<dyn SourceRecheck>>,
    /// `true`: [`Self::source_recheck`] guards EVERY `POST` (a replay's first
    /// create too); `false`: only the re-`CREATE` of
    /// [`Self::replace_incarnation`], which always re-checks (R27 P1-1).
    recheck_every_post: bool,
}

impl TargetClient {
    /// Constructs a [`TargetClient`] from a [`RemoteClientConfig`] (forcing JSON).
    pub fn from_config(mut config: RemoteClientConfig) -> Result<Self, MirrorError> {
        config.wire_format = WirePreference::JsonOnly;
        let client = RemoteClient::from_config(config)
            .map_err(|e| MirrorError::config(format!("target client config: {e}")))?;
        Ok(Self {
            gate: TargetGate::new(
                client,
                RequestContext::default().with_user_agent("rk-shadow-mirror/0.0.1"),
            ),
            list_page_limit: DEFAULT_LIST_PAGE_LIMIT,
            max_objects_per_gvr: DEFAULT_MAX_OBJECTS_PER_GVR,
            exclusive_passive_target: false,
            source_recheck: None,
            recheck_every_post: false,
        })
    }

    /// A handle of this client (sharing its gate, filter and fence) whose
    /// replacement re-`CREATE`s — and, with `every_post`, every other `POST`
    /// too — first run `recheck` under the dispatch fence (R27 P1-1 / P1-2);
    /// a failed re-check is
    /// [`MirrorErrorKind::SourceChanged`](crate::MirrorErrorKind::SourceChanged)
    /// and nothing is sent.
    pub(crate) fn with_source_recheck(
        &self,
        recheck: Arc<dyn SourceRecheck>,
        every_post: bool,
    ) -> Self {
        let mut handle = self.clone();
        handle.source_recheck = Some(recheck);
        handle.recheck_every_post = every_post;
        handle
    }

    /// Installs the GVR filter every target mutation is checked against
    /// (R16 P0-2): from then on this client refuses — before sending
    /// anything — any `POST`, `PUT`, subresource `PUT` or `DELETE` whose GVR
    /// `filter` excludes, and any CRD / Namespace delete that would take
    /// objects of an excluded collection with it
    /// ([`Self::guard_delete`]). [`MirrorEngine`](crate::MirrorEngine)
    /// installs its configured filter on construction.
    #[must_use]
    pub fn with_write_filter(mut self, filter: DiscoveryFilter) -> Self {
        self.gate.set_filter(filter);
        self
    }

    /// Configures the initial page size for target-side paginated reads
    /// (including the owner cascade guard, R19 F14).
    #[must_use]
    pub fn with_list_page_limit(mut self, limit: i64) -> Self {
        self.list_page_limit = limit.max(0);
        self
    }

    /// Configures the maximum objects inspected per collection during
    /// target-side owner cascade guard scans (R20 P1-16).
    #[must_use]
    pub fn with_max_objects_per_gvr(mut self, max_objects: usize) -> Self {
        self.max_objects_per_gvr = max_objects.max(1);
        self
    }

    /// Configures whether the operator explicitly attested exclusive passive
    /// target isolation (no active GC / no concurrent external mutators,
    /// R19 F7).
    #[must_use]
    pub fn with_exclusive_passive_target(mut self, isolated: bool) -> Self {
        self.exclusive_passive_target = isolated;
        self
    }

    /// Replaces the installed write filter after live discovery resolution
    /// (R19 F4), updating all shared clones of this engine's target client
    /// atomically (R20 P0-5).
    pub(crate) async fn replace_write_filter(&mut self, filter: DiscoveryFilter) {
        self.gate.update_filter(filter).await;
    }

    /// Updates the installed write filter in place across shared clones
    /// (R20 P0-5), serialized against in-flight destructive dispatches by the
    /// gate's async fence (R24 P0-4).
    pub(crate) async fn update_write_filter(&self, filter: DiscoveryFilter) {
        self.gate.update_filter(filter).await;
    }

    /// Edits the CURRENT installed write filter and advances the global
    /// protection epoch as ONE fenced publication (R25 P0-3): used for every
    /// conservative invalidation so no path ever splits the epoch bump and
    /// the filter change across two write-lock acquisitions.
    pub(crate) async fn modify_write_filter(&self, edit: impl FnOnce(&mut DiscoveryFilter)) {
        self.gate.modify_filter(edit).await;
    }

    /// Advances the global protection/filter epoch across all shared clones
    /// (R23 P0-4), fenced like [`Self::update_write_filter`] (R24 P0-4).
    pub(crate) async fn bump_protection_epoch(&self) {
        self.gate.bump_epoch().await;
    }

    /// Returns a snapshot of the currently active write filter, if installed.
    pub(crate) fn active_write_filter(&self) -> Option<DiscoveryFilter> {
        self.gate.filter()
    }

    /// The current global protection/filter epoch (white-box tests count
    /// fenced publications with it, R27 P0-4).
    #[cfg(test)]
    pub(crate) fn protection_epoch(&self) -> u64 {
        self.gate.filter_snapshot().1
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
        self.gate.server_url()
    }

    /// Discovers served GVRs on the target API server (read-only).
    pub async fn discover_served_gvrs(
        &self,
        filter: &DiscoveryFilter,
    ) -> Result<BTreeSet<GroupVersionResource>, MirrorError> {
        let mut out = BTreeSet::new();
        let batch = crate::discovery::fetch::Client::Target(self.clone())
            .load(None)
            .await?;
        for (group, version, result) in batch.docs {
            if let Ok(doc) = result {
                collect_served_gvrs(&group, &version, &doc, filter, &mut out);
            }
        }
        Ok(out)
    }

    pub(crate) async fn aggregated_root(
        &self,
        path: &str,
    ) -> Result<rk_client_remote::ConditionalResponse, MirrorError> {
        self.gate
            .aggregated_root(path)
            .await
            .map_err(|e| MirrorError::target_api(&format!("GET {path}"), e))
    }

    /// Fetches a JSON discovery document from the target API server.
    pub async fn get_discovery_json(&self, path: &str) -> Result<Value, MirrorError> {
        let (_fmt, bytes) = self
            .gate
            .get_path(path)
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
            .gate
            .list(&col, opts)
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
        match self.gate.get(target).await {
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
        let mut pending = None;

        let (mut outcome, current) = match pin {
            ApplyPin::Unpinned { prefer_update } => {
                let existing = if prefer_update || Self::looks_up_first(res) {
                    self.get_json_optional(&obj_ref).await?
                } else {
                    None
                };
                match existing {
                    Some(existing) => {
                        Box::pin(self.reconcile_existing(
                            res,
                            &obj_ref,
                            desired,
                            existing,
                            metrics,
                            &mut pending,
                        ))
                        .await?
                    }
                    None => {
                        Box::pin(self.create_or_update(
                            res,
                            &obj_ref,
                            desired,
                            metrics,
                            &mut pending,
                        ))
                        .await?
                    }
                }
            }
            ApplyPin::Absent => match self
                .create_staged(res, &obj_ref, desired, metrics, &mut pending, true)
                .await?
            {
                Ok(StagedCreate::Created(created)) => (ApplyOutcome::Created, created),
                Ok(StagedCreate::Replaced(replaced)) => (ApplyOutcome::Replaced, replaced),
                Err(err) => {
                    return Err(MirrorError::target_changed(format!(
                        "CREATE {obj_ref:?}: a target incarnation appeared after the provenance check: {err}"
                    )));
                }
            },
            ApplyPin::TargetUid(expected) => match self.get_json_optional(&obj_ref).await? {
                Some(existing) if !expected.is_empty() && object_uid(&existing) == expected => {
                    Box::pin(self.reconcile_existing(
                        res,
                        &obj_ref,
                        desired,
                        existing,
                        metrics,
                        &mut pending,
                    ))
                    .await?
                }
                other => {
                    let seen = other.as_ref().map_or("<absent>", object_uid).to_owned();
                    return Err(MirrorError::target_changed(format!(
                        "{obj_ref:?}: target incarnation changed from verified uid {expected:?} to {seen:?}"
                    )));
                }
            },
            ApplyPin::Observed(existing) => {
                Box::pin(self.reconcile_existing(
                    res,
                    &obj_ref,
                    desired,
                    existing.clone(),
                    metrics,
                    &mut pending,
                ))
                .await?
            }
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
            pending,
        })
    }

    /// `true` for collections whose create cannot be trusted to answer
    /// `409 AlreadyExists` for an existing name, so a replay must `GET`
    /// first (R16 P1-3): a Service create validates its ClusterIP / NodePort
    /// allocation BEFORE the name lookup, so re-creating an existing Service
    /// with its own address answers `422` ("already allocated"), never
    /// `409`.
    #[must_use]
    pub fn looks_up_first(res: &DiscoveredResource) -> bool {
        is_core_service(res)
    }

    async fn create_or_update(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        metrics: &Arc<MirrorMetrics>,
        pending: &mut Option<String>,
    ) -> Result<(ApplyOutcome, Value), MirrorError> {
        match self
            .create_staged(res, obj_ref, desired, metrics, pending, true)
            .await?
        {
            Ok(StagedCreate::Created(created)) => Ok((ApplyOutcome::Created, created)),
            Ok(StagedCreate::Replaced(replaced)) => Ok((ApplyOutcome::Replaced, replaced)),
            Err(err) => {
                let existing = self.get_json_optional(obj_ref).await?.ok_or_else(|| {
                    MirrorError::target_api(
                        &format!("GET after 409 AlreadyExists for {obj_ref:?}"),
                        err,
                    )
                })?;
                self.reconcile_existing(res, obj_ref, desired, existing, metrics, pending)
                    .await
            }
        }
    }

    /// Two-stage create (R16 P1-6, R19 F12): stage 1 `POST`s the object — a
    /// Pod WITHOUT `spec.ephemeralContainers`, which every Pod create rejects —
    /// and stage 2 adds a Pod's ephemeral containers through
    /// `pods/ephemeralcontainers` ([`Self::sync_ephemeral_containers`]).
    ///
    /// If another writer appends a conflicting or extra ephemeral container
    /// between stage 1 and stage 2 (R19 F12), stage 2 detects it on EVERY
    /// observation (including after `409`) and routes it to replacement (when
    /// allowed and the target serves `/ephemeralcontainers`) or hold.
    /// `Ok(Err(e))` carries a `409 AlreadyExists` of stage 1.
    async fn create_staged(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        metrics: &Arc<MirrorMetrics>,
        pending: &mut Option<String>,
        allow_conflict_replace: bool,
    ) -> Result<Result<StagedCreate, ClientError>, MirrorError> {
        let created = match self.create_raw(res, obj_ref, desired, metrics).await? {
            Ok(created) => created,
            Err(err) => return Ok(Err(err)),
        };
        if is_core_pod(res) && has_ephemeral_containers(desired) {
            match self
                .sync_ephemeral_containers(res, obj_ref, desired, created, metrics, pending)
                .await?
            {
                EphemeralSync::Synced(staged) => return Ok(Ok(StagedCreate::Created(staged))),
                EphemeralSync::Conflict { current, container } => {
                    if !allow_conflict_replace {
                        return Err(MirrorError::target_changed(format!(
                            "UPDATE {obj_ref:?}/ephemeralcontainers observed a conflicting ephemeral container {container:?} after replacement"
                        )));
                    }
                    let (_outcome, replaced) = Box::pin(self.resolve_ephemeral_conflict(
                        res, obj_ref, desired, &current, &container, None, metrics, pending,
                    ))
                    .await?;
                    return Ok(Ok(StagedCreate::Replaced(replaced)));
                }
            }
        }
        Ok(Ok(StagedCreate::Created(created)))
    }

    /// Routes a conflicting or extra ephemeral container on target Pod
    /// `current` to either two-stage replacement (when the target can re-add
    /// every desired ephemeral container) or hold (`ephemeral_container_conflict`,
    /// R18 P1-12, R19 F12).
    #[allow(clippy::too_many_arguments)]
    async fn resolve_ephemeral_conflict(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        current: &Value,
        container: &str,
        cause: Option<&MirrorError>,
        metrics: &Arc<MirrorMetrics>,
        pending: &mut Option<String>,
    ) -> Result<(ApplyOutcome, Value), MirrorError> {
        let ephemeral = has_ephemeral_containers(desired);
        if ephemeral && (pending.is_some() || !self.serves_ephemeral_containers().await) {
            return Err(ephemeral_container_conflict(obj_ref, container, cause));
        }
        Box::pin(self.replace_incarnation(res, obj_ref, desired, current, metrics, pending)).await
    }

    /// Stage 2 of the Pod replay (R16 P1-6, R19 F12): adds every ephemeral
    /// container `desired` carries and the target Pod `current` lacks through
    /// the upstream `PUT .../pods/<name>/ephemeralcontainers` subresource (the
    /// only way to add one; the list is append-only upstream, so the payload
    /// is the target's own containers plus the missing ones, on the target
    /// Pod's observed `resourceVersion`).
    ///
    /// On EVERY observation — initial, after `409` conflict refresh, after
    /// `404`/`405` re-observation, and on the decoded `PUT` response — checks
    /// [`conflicting_ephemeral_container`] so a wrong-image or extra entry
    /// appended concurrently can NEVER be accepted as converged (R19 F12).
    async fn sync_ephemeral_containers(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        mut current: Value,
        metrics: &Arc<MirrorMetrics>,
        pending: &mut Option<String>,
    ) -> Result<EphemeralSync, MirrorError> {
        let witness = Witness::of(&current);
        let baseline = current.clone();
        let was_deleting = is_deleting(&baseline);
        for _attempt in 0..MAX_CONFLICT_RETRIES {
            if let Some(container) = conflicting_ephemeral_container(desired, &current) {
                return Ok(EphemeralSync::Conflict { current, container });
            }
            let missing = missing_ephemeral_containers(desired, &current);
            if missing.is_empty() {
                return Ok(EphemeralSync::Synced(current));
            }
            let mut body = current.clone();
            ensure_type_meta(&mut body, res);
            let mut all = ephemeral_containers(&current).to_vec();
            all.extend(missing.iter().cloned());
            if let Some(spec) = body.get_mut("spec").and_then(Value::as_object_mut) {
                spec.insert("ephemeralContainers".to_owned(), Value::Array(all));
            }
            let terminating_update = is_deleting(&current);
            let guard_epoch = if terminating_update {
                Some(Box::pin(self.guard_delete_with_epoch(obj_ref, &current)).await?)
            } else {
                None
            };
            let encoded = encode_json_body(&body)?;
            match self
                .gate
                .update_subresource_with_epoch(
                    obj_ref,
                    &Subresource::EphemeralContainers,
                    encoded,
                    guard_epoch,
                )
                .await?
            {
                Ok(raw) => {
                    metrics.updates_total.inc();
                    let updated: Value =
                        serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                            MirrorError::codec(format!(
                                "decode target UPDATE {obj_ref:?}/ephemeralcontainers: {e}"
                            ))
                        })?;
                    if is_deleting(&updated) != was_deleting
                        || !main_body_equal_ignoring_ephemeral_containers(&baseline, &updated, res)
                    {
                        return Err(MirrorError::target_changed(format!(
                            "UPDATE {obj_ref:?}/ephemeralcontainers observed main-body or lifecycle drift outside ephemeralContainers"
                        )));
                    }
                    // R24 P1-4: a terminating Pod is ALWAYS re-observed
                    // (`GET`) BEFORE any conflict classification: the `PUT`
                    // may have finalized / deleted it, and a `Conflict`
                    // derived from the response alone would route to the
                    // replacement path, observe the Pod absent and `CREATE`.
                    // A vanished or replaced incarnation is `TargetChanged`;
                    // conflicts are classified on the re-observed live Pod.
                    let observed = if terminating_update
                        || (is_deleting(&updated) && meta_finalizers(&updated).is_empty())
                    {
                        self.reobserve_terminating_ephemeral(
                            res,
                            obj_ref,
                            &witness,
                            &baseline,
                            was_deleting,
                        )
                        .await?
                    } else {
                        updated
                    };
                    return Ok(classify_observed_ephemeral(
                        desired, observed, obj_ref, pending,
                    ));
                }
                Err(err) if err.is_conflict() => {
                    current = self.reobserve(obj_ref, &witness, "UPDATE", &err).await?;
                    // R20 P1-15: if any field outside `ephemeralContainers`
                    // (e.g. labels) or lifecycle drifted across the 409 refresh,
                    // restart whole-object reconciliation instead of settling
                    // with observed main-body drift.
                    if is_deleting(&current) != was_deleting
                        || !main_body_equal_ignoring_ephemeral_containers(&baseline, &current, res)
                    {
                        return Err(MirrorError::target_changed(format!(
                            "UPDATE {obj_ref:?}/ephemeralcontainers aborted: main body or lifecycle drifted during conflict retry"
                        )));
                    }
                }
                Err(err) if err.is_not_found() || err.is_method_not_allowed() => {
                    // `404` is ambiguous: the Pod vanished, or the
                    // subresource is not served.
                    current = self.reobserve(obj_ref, &witness, "UPDATE", &err).await?;
                    if is_deleting(&current) != was_deleting
                        || !main_body_equal_ignoring_ephemeral_containers(&baseline, &current, res)
                    {
                        return Err(MirrorError::target_changed(format!(
                            "UPDATE {obj_ref:?}/ephemeralcontainers aborted: main body or lifecycle drifted during 404/405 re-observation"
                        )));
                    }
                    if let Some(container) = conflicting_ephemeral_container(desired, &current) {
                        return Ok(EphemeralSync::Conflict { current, container });
                    }
                    *pending = Some(ephemeral_containers_pending(obj_ref, &missing, &err));
                    return Ok(EphemeralSync::Synced(current));
                }
                Err(err) => {
                    return Err(MirrorError::target_api(
                        &format!("UPDATE {obj_ref:?}/ephemeralcontainers"),
                        err,
                    ));
                }
            }
        }
        Err(MirrorError::contended(format!(
            "exceeded {MAX_CONFLICT_RETRIES} conflict retries updating {obj_ref:?}/ephemeralcontainers"
        )))
    }

    async fn reobserve_terminating_ephemeral(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        witness: &Witness,
        baseline: &Value,
        was_deleting: bool,
    ) -> Result<Value, MirrorError> {
        let Some(cur) = self.get_json_optional(obj_ref).await? else {
            return Err(MirrorError::target_changed(format!(
                "UPDATE {obj_ref:?}/ephemeralcontainers: finalizing PUT removed observed target incarnation uid {:?}",
                witness.uid
            )));
        };
        if witness.compare(Some(&cur)) != Seen::Same
            || is_deleting(&cur) != was_deleting
            || !main_body_equal_ignoring_ephemeral_containers(baseline, &cur, res)
        {
            return Err(MirrorError::target_changed(format!(
                "UPDATE {obj_ref:?}/ephemeralcontainers: finalizing PUT replaced or drifted observed target incarnation uid {:?}",
                witness.uid
            )));
        }
        Ok(cur)
    }

    /// Re-reads `obj_ref` after the failed write `err` under the retry rule
    /// ([`Witness`]): the refreshed object when it is still the witnessed
    /// one, [`MirrorErrorKind::TargetChanged`](crate::MirrorErrorKind::TargetChanged)
    /// when it vanished, was replaced or was adopted in place.
    async fn reobserve(
        &self,
        obj_ref: &ObjectRef,
        witness: &Witness,
        what: &str,
        err: &ClientError,
    ) -> Result<Value, MirrorError> {
        let refreshed = self.get_json_optional(obj_ref).await?;
        match witness.compare(refreshed.as_ref()) {
            Seen::Same => refreshed.ok_or_else(|| witness.changed(what, obj_ref, None, err)),
            Seen::Gone | Seen::Replaced | Seen::Adopted => {
                Err(witness.changed(what, obj_ref, refreshed.as_ref(), err))
            }
        }
    }

    /// `true` when target discovery lists `pods/ephemeralcontainers`.
    async fn serves_ephemeral_containers(&self) -> bool {
        let Ok(doc) = self.get_discovery_json("/api/v1").await else {
            return false;
        };
        doc.get("resources")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|r| {
                    r.get("name").and_then(Value::as_str) == Some("pods/ephemeralcontainers")
                })
            })
    }

    /// `POST`s `desired`; `Ok(Err(e))` carries a `409 AlreadyExists`.
    async fn create_raw(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        desired: &Value,
        metrics: &Arc<MirrorMetrics>,
    ) -> Result<Result<Value, ClientError>, MirrorError> {
        let mut create_body = prepare_for_create(desired, res)?;
        if is_core_pod(res) {
            // R16 P1-6: never part of a Pod create (stage 2 adds them).
            if let Some(spec) = create_body.get_mut("spec").and_then(Value::as_object_mut) {
                let _eph = spec.remove("ephemeralContainers");
            }
        }
        let encoded = encode_json_body(&create_body)?;
        let scope = match obj_ref.namespace.as_deref() {
            Some(ns) if !ns.is_empty() => NamespaceScope::Namespaced(ns.to_owned()),
            _ => NamespaceScope::Cluster,
        };
        let col = CollectionRef::new(res.gvr.clone(), scope);
        // R27 P1-1 / P1-2: the source re-check (when this replay installed
        // one for this `POST`) runs under the dispatch fence, after any filter
        // publication queued ahead of this `POST` and immediately before its
        // dispatch — always for the replacement re-`CREATE` of
        // `replace_incarnation`.
        let recheck = self
            .source_recheck
            .as_deref()
            .filter(|_| self.recheck_every_post);
        match self
            .gate
            .create_rechecked(&col, encoded, &CreateOptions::default(), recheck)
            .await?
        {
            Ok(raw) => {
                metrics.creates_total.inc();
                let created: Value = serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                    MirrorError::codec(format!("decode target CREATE {obj_ref:?}: {e}"))
                })?;
                Ok(Ok(created))
            }
            Err(err) if err.is_already_exists() => Ok(Err(err)),
            Err(err) => Err(rejected_write(res, obj_ref, "CREATE", err)),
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
        pending: &mut Option<String>,
    ) -> Result<(ApplyOutcome, Value), MirrorError> {
        let ephemeral = is_core_pod(res) && has_ephemeral_containers(desired);
        if needs_replacement(desired, &existing) {
            if res.is_crd() {
                // R3 P1-3: a CRD incarnation is never replaced here (that
                // would bypass instance draining); the engine routes it
                // through its pinned CRD teardown first.
                return Err(crd_replacement_required(obj_ref, &existing));
            }
            // R9 P1-4 / R16 P1-6: a Pod carrying ephemeral containers is
            // only re-creatable in two stages; on a target that does not
            // serve `pods/ephemeralcontainers` the stale Pod is preserved
            // (deleting it could never converge) and reported pending.
            if ephemeral && !self.serves_ephemeral_containers().await {
                return Err(ephemeral_pod_not_recreatable(obj_ref, None));
            }
            return Box::pin(
                self.replace_incarnation(res, obj_ref, desired, &existing, metrics, pending),
            )
            .await;
        }
        let legacy = source_uid_annotation(&existing).is_none();
        // R16 P1-6: stage 2 first — the main `PUT` below rejects any change
        // of `spec.ephemeralContainers`. While the target cannot take them
        // (`pending`), everything ELSE is still reconciled against the
        // target's own ephemeral containers.
        // R18 P1-12 / R19 F12: check conflicting or extra ephemeral containers
        // upfront AND on every stage-2 observation.
        if is_core_pod(res) {
            if let Some(container) = conflicting_ephemeral_container(desired, &existing) {
                return Box::pin(self.resolve_ephemeral_conflict(
                    res, obj_ref, desired, &existing, &container, None, metrics, pending,
                ))
                .await;
            }
        }
        let mut adjusted = None;
        let existing = if ephemeral {
            match self
                .sync_ephemeral_containers(res, obj_ref, desired, existing, metrics, pending)
                .await?
            {
                EphemeralSync::Synced(staged) => {
                    if pending.is_some() {
                        adjusted = Some(with_ephemeral_containers_of(desired, &staged));
                    }
                    staged
                }
                EphemeralSync::Conflict { current, container } => {
                    return Box::pin(self.resolve_ephemeral_conflict(
                        res, obj_ref, desired, &current, &container, None, metrics, pending,
                    ))
                    .await;
                }
            }
        } else {
            existing
        };
        let desired = adjusted.as_ref().unwrap_or(desired);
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
                // R9 P1-4 / R16 P1-6: see above — never delete a Pod the
                // target cannot fully re-create.
                if ephemeral && (pending.is_some() || !self.serves_ephemeral_containers().await) {
                    return Err(ephemeral_pod_not_recreatable(obj_ref, Some(&err)));
                }
                Box::pin(
                    self.replace_incarnation(res, obj_ref, desired, &existing, metrics, pending),
                )
                .await
            }
            // R18 P1-12: the target Pod carries an ephemeral container the
            // source Pod has with other content, or does not have at all.
            // The list is append-only, so no update can converge it (the
            // `422` above): the Pod is re-created in two stages where the
            // target can take the source's ephemeral containers, and
            // otherwise held, naming the container — never a failed
            // collection.
            Err(err)
                if is_core_pod(res)
                    && err.client_error().is_some_and(ClientError::is_invalid)
                    && conflicting_ephemeral_container(desired, &existing).is_some() =>
            {
                let container =
                    conflicting_ephemeral_container(desired, &existing).unwrap_or_default();
                Box::pin(self.resolve_ephemeral_conflict(
                    res,
                    obj_ref,
                    desired,
                    &existing,
                    &container,
                    Some(&err),
                    metrics,
                    pending,
                ))
                .await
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
        pending: &mut Option<String>,
    ) -> Result<(ApplyOutcome, Value), MirrorError> {
        // R18 P0-1: only the incarnation the decision observed; an in-place
        // adoption since then is `TargetChanged`, never a delete.
        let deleted = Box::pin(self.delete_confirmed(
            res,
            obj_ref.namespace.as_deref(),
            &obj_ref.name,
            DeletePin::Observed(stale),
            metrics,
        ))
        .await?;
        // R25 P1-6: `Ok(false)` means the observed incarnation was ALREADY
        // gone (e.g. a terminating Pod finalized right after the decision's
        // last `GET`) or another incarnation now holds the name: this replay
        // did not delete it, so the decision built from the stale observation
        // is void. Never `CREATE` from it — re-decide from a fresh read.
        if !deleted {
            return Err(MirrorError::target_changed(format!(
                "target {obj_ref:?} incarnation {:?} vanished or was replaced before its replacement DELETE; re-deciding from a fresh read instead of re-creating it from a stale observation",
                object_uid(stale)
            )));
        }
        // R27 P1-1: the source may have finalized while the DELETE (and any
        // finalizer strip) ran: the re-`CREATE` ALWAYS re-verifies the source
        // incarnation under the dispatch fence (whichever pin led here, an
        // `Absent` create's `409` included).
        let mut recreate = self.clone();
        recreate.recheck_every_post = true;
        match recreate
            .create_staged(res, obj_ref, desired, metrics, pending, false)
            .await?
        {
            Ok(StagedCreate::Created(created) | StagedCreate::Replaced(created)) => {
                Ok((ApplyOutcome::Replaced, created))
            }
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
        // R2 P1-6 / R18 P0-1: every retry is pinned to the object the
        // decision observed (the retry rule, [`Witness`]).
        let witness = Witness::of(&existing);
        for _attempt in 0..MAX_CONFLICT_RETRIES {
            if main_body_equal(source_obj, &existing, res) {
                return Ok((false, existing));
            }
            let payload = prepare_for_update(source_obj, &existing, res)?;
            // R20 P0-11 / R22 P0-6: ANY PUT against an already-terminating
            // target object can finalize and delete it via
            // `ShouldDeleteDuringUpdate` (even a label-only PUT whose client
            // payload retains finalizers, because mutating admission on target
            // can strip the finalizer). Always run the cascade/isolation delete
            // guard BEFORE every such PUT (including after `409` refreshes) and
            // re-observe via `GET` afterwards.
            let terminating_update = is_deleting(&existing);
            let guard_epoch = if terminating_update {
                Some(Box::pin(self.guard_delete_with_epoch(obj_ref, &existing)).await?)
            } else {
                None
            };
            let encoded = encode_json_body(&payload)?;
            match self
                .gate
                .update_with_epoch(obj_ref, encoded, guard_epoch)
                .await?
            {
                Ok(raw) => {
                    metrics.updates_total.inc();
                    let updated: Value =
                        serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                            MirrorError::codec(format!("decode target UPDATE {obj_ref:?}: {e}"))
                        })?;
                    // R21 P1-8 / R22 P0-6: RustKube's API server returns `200`
                    // with the updated body even when `ShouldDeleteDuringUpdate`
                    // deleted the storage entry after stripping the last
                    // finalizer on a terminating object. Re-observe with `GET`
                    // before returning `Ok` so replay never records a vanished
                    // UID or reports convergence on a deleted target.
                    if terminating_update
                        || (is_deleting(&updated) && meta_finalizers(&updated).is_empty())
                    {
                        let refreshed = self.get_json_optional(obj_ref).await?;
                        match refreshed {
                            Some(cur)
                                if witness.compare(Some(&cur)) == Seen::Same
                                    && main_body_equal(source_obj, &cur, res) =>
                            {
                                return Ok((true, cur));
                            }
                            _ => {
                                return Err(MirrorError::target_changed(format!(
                                    "UPDATE {obj_ref:?}: finalizing PUT removed, replaced, or drifted observed target incarnation uid {:?}",
                                    witness.uid
                                )));
                            }
                        }
                    }
                    return Ok((true, updated));
                }
                // R16 P0-1: the observed incarnation is gone; the caller
                // re-observes instead of taking the `404` for a missing
                // Namespace.
                Err(err) if err.is_not_found() => {
                    return Err(MirrorError::target_changed(format!(
                        "UPDATE {obj_ref:?}: the observed target incarnation uid {:?} vanished: {err}",
                        witness.uid
                    )));
                }
                Err(err) if err.is_conflict() => {
                    existing = self.reobserve(obj_ref, &witness, "UPDATE", &err).await?;
                }
                Err(err) => return Err(rejected_write(res, obj_ref, "UPDATE", err)),
            }
        }
        Err(MirrorError::contended(format!(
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
        let witness = Witness::of(&current);
        // R19 F11: baseline main body & lifecycle observed right after stage 1
        // converged; any drift observed during a `/status` conflict retry
        // aborts with `TargetChanged` so whole-object reconciliation restarts.
        let baseline = current.clone();
        let was_deleting = is_deleting(&baseline);
        for _attempt in 0..MAX_CONFLICT_RETRIES {
            if status_equal(source_obj, &current, res) {
                return Ok((false, current));
            }
            let Some(payload) = prepare_status_update(source_obj, &current, res)? else {
                return Ok((false, current));
            };
            // R23 P0-1 / P0-4: ANY `/status` PUT against an already-terminating
            // target object can finalize and delete it on RustKube while still
            // returning `200 OK`. Always run `guard_delete` (capturing the
            // global protection epoch) BEFORE `PUT /status` and re-observe via
            // `GET` afterwards.
            let terminating_update = is_deleting(&current);
            let guard_epoch = if terminating_update {
                Some(Box::pin(self.guard_delete_with_epoch(obj_ref, &current)).await?)
            } else {
                None
            };
            let encoded = encode_json_body(&payload)?;
            match self
                .gate
                .update_subresource_with_epoch(obj_ref, &Subresource::Status, encoded, guard_epoch)
                .await?
            {
                Ok(raw) => {
                    metrics.status_updates_total.inc();
                    let latest: Value =
                        serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                            MirrorError::codec(format!(
                                "decode target UPDATE {obj_ref:?}/status: {e}"
                            ))
                        })?;
                    if is_deleting(&latest) != was_deleting
                        || !main_body_equal(&baseline, &latest, res)
                    {
                        return Err(MirrorError::target_changed(format!(
                            "UPDATE /status of {obj_ref:?}: main body or lifecycle drifted from reconciled state"
                        )));
                    }
                    // R23 P0-1: re-observe terminating objects via `GET` after
                    // `200 OK` so a server-side removal during `/status` write
                    // fails closed (`TargetChanged`) instead of reporting
                    // convergence on a vanished incarnation.
                    if terminating_update
                        || (is_deleting(&latest) && meta_finalizers(&latest).is_empty())
                    {
                        let refreshed = self.get_json_optional(obj_ref).await?;
                        let Some(cur) = refreshed else {
                            return Err(MirrorError::target_changed(format!(
                                "UPDATE /status of {obj_ref:?}: finalizing PUT /status removed observed target incarnation uid {:?}",
                                witness.uid
                            )));
                        };
                        if witness.compare(Some(&cur)) != Seen::Same
                            || is_deleting(&cur) != was_deleting
                            || !main_body_equal(&baseline, &cur, res)
                        {
                            return Err(MirrorError::target_changed(format!(
                                "UPDATE /status of {obj_ref:?}: finalizing PUT /status replaced or drifted observed target incarnation uid {:?}",
                                witness.uid
                            )));
                        }
                        if !status_equal(source_obj, &latest, res)
                            || !status_equal(source_obj, &cur, res)
                        {
                            return Err(MirrorError::blocked(format!(
                                "UPDATE /status of {obj_ref:?}: target accepted PUT /status with 200 OK but returned divergent status (requested status fields were dropped or mutated)"
                            )));
                        }
                        return Ok((true, cur));
                    }
                    // R22 P1-13: verify the successful `200 OK` `/status`
                    // response actually preserved the desired source status
                    // instead of silently dropping or mutating requested fields.
                    if !status_equal(source_obj, &latest, res) {
                        return Err(MirrorError::blocked(format!(
                            "UPDATE /status of {obj_ref:?}: target accepted PUT /status with 200 OK but returned divergent status (requested status fields were dropped or mutated)"
                        )));
                    }
                    return Ok((true, latest));
                }
                Err(err) if err.is_not_found() => {
                    return Err(MirrorError::target_changed(format!(
                        "UPDATE /status of {obj_ref:?}: the observed target incarnation uid {:?} vanished: {err}",
                        witness.uid
                    )));
                }
                Err(err) if err.is_conflict() => {
                    // R3 P1-9 / R19 F11: re-observe under witness, AND verify
                    // neither main body nor lifecycle drifted since stage 1.
                    current = self
                        .reobserve(obj_ref, &witness, "UPDATE /status of", &err)
                        .await?;
                    if is_deleting(&current) != was_deleting
                        || !main_body_equal(&baseline, &current, res)
                    {
                        return Err(MirrorError::target_changed(format!(
                            "UPDATE /status of {obj_ref:?} aborted: main body or lifecycle drifted during status conflict retry: {err}"
                        )));
                    }
                }
                Err(err) => {
                    return Err(MirrorError::target_api(
                        &format!("UPDATE {obj_ref:?}/status"),
                        err,
                    ));
                }
            }
        }
        Err(MirrorError::contended(format!(
            "exceeded {MAX_CONFLICT_RETRIES} conflict retries updating {obj_ref:?}/status"
        )))
    }

    /// Issues a normal (finalizer-preserving) target `DELETE` so the target
    /// object enters the same terminating state as a finalizer-held
    /// terminating source object (P1-8). Never strips finalizers.
    ///
    /// `observed` is the target object the replay just wrote (or found
    /// equal): the `DELETE` is bound to its `uid` AND `resourceVersion`
    /// (R18 P0-1, R19 F11). A `404`, replacement, or in-place adoption returns
    /// [`MirrorErrorKind::TargetChanged`](crate::MirrorErrorKind::TargetChanged)
    /// — never `Ok(())` — so the caller never records the lost/stale target UID
    /// as converged. The cascade rule ([`Self::guard_delete`]) is applied
    /// first: terminating an object starts every cascade a delete does.
    pub async fn mark_terminating(
        &self,
        obj_ref: &ObjectRef,
        observed: &Value,
    ) -> Result<(), MirrorError> {
        let synthetic = DiscoveredResource {
            gvr: obj_ref.gvr.clone(),
            kind: observed
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            namespaced: obj_ref.namespace.as_deref().is_some_and(|s| !s.is_empty()),
            has_status: observed.get("status").is_some(),
            has_finalize: obj_ref.gvr == namespace_gvr(),
        };
        Box::pin(self.mark_terminating_res(&synthetic, obj_ref, observed, observed)).await
    }

    /// Resource-aware variant of [`Self::mark_terminating`] (R20 P1-14,
    /// R22 P1-13): checks BOTH body/finalizer drift against `observed` and
    /// mirrored `/status` against `desired` on `409` conflict refreshes,
    /// already-deleting refreshes, AND post-delete confirmation after `200`.
    pub(crate) async fn mark_terminating_res(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        observed: &Value,
        desired: &Value,
    ) -> Result<(), MirrorError> {
        self.gate.permit("DELETE", &obj_ref.gvr, &obj_ref.name)?;
        let witness = Witness::of(observed);
        let mut current = observed.clone();
        for _attempt in 0..MAX_CONFLICT_RETRIES {
            let guard_epoch = Box::pin(self.guard_delete_with_epoch(obj_ref, &current)).await?;
            let opts = DeleteOptions {
                preconditions: Some(bound_to(&current, true)),
                ..DeleteOptions::default()
            };
            let err = match self
                .gate
                .delete_with_epoch(obj_ref, &opts, Some(guard_epoch))
                .await?
            {
                Ok(()) => {
                    // R20 P1-14 / R21 P1-9 / R22 P1-13: confirm the expected
                    // terminating incarnation still exists with matching body,
                    // finalizers, AND desired `/status` before letting the
                    // caller record its UID as converged.
                    let confirmed = self.get_json_optional(obj_ref).await?;
                    let ok = confirmed.as_ref().is_some_and(|after| {
                        witness.compare(Some(after)) == Seen::Same
                            && is_deleting(after)
                            && termination_body_equal(observed, desired, after, res)
                    });
                    if ok {
                        return Ok(());
                    }
                    return Err(MirrorError::target_changed(format!(
                        "DELETE (mark terminating) {obj_ref:?}: post-delete verification observed missing, non-terminating, or drifted target incarnation"
                    )));
                }
                Err(err) if err.is_not_found() => {
                    return Err(witness.changed("DELETE (mark terminating)", obj_ref, None, &err));
                }
                Err(err) if err.is_conflict() => err,
                Err(err) => {
                    return Err(MirrorError::target_api(
                        &format!("DELETE (mark terminating) {obj_ref:?}"),
                        err,
                    ));
                }
            };
            let refreshed = self.get_json_optional(obj_ref).await?;
            match witness.compare(refreshed.as_ref()) {
                Seen::Gone | Seen::Replaced | Seen::Adopted => {
                    return Err(witness.changed(
                        "DELETE (mark terminating)",
                        obj_ref,
                        refreshed.as_ref(),
                        &err,
                    ));
                }
                Seen::Same => match refreshed {
                    Some(obj) if !termination_body_equal(observed, desired, &obj, res) => {
                        return Err(MirrorError::target_changed(format!(
                            "DELETE (mark terminating) {obj_ref:?} aborted: main body, finalizers, or status drifted during conflict retry: {err}"
                        )));
                    }
                    Some(obj) if is_deleting(&obj) => return Ok(()),
                    Some(obj) => current = obj,
                    None => {
                        return Err(witness.changed(
                            "DELETE (mark terminating)",
                            obj_ref,
                            None,
                            &err,
                        ));
                    }
                },
            }
        }
        Err(MirrorError::contended(format!(
            "exceeded {MAX_CONFLICT_RETRIES} conflict retries marking {obj_ref:?} terminating"
        )))
    }

    /// Deletes a target object whose source counterpart is CONFIRMED gone
    /// (watch `DELETED`, `404`-rechecked orphan, or replaced incarnation),
    /// stripping target finalizers (`metadata.finalizers` and, for
    /// `Namespace`, `spec.finalizers` via `/finalize`) so it never stalls in
    /// `Terminating`.
    ///
    /// EVERY write is pinned to the exact target object selected by `pin`:
    /// with [`DeletePin::TargetUid`] the `DELETE`s carry a `uid`
    /// precondition; with [`DeletePin::Observed`] the object must also still
    /// carry the observed provenance and every `DELETE` carries the
    /// `resourceVersion` read under that check (the retry rule,
    /// [`Witness`]). The finalizer-strip `PUT`s carry `uid` plus the
    /// observed `resourceVersion` either way. If a same-name replacement
    /// with a different `uid` appears at any point, the delete/strip is
    /// aborted and the replacement is left untouched; an in-place adoption
    /// of an [`DeletePin::Observed`] object is
    /// [`MirrorErrorKind::TargetChanged`](crate::MirrorErrorKind::TargetChanged).
    ///
    /// The cascade rule ([`Self::guard_delete`]) runs before the first
    /// `DELETE`.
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
        self.gate.permit("DELETE", &obj_ref.gvr, &obj_ref.name)?;
        let Some(mut current) = self.get_json_optional(&obj_ref).await? else {
            return Ok(false);
        };
        // `Some`: provenance-sensitive (bound to uid, annotation and RV).
        let witness = match pin {
            DeletePin::TargetUid(uid) => {
                if uid != object_uid(&current) {
                    return Ok(false);
                }
                None
            }
            DeletePin::Observed(observed) => {
                let witness = Witness::of(observed);
                match witness.compare(Some(&current)) {
                    Seen::Same => Some(witness),
                    Seen::Gone | Seen::Replaced => return Ok(false),
                    Seen::Adopted => {
                        return Err(witness.changed(
                            "DELETE",
                            &obj_ref,
                            Some(&current),
                            &"its provenance changed after the decision",
                        ));
                    }
                }
            }
        };
        let pinned_uid = object_uid(&current).to_owned();

        let mut sent = false;
        let mut guard_epoch = 0_u64;
        for _attempt in 0..MAX_CONFLICT_RETRIES {
            // The cascade rule: never delete an object out from under a
            // protected one (pinned to the global protection epoch, R23 P0-4).
            guard_epoch = Box::pin(self.guard_delete_with_epoch(&obj_ref, &current)).await?;
            let opts = confirmed_delete_options(&current, witness.is_some());
            let err = match self
                .gate
                .delete_with_epoch(&obj_ref, &opts, Some(guard_epoch))
                .await?
            {
                Ok(()) => {
                    sent = true;
                    break;
                }
                Err(err) if err.is_not_found() => return Ok(false),
                Err(err) if err.is_conflict() => err,
                Err(err) => {
                    return Err(MirrorError::target_api(&format!("DELETE {obj_ref:?}"), err));
                }
            };
            // A failed precondition: uid (a replacement holds the name) or,
            // when bound to it, the resourceVersion.
            let Some(witness) = witness.as_ref() else {
                return Ok(false);
            };
            let refreshed = self.get_json_optional(&obj_ref).await?;
            match witness.compare(refreshed.as_ref()) {
                Seen::Gone | Seen::Replaced => return Ok(false),
                Seen::Adopted => {
                    return Err(witness.changed("DELETE", &obj_ref, refreshed.as_ref(), &err));
                }
                Seen::Same => match refreshed {
                    Some(obj) => current = obj,
                    None => return Ok(false),
                },
            }
        }
        if !sent {
            return Err(MirrorError::codec(format!(
                "target object {obj_ref:?} still present after {MAX_CONFLICT_RETRIES} conflict retries deleting it"
            )));
        }

        let rounds = if res.is_crd() {
            MAX_CRD_CLEANUP_ROUNDS
        } else {
            MAX_DELETE_ROUNDS
        };
        for _round in 0..rounds {
            match Box::pin(self.strip_round(
                res,
                &obj_ref,
                &pinned_uid,
                witness.as_ref(),
                guard_epoch,
            ))
            .await?
            {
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

    /// One pinned finalizer-strip / re-delete round (`witness`: see
    /// [`Self::delete_confirmed`]).
    async fn strip_round(
        &self,
        res: &DiscoveredResource,
        obj_ref: &ObjectRef,
        pinned_uid: &str,
        witness: Option<&Witness>,
        guard_epoch: u64,
    ) -> Result<StripRound, MirrorError> {
        let Some(remaining) = self.get_json_optional(obj_ref).await? else {
            return Ok(StripRound::Gone);
        };
        if object_uid(&remaining) != pinned_uid {
            return Ok(StripRound::Replaced);
        }
        if let Some(witness) = witness {
            if witness.compare(Some(&remaining)) == Seen::Adopted {
                return Err(witness.changed(
                    "finalizer strip of",
                    obj_ref,
                    Some(&remaining),
                    &"its provenance changed while it was terminating",
                ));
            }
        }
        if res.is_crd() {
            return Box::pin(self.crd_strip_round(res, obj_ref, &remaining, guard_epoch)).await;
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
                .gate
                .update_with_epoch(obj_ref, encoded, Some(guard_epoch))
                .await?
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
                .gate
                .update_subresource_with_epoch(obj_ref, &finalize_sub, encoded, Some(guard_epoch))
                .await?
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

        let opts = confirmed_delete_options(&remaining, witness.is_some());
        match self
            .gate
            .delete_with_epoch(obj_ref, &opts, Some(guard_epoch))
            .await?
        {
            Ok(()) => Ok(StripRound::Again),
            Err(err) if err.is_not_found() => Ok(StripRound::Gone),
            // Bound to the resourceVersion: the next round re-reads and
            // re-checks uid and provenance.
            Err(err) if err.is_conflict() && witness.is_some() => Ok(StripRound::Again),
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
        guard_epoch: u64,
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
        ensure_type_meta(&mut cleared, res);
        if let Some(meta) = cleared.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("finalizers".to_owned(), Value::Array(kept));
        }
        let encoded = encode_json_body(&cleared)?;
        match self
            .gate
            .update_with_epoch(obj_ref, encoded, Some(guard_epoch))
            .await?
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

    /// `true` when the installed write filter excludes `gvr`: this client
    /// refuses every mutation of it.
    #[must_use]
    pub fn write_excluded(&self, gvr: &GroupVersionResource) -> bool {
        self.gate.is_excluded(gvr)
    }

    /// # The cascade rule of the exclusion contract (R16 P0-2, R18 P0-4 / P0-5)
    ///
    /// The mirror never mutates or deletes an object of an excluded GVR —
    /// directly (the write gate) or BY CASCADE. A target `DELETE`, or the
    /// termination a `DELETE` starts, reaches other objects in exactly three
    /// ways; EVERY delete this client sends (`delete_confirmed`,
    /// `mark_terminating`, and through them prune, incarnation replacement,
    /// CRD teardown and termination replay) passes this one function first,
    /// which refuses it with
    /// [`MirrorErrorKind::ExclusionConflict`](crate::MirrorErrorKind::ExclusionConflict)
    /// — nothing drained, stripped or deleted, the object held and reported:
    ///
    /// 1. **A CRD takes every instance of its plural with it** (in all
    ///    versions: one storage; the API server's own cleanup finalizer
    ///    deletes them). A CRD whose `(group, plural)` is excluded is
    ///    therefore NEVER deleted by the mirror — whether or not it holds an
    ///    instance right now.
    /// 2. **A Namespace takes everything inside it with it.** While any
    ///    exclusion may select a namespaced stored collection
    ///    ([`DiscoveryFilter::namespaced_protection`]) the mirror NEVER
    ///    deletes a Namespace — whether or not it holds such an object right
    ///    now.
    /// 3. **An owner takes its dependents with it** — the garbage collector
    ///    deletes them (`Background` / `Foreground`, or once their owner is
    ///    gone) or rewrites their `ownerReferences` (`Orphan`). An object is
    ///    not deleted while an object of an excluded collection names it in
    ///    its owner chain, directly or through any number of intermediate
    ///    owners ([`Self::guard_protected_dependents`]).
    ///
    /// Rules 1 and 2 are decided from the exclusion rules alone, with NO
    /// look at the target's current content (R18 P0-4): "is the container
    /// empty right now" can never be made atomic with the `DELETE` from the
    /// client side — an excluded object created after the last `LIST` would
    /// be destroyed — so there is no such check to race. An operator who
    /// wants the container gone removes it on the target.
    ///
    /// Rule 3 reads the protected collections immediately before the
    /// `DELETE`. That closes every cascade onto a dependent that exists at
    /// that read; a protected dependent attached to the owner AFTER it is
    /// only safe on a target without a garbage collector (the supported
    /// passive target), because the API offers no "delete only while
    /// nothing depends on this" precondition.
    ///
    /// Without a write filter, or with only virtual / aliased exclusions
    /// (the defaults), this is a no-op without a single request.
    ///
    /// # Errors
    /// `ExclusionConflict` as described; a target API error when a protected
    /// collection or an owner cannot be read (never treated as "nothing").
    pub async fn guard_delete(
        &self,
        obj_ref: &ObjectRef,
        observed: &Value,
    ) -> Result<(), MirrorError> {
        let _epoch = Box::pin(self.guard_delete_with_epoch(obj_ref, observed)).await?;
        Ok(())
    }

    /// Runs the full cascade exclusion guard pinned to the monotonic global
    /// protection/filter epoch captured BEFORE any async discovery/list call
    /// (R23 P0-4), returning that epoch so [`TargetGate`] verifies it right
    /// before dispatching the `DELETE` or terminating `PUT`.
    async fn guard_delete_with_epoch(
        &self,
        obj_ref: &ObjectRef,
        observed: &Value,
    ) -> Result<u64, MirrorError> {
        let (filter, epoch) = self.gate.filter_snapshot();
        self.gate
            .permit_with_epoch("DELETE", &obj_ref.gvr, &obj_ref.name, Some(epoch))?;
        if let Some(filter) = filter {
            if filter.protects_stored_objects() {
                if obj_ref.gvr == crd_gvr() {
                    if let Some(excluded) = filter.crd_protected_gvr(observed) {
                        return Err(crd_exclusion_conflict(obj_ref, &excluded));
                    }
                }
                if obj_ref.gvr == namespace_gvr() {
                    if let Some(rule) = filter.namespaced_protection() {
                        return Err(namespace_exclusion_conflict(obj_ref, &rule));
                    }
                }
                let owner_ns = obj_ref.namespace.as_deref().filter(|ns| !ns.is_empty());
                let could_have_dependent =
                    owner_ns.is_none() || filter.namespaced_protection().is_some();
                if could_have_dependent {
                    let mut kinds = KindIndex::default();
                    Box::pin(
                        self.guard_protected_dependents(&filter, obj_ref, observed, &mut kinds),
                    )
                    .await?;
                    // R19 F9 / R20 P0-10: deleting or marking a CRD terminating
                    // invokes server-side CRD finalization, which deletes EVERY
                    // contained instance of that CRD independently of the
                    // mirror's owner guard. Check every contained instance
                    // before allowing the CRD DELETE to land.
                    if obj_ref.gvr == crd_gvr() {
                        Box::pin(
                            self.guard_crd_contained_instances(
                                &filter, obj_ref, observed, &mut kinds,
                            ),
                        )
                        .await?;
                    }
                    // R19 F7: standard Kubernetes DELETE cannot atomically
                    // fence a concurrent external writer attaching an
                    // ownerReference to an excluded object between the scan
                    // above and the DELETE (+ an active GC rewriting/deleting
                    // that excluded object). Hold the deletion unless the
                    // operator explicitly attested exclusive passive target
                    // isolation (`--exclusive-passive-target`).
                    if !self.exclusive_passive_target {
                        return Err(unisolated_delete_exclusion_conflict(obj_ref));
                    }
                }
            }
        }
        // R22 P0-1: enforce CRD `ExclusivePassive` isolation at the shared
        // target deletion boundary even when no explicit storage exclusions are
        // configured (protecting direct `TargetClient::mark_terminating`,
        // `delete_confirmed`, and finalizing `PUT` on a CRD against concurrent
        // child creation/adoption under `TargetIsolation::Unverified`).
        if obj_ref.gvr == crd_gvr() && !self.exclusive_passive_target {
            return Err(MirrorError::blocked(format!(
                "deleting or marking target CRD {:?} (uid {:?}) terminating is held: standard Kubernetes REST cannot atomically fence server-side CRD finalization against concurrent child creation or adoption. Pass --exclusive-passive-target ONLY when the target is an isolated passive shadow cluster with no concurrent writers",
                obj_ref.name,
                object_uid(observed),
            )));
        }
        // R23 P0-4: fail closed immediately if global protection/filter rules
        // changed while our async discovery/list scan was in flight.
        self.gate
            .verify_epoch("DELETE", &obj_ref.gvr, &obj_ref.name, epoch)?;
        Ok(epoch)
    }

    /// R19 F9 / R20 P0-10: checks the dependency consequences of removing EVERY
    /// target instance of CRD `observed` before the CRD itself is deleted or
    /// marked terminating.
    ///
    /// NEVER treats a `404` on the collection endpoint as zero stored
    /// instances: requires a successful complete streaming scan through a
    /// served version, or confirmed absence of the parent CRD itself.
    async fn guard_crd_contained_instances(
        &self,
        filter: &DiscoveryFilter,
        crd_ref: &ObjectRef,
        observed_crd: &Value,
        kinds: &mut KindIndex,
    ) -> Result<(), MirrorError> {
        let served = crd_served_resources(observed_crd);
        if served.is_empty() {
            // No served version to inspect stored instances: only safe if the
            // parent CRD itself is already confirmed absent on the target.
            if self.get_json_optional(crd_ref).await?.is_none() {
                return Ok(());
            }
            return Err(MirrorError::exclusion_conflict(format!(
                "target CRD {:?} cannot be deleted/terminated: no served version is available to inspect contained instances for protected dependents",
                crd_ref.name
            )));
        }
        for cr_res in &served {
            if filter.is_protected_for_cascade(&cr_res.gvr) {
                return Err(crd_exclusion_conflict(crd_ref, &cr_res.gvr));
            }
        }
        if served
            .first()
            .is_some_and(|r| r.namespaced && filter.namespaced_protection().is_none())
        {
            return Ok(());
        }
        let mut last_err: Option<MirrorError> = None;
        for cr_res in &served {
            let collection = CollectionRef::cluster(cr_res.gvr.clone());
            let scan = Box::pin(self.list_metadata_adaptive_foreach(&collection, |inst| {
                let cr_res = cr_res.clone();
                async move {
                    let ns = inst
                        .pointer("/metadata/namespace")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty());
                    let name = inst
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if name.is_empty() {
                        return Ok(());
                    }
                    let inst_ref = match ns {
                        Some(ns) if cr_res.namespaced => {
                            ObjectRef::namespaced(cr_res.gvr.clone(), ns, name)
                        }
                        _ => ObjectRef::cluster(cr_res.gvr.clone(), name),
                    };
                    let mut local_kinds = KindIndex::default();
                    if let Err(err) = Box::pin(self.guard_protected_dependents(
                        filter,
                        &inst_ref,
                        &inst,
                        &mut local_kinds,
                    ))
                    .await
                    {
                        return Err(MirrorError::exclusion_conflict(format!(
                            "target CRD {:?} cannot be deleted or marked terminating because server-side CRD finalization would delete contained instance {inst_ref:?}: {err}",
                            crd_ref.name
                        )));
                    }
                    Ok(())
                }
            }))
            .await;
            match scan {
                Ok(()) => return Ok(()),
                Err(MetadataScanError::Other(err))
                    if err.kind() == MirrorErrorKind::ExclusionConflict =>
                {
                    return Err(err);
                }
                Err(MetadataScanError::InitialNotFound(err)) => {
                    last_err = Some(err);
                }
                Err(MetadataScanError::Other(err)) => {
                    return Err(MirrorError::exclusion_conflict(format!(
                        "target CRD {:?} cannot be deleted/terminated: failed to inspect contained instances of {} for protected dependents: {err}",
                        crd_ref.name, cr_res.gvr
                    )));
                }
            }
        }
        // R20 P0-10: EVERY served version returned `404`. Never treat `404` as
        // zero stored instances while the parent CRD still exists!
        let _ = kinds;
        if self.get_json_optional(crd_ref).await?.is_none() {
            return Ok(());
        }
        let detail = last_err.map_or_else(
            || "no served version endpoint answered".to_owned(),
            |e| e.to_string(),
        );
        Err(MirrorError::exclusion_conflict(format!(
            "target CRD {:?} cannot be deleted/terminated: contained-instance scan could not complete through any served version while the CRD is still present ({detail})",
            crd_ref.name
        )))
    }

    /// Streaming adaptive metadata-only `LIST` with configured page limit,
    /// automatic halving down to `limit=1` on response-too-large errors,
    /// per-page processing & release (never accumulating the entire collection
    /// in memory), explicit object/page caps, and repeated `continue` token
    /// detection (R19 F14, R20 P1-16).
    ///
    /// Falls back to full JSON `LIST` only if the server answers
    /// `406 Not Acceptable` to `PartialObjectMetadataList`.
    async fn list_metadata_adaptive_foreach<F, Fut>(
        &self,
        collection: &CollectionRef,
        mut on_item: F,
    ) -> Result<(), MetadataScanError>
    where
        F: FnMut(Value) -> Fut,
        Fut: Future<Output = Result<(), MirrorError>>,
    {
        let mut page_limit = self.list_page_limit;
        let mut use_metadata = true;
        let mut token = String::new();
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();
        let mut pages = 0_usize;
        let mut total_items = 0_usize;
        let max_objects = self.max_objects_per_gvr.max(1);
        loop {
            let per_page = usize::try_from(page_limit.max(1)).unwrap_or(usize::MAX);
            let page_cap = max_objects
                .div_ceil(per_page)
                .saturating_add(2)
                .max(DEFAULT_MAX_LIST_PAGES);
            if pages >= page_cap {
                return Err(MetadataScanError::Other(MirrorError::codec(format!(
                    "LIST {collection:?} (exclusion check) exceeded page cap ({page_cap})"
                ))));
            }
            let opts = ListOptions {
                limit: page_limit.max(0),
                continue_: token.clone(),
                ..ListOptions::default()
            };
            let res = if use_metadata {
                self.gate.list_metadata(collection, &opts).await
            } else {
                self.gate.list(collection, &opts).await
            };
            let listed = match res {
                Ok(listed) => listed,
                Err(err) if use_metadata && err.status_code() == Some(406) => {
                    use_metadata = false;
                    token.clear();
                    seen_tokens.clear();
                    pages = 0;
                    total_items = 0;
                    continue;
                }
                Err(err) => {
                    let is_not_found = err.is_not_found();
                    let mirror_err = MirrorError::target_api(
                        &format!("LIST {collection:?} (exclusion check)"),
                        err,
                    );
                    if mirror_err.is_response_too_large() && page_limit != 1 {
                        page_limit = if page_limit <= 0 {
                            DEFAULT_LIST_PAGE_LIMIT
                        } else {
                            (page_limit / 2).max(1)
                        };
                        token.clear();
                        seen_tokens.clear();
                        pages = 0;
                        total_items = 0;
                        continue;
                    }
                    // R21 P0-5: ONLY an initial-page `404` (`pages == 0 &&
                    // token.is_empty()`) may fall back to an alternate served
                    // version; a continuation-page `404` is NEVER empty!
                    if is_not_found && pages == 0 && token.is_empty() {
                        return Err(MetadataScanError::InitialNotFound(mirror_err));
                    }
                    return Err(MetadataScanError::Other(mirror_err));
                }
            };
            pages = pages.saturating_add(1);
            total_items = total_items.saturating_add(listed.items.len());
            if total_items > max_objects {
                return Err(MetadataScanError::Other(MirrorError::codec(format!(
                    "LIST {collection:?} (exclusion check) exceeded max_objects cap ({max_objects})"
                ))));
            }
            let next_token = listed.metadata.continue_;
            for raw in listed.items {
                let item: Value = serde_json::from_slice(raw.body.as_slice()).map_err(|e| {
                    MetadataScanError::Other(MirrorError::codec(format!(
                        "decode target list item of {collection:?}: {e}"
                    )))
                })?;
                on_item(item).await.map_err(MetadataScanError::Other)?;
            }
            if next_token.is_empty() {
                break;
            }
            if !seen_tokens.insert(next_token.clone()) {
                return Err(MetadataScanError::Other(MirrorError::codec(format!(
                    "LIST {collection:?} (exclusion check) returned repeated continue token {next_token:?}"
                ))));
            }
            token = next_token;
        }
        Ok(())
    }

    /// Rule 3 of [`Self::guard_delete`]: refuses when an object of an
    /// excluded stored collection has `obj_ref` (by `uid`) in its owner
    /// chain. A namespaced owner can only have dependents in its own
    /// Namespace; a cluster-scoped one anywhere.
    ///
    /// Uses scoped streaming adaptive metadata-only pagination with the
    /// configured `list_page_limit` and `max_objects_per_gvr` (R19 F14,
    /// R20 P1-16, R21 P0-5). Retains ALL served versions and Event aliases for
    /// each protected storage, falls back across served versions ONLY on an
    /// initial `404`, NEVER treats a continuation-page `404` as empty, and
    /// requires one complete scan of every protected storage (failing closed
    /// with `ExclusionConflict` if no version completes).
    async fn guard_protected_dependents(
        &self,
        filter: &DiscoveryFilter,
        obj_ref: &ObjectRef,
        observed: &Value,
        kinds: &mut KindIndex,
    ) -> Result<(), MirrorError> {
        let uid = object_uid(observed);
        if uid.is_empty() {
            return Ok(());
        }
        let owner_ns = obj_ref.namespace.as_deref().filter(|ns| !ns.is_empty());
        let storages = match self.protected_collections(filter, kinds).await {
            Ok(c) => c,
            Err(err) => {
                return Err(MirrorError::exclusion_conflict(format!(
                    "target object {obj_ref:?} cannot be safely deleted: failed to discover excluded collections to check protected dependents: {err}"
                )));
            }
        };
        for storage in storages {
            let matching_endpoints: Vec<&(GroupVersionResource, bool)> = storage
                .endpoints
                .iter()
                // A cluster-scoped object cannot have a namespaced owner.
                .filter(|(_, namespaced)| owner_ns.is_none() || *namespaced)
                .collect();
            if matching_endpoints.is_empty() {
                continue;
            }
            let mut completed = false;
            let mut last_not_found: Option<MirrorError> = None;
            for (gvr, namespaced) in &matching_endpoints {
                let collection = match (owner_ns, *namespaced) {
                    (Some(ns), true) => CollectionRef::namespaced(gvr.clone(), ns),
                    (Some(_), false) => continue,
                    (None, _) => CollectionRef::cluster(gvr.clone()),
                };
                let scan = Box::pin(self.list_metadata_adaptive_foreach(&collection, |item| {
                    let gvr = gvr.clone();
                    let uid = uid.to_owned();
                    async move {
                        if owner_refs(&item).is_empty() {
                            return Ok(());
                        }
                        let mut local_kinds = KindIndex::default();
                        match Box::pin(self.owner_chain_reaches(&item, &uid, &mut local_kinds))
                            .await
                        {
                            Ok(OwnerChain::Reaches) => {
                                Err(owner_exclusion_conflict(obj_ref, &gvr, &item, None))
                            }
                            Ok(OwnerChain::Indeterminate(why)) => {
                                Err(owner_exclusion_conflict(obj_ref, &gvr, &item, Some(&why)))
                            }
                            Ok(OwnerChain::Disjoint) => Ok(()),
                            Err(err) => Err(MirrorError::exclusion_conflict(format!(
                                "target object {obj_ref:?} cannot be safely deleted: failed to verify owner chain of excluded {gvr} dependent: {err}"
                            ))),
                        }
                    }
                }))
                .await;
                match scan {
                    Ok(()) => {
                        completed = true;
                        break;
                    }
                    Err(MetadataScanError::Other(err))
                        if err.kind() == MirrorErrorKind::ExclusionConflict =>
                    {
                        return Err(err);
                    }
                    Err(MetadataScanError::InitialNotFound(err)) => {
                        last_not_found = Some(err);
                    }
                    Err(MetadataScanError::Other(err)) => {
                        return Err(MirrorError::exclusion_conflict(format!(
                            "target object {obj_ref:?} cannot be safely deleted: failed to complete scan of excluded collection {collection:?} for protected dependents: {err}"
                        )));
                    }
                }
            }
            if !completed {
                let detail = last_not_found.map_or_else(
                    || "no served version endpoint answered".to_owned(),
                    |e| e.to_string(),
                );
                let first_gvr = matching_endpoints
                    .first()
                    .map(|(g, _)| g.to_string())
                    .unwrap_or_default();
                return Err(MirrorError::exclusion_conflict(format!(
                    "target object {obj_ref:?} cannot be safely deleted: excluded storage {first_gvr} could not complete a scan through any served version ({detail})"
                )));
            }
        }
        Ok(())
    }

    /// Every listable STORED collection the target serves that the filter
    /// excludes, grouped by shared storage identity (`(group, resource)` or
    /// shared core Event storage) while retaining ALL alternate served versions
    /// and Event aliases in preference order so an initial `404` on one version
    /// falls back across alternates (R19 F6, R20 P0-7, R21 P0-5).
    async fn protected_collections(
        &self,
        filter: &DiscoveryFilter,
        kinds: &mut KindIndex,
    ) -> Result<Vec<ProtectedStorage>, MirrorError> {
        let mut by_key: BTreeMap<StorageKey, Vec<(GroupVersionResource, bool)>> = BTreeMap::new();
        for group in filter.protected_groups() {
            for version in kinds.served_versions(self, &group).await? {
                // R22 P0-5: NEVER silently skip an advertised version whose
                // discovery document returns `404`; failing closed prevents
                // yielding zero protected storages and authorizing owner
                // deletion without scanning excluded resources.
                let Some(doc) = kinds.document(self, &group, &version).await? else {
                    let gv = if group.is_empty() {
                        version.clone()
                    } else {
                        format!("{group}/{version}")
                    };
                    return Err(MirrorError::exclusion_conflict(format!(
                        "target discovery advertised {gv} for protected group {group:?}, but fetching its discovery document returned 404 Not Found; refusing to assume no protected resources exist"
                    )));
                };
                let resources = doc.get("resources").and_then(Value::as_array);
                for entry in resources.into_iter().flatten() {
                    let Some(name) = entry.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let listable = entry
                        .get("verbs")
                        .and_then(Value::as_array)
                        .is_some_and(|verbs| verbs.iter().any(|v| v.as_str() == Some("list")));
                    if name.is_empty() || name.contains('/') || !listable {
                        continue;
                    }
                    let gvr = GroupVersionResource::new(group.as_str(), version.as_str(), name);
                    if is_non_storing_gvr(&gvr) || !filter.is_protected_for_cascade(&gvr) {
                        continue;
                    }
                    let namespaced = entry.get("namespaced").and_then(Value::as_bool) == Some(true);
                    let key = if is_event_alias_gvr(&gvr) {
                        StorageKey::Events
                    } else {
                        StorageKey::Resource(gvr.group.clone(), gvr.resource.clone())
                    };
                    let endpoints = by_key.entry(key).or_default();
                    if !endpoints.iter().any(|(have, _)| have == &gvr) {
                        endpoints.push((gvr, namespaced));
                    }
                }
            }
        }
        Ok(by_key
            .into_values()
            .map(|endpoints| ProtectedStorage { endpoints })
            .collect())
    }

    /// Versions the target serves for `group` (`""`: core), preferred
    /// first; empty when the group is not served.
    async fn served_versions(&self, group: &str) -> Result<Vec<String>, MirrorError> {
        let path = if group.is_empty() {
            "/api".to_owned()
        } else {
            format!("/apis/{group}")
        };
        let doc = match self.gate.get_path(&path).await {
            Ok((_format, bytes)) => serde_json::from_slice::<Value>(&bytes)
                .map_err(|e| MirrorError::codec(format!("decode target discovery {path}: {e}")))?,
            Err(err) if err.is_not_found() => {
                // R22 P0-5: core `/api` returning `404` during an owner
                // protection check must fail closed, and a named group whose
                // `/apis/{group}` returns `404` while `/apis` advertises it
                // must also fail closed.
                if group.is_empty() {
                    return Err(MirrorError::exclusion_conflict(format!(
                        "target core discovery {path} returned 404 Not Found during owner-protection scan: {err}"
                    )));
                }
                let apis = self.get_discovery_json("/apis").await?;
                let advertised = apis
                    .get("groups")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|g| g.get("name").and_then(Value::as_str) == Some(group))
                    });
                if advertised {
                    return Err(MirrorError::exclusion_conflict(format!(
                        "target /apis advertised protected group {group:?}, but GET {path} returned 404 Not Found: {err}"
                    )));
                }
                return Ok(Vec::new());
            }
            Err(err) => return Err(MirrorError::target_api(&format!("GET {path}"), err)),
        };
        let mut versions: Vec<String> = Vec::new();
        let mut push = |v: Option<&str>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                if !versions.iter().any(|have| have == v) {
                    versions.push(v.to_owned());
                }
            }
        };
        if group.is_empty() {
            for v in doc
                .get("versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                push(v.as_str());
            }
        } else {
            push(
                doc.pointer("/preferredVersion/version")
                    .and_then(Value::as_str),
            );
            for v in doc
                .get("versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                push(v.get("version").and_then(Value::as_str));
            }
        }
        Ok(versions)
    }

    /// Follows `ownerReferences` upwards from `dependent` toward `uid`
    /// (breadth-first, each owner UID visited once).
    ///
    /// R19 F8: resolves EVERY owner reference across BOTH its referenced
    /// `apiVersion` AND all alternate served versions of `(group, kind)`
    /// (matching RustKube GC's `lookup_any_version` in `gc.rs:3558`). Fails
    /// closed ([`OwnerChain::Indeterminate`]) whenever a `(group, kind)` cannot
    /// be resolved to any served collection, a cluster-scoped dependent
    /// references a namespaced owner (cross-scope), an observed object carries
    /// an empty UID, or the chain exceeds [`MAX_OWNER_CHAIN`].
    async fn owner_chain_reaches(
        &self,
        dependent: &Value,
        uid: &str,
        kinds: &mut KindIndex,
    ) -> Result<OwnerChain, MirrorError> {
        let namespace = dependent
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        // R20 P0-9: mark a UID `resolved` ONLY after resolving the matching
        // object (so a stale-name `404` on branch 1 can NEVER suppress a valid
        // path to the same UID on branch 2), while deduplicating unresolved
        // lookups by full `(api_version, kind, name, uid)` coordinates.
        let mut resolved_uids: BTreeSet<String> = BTreeSet::new();
        let mut tried_refs: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        let mut steps = 0_usize;
        let mut frontier: Vec<Value> = owner_refs(dependent).to_vec();
        while let Some(owner_ref) = frontier.pop() {
            let field = |k: &str| owner_ref.get(k).and_then(Value::as_str).unwrap_or_default();
            let owner_uid = field("uid");
            if owner_uid == uid {
                return Ok(OwnerChain::Reaches);
            }
            if owner_uid.is_empty() || resolved_uids.contains(owner_uid) {
                continue;
            }
            let api_version = field("apiVersion");
            let kind = field("kind");
            let name = field("name");
            if api_version.is_empty() || kind.is_empty() || name.is_empty() {
                return Ok(OwnerChain::Indeterminate(format!(
                    "incomplete ownerReference (apiVersion={api_version:?} kind={kind:?} name={name:?} uid={owner_uid:?})"
                )));
            }
            let coords = (
                api_version.to_owned(),
                kind.to_owned(),
                name.to_owned(),
                owner_uid.to_owned(),
            );
            if !tried_refs.insert(coords) {
                continue;
            }
            steps = steps.saturating_add(1);
            if steps > MAX_OWNER_CHAIN || resolved_uids.len() > MAX_OWNER_CHAIN {
                return Ok(OwnerChain::Indeterminate(format!(
                    "owner chain exceeded depth limit ({MAX_OWNER_CHAIN})"
                )));
            }
            let candidates = kinds.resolve_candidates(self, api_version, kind).await?;
            if candidates.is_empty() {
                return Ok(OwnerChain::Indeterminate(format!(
                    "ownerReference {api_version}/{kind} {name:?} (uid {owner_uid:?}) could not be resolved against any served version on target"
                )));
            }
            for (gvr, namespaced) in candidates {
                if namespaced && namespace.is_empty() {
                    return Ok(OwnerChain::Indeterminate(format!(
                        "cross-scope ownerReference from cluster-scoped dependent to namespaced {gvr}/{name}"
                    )));
                }
                let owner = if namespaced {
                    ObjectRef::namespaced(gvr, namespace.as_str(), name)
                } else {
                    ObjectRef::cluster(gvr, name)
                };
                if let Some(found) = self.get_json_optional(&owner).await? {
                    let found_uid = object_uid(&found);
                    if found_uid.is_empty() {
                        return Ok(OwnerChain::Indeterminate(format!(
                            "resolved owner {owner:?} carries an empty metadata.uid"
                        )));
                    }
                    if found_uid == owner_uid {
                        resolved_uids.insert(owner_uid.to_owned());
                        frontier.extend(owner_refs(&found).iter().cloned());
                        break;
                    }
                }
            }
        }
        Ok(OwnerChain::Disjoint)
    }

    /// Probes whether the target enforces `NamespaceLifecycle` admission
    /// (rejecting creates in a nonexistent Namespace with a `404 NotFound`
    /// Status that specifically identifies the probe Namespace, R19 F13 /
    /// R20 P1-12), using a read-only `dryRun=All` `POST` into a verified-absent
    /// Namespace.
    ///
    /// Returns `Ok(true)` ONLY when the probe proves a Namespace-specific `404`
    /// naming `probe_ns` (never an unserved resource route `404`); returns
    /// `Ok(false)` (fail-closed) on a permissive target (`200`/`201`) or when
    /// no non-excluded core namespaced resource proves `NamespaceLifecycle`.
    pub(crate) async fn probe_namespace_lifecycle(
        &self,
        filter: &DiscoveryFilter,
    ) -> Result<bool, MirrorError> {
        let mut probe_ns = None;
        for candidate in [
            "rk-shadow-mirror-ns-probe-absent",
            "rk-shadow-mirror-ns-probe-absent-1",
            "rk-shadow-mirror-ns-probe-absent-2",
        ] {
            let ns_ref = ObjectRef::cluster(namespace_gvr(), candidate);
            if self.get_json_optional(&ns_ref).await?.is_none() {
                probe_ns = Some(candidate);
                break;
            }
        }
        let Some(probe_ns) = probe_ns else {
            return Ok(false);
        };
        let probes = [
            (
                GroupVersionResource::core_v1("configmaps"),
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "rk-ns-lifecycle-probe", "namespace": probe_ns},
                }),
            ),
            (
                GroupVersionResource::core_v1("serviceaccounts"),
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "ServiceAccount",
                    "metadata": {"name": "rk-ns-lifecycle-probe", "namespace": probe_ns},
                }),
            ),
            (
                GroupVersionResource::core_v1("secrets"),
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {"name": "rk-ns-lifecycle-probe", "namespace": probe_ns},
                    "type": "Opaque",
                }),
            ),
        ];
        let opts = CreateOptions {
            dry_run: vec!["All".to_owned()],
            ..CreateOptions::default()
        };
        for (gvr, body) in probes {
            if filter.is_excluded(&gvr) {
                continue;
            }
            let col = CollectionRef::namespaced(gvr, probe_ns);
            match self
                .gate
                .create(&col, encode_json_body(&body)?, &opts)
                .await?
            {
                Err(err) if is_missing_namespace_not_found(&err, probe_ns) => return Ok(true),
                // A generic route `404` (e.g. unserved ConfigMap route) does
                // NOT prove `NamespaceLifecycle`: try the next probe resource.
                Err(err) if err.is_not_found() => {}
                Ok(_) | Err(_) => return Ok(false),
            }
        }
        Ok(false)
    }

    /// Asks the target, WITHOUT persisting anything (`dryRun=All`), whether
    /// it would accept a Service holding ClusterIP `ip` (R16 P1-4).
    ///
    /// `Ok(None)`: accepted (or already allocated, i.e. inside the range).
    /// `Ok(Some(reason))`: the target's allocator rejects the address.
    ///
    /// # Errors
    /// Any answer that proves neither (the preflight fails closed on it).
    pub async fn probe_service_cluster_ip(
        &self,
        namespace: &str,
        ip: IpAddr,
    ) -> Result<Option<String>, MirrorError> {
        Ok(self
            .probe_service_cluster_ip_range(namespace, ip)
            .await?
            .map(|rejected| rejected.reason))
    }

    /// [`Self::probe_service_cluster_ip`] keeping the allocator's evidence:
    /// `Ok(Some(_))` carries every Service CIDR the range diagnostic(s)
    /// REPORTED (R28 P1-10), so a boundary check can verify a candidate
    /// against the range the target actually named.
    pub(crate) async fn probe_service_cluster_ip_range(
        &self,
        namespace: &str,
        ip: IpAddr,
    ) -> Result<Option<RangeRejection>, MirrorError> {
        let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
        let text = ip.to_string();
        let body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"generateName": "rk-shadow-mirror-probe-", "namespace": namespace},
            "spec": {
                "type": "ClusterIP",
                "clusterIP": text,
                "clusterIPs": [text],
                "ipFamilies": [family],
                "ports": [{"name": "probe", "port": 80, "protocol": "TCP", "targetPort": 80}],
            },
        });
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("services"), namespace);
        let opts = CreateOptions {
            dry_run: vec!["All".to_owned()],
            ..CreateOptions::default()
        };
        match self
            .gate
            .create(&col, encode_json_body(&body)?, &opts)
            .await?
        {
            Ok(_) => Ok(None),
            // R21 P1-7 / R22 P1-12: distinguish exact ClusterIP allocator
            // diagnostics for `probed_ip` from unrelated admission/validation
            // `422 Invalid` rejections (such as `"not within namespace policy"`).
            Err(err) if is_service_cluster_ip_already_allocated(&err, &text) => Ok(None),
            Err(err) => match service_cluster_ip_range_evidence(&err, &text) {
                Some(reported_cidrs) => Ok(Some(RangeRejection {
                    reason: err.to_string(),
                    reported_cidrs,
                })),
                None => Err(MirrorError::target_api(
                    &format!("dry-run CREATE of a probe Service with clusterIP {text}"),
                    err,
                )),
            },
        }
    }

    /// Waits until CRD `name` reports `Established=True` on target and its
    /// served group/version discovery document lists `plural`.
    ///
    /// With `pinned` (R18 P0-2, R19 F2) ONLY the exact target CRD incarnation
    /// matching BOTH `target_uid` AND `expected_source_uid` annotation counts:
    /// a missing CRD, a different `uid`, OR an in-place adoption (changed
    /// `source-uid` annotation) ends the wait with
    /// [`MirrorErrorKind::TargetChanged`](crate::MirrorErrorKind::TargetChanged).
    pub async fn wait_crd_established(
        &self,
        name: &str,
        expected_resource: Option<&DiscoveredResource>,
        pinned: Option<CrdPinRef<'_>>,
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
            let crd = self.get_json_optional(&crd_ref).await?;
            if let Some(pin) = pinned.filter(|p| !p.target_uid.is_empty()) {
                let matches = crd.as_ref().is_some_and(|c| {
                    object_uid(c) == pin.target_uid
                        && source_uid_annotation(c) == pin.expected_source_uid
                });
                if !matches {
                    let seen_uid = crd.as_ref().map(object_uid);
                    let seen_src = crd.as_ref().and_then(source_uid_annotation);
                    return Err(MirrorError::target_changed(format!(
                        "target CRD {name:?} is no longer the mirrored incarnation (uid {:?}, source-uid {:?}; now uid {:?}, source-uid {:?}) while waiting for it to become Established",
                        pin.target_uid, pin.expected_source_uid, seen_uid, seen_src
                    )));
                }
            }
            if let Some(crd) = crd {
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

/// Exact target CRD incarnation provenance pin carried through establishment
/// waits (R19 F2): matches ONLY when BOTH `target_uid` AND the exact
/// `source-uid` annotation (including its absence) agree.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CrdPinRef<'a> {
    /// Expected target CRD `metadata.uid`.
    pub target_uid: &'a str,
    /// Expected target CRD `SOURCE_UID_ANNOTATION` (`None` = absent).
    pub expected_source_uid: Option<&'a str>,
}

enum StagedCreate {
    Created(Value),
    Replaced(Value),
}

enum EphemeralSync {
    Synced(Value),
    Conflict { current: Value, container: String },
}

enum OwnerChain {
    Disjoint,
    Reaches,
    Indeterminate(String),
}

enum StripRound {
    Gone,
    Replaced,
    Again,
}

/// Owners followed per protected dependent before the guard gives up and
/// refuses the delete.
const MAX_OWNER_CHAIN: usize = 64;

/// `uid` (and, when `with_rv`, `resourceVersion`) preconditions binding a
/// `DELETE` to exactly the object `observed`.
fn bound_to(observed: &Value, with_rv: bool) -> Box<Preconditions> {
    let rv = observed
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .filter(|rv| !rv.is_empty());
    Box::new(Preconditions {
        uid: Some(object_uid(observed).to_owned()),
        resource_version: if with_rv { rv.map(str::to_owned) } else { None },
    })
}

/// Options of every confirmed-removal `DELETE`: immediate, `Orphan`
/// propagation, bound to `observed` ([`bound_to`]).
fn confirmed_delete_options(observed: &Value, with_rv: bool) -> DeleteOptions {
    DeleteOptions {
        grace_period_seconds: Some(0),
        propagation_policy: Some("Orphan".to_owned()),
        preconditions: Some(bound_to(observed, with_rv)),
        ..DeleteOptions::default()
    }
}

/// `metadata.ownerReferences` (empty when absent).
fn owner_refs(obj: &Value) -> &[Value] {
    obj.pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Target discovery documents read during ONE cascade-guard run, and the
/// `(apiVersion, kind)` -> collection lookups made from them (including
/// alternate served versions of the same group, R19 F8).
#[derive(Default)]
struct KindIndex {
    docs: std::collections::BTreeMap<String, Option<Value>>,
    versions: std::collections::BTreeMap<String, Vec<String>>,
}

impl KindIndex {
    async fn served_versions(
        &mut self,
        client: &TargetClient,
        group: &str,
    ) -> Result<Vec<String>, MirrorError> {
        if !self.versions.contains_key(group) {
            let list = client.served_versions(group).await?;
            self.versions.insert(group.to_owned(), list);
        }
        Ok(self.versions.get(group).cloned().unwrap_or_default())
    }

    /// The discovery document of `group`/`version` (`None`: not served).
    async fn document(
        &mut self,
        client: &TargetClient,
        group: &str,
        version: &str,
    ) -> Result<Option<&Value>, MirrorError> {
        let path = if group.is_empty() {
            format!("/api/{version}")
        } else {
            format!("/apis/{group}/{version}")
        };
        if !self.docs.contains_key(&path) {
            let doc = match client.gate.get_path(&path).await {
                Ok((_format, bytes)) => {
                    Some(serde_json::from_slice::<Value>(&bytes).map_err(|e| {
                        MirrorError::codec(format!("decode target discovery {path}: {e}"))
                    })?)
                }
                Err(err) if err.is_not_found() => None,
                Err(err) => return Err(MirrorError::target_api(&format!("GET {path}"), err)),
            };
            self.docs.insert(path.clone(), doc);
        }
        Ok(self.docs.get(&path).and_then(Option::as_ref))
    }

    /// All served collections matching `(group, kind)` across the referenced
    /// `version` first and then every alternate served version of `group`
    /// (matching RustKube GC `lookup_any_version`, R19 F8).
    async fn resolve_candidates(
        &mut self,
        client: &TargetClient,
        api_version: &str,
        kind: &str,
    ) -> Result<Vec<(GroupVersionResource, bool)>, MirrorError> {
        let (group, ref_version) = api_version.split_once('/').unwrap_or(("", api_version));
        if ref_version.is_empty() || kind.is_empty() {
            return Ok(Vec::new());
        }
        let advertised = self.served_versions(client, group).await?;
        let mut versions_to_check = vec![ref_version.to_owned()];
        for alt in &advertised {
            if !versions_to_check.iter().any(|v| v == alt) {
                versions_to_check.push(alt.clone());
            }
        }
        let mut out: Vec<(GroupVersionResource, bool)> = Vec::new();
        for ver in versions_to_check {
            let Some(doc) = self.document(client, group, &ver).await? else {
                if advertised.iter().any(|v| v == &ver) {
                    let gv = if group.is_empty() {
                        ver.clone()
                    } else {
                        format!("{group}/{ver}")
                    };
                    return Err(MirrorError::exclusion_conflict(format!(
                        "target discovery advertised {gv} while resolving ownerReference kind {kind:?}, but fetching its discovery document returned 404 Not Found"
                    )));
                }
                continue;
            };
            let resources = doc.get("resources").and_then(Value::as_array);
            for entry in resources.into_iter().flatten() {
                let name = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if name.is_empty()
                    || name.contains('/')
                    || entry.get("kind").and_then(Value::as_str) != Some(kind)
                {
                    continue;
                }
                let namespaced = entry.get("namespaced").and_then(Value::as_bool) == Some(true);
                let gvr = GroupVersionResource::new(group, ver.as_str(), name);
                if !out.iter().any(|(have, _)| have == &gvr) {
                    out.push((gvr, namespaced));
                }
            }
        }
        Ok(out)
    }
}

#[cold]
#[inline(never)]
fn unisolated_delete_exclusion_conflict(owner: &ObjectRef) -> MirrorError {
    MirrorError::exclusion_conflict(format!(
        "target object {owner:?} is held instead of deleted: --exclude-gvr protects stored objects that could acquire an ownerReference to {owner:?} between scan and DELETE, and target-side isolation (no active GC or concurrent external writers) is not established. Pass --exclusive-passive-target ONLY when the target is an isolated passive shadow cluster with no GC or concurrent writers, or delete {owner:?} on the target yourself"
    ))
}

#[cold]
#[inline(never)]
fn crd_exclusion_conflict(crd_ref: &ObjectRef, excluded: &GroupVersionResource) -> MirrorError {
    MirrorError::exclusion_conflict(format!(
        "target CRD {:?} has no source counterpart (or was replaced or is terminating on source), but deleting it would destroy every instance of the excluded collection {}/{}, including one created at any moment before the delete lands: the mirror never deletes this CRD and leaves it and its instances untouched. Resolve it by creating the CRD on the source, by also excluding apiextensions.k8s.io/v1/customresourcedefinitions (--exclude-gvr), or by deleting the CRD on the target yourself",
        crd_ref.name, excluded.group, excluded.resource
    ))
}

#[cold]
#[inline(never)]
fn namespace_exclusion_conflict(ns_ref: &ObjectRef, rule: &str) -> MirrorError {
    MirrorError::exclusion_conflict(format!(
        "target Namespace {:?} has no source counterpart (or was replaced or is terminating on source), but deleting it would destroy every object inside it, and `--exclude-gvr {rule}` may select objects inside a Namespace, including one created at any moment before the delete lands: the mirror never deletes a Namespace under such an exclusion and leaves it and its content untouched. Resolve it by creating the Namespace on the source, by also excluding v1/namespaces (--exclude-gvr), or by deleting the Namespace on the target yourself",
        ns_ref.name
    ))
}

#[cold]
#[inline(never)]
fn owner_exclusion_conflict(
    owner: &ObjectRef,
    excluded: &GroupVersionResource,
    dependent: &Value,
    indeterminate: Option<&str>,
) -> MirrorError {
    let field = |k: &str| {
        dependent
            .pointer(&format!("/metadata/{k}"))
            .and_then(Value::as_str)
            .unwrap_or_default()
    };
    let (ns, name) = (field("namespace"), field("name"));
    let dependent = if ns.is_empty() {
        name.to_owned()
    } else {
        format!("{ns}/{name}")
    };
    if let Some(reason) = indeterminate {
        return MirrorError::exclusion_conflict(format!(
            "target object {owner:?} must be deleted, but the owner chain of {dependent:?} in excluded GVR {excluded} could not be proved disjoint ({reason}): failing closed and holding the owner untouched"
        ));
    }
    MirrorError::exclusion_conflict(format!(
        "target object {owner:?} must be deleted (it has no source counterpart, was replaced or is terminating on source), but {dependent:?} of excluded GVR {excluded} names it in its owner chain: deleting the owner would let the target's garbage collector delete that object or rewrite its ownerReferences, so the owner is left untouched. Resolve it by removing the ownerReference (or the dependent) on the target yourself"
    ))
}

/// # Rejected writes that hold ONE object (R18 P1-7 / P1-9 / P1-13)
///
/// The ONE place a refused `CREATE` / `UPDATE` is classified. Three
/// rejections say "not this object, not now" rather than "the replay is
/// broken", and must never fail the object's whole collection:
///
/// * the Service allocator answering `422 ... already allocated`: another
///   target object holds the ClusterIP / NodePort
///   ([`MirrorErrorKind::AllocationConflict`](crate::MirrorErrorKind::AllocationConflict):
///   retried after orphan pruning, then held);
/// * the Service allocator answering `422 ... not in the valid range`: the
///   address lies outside the target's range
///   ([`MirrorErrorKind::Blocked`](crate::MirrorErrorKind::Blocked), naming
///   the address and the range the server reported);
/// * an ADMISSION `403 Forbidden` (anything but the authorizer's
///   `User "..." cannot ...`): a plugin refuses the object until something
///   mirrored by another collection exists — a Pod's ServiceAccount or
///   PriorityClass, a LimitRange (`Blocked`; the engine retries held
///   objects once every collection has been replayed).
///
/// Everything else stays a target API error.
#[cold]
#[inline(never)]
fn rejected_write(
    res: &DiscoveredResource,
    obj_ref: &ObjectRef,
    verb: &str,
    err: ClientError,
) -> MirrorError {
    let text = err.to_string();
    if is_core_service(res) && err.is_invalid() {
        if text.contains("already allocated") {
            return MirrorError::allocation_conflict(format!(
                "{verb} {obj_ref:?}: another target object holds the address this Service needs ({text}). If that object has no source counterpart it is pruned and this Service is replayed again; otherwise remove or re-address it on the target"
            ));
        }
        if text.contains("not in the valid range") {
            return MirrorError::blocked(format!(
                "{verb} {obj_ref:?}: the target's Service allocator rejects the source address ({text}). Restart the target with a Service range that contains it (RustKube server: --service-cidr), or exclude v1/services (--exclude-gvr)"
            ));
        }
    }
    let authz = text.contains("User \"") && text.contains(" cannot ");
    if err.is_forbidden() && !authz {
        return MirrorError::blocked(format!(
            "{verb} {obj_ref:?}: refused by target admission ({text}). The object is retried once the objects it depends on (its ServiceAccount, PriorityClass, ...) are mirrored"
        ));
    }
    MirrorError::target_api(&format!("{verb} {obj_ref:?}"), err)
}

/// A Pod body's `spec.ephemeralContainers` (empty when absent).
fn ephemeral_containers(pod: &Value) -> &[Value] {
    pod.pointer("/spec/ephemeralContainers")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Ephemeral containers of `desired` that `current` lacks (by name).
fn missing_ephemeral_containers(desired: &Value, current: &Value) -> Vec<Value> {
    let have: BTreeSet<&str> = ephemeral_containers(current)
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    ephemeral_containers(desired)
        .iter()
        .filter(|c| {
            c.get("name")
                .and_then(Value::as_str)
                .is_none_or(|name| !have.contains(name))
        })
        .cloned()
        .collect()
}

/// The first ephemeral container of the target Pod `current` that no update
/// can bring in line with `desired` (R18 P1-12): one `desired` has under
/// the same name with different content, or does not have at all.
fn conflicting_ephemeral_container(desired: &Value, current: &Value) -> Option<String> {
    let name_of = |c: &Value| c.get("name").and_then(Value::as_str).map(str::to_owned);
    let wanted = ephemeral_containers(desired);
    ephemeral_containers(current).iter().find_map(|have| {
        let name = name_of(have)?;
        let same = wanted
            .iter()
            .find(|want| name_of(want).as_deref() == Some(name.as_str()));
        match same {
            Some(want) if want == have => None,
            _ => Some(name),
        }
    })
}

/// R18 P1-12 / R19 F12: see [`conflicting_ephemeral_container`].
#[cold]
#[inline(never)]
fn ephemeral_container_conflict(
    obj_ref: &ObjectRef,
    container: &str,
    err: Option<&MirrorError>,
) -> MirrorError {
    let detail = err.map_or_else(String::new, |e| format!(" ({e})"));
    MirrorError::blocked(format!(
        "target Pod {obj_ref:?} carries ephemeral container {container:?} that differs from the source Pod's (or that the source Pod does not have). Ephemeral containers are append-only, so the Pod would have to be re-created, and the target does not serve pods/ephemeralcontainers to re-add the source's afterwards: the existing target Pod is preserved (not deleted) and left divergent. Delete the Pod on the target, or use a target that serves pods/ephemeralcontainers{detail}"
    ))
}

/// `desired` with the `spec.ephemeralContainers` of the target Pod `staged`
/// (what the main `PUT` must carry: that list only changes through
/// `pods/ephemeralcontainers`).
fn with_ephemeral_containers_of(desired: &Value, staged: &Value) -> Value {
    let mut out = desired.clone();
    if let Some(spec) = out.get_mut("spec").and_then(Value::as_object_mut) {
        let have = ephemeral_containers(staged);
        if have.is_empty() {
            let _old = spec.remove("ephemeralContainers");
        } else {
            spec.insert(
                "ephemeralContainers".to_owned(),
                Value::Array(have.to_vec()),
            );
        }
    }
    out
}

/// Why a Pod's ephemeral containers are still pending on the target.
#[cold]
#[inline(never)]
fn ephemeral_containers_pending(
    obj_ref: &ObjectRef,
    missing: &[Value],
    err: &ClientError,
) -> String {
    let names: Vec<&str> = missing
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    format!(
        "target Pod {obj_ref:?} was replayed WITHOUT its ephemeral container(s) {names:?}: the target does not serve pods/ephemeralcontainers ({err}); the Pod stays pending (and differs under `verify`) until the target serves that subresource"
    )
}

/// Why a Pod's ephemeral containers are still pending after `PUT /ephemeralcontainers`
/// returned `200 OK` without persisting one or more requested entries (R21 P1-10).
#[cold]
#[inline(never)]
fn ephemeral_containers_dropped(obj_ref: &ObjectRef, missing: &[Value]) -> String {
    let names: Vec<&str> = missing
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    format!(
        "target Pod {obj_ref:?} is still missing requested ephemeral container(s) {names:?} after UPDATE pods/ephemeralcontainers (silently dropped by target admission/server); the Pod stays held until every requested ephemeral container persists"
    )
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

/// R9 P1-4 / R16 P1-6: a target Pod needing replacement whose desired state
/// carries `spec.ephemeralContainers` can only be re-created in two stages
/// (Pod `CREATE` rejects them). On a target that does not serve
/// `pods/ephemeralcontainers` it is never deleted: the object is held
/// ([`MirrorErrorKind::Blocked`](crate::MirrorErrorKind::Blocked)) and
/// reported pending, exactly like a freshly created Pod whose ephemeral
/// containers could not be added.
#[cold]
#[inline(never)]
fn ephemeral_pod_not_recreatable(obj_ref: &ObjectRef, err: Option<&MirrorError>) -> MirrorError {
    let detail = err.map_or_else(String::new, |e| format!(": {e}"));
    MirrorError::blocked(format!(
        "target Pod {obj_ref:?} requires replacement, but the source Pod carries spec.ephemeralContainers and the target does not serve pods/ephemeralcontainers to re-add them after a Pod CREATE: the existing target Pod is preserved (not deleted) and left divergent{detail}"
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
///
/// v1.38 lists three more updatable fields than v1.37; a mirror target may be
/// either version.
const POD_UPDATE_SPEC_DIAGNOSTIC: &str = "pod updates may not change fields other than `spec.containers[*].image`,`spec.initContainers[*].image`,`spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations),`spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative),`spec.schedulingGates` (only deletions of existing scheduling gates),`spec.nodeSelector` (only additions, and only while the pod has scheduling gates),`spec.affinity.nodeAffinity` (only while the pod has scheduling gates)";
const POD_UPDATE_SPEC_DIAGNOSTIC_V137: &str = "pod updates may not change fields other than `spec.containers[*].image`,`spec.initContainers[*].image`,`spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations),`spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative)";

fn pod_immutable_diagnostic(field: &str, detail: &str) -> bool {
    match detail {
        POD_UPDATE_SPEC_DIAGNOSTIC | POD_UPDATE_SPEC_DIAGNOSTIC_V137 => field == "spec",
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
            matches!(field, "spec.providerID" | "spec.podCIDRs")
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

fn meta_finalizers(obj: &Value) -> Vec<&str> {
    obj.get("metadata")
        .and_then(|m| m.get("finalizers"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// `true` when sending `PUT payload` against terminating `existing` can
/// finalize and delete `existing` via `ShouldDeleteDuringUpdate` (R20 P0-11):
/// `existing` is terminating AND `payload` either leaves `metadata.finalizers`
/// empty or removes any finalizer currently held on `existing`.
/// Shared storage identity for excluded protected collections (R21 P0-5).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum StorageKey {
    /// Core `v1/events` and `events.k8s.io/*/events` share the core Event store.
    Events,
    /// All served versions of `(group, resource)` share one storage table.
    Resource(String, String),
}

/// All discovered served `(gvr, namespaced)` endpoints backed by one shared
/// protected storage, in preference order (R21 P0-5).
struct ProtectedStorage {
    endpoints: Vec<(GroupVersionResource, bool)>,
}

/// Outcome error of [`TargetClient::list_metadata_adaptive_foreach`] separating
/// an initial-page `404` (eligible for alternate-version fallback) from every
/// other failure including continuation-page `404` (R21 P0-5).
enum MetadataScanError {
    InitialNotFound(MirrorError),
    Other(MirrorError),
}

/// Compares main body/finalizers against `observed` AND mirrored `/status`
/// against `desired` (when `res.has_status` and not a CRD) for
/// `mark_terminating_res` conflict/post-delete verification (R21 P1-9,
/// R22 P1-13).
fn termination_body_equal(
    observed: &Value,
    desired: &Value,
    actual: &Value,
    res: &DiscoveredResource,
) -> bool {
    main_body_equal(observed, actual, res)
        && (!res.has_status || res.is_crd() || status_equal(desired, actual, res))
}

/// `true` ONLY when `field` is the exact Service ClusterIP field path:
/// `spec.clusterIP` or `spec.clusterIPs[<digits>]` with nothing trailing `]`
/// (R26 P1-5).
fn is_cluster_ip_field(field: &str) -> bool {
    if field == "spec.clusterIP" {
        return true;
    }
    let Some(rest) = field.strip_prefix("spec.clusterIPs[") else {
        return false;
    };
    let Some(idx) = rest.strip_suffix(']') else {
        return false;
    };
    !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` when `probed_ip` appears in `msg` as a standalone IP address
/// token — not a prefix/suffix of a longer IP (e.g. `10.96.0.1` inside
/// `10.96.0.10`, `fd00::1` inside `fd00::1:2`), not a dotted identifier, not
/// `host:port`, not a bracketed IPv6 host (`[fd00::1]` / `[fd00::1]:443`,
/// R24 P1-7), and not a CIDR network prefix (`10.96.0.0/12`).
fn contains_exact_ip_token(msg: &str, probed_ip: &str) -> bool {
    if probed_ip.is_empty() {
        return false;
    }
    let bytes = msg.as_bytes();
    let needle_len = probed_ip.len();
    let is_ipv6 = probed_ip.contains(':');
    let mut start = 0;
    while let Some(rel) = msg.get(start..).and_then(|s| s.find(probed_ip)) {
        let idx = start + rel;
        let end = idx + needle_len;
        let prev = idx.checked_sub(1).and_then(|i| bytes.get(i).copied());
        let next = bytes.get(end).copied();
        let next2 = bytes.get(end + 1).copied();
        let prev_ok = match prev {
            None => true,
            Some(b) => !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'/' | b':' | b'[' | b']'),
        };
        let next_ok = match next {
            None => true,
            Some(b':') => {
                if is_ipv6 {
                    !matches!(next2, Some(b) if b.is_ascii_hexdigit() || b == b':')
                } else {
                    !matches!(next2, Some(b) if b.is_ascii_digit())
                }
            }
            Some(b) => !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'/' | b'[' | b']'),
        };
        if prev_ok && next_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// The exact allocator anchor (lowercased) every accepted diagnostic carries.
const ALLOC_ANCHOR: &str = "failed to allocate ip ";
/// The exact range clause (lowercased) preceding the valid CIDR.
const ALLOC_RANGE_CLAUSE: &str = "the range of valid ips is ";

/// Matches ONLY exact Kubernetes / RustKube Service ClusterIP allocator range
/// diagnostics for `probed_ip` (R22 P1-12, R23 P1-7, R24 P1-7, R25 P1-7). The
/// whole (trimmed, lowercased) message must be exactly
///
/// `<prefix>failed to allocate ip <probed_ip>: <tail>`
///
/// where `<prefix>` is anchored at index 0 and is one of the shapes accepted
/// by [`strip_allocator_prefix`] (nothing else may precede it), and `<tail>`
/// is one of:
///
/// * `provided ip is not in the valid range. the range of valid ips is <cidr>`
///   (RustKube `rk-apiserver` `alloc.rs`, older upstream `ErrNotInRange`);
/// * `the provided ip (<probed_ip>) is not in the valid range. the range of
///   valid ips is <cidr>` (current upstream `ErrNotInRange`);
/// * `ip is not in any configured servicecidr` (`ServiceCIDR` allocator);
///
/// and `<cidr>` is a valid CIDR of `probed_ip`'s family ending the message.
/// Anything else — another IP, a bracketed `[ip]:port`, a policy suffix after
/// `valid range`, policy text before the field error, a second diagnostic —
/// is NOT range evidence.
#[cfg(test)]
fn is_allocator_range_message(msg: &str, probed_ip: &str) -> bool {
    allocator_range_evidence(msg, probed_ip, false).is_some()
}

/// [`is_allocator_range_message`]'s evidence: `Some(Some(cidr))` when the
/// diagnostic reported the valid range `cidr` (canonical text as reported),
/// `Some(None)` for the CIDR-less `ServiceCIDR` allocator diagnostic, `None`
/// when `msg` is no range evidence for `probed_ip` at all (R28 P1-10).
fn allocator_range_evidence(
    msg: &str,
    probed_ip: &str,
    require_field: bool,
) -> Option<Option<String>> {
    let probed = probed_ip.parse::<IpAddr>().ok()?;
    let trimmed = msg.trim();
    let lower = trimmed.to_ascii_lowercase();
    let probed_lower = probed.to_string().to_ascii_lowercase();
    if lower.contains("already allocated") || !contains_exact_ip_token(&lower, &probed_lower) {
        return None;
    }
    let rest = strip_allocator_prefix(trimmed, &lower, &probed_lower, require_field)?;
    let (ip_tok, tail) = rest.split_once(": ")?;
    if ip_tok != probed_lower || tail.contains(ALLOC_ANCHOR) {
        return None;
    }
    allocator_range_tail_cidr(tail, &probed_lower, probed)
}

/// The exact allocator "address taken" tail (lowercased; RustKube `alloc.rs`
/// and upstream `ipallocator.ErrAllocated`).
const ALLOC_ALREADY_ALLOCATED: &str = "provided ip is already allocated";

/// R25 P1-8: matches ONLY the exact allocator "already allocated" diagnostic
/// for `probed_ip` — `<prefix>failed to allocate ip <probed_ip>: provided ip
/// is already allocated` with the same anchored `<prefix>` grammar as
/// [`is_allocator_range_message`]. A diagnostic naming ANOTHER address
/// (`10.96.0.99` while probing `10.96.0.4`), extra text before or after it,
/// or a loose `already allocated` substring proves nothing about the probe.
#[cfg(test)]
fn is_allocator_already_allocated_message(msg: &str, probed_ip: &str) -> bool {
    is_allocator_already_allocated_message_inner(msg, probed_ip, false)
}

fn is_allocator_already_allocated_message_inner(
    msg: &str,
    probed_ip: &str,
    require_field: bool,
) -> bool {
    let Ok(probed) = probed_ip.parse::<IpAddr>() else {
        return false;
    };
    let trimmed = msg.trim();
    let lower = trimmed.to_ascii_lowercase();
    let probed_lower = probed.to_string().to_ascii_lowercase();
    let Some(rest) = strip_allocator_prefix(trimmed, &lower, &probed_lower, require_field) else {
        return false;
    };
    rest.split_once(": ")
        .is_some_and(|(ip_tok, tail)| ip_tok == probed_lower && tail == ALLOC_ALREADY_ALLOCATED)
}

/// R25 P1-7 / R26 P1-5: strips the ONLY text a genuine allocator diagnostic
/// may carry before [`ALLOC_ANCHOR`], anchored at index 0 of the (lowercased)
/// message, and returns what follows the anchor. Accepted shapes (nothing
/// else, in particular NO arbitrary leading policy text):
///
/// * `failed to allocate ip ...` — a cause's bare detail (only when
///   `!require_field`);
/// * `invalid value: "<probed_ip>": failed to allocate ip ...` — a cause's
///   field-error body (only when `!require_field`);
/// * `<field>: invalid value: "<probed_ip>": failed to allocate ip ...` where
///   `<field>` — read from the ORIGINAL (un-lowercased) message `original` —
///   is exactly `spec.clusterIP` or `spec.clusterIPs[<n>]`
///   ([`is_cluster_ip_field`], case-sensitive like Kubernetes field paths;
///   R27 P1-5: `spec.clusterip` is NOT that field);
/// * any of the `<field>` forms behind the exact Status message head
///   `service "<name>" is invalid: `.
///
/// `lower` is `original.to_ascii_lowercase()` (same byte length and
/// offsets); only the non-field prose is matched case-insensitively.
fn strip_allocator_prefix<'a>(
    original: &str,
    lower: &'a str,
    probed_lower: &str,
    require_field: bool,
) -> Option<&'a str> {
    let mut rest = lower;
    let mut had_head = false;
    if let Some(after) = rest.strip_prefix("service \"") {
        let (name, tail) = after.split_once('"')?;
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        rest = tail.strip_prefix(" is invalid: ")?;
        had_head = true;
    }
    let field_len = if rest.starts_with("spec.clusterip: ") {
        Some("spec.clusterip".len())
    } else if rest.starts_with("spec.clusterips[") {
        Some(rest.find("]: ")?.checked_add(1)?)
    } else {
        None
    };
    let had_field = field_len.is_some();
    if let Some(len) = field_len {
        // R27 P1-5: validate the field path on the ORIGINAL text — never on
        // the lowercased copy — with the same case-sensitive validator the
        // structured causes use.
        let at = lower.len().checked_sub(rest.len())?;
        let field = original.get(at..at.checked_add(len)?)?;
        if !is_cluster_ip_field(field) {
            return None;
        }
        rest = rest.get(len..)?.strip_prefix(": ")?;
    }
    if (had_head || require_field) && !had_field {
        return None;
    }
    let invalid_value = format!("invalid value: \"{probed_lower}\": ");
    match rest.strip_prefix(invalid_value.as_str()) {
        Some(tail) => rest = tail,
        None if had_field => return None,
        None => {}
    }
    rest.strip_prefix(ALLOC_ANCHOR)
}

/// The diagnostic after `failed to allocate ip <probed_ip>: ` (see
/// [`is_allocator_range_message`]): `Some(reported CIDR)` when it is range
/// evidence ([`allocator_range_evidence`]).
fn allocator_range_tail_cidr(
    tail: &str,
    probed_lower: &str,
    probed: IpAddr,
) -> Option<Option<String>> {
    if tail == "ip is not in any configured servicecidr" {
        return Some(None);
    }
    let current_upstream = format!("the provided ip ({probed_lower}) is not in the valid range. ");
    let cidr = tail
        .strip_prefix("provided ip is not in the valid range. ")
        .or_else(|| tail.strip_prefix(current_upstream.as_str()))
        .and_then(|t| t.strip_prefix(ALLOC_RANGE_CLAUSE))?;
    cidr_rejects(cidr, probed).then(|| Some(cidr.to_owned()))
}

/// A canonical `<network>/<prefix>` CIDR: `(network, host bits, width)` in a
/// `u128` (`width` 32 for IPv4, 128 for IPv6). `None` for anything else — a
/// non-canonical network address, an out-of-range or non-decimal prefix.
fn parse_canonical_cidr(cidr: &str) -> Option<(u128, u32, u32, bool)> {
    let (net, bits) = cidr.split_once('/')?;
    let net = net.parse::<IpAddr>().ok()?;
    if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (net, width, is_v4) = match net {
        IpAddr::V4(n) => (u128::from(n.to_bits()), 32_u32, true),
        IpAddr::V6(n) => (n.to_bits(), 128_u32, false),
    };
    let host_bits = bits
        .parse::<u32>()
        .ok()
        .and_then(|b| width.checked_sub(b))?;
    (net & host_mask(host_bits) == 0).then_some((net, host_bits, width, is_v4))
}

/// The host-bit mask of a range with `host_bits` host bits (`::/0` has no
/// shiftable mask: all ones).
fn host_mask(host_bits: u32) -> u128 {
    1_u128
        .checked_shl(host_bits)
        .map_or(u128::MAX, |v| v.wrapping_sub(1))
}

/// R28 P1-10: the FIRST allocatable host of the canonical CIDR `cidr` under
/// the same usable-host bounds as `rk-apiserver`'s `ServiceCidr` (and
/// [`cidr_rejects`]): the network address is reserved for IPv6 and for IPv4
/// below `/31`, so the first host is `network + 1` there and the network
/// address itself for an IPv4 `/31` / `/32`. `None` for a malformed CIDR or a
/// range without any allocatable host.
pub(crate) fn cidr_first_usable_host(cidr: &str) -> Option<IpAddr> {
    let (net, host_bits, width, is_v4) = parse_canonical_cidr(cidr)?;
    let reserved_network = width == 128 || host_bits >= 2;
    let first = if reserved_network {
        if host_bits == 0 {
            return None;
        }
        net.checked_add(1)?
    } else {
        net
    };
    if is_v4 {
        let v4 = u32::try_from(first).ok()?;
        Some(IpAddr::V4(core::net::Ipv4Addr::from(v4)))
    } else {
        Some(IpAddr::V6(core::net::Ipv6Addr::from(first)))
    }
}

/// R28 P1-10: what a Service ClusterIP allocator range rejection proved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RangeRejection {
    /// The rejection, rendered for diagnostics.
    pub(crate) reason: String,
    /// Every valid range the diagnostic(s) REPORTED (empty for the CIDR-less
    /// `ServiceCIDR` allocator diagnostic).
    pub(crate) reported_cidrs: Vec<String>,
}

impl RangeRejection {
    /// R28 P1-10: may this rejection of `candidate - 1` certify `candidate` as
    /// the target's FIRST Service host? Only when `candidate` IS the first
    /// usable host of EVERY range the target reported. A reported range
    /// disjoint from `candidate` (the predecessor `10.96.0.4` rejected with
    /// valid range `10.112.0.0/12` excludes `10.96.0.5` too), or one whose
    /// first host is another address, proves nothing about `candidate`.
    pub(crate) fn certifies_first_host(&self, candidate: IpAddr) -> bool {
        self.reported_cidrs
            .iter()
            .all(|cidr| cidr_first_usable_host(cidr) == Some(candidate))
    }
}

/// R27 P1-6: `true` ONLY when `cidr` is exactly `<network>/<prefix>` of
/// `probed`'s address family (canonical network address, in-range prefix)
/// AND `probed` is genuinely NOT allocatable from it — outside the subnet,
/// its network address, or (IPv4 below `/31`) its broadcast address — the
/// same usable-host bounds as `rk-apiserver`'s `ServiceCidr`. A claim that an
/// interior, allocatable host (`10.96.0.4` in `10.96.0.0/12`) is out of range
/// contradicts itself and is never range evidence.
fn cidr_rejects(cidr: &str, probed: IpAddr) -> bool {
    let Some((net, host_bits, width, is_v4)) = parse_canonical_cidr(cidr) else {
        return false;
    };
    let ip = match probed {
        IpAddr::V4(p) if is_v4 => u128::from(p.to_bits()),
        IpAddr::V6(p) if !is_v4 => p.to_bits(),
        _ => return false,
    };
    let host_mask = host_mask(host_bits);
    if ip & !host_mask != net {
        return true;
    }
    let v4_with_broadcast = width == 32 && host_bits >= 2;
    let reserved_network = width == 128 || v4_with_broadcast;
    (reserved_network && ip == net) || (v4_with_broadcast && ip == net | host_mask)
}

/// `true` ONLY when `err` is a `422 Invalid` Status specifically reporting that
/// `spec.clusterIP` / `spec.clusterIPs[<digits>]` is already allocated (proving
/// the IP is inside the target's Service CIDR, R21 P1-7 / R22 P1-12 / R25 P1-8
/// / R26 P1-5).
fn is_service_cluster_ip_already_allocated(err: &ClientError, probed_ip: &str) -> bool {
    if !err.is_invalid() {
        return false;
    }
    let Some(status) = err.status() else {
        return false;
    };
    // R25 P1-8 / R26 P1-5: EVERY cause must target an exact ClusterIP field
    // (`spec.clusterIP` or `spec.clusterIPs[<digits>]`) with the exact
    // allocator "already allocated" diagnostic for `probed_ip`. Message-only
    // Statuses (no causes) MUST explicitly name a ClusterIP field.
    if let Some(details) = status.details.as_deref() {
        if !details.causes.is_empty() {
            return details.causes.iter().all(|c| {
                is_cluster_ip_field(&c.field)
                    && is_allocator_already_allocated_message_inner(&c.message, probed_ip, false)
            });
        }
    }
    is_allocator_already_allocated_message_inner(&status.message, probed_ip, true)
}

/// `true` ONLY when `err` is a `422 Invalid` Status specifically reporting that
/// `spec.clusterIP` / `spec.clusterIPs[<digits>]` was rejected by the Service
/// ClusterIP range allocator for `probed_ip` (never a generic unrelated `422
/// Invalid`, policy error, or contradictory multi-cause Status, R21 P1-7 /
/// R22 P1-12 / R26 P1-5 / R26 P1-6).
#[cfg(test)]
fn is_service_cluster_ip_range_rejection(err: &ClientError, probed_ip: &str) -> bool {
    service_cluster_ip_range_evidence(err, probed_ip).is_some()
}

/// The range-rejection classifier (`true` ONLY for a `422 Invalid` Status
/// whose every cause — or, without causes, whose message naming an exact
/// ClusterIP field — is an exact allocator range diagnostic for `probed_ip`,
/// R21 P1-7 / R22 P1-12 / R26 P1-5 / R26 P1-6), keeping every CIDR the
/// diagnostic(s) reported (R28 P1-10); `None` when `err` is no range
/// rejection for `probed_ip`.
fn service_cluster_ip_range_evidence(err: &ClientError, probed_ip: &str) -> Option<Vec<String>> {
    if !err.is_invalid() {
        return None;
    }
    let status = err.status()?;
    // R26 P1-6: EVERY cause must consistently report an exact out-of-range
    // diagnostic on an exact ClusterIP field for `probed_ip` — a contradictory
    // cause (e.g. `"already allocated"` alongside `"out of range"`) or any
    // unrelated cause leaves the probe inconclusive.
    if let Some(details) = status.details.as_deref() {
        if !details.causes.is_empty() {
            let mut cidrs = Vec::new();
            for c in &details.causes {
                if !is_cluster_ip_field(&c.field) {
                    return None;
                }
                cidrs.extend(allocator_range_evidence(&c.message, probed_ip, false)?);
            }
            return Some(cidrs);
        }
    }
    allocator_range_evidence(&status.message, probed_ip, true)
        .map(|cidr| cidr.into_iter().collect())
}

/// Classifies the Pod observed after a `200` `PUT .../ephemeralcontainers`
/// (the response, or — for a terminating Pod — the re-observed live Pod,
/// R24 P1-4): a conflicting or extra ephemeral container is a `Conflict`
/// (R19 F12); otherwise it is synced, recording any requested container
/// target admission silently dropped as pending (R21 P1-10).
fn classify_observed_ephemeral(
    desired: &Value,
    observed: Value,
    obj_ref: &ObjectRef,
    pending: &mut Option<String>,
) -> EphemeralSync {
    if let Some(container) = conflicting_ephemeral_container(desired, &observed) {
        return EphemeralSync::Conflict {
            current: observed,
            container,
        };
    }
    let still_missing = missing_ephemeral_containers(desired, &observed);
    if !still_missing.is_empty() {
        *pending = Some(ephemeral_containers_dropped(obj_ref, &still_missing));
    }
    EphemeralSync::Synced(observed)
}

/// `true` when `a` and `b` have semantically identical main bodies ignoring
/// `spec.ephemeralContainers` (R20 P1-15).
fn main_body_equal_ignoring_ephemeral_containers(
    a: &Value,
    b: &Value,
    res: &DiscoveredResource,
) -> bool {
    let mut a_stripped = a.clone();
    let mut b_stripped = b.clone();
    for obj in [&mut a_stripped, &mut b_stripped] {
        if let Some(spec) = obj.get_mut("spec").and_then(Value::as_object_mut) {
            let _ = spec.remove("ephemeralContainers");
        }
    }
    main_body_equal(&a_stripped, &b_stripped, res)
}

/// `true` ONLY when `err` is a `404 NotFound` Kubernetes `Status` that
/// specifically identifies the missing probe Namespace `probe_ns` (rejecting
/// generic unserved resource route `404`s, R20 P1-12).
fn is_missing_namespace_not_found(err: &ClientError, probe_ns: &str) -> bool {
    if !err.is_not_found() {
        return false;
    }
    let Some(status) = err.status() else {
        return false;
    };
    if let Some(details) = status.details.as_deref() {
        let is_ns_kind = details.group.is_empty()
            && (details.kind == "namespaces" || details.kind == "Namespace");
        return is_ns_kind && details.name == probe_ns;
    }
    status
        .message
        .contains(&format!("namespaces \"{probe_ns}\" not found"))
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
                "spec",
                "Forbidden: pod updates may not change fields other than `spec.containers[*].image`,`spec.initContainers[*].image`,`spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations),`spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative),`spec.schedulingGates` (only deletions of existing scheduling gates),`spec.nodeSelector` (only additions, and only while the pod has scheduling gates),`spec.affinity.nodeAffinity` (only while the pod has scheduling gates)",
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
                "spec.podCIDRs",
                "Invalid value: null: field cannot be cleared once set",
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

    /// R25 P1-7 / P1-8: the allocator diagnostics are anchored at index 0 and
    /// bound to the exact probed address.
    #[test]
    fn r25_allocator_diagnostics_are_anchored_and_bound_to_the_probed_ip() {
        use crate::target::{is_allocator_already_allocated_message, is_allocator_range_message};
        // R27 P1-6: the reported range must really exclude the probed address.
        const RANGE: &str = "failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.112.0.0/12";
        let range_ok = [
            RANGE.to_owned(),
            format!("Invalid value: \"10.96.0.4\": {RANGE}"),
            format!("spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"),
            format!("spec.clusterIPs[1]: Invalid value: \"10.96.0.4\": {RANGE}"),
            format!(
                "Service \"probe\" is invalid: spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"
            ),
        ];
        for msg in &range_ok {
            assert!(is_allocator_range_message(msg, "10.96.0.4"), "{msg}");
        }
        let range_bad = [
            format!("namespace policy for spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"),
            format!("xspec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"),
            format!("spec.clusterIP: {RANGE}"),
            format!("Service \"probe\" is invalid: {RANGE}"),
            format!(
                "Service \"a b\" is invalid: spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"
            ),
            format!(
                "policy Service \"probe\" is invalid: spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"
            ),
            format!("spec.clusterIPs[]: Invalid value: \"10.96.0.4\": {RANGE}"),
            format!("spec.clusterIPs[x]: Invalid value: \"10.96.0.4\": {RANGE}"),
            format!("Invalid value: \"10.96.0.40\": {RANGE}"),
        ];
        for msg in &range_bad {
            assert!(!is_allocator_range_message(msg, "10.96.0.4"), "{msg}");
        }

        let taken =
            |ip: &str| format!("failed to allocate IP {ip}: provided IP is already allocated");
        let taken_ok = [
            taken("10.96.0.4"),
            format!("Invalid value: \"10.96.0.4\": {}", taken("10.96.0.4")),
            format!(
                "Service \"probe\" is invalid: spec.clusterIP: Invalid value: \"10.96.0.4\": {}",
                taken("10.96.0.4")
            ),
        ];
        for msg in &taken_ok {
            assert!(
                is_allocator_already_allocated_message(msg, "10.96.0.4"),
                "{msg}"
            );
            assert!(!is_allocator_range_message(msg, "10.96.0.4"), "{msg}");
        }
        let taken_bad = [
            taken("10.96.0.99"),
            format!("Invalid value: \"10.96.0.4\": {}", taken("10.96.0.99")),
            format!("namespace policy: {}", taken("10.96.0.4")),
            format!("{} by policy", taken("10.96.0.4")),
            format!(
                "namespace policy for spec.clusterIP: Invalid value: \"10.96.0.4\": {}",
                taken("10.96.0.4")
            ),
            "spec.clusterIP: already allocated".to_owned(),
            RANGE.to_owned(),
        ];
        for msg in &taken_bad {
            assert!(
                !is_allocator_already_allocated_message(msg, "10.96.0.4"),
                "{msg}"
            );
        }
        assert!(is_allocator_already_allocated_message(
            &taken("fd00::4"),
            "fd00::4"
        ));
        assert!(!is_allocator_already_allocated_message(
            &taken("fd00::4:1"),
            "fd00::4"
        ));
    }

    /// R26 P1-5 / P1-6: exact ClusterIP field validation, required explicit
    /// field in message-only Statuses, and rejection of contradictory causes.
    #[test]
    fn r26_cluster_ip_field_and_contradictory_allocator_causes() {
        use crate::target::{
            is_cluster_ip_field, is_service_cluster_ip_already_allocated,
            is_service_cluster_ip_range_rejection,
        };
        for ok in [
            "spec.clusterIP",
            "spec.clusterIPs[0]",
            "spec.clusterIPs[12]",
        ] {
            assert!(is_cluster_ip_field(ok), "valid field: {ok}");
        }
        for bad in [
            "spec.clusterIPs",
            "spec.clusterIPs[]",
            "spec.clusterIPs[x]",
            "spec.clusterIPs[0].policy",
            "spec.clusterIPs[0][1]",
            "spec.clusterIP.policy",
            "metadata.labels",
        ] {
            assert!(!is_cluster_ip_field(bad), "invalid field: {bad}");
        }

        const TAKEN: &str = "failed to allocate IP 10.96.0.4: provided IP is already allocated";
        const RANGE: &str = "failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12";

        // P1-5: trailing field suffix and message-only without field are rejected.
        let suffix_err = invalid_with_fields(
            "probe",
            "Service \"probe\" is invalid",
            &[("FieldValueInvalid", "spec.clusterIPs[0].policy", TAKEN)],
        );
        assert!(!is_service_cluster_ip_already_allocated(
            &suffix_err,
            "10.96.0.4"
        ));
        let suffix_range_err = invalid_with_fields(
            "probe",
            "Service \"probe\" is invalid",
            &[("FieldValueInvalid", "spec.clusterIPs[0].policy", RANGE)],
        );
        assert!(!is_service_cluster_ip_range_rejection(
            &suffix_range_err,
            "10.96.0.4"
        ));
        let bare_taken = invalid_with_fields("probe", TAKEN, &[]);
        assert!(!is_service_cluster_ip_already_allocated(
            &bare_taken,
            "10.96.0.4"
        ));
        let invalid_val_only = invalid_with_fields(
            "probe",
            &format!("Invalid value: \"10.96.0.4\": {TAKEN}"),
            &[],
        );
        assert!(!is_service_cluster_ip_already_allocated(
            &invalid_val_only,
            "10.96.0.4"
        ));
        let explicit_field_taken = invalid_with_fields(
            "probe",
            &format!("spec.clusterIPs[0]: Invalid value: \"10.96.0.4\": {TAKEN}"),
            &[],
        );
        assert!(is_service_cluster_ip_already_allocated(
            &explicit_field_taken,
            "10.96.0.4"
        ));

        // P1-6: contradictory "already allocated" + "out of range" causes are
        // rejected by BOTH classifiers.
        let contradictory = invalid_with_fields(
            "probe",
            "Service \"probe\" is invalid",
            &[
                ("FieldValueInvalid", "spec.clusterIP", TAKEN),
                ("FieldValueInvalid", "spec.clusterIPs[0]", RANGE),
            ],
        );
        assert!(!is_service_cluster_ip_already_allocated(
            &contradictory,
            "10.96.0.4"
        ));
        assert!(!is_service_cluster_ip_range_rejection(
            &contradictory,
            "10.96.0.4"
        ));
    }

    /// R27 P1-5: message-only allocator evidence validates the field path on
    /// the ORIGINAL text with the case-sensitive validator: `spec.clusterip`
    /// / `spec.clusterips[0]` / `SPEC.CLUSTERIP` never qualify, while the
    /// exact `spec.clusterIP` / `spec.clusterIPs[0]` do — for BOTH
    /// message-only classifiers.
    #[test]
    fn r27_p1_5_message_only_field_path_is_case_sensitive() {
        use crate::target::{
            is_service_cluster_ip_already_allocated, is_service_cluster_ip_range_rejection,
        };
        const TAKEN: &str = "failed to allocate IP 10.96.0.4: provided IP is already allocated";
        const RANGE: &str = "failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.112.0.0/12";
        let status = |field: &str, diag: &str| {
            invalid_with_fields(
                "probe",
                &format!(
                    "Service \"probe\" is invalid: {field}: Invalid value: \"10.96.0.4\": {diag}"
                ),
                &[],
            )
        };
        for bad in [
            "spec.clusterip",
            "spec.clusterips[0]",
            "SPEC.CLUSTERIP",
            "Spec.ClusterIP",
            "spec.ClusterIPs[0]",
        ] {
            assert!(
                !is_service_cluster_ip_already_allocated(&status(bad, TAKEN), "10.96.0.4"),
                "already-allocated must reject mis-cased field {bad:?}"
            );
            assert!(
                !is_service_cluster_ip_range_rejection(&status(bad, RANGE), "10.96.0.4"),
                "range rejection must reject mis-cased field {bad:?}"
            );
        }
        for good in ["spec.clusterIP", "spec.clusterIPs[0]", "spec.clusterIPs[3]"] {
            assert!(
                is_service_cluster_ip_already_allocated(&status(good, TAKEN), "10.96.0.4"),
                "already-allocated must accept exact field {good:?}"
            );
            assert!(
                is_service_cluster_ip_range_rejection(&status(good, RANGE), "10.96.0.4"),
                "range rejection must accept exact field {good:?}"
            );
        }
        // Non-field prose stays case-insensitive.
        let shouting = invalid_with_fields(
            "probe",
            "SERVICE \"probe\" IS INVALID: spec.clusterIP: INVALID VALUE: \"10.96.0.4\": FAILED TO ALLOCATE IP 10.96.0.4: PROVIDED IP IS ALREADY ALLOCATED",
            &[],
        );
        assert!(is_service_cluster_ip_already_allocated(
            &shouting,
            "10.96.0.4"
        ));
    }

    /// R27 P1-6: a range diagnostic is evidence ONLY when the probed address is
    /// genuinely not allocatable from the reported CIDR: outside it, or its
    /// network (or IPv4 broadcast) address. An interior host claimed "out of
    /// range" contradicts itself.
    #[test]
    fn r27_p1_6_range_claim_must_exclude_the_probed_address() {
        use core::net::IpAddr;

        use crate::target::{cidr_rejects, is_allocator_range_message};
        let range = |ip: &str, cidr: &str| {
            format!(
                "failed to allocate IP {ip}: provided IP is not in the valid range. The range of valid IPs is {cidr}"
            )
        };
        // Contradictory: interior allocatable hosts.
        for (ip, cidr) in [
            ("10.96.0.4", "10.96.0.0/12"),
            ("10.96.0.1", "10.96.0.0/12"),
            ("10.111.255.254", "10.96.0.0/12"),
            ("fd00::1", "fd00::/108"),
            ("fd00::f:ffff", "fd00::/108"),
        ] {
            assert!(
                !is_allocator_range_message(&range(ip, cidr), ip),
                "{ip} is allocatable from {cidr}: never range evidence"
            );
        }
        // Genuine: network address, IPv4 broadcast, or outside the subnet.
        for (ip, cidr) in [
            ("10.96.0.0", "10.96.0.0/12"),
            ("10.111.255.255", "10.96.0.0/12"),
            ("10.95.255.255", "10.96.0.0/12"),
            ("10.112.0.0", "10.96.0.0/12"),
            ("10.96.0.4", "10.112.0.0/12"),
            ("fd00::", "fd00::/108"),
            ("fd00::10:0", "fd00::/108"),
            ("fd01::1", "fd00::/108"),
        ] {
            assert!(
                is_allocator_range_message(&range(ip, cidr), ip),
                "{ip} is not allocatable from {cidr}: range evidence"
            );
        }
        // Non-canonical network, wrong family, out-of-range prefix.
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert!(!cidr_rejects("10.96.0.4/12", ip("10.112.0.1")));
        assert!(!cidr_rejects("fd00::/108", ip("10.112.0.1")));
        assert!(!cidr_rejects("10.96.0.0/33", ip("10.112.0.1")));
        // `/31` and `/32` have no reserved network / broadcast host.
        assert!(!cidr_rejects("10.96.0.0/31", ip("10.96.0.0")));
        assert!(!cidr_rejects("10.96.0.0/31", ip("10.96.0.1")));
        assert!(cidr_rejects("10.96.0.0/31", ip("10.96.0.2")));
        assert!(cidr_rejects("0.0.0.0/0", ip("0.0.0.0")));
        assert!(!cidr_rejects("::/0", ip("fd00::1")));
        assert!(cidr_rejects("::/0", ip("::")));
    }

    /// R28 P1-10: the predecessor probe of candidate `10.96.0.5` (`10.96.0.4`)
    /// rejected with REPORTED valid range `10.112.0.0/12` is genuine range
    /// evidence for `10.96.0.4` — but that range excludes `10.96.0.5` too, so
    /// it never certifies `10.96.0.5` as the target's first Service host. The
    /// reported CIDR is preserved through classification and the candidate
    /// must be the first usable host of EVERY reported range.
    #[test]
    fn r28_p1_10_disjoint_reported_cidr_never_certifies_candidate_as_first_host() {
        use core::net::IpAddr;

        use crate::target::{
            RangeRejection, cidr_first_usable_host, service_cluster_ip_range_evidence,
        };
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        let range_422 = |cidr: &str| {
            let diag = format!(
                "Invalid value: \"10.96.0.4\": failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is {cidr}"
            );
            invalid_with_fields(
                "probe",
                &format!("Service \"probe\" is invalid: spec.clusterIPs[0]: {diag}"),
                &[("FieldValueInvalid", "spec.clusterIPs[0]", diag.as_str())],
            )
        };

        // The reported CIDR survives classification.
        let disjoint = service_cluster_ip_range_evidence(&range_422("10.112.0.0/12"), "10.96.0.4")
            .expect("10.96.0.4 is outside 10.112.0.0/12: range evidence");
        assert_eq!(disjoint, ["10.112.0.0/12"]);
        fn rejection(cidrs: &[&str]) -> RangeRejection {
            RangeRejection {
                reason: String::new(),
                reported_cidrs: cidrs.iter().map(|c| (*c).to_owned()).collect(),
            }
        }
        let reported = RangeRejection {
            reason: String::new(),
            reported_cidrs: disjoint,
        };
        assert!(
            !reported.certifies_first_host(ip("10.96.0.5")),
            "a reported range excluding the candidate certifies nothing"
        );
        // Genuine boundary: `10.96.0.4` is the network address of the
        // reported `10.96.0.4/30`, whose first usable host IS `10.96.0.5`.
        let genuine = service_cluster_ip_range_evidence(&range_422("10.96.0.4/30"), "10.96.0.4")
            .expect("network address: range evidence");
        assert_eq!(genuine, ["10.96.0.4/30"]);
        assert!(rejection(&["10.96.0.4/30"]).certifies_first_host(ip("10.96.0.5")));
        // Inside the reported range but not its first host.
        assert!(!rejection(&["10.96.0.0/12"]).certifies_first_host(ip("10.96.0.5")));
        assert!(rejection(&["10.96.0.0/12"]).certifies_first_host(ip("10.96.0.1")));
        // Every reported range must agree.
        assert!(
            !rejection(&["10.96.0.4/30", "10.112.0.0/12"]).certifies_first_host(ip("10.96.0.5"))
        );
        // The CIDR-less `ServiceCIDR` diagnostic keeps the R21 behaviour.
        assert!(rejection(&[]).certifies_first_host(ip("10.96.0.5")));

        // First usable host per family / prefix (same bounds as `cidr_rejects`).
        for (cidr, first) in [
            ("10.96.0.0/12", Some("10.96.0.1")),
            ("10.96.0.4/30", Some("10.96.0.5")),
            ("10.96.0.0/31", Some("10.96.0.0")),
            ("10.96.0.7/32", Some("10.96.0.7")),
            ("fd00::/108", Some("fd00::1")),
            ("10.96.0.4/12", None),
            ("fd00::1/128", None),
            ("10.96.0.0/33", None),
        ] {
            assert_eq!(cidr_first_usable_host(cidr), first.map(ip), "{cidr}");
        }
    }
}
