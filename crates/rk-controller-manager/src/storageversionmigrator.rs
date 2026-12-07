//! Storage version migrator (upstream `pkg/controller/storageversionmigrator`:
//! the `ResourceVersionController` plus the `SVMController`, KEP-4192, GA in
//! v1.37), keyed by `StorageVersionMigration` name. Every pass works on the
//! migration as freshly read from the server (never a stale cache copy):
//!
//! 1. A migration already `Succeeded=True` or `Failed=True` is final.
//! 2. `spec.resource` is resolved through the manager's [`ResourceRegistry`]
//!    (refreshed once from the server's discovery when the resource is
//!    unknown) on EVERY pass, resumed migrations included. A resource that
//!    is not served (or cannot be listed or patched) gets `Failed=True`
//!    ([`REASON_FAILED`]) -- but a resource missing from discovery is only
//!    failed once the migration is [`DISCOVERY_GRACE_SECS`] old (upstream
//!    `CreationTimestamp.Add(time.Minute).After(time.Now())` requeue: the
//!    discovery / GC cache may trail a freshly created CRD). Until then the
//!    migration is requeued untouched, so a client may still write its own
//!    status conditions (the v1.37 `StorageVersionMigration` CRUD
//!    conformance test patches `status.conditions` of a migration of the
//!    unserved `foo` resource and must not hit `Failed condition cannot be
//!    set to false once it is true`).
//! 3. Without `status.resourceVersion`, the collection's current list
//!    `resourceVersion` (one `limit=1` list, as upstream) is stamped with
//!    `Running=True` ([`REASON_RUNNING`]).
//! 4. Every object of the resource is then rewritten: the collection is
//!    paged through ([`REWRITE_PAGE`] items per `limit` / `continue` page)
//!    and each object gets an empty JSON merge patch (`{}`). The API server
//!    never elides a write of this controller's identity as a byte-identical
//!    no-op (`rk_apiserver::STORAGE_VERSION_MIGRATOR_USER`), so each object
//!    is re-encoded at the CURRENT storage version of its resource (a
//!    custom resource whose CRD moved its storage version) and re-sealed
//!    under the CURRENT KMS write key (Secrets after a key rotation). An
//!    object deleted meanwhile is skipped; any other failure retries the
//!    whole (idempotent) pass with backoff.
//! 5. The migration completes: `Running=False`, `Succeeded=True`
//!    ([`REASON_SUCCEEDED`]).
//!
//! Every status write is a compare-and-swap on the `resourceVersion` just
//! read; a `409` re-reads the migration and finishes it at most once more,
//! so the controller is idempotent and never reverts a terminal condition.

use core::time::Duration;

use rk_api_meta::{Condition, ListOptions, Time};
use rk_api_storagemigration::StorageVersionMigration;
use rk_client_api::{
    ClientError, CollectionRef, GetOptions, GroupVersionResource, ObjectRef, PatchBody,
    PatchOptions, ResourceObject, RkClient, UpdateOptions,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::registry::{ResourceInfo, ResourceRegistry};
use crate::resource::{Kube, decode_object_meta};
use crate::util::{ControllerContext, is_conflict, is_not_found};

/// Upstream controller name (`names.StorageVersionMigratorController`).
pub const CONTROLLER_NAME: &str = "storage-version-migrator-controller";
/// `storagemigration.k8s.io/v1.MigrationRunning`.
pub const CONDITION_RUNNING: &str = "Running";
/// `storagemigration.k8s.io/v1.MigrationSucceeded`.
pub const CONDITION_SUCCEEDED: &str = "Succeeded";
/// `storagemigration.k8s.io/v1.MigrationFailed`.
pub const CONDITION_FAILED: &str = "Failed";
/// Upstream `migrationRunningStatusReason`.
pub const REASON_RUNNING: &str = "StorageVersionMigrationInProgress";
/// Upstream `migrationSuccessStatusReason`.
pub const REASON_SUCCEEDED: &str = "StorageVersionMigrationSucceeded";
/// Upstream `migrationFailedStatusReason`.
pub const REASON_FAILED: &str = "StorageVersionMigrationFailed";
/// `Failed` message of a resource that is not served or not listable.
pub const MESSAGE_NOT_MIGRATABLE: &str =
    "resource does not exist in discovery or is not migratable";
/// `Running` message.
pub const MESSAGE_RUNNING: &str = "The migration is running";
/// `Succeeded` message.
pub const MESSAGE_SUCCEEDED: &str = "The migration has succeeded";

/// Seconds after `metadata.creationTimestamp` during which a resource
/// missing from discovery is retried rather than failed (upstream
/// `time.Minute` in both `ResourceVersionController.sync` and
/// `SVMController.sync`).
pub const DISCOVERY_GRACE_SECS: i64 = 60;
/// Retry period inside the [`DISCOVERY_GRACE_SECS`] window (discovery is
/// refreshed on every retry, so a fresh CRD is picked up promptly).
pub const DISCOVERY_RETRY_SECS: u64 = 5;

/// Objects listed per page of the rewrite pass.
pub const REWRITE_PAGE: i64 = 500;
/// The empty JSON merge patch that rewrites one object unchanged.
const EMPTY_MERGE_PATCH: &[u8] = b"{}";

/// Typed informer wrapper for `StorageVersionMigration`.
pub type SvmObj = Kube<StorageVersionMigration>;

/// Where a migration stands (derived from its status only).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// `Succeeded=True` or `Failed=True`: nothing left to do.
    Finished,
    /// No `status.resourceVersion` yet: resolve the resource and stamp it.
    Pending,
    /// `status.resourceVersion` stamped: complete the migration.
    Stamped,
}

/// `true` when `svm` carries condition `type_` with status `True`.
#[must_use]
pub fn is_condition_true(svm: &StorageVersionMigration, type_: &str) -> bool {
    svm.status
        .conditions
        .iter()
        .any(|c| c.type_ == type_ && c.status == "True")
}

/// The [`Phase`] of `svm`.
#[must_use]
pub fn phase(svm: &StorageVersionMigration) -> Phase {
    if is_condition_true(svm, CONDITION_SUCCEEDED) || is_condition_true(svm, CONDITION_FAILED) {
        Phase::Finished
    } else if svm.status.resource_version.is_empty() {
        Phase::Pending
    } else {
        Phase::Stamped
    }
}

/// Upstream `setStatusConditions`: sets `type_` to `True` (keeping an
/// already-true condition untouched) and, for a terminal condition, flips
/// an existing `Running` condition to `False` (validation forbids `Running`
/// next to a terminal condition).
pub fn set_condition(
    svm: &mut StorageVersionMigration,
    type_: &str,
    reason: &str,
    message: &str,
    now: Time,
) {
    if is_condition_true(svm, type_) {
        return;
    }
    let conditions = &mut svm.status.conditions;
    if type_ == CONDITION_SUCCEEDED || type_ == CONDITION_FAILED {
        for c in conditions.iter_mut() {
            if c.type_ == CONDITION_RUNNING && c.status != "False" {
                "False".clone_into(&mut c.status);
                c.last_transition_time = now;
            }
        }
    }
    let want = Condition {
        type_: type_.to_owned(),
        status: "True".to_owned(),
        last_transition_time: now,
        reason: reason.to_owned(),
        message: message.to_owned(),
        ..Condition::default()
    };
    match conditions.iter_mut().find(|c| c.type_ == type_) {
        Some(c) => *c = want,
        None => conditions.push(want),
    }
}

/// Seconds left of the [`DISCOVERY_GRACE_SECS`] window of `svm` at `now`
/// (`None` once the window is over: the migration may be failed). A zero
/// creation timestamp (never stamped by the server) has no grace.
#[must_use]
pub fn discovery_grace_left(svm: &StorageVersionMigration, now: Time) -> Option<u64> {
    let created = svm.metadata.creation_timestamp;
    if created.is_zero() {
        return None;
    }
    let left = created
        .unix_seconds()
        .saturating_add(DISCOVERY_GRACE_SECS)
        .saturating_sub(now.unix_seconds());
    u64::try_from(left).ok().filter(|&s| s > 0)
}

/// The served resource of `group` / `resource` in `registry` (any served
/// version: they share one storage and one list revision, and the API
/// server encodes every write at the resource's storage version).
#[must_use]
pub fn resolve(registry: &ResourceRegistry, group: &str, resource: &str) -> Option<ResourceInfo> {
    registry
        .all()
        .into_iter()
        .find(|r| r.gvr.group == group && r.gvr.resource == resource)
}

/// `true` for an answer meaning "this resource cannot be migrated" (not
/// served any more, or no `list` / `patch` verb) rather than a transient
/// failure.
fn not_migratable(err: &ClientError) -> bool {
    err.is_not_found() || err.is_method_not_allowed()
}

/// `true` when `err` is an object-level `404 NotFound` for `name` (the object
/// was deleted since the `LIST`), as opposed to a route/version `404` where
/// `Status.details` is absent (e.g. a CRD stopped serving the chosen version).
fn is_object_not_found(err: &ControllerError, name: &str) -> bool {
    err.client_error().is_some_and(|ce| {
        ce.is_not_found()
            && ce
                .status()
                .and_then(|s| s.details.as_ref())
                .is_some_and(|d| !d.name.is_empty() && d.name == name)
    })
}

/// Replacement continuation cursor returned by a `410 Expired` `LIST` status
/// (`Status.metadata.continue`), so large migrations resume in place instead
/// of restarting at page 1.
fn expired_continue(err: &ClientError) -> Option<&str> {
    err.status()
        .filter(|s| s.code == 410 && !s.metadata.continue_.is_empty())
        .map(|s| s.metadata.continue_.as_str())
}

/// [`not_migratable`] for a rewrite (only `405 MethodNotAllowed` means the
/// resource itself rejects `patch`; a route `404` triggers discovery refresh).
fn patch_not_allowed(err: &ControllerError) -> bool {
    err.client_error()
        .is_some_and(ClientError::is_method_not_allowed)
}

/// Outcome of [`StorageVersionMigrator::rewrite_all`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rewrite {
    /// Every listed object was rewritten (or deleted meanwhile).
    Done,
    /// The chosen served version endpoint disappeared; refresh discovery and retry.
    Retry,
    /// The resource is not served any more, or cannot be listed / patched.
    NotMigratable,
}

/// Storage version migration reconciler.
pub struct StorageVersionMigrator<C, S> {
    ctx: ControllerContext<C, S>,
    svms: Lister<SvmObj>,
    registry: ResourceRegistry,
}

impl<C, S> core::fmt::Debug for StorageVersionMigrator<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StorageVersionMigrator")
            .finish_non_exhaustive()
    }
}

impl<C, S> StorageVersionMigrator<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler; `registry` is the manager's view of what the
    /// server serves.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        svms: &SharedIndexInformer<SvmObj>,
        registry: ResourceRegistry,
    ) -> Self {
        Self {
            ctx,
            svms: svms.lister(),
            registry,
        }
    }

    /// Builds the informer-wired [`Controller`] (every unfinished migration
    /// is enqueued on add and update).
    pub fn into_controller(
        self,
        config: ControllerConfig,
        svms: &SharedIndexInformer<SvmObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(svms, |ev: &InformerEvent<SvmObj>| match ev {
            InformerEvent::Deleted(_) => None,
            ev if phase(ev.object()) == Phase::Finished => None,
            ev => Some(ObjectKey::cluster(&ev.object().metadata.name)),
        });
        Ok(ctrl)
    }

    /// Resolves `spec.resource` (refreshing the registry from discovery
    /// once when it is unknown). `Ok(None)`: not served.
    async fn served_resource(
        &self,
        svm: &StorageVersionMigration,
    ) -> Result<Option<ResourceInfo>, ControllerError> {
        let (group, resource) = (&svm.spec.resource.group, &svm.spec.resource.resource);
        if resource.is_empty() {
            return Ok(None);
        }
        if let Some(gvr) = resolve(&self.registry, group, resource) {
            return Ok(Some(gvr));
        }
        if !self.registry.has_discovery_source() {
            return Ok(None);
        }
        // A resource served since the last discovery sync (a fresh CRD).
        self.registry
            .refresh()
            .await
            .map_err(|e| ControllerError::reconcile(format!("discovery: {e}")))?;
        Ok(resolve(&self.registry, group, resource))
    }

    /// The current list `resourceVersion` of `gvr` (upstream
    /// `getLatestResourceVersion`: a `limit=1` list). `Ok(None)`: the
    /// resource cannot be listed (gone, or no `list` verb).
    async fn latest_resource_version(
        &self,
        gvr: GroupVersionResource,
    ) -> Result<Option<String>, ControllerError> {
        let opts = ListOptions {
            limit: 1,
            ..ListOptions::default()
        };
        match self
            .ctx
            .client
            .list(&self.ctx.request, &CollectionRef::cluster(gvr), &opts)
            .await
        {
            Ok(list) => Ok(Some(list.resource_version().to_owned())),
            Err(e) if not_migratable(&e) => Ok(None),
            Err(e) => Err(ControllerError::from(e)),
        }
    }

    /// Rewrites every object of `target` (see the module documentation),
    /// skipping the migration object `own_uid` itself (a migration of
    /// `storageversionmigrations` would otherwise conflict with its own
    /// status writes forever).
    async fn rewrite_all(
        &self,
        target: &ResourceInfo,
        own_uid: &str,
    ) -> Result<Rewrite, ControllerError> {
        let collection = CollectionRef::cluster(target.gvr.clone());
        let mut opts = ListOptions {
            limit: REWRITE_PAGE,
            ..ListOptions::default()
        };
        loop {
            let page = match self
                .ctx
                .client
                .list(&self.ctx.request, &collection, &opts)
                .await
            {
                Ok(page) => page,
                Err(e) if expired_continue(&e).is_some() => {
                    let next = expired_continue(&e).unwrap_or("");
                    if next == opts.continue_ {
                        return Err(ControllerError::from(e));
                    }
                    next.clone_into(&mut opts.continue_);
                    continue;
                }
                Err(e) if e.is_not_found() => {
                    if self.registry.has_discovery_source() {
                        self.registry.refresh().await.map_err(|err| {
                            ControllerError::reconcile(format!("discovery: {err}"))
                        })?;
                        return Ok(Rewrite::Retry);
                    }
                    return Ok(Rewrite::NotMigratable);
                }
                Err(e) if not_migratable(&e) => return Ok(Rewrite::NotMigratable),
                Err(e) => return Err(ControllerError::from(e)),
            };
            for item in &page.items {
                let meta = decode_object_meta(&item.body).map_err(ControllerError::from)?;
                if meta.name.is_empty() || (!own_uid.is_empty() && meta.uid == own_uid) {
                    continue;
                }
                let object = if meta.namespace.is_empty() {
                    ObjectRef::cluster(target.gvr.clone(), meta.name)
                } else {
                    ObjectRef::namespaced(target.gvr.clone(), meta.namespace, meta.name)
                };
                // Unconditional: the server reads the latest object, so a
                // write racing the list cannot fail the pass with `409`.
                match self
                    .ctx
                    .sink
                    .patch(
                        &self.ctx.request,
                        &object,
                        PatchBody::merge_patch(EMPTY_MERGE_PATCH),
                        &PatchOptions::default(),
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(e) if is_object_not_found(&e, &object.name) => {}
                    Err(e) if is_not_found(&e) => {
                        // A `404` without `Status.details.name` is a missing
                        // resource/version endpoint (e.g. a CRD retired this
                        // version after the last LIST): never certify success.
                        if self.registry.has_discovery_source() {
                            self.registry.refresh().await.map_err(|err| {
                                ControllerError::reconcile(format!("discovery: {err}"))
                            })?;
                            return Ok(Rewrite::Retry);
                        }
                        return Ok(Rewrite::NotMigratable);
                    }
                    Err(e) if patch_not_allowed(&e) => return Ok(Rewrite::NotMigratable),
                    Err(e) => return Err(e),
                }
            }
            let next = page.continue_token();
            if next.is_empty() {
                return Ok(Rewrite::Done);
            }
            next.clone_into(&mut opts.continue_);
        }
    }

    /// The migration `name` as stored now; `Ok(None)` when it is gone.
    async fn fetch(&self, name: &str) -> Result<Option<SvmObj>, ControllerError> {
        let target = ObjectRef::cluster(SvmObj::gvr(), name);
        match self
            .ctx
            .client
            .get(&self.ctx.request, &target, &GetOptions::default())
            .await
        {
            Ok(raw) => SvmObj::decode(&raw.body)
                .map(Some)
                .map_err(ControllerError::from),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(ControllerError::from(e)),
        }
    }

    /// Writes `svm`'s status; `Ok(None)` when the migration is gone.
    async fn write_status(&self, svm: &SvmObj) -> Result<Option<SvmObj>, ControllerError> {
        match self
            .ctx
            .sink
            .update_status(&self.ctx.request, svm, &UpdateOptions::default())
            .await
        {
            Ok(updated) => Ok(Some(updated)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Sets the terminal condition `type_` on `svm` and writes it; on a
    /// `409` the migration is re-read and, unless it finished or was
    /// re-stamped meanwhile, the condition is written once more.
    async fn finish(
        &self,
        mut svm: SvmObj,
        type_: &str,
        reason: &str,
        message: &str,
    ) -> Result<ReconcileAction, ControllerError> {
        let stamped = svm.status.resource_version.clone();
        set_condition(&mut svm, type_, reason, message, self.ctx.now());
        match self.write_status(&svm).await {
            Ok(_) => return Ok(ReconcileAction::Done),
            Err(e) if is_conflict(&e) => {}
            Err(e) => return Err(e),
        }
        let Some(mut fresh) = self.fetch(&svm.metadata.name).await? else {
            return Ok(ReconcileAction::Done);
        };
        if fresh.metadata.uid != svm.metadata.uid
            || phase(&fresh) == Phase::Finished
            || fresh.status.resource_version != stamped
        {
            return Ok(ReconcileAction::Requeue);
        }
        set_condition(&mut fresh, type_, reason, message, self.ctx.now());
        match self.write_status(&fresh).await {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_conflict(&e) => Ok(ReconcileAction::Requeue),
            Err(e) => Err(e),
        }
    }

    async fn sync(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(cached) = self.svms.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        if cached.metadata.deletion_timestamp.is_some() || phase(&cached) == Phase::Finished {
            return Ok(ReconcileAction::Done);
        }
        // The cache may trail this controller's own last write (a requeue
        // right after `Succeeded`): act only on the stored migration.
        let Some(mut svm) = self.fetch(name).await? else {
            return Ok(ReconcileAction::Done);
        };
        if svm.metadata.deletion_timestamp.is_some() || phase(&svm) == Phase::Finished {
            return Ok(ReconcileAction::Done);
        }
        // Resolved on every pass: a resumed migration whose resource went
        // away fails instead of succeeding.
        let Some(target) = self.served_resource(&svm).await? else {
            // Upstream: not in the REST mapper within a minute of creation
            // -> requeue (discovery may trail a fresh CRD); only then fail.
            if let Some(left) = discovery_grace_left(&svm, self.ctx.now()) {
                return Ok(ReconcileAction::RequeueAfter(Duration::from_secs(
                    left.min(DISCOVERY_RETRY_SECS),
                )));
            }
            return self
                .finish(svm, CONDITION_FAILED, REASON_FAILED, MESSAGE_NOT_MIGRATABLE)
                .await;
        };
        if phase(&svm) == Phase::Pending {
            let Some(rv) = self
                .latest_resource_version(target.gvr.clone())
                .await?
                .filter(|rv| !rv.is_empty())
            else {
                return self
                    .finish(svm, CONDITION_FAILED, REASON_FAILED, MESSAGE_NOT_MIGRATABLE)
                    .await;
            };
            svm.status.resource_version = rv;
            set_condition(
                &mut svm,
                CONDITION_RUNNING,
                REASON_RUNNING,
                MESSAGE_RUNNING,
                self.ctx.now(),
            );
            match self.write_status(&svm).await {
                Ok(Some(updated)) => svm = updated,
                Ok(None) => return Ok(ReconcileAction::Done),
                // A concurrent writer: re-read and retry.
                Err(e) if is_conflict(&e) => return Ok(ReconcileAction::Requeue),
                Err(e) => return Err(e),
            }
        }
        if phase(&svm) != Phase::Stamped {
            return Ok(ReconcileAction::Done);
        }
        match self.rewrite_all(&target, &svm.metadata.uid).await? {
            Rewrite::Done => {
                self.finish(
                    svm,
                    CONDITION_SUCCEEDED,
                    REASON_SUCCEEDED,
                    MESSAGE_SUCCEEDED,
                )
                .await
            }
            Rewrite::Retry => Ok(ReconcileAction::Requeue),
            Rewrite::NotMigratable => {
                self.finish(svm, CONDITION_FAILED, REASON_FAILED, MESSAGE_NOT_MIGRATABLE)
                    .await
            }
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for StorageVersionMigrator<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        Box::pin(self.sync(key.name())).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::meta_v1::GroupResource;

    fn svm(group: &str, resource: &str) -> StorageVersionMigration {
        let mut s = StorageVersionMigration::default();
        "m".clone_into(&mut s.metadata.name);
        s.spec.resource = GroupResource {
            group: group.to_owned(),
            resource: resource.to_owned(),
        };
        s
    }

    #[test]
    fn phases_follow_the_status() {
        let mut s = svm("", "configmaps");
        assert_eq!(phase(&s), Phase::Pending);
        s.status.resource_version = "42".to_owned();
        set_condition(
            &mut s,
            CONDITION_RUNNING,
            REASON_RUNNING,
            MESSAGE_RUNNING,
            Time::from_unix_seconds(10),
        );
        assert_eq!(phase(&s), Phase::Stamped);
        assert!(is_condition_true(&s, CONDITION_RUNNING));
        set_condition(
            &mut s,
            CONDITION_SUCCEEDED,
            REASON_SUCCEEDED,
            MESSAGE_SUCCEEDED,
            Time::from_unix_seconds(20),
        );
        assert_eq!(phase(&s), Phase::Finished);
        // Running flipped to False with the terminal transition time.
        let running = s
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_RUNNING);
        assert_eq!(running.map(|c| c.status.as_str()), Some("False"));
        assert_eq!(
            running.map(|c| c.last_transition_time),
            Some(Time::from_unix_seconds(20))
        );
        let ok = s
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_SUCCEEDED);
        assert_eq!(ok.map(|c| c.reason.as_str()), Some(REASON_SUCCEEDED));
        assert_eq!(s.status.conditions.len(), 2);
    }

    #[test]
    fn an_already_true_condition_is_kept() {
        let mut s = svm("", "configmaps");
        set_condition(
            &mut s,
            CONDITION_FAILED,
            REASON_FAILED,
            "first",
            Time::from_unix_seconds(1),
        );
        set_condition(
            &mut s,
            CONDITION_FAILED,
            REASON_FAILED,
            "second",
            Time::from_unix_seconds(2),
        );
        assert_eq!(s.status.conditions.len(), 1);
        let c = s.status.conditions.first();
        assert_eq!(c.map(|c| c.message.as_str()), Some("first"));
        assert_eq!(phase(&s), Phase::Finished);
        // No Running condition is invented by a failure.
        assert!(
            !s.status
                .conditions
                .iter()
                .any(|c| c.type_ == CONDITION_RUNNING)
        );
    }

    #[test]
    fn discovery_grace_is_one_minute_from_creation() {
        let mut s = svm("", "foo");
        // Never stamped by a server: no grace.
        assert_eq!(discovery_grace_left(&s, Time::from_unix_seconds(100)), None);
        s.metadata.creation_timestamp = Time::from_unix_seconds(1_000);
        let at = |t: i64| discovery_grace_left(&s, Time::from_unix_seconds(t));
        assert_eq!(at(1_000), Some(60));
        assert_eq!(at(1_059), Some(1));
        // `CreationTimestamp.Add(time.Minute).After(now)` is false at +60s.
        assert_eq!(at(1_060), None);
        assert_eq!(at(5_000), None);
        // A clock behind the creation timestamp: the full window plus skew.
        assert_eq!(at(990), Some(70));
    }

    #[test]
    fn resolution_uses_group_and_resource_only() {
        let reg = ResourceRegistry::builtin();
        let cm = resolve(&reg, "", "configmaps");
        assert_eq!(cm.as_ref().map(|r| r.gvr.version.as_str()), Some("v1"));
        assert_eq!(cm.map(|r| r.namespaced), Some(true));
        assert!(resolve(&reg, "apps", "deployments").is_some());
        assert!(resolve(&reg, "", "deployments").is_none());
        assert!(resolve(&reg, "surface.invalid", "widgets").is_none());
    }

    #[test]
    fn object_not_found_distinguishes_missing_object_from_missing_route() {
        let obj_err =
            ControllerError::from(ClientError::from_status(rk_api_meta::Status::not_found(
                rk_api_meta::GroupResource::new("", "configmaps"),
                "cm-1",
            )));
        assert!(is_object_not_found(&obj_err, "cm-1"));
        assert!(!is_object_not_found(&obj_err, "cm-2"));

        let route_err =
            ControllerError::from(ClientError::from_status(rk_api_meta::Status::failure(
                404,
                "NotFound",
                "the server could not find the requested resource",
            )));
        assert!(!is_object_not_found(&route_err, "cm-1"));
        assert!(is_not_found(&route_err));
    }

    #[test]
    fn expired_continue_extracts_replacement_cursor_only_for_410() {
        let mut s = rk_api_meta::Status::expired("too old");
        s.metadata.continue_ = "inconsistent-cursor-2".to_owned();
        let err = ClientError::from_status(s);
        assert_eq!(expired_continue(&err), Some("inconsistent-cursor-2"));

        let empty = ClientError::from_status(rk_api_meta::Status::expired("too old"));
        assert_eq!(expired_continue(&empty), None);

        let not_410 =
            ClientError::from_status(rk_api_meta::Status::failure(500, "InternalError", "x"));
        assert_eq!(expired_continue(&not_410), None);
    }
}
