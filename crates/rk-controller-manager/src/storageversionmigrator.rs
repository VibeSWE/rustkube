//! Storage version migrator (upstream `pkg/controller/storageversionmigrator`:
//! the `ResourceVersionController` plus the `SVMController`, KEP-4192, GA in
//! v1.37), keyed by `StorageVersionMigration` name:
//!
//! 1. A migration already `Succeeded=True` or `Failed=True` is final.
//! 2. Without `status.resourceVersion`, `spec.resource` is resolved through
//!    the manager's [`ResourceRegistry`] (refreshed once from the server's
//!    discovery when the resource is unknown). A resource that is not
//!    served (or cannot be listed) gets `Failed=True`
//!    ([`REASON_FAILED`]); otherwise the collection's current list
//!    `resourceVersion` (one `limit=1` list, as upstream) is stamped into
//!    `status.resourceVersion` with `Running=True` ([`REASON_RUNNING`]).
//! 3. A running migration then completes: `Running=False`,
//!    `Succeeded=True` ([`REASON_SUCCEEDED`]).
//!
//! RustKube stores every built-in and custom resource in exactly one
//! (storage) version, so every object is already encoded at the version the
//! migration asks for: the upstream per-object rewrite pass (an empty
//! server-side apply of each object) would be a no-op write and is not
//! issued. Every status write is a compare-and-swap on the observed
//! `resourceVersion` (a `409` re-reads and retries), so the controller is
//! idempotent and never reverts a terminal condition.

use rk_api_meta::{Condition, ListOptions, Time};
use rk_api_storagemigration::StorageVersionMigration;
use rk_client_api::{ClientError, CollectionRef, GroupVersionResource, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::registry::ResourceRegistry;
use crate::resource::Kube;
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

/// The served [`GroupVersionResource`] of `group` / `resource` in `registry`
/// (any served version: they share one storage and one list revision).
#[must_use]
pub fn resolve(
    registry: &ResourceRegistry,
    group: &str,
    resource: &str,
) -> Option<GroupVersionResource> {
    registry
        .all()
        .into_iter()
        .find(|r| r.gvr.group == group && r.gvr.resource == resource)
        .map(|r| r.gvr)
}

/// `true` for a list answer meaning "this resource cannot be migrated"
/// (not served any more, or not listable) rather than a transient failure.
fn not_migratable(err: &ClientError) -> bool {
    err.is_not_found() || err.is_method_not_allowed()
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
    async fn served_gvr(
        &self,
        svm: &StorageVersionMigration,
    ) -> Result<Option<GroupVersionResource>, ControllerError> {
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

    async fn sync(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(cached) = self.svms.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        if cached.metadata.deletion_timestamp.is_some() {
            return Ok(ReconcileAction::Done);
        }
        let mut svm: SvmObj = (*cached).clone();
        if phase(&svm) == Phase::Pending {
            let rv = match self.served_gvr(&svm).await? {
                Some(gvr) => self.latest_resource_version(gvr).await?,
                None => None,
            };
            let now = self.ctx.now();
            match rv {
                Some(rv) if !rv.is_empty() => {
                    svm.status.resource_version = rv;
                    set_condition(
                        &mut svm,
                        CONDITION_RUNNING,
                        REASON_RUNNING,
                        MESSAGE_RUNNING,
                        now,
                    );
                }
                _ => {
                    set_condition(
                        &mut svm,
                        CONDITION_FAILED,
                        REASON_FAILED,
                        MESSAGE_NOT_MIGRATABLE,
                        now,
                    );
                }
            }
            match self.write_status(&svm).await {
                Ok(Some(updated)) => svm = updated,
                Ok(None) => return Ok(ReconcileAction::Done),
                // A concurrent writer: re-read through the cache and retry.
                Err(e) if is_conflict(&e) => return Ok(ReconcileAction::Requeue),
                Err(e) => return Err(e),
            }
        }
        if phase(&svm) != Phase::Stamped {
            return Ok(ReconcileAction::Done);
        }
        // Every object of the resource already sits at its single storage
        // version (see the module documentation): the migration is complete.
        set_condition(
            &mut svm,
            CONDITION_SUCCEEDED,
            REASON_SUCCEEDED,
            MESSAGE_SUCCEEDED,
            self.ctx.now(),
        );
        match self.write_status(&svm).await {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_conflict(&e) => Ok(ReconcileAction::Requeue),
            Err(e) => Err(e),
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
    fn resolution_uses_group_and_resource_only() {
        let reg = ResourceRegistry::builtin();
        let cm = resolve(&reg, "", "configmaps");
        assert_eq!(cm.map(|g| g.version), Some("v1".to_owned()));
        assert!(resolve(&reg, "apps", "deployments").is_some());
        assert!(resolve(&reg, "", "deployments").is_none());
        assert!(resolve(&reg, "surface.invalid", "widgets").is_none());
    }
}
