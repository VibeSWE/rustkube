//! `resourcequota-controller` (upstream `pkg/controller/resourcequota`):
//! recalculates `ResourceQuota.status` — `hard` mirrors `spec.hard`, `used`
//! is what the namespace's objects currently charge.
//!
//! * [`sync_resource_quota`] is `syncResourceQuota`: usage comes from the
//!   [`evaluator`]s (pods, services, claims, object counts), is masked to
//!   the resources the quota limits, and `/status` is written only when
//!   `hard` or `used` differ from what is stored. A resource whose objects
//!   cannot be listed keeps its previous `used` value, the rest of the
//!   status is still written and the sync fails (retried with backoff).
//! * Every quota is recalculated every [`DEFAULT_RESYNC_PERIOD`]
//!   (`--resource-quota-sync-period`), on its own add and `spec.hard`
//!   change, and when a counted object goes away (`replenishQuota`).
//!
//! # Deviations from upstream
//!
//! * **No admission-side accounting exists in RustKube** (the
//!   `ResourceQuota` admission plugin both enforces `hard` and charges
//!   `used` synchronously on create). So this controller also replenishes
//!   on object **adds** and on any update that changes what the object
//!   charges, where upstream only reacts to deletes and to the few updates
//!   that release quota. `status.used` therefore converges within one
//!   reconcile instead of waiting for the full resync, but nothing rejects
//!   a request that exceeds `hard`.
//! * Upstream's quota monitor keeps an informer per quotable resource.
//!   Here pods, services, claims, config maps, secrets, replication
//!   controllers and quotas are cached; any other namespaced resource named
//!   as `count/<resource>.<group>` is counted with a live `LIST`, and a
//!   quota tracking one is recalculated every [`UNCACHED_RESYNC_PERIOD`].
//! * One work queue: upstream's second `missingUsageQueue` only prioritises
//!   quotas without a status.
//! * DRA `ResourceClaim` quota (`resource_claims.go`) is not evaluated.

pub mod evaluator;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{
    ConfigMap, PersistentVolumeClaim, Pod, ReplicationController, ResourceQuota,
    ResourceQuotaStatus, Secret, Service,
};
use rk_client_api::{
    CollectionRef, ListOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use self::evaluator::{
    ResourceList, claim_matches_scope, claim_matching_resources, claim_usage, count,
    counted_resource, mask, pod_matches_scope, pod_matching_resources, pod_usage, scope_selectors,
    service_matching_resources, service_usage, usage_stats,
};
use crate::registry::ResourceRegistry;
use crate::resource::Kube;
use crate::util::{ControllerContext, is_not_found};

/// `--resource-quota-sync-period`: full recalculation of every quota.
pub const DEFAULT_RESYNC_PERIOD: Duration = Duration::from_secs(5 * 60);

/// Recalculation period of a quota that counts a resource this controller
/// has no cache for (see the module docs).
pub const UNCACHED_RESYNC_PERIOD: Duration = Duration::from_secs(10);

/// Cached `ResourceQuota`.
pub type QuotaObj = Kube<ResourceQuota>;

/// Where usage is read from (upstream `quota.ListerForResourceFunc`).
pub trait UsageSource: Send + Sync {
    /// Pods of `namespace`.
    ///
    /// # Errors
    /// The pods cannot be listed.
    fn pods(&self, namespace: &str) -> Result<Vec<Arc<Kube<Pod>>>, String>;

    /// Services of `namespace`.
    ///
    /// # Errors
    /// The services cannot be listed.
    fn services(&self, namespace: &str) -> Result<Vec<Arc<Kube<Service>>>, String>;

    /// Claims of `namespace`.
    ///
    /// # Errors
    /// The claims cannot be listed.
    fn claims(&self, namespace: &str) -> Result<Vec<Arc<Kube<PersistentVolumeClaim>>>, String>;

    /// Number of `resource.group` objects in `namespace`; `Ok(None)` when
    /// the resource is not a known namespaced resource (upstream: no
    /// evaluator, so the quota's entry is left alone).
    fn count(
        &self,
        group: &str,
        resource: &str,
        namespace: &str,
    ) -> impl Future<Output = Result<Option<i64>, String>> + Send;
}

/// `fmt.Errorf("failed to list content: %v", err)`.
fn list_error(err: &str) -> String {
    format!("failed to list content: {err}")
}

/// `generic.MatchesNoScopeFunc`: only pods have scopes, so a scoped quota
/// charges nothing for any other kind.
fn no_scope<T>(
    _scope: &rk_api_core::ScopedResourceSelectorRequirement,
    _item: &T,
) -> Result<bool, String> {
    Ok(false)
}

/// `quota.CalculateUsage`: the observed usage of every resource in `hard`
/// some evaluator tracks, plus the errors of the evaluators that could not
/// list (their resources are left out of the result).
pub async fn calculate_usage<U: UsageSource>(
    source: &U,
    quota: &ResourceQuota,
    hard: &ResourceList,
    now_unix: i64,
) -> (ResourceList, Vec<String>) {
    let namespace = quota.metadata.namespace.as_str();
    let hard_names: Vec<String> = hard.keys().cloned().collect();
    let scopes = scope_selectors(&quota.spec.scopes, quota.spec.scope_selector.as_deref());
    let mut usage = ResourceList::new();
    let mut matched = Vec::new();
    let mut errors = Vec::new();

    let names = pod_matching_resources(&hard_names);
    if !names.is_empty() {
        match source.pods(namespace) {
            Ok(items) => {
                usage.extend(usage_stats(
                    &names,
                    &scopes,
                    items.iter().map(|p| &p.0),
                    pod_matches_scope,
                    |pod| pod_usage(pod, now_unix),
                ));
                matched.extend(names);
            }
            Err(e) => errors.push(list_error(&e)),
        }
    }
    let names = service_matching_resources(&hard_names);
    if !names.is_empty() {
        match source.services(namespace) {
            Ok(items) => {
                usage.extend(usage_stats(
                    &names,
                    &scopes,
                    items.iter().map(|s| &s.0),
                    no_scope,
                    service_usage,
                ));
                matched.extend(names);
            }
            Err(e) => errors.push(list_error(&e)),
        }
    }
    let names = claim_matching_resources(&hard_names);
    if !names.is_empty() {
        match source.claims(namespace) {
            Ok(items) => {
                usage.extend(usage_stats(
                    &names,
                    &scopes,
                    items.iter().map(|c| &c.0),
                    claim_matches_scope,
                    claim_usage,
                ));
                matched.extend(names);
            }
            Err(e) => errors.push(list_error(&e)),
        }
    }
    // Object counts: one evaluator per `(group, resource)`, charging the
    // `count/…` name and its legacy alias alike.
    let mut counted: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for name in &hard_names {
        if let Some(target) = counted_resource(name) {
            counted.entry(target).or_default().push(name.as_str());
        }
    }
    for ((group, resource), names) in counted {
        match source.count(group, resource, namespace).await {
            Ok(Some(n)) => {
                let n = if scopes.is_empty() { n } else { 0 };
                for name in names {
                    usage.insert(name.to_owned(), count(n));
                    matched.push(name.to_owned());
                }
            }
            Ok(None) => {}
            Err(e) => errors.push(list_error(&e)),
        }
    }
    (mask(&usage, &matched), errors)
}

/// Outcome of [`sync_resource_quota`].
#[derive(Debug, Default)]
pub struct QuotaSync {
    /// The quota to `PUT …/status`, when its status has to change.
    pub update: Option<ResourceQuota>,
    /// Usage calculation errors (the sync failed, even if `update` is set).
    pub errors: Vec<String>,
}

/// `syncResourceQuota`.
pub async fn sync_resource_quota<U: UsageSource>(
    source: &U,
    quota: &ResourceQuota,
    now_unix: i64,
) -> QuotaSync {
    let hard = quota.spec.hard.clone().unwrap_or_default();
    let previous = quota.status.used.clone().unwrap_or_default();
    // The quota is dirty when any hard limit differs from the status, and
    // on the first sync (usage is not tracked yet).
    let limits_dirty = quota.status.hard.as_ref().unwrap_or(&ResourceList::new()) != &hard;
    let unsynced = quota.status.hard.is_none() || quota.status.used.is_none();

    let (new_usage, errors) = calculate_usage(source, quota, &hard, now_unix).await;
    // Past observations are kept for resources that could not be measured;
    // `used` names exactly the resources with a hard limit it knows about.
    let mut used = previous.clone();
    used.extend(new_usage);
    let hard_names: Vec<String> = hard.keys().cloned().collect();
    let used = mask(&used, &hard_names);

    let dirty = limits_dirty || unsynced || used != previous;
    let update = dirty.then(|| {
        let mut usage = quota.clone();
        usage.status = ResourceQuotaStatus {
            hard: Some(hard),
            used: Some(used),
        };
        usage
    });
    QuotaSync { update, errors }
}

/// Whether `names` include an object count of a resource the controller
/// has no cache for (see [`UNCACHED_RESYNC_PERIOD`]).
fn tracks_uncached(names: &ResourceList) -> bool {
    names.keys().any(|name| {
        counted_resource(name).is_some_and(|(group, resource)| {
            !(group.is_empty() && evaluator::LEGACY_COUNT_ALIASES.contains(&resource))
        })
    })
}

/// Informers the controller reads.
#[derive(Clone)]
pub struct QuotaInformers {
    /// ResourceQuotas.
    pub quotas: SharedIndexInformer<QuotaObj>,
    /// Pods (shared).
    pub pods: SharedIndexInformer<Kube<Pod>>,
    /// Services (shared).
    pub services: SharedIndexInformer<Kube<Service>>,
    /// PersistentVolumeClaims.
    pub claims: SharedIndexInformer<Kube<PersistentVolumeClaim>>,
    /// ConfigMaps (shared).
    pub config_maps: SharedIndexInformer<Kube<ConfigMap>>,
    /// Secrets (shared).
    pub secrets: SharedIndexInformer<Kube<Secret>>,
    /// ReplicationControllers.
    pub replication_controllers: SharedIndexInformer<Kube<ReplicationController>>,
}

impl core::fmt::Debug for QuotaInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuotaInformers").finish_non_exhaustive()
    }
}

/// [`UsageSource`] over the shared caches, with a live `LIST` for every
/// other registered namespaced resource.
struct CachedSource<C> {
    client: C,
    request: RequestContext,
    registry: ResourceRegistry,
    quotas: Lister<QuotaObj>,
    pods: Lister<Kube<Pod>>,
    services: Lister<Kube<Service>>,
    claims: Lister<Kube<PersistentVolumeClaim>>,
    config_maps: Lister<Kube<ConfigMap>>,
    secrets: Lister<Kube<Secret>>,
    replication_controllers: Lister<Kube<ReplicationController>>,
}

fn len(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl<C: RkClient + Clone + 'static> UsageSource for CachedSource<C> {
    fn pods(&self, namespace: &str) -> Result<Vec<Arc<Kube<Pod>>>, String> {
        Ok(self.pods.list_namespace(namespace))
    }

    fn services(&self, namespace: &str) -> Result<Vec<Arc<Kube<Service>>>, String> {
        Ok(self.services.list_namespace(namespace))
    }

    fn claims(&self, namespace: &str) -> Result<Vec<Arc<Kube<PersistentVolumeClaim>>>, String> {
        Ok(self.claims.list_namespace(namespace))
    }

    async fn count(
        &self,
        group: &str,
        resource: &str,
        namespace: &str,
    ) -> Result<Option<i64>, String> {
        let cached = match (group, resource) {
            ("", "configmaps") => Some(self.config_maps.list_namespace(namespace).len()),
            ("", "secrets") => Some(self.secrets.list_namespace(namespace).len()),
            ("", "resourcequotas") => Some(self.quotas.list_namespace(namespace).len()),
            ("", "replicationcontrollers") => {
                Some(self.replication_controllers.list_namespace(namespace).len())
            }
            _ => None,
        };
        if let Some(n) = cached {
            return Ok(Some(len(n)));
        }
        let Some(info) = self
            .registry
            .namespaced()
            .into_iter()
            .find(|r| r.gvr.group == group && r.gvr.resource == resource)
        else {
            return Ok(None);
        };
        let collection = CollectionRef::new(info.gvr, NamespaceScope::namespaced(namespace));
        let list = self
            .client
            .list(&self.request, &collection, &ListOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        Ok(Some(len(list.items.len())))
    }
}

/// The `resourcequota-controller` (keyed `namespace/name`).
pub struct ResourceQuotaController<C, S> {
    ctx: ControllerContext<C, S>,
    quotas: Lister<QuotaObj>,
    source: CachedSource<C>,
    resync: Duration,
    uncached_resync: Duration,
}

impl<C, S> core::fmt::Debug for ResourceQuotaController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResourceQuotaController")
            .finish_non_exhaustive()
    }
}

/// `replenishQuota`: the namespace's quotas whose `status.hard` names a
/// resource `tracks` accepts.
fn replenish(
    quotas: &Lister<QuotaObj>,
    namespace: &str,
    tracks: impl Fn(&[String]) -> bool,
) -> Vec<ObjectKey> {
    quotas
        .list_namespace(namespace)
        .iter()
        .filter(|q| {
            let names: Vec<String> = q
                .status
                .hard
                .iter()
                .flatten()
                .map(|(n, _)| n.clone())
                .collect();
            tracks(&names)
        })
        .map(|q| ObjectKey::namespaced(&q.metadata.namespace, &q.metadata.name))
        .collect()
}

/// Whether `names` hold the object count of core `resource`.
fn counts(names: &[String], resource: &str) -> bool {
    names
        .iter()
        .any(|n| counted_resource(n) == Some(("", resource)))
}

impl<C, S> ResourceQuotaController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller over the shared caches; `registry` resolves
    /// `count/<resource>.<group>` names of uncached resources.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        inf: &QuotaInformers,
        registry: ResourceRegistry,
    ) -> Self {
        let source = CachedSource {
            client: ctx.client.clone(),
            request: ctx.request.clone(),
            registry,
            quotas: inf.quotas.lister(),
            pods: inf.pods.lister(),
            services: inf.services.lister(),
            claims: inf.claims.lister(),
            config_maps: inf.config_maps.lister(),
            secrets: inf.secrets.lister(),
            replication_controllers: inf.replication_controllers.lister(),
        };
        Self {
            ctx,
            quotas: inf.quotas.lister(),
            source,
            resync: DEFAULT_RESYNC_PERIOD,
            uncached_resync: UNCACHED_RESYNC_PERIOD,
        }
    }

    /// Overrides `--resource-quota-sync-period` (and the period of quotas
    /// counting an uncached resource, when shorter).
    #[must_use]
    pub fn with_resync_period(mut self, period: Duration) -> Self {
        self.resync = period;
        self.uncached_resync = self.uncached_resync.min(period);
        self
    }

    /// Builds the informer-wired [`Controller`].
    ///
    /// # Errors
    /// [`ControllerError`] when the controller cannot be constructed.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &QuotaInformers,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let quotas = self.quotas.clone();
        let clock = self.ctx.clock.clone();
        let ctrl = Controller::new(self, config)?;

        // `addQuota` / `updateFunc` (only a `spec.hard` change matters) /
        // delete; a quota is itself counted by its siblings.
        let q = quotas.clone();
        ctrl.watch_informer_many(&inf.quotas, move |ev: &InformerEvent<QuotaObj>| {
            let quota = ev.object();
            let ns = &quota.metadata.namespace;
            let own = ObjectKey::namespaced(ns, &quota.metadata.name);
            let siblings = || replenish(&q, ns, |names| counts(names, "resourcequotas"));
            match ev {
                InformerEvent::Added(_) => {
                    let mut keys = siblings();
                    keys.push(own);
                    keys
                }
                InformerEvent::Modified { old, new } => {
                    if old.spec.hard.clone().unwrap_or_default()
                        == new.spec.hard.clone().unwrap_or_default()
                    {
                        Vec::new()
                    } else {
                        vec![own]
                    }
                }
                InformerEvent::Deleted(_) => siblings(),
                InformerEvent::Resync(_) => Vec::new(),
            }
        });

        let q = quotas.clone();
        ctrl.watch_informer_many(&inf.pods, move |ev: &InformerEvent<Kube<Pod>>| {
            let changed = match ev {
                InformerEvent::Added(_) | InformerEvent::Deleted(_) => true,
                InformerEvent::Modified { old, new } => {
                    let now = clock.now_wall_micro().unix_seconds();
                    pod_usage(&old.0, now) != pod_usage(&new.0, now)
                        || evaluator::is_terminating(&old.0) != evaluator::is_terminating(&new.0)
                        || evaluator::is_best_effort(&old.0) != evaluator::is_best_effort(&new.0)
                }
                InformerEvent::Resync(_) => false,
            };
            if !changed {
                return Vec::new();
            }
            replenish(&q, &ev.object().metadata.namespace, |names| {
                !pod_matching_resources(names).is_empty()
            })
        });

        let q = quotas.clone();
        ctrl.watch_informer_many(&inf.services, move |ev: &InformerEvent<Kube<Service>>| {
            let changed = match ev {
                InformerEvent::Added(_) | InformerEvent::Deleted(_) => true,
                InformerEvent::Modified { old, new } => {
                    service_usage(&old.0) != service_usage(&new.0)
                }
                InformerEvent::Resync(_) => false,
            };
            if !changed {
                return Vec::new();
            }
            replenish(&q, &ev.object().metadata.namespace, |names| {
                !service_matching_resources(names).is_empty()
            })
        });

        let q = quotas.clone();
        ctrl.watch_informer_many(
            &inf.claims,
            move |ev: &InformerEvent<Kube<PersistentVolumeClaim>>| {
                let changed = match ev {
                    InformerEvent::Added(_) | InformerEvent::Deleted(_) => true,
                    InformerEvent::Modified { old, new } => {
                        claim_update_affects_quota(&old.0, &new.0)
                    }
                    InformerEvent::Resync(_) => false,
                };
                if !changed {
                    return Vec::new();
                }
                replenish(&q, &ev.object().metadata.namespace, |names| {
                    !claim_matching_resources(names).is_empty()
                })
            },
        );

        watch_counted(&ctrl, &inf.config_maps, &quotas, "configmaps");
        watch_counted(&ctrl, &inf.secrets, &quotas, "secrets");
        watch_counted(
            &ctrl,
            &inf.replication_controllers,
            &quotas,
            "replicationcontrollers",
        );
        Ok(ctrl)
    }

    /// `syncResourceQuotaFromKey`.
    async fn sync(&self, ns: &str, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(quota) = self.quotas.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        let now = self.ctx.clock.now_wall_micro().unix_seconds();
        let outcome = sync_resource_quota(&self.source, &quota.0, now).await;
        let mut errors = outcome.errors;
        if let Some(usage) = outcome.update {
            match self
                .ctx
                .sink
                .update_status(
                    &self.ctx.request,
                    &Kube::new(usage),
                    &UpdateOptions::default(),
                )
                .await
            {
                Ok(_) => {}
                Err(e) if is_not_found(&e) => return Ok(ReconcileAction::Done),
                Err(e) => errors.push(e.to_string()),
            }
        }
        if !errors.is_empty() {
            return Err(ControllerError::reconcile(errors.join("; ")));
        }
        let uncached = quota.spec.hard.as_ref().is_some_and(tracks_uncached);
        Ok(ReconcileAction::RequeueAfter(if uncached {
            self.uncached_resync
        } else {
            self.resync
        }))
    }
}

/// Returns `true` when a PVC update changes either its charged quota usage or
/// its referenced `VolumeAttributesClass` set (which can move the PVC into or
/// out of a `VolumeAttributesClass`-scoped `ResourceQuota`).
pub(crate) fn claim_update_affects_quota(
    old: &PersistentVolumeClaim,
    new: &PersistentVolumeClaim,
) -> bool {
    claim_usage(old) != claim_usage(new)
        || evaluator::referenced_volume_attributes_class_names(old)
            != evaluator::referenced_volume_attributes_class_names(new)
}

/// Replenishes the quotas counting core `resource` whenever one of its
/// objects is added or deleted.
fn watch_counted<T, R>(
    ctrl: &Controller<ObjectKey, R>,
    informer: &SharedIndexInformer<Kube<T>>,
    quotas: &Lister<QuotaObj>,
    resource: &'static str,
) where
    T: crate::resource::ApiKind,
    R: Reconciler<ObjectKey> + 'static,
{
    let quotas = quotas.clone();
    ctrl.watch_informer_many(informer, move |ev: &InformerEvent<Kube<T>>| match ev {
        InformerEvent::Added(obj) | InformerEvent::Deleted(obj) => {
            replenish(&quotas, &obj.meta().namespace, |names| {
                counts(names, resource)
            })
        }
        InformerEvent::Modified { .. } | InformerEvent::Resync(_) => Vec::new(),
    });
}

impl<C, S> Reconciler<ObjectKey> for ResourceQuotaController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        Box::pin(self.sync(key.namespace(), key.name())).await
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
