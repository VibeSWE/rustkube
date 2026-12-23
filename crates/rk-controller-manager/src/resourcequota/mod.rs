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
//! * Alongside admission-side atomic charging (`rk-apiserver/src/quota.rs`),
//!   this controller also replenishes on object **adds** and quota-affecting
//!   updates so `status.used` converges immediately even without the admission
//!   plugin. To match upstream's cache-sync safety (`pkg/controller/resourcequota`
//!   and `staging/src/k8s.io/apiserver/pkg/quota/v1/generic/evaluator.go:39-112`),
//!   each cached informer is read only once it has synced at least past the
//!   quota's `resourceVersion`; otherwise the sync falls back to a consistent
//!   live `LIST` so a lagging informer can never undo an atomic charge.
//! * Upstream's quota monitor keeps an informer per quotable resource.
//!   Here pods, services, claims, config maps, secrets, replication
//!   controllers and quotas are cached; any other namespaced resource named
//!   as `count/<resource>.<group>` is counted with a live `LIST`, and a
//!   quota tracking one is recalculated every [`UNCACHED_RESYNC_PERIOD`].
//! * One work queue: upstream's second `missingUsageQueue` only prioritises
//!   quotas without a status.

pub mod evaluator;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{
    ConfigMap, PersistentVolumeClaim, Pod, ReplicationController, ResourceQuota,
    ResourceQuotaStatus, Secret, Service,
};
use rk_api_resource::{DeviceClass, ResourceClaim};
use rk_client_api::{
    CollectionRef, GroupVersionResource, ListOptions, NamespaceScope, RequestContext,
    ResourceObject, RkClient,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use self::evaluator::{
    ExtendedResources, ResourceList, add, claim_matches_scope, claim_matching_resources,
    claim_usage, count, counted_resource, is_extended_resource_quota, mask, pod_matches_scope,
    pod_matching_resources, pod_usage, resource_claim_extended_usage,
    resource_claim_matching_resources, resource_claim_usage, scope_selectors,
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

/// `true` when a quota update must enqueue the quota itself for a sync.
///
/// Upstream v1.37.3 `resource_quota_controller.go` `UpdateFunc` (lines
/// 133-148) enqueues only when `spec.hard` changed and ignores every
/// status-only update ("all driven by this controller"), so a client
/// `PATCH .../status` that makes `status.hard` diverge from `spec.hard` is
/// only repaired by the next full resync (`--resource-quota-sync-period`,
/// 5 min). **Deliberate cheap divergence:** this also enqueues when the NEW
/// object's `status.hard` differs from its `spec.hard` — the same check
/// upstream `addQuota` (line 232) uses to prioritize a quota into
/// `missingUsageQueue`. The steady state never triggers it (the controller
/// writes `status.hard = spec.hard`), so the controller's own status writes
/// cause no extra recounts; only a diverging external status write is
/// repaired at once instead of after the resync period.
#[must_use]
pub fn quota_update_needs_sync(old: &ResourceQuota, new: &ResourceQuota) -> bool {
    let hard = |h: &Option<ResourceList>| h.clone().unwrap_or_default();
    let spec = hard(&new.spec.hard);
    hard(&old.spec.hard) != spec || hard(&new.status.hard) != spec
}

/// Where usage is read from (upstream `quota.ListerForResourceFunc`).
pub trait UsageSource: Send + Sync {
    /// Pods of `namespace`.
    fn pods(
        &self,
        namespace: &str,
    ) -> impl Future<Output = Result<Vec<Arc<Kube<Pod>>>, String>> + Send;

    /// Services of `namespace`.
    fn services(
        &self,
        namespace: &str,
    ) -> impl Future<Output = Result<Vec<Arc<Kube<Service>>>, String>> + Send;

    /// Claims of `namespace`.
    fn claims(
        &self,
        namespace: &str,
    ) -> impl Future<Output = Result<Vec<Arc<Kube<PersistentVolumeClaim>>>, String>> + Send;

    /// DRA `ResourceClaim`s of `namespace`.
    fn resource_claims(
        &self,
        namespace: &str,
    ) -> impl Future<Output = Result<Vec<Arc<Kube<ResourceClaim>>>, String>> + Send;

    /// Every DRA `DeviceClass`: which class backs which extended resource.
    fn device_classes(
        &self,
    ) -> impl Future<Output = Result<Vec<Arc<Kube<DeviceClass>>>, String>> + Send;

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
        match source.pods(namespace).await {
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
        match source.services(namespace).await {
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
        match source.claims(namespace).await {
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
    resource_claim_quota_usage(
        source,
        namespace,
        &hard_names,
        &scopes,
        now_unix,
        &mut usage,
        &mut matched,
        &mut errors,
    )
    .await;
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

/// Adds what the `ResourceClaim`s of `namespace` charge to `usage`.
///
/// The names of extended resources are shared with the pod evaluator, which
/// ran before: a claim adds what its pod does not charge. When they cannot be
/// computed they leave `matched` again, so the quota keeps its last value
/// instead of the pods' share alone.
#[allow(clippy::too_many_arguments)]
async fn resource_claim_quota_usage<U: UsageSource>(
    source: &U,
    namespace: &str,
    hard_names: &[String],
    scopes: &[rk_api_core::ScopedResourceSelectorRequirement],
    now_unix: i64,
    usage: &mut ResourceList,
    matched: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let mut unknown = |e: &str, names: &[String], matched: &mut Vec<String>| {
        errors.push(list_error(e));
        matched.retain(|m| !names.contains(m));
    };
    let extended_names: Vec<String> = hard_names
        .iter()
        .filter(|n| is_extended_resource_quota(n))
        .cloned()
        .collect();
    let extended = if extended_names.is_empty() {
        ExtendedResources::default()
    } else {
        match source.device_classes().await {
            Ok(classes) => ExtendedResources::new(classes.iter().map(|c| &c.0)),
            Err(e) => {
                unknown(&e, &extended_names, matched);
                ExtendedResources::default()
            }
        }
    };
    let names = resource_claim_matching_resources(hard_names, &extended);
    if names.is_empty() {
        return;
    }
    let claims = match source.resource_claims(namespace).await {
        Ok(claims) => claims,
        Err(e) => return unknown(&e, &names, matched),
    };
    // Only extended resource usage depends on the pods. A claim charges the
    // implicit name of its class even when `names` does not have it (the pod
    // evaluator matched it), so every extended name of the quota counts here.
    let pods = if extended_names.is_empty() {
        Vec::new()
    } else {
        match source.pods(namespace).await {
            Ok(pods) => pods,
            Err(e) => return unknown(&e, &names, matched),
        }
    };
    let (claims, pods): (Vec<_>, Vec<_>) = (
        claims.iter().map(|c| &c.0).collect(),
        pods.iter().map(|p| &p.0).collect(),
    );
    let charged = usage_stats(&names, scopes, claims.iter().copied(), no_scope, |claim| {
        resource_claim_extended_usage(claim, &extended, &pods, &claims, now_unix)
    });
    *usage = add(usage, &charged);
    matched.extend(names);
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

/// Whether a `ResourceClaim` may charge one of `names`, whatever device
/// classes exist.
fn tracks_resource_claims(names: &[String]) -> bool {
    names.iter().any(|n| is_extended_resource_quota(n))
        || !resource_claim_matching_resources(names, &ExtendedResources::default()).is_empty()
}

/// Whether `names` include an object count or resource the controller
/// has no cache for (see [`UNCACHED_RESYNC_PERIOD`]).
fn tracks_uncached(names: &ResourceList, has_resource_claims_cache: bool) -> bool {
    if !has_resource_claims_cache {
        let hard_names: Vec<String> = names.keys().cloned().collect();
        if !resource_claim_matching_resources(&hard_names, &ExtendedResources::default()).is_empty()
        {
            return true;
        }
    }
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
    /// DRA `ResourceClaim`s (present only when `resource.k8s.io/v1` is served;
    /// otherwise DRA quotas fall back to live `LIST` on [`UNCACHED_RESYNC_PERIOD`]).
    pub resource_claims: Option<SharedIndexInformer<Kube<ResourceClaim>>>,
    /// DRA `DeviceClass`es (present like `resource_claims`).
    pub device_classes: Option<SharedIndexInformer<Kube<DeviceClass>>>,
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

/// Pairs an informer with its lister so quota recalculation only trusts the
/// local cache once the informer has synced at least past the quota's
/// `resourceVersion` (upstream `staging/src/k8s.io/apiserver/pkg/quota/v1/generic/evaluator.go:39-112`).
struct CachedInformer<T: ResourceObject> {
    informer: SharedIndexInformer<T>,
    lister: Lister<T>,
}

impl<T: ResourceObject> CachedInformer<T> {
    fn new(informer: &SharedIndexInformer<T>) -> Self {
        Self {
            informer: informer.clone(),
            lister: informer.lister(),
        }
    }

    fn synced_at_least(&self, min_rv: Option<u64>) -> bool {
        if !self.informer.has_synced() {
            return false;
        }
        let Some(min_rv) = min_rv else {
            return false;
        };
        let rv = self.lister.last_resource_version_arc();
        parse_rv(&rv).is_some_and(|got| got >= min_rv)
    }
}

fn parse_rv(rv: &str) -> Option<u64> {
    (!rv.is_empty()).then(|| rv.parse::<u64>().ok()).flatten()
}

fn ensure_list_fresh(list_rv: &str, min_rv: Option<u64>) -> Result<(), String> {
    if let (Some(min), Some(got)) = (min_rv, parse_rv(list_rv)) {
        if got < min {
            return Err(format!(
                "list resourceVersion {got} is behind quota resourceVersion {min}"
            ));
        }
    }
    Ok(())
}

async fn live_list_typed<C, T>(
    client: &C,
    request: &RequestContext,
    namespace: &str,
    min_rv: Option<u64>,
) -> Result<Vec<Arc<Kube<T>>>, String>
where
    C: RkClient,
    T: crate::resource::ApiKind,
{
    let list = client
        .list_typed::<Kube<T>>(
            request,
            NamespaceScope::namespaced(namespace),
            &ListOptions::default(),
        )
        .await
        .map_err(|e| e.to_string())?;
    ensure_list_fresh(list.resource_version(), min_rv)?;
    Ok(list.items.into_iter().map(Arc::new).collect())
}

/// Shared informer caches + consistent live `LIST` client used to build a
/// per-reconcile [`SyncSource`] fenced to the quota's `resourceVersion`.
struct CachedSource<C> {
    client: C,
    request: RequestContext,
    registry: ResourceRegistry,
    quotas: CachedInformer<QuotaObj>,
    pods: CachedInformer<Kube<Pod>>,
    services: CachedInformer<Kube<Service>>,
    claims: CachedInformer<Kube<PersistentVolumeClaim>>,
    resource_claims: Option<CachedInformer<Kube<ResourceClaim>>>,
    device_classes: Option<CachedInformer<Kube<DeviceClass>>>,
    config_maps: CachedInformer<Kube<ConfigMap>>,
    secrets: CachedInformer<Kube<Secret>>,
    replication_controllers: CachedInformer<Kube<ReplicationController>>,
}

/// [`UsageSource`] scoped to a single `ResourceQuota` sync at `min_rv`.
/// Any cached informer behind `min_rv` (or not yet synced) falls back to a
/// consistent live `LIST` so a lagging cache never overwrites an atomic
/// admission charge.
struct SyncSource<'a, C> {
    cached: &'a CachedSource<C>,
    min_rv: Option<u64>,
}

fn len(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl<C: RkClient + Clone + 'static> UsageSource for SyncSource<'_, C> {
    async fn pods(&self, namespace: &str) -> Result<Vec<Arc<Kube<Pod>>>, String> {
        if self.cached.pods.synced_at_least(self.min_rv) {
            return Ok(self.cached.pods.lister.list_namespace(namespace));
        }
        live_list_typed::<_, Pod>(
            &self.cached.client,
            &self.cached.request,
            namespace,
            self.min_rv,
        )
        .await
    }

    async fn services(&self, namespace: &str) -> Result<Vec<Arc<Kube<Service>>>, String> {
        if self.cached.services.synced_at_least(self.min_rv) {
            return Ok(self.cached.services.lister.list_namespace(namespace));
        }
        live_list_typed::<_, Service>(
            &self.cached.client,
            &self.cached.request,
            namespace,
            self.min_rv,
        )
        .await
    }

    async fn claims(
        &self,
        namespace: &str,
    ) -> Result<Vec<Arc<Kube<PersistentVolumeClaim>>>, String> {
        if self.cached.claims.synced_at_least(self.min_rv) {
            return Ok(self.cached.claims.lister.list_namespace(namespace));
        }
        live_list_typed::<_, PersistentVolumeClaim>(
            &self.cached.client,
            &self.cached.request,
            namespace,
            self.min_rv,
        )
        .await
    }

    async fn resource_claims(
        &self,
        namespace: &str,
    ) -> Result<Vec<Arc<Kube<ResourceClaim>>>, String> {
        if let Some(cached) = &self.cached.resource_claims {
            if cached.synced_at_least(self.min_rv) {
                return Ok(cached.lister.list_namespace(namespace));
            }
        }
        live_list_typed::<_, ResourceClaim>(
            &self.cached.client,
            &self.cached.request,
            namespace,
            self.min_rv,
        )
        .await
    }

    async fn device_classes(&self) -> Result<Vec<Arc<Kube<DeviceClass>>>, String> {
        // No admission charge depends on a class, so the cache needs no
        // `min_rv` fence: a class it has not seen yet requeues the quotas.
        if let Some(cached) = &self.cached.device_classes {
            if cached.informer.has_synced() {
                return Ok(cached.lister.list_all());
            }
        }
        // An API server without `resource.k8s.io/v1` has no classes.
        let served = self
            .cached
            .registry
            .lookup_kind("resource.k8s.io/v1", "DeviceClass")
            .is_some();
        if !served {
            return Ok(Vec::new());
        }
        let list = self
            .cached
            .client
            .list_typed::<Kube<DeviceClass>>(
                &self.cached.request,
                NamespaceScope::Cluster,
                &ListOptions::default(),
            )
            .await
            .map_err(|e| e.to_string())?;
        ensure_list_fresh(list.resource_version(), self.min_rv)?;
        Ok(list.items.into_iter().map(Arc::new).collect())
    }

    async fn count(
        &self,
        group: &str,
        resource: &str,
        namespace: &str,
    ) -> Result<Option<i64>, String> {
        let cached = match (group, resource) {
            ("", "configmaps") if self.cached.config_maps.synced_at_least(self.min_rv) => {
                Some(self.cached.config_maps.lister.namespace_len(namespace))
            }
            ("", "secrets") if self.cached.secrets.synced_at_least(self.min_rv) => {
                Some(self.cached.secrets.lister.namespace_len(namespace))
            }
            ("", "resourcequotas") if self.cached.quotas.synced_at_least(self.min_rv) => {
                Some(self.cached.quotas.lister.namespace_len(namespace))
            }
            ("", "replicationcontrollers")
                if self
                    .cached
                    .replication_controllers
                    .synced_at_least(self.min_rv) =>
            {
                Some(
                    self.cached
                        .replication_controllers
                        .lister
                        .namespace_len(namespace),
                )
            }
            _ => None,
        };
        if let Some(n) = cached {
            return Ok(Some(len(n)));
        }
        let gvr = match (group, resource) {
            ("", "configmaps" | "secrets" | "resourcequotas" | "replicationcontrollers") => {
                GroupVersionResource::new("", "v1", resource)
            }
            _ => {
                let Some(info) = self
                    .cached
                    .registry
                    .namespaced()
                    .into_iter()
                    .find(|r| r.gvr.group == group && r.gvr.resource == resource)
                else {
                    return Ok(None);
                };
                info.gvr
            }
        };
        let collection = CollectionRef::new(gvr, NamespaceScope::namespaced(namespace));
        let list = self
            .cached
            .client
            .list(&self.cached.request, &collection, &ListOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        ensure_list_fresh(list.resource_version(), self.min_rv)?;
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
    quotas_tracking(&quotas.list_namespace(namespace), tracks)
}

/// The keys of `quotas` whose `status.hard` names a resource `tracks` accepts.
fn quotas_tracking(quotas: &[Arc<QuotaObj>], tracks: impl Fn(&[String]) -> bool) -> Vec<ObjectKey> {
    quotas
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
            quotas: CachedInformer::new(&inf.quotas),
            pods: CachedInformer::new(&inf.pods),
            services: CachedInformer::new(&inf.services),
            claims: CachedInformer::new(&inf.claims),
            resource_claims: inf.resource_claims.as_ref().map(CachedInformer::new),
            device_classes: inf.device_classes.as_ref().map(CachedInformer::new),
            config_maps: CachedInformer::new(&inf.config_maps),
            secrets: CachedInformer::new(&inf.secrets),
            replication_controllers: CachedInformer::new(&inf.replication_controllers),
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

        // `addQuota` / `updateFunc` ([`quota_update_needs_sync`]) /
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
                    if quota_update_needs_sync(&old.0, &new.0) {
                        vec![own]
                    } else {
                        Vec::new()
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
                        // Moves the exemption of its extended resource claim.
                        || old.0.status.extended_resource_claim_status
                            != new.0.status.extended_resource_claim_status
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

        if let Some(resource_claims) = &inf.resource_claims {
            watch_resource_claims(&ctrl, resource_claims, &quotas);
        }
        if let Some(device_classes) = &inf.device_classes {
            watch_device_classes(&ctrl, device_classes, &quotas);
        }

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
        let source = SyncSource {
            cached: &self.source,
            min_rv: parse_rv(&quota.metadata.resource_version),
        };
        let now = self.ctx.clock.now_wall_micro().unix_seconds();
        let outcome = sync_resource_quota(&source, &quota.0, now).await;
        let mut errors = outcome.errors;
        if let Some(usage) = outcome.update {
            // Upstream resourcequota-controller RBAC grants `update` without `patch`.
            match self
                .ctx
                .sink
                .update_status(
                    &self.ctx.request,
                    &Kube::new(usage),
                    &rk_client_api::UpdateOptions::default(),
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
        let has_rc_cache = self
            .source
            .resource_claims
            .as_ref()
            .is_some_and(|rc| rc.informer.has_synced());
        let uncached = quota
            .spec
            .hard
            .as_ref()
            .is_some_and(|hard| tracks_uncached(hard, has_rc_cache));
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

/// Replenishes the quotas that charge for `ResourceClaim`s.
///
/// Does not gate startup on `resource.k8s.io/v1` sync: an embedder or cluster
/// with narrowed RBAC on `resourceclaims` must still reconcile core quotas,
/// while DRA quotas fall back to live LIST (preserving authorization errors
/// for DRA quotas themselves).
fn watch_resource_claims<R: Reconciler<ObjectKey> + 'static>(
    ctrl: &Controller<ObjectKey, R>,
    informer: &SharedIndexInformer<Kube<ResourceClaim>>,
    quotas: &Lister<QuotaObj>,
) {
    let quotas = quotas.clone();
    ctrl.watch_informer_many_best_effort(
        informer,
        move |ev: &InformerEvent<Kube<ResourceClaim>>| {
            let changed = match ev {
                InformerEvent::Added(_) | InformerEvent::Deleted(_) => true,
                InformerEvent::Modified { old, new } => {
                    resource_claim_usage(&old.0) != resource_claim_usage(&new.0)
                }
                InformerEvent::Resync(_) => false,
            };
            if !changed {
                return Vec::new();
            }
            let namespace = &ev.object().metadata.namespace;
            replenish(&quotas, namespace, tracks_resource_claims)
        },
    );
}

/// Replenishes the quotas on extended resources in every namespace when a
/// class starts or stops backing one: claims of that class move into or out
/// of those quotas.
fn watch_device_classes<R: Reconciler<ObjectKey> + 'static>(
    ctrl: &Controller<ObjectKey, R>,
    informer: &SharedIndexInformer<Kube<DeviceClass>>,
    quotas: &Lister<QuotaObj>,
) {
    let quotas = quotas.clone();
    let backed = |c: &Kube<DeviceClass>| c.0.spec.extended_resource_name.clone();
    ctrl.watch_informer_many_best_effort(informer, move |ev: &InformerEvent<Kube<DeviceClass>>| {
        let changed = match ev {
            InformerEvent::Added(c) | InformerEvent::Deleted(c) => backed(c).is_some(),
            InformerEvent::Modified { old, new } => backed(old) != backed(new),
            InformerEvent::Resync(_) => false,
        };
        if !changed {
            return Vec::new();
        }
        quotas_tracking(&quotas.list_all(), |names| {
            names.iter().any(|n| is_extended_resource_quota(n))
        })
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
