//! Built-in admission (`rk_admission::AdmissionChain`) integration, plus
//! out-of-tree [`AdmissionPlugin`]s run after it (upstream webhook / policy
//! position), and `CONNECT` admission of the connect subresources
//! ([`ApiPipeline::admit_connect`]).
//!
//! Dynamic admission ([`crate::webhook`]: admission webhooks and
//! `Mutating` / `ValidatingAdmissionPolicy`) runs after the built-in chain
//! and plugins of each phase for typed objects and custom resources
//! (`CREATE` / `UPDATE`; `DELETE` through mutating webhooks — veto only —
//! and the validating hooks), `/scale` writes (`autoscaling/v1 Scale`),
//! `serviceaccounts/token` (`TokenRequest`) and `CONNECT` options
//! (`PodExecOptions`, …). `pods/binding` / `pods/eviction` payloads and
//! review objects are admitted by the built-in chain and plugins only.
//!
//! The chain is synchronous; the cluster state it consults (namespace
//! phase, the pod's ServiceAccount, namespace LimitRanges for Pods **and**
//! PersistentVolumeClaims, PriorityClasses) is prefetched asynchronously
//! into a [`Snapshot`] before the call. Storage list / decode errors while
//! building the snapshot fail the request (they are never silently treated
//! as "no state").

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rk_admission::plugins::MIRROR_POD_ANNOTATION_KEY;
use rk_admission::plugins::default_storage_class::{
    BETA_IS_DEFAULT_STORAGE_CLASS_ANNOTATION, IS_DEFAULT_STORAGE_CLASS_ANNOTATION,
};
use rk_admission::plugins::pod_security;
use rk_admission::plugins::service_account::DEFAULT_SERVICE_ACCOUNT_NAME as DEFAULT_SERVICE_ACCOUNT;
use rk_admission::{
    AdmissionAttributes, AdmissionError, AdmissionObject, AdmissionOperation, AdmissionOutcome,
    AdmissionPhase, BuiltinPlugin, ClusterStateLookup, ConnectOptions, IngressClassInfo,
    NamespaceState, PriorityClassInfo, RuntimeClassInfo, ServiceAccountInfo, StateNeeds,
    StorageClassInfo, select_default_storage_class,
};
use rk_api_authentication::TokenRequest;
use rk_api_core::{
    Binding, LimitRange, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod,
    ServiceAccount,
};
use rk_api_meta::ObjectMeta;
use rk_api_networking::IngressClass;
use rk_api_node::RuntimeClass;
use rk_api_policy::Eviction;
use rk_api_scheduling::PriorityClass;
use rk_api_storage::{CSIDriver, StorageClass};
use rk_client_api::Identity;
use rk_client_api::{GroupVersionResource, Subresource};
use rk_store_api::KvStore;

use serde_json::Value;

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::{ApiPipeline, WatchedPrefixCache, WriteOpts, decode_stored};
use crate::registry::{self, ResourceDef};
use crate::watch::ThreadAlarm;
use crate::webhook::dispatch::{Retype, TypedRetype, from_value, to_value};

/// An admission plugin configured on an [`ApiPipeline`]
/// ([`ApiPipeline::with_admission_plugin`]). Plugins run, in registration
/// order, after the built-in chain of the same phase, for every admitted
/// operation — `CREATE`, `UPDATE`, `DELETE` and `CONNECT` (`pods/exec`,
/// `pods/attach`, `pods/portforward`, `pods/proxy`, `services/proxy`,
/// `nodes/proxy`, whose object is an [`AdmissionObject::Connect`] carrying
/// the decoded connect options, e.g. `PodExecOptions`; a mutating plugin may
/// rewrite them). Any error rejects the request with the error's `Status`.
pub trait AdmissionPlugin: Send + Sync + 'static {
    /// Optional stable plugin identifier (used by internal loopbacks that
    /// intentionally omit a specific external-only guard plugin).
    fn name(&self) -> Option<&str> {
        None
    }

    /// Mutating phase.
    ///
    /// # Errors
    /// The rejection.
    fn admit(
        &self,
        attrs: &AdmissionAttributes,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        let _unused = (attrs, obj, old);
        Ok(())
    }

    /// Validating phase.
    ///
    /// # Errors
    /// The rejection.
    fn validate(
        &self,
        attrs: &AdmissionAttributes,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        let _unused = (attrs, obj, old);
        Ok(())
    }
}

fn rejected(e: &AdmissionError) -> ApiError {
    ApiError::from_status(e.to_status())
}

#[cold]
#[inline(never)]
fn ingress_class_lookup_forbidden(name: &str, err: &ApiError) -> ApiError {
    rejected(&AdmissionError::forbidden(
        rk_admission::plugins::default_ingress_class::PLUGIN_NAME,
        rk_api_meta::GroupResource::new("networking.k8s.io", "ingresses"),
        name,
        err.message(),
    ))
}

/// `(group, version, resource)` of an admitted request.
pub(crate) type Gvr<'a> = (&'a str, &'a str, &'a str);

/// Route identity of a `Binding` CREATE request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BindingRoute {
    /// `POST /api/v1/namespaces/{ns}/pods/{name}/binding`
    PodSubresource,
    /// `POST /api/v1/namespaces/{ns}/bindings`
    LegacyBindings,
}

impl BindingRoute {
    const fn gvr(self) -> Gvr<'static> {
        match self {
            Self::PodSubresource => ("", "v1", "pods"),
            Self::LegacyBindings => ("", "v1", "bindings"),
        }
    }

    const fn subresource(self) -> &'static str {
        match self {
            Self::PodSubresource => "binding",
            Self::LegacyBindings => "",
        }
    }
}

/// Request coordinates handed to the admission chain.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Admit<'a> {
    pub(crate) op: AdmissionOperation,
    pub(crate) ns: &'a str,
    pub(crate) name: &'a str,
    pub(crate) sub: &'a str,
    /// A create's namespace pinned at the single storage read its commit
    /// compares against (see `ApiPipeline::create`): admission evaluates
    /// exactly this state instead of re-reading the namespace, so
    /// `NamespaceLifecycle` can never admit a namespace the commit fence
    /// did not observe. `None`: read the namespace live.
    pub(crate) ns_pin: Option<&'a NamespacePin>,
}

/// The namespace state a create was admitted against, read once together
/// with the storage revision its create transaction asserts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NamespacePin {
    /// Lifecycle state of the namespace at the pinned revision; `None`
    /// when it was absent (`NamespaceLifecycle` then rejects with `404`).
    pub(crate) state: Option<NamespaceState>,
    /// `metadata.labels` of the namespace at the same pinned read
    /// (`PodSecurity` evaluates them in place of a live re-read).
    pub(crate) labels: Option<BTreeMap<String, String>>,
}

const MAX_CACHED_LIMIT_RANGE_NAMESPACES: usize = 256;

type NsLimitRangeMap<W> = HashMap<String, (W, Arc<[LimitRange]>)>;

struct NsLimitRangeCache<W> {
    by_ns: std::sync::Mutex<NsLimitRangeMap<W>>,
}

impl<W> NsLimitRangeCache<W> {
    fn new() -> Self {
        Self {
            by_ns: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn get_if_fresh<S: KvStore<Watch = W>>(&self, store: &S, ns: &str) -> Option<Arc<[LimitRange]>>
    where
        W: rk_store_api::WatchCursor,
    {
        let mut guard = self
            .by_ns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (cursor, val) = guard.get_mut(ns)?;
        let head = store.current_revision();
        let progress = store.watch_progress_revision();
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        loop {
            match cursor.poll_event(&mut cx) {
                core::task::Poll::Pending => {
                    if cursor.is_closed() {
                        guard.remove(ns);
                        return None;
                    }
                    if cursor
                        .confirmed_progress(progress)
                        .is_some_and(|c| c >= head)
                    {
                        return Some(Arc::clone(val));
                    }
                    return None;
                }
                core::task::Poll::Ready(Ok(rk_store_api::WatchEvent::Bookmark { .. })) => {}
                core::task::Poll::Ready(_) => {
                    guard.remove(ns);
                    return None;
                }
            }
        }
    }

    fn set(&self, ns: String, cursor: W, val: Arc<[LimitRange]>) {
        let mut guard = self
            .by_ns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_CACHED_LIMIT_RANGE_NAMESPACES && !guard.contains_key(&ns) {
            if let Some(evict) = guard.keys().next().cloned() {
                guard.remove(&evict);
            }
        }
        guard.insert(ns, (cursor, val));
    }
}

/// Watch-backed caches of cluster-wide and per-namespace admission reference
/// data (`PriorityClass`, `StorageClass`, `IngressClass`, `LimitRange`),
/// invalidated automatically whenever those prefixes change in MVCC storage.
pub(crate) struct AdmissionCache<W> {
    priority_classes: WatchedPrefixCache<W, [PriorityClassInfo]>,
    storage_classes: WatchedPrefixCache<W, [StorageClassInfo]>,
    ingress_classes: WatchedPrefixCache<W, [IngressClassInfo]>,
    limit_ranges: NsLimitRangeCache<W>,
}

impl<W> AdmissionCache<W> {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            priority_classes: WatchedPrefixCache::new(),
            storage_classes: WatchedPrefixCache::new(),
            ingress_classes: WatchedPrefixCache::new(),
            limit_ranges: NsLimitRangeCache::new(),
        }
    }
}

/// Lookups of a missing `default` ServiceAccount before Pod admission
/// refuses it (upstream `getServiceAccount`'s `numAttempts`).
pub(crate) const DEFAULT_SA_LOOKUPS: u32 = 10;

/// Upstream's `rand.Int63n(100) + 100` ms between those lookups: 100–199 ms,
/// jittered from the clock's sub-second nanoseconds.
fn default_sa_retry_interval() -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    Duration::from_millis(100 + u64::from(nanos % 100))
}
/// Prefetched, read-only cluster state for one admission call.
#[derive(Debug, Default)]
pub(crate) struct Snapshot {
    /// Storage revision observed before prefetching; validating admission only
    /// reuses storage-derived fields when the store revision has not advanced.
    captured_rev: Option<rk_store_api::Revision>,
    namespace: Option<(String, NamespaceState)>,
    /// `metadata.labels` of [`Self::namespace`] (`PodSecurity` policy).
    namespace_labels: Option<BTreeMap<String, String>>,
    /// Whether `namespace` was already populated (even if absent).
    namespace_loaded: bool,
    /// The Pods of a namespace whose `pod-security.kubernetes.io/enforce`
    /// level an update may tighten (`PodSecurity` warnings).
    pods: Vec<Pod>,
    pods_loaded: bool,
    service_account: Option<(String, String, ServiceAccountInfo)>,
    sa_checked: Option<(String, String)>,
    pod: Option<(String, String, Pod)>,
    /// The `Node` a Pod's `kind: Node` owner reference names (mirror Pods:
    /// `NodeRestriction` verifies the owner UID against it).
    node: Option<Box<Node>>,
    node_checked: Option<String>,
    limit_ranges: Option<Arc<[LimitRange]>>,
    priority_classes: Option<Arc<[PriorityClassInfo]>>,
    ingress_classes: Option<Arc<[IngressClassInfo]>>,
    runtime_class: Option<RuntimeClassInfo>,
    rc_checked: Option<String>,
    storage_classes: Option<Arc<[StorageClassInfo]>>,
    pvcs: BTreeMap<(String, String), PersistentVolumeClaim>,
    pvs: BTreeMap<String, PersistentVolume>,
    csi_driver_audiences: BTreeMap<String, BTreeSet<String>>,
    /// The `(namespace, ServiceAccount, audience)` a node may request tokens
    /// for by an explicit grant ([`ApiPipeline::authorize_node_audience`]).
    node_audience: Option<(String, String, String)>,
}

fn pc_info(pc: &PriorityClass) -> PriorityClassInfo {
    PriorityClassInfo {
        name: pc.metadata.name.clone(),
        value: pc.value,
        global_default: pc.global_default,
        preemption_policy: pc.preemption_policy.clone(),
    }
}

fn rc_info(rc: &RuntimeClass) -> RuntimeClassInfo {
    RuntimeClassInfo {
        name: rc.metadata.name.clone(),
        handler: rc.handler.clone(),
        has_overhead: rc.overhead.is_some(),
        overhead_pod_fixed: rc.overhead.as_deref().and_then(|o| o.pod_fixed.clone()),
        has_scheduling: rc.scheduling.is_some(),
        node_selector: rc
            .scheduling
            .as_deref()
            .and_then(|s| s.node_selector.clone()),
        tolerations: rc
            .scheduling
            .as_deref()
            .map(|s| s.tolerations.clone())
            .unwrap_or_default(),
    }
}

fn sc_info(sc: &StorageClass) -> StorageClassInfo {
    let is_default = sc.metadata.annotations.as_ref().is_some_and(|a| {
        a.get(IS_DEFAULT_STORAGE_CLASS_ANNOTATION)
            .is_some_and(|v| v == "true")
            || a.get(BETA_IS_DEFAULT_STORAGE_CLASS_ANNOTATION)
                .is_some_and(|v| v == "true")
    });
    let ts = sc.metadata.creation_timestamp;
    let creation_timestamp_nanos =
        i128::from(ts.unix_seconds()) * 1_000_000_000 + i128::from(ts.nanos());
    StorageClassInfo {
        name: sc.metadata.name.clone(),
        is_default,
        creation_timestamp_nanos,
        allow_volume_expansion: sc.allow_volume_expansion == Some(true),
    }
}

impl ClusterStateLookup for Snapshot {
    fn get_namespace(&self, name: &str) -> Option<NamespaceState> {
        self.namespace
            .as_ref()
            .filter(|(n, _)| n == name)
            .map(|(_, s)| *s)
    }

    fn get_namespace_labels(&self, name: &str) -> Option<BTreeMap<String, String>> {
        self.namespace
            .as_ref()
            .filter(|(n, _)| n == name)
            .and(self.namespace_labels.clone())
    }

    fn list_pods(&self, namespace: &str) -> Vec<Pod> {
        self.pods
            .iter()
            .filter(|p| p.metadata.namespace == namespace)
            .cloned()
            .collect()
    }

    fn get_service_account(&self, namespace: &str, name: &str) -> Option<ServiceAccountInfo> {
        self.service_account
            .as_ref()
            .filter(|(ns, n, _)| ns == namespace && n == name)
            .map(|(_, _, i)| i.clone())
    }

    /// Live PriorityClasses; the built-in `system-node-critical` /
    /// `system-cluster-critical` classes resolve even before they are
    /// bootstrapped into storage.
    fn get_priority_class(&self, name: &str) -> Option<PriorityClassInfo> {
        let stored = self
            .priority_classes
            .as_deref()
            .and_then(|pcs| pcs.iter().find(|p| p.name == name).cloned());
        stored.or_else(|| {
            rk_api_scheduling::validation::SYSTEM_PRIORITY_CLASSES
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(n, v)| PriorityClassInfo::new(*n, *v))
        })
    }

    /// The `globalDefault: true` class with the lowest value (upstream
    /// `getDefaultPriorityClass`).
    fn default_priority_class(&self) -> Option<PriorityClassInfo> {
        self.priority_classes
            .as_deref()?
            .iter()
            .filter(|p| p.global_default)
            .min_by_key(|p| p.value)
            .cloned()
    }

    fn get_limit_ranges(&self, _namespace: &str) -> Vec<LimitRange> {
        self.limit_ranges
            .as_deref()
            .map(<[LimitRange]>::to_vec)
            .unwrap_or_default()
    }

    fn get_pod(&self, namespace: &str, name: &str) -> Option<Pod> {
        self.pod
            .as_ref()
            .filter(|(ns, n, _)| ns == namespace && n == name)
            .map(|(_, _, p)| p.clone())
    }

    fn get_node(&self, name: &str) -> Option<Node> {
        self.node
            .as_ref()
            .filter(|n| n.metadata.name == name)
            .map(|n| (**n).clone())
    }

    fn list_ingress_classes(&self) -> Vec<IngressClassInfo> {
        self.ingress_classes
            .as_deref()
            .map(<[IngressClassInfo]>::to_vec)
            .unwrap_or_default()
    }

    fn get_runtime_class(&self, name: &str) -> Option<RuntimeClassInfo> {
        self.runtime_class
            .as_ref()
            .filter(|rc| rc.name == name)
            .cloned()
    }

    fn get_storage_class(&self, name: &str) -> Option<StorageClassInfo> {
        self.storage_classes
            .as_deref()?
            .iter()
            .find(|sc| sc.name == name)
            .cloned()
    }

    fn default_storage_class(&self) -> Option<StorageClassInfo> {
        select_default_storage_class(self.storage_classes.as_deref().unwrap_or(&[])).cloned()
    }

    fn get_pvc(&self, namespace: &str, name: &str) -> Option<PersistentVolumeClaim> {
        self.pvcs
            .get(&(namespace.to_owned(), name.to_owned()))
            .cloned()
    }

    fn get_pv(&self, name: &str) -> Option<PersistentVolume> {
        self.pvs.get(name).cloned()
    }

    fn csi_driver_has_token_audience(&self, driver_name: &str, audience: &str) -> Option<bool> {
        self.csi_driver_audiences
            .get(driver_name)
            .map(|auds| auds.contains(audience))
    }

    fn is_node_authorized_for_token_audience(
        &self,
        _node_name: &str,
        namespace: &str,
        sa_name: &str,
        audience: &str,
    ) -> bool {
        self.node_audience
            .as_ref()
            .is_some_and(|(ns, sa, aud)| ns == namespace && sa == sa_name && aud == audience)
    }
}

fn subresource(sub: &str) -> Option<Subresource> {
    if sub.is_empty() {
        None
    } else {
        sub.parse::<Subresource>().ok()
    }
}

impl<S: KvStore> ApiPipeline<S> {
    /// Whether any admission (built-in chain, plugin or dynamic hook) is
    /// configured.
    pub(crate) fn admits(&self) -> bool {
        self.static_admits() || self.hooks.active()
    }

    /// Whether the built-in chain or a plugin is configured.
    pub(crate) fn static_admits(&self) -> bool {
        self.cfg.admission.is_some() || !self.admission_plugins.is_empty()
    }

    async fn cached_priority_classes(&self) -> ApiResult<Arc<[PriorityClassInfo]>> {
        if let Some(hit) = self
            .admission_cache
            .priority_classes
            .get_if_fresh(&*self.store)
        {
            return Ok(hit);
        }
        let prefix = PriorityClass::DEF.collection_prefix("");
        let (entries, rev) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| ApiError::store(crate::pipeline::qr::<PriorityClass>(), "", &e))?;
        let mut out = Vec::with_capacity(entries.len());
        for e in &entries {
            let pc = decode_stored::<PriorityClass>(e)?;
            out.push(pc_info(&pc));
        }
        let arc: Arc<[PriorityClassInfo]> = Arc::from(out);
        if let Ok(cursor) = self.store.subscribe(prefix.as_bytes(), rev) {
            self.admission_cache
                .priority_classes
                .set(cursor, Arc::clone(&arc));
        }
        Ok(arc)
    }

    async fn cached_storage_classes(&self) -> ApiResult<Arc<[StorageClassInfo]>> {
        if let Some(hit) = self
            .admission_cache
            .storage_classes
            .get_if_fresh(&*self.store)
        {
            return Ok(hit);
        }
        let prefix = StorageClass::DEF.collection_prefix("");
        let (entries, rev) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| ApiError::store(crate::pipeline::qr::<StorageClass>(), "", &e))?;
        let mut out = Vec::with_capacity(entries.len());
        for e in &entries {
            let sc = decode_stored::<StorageClass>(e)?;
            out.push(sc_info(&sc));
        }
        let arc: Arc<[StorageClassInfo]> = Arc::from(out);
        if let Ok(cursor) = self.store.subscribe(prefix.as_bytes(), rev) {
            self.admission_cache
                .storage_classes
                .set(cursor, Arc::clone(&arc));
        }
        Ok(arc)
    }

    async fn cached_ingress_classes(&self) -> ApiResult<Arc<[IngressClassInfo]>> {
        if let Some(hit) = self
            .admission_cache
            .ingress_classes
            .get_if_fresh(&*self.store)
        {
            return Ok(hit);
        }
        let prefix = IngressClass::DEF.collection_prefix("");
        let (entries, rev) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| ApiError::store(crate::pipeline::qr::<IngressClass>(), "", &e))?;
        let mut out = Vec::with_capacity(entries.len());
        for e in &entries {
            let ic = decode_stored::<IngressClass>(e)?;
            out.push(IngressClassInfo::from_ingress_class(&ic));
        }
        let arc: Arc<[IngressClassInfo]> = Arc::from(out);
        if let Ok(cursor) = self.store.subscribe(prefix.as_bytes(), rev) {
            self.admission_cache
                .ingress_classes
                .set(cursor, Arc::clone(&arc));
        }
        Ok(arc)
    }

    async fn cached_limit_ranges(&self, ns: &str) -> ApiResult<Arc<[LimitRange]>> {
        if let Some(hit) = self
            .admission_cache
            .limit_ranges
            .get_if_fresh(&*self.store, ns)
        {
            return Ok(hit);
        }
        let prefix = LimitRange::DEF.collection_prefix(ns);
        let (entries, rev) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| ApiError::store(crate::pipeline::qr::<LimitRange>(), "", &e))?;
        let mut out = Vec::with_capacity(entries.len());
        for e in &entries {
            out.push(decode_stored::<LimitRange>(e)?);
        }
        let arc: Arc<[LimitRange]> = Arc::from(out);
        if let Ok(cursor) = self.store.subscribe(prefix.as_bytes(), rev) {
            self.admission_cache
                .limit_ranges
                .set(ns.to_owned(), cursor, Arc::clone(&arc));
        }
        Ok(arc)
    }

    /// Prefetches the cluster state of one chain phase, reusing any already-
    /// populated fields from `snap` (e.g. from the mutating phase into the
    /// validating phase) and serving `PriorityClass` / `LimitRange` /
    /// `StorageClass` / `IngressClass` from watch-backed [`AdmissionCache`].
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    async fn snapshot_into(
        &self,
        mut snap: Snapshot,
        ns: &str,
        obj: &AdmissionObject,
        prefetch_ingress_classes: bool,
        pin: Option<&NamespacePin>,
        needs: StateNeeds,
    ) -> ApiResult<Snapshot> {
        if !snap.namespace_loaded {
            if let Some(pin) = pin {
                if let Some(state) = pin.state {
                    snap.namespace = Some((ns.to_owned(), state));
                    snap.namespace_labels.clone_from(&pin.labels);
                }
            } else if !ns.is_empty() {
                if let Some(n) = self.lookup::<Namespace>("", ns).await? {
                    snap.namespace = Some((ns.to_owned(), NamespaceState::from_namespace(&n)));
                    snap.namespace_labels = n.metadata.labels;
                }
            }
            snap.namespace_loaded = true;
        }
        if let AdmissionObject::Namespace(n) = obj {
            let enforced = n
                .metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key(pod_security::ENFORCE_LEVEL_LABEL));
            if enforced && !n.metadata.name.is_empty() && !snap.pods_loaded {
                snap.pods = Box::pin(self.list_all::<Pod>(&n.metadata.name)).await?;
                snap.pods_loaded = true;
            }
        }
        if prefetch_ingress_classes
            && snap.ingress_classes.is_none()
            && obj.as_ingress().is_some_and(|ing| {
                ing.spec.ingress_class_name.is_none()
                    && !ing.metadata.annotations.as_ref().is_some_and(|a| {
                        a.contains_key(
                            rk_admission::plugins::default_ingress_class::ANNOTATION_INGRESS_CLASS,
                        )
                    })
            })
        {
            let ics = Box::pin(self.cached_ingress_classes())
                .await
                .map_err(|err| {
                    ingress_class_lookup_forbidden(obj.metadata().name.as_str(), &err)
                })?;
            snap.ingress_classes = Some(ics);
        }
        let pod = obj.as_pod();
        if needs.priority_classes
            && snap.priority_classes.is_none()
            && (pod.is_some() || obj.as_priority_class().is_some())
        {
            snap.priority_classes = Some(self.cached_priority_classes().await?);
        }
        if needs.limit_ranges
            && snap.limit_ranges.is_none()
            && (pod.is_some() || obj.as_pvc().is_some())
        {
            snap.limit_ranges = Some(self.cached_limit_ranges(ns).await?);
        }
        if obj.as_pvc().is_some() && snap.storage_classes.is_none() {
            snap.storage_classes = Some(Box::pin(self.cached_storage_classes()).await?);
        }
        if let Some(tr) = obj.as_token_request() {
            let bound_pod_name = tr
                .spec
                .bound_object_ref
                .as_deref()
                .filter(|b| b.kind == "Pod" && !b.name.is_empty() && !ns.is_empty())
                .map(|b| b.name.as_str());
            match bound_pod_name {
                Some(pod_name) => {
                    let same_pod = snap
                        .pod
                        .as_ref()
                        .is_some_and(|(pns, pname, _)| pns == ns && pname == pod_name);
                    if !same_pod {
                        snap.pod = None;
                        snap.pvcs.clear();
                        snap.pvs.clear();
                        snap.csi_driver_audiences.clear();
                        if let Some(bound_pod) = self.lookup::<Pod>(ns, pod_name).await? {
                            Box::pin(self.populate_pod_csi_audiences(&mut snap, ns, &bound_pod))
                                .await?;
                            snap.pod = Some((ns.to_owned(), pod_name.to_owned(), bound_pod));
                        }
                    }
                }
                None => {
                    snap.pod = None;
                    snap.pvcs.clear();
                    snap.pvs.clear();
                    snap.csi_driver_audiences.clear();
                }
            }
        }
        if let Some(pcr) = obj.as_pod_certificate_request() {
            Box::pin(self.snapshot_pod_certificate_request(ns, pcr, &mut snap)).await?;
        }
        if let Some(pod) = pod {
            self.populate_pod_snapshot(&mut snap, ns, pod, needs)
                .await?;
        }
        Ok(snap)
    }

    async fn snapshot(
        &self,
        ns: &str,
        obj: &AdmissionObject,
        prefetch_ingress_classes: bool,
        pin: Option<&NamespacePin>,
        needs: StateNeeds,
    ) -> ApiResult<Snapshot> {
        self.snapshot_into(
            Snapshot::default(),
            ns,
            obj,
            prefetch_ingress_classes,
            pin,
            needs,
        )
        .await
    }

    async fn populate_pod_snapshot(
        &self,
        snap: &mut Snapshot,
        ns: &str,
        pod: &Pod,
        needs: StateNeeds,
    ) -> ApiResult<()> {
        if needs.runtime_class {
            match pod
                .spec
                .runtime_class_name
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                Some(rc_name) => {
                    if snap.rc_checked.as_deref() != Some(rc_name) {
                        snap.runtime_class = Box::pin(self.lookup::<RuntimeClass>("", rc_name))
                            .await?
                            .map(|rc| rc_info(&rc));
                        snap.rc_checked = Some(rc_name.to_owned());
                    }
                }
                None => {
                    snap.runtime_class = None;
                    snap.rc_checked = None;
                }
            }
        }
        if needs.owner_node {
            match pod
                .metadata
                .owner_references
                .iter()
                .find(|o| o.kind == "Node" && !o.name.is_empty())
            {
                Some(owner) => {
                    if snap.node_checked.as_deref() != Some(owner.name.as_str()) {
                        // Boxed: keeps every Pod write future (which awaits this
                        // snapshot) small for the rare mirror-Pod lookup.
                        snap.node = Box::pin(self.lookup::<Node>("", &owner.name))
                            .await?
                            .map(Box::new);
                        snap.node_checked = Some(owner.name.clone());
                    }
                }
                None => {
                    snap.node = None;
                    snap.node_checked = None;
                }
            }
        }
        if !needs.service_account {
            return Ok(());
        }
        let sa = if pod.spec.service_account_name.is_empty() {
            DEFAULT_SERVICE_ACCOUNT
        } else {
            pod.spec.service_account_name.as_str()
        };
        let sa_already_checked = snap
            .sa_checked
            .as_ref()
            .is_some_and(|(cns, csa)| cns == ns && csa == sa);
        if !sa_already_checked {
            let mut found = self.lookup::<ServiceAccount>(ns, sa).await?;
            if found.is_none()
                && sa == DEFAULT_SERVICE_ACCOUNT
                && matches!(snap.namespace, Some((_, NamespaceState::Active)))
                && !pod
                    .metadata
                    .annotations
                    .as_ref()
                    .is_some_and(|a| a.contains_key(MIRROR_POD_ANNOTATION_KEY))
            {
                // Boxed: only a Pod racing its new namespace's controller pays.
                found = Box::pin(self.await_default_service_account(ns)).await?;
            }
            snap.service_account = found.map(|a| {
                (
                    ns.to_owned(),
                    sa.to_owned(),
                    ServiceAccountInfo::from_service_account(&a),
                )
            });
            snap.sa_checked = Some((ns.to_owned(), sa.to_owned()));
        }
        Ok(())
    }

    /// Upstream `serviceaccount.Plugin.getServiceAccount`
    /// (plugin/pkg/admission/serviceaccount/admission.go): the namespace's
    /// `default` ServiceAccount is created by the serviceaccounts controller
    /// right after the namespace, so a Pod created at once is not refused
    /// for it; the lookup is repeated up to [`DEFAULT_SA_LOOKUPS`] times in
    /// all, [`default_sa_retry_interval`] apart (~1–2 s at most), before
    /// `ServiceAccount` admission refuses the Pod.
    ///
    /// Only under a Tokio runtime (the served API server): an embedded or
    /// DST executor keeps the single deterministic read, as
    /// `storage_health` keeps its unbounded probe there. The wait is a
    /// [`ThreadAlarm`] wake-up, never a Tokio timer.
    async fn await_default_service_account(&self, ns: &str) -> ApiResult<Option<ServiceAccount>> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Ok(None);
        }
        let Ok(alarm) = ThreadAlarm::spawn() else {
            return Ok(None);
        };
        let interval = default_sa_retry_interval();
        for _ in 1..DEFAULT_SA_LOOKUPS {
            let at = Instant::now() + interval;
            core::future::poll_fn(|cx| {
                if Instant::now() >= at {
                    Poll::Ready(())
                } else {
                    alarm.arm(at, cx.waker());
                    Poll::Pending
                }
            })
            .await;
            if let Some(sa) = self
                .lookup::<ServiceAccount>(ns, DEFAULT_SERVICE_ACCOUNT)
                .await?
            {
                return Ok(Some(sa));
            }
        }
        Ok(None)
    }

    /// Populates `snap.pvcs`, `snap.pvs` and `snap.csi_driver_audiences` for
    /// every inline, PVC-backed and generic-ephemeral CSI volume referenced by
    /// `bound_pod`, so `NodeRestriction` can validate Pod-bound CSI token
    /// audiences from stored `CSIDriver` objects.
    async fn populate_pod_csi_audiences(
        &self,
        snap: &mut Snapshot,
        ns: &str,
        bound_pod: &Pod,
    ) -> ApiResult<()> {
        let mut drivers = BTreeSet::new();
        for vol in &bound_pod.spec.volumes {
            let claim_name = if let Some(eph) = vol.volume_source.ephemeral.as_deref() {
                eph.volume_claim_template
                    .is_some()
                    .then(|| format!("{}-{}", bound_pod.metadata.name, vol.name))
            } else if let Some(pvc) = vol.volume_source.persistent_volume_claim.as_deref() {
                (!pvc.claim_name.is_empty()).then(|| pvc.claim_name.clone())
            } else {
                None
            };
            if let Some(claim_name) = claim_name {
                let key = (ns.to_owned(), claim_name.clone());
                if !snap.pvcs.contains_key(&key) {
                    if let Some(pvc) = self
                        .lookup::<PersistentVolumeClaim>(ns, &claim_name)
                        .await?
                    {
                        snap.pvcs.insert(key.clone(), pvc);
                    }
                }
                if let Some(vol_name) = snap
                    .pvcs
                    .get(&key)
                    .map(|pvc| pvc.spec.volume_name.clone())
                    .filter(|v| !v.is_empty())
                {
                    if !snap.pvs.contains_key(&vol_name) {
                        if let Some(pv) = self.lookup::<PersistentVolume>("", &vol_name).await? {
                            snap.pvs.insert(vol_name.clone(), pv);
                        }
                    }
                    if let Some(driver) = snap
                        .pvs
                        .get(&vol_name)
                        .and_then(|pv| pv.spec.persistent_volume_source.csi.as_deref())
                        .map(|c| c.driver.as_str())
                        .filter(|d| !d.is_empty())
                    {
                        drivers.insert(driver.to_owned());
                    }
                }
            } else if let Some(csi) = vol.volume_source.csi.as_deref() {
                if !csi.driver.is_empty() {
                    drivers.insert(csi.driver.clone());
                }
            }
        }
        for driver_name in drivers {
            if let Some(driver) = self.lookup::<CSIDriver>("", &driver_name).await? {
                let auds: BTreeSet<String> = driver
                    .spec
                    .token_requests
                    .into_iter()
                    .map(|tr| tr.audience)
                    .collect();
                snap.csi_driver_audiences.insert(driver_name, auds);
            }
        }
        Ok(())
    }

    /// `NodeRestriction`'s escape hatch for a node's `TokenRequest`: asks the
    /// authorizer for the verb `request-serviceaccounts-token-audience` on
    /// the resource named by the audience and the ServiceAccount's name
    /// (upstream `buildAuthorizerAttributes`). The chain is synchronous, so
    /// the answer is taken before it runs.
    async fn authorize_node_audience(
        &self,
        snap: &mut Snapshot,
        a: &Admit<'_>,
        obj: &AdmissionObject,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        snap.node_audience = None;
        let audience = obj
            .as_token_request()
            .and_then(|tr| tr.spec.audiences.as_deref());
        let Some([audience]) = audience else {
            return Ok(());
        };
        let is_node = w
            .identity
            .groups
            .iter()
            .any(|g| g == rk_client_api::GROUP_SYSTEM_NODES);
        if audience.is_empty() || !is_node {
            return Ok(());
        }
        self.ensure_rbac_fresh().await?;
        let decision = self.authz.authorize(&crate::auth::AuthzAttributes {
            identity: w.identity,
            verb: "request-serviceaccounts-token-audience",
            resource_request: true,
            api_group: registry::SERVICEACCOUNTS.group,
            api_version: registry::SERVICEACCOUNTS.version,
            resource: audience,
            subresource: "",
            namespace: a.ns,
            name: a.name,
            path: "",
            field_selector: "",
            label_selector: "",
        });
        if decision == crate::auth::Decision::Allow {
            snap.node_audience = Some((a.ns.to_owned(), a.name.to_owned(), audience.clone()));
        }
        Ok(())
    }

    /// Live Pod / Node / ServiceAccount a `PodCertificateRequest` names, for
    /// `NodeRestriction`'s binding checks.
    async fn snapshot_pod_certificate_request(
        &self,
        ns: &str,
        pcr: &rk_api_certificates::PodCertificateRequest,
        snap: &mut Snapshot,
    ) -> ApiResult<()> {
        if !pcr.spec.pod_name.is_empty() && !ns.is_empty() {
            if let Some(bound_pod) = Box::pin(self.lookup::<Pod>(ns, &pcr.spec.pod_name)).await? {
                snap.pod = Some((ns.to_owned(), pcr.spec.pod_name.clone(), bound_pod));
            }
        }
        if !pcr.spec.node_name.is_empty() {
            snap.node = Box::pin(self.lookup::<Node>("", &pcr.spec.node_name))
                .await?
                .map(Box::new);
        }
        // `NodeRestriction` pins `spec.serviceAccountUID` to the live
        // ServiceAccount.
        if !pcr.spec.service_account_name.is_empty() && !ns.is_empty() {
            if let Some(sa) =
                Box::pin(self.lookup::<ServiceAccount>(ns, &pcr.spec.service_account_name)).await?
            {
                snap.service_account = Some((
                    ns.to_owned(),
                    pcr.spec.service_account_name.clone(),
                    ServiceAccountInfo::from_service_account(&sa),
                ));
            }
        }
        Ok(())
    }

    fn attributes(gvr: Gvr<'_>, a: &Admit<'_>, w: &WriteOpts<'_>) -> AdmissionAttributes {
        let gvr = GroupVersionResource::new(gvr.0, gvr.1, gvr.2);
        let mut attrs = AdmissionAttributes::new(gvr, a.op, w.identity.clone())
            .with_namespace(a.ns)
            .with_name(a.name)
            .with_dry_run(w.dry_run);
        if let Some(s) = subresource(a.sub) {
            attrs = attrs.with_subresource(s);
        }
        attrs
    }

    /// Hands a built-in chain's warnings to the request's `Warning`
    /// headers and records its audit annotations.
    fn admission_outcome(&self, out: AdmissionOutcome) {
        crate::webhook::push_warnings(out.warnings);
        if !out.audit_annotations.is_empty() {
            self.hooks.record_audit(crate::webhook::AuditRecord {
                request_uid: self.hooks.next_uid(),
                annotations: out.audit_annotations,
            });
        }
    }

    /// Mutating admission over an erased object of resource `def`, returning
    /// the prefetched [`Snapshot`] so the validating phase can reuse it.
    pub(crate) async fn admit_mutate_raw(
        &self,
        def: &ResourceDef,
        a: &Admit<'_>,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<Box<Snapshot>>> {
        Box::pin(self.admit_mutate_gvr((def.group, def.version, def.resource), a, obj, old, w))
            .await
    }

    /// Mutating admission over an erased object of resource `gvr` (built-in
    /// or custom).
    pub(crate) async fn admit_mutate_gvr(
        &self,
        gvr: Gvr<'_>,
        a: &Admit<'_>,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<Box<Snapshot>>> {
        if !self.static_admits() {
            return Ok(None);
        }
        let attrs = Self::attributes(gvr, a, w);
        let mut reusable = None;
        if let Some(chain) = &self.cfg.admission {
            let prefetch_ingress_classes = a.op == AdmissionOperation::Create
                && a.sub.is_empty()
                && chain
                    .config()
                    .is_enabled(BuiltinPlugin::DefaultIngressClass);
            let needs = chain.state_needs(AdmissionPhase::Mutate, &attrs);
            let rev_before = self.store.current_revision();
            let mut snap =
                Box::pin(self.snapshot(a.ns, obj, prefetch_ingress_classes, a.ns_pin, needs))
                    .await?;
            snap.captured_rev = (self.store.current_revision() == rev_before).then_some(rev_before);
            if obj.as_token_request().is_some() {
                Box::pin(self.authorize_node_audience(&mut snap, a, obj, w)).await?;
            }
            match chain.admit_mutate(&attrs, obj, old, &snap) {
                Ok(out) => self.admission_outcome(out),
                Err(e) => {
                    self.record_error_outcome(&e);
                    return Err(rejected(&e));
                }
            }
            reusable = Some(Box::new(snap));
        }
        for p in &self.admission_plugins {
            p.admit(&attrs, obj, old).map_err(|e| rejected(&e))?;
        }
        Ok(reusable)
    }

    /// Records warnings and audit annotations carried by a rejecting
    /// [`AdmissionError`] (e.g. `PodSecurity` `enforce-policy` and
    /// `audit-violations` on a `403` denial).
    fn record_error_outcome(&self, e: &AdmissionError) {
        if !e.warnings().is_empty() || !e.audit_annotations().is_empty() {
            self.admission_outcome(AdmissionOutcome {
                warnings: e.warnings().to_vec(),
                audit_annotations: e.audit_annotations().to_vec(),
            });
        }
    }

    /// Validating admission over an erased object of resource `def`.
    pub(crate) async fn admit_validate_raw(
        &self,
        def: &ResourceDef,
        a: &Admit<'_>,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        Box::pin(self.admit_validate_gvr_with_snap(
            (def.group, def.version, def.resource),
            a,
            obj,
            old,
            w,
            None,
        ))
        .await
    }

    /// Validating admission over an erased object of resource `def`, reusing
    /// any prefetched [`Snapshot`] from the mutating phase.
    pub(crate) async fn admit_validate_raw_with_snap(
        &self,
        def: &ResourceDef,
        a: &Admit<'_>,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
        reuse: Option<Box<Snapshot>>,
    ) -> ApiResult<()> {
        Box::pin(self.admit_validate_gvr_with_snap(
            (def.group, def.version, def.resource),
            a,
            obj,
            old,
            w,
            reuse,
        ))
        .await
    }

    /// Validating admission over an erased object of resource `gvr`
    /// (built-in or custom).
    pub(crate) async fn admit_validate_gvr(
        &self,
        gvr: Gvr<'_>,
        a: &Admit<'_>,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        Box::pin(self.admit_validate_gvr_with_snap(gvr, a, obj, old, w, None)).await
    }

    /// Validating admission over an erased object of resource `gvr`, reusing
    /// any prefetched [`Snapshot`] from the mutating phase and fetching only
    /// fields newly needed or modified by mutating plugins/webhooks.
    pub(crate) async fn admit_validate_gvr_with_snap(
        &self,
        gvr: Gvr<'_>,
        a: &Admit<'_>,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
        reuse: Option<Box<Snapshot>>,
    ) -> ApiResult<()> {
        if !self.static_admits() {
            return Ok(());
        }
        let attrs = Self::attributes(gvr, a, w);
        if let Some(chain) = &self.cfg.admission {
            let needs = chain.state_needs(AdmissionPhase::Validate, &attrs);
            let current_rev = self.store.current_revision();
            let base = match reuse {
                Some(b) if b.captured_rev == Some(current_rev) => *b,
                _ => Snapshot::default(),
            };
            let mut snap =
                Box::pin(self.snapshot_into(base, a.ns, obj, false, a.ns_pin, needs)).await?;
            if obj.as_token_request().is_some() {
                Box::pin(self.authorize_node_audience(&mut snap, a, obj, w)).await?;
            }
            match chain.admit_validate(&attrs, obj, old, &snap) {
                Ok(out) => self.admission_outcome(out),
                Err(e) => {
                    self.record_error_outcome(&e);
                    return Err(rejected(&e));
                }
            }
        }
        for p in &self.admission_plugins {
            p.validate(&attrs, obj, old).map_err(|e| rejected(&e))?;
        }
        Ok(())
    }

    /// Mutating admission (before the REST strategy), non-generic over kind.
    pub(crate) async fn admit_mutate_erased(
        &self,
        ops: &'static crate::erased::KindOps,
        a: &Admit<'_>,
        obj: &mut crate::erased::ErasedObj,
        old: Option<&crate::erased::ErasedObj>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<Box<Snapshot>>> {
        let before = w.exact.then(|| obj.clone());
        let mut snap = None;
        if self.static_admits() {
            let mut ao = obj.to_admission();
            let old = old.map(|o| o.to_admission());
            snap = Box::pin(self.admit_mutate_raw(ops.def, a, &mut ao, old.as_ref(), w)).await?;
            obj.adopt_admission(ao);
        }
        if self.hooks.active() {
            Box::pin(self.hooks_mutate_erased(ops, a, obj, old, w)).await?;
        }
        // F-251: an exact internal write commits only the change its caller
        // made; type metadata a webhook round trip stamps is not a change.
        if let Some(mut before) = before {
            let mut after = obj.clone();
            before.stamp_type_meta();
            after.stamp_type_meta();
            if !(ops.eq)(&after, &before) {
                return Err(ApiError::admission_changed_exact_write(
                    crate::error::gr(ops.def.group, ops.def.resource),
                    a.name,
                ));
            }
        }
        Ok(snap)
    }

    /// Validating admission (after the REST strategy), non-generic over kind,
    /// reusing any [`Snapshot`] captured during [`Self::admit_mutate_erased`].
    pub(crate) async fn admit_validate_erased(
        &self,
        ops: &'static crate::erased::KindOps,
        a: &Admit<'_>,
        obj: &crate::erased::ErasedObj,
        old: Option<&crate::erased::ErasedObj>,
        w: &WriteOpts<'_>,
        reuse: Option<Box<Snapshot>>,
    ) -> ApiResult<()> {
        if self.static_admits() {
            let ao = obj.to_admission();
            let old = old.map(|o| o.to_admission());
            Box::pin(self.admit_validate_raw_with_snap(ops.def, a, &ao, old.as_ref(), w, reuse))
                .await?;
        }
        if self.hooks.active() {
            Box::pin(self.hooks_validate_erased(ops, a, obj, old, w)).await?;
        }
        Ok(())
    }

    /// DELETE admission (mutate + validate) for the stored object `obj`,
    /// non-generic over kind.
    pub(crate) async fn admit_delete_erased(
        &self,
        ops: &'static crate::erased::KindOps,
        ns: &str,
        name: &str,
        obj: &crate::erased::ErasedObj,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.admits() {
            return Ok(());
        }
        let a = Admit {
            op: AdmissionOperation::Delete,
            ns,
            name,
            sub: "",
            ns_pin: None,
        };
        if self.static_admits() {
            let old = obj.to_admission();
            let mut cur = old.clone();
            let snap = self
                .admit_mutate_raw(ops.def, &a, &mut cur, Some(&old), w)
                .await?;
            self.admit_validate_raw_with_snap(ops.def, &a, &old, Some(&old), w, snap)
                .await?;
        }
        if self.hooks.active() {
            Box::pin(self.hooks_delete_erased(ops, &a, obj, w)).await?;
        }
        Ok(())
    }

    /// Mutating phase of CREATE admission for `pods/binding` or legacy
    /// `bindings`, running the built-in chain + plugins and dynamic mutating
    /// webhooks / `MutatingAdmissionPolicy` under the actual route resource
    /// identity and returning the admitted (potentially mutated) [`Binding`].
    pub(crate) async fn admit_binding_mutate(
        &self,
        route: BindingRoute,
        ns: &str,
        name: &str,
        mut b: Binding,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Binding> {
        if !self.admits() {
            return Ok(b);
        }
        let gvr = route.gvr();
        let a = Admit {
            op: AdmissionOperation::Create,
            ns,
            name,
            sub: route.subresource(),
            ns_pin: None,
        };
        if self.static_admits() {
            let mut obj = AdmissionObject::binding(b);
            let _ = Box::pin(self.admit_mutate_gvr(gvr, &a, &mut obj, None, w)).await?;
            b = binding_of(obj)?;
        }
        if self.hooks.active() {
            let mut req = self.hook_request(gvr, "Binding", &a, w);
            req.kind_gv = Some((String::new(), "v1".to_owned()));
            let mut v = binding_value(&b)?;
            Box::pin(self.hooks_mutate(&req, &mut v, None, None)).await?;
            b = from_value(&v).map_err(|e| {
                ApiError::internal(format!(
                    "mutating admission produced an invalid Binding: {e}"
                ))
            })?;
        }
        Ok(b)
    }

    /// Validating phase of CREATE admission for `pods/binding` or legacy
    /// `bindings`, running the built-in chain + plugins and dynamic validating
    /// webhooks / `ValidatingAdmissionPolicy` under the actual route resource
    /// identity against the post-mutation [`Binding`].
    pub(crate) async fn admit_binding_validate(
        &self,
        route: BindingRoute,
        ns: &str,
        name: &str,
        b: &Binding,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.admits() {
            return Ok(());
        }
        let gvr = route.gvr();
        let a = Admit {
            op: AdmissionOperation::Create,
            ns,
            name,
            sub: route.subresource(),
            ns_pin: None,
        };
        if self.static_admits() {
            let obj = AdmissionObject::binding(b.clone());
            Box::pin(self.admit_validate_gvr(gvr, &a, &obj, None, w)).await?;
        }
        if self.hooks.active() {
            let mut req = self.hook_request(gvr, "Binding", &a, w);
            req.kind_gv = Some((String::new(), "v1".to_owned()));
            let v = binding_value(b)?;
            Box::pin(self.hooks_validate(&req, Some(&v), None, None)).await?;
        }
        Ok(())
    }

    /// Mutating phase of CREATE admission for `pods/eviction` (upstream
    /// `endpoints/handlers/create.go` v1.37.3 lines 182-206: the handler
    /// builds the attributes — resource `pods`, subresource `eviction`, the
    /// `policy/v1` `Eviction` object, the client's `CreateOptions` and the
    /// query `dryRun` — and runs mutating admission before the eviction
    /// storage's `Create`): the built-in chain + plugins, then dynamic
    /// mutating webhooks / `MutatingAdmissionPolicy`. Returns the admitted
    /// (potentially mutated) [`Eviction`] the eviction then acts on.
    pub(crate) async fn admit_eviction_mutate(
        &self,
        ns: &str,
        name: &str,
        mut ev: Eviction,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Eviction> {
        if !self.admits() {
            return Ok(ev);
        }
        let a = eviction_admit(ns, name);
        if self.static_admits() {
            let mut obj = AdmissionObject::eviction(ev);
            drop(Box::pin(self.admit_mutate_raw(&registry::PODS, &a, &mut obj, None, w)).await?);
            ev = eviction_of(obj)?;
        }
        if self.hooks.active() {
            let req = self.eviction_hook_request(&a, w);
            let mut v = eviction_value(&ev)?;
            // Each mutator and reinvocation sees the typed result of the
            // preceding change. Eviction has no defaults. In particular,
            // do not allocate an omitted deleteOptions before propagation.
            let retype: &dyn Retype = &TypedRetype::<Eviction> {
                default: |_| {},
                encode: eviction_value,
            };
            Box::pin(self.hooks_mutate_retyped(&req, &mut v, None, None, Some(retype))).await?;
            ev = from_value(&v).map_err(|e| {
                ApiError::internal(format!(
                    "mutating admission produced an invalid Eviction: {e}"
                ))
            })?;
        }
        Ok(ev)
    }

    /// Validating phase of CREATE admission for `pods/eviction` (upstream
    /// `pkg/registry/core/pod/storage/eviction.go` v1.37.3 line 153: the
    /// storage's `createValidation` over the post-mutation `Eviction`, after
    /// `propagateDryRun`): the built-in chain + plugins, then dynamic
    /// validating webhooks / `ValidatingAdmissionPolicy`.
    pub(crate) async fn admit_eviction_validate(
        &self,
        ns: &str,
        name: &str,
        ev: &Eviction,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.admits() {
            return Ok(());
        }
        let a = eviction_admit(ns, name);
        if self.static_admits() {
            let obj = AdmissionObject::eviction(ev.clone());
            Box::pin(self.admit_validate_raw(&registry::PODS, &a, &obj, None, w)).await?;
        }
        if self.hooks.active() {
            let req = self.eviction_hook_request(&a, w);
            let v = eviction_value(ev)?;
            Box::pin(self.hooks_validate(&req, Some(&v), None, None)).await?;
        }
        Ok(())
    }

    /// The dynamic-hook view of a `pods/eviction` CREATE: resource `pods`
    /// (`v1`), kind `policy/v1` `Eviction`.
    fn eviction_hook_request(
        &self,
        a: &Admit<'_>,
        w: &WriteOpts<'_>,
    ) -> rk_admission::policy::RequestAttrs {
        let def = &registry::PODS;
        let mut req = self.hook_request((def.group, def.version, def.resource), "Eviction", a, w);
        req.kind_gv = Some(("policy".to_owned(), "v1".to_owned()));
        req
    }

    /// CREATE admission (mutating + validating) of a `serviceaccounts/token`
    /// (`TokenRequest`) subresource request, in upstream order: every
    /// mutating phase (the built-in chain, then dynamic mutating webhooks /
    /// `MutatingAdmissionPolicy`) runs **before** any validation, so static
    /// validation and the dynamic validating hooks both see the final,
    /// post-mutation `TokenRequest`.
    pub(crate) async fn admit_sa_token_request(
        &self,
        ns: &str,
        name: &str,
        tr: TokenRequest,
        w: &WriteOpts<'_>,
    ) -> ApiResult<TokenRequest> {
        if !self.admits() {
            return Ok(tr);
        }
        let a = Admit {
            op: AdmissionOperation::Create,
            ns,
            name,
            sub: "token",
            ns_pin: None,
        };
        let def = &registry::SERVICEACCOUNTS;
        let mut tr = tr;
        let mut snap = None;
        if self.static_admits() {
            let mut obj = AdmissionObject::token_request(tr);
            snap = Box::pin(self.admit_mutate_raw(def, &a, &mut obj, None, w)).await?;
            tr = token_request_of(obj)?;
        }
        let hooks = self.hooks.active().then(|| {
            let mut req = self.hook_request(
                (def.group, def.version, def.resource),
                "TokenRequest",
                &a,
                w,
            );
            req.kind_gv = Some(("authentication.k8s.io".to_owned(), "v1".to_owned()));
            req
        });
        if let Some(req) = &hooks {
            let mut v = token_request_value(&tr)?;
            // Re-typed + defaulted after every mutation (e.g. a cleared
            // `spec.expirationSeconds` is back to 3600; a mutation that no
            // longer decodes fails closed).
            let retype: &dyn Retype = &TypedRetype::<TokenRequest> {
                default: rk_api_authentication::defaults::apply_defaults_token_request,
                encode: token_request_value,
            };
            Box::pin(self.hooks_mutate_retyped(req, &mut v, None, None, Some(retype))).await?;
            tr = from_value(&v).map_err(|e| {
                ApiError::internal(format!(
                    "mutating admission produced an invalid TokenRequest: {e}"
                ))
            })?;
        }
        if self.static_admits() {
            let obj = AdmissionObject::token_request(tr);
            Box::pin(self.admit_validate_raw_with_snap(def, &a, &obj, None, w, snap)).await?;
            tr = token_request_of(obj)?;
        }
        if let Some(req) = &hooks {
            let v = token_request_value(&tr)?;
            Box::pin(self.hooks_validate(req, Some(&v), None, None)).await?;
        }
        Ok(tr)
    }

    /// CREATE admission (mutating + validating) of a virtual auth/authz review
    /// object (`SelfSubjectReview`, `TokenReview`, `SelfSubjectAccessReview`,
    /// `SelfSubjectRulesReview`, `SubjectAccessReview`,
    /// `LocalSubjectAccessReview`). Passes the full decoded review object
    /// through both phases and returns the post-mutation admitted object.
    pub(crate) async fn admit_review_create(
        &self,
        group: &str,
        resource: &str,
        ns: &str,
        mut obj: AdmissionObject,
        w: &WriteOpts<'_>,
    ) -> ApiResult<AdmissionObject> {
        if !self.static_admits() {
            return Ok(obj);
        }
        let gvr = GroupVersionResource::new(group, "v1", resource);
        let attrs = AdmissionAttributes::new(gvr, AdmissionOperation::Create, w.identity.clone())
            .with_namespace(ns)
            .with_name(obj.metadata().name.as_str())
            .with_dry_run(w.dry_run);
        let mut reusable = None;
        if let Some(chain) = &self.cfg.admission {
            let snap = Box::pin(self.snapshot(ns, &obj, false, None, StateNeeds::ALL)).await?;
            match chain.admit_mutate(&attrs, &mut obj, None, &snap) {
                Ok(out) => self.admission_outcome(out),
                Err(e) => {
                    self.record_error_outcome(&e);
                    return Err(rejected(&e));
                }
            }
            reusable = Some(snap);
        }
        for p in &self.admission_plugins {
            p.admit(&attrs, &mut obj, None).map_err(|e| rejected(&e))?;
        }
        if let Some(chain) = &self.cfg.admission {
            let snap = Box::pin(self.snapshot_into(
                reusable.unwrap_or_default(),
                ns,
                &obj,
                false,
                None,
                StateNeeds::ALL,
            ))
            .await?;
            match chain.admit_validate(&attrs, &obj, None, &snap) {
                Ok(out) => self.admission_outcome(out),
                Err(e) => {
                    self.record_error_outcome(&e);
                    return Err(rejected(&e));
                }
            }
        }
        for p in &self.admission_plugins {
            p.validate(&attrs, &obj, None).map_err(|e| rejected(&e))?;
        }
        Ok(obj)
    }
    /// subresource (upstream `ConnectResource`, `rest.go`): the decoded
    /// options object (`PodExecOptions` with its `command` / `container` /
    /// stream flags, `PodPortForwardOptions` with its `ports`, `*ProxyOptions`
    /// with its `path`, …) of the target `(namespace, name, subresource)` is
    /// handed to the chain and the plugins; the options a mutating plugin left
    /// behind are returned, and are what the request then uses.
    ///
    /// `canonicalize` runs on the mutated options **between** the mutating
    /// and the validating phase (and on the options themselves when no
    /// admission is configured): validating plugins and the backend always see
    /// the exact same canonical options (e.g. a proxied path whose `..`
    /// segments a mutator re-introduced is cleaned before it is validated).
    ///
    /// # Errors
    /// An admission rejection, options `canonicalize` refuses, or a mutating
    /// plugin that replaced the options with another kind (`500`).
    pub(crate) async fn admit_connect(
        &self,
        def: &ResourceDef,
        target: (&str, &str, &str),
        options: ConnectOptions,
        identity: &Identity,
        canonicalize: fn(&mut ConnectOptions) -> ApiResult<()>,
    ) -> ApiResult<ConnectOptions> {
        if !self.admits() {
            let mut options = options;
            canonicalize(&mut options)?;
            return Ok(options);
        }
        let (ns, name, sub) = target;
        let a = Admit {
            op: AdmissionOperation::Connect,
            ns,
            name,
            sub,
            ns_pin: None,
        };
        let w = WriteOpts::new(identity, false);
        let kind = options.kind();
        let meta = ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        };
        let mut obj = AdmissionObject::connect(meta, options);
        let mut snap = None;
        if self.static_admits() {
            snap = self.admit_mutate_raw(def, &a, &mut obj, None, &w).await?;
        }
        if self.hooks.active() {
            let req = self.hook_request((def.group, def.version, def.resource), kind, &a, &w);
            if let Some(o) = obj.as_connect_mut() {
                let v = connect_value(o)?;
                let out = Box::pin(self.hooks_mutate_payload(&req, v)).await?;
                *o = connect_from(o, &out)?;
            }
        }
        if let Some(o) = obj.as_connect_mut() {
            canonicalize(o)?;
        }
        if self.static_admits() {
            self.admit_validate_raw_with_snap(def, &a, &obj, None, &w, snap)
                .await?;
        }
        if self.hooks.active() {
            let req = self.hook_request((def.group, def.version, def.resource), kind, &a, &w);
            if let Some(o) = obj.as_connect_mut() {
                let v = connect_value(o)?;
                Box::pin(self.hooks_validate(&req, Some(&v), None, None)).await?;
            }
        }
        match obj {
            AdmissionObject::Connect(c) if c.options.kind() == kind => Ok(c.options),
            _ => Err(ApiError::internal(format!(
                "CONNECT admission replaced the {kind} object"
            ))),
        }
    }

    /// Mutating hooks over a request payload (the mutated payload).
    async fn hooks_mutate_payload(
        &self,
        req: &rk_admission::policy::RequestAttrs,
        v: Value,
    ) -> ApiResult<Value> {
        let mut v = v;
        Box::pin(self.hooks_mutate(req, &mut v, None, None)).await?;
        Ok(v)
    }
}

/// The `Binding` an admission phase left behind.
fn binding_of(obj: AdmissionObject) -> ApiResult<Binding> {
    match obj {
        AdmissionObject::Binding(b) => Ok(*b),
        _ => Err(ApiError::internal(
            "binding admission replaced the Binding object",
        )),
    }
}

/// A `Binding` as the admission JSON object (`v1`).
fn binding_value(b: &Binding) -> ApiResult<Value> {
    let mut v = to_value(b).map_err(ApiError::internal)?;
    if let Some(m) = v.as_object_mut() {
        m.insert("apiVersion".to_owned(), Value::from("v1"));
        m.insert("kind".to_owned(), Value::from("Binding"));
    }
    Ok(v)
}

/// The admission identity of a `pods/eviction` CREATE.
const fn eviction_admit<'a>(ns: &'a str, name: &'a str) -> Admit<'a> {
    Admit {
        op: AdmissionOperation::Create,
        ns,
        name,
        sub: "eviction",
        ns_pin: None,
    }
}

/// The `Eviction` an admission phase left behind.
fn eviction_of(obj: AdmissionObject) -> ApiResult<Eviction> {
    match obj {
        AdmissionObject::Eviction(e) => Ok(*e),
        _ => Err(ApiError::internal(
            "eviction admission replaced the Eviction object",
        )),
    }
}

/// An `Eviction` as the admission JSON object (`policy/v1`).
fn eviction_value(e: &Eviction) -> ApiResult<Value> {
    let mut v = to_value(e).map_err(ApiError::internal)?;
    if let Some(m) = v.as_object_mut() {
        m.insert("apiVersion".to_owned(), Value::from("policy/v1"));
        m.insert("kind".to_owned(), Value::from("Eviction"));
    }
    Ok(v)
}

/// The `TokenRequest` an admission phase left behind.
fn token_request_of(obj: AdmissionObject) -> ApiResult<TokenRequest> {
    match obj {
        AdmissionObject::TokenRequest(tr) => Ok(*tr),
        _ => Err(ApiError::internal(
            "serviceaccounts/token admission replaced the TokenRequest object",
        )),
    }
}

/// A `TokenRequest` as the admission JSON object
/// (`authentication.k8s.io/v1`).
fn token_request_value(tr: &TokenRequest) -> ApiResult<Value> {
    let mut v = to_value(tr).map_err(ApiError::internal)?;
    if let Some(m) = v.as_object_mut() {
        m.insert(
            "apiVersion".to_owned(),
            Value::from("authentication.k8s.io/v1"),
        );
        m.insert("kind".to_owned(), Value::from("TokenRequest"));
    }
    Ok(v)
}

/// `CONNECT` options as the admission JSON object (`v1` `<Kind>Options`).
fn connect_value(o: &ConnectOptions) -> ApiResult<Value> {
    let v = match o {
        ConnectOptions::PodExec(x) => to_value(x),
        ConnectOptions::PodAttach(x) => to_value(x),
        ConnectOptions::PodPortForward(x) => to_value(x),
        ConnectOptions::PodProxy(x) => to_value(x),
        ConnectOptions::ServiceProxy(x) => to_value(x),
        ConnectOptions::NodeProxy(x) => to_value(x),
    };
    let mut v = v.map_err(ApiError::internal)?;
    if let Some(m) = v.as_object_mut() {
        m.insert("apiVersion".to_owned(), Value::from("v1"));
        m.insert("kind".to_owned(), Value::from(o.kind()));
    }
    Ok(v)
}

/// The `CONNECT` options of the same kind as `cur` decoded from `v` (a
/// mutating hook's result).
fn connect_from(cur: &ConnectOptions, v: &Value) -> ApiResult<ConnectOptions> {
    let bad = |e: String| {
        ApiError::internal(format!(
            "mutating admission produced invalid {}: {e}",
            cur.kind()
        ))
    };
    Ok(match cur {
        ConnectOptions::PodExec(_) => ConnectOptions::PodExec(from_value(v).map_err(bad)?),
        ConnectOptions::PodAttach(_) => ConnectOptions::PodAttach(from_value(v).map_err(bad)?),
        ConnectOptions::PodPortForward(_) => {
            ConnectOptions::PodPortForward(from_value(v).map_err(bad)?)
        }
        ConnectOptions::PodProxy(_) => ConnectOptions::PodProxy(from_value(v).map_err(bad)?),
        ConnectOptions::ServiceProxy(_) => {
            ConnectOptions::ServiceProxy(from_value(v).map_err(bad)?)
        }
        ConnectOptions::NodeProxy(_) => ConnectOptions::NodeProxy(from_value(v).map_err(bad)?),
    })
}
