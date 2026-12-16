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

use std::collections::{BTreeMap, BTreeSet};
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
use crate::pipeline::{ApiPipeline, WriteOpts};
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
    namespace: Option<(String, NamespaceState)>,
    /// `metadata.labels` of [`Self::namespace`] (`PodSecurity` policy).
    namespace_labels: Option<BTreeMap<String, String>>,
    /// The Pods of a namespace whose `pod-security.kubernetes.io/enforce`
    /// level an update may tighten (`PodSecurity` warnings).
    pods: Vec<Pod>,
    service_account: Option<(String, String, ServiceAccountInfo)>,
    pod: Option<(String, String, Pod)>,
    /// The `Node` a Pod's `kind: Node` owner reference names (mirror Pods:
    /// `NodeRestriction` verifies the owner UID against it).
    node: Option<Box<Node>>,
    limit_ranges: Vec<LimitRange>,
    priority_classes: Option<Vec<PriorityClassInfo>>,
    ingress_classes: Vec<IngressClassInfo>,
    runtime_class: Option<RuntimeClassInfo>,
    storage_classes: Vec<StorageClassInfo>,
    pvcs: BTreeMap<(String, String), PersistentVolumeClaim>,
    pvs: BTreeMap<String, PersistentVolume>,
    csi_driver_audiences: BTreeMap<String, BTreeSet<String>>,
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
        self.limit_ranges.clone()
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
        self.ingress_classes.clone()
    }

    fn get_runtime_class(&self, name: &str) -> Option<RuntimeClassInfo> {
        self.runtime_class
            .as_ref()
            .filter(|rc| rc.name == name)
            .cloned()
    }

    fn get_storage_class(&self, name: &str) -> Option<StorageClassInfo> {
        self.storage_classes
            .iter()
            .find(|sc| sc.name == name)
            .cloned()
    }

    fn default_storage_class(&self) -> Option<StorageClassInfo> {
        select_default_storage_class(&self.storage_classes).cloned()
    }

    fn get_pvc(&self, namespace: &str, name: &str) -> Option<PersistentVolumeClaim> {
        self.pvcs
            .get(&(namespace.to_owned(), name.to_owned()))
            .cloned()
    }

    fn get_pv(&self, name: &str) -> Option<PersistentVolume> {
        self.pvs.get(name).cloned()
    }

    fn csi_driver_has_token_audience(&self, driver_name: &str, audience: &str) -> bool {
        self.csi_driver_audiences
            .get(driver_name)
            .is_some_and(|auds| auds.contains(audience))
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

    /// Prefetches the cluster state of one chain phase. `needs`
    /// ([`rk_admission::AdmissionChain::state_needs`]) gates the
    /// PriorityClass / LimitRange lists and the Pod's ServiceAccount /
    /// RuntimeClass / owner-Node reads; everything else is always fetched.
    #[allow(clippy::cognitive_complexity)]
    async fn snapshot(
        &self,
        ns: &str,
        obj: &AdmissionObject,
        prefetch_ingress_classes: bool,
        pin: Option<&NamespacePin>,
        needs: StateNeeds,
    ) -> ApiResult<Snapshot> {
        let mut snap = Snapshot::default();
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
        if let AdmissionObject::Namespace(n) = obj {
            let enforced = n
                .metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key(pod_security::ENFORCE_LEVEL_LABEL));
            if enforced && !n.metadata.name.is_empty() {
                snap.pods = Box::pin(self.list_all::<Pod>(&n.metadata.name)).await?;
            }
        }
        if prefetch_ingress_classes
            && obj.as_ingress().is_some_and(|ing| {
                ing.spec.ingress_class_name.is_none()
                    && !ing.metadata.annotations.as_ref().is_some_and(|a| {
                        a.contains_key(
                            rk_admission::plugins::default_ingress_class::ANNOTATION_INGRESS_CLASS,
                        )
                    })
            })
        {
            let ics = Box::pin(self.list_all::<IngressClass>(""))
                .await
                .map_err(|err| {
                    ingress_class_lookup_forbidden(obj.metadata().name.as_str(), &err)
                })?;
            snap.ingress_classes = ics
                .iter()
                .map(IngressClassInfo::from_ingress_class)
                .collect();
        }
        let pod = obj.as_pod();
        if needs.priority_classes && (pod.is_some() || obj.as_priority_class().is_some()) {
            let pcs = self.list_all::<PriorityClass>("").await?;
            snap.priority_classes = Some(pcs.iter().map(pc_info).collect());
        }
        if needs.limit_ranges && (pod.is_some() || obj.as_pvc().is_some()) {
            snap.limit_ranges = self.list_all::<LimitRange>(ns).await?;
        }
        if obj.as_pvc().is_some() {
            let classes = Box::pin(self.list_all::<StorageClass>("")).await?;
            snap.storage_classes = classes.iter().map(sc_info).collect();
        }
        if let Some(tr) = obj.as_token_request() {
            if let Some(bound) = tr.spec.bound_object_ref.as_deref() {
                if bound.kind == "Pod" && !bound.name.is_empty() && !ns.is_empty() {
                    if let Some(bound_pod) = self.lookup::<Pod>(ns, &bound.name).await? {
                        Box::pin(self.populate_pod_csi_audiences(&mut snap, ns, &bound_pod))
                            .await?;
                        snap.pod = Some((ns.to_owned(), bound.name.clone(), bound_pod));
                    }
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

    async fn populate_pod_snapshot(
        &self,
        snap: &mut Snapshot,
        ns: &str,
        pod: &Pod,
        needs: StateNeeds,
    ) -> ApiResult<()> {
        if let Some(rc_name) = pod
            .spec
            .runtime_class_name
            .as_deref()
            .filter(|_| needs.runtime_class)
        {
            if !rc_name.is_empty() {
                if let Some(rc) = Box::pin(self.lookup::<RuntimeClass>("", rc_name)).await? {
                    snap.runtime_class = Some(rc_info(&rc));
                }
            }
        }
        if let Some(owner) = pod
            .metadata
            .owner_references
            .iter()
            .find(|o| needs.owner_node && o.kind == "Node" && !o.name.is_empty())
        {
            // Boxed: keeps every Pod write future (which awaits this
            // snapshot) small for the rare mirror-Pod lookup.
            snap.node = Box::pin(self.lookup::<Node>("", &owner.name))
                .await?
                .map(Box::new);
        }
        if !needs.service_account {
            return Ok(());
        }
        let sa = if pod.spec.service_account_name.is_empty() {
            DEFAULT_SERVICE_ACCOUNT
        } else {
            pod.spec.service_account_name.as_str()
        };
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
        if let Some(a) = found {
            snap.service_account = Some((
                ns.to_owned(),
                sa.to_owned(),
                ServiceAccountInfo::from_service_account(&a),
            ));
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

    /// Mutating admission over an erased object of resource `def`.
    pub(crate) async fn admit_mutate_raw(
        &self,
        def: &ResourceDef,
        a: &Admit<'_>,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        self.admit_mutate_gvr((def.group, def.version, def.resource), a, obj, old, w)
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
    ) -> ApiResult<()> {
        if !self.static_admits() {
            return Ok(());
        }
        let attrs = Self::attributes(gvr, a, w);
        if let Some(chain) = &self.cfg.admission {
            let prefetch_ingress_classes = a.op == AdmissionOperation::Create
                && a.sub.is_empty()
                && chain
                    .config()
                    .is_enabled(BuiltinPlugin::DefaultIngressClass);
            let needs = chain.state_needs(AdmissionPhase::Mutate, &attrs);
            let snap =
                Box::pin(self.snapshot(a.ns, obj, prefetch_ingress_classes, a.ns_pin, needs))
                    .await?;
            match chain.admit_mutate(&attrs, obj, old, &snap) {
                Ok(out) => self.admission_outcome(out),
                Err(e) => {
                    self.record_error_outcome(&e);
                    return Err(rejected(&e));
                }
            }
        }
        for p in &self.admission_plugins {
            p.admit(&attrs, obj, old).map_err(|e| rejected(&e))?;
        }
        Ok(())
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
        self.admit_validate_gvr((def.group, def.version, def.resource), a, obj, old, w)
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
        if !self.static_admits() {
            return Ok(());
        }
        let attrs = Self::attributes(gvr, a, w);
        if let Some(chain) = &self.cfg.admission {
            // Not reused from the mutating phase: mutating webhooks (and
            // the chain itself) may change the references a fresh read
            // resolves (`spec.serviceAccountName`, `runtimeClassName`, …).
            let needs = chain.state_needs(AdmissionPhase::Validate, &attrs);
            let snap = Box::pin(self.snapshot(a.ns, obj, false, a.ns_pin, needs)).await?;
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

    /// Mutating admission (before the REST strategy).
    pub(crate) async fn admit_mutate<K: ApiKind>(
        &self,
        a: &Admit<'_>,
        obj: &mut K,
        old: Option<&K>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        let before = w.exact.then(|| obj.clone());
        if self.static_admits() {
            let mut ao = obj.to_admission();
            let old = old.map(ApiKind::to_admission);
            self.admit_mutate_raw(K::DEF, a, &mut ao, old.as_ref(), w)
                .await?;
            obj.adopt_admission(ao);
        }
        if self.hooks.active() {
            Box::pin(self.hooks_mutate_typed(a, obj, old, w)).await?;
        }
        // F-251: an exact internal write commits only the change its caller
        // made; type metadata a webhook round trip stamps is not a change.
        if let Some(mut before) = before {
            let mut after = obj.clone();
            before.stamp_type_meta();
            after.stamp_type_meta();
            if after != before {
                return Err(ApiError::admission_changed_exact_write(
                    crate::pipeline::qr::<K>(),
                    a.name,
                ));
            }
        }
        Ok(())
    }

    /// Validating admission (after the REST strategy).
    pub(crate) async fn admit_validate<K: ApiKind>(
        &self,
        a: &Admit<'_>,
        obj: &K,
        old: Option<&K>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if self.static_admits() {
            let ao = obj.to_admission();
            let old = old.map(ApiKind::to_admission);
            self.admit_validate_raw(K::DEF, a, &ao, old.as_ref(), w)
                .await?;
        }
        if self.hooks.active() {
            Box::pin(self.hooks_validate_typed(a, obj, old, w)).await?;
        }
        Ok(())
    }

    /// DELETE admission (mutate + validate) for the stored object `obj`.
    pub(crate) async fn admit_delete<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        obj: &K,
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
            self.admit_mutate_raw(K::DEF, &a, &mut cur, Some(&old), w)
                .await?;
            self.admit_validate_raw(K::DEF, &a, &old, Some(&old), w)
                .await?;
        }
        if self.hooks.active() {
            Box::pin(self.hooks_delete_typed::<K>(&a, obj, w)).await?;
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
            Box::pin(self.admit_mutate_gvr(gvr, &a, &mut obj, None, w)).await?;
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
            Box::pin(self.admit_mutate_raw(&registry::PODS, &a, &mut obj, None, w)).await?;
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
        if self.static_admits() {
            let mut obj = AdmissionObject::token_request(tr);
            Box::pin(self.admit_mutate_raw(def, &a, &mut obj, None, w)).await?;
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
            Box::pin(self.admit_validate_raw(def, &a, &obj, None, w)).await?;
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
        if let Some(chain) = &self.cfg.admission {
            let snap = Box::pin(self.snapshot(ns, &obj, false, None, StateNeeds::ALL)).await?;
            match chain.admit_mutate(&attrs, &mut obj, None, &snap) {
                Ok(out) => self.admission_outcome(out),
                Err(e) => {
                    self.record_error_outcome(&e);
                    return Err(rejected(&e));
                }
            }
        }
        for p in &self.admission_plugins {
            p.admit(&attrs, &mut obj, None).map_err(|e| rejected(&e))?;
        }
        if let Some(chain) = &self.cfg.admission {
            let snap = Box::pin(self.snapshot(ns, &obj, false, None, StateNeeds::ALL)).await?;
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
        if self.static_admits() {
            self.admit_mutate_raw(def, &a, &mut obj, None, &w).await?;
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
            self.admit_validate_raw(def, &a, &obj, None, &w).await?;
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
