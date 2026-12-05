//! Dynamic Resource Allocation (DRA) `resource.k8s.io/v1` scheduler plugin
//! (`DeviceClass`, `ResourceSlice`, `ResourceClaim`, `ResourceClaimTemplate`).
//!
//! * [`DraCelEvaluator`]: compiles and caches `CELDeviceSelector` expressions
//!   with `rk-cel` (`CompiledProgram` + `ProgramCache`) over an exact
//!   `device.{driver, attributes, capacity, allowMultipleAllocations}` schema,
//!   implementing [`rk_scheduler_core::DeviceSelectorEval`].
//! * [`DraControllerState`]: informer-fed state wrapping
//!   [`rk_scheduler_core::DraState`] + raw `ResourceClaim` /
//!   `ResourceClaimTemplate` caches + per-kind `(uid, resourceVersion)`
//!   admission.
//! * [`DraFilter`]: statically dispatched kernel [`NodeExtension`] supporting
//!   normal Filter (with per-node plan memoization for Reserve) AND preemption
//!   simulation (`filter_without_pods`).
//! * [`bind_pod_dra`] / [`rollback_dra_claims`]: async PreBind persisting
//!   `ResourceClaim.status.allocation` and `status.reservedFor` with
//!   `resourceVersion` preconditions before `pods/binding`, rolling back cleanly
//!   on partial PreBind failure or subsequent bind failure so devices never leak.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rk_api_core::core_v1::{NodeSelector, NodeSelectorRequirement, NodeSelectorTerm, Pod};
use rk_api_meta::{ObjectMeta, Time, write_json_string};
use rk_api_resource::{
    AllocationResult, Device, DeviceAllocationResult, DeviceAttribute, DeviceClass,
    DeviceConstraint, DeviceRequest, DeviceRequestAllocationResult, DeviceSubRequest,
    ResourceClaim, ResourceClaimConsumerReference, ResourceClaimTemplate, ResourceSlice,
};
use rk_cel::{
    CelType, CompileConfig, CompileEnv, EvalContext, EvalScratch, EvalValue, ExtraVar,
    ObjectSchema, ProgramCache,
};
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions};
use rk_dyndoc::DynDoc;
use rk_informer::InformerEvent;
use rk_scheduler_core::{
    ClusterSnapshot, DeviceClassInput, DeviceSelectorEval, DraAllocatedDevice, DraAllocationMode,
    DraAttributeValue, DraClaimAllocation, DraConstraintInput, DraConsumerRef, DraDeviceInput,
    DraDeviceTaint, DraDeviceToleration, DraDeviceView, DraNodeSelection, DraPodAllocationPlan,
    DraPodPreFilter, DraRequestInput, DraRequestMode, DraState, DraSubRequestInput, Error,
    ErrorKind, ExtVerdict, FailReason, NodeExtension, NodeId, NodeSelectorTermInput,
    PodDraClaimRef, RequirementInput, ResourceClaimInput, ResourceSliceInput,
};

use crate::objects::{
    DeviceClassObject, ResourceClaimObject, ResourceClaimTemplateObject, ResourceSliceObject,
};
use crate::queue::ClusterEvent;
use crate::rv::RvTracker;
use crate::translate::{node_term, quantity_milli};

/// Annotation stamped by the ResourceClaim controller linking a template-created
/// claim back to its `pod.spec.resourceClaims[].name`.
const POD_CLAIM_NAME_ANNOTATION: &str = "resource.kubernetes.io/pod-claim-name";

/// DRA scheduler plugin configuration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DraOptions {
    /// Timeout for DRA PreBind (`ResourceClaim` status updates).
    pub prebind_timeout: Duration,
}

impl Default for DraOptions {
    fn default() -> Self {
        Self {
            prebind_timeout: Duration::from_secs(60),
        }
    }
}

/// A DRA informer event (one variant per watched `resource.k8s.io/v1` kind).
#[derive(Clone, Debug)]
pub enum DraEvent {
    /// `DeviceClass`.
    DeviceClass(InformerEvent<DeviceClassObject>),
    /// `ResourceSlice`.
    ResourceSlice(InformerEvent<ResourceSliceObject>),
    /// `ResourceClaim`.
    ResourceClaim(InformerEvent<ResourceClaimObject>),
    /// `ResourceClaimTemplate`.
    ResourceClaimTemplate(InformerEvent<ResourceClaimTemplateObject>),
}

/// Watched DRA kind (one `resourceVersion` floor each).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum DraKind {
    /// `DeviceClass`.
    DeviceClass,
    /// `ResourceSlice`.
    ResourceSlice,
    /// `ResourceClaim`.
    ResourceClaim,
    /// `ResourceClaimTemplate`.
    ResourceClaimTemplate,
}

fn split_event<T>(ev: &InformerEvent<T>) -> (&Arc<T>, bool) {
    match ev {
        InformerEvent::Deleted(o) => (o, true),
        InformerEvent::Added(o)
        | InformerEvent::Resync(o)
        | InformerEvent::Modified { new: o, .. } => (o, false),
    }
}

impl DraEvent {
    fn parts(&self) -> (DraKind, &ObjectMeta, bool) {
        fn p<T>(e: &InformerEvent<T>, m: fn(&T) -> &ObjectMeta) -> (&ObjectMeta, bool) {
            let (o, del) = split_event(e);
            (m(o), del)
        }
        let (kind, (meta, del)) = match self {
            Self::DeviceClass(e) => (DraKind::DeviceClass, p(e, |o| &o.0.metadata)),
            Self::ResourceSlice(e) => (DraKind::ResourceSlice, p(e, |o| &o.0.metadata)),
            Self::ResourceClaim(e) => (DraKind::ResourceClaim, p(e, |o| &o.0.metadata)),
            Self::ResourceClaimTemplate(e) => {
                (DraKind::ResourceClaimTemplate, p(e, |o| &o.0.metadata))
            }
        };
        (kind, meta, del)
    }
}

#[derive(Debug, Default)]
struct DraRv {
    class: RvTracker,
    slice: RvTracker,
    claim: RvTracker,
    template: RvTracker,
}

impl DraRv {
    fn get(&mut self, kind: DraKind) -> &mut RvTracker {
        match kind {
            DraKind::DeviceClass => &mut self.class,
            DraKind::ResourceSlice => &mut self.slice,
            DraKind::ResourceClaim => &mut self.claim,
            DraKind::ResourceClaimTemplate => &mut self.template,
        }
    }
}

/// `rk-cel`-backed [`DeviceSelectorEval`] evaluating Kubernetes DRA
/// `CELDeviceSelector` expressions against `device.{driver, attributes,
/// capacity, allowMultipleAllocations}`.
pub struct DraCelEvaluator {
    env: CompileEnv,
    config: CompileConfig,
    cache: ProgramCache,
    scratch: EvalScratch,
    empty_self: DynDoc,
    json_buf: Vec<u8>,
}

impl std::fmt::Debug for DraCelEvaluator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DraCelEvaluator")
            .field("cached_programs", &self.cache.len())
            .finish()
    }
}

impl Default for DraCelEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl DraCelEvaluator {
    /// Creates an evaluator with the Kubernetes DRA `device` CEL schema.
    #[must_use]
    pub fn new() -> Self {
        let domain_str = CelType::string_bounded(256);
        let attr_map = CelType::map_bounded(
            domain_str.clone(),
            CelType::map_bounded(domain_str.clone(), CelType::Dyn, 64),
            64,
        );
        let cap_map = CelType::map_bounded(
            domain_str.clone(),
            CelType::map_bounded(domain_str.clone(), CelType::Quantity, 64),
            64,
        );
        let device_schema = ObjectSchema::new()
            .with_field("driver", domain_str)
            .with_field("allowMultipleAllocations", CelType::Bool)
            .with_field("attributes", attr_map)
            .with_field("capacity", cap_map);
        let env = CompileEnv::new(CelType::Dyn)
            .without_old_self()
            .with_var("device", CelType::object(device_schema));
        Self {
            env,
            config: CompileConfig::default(),
            cache: ProgramCache::new(),
            scratch: EvalScratch::new(),
            empty_self: DynDoc::empty_object(),
            json_buf: Vec::with_capacity(512),
        }
    }

    /// Encodes `view` into a `DynDoc` matching the Kubernetes DRA CEL `device`
    /// variable layout (`driver`, `allowMultipleAllocations`, `attributes[domain][name]`,
    /// `capacity[domain][name]`).
    fn encode_device_doc(&mut self, view: DraDeviceView<'_>) -> Result<DynDoc, Error> {
        // Group attributes and capacities by domain (defaulting unqualified
        // names to `view.driver`).
        let mut attr_domains: BTreeMap<&str, Vec<(&str, &DraAttributeValue)>> = BTreeMap::new();
        attr_domains.entry(view.driver).or_default();
        for (k, v) in &view.device.attributes {
            let (dom, short) = k.split_once('/').unwrap_or((view.driver, k.as_str()));
            attr_domains.entry(dom).or_default().push((short, v));
        }

        let mut cap_domains: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
        cap_domains.entry(view.driver).or_default();
        for (k, raw) in &view.device.capacity_raw {
            let (dom, short) = k.split_once('/').unwrap_or((view.driver, k.as_str()));
            cap_domains
                .entry(dom)
                .or_default()
                .push((short, raw.as_str()));
        }

        self.json_buf.clear();
        if self.json_buf.capacity() > 64 * 1024 {
            self.json_buf = Vec::with_capacity(512);
        }
        let out = &mut self.json_buf;
        out.extend_from_slice(br#"{"driver":"#);
        write_json_string(view.driver, out);
        out.extend_from_slice(br#","allowMultipleAllocations":"#);
        out.extend_from_slice(if view.device.allow_multiple_allocations {
            b"true"
        } else {
            b"false"
        });

        out.extend_from_slice(br#","attributes":{"#);
        for (di, (dom, entries)) in attr_domains.iter().enumerate() {
            if di > 0 {
                out.push(b',');
            }
            write_json_string(dom, out);
            out.extend_from_slice(b":{");
            for (ei, (name, val)) in entries.iter().enumerate() {
                if ei > 0 {
                    out.push(b',');
                }
                write_json_string(name, out);
                out.push(b':');
                write_attr_json(val, out);
            }
            out.push(b'}');
        }
        out.push(b'}');

        out.extend_from_slice(br#","capacity":{"#);
        for (di, (dom, entries)) in cap_domains.iter().enumerate() {
            if di > 0 {
                out.push(b',');
            }
            write_json_string(dom, out);
            out.extend_from_slice(b":{");
            for (ei, (name, raw)) in entries.iter().enumerate() {
                if ei > 0 {
                    out.push(b',');
                }
                write_json_string(name, out);
                out.push(b':');
                write_json_string(raw, out);
            }
            out.push(b'}');
        }
        out.extend_from_slice(b"}}");

        DynDoc::parse(out).map_err(|e| {
            rk_scheduler_core::Error::new(
                ErrorKind::InvalidInput,
                format!("DRA device doc encode: {e}"),
            )
        })
    }
}

impl DeviceSelectorEval for DraCelEvaluator {
    fn eval_selector(&mut self, expr: &str, device: DraDeviceView<'_>) -> Result<bool, Error> {
        let prog = self
            .cache
            .get_or_compile(expr, &self.env, &self.config)
            .map_err(|e| {
                Error::new(
                    ErrorKind::InvalidInput,
                    format!("DRA CEL compile error for {expr:?}: {e}"),
                )
            })?;
        let doc = self.encode_device_doc(device)?;
        let vars = [ExtraVar {
            name: "device",
            value: doc.root_ref(),
        }];
        let ctx = EvalContext::new(self.empty_self.root_ref(), None).with_extra_vars(&vars);
        self.scratch.reset();
        match prog.eval_with_context(&ctx, &mut self.scratch) {
            Ok(outcome) => match outcome.value {
                EvalValue::Bool(b) => Ok(b),
                _ => Ok(false),
            },
            // Missing domain/attribute on a non-matching device evaluates to
            // non-match (false) cleanly.
            Err(_) => Ok(false),
        }
    }
}

fn write_i64_json(v: i64, out: &mut Vec<u8>) {
    if v < 0 {
        out.push(b'-');
    }
    let mut n = v.unsigned_abs();
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + u8::try_from(n % 10).unwrap_or(0);
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Some(slice) = buf.get(pos..) {
        out.extend_from_slice(slice);
    }
}

fn write_attr_json(val: &DraAttributeValue, out: &mut Vec<u8>) {
    match val {
        DraAttributeValue::Int(i) => {
            write_i64_json(*i, out);
        }
        DraAttributeValue::Bool(b) => {
            out.extend_from_slice(if *b { b"true" } else { b"false" });
        }
        DraAttributeValue::String(s) | DraAttributeValue::Version(s) => {
            write_json_string(s, out);
        }
        DraAttributeValue::Ints(xs) => {
            out.push(b'[');
            for (i, v) in xs.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_i64_json(*v, out);
            }
            out.push(b']');
        }
        DraAttributeValue::Bools(xs) => {
            out.push(b'[');
            for (i, &b) in xs.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(if b { b"true" } else { b"false" });
            }
            out.push(b']');
        }
        DraAttributeValue::Strings(xs) | DraAttributeValue::Versions(xs) => {
            out.push(b'[');
            for (i, s) in xs.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_json_string(s, out);
            }
            out.push(b']');
        }
    }
}

/// Scheduler-side DRA state (informer-fed kernel [`DraState`] + raw API
/// objects for `ResourceClaim` PreBind status updates).
#[derive(Debug)]
pub struct DraControllerState {
    options: DraOptions,
    core: DraState,
    raw_claims: HashMap<String, Arc<ResourceClaim>>,
    templates: HashMap<String, Arc<ResourceClaimTemplate>>,
    rv: DraRv,
}

impl DraControllerState {
    /// Empty state.
    #[must_use]
    pub fn new(options: DraOptions) -> Self {
        Self {
            options,
            core: DraState::new(),
            raw_claims: HashMap::new(),
            templates: HashMap::new(),
            rv: DraRv::default(),
        }
    }

    /// Options.
    #[must_use]
    pub fn options(&self) -> DraOptions {
        self.options
    }

    /// Underlying pure DRA state.
    #[must_use]
    pub fn core(&self) -> &DraState {
        &self.core
    }

    /// Mutable pure DRA state.
    pub fn core_mut(&mut self) -> &mut DraState {
        &mut self.core
    }

    /// Raises `kind`'s `resourceVersion` floor to its seed list RV.
    pub fn seal(&mut self, kind: DraKind, list_rv: &str) {
        self.rv.get(kind).seal(list_rv);
    }

    /// Applies a DRA informer event; returns the [`ClusterEvent`] to wake
    /// unschedulable pods, or `None` when dropped as stale.
    pub fn apply(&mut self, ev: &DraEvent) -> Option<ClusterEvent> {
        let (kind, meta, del) = ev.parts();
        let key = if meta.namespace.is_empty() {
            meta.name.clone()
        } else {
            format!("{}/{}", meta.namespace, meta.name)
        };
        let tracker = self.rv.get(kind);
        let admitted = if del {
            tracker.admit_delete(&key, &meta.uid, &meta.resource_version)
        } else {
            tracker.admit_upsert(&key, &meta.uid, &meta.resource_version)
        };
        admitted.then(|| self.apply_admitted(ev))
    }

    fn apply_admitted(&mut self, ev: &DraEvent) -> ClusterEvent {
        match ev {
            DraEvent::DeviceClass(e) => {
                let (o, del) = split_event(e);
                if del {
                    self.core.remove_device_class(&o.0.metadata.name);
                } else {
                    self.core.upsert_device_class(device_class_to_input(&o.0));
                }
                ClusterEvent::DEVICE_CLASS_CHANGE
            }
            DraEvent::ResourceSlice(e) => {
                let (o, del) = split_event(e);
                if del {
                    self.core.remove_resource_slice(&o.0.metadata.name);
                } else {
                    self.core
                        .upsert_resource_slice(resource_slice_to_input(&o.0));
                }
                ClusterEvent::RESOURCE_SLICE_CHANGE
            }
            DraEvent::ResourceClaim(e) => {
                let (o, del) = split_event(e);
                let key = format!("{}/{}", o.0.metadata.namespace, o.0.metadata.name);
                if del {
                    self.raw_claims.remove(&key);
                    self.core.remove_resource_claim(&key);
                } else {
                    self.raw_claims.insert(key, Arc::new(o.0.clone()));
                    self.core
                        .upsert_resource_claim(resource_claim_to_input(&o.0));
                }
                ClusterEvent::RESOURCE_CLAIM_CHANGE
            }
            DraEvent::ResourceClaimTemplate(e) => {
                let (o, del) = split_event(e);
                let key = format!("{}/{}", o.0.metadata.namespace, o.0.metadata.name);
                if del {
                    self.templates.remove(&key);
                } else {
                    self.templates.insert(key, Arc::new(o.0.clone()));
                }
                ClusterEvent::RESOURCE_CLAIM_TEMPLATE_CHANGE
            }
        }
    }

    /// Resolves `pod.spec.resourceClaims` into concrete `ResourceClaim` keys,
    /// handling both `resourceClaimName` and `resourceClaimTemplateName` (via
    /// `pod.status.resourceClaimStatuses` or ownerReference lookup).
    ///
    /// Returns `Ok(None)` when the pod declares no `resourceClaims`.
    pub fn prefilter_pod(&self, pod: &Pod) -> Result<Option<DraPodPreFilter>, FailReason> {
        if pod.spec.resource_claims.is_empty() {
            return Ok(None);
        }
        let ns = &pod.metadata.namespace;
        let pod_uid = &pod.metadata.uid;
        let mut refs = Vec::with_capacity(pod.spec.resource_claims.len());

        for rc in &pod.spec.resource_claims {
            if let Some(claim_name) = rc.resource_claim_name.as_deref() {
                if claim_name.is_empty() {
                    return Err(FailReason::DraClaimNotFound);
                }
                refs.push(PodDraClaimRef {
                    pod_claim_name: rc.name.clone(),
                    claim_key: format!("{ns}/{claim_name}"),
                    from_template: false,
                });
            } else if let Some(tpl_name) = rc.resource_claim_template_name.as_deref() {
                if tpl_name.is_empty() {
                    return Err(FailReason::DraClaimNotFound);
                }
                // 1. Primary upstream path: `pod.status.resourceClaimStatuses`.
                let status_name = pod
                    .status
                    .resource_claim_statuses
                    .iter()
                    .find(|s| s.name == rc.name)
                    .and_then(|s| s.resource_claim_name.as_deref())
                    .filter(|s| !s.is_empty());

                let resolved_name = if let Some(name) = status_name {
                    Some(name.to_owned())
                } else {
                    // 2. Fallback: find a claim in `ns` owned by this pod UID
                    //    matching `pod-claim-name` annotation or `<pod>-<claim>-` prefix.
                    let prefix = format!("{}-{}-", pod.metadata.name, rc.name);
                    self.raw_claims.values().find_map(|c| {
                        if c.metadata.namespace != *ns {
                            return None;
                        }
                        let owned_by_pod = !pod_uid.is_empty()
                            && c.metadata
                                .owner_references
                                .iter()
                                .any(|r| r.kind == "Pod" && r.uid == *pod_uid);
                        if !owned_by_pod {
                            return None;
                        }
                        let ann_match = c
                            .metadata
                            .annotations
                            .as_ref()
                            .and_then(|a| a.get(POD_CLAIM_NAME_ANNOTATION))
                            .is_some_and(|v| v == &rc.name);
                        if ann_match || c.metadata.name.starts_with(&prefix) {
                            Some(c.metadata.name.clone())
                        } else {
                            None
                        }
                    })
                };

                let Some(claim_name) = resolved_name else {
                    return Err(FailReason::DraClaimNotFound);
                };
                refs.push(PodDraClaimRef {
                    pod_claim_name: rc.name.clone(),
                    claim_key: format!("{ns}/{claim_name}"),
                    from_template: true,
                });
            } else {
                return Err(FailReason::DraClaimNotFound);
            }
        }

        let pf = self.core.prefilter_pod(pod_uid, &refs)?;
        Ok(Some(pf))
    }

    /// Reserves `plan` in memory under `(pod_uid, attempt)` and builds the
    /// [`DraPreBindPlan`] carrying the raw `ResourceClaim`s (with their current
    /// `resourceVersion` preconditions) to persist in PreBind.
    pub fn reserve(
        &mut self,
        pod: &Pod,
        attempt: u64,
        plan: &DraPodAllocationPlan,
    ) -> Result<DraPreBindPlan, String> {
        let consumer = DraConsumerRef {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
        };
        let mut updates =
            Vec::with_capacity(plan.new_allocations.len() + plan.existing_claims.len());
        for (key, alloc) in &plan.new_allocations {
            let Some(raw) = self.raw_claims.get(key) else {
                return Err(format!("resource claim {key} disappeared before Reserve"));
            };
            updates.push(DraClaimUpdate {
                claim: Arc::clone(raw),
                set_allocation: Some(alloc.clone()),
            });
        }
        for key in &plan.existing_claims {
            let Some(raw) = self.raw_claims.get(key) else {
                return Err(format!("resource claim {key} disappeared before Reserve"));
            };
            let already_reserved = raw
                .status
                .reserved_for
                .iter()
                .any(|r| r.uid == pod.metadata.uid);
            if !already_reserved {
                updates.push(DraClaimUpdate {
                    claim: Arc::clone(raw),
                    set_allocation: None,
                });
            }
        }
        self.core
            .reserve(&pod.metadata.uid, attempt, &consumer, plan)
            .map_err(|e| e.to_string())?;
        Ok(DraPreBindPlan {
            node_name: plan.node_name.clone(),
            consumer,
            updates,
        })
    }

    /// Reverts in-memory DRA reservations for `(pod_uid, attempt)`.
    pub fn unreserve(&mut self, pod_uid: &str, attempt: u64) -> bool {
        self.core.unreserve(pod_uid, attempt)
    }

    /// Confirms an in-memory DRA reservation once the Pod bind succeeded.
    pub fn confirm_reservation(&mut self, pod_uid: &str, attempt: u64) {
        self.core.confirm_reservation(pod_uid, attempt);
    }

    /// Gets a cached `ResourceClaimTemplate` by `namespace/name`.
    #[must_use]
    pub fn template(&self, key: &str) -> Option<&Arc<ResourceClaimTemplate>> {
        self.templates.get(key)
    }
}

/// One `ResourceClaim` status update to persist in PreBind.
#[derive(Clone, Debug)]
pub struct DraClaimUpdate {
    /// Cached `ResourceClaim` snapshot (carries `metadata.resourceVersion`).
    pub claim: Arc<ResourceClaim>,
    /// `Some` when PreBind must populate `status.allocation`; `None` when
    /// only appending the consumer to `status.reservedFor`.
    pub set_allocation: Option<DraClaimAllocation>,
}

/// Planned DRA PreBind work attached to a [`crate::BindRequest`].
#[derive(Clone, Debug)]
pub struct DraPreBindPlan {
    /// Selected node.
    pub node_name: String,
    /// Consumer reference for the pod being bound.
    pub consumer: DraConsumerRef,
    /// Claims to update via `resourceclaims/status` before `pods/binding`.
    pub updates: Vec<DraClaimUpdate>,
}

/// Record of claims actually written by [`bind_pod_dra`], used to roll back
/// API state if a later claim write or `pods/binding` fails.
#[derive(Clone, Debug, Default)]
pub struct DraWrittenClaims {
    /// Consumer reference written to `status.reservedFor`.
    pub consumer_uid: String,
    /// `(namespace, name, we_set_allocation)`.
    pub entries: Vec<(String, String, bool)>,
}

/// Per-cycle kernel [`NodeExtension`] for `DynamicResources`.
pub struct DraFilter<'a> {
    snap: &'a ClusterSnapshot,
    state: &'a DraControllerState,
    prefilter: &'a DraPodPreFilter,
    eval: DraCelEvaluator,
    /// `node_slot` -> planned allocation (memoized only on real scheduling
    /// passes where `removed_pod_uids` is empty).
    memo: BTreeMap<u32, Result<DraPodAllocationPlan, FailReason>>,
}

impl<'a> DraFilter<'a> {
    /// Creates a DRA filter for one pod whose PreFilter produced `prefilter`.
    #[must_use]
    pub fn new(
        snap: &'a ClusterSnapshot,
        state: &'a DraControllerState,
        prefilter: &'a DraPodPreFilter,
    ) -> Self {
        Self {
            snap,
            state,
            prefilter,
            eval: DraCelEvaluator::new(),
            memo: BTreeMap::new(),
        }
    }

    /// Takes the memoized [`DraPodAllocationPlan`] for the chosen node.
    #[must_use]
    pub fn take_plan(mut self, node: NodeId) -> Option<DraPodAllocationPlan> {
        self.memo.remove(&node.index()).and_then(Result::ok)
    }
}

impl NodeExtension for DraFilter<'_> {
    fn active(&self) -> bool {
        true
    }

    fn filter(&mut self, node: NodeId, _name: &str) -> ExtVerdict {
        let snap = self.snap;
        let state = self.state;
        let pf = self.prefilter;
        let eval = &mut self.eval;
        let res = self
            .memo
            .entry(node.index())
            .or_insert_with(|| state.core.allocate_for_node(snap, node, pf, &[], eval));
        match res {
            Ok(_) => ExtVerdict::PASS,
            Err(reason) => ExtVerdict::fail(*reason),
        }
    }

    fn filter_without_pods(
        &mut self,
        node: NodeId,
        _name: &str,
        removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        if removed_pod_uids.is_empty() {
            return self.filter(node, _name);
        }
        match self.state.core.allocate_for_node(
            self.snap,
            node,
            self.prefilter,
            removed_pod_uids,
            &mut self.eval,
        ) {
            Ok(_) => ExtVerdict::PASS,
            Err(reason) => ExtVerdict::fail(reason),
        }
    }
}

/// Persists `plan`'s `ResourceClaim.status.allocation` and `status.reservedFor`
/// updates (preserving each claim's `resourceVersion` precondition) before
/// `pods/binding`. On any failure, rolls back every claim already written in
/// this call so devices never leak.
pub async fn bind_pod_dra<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
) -> Result<DraWrittenClaims, String> {
    let deadline = tokio::time::Instant::now()
        .checked_add(options.prebind_timeout)
        .unwrap_or_else(tokio::time::Instant::now);
    let work = bind_pod_dra_inner(client, ctx, plan);
    match tokio::time::timeout_at(deadline, work).await {
        Ok(res) => res,
        Err(_) => {
            Err("allocating dynamic resources: timed out updating ResourceClaim status".to_owned())
        }
    }
}

async fn bind_pod_dra_inner<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
) -> Result<DraWrittenClaims, String> {
    let mut written = DraWrittenClaims {
        consumer_uid: plan.consumer.uid.clone(),
        entries: Vec::with_capacity(plan.updates.len()),
    };
    let opts = UpdateOptions::default();

    for u in &plan.updates {
        let mut updated = (*u.claim).clone();
        let we_set_alloc = if let Some(alloc) = &u.set_allocation {
            updated.status.allocation = Some(Box::new(allocation_to_api(alloc, SystemTime::now())));
            true
        } else {
            false
        };
        if !updated
            .status
            .reserved_for
            .iter()
            .any(|r| r.uid == plan.consumer.uid)
        {
            updated
                .status
                .reserved_for
                .push(ResourceClaimConsumerReference {
                    api_group: plan.consumer.api_group.clone(),
                    resource: plan.consumer.resource.clone(),
                    name: plan.consumer.name.clone(),
                    uid: plan.consumer.uid.clone(),
                });
        }
        let obj = ResourceClaimObject(updated);
        if let Err(e) = client.update_status(ctx, &obj, &opts).await {
            // Roll back any claims we already mutated in this PreBind.
            rollback_dra_claims(client, ctx, &written).await;
            return Err(format!(
                "updating ResourceClaim {}/{} status: {}",
                u.claim.metadata.namespace,
                u.claim.metadata.name,
                e.message()
            ));
        }
        written.entries.push((
            u.claim.metadata.namespace.clone(),
            u.claim.metadata.name.clone(),
            we_set_alloc,
        ));
    }

    Ok(written)
}

/// Best-effort API rollback after a partial DRA PreBind failure or a definite
/// `pods/binding` failure: removes `written.consumer_uid` from each claim's
/// `status.reservedFor` and clears `status.allocation` when this attempt set
/// it and no consumers remain.
pub async fn rollback_dra_claims<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    written: &DraWrittenClaims,
) {
    let get_opts = GetOptions::default();
    let upd_opts = UpdateOptions::default();
    for (ns, name, we_set_alloc) in &written.entries {
        let Ok(mut current) = client
            .get_typed::<ResourceClaimObject>(ctx, NamespaceScope::namespaced(ns), name, &get_opts)
            .await
        else {
            continue;
        };
        let before_len = current.0.status.reserved_for.len();
        current
            .0
            .status
            .reserved_for
            .retain(|r| r.uid != written.consumer_uid);
        let mut changed = current.0.status.reserved_for.len() != before_len;
        if *we_set_alloc
            && current.0.status.reserved_for.is_empty()
            && current.0.status.allocation.is_some()
        {
            current.0.status.allocation = None;
            changed = true;
        }
        if changed {
            drop(client.update_status(ctx, &current, &upd_opts).await);
        }
    }
}

// ============================================================================
// resource.k8s.io/v1 <-> rk_scheduler_core::dra translation
// ============================================================================

/// Translates a `resource.k8s.io/v1` `DeviceClass` into [`DeviceClassInput`].
#[must_use]
pub fn device_class_to_input(dc: &DeviceClass) -> DeviceClassInput {
    DeviceClassInput {
        name: dc.metadata.name.clone(),
        cel_selectors: dc
            .spec
            .selectors
            .iter()
            .filter_map(|s| s.cel.as_deref().map(|c| c.expression.clone()))
            .collect(),
    }
}

/// Translates a `resource.k8s.io/v1` `ResourceSlice` into [`ResourceSliceInput`].
#[must_use]
pub fn resource_slice_to_input(rs: &ResourceSlice) -> ResourceSliceInput {
    let node_selection = if rs.spec.per_device_node_selection == Some(true) {
        DraNodeSelection::PerDevice
    } else if let Some(n) = rs.spec.node_name.as_deref().filter(|n| !n.is_empty()) {
        DraNodeSelection::NodeName(n.to_owned())
    } else if let Some(ns) = rs.spec.node_selector.as_deref() {
        DraNodeSelection::NodeSelector(
            ns.node_selector_terms
                .iter()
                .flatten()
                .map(node_term)
                .collect(),
        )
    } else if rs.spec.all_nodes == Some(true) {
        DraNodeSelection::AllNodes
    } else {
        // Unspecified node selection defaults to no matching node (empty selector).
        DraNodeSelection::NodeSelector(Vec::new())
    };

    ResourceSliceInput {
        name: rs.metadata.name.clone(),
        driver: rs.spec.driver.clone(),
        pool_name: rs.spec.pool.name.clone(),
        pool_generation: rs.spec.pool.generation,
        resource_slice_count: rs.spec.pool.resource_slice_count,
        node_selection,
        devices: rs.spec.devices.iter().map(device_to_input).collect(),
    }
}

fn device_to_input(d: &Device) -> DraDeviceInput {
    let attributes = d
        .attributes
        .as_ref()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| attr_to_input(v).map(|av| (k.clone(), av)))
                .collect()
        })
        .unwrap_or_default();
    let mut capacity_milli = Vec::new();
    let mut capacity_raw = Vec::new();
    if let Some(m) = &d.capacity {
        for (k, cap) in m {
            capacity_milli.push((k.clone(), quantity_milli(&cap.value)));
            capacity_raw.push((k.clone(), cap.value.as_str().to_owned()));
        }
    }
    let taints = d
        .taints
        .iter()
        .map(|t| DraDeviceTaint {
            key: t.key.clone(),
            value: t.value.clone(),
            effect: t.effect.clone(),
        })
        .collect();
    let node_selector = d.node_selector.as_deref().map(|ns| {
        ns.node_selector_terms
            .iter()
            .flatten()
            .map(node_term)
            .collect()
    });
    DraDeviceInput {
        name: d.name.clone(),
        attributes,
        capacity_milli,
        capacity_raw,
        allow_multiple_allocations: d.allow_multiple_allocations == Some(true),
        taints,
        node_name: d.node_name.clone(),
        node_selector,
        all_nodes: d.all_nodes,
        binds_to_node: d.binds_to_node == Some(true),
    }
}

fn attr_to_input(a: &DeviceAttribute) -> Option<DraAttributeValue> {
    if let Some(i) = a.int {
        return Some(DraAttributeValue::Int(i));
    }
    if let Some(b) = a.bool {
        return Some(DraAttributeValue::Bool(b));
    }
    if let Some(s) = &a.string {
        return Some(DraAttributeValue::String(s.clone()));
    }
    if let Some(v) = &a.version {
        return Some(DraAttributeValue::Version(v.clone()));
    }
    if !a.ints.is_empty() {
        return Some(DraAttributeValue::Ints(a.ints.clone()));
    }
    if !a.bools.is_empty() {
        return Some(DraAttributeValue::Bools(a.bools.clone()));
    }
    if !a.strings.is_empty() {
        return Some(DraAttributeValue::Strings(a.strings.clone()));
    }
    if !a.versions.is_empty() {
        return Some(DraAttributeValue::Versions(a.versions.clone()));
    }
    None
}

/// Translates a `resource.k8s.io/v1` `ResourceClaim` into [`ResourceClaimInput`].
#[must_use]
pub fn resource_claim_to_input(rc: &ResourceClaim) -> ResourceClaimInput {
    let owner_pod_uid = rc
        .metadata
        .owner_references
        .iter()
        .find(|r| r.kind == "Pod")
        .map(|r| r.uid.clone());
    let requests = rc
        .spec
        .devices
        .requests
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(request_to_input)
        .collect();
    let constraints = rc
        .spec
        .devices
        .constraints
        .iter()
        .map(constraint_to_input)
        .collect();
    let allocation = rc.status.allocation.as_deref().map(allocation_from_api);
    let reserved_for = rc
        .status
        .reserved_for
        .iter()
        .map(|r| DraConsumerRef {
            api_group: r.api_group.clone(),
            resource: r.resource.clone(),
            name: r.name.clone(),
            uid: r.uid.clone(),
        })
        .collect();

    ResourceClaimInput {
        namespace: rc.metadata.namespace.clone(),
        name: rc.metadata.name.clone(),
        uid: rc.metadata.uid.clone(),
        resource_version: rc.metadata.resource_version.clone(),
        deleting: rc.metadata.deletion_timestamp.is_some(),
        owner_pod_uid,
        requests,
        constraints,
        allocation,
        reserved_for,
    }
}

fn allocation_mode_from_str(mode: &str, count: i64) -> DraAllocationMode {
    if mode == "All" {
        DraAllocationMode::All
    } else {
        let c = u64::try_from(count).unwrap_or(1).max(1);
        DraAllocationMode::ExactCount(c)
    }
}

fn request_to_input(r: &DeviceRequest) -> Option<DraRequestInput> {
    if let Some(ex) = r.exactly.as_deref() {
        let capacity_requests = ex
            .capacity
            .as_deref()
            .and_then(|c| c.requests.as_ref())
            .map(|m| {
                m.iter()
                    .map(|(k, q)| (k.clone(), quantity_milli(q)))
                    .collect()
            })
            .unwrap_or_default();
        return Some(DraRequestInput {
            name: r.name.clone(),
            mode: DraRequestMode::Exactly(DraSubRequestInput {
                name: String::new(),
                device_class_name: ex.device_class_name.clone(),
                cel_selectors: ex
                    .selectors
                    .iter()
                    .filter_map(|s| s.cel.as_deref().map(|c| c.expression.clone()))
                    .collect(),
                allocation_mode: allocation_mode_from_str(&ex.allocation_mode, ex.count),
                admin_access: ex.admin_access == Some(true),
                tolerations: ex
                    .tolerations
                    .iter()
                    .map(|t| DraDeviceToleration {
                        key: t.key.clone(),
                        operator: t.operator.clone(),
                        value: t.value.clone(),
                        effect: t.effect.clone(),
                    })
                    .collect(),
                capacity_requests,
            }),
        });
    }
    if !r.first_available.is_empty() {
        let subs = r.first_available.iter().map(sub_request_to_input).collect();
        return Some(DraRequestInput {
            name: r.name.clone(),
            mode: DraRequestMode::FirstAvailable(subs),
        });
    }
    None
}

fn sub_request_to_input(s: &DeviceSubRequest) -> DraSubRequestInput {
    let capacity_requests = s
        .capacity
        .as_deref()
        .and_then(|c| c.requests.as_ref())
        .map(|m| {
            m.iter()
                .map(|(k, q)| (k.clone(), quantity_milli(q)))
                .collect()
        })
        .unwrap_or_default();
    DraSubRequestInput {
        name: s.name.clone(),
        device_class_name: s.device_class_name.clone(),
        cel_selectors: s
            .selectors
            .iter()
            .filter_map(|sel| sel.cel.as_deref().map(|c| c.expression.clone()))
            .collect(),
        allocation_mode: allocation_mode_from_str(&s.allocation_mode, s.count),
        admin_access: false,
        tolerations: s
            .tolerations
            .iter()
            .map(|t| DraDeviceToleration {
                key: t.key.clone(),
                operator: t.operator.clone(),
                value: t.value.clone(),
                effect: t.effect.clone(),
            })
            .collect(),
        capacity_requests,
    }
}

fn constraint_to_input(c: &DeviceConstraint) -> DraConstraintInput {
    DraConstraintInput {
        requests: c.requests.clone(),
        match_attribute: c.match_attribute.clone(),
        distinct_attribute: c.distinct_attribute.clone(),
    }
}

fn allocation_from_api(a: &AllocationResult) -> DraClaimAllocation {
    let results = a
        .devices
        .results
        .iter()
        .map(|r| DraAllocatedDevice {
            request: r.request.clone(),
            driver: r.driver.clone(),
            pool: r.pool.clone(),
            device: r.device.clone(),
            admin_access: r.admin_access == Some(true),
            share_id: r.share_id.clone(),
        })
        .collect();
    let node_selector = a.node_selector.as_deref().map(|ns| {
        ns.node_selector_terms
            .iter()
            .flatten()
            .map(node_term)
            .collect()
    });
    DraClaimAllocation {
        results,
        node_selector,
    }
}

fn allocation_to_api(a: &DraClaimAllocation, now: SystemTime) -> AllocationResult {
    let results = a
        .results
        .iter()
        .map(|r| DeviceRequestAllocationResult {
            request: r.request.clone(),
            driver: r.driver.clone(),
            pool: r.pool.clone(),
            device: r.device.clone(),
            admin_access: r.admin_access.then_some(true),
            share_id: r.share_id.clone(),
            ..DeviceRequestAllocationResult::default()
        })
        .collect();
    let node_selector = a.node_selector.as_ref().map(|terms| {
        Box::new(NodeSelector {
            node_selector_terms: Some(terms.iter().map(node_term_to_api).collect()),
        })
    });
    AllocationResult {
        devices: DeviceAllocationResult {
            results,
            config: Vec::new(),
        },
        node_selector,
        allocation_timestamp: Some(Time::from_system_time(now)),
    }
}

fn node_term_to_api(t: &NodeSelectorTermInput) -> NodeSelectorTerm {
    let to_req = |r: &RequirementInput| NodeSelectorRequirement {
        key: r.key.clone(),
        operator: r.operator.clone(),
        values: r.values.clone(),
    };
    NodeSelectorTerm {
        match_expressions: t.match_expressions.iter().map(to_req).collect(),
        match_fields: t.match_fields.iter().map(to_req).collect(),
    }
}
