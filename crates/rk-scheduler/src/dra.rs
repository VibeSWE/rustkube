//! Dynamic Resource Allocation (DRA) `resource.k8s.io/v1` scheduler plugin
//! (`DeviceClass`, `ResourceSlice`, `ResourceClaim`, `ResourceClaimTemplate`).
//!
//! * [`DraCelEvaluator`]: compiles and caches `CELDeviceSelector` expressions
//!   with `rk-cel` (`CompiledProgram` + `ProgramCache`) over the Kubernetes
//!   `device.{driver, attributes, capacity, allowMultipleAllocations}`
//!   schema. Each device gets a runtime schema so `version` / `versions`
//!   attributes are typed `kubernetes.Semver`; compile errors, runtime errors
//!   and non-boolean results are **errors** (never a silent non-match).
//! * [`DraControllerState`]: informer-fed state wrapping
//!   [`rk_scheduler_core::DraState`] + raw caches + per-kind
//!   `(uid, resourceVersion)` admission; resolves template claims strictly
//!   (controller owner reference + exact claim slot identity).
//! * [`DraFilter`]: statically dispatched kernel [`NodeExtension`] (Filter
//!   memoizes compact per-node solutions, Score normalizes `firstAvailable`
//!   preference, preemption simulation via `filter_without_pods`).
//! * [`bind_pod_dra`] / [`rollback_dra_claims`]: PreBind adds the
//!   `resource.kubernetes.io/delete-protection` finalizer (metadata update)
//!   before writing `status.allocation` + `status.reservedFor` with the
//!   returned `resourceVersion`; every write is recorded in a shared
//!   [`DraWriteLog`] outside the cancellable future so a timeout, ticket
//!   retirement or partial failure is reconciled (`GET`) and rolled back with
//!   claim-UID / allocation-identity checks and `409` retries.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use rk_api_core::core_v1::{NodeSelector, NodeSelectorRequirement, NodeSelectorTerm, Pod};
use rk_api_meta::{ObjectMeta, Quantity, Time, write_json_string};
use rk_api_resource::{
    AllocationResult, CapacityRequestPolicy, Device, DeviceAllocationConfiguration,
    DeviceAllocationResult, DeviceAttribute, DeviceClass, DeviceConstraint, DeviceRequest,
    DeviceRequestAllocationResult, DeviceSubRequest, DeviceToleration, ResourceClaim,
    ResourceClaimConsumerReference, ResourceClaimTemplate, ResourceSlice,
};
use rk_cel::{
    CelType, CompileConfig, CompileEnv, EvalContext, EvalScratch, EvalValue, ExtraVar,
    ObjectSchema, ProgramCache,
};
use rk_client_api::{
    ClientError, GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};
use rk_dyndoc::DynDoc;
use rk_informer::InformerEvent;
use rk_scheduler_core::{
    ClusterSnapshot, DELETE_PROTECTION_FINALIZER, DeviceClassInput, DeviceSelectorEval,
    DraAllocError, DraAllocatedDevice, DraAllocatedDeviceStatus, DraAllocationMode,
    DraAttributeValue, DraCapacity, DraClaimAllocation, DraConstraintInput, DraConsumerRef,
    DraDeviceInput, DraDeviceTaint, DraDeviceToleration, DraDeviceView, DraNodeSelection,
    DraNodeSolution, DraPodAllocationPlan, DraPodPreFilter, DraRequestInput, DraRequestMode,
    DraRequestPolicy, DraScratch, DraState, DraSubRequestInput, DraUsage, DraValidRange, Error,
    ErrorKind, ExtVerdict, FailReason, NANO, NodeExtension, NodeId, NodeSelectorTermInput,
    PodDraClaimRef, RequirementInput, ResourceClaimInput, ResourceSliceInput,
};

use crate::objects::{
    DeviceClassObject, ResourceClaimObject, ResourceClaimTemplateObject, ResourceSliceObject,
};
use crate::queue::ClusterEvent;
use crate::rv::RvTracker;
use crate::translate::node_term;

/// Annotation stamped by the ResourceClaim controller linking a template-created
/// claim back to its `pod.spec.resourceClaims[].name`.
pub const POD_CLAIM_NAME_ANNOTATION: &str = "resource.kubernetes.io/pod-claim-name";

/// Conflict retries for one claim write (PreBind and rollback).
const CLAIM_WRITE_ATTEMPTS: usize = 5;

/// Weight of the normalized (`0..=100`) DRA `firstAvailable` score.
const DRA_SCORE_WEIGHT: i64 = 1;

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
///
/// Persistent across cycles: compiled programs live in a [`ProgramCache`]
/// and each device's encoded document + runtime schema is cached until the
/// DRA inventory generation changes ([`Self::begin`]).
pub struct DraCelEvaluator {
    env: CompileEnv,
    config: CompileConfig,
    cache: ProgramCache,
    scratch: EvalScratch,
    empty_self: DynDoc,
    json_buf: Vec<u8>,
    /// `device pointer` -> (document, runtime schema), valid for
    /// `devices_generation`.
    devices: BTreeMap<usize, (DynDoc, CelType)>,
    devices_generation: Option<u64>,
}

impl std::fmt::Debug for DraCelEvaluator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DraCelEvaluator")
            .field("cached_programs", &self.cache.len())
            .field("cached_devices", &self.devices.len())
            .finish()
    }
}

impl Default for DraCelEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

fn domain_str() -> CelType {
    CelType::string_bounded(256)
}

fn capacity_type() -> CelType {
    CelType::map_bounded(
        domain_str(),
        CelType::map_bounded(domain_str(), CelType::Quantity, 64),
        64,
    )
}

fn attr_cel_type(v: &DraAttributeValue) -> CelType {
    match v {
        DraAttributeValue::Int(_) => CelType::Int,
        DraAttributeValue::Bool(_) => CelType::Bool,
        DraAttributeValue::String(_) => CelType::string(),
        DraAttributeValue::Version(_) => CelType::Semver,
        DraAttributeValue::Ints(_) => CelType::list(CelType::Int),
        DraAttributeValue::Bools(_) => CelType::list(CelType::Bool),
        DraAttributeValue::Strings(_) => CelType::list(CelType::string()),
        DraAttributeValue::Versions(_) => CelType::list(CelType::Semver),
    }
}

impl DraCelEvaluator {
    /// Creates an evaluator with the Kubernetes DRA `device` CEL schema.
    #[must_use]
    pub fn new() -> Self {
        let attr_map = CelType::map_bounded(
            domain_str(),
            CelType::map_bounded(domain_str(), CelType::Dyn, 64),
            64,
        );
        let device_schema = ObjectSchema::new()
            .with_field("driver", domain_str())
            .with_field("allowMultipleAllocations", CelType::Bool)
            .with_field("attributes", attr_map)
            .with_field("capacity", capacity_type());
        let env = CompileEnv::new(CelType::Dyn)
            .without_old_self()
            .with_var("device", CelType::object(device_schema));
        Self {
            env,
            // DRA `device.attributes` values are `Dyn` (may be lists of up to
            // 64 elements); enforce the runtime step budget like upstream DRA
            // instead of OpenAPI CRD static cost rejection on `Dyn` iterations.
            config: CompileConfig {
                static_cost_budget: u64::MAX,
                ..CompileConfig::default()
            },
            cache: ProgramCache::new(),
            scratch: EvalScratch::new(),
            empty_self: DynDoc::empty_object(),
            json_buf: Vec::with_capacity(512),
            devices: BTreeMap::new(),
            devices_generation: None,
        }
    }

    /// Starts evaluation against DRA inventory `generation`: drops cached
    /// device documents of older inventories.
    pub fn begin(&mut self, generation: u64) {
        if self.devices_generation != Some(generation) {
            self.devices.clear();
            self.devices_generation = Some(generation);
        }
    }

    /// Groups `(qualified name, value)` pairs by domain (unqualified names
    /// default to `driver`).
    fn by_domain<'v, T>(
        driver: &'v str,
        items: impl Iterator<Item = (&'v str, T)>,
    ) -> BTreeMap<&'v str, Vec<(&'v str, T)>> {
        let mut out: BTreeMap<&str, Vec<(&str, T)>> = BTreeMap::new();
        out.entry(driver).or_default();
        for (k, v) in items {
            let (dom, short) = k.split_once('/').unwrap_or((driver, k));
            out.entry(dom).or_default().push((short, v));
        }
        out
    }

    /// Encodes `view` into a `DynDoc` matching the Kubernetes DRA CEL `device`
    /// variable plus its per-device runtime schema.
    fn encode_device(&mut self, view: DraDeviceView<'_>) -> Result<(DynDoc, CelType), Error> {
        let attrs = Self::by_domain(
            view.driver,
            view.device.attributes.iter().map(|(k, v)| (k.as_str(), v)),
        );
        let caps = Self::by_domain(
            view.driver,
            view.device
                .capacity
                .iter()
                .map(|c| (c.name.as_str(), c.raw.as_str())),
        );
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
        let mut attr_schema = ObjectSchema::new();
        for (di, (dom, entries)) in attrs.iter().enumerate() {
            if di > 0 {
                out.push(b',');
            }
            write_json_string(dom, out);
            out.extend_from_slice(b":{");
            let mut dom_schema = ObjectSchema::new();
            for (ei, (name, val)) in entries.iter().enumerate() {
                if ei > 0 {
                    out.push(b',');
                }
                write_json_string(name, out);
                out.push(b':');
                write_attr_json(val, out);
                dom_schema = dom_schema.with_field(*name, attr_cel_type(val));
            }
            out.push(b'}');
            attr_schema = attr_schema.with_field(*dom, CelType::object(dom_schema));
        }
        out.extend_from_slice(br#"},"capacity":{"#);
        for (di, (dom, entries)) in caps.iter().enumerate() {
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
        let doc = DynDoc::parse(out).map_err(|e| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("DRA device doc encode: {e}"),
            )
        })?;
        let cap_schema = ObjectSchema::new()
            .with_additional_properties(CelType::map_bounded(domain_str(), CelType::Quantity, 64))
            .with_default_empty_map(true);
        let schema = CelType::object(
            ObjectSchema::new()
                .with_field("driver", domain_str())
                .with_field("allowMultipleAllocations", CelType::Bool)
                .with_field(
                    "attributes",
                    CelType::object(attr_schema.with_default_empty_map(true)),
                )
                .with_field("capacity", CelType::object(cap_schema)),
        );
        Ok((doc, schema))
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
        let dev_key = core::ptr::from_ref(device.device) as usize;
        if !self.devices.contains_key(&dev_key) {
            let enc = self.encode_device(device)?;
            self.devices.insert(dev_key, enc);
        }
        let Some((doc, schema)) = self.devices.get(&dev_key) else {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "DRA device doc missing",
            ));
        };
        let vars = [ExtraVar {
            name: "device",
            value: doc.root_ref(),
            schema: Some(schema),
        }];
        let ctx = EvalContext::new(self.empty_self.root_ref(), None).with_extra_vars(&vars);
        self.scratch.reset();
        match prog.eval_with_context(&ctx, &mut self.scratch) {
            Ok(outcome) => match outcome.value {
                EvalValue::Bool(b) => Ok(b),
                other => Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "CEL selector {expr:?} on device {}/{}/{} returned non-boolean {other:?}",
                        device.driver, device.pool, device.device.name
                    ),
                )),
            },
            Err(e) => Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "CEL runtime error evaluating {expr:?} on device {}/{}/{}: {e}",
                    device.driver, device.pool, device.device.name
                ),
            )),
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
/// objects for `ResourceClaim` PreBind writes and allocation config).
#[derive(Debug)]
pub struct DraControllerState {
    options: DraOptions,
    core: DraState,
    raw_classes: HashMap<String, Arc<DeviceClass>>,
    raw_claims: HashMap<String, Arc<ResourceClaim>>,
    templates: HashMap<String, Arc<ResourceClaimTemplate>>,
    rv: DraRv,
    /// Unresolved `/status` writes not yet handed to the reconciler.
    unresolved: Vec<DraUnresolvedWrite>,
}

fn claim_rv(c: &ResourceClaim) -> u64 {
    c.metadata.resource_version.parse().unwrap_or(0)
}

impl DraControllerState {
    /// Empty state.
    #[must_use]
    pub fn new(options: DraOptions) -> Self {
        Self {
            options,
            core: DraState::new(),
            raw_classes: HashMap::new(),
            raw_claims: HashMap::new(),
            templates: HashMap::new(),
            rv: DraRv::default(),
            unresolved: Vec::new(),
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
                    self.raw_classes.remove(&o.0.metadata.name);
                    self.core.remove_device_class(&o.0.metadata.name);
                } else {
                    self.raw_classes
                        .insert(o.0.metadata.name.clone(), Arc::new(o.0.clone()));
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
                    // Never regress the raw snapshot below a newer object this
                    // scheduler wrote itself (same UID).
                    let newer_raw = self.raw_claims.get(&key).is_some_and(|r| {
                        r.metadata.uid == o.0.metadata.uid && claim_rv(r) > claim_rv(&o.0)
                    });
                    if !newer_raw {
                        self.raw_claims.insert(key, Arc::new(o.0.clone()));
                    }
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

    /// Resolves `pod.spec.resourceClaims` into concrete `ResourceClaim` keys.
    ///
    /// * `resourceClaimName`: used as is.
    /// * `resourceClaimTemplateName`: `pod.status.resourceClaimStatuses`
    ///   (exact `name` match; an entry without `resourceClaimName` means no
    ///   claim is needed), else a claim in the namespace **controller-owned**
    ///   by this pod whose `resource.kubernetes.io/pod-claim-name` annotation
    ///   equals the entry name exactly — or, without that annotation, whose
    ///   name is `<pod>-<entry>-<suffix>` with a dash-free suffix (so slot
    ///   `gpu` never resolves `gpu-fast`'s claim).
    ///
    /// Template claims are then validated as controller-owned by the pod
    /// **before** de-duplication ([`DraState::prefilter_pod`]).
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
                continue;
            }
            let Some(tpl) = rc.resource_claim_template_name.as_deref() else {
                return Err(FailReason::DraClaimNotFound);
            };
            if tpl.is_empty() {
                return Err(FailReason::DraClaimNotFound);
            }
            let status = pod
                .status
                .resource_claim_statuses
                .iter()
                .find(|s| s.name == rc.name);
            let claim_name = match status {
                Some(s) => match s.resource_claim_name.as_deref() {
                    Some(n) if !n.is_empty() => n.to_owned(),
                    // The controller decided no claim is needed.
                    _ => continue,
                },
                None => self
                    .find_template_claim(pod, &rc.name)
                    .ok_or(FailReason::DraClaimNotFound)?,
            };
            refs.push(PodDraClaimRef {
                pod_claim_name: rc.name.clone(),
                claim_key: format!("{ns}/{claim_name}"),
                from_template: true,
            });
        }
        if refs.is_empty() {
            return Ok(None);
        }
        let pf = self.core.prefilter_pod(pod_uid, &refs)?;
        Ok(Some(pf))
    }

    fn find_template_claim(&self, pod: &Pod, slot: &str) -> Option<String> {
        let ns = &pod.metadata.namespace;
        let pod_uid = &pod.metadata.uid;
        if pod_uid.is_empty() {
            return None;
        }
        let prefix = format!("{}-{}-", pod.metadata.name, slot);
        let mut found: Vec<&str> = self
            .raw_claims
            .values()
            .filter(|c| {
                c.metadata.namespace == *ns && controller_pod_uid(&c.metadata) == Some(pod_uid)
            })
            .filter(|c| {
                match c
                    .metadata
                    .annotations
                    .as_ref()
                    .and_then(|a| a.get(POD_CLAIM_NAME_ANNOTATION))
                {
                    Some(v) => v == slot,
                    None => c
                        .metadata
                        .name
                        .strip_prefix(&prefix)
                        .is_some_and(|rest| !rest.is_empty() && !rest.contains('-')),
                }
            })
            .map(|c| c.metadata.name.as_str())
            .collect();
        found.sort_unstable();
        found.first().map(|s| (*s).to_owned())
    }

    /// Reserves `plan` in memory under `(pod_uid, attempt)` and builds the
    /// [`DraPreBindPlan`] carrying the raw `ResourceClaim`s (with their
    /// current `resourceVersion` preconditions) plus the allocation
    /// configuration (`DeviceClass` then claim config) to persist in PreBind.
    ///
    /// # Errors
    ///
    /// A claim disappeared or a concurrent reservation took its devices.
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
            let config = self.allocation_config(raw, alloc);
            updates.push(DraClaimUpdate {
                claim: Arc::clone(raw),
                set_allocation: Some(alloc.clone()),
                config,
                expected_allocation: None,
                expected_api_allocation: None,
            });
        }
        for key in &plan.existing_claims {
            let Some(raw) = self.raw_claims.get(key) else {
                return Err(format!("resource claim {key} disappeared before Reserve"));
            };
            // The allocation Filter matched this node against: PreBind only
            // joins the claim while it still carries exactly this one.
            let Some(expected) = self.core.effective_allocation(key).cloned() else {
                return Err(format!(
                    "resource claim {key} lost its allocation before Reserve"
                ));
            };
            let expected_api = raw
                .status
                .allocation
                .as_deref()
                .filter(|a| allocation_from_api(a) == expected)
                .cloned();
            let already_reserved = raw
                .status
                .reserved_for
                .iter()
                .any(|r| r.uid == pod.metadata.uid);
            if !already_reserved {
                updates.push(DraClaimUpdate {
                    claim: Arc::clone(raw),
                    set_allocation: None,
                    config: Vec::new(),
                    expected_allocation: Some(expected),
                    expected_api_allocation: expected_api,
                });
            }
        }
        self.core
            .reserve(&pod.metadata.uid, attempt, &consumer, plan)
            .map_err(|e| e.to_string())?;
        Ok(DraPreBindPlan {
            node_name: plan.node_name.clone(),
            log: Arc::new(Mutex::new(DraWriteLog {
                consumer_uid: consumer.uid.clone(),
                ..DraWriteLog::default()
            })),
            consumer,
            updates,
        })
    }

    /// Upstream allocator config: every `DeviceClass` config entry
    /// (`FromClass`, scoped to the results allocated from that class) then
    /// the claim's `spec.devices.config` (`FromClaim`).
    fn allocation_config(
        &self,
        claim: &ResourceClaim,
        alloc: &DraClaimAllocation,
    ) -> Vec<DeviceAllocationConfiguration> {
        let mut by_class: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for res in &alloc.results {
            let (parent, sub) = match res.request.split_once('/') {
                Some((p, s)) => (p, Some(s)),
                None => (res.request.as_str(), None),
            };
            let Some(req) = claim
                .spec
                .devices
                .requests
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .find(|r| r.name == parent)
            else {
                continue;
            };
            let class = match (sub, req.exactly.as_deref()) {
                (None, Some(ex)) => Some(ex.device_class_name.as_str()),
                (Some(s), _) => req
                    .first_available
                    .iter()
                    .find(|x| x.name == s)
                    .map(|x| x.device_class_name.as_str()),
                _ => None,
            };
            if let Some(c) = class {
                let reqs = by_class.entry(c).or_default();
                if !reqs.contains(&res.request) {
                    reqs.push(res.request.clone());
                }
            }
        }
        let mut out = Vec::new();
        for (class, requests) in by_class {
            let Some(dc) = self.raw_classes.get(class) else {
                continue;
            };
            for cfg in &dc.spec.config {
                out.push(DeviceAllocationConfiguration {
                    source: "FromClass".to_owned(),
                    requests: requests.clone(),
                    device_configuration: cfg.device_configuration.clone(),
                });
            }
        }
        for cfg in &claim.spec.devices.config {
            if cfg.requests.is_empty() {
                out.push(DeviceAllocationConfiguration {
                    source: "FromClaim".to_owned(),
                    requests: Vec::new(),
                    device_configuration: cfg.device_configuration.clone(),
                });
                continue;
            }
            let matched: Vec<String> = cfg
                .requests
                .iter()
                .filter(|r| {
                    alloc.results.iter().any(|res| {
                        res.request == **r
                            || res
                                .request
                                .split_once('/')
                                .is_some_and(|(parent, _)| parent == r.as_str())
                    })
                })
                .cloned()
                .collect();
            if !matched.is_empty() {
                out.push(DeviceAllocationConfiguration {
                    source: "FromClaim".to_owned(),
                    requests: matched,
                    device_configuration: cfg.device_configuration.clone(),
                });
            }
        }
        out
    }

    /// Releases the in-flight reservation of `(pod_uid, attempt)` when its
    /// bind can no longer write (bind completion of any kind, or a failed
    /// Reserve / assume). Every claim state the attempt persisted (forward
    /// writes, reconciled reads and rollbacks) recorded in `log` keeps
    /// overriding the informer view until the informer observes it, so the
    /// devices can never be double-booked meanwhile. A completion for a claim
    /// that was deleted or replaced since is ignored
    /// ([`DraState::record_persisted`]).
    ///
    /// A `/status` write still **in flight** in `log` (no response, and the
    /// rollback's reconciliation `GET` failed too) may have landed: its
    /// reservation stays charged ([`DraState::mark_unresolved`]) and the write
    /// is queued for [`Self::take_unresolved_writes`] until a claim watch
    /// event or [`Self::reconcile_claim`] establishes the outcome.
    ///
    /// Returns `true` when anything changed.
    pub fn finish_attempt(&mut self, pod_uid: &str, attempt: u64, log: &DraWriteLog) -> bool {
        let mut changed = false;
        for entry in &log.entries {
            if let Some(last) = entry.last.as_ref() {
                changed |= self.record_claim_state(last);
            }
        }
        if let Some(f) = log.in_flight.as_ref().filter(|f| f.updates_status) {
            let key = format!("{}/{}", f.namespace, f.name);
            if self
                .core
                .mark_unresolved(pod_uid, attempt, &key, &f.uid, f.base_rv)
            {
                self.unresolved.push(DraUnresolvedWrite {
                    namespace: f.namespace.clone(),
                    name: f.name.clone(),
                    uid: f.uid.clone(),
                    base_rv: f.base_rv,
                });
            }
        }
        changed | self.core.unreserve(pod_uid, attempt)
    }

    /// Records a server state of `claim` this scheduler wrote or read; `true`
    /// when it now overrides the (older) informer view.
    fn record_claim_state(&mut self, claim: &Arc<ResourceClaim>) -> bool {
        let key = format!("{}/{}", claim.metadata.namespace, claim.metadata.name);
        let rv = claim_rv(claim);
        let allocation = claim.status.allocation.as_deref().map(allocation_from_api);
        let reserved = claim
            .status
            .reserved_for
            .iter()
            .map(|r| r.uid.clone())
            .collect();
        if !self
            .core
            .record_persisted(&key, &claim.metadata.uid, rv, allocation, reserved)
        {
            return false;
        }
        let newer_than_raw = self
            .raw_claims
            .get(&key)
            .is_some_and(|r| r.metadata.uid == claim.metadata.uid && claim_rv(r) < rv);
        if newer_than_raw {
            self.raw_claims.insert(key, Arc::clone(claim));
        }
        true
    }

    /// Drains the `/status` writes [`Self::finish_attempt`] left unresolved;
    /// the caller re-reads each claim ([`reread_unresolved_claim`]) and
    /// reports the result to [`Self::reconcile_claim`].
    pub fn take_unresolved_writes(&mut self) -> Vec<DraUnresolvedWrite> {
        std::mem::take(&mut self.unresolved)
    }

    /// Establishes the outcome of unresolved write `write` from `observed`, a
    /// read of its claim made after the write was abandoned (`None` = `404`):
    /// the observed state is recorded (a landed allocation stays charged
    /// until the informer catches up) and the reservation kept for the write
    /// is released. Returns `true` when the DRA state changed.
    pub fn reconcile_claim(
        &mut self,
        write: &DraUnresolvedWrite,
        observed: Option<&ResourceClaim>,
    ) -> bool {
        let key = format!("{}/{}", write.namespace, write.name);
        match observed {
            Some(claim) => {
                let recorded = self.record_claim_state(&Arc::new(claim.clone()));
                recorded
                    | self
                        .core
                        .resolve_unresolved(&key, &claim.metadata.uid, claim_rv(claim))
            }
            None => self.core.resolve_unresolved(&key, "", u64::MAX),
        }
    }

    /// Reverts in-memory DRA reservations for `(pod_uid, attempt)` without a
    /// write log (no PreBind ever ran).
    pub fn unreserve(&mut self, pod_uid: &str, attempt: u64) -> bool {
        self.core.unreserve(pod_uid, attempt)
    }

    /// Gets a cached `ResourceClaimTemplate` by `namespace/name`.
    #[must_use]
    pub fn template(&self, key: &str) -> Option<&Arc<ResourceClaimTemplate>> {
        self.templates.get(key)
    }
}

/// UID of the controlling `Pod` owner reference (`controller: true`).
fn controller_pod_uid(meta: &ObjectMeta) -> Option<&String> {
    meta.owner_references
        .iter()
        .find(|r| r.kind == "Pod" && r.controller == Some(true))
        .map(|r| &r.uid)
}

/// One `ResourceClaim` write to persist in PreBind.
#[derive(Clone, Debug)]
pub struct DraClaimUpdate {
    /// Cached `ResourceClaim` snapshot (carries `metadata.resourceVersion`).
    pub claim: Arc<ResourceClaim>,
    /// `Some` when PreBind must populate `status.allocation`; `None` when
    /// only appending the consumer to `status.reservedFor`.
    pub set_allocation: Option<DraClaimAllocation>,
    /// `AllocationResult.devices.config` for `set_allocation`.
    pub config: Vec<DeviceAllocationConfiguration>,
    /// Exact Filter-selected allocation for an already-allocated claim:
    /// verified before accepting or appending `reservedFor` on every attempt
    /// and conflict refresh `GET`.
    pub expected_allocation: Option<DraClaimAllocation>,
    /// Exact API `AllocationResult` from the Filter-time snapshot (includes
    /// `allocationTimestamp` and `devices.config`) when available.
    pub expected_api_allocation: Option<AllocationResult>,
}

/// A `ResourceClaim` `/status` write whose outcome is unknown: it got no
/// response and the reconciliation `GET` failed too, so its reservation
/// stays charged until the claim is re-read ([`reread_unresolved_claim`]) or
/// a newer claim watch event arrives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DraUnresolvedWrite {
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid` the write targeted.
    pub uid: String,
    /// `resourceVersion` the write was issued against.
    pub base_rv: u64,
}

/// One claim this PreBind attempt touched, with the last server state it
/// observed.
#[derive(Clone, Debug, Default)]
pub struct DraLogEntry {
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid` the writes targeted.
    pub uid: String,
    /// The allocation this attempt wrote to `status.allocation`.
    pub our_allocation: Option<DraClaimAllocation>,
    /// Full API `AllocationResult` returned by the server for our status write
    /// (devices, shareIDs, consumedCapacity, nodeSelector, config,
    /// allocationTimestamp); rollback requires full equality before clearing.
    pub our_api_allocation: Option<AllocationResult>,
    /// This attempt added the delete-protection finalizer.
    pub added_finalizer: bool,
    /// This attempt added its consumer to `status.reservedFor`.
    pub consumer_added: bool,
    /// Last server object returned by a write / reconcile `GET`.
    pub last: Option<Arc<ResourceClaim>>,
}

/// A claim write whose outcome is not known yet (issued, no response).
#[derive(Clone, Debug, Default)]
pub struct DraInFlightWrite {
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// The write sets this allocation.
    pub allocation: Option<DraClaimAllocation>,
    /// Exact API `AllocationResult` sent in the in-flight status write.
    pub api_allocation: Option<AllocationResult>,
    /// `resourceVersion` of the claim snapshot the write was issued against.
    pub base_rv: u64,
    /// `true` when the in-flight write mutates `/status` (allocation /
    /// `reservedFor`), as opposed to a metadata-only finalizer update.
    pub updates_status: bool,
    /// The write adds the finalizer (absent from the pre-write snapshot).
    pub adds_finalizer: bool,
}

/// Record of every `ResourceClaim` write of one PreBind attempt, shared
/// (`Arc<Mutex<_>>`) with the scheduler so it survives cancellation of the
/// PreBind future; drives rollback and the post-bind assumption.
#[derive(Clone, Debug, Default)]
pub struct DraWriteLog {
    /// Consumer (pod) UID written to `status.reservedFor`.
    pub consumer_uid: String,
    /// Claims touched, in write order.
    pub entries: Vec<DraLogEntry>,
    /// A write issued without a response yet.
    pub in_flight: Option<DraInFlightWrite>,
}

impl DraWriteLog {
    fn entry_mut(&mut self, ns: &str, name: &str, uid: &str) -> &mut DraLogEntry {
        let pos = self
            .entries
            .iter()
            .position(|e| e.namespace == ns && e.name == name && e.uid == uid);
        let idx = match pos {
            Some(i) => i,
            None => {
                self.entries.push(DraLogEntry {
                    namespace: ns.to_owned(),
                    name: name.to_owned(),
                    uid: uid.to_owned(),
                    ..DraLogEntry::default()
                });
                self.entries.len() - 1
            }
        };
        // `idx` is in bounds by construction.
        let len = self.entries.len();
        &mut self.entries[idx.min(len - 1)]
    }
}

/// Planned DRA PreBind work attached to a [`crate::BindRequest`].
#[derive(Clone, Debug)]
pub struct DraPreBindPlan {
    /// Selected node.
    pub node_name: String,
    /// Consumer reference for the pod being bound.
    pub consumer: DraConsumerRef,
    /// Claims to update before `pods/binding`.
    pub updates: Vec<DraClaimUpdate>,
    /// Shared write log (outlives the cancellable PreBind future).
    pub log: Arc<Mutex<DraWriteLog>>,
}

impl DraPreBindPlan {
    /// Locks the write log (a poisoned lock still yields the data).
    pub fn lock_log(&self) -> MutexGuard<'_, DraWriteLog> {
        self.log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Snapshot of the write log.
    #[must_use]
    pub fn log_snapshot(&self) -> DraWriteLog {
        self.lock_log().clone()
    }
}

/// Persistent per-scheduler DRA cycle resources (CEL evaluator + reusable
/// solver scratch), lent to each cycle's [`DraFilter`].
#[derive(Debug, Default)]
pub struct DraCycleResources {
    eval: DraCelEvaluator,
    scratch: DraScratch,
}

impl DraCycleResources {
    /// Fresh resources.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Per-cycle kernel [`NodeExtension`] for `DynamicResources`.
pub struct DraFilter<'a> {
    snap: &'a ClusterSnapshot,
    state: &'a DraControllerState,
    prefilter: &'a DraPodPreFilter,
    res: &'a mut DraCycleResources,
    usage: DraUsage,
    /// `node_slot` -> compact solution (normal Filter passes only).
    memo: BTreeMap<u32, Result<DraNodeSolution, FailReason>>,
    /// Normalization maximum of the feasible nodes' `firstAvailable` ranks.
    max_rank: i64,
    /// First selector-evaluation error (a scheduling error, not a non-match).
    error: Option<String>,
}

impl<'a> DraFilter<'a> {
    /// Creates a DRA filter for one pod whose PreFilter produced `prefilter`.
    pub fn new(
        snap: &'a ClusterSnapshot,
        state: &'a DraControllerState,
        prefilter: &'a DraPodPreFilter,
        res: &'a mut DraCycleResources,
    ) -> Self {
        res.eval.begin(state.core.generation());
        res.scratch.begin_pod();
        Self {
            snap,
            state,
            prefilter,
            usage: state.core.usage(&[]),
            res,
            memo: BTreeMap::new(),
            max_rank: 0,
            error: None,
        }
    }

    /// The first CEL evaluation error hit during this cycle (the cycle must
    /// then fail with a scheduling error).
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Materializes the [`DraPodAllocationPlan`] for the chosen node.
    ///
    /// # Errors
    ///
    /// The node was not feasible for DRA or the solution no longer matches.
    pub fn take_plan(mut self, node: NodeId) -> Result<DraPodAllocationPlan, String> {
        let sol = match self.memo.remove(&node.index()) {
            Some(Ok(sol)) => sol,
            Some(Err(r)) => return Err(r.message().to_owned()),
            None => return Err("no DRA allocation computed for the selected node".to_owned()),
        };
        self.state
            .core
            .materialize(self.snap, node, self.prefilter, &sol)
            .map_err(|e| match e {
                DraAllocError::Unschedulable(r) => r.message().to_owned(),
                DraAllocError::Eval(e) => e.to_string(),
            })
    }

    fn verdict(&mut self, res: Result<i64, DraAllocError>) -> Result<i64, FailReason> {
        match res {
            Ok(rank) => Ok(rank),
            Err(DraAllocError::Unschedulable(r)) => Err(r),
            Err(DraAllocError::Eval(e)) => {
                if self.error.is_none() {
                    self.error = Some(e.to_string());
                }
                Err(FailReason::DraCannotAllocate)
            }
        }
    }
}

impl NodeExtension for DraFilter<'_> {
    fn active(&self) -> bool {
        true
    }

    fn filter(&mut self, node: NodeId, _name: &str) -> ExtVerdict {
        if let Some(r) = self.memo.get(&node.index()) {
            return match r {
                Ok(_) => ExtVerdict::PASS,
                Err(reason) => ExtVerdict::fail(*reason),
            };
        }
        let res = self.state.core.solve_node(
            self.snap,
            node,
            self.prefilter,
            &[],
            &self.usage,
            &mut self.res.eval,
            &mut self.res.scratch,
        );
        let entry = match self.verdict(res) {
            Ok(rank) => Ok(self.res.scratch.solution(rank)),
            Err(r) => Err(r),
        };
        let verdict = match &entry {
            Ok(_) => ExtVerdict::PASS,
            Err(r) => ExtVerdict::fail(*r),
        };
        self.memo.insert(node.index(), entry);
        verdict
    }

    fn filter_without_pods(
        &mut self,
        node: NodeId,
        name: &str,
        removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        if removed_pod_uids.is_empty() {
            return self.filter(node, name);
        }
        let usage = self
            .state
            .core
            .usage_for_pod(removed_pod_uids, &self.prefilter.allocated_claims);
        let res = self.state.core.solve_node(
            self.snap,
            node,
            self.prefilter,
            removed_pod_uids,
            &usage,
            &mut self.res.eval,
            &mut self.res.scratch,
        );
        match self.verdict(res) {
            Ok(_) => ExtVerdict::PASS,
            Err(r) => ExtVerdict::fail(r),
        }
    }

    fn prepare_score(&mut self, feasible_node_indices: &[u32]) {
        self.max_rank = feasible_node_indices
            .iter()
            .filter_map(|i| match self.memo.get(i) {
                Some(Ok(sol)) => Some(sol.first_available_rank),
                _ => None,
            })
            .max()
            .unwrap_or(0);
    }

    /// Upstream DRA prioritized-list scoring: nodes allocating earlier
    /// `firstAvailable` alternatives score higher, normalized to `0..=100`
    /// across the feasible nodes.
    fn score(&mut self, node: NodeId, _name: &str) -> i64 {
        if self.max_rank <= 0 {
            return 0;
        }
        let rank = match self.memo.get(&node.index()) {
            Some(Ok(sol)) => sol.first_available_rank,
            _ => 0,
        };
        rank.saturating_mul(100) / self.max_rank * DRA_SCORE_WEIGHT
    }
}

/// Persists `plan` before `pods/binding`: for a new allocation the
/// delete-protection finalizer is added first (metadata update), then
/// `status.allocation` (+ config) and `status.reservedFor` are written with
/// the returned `resourceVersion`; `409 Conflict` refreshes the claim and
/// retries (never across a claim-UID change or a foreign allocation).
///
/// Every write is recorded in `plan.log` **before** it is issued and after
/// it completes, so the caller can reconcile and roll back with
/// [`rollback_dra_claims`] after an error, a timeout or cancellation of this
/// future (this function never rolls back itself).
///
/// # Errors
///
/// The first failed write (or `options.prebind_timeout` elapsing).
pub async fn bind_pod_dra<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now()
        .checked_add(options.prebind_timeout)
        .unwrap_or_else(tokio::time::Instant::now);
    let work = async {
        for u in &plan.updates {
            Box::pin(write_claim(client, ctx, plan, u)).await?;
        }
        Ok(())
    };
    match tokio::time::timeout_at(deadline, work).await {
        Ok(res) => res,
        Err(_) => {
            Err("allocating dynamic resources: timed out updating ResourceClaim status".to_owned())
        }
    }
}

fn write_definitely_rejected(e: &ClientError) -> bool {
    e.is_conflict()
        || e.is_not_found()
        || e.is_forbidden()
        || e.is_unauthorized()
        || e.is_bad_request()
        || e.is_invalid()
}

fn has_finalizer(c: &ResourceClaim) -> bool {
    c.metadata
        .finalizers
        .iter()
        .any(|f| f == DELETE_PROTECTION_FINALIZER)
}

fn claim_target(c: &ResourceClaim) -> (String, String, String) {
    (
        c.metadata.namespace.clone(),
        c.metadata.name.clone(),
        c.metadata.uid.clone(),
    )
}

async fn get_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ns: &str,
    name: &str,
) -> Result<ResourceClaim, ClientError> {
    client
        .get_typed::<ResourceClaimObject>(
            ctx,
            NamespaceScope::namespaced(ns),
            name,
            &GetOptions::default(),
        )
        .await
        .map(|o| o.0)
}

fn record_in_flight(plan: &DraPreBindPlan, c: &ResourceClaim, w: DraInFlightWrite) {
    let (ns, name, uid) = claim_target(c);
    plan.lock_log().in_flight = Some(DraInFlightWrite {
        namespace: ns,
        name,
        uid,
        ..w
    });
}

fn record_written(
    plan: &DraPreBindPlan,
    written: &ResourceClaim,
    f: impl FnOnce(&mut DraLogEntry),
) {
    let (ns, name, uid) = claim_target(written);
    let mut log = plan.lock_log();
    // A response for this claim settles a write still in flight on it (a
    // write unresolved on another claim stays unresolved).
    if log
        .in_flight
        .as_ref()
        .is_some_and(|f| f.namespace == ns && f.name == name && f.uid == uid)
    {
        log.in_flight = None;
    }
    let e = log.entry_mut(&ns, &name, &uid);
    f(e);
    e.last = Some(Arc::new(written.clone()));
}

/// Identity of an API `AllocationResult`: the same devices (requests, share
/// IDs, exact `consumedCapacity`, tolerations, binding conditions), the same
/// `nodeSelector`, the same `devices.config` and the same
/// `allocationTimestamp`. A claim deallocated and allocated again is a
/// different allocation even when it picks the same device names. The
/// timestamp compares at the wire's second precision (a locally built value
/// still carries sub-second digits the server never stores).
fn allocation_results_equal(a: &AllocationResult, b: &AllocationResult) -> bool {
    let stamp = |r: &AllocationResult| r.allocation_timestamp.map(|t| t.truncate_to_seconds());
    stamp(a) == stamp(b)
        && a.devices.config == b.devices.config
        && allocation_from_api(a) == allocation_from_api(b)
}

/// First delay between two reads of a claim with an unresolved write.
const UNRESOLVED_REREAD_MIN_DELAY: Duration = Duration::from_millis(100);
/// Cap of the (doubling) delay between two such reads.
const UNRESOLVED_REREAD_MAX_DELAY: Duration = Duration::from_secs(10);

/// Re-reads the claim of unresolved write `write` until a read establishes
/// the write's outcome: the claim at (or past) the version the write was
/// issued against, a replacement claim, or `None` for `404`. Failed reads are
/// retried with a capped exponential backoff for as long as the caller keeps
/// polling (the run loop drops the task on shutdown).
pub async fn reread_unresolved_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    write: &DraUnresolvedWrite,
) -> Option<ResourceClaim> {
    let mut delay = UNRESOLVED_REREAD_MIN_DELAY;
    loop {
        match get_claim(client, ctx, &write.namespace, &write.name).await {
            Ok(c) if c.metadata.uid != write.uid || claim_rv(&c) >= write.base_rv => {
                return Some(c);
            }
            Err(e) if e.is_not_found() => return None,
            Ok(_) | Err(_) => {}
        }
        tokio::time::sleep(delay).await;
        delay = delay.saturating_mul(2).min(UNRESOLVED_REREAD_MAX_DELAY);
    }
}

#[allow(clippy::too_many_lines)]
async fn write_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    u: &DraClaimUpdate,
) -> Result<(), String> {
    let ns = u.claim.metadata.namespace.as_str();
    let name = u.claim.metadata.name.as_str();
    let uid = u.claim.metadata.uid.as_str();
    let opts = UpdateOptions::default();
    let fail = |what: &str, e: &ClientError| {
        format!("updating ResourceClaim {ns}/{name} {what}: {}", e.message())
    };
    let mut current: ResourceClaim = (*u.claim).clone();
    for _ in 0..CLAIM_WRITE_ATTEMPTS {
        if current.metadata.uid != uid {
            return Err(format!(
                "ResourceClaim {ns}/{name} was replaced (UID {} != {uid})",
                current.metadata.uid
            ));
        }
        if current.metadata.deletion_timestamp.is_some() {
            return Err(format!("ResourceClaim {ns}/{name} is being deleted"));
        }
        let consumer_present = current
            .status
            .reserved_for
            .iter()
            .any(|r| r.uid == plan.consumer.uid);
        if let Some(alloc) = &u.set_allocation {
            if let Some(existing) = current.status.allocation.as_deref() {
                if &allocation_from_api(existing) == alloc && consumer_present {
                    return Ok(());
                }
                return Err(format!(
                    "ResourceClaim {ns}/{name} was allocated concurrently"
                ));
            }
            if !has_finalizer(&current) {
                let mut upd = current.clone();
                upd.metadata
                    .finalizers
                    .push(DELETE_PROTECTION_FINALIZER.to_owned());
                record_in_flight(
                    plan,
                    &current,
                    DraInFlightWrite {
                        base_rv: claim_rv(&current),
                        adds_finalizer: true,
                        ..DraInFlightWrite::default()
                    },
                );
                match client
                    .update_typed(ctx, &ResourceClaimObject(upd), &opts)
                    .await
                {
                    Ok(o) => {
                        record_written(plan, &o.0, |e| e.added_finalizer = true);
                        current = o.0;
                    }
                    Err(e) if e.is_conflict() => {
                        plan.lock_log().in_flight = None;
                        current = get_claim(client, ctx, ns, name)
                            .await
                            .map_err(|g| fail("(refresh)", &g))?;
                        continue;
                    }
                    Err(e) => {
                        if write_definitely_rejected(&e) {
                            plan.lock_log().in_flight = None;
                        }
                        return Err(fail("finalizer", &e));
                    }
                }
            }
        } else {
            let Some(existing) = current.status.allocation.as_deref() else {
                return Err(format!("ResourceClaim {ns}/{name} is no longer allocated"));
            };
            let matches_expected = if let Some(expected_api) = &u.expected_api_allocation {
                allocation_results_equal(existing, expected_api)
            } else if let Some(expected) = &u.expected_allocation {
                &allocation_from_api(existing) == expected
            } else {
                true
            };
            if !matches_expected {
                return Err(format!(
                    "ResourceClaim {ns}/{name} allocation changed before PreBind"
                ));
            }
            if consumer_present {
                return Ok(());
            }
        }
        let mut upd = current.clone();
        let written_alloc = u
            .set_allocation
            .as_ref()
            .map(|alloc| allocation_to_api(alloc, &u.config, SystemTime::now()));
        if let Some(alloc_api) = &written_alloc {
            upd.status.allocation = Some(Box::new(alloc_api.clone()));
        }
        if !consumer_present {
            upd.status
                .reserved_for
                .push(ResourceClaimConsumerReference {
                    api_group: plan.consumer.api_group.clone(),
                    resource: plan.consumer.resource.clone(),
                    name: plan.consumer.name.clone(),
                    uid: plan.consumer.uid.clone(),
                });
        }
        record_in_flight(
            plan,
            &current,
            DraInFlightWrite {
                allocation: u.set_allocation.clone(),
                api_allocation: written_alloc.clone(),
                base_rv: claim_rv(&current),
                updates_status: true,
                ..DraInFlightWrite::default()
            },
        );
        match client
            .update_status(ctx, &ResourceClaimObject(upd), &opts)
            .await
        {
            Ok(o) => {
                record_written(plan, &o.0, |e| {
                    e.consumer_added = true;
                    if u.set_allocation.is_some() {
                        e.our_allocation.clone_from(&u.set_allocation);
                        e.our_api_allocation =
                            o.0.status
                                .allocation
                                .as_deref()
                                .cloned()
                                .or_else(|| written_alloc.clone());
                    }
                });
                return Ok(());
            }
            Err(e) if e.is_conflict() => {
                plan.lock_log().in_flight = None;
                current = get_claim(client, ctx, ns, name)
                    .await
                    .map_err(|g| fail("(refresh)", &g))?;
            }
            Err(e) => {
                if write_definitely_rejected(&e) {
                    plan.lock_log().in_flight = None;
                }
                return Err(fail("status", &e));
            }
        }
    }
    Err(format!(
        "updating ResourceClaim {ns}/{name}: too many conflicts"
    ))
}

/// Rolls back every claim write recorded in `plan.log` (after a PreBind
/// error, timeout or cancellation, or a definite `pods/binding` failure):
///
/// 1. A write still in flight is reconciled with a fresh `GET` (did our
///    consumer / allocation / finalizer land?).
/// 2. For each touched claim (fresh `GET`, same UID only — a replacement
///    claim is never modified): remove **only** this pod's `reservedFor`
///    entry; clear `status.allocation` only when this attempt wrote exactly
///    that allocation and no other consumer remains; remove the finalizer
///    only when this attempt added it and the claim is no longer allocated.
///    `409 Conflict` re-reads and retries.
///
/// Every resulting server state is recorded in the log (for
/// [`DraControllerState::finish_attempt`]). Best effort, bounded by
/// `options.prebind_timeout`.
pub async fn rollback_dra_claims<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
) {
    let deadline = tokio::time::Instant::now()
        .checked_add(options.prebind_timeout)
        .unwrap_or_else(tokio::time::Instant::now);
    drop(tokio::time::timeout_at(deadline, Box::pin(rollback_inner(client, ctx, plan))).await);
}

async fn rollback_inner<C: RkClient>(client: &C, ctx: &RequestContext, plan: &DraPreBindPlan) {
    let consumer = plan.consumer.uid.clone();
    let in_flight = plan.lock_log().in_flight.clone();
    if let Some(f) = in_flight {
        match get_claim(client, ctx, &f.namespace, &f.name).await {
            Ok(c) => {
                plan.lock_log().in_flight = None;
                if c.metadata.uid == f.uid {
                    let snapshot_had_finalizer = plan
                        .updates
                        .iter()
                        .find(|u| u.claim.metadata.uid == f.uid)
                        .is_some_and(|u| has_finalizer(&u.claim));
                    record_written(plan, &c, |e| {
                        if c.status.reserved_for.iter().any(|r| r.uid == consumer) {
                            e.consumer_added = true;
                        }
                        if let Some(cur) = c.status.allocation.as_deref() {
                            let matched = match (&f.api_allocation, &f.allocation) {
                                (Some(sent), _) => allocation_results_equal(cur, sent),
                                (None, Some(ours)) => &allocation_from_api(cur) == ours,
                                (None, None) => false,
                            };
                            if matched {
                                e.our_api_allocation = Some(cur.clone());
                                e.our_allocation = f
                                    .allocation
                                    .clone()
                                    .or_else(|| Some(allocation_from_api(cur)));
                            }
                        }
                        if f.adds_finalizer && has_finalizer(&c) && !snapshot_had_finalizer {
                            e.added_finalizer = true;
                        }
                    });
                }
            }
            Err(e) if e.is_not_found() => {
                plan.lock_log().in_flight = None;
            }
            Err(_) => {
                // Reconciliation GET failed: preserve `in_flight` so
                // `finish_attempt` keeps the device charged until a watch
                // event or subsequent reconciliation establishes the outcome.
            }
        }
    }
    let entries = plan.lock_log().entries.clone();
    let opts = UpdateOptions::default();
    for entry in entries {
        for _ in 0..CLAIM_WRITE_ATTEMPTS {
            let Ok(mut c) = get_claim(client, ctx, &entry.namespace, &entry.name).await else {
                break;
            };
            if c.metadata.uid != entry.uid {
                break;
            }
            let mut upd = c.clone();
            let mut changed = false;
            if entry.consumer_added {
                let before = upd.status.reserved_for.len();
                upd.status.reserved_for.retain(|r| r.uid != consumer);
                changed |= upd.status.reserved_for.len() != before;
            }
            let ours = match (&entry.our_api_allocation, &entry.our_allocation) {
                (Some(api_a), _) => upd
                    .status
                    .allocation
                    .as_deref()
                    .is_some_and(|cur| allocation_results_equal(cur, api_a)),
                (None, Some(a)) => upd
                    .status
                    .allocation
                    .as_deref()
                    .is_some_and(|cur| &allocation_from_api(cur) == a),
                (None, None) => false,
            };
            if ours && upd.status.reserved_for.is_empty() {
                upd.status.allocation = None;
                changed = true;
            }
            if changed {
                match client
                    .update_status(ctx, &ResourceClaimObject(upd), &opts)
                    .await
                {
                    Ok(o) => {
                        record_written(plan, &o.0, |_| {});
                        c = o.0;
                    }
                    Err(e) if e.is_conflict() => continue,
                    Err(_) => break,
                }
            }
            if entry.added_finalizer && c.status.allocation.is_none() && has_finalizer(&c) {
                let mut upd = c.clone();
                upd.metadata
                    .finalizers
                    .retain(|f| f != DELETE_PROTECTION_FINALIZER);
                match client
                    .update_typed(ctx, &ResourceClaimObject(upd), &opts)
                    .await
                {
                    Ok(o) => record_written(plan, &o.0, |_| {}),
                    Err(e) if e.is_conflict() => continue,
                    Err(_) => {}
                }
            }
            break;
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

/// Exact nano-units of a quantity (saturating out-of-range magnitudes).
#[must_use]
pub fn quantity_nanos(q: &Quantity) -> i128 {
    match q.as_nanos_i128() {
        Some(n) => n,
        None if q.as_str().starts_with('-') => i128::MIN,
        None => i128::MAX,
    }
}

/// Canonical `Quantity` for an exact nano-unit amount (`2`, `500m`, `3u`,
/// `7n`).
#[must_use]
pub fn nanos_quantity(n: i128) -> Quantity {
    let s = if n % NANO == 0 {
        format!("{}", n / NANO)
    } else if n % 1_000_000 == 0 {
        format!("{}m", n / 1_000_000)
    } else if n % 1_000 == 0 {
        format!("{}u", n / 1_000)
    } else {
        format!("{n}n")
    };
    Quantity::parse(&s).unwrap_or_default()
}

fn request_policy_to_input(p: &CapacityRequestPolicy) -> DraRequestPolicy {
    let mut valid_values: Vec<i128> = p.valid_values.iter().map(quantity_nanos).collect();
    valid_values.sort_unstable();
    DraRequestPolicy {
        default: p.default.as_ref().map(quantity_nanos),
        valid_values,
        valid_range: p.valid_range.as_deref().and_then(|r| {
            r.min.as_ref().map(|min| DraValidRange {
                min: quantity_nanos(min),
                max: r.max.as_ref().map(quantity_nanos),
                step: r.step.as_ref().map(quantity_nanos),
            })
        }),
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
    let capacity = d
        .capacity
        .as_ref()
        .map(|m| {
            m.iter()
                .map(|(k, cap)| DraCapacity {
                    name: k.clone(),
                    value: quantity_nanos(&cap.value),
                    raw: cap.value.as_str().to_owned(),
                    request_policy: cap.request_policy.as_deref().map(request_policy_to_input),
                })
                .collect()
        })
        .unwrap_or_default();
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
        capacity,
        allow_multiple_allocations: d.allow_multiple_allocations == Some(true),
        taints,
        node_name: d.node_name.clone(),
        node_selector,
        all_nodes: d.all_nodes,
        binds_to_node: d.binds_to_node == Some(true),
        binding_conditions: d.binding_conditions.clone(),
        binding_failure_conditions: d.binding_failure_conditions.clone(),
        consumes_counters: !d.consumes_counters.is_empty(),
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
    let owner_pod_uid = controller_pod_uid(&rc.metadata).cloned();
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

    let device_statuses = rc
        .status
        .devices
        .iter()
        .map(|d| DraAllocatedDeviceStatus {
            driver: d.driver.clone(),
            pool: d.pool.clone(),
            device: d.device.clone(),
            share_id: d.share_id.as_deref().map(str::to_ascii_lowercase),
            conditions: d
                .conditions
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|c| (c.type_.clone(), c.status.clone()))
                .collect(),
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
        device_statuses,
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
                    .map(|(k, q)| (k.clone(), quantity_nanos(q)))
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
                tolerations: ex.tolerations.iter().map(toleration_from_api).collect(),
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
                .map(|(k, q)| (k.clone(), quantity_nanos(q)))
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
        tolerations: s.tolerations.iter().map(toleration_from_api).collect(),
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

fn toleration_from_api(t: &DeviceToleration) -> DraDeviceToleration {
    DraDeviceToleration {
        key: t.key.clone(),
        operator: t.operator.clone(),
        value: t.value.clone(),
        effect: t.effect.clone(),
        toleration_seconds: t.toleration_seconds,
    }
}

fn toleration_to_api(t: &DraDeviceToleration) -> DeviceToleration {
    DeviceToleration {
        key: t.key.clone(),
        operator: t.operator.clone(),
        value: t.value.clone(),
        effect: t.effect.clone(),
        toleration_seconds: t.toleration_seconds,
    }
}

/// Translates a persisted `AllocationResult` into [`DraClaimAllocation`].
#[must_use]
pub fn allocation_from_api(a: &AllocationResult) -> DraClaimAllocation {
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
            share_id: r.share_id.as_deref().map(str::to_ascii_lowercase),
            consumed_capacity: r
                .consumed_capacity
                .as_ref()
                .map(|m| {
                    m.iter()
                        .map(|(k, q)| (k.clone(), quantity_nanos(q)))
                        .collect()
                })
                .unwrap_or_default(),
            tolerations: r.tolerations.iter().map(toleration_from_api).collect(),
            binding_conditions: r.binding_conditions.clone(),
            binding_failure_conditions: r.binding_failure_conditions.clone(),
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

/// Translates a computed allocation (+ its device config) into the API
/// `AllocationResult` persisted by PreBind.
#[must_use]
pub fn allocation_to_api(
    a: &DraClaimAllocation,
    config: &[DeviceAllocationConfiguration],
    now: SystemTime,
) -> AllocationResult {
    let results = a
        .results
        .iter()
        .map(|r| DeviceRequestAllocationResult {
            request: r.request.clone(),
            driver: r.driver.clone(),
            pool: r.pool.clone(),
            device: r.device.clone(),
            admin_access: r.admin_access.then_some(true),
            share_id: r.share_id.as_deref().map(str::to_ascii_lowercase),
            consumed_capacity: (!r.consumed_capacity.is_empty()).then(|| {
                r.consumed_capacity
                    .iter()
                    .map(|(k, n)| (k.clone(), nanos_quantity(*n)))
                    .collect()
            }),
            tolerations: r.tolerations.iter().map(toleration_to_api).collect(),
            binding_conditions: r.binding_conditions.clone(),
            binding_failure_conditions: r.binding_failure_conditions.clone(),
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
            config: config.to_vec(),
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
