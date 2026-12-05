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
//!   retirement or partial failure is settled and rolled back with
//!   claim-UID / full allocation-identity checks and `409` retries. PreBind
//!   then waits for the `bindingConditions` of already-allocated claims.
//! * [`DraClaimRecovery`] / [`recover_claim`]: whatever a failed attempt
//!   could not settle or roll back keeps its reservation charged and is
//!   owned by a recovery task until it is (see [`DraClaimRecovery`] for the
//!   state machine).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    DraAttributeValue, DraBindingClock, DraBindingState, DraCapacity, DraClaimAllocation,
    DraConstraintInput, DraConsumerRef, DraDeviceInput, DraDeviceTaint, DraDeviceToleration,
    DraDeviceView, DraNodeSelection, DraNodeSolution, DraPodAllocationPlan, DraPodPreFilter,
    DraRequestInput, DraRequestMode, DraRequestPolicy, DraScratch, DraState, DraSubRequestInput,
    DraUsage, DraValidRange, Error, ErrorKind, ExtVerdict, FailReason, NANO, NodeExtension, NodeId,
    NodeSelectorTermInput, PodDraClaimRef, RequirementInput, ResourceClaimInput,
    ResourceSliceInput, claim_binding_state,
};
use tokio::sync::watch;

use crate::objects::{
    DeviceClassObject, ResourceClaimObject, ResourceClaimTemplateObject, ResourceSliceObject,
};
use crate::queue::ClusterEvent;
use crate::rv::RvTracker;
use crate::translate::node_term;

/// Annotation stamped by the ResourceClaim controller linking a template-created
/// claim back to its `pod.spec.resourceClaims[].name`.
pub const POD_CLAIM_NAME_ANNOTATION: &str = "resource.kubernetes.io/pod-claim-name";

/// Annotation a claim recovery sets to **fence** an unsettled write (see
/// [`DraClaimRecovery`]): a metadata-only change of the claim, conditional
/// on the `resourceVersion` the unsettled write was issued against. Its
/// value names the fenced write (`<pod uid>/<base resourceVersion>`); the
/// recovery removes it again before it completes.
pub const CLAIM_WRITE_FENCE_ANNOTATION: &str = "scheduler.rustkube.io/claim-write-fence";

/// Owner recorded for a start-up fence
/// ([`DraControllerState::fence_startup_claims`]); never a pod UID.
pub const STARTUP_FENCE_OWNER: &str = "scheduler-startup";

/// Conflict retries for one claim write (PreBind and rollback).
const CLAIM_WRITE_ATTEMPTS: usize = 5;

/// Weight of the normalized (`0..=100`) DRA `firstAvailable` score.
const DRA_SCORE_WEIGHT: i64 = 1;

/// DRA scheduler plugin configuration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DraOptions {
    /// Timeout for the DRA PreBind `ResourceClaim` writes.
    pub prebind_timeout: Duration,
    /// Upstream `DynamicResourcesArgs.bindingTimeout`: how long an allocated
    /// device may take to report its `bindingConditions`, counted from
    /// `status.allocation.allocationTimestamp` (and the longest PreBind waits
    /// for them).
    pub binding_timeout: Duration,
    /// Interval between two PreBind reads of a claim whose
    /// `bindingConditions` are still pending (upstream polls every 5 s).
    pub binding_poll_interval: Duration,
    /// Bound of a single API request made while settling or rolling back a
    /// claim write (reconciliation `GET`, fencing write, rollback write): a
    /// request that stalls is abandoned and retried.
    pub claim_request_timeout: Duration,
}

impl Default for DraOptions {
    fn default() -> Self {
        Self {
            prebind_timeout: Duration::from_secs(60),
            binding_timeout: Duration::from_secs(600),
            binding_poll_interval: Duration::from_secs(5),
            claim_request_timeout: Duration::from_secs(10),
        }
    }
}

impl DraOptions {
    /// The binding-timeout clock at wall-clock time `now`.
    #[must_use]
    pub fn binding_clock(&self, now: SystemTime) -> DraBindingClock {
        let secs = |d: Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
        DraBindingClock {
            now_secs: now.duration_since(UNIX_EPOCH).map_or(0, secs),
            timeout_secs: secs(self.binding_timeout),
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
    /// Claim writes failed attempts left unsettled or not rolled back, each
    /// owning a charged reservation until its recovery completes.
    recoveries: Vec<RecoveryRecord>,
    next_recovery: u64,
}

/// A live [`DraClaimRecovery`] (see there for the state machine).
#[derive(Debug)]
struct RecoveryRecord {
    id: u64,
    rec: DraClaimRecovery,
    /// Not handed to a recovery task yet.
    queued: bool,
    /// Dropped with the record: retires the recovery task.
    retire: watch::Sender<()>,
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
            recoveries: Vec::new(),
            next_recovery: 0,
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
                    self.settle_recoveries_from_watch(&key, &o.0, true);
                } else {
                    // Never regress the raw snapshot below a newer object this
                    // scheduler wrote itself (same UID).
                    let newer_raw = self.raw_claims.get(&key).is_some_and(|r| {
                        r.metadata.uid == o.0.metadata.uid && claim_rv(r) > claim_rv(&o.0)
                    });
                    if !newer_raw {
                        self.raw_claims.insert(key.clone(), Arc::new(o.0.clone()));
                    }
                    self.core
                        .upsert_resource_claim(resource_claim_to_input(&o.0));
                    self.settle_recoveries_from_watch(&key, &o.0, false);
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
    /// A claim with a live [`DraClaimRecovery`] is unusable until that
    /// recovery completes ([`FailReason::DraClaimWriteUnsettled`]): its
    /// persisted state is about to be rolled back, so no attempt may build on
    /// it. Binding conditions are judged at the current wall-clock time
    /// ([`Self::prefilter_pod_at`]).
    ///
    /// Returns `Ok(None)` when the pod declares no `resourceClaims`.
    pub fn prefilter_pod(&self, pod: &Pod) -> Result<Option<DraPodPreFilter>, FailReason> {
        self.prefilter_pod_at(pod, SystemTime::now())
    }

    /// [`Self::prefilter_pod`] with an explicit wall-clock `now` for the
    /// `bindingConditions` timeout.
    ///
    /// # Errors
    ///
    /// The [`FailReason`] rejecting the pod on every node.
    pub fn prefilter_pod_at(
        &self,
        pod: &Pod,
        now: SystemTime,
    ) -> Result<Option<DraPodPreFilter>, FailReason> {
        if pod.spec.resource_claims.is_empty() {
            return Ok(None);
        }
        let refs = self.claim_refs(pod)?;
        if refs.is_empty() {
            return Ok(None);
        }
        if refs.iter().any(|r| self.claim_recovering(&r.claim_key)) {
            return Err(FailReason::DraClaimWriteUnsettled);
        }
        // Start-up fencing: a new allocation is admitted only once every
        // claim a previous instance may still be writing is fenced.
        if self.startup_fencing()
            && refs
                .iter()
                .any(|r| self.core.effective_allocation(&r.claim_key).is_none())
        {
            return Err(FailReason::DraClaimWriteUnsettled);
        }
        let clock = self.options.binding_clock(now);
        let pf = self
            .core
            .prefilter_pod_at(&pod.metadata.uid, &refs, Some(clock))?;
        Ok(Some(pf))
    }

    /// Resolves `pod.spec.resourceClaims` to claim keys (see
    /// [`Self::prefilter_pod`] for the template rules).
    fn claim_refs(&self, pod: &Pod) -> Result<Vec<PodDraClaimRef>, FailReason> {
        let ns = &pod.metadata.namespace;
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
        Ok(refs)
    }

    /// [`Self::deallocate_unavailable_claims`] for the binding-condition
    /// causes only (no node-selector mismatches).
    pub fn deallocate_unavailable(&mut self, pod: &Pod, now: SystemTime) -> bool {
        self.deallocate_unavailable_claims(pod, now, &[])
    }

    /// PostFilter (upstream v1.37.3 `deallocateOrDeletePodClaims`): `pod`
    /// is unschedulable and some of its allocated claims are **unavailable**
    /// (upstream Filter `unavailableClaims`):
    ///
    /// * the device binding failed or timed out
    ///   ([`FailReason::DraClaimNotAvailable`]), or
    /// * the allocation's `nodeSelector` rejected a node the DRA Filter ran
    ///   on (`off_node`, from [`DraFilter::off_node_claims`]) — e.g. a claim
    ///   left allocated for a node that no longer exists.
    ///
    /// The first such claim that is reserved for nobody, or only for `pod`,
    /// is queued for deallocation so a later cycle can allocate it again
    /// (possibly on another node).
    ///
    /// Invariant: the deallocation is a judgement about **one version** of
    /// the claim. The write clears `status.allocation` / `status.devices` /
    /// `status.reservedFor` of exactly the object judged here (conditional
    /// on its UID and `resourceVersion`, like upstream's `UpdateStatus` of
    /// the judged copy); if the claim moved meanwhile, availability and
    /// consumers are judged again on the live object before anything is
    /// written ([`DraDeallocation`]).
    ///
    /// The write runs as a [`DraClaimRecovery`]: bounded, retried, with the
    /// claim unusable until it is done. Returns `true` when a deallocation
    /// was queued ([`Self::take_recoveries`]).
    pub fn deallocate_unavailable_claims(
        &mut self,
        pod: &Pod,
        now: SystemTime,
        off_node: &[String],
    ) -> bool {
        let Ok(refs) = self.claim_refs(pod) else {
            return false;
        };
        let clock = self.options.binding_clock(now);
        for r in &refs {
            if self.claim_recovering(&r.claim_key) {
                continue;
            }
            let Some(raw) = self.raw_claims.get(&r.claim_key) else {
                continue;
            };
            let Some(api) = raw.status.allocation.as_deref() else {
                continue;
            };
            let input = resource_claim_to_input(raw);
            let Some(alloc) = input.allocation else {
                continue;
            };
            // The node selector was judged on the kernel's effective
            // allocation: only act when the raw object carries that one.
            let cause = if off_node.contains(&r.claim_key)
                && self.core.effective_allocation(&r.claim_key) == Some(&alloc)
            {
                Some(DraUnavailable::NodeSelector)
            } else {
                let state = claim_binding_state(
                    &alloc,
                    &input.device_statuses,
                    input.allocation_timestamp_secs,
                    Some(clock),
                );
                matches!(state, DraBindingState::Failed | DraBindingState::TimedOut)
                    .then_some(DraUnavailable::Binding)
            };
            let Some(cause) = cause else {
                continue;
            };
            if !reserved_for_nobody_else(raw, &pod.metadata.uid) {
                continue;
            }
            let rec = DraClaimRecovery {
                pod_uid: pod.metadata.uid.clone(),
                attempt: 0,
                consumer: DraConsumerRef {
                    api_group: String::new(),
                    resource: "pods".to_owned(),
                    name: pod.metadata.name.clone(),
                    uid: pod.metadata.uid.clone(),
                },
                entry: DraLogEntry {
                    namespace: raw.metadata.namespace.clone(),
                    name: raw.metadata.name.clone(),
                    uid: raw.metadata.uid.clone(),
                    our_allocation: Some(alloc),
                    our_api_allocation: Some(api.clone()),
                    added_finalizer: false,
                    consumer_added: true,
                    fence: None,
                    last: None,
                },
                in_flight: None,
                snapshot_had_finalizer: true,
                startup: false,
                dealloc: Some(DraDeallocation {
                    judged: Arc::clone(raw),
                    cause,
                    options: self.options,
                }),
            };
            self.next_recovery += 1;
            let (retire, _) = watch::channel(());
            self.recoveries.push(RecoveryRecord {
                id: self.next_recovery,
                rec,
                queued: true,
                retire,
            });
            return true;
        }
        false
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
    /// Every claim of the pod is carried in the plan — also an
    /// already-allocated claim whose Filter snapshot **already lists the pod**
    /// in `status.reservedFor`: PreBind must still verify, against live
    /// state, that the claim has the same UID, the same allocation and the
    /// pod's reservation (it may have been unreserved and reallocated to
    /// another node since Filter).
    ///
    /// # Errors
    ///
    /// A claim disappeared, has a live [`DraClaimRecovery`], or a concurrent
    /// reservation took its devices.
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
        let planned = plan
            .new_allocations
            .iter()
            .map(|(k, _)| k)
            .chain(&plan.existing_claims);
        for key in planned {
            if self.claim_recovering(key) {
                return Err(format!(
                    "resource claim {key} has a status write that is still being settled"
                ));
            }
        }
        if !plan.new_allocations.is_empty() && self.startup_fencing() {
            return Err(
                "resource claims a previous scheduler may still be writing are being fenced"
                    .to_owned(),
            );
        }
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
            updates.push(DraClaimUpdate {
                claim: Arc::clone(raw),
                set_allocation: None,
                config: Vec::new(),
                expected_allocation: Some(expected),
                expected_api_allocation: expected_api,
            });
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
    /// bind can no longer write (bind completion of any kind). Every claim
    /// state the attempt persisted (forward writes, reconciled reads and
    /// rollbacks) recorded in `plan`'s log keeps overriding the informer view
    /// until the informer observes it, so the devices can never be
    /// double-booked meanwhile. A completion for a claim that was deleted or
    /// replaced since is ignored ([`DraState::record_persisted`]).
    ///
    /// `failed` (the bind definitely did not happen, so the attempt's claim
    /// writes had to be rolled back): whatever the bind task's rollback left
    /// behind — a write still **in flight** (no response, not settled) or an
    /// effect it could not remove (this pod's `reservedFor` entry, the
    /// allocation or the finalizer the attempt wrote) — becomes a
    /// [`DraClaimRecovery`]. Its reservation stays charged
    /// ([`DraState::mark_unresolved`]) and it is queued for
    /// [`Self::take_recoveries`] until [`Self::complete_recovery`] or a claim
    /// watch event settles it.
    ///
    /// Returns `true` when anything changed.
    pub fn finish_attempt(
        &mut self,
        pod_uid: &str,
        attempt: u64,
        plan: &DraPreBindPlan,
        failed: bool,
    ) -> bool {
        let log = plan.log_snapshot();
        let mut changed = false;
        for entry in &log.entries {
            if let Some(last) = entry.last.as_ref() {
                changed |= self.record_claim_state(last);
            }
        }
        if failed {
            for rec in plan_recoveries(plan, &log, pod_uid, attempt) {
                if !rec.owns_anything() {
                    continue;
                }
                let key = format!("{}/{}", rec.entry.namespace, rec.entry.name);
                if self
                    .core
                    .mark_unresolved(pod_uid, attempt, &key, &rec.entry.uid)
                {
                    self.next_recovery += 1;
                    let (retire, _) = watch::channel(());
                    self.recoveries.push(RecoveryRecord {
                        id: self.next_recovery,
                        rec,
                        queued: true,
                        retire,
                    });
                }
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

    /// Start-up fencing — call once, after the `ResourceClaim` seed list was
    /// applied and before the first scheduling cycle.
    ///
    /// A previous scheduler instance (crashed, or stopped without settling
    /// its attempts) may have left a claim status write **in flight** that
    /// allocates a device this instance sees as free. Such a write is
    /// conditional on the `resourceVersion` of a claim that was unallocated
    /// when it was issued, so it can only still commit on a claim that is
    /// unallocated in the seed list. Every such claim gets a
    /// [`DraClaimRecovery`] with [`DraClaimRecovery::startup`] set and an
    /// in-flight write based on the seeded `resourceVersion`: the usual
    /// state machine then either sees the claim past that version or moves
    /// it past it with the metadata fence, after which no write issued
    /// before this instance started can commit on it.
    ///
    /// Invariant: while any start-up fence is live ([`Self::startup_fencing`])
    /// **no new allocation is admitted** — the device an unfenced
    /// predecessor write would take is unknown, so every device counts as
    /// possibly taken. Pods whose claims are all allocated already are not
    /// affected. Returns the number of fences queued.
    pub fn fence_startup_claims(&mut self) -> usize {
        let mut pending: Vec<&Arc<ResourceClaim>> = self
            .raw_claims
            .values()
            .filter(|c| c.status.allocation.is_none())
            .collect();
        pending.sort_by(|a, b| {
            (&a.metadata.namespace, &a.metadata.name)
                .cmp(&(&b.metadata.namespace, &b.metadata.name))
        });
        let mut queued = 0;
        for c in pending {
            let (namespace, name, uid) = claim_target(c);
            let key = format!("{namespace}/{name}");
            if self.recoveries.iter().any(|r| r.rec.claim_key_is(&key)) {
                continue;
            }
            self.next_recovery += 1;
            let (retire, _) = watch::channel(());
            self.recoveries.push(RecoveryRecord {
                id: self.next_recovery,
                rec: DraClaimRecovery {
                    pod_uid: STARTUP_FENCE_OWNER.to_owned(),
                    attempt: 0,
                    consumer: DraConsumerRef {
                        api_group: String::new(),
                        resource: String::new(),
                        name: String::new(),
                        uid: STARTUP_FENCE_OWNER.to_owned(),
                    },
                    entry: DraLogEntry {
                        namespace: namespace.clone(),
                        name: name.clone(),
                        uid: uid.clone(),
                        ..DraLogEntry::default()
                    },
                    in_flight: Some(DraInFlightWrite {
                        namespace,
                        name,
                        uid,
                        base_rv: claim_rv(c),
                        updates_status: true,
                        ..DraInFlightWrite::default()
                    }),
                    // Never this scheduler's to remove.
                    snapshot_had_finalizer: true,
                    dealloc: None,
                    startup: true,
                },
                queued: true,
                retire,
            });
            queued += 1;
        }
        queued
    }

    /// `true` while a start-up fence ([`Self::fence_startup_claims`]) is
    /// live: no new allocation is admitted.
    #[must_use]
    pub fn startup_fencing(&self) -> bool {
        self.recoveries.iter().any(|r| r.rec.startup)
    }

    /// `true` when `pod` needs a new allocation that start-up fencing does
    /// not admit yet: it is not unschedulable, it waits (no failure report)
    /// until the fences settle.
    #[must_use]
    pub fn awaits_startup_fence(&self, pod: &Pod) -> bool {
        self.startup_fencing()
            && !pod.spec.resource_claims.is_empty()
            && self.claim_refs(pod).is_ok_and(|refs| {
                refs.iter()
                    .any(|r| self.core.effective_allocation(&r.claim_key).is_none())
            })
    }

    /// Number of live recoveries of **this** scheduler's own claim writes
    /// (unsettled or not rolled back) — what an orderly stop settles before
    /// it returns. Start-up fences and PostFilter deallocations do not
    /// count: abandoning one leaves nothing in flight that could allocate.
    #[must_use]
    pub fn unsettled_writes(&self) -> usize {
        self.recoveries
            .iter()
            .filter(|r| !r.rec.startup && r.rec.dealloc.is_none())
            .count()
    }

    /// `true` while a [`DraClaimRecovery`] is live on claim `key`.
    #[must_use]
    pub fn claim_recovering(&self, key: &str) -> bool {
        self.recoveries.iter().any(|r| r.rec.claim_key_is(key))
    }

    /// Number of live [`DraClaimRecovery`] records.
    #[must_use]
    pub fn num_recoveries(&self) -> usize {
        self.recoveries.len()
    }

    /// Drains the recoveries [`Self::finish_attempt`] queued: the caller runs
    /// [`recover_claim`] for each and reports the result to
    /// [`Self::complete_recovery`].
    pub fn take_recoveries(&mut self) -> Vec<DraRecoveryJob> {
        self.take_recoveries_up_to(usize::MAX)
    }

    /// [`Self::take_recoveries`], at most `max` of them (the rest stay
    /// queued): bounds how many recovery tasks run at once.
    pub fn take_recoveries_up_to(&mut self, max: usize) -> Vec<DraRecoveryJob> {
        let mut out = Vec::new();
        for r in &mut self.recoveries {
            if out.len() >= max {
                break;
            }
            if r.queued {
                r.queued = false;
                out.push(DraRecoveryJob {
                    id: r.id,
                    recovery: r.rec.clone(),
                    retired: r.retire.subscribe(),
                });
            }
        }
        out
    }

    /// Applies the completion of recovery `id`: the final server state it
    /// observed or wrote is recorded and **exactly its own** reservation —
    /// `(pod uid, attempt, claim UID)` of the write it settled — is released.
    /// A completion whose record is gone (settled by the watch meanwhile, or
    /// [`DraRecoveryOutcome::Retired`]) changes nothing, whatever it read: a
    /// delayed result for a superseded claim UID can never release the
    /// reservation its replacement acquired at the same key. Returns `true`
    /// when the DRA state changed.
    pub fn complete_recovery(&mut self, id: u64, outcome: &DraRecoveryOutcome) -> bool {
        let DraRecoveryOutcome::Settled(last) = outcome else {
            return false;
        };
        let Some(pos) = self.recoveries.iter().position(|r| r.id == id) else {
            return false;
        };
        let record = self.recoveries.swap_remove(pos);
        let rec = &record.rec;
        if let Some(last) = last.as_ref().filter(|c| c.metadata.uid == rec.entry.uid) {
            self.record_claim_state(last);
        }
        let key = format!("{}/{}", rec.entry.namespace, rec.entry.name);
        self.core
            .settle_unresolved(&rec.pod_uid, rec.attempt, &key, &rec.entry.uid);
        true
    }

    /// A claim watch event can settle a recovery without any read
    /// (retiring its task): the claim was deleted or replaced by another UID
    /// (no write against the old incarnation can land), or the same claim is
    /// observed **past** the version its unsettled write was issued against
    /// with nothing of that write in it and nothing else left to roll back
    /// (the write can no longer commit). An unchanged claim, or one showing
    /// the write's effect, stays with the recovery task.
    fn settle_recoveries_from_watch(&mut self, key: &str, observed: &ResourceClaim, deleted: bool) {
        let mut i = 0;
        while let Some(r) = self.recoveries.get(i) {
            let rec = &r.rec;
            let settled = rec.claim_key_is(key)
                && if observed.metadata.uid != rec.entry.uid {
                    // A delete of another incarnation says nothing about ours.
                    !deleted
                } else {
                    deleted || rec.proves_nothing_left(observed)
                };
            if settled {
                let record = self.recoveries.swap_remove(i);
                let rec = &record.rec;
                self.core
                    .settle_unresolved(&rec.pod_uid, rec.attempt, key, &rec.entry.uid);
            } else {
                i += 1;
            }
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
    /// Filter-selected allocation of an already-allocated claim (kernel
    /// view; selects which claims need the binding-condition wait).
    pub expected_allocation: Option<DraClaimAllocation>,
    /// The exact API `AllocationResult` Filter matched the node against.
    /// PreBind only joins (or accepts an existing reservation on) the claim
    /// while its **live** `status.allocation` equals this value in full
    /// ([`allocation_results_equal`]). `None`: the allocation was only
    /// assumed (another attempt's write not persisted yet) — PreBind fails
    /// and the pod retries once it is.
    pub expected_api_allocation: Option<AllocationResult>,
}

/// Everything one **failed** bind attempt still owns on one `ResourceClaim`
/// after its own rollback: a write whose outcome is unknown and/or effects
/// that are not rolled back yet. Its in-memory reservation stays charged
/// ([`DraState::mark_unresolved`]) for as long as the recovery is live, and
/// no attempt may use the claim meanwhile
/// ([`DraControllerState::claim_recovering`]).
///
/// # Lifetime of an unresolved claim write
///
/// ```text
///  issued ──response──────────────► Acknowledged (log entry, rolled back by
///    │                                the attempt if the bind fails)
///    │ no response / cancelled
///    ▼
///  InFlight ──GET: 404 / other UID──────────────────────► Gone      ─┐
///    │       ──GET: same UID, RV > base ───────────────► Classified │
///    │           (the write can no longer commit; its     │         │
///    │            effect, if any, is in that object)      │         │
///    │       ──GET: same UID, RV == base ──► Fence: a     │         │
///    │           metadata-only update of that object      │         │
///    │           (CLAIM_WRITE_FENCE_ANNOTATION),          │         │
///    │           conditional on (UID, base RV). Exactly   │         │
///    │           one of the two commits:                  │         │
///    │             ok, same UID, RV > base ─────────────► Classified │
///    │             409 ──► read again                     │         │
///    │             anything else ──► stay InFlight        ▼         │
///    │       ──GET failed / stalled / RV < base ──► stay InFlight   │
///    │                                                    │         │
///    │                              Classified: owned effects        │
///    │                              (reservedFor entry, the exact    │
///    │                              AllocationResult written, the    │
///    │                              finalizer added, the fence       │
///    │                              annotation) are removed with     │
///    │                              RV-conditional writes;           │
///    │                              409 / unknown ──► read again     │
///    │                                                    ▼         ▼
///    └── claim watch: deleted, replaced, or newer ────► Settled: reservation
///        than base with nothing of ours and nothing     released exactly once
///        to roll back (task retired)                    (by write identity)
/// ```
///
/// Invariants:
///
/// * The reservation is released only from **Settled**, by the identity
///   `(pod uid, attempt, claim UID)` of the write that created it — never
///   because a read returned the claim unchanged, and never for another
///   attempt or claim incarnation at the same key.
/// * A landed write is never just recorded: its consumer, exact allocation
///   and attempt ownership are kept until the conditional rollback removed
///   them (there is no adoption path: a retry of the pod waits for Settled).
/// * Every request is bounded ([`DraOptions::claim_request_timeout`]) and
///   retried with capped backoff, so a stalled request cannot hold the
///   reservation for ever while the API is reachable.
/// * The fence does not depend on what the unsettled write says or on which
///   endpoint it used: it is a change of `metadata` only, so a server that
///   would reject the write itself for good (`422 Invalid`, `403` on
///   `/status`) still settles it. It counts as proof only when the response
///   is the **same UID** at a `resourceVersion` **strictly newer** than the
///   base (an elided no-op update returns the base version and proves
///   nothing). While the scheduler cannot update the claim at all (every
///   write `403`, API unreachable) nothing is proven and the reservation
///   stays charged — it is never released on a rejection.
///
/// # Every exit releases or adopts exactly once
///
/// What a bind attempt wrote to a claim ends in exactly one of two ways:
/// **adopted** (the pod is bound and keeps it) or **released** (removed by
/// this state machine, then its reservation dropped). The owner of that
/// decision is the attempt record until
/// [`crate::SchedulerCore::on_bind_completion`] and friends resolve it
/// (once: the record is consumed), then one recovery per claim (identified
/// by id; [`DraControllerState::complete_recovery`] consumes it).
///
/// | exit | what happens |
/// |---|---|
/// | write confirmed, bind succeeded | adopted: recorded as persisted, in-flight reservation dropped |
/// | write confirmed, bind failed | the bind task rolls back; what it could not remove becomes a recovery → released |
/// | write conflicted (`409`) | never landed: nothing owned, reservation dropped with the attempt |
/// | write rejected (`4xx`) | never landed: as conflicted |
/// | write timed out / response lost | InFlight → fenced or observed past base → classified → released |
/// | claim deleted or replaced | Gone: nothing can land on the old UID, the replacement is never touched → released |
/// | bind result unknown | attempt record **kept**; adopted when the pod is seen bound, released when the pod is gone or a read after the assumption TTL shows it unbound |
/// | orderly stop | tickets retired, bind tasks settle and roll back, recoveries run to the end (bounded): released before the scheduler returns |
/// | crash, or stop that ran out of time | nothing in memory survives; a write may still be in flight. The next instance fences every unallocated claim before admitting an allocation ([`DraControllerState::fence_startup_claims`]); a write that landed is plain server state it reads (the claim is allocated to and reserved for the pod, which is scheduled again — or deallocated by PostFilter when it cannot use it) |
///
/// A **start-up fence** ([`Self::startup`]) is a record of this kind for a
/// write this instance did not issue: an in-flight write based on the
/// seeded `resourceVersion`, nothing owned, no reservation — instead the
/// whole plugin admits no new allocation while one is live.
///
/// A PostFilter deallocation of an unavailable claim
/// ([`DraControllerState::deallocate_unavailable_claims`]) is a record of
/// the same kind with [`Self::dealloc`] set and no reservation to release:
/// it keeps the claim unusable while its single write — conditional on the
/// judged `resourceVersion`, re-judged on the live object after a conflict
/// ([`DraDeallocation`]) — is bounded and retried like every other request
/// here.
#[derive(Clone, Debug)]
pub struct DraClaimRecovery {
    /// UID of the pod whose attempt wrote the claim.
    pub pod_uid: String,
    /// The bind attempt.
    pub attempt: u64,
    /// The consumer (pod) the attempt added to `status.reservedFor`.
    pub consumer: DraConsumerRef,
    /// The claim (namespace, name, UID) and what the attempt still owns on
    /// it: `consumer_added`, `our_api_allocation`, `added_finalizer`.
    pub entry: DraLogEntry,
    /// The attempt's write on this claim whose outcome is unknown.
    pub in_flight: Option<DraInFlightWrite>,
    /// The claim carried the finalizer before the attempt touched it.
    pub snapshot_had_finalizer: bool,
    /// `Some` for a PostFilter deallocation
    /// ([`DraControllerState::deallocate_unavailable_claims`]) instead of
    /// the rollback of a failed attempt.
    pub dealloc: Option<DraDeallocation>,
    /// A **start-up fence** ([`DraControllerState::fence_startup_claims`]):
    /// the unsettled write is not this scheduler's but one a previous
    /// scheduler instance may have left in flight on the claim.
    pub startup: bool,
}

/// Why PostFilter judged an allocated claim unavailable.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DraUnavailable {
    /// Its device binding failed or timed out.
    Binding,
    /// Its allocation's `nodeSelector` rejected a node the DRA Filter ran
    /// on.
    NodeSelector,
}

/// A PostFilter deallocation: the judgement it acts on.
///
/// Invariant: the claim is only ever deallocated by a write conditional on
/// the `resourceVersion` of an object that was judged unavailable **and**
/// reserved for nobody but the pod. A `409 Conflict` means the claim moved:
/// the live object is judged again (binding state at the current time, or
/// the same allocation still carrying the rejected node selector; consumers)
/// and either becomes the new `judged` version or ends the deallocation
/// with nothing written.
#[derive(Clone, Debug)]
pub struct DraDeallocation {
    /// The object availability and consumers were judged on.
    pub judged: Arc<ResourceClaim>,
    /// Why it was unavailable.
    pub cause: DraUnavailable,
    /// Options of the judgement (binding timeout).
    pub options: DraOptions,
}

impl DraDeallocation {
    /// `true` when `live` (same UID as the judged claim) is still
    /// unavailable for the same cause and reserved for nobody but
    /// `pod_uid`.
    fn still_applies(&self, live: &ResourceClaim, pod_uid: &str, now: SystemTime) -> bool {
        let Some(cur) = live.status.allocation.as_deref() else {
            return false;
        };
        if !reserved_for_nobody_else(live, pod_uid) {
            return false;
        }
        match self.cause {
            // The selector that rejected the node belongs to the judged
            // allocation: a different allocation was never judged.
            DraUnavailable::NodeSelector => self
                .judged
                .status
                .allocation
                .as_deref()
                .is_some_and(|judged| allocation_results_equal(cur, judged)),
            DraUnavailable::Binding => {
                let input = resource_claim_to_input(live);
                input.allocation.as_ref().is_some_and(|a| {
                    matches!(
                        claim_binding_state(
                            a,
                            &input.device_statuses,
                            input.allocation_timestamp_secs,
                            Some(self.options.binding_clock(now)),
                        ),
                        DraBindingState::Failed | DraBindingState::TimedOut
                    )
                })
            }
        }
    }
}

/// Upstream PostFilter's consumer check: `reservedFor` is empty or lists
/// only `pod_uid`.
fn reserved_for_nobody_else(claim: &ResourceClaim, pod_uid: &str) -> bool {
    claim.status.reserved_for.iter().all(|c| c.uid == pod_uid)
}

impl DraClaimRecovery {
    fn claim_key_is(&self, key: &str) -> bool {
        key.split_once('/')
            .is_some_and(|(ns, name)| ns == self.entry.namespace && name == self.entry.name)
    }

    /// `true` while something is left to settle or roll back.
    #[must_use]
    pub fn owns_anything(&self) -> bool {
        self.in_flight.is_some() || self.entry.owns_anything()
    }

    /// What `claim` shows of in-flight write `f`, for a `claim` of the same
    /// UID observed past `f.base_rv` (the write can no longer commit).
    fn classify(&mut self, claim: &ResourceClaim, f: &DraInFlightWrite) {
        if f.updates_status
            && claim
                .status
                .reserved_for
                .iter()
                .any(|r| r.uid == self.consumer.uid)
        {
            self.entry.consumer_added = true;
        }
        if let (Some(cur), Some(sent)) = (claim.status.allocation.as_deref(), &f.api_allocation) {
            if allocation_results_equal(cur, sent) {
                self.entry.our_api_allocation = Some(cur.clone());
                self.entry.our_allocation.clone_from(&f.allocation);
            }
        }
        if f.adds_finalizer && has_finalizer(claim) && !self.snapshot_had_finalizer {
            self.entry.added_finalizer = true;
        }
        // A fence of this write whose response was lost did land.
        let token = self.fence_token(f);
        if fence_of(claim) == Some(token.as_str()) {
            self.entry.fence = Some(token);
        }
    }

    /// Value of the fence annotation for in-flight write `f` of this pod.
    fn fence_token(&self, f: &DraInFlightWrite) -> String {
        format!("{}/{}", self.consumer.uid, f.base_rv)
    }

    /// The claim is gone (deleted or replaced by another UID): nothing of
    /// the attempt can exist or land any more.
    fn gone(&mut self) -> RecoveryStep {
        self.in_flight = None;
        self.entry.consumer_added = false;
        self.entry.added_finalizer = false;
        self.entry.our_allocation = None;
        self.entry.our_api_allocation = None;
        self.entry.fence = None;
        RecoveryStep::Done(None)
    }

    /// `true` when `observed` (same UID) proves this recovery has nothing
    /// left: it only waits on an in-flight write, `observed` is past the
    /// version that write was issued against, and it shows none of the
    /// write's effects.
    fn proves_nothing_left(&self, observed: &ResourceClaim) -> bool {
        let Some(f) = self.in_flight.as_ref() else {
            return false;
        };
        if self.entry.owns_anything() || claim_rv(observed) <= f.base_rv {
            return false;
        }
        let mut probe = self.clone();
        probe.classify(observed, f);
        !probe.entry.owns_anything()
    }
}

/// A queued [`DraClaimRecovery`] to run with [`recover_claim`].
#[derive(Clone, Debug)]
pub struct DraRecoveryJob {
    /// Identity of the recovery ([`DraControllerState::complete_recovery`]).
    pub id: u64,
    /// What to settle and roll back.
    pub recovery: DraClaimRecovery,
    /// Closed when a claim watch event settled the recovery first.
    pub retired: watch::Receiver<()>,
}

/// Result of [`recover_claim`].
#[derive(Clone, Debug)]
pub enum DraRecoveryOutcome {
    /// The write is settled and nothing of the attempt is left on the claim;
    /// carries the last server state (`None`: the claim is gone or replaced).
    Settled(Option<Arc<ResourceClaim>>),
    /// A claim watch event settled the recovery first.
    Retired,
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
    /// Value of the [`CLAIM_WRITE_FENCE_ANNOTATION`] this attempt's
    /// recovery put on the claim and has not removed yet.
    pub fence: Option<String>,
    /// Last server object returned by a write / reconcile `GET`.
    pub last: Option<Arc<ResourceClaim>>,
}

impl DraLogEntry {
    /// `true` while the attempt still owns something on the claim that a
    /// failed bind must remove.
    #[must_use]
    pub fn owns_anything(&self) -> bool {
        self.consumer_added
            || self.added_finalizer
            || self.our_allocation.is_some()
            || self.our_api_allocation.is_some()
            || self.fence.is_some()
    }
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
    /// Allocated claims whose `nodeSelector` rejected a node this cycle
    /// (upstream Filter `unavailableClaims`).
    off_node: Vec<String>,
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
            off_node: Vec::new(),
        }
    }

    /// Keys of the pod's allocated claims whose allocation `nodeSelector`
    /// did not match a node the DRA Filter ran on in this cycle: upstream's
    /// node-selector `unavailableClaims`, candidates for the PostFilter
    /// deallocation
    /// ([`DraControllerState::deallocate_unavailable_claims`]).
    #[must_use]
    pub fn off_node_claims(&self) -> &[String] {
        &self.off_node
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
        if matches!(entry, Err(FailReason::DraNodeMismatch)) {
            self.state.core.allocated_claims_off_node(
                self.snap,
                node,
                self.prefilter,
                &mut self.off_node,
            );
        }
        let verdict = match &entry {
            Ok(_) => ExtVerdict::PASS,
            Err(r) => ExtVerdict::fail(*r),
        };
        self.memo.insert(node.index(), entry);
        verdict
    }

    /// Invariant: the victim simulation sees exactly the device occupancy of
    /// the normal Filter pass. Upstream `DynamicResources` gathers the
    /// allocated devices once in PreFilter and has no `RemovePod`
    /// extension, because deleting a pod releases no claim allocation: a
    /// standalone claim stays allocated (only its `reservedFor` entry is
    /// removed later, by the resourceclaim controller) and a generated
    /// claim keeps its devices until it is garbage-collected. A node DRA
    /// rejects is therefore never made feasible by evicting pods.
    fn filter_without_pods(
        &mut self,
        node: NodeId,
        name: &str,
        _removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        self.filter(node, name)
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
        Ok::<(), String>(())
    };
    match tokio::time::timeout_at(deadline, work).await {
        Ok(res) => res?,
        Err(_) => {
            return Err(
                "allocating dynamic resources: timed out updating ResourceClaim status".to_owned(),
            );
        }
    }
    Box::pin(wait_binding_conditions(client, ctx, plan, options)).await
}

/// `true` when `alloc` has a result with `bindingConditions`.
fn has_binding_conditions(alloc: &DraClaimAllocation) -> bool {
    alloc
        .results
        .iter()
        .any(|r| !r.binding_conditions.is_empty())
}

/// Second half of PreBind (upstream v1.37.3 `PreBind` after `bindClaim`:
/// `wait.PollUntilContextTimeout(5s, bindingTimeout, immediate)` over
/// `isPodReadyForBinding`): every claim of the pod whose allocation carries
/// `bindingConditions` — allocated by this attempt **or already allocated** —
/// is read **live** until its devices report them.
///
/// Each read re-verifies that the claim still is the one Filter chose (same
/// UID, exactly the same allocation, this pod in `reservedFor`), then
/// classifies it with [`claim_binding_state`]:
///
/// * `Ready` for every claim: the pod may bind;
/// * `Pending`: sleep `binding_poll_interval` and read again (a failed or
///   stalled read counts as pending);
/// * `Failed` (`bindingFailureConditions`): error — the caller rolls the
///   attempt back and the next Filter sees the claim as unavailable;
/// * `TimedOut` (`allocationTimestamp + binding_timeout` passed, or this
///   wait itself lasted `binding_timeout`): error, likewise.
async fn wait_binding_conditions<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
) -> Result<(), String> {
    let waiting: Vec<&DraClaimUpdate> = plan
        .updates
        .iter()
        .filter(|u| {
            u.set_allocation
                .as_ref()
                .or(u.expected_allocation.as_ref())
                .is_some_and(has_binding_conditions)
        })
        .collect();
    if waiting.is_empty() {
        return Ok(());
    }
    let started = tokio::time::Instant::now();
    loop {
        let mut pending = false;
        for u in &waiting {
            let ns = u.claim.metadata.namespace.as_str();
            let name = u.claim.metadata.name.as_str();
            let read = get_claim(client, ctx, ns, name);
            let claim = match tokio::time::timeout(options.claim_request_timeout, read).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) if e.is_not_found() => {
                    return Err(format!(
                        "ResourceClaim {ns}/{name} was deleted while waiting for binding conditions"
                    ));
                }
                Ok(Err(_)) | Err(_) => {
                    pending = true;
                    continue;
                }
            };
            // What this attempt wrote, or what Filter matched.
            let expected = if u.set_allocation.is_some() {
                plan.lock_log()
                    .entries
                    .iter()
                    .find(|e| e.uid == u.claim.metadata.uid)
                    .and_then(|e| e.our_api_allocation.clone())
            } else {
                u.expected_api_allocation.clone()
            };
            let same_allocation = match (claim.status.allocation.as_deref(), expected.as_ref()) {
                (Some(cur), Some(exp)) => allocation_results_equal(cur, exp),
                _ => false,
            };
            let reserved = claim
                .status
                .reserved_for
                .iter()
                .any(|r| r.uid == plan.consumer.uid);
            if claim.metadata.uid != u.claim.metadata.uid || !same_allocation || !reserved {
                return Err(format!(
                    "ResourceClaim {ns}/{name} changed while waiting for binding conditions"
                ));
            }
            let input = resource_claim_to_input(&claim);
            let state = input
                .allocation
                .as_ref()
                .map_or(DraBindingState::Ready, |a| {
                    claim_binding_state(
                        a,
                        &input.device_statuses,
                        input.allocation_timestamp_secs,
                        Some(options.binding_clock(SystemTime::now())),
                    )
                });
            match state {
                DraBindingState::Ready => {}
                DraBindingState::Pending => pending = true,
                DraBindingState::Failed => {
                    return Err(format!("ResourceClaim {ns}/{name}: device binding failed"));
                }
                DraBindingState::TimedOut => {
                    return Err(format!("ResourceClaim {ns}/{name}: device binding timeout"));
                }
            }
        }
        if !pending {
            return Ok(());
        }
        if started.elapsed() >= options.binding_timeout {
            return Err(
                "timed out waiting for the binding conditions of allocated devices".to_owned(),
            );
        }
        tokio::time::sleep(options.binding_poll_interval).await;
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

/// Value of the claim's [`CLAIM_WRITE_FENCE_ANNOTATION`], if any.
fn fence_of(c: &ResourceClaim) -> Option<&str> {
    c.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(CLAIM_WRITE_FENCE_ANNOTATION))
        .map(String::as_str)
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

/// Identity of an API `AllocationResult`: **every** field of
/// `devices.results` (request, driver, pool, device, `adminAccess`,
/// tolerations, binding conditions, `shareID`, `consumedCapacity`,
/// `skipNodeOperations`) and `devices.config`, the same `nodeSelector` and
/// the same `allocationTimestamp`, compared on the API types themselves — no
/// lossy projection. A claim deallocated and allocated again is a different
/// allocation even when it picks the same device names.
///
/// The only normalisation is the wire's: the timestamp compares at second
/// precision (a locally built value still carries sub-second digits the
/// server never stores) and quantities compare by value.
fn allocation_results_equal(a: &AllocationResult, b: &AllocationResult) -> bool {
    let stamp = |r: &AllocationResult| r.allocation_timestamp.map(|t| t.truncate_to_seconds());
    stamp(a) == stamp(b) && a.devices == b.devices && a.node_selector == b.node_selector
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
    // `current` was read from the API by this attempt (not the Filter-time
    // informer snapshot): only then may "nothing to write" be concluded.
    let mut live = false;
    for _ in 0..=CLAIM_WRITE_ATTEMPTS {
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
        if u.set_allocation.is_some() {
            // An allocation this attempt did not write (its own write
            // returns below): never adopted, whatever it looks like.
            if current.status.allocation.is_some() {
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
                        live = true;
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
            let Some(expected) = &u.expected_api_allocation else {
                return Err(format!(
                    "ResourceClaim {ns}/{name} allocation is not persisted yet"
                ));
            };
            if !allocation_results_equal(existing, expected) {
                return Err(format!(
                    "ResourceClaim {ns}/{name} allocation changed before PreBind"
                ));
            }
            if consumer_present {
                if live {
                    // Verified against live state: same UID, same
                    // allocation, this pod already in `reservedFor`.
                    record_written(plan, &current, |_| {});
                    return Ok(());
                }
                // The Filter snapshot lists the pod already; the claim may
                // have been unreserved and reallocated since.
                current = get_claim(client, ctx, ns, name)
                    .await
                    .map_err(|g| fail("(verify)", &g))?;
                live = true;
                continue;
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
                live = true;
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

/// Settles and rolls back every claim write recorded in `plan.log` (after a
/// PreBind error, timeout or cancellation, or a definite `pods/binding`
/// failure): one bounded pass of the [`DraClaimRecovery`] state machine per
/// touched claim (`409 Conflict` re-reads and retries a few times).
///
/// * A write still in flight is settled first — never assumed lost because
///   a read shows the claim unchanged.
/// * Then, on the same claim UID only (a replacement claim is never
///   modified): remove **only** this pod's `reservedFor` entry; clear
///   `status.allocation` only when this attempt wrote exactly that
///   allocation and no other consumer remains; remove the finalizer only
///   when this attempt added it and the claim is no longer allocated.
///
/// Every resulting server state and whatever could **not** be settled or
/// removed stays recorded in the log: [`DraControllerState::finish_attempt`]
/// turns that residue into [`DraClaimRecovery`] records. Bounded by
/// `options.prebind_timeout`, each request by
/// `options.claim_request_timeout`.
pub async fn rollback_dra_claims<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
) {
    let deadline = tokio::time::Instant::now()
        .checked_add(options.prebind_timeout)
        .unwrap_or_else(tokio::time::Instant::now);
    let work = Box::pin(rollback_inner(
        client,
        ctx,
        plan,
        options.claim_request_timeout,
    ));
    drop(tokio::time::timeout_at(deadline, work).await);
}

async fn rollback_inner<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    limit: Duration,
) {
    let log = plan.log_snapshot();
    for mut rec in plan_recoveries(plan, &log, &plan.consumer.uid, 0) {
        if !rec.owns_anything() {
            continue;
        }
        for _ in 0..CLAIM_WRITE_ATTEMPTS {
            let step = recover_step(client, ctx, &mut rec, limit).await;
            // Cancellation between a request and this store loses nothing:
            // the log then still says "in flight" / "owned" and the next
            // pass re-derives the truth from the server.
            store_recovery(plan, &rec);
            if !matches!(step, RecoveryStep::RetryNow) {
                break;
            }
        }
    }
}

/// One [`DraClaimRecovery`] per claim `log` touched (attaching the write
/// still in flight to its claim).
fn plan_recoveries(
    plan: &DraPreBindPlan,
    log: &DraWriteLog,
    pod_uid: &str,
    attempt: u64,
) -> Vec<DraClaimRecovery> {
    let had_finalizer = |uid: &str| {
        plan.updates
            .iter()
            .find(|u| u.claim.metadata.uid == uid)
            .is_some_and(|u| has_finalizer(&u.claim))
    };
    let recovery = |entry: DraLogEntry| DraClaimRecovery {
        pod_uid: pod_uid.to_owned(),
        attempt,
        consumer: plan.consumer.clone(),
        snapshot_had_finalizer: had_finalizer(&entry.uid),
        entry,
        in_flight: None,
        dealloc: None,
        startup: false,
    };
    let mut out: Vec<DraClaimRecovery> = log.entries.iter().cloned().map(recovery).collect();
    if let Some(f) = &log.in_flight {
        let pos = out.iter().position(|r| {
            r.entry.namespace == f.namespace && r.entry.name == f.name && r.entry.uid == f.uid
        });
        match pos.and_then(|i| out.get_mut(i)) {
            Some(r) => r.in_flight = Some(f.clone()),
            None => {
                let mut r = recovery(DraLogEntry {
                    namespace: f.namespace.clone(),
                    name: f.name.clone(),
                    uid: f.uid.clone(),
                    ..DraLogEntry::default()
                });
                r.in_flight = Some(f.clone());
                out.push(r);
            }
        }
    }
    out
}

/// Writes the progress of `rec` back to the attempt's log.
fn store_recovery(plan: &DraPreBindPlan, rec: &DraClaimRecovery) {
    let e = &rec.entry;
    let mut log = plan.lock_log();
    if log
        .in_flight
        .as_ref()
        .is_some_and(|f| f.namespace == e.namespace && f.name == e.name && f.uid == e.uid)
    {
        log.in_flight.clone_from(&rec.in_flight);
    }
    *log.entry_mut(&e.namespace, &e.name, &e.uid) = e.clone();
}

/// Result of one [`recover_step`].
enum RecoveryStep {
    /// Settled: nothing of the attempt is left on the claim. Carries the last
    /// server state (`None`: the claim is gone or was replaced).
    Done(Option<Arc<ResourceClaim>>),
    /// Lost an optimistic-concurrency race: read again now.
    RetryNow,
    /// A request failed, stalled or returned stale data: read again later.
    RetryLater,
}

/// A request bounded by `limit` (`None`: it stalled and was abandoned — its
/// outcome is unknown).
async fn bounded<T>(
    limit: Duration,
    request: impl Future<Output = Result<T, ClientError>>,
) -> Option<Result<T, ClientError>> {
    tokio::time::timeout(limit, request).await.ok()
}

/// One pass of the [`DraClaimRecovery`] state machine over `rec`, every
/// request bounded by `limit`: read the claim, settle the in-flight write
/// (fencing it when the claim is unchanged), then remove what the attempt
/// owns with `resourceVersion`-conditional writes. `rec` always reflects
/// what is proven so far, so a pass can be repeated (or abandoned) at any
/// point.
#[allow(clippy::too_many_lines)]
async fn recover_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    limit: Duration,
) -> RecoveryStep {
    if rec.dealloc.is_some() {
        return dealloc_step(client, ctx, rec, limit).await;
    }
    let opts = UpdateOptions::default();
    let read = get_claim(client, ctx, &rec.entry.namespace, &rec.entry.name);
    let mut c = match bounded(limit, read).await {
        Some(Ok(c)) if c.metadata.uid == rec.entry.uid => c,
        // Deleted or replaced: no write against the old incarnation can
        // land, and the replacement is never touched.
        Some(Ok(_)) => return rec.gone(),
        Some(Err(e)) if e.is_not_found() => return rec.gone(),
        Some(Err(_)) | None => return RecoveryStep::RetryLater,
    };
    if let Some(f) = rec.in_flight.clone() {
        let rv = claim_rv(&c);
        if rv < f.base_rv {
            // Older than what the write was built on: proves nothing.
            return RecoveryStep::RetryLater;
        }
        if rv == f.base_rv {
            // Unchanged: the write may still commit — fence it.
            c = match fence_write(client, ctx, rec, &f, &c, limit).await {
                Ok(fenced) => fenced,
                Err(retry) => return retry,
            };
        }
        // Past `base_rv`: the write can no longer commit, and `c` shows
        // whether it did.
        rec.classify(&c, &f);
        rec.in_flight = None;
        rec.entry.last = Some(Arc::new(c.clone()));
    }
    let e = &rec.entry;
    if e.consumer_added || e.our_allocation.is_some() || e.our_api_allocation.is_some() {
        let mut upd = c.clone();
        let mut changed = false;
        if e.consumer_added {
            let before = upd.status.reserved_for.len();
            upd.status
                .reserved_for
                .retain(|r| r.uid != rec.consumer.uid);
            changed |= upd.status.reserved_for.len() != before;
        }
        let ours = match (upd.status.allocation.as_deref(), &e.our_api_allocation) {
            (Some(cur), Some(written)) => allocation_results_equal(cur, written),
            _ => false,
        };
        if ours && upd.status.reserved_for.is_empty() {
            upd.status.allocation = None;
            upd.status.devices.clear();
            changed = true;
        }
        if changed {
            let upd = ResourceClaimObject(upd);
            let write = client.update_status(ctx, &upd, &opts);
            match bounded(limit, write).await {
                Some(Ok(o)) => c = o.0,
                Some(Err(e)) if e.is_conflict() => return RecoveryStep::RetryNow,
                Some(Err(_)) | None => return RecoveryStep::RetryLater,
            }
        }
        // Removed, or no longer ours to remove (still used by others).
        rec.entry.consumer_added = false;
        rec.entry.our_allocation = None;
        rec.entry.our_api_allocation = None;
        rec.entry.last = Some(Arc::new(c.clone()));
    }
    if rec.entry.added_finalizer || rec.entry.fence.is_some() {
        c = match remove_owned_metadata(client, ctx, rec, c, limit).await {
            Ok(cleaned) => cleaned,
            Err(retry) => return retry,
        };
    }
    RecoveryStep::Done(Some(Arc::new(c)))
}

/// The fence of in-flight write `f` on `c`, the claim as read at exactly
/// `f.base_rv`: a metadata-only change of the very object the write was
/// built on, conditional on (UID, base RV), so exactly one of the two
/// commits. Unlike re-issuing the write itself it cannot be rejected for
/// what the write says (`422`) or for touching `/status` (`403`), and it
/// never applies an allocation it would have to undo.
///
/// `Ok`: the fenced claim — proven by the response carrying the same UID at
/// a `resourceVersion` strictly newer than the base (a no-op update is
/// elided by the server and returns the base version: that proves nothing).
/// `Err`: how to retry; nothing is proven and the reservation stays charged
/// — also when the server rejects the fence (no write access at all).
async fn fence_write<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    f: &DraInFlightWrite,
    c: &ResourceClaim,
    limit: Duration,
) -> Result<ResourceClaim, RecoveryStep> {
    let token = rec.fence_token(f);
    let mut upd = c.clone();
    upd.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(CLAIM_WRITE_FENCE_ANNOTATION.to_owned(), token.clone());
    let upd = ResourceClaimObject(upd);
    let opts = UpdateOptions::default();
    match bounded(limit, client.update_typed(ctx, &upd, &opts)).await {
        Some(Ok(o)) if o.0.metadata.uid == rec.entry.uid && claim_rv(&o.0) > f.base_rv => {
            rec.entry.fence = Some(token);
            Ok(o.0)
        }
        Some(Err(e)) if e.is_conflict() => Err(RecoveryStep::RetryNow),
        Some(Ok(_) | Err(_)) | None => Err(RecoveryStep::RetryLater),
    }
}

/// Removes the metadata `rec` owns on `c` with one conditional update: the
/// finalizer the attempt added (once the claim is no longer allocated) and
/// the recovery's own fence annotation (another recovery's is its to
/// remove). `Ok`: the claim afterwards, nothing of it left in `rec`.
async fn remove_owned_metadata<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    mut c: ResourceClaim,
    limit: Duration,
) -> Result<ResourceClaim, RecoveryStep> {
    let mut upd = c.clone();
    let mut changed = false;
    if rec.entry.added_finalizer && c.status.allocation.is_none() && has_finalizer(&c) {
        upd.metadata
            .finalizers
            .retain(|f| f != DELETE_PROTECTION_FINALIZER);
        changed = true;
    }
    if rec.entry.fence.is_some() && fence_of(&c) == rec.entry.fence.as_deref() {
        if let Some(a) = upd.metadata.annotations.as_mut() {
            a.remove(CLAIM_WRITE_FENCE_ANNOTATION);
            if a.is_empty() {
                upd.metadata.annotations = None;
            }
        }
        changed = true;
    }
    if changed {
        let upd = ResourceClaimObject(upd);
        let opts = UpdateOptions::default();
        match bounded(limit, client.update_typed(ctx, &upd, &opts)).await {
            Some(Ok(o)) => c = o.0,
            Some(Err(e)) if e.is_conflict() => return Err(RecoveryStep::RetryNow),
            Some(Err(_)) | None => return Err(RecoveryStep::RetryLater),
        }
    }
    rec.entry.added_finalizer = false;
    rec.entry.fence = None;
    rec.entry.last = Some(Arc::new(c.clone()));
    Ok(c)
}

/// One pass of a PostFilter deallocation ([`DraDeallocation`]): write the
/// deallocation of the **judged** object (conditional on its UID and
/// `resourceVersion`); on `409 Conflict` read the live claim and judge it
/// again.
///
/// * written: done;
/// * conflict, live claim still unavailable and idle: it becomes the judged
///   version and the write is retried on it;
/// * conflict, live claim available again / used by somebody else /
///   already deallocated / gone: done, nothing written;
/// * rejected for good (`422`, `403`, ...): given up — the next scheduling
///   cycle judges the claim afresh;
/// * no answer: the same conditional write is issued again later (if the
///   first one did land, the retry conflicts and the re-read shows the
///   claim deallocated).
async fn dealloc_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    limit: Duration,
) -> RecoveryStep {
    let Some(d) = rec.dealloc.clone() else {
        return RecoveryStep::Done(None);
    };
    let mut upd = (*d.judged).clone();
    upd.status.reserved_for.clear();
    upd.status.allocation = None;
    upd.status.devices.clear();
    let upd = ResourceClaimObject(upd);
    let opts = UpdateOptions::default();
    let write = client.update_status(ctx, &upd, &opts);
    let done = |rec: &mut DraClaimRecovery, last: Option<ResourceClaim>| {
        rec.entry.consumer_added = false;
        rec.entry.our_allocation = None;
        rec.entry.our_api_allocation = None;
        let last = last.map(Arc::new);
        rec.entry.last.clone_from(&last);
        RecoveryStep::Done(last)
    };
    match bounded(limit, write).await {
        Some(Ok(o)) => return done(rec, Some(o.0)),
        Some(Err(e)) if e.is_conflict() => {}
        Some(Err(e)) if e.is_not_found() => return rec.gone(),
        Some(Err(e)) if write_definitely_rejected(&e) => return done(rec, None),
        Some(Err(_)) | None => return RecoveryStep::RetryLater,
    }
    let read = get_claim(client, ctx, &rec.entry.namespace, &rec.entry.name);
    let live = match bounded(limit, read).await {
        Some(Ok(c)) if c.metadata.uid == rec.entry.uid => c,
        Some(Ok(_)) => return rec.gone(),
        Some(Err(e)) if e.is_not_found() => return rec.gone(),
        Some(Err(_)) | None => return RecoveryStep::RetryLater,
    };
    if d.still_applies(&live, &rec.consumer.uid, SystemTime::now()) {
        if let Some(d) = rec.dealloc.as_mut() {
            d.judged = Arc::new(live);
        }
        return RecoveryStep::RetryNow;
    }
    done(rec, Some(live))
}

/// First delay between two passes of a recovery.
const RECOVERY_MIN_DELAY: Duration = Duration::from_millis(100);
/// Cap of the (doubling) delay between two passes.
const RECOVERY_MAX_DELAY: Duration = Duration::from_secs(10);

/// Drives `job` through the [`DraClaimRecovery`] state machine until it is
/// settled: failed, stalled (each request is bounded by
/// `options.claim_request_timeout`) or inconclusive passes are retried with
/// a capped exponential backoff for as long as the caller keeps polling
/// (the run loop drops the task on shutdown). Ends early with
/// [`DraRecoveryOutcome::Retired`] once a claim watch event settled the
/// recovery ([`DraControllerState`] dropped its record).
pub async fn recover_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    job: DraRecoveryJob,
    options: DraOptions,
) -> DraRecoveryOutcome {
    let DraRecoveryJob {
        mut recovery,
        mut retired,
        ..
    } = job;
    let limit = options.claim_request_timeout;
    let work = async {
        let mut delay = RECOVERY_MIN_DELAY;
        let mut races = 0;
        loop {
            match recover_step(client, ctx, &mut recovery, limit).await {
                RecoveryStep::Done(last) => return last,
                RecoveryStep::RetryNow if races < CLAIM_WRITE_ATTEMPTS => {
                    races += 1;
                    continue;
                }
                RecoveryStep::RetryNow | RecoveryStep::RetryLater => {}
            }
            races = 0;
            tokio::time::sleep(delay).await;
            delay = delay.saturating_mul(2).min(RECOVERY_MAX_DELAY);
        }
    };
    tokio::select! {
        biased;
        // The record was dropped (sender gone): settled by the watch.
        _ = retired.changed() => DraRecoveryOutcome::Retired,
        last = Box::pin(work) => DraRecoveryOutcome::Settled(last),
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
        allocation_timestamp_secs: rc
            .status
            .allocation
            .as_deref()
            .and_then(|a| a.allocation_timestamp)
            .map(|t| t.unix_seconds()),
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
