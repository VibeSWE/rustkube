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
//!   `(uid, resourceVersion)` admission; resolves template claims only
//!   through `pod.status.resourceClaimStatuses` (upstream
//!   `resourceclaim.Name`), then requires the pod's controller owner
//!   reference on them.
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
//!   then waits, under one deadline, for the `bindingConditions` of the
//!   pod's claims, re-verifying **every** planned claim on each pass.
//! * [`DraClaimRecovery`] / [`recover_claim`]: whatever a failed attempt
//!   could not settle or roll back keeps its reservation charged and is
//!   owned by a recovery task until it is (see [`DraClaimRecovery`] for the
//!   state machine).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_api_core::core_v1::{
    Container, ContainerExtendedResourceRequest, NodeSelector, NodeSelectorRequirement,
    NodeSelectorTerm, Pod, PodExtendedResourceClaimStatus,
};
use rk_api_meta::{ObjectMeta, OwnerReference, Preconditions, Quantity, Time, write_json_string};
use rk_api_resource::{
    AllocationResult, CapacityRequestPolicy, Device, DeviceAllocationConfiguration,
    DeviceAllocationResult, DeviceAttribute, DeviceClaim, DeviceClass, DeviceConstraint,
    DeviceRequest, DeviceRequestAllocationResult, DeviceSubRequest, DeviceTaintRule,
    DeviceToleration, ExactDeviceRequest, ResourceClaim, ResourceClaimConsumerReference,
    ResourceClaimSpec, ResourceClaimTemplate, ResourceSlice,
};
use rk_cel::{
    CelType, CompileConfig, CompileEnv, EvalContext, EvalScratch, EvalValue, ExtraVar,
    ObjectSchema, ProgramCache,
};
use rk_client_api::{
    ClientError, CreateOptions, DeleteOptions, DeleteResult, GetOptions, NamespaceScope, ObjectRef,
    PatchBody, PatchOptions, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions,
};
use rk_dyndoc::DynDoc;
use rk_informer::InformerEvent;
use rk_scheduler_core::{
    ClusterSnapshot, DELETE_PROTECTION_FINALIZER, DeviceClassInput, DeviceSelectorEval,
    DraAllocError, DraAllocatedDevice, DraAllocatedDeviceStatus, DraAllocationMode,
    DraAttributeValue, DraBindingClock, DraBindingState, DraCapacity, DraClaimAllocation,
    DraConstraintInput, DraConsumerRef, DraCounterConsumption, DraCounterSet, DraDeviceInput,
    DraDeviceTaint, DraDeviceToleration, DraDeviceView, DraExtendedResourceRequest,
    DraNodeSelection, DraNodeSolution, DraPodAllocationPlan, DraPodPreFilter, DraRequestInput,
    DraRequestMode, DraRequestPolicy, DraScratch, DraState, DraSubRequestInput, DraUsage,
    DraValidRange, EXTENDED_RESOURCE_CLAIM_ANNOTATION, Error, ErrorKind, ExtVerdict, FailReason,
    NANO, NodeExtension, NodeId, NodeSelectorTermInput, PodDraClaimRef,
    RESOURCE_DEVICE_CLASS_PREFIX, RequirementInput, ResourceClaimInput, ResourceSliceInput,
    claim_binding_state,
};
use tokio::sync::watch;

use crate::objects::{
    DeviceClassObject, DeviceTaintRuleObject, PodObject, ResourceClaimObject,
    ResourceClaimTemplateObject, ResourceSliceObject,
};
use crate::queue::ClusterEvent;
use crate::report::{
    EventType, REASON_SCHEDULER_ERROR, clear_nominated_node_patch, has_pod_scheduled_false,
    pod_event, pod_status_patch_with_nomination,
};
use crate::rv::{LOW_CARDINALITY_TOMBSTONES, RvTracker};
use crate::translate::{DEFAULT_SCHEDULER_NAME, node_term};

/// Annotation stamped by the ResourceClaim controller linking a template-created
/// claim back to its `pod.spec.resourceClaims[].name`.
pub const POD_CLAIM_NAME_ANNOTATION: &str = "resource.kubernetes.io/pod-claim-name";

/// Annotation a claim recovery sets to **fence** an unsettled write (see
/// [`DraClaimRecovery`]): a metadata-only change of the claim, conditional
/// on the `resourceVersion` the unsettled write was issued against. Its
/// value names the fenced write (`<pod uid>/<base resourceVersion>`); the
/// recovery removes it again before it completes.
pub const CLAIM_WRITE_FENCE_ANNOTATION: &str = "scheduler.rustkube.io/claim-write-fence";

/// Label fallback used by [`fence_write`] when a claim's annotations are
/// already at the 256 KiB total-size limit (`422 TooLong`) so one valid claim
/// can never block startup fencing or recovery.
pub const CLAIM_WRITE_FENCE_LABEL: &str = "scheduler.rustkube.io/claim-write-fence";

/// Temporary finalizer fallback used by [`fence_write`] if both annotation and
/// label updates return `422 Invalid` on a non-deleting claim.
pub const CLAIM_WRITE_FENCE_FINALIZER: &str = "scheduler.rustkube.io/claim-write-fence";

/// Synthetic in-memory name prefix for implicit extended-resource claims
/// (upstream `specialClaimInMemName`).
const SPECIAL_EXTENDED_CLAIM_NAME: &str = "<extended-resources>";

/// Owner recorded for a start-up fence
/// ([`DraControllerState::fence_startup_claims`]); never a pod UID.
pub const STARTUP_FENCE_OWNER: &str = "scheduler-startup";

/// Conflict retries for one claim write (PreBind and rollback).
const CLAIM_WRITE_ATTEMPTS: usize = 5;

/// Weight of the normalized (`0..=100`) DRA `firstAvailable` score: the
/// upstream default (`getDefaultPlugins` enables `DynamicResources` with
/// weight `2`), so its `100` vs `87` outweighs a `25`-point lead another
/// plugin gives the other node.
pub const DRA_SCORE_WEIGHT: i64 = 2;

/// Reason of the Event PreBind emits when it starts waiting for the
/// `bindingConditions` of the pod's devices (upstream v1.37.3).
pub const REASON_BINDING_CONDITIONS_PENDING: &str = "BindingConditionsPending";

/// Upstream `ErrDeviceBindingTimeout`.
const ERR_DEVICE_BINDING_TIMEOUT: &str = "device binding timeout";

/// Upstream `ErrDeviceBindingFailed`.
const ERR_DEVICE_BINDING_FAILED: &str = "device binding failed";

/// DRA scheduler plugin configuration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DraOptions {
    /// Timeout for the DRA PreBind `ResourceClaim` writes.
    pub prebind_timeout: Duration,
    /// Upstream `DynamicResourcesArgs.bindingTimeout`, used twice like
    /// upstream: how long an allocated device may take to report its
    /// `bindingConditions`, counted on the wall clock from
    /// `status.allocation.allocationTimestamp`; and the single deadline of
    /// the whole PreBind wait for them (reads included).
    pub binding_timeout: Duration,
    /// Interval between two PreBind passes over the pod's claims while
    /// `bindingConditions` are still pending (upstream polls every 5 s).
    pub binding_poll_interval: Duration,
    /// Bound of a single API request made while settling or rolling back a
    /// claim write (reconciliation `GET`, fencing write, rollback write): a
    /// request that stalls is abandoned and retried. Also bounds one claim
    /// read of the PreBind wait, where a failed or stalled read fails the
    /// attempt.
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
    /// The binding-timeout clock at wall-clock time `now`, at the full
    /// precision of both `now` and `binding_timeout`
    /// ([`DraBindingClock::at`]).
    #[must_use]
    pub fn binding_clock(&self, now: SystemTime) -> DraBindingClock {
        DraBindingClock::at(
            now.duration_since(UNIX_EPOCH).unwrap_or_default(),
            self.binding_timeout,
        )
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
    /// `DeviceTaintRule` (KEP-5055).
    DeviceTaintRule(InformerEvent<DeviceTaintRuleObject>),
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
    /// `DeviceTaintRule`.
    DeviceTaintRule,
}

fn split_event<T>(ev: &InformerEvent<T>) -> (&Arc<T>, bool) {
    match ev {
        InformerEvent::Deleted(o) => (o, true),
        InformerEvent::Added(o)
        | InformerEvent::Resync(o)
        | InformerEvent::Modified { new: o, .. } => (o, false),
    }
}

fn split_event_owned<T>(ev: InformerEvent<T>) -> (Arc<T>, bool) {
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
            Self::DeviceTaintRule(e) => (DraKind::DeviceTaintRule, p(e, |o| &o.0.metadata)),
        };
        (kind, meta, del)
    }
}

#[derive(Debug)]
struct DraRv {
    class: RvTracker,
    slice: RvTracker,
    claim: RvTracker,
    template: RvTracker,
    taint_rule: RvTracker,
}

impl Default for DraRv {
    fn default() -> Self {
        Self {
            class: RvTracker::with_max_tombstones(LOW_CARDINALITY_TOMBSTONES),
            slice: RvTracker::default(),
            claim: RvTracker::default(),
            template: RvTracker::with_max_tombstones(LOW_CARDINALITY_TOMBSTONES),
            taint_rule: RvTracker::with_max_tombstones(LOW_CARDINALITY_TOMBSTONES),
        }
    }
}

impl DraRv {
    fn get(&mut self, kind: DraKind) -> &mut RvTracker {
        match kind {
            DraKind::DeviceClass => &mut self.class,
            DraKind::ResourceSlice => &mut self.slice,
            DraKind::ResourceClaim => &mut self.claim,
            DraKind::ResourceClaimTemplate => &mut self.template,
            DraKind::DeviceTaintRule => &mut self.taint_rule,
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
    /// Creates an evaluator with the shared Kubernetes DRA `device` CEL schema.
    #[must_use]
    pub fn new() -> Self {
        let env = CompileEnv::dra_device_selector();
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

#[cfg(test)]
mod cel_parity_tests {
    use super::*;

    #[test]
    fn r6_p1_12_p1_13_scheduler_dra_cel_bind_lazy_and_base_macros() {
        let mut eval = DraCelEvaluator::new();
        eval.begin(1);
        let dev = DraDeviceInput {
            name: "g0".to_owned(),
            attributes: vec![(
                "gpu.example.com/model".to_owned(),
                DraAttributeValue::String("H100".to_owned()),
            )],
            ..DraDeviceInput::default()
        };
        let view = DraDeviceView {
            driver: "gpu.example.com",
            pool: "p0",
            device: &dev,
        };
        assert!(
            eval.eval_selector(
                r#"cel.bind(d, device.driver, d == "gpu.example.com")"#,
                view
            )
            .expect("cel.bind must work in scheduler DraCelEvaluator")
        );
        assert!(
            eval.eval_selector(
                r#"cel.bind(missing, device.attributes["no.such.domain"].nope, device.driver == "gpu.example.com")"#,
                view
            )
            .expect("unused failing cel.bind initializer must not fail")
        );
        assert!(
            eval.eval_selector(
                r#"device.attributes.all(domain, attrs, size(attrs) >= 0)"#,
                view
            )
            .expect("two-var all() must work in scheduler DraCelEvaluator")
        );
        assert!(
            eval.eval_selector(r#"[2, 1].sortBy(x, x)[0] == 1"#, view)
                .expect("sortBy() must work in scheduler DraCelEvaluator")
        );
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
    /// Published (unpatched) `ResourceSlice`s by name: re-translated with
    /// the current [`Self::taint_rules`] whenever a rule selecting them
    /// changes.
    raw_slices: HashMap<String, Arc<ResourceSlice>>,
    /// `DeviceTaintRule`s by name (ordered, so patched taints are stable).
    taint_rules: BTreeMap<String, Arc<DeviceTaintRule>>,
    rv: DraRv,
    /// Claim writes failed attempts left unsettled or not rolled back, and
    /// settle-only probes of in-flight writes of **adopted** attempts
    /// ([`Self::retain_adopted_in_flight`]), each owning a charged
    /// reservation until its recovery completes.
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
            raw_slices: HashMap::new(),
            taint_rules: BTreeMap::new(),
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

    fn admit(&mut self, ev: &DraEvent) -> bool {
        let (kind, meta, del) = ev.parts();
        let key = if meta.namespace.is_empty() {
            meta.name.clone()
        } else {
            format!("{}/{}", meta.namespace, meta.name)
        };
        let tracker = self.rv.get(kind);
        if del {
            tracker.admit_delete(&key, &meta.uid, &meta.resource_version)
        } else {
            tracker.admit_upsert(&key, &meta.uid, &meta.resource_version)
        }
    }

    /// Applies a DRA informer event; returns the [`ClusterEvent`] to wake
    /// unschedulable pods, or `None` when dropped as stale.
    pub fn apply(&mut self, ev: &DraEvent) -> Option<ClusterEvent> {
        self.admit(ev).then(|| self.apply_admitted(ev.clone()))
    }

    /// Owned counterpart of [`Self::apply`] that moves inner objects out of
    /// uniquely owned storeless informer `Arc`s without deep-cloning them.
    pub fn apply_owned(&mut self, ev: DraEvent) -> Option<ClusterEvent> {
        self.admit(&ev).then(|| self.apply_admitted(ev))
    }

    fn apply_admitted(&mut self, ev: DraEvent) -> ClusterEvent {
        match ev {
            DraEvent::DeviceClass(e) => {
                let (o, del) = split_event_owned(e);
                if del {
                    self.raw_classes.remove(&o.0.metadata.name);
                    self.core.remove_device_class(&o.0.metadata.name);
                } else {
                    let dc = Arc::new(Arc::unwrap_or_clone(o).0);
                    self.core.upsert_device_class(device_class_to_input(&dc));
                    self.raw_classes.insert(dc.metadata.name.clone(), dc);
                }
                ClusterEvent::DEVICE_CLASS_CHANGE
            }
            DraEvent::ResourceSlice(e) => {
                let (o, del) = split_event_owned(e);
                if del {
                    self.raw_slices.remove(&o.0.metadata.name);
                    self.core.remove_resource_slice(&o.0.metadata.name);
                } else {
                    let slice = Arc::new(Arc::unwrap_or_clone(o).0);
                    self.upsert_slice(&slice);
                    self.raw_slices.insert(slice.metadata.name.clone(), slice);
                }
                ClusterEvent::RESOURCE_SLICE_CHANGE
            }
            DraEvent::DeviceTaintRule(e) => {
                let (o, del) = split_event_owned(e);
                let (new_rule, old) = if del {
                    (None, self.taint_rules.remove(&o.0.metadata.name))
                } else {
                    let rule = Arc::new(Arc::unwrap_or_clone(o).0);
                    let old = self
                        .taint_rules
                        .insert(rule.metadata.name.clone(), Arc::clone(&rule));
                    (Some(rule), old)
                };
                // Upstream's ResourceSlice tracker re-publishes every slice
                // the old or the new rule selects (as slice updates).
                let affected: Vec<Arc<ResourceSlice>> = self
                    .raw_slices
                    .values()
                    .filter(|s| {
                        new_rule
                            .as_deref()
                            .is_some_and(|r| taint_rule_may_select(r, s))
                            || old.as_deref().is_some_and(|r| taint_rule_may_select(r, s))
                    })
                    .cloned()
                    .collect();
                for slice in &affected {
                    self.upsert_slice(slice);
                }
                ClusterEvent::RESOURCE_SLICE_CHANGE
            }
            DraEvent::ResourceClaim(e) => {
                let (o, del) = split_event_owned(e);
                let key = format!("{}/{}", o.0.metadata.namespace, o.0.metadata.name);
                if del {
                    self.raw_claims.remove(&key);
                    self.core.remove_resource_claim_with_watermark(
                        &key,
                        &o.0.metadata.uid,
                        claim_rv(&o.0),
                    );
                    self.settle_recoveries_from_watch(&key, &o.0, true);
                } else {
                    // Never regress the raw snapshot below a newer object this
                    // scheduler wrote itself (same UID).
                    let newer_raw = self.raw_claims.get(&key).is_some_and(|r| {
                        r.metadata.uid == o.0.metadata.uid && claim_rv(r) > claim_rv(&o.0)
                    });
                    if newer_raw {
                        self.core
                            .upsert_resource_claim(resource_claim_to_input(&o.0));
                        self.settle_recoveries_from_watch(&key, &o.0, false);
                    } else {
                        let claim = Arc::new(Arc::unwrap_or_clone(o).0);
                        self.core
                            .upsert_resource_claim(resource_claim_to_input(&claim));
                        self.settle_recoveries_from_watch(&key, &claim, false);
                        self.raw_claims.insert(key, claim);
                    }
                }
                ClusterEvent::RESOURCE_CLAIM_CHANGE
            }
            DraEvent::ResourceClaimTemplate(e) => {
                let (o, del) = split_event_owned(e);
                let key = format!("{}/{}", o.0.metadata.namespace, o.0.metadata.name);
                if del {
                    self.templates.remove(&key);
                } else {
                    self.templates
                        .insert(key, Arc::new(Arc::unwrap_or_clone(o).0));
                }
                ClusterEvent::RESOURCE_CLAIM_TEMPLATE_CHANGE
            }
        }
    }

    /// Translates `slice` with the matching `DeviceTaintRule` taints applied
    /// into the kernel state.
    fn upsert_slice(&mut self, slice: &ResourceSlice) {
        if slice_uses_compatibility_groups(slice) {
            // Upstream ignores a slice that uses compatibility groups while
            // `DRADeviceCompatibilityGroups` is off (the v1.37.3 default):
            // its pool is then incomplete.
            self.core.remove_resource_slice(&slice.metadata.name);
            return;
        }
        let patched = apply_device_taint_rules(slice, self.taint_rules.values().map(|r| &**r));
        let slice = patched.as_ref();
        if slice.spec.shared_counters.is_empty() {
            self.core
                .upsert_resource_slice(resource_slice_to_input(slice));
        } else {
            self.core
                .upsert_counter_slice(resource_slice_to_input(slice), counter_sets_to_input(slice));
        }
    }

    /// The `DeviceTaintRule`s currently known, by name.
    pub fn device_taint_rules(&self) -> impl Iterator<Item = &DeviceTaintRule> {
        self.taint_rules.values().map(|r| &**r)
    }

    /// Resolves `pod.spec.resourceClaims` into concrete `ResourceClaim` keys.
    ///
    /// * `resourceClaimName`: used as is.
    /// * `resourceClaimTemplateName`: **only** through
    ///   `pod.status.resourceClaimStatuses` (exact `name` match; an entry
    ///   without `resourceClaimName` means no claim is needed), exactly like
    ///   upstream `resourceclaim.Name`. Until the ResourceClaim controller
    ///   has published the slot the pod is unschedulable
    ///   ([`FailReason::DraClaimNotCreated`], upstream `ErrClaimNotFound`) —
    ///   the scheduler never guesses among the claims the pod owns: the
    ///   kubelet uses the published claim, so reserving any other one would
    ///   bind the pod on a claim it does not run with. The status update
    ///   that publishes the slot requeues the pod.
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

    /// Upstream `DynamicResources.PreEnqueue`: rejects pods whose
    /// `spec.resourceClaims` cannot be resolved yet (a missing
    /// `status.resourceClaimStatuses` slot for a template claim returns
    /// [`FailReason::DraClaimNotCreated`]) before a scheduling cycle reports
    /// them as unschedulable.
    ///
    /// # Errors
    ///
    /// The [`FailReason`] explaining why the claim references are unresolved.
    pub fn pre_enqueue_check(&self, pod: &Pod) -> Result<(), FailReason> {
        self.claim_refs(pod).map(|_refs| ())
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
        let refs = if pod.spec.resource_claims.is_empty() {
            Vec::new()
        } else {
            self.claim_refs(pod)?
        };
        let (ext_reqs, _) = create_extended_requests_and_mappings(pod, &self.core);
        if refs.is_empty() && ext_reqs.is_empty() {
            return Ok(None);
        }
        if refs.iter().any(|r| self.claim_recovering(&r.claim_key)) {
            return Err(FailReason::DraClaimWriteUnsettled);
        }
        let existing_ext = (!ext_reqs.is_empty())
            .then(|| self.find_extended_resource_claim(pod))
            .flatten();
        if let Some(ext_claim) = existing_ext {
            let ext_key = format!(
                "{}/{}",
                ext_claim.metadata.namespace, ext_claim.metadata.name
            );
            let already_deleting_externally = ext_claim.metadata.deletion_timestamp.is_some()
                && !has_finalizer(ext_claim)
                && pod
                    .status
                    .extended_resource_claim_status
                    .as_deref()
                    .is_none_or(|s| s.resource_claim_name != ext_claim.metadata.name);
            if self.claim_recovering(&ext_key) || already_deleting_externally {
                return Err(FailReason::DraClaimWriteUnsettled);
            }
            let clock = self.options.binding_clock(now);
            let mut pf = self
                .core
                .prefilter_pod_at(&pod.metadata.uid, &refs, Some(clock))?;
            pf.stale_extended_claim = Some(ext_key);
            return Ok(Some(pf));
        }
        // Start-up fencing: a new allocation (explicit or implicit extended
        // resource) is admitted only once every claim a previous instance may
        // still be writing is fenced.
        let needs_new_alloc = !ext_reqs.is_empty()
            || refs
                .iter()
                .any(|r| self.core.effective_allocation(&r.claim_key).is_none());
        if self.startup_fencing() && needs_new_alloc {
            return Err(FailReason::DraClaimWriteUnsettled);
        }
        let clock = self.options.binding_clock(now);
        let mut pf = self
            .core
            .prefilter_pod_at(&pod.metadata.uid, &refs, Some(clock))?;
        if !ext_reqs.is_empty() {
            pf.extended_resources = ext_reqs;
            pf.extended_claim_key = Some(format!(
                "{}/{SPECIAL_EXTENDED_CLAIM_NAME}/{}",
                pod.metadata.namespace, pod.metadata.uid
            ));
        }
        Ok(Some(pf))
    }

    /// Finds an existing scheduler-created extended-resource `ResourceClaim`
    /// owned by `pod` (upstream `findExtendedResourceClaim`).
    fn find_extended_resource_claim(&self, pod: &Pod) -> Option<&Arc<ResourceClaim>> {
        self.raw_claims.values().find(|c| {
            c.metadata.namespace == pod.metadata.namespace
                && c.metadata
                    .annotations
                    .as_ref()
                    .and_then(|a| a.get(EXTENDED_RESOURCE_CLAIM_ANNOTATION))
                    .map(String::as_str)
                    == Some("true")
                && c.metadata.owner_references.iter().any(|or| {
                    or.kind == "Pod"
                        && or.name == pod.metadata.name
                        && or.uid == pod.metadata.uid
                        && or.controller == Some(true)
                })
        })
    }

    /// PostFilter cleanup of a stale extended-resource `ResourceClaim` from a
    /// prior scheduling cycle (upstream `extendeddynamicresources.go:61-62`):
    /// removes its delete-protection finalizer and deletes it so the next
    /// scheduling cycle creates a fresh implicit claim.
    pub fn delete_stale_extended_claim(&mut self, pod: &Pod, claim_key: &str) -> bool {
        if self.claim_recovering(claim_key) {
            return false;
        }
        let Some(raw) = self.raw_claims.get(claim_key) else {
            return false;
        };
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
                added_finalizer: has_finalizer(raw),
                delete_extended: true,
                is_extended: true,
                clear_pod_extended_status: true,
                last: Some(Arc::clone(raw)),
                ..DraLogEntry::default()
            },
            in_flight: None,
            snapshot_had_finalizer: false,
            dealloc: None,
            pod_fence: Some(PodBindFence {
                namespace: pod.metadata.namespace.clone(),
                name: pod.metadata.name.clone(),
                uid: pod.metadata.uid.clone(),
                observed_rv: pod.metadata.resource_version.clone(),
            }),
            startup: false,
            lease_held: false,
        };
        self.next_recovery += 1;
        let (retire, _) = watch::channel(());
        self.recoveries.push(RecoveryRecord {
            id: self.next_recovery,
            rec,
            queued: true,
            retire,
        });
        true
    }

    /// Resolves `pod.spec.resourceClaims` to claim keys (see
    /// [`resolve_claim_refs`]).
    fn claim_refs(&self, pod: &Pod) -> Result<Vec<PodDraClaimRef>, FailReason> {
        resolve_claim_refs(pod)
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
                    fence_label: None,
                    fence_finalizer: false,
                    delete_extended: false,
                    is_extended: false,
                    clear_pod_extended_status: false,
                    last: None,
                },
                in_flight: None,
                snapshot_had_finalizer: true,
                // The deallocation is a decision on behalf of an
                // **unbound** pod: before its write the pod's binding state
                // is re-established and its resourceVersion fenced
                // ([`dealloc_step`]), so a competing bind can never be left
                // running on a claim this write strips.
                pod_fence: Some(PodBindFence {
                    namespace: pod.metadata.namespace.clone(),
                    name: pod.metadata.name.clone(),
                    uid: pod.metadata.uid.clone(),
                    observed_rv: pod.metadata.resource_version.clone(),
                }),
                startup: false,
                lease_held: false,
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
        if (!plan.new_allocations.is_empty() || plan.extended_allocation.is_some())
            && self.startup_fencing()
        {
            return Err(
                "resource claims a previous scheduler may still be writing are being fenced"
                    .to_owned(),
            );
        }
        let planned_slots = if pod.spec.resource_claims.is_empty() {
            Vec::new()
        } else {
            resolve_claim_refs(pod).map_err(|r| r.message().to_owned())?
        };
        let slot_for = |key: &str| {
            let from_template = planned_slots
                .iter()
                .any(|r| r.claim_key == key && r.from_template);
            let pod_claim_name = planned_slots
                .iter()
                .find(|r| r.claim_key == key && (!from_template || r.from_template))
                .map(|r| r.pod_claim_name.clone());
            (from_template, pod_claim_name)
        };
        for (key, alloc) in &plan.new_allocations {
            let Some(raw) = self.raw_claims.get(key) else {
                return Err(format!("resource claim {key} disappeared before Reserve"));
            };
            let config = self.allocation_config(raw, alloc);
            let (from_template, pod_claim_name) = slot_for(key);
            updates.push(DraClaimUpdate {
                claim: Arc::clone(raw),
                set_allocation: Some(alloc.clone()),
                config,
                expected_allocation: None,
                expected_api_allocation: None,
                from_template,
                pod_claim_name,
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
            let (from_template, pod_claim_name) = slot_for(key);
            updates.push(DraClaimUpdate {
                claim: Arc::clone(raw),
                set_allocation: None,
                config: Vec::new(),
                expected_allocation: Some(expected),
                expected_api_allocation: expected_api,
                from_template,
                pod_claim_name,
            });
        }
        let extended = plan
            .extended_allocation
            .as_ref()
            .map(|ext| self.build_extended_prebind(pod, ext));
        self.core
            .reserve(&pod.metadata.uid, attempt, &consumer, plan)
            .map_err(|e| e.to_string())?;
        let scheduler_name = if pod.spec.scheduler_name.is_empty() {
            DEFAULT_SCHEDULER_NAME
        } else {
            pod.spec.scheduler_name.as_str()
        };
        Ok(DraPreBindPlan {
            node_name: plan.node_name.clone(),
            namespace: pod.metadata.namespace.clone(),
            scheduler_name: scheduler_name.to_owned(),
            planned_pod: Arc::new(pod.clone()),
            planned_extended_status: pod.status.extended_resource_claim_status.clone(),
            log: Arc::new(Mutex::new(DraWriteLog {
                consumer_uid: consumer.uid.clone(),
                ..DraWriteLog::default()
            })),
            consumer,
            updates,
            planned_slots,
            extended,
        })
    }

    fn build_extended_prebind(
        &self,
        pod: &Pod,
        ext: &rk_scheduler_core::DraExtendedAllocation,
    ) -> DraExtendedPreBind {
        let (_, all_mappings) = create_extended_requests_and_mappings(pod, &self.core);
        let request_mappings: Vec<ContainerExtendedResourceRequest> = all_mappings
            .into_iter()
            .filter(|m| ext.resource_names.contains(&m.resource_name))
            .collect();
        let api_requests: Vec<DeviceRequest> =
            ext.requests.iter().filter_map(dra_request_to_api).collect();
        let mut template_claim = ResourceClaim {
            metadata: ObjectMeta {
                namespace: pod.metadata.namespace.clone(),
                generate_name: extended_generate_name(&pod.metadata.name),
                annotations: Some(BTreeMap::from([(
                    EXTENDED_RESOURCE_CLAIM_ANNOTATION.to_owned(),
                    "true".to_owned(),
                )])),
                finalizers: vec![DELETE_PROTECTION_FINALIZER.to_owned()],
                owner_references: vec![OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    name: pod.metadata.name.clone(),
                    uid: pod.metadata.uid.clone(),
                    controller: Some(true),
                    block_owner_deletion: Some(true),
                }],
                ..ObjectMeta::default()
            },
            spec: ResourceClaimSpec {
                devices: DeviceClaim {
                    requests: Some(api_requests),
                    ..DeviceClaim::default()
                },
            },
            ..ResourceClaim::default()
        };
        let config = self.allocation_config(&template_claim, &ext.allocation);
        template_claim.type_meta = ResourceClaimObject::type_meta();
        DraExtendedPreBind {
            synthetic_key: ext.claim_key.clone(),
            template_claim,
            allocation: ext.allocation.clone(),
            config,
            request_mappings,
        }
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
                changed |= if entry.is_extended {
                    self.record_created_claim_state(last)
                } else {
                    self.record_claim_state(last)
                };
            }
        }
        if failed {
            for rec in plan_recoveries(plan, &log, pod_uid, attempt) {
                if rec.owns_anything() {
                    self.queue_release(pod_uid, attempt, plan, rec);
                }
            }
        } else {
            // Adoption keeps only what the bound Pod actually references.
            // When the bind was observed as a competing one, the bound Pod's
            // claims are known: the attempt's writes on any other claim (e.g.
            // an implicit claim it allocated while another writer selected
            // a different one) are not the running Pod's and are released,
            // exactly like a failed attempt's.
            let unreferenced = |name: &str| {
                log.bound_claim_refs
                    .as_ref()
                    .is_some_and(|refs| !refs.iter().any(|r| r == name))
            };
            if log.bound_claim_refs.is_some() {
                for mut rec in plan_recoveries(plan, &log, pod_uid, attempt) {
                    if unreferenced(&rec.entry.name) && rec.owns_anything() {
                        // The Pod's extended-resource status names another
                        // claim: never cleared on its behalf.
                        rec.entry.clear_pod_extended_status = false;
                        self.queue_release(pod_uid, attempt, plan, rec);
                    }
                }
            }
            if let Some(f) = log.in_flight.as_ref().filter(|f| !unreferenced(&f.name)) {
                changed |= self.retain_adopted_in_flight(pod_uid, attempt, plan, &log, f);
            }
        }
        changed | self.core.unreserve(pod_uid, attempt)
    }

    /// Queues the release of what attempt `(pod_uid, attempt)` still owns
    /// on one claim ([`DraClaimRecovery`]), keeping its reservation charged
    /// until the recovery settles.
    fn queue_release(
        &mut self,
        pod_uid: &str,
        attempt: u64,
        plan: &DraPreBindPlan,
        rec: DraClaimRecovery,
    ) {
        let key = format!("{}/{}", rec.entry.namespace, rec.entry.name);
        let already_deleted = self.rv.claim.is_uid_deleted(&key, &rec.entry.uid)
            || self.core.is_claim_uid_deleted(&rec.entry.uid);
        let marked = if already_deleted {
            rec.entry.clear_pod_extended_status
        } else {
            if rec.entry.is_extended {
                if let Some(ext) = plan.extended.as_ref() {
                    self.core.rekey_reservation(
                        pod_uid,
                        attempt,
                        &ext.synthetic_key,
                        &key,
                        &rec.entry.uid,
                    );
                }
            }
            self.core
                .mark_unresolved(pod_uid, attempt, &key, &rec.entry.uid)
                || rec.entry.delete_extended
                || rec.entry.clear_pod_extended_status
        };
        if marked {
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

    /// Adoption (`!failed`) with a claim write still **in flight**: the
    /// attempt is never rolled back, but the write may yet commit, so its
    /// device reservation is rekeyed to the real claim identity and kept
    /// charged ([`DraState::mark_unresolved`]) until the write is settled,
    /// instead of being freed by `unreserve` before the allocation reaches
    /// the informer.
    ///
    /// Settling never depends on somebody else writing the claim: a
    /// **settle-only** recovery ([`adopted_settle_probe`]) is queued that
    /// actively observes the outcome — a claim read past the write's base
    /// version proves it can no longer commit; a claim still at the base
    /// version is moved past it with the conditional metadata fence (exactly
    /// one of the write and the fence commits), whose marker is removed again.
    /// The probe owns none of the write's effects, so a committed allocation
    /// and reservation of the adopted (running) pod are preserved untouched.
    /// A claim watch event past the base version (or a deletion /
    /// replacement) settles it earlier.
    fn retain_adopted_in_flight(
        &mut self,
        pod_uid: &str,
        attempt: u64,
        plan: &DraPreBindPlan,
        log: &DraWriteLog,
        f: &DraInFlightWrite,
    ) -> bool {
        let key = format!("{}/{}", f.namespace, f.name);
        if self.rv.claim.is_uid_deleted(&key, &f.uid) || self.core.is_claim_uid_deleted(&f.uid) {
            return false;
        }
        // Already settled in the informer view: observed past the base RV.
        if self
            .raw_claims
            .get(&key)
            .is_some_and(|c| c.metadata.uid == f.uid && claim_rv(c) > f.base_rv)
        {
            return false;
        }
        let is_extended = log
            .entries
            .iter()
            .find(|e| e.namespace == f.namespace && e.name == f.name && e.uid == f.uid)
            .is_some_and(|e| e.is_extended)
            || log.extended_status_claim.as_deref() == Some(f.name.as_str());
        if is_extended {
            if let Some(ext) = plan.extended.as_ref() {
                self.core
                    .rekey_reservation(pod_uid, attempt, &ext.synthetic_key, &key, &f.uid);
            }
        }
        if !self.core.mark_unresolved(pod_uid, attempt, &key, &f.uid) {
            return false;
        }
        self.next_recovery += 1;
        let (retire, _) = watch::channel(());
        self.recoveries.push(RecoveryRecord {
            id: self.next_recovery,
            rec: DraClaimRecovery {
                pod_uid: pod_uid.to_owned(),
                attempt,
                consumer: plan.consumer.clone(),
                entry: DraLogEntry {
                    namespace: f.namespace.clone(),
                    name: f.name.clone(),
                    uid: f.uid.clone(),
                    is_extended,
                    ..DraLogEntry::default()
                },
                in_flight: Some(adopted_settle_probe(f)),
                // Nothing of the claim is ever this probe's to remove.
                snapshot_had_finalizer: true,
                dealloc: None,
                pod_fence: None,
                startup: false,
                lease_held: false,
            },
            queued: true,
            retire,
        });
        true
    }

    /// Records a newly created implicit extended-resource claim before the
    /// informer delivers its `Added` event.
    fn record_created_claim_state(&mut self, claim: &Arc<ResourceClaim>) -> bool {
        let key = format!("{}/{}", claim.metadata.namespace, claim.metadata.name);
        let rv = claim_rv(claim);
        if self
            .rv
            .claim
            .is_deleted_or_stale(&key, &claim.metadata.uid, rv)
        {
            return false;
        }
        let allocation = claim.status.allocation.as_deref().map(allocation_from_api);
        let reserved = claim
            .status
            .reserved_for
            .iter()
            .map(|r| r.uid.clone())
            .collect();
        if !self
            .core
            .record_created_persisted(&key, &claim.metadata.uid, rv, allocation, reserved)
        {
            return false;
        }
        let should_update = self
            .raw_claims
            .get(&key)
            .is_none_or(|r| r.metadata.uid == claim.metadata.uid && claim_rv(r) < rv);
        if should_update {
            self.raw_claims.insert(key, Arc::clone(claim));
        }
        true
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
                    pod_fence: None,
                    startup: true,
                    lease_held: false,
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
        if !self.startup_fencing() {
            return false;
        }
        let explicit_needs_alloc = !pod.spec.resource_claims.is_empty()
            && self.claim_refs(pod).is_ok_and(|refs| {
                refs.iter()
                    .any(|r| self.core.effective_allocation(&r.claim_key).is_none())
            });
        if explicit_needs_alloc {
            return true;
        }
        let (ext_reqs, _) = create_extended_requests_and_mappings(pod, &self.core);
        !ext_reqs.is_empty() && self.find_extended_resource_claim(pod).is_none()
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
        let key = format!("{}/{}", rec.entry.namespace, rec.entry.name);
        if let Some(last) = last.as_ref().filter(|c| c.metadata.uid == rec.entry.uid) {
            if rec.entry.is_extended {
                self.record_created_claim_state(last);
            } else {
                self.record_claim_state(last);
            }
        } else if last.is_none()
            && (rec.entry.is_extended || rec.entry.delete_extended)
            && self
                .raw_claims
                .get(&key)
                .is_some_and(|c| c.metadata.uid == rec.entry.uid)
        {
            self.raw_claims.remove(&key);
            self.core
                .remove_resource_claim_with_watermark(&key, &rec.entry.uid, 0);
        }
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
            let same_key = rec.claim_key_is(key);
            let claim_done = same_key
                && if observed.metadata.uid != rec.entry.uid {
                    // A delete of another incarnation says nothing about ours.
                    !deleted
                } else {
                    deleted || rec.proves_nothing_left(observed)
                };
            if claim_done && rec.entry.clear_pod_extended_status {
                // Claim is gone, so its device reservation can be released right
                // away; keep the recovery alive until `pod.status.extendedResourceClaimStatus`
                // is conditionally cleared.
                let pod_uid = rec.pod_uid.clone();
                let attempt = rec.attempt;
                let uid = rec.entry.uid.clone();
                self.core.settle_unresolved(&pod_uid, attempt, key, &uid);
                i += 1;
            } else if claim_done {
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
    /// `true` when this claim came from a `resourceClaimTemplateName` slot
    /// (PreBind revalidation verifies pod controller ownership on the live claim).
    pub from_template: bool,
    /// `pod.spec.resourceClaims[].name` slot that resolved to this claim.
    pub pod_claim_name: Option<String>,
}

/// Implicit extended-resource `ResourceClaim` creation and status-patch work
/// planned for PreBind (Finding 17, upstream `extendeddynamicresources.go`).
#[derive(Clone, Debug)]
pub struct DraExtendedPreBind {
    /// Synthetic claim key used for in-memory reservation in `DraState`.
    pub synthetic_key: String,
    /// `ResourceClaim` template to create via `create_typed` (uses `generateName`).
    pub template_claim: ResourceClaim,
    /// Allocation computed by Filter for the winning node.
    pub allocation: DraClaimAllocation,
    /// `DeviceClass` allocation configurations (`FromClass`).
    pub config: Vec<DeviceAllocationConfiguration>,
    /// Per-container extended resource request mappings to write to
    /// `pod.status.extendedResourceClaimStatus`.
    pub request_mappings: Vec<ContainerExtendedResourceRequest>,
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
/// | write timed out / response lost, pod bound anyway | adopted: a **settle-only** recovery owning none of the write's effects fences or observes the claim past the base version (no external claim write needed); whatever committed stays the bound pod's |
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
    /// `Some` when recovery must fence the live Pod's `resourceVersion` and
    /// confirm it is unbound before modifying or deleting a stale implicit
    /// extended-resource claim (preventing restart cleanup from stripping a
    /// late successful bind).
    pub pod_fence: Option<PodBindFence>,
    /// A **start-up fence** ([`DraControllerState::fence_startup_claims`]):
    /// the unsettled write is not this scheduler's but one a previous
    /// scheduler instance may have left in flight on the claim.
    pub startup: bool,
    /// A pass of this recovery took the Pod's DRA claim cleanup lease
    /// ([`DRA_CLAIM_CLEANUP_CONDITION`]) and it was not released yet (the
    /// pass ended before the recovery settled): the pass that settles it
    /// releases the lease even if it needed no destructive write itself.
    lease_held: bool,
}

/// Live Pod RV fence required before deleting a stale implicit
/// extended-resource claim (e.g. after scheduler restart), or before a
/// PostFilter deallocation ([`DraDeallocation`]) clears a claim on behalf of
/// an unbound pod: proves no predecessor or competing `pods/binding` landed
/// or can still commit late.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PodBindFence {
    /// Pod `metadata.namespace`.
    pub namespace: String,
    /// Pod `metadata.name`.
    pub name: String,
    /// Pod `metadata.uid`.
    pub uid: String,
    /// Pending `metadata.resourceVersion` observed when cleanup was queued.
    pub observed_rv: String,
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
        if live.status.allocation.is_none() {
            return false;
        }
        if !reserved_for_nobody_else(live, pod_uid) {
            return false;
        }
        match self.cause {
            // Finding 11 (P1): On a 409 Conflict for a NodeSelector mismatch,
            // do NOT retry the deallocation without re-running Filter — a
            // concurrent node-label update or pod change may have made the
            // allocation feasible again. Return to a fresh scheduling cycle.
            DraUnavailable::NodeSelector => false,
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
        self.pod_fence.is_some() || self.in_flight.is_some() || self.entry.owns_anything()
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
        let label_base = format!("rv-{}", f.base_rv);
        let label_alt = format!("rv-{}-1", f.base_rv);
        if let Some(v) = fence_label_of(claim) {
            if v == label_base || v == label_alt {
                self.entry.fence_label = Some(v.to_owned());
            }
        }
        if has_fence_finalizer(claim) {
            self.entry.fence_finalizer = true;
        }
    }

    /// Token of this recovery's DRA claim cleanup lease
    /// ([`DRA_CLAIM_CLEANUP_CONDITION`]): stable across its passes (a pass
    /// refreshes the lease an earlier pass — or the bind task's rollback of
    /// the same attempt — left behind instead of waiting for it to expire),
    /// distinct for every other claim / attempt.
    fn lease_token(&self) -> String {
        format!("{}/{}/{}", self.pod_uid, self.entry.uid, self.attempt)
    }

    /// The Pod turned out bound and keeps the claim: nothing the recovery
    /// owns on it is removed any more — except its own fence markers, which
    /// a further pass strips (no lease needed for that).
    fn adopt(&mut self, claim: Option<&ResourceClaim>) -> RecoveryStep {
        self.pod_fence = None;
        self.dealloc = None;
        self.entry.consumer_added = false;
        self.entry.added_finalizer = false;
        self.entry.our_allocation = None;
        self.entry.our_api_allocation = None;
        self.entry.delete_extended = false;
        self.entry.clear_pod_extended_status = false;
        let markers = self.entry.fence.is_some()
            || self.entry.fence_label.is_some()
            || self.entry.fence_finalizer;
        if markers && self.in_flight.is_none() && claim.is_some() {
            return RecoveryStep::RetryNow;
        }
        self.in_flight = None;
        self.entry.fence = None;
        self.entry.fence_label = None;
        self.entry.fence_finalizer = false;
        let last = claim.map(|c| Arc::new(c.clone()));
        self.entry.last.clone_from(&last);
        RecoveryStep::Done(last)
    }

    /// Value of the fence annotation for in-flight write `f` of this pod.
    fn fence_token(&self, f: &DraInFlightWrite) -> String {
        format!("{}/{}", self.consumer.uid, f.base_rv)
    }

    /// The claim is gone (deleted or replaced by another UID): nothing of
    /// the attempt can exist or land any more.
    fn gone(&mut self) -> RecoveryStep {
        self.pod_fence = None;
        self.in_flight = None;
        self.entry.consumer_added = false;
        self.entry.added_finalizer = false;
        self.entry.our_allocation = None;
        self.entry.our_api_allocation = None;
        self.entry.fence = None;
        self.entry.fence_label = None;
        self.entry.fence_finalizer = false;
        self.entry.delete_extended = false;
        self.entry.clear_pod_extended_status = false;
        RecoveryStep::Done(None)
    }

    /// `true` when `observed` (same UID) proves this recovery has nothing
    /// left: it only waits on an in-flight write, `observed` is past the
    /// version that write was issued against, and it shows none of the
    /// write's effects.
    fn proves_nothing_left(&self, observed: &ResourceClaim) -> bool {
        if self.pod_fence.is_some() {
            return false;
        }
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
    /// Value of the [`CLAIM_WRITE_FENCE_LABEL`] fallback this recovery put on
    /// the claim and has not removed yet.
    pub fence_label: Option<String>,
    /// `true` when the [`CLAIM_WRITE_FENCE_FINALIZER`] fallback was added and
    /// has not been removed yet.
    pub fence_finalizer: bool,
    /// `true` when this claim is a scheduler-created extended-resource claim
    /// that rollback / recovery must delete after removing its finalizer.
    pub delete_extended: bool,
    /// `true` when this entry tracks a newly created implicit extended-resource claim.
    pub is_extended: bool,
    /// `true` when `pod.status.extendedResourceClaimStatus` may still point to
    /// this implicit extended-resource claim and must be conditionally cleared
    /// (only while still pointing to `self.name` on the unbound pod) before
    /// finishing rollback/cleanup.
    pub clear_pod_extended_status: bool,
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
            || self.fence_label.is_some()
            || self.fence_finalizer
            || self.delete_extended
            || self.clear_pod_extended_status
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
    /// Latest live pod `metadata.resourceVersion` observed during PreBind
    /// readiness revalidation or returned by `extendedResourceClaimStatus`
    /// status patch — used as the `pods/binding` precondition so a superseded
    /// template claim or stale pod version can never bind.
    pub live_pod_rv: Option<String>,
    /// Generated implicit extended-resource `ResourceClaim` name written to
    /// `pod.status.extendedResourceClaimStatus` by this attempt.
    pub extended_status_claim: Option<String>,
    /// Node name observed on the live Pod (same UID) when another binder
    /// assigned the pod during PreBind: prevents rolling back the running
    /// pod's claim reservations.
    pub pod_bound_on: Option<String>,
    /// Names of the claims the bound Pod (observed with `pod_bound_on`)
    /// actually references. Adoption keeps only the attempt's writes on
    /// these; a claim the attempt wrote that the bound Pod does not
    /// reference (e.g. an implicit claim it allocated while another writer
    /// selected a different one) is released.
    pub bound_claim_refs: Option<Vec<String>>,
    /// `true` when live Pod reconciliation during PreBind failure could not
    /// reach the API server after claims were written (forces `Unknown`
    /// outcome so `establish_bind` reconciles instead of rolling back blindly).
    pub pod_reconcile_unknown: bool,
    /// The Pod as the pre-rollback fence ([`fence_observed_pod_unbound`])
    /// patched it: the failed attempt's own later status writes (failure
    /// report, nomination clear) build on this version instead of the
    /// pre-fence snapshot.
    pub fenced_pod: Option<Box<Pod>>,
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
        let len = self.entries.len();
        // BCE: `idx` is in bounds by construction (`position` or `len - 1` after `push`).
        #[allow(clippy::indexing_slicing)]
        &mut self.entries[idx.min(len - 1)]
    }
}

/// Planned DRA PreBind work attached to a [`crate::BindRequest`].
#[derive(Clone, Debug)]
pub struct DraPreBindPlan {
    /// Selected node.
    pub node_name: String,
    /// Namespace of the pod being bound (and of its claims).
    pub namespace: String,
    /// The pod's `spec.schedulerName`: reporting component of the Event
    /// PreBind emits about it (upstream: the profile's recorder).
    pub scheduler_name: String,
    /// Scheduling-input snapshot of the Pod at Reserve time: PreBind refuses
    /// to adopt a newer Pod `resourceVersion` if any scheduling-relevant input
    /// (labels, affinity, tolerations, nodeSelector, resources, etc.) changed.
    pub planned_pod: Arc<Pod>,
    /// `pod.status.extendedResourceClaimStatus` observed at Reserve time.
    pub planned_extended_status: Option<Box<PodExtendedResourceClaimStatus>>,
    /// Consumer reference for the pod being bound.
    pub consumer: DraConsumerRef,
    /// Claims to update before `pods/binding`.
    pub updates: Vec<DraClaimUpdate>,
    /// Resolved explicit `pod.spec.resourceClaims` slots Filter planned for
    /// (re-verified against live `pod.status.resourceClaimStatuses` in PreBind).
    pub planned_slots: Vec<PodDraClaimRef>,
    /// Optional implicit extended-resource claim to create and allocate in PreBind.
    pub extended: Option<DraExtendedPreBind>,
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

    /// Latest live pod `metadata.resourceVersion` established during PreBind
    /// (from binding-condition live pod revalidation or extended-resource pod
    /// status patching).
    #[must_use]
    pub fn live_pod_rv(&self) -> Option<String> {
        self.lock_log().live_pod_rv.clone()
    }

    /// Generated implicit extended-resource claim name patched onto
    /// `pod.status.extendedResourceClaimStatus` by this attempt.
    #[must_use]
    pub fn extended_status_claim(&self) -> Option<String> {
        self.lock_log().extended_status_claim.clone()
    }

    /// Node name observed on the live Pod if a competing bind landed during
    /// PreBind.
    #[must_use]
    pub fn pod_bound_on(&self) -> Option<String> {
        self.lock_log().pod_bound_on.clone()
    }

    /// `true` when PreBind failure could not establish whether the live Pod
    /// was bound after claims were already written.
    #[must_use]
    pub fn pod_reconcile_unknown(&self) -> bool {
        self.lock_log().pod_reconcile_unknown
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

    /// Volume-position hook is a no-op: `DynamicResources` runs in
    /// [`Self::filter_late`] AFTER `PodTopologySpread` and `InterPodAffinity`
    /// (upstream `pkg/scheduler/apis/config/v1/default_plugins.go:90`).
    fn filter(&mut self, _node: NodeId, _name: &str) -> ExtVerdict {
        ExtVerdict::PASS
    }

    fn filter_late(&mut self, node: NodeId, _name: &str) -> ExtVerdict {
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
    fn filter_late_without_pods(
        &mut self,
        node: NodeId,
        name: &str,
        _removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        self.filter_late(node, name)
    }

    fn is_dra_extended_resource(&self, name: &str) -> bool {
        self.state.core.is_dra_extended_resource(name)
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
    /// across the feasible nodes, then weighted by [`DRA_SCORE_WEIGHT`]
    /// (the value is this plugin's share of the node total).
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
    Box::pin(bind_pod_dra_at(client, ctx, plan, options, SystemTime::now)).await
}

/// [`bind_pod_dra`] reading the wall clock through `wall_clock`: the clock
/// `allocationTimestamp + bindingTimeout` is compared against while PreBind
/// waits for binding conditions (upstream `isClaimTimeout` uses
/// `time.Now()`). Timers (deadlines, the poll interval) run on the tokio
/// clock.
///
/// # Errors
///
/// As [`bind_pod_dra`].
pub async fn bind_pod_dra_at<C, W>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
    wall_clock: W,
) -> Result<(), String>
where
    C: RkClient,
    W: Fn() -> SystemTime + Send + Sync,
{
    let deadline = tokio::time::Instant::now()
        .checked_add(options.prebind_timeout)
        .unwrap_or_else(tokio::time::Instant::now);
    let work = async {
        for u in &plan.updates {
            Box::pin(write_claim(client, ctx, plan, u)).await?;
        }
        if let Some(ext) = plan.extended.as_ref() {
            Box::pin(write_extended_claim(client, ctx, plan, ext)).await?;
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
    Box::pin(wait_binding_conditions(
        client,
        ctx,
        plan,
        options,
        &wall_clock,
    ))
    .await
}

/// Creates the implicit extended-resource `ResourceClaim` in the API server,
/// updates its status with `allocation` + `reservedFor`, and patches
/// `pod.status.extendedResourceClaimStatus` (recording the patched pod RV in
/// `plan.log.live_pod_rv`).
async fn write_extended_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    ext: &DraExtendedPreBind,
) -> Result<(), String> {
    let created = client
        .create_typed(
            ctx,
            &ResourceClaimObject(ext.template_claim.clone()),
            &CreateOptions::default(),
        )
        .await
        .map_err(|e| {
            format!(
                "creating implicit extended-resource ResourceClaim in {}: {}",
                plan.namespace,
                e.message()
            )
        })?
        .0;
    let name = created.metadata.name.clone();
    record_written(plan, &created, |e| {
        e.added_finalizer = has_finalizer(&created);
        e.delete_extended = true;
        e.is_extended = true;
    });
    update_extended_claim_status(client, ctx, plan, ext, created).await?;
    patch_pod_extended_status(client, ctx, plan, &name, &ext.request_mappings).await
}

async fn update_extended_claim_status<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    ext: &DraExtendedPreBind,
    mut current: ResourceClaim,
) -> Result<(), String> {
    let ns = current.metadata.namespace.clone();
    let name = current.metadata.name.clone();
    let uid = current.metadata.uid.clone();
    let opts = UpdateOptions::default();
    for _ in 0..=CLAIM_WRITE_ATTEMPTS {
        if current.metadata.uid != uid {
            return Err(format!("ResourceClaim {ns}/{name} was replaced"));
        }
        if current.metadata.deletion_timestamp.is_some() {
            return Err(format!("ResourceClaim {ns}/{name} is being deleted"));
        }
        if controller_pod_uid(&current.metadata).map(String::as_str)
            != Some(plan.consumer.uid.as_str())
        {
            return Err(format!(
                "ResourceClaim {ns}/{name} is not controller-owned by pod {}/{}",
                plan.namespace, plan.consumer.name
            ));
        }
        let mut upd = current.clone();
        let alloc_api = allocation_to_api(&ext.allocation, &ext.config, SystemTime::now());
        upd.status.allocation = Some(Box::new(alloc_api.clone()));
        if !upd
            .status
            .reserved_for
            .iter()
            .any(|r| r.uid == plan.consumer.uid)
        {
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
                allocation: Some(ext.allocation.clone()),
                api_allocation: Some(alloc_api.clone()),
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
                    e.our_allocation = Some(ext.allocation.clone());
                    e.our_api_allocation =
                        o.0.status
                            .allocation
                            .as_deref()
                            .cloned()
                            .or(Some(alloc_api));
                    e.delete_extended = true;
                    e.is_extended = true;
                });
                return Ok(());
            }
            Err(e) if e.is_conflict() => {
                plan.lock_log().in_flight = None;
                current = get_claim(client, ctx, &ns, &name).await.map_err(|g| {
                    format!(
                        "refreshing extended ResourceClaim {ns}/{name}: {}",
                        g.message()
                    )
                })?;
            }
            Err(e) => {
                if write_definitely_rejected(&e) {
                    plan.lock_log().in_flight = None;
                }
                return Err(format!(
                    "updating extended ResourceClaim {ns}/{name} status: {}",
                    e.message()
                ));
            }
        }
    }
    Err(format!(
        "updating extended ResourceClaim {ns}/{name}: too many conflicts"
    ))
}

async fn patch_pod_extended_status<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    claim_name: &str,
    mappings: &[ContainerExtendedResourceRequest],
) -> Result<(), String> {
    {
        let mut log = plan.lock_log();
        log.extended_status_claim = Some(claim_name.to_owned());
        if let Some(e) = log
            .entries
            .iter_mut()
            .find(|e| e.is_extended && e.name == claim_name)
        {
            e.clear_pod_extended_status = true;
        }
    }
    let target = ObjectRef::namespaced(PodObject::gvr(), &plan.namespace, &plan.consumer.name);
    let patch_err = |e: &ClientError| {
        format!(
            "updating pod {}/{} extendedResourceClaimStatus: {}",
            plan.namespace,
            plan.consumer.name,
            e.message()
        )
    };
    for _ in 0..CLAIM_WRITE_ATTEMPTS {
        // The patch is conditional on the exact Pod version it was built on:
        // if it times out, cleanup advances that version
        // (`clear_pod_extended_status_step`), so the delayed patch can only
        // fail with `409 Conflict` — it never lands after cleanup deleted the
        // claim, nor over another writer's newer selection.
        let live = client
            .get_typed::<PodObject>(
                ctx,
                NamespaceScope::namespaced(&plan.namespace),
                &plan.consumer.name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| patch_err(&e))?
            .0;
        if live.metadata.uid != plan.consumer.uid {
            return Err(format!(
                "Pod {}/{} was replaced before binding",
                plan.namespace, plan.consumer.name
            ));
        }
        if !live.spec.node_name.is_empty() {
            record_bound_pod(plan, &live);
            return Err(format!(
                "Pod {}/{} is already bound to {} before binding",
                plan.namespace, plan.consumer.name, live.spec.node_name
            ));
        }
        // The patch replaces whatever selection the live Pod carries, so it
        // is only built on a version that still carries the selection this
        // attempt observed (Reserve time) — checked before every attempt,
        // including each `409` retry: a newer selection another writer made
        // meanwhile (another claim) is never overwritten.
        if live.status.extended_resource_claim_status != plan.planned_extended_status {
            return Err(format!(
                "Pod {}/{} extendedResourceClaimStatus changed concurrently before binding",
                plan.namespace, plan.consumer.name
            ));
        }
        let live_rv = live.metadata.resource_version.as_str();
        if live_rv.is_empty() {
            return Err(format!(
                "updating pod {}/{} extendedResourceClaimStatus: live Pod has no resourceVersion",
                plan.namespace, plan.consumer.name
            ));
        }
        let body =
            extended_resource_claim_status_patch(&plan.consumer.uid, live_rv, claim_name, mappings);
        match client
            .patch_subresource(
                ctx,
                &target,
                &Subresource::Status,
                PatchBody::strategic_merge_patch(body),
                &PatchOptions::default(),
            )
            .await
        {
            Ok(raw) => {
                if let Ok(patched) = PodObject::decode(&raw.body) {
                    verify_pod_slots(&patched.0, plan)?;
                    if !patched.0.metadata.resource_version.is_empty() {
                        plan.lock_log().live_pod_rv = Some(patched.0.metadata.resource_version);
                    }
                }
                return Ok(());
            }
            Err(e) if e.is_conflict() => {}
            Err(e) => return Err(patch_err(&e)),
        }
    }
    Err(format!(
        "updating pod {}/{} extendedResourceClaimStatus: too many conflicts",
        plan.namespace, plan.consumer.name
    ))
}

fn extended_resource_claim_status_patch(
    uid: &str,
    resource_version: &str,
    claim_name: &str,
    mappings: &[ContainerExtendedResourceRequest],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        192 + uid.len() + resource_version.len() + claim_name.len() + mappings.len() * 96,
    );
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(br#","resourceVersion":"#);
    write_json_string(resource_version, &mut out);
    out.extend_from_slice(br#"},"status":{"extendedResourceClaimStatus":{"resourceClaimName":"#);
    write_json_string(claim_name, &mut out);
    out.extend_from_slice(br#","requestMappings":["#);
    for (i, m) in mappings.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"containerName":"#);
        write_json_string(&m.container_name, &mut out);
        out.extend_from_slice(br#","resourceName":"#);
        write_json_string(&m.resource_name, &mut out);
        out.extend_from_slice(br#","requestName":"#);
        write_json_string(&m.request_name, &mut out);
        out.push(b'}');
    }
    out.extend_from_slice(br#"]}}}"#);
    out
}

/// `true` when `alloc` has a result with `bindingConditions`.
fn has_binding_conditions(alloc: &DraClaimAllocation) -> bool {
    alloc
        .results
        .iter()
        .any(|r| !r.binding_conditions.is_empty())
}

/// Second half of PreBind (upstream v1.37.3 `PreBind` after `bindClaim`:
/// `hasBindingConditions`, the `BindingConditionsPending` Event, then
/// `wait.PollUntilContextTimeout(5s, bindingTimeout, immediate)` over
/// `isPodReadyForBinding`).
///
/// Nothing is read when no claim of the pod has `bindingConditions`.
/// Otherwise the pod only binds on a pass ([`pod_ready_for_binding`]) that
/// found **every** planned claim — with or without binding conditions —
/// still the claim Filter chose and ready.
///
/// **One deadline** (`binding_timeout`, started here) bounds the whole
/// wait, the Event and every read included: a pass that is still running
/// at the deadline is abandoned and the attempt fails with upstream's
/// `device binding timeout: context deadline exceeded` — a slow read can
/// neither extend the wait nor turn into a late success.
async fn wait_binding_conditions<C, W>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
    wall_clock: &W,
) -> Result<(), String>
where
    C: RkClient,
    W: Fn() -> SystemTime + Send + Sync,
{
    let must_wait = plan.updates.iter().any(|u| {
        u.set_allocation
            .as_ref()
            .or(u.expected_allocation.as_ref())
            .is_some_and(has_binding_conditions)
    }) || plan
        .extended
        .as_ref()
        .is_some_and(|e| has_binding_conditions(&e.allocation));
    if !must_wait {
        return Ok(());
    }
    let deadline = tokio::time::Instant::now()
        .checked_add(options.binding_timeout)
        .unwrap_or_else(tokio::time::Instant::now);
    let poll = async {
        Box::pin(binding_conditions_pending_event(client, ctx, plan, options)).await;
        loop {
            if Box::pin(pod_ready_for_binding(
                client, ctx, plan, options, wall_clock,
            ))
            .await?
            {
                return Ok::<(), String>(());
            }
            tokio::time::sleep(options.binding_poll_interval).await;
        }
    };
    match tokio::time::timeout_at(deadline, poll).await {
        Ok(res) => res,
        Err(_) => Err(format!(
            "{ERR_DEVICE_BINDING_TIMEOUT}: context deadline exceeded"
        )),
    }
}

/// Best-effort upstream Event `BindingConditionsPending` (type `Normal`,
/// action `Scheduling`) about the pod, reported by the pod's scheduler.
async fn binding_conditions_pending_event<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
) {
    let mut pod = Pod::default();
    pod.metadata.namespace.clone_from(&plan.namespace);
    pod.metadata.name.clone_from(&plan.consumer.name);
    pod.metadata.uid.clone_from(&plan.consumer.uid);
    let event = pod_event(
        &pod,
        &plan.scheduler_name,
        EventType::Normal,
        REASON_BINDING_CONDITIONS_PENDING,
        "Scheduling",
        &format!(
            "waiting for binding conditions for device on node {}",
            plan.node_name
        ),
        crate::scheduler::event_suffix(),
    );
    let opts = CreateOptions::default();
    let create = client.create_typed(ctx, &event, &opts);
    drop(tokio::time::timeout(options.claim_request_timeout, create).await);
}

/// One pass of the binding-condition wait (upstream `isPodReadyForBinding`):
/// reads **every** claim of the plan live and returns `Ok(true)` only when
/// all of them may be bound on, `Ok(false)` while a device still has to
/// report.
///
/// For each claim, in plan order:
///
/// * the read itself must succeed within `claim_request_timeout` — a
///   failed, stalled or `404` read fails the attempt (it is never "still
///   pending": nothing is known about the claim);
/// * it must still be the claim Filter chose: same UID, exactly the
///   allocation this attempt wrote or matched
///   ([`allocation_results_equal`]) and this pod in `reservedFor`. A claim
///   without binding conditions that was deallocated, reallocated or
///   unreserved while another claim was waiting therefore fails the attempt
///   instead of being bound on;
/// * [`claim_binding_state`] at `wall_clock()`: a `True` failure condition
///   fails the attempt with the driver's `reason` and `message`, a claim
///   not ready `binding_timeout` after its `allocationTimestamp` fails it
///   with `device binding timeout: claim=<name>`.
async fn pod_ready_for_binding<C, W>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    options: DraOptions,
    wall_clock: &W,
) -> Result<bool, String>
where
    C: RkClient,
    W: Fn() -> SystemTime + Send + Sync,
{
    // Finding 3 (P0): Re-read the live Pod and re-resolve its resourceClaims
    // slots (including `status.resourceClaimStatuses`) on every readiness pass
    // so a template claim switched A -> C while another claim waits can NEVER
    // bind against A. Bind will then target this live pod `resourceVersion`.
    let _initial_rv =
        verify_live_pod_for_binding(client, ctx, plan, options.claim_request_timeout).await?;

    let mut ready = true;
    for u in &plan.updates {
        let expected = if u.set_allocation.is_some() {
            plan.lock_log()
                .entries
                .iter()
                .find(|e| e.uid == u.claim.metadata.uid)
                .and_then(|e| e.our_api_allocation.clone())
        } else {
            u.expected_api_allocation.clone()
        };
        let is_ready = verify_claim_binding_ready(
            client,
            ctx,
            &u.claim.metadata.namespace,
            &u.claim.metadata.name,
            &u.claim.metadata.uid,
            &plan.consumer.uid,
            u.from_template,
            expected.as_ref(),
            options,
            wall_clock,
        )
        .await?;
        ready &= is_ready;
    }
    if plan.extended.is_some() {
        if plan.extended_status_claim().is_none() {
            return Err(
                "implicit extended-resource status was not recorded on pod before binding"
                    .to_owned(),
            );
        }
        let ext_entry = plan
            .lock_log()
            .entries
            .iter()
            .find(|e| e.is_extended)
            .cloned();
        let Some(entry) = ext_entry else {
            return Err(
                "implicit extended-resource ResourceClaim missing from write log".to_owned(),
            );
        };
        let is_ready = verify_claim_binding_ready(
            client,
            ctx,
            &entry.namespace,
            &entry.name,
            &entry.uid,
            &plan.consumer.uid,
            true,
            entry.our_api_allocation.as_ref(),
            options,
            wall_clock,
        )
        .await?;
        ready &= is_ready;
    }
    if ready {
        // Re-verify the live Pod after all claims reported ready so a template
        // slot switch that occurred during the claim reads is rejected right in
        // PreBind and `pods/binding` targets this freshly verified RV.
        let live_pod_rv =
            verify_live_pod_for_binding(client, ctx, plan, options.claim_request_timeout).await?;
        if !live_pod_rv.is_empty() {
            plan.lock_log().live_pod_rv = Some(live_pod_rv);
        }
    }
    Ok(ready)
}

#[allow(clippy::too_many_arguments)]
async fn verify_claim_binding_ready<C, W>(
    client: &C,
    ctx: &RequestContext,
    ns: &str,
    name: &str,
    expected_uid: &str,
    consumer_uid: &str,
    require_owner: bool,
    expected_alloc: Option<&AllocationResult>,
    options: DraOptions,
    wall_clock: &W,
) -> Result<bool, String>
where
    C: RkClient,
    W: Fn() -> SystemTime + Send + Sync,
{
    let read = get_claim(client, ctx, ns, name);
    let claim = match tokio::time::timeout(options.claim_request_timeout, read).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) if e.is_not_found() => {
            return Err(format!(
                "ResourceClaim {ns}/{name} was deleted while waiting for binding conditions"
            ));
        }
        Ok(Err(e)) => {
            return Err(format!(
                "reading ResourceClaim {ns}/{name} while waiting for binding conditions: {}",
                e.message()
            ));
        }
        Err(_) => {
            return Err(format!(
                "reading ResourceClaim {ns}/{name} while waiting for binding conditions: \
                 request timed out"
            ));
        }
    };
    let same_allocation = match (claim.status.allocation.as_deref(), expected_alloc) {
        (Some(cur), Some(exp)) => allocation_results_equal(cur, exp),
        _ => false,
    };
    let reserved = claim
        .status
        .reserved_for
        .iter()
        .any(|r| r.uid == consumer_uid);
    let owned_ok = !require_owner
        || controller_pod_uid(&claim.metadata).map(String::as_str) == Some(consumer_uid);
    if claim.metadata.uid != expected_uid
        || claim.metadata.deletion_timestamp.is_some()
        || !owned_ok
        || !same_allocation
        || !reserved
    {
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
                Some(options.binding_clock(wall_clock())),
            )
        });
    match state {
        DraBindingState::Ready => Ok(true),
        DraBindingState::Pending => Ok(false),
        DraBindingState::Failed => {
            let (reason, message) = binding_failure(&claim).unwrap_or_default();
            Err(format!(
                "{ERR_DEVICE_BINDING_FAILED}: claim={name}, reason={reason}, \
                 message={message:?}"
            ))
        }
        DraBindingState::TimedOut => Err(format!("{ERR_DEVICE_BINDING_TIMEOUT}: claim={name}")),
    }
}

/// `reason` and `message` of the `True` binding-failure condition that
/// makes `claim` [`DraBindingState::Failed`] (the first one in upstream
/// `isClaimReadyForBinding` order: allocation results, then their
/// `bindingFailureConditions`).
fn binding_failure(claim: &ResourceClaim) -> Option<(&str, &str)> {
    let alloc = claim.status.allocation.as_deref()?;
    for res in &alloc.devices.results {
        if res.binding_conditions.is_empty() {
            continue;
        }
        let status = claim
            .status
            .devices
            .iter()
            .find(|s| s.driver == res.driver && s.pool == res.pool && s.device == res.device)?;
        let conditions = status.conditions.as_deref().unwrap_or(&[]);
        for failure in &res.binding_failure_conditions {
            if let Some(c) = conditions
                .iter()
                .find(|c| &c.type_ == failure && c.status == "True")
            {
                return Some((c.reason.as_str(), c.message.as_str()));
            }
        }
        if !res.binding_conditions.iter().all(|want| {
            conditions
                .iter()
                .any(|c| &c.type_ == want && c.status == "True")
        }) {
            return None;
        }
    }
    None
}

/// Upstream `bindingCycle` under `NominatedNodeNameForExpectation` (on by
/// default in v1.37.3): before a PreBind that has API work to do — here: the
/// pod has ResourceClaims — the scheduler publishes the node it is about to
/// bind the pod to as `status.nominatedNodeName`, so that other components
/// see the expected node while PreBind (e.g. a binding-condition wait)
/// runs.
///
/// Best effort like upstream (errors are ignored), with a UID precondition
/// only. Returns the pod as patched — `None` when nothing was written
/// (already nominated there, or the patch failed).
pub(crate) async fn nominate_expected_node<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pod: &Pod,
    node: &str,
    limit: Duration,
) -> Option<Pod> {
    if pod.status.nominated_node_name == node {
        return None;
    }
    let mut body = Vec::with_capacity(96 + pod.metadata.uid.len() + node.len());
    body.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(&pod.metadata.uid, &mut body);
    body.extend_from_slice(br#"},"status":{"nominatedNodeName":"#);
    write_json_string(node, &mut body);
    body.extend_from_slice(b"}}");
    patch_pod_status_once(client, ctx, pod, body, limit).await
}

/// Ends an expected-node nomination ([`nominate_expected_node`] returned
/// `nominated`) after the bind attempt failed, like upstream
/// `handleBindingCycleError` (`clearNominatedNode`): **one** `pods/status`
/// patch conditional on the nominated object's `resourceVersion` clears
/// `status.nominatedNodeName` and — with `Some(message)` — records
/// `PodScheduled=False/SchedulerError` with that message. Returns the pod as
/// patched.
///
/// When the pod changed meanwhile (or the patch failed) the nomination is
/// still cleared (UID precondition only) and `None` is returned: the
/// condition is then the regular failure report's to write.
pub(crate) async fn end_expected_node<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    nominated: &Pod,
    message: Option<&str>,
    limit: Duration,
) -> Option<Pod> {
    let meta = &nominated.metadata;
    let expected_node = nominated.status.nominated_node_name.as_str();
    let body = match message {
        Some(m) => pod_status_patch_with_nomination(
            &meta.uid,
            &meta.resource_version,
            meta.generation,
            REASON_SCHEDULER_ERROR,
            m,
            Some(""),
            SystemTime::now(),
        ),
        None => clear_nominated_node_patch(&meta.uid, &meta.resource_version),
    };
    if let Some(p) = patch_pod_status_once(client, ctx, nominated, body, limit).await {
        return Some(p);
    }
    // Finding 10 (P1): Never clear `nominatedNodeName` with a UID-only patch
    // after a version conflict — another writer may have moved the nomination
    // from A to B. Re-read the pod and clear with its current `resourceVersion`
    // ONLY while this attempt still owns `expected_node`.
    if expected_node.is_empty() {
        return None;
    }
    let deadline = tokio::time::Instant::now()
        .checked_add(limit)
        .unwrap_or_else(tokio::time::Instant::now);
    let get_opts = GetOptions::default();
    for _ in 0..3 {
        let get = client.get_typed::<PodObject>(
            ctx,
            NamespaceScope::namespaced(&meta.namespace),
            &meta.name,
            &get_opts,
        );
        let Ok(Ok(live)) = tokio::time::timeout_at(deadline, get).await else {
            return None;
        };
        let live = live.0;
        if live.metadata.uid != meta.uid
            || !live.spec.node_name.is_empty()
            || live.status.nominated_node_name != expected_node
            || live.metadata.resource_version.is_empty()
        {
            return None;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let clear = clear_nominated_node_patch(&meta.uid, &live.metadata.resource_version);
        if patch_pod_status_once(client, ctx, &live, clear, remaining)
            .await
            .is_some()
        {
            return None;
        }
    }
    None
}

/// One strategic-merge patch of `pod`'s `status`, bounded by `limit`;
/// `None` on any error.
async fn patch_pod_status_once<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pod: &Pod,
    body: Vec<u8>,
    limit: Duration,
) -> Option<Pod> {
    let target = ObjectRef::namespaced(
        PodObject::gvr(),
        &pod.metadata.namespace,
        &pod.metadata.name,
    );
    let opts = PatchOptions::default();
    let patch = client.patch_subresource(
        ctx,
        &target,
        &Subresource::Status,
        PatchBody::strategic_merge_patch(body),
        &opts,
    );
    let raw = tokio::time::timeout(limit, patch).await.ok()?.ok()?;
    PodObject::decode(&raw.body).ok().map(|o| o.0)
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

fn fence_label_of(c: &ResourceClaim) -> Option<&str> {
    c.metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(CLAIM_WRITE_FENCE_LABEL))
        .map(String::as_str)
}

fn has_fence_finalizer(c: &ResourceClaim) -> bool {
    c.metadata
        .finalizers
        .iter()
        .any(|f| f == CLAIM_WRITE_FENCE_FINALIZER)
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

/// The in-flight write `f` of an **adopted** attempt as a settle-only
/// recovery tracks it: same claim and base version (so the probe fences
/// exactly the version the write was built on), but none of the write's
/// effects — an allocation, a `reservedFor` entry or a finalizer it may have
/// committed belongs to the bound, running pod and is never classified as
/// the recovery's to roll back.
fn adopted_settle_probe(f: &DraInFlightWrite) -> DraInFlightWrite {
    DraInFlightWrite {
        namespace: f.namespace.clone(),
        name: f.name.clone(),
        uid: f.uid.clone(),
        allocation: None,
        api_allocation: None,
        base_rv: f.base_rv,
        updates_status: false,
        adds_finalizer: false,
    }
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
        if u.from_template
            && controller_pod_uid(&current.metadata).map(String::as_str)
                != Some(plan.consumer.uid.as_str())
        {
            return Err(format!(
                "ResourceClaim {ns}/{name} is not controller-owned by pod {}/{}",
                plan.namespace, plan.consumer.name
            ));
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
/// The whole multi-claim rollback runs under **one** Pod cleanup lease
/// ([`DRA_CLAIM_CLEANUP_CONDITION`]): taken (lazily) before the first
/// destructive claim write, carried — and renewed when it runs short — from
/// claim to claim, and released only once **every** claim of the rollback
/// settled. No `pods/binding` (with or without a `resourceVersion`) can
/// commit between one claim settling and the next one's cleanup, so the Pod
/// can never get bound holding only part of its claims. A rollback that
/// leaves **any** claim unsettled — a write unanswered (possibly still in
/// flight), or a claim that failed before the lease was even taken (its
/// deferred recovery still owes the Pod a rollback) — never releases the
/// lease: it expires.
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
    let token = rollback_lease_token(plan);
    // The rollback's single Pod cleanup lease, carried across all claims.
    let mut held: Option<CleanupLease> = None;
    // Some claim of the batch did not settle — whether it failed under the
    // lease (a destructive write may still be in flight) or **before** the
    // batch took it (e.g. its first read timed out): either way its deferred
    // recovery still owes the Pod a rollback, so a lease a later claim took
    // is never released by the batch but left to expire. Releasing it would
    // let a competing `pods/binding` commit before that claim is settled.
    let mut any_unsettled = false;
    for mut rec in plan_recoveries(plan, &log, &plan.consumer.uid, 0) {
        if !rec.owns_anything() {
            continue;
        }
        let mut settled = false;
        for _ in 0..CLAIM_WRITE_ATTEMPTS {
            let mut pass = PassLease {
                token: Some(token.clone()),
                held: held.take(),
                ..PassLease::default()
            };
            let step = Box::pin(recover_pass(client, ctx, &mut rec, &mut pass, limit)).await;
            // Never released per claim: the next claim's cleanup reuses (or
            // renews) it, the batch releases it once everything settled.
            held = pass.held.take();
            rec.lease_held = false;
            // Cancellation between a request and this store loses nothing:
            // the log then still says "in flight" / "owned" and the next
            // pass re-derives the truth from the server.
            store_recovery(plan, &rec);
            note_rollback_pod(plan, pass.last_pod);
            match step {
                RecoveryStep::Done(_) => {
                    settled = true;
                    break;
                }
                RecoveryStep::RetryNow => {}
                RecoveryStep::RetryLater => break,
            }
        }
        any_unsettled |= !settled;
    }
    if let Some(lease) = held.filter(|_| !any_unsettled) {
        let released = release_cleanup_lease(client, ctx, &lease, limit).await;
        note_rollback_pod(plan, released);
    }
}

/// The cleanup lease token of `plan`'s rollback batch
/// ([`rollback_dra_claims`]): one per Pod and attempt (planned version),
/// shared by all claims of the rollback.
fn rollback_lease_token(plan: &DraPreBindPlan) -> String {
    format!(
        "{}/rollback/{}",
        plan.consumer.uid, plan.planned_pod.metadata.resource_version
    )
}

/// The cleanup lease writes of a rollback advanced the Pod past the
/// pre-rollback fence: the attempt's failure report builds on the newest
/// (still unbound, same UID) version.
fn note_rollback_pod(plan: &DraPreBindPlan, pod: Option<Box<Pod>>) {
    if let Some(p) = pod {
        if p.metadata.uid == plan.consumer.uid && p.spec.node_name.is_empty() {
            plan.lock_log().fenced_pod = Some(p);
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
        pod_fence: None,
        startup: false,
        lease_held: false,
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

enum PodFenceResult {
    /// The live Pod (same UID) is already assigned to a node (carried as
    /// observed): adopt/preserve the claim untouched.
    Bound(Box<Pod>),
    /// The live Pod is gone, replaced, or its `resourceVersion` strictly
    /// advanced while unbound: no predecessor `pods/binding` can commit.
    UnboundFenced {
        cleared_extended: bool,
        /// The Pod as this fence patched it (`None` when no patch was
        /// needed: gone, replaced or terminal).
        patched: Option<Box<Pod>>,
    },
}

fn pod_stale_extended_fence_patch(
    uid: &str,
    resource_version: &str,
    message: &str,
    clear_extended_status: bool,
    lease_token: Option<&str>,
    now: SystemTime,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + uid.len() + resource_version.len() + message.len());
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(br#","resourceVersion":"#);
    write_json_string(resource_version, &mut out);
    out.extend_from_slice(br#"},"status":{"#);
    if clear_extended_status {
        out.extend_from_slice(br#""extendedResourceClaimStatus":null,"#);
    }
    out.extend_from_slice(br#""conditions":[{"type":"PodScheduled","status":"False","reason":"#);
    write_json_string(REASON_SCHEDULER_ERROR, &mut out);
    out.extend_from_slice(br#","message":"#);
    write_json_string(message, &mut out);
    out.extend_from_slice(br#","lastProbeTime":null,"lastTransitionTime":""#);
    Time::from_system_time(now).write_rfc3339(&mut out);
    out.extend_from_slice(br#""}"#);
    if let Some(token) = lease_token {
        out.push(b',');
        write_cleanup_lease_condition(&mut out, "True", LEASE_REASON_HELD, token, now);
    }
    out.extend_from_slice(br#"]}}"#);
    out
}

fn clear_pod_extended_claim_status_patch(uid: &str, resource_version: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(112 + uid.len() + resource_version.len());
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(br#","resourceVersion":"#);
    write_json_string(resource_version, &mut out);
    out.extend_from_slice(br#"},"status":{"extendedResourceClaimStatus":null}}"#);
    out
}

// ============================================================================
// DRA claim cleanup lease (honoured by `pods/binding`)
// ============================================================================

/// Pod condition type of the **DRA claim cleanup lease** (mirrors
/// `rk_apiserver::subresource::DRA_CLAIM_CLEANUP_CONDITION`).
///
/// A Pod-`resourceVersion` fence alone only invalidates bindings built on
/// the fenced version: a binder that reads the fenced Pod (or sends a
/// `Binding` without any `resourceVersion`) can still commit between the
/// fence and a destructive claim write (`reservedFor` / allocation removal,
/// implicit-claim deletion), leaving the running Pod without its devices.
/// Every such write of a claim recovery is therefore issued under this
/// lease: taken by the fence patch itself (`(uid, resourceVersion)`
/// conditional), refused by `pods/binding` on the server while active, and
/// released once the recovery's writes are settled (an abandoned or
/// ambiguous one simply expires).
pub const DRA_CLAIM_CLEANUP_CONDITION: &str = "resource.rk.io/ClaimCleanup";

/// Server-side lifetime of a [`DRA_CLAIM_CLEANUP_CONDITION`] lease after its
/// `lastTransitionTime` (mirrors
/// `rk_apiserver::subresource::DRA_CLAIM_CLEANUP_LEASE_SECS`).
pub const DRA_CLAIM_CLEANUP_LEASE: Duration = Duration::from_secs(120);

/// A destructive write under a lease is only **issued** while at least this
/// much of the lease (plus the request bound) remains: covers clock skew to
/// the API server and the server-side processing time of a request the
/// client already gave up on.
const LEASE_SAFETY_MARGIN: Duration = Duration::from_secs(45);

/// `reason` of a held lease.
const LEASE_REASON_HELD: &str = "ClaimCleanup";
/// `reason` of a released lease.
const LEASE_REASON_RELEASED: &str = "ClaimCleanupDone";

fn write_cleanup_lease_condition(
    out: &mut Vec<u8>,
    status: &str,
    reason: &str,
    token: &str,
    now: SystemTime,
) {
    out.extend_from_slice(br#"{"type":"#);
    write_json_string(DRA_CLAIM_CLEANUP_CONDITION, out);
    out.extend_from_slice(br#","status":"#);
    write_json_string(status, out);
    out.extend_from_slice(br#","reason":"#);
    write_json_string(reason, out);
    out.extend_from_slice(br#","message":"#);
    write_json_string(token, out);
    out.extend_from_slice(br#","lastProbeTime":null,"lastTransitionTime":""#);
    Time::from_system_time(now).write_rfc3339(out);
    out.extend_from_slice(br#""}"#);
}

fn cleanup_lease_release_patch(
    uid: &str,
    resource_version: &str,
    token: &str,
    now: SystemTime,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(320 + uid.len() + resource_version.len() + token.len());
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(br#","resourceVersion":"#);
    write_json_string(resource_version, &mut out);
    out.extend_from_slice(br#"},"status":{"conditions":["#);
    write_cleanup_lease_condition(&mut out, "False", LEASE_REASON_RELEASED, token, now);
    out.extend_from_slice(br#"]}}"#);
    out
}

/// The `True` lease condition of `pod`, if any.
fn cleanup_lease_of(pod: &Pod) -> Option<&rk_api_core::core_v1::PodCondition> {
    pod.status
        .conditions
        .iter()
        .find(|c| c.type_ == DRA_CLAIM_CLEANUP_CONDITION && c.status == "True")
}

/// `true` when `pod` holds an unexpired lease under a token other than
/// `token` (another cleanup is between its fence and its writes).
fn foreign_cleanup_lease_active(pod: &Pod, token: &str, now: SystemTime) -> bool {
    cleanup_lease_of(pod).is_some_and(|c| {
        let lease_secs = i64::try_from(DRA_CLAIM_CLEANUP_LEASE.as_secs()).unwrap_or(i64::MAX);
        c.message != token
            && !c.last_transition_time.is_zero()
            && Time::from_system_time(now).unix_seconds()
                < c.last_transition_time
                    .unix_seconds()
                    .saturating_add(lease_secs)
    })
}

/// A DRA claim cleanup lease this scheduler holds on a Pod.
#[derive(Clone, Debug)]
struct CleanupLease {
    namespace: String,
    name: String,
    uid: String,
    // PERF-ALLOW(secret-derive-debug): formatted as `{pod_uid}/{entry_uid}/{attempt}`, not credential material.
    token: String,
    /// Local (monotonic) expiry: taken **before** the acquiring patch was
    /// sent, so it never outlives the server-side lease.
    expires: tokio::time::Instant,
}

impl CleanupLease {
    /// `true` while a request bounded by `limit` issued now still completes
    /// well within the lease.
    fn usable(&self, limit: Duration) -> bool {
        tokio::time::Instant::now()
            .checked_add(limit)
            .and_then(|t| t.checked_add(LEASE_SAFETY_MARGIN))
            .is_some_and(|t| t <= self.expires)
    }
}

/// Result of [`acquire_cleanup_lease`].
enum LeaseAcquire {
    /// Held; carries the Pod as the lease patch left it.
    Held(CleanupLease, Box<Pod>),
    /// The Pod is gone, replaced, terminating or terminal: `pods/binding`
    /// can never assign it, no lease is needed.
    NotNeeded,
    /// The same Pod UID is already bound (carried as observed).
    Bound(Box<Pod>),
}

/// Takes (or refreshes) the cleanup lease of `target` under `token`: reads
/// the live Pod and — while it is the same, unbound, pending Pod and no
/// other cleanup holds an active lease — sets the lease condition with a
/// `(uid, resourceVersion)`-conditional non-noop `pods/status` patch (which
/// also fences the observed version). Once it commits, `pods/binding`
/// refuses the Pod until the lease is released or expires; a binding that
/// committed first makes the patch `409` and the re-read shows it bound.
async fn acquire_cleanup_lease<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    target: &PodBindFence,
    token: &str,
    purpose: &str,
    limit: Duration,
) -> Result<LeaseAcquire, RecoveryStep> {
    let get_opts = GetOptions::default();
    let get = client.get_typed::<PodObject>(
        ctx,
        NamespaceScope::namespaced(&target.namespace),
        &target.name,
        &get_opts,
    );
    let live = match bounded(limit, get).await {
        Some(Ok(p)) => p.0,
        Some(Err(e)) if e.is_not_found() => return Ok(LeaseAcquire::NotNeeded),
        Some(Err(_)) | None => return Err(RecoveryStep::RetryLater),
    };
    if live.metadata.uid != target.uid {
        return Ok(LeaseAcquire::NotNeeded);
    }
    if !live.spec.node_name.is_empty() {
        return Ok(LeaseAcquire::Bound(Box::new(live)));
    }
    if live.metadata.deletion_timestamp.is_some()
        || matches!(live.status.phase.as_str(), "Succeeded" | "Failed")
    {
        return Ok(LeaseAcquire::NotNeeded);
    }
    if foreign_cleanup_lease_active(&live, token, SystemTime::now()) {
        return Err(RecoveryStep::RetryLater);
    }
    let started = tokio::time::Instant::now();
    let Some(expires) = started.checked_add(DRA_CLAIM_CLEANUP_LEASE) else {
        return Err(RecoveryStep::RetryLater);
    };
    match fence_live_pod_rv(client, ctx, &live, purpose, false, Some(token), limit).await? {
        PodFenceResult::UnboundFenced {
            patched: Some(p), ..
        } => Ok(LeaseAcquire::Held(
            CleanupLease {
                namespace: target.namespace.clone(),
                name: target.name.clone(),
                uid: target.uid.clone(),
                token: token.to_owned(),
                expires,
            },
            p,
        )),
        PodFenceResult::UnboundFenced { patched: None, .. } => Ok(LeaseAcquire::NotNeeded),
        PodFenceResult::Bound(p) => Ok(LeaseAcquire::Bound(p)),
    }
}

/// Releases `lease` (best effort): sets the condition back to `False`,
/// conditional on the Pod version that still shows **this** lease. Returns
/// the Pod as released. Never called while a destructive write of the lease
/// may still be in flight — such a lease is left to expire.
async fn release_cleanup_lease<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    lease: &CleanupLease,
    limit: Duration,
) -> Option<Box<Pod>> {
    let target = ObjectRef::namespaced(PodObject::gvr(), &lease.namespace, &lease.name);
    for _ in 0..CLAIM_WRITE_ATTEMPTS {
        let get_opts = GetOptions::default();
        let get = client.get_typed::<PodObject>(
            ctx,
            NamespaceScope::namespaced(&lease.namespace),
            &lease.name,
            &get_opts,
        );
        let live = match bounded(limit, get).await {
            Some(Ok(p)) => p.0,
            Some(Err(_)) | None => return None,
        };
        if live.metadata.uid != lease.uid
            || cleanup_lease_of(&live).is_none_or(|c| c.message != lease.token)
        {
            return None;
        }
        let body = cleanup_lease_release_patch(
            &lease.uid,
            &live.metadata.resource_version,
            &lease.token,
            SystemTime::now(),
        );
        let patch_opts = PatchOptions::default();
        let patch = client.patch_subresource(
            ctx,
            &target,
            &Subresource::Status,
            PatchBody::strategic_merge_patch(body),
            &patch_opts,
        );
        match bounded(limit, patch).await {
            Some(Ok(raw)) => return PodObject::decode(&raw.body).ok().map(|p| Box::new(p.0)),
            Some(Err(e)) if e.is_conflict() => {}
            Some(Err(_)) | None => return None,
        }
    }
    None
}

/// The cleanup lease of one recovery pass ([`recover_step`]): taken lazily
/// right before the pass's first destructive claim write, kept for the
/// rest of the pass. A rollback batch ([`rollback_dra_claims`]) hands the
/// lease an earlier claim's pass took to the next claim's pass (`held` set
/// up front, shared `token`).
#[derive(Default)]
struct PassLease {
    /// The lease question is settled for this pass (held, or not needed).
    settled: bool,
    /// Token to take the lease under instead of the recovery's own
    /// ([`DraClaimRecovery::lease_token`]): a rollback batch's shared one.
    token: Option<String>,
    held: Option<CleanupLease>,
    /// The latest Pod version a lease write of this pass produced.
    last_pod: Option<Box<Pod>>,
}

/// The pending Pod whose binding a destructive write of `rec` races: its
/// Pod consumer (never a start-up fence's synthetic owner).
fn lease_target(rec: &DraClaimRecovery) -> Option<PodBindFence> {
    let c = &rec.consumer;
    (c.api_group.is_empty()
        && c.resource == "pods"
        && !c.name.is_empty()
        && !rec.pod_uid.is_empty()
        && rec.pod_uid != STARTUP_FENCE_OWNER
        && !rec.startup)
        .then(|| PodBindFence {
            namespace: rec.entry.namespace.clone(),
            name: c.name.clone(),
            uid: rec.pod_uid.clone(),
            observed_rv: String::new(),
        })
}

/// Makes sure the pass holds the cleanup lease of `rec`'s Pod before a
/// destructive write of `claim` (`None`: a PostFilter deallocation, which
/// writes the judged version). A Pod found **bound** keeps every claim it
/// references (and, for a deallocation, the judged claim) untouched: the
/// recovery adopts it ([`DraClaimRecovery::adopt`]). A claim the bound Pod
/// does not reference — e.g. one a losing attempt allocated while another
/// writer selected a different claim — is not the running Pod's and is
/// still cleaned up (no lease needed: no binding can make the bound Pod use
/// it).
async fn ensure_lease<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    pass: &mut PassLease,
    claim: Option<&ResourceClaim>,
    limit: Duration,
) -> Result<(), RecoveryStep> {
    if !pass.settled {
        // A lease carried over from an earlier claim of the same rollback
        // batch that is still well within its term: `pods/binding` has been
        // refused since it was taken, nothing to re-check. One running
        // short is renewed under the same token below.
        let carried = pass.held.as_ref().is_some_and(|l| l.usable(limit));
        if !carried {
            if let Some(target) = lease_target(rec) {
                let purpose = format!(
                    "cleaning up dynamic resource claim {}/{}",
                    rec.entry.namespace, rec.entry.name
                );
                let token = pass.token.clone().unwrap_or_else(|| rec.lease_token());
                match acquire_cleanup_lease(client, ctx, &target, &token, &purpose, limit).await? {
                    LeaseAcquire::Held(lease, pod) => {
                        rec.lease_held = true;
                        pass.held = Some(lease);
                        pass.last_pod = Some(pod);
                    }
                    LeaseAcquire::NotNeeded => pass.held = None,
                    LeaseAcquire::Bound(pod) => {
                        pass.held = None;
                        if rec.dealloc.is_some() || pod_references_claim(&pod, &rec.entry.name) {
                            return Err(rec.adopt(claim));
                        }
                    }
                }
            }
        }
        pass.settled = true;
    }
    match &pass.held {
        Some(lease) if !lease.usable(limit) => Err(RecoveryStep::RetryLater),
        _ => Ok(()),
    }
}

/// `true` when `pod` references the claim named `name`: a direct
/// `spec.resourceClaims[].resourceClaimName`, a template slot resolved in
/// `status.resourceClaimStatuses`, or `status.extendedResourceClaimStatus`.
#[must_use]
pub fn pod_references_claim(pod: &Pod, name: &str) -> bool {
    !name.is_empty() && pod_claim_names(pod).iter().any(|n| n == name)
}

/// Every claim name `pod` references (see [`pod_references_claim`]).
pub(crate) fn pod_claim_names(pod: &Pod) -> Vec<String> {
    let mut out: Vec<String> = pod
        .spec
        .resource_claims
        .iter()
        .filter_map(|c| c.resource_claim_name.clone())
        .chain(
            pod.status
                .resource_claim_statuses
                .iter()
                .filter_map(|s| s.resource_claim_name.clone()),
        )
        .chain(
            pod.status
                .extended_resource_claim_status
                .as_deref()
                .map(|e| e.resource_claim_name.clone()),
        )
        .filter(|n| !n.is_empty())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Records that the attempt's Pod was observed **bound** (`pod`): the node
/// it runs on and the claims it actually references, so that adoption keeps
/// exactly those and releases the attempt's other writes
/// ([`DraControllerState::finish_attempt`]).
pub(crate) fn record_bound_pod(plan: &DraPreBindPlan, pod: &Pod) {
    let mut log = plan.lock_log();
    log.pod_bound_on = Some(pod.spec.node_name.clone());
    log.bound_claim_refs = Some(pod_claim_names(pod));
}

/// Records the claims a **bound** Pod references (`claims`, see
/// [`pod_claim_names`]) as observed by the Pod watch or a bind check, without
/// touching the running bind task's own view (`pod_bound_on`): adoption
/// ([`DraControllerState::finish_attempt`]) then keeps exactly those and
/// releases the attempt's writes on every other claim — e.g. the allocation
/// a losing attempt wrote while a competing binder bound the Pod with a
/// different claim.
pub(crate) fn record_bound_claims(plan: &DraPreBindPlan, claims: Vec<String>) {
    plan.lock_log().bound_claim_refs = Some(claims);
}

/// Fences a pending Pod's `resourceVersion` via a conditional non-noop
/// `pods/status` patch before deleting a stale implicit extended-resource
/// claim (e.g. after scheduler restart) or deallocating an unavailable claim
/// (PostFilter), proving that no late `pods/binding` from a predecessor or
/// competing binder landed or can commit.
async fn fence_pod_unbound<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    fence: &PodBindFence,
    clear_claim_name: Option<&str>,
    limit: Duration,
) -> Result<PodFenceResult, RecoveryStep> {
    let get_opts = GetOptions::default();
    let get = client.get_typed::<PodObject>(
        ctx,
        NamespaceScope::namespaced(&fence.namespace),
        &fence.name,
        &get_opts,
    );
    let live = match bounded(limit, get).await {
        Some(Ok(p)) => p.0,
        Some(Err(e)) if e.is_not_found() => {
            return Ok(PodFenceResult::UnboundFenced {
                cleared_extended: true,
                patched: None,
            });
        }
        Some(Err(_)) | None => return Err(RecoveryStep::RetryLater),
    };
    if live.metadata.uid != fence.uid {
        return Ok(PodFenceResult::UnboundFenced {
            cleared_extended: true,
            patched: None,
        });
    }
    if !live.spec.node_name.is_empty() {
        return Ok(PodFenceResult::Bound(Box::new(live)));
    }
    if matches!(live.status.phase.as_str(), "Succeeded" | "Failed") {
        return Ok(PodFenceResult::UnboundFenced {
            cleared_extended: false,
            patched: None,
        });
    }
    let should_clear_ext = clear_claim_name.is_some_and(|cname| {
        live.status
            .extended_resource_claim_status
            .as_deref()
            .is_some_and(|st| st.resource_claim_name == cname)
    });
    let base_msg = format!(
        "cleaning up stale extended resource claim {}",
        clear_claim_name.unwrap_or(fence.name.as_str())
    );
    fence_live_pod_rv(client, ctx, &live, &base_msg, should_clear_ext, None, limit).await
}

/// Outcome of [`fence_observed_pod_unbound`].
#[derive(Clone, Debug)]
pub enum ObservedPodFence {
    /// The Pod's observed `resourceVersion` was advanced while it (same
    /// UID) stayed unbound — no binding built on that version can commit any
    /// more — or the Pod is gone / replaced / terminal: rolling the
    /// attempt's claim writes back is safe. Carries the Pod as the fence
    /// patched it (when it did), so later status writes of the failed attempt
    /// build on the fenced version.
    Fenced(Option<Box<Pod>>),
    /// A competing bind won first: the same Pod UID is bound (carried as
    /// observed, so the claims it actually references can be told apart
    /// from the attempt's other writes). The running Pod's claims must be
    /// adopted, never rolled back.
    Bound(Box<Pod>),
    /// Neither could be established (transient errors).
    Unknown,
}

/// Fences the `resourceVersion` of `observed` — a Pod just read **unbound**
/// after a DRA PreBind error — with a conditional non-noop `pods/status`
/// patch before any destructive rollback (`reservedFor` / allocation
/// removal). A `409 Conflict` means the Pod moved since it was read: it is
/// re-read, and if a competing bind landed meanwhile the bound node is
/// returned for adoption; otherwise the fence is retried at the newer
/// version.
pub async fn fence_observed_pod_unbound<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    observed: Pod,
    limit: Duration,
) -> ObservedPodFence {
    let mut live = observed;
    let uid = live.metadata.uid.clone();
    for _ in 0..CLAIM_WRITE_ATTEMPTS {
        if !live.spec.node_name.is_empty() {
            return ObservedPodFence::Bound(Box::new(live));
        }
        if matches!(live.status.phase.as_str(), "Succeeded" | "Failed") {
            return ObservedPodFence::Fenced(None);
        }
        let fenced = fence_live_pod_rv(
            client,
            ctx,
            &live,
            "rolling back dynamic resource claims of a failed bind attempt",
            false,
            None,
            limit,
        )
        .await;
        match fenced {
            Ok(PodFenceResult::UnboundFenced { patched, .. }) => {
                return ObservedPodFence::Fenced(patched);
            }
            Ok(PodFenceResult::Bound(pod)) => return ObservedPodFence::Bound(pod),
            Err(RecoveryStep::RetryNow) => {
                let get_opts = GetOptions::default();
                let get = client.get_typed::<PodObject>(
                    ctx,
                    NamespaceScope::namespaced(&live.metadata.namespace),
                    &live.metadata.name,
                    &get_opts,
                );
                match bounded(limit, get).await {
                    Some(Ok(p)) if p.0.metadata.uid == uid => live = p.0,
                    Some(Ok(_)) => return ObservedPodFence::Fenced(None),
                    Some(Err(e)) if e.is_not_found() => return ObservedPodFence::Fenced(None),
                    Some(Err(_)) | None => return ObservedPodFence::Unknown,
                }
            }
            Err(_) => return ObservedPodFence::Unknown,
        }
    }
    ObservedPodFence::Unknown
}

/// Advances the `resourceVersion` of `live` (an unbound Pod as just read)
/// with a non-noop `pods/status` patch conditional on its exact
/// `(uid, resourceVersion)`: once it commits, no write built on that version
/// (an RV-conditioned `pods/binding`, or a delayed forward
/// `extendedResourceClaimStatus` patch) can commit any more. `Bound(pod)`
/// when the patched Pod turned out bound; `RetryNow` on `409 Conflict` (the
/// Pod moved: re-read it). With `lease_token`, the same patch also takes
/// (or refreshes) the DRA claim cleanup lease
/// ([`DRA_CLAIM_CLEANUP_CONDITION`]) under that token.
async fn fence_live_pod_rv<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    live: &Pod,
    base_msg: &str,
    should_clear_ext: bool,
    lease_token: Option<&str>,
    limit: Duration,
) -> Result<PodFenceResult, RecoveryStep> {
    let live_rv = live.metadata.resource_version.as_str();
    if live_rv.is_empty() {
        return Err(RecoveryStep::RetryLater);
    }
    let uid = live.metadata.uid.as_str();
    let msg = if has_pod_scheduled_false(live, REASON_SCHEDULER_ERROR, base_msg) {
        let alt = format!("{base_msg} (rv {live_rv})");
        if has_pod_scheduled_false(live, REASON_SCHEDULER_ERROR, &alt) {
            format!("{alt} [fenced]")
        } else {
            alt
        }
    } else {
        base_msg.to_owned()
    };
    let body = pod_stale_extended_fence_patch(
        uid,
        live_rv,
        &msg,
        should_clear_ext,
        lease_token,
        SystemTime::now(),
    );
    let target = ObjectRef::namespaced(
        PodObject::gvr(),
        &live.metadata.namespace,
        &live.metadata.name,
    );
    let patch_opts = PatchOptions::default();
    let patch = client.patch_subresource(
        ctx,
        &target,
        &Subresource::Status,
        PatchBody::strategic_merge_patch(body),
        &patch_opts,
    );
    match bounded(limit, patch).await {
        Some(Ok(raw)) => {
            let Ok(patched) = PodObject::decode(&raw.body) else {
                return Err(RecoveryStep::RetryLater);
            };
            let patched = patched.0;
            if patched.metadata.uid != uid {
                Ok(PodFenceResult::UnboundFenced {
                    cleared_extended: true,
                    patched: None,
                })
            } else if !patched.spec.node_name.is_empty() {
                Ok(PodFenceResult::Bound(Box::new(patched)))
            } else if !patched.metadata.resource_version.is_empty()
                && patched.metadata.resource_version != live_rv
            {
                Ok(PodFenceResult::UnboundFenced {
                    cleared_extended: should_clear_ext,
                    patched: Some(Box::new(patched)),
                })
            } else {
                Err(RecoveryStep::RetryLater)
            }
        }
        Some(Err(e)) if e.is_not_found() => Ok(PodFenceResult::UnboundFenced {
            cleared_extended: true,
            patched: None,
        }),
        Some(Err(e)) if e.is_conflict() => Err(RecoveryStep::RetryNow),
        Some(Err(e)) if e.is_invalid() && live.metadata.deletion_timestamp.is_some() => {
            Ok(PodFenceResult::UnboundFenced {
                cleared_extended: false,
                patched: None,
            })
        }
        Some(Err(_)) | None => Err(RecoveryStep::RetryLater),
    }
}

/// Conditionally clears `pod.status.extendedResourceClaimStatus` on rollback /
/// cleanup ONLY when the live Pod (same UID, still unbound) still points to
/// `rec.entry.name`, using `(uid, resourceVersion)` preconditions.
async fn clear_pod_extended_status_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    limit: Duration,
) -> Result<(), RecoveryStep> {
    if rec.consumer.name.is_empty() || rec.pod_uid.is_empty() {
        rec.entry.clear_pod_extended_status = false;
        return Ok(());
    }
    let get_opts = GetOptions::default();
    let get = client.get_typed::<PodObject>(
        ctx,
        NamespaceScope::namespaced(&rec.entry.namespace),
        &rec.consumer.name,
        &get_opts,
    );
    let live = match bounded(limit, get).await {
        Some(Ok(p)) => p.0,
        Some(Err(e)) if e.is_not_found() => {
            rec.entry.clear_pod_extended_status = false;
            return Ok(());
        }
        Some(Err(_)) | None => return Err(RecoveryStep::RetryLater),
    };
    if live.metadata.uid != rec.pod_uid || !live.spec.node_name.is_empty() {
        rec.entry.clear_pod_extended_status = false;
        return Ok(());
    }
    let points_to_ours = live
        .status
        .extended_resource_claim_status
        .as_deref()
        .is_some_and(|st| st.resource_claim_name == rec.entry.name);
    if !points_to_ours {
        // Our forward `extendedResourceClaimStatus` patch may have timed out
        // and still be in flight. It is conditional on the Pod version it
        // was built on, so advancing the live version now (a non-noop
        // conditional patch) guarantees it can only fail with `409` and never
        // lands after this cleanup — pointing the Pod at a deleted claim or
        // overwriting another writer's newer selection.
        if matches!(live.status.phase.as_str(), "Succeeded" | "Failed")
            || live.metadata.deletion_timestamp.is_some()
        {
            rec.entry.clear_pod_extended_status = false;
            return Ok(());
        }
        let msg = format!("rolling back extended resource claim {}", rec.entry.name);
        return match fence_live_pod_rv(client, ctx, &live, &msg, false, None, limit).await {
            Ok(_) => {
                rec.entry.clear_pod_extended_status = false;
                Ok(())
            }
            Err(step) => Err(step),
        };
    }
    if live.metadata.resource_version.is_empty() {
        return Err(RecoveryStep::RetryLater);
    }
    let body = clear_pod_extended_claim_status_patch(&rec.pod_uid, &live.metadata.resource_version);
    let target = ObjectRef::namespaced(PodObject::gvr(), &rec.entry.namespace, &rec.consumer.name);
    let patch_opts = PatchOptions::default();
    let patch = client.patch_subresource(
        ctx,
        &target,
        &Subresource::Status,
        PatchBody::strategic_merge_patch(body),
        &patch_opts,
    );
    match bounded(limit, patch).await {
        Some(Ok(_)) => {
            rec.entry.clear_pod_extended_status = false;
            Ok(())
        }
        Some(Err(e)) if e.is_not_found() => {
            rec.entry.clear_pod_extended_status = false;
            Ok(())
        }
        Some(Err(e)) if e.is_conflict() => Err(RecoveryStep::RetryNow),
        Some(Err(_)) | None => Err(RecoveryStep::RetryLater),
    }
}

/// `true` while `c` is still the implicit extended-resource claim of the
/// recovery's (stale) Pod: controlled by exactly that Pod UID and reserved
/// for no other consumer.
fn extended_claim_still_deletable(rec: &DraClaimRecovery, c: &ResourceClaim) -> bool {
    if rec.pod_uid.is_empty() {
        return false;
    }
    let mut pod_controllers = c
        .metadata
        .owner_references
        .iter()
        .filter(|o| o.kind == "Pod" && o.controller == Some(true));
    let owned = pod_controllers.next().is_some_and(|o| o.uid == rec.pod_uid)
        && pod_controllers.next().is_none();
    owned && c.status.reserved_for.iter().all(|r| r.uid == rec.pod_uid)
}

/// Issues the conditional DELETE of the stale / rolled-back implicit claim
/// `c` (read on this pass, not terminating yet) **while its delete
/// protection is still present**: exact UID + `resourceVersion`
/// preconditions, so a claim another consumer reserved (or whose owner
/// changed) since `c` was judged makes it `409` and keeps both the claim
/// and its finalizer. Once it commits the claim carries `deletionTimestamp`,
/// after which the API refuses any new `reservedFor` entry: only then may
/// the protection be removed ([`remove_owned_metadata`]).
///
/// `Ok`: the claim, now terminating (its finalizer removal follows).
/// `Err`: the pass ends here (deleted outright, kept, or retry).
async fn delete_extended_claim_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    pass: &mut PassLease,
    c: ResourceClaim,
    limit: Duration,
) -> Result<ResourceClaim, RecoveryStep> {
    ensure_lease(client, ctx, rec, pass, Some(&c), limit).await?;
    let mut del_opts = DeleteOptions::default();
    if !c.metadata.uid.is_empty() || !c.metadata.resource_version.is_empty() {
        del_opts.preconditions = Some(Box::new(Preconditions {
            uid: (!c.metadata.uid.is_empty()).then(|| c.metadata.uid.clone()),
            resource_version: (!c.metadata.resource_version.is_empty())
                .then(|| c.metadata.resource_version.clone()),
        }));
    }
    let del = client.delete_typed::<ResourceClaimObject>(
        ctx,
        NamespaceScope::namespaced(&rec.entry.namespace),
        &rec.entry.name,
        &del_opts,
    );
    match bounded(limit, del).await {
        Some(Ok(DeleteResult::Object(o)))
            if o.0.metadata.uid == rec.entry.uid
                && o.0.metadata.deletion_timestamp.is_some()
                && !o.0.metadata.finalizers.is_empty() =>
        {
            Ok(o.0)
        }
        // Gone at once (no finalizer held it), or an answer that proves
        // nothing by itself: a definitive read decides.
        Some(Ok(_)) => Err(verify_extended_claim_gone(client, ctx, rec, limit).await),
        Some(Err(e)) if e.is_not_found() => {
            rec.entry.last = None;
            Err(rec.gone())
        }
        Some(Err(e)) if e.is_conflict() => Err(RecoveryStep::RetryNow),
        Some(Err(_)) | None => Err(RecoveryStep::RetryLater),
    }
}

/// Settles an implicit-claim deletion after its DELETE (and the removal of
/// the recovery's own finalizer): a claim another finalizer (e.g. a DRA
/// driver's) keeps terminating stays charged until the watch observes it
/// gone; otherwise a definitive read must show it gone.
async fn settle_extended_delete<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    c: ResourceClaim,
    limit: Duration,
) -> RecoveryStep {
    if c.metadata.deletion_timestamp.is_some() && !c.metadata.finalizers.is_empty() {
        rec.entry.delete_extended = false;
        let arc = Arc::new(c);
        rec.entry.last = Some(Arc::clone(&arc));
        return RecoveryStep::Done(Some(arc));
    }
    verify_extended_claim_gone(client, ctx, rec, limit).await
}

/// Never treats a DELETE / finalizer-removal answer alone as proof the
/// implicit claim is gone: a definitive read (`404` or another UID) settles
/// it; a still-terminating claim stays charged.
async fn verify_extended_claim_gone<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    limit: Duration,
) -> RecoveryStep {
    let verify = get_claim(client, ctx, &rec.entry.namespace, &rec.entry.name);
    match bounded(limit, verify).await {
        Some(Err(e)) if e.is_not_found() => {
            rec.entry.last = None;
            rec.gone()
        }
        Some(Ok(live)) if live.metadata.uid != rec.entry.uid => {
            rec.entry.last = None;
            rec.gone()
        }
        Some(Ok(live)) if live.metadata.deletion_timestamp.is_some() => {
            if live.metadata.finalizers.is_empty() {
                return RecoveryStep::RetryLater;
            }
            if rec.entry.added_finalizer && has_finalizer(&live) {
                // Our protection is still on it: the next pass removes it.
                return RecoveryStep::RetryNow;
            }
            rec.entry.delete_extended = false;
            let arc = Arc::new(live);
            rec.entry.last = Some(Arc::clone(&arc));
            RecoveryStep::Done(Some(arc))
        }
        Some(Ok(_) | Err(_)) | None => RecoveryStep::RetryLater,
    }
}

async fn apply_pod_fence_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    c: &ResourceClaim,
    limit: Duration,
) -> Result<(), RecoveryStep> {
    let Some(fence) = rec.pod_fence.clone() else {
        return Ok(());
    };
    let clear_claim = rec
        .entry
        .clear_pod_extended_status
        .then_some(rec.entry.name.as_str());
    match fence_pod_unbound(client, ctx, &fence, clear_claim, limit).await {
        Ok(PodFenceResult::Bound(_)) => {
            // Late bind landed: adopt/preserve the claim and pod status untouched.
            rec.pod_fence = None;
            rec.in_flight = None;
            rec.entry.consumer_added = false;
            rec.entry.added_finalizer = false;
            rec.entry.our_allocation = None;
            rec.entry.our_api_allocation = None;
            rec.entry.fence = None;
            rec.entry.fence_label = None;
            rec.entry.fence_finalizer = false;
            rec.entry.delete_extended = false;
            rec.entry.clear_pod_extended_status = false;
            let arc = Arc::new(c.clone());
            rec.entry.last = Some(Arc::clone(&arc));
            Err(RecoveryStep::Done(Some(arc)))
        }
        Ok(PodFenceResult::UnboundFenced {
            cleared_extended, ..
        }) => {
            rec.pod_fence = None;
            if cleared_extended {
                rec.entry.clear_pod_extended_status = false;
            }
            Ok(())
        }
        Err(retry) => Err(retry),
    }
}

async fn finish_gone_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    limit: Duration,
) -> RecoveryStep {
    if rec.entry.clear_pod_extended_status {
        if let Err(retry) = clear_pod_extended_status_step(client, ctx, rec, limit).await {
            return retry;
        }
    }
    rec.gone()
}

async fn rollback_claim_status_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    pass: &mut PassLease,
    mut c: ResourceClaim,
    limit: Duration,
) -> Result<ResourceClaim, RecoveryStep> {
    let e = &rec.entry;
    if !e.consumer_added && e.our_allocation.is_none() && e.our_api_allocation.is_none() {
        return Ok(c);
    }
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
        // Stripping `reservedFor` / the allocation is destructive for a Pod
        // that gets bound meanwhile: only under the cleanup lease.
        ensure_lease(client, ctx, rec, pass, Some(&c), limit).await?;
        let upd = ResourceClaimObject(upd);
        let opts = UpdateOptions::default();
        let write = client.update_status(ctx, &upd, &opts);
        match bounded(limit, write).await {
            Some(Ok(o)) => c = o.0,
            Some(Err(e)) if e.is_conflict() => return Err(RecoveryStep::RetryNow),
            Some(Err(_)) | None => return Err(RecoveryStep::RetryLater),
        }
    }
    // Removed, or no longer ours to remove (still used by others).
    rec.entry.consumer_added = false;
    rec.entry.our_allocation = None;
    rec.entry.our_api_allocation = None;
    rec.entry.last = Some(Arc::new(c.clone()));
    Ok(c)
}

/// One pass of the [`DraClaimRecovery`] state machine over `rec`, every
/// request bounded by `limit`: read the claim, settle the in-flight write
/// (fencing it when the claim is unchanged), then remove what the attempt
/// owns with `resourceVersion`-conditional writes. `rec` always reflects
/// what is proven so far, so a pass can be repeated (or abandoned) at any
/// point.
///
/// Every destructive write of the pass is issued under the Pod's DRA claim
/// cleanup lease ([`ensure_lease`]), which `pods/binding` honours: no
/// binding — with or without a `resourceVersion` — can commit between the
/// pass's Pod fence and its claim writes. The lease is released once the
/// pass settled the recovery; a pass that ends on an unanswered (possibly
/// still in-flight) write leaves it to expire.
async fn recover_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    limit: Duration,
) -> RecoveryStep {
    Box::pin(recover_step_tracked(client, ctx, rec, limit))
        .await
        .0
}

/// [`recover_step`], also returning the latest Pod version its lease writes
/// produced (the bind task's failure report builds on it).
async fn recover_step_tracked<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    limit: Duration,
) -> (RecoveryStep, Option<Box<Pod>>) {
    let mut pass = PassLease::default();
    let step = Box::pin(recover_pass(client, ctx, rec, &mut pass, limit)).await;
    if matches!(step, RecoveryStep::Done(_)) && rec.lease_held {
        // Settled: release the lease this pass (or an earlier, unsettled pass
        // of the same recovery) took — never on any other outcome, which may
        // leave a destructive write in flight (that lease simply expires).
        let lease = pass.held.take().or_else(|| {
            lease_target(rec).map(|t| CleanupLease {
                namespace: t.namespace,
                name: t.name,
                uid: t.uid,
                token: rec.lease_token(),
                expires: tokio::time::Instant::now(),
            })
        });
        if let Some(lease) = lease {
            if let Some(p) = release_cleanup_lease(client, ctx, &lease, limit).await {
                pass.last_pod = Some(p);
            }
        }
        rec.lease_held = false;
    }
    (step, pass.last_pod)
}

#[allow(clippy::too_many_lines)]
async fn recover_pass<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    pass: &mut PassLease,
    limit: Duration,
) -> RecoveryStep {
    if rec.dealloc.is_some() {
        return dealloc_step(client, ctx, rec, pass, limit).await;
    }
    let read = get_claim(client, ctx, &rec.entry.namespace, &rec.entry.name);
    let mut c = match bounded(limit, read).await {
        Some(Ok(c)) if c.metadata.uid == rec.entry.uid => c,
        // Deleted or replaced: no write against the old incarnation can
        // land, and the replacement is never touched. Still conditionally
        // clear `pod.status.extendedResourceClaimStatus` if needed.
        Some(Ok(_)) => return finish_gone_claim(client, ctx, rec, limit).await,
        Some(Err(e)) if e.is_not_found() => {
            return finish_gone_claim(client, ctx, rec, limit).await;
        }
        Some(Err(_)) | None => return RecoveryStep::RetryLater,
    };
    if let Err(step) = apply_pod_fence_step(client, ctx, rec, &c, limit).await {
        return step;
    }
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
    c = match rollback_claim_status_step(client, ctx, rec, pass, c, limit).await {
        Ok(updated) => updated,
        Err(retry) => return retry,
    };
    if rec.entry.clear_pod_extended_status {
        if let Err(retry) = clear_pod_extended_status_step(client, ctx, rec, limit).await {
            return retry;
        }
    }
    // An implicit claim is deleted with its delete protection still in
    // place: its owner and consumers are checked on `c` — the very version
    // the (UID + resourceVersion conditional) DELETE is built on — first, on
    // every pass including each `409` retry: a claim another consumer
    // reserved, or whose controlling Pod changed, belongs to someone else
    // and keeps its protection.
    if rec.entry.delete_extended && !extended_claim_still_deletable(rec, &c) {
        rec.entry.delete_extended = false;
        rec.entry.added_finalizer = false;
    }
    if rec.entry.delete_extended && c.metadata.deletion_timestamp.is_none() {
        // DELETE first: the claim gets `deletionTimestamp`, after which the
        // API rejects every new `reservedFor` entry; only then is the
        // protection finalizer removed (below).
        c = match delete_extended_claim_step(client, ctx, rec, pass, c, limit).await {
            Ok(terminating) => terminating,
            Err(step) => return step,
        };
        if !extended_claim_still_deletable(rec, &c) {
            rec.entry.delete_extended = false;
            rec.entry.added_finalizer = false;
        }
    }
    if rec.entry.added_finalizer
        || rec.entry.fence.is_some()
        || rec.entry.fence_label.is_some()
        || rec.entry.fence_finalizer
    {
        c = match remove_owned_metadata(client, ctx, rec, pass, c, limit).await {
            Ok(cleaned) => cleaned,
            Err(retry) => return retry,
        };
    }
    if rec.entry.delete_extended {
        return settle_extended_delete(client, ctx, rec, c, limit).await;
    }
    RecoveryStep::Done(Some(Arc::new(c)))
}

fn fence_label_value(f: &DraInFlightWrite, existing: Option<&str>) -> String {
    let base = format!("rv-{}", f.base_rv);
    if existing == Some(base.as_str()) {
        format!("rv-{}-1", f.base_rv)
    } else {
        base
    }
}

/// The fence of in-flight write `f` on `c`, the claim as read at exactly
/// `f.base_rv`: a metadata-only change of the very object the write was
/// built on, conditional on (UID, base RV), so exactly one of the two
/// commits.
///
/// Finding 5 (P1): If adding [`CLAIM_WRITE_FENCE_ANNOTATION`] is rejected with
/// `422 Invalid` (e.g. a valid claim already at the 256 KiB annotation-size
/// limit), falls back to a conditional [`CLAIM_WRITE_FENCE_LABEL`] metadata
/// update that does not grow `metadata.annotations` (and, if that is also
/// rejected with `422` on a non-deleting claim, a temporary finalizer
/// [`CLAIM_WRITE_FENCE_FINALIZER`]) so one valid claim can never block global
/// allocation after restart.
///
/// `Ok`: the fenced claim — proven by the response carrying the same UID at
/// a `resourceVersion` strictly newer than the base (a no-op update is
/// elided by the server and returns the base version: that proves nothing).
/// `Err`: how to retry; nothing is proven and the reservation stays charged.
fn claim_meta_kv_patch(meta: &ObjectMeta, section: &str, key: &str, val: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        96 + meta.uid.len() + meta.resource_version.len() + section.len() + key.len() + val.len(),
    );
    out.extend_from_slice(br#"{"metadata":{"#);
    let mut any = false;
    if !meta.uid.is_empty() {
        out.extend_from_slice(br#""uid":"#);
        write_json_string(&meta.uid, &mut out);
        any = true;
    }
    if !meta.resource_version.is_empty() {
        if any {
            out.push(b',');
        }
        out.extend_from_slice(br#""resourceVersion":"#);
        write_json_string(&meta.resource_version, &mut out);
        any = true;
    }
    if any {
        out.push(b',');
    }
    write_json_string(section, &mut out);
    out.extend_from_slice(br":{");
    write_json_string(key, &mut out);
    out.push(b':');
    write_json_string(val, &mut out);
    out.extend_from_slice(br"}}}");
    out
}

fn claim_finalizers_patch(meta: &ObjectMeta, finalizers: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + meta.uid.len() + meta.resource_version.len());
    out.extend_from_slice(br#"{"metadata":{"#);
    let mut any = false;
    if !meta.uid.is_empty() {
        out.extend_from_slice(br#""uid":"#);
        write_json_string(&meta.uid, &mut out);
        any = true;
    }
    if !meta.resource_version.is_empty() {
        if any {
            out.push(b',');
        }
        out.extend_from_slice(br#""resourceVersion":"#);
        write_json_string(&meta.resource_version, &mut out);
        any = true;
    }
    if any {
        out.push(b',');
    }
    out.extend_from_slice(br#""finalizers":["#);
    for (i, f) in finalizers.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_json_string(f, &mut out);
    }
    out.extend_from_slice(br"]}}");
    out
}

async fn fence_write<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    f: &DraInFlightWrite,
    c: &ResourceClaim,
    limit: Duration,
) -> Result<ResourceClaim, RecoveryStep> {
    let token = rec.fence_token(f);
    let opts = PatchOptions::default();
    let scope = NamespaceScope::namespaced(c.metadata.namespace.clone());

    // 1. Primary fence: targeted annotation merge patch with (UID, base RV) CAS.
    let ann_patch = claim_meta_kv_patch(
        &c.metadata,
        "annotations",
        CLAIM_WRITE_FENCE_ANNOTATION,
        &token,
    );
    match bounded(
        limit,
        client.patch_typed::<ResourceClaimObject>(
            ctx,
            scope.clone(),
            &c.metadata.name,
            PatchBody::merge_patch(ann_patch),
            &opts,
        ),
    )
    .await
    {
        Some(Ok(o)) if o.0.metadata.uid == rec.entry.uid && claim_rv(&o.0) > f.base_rv => {
            rec.entry.fence = Some(token);
            return Ok(o.0);
        }
        Some(Err(e)) if e.is_conflict() => return Err(RecoveryStep::RetryNow),
        Some(Err(e)) if e.is_invalid() => {
            // Fall through to label fallback (does not grow annotations).
        }
        Some(Ok(_) | Err(_)) | None => return Err(RecoveryStep::RetryLater),
    }

    // 2. Fallback fence (422 on annotation, e.g. 256 KiB annotation cap):
    //    conditional label patch leaving `metadata.annotations` untouched.
    let label_val = fence_label_value(f, fence_label_of(c));
    let lbl_patch = claim_meta_kv_patch(&c.metadata, "labels", CLAIM_WRITE_FENCE_LABEL, &label_val);
    match bounded(
        limit,
        client.patch_typed::<ResourceClaimObject>(
            ctx,
            scope.clone(),
            &c.metadata.name,
            PatchBody::merge_patch(lbl_patch),
            &opts,
        ),
    )
    .await
    {
        Some(Ok(o)) if o.0.metadata.uid == rec.entry.uid && claim_rv(&o.0) > f.base_rv => {
            rec.entry.fence_label = Some(label_val);
            return Ok(o.0);
        }
        Some(Err(e)) if e.is_conflict() => return Err(RecoveryStep::RetryNow),
        Some(Err(e)) if e.is_invalid() && c.metadata.deletion_timestamp.is_none() => {
            // Fall through to temporary finalizer fallback.
        }
        Some(Ok(_) | Err(_)) | None => return Err(RecoveryStep::RetryLater),
    }

    // 3. Last-resort fallback (422 on both annotation and label on a
    //    non-deleting claim): temporary finalizer removed right away.
    let mut finalizers = c.metadata.finalizers.clone();
    if !has_fence_finalizer(c) {
        finalizers.push(CLAIM_WRITE_FENCE_FINALIZER.to_owned());
    }
    let fin_patch = claim_finalizers_patch(&c.metadata, &finalizers);
    match bounded(
        limit,
        client.patch_typed::<ResourceClaimObject>(
            ctx,
            scope,
            &c.metadata.name,
            PatchBody::merge_patch(fin_patch),
            &opts,
        ),
    )
    .await
    {
        Some(Ok(o)) if o.0.metadata.uid == rec.entry.uid && claim_rv(&o.0) > f.base_rv => {
            rec.entry.fence_finalizer = true;
            Ok(o.0)
        }
        Some(Err(e)) if e.is_conflict() => Err(RecoveryStep::RetryNow),
        Some(Ok(_) | Err(_)) | None => Err(RecoveryStep::RetryLater),
    }
}

/// Removes the metadata `rec` owns on `c` with one conditional update: the
/// finalizer the attempt added (once the claim is no longer allocated, or —
/// for a stale/rolled-back extended-resource claim — once its DELETE has
/// set `deletionTimestamp` so no new consumer can reserve it any more) and
/// whichever fence marker (`fence`, `fence_label`, `fence_finalizer`) this
/// recovery placed.
async fn remove_owned_metadata<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    rec: &mut DraClaimRecovery,
    pass: &mut PassLease,
    mut c: ResourceClaim,
    limit: Duration,
) -> Result<ResourceClaim, RecoveryStep> {
    let mut upd = c.clone();
    let mut changed = false;
    let strip_for_delete = rec.entry.delete_extended
        && c.metadata.deletion_timestamp.is_some()
        && extended_claim_still_deletable(rec, &c);
    if rec.entry.added_finalizer
        && (c.status.allocation.is_none() || strip_for_delete)
        && has_finalizer(&c)
    {
        if strip_for_delete {
            ensure_lease(client, ctx, rec, pass, Some(&c), limit).await?;
        }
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
    if rec.entry.fence_label.is_some() && fence_label_of(&c) == rec.entry.fence_label.as_deref() {
        if let Some(l) = upd.metadata.labels.as_mut() {
            l.remove(CLAIM_WRITE_FENCE_LABEL);
            if l.is_empty() {
                upd.metadata.labels = None;
            }
        }
        changed = true;
    }
    if rec.entry.fence_finalizer && has_fence_finalizer(&c) {
        upd.metadata
            .finalizers
            .retain(|f| f != CLAIM_WRITE_FENCE_FINALIZER);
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
    rec.entry.fence_label = None;
    rec.entry.fence_finalizer = false;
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
    pass: &mut PassLease,
    limit: Duration,
) -> RecoveryStep {
    let Some(d) = rec.dealloc.clone() else {
        return RecoveryStep::Done(None);
    };
    // Binding state of the pod first, before every write attempt (also each
    // `409` re-judgement): the judged claim version can still match after a
    // competing binder assigned the pod (`pods/binding` does not touch the
    // claim), so the claim's resourceVersion alone proves nothing. A bound
    // pod keeps its claim untouched; an unbound one is fenced AND leased —
    // `pods/binding` refuses it (also without a resourceVersion) until the
    // deallocation below is settled — so no binding can commit between the
    // fence and the write.
    if rec.pod_fence.is_some() {
        if let Err(step) = ensure_lease(client, ctx, rec, pass, None, limit).await {
            return step;
        }
    }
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
    let ct = dc.metadata.creation_timestamp;
    let creation_timestamp_nanos = if ct.is_zero() {
        0
    } else {
        i128::from(ct.unix_seconds()) * NANO + i128::from(ct.nanos())
    };
    DeviceClassInput {
        name: dc.metadata.name.clone(),
        cel_selectors: dc
            .spec
            .selectors
            .iter()
            .filter_map(|s| s.cel.as_deref().map(|c| c.expression.clone()))
            .collect(),
        extended_resource_name: dc.spec.extended_resource_name.clone(),
        creation_timestamp_nanos,
    }
}

/// Whether `rule` selects some device of `slice` by driver and pool (the
/// device name is not considered). A rule without a selector selects
/// nothing.
fn taint_rule_may_select(rule: &DeviceTaintRule, slice: &ResourceSlice) -> bool {
    rule.spec.device_selector.as_deref().is_some_and(|sel| {
        sel.driver.as_deref().is_none_or(|d| d == slice.spec.driver)
            && sel
                .pool
                .as_deref()
                .is_none_or(|p| p == slice.spec.pool.name)
    })
}

/// Whether `rule` selects device `device` of pool `pool` of driver
/// `driver` (upstream `ruleMatchesDevice`): every set criterion must match,
/// and a rule without a selector selects no device.
#[must_use]
pub fn device_taint_rule_matches(
    rule: &DeviceTaintRule,
    driver: &str,
    pool: &str,
    device: &str,
) -> bool {
    rule.spec.device_selector.as_deref().is_some_and(|sel| {
        sel.driver.as_deref().is_none_or(|d| d == driver)
            && sel.pool.as_deref().is_none_or(|p| p == pool)
            && sel.device.as_deref().is_none_or(|n| n == device)
    })
}

/// Upstream `resourceslice/tracker.applyPatches` (KEP-5055): every
/// selected device of `slice` gets the taint of each matching
/// `DeviceTaintRule` appended (rules in iteration order); the slice is only
/// copied when some rule applies.
///
/// The allocator then treats these taints exactly like taints published in
/// the slice: an untolerated `NoSchedule` or `NoExecute` taint makes the
/// device unallocatable, `None` has no effect on scheduling.
#[must_use]
pub fn apply_device_taint_rules<'a>(
    slice: &'a ResourceSlice,
    rules: impl IntoIterator<Item = &'a DeviceTaintRule>,
) -> std::borrow::Cow<'a, ResourceSlice> {
    let mut patched = std::borrow::Cow::Borrowed(slice);
    for rule in rules {
        if !taint_rule_may_select(rule, slice) {
            continue;
        }
        let device = rule
            .spec
            .device_selector
            .as_deref()
            .and_then(|sel| sel.device.as_deref());
        for (i, d) in slice.spec.devices.iter().enumerate() {
            if device.is_some_and(|n| n != d.name) {
                continue;
            }
            if let Some(dev) = patched.to_mut().spec.devices.get_mut(i) {
                dev.taints.push(rule.spec.taint.clone());
            }
        }
    }
    patched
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

fn request_policy_to_input(p: &CapacityRequestPolicy) -> Option<DraRequestPolicy> {
    let mut valid_values: Vec<i128> = Vec::with_capacity(p.valid_values.len());
    for q in &p.valid_values {
        valid_values.push(q.as_nanos_i128()?);
    }
    valid_values.sort_unstable();
    let default = match p.default.as_ref() {
        Some(q) => Some(q.as_nanos_i128()?),
        None => None,
    };
    let valid_range = match p.valid_range.as_deref() {
        Some(r) => match r.min.as_ref() {
            Some(min_q) => {
                let min = min_q.as_nanos_i128()?;
                let max = match r.max.as_ref() {
                    Some(q) => Some(q.as_nanos_i128()?),
                    None => None,
                };
                let step = match r.step.as_ref() {
                    Some(q) => Some(q.as_nanos_i128()?),
                    None => None,
                };
                Some(DraValidRange { min, max, step })
            }
            None => None,
        },
        None => None,
    };
    Some(DraRequestPolicy {
        default,
        valid_values,
        valid_range,
    })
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
                .map(|(k, cap)| {
                    let val_opt = cap.value.as_nanos_i128();
                    let (request_policy, policy_overflow) = match cap.request_policy.as_deref() {
                        Some(p) => match request_policy_to_input(p) {
                            Some(pol) => (Some(pol), false),
                            None => (None, true),
                        },
                        None => (None, false),
                    };
                    DraCapacity {
                        name: k.clone(),
                        value: val_opt.unwrap_or(0),
                        raw: cap.value.as_str().to_owned(),
                        request_policy,
                        overflow: val_opt.is_none() || policy_overflow,
                    }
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
        consumes_counters: d
            .consumes_counters
            .iter()
            .map(|c| {
                let mut counters = Vec::new();
                let mut overflow_counters = Vec::new();
                for (name, counter) in c.counters.iter().flatten() {
                    if let Some(n) = counter.value.as_nanos_i128() {
                        counters.push((name.clone(), n));
                    } else {
                        overflow_counters.push(name.clone());
                    }
                }
                DraCounterConsumption {
                    counter_set: c.counter_set.clone(),
                    counters,
                    overflow_counters,
                }
            })
            .collect(),
    }
}

/// `spec.sharedCounters` of a counter slice as the kernel's counter sets.
fn counter_sets_to_input(rs: &ResourceSlice) -> Vec<DraCounterSet> {
    rs.spec
        .shared_counters
        .iter()
        .map(|set| {
            let mut counters = Vec::new();
            let mut overflow_counters = Vec::new();
            for (name, counter) in set.counters.iter().flatten() {
                if let Some(n) = counter.value.as_nanos_i128() {
                    counters.push((name.clone(), n));
                } else {
                    overflow_counters.push(name.clone());
                }
            }
            DraCounterSet {
                name: set.name.clone(),
                counters,
                overflow_counters,
            }
        })
        .collect()
}

/// `true` when a device of `rs` restricts a counter consumption to
/// `compatibilityGroups` (`DRADeviceCompatibilityGroups`, alpha and off by
/// default in v1.37.3: upstream then ignores the whole slice).
fn slice_uses_compatibility_groups(rs: &ResourceSlice) -> bool {
    rs.spec.devices.iter().any(|d| {
        d.consumes_counters
            .iter()
            .any(|c| !c.compatibility_groups.is_empty())
    })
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
        let mut capacity_requests = Vec::new();
        let mut capacity_overflow = false;
        if let Some(m) = ex.capacity.as_deref().and_then(|c| c.requests.as_ref()) {
            for (k, q) in m {
                if let Some(n) = q.as_nanos_i128() {
                    capacity_requests.push((k.clone(), n));
                } else {
                    capacity_overflow = true;
                }
            }
        }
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
                capacity_overflow,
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
    let mut capacity_requests = Vec::new();
    let mut capacity_overflow = false;
    if let Some(m) = s.capacity.as_deref().and_then(|c| c.requests.as_ref()) {
        for (k, q) in m {
            if let Some(n) = q.as_nanos_i128() {
                capacity_requests.push((k.clone(), n));
            } else {
                capacity_overflow = true;
            }
        }
    }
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
        capacity_overflow,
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
        .map(|r| {
            let mut consumed_capacity = Vec::new();
            let mut capacity_overflow = false;
            if let Some(m) = r.consumed_capacity.as_ref() {
                for (k, q) in m {
                    if let Some(n) = q.as_nanos_i128() {
                        consumed_capacity.push((k.clone(), n));
                    } else {
                        capacity_overflow = true;
                    }
                }
            }
            DraAllocatedDevice {
                request: r.request.clone(),
                driver: r.driver.clone(),
                pool: r.pool.clone(),
                device: r.device.clone(),
                admin_access: r.admin_access == Some(true),
                share_id: r.share_id.as_deref().map(str::to_ascii_lowercase),
                consumed_capacity,
                capacity_overflow,
                tolerations: r.tolerations.iter().map(toleration_from_api).collect(),
                binding_conditions: r.binding_conditions.clone(),
                binding_failure_conditions: r.binding_failure_conditions.clone(),
            }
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

fn opt_string_map_eq(
    a: Option<&BTreeMap<String, String>>,
    b: Option<&BTreeMap<String, String>>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), None) | (None, Some(x)) => x.is_empty(),
        (Some(x), Some(y)) => x == y,
    }
}

/// `true` when all scheduling-relevant inputs of `a` and `b` match:
/// `metadata` (`uid`, `labels`, `annotations`, `deletionTimestamp`,
/// `ownerReferences`), `spec` (`nodeSelector`, `affinity`, `tolerations`,
/// `topologySpreadConstraints`, `schedulingGates`, `priority`, `resourceClaims`,
/// container resources, etc.), `status.resourceClaimStatuses`, and effective
/// pod/container resource statuses.
pub(crate) fn pod_scheduling_inputs_equal(a: &Pod, b: &Pod) -> bool {
    a.metadata.uid == b.metadata.uid
        && opt_string_map_eq(a.metadata.labels.as_ref(), b.metadata.labels.as_ref())
        && opt_string_map_eq(
            a.metadata.annotations.as_ref(),
            b.metadata.annotations.as_ref(),
        )
        && a.metadata.deletion_timestamp == b.metadata.deletion_timestamp
        && a.metadata.owner_references == b.metadata.owner_references
        && a.spec == b.spec
        && a.status.resource_claim_statuses == b.status.resource_claim_statuses
        && a.status.allocated_resources == b.status.allocated_resources
        && a.status.resources == b.status.resources
        && a.status.container_statuses == b.status.container_statuses
        && a.status.init_container_statuses == b.status.init_container_statuses
}

/// Checks that `pod` still has the exact same UID, pending status, scheduling
/// inputs, resolved `resourceClaims` / `status.resourceClaimStatuses` slots,
/// and `status.extendedResourceClaimStatus` that `plan` was built for.
pub(crate) fn verify_pod_slots(pod: &Pod, plan: &DraPreBindPlan) -> Result<(), String> {
    if pod.metadata.uid != plan.consumer.uid {
        return Err(format!(
            "Pod {}/{} was replaced before binding",
            plan.namespace, plan.consumer.name
        ));
    }
    if !pod.spec.node_name.is_empty() {
        record_bound_pod(plan, pod);
        return Err(format!(
            "Pod {}/{} is already bound to {} before binding",
            plan.namespace, plan.consumer.name, pod.spec.node_name
        ));
    }
    if pod.metadata.deletion_timestamp.is_some()
        || matches!(pod.status.phase.as_str(), "Succeeded" | "Failed")
    {
        return Err(format!(
            "Pod {}/{} is no longer pending before binding",
            plan.namespace, plan.consumer.name
        ));
    }
    if !pod_scheduling_inputs_equal(&plan.planned_pod, pod) {
        return Err(format!(
            "Pod {}/{} scheduling inputs changed before binding",
            plan.namespace, plan.consumer.name
        ));
    }
    let live_slots = if pod.spec.resource_claims.is_empty() {
        Vec::new()
    } else {
        resolve_claim_refs(pod).map_err(|r| {
            format!(
                "Pod {}/{} resourceClaimStatuses invalid before binding: {}",
                plan.namespace,
                plan.consumer.name,
                r.message()
            )
        })?
    };
    if live_slots != plan.planned_slots {
        return Err(format!(
            "Pod {}/{} resourceClaimStatuses changed before binding",
            plan.namespace, plan.consumer.name
        ));
    }
    if let Some(ext) = plan.extended.as_ref() {
        if let Some(expected_claim) = plan.extended_status_claim() {
            let matches = pod
                .status
                .extended_resource_claim_status
                .as_deref()
                .is_some_and(|st| {
                    st.resource_claim_name == expected_claim
                        && st.request_mappings.as_deref().unwrap_or(&[])
                            == ext.request_mappings.as_slice()
                });
            if !matches {
                return Err(format!(
                    "Pod {}/{} extendedResourceClaimStatus changed before binding",
                    plan.namespace, plan.consumer.name
                ));
            }
        }
    } else if pod.status.extended_resource_claim_status != plan.planned_extended_status {
        return Err(format!(
            "Pod {}/{} extendedResourceClaimStatus changed before binding",
            plan.namespace, plan.consumer.name
        ));
    }
    Ok(())
}

/// Reads the live Pod from the API server, verifies its identity, pending
/// status, and resolved `resourceClaims` slots against `plan`, and returns the
/// live `metadata.resourceVersion` to bind against (Finding 3).
pub(crate) async fn verify_live_pod_for_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &DraPreBindPlan,
    limit: Duration,
) -> Result<String, String> {
    let get_opts = GetOptions::default();
    let pod_get = client.get_typed::<PodObject>(
        ctx,
        NamespaceScope::namespaced(&plan.namespace),
        &plan.consumer.name,
        &get_opts,
    );
    let live_pod = match tokio::time::timeout(limit, pod_get).await {
        Ok(Ok(p)) => p.0,
        Ok(Err(e)) if e.is_not_found() => {
            return Err(format!(
                "Pod {}/{} was deleted while waiting for binding conditions",
                plan.namespace, plan.consumer.name
            ));
        }
        Ok(Err(e)) => {
            return Err(format!(
                "reading Pod {}/{} while waiting for binding conditions: {}",
                plan.namespace,
                plan.consumer.name,
                e.message()
            ));
        }
        Err(_) => {
            return Err(format!(
                "reading Pod {}/{} while waiting for binding conditions: request timed out",
                plan.namespace, plan.consumer.name
            ));
        }
    };
    verify_pod_slots(&live_pod, plan)?;
    Ok(live_pod.metadata.resource_version)
}

/// Resolves `pod.spec.resourceClaims` to claim keys (Finding 4 / upstream
/// `resourceclaim.Name`).
///
/// * Direct `resourceClaimName` must be non-empty and a valid DNS-1123
///   subdomain.
/// * Template `resourceClaimTemplateName` looks up `pod.status.resourceClaimStatuses`:
///   duplicate `status.name` entries are rejected; a missing entry returns
///   [`FailReason::DraClaimNotCreated`]; `resourceClaimName: None` waives the
///   slot; an explicitly empty `Some("")` or invalid DNS-1123 subdomain name
///   is rejected (never treated as waived).
pub(crate) fn resolve_claim_refs(pod: &Pod) -> Result<Vec<PodDraClaimRef>, FailReason> {
    let ns = &pod.metadata.namespace;
    for (i, s) in pod.status.resource_claim_statuses.iter().enumerate() {
        if pod
            .status
            .resource_claim_statuses
            .iter()
            .skip(i + 1)
            .any(|other| other.name == s.name)
        {
            return Err(FailReason::DraClaimNotCreated);
        }
    }
    let mut refs = Vec::with_capacity(pod.spec.resource_claims.len());
    for rc in &pod.spec.resource_claims {
        if let Some(claim_name) = rc.resource_claim_name.as_deref() {
            if claim_name.is_empty()
                || !rk_api_meta::validation::is_dns1123_subdomain(claim_name).is_empty()
            {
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
        let Some(status) = pod
            .status
            .resource_claim_statuses
            .iter()
            .find(|s| s.name == rc.name)
        else {
            return Err(FailReason::DraClaimNotCreated);
        };
        let claim_name = match status.resource_claim_name.as_deref() {
            None => continue,
            Some(n)
                if n.is_empty() || !rk_api_meta::validation::is_dns1123_subdomain(n).is_empty() =>
            {
                return Err(FailReason::DraClaimNotCreated);
            }
            Some(n) => n.to_owned(),
        };
        refs.push(PodDraClaimRef {
            pod_claim_name: rc.name.clone(),
            claim_key: format!("{ns}/{claim_name}"),
            from_template: true,
        });
    }
    Ok(refs)
}

/// `true` when `name` is eligible for DRA extended-resource mapping: either an
/// implicit `deviceclass.resource.kubernetes.io/<class>` resource or a valid
/// extended resource name (contains `/`, not under `kubernetes.io/`, not
/// `requests.*`).
fn is_dra_extended_resource_name(name: &str) -> bool {
    if name.starts_with(RESOURCE_DEVICE_CLASS_PREFIX) {
        return name.len() > RESOURCE_DEVICE_CLASS_PREFIX.len();
    }
    !name.is_empty()
        && name.contains('/')
        && !name.contains("kubernetes.io/")
        && !name.starts_with("requests.")
}

fn whole_extended_count(q: &Quantity) -> Option<u64> {
    let n = q.as_nanos_i128()?;
    if n <= 0 || n % NANO != 0 {
        return None;
    }
    u64::try_from(n / NANO).ok()
}

fn create_container_extended_request(
    container_index: usize,
    container: &Container,
    r_name: &str,
    class_name: &str,
    reusable_requests: &[Option<DraRequestInput>],
) -> (
    Option<DraRequestInput>,
    Vec<ContainerExtendedResourceRequest>,
) {
    let Some(creqs) = container.resources.requests.as_ref() else {
        return (None, Vec::new());
    };
    let Some(r_quant) = creqs.get(r_name) else {
        return (None, Vec::new());
    };
    let Some(crq) = whole_extended_count(r_quant) else {
        return (None, Vec::new());
    };
    let mut mappings = Vec::new();
    let mut sum: u64 = 0;
    for r in reusable_requests.iter().flatten() {
        let count = match &r.mode {
            DraRequestMode::Exactly(sub) => match sub.allocation_mode {
                DraAllocationMode::ExactCount(c) => c,
                DraAllocationMode::All => 0,
            },
            DraRequestMode::FirstAvailable(_) => 0,
        };
        sum = sum.saturating_add(count);
        mappings.push(ContainerExtendedResourceRequest {
            container_name: container.name.clone(),
            resource_name: r_name.to_owned(),
            request_name: r.name.clone(),
        });
        if sum >= crq {
            return (None, mappings);
        }
    }
    let mut keys: Vec<&str> = creqs.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let ridx = keys.iter().position(|k| *k == r_name).unwrap_or(0);
    let req_name = format!("container-{container_index}-request-{ridx}");
    let device_req = DraRequestInput {
        name: req_name.clone(),
        mode: DraRequestMode::Exactly(DraSubRequestInput {
            name: String::new(),
            device_class_name: class_name.to_owned(),
            cel_selectors: Vec::new(),
            allocation_mode: DraAllocationMode::ExactCount(crq.saturating_sub(sum)),
            admin_access: false,
            tolerations: Vec::new(),
            capacity_requests: Vec::new(),
            capacity_overflow: false,
        }),
    };
    mappings.push(ContainerExtendedResourceRequest {
        container_name: container.name.clone(),
        resource_name: r_name.to_owned(),
        request_name: req_name,
    });
    (Some(device_req), mappings)
}

/// Port of upstream `extendeddynamicresources.go:createRequestsAndMappings`:
/// builds per-resource `DraExtendedResourceRequest` groups and
/// `ContainerExtendedResourceRequest` mappings for every DRA-backed extended
/// resource requested by `pod`.
fn create_extended_requests_and_mappings(
    pod: &Pod,
    core: &DraState,
) -> (
    Vec<DraExtendedResourceRequest>,
    Vec<ContainerExtendedResourceRequest>,
) {
    let num_init = pod.spec.init_containers.len();
    let mut containers: Vec<&Container> =
        Vec::with_capacity(num_init + pod.spec.containers.as_deref().map_or(0, <[Container]>::len));
    for c in &pod.spec.init_containers {
        containers.push(c);
    }
    for c in pod.spec.containers.as_deref().unwrap_or(&[]) {
        containers.push(c);
    }
    let mut resource_names: Vec<String> = Vec::new();
    for c in &containers {
        let Some(reqs) = c.resources.requests.as_ref() else {
            continue;
        };
        for (name, q) in reqs {
            if is_dra_extended_resource_name(name)
                && whole_extended_count(q).is_some()
                && core.resolve_extended_resource_class(name).is_some()
                && !resource_names.contains(name)
            {
                resource_names.push(name.clone());
            }
        }
    }
    if resource_names.is_empty() {
        return (Vec::new(), Vec::new());
    }
    resource_names.sort();

    let mut long_lived_indices = Vec::with_capacity(containers.len());
    let mut short_lived_indices = Vec::with_capacity(num_init);
    for (i, c) in containers.iter().enumerate() {
        let is_init = i < num_init;
        let is_sidecar = c.restart_policy.as_deref() == Some("Always");
        if is_init && !is_sidecar {
            short_lived_indices.push(i);
        } else {
            long_lived_indices.push(i);
        }
    }

    let mut out_groups = Vec::with_capacity(resource_names.len());
    let mut all_mappings = Vec::new();
    for r_name in resource_names {
        let Some(class_name) = core.resolve_extended_resource_class(&r_name) else {
            continue;
        };
        if let Some((group, mappings)) = build_extended_resource_group(
            &containers,
            &long_lived_indices,
            &short_lived_indices,
            r_name,
            class_name.to_owned(),
        ) {
            out_groups.push(group);
            all_mappings.extend(mappings);
        }
    }
    (out_groups, all_mappings)
}

fn build_extended_resource_group(
    containers: &[&Container],
    long_lived_indices: &[usize],
    short_lived_indices: &[usize],
    r_name: String,
    class_name: String,
) -> Option<(
    DraExtendedResourceRequest,
    Vec<ContainerExtendedResourceRequest>,
)> {
    let mut long_lived_reqs: Vec<Option<DraRequestInput>> = vec![None; containers.len()];
    let mut long_lived_mappings = Vec::new();
    for &i in long_lived_indices {
        if let Some(c) = containers.get(i) {
            let (req, maps) = create_container_extended_request(i, c, &r_name, &class_name, &[]);
            if let Some(slot) = long_lived_reqs.get_mut(i) {
                *slot = req;
            }
            long_lived_mappings.extend(maps);
        }
    }
    let mut max_short: Option<(DraRequestInput, u64)> = None;
    let mut short_names: Vec<String> = Vec::new();
    let mut short_mappings = Vec::new();
    for &i in short_lived_indices {
        if let Some(c) = containers.get(i) {
            let reusable = long_lived_reqs.get(i..).unwrap_or(&[]);
            let (req, maps) =
                create_container_extended_request(i, c, &r_name, &class_name, reusable);
            if let Some(req) = req {
                let count = match &req.mode {
                    DraRequestMode::Exactly(sub) => match sub.allocation_mode {
                        DraAllocationMode::ExactCount(n) => n,
                        DraAllocationMode::All => 0,
                    },
                    DraRequestMode::FirstAvailable(_) => 0,
                };
                if !short_names.contains(&req.name) {
                    short_names.push(req.name.clone());
                }
                if max_short.as_ref().is_none_or(|(_, best)| *best < count) {
                    max_short = Some((req, count));
                }
            }
            short_mappings.extend(maps);
        }
    }
    if let Some((ref best, _)) = max_short {
        if short_names.len() > 1 {
            for m in &mut short_mappings {
                if m.request_name != best.name && short_names.contains(&m.request_name) {
                    m.request_name.clone_from(&best.name);
                }
            }
        }
    }
    let mut group_reqs = Vec::new();
    if let Some((best, _)) = max_short {
        group_reqs.push(best);
    }
    for r in long_lived_reqs.into_iter().flatten() {
        group_reqs.push(r);
    }
    group_reqs.sort_by(|a, b| a.name.cmp(&b.name));
    if group_reqs.is_empty() {
        return None;
    }
    long_lived_mappings.extend(short_mappings);
    Some((
        DraExtendedResourceRequest {
            resource_name: r_name,
            device_class_name: class_name,
            requests: group_reqs,
        },
        long_lived_mappings,
    ))
}

fn dra_request_to_api(r: &DraRequestInput) -> Option<DeviceRequest> {
    match &r.mode {
        DraRequestMode::Exactly(sub) => {
            let (allocation_mode, count) = match sub.allocation_mode {
                DraAllocationMode::ExactCount(c) => (
                    "ExactCount".to_owned(),
                    i64::try_from(c).unwrap_or(i64::MAX),
                ),
                DraAllocationMode::All => ("All".to_owned(), 0),
            };
            Some(DeviceRequest {
                name: r.name.clone(),
                exactly: Some(Box::new(ExactDeviceRequest {
                    device_class_name: sub.device_class_name.clone(),
                    allocation_mode,
                    count,
                    admin_access: sub.admin_access.then_some(true),
                    tolerations: sub.tolerations.iter().map(toleration_to_api).collect(),
                    ..ExactDeviceRequest::default()
                })),
                first_available: Vec::new(),
            })
        }
        DraRequestMode::FirstAvailable(_) => None,
    }
}

fn extended_generate_name(pod_name: &str) -> String {
    const SUFFIX: &str = "-extended-resources-";
    const MAX_PREFIX: usize = 58;
    let raw = format!("{pod_name}{SUFFIX}");
    if raw.len() <= MAX_PREFIX {
        return raw;
    }
    let keep = MAX_PREFIX.saturating_sub(SUFFIX.len());
    let mut prefix: &str = pod_name.get(..keep).unwrap_or(pod_name);
    prefix = prefix.trim_end_matches(['-', '.']);
    if prefix.is_empty() {
        "extended-resources-".to_owned()
    } else {
        format!("{prefix}{SUFFIX}")
    }
}
