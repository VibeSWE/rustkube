//! Compiled, interned [`NodeInfo`] / [`PodInfo`] plus resource accounting
//! (`resourcehelper.PodRequests` port) and taint/toleration matching.

use std::sync::Arc;

use crate::error::{Error, ErrorKind, err_cold};
use crate::input::{
    ContainerInput, LabelSelectorInput, NodeInput, NodeSelectorTermInput, PdbInput,
    PodAffinityTermInput, PodInput, PreemptionPolicy, ResourceList, TopologySpreadInput,
};
use crate::intern::{Interner, Sym, SymMarks};
use crate::selector::{AffinityTerm, LabelSelector, Labels, NodeTerm, SelOp, WeightedAffinityTerm};

/// `v1.LabelTopologyZone`.
pub const LABEL_TOPOLOGY_ZONE: &str = "topology.kubernetes.io/zone";
/// Upstream system-default `maxSkew` for `kubernetes.io/hostname`.
pub const DEFAULT_SPREAD_HOSTNAME_MAX_SKEW: i32 = 3;
/// Upstream system-default `maxSkew` for `topology.kubernetes.io/zone`.
pub const DEFAULT_SPREAD_ZONE_MAX_SKEW: i32 = 5;

/// `schedutil.DefaultMilliCPURequest` (`100m`).
pub const DEFAULT_MILLI_CPU_REQUEST: i128 = 100;
/// `schedutil.DefaultMemoryRequest` (`200Mi`).
pub const DEFAULT_MEMORY_REQUEST: i128 = 200 * 1024 * 1024;

/// Upper bound (inclusive) of every raw milli-unit input and every per-pod /
/// per-node aggregated amount the kernel represents (`2^100`, ~`1.27e30`).
///
/// Amounts are kept **exact** in `i128` up to this bound — CPU milli-units
/// are never narrowed into `i64`, so `9Pi` and `10Pi` CPU (whose milli
/// values exceed `i64::MAX`) stay distinct and a `10Pi` request never fits a
/// `9Pi` node. Inputs beyond it are rejected with
/// [`ErrorKind::InvalidInput`] instead of being clamped (clamping would make
/// two different out-of-range quantities compare equal). The bound leaves
/// `>= 2^27` headroom so node aggregates and score arithmetic
/// (`amount * 100`) never overflow `i128`.
pub const MAX_AMOUNT: i128 = 1 << 100;

/// Aggregated resource amounts in upstream `framework.Resource` units:
/// milli-CPU, and whole units (bytes / devices) for everything else.
///
/// Per-pod and per-node values are exact and within `0..=`[`MAX_AMOUNT`]
/// (larger amounts are rejected at compile time); node aggregates (sums over
/// bound + assumed pods) are exact `i128` so add / remove never saturates or
/// drifts from the full-scan oracle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceVec {
    /// `MilliCPU`.
    pub milli_cpu: i128,
    /// `Memory` (bytes).
    pub memory: i128,
    /// `EphemeralStorage` (bytes).
    pub ephemeral_storage: i128,
    /// `ScalarResources` (extended, hugepages, prefixed-native, attachable
    /// volumes), sorted by symbol.
    pub scalars: Vec<(Sym, i128)>,
}

impl ResourceVec {
    /// Amount of scalar resource `name` (`0` when absent).
    #[inline]
    #[must_use]
    pub fn scalar(&self, name: Sym) -> i128 {
        self.scalars
            .binary_search_by_key(&name, |&(k, _)| k)
            .ok()
            .and_then(|i| self.scalars.get(i))
            .map_or(0, |&(_, v)| v)
    }

    /// `self += sign * other`. Zero deltas never insert; existing scalar
    /// entries are kept at zero, so steady-state add/remove cycles (and
    /// nodes pre-seeded with their allocatable scalar keys) never reallocate.
    pub fn accumulate(&mut self, other: &Self, sign: i128) {
        self.milli_cpu = self
            .milli_cpu
            .saturating_add(other.milli_cpu.saturating_mul(sign));
        self.memory = self
            .memory
            .saturating_add(other.memory.saturating_mul(sign));
        self.ephemeral_storage = self
            .ephemeral_storage
            .saturating_add(other.ephemeral_storage.saturating_mul(sign));
        for &(name, amount) in &other.scalars {
            let delta = amount.saturating_mul(sign);
            match self.scalars.binary_search_by_key(&name, |&(k, _)| k) {
                Ok(i) => {
                    if let Some(slot) = self.scalars.get_mut(i) {
                        slot.1 = slot.1.saturating_add(delta);
                    }
                }
                Err(i) => {
                    if delta != 0 {
                        self.scalars.insert(i, (name, delta));
                    }
                }
            }
        }
    }

    /// Ensures a (zero) entry exists for every scalar key of `keys` so later
    /// [`Self::accumulate`] calls for those resources never allocate.
    pub fn ensure_scalar_keys(&mut self, keys: &Self) {
        for &(name, _) in &keys.scalars {
            if let Err(i) = self.scalars.binary_search_by_key(&name, |&(k, _)| k) {
                self.scalars.insert(i, (name, 0));
            }
        }
    }

    /// `true` when every amount is zero (upstream "pod requests nothing").
    #[inline]
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.milli_cpu == 0
            && self.memory == 0
            && self.ephemeral_storage == 0
            && self.scalars.iter().all(|&(_, v)| v == 0)
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        let Self {
            milli_cpu: _,
            memory: _,
            ephemeral_storage: _,
            scalars,
        } = self;
        for &(k, _) in scalars {
            marks.mark(k);
        }
    }

    /// Drops zero-valued scalar entries whose keys are not in `keep_keys`
    /// (preserves node-allocatable scalar keys so steady-state assume/forget
    /// remains allocation-free while allowing dead extended-resource symbols
    /// to be reclaimed).
    pub(crate) fn prune_unused_zero_scalars(&mut self, keep_keys: Option<&Self>) {
        self.scalars.retain(|&(k, v)| {
            v != 0
                || keep_keys
                    .is_some_and(|kk| kk.scalars.binary_search_by_key(&k, |&(n, _)| n).is_ok())
        });
    }
}

/// `v1helper.IsScalarResourceName`.
#[must_use]
pub fn is_scalar_resource_name(name: &str) -> bool {
    let prefixed_native = name.contains("kubernetes.io/");
    let native = !name.contains('/') || prefixed_native;
    let extended = !native && !name.starts_with("requests.");
    extended
        || prefixed_native
        || name.starts_with("hugepages-")
        || name.starts_with("attachable-volumes-")
}

/// `resourcehelper.IsSupportedPodLevelResource` (`cpu`, `memory`, hugepages).
fn is_supported_pod_level_resource(name: &str) -> bool {
    name == "cpu" || name == "memory" || name.starts_with("hugepages-")
}

/// `Quantity.Value()` of a milli-unit amount (rounded away from zero).
#[inline]
#[must_use]
pub const fn milli_to_value(milli: i128) -> i128 {
    let q = milli / 1000;
    let r = milli % 1000;
    if r > 0 {
        q + 1
    } else if r < 0 {
        q - 1
    } else {
        q
    }
}

/// Checks that an aggregated amount is representable (`0..=`[`MAX_AMOUNT`]);
/// out-of-range magnitudes are a typed [`ErrorKind::InvalidInput`] error
/// (never clamped: clamping would alias distinct quantities).
#[inline]
fn checked_amount(v: i128, resource: Sym, interner: &Interner) -> Result<i128, Error> {
    if (0..=MAX_AMOUNT).contains(&v) {
        Ok(v)
    } else {
        Err(err_out_of_range(interner.resolve(resource), v))
    }
}

#[cold]
#[inline(never)]
fn err_out_of_range(resource: &str, v: i128) -> Error {
    err_cold(
        ErrorKind::InvalidInput,
        format!(
            "{resource} amount {v} is outside the kernel's exact range 0..={MAX_AMOUNT} (milli-units)"
        ),
    )
}

type MilliList = Vec<(Sym, i128)>;

fn list_get(list: &[(Sym, i128)], k: Sym) -> Option<i128> {
    list.iter().find(|(n, _)| *n == k).map(|&(_, v)| v)
}

fn list_add(dst: &mut MilliList, src: &[(Sym, i128)]) {
    for &(k, v) in src {
        if let Some(slot) = dst.iter_mut().find(|(n, _)| *n == k) {
            slot.1 = slot.1.saturating_add(v);
        } else {
            dst.push((k, v));
        }
    }
}

fn list_max(dst: &mut MilliList, src: &[(Sym, i128)]) {
    for &(k, v) in src {
        if let Some(slot) = dst.iter_mut().find(|(n, _)| *n == k) {
            if v > slot.1 {
                slot.1 = v;
            }
        } else {
            dst.push((k, v));
        }
    }
}

fn intern_list(interner: &mut Interner, list: &[(String, i128)]) -> MilliList {
    let mut out: MilliList = Vec::with_capacity(list.len());
    for (name, milli) in list {
        let k = interner.intern(name);
        list_add(&mut out, &[(k, *milli)]);
    }
    out
}

/// Per-container requests: `max(spec.requests, status.allocatedResources,
/// status.resources.requests)` per resource (upstream `PodRequests` with
/// `UseStatusResources`, in-place resize), then `NonMissingContainerRequests`
/// defaults.
fn container_requests(interner: &mut Interner, c: &ContainerInput, non_missing: bool) -> MilliList {
    let mut out = intern_list(interner, &c.requests);
    let allocated = intern_list(interner, &c.allocated);
    list_max(&mut out, &allocated);
    let status = intern_list(interner, &c.status_requests);
    list_max(&mut out, &status);
    if non_missing {
        if list_get(&out, Sym::CPU).is_none() {
            out.push((Sym::CPU, DEFAULT_MILLI_CPU_REQUEST));
        }
        if list_get(&out, Sym::MEMORY).is_none() {
            out.push((Sym::MEMORY, DEFAULT_MEMORY_REQUEST.saturating_mul(1000)));
        }
    }
    out
}

/// Port of `resourcehelper.PodRequests` in milli-units: app containers summed,
/// sidecar (`restartPolicy: Always`) init containers accumulated, regular init
/// containers max'd against (their request + preceding sidecars), pod-level
/// `spec.resources.requests` (max'd with pod-level resize status) override
/// for supported resources, plus overhead.
fn pod_requests_milli(interner: &mut Interner, pod: &PodInput, non_missing: bool) -> MilliList {
    let mut reqs: MilliList = Vec::new();
    for c in &pod.containers {
        let cr = container_requests(interner, c, non_missing);
        list_add(&mut reqs, &cr);
    }
    let mut restartable: MilliList = Vec::new();
    let mut init: MilliList = Vec::new();
    for c in &pod.init_containers {
        let cr = container_requests(interner, c, non_missing);
        if c.sidecar {
            list_add(&mut reqs, &cr);
            list_add(&mut restartable, &cr);
            list_max(&mut init, &restartable);
        } else {
            let mut tmp = cr;
            list_add(&mut tmp, &restartable);
            list_max(&mut init, &tmp);
        }
    }
    list_max(&mut reqs, &init);
    let pod_level_set = pod
        .pod_requests
        .iter()
        .any(|(n, _)| is_supported_pod_level_resource(n));
    if pod_level_set {
        // Effective spec request, per resource: the pod-level
        // `spec.resources.requests` value where one is set (supported
        // resources only), otherwise the container aggregate above.
        let pod_level = intern_list(interner, &pod.pod_requests);
        for (k, milli) in pod_level {
            if is_supported_pod_level_resource(interner.resolve(k)) {
                if let Some(slot) = reqs.iter_mut().find(|(n, _)| *n == k) {
                    slot.1 = milli;
                } else {
                    reqs.push((k, milli));
                }
            }
        }
        // Pod-level resize status (`status.allocatedResources` /
        // `status.resources.requests`) is max'd in **per resource** — it
        // never overwrites the effective spec request, so an old, smaller
        // pod-status memory allocation cannot undercharge container memory
        // when only pod-level CPU is set.
        let status = intern_list(interner, &pod.status_pod_requests);
        for (k, milli) in status {
            if is_supported_pod_level_resource(interner.resolve(k)) {
                list_max(&mut reqs, &[(k, milli)]);
            }
        }
    }
    let overhead = intern_list(interner, &pod.overhead);
    list_add(&mut reqs, &overhead);
    reqs
}

/// Converts a milli-unit list into a [`ResourceVec`] (`framework.Resource.Add`)
/// keeping every amount exact; an aggregate outside `0..=`[`MAX_AMOUNT`] is
/// an [`ErrorKind::InvalidInput`] error. Returns
/// `(resources, allowed_pod_number)`; the pod count stays exact `i128`
/// (never clamped, so `2^63` and `2^63 + 1` stay distinct).
fn to_resource_vec(
    interner: &Interner,
    list: &[(Sym, i128)],
) -> Result<(ResourceVec, i128), Error> {
    let mut r = ResourceVec::default();
    let mut pods = 0i128;
    for &(k, milli) in list {
        match k {
            Sym::CPU => {
                r.milli_cpu = checked_amount(r.milli_cpu.saturating_add(milli), k, interner)?;
            }
            Sym::MEMORY => {
                r.memory =
                    checked_amount(r.memory.saturating_add(milli_to_value(milli)), k, interner)?;
            }
            Sym::EPHEMERAL_STORAGE => {
                r.ephemeral_storage = checked_amount(
                    r.ephemeral_storage.saturating_add(milli_to_value(milli)),
                    k,
                    interner,
                )?;
            }
            Sym::PODS => {
                pods = checked_amount(pods.saturating_add(milli_to_value(milli)), k, interner)?;
            }
            _ => {
                if is_scalar_resource_name(interner.resolve(k)) {
                    let v = checked_amount(milli_to_value(milli), k, interner)?;
                    match r.scalars.binary_search_by_key(&k, |&(n, _)| n) {
                        Ok(i) => {
                            if let Some(slot) = r.scalars.get_mut(i) {
                                slot.1 = checked_amount(slot.1.saturating_add(v), k, interner)?;
                            }
                        }
                        Err(i) => r.scalars.insert(i, (k, v)),
                    }
                }
            }
        }
    }
    Ok((r, pods))
}

/// First negative or out-of-range (`> MAX_AMOUNT`) amount in `lists`, if any.
fn first_invalid<'a>(lists: impl IntoIterator<Item = &'a ResourceList>) -> Option<(&'a str, i128)> {
    lists
        .into_iter()
        .flat_map(|l| l.iter())
        .find(|(_, v)| !(0..=MAX_AMOUNT).contains(v))
        .map(|(n, v)| (n.as_str(), *v))
}

/// Rejects negative requests / overhead / resize status amounts
/// (`ErrorKind::InvalidInput`): they would otherwise *subtract* from node
/// usage and let other pods over-commit. Magnitudes beyond [`MAX_AMOUNT`]
/// are rejected too (never clamped).
pub(crate) fn validate_pod(pod: &PodInput) -> Result<(), Error> {
    let containers = pod.containers.iter().chain(pod.init_containers.iter());
    let lists = containers
        .flat_map(|c| [&c.requests, &c.allocated, &c.status_requests])
        .chain([&pod.pod_requests, &pod.status_pod_requests, &pod.overhead]);
    match first_invalid(lists) {
        None => Ok(()),
        Some((name, v)) => Err(err_invalid_amount(
            "pod",
            &pod.namespace,
            &pod.name,
            name,
            v,
        )),
    }
}

/// Rejects negative / out-of-range node capacities (`ErrorKind::InvalidInput`).
pub(crate) fn validate_node(node: &NodeInput) -> Result<(), Error> {
    match first_invalid([&node.allocatable]) {
        None => Ok(()),
        Some((name, v)) => Err(err_invalid_amount("node", "", &node.name, name, v)),
    }
}

#[cold]
#[inline(never)]
fn err_invalid_amount(kind: &str, ns: &str, name: &str, resource: &str, v: i128) -> Error {
    let detail = if v < 0 {
        format!("{kind} {ns}/{name}: negative {resource} quantity is invalid")
    } else {
        format!(
            "{kind} {ns}/{name}: {resource} quantity {v} (milli-units) exceeds the kernel's exact range 0..={MAX_AMOUNT}"
        )
    };
    err_cold(ErrorKind::InvalidInput, detail)
}

/// Compiled `v1.Taint`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Taint {
    /// Key.
    pub key: Sym,
    /// Value.
    pub value: Sym,
    /// Effect.
    pub effect: Sym,
}

/// Toleration operator.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TolOp {
    /// `Equal` (or empty).
    Equal,
    /// `Exists`.
    Exists,
    /// Unknown operator (tolerates nothing).
    Invalid,
}

/// Compiled `v1.Toleration`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Toleration {
    /// Key (`EMPTY` = any key).
    pub key: Sym,
    /// Operator.
    pub op: TolOp,
    /// Value.
    pub value: Sym,
    /// Effect (`EMPTY` = any effect).
    pub effect: Sym,
}

impl Toleration {
    /// Upstream `Toleration.ToleratesTaint`.
    #[inline]
    #[must_use]
    pub fn tolerates(&self, taint: &Taint) -> bool {
        if !self.effect.is_empty() && self.effect != taint.effect {
            return false;
        }
        if !self.key.is_empty() && self.key != taint.key {
            return false;
        }
        match self.op {
            TolOp::Equal => self.value == taint.value,
            TolOp::Exists => true,
            TolOp::Invalid => false,
        }
    }
}

/// `v1helper.TolerationsTolerateTaint`.
#[inline]
#[must_use]
pub fn tolerations_tolerate(tolerations: &[Toleration], taint: &Taint) -> bool {
    tolerations.iter().any(|t| t.tolerates(taint))
}

/// Interned, sanitized host port (`""` IP -> `0.0.0.0`, `""` protocol -> `TCP`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HostPort {
    /// Host IP.
    pub ip: Sym,
    /// Protocol.
    pub protocol: Sym,
    /// Host port (`> 0`).
    pub port: i32,
}

const _: () = assert!(core::mem::size_of::<HostPort>() <= 12);
const _: () = assert!(core::mem::size_of::<Taint>() <= 12);
const _: () = assert!(core::mem::size_of::<Toleration>() <= 24);
const _: () = assert!(core::mem::size_of::<ResourceVec>() <= 80);

/// Compiled `v1.Node` scheduling state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    /// Node name.
    pub name: Sym,
    /// Labels.
    pub labels: Labels,
    /// Taints.
    pub taints: Box<[Taint]>,
    /// `spec.unschedulable`.
    pub unschedulable: bool,
    /// `status.allocatable`.
    pub allocatable: ResourceVec,
    /// `status.allocatable.pods`, exact (`0..=`[`MAX_AMOUNT`]; never
    /// clamped to `i64`).
    pub allowed_pods: i128,
}

impl NodeInfo {
    /// Compiles a [`NodeInput`]; negative capacities are rejected
    /// ([`ErrorKind::InvalidInput`]).
    pub fn compile(interner: &mut Interner, node: &NodeInput) -> Result<Self, Error> {
        validate_node(node)?;
        let name = interner.intern(&node.name);
        let labels = Labels::compile(interner, &node.labels);
        let taints: Vec<Taint> = node
            .taints
            .iter()
            .map(|t| Taint {
                key: interner.intern(&t.key),
                value: interner.intern(&t.value),
                effect: interner.intern(&t.effect),
            })
            .collect();
        let alloc = intern_list(interner, &node.allocatable);
        let (allocatable, allowed_pods) = to_resource_vec(interner, &alloc)?;
        Ok(Self {
            name,
            labels,
            taints: taints.into_boxed_slice(),
            unschedulable: node.unschedulable,
            allocatable,
            allowed_pods,
        })
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        let Self {
            name,
            labels,
            taints,
            unschedulable: _,
            allocatable,
            allowed_pods: _,
        } = self;
        marks.mark(*name);
        labels.mark_syms(marks);
        for t in taints {
            let Taint { key, value, effect } = *t;
            marks.mark(key);
            marks.mark(value);
            marks.mark(effect);
        }
        allocatable.mark_syms(marks);
    }
}

/// Compiled topology spread constraint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpreadConstraint {
    /// `maxSkew`.
    pub max_skew: i32,
    /// `topologyKey`.
    pub topology_key: Sym,
    /// `DoNotSchedule` (`true`) vs `ScheduleAnyway` (`false`).
    pub hard: bool,
    /// Selector (with `matchLabelKeys` merged).
    pub selector: LabelSelector,
    /// `minDomains` (default 1).
    pub min_domains: i32,
    /// `nodeAffinityPolicy == Honor` (default).
    pub honor_node_affinity: bool,
    /// `nodeTaintsPolicy == Honor` (default `Ignore`).
    pub honor_node_taints: bool,
}

/// Compiled `policy/v1` `PodDisruptionBudget` used by `DefaultPreemption`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbInfo {
    /// `namespace/name` cache key.
    pub key: Arc<str>,
    /// `metadata.uid`.
    pub uid: Box<str>,
    /// Namespace.
    pub namespace: Sym,
    /// Compiled `spec.selector`.
    pub selector: LabelSelector,
    /// `status.disruptionsAllowed`.
    pub disruptions_allowed: i32,
    /// `status.disruptedPods` pod names.
    pub disrupted_pods: Box<[Box<str>]>,
}

impl PdbInfo {
    /// Compiles a [`PdbInput`] against `interner`.
    #[must_use]
    pub fn compile(interner: &mut Interner, pdb: &PdbInput) -> Self {
        Self {
            key: Arc::from(pdb.key()),
            uid: pdb.uid.as_str().into(),
            namespace: interner.intern(&pdb.namespace),
            selector: LabelSelector::compile(interner, pdb.selector.as_ref()),
            disruptions_allowed: pdb.disruptions_allowed,
            disrupted_pods: pdb
                .disrupted_pods
                .iter()
                .map(|n| Box::<str>::from(n.as_str()))
                .collect(),
        }
    }

    /// `true` when this PDB selects `pod` (same namespace and label selector
    /// matches).
    #[inline]
    #[must_use]
    pub fn matches_pod(&self, pod: &PodInfo, interner: &Interner) -> bool {
        self.namespace == pod.namespace && self.selector.matches(&pod.labels, interner)
    }

    /// Upstream `filterPodsWithPDBViolation` match: an empty selector or an
    /// unlabeled pod never counts, and a pod already listed in
    /// `status.disruptedPods` is not decremented again.
    #[must_use]
    pub fn counts_for_preemption(&self, pod: &PodInfo, interner: &Interner) -> bool {
        !pod.labels.is_empty()
            && !self.selector.is_empty()
            && self.matches_pod(pod, interner)
            && !self.disrupted_pods.iter().any(|n| **n == *pod.name())
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        let Self {
            key: _,
            uid: _,
            namespace,
            selector,
            disruptions_allowed: _,
            disrupted_pods: _,
        } = self;
        marks.mark(*namespace);
        selector.mark_syms(marks);
    }
}

/// Compiled, immutable `v1.Pod` scheduling state (shared as `Arc<PodInfo>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodInfo {
    /// `namespace/name` cache key (not interned: pod names churn).
    pub key: Arc<str>,
    /// `metadata.uid`.
    pub uid: Box<str>,
    /// Namespace.
    pub namespace: Sym,
    /// Labels.
    pub labels: Labels,
    /// `deletionTimestamp != nil`.
    pub terminating: bool,
    /// `DisruptionTarget=True` with reason `PreemptionByScheduler`.
    pub preempted_by_scheduler: bool,
    /// Mirror (static) pod: never a preemption victim.
    pub mirror: bool,
    /// `spec.nodeName`.
    pub node_name: Sym,
    /// `spec.priority`.
    pub priority: i32,
    /// `spec.preemptionPolicy`.
    pub preemption_policy: PreemptionPolicy,
    /// `status.startTime` as Unix epoch seconds (`None` = not yet started).
    pub start_time_secs: Option<i64>,
    /// `status.nominatedNodeName` ([`Sym::EMPTY`] when unset).
    pub nominated_node: Sym,
    /// Exact requests (`PodRequests` incl. overhead and resize status).
    pub requests: ResourceVec,
    /// Non-zero CPU request (defaults `100m` for containers without one).
    pub non_zero_cpu: i128,
    /// Non-zero memory request (defaults `200Mi`).
    pub non_zero_mem: i128,
    /// Host ports (sidecar init containers first, then app containers).
    pub host_ports: Box<[HostPort]>,
    /// `spec.nodeSelector` (sorted).
    pub node_selector: Box<[(Sym, Sym)]>,
    /// Required node affinity terms (`None` term = never matches).
    pub required_node_affinity: Option<Box<[Option<NodeTerm>]>>,
    /// Preferred node affinity `(weight, term)` (zero-weight and empty terms
    /// dropped, like `nodeaffinity.NewPreferredSchedulingTerms`).
    pub preferred_node_affinity: Box<[(i32, NodeTerm)]>,
    /// A non-empty preferred node affinity term failed to parse (e.g. a
    /// non-integer `Gt`/`Lt` operand): upstream `NodeAffinity.PreScore`
    /// returns an error status, failing the cycle whenever scoring runs.
    pub preferred_node_affinity_invalid: bool,
    /// Every required node selector term pins `metadata.name In` sets whose
    /// per-term intersections are all empty: upstream `NodeAffinity.PreFilter`
    /// rejects with `pod affinity terms conflict` (UnschedulableAndUnresolvable).
    pub node_name_conflict: bool,
    /// Tolerations.
    pub tolerations: Box<[Toleration]>,
    /// Pod tolerates `node.kubernetes.io/unschedulable:NoSchedule`.
    pub tolerates_unschedulable: bool,
    /// Required pod affinity terms.
    pub required_affinity: Box<[AffinityTerm]>,
    /// Required pod anti-affinity terms.
    pub required_anti_affinity: Box<[AffinityTerm]>,
    /// Preferred pod affinity terms.
    pub preferred_affinity: Box<[WeightedAffinityTerm]>,
    /// Preferred pod anti-affinity terms.
    pub preferred_anti_affinity: Box<[WeightedAffinityTerm]>,
    /// Topology spread constraints (hard and soft).
    pub spread: Box<[SpreadConstraint]>,
    /// `spread` holds the upstream system-default constraints (the pod set
    /// none): PreScore then does not ignore nodes missing topology keys.
    pub spread_system_defaulted: bool,
}

impl PodInfo {
    /// `metadata.name` (the part of [`Self::key`] after `namespace/`).
    #[must_use]
    pub fn name(&self) -> &str {
        self.key.split_once('/').map_or(&*self.key, |(_, n)| n)
    }

    /// Compiles a [`PodInput`]; negative resource amounts are rejected
    /// ([`ErrorKind::InvalidInput`]).
    pub fn compile(interner: &mut Interner, pod: &PodInput) -> Result<Self, Error> {
        validate_pod(pod)?;
        let namespace = interner.intern(&pod.namespace);
        let labels = Labels::compile(interner, &pod.labels);
        let exact = pod_requests_milli(interner, pod, false);
        let (requests, _) = to_resource_vec(interner, &exact)?;
        let non_zero = pod_requests_milli(interner, pod, true);
        let non_zero_cpu = checked_amount(
            list_get(&non_zero, Sym::CPU).unwrap_or(0),
            Sym::CPU,
            interner,
        )?;
        let non_zero_mem = checked_amount(
            milli_to_value(list_get(&non_zero, Sym::MEMORY).unwrap_or(0)),
            Sym::MEMORY,
            interner,
        )?;
        let tolerations: Vec<Toleration> = pod
            .tolerations
            .iter()
            .map(|t| Toleration {
                key: interner.intern(&t.key),
                op: match t.operator.as_str() {
                    "" | "Equal" => TolOp::Equal,
                    "Exists" => TolOp::Exists,
                    _ => TolOp::Invalid,
                },
                value: interner.intern(&t.value),
                effect: interner.intern(&t.effect),
            })
            .collect();
        let unschedulable_taint = Taint {
            key: Sym::TAINT_UNSCHEDULABLE,
            value: Sym::EMPTY,
            effect: Sym::NO_SCHEDULE,
        };
        let tolerates_unschedulable = tolerations_tolerate(&tolerations, &unschedulable_taint);
        let mut node_selector: Vec<(Sym, Sym)> = pod
            .node_selector
            .iter()
            .map(|(k, v)| (interner.intern(k), interner.intern(v)))
            .collect();
        node_selector.sort_unstable();
        let required_node_affinity = pod.required_node_affinity.as_ref().map(|terms| {
            terms
                .iter()
                .map(|t| NodeTerm::compile(interner, t))
                .collect::<Vec<_>>()
                .into_boxed_slice()
        });
        let mut preferred_node_affinity_invalid = false;
        let mut preferred_node_affinity: Vec<(i32, NodeTerm)> = Vec::new();
        for (w, t) in &pod.preferred_node_affinity {
            if *w == 0 || (t.match_expressions.is_empty() && t.match_fields.is_empty()) {
                continue;
            }
            match NodeTerm::compile(interner, t) {
                Some(term) => preferred_node_affinity.push((*w, term)),
                None => preferred_node_affinity_invalid = true,
            }
        }
        let node_name_conflict = pod
            .required_node_affinity
            .as_deref()
            .is_some_and(node_name_terms_conflict);
        let mut ctx = TermCtx {
            interner,
            namespace,
            labels: &labels,
        };
        let required_affinity = ctx.terms(&pod.pod_affinity.required);
        let required_anti_affinity = ctx.terms(&pod.pod_anti_affinity.required);
        let preferred_affinity = ctx.weighted(&pod.pod_affinity.preferred);
        let preferred_anti_affinity = ctx.weighted(&pod.pod_anti_affinity.preferred);
        let mut spread: Vec<SpreadConstraint> = pod
            .topology_spread
            .iter()
            .filter_map(|c| ctx.spread(c))
            .collect();
        let mut spread_system_defaulted = false;
        if pod.topology_spread.is_empty() {
            if let Some(defaults) = ctx.default_spread(pod.default_spread_selector.as_ref()) {
                spread = defaults;
                spread_system_defaulted = true;
            }
        }
        let host_ports = compile_host_ports(interner, pod);
        Ok(Self {
            key: Arc::from(pod.key()),
            uid: pod.uid.as_str().into(),
            namespace,
            terminating: pod.terminating,
            preempted_by_scheduler: pod.preempted_by_scheduler,
            mirror: pod.mirror,
            node_name: interner.intern(&pod.node_name),
            priority: pod.priority,
            preemption_policy: pod.preemption_policy,
            start_time_secs: pod.start_time_secs,
            nominated_node: interner.intern(&pod.nominated_node_name),
            requests,
            non_zero_cpu,
            non_zero_mem,
            host_ports,
            node_selector: node_selector.into_boxed_slice(),
            required_node_affinity,
            preferred_node_affinity: preferred_node_affinity.into_boxed_slice(),
            preferred_node_affinity_invalid,
            node_name_conflict,
            tolerations: tolerations.into_boxed_slice(),
            tolerates_unschedulable,
            required_affinity,
            required_anti_affinity,
            preferred_affinity,
            preferred_anti_affinity,
            spread: spread.into_boxed_slice(),
            spread_system_defaulted,
            labels,
        })
    }

    /// Namespace symbol.
    #[inline]
    #[must_use]
    pub fn namespace(&self) -> Sym {
        self.namespace
    }

    /// `true` when the pod carries required pod anti-affinity terms.
    #[inline]
    #[must_use]
    pub fn has_required_anti_affinity(&self) -> bool {
        !self.required_anti_affinity.is_empty()
    }

    /// `true` when the pod carries any pod (anti-)affinity term.
    #[inline]
    #[must_use]
    pub fn has_affinity(&self) -> bool {
        !(self.required_affinity.is_empty()
            && self.required_anti_affinity.is_empty()
            && self.preferred_affinity.is_empty()
            && self.preferred_anti_affinity.is_empty())
    }

    /// `nodeaffinity.GetRequiredNodeAffinity(pod).Match(node)`:
    /// `spec.nodeSelector` AND (any required node selector term).
    #[inline]
    #[must_use]
    pub fn matches_required_node_affinity(&self, node: &NodeInfo, interner: &Interner) -> bool {
        let selector_ok = self
            .node_selector
            .iter()
            .all(|&(k, v)| node.labels.get(k) == Some(v));
        if !selector_ok {
            return false;
        }
        match &self.required_node_affinity {
            None => true,
            Some(terms) => terms.iter().any(|t| {
                t.as_ref()
                    .is_some_and(|t| t.matches(&node.labels, node.name, interner))
            }),
        }
    }

    /// First `NoSchedule`/`NoExecute` taint of `node` the pod does not tolerate.
    #[inline]
    #[must_use]
    pub fn untolerated_filter_taint(&self, node: &NodeInfo) -> Option<Taint> {
        node.taints
            .iter()
            .find(|t| {
                (t.effect == Sym::NO_SCHEDULE || t.effect == Sym::NO_EXECUTE)
                    && !tolerations_tolerate(&self.tolerations, t)
            })
            .copied()
    }

    pub(crate) fn mark_syms(&self, marks: &mut SymMarks) {
        let Self {
            key: _,
            uid: _,
            namespace,
            labels,
            terminating: _,
            preempted_by_scheduler: _,
            mirror: _,
            node_name,
            priority: _,
            preemption_policy: _,
            start_time_secs: _,
            nominated_node,
            requests,
            non_zero_cpu: _,
            non_zero_mem: _,
            host_ports,
            node_selector,
            required_node_affinity,
            preferred_node_affinity,
            preferred_node_affinity_invalid: _,
            node_name_conflict: _,
            tolerations,
            tolerates_unschedulable: _,
            required_affinity,
            required_anti_affinity,
            preferred_affinity,
            preferred_anti_affinity,
            spread,
            spread_system_defaulted: _,
        } = self;
        marks.mark(*namespace);
        labels.mark_syms(marks);
        marks.mark(*node_name);
        marks.mark(*nominated_node);
        requests.mark_syms(marks);
        for hp in host_ports {
            let HostPort {
                ip,
                protocol,
                port: _,
            } = *hp;
            marks.mark(ip);
            marks.mark(protocol);
        }
        for &(k, v) in node_selector {
            marks.mark(k);
            marks.mark(v);
        }
        if let Some(terms) = required_node_affinity {
            for t in terms.iter().flatten() {
                t.mark_syms(marks);
            }
        }
        for (_, t) in preferred_node_affinity {
            t.mark_syms(marks);
        }
        for tol in tolerations {
            let Toleration {
                key,
                op: _,
                value,
                effect,
            } = *tol;
            marks.mark(key);
            marks.mark(value);
            marks.mark(effect);
        }
        for t in required_affinity {
            t.mark_syms(marks);
        }
        for t in required_anti_affinity {
            t.mark_syms(marks);
        }
        for wt in preferred_affinity {
            wt.term.mark_syms(marks);
        }
        for wt in preferred_anti_affinity {
            wt.term.mark_syms(marks);
        }
        for c in spread {
            let SpreadConstraint {
                max_skew: _,
                topology_key,
                hard: _,
                selector,
                min_domains: _,
                honor_node_affinity: _,
                honor_node_taints: _,
            } = c;
            marks.mark(*topology_key);
            selector.mark_syms(marks);
        }
    }
}

struct TermCtx<'a> {
    interner: &'a mut Interner,
    namespace: Sym,
    labels: &'a Labels,
}

impl TermCtx<'_> {
    /// Compiles the **admitted** `labelSelector` only: `matchLabelKeys` /
    /// `mismatchLabelKeys` were merged once at admission
    /// ([`PodInput::admit_match_label_keys`]) and are never re-merged from the
    /// pod's mutable live labels (upstream consumes the admitted selector).
    fn term(&mut self, t: &PodAffinityTermInput) -> AffinityTerm {
        let selector = LabelSelector::compile(self.interner, t.label_selector.as_ref());
        let mut namespaces: Vec<Sym> = t
            .namespaces
            .iter()
            .map(|n| self.interner.intern(n))
            .collect();
        if namespaces.is_empty() && t.namespace_selector.is_none() {
            namespaces.push(self.namespace);
        }
        namespaces.sort_unstable();
        namespaces.dedup();
        AffinityTerm {
            selector,
            namespaces: namespaces.into_boxed_slice(),
            ns_selector: LabelSelector::compile(self.interner, t.namespace_selector.as_ref()),
            topology_key: self.interner.intern(&t.topology_key),
        }
    }

    fn terms(&mut self, terms: &[PodAffinityTermInput]) -> Box<[AffinityTerm]> {
        terms.iter().map(|t| self.term(t)).collect()
    }

    fn weighted(&mut self, terms: &[(i32, PodAffinityTermInput)]) -> Box<[WeightedAffinityTerm]> {
        terms
            .iter()
            .map(|(w, t)| WeightedAffinityTerm {
                weight: *w,
                term: self.term(t),
            })
            .collect()
    }

    fn spread(&mut self, c: &TopologySpreadInput) -> Option<SpreadConstraint> {
        let hard = match c.when_unsatisfiable.as_str() {
            "DoNotSchedule" => true,
            "ScheduleAnyway" => false,
            _ => return None,
        };
        let mut selector = LabelSelector::compile(self.interner, c.label_selector.as_ref());
        selector.merge_label_keys(self.interner, &c.match_label_keys, self.labels, SelOp::In);
        Some(SpreadConstraint {
            max_skew: c.max_skew,
            topology_key: self.interner.intern(&c.topology_key),
            hard,
            selector,
            min_domains: c.min_domains.unwrap_or(1),
            honor_node_affinity: c.node_affinity_policy.as_deref() != Some("Ignore"),
            honor_node_taints: c.node_taints_policy.as_deref() == Some("Honor"),
        })
    }

    /// Upstream `buildDefaultConstraints` with `systemDefaultConstraints`
    /// (`ScheduleAnyway`: hostname maxSkew 3, zone maxSkew 5) over the
    /// Service / controller-derived selector; `None` when the selector is
    /// absent or empty (`selector.Empty()`).
    fn default_spread(
        &mut self,
        sel: Option<&LabelSelectorInput>,
    ) -> Option<Vec<SpreadConstraint>> {
        let selector = LabelSelector::compile(self.interner, Some(sel?));
        if selector.is_empty() || matches!(selector, LabelSelector::Nothing) {
            return None;
        }
        let zone = self.interner.intern(LABEL_TOPOLOGY_ZONE);
        let mk = |key: Sym, max_skew: i32, selector: LabelSelector| SpreadConstraint {
            max_skew,
            topology_key: key,
            hard: false,
            selector,
            min_domains: 1,
            honor_node_affinity: true,
            honor_node_taints: false,
        };
        Some(vec![
            mk(
                Sym::LABEL_HOSTNAME,
                DEFAULT_SPREAD_HOSTNAME_MAX_SKEW,
                selector.clone(),
            ),
            mk(zone, DEFAULT_SPREAD_ZONE_MAX_SKEW, selector),
        ])
    }
}

/// Upstream `NodeAffinity.PreFilter` node-name analysis: every term pins
/// `metadata.name In` value sets (ANDed within a term), and the union of the
/// per-term intersections is empty.
fn node_name_terms_conflict(terms: &[NodeSelectorTermInput]) -> bool {
    if terms.is_empty() {
        return false;
    }
    let mut any_name = false;
    for t in terms {
        let mut term_names: Option<Vec<&str>> = None;
        for r in &t.match_fields {
            if r.key != "metadata.name" || r.operator != "In" {
                continue;
            }
            let values: Vec<&str> = r.values.iter().map(String::as_str).collect();
            term_names = Some(match term_names {
                None => values,
                Some(prev) => prev.into_iter().filter(|v| values.contains(v)).collect(),
            });
        }
        match term_names {
            // A term without a `metadata.name` field admits every node.
            None => return false,
            Some(names) => any_name |= !names.is_empty(),
        }
    }
    !any_name
}

fn compile_host_ports(interner: &mut Interner, pod: &PodInput) -> Box<[HostPort]> {
    let sidecars = pod.init_containers.iter().filter(|c| c.sidecar);
    let mut out = Vec::new();
    for c in sidecars.chain(pod.containers.iter()) {
        for p in &c.host_ports {
            if p.host_port <= 0 {
                continue;
            }
            let ip = if p.host_ip.is_empty() {
                Sym::BIND_ALL_IP
            } else {
                interner.intern(&p.host_ip)
            };
            let protocol = if p.protocol.is_empty() {
                Sym::TCP
            } else {
                interner.intern(&p.protocol)
            };
            out.push(HostPort {
                ip,
                protocol,
                port: p.host_port,
            });
        }
    }
    out.into_boxed_slice()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::input::{ContainerInput, units};

    fn c(cpu: i128, mem: i64, sidecar: bool) -> ContainerInput {
        ContainerInput {
            requests: vec![("cpu".into(), cpu), ("memory".into(), units(mem))],
            sidecar,
            ..ContainerInput::default()
        }
    }

    #[test]
    fn init_max_vs_sidecar_sum() {
        let mut i = Interner::new();
        let mut p = PodInput::new("ns", "p");
        p.containers = vec![c(100, 100, false), c(200, 50, false)];
        // regular init 500 cpu; then sidecar 50; then regular init 400 (+50 sidecar = 450)
        p.init_containers = vec![c(500, 10, false), c(50, 20, true), c(400, 10, false)];
        let info = PodInfo::compile(&mut i, &p).unwrap();
        // app sum 300 + sidecar 50 = 350; init max = max(500, 50, 450) = 500
        assert_eq!(info.requests.milli_cpu, 500);
        // memory: app 150 + sidecar 20 = 170; init max(10, 20, 30) = 30 -> 170
        assert_eq!(info.requests.memory, 170);
    }

    #[test]
    fn pod_level_overrides_and_overhead() {
        let mut i = Interner::new();
        let mut p = PodInput::new("ns", "p").request(100, 100);
        p.pod_requests = vec![("cpu".into(), 1000)];
        p.overhead = vec![("cpu".into(), 10), ("memory".into(), units(5))];
        let info = PodInfo::compile(&mut i, &p).unwrap();
        assert_eq!(info.requests.milli_cpu, 1010);
        assert_eq!(info.requests.memory, 105);
    }

    #[test]
    fn resize_status_takes_max_of_spec_allocated_and_actuated() {
        let mut i = Interner::new();
        let mut p = PodInput::new("ns", "p").request(200, 100);
        if let Some(c0) = p.containers.first_mut() {
            c0.allocated = vec![("cpu".into(), 900)];
            c0.status_requests = vec![("cpu".into(), 700), ("memory".into(), units(400))];
        }
        let info = PodInfo::compile(&mut i, &p).unwrap();
        assert_eq!(info.requests.milli_cpu, 900);
        assert_eq!(info.requests.memory, 400);
        assert_eq!(info.non_zero_cpu, 900);
        // Pod-level resize status is max'd into pod-level requests.
        let mut p = PodInput::new("ns", "q").request(100, 100);
        p.pod_requests = vec![("cpu".into(), 500)];
        p.status_pod_requests = vec![("cpu".into(), 800)];
        assert_eq!(
            PodInfo::compile(&mut i, &p).unwrap().requests.milli_cpu,
            800
        );
    }

    /// P1.5: pod-level resize status is max'd per resource and never
    /// overwrites container memory when only pod-level CPU is set.
    #[test]
    fn pod_level_cpu_with_old_pod_status_memory_charges_container_memory() {
        const GIB: i64 = 1 << 30;
        let mut i = Interner::new();
        let mut p = PodInput::new("ns", "p").request(500, 3 * GIB);
        p.pod_requests = vec![("cpu".into(), 2000)];
        // Old pod-level status allocation: 1 GiB memory, 1 cpu.
        p.status_pod_requests = vec![("cpu".into(), 1000), ("memory".into(), units(GIB))];
        let info = PodInfo::compile(&mut i, &p).unwrap();
        assert_eq!(info.requests.memory, i128::from(3 * GIB), "charged 3 GiB");
        assert_eq!(info.requests.milli_cpu, 2000);
        // A larger pod-status allocation still wins per resource.
        p.status_pod_requests = vec![("cpu".into(), 4000), ("memory".into(), units(4 * GIB))];
        let info = PodInfo::compile(&mut i, &p).unwrap();
        assert_eq!(info.requests.memory, i128::from(4 * GIB));
        assert_eq!(info.requests.milli_cpu, 4000);
    }

    #[test]
    fn huge_quantities_keep_precision_and_negatives_are_rejected() {
        let mut i = Interner::new();
        let pi: i128 = 1 << 50;
        let nine = PodInput::new("ns", "a").request_res("memory", 9 * pi * 1000);
        let ten = PodInput::new("ns", "b").request_res("memory", 10 * pi * 1000);
        let a = PodInfo::compile(&mut i, &nine).unwrap();
        let b = PodInfo::compile(&mut i, &ten).unwrap();
        assert_eq!(a.requests.memory, 9 * pi);
        assert_eq!(b.requests.memory, 10 * pi);
        assert!(a.requests.memory < b.requests.memory);
        // P1.6: CPU milli-units beyond `i64::MAX` stay exact (never narrowed
        // or clamped): 9Pi and 10Pi CPU remain distinct.
        let nine_cpu = PodInput::new("ns", "c9").request_res("cpu", 9 * pi * 1000);
        let ten_cpu = PodInput::new("ns", "c10").request_res("cpu", 10 * pi * 1000);
        let a = PodInfo::compile(&mut i, &nine_cpu).unwrap();
        let b = PodInfo::compile(&mut i, &ten_cpu).unwrap();
        assert!(9 * pi * 1000 > i128::from(i64::MAX));
        assert_eq!(a.requests.milli_cpu, 9 * pi * 1000);
        assert_eq!(b.requests.milli_cpu, 10 * pi * 1000);
        assert_eq!(b.non_zero_cpu, 10 * pi * 1000);
        let node9 = NodeInput::new("n9", 0, 1, 1).allocatable("cpu", 9 * pi * 1000);
        assert_eq!(
            NodeInfo::compile(&mut i, &node9)
                .unwrap()
                .allocatable
                .milli_cpu,
            9 * pi * 1000
        );
        // Beyond the kernel's exact range: a typed error, never clamped.
        let huge = PodInput::new("ns", "h").request_res("cpu", i128::MAX);
        assert_eq!(
            PodInfo::compile(&mut i, &huge).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let edge = PodInput::new("ns", "e").request_res("cpu", MAX_AMOUNT);
        assert_eq!(
            PodInfo::compile(&mut i, &edge).unwrap().requests.milli_cpu,
            MAX_AMOUNT
        );
        // Aggregation past the bound (two containers at the edge) errors too.
        let mut twice = PodInput::new("ns", "t").request_res("cpu", MAX_AMOUNT);
        twice.containers.push(ContainerInput {
            requests: vec![("cpu".into(), MAX_AMOUNT)],
            ..ContainerInput::default()
        });
        assert_eq!(
            PodInfo::compile(&mut i, &twice).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let huge_node = NodeInput::new("hn", 0, 1, 1).allocatable("cpu", MAX_AMOUNT + 1);
        assert_eq!(
            NodeInfo::compile(&mut i, &huge_node).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let neg = PodInput::new("ns", "n").request_res("cpu", -1);
        let err = PodInfo::compile(&mut i, &neg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let mut neg_overhead = PodInput::new("ns", "o");
        neg_overhead.overhead = vec![("memory".into(), -5)];
        assert!(PodInfo::compile(&mut i, &neg_overhead).is_err());
        let node = NodeInput::new("n", 1000, 1, 1).allocatable("cpu", -1000);
        assert_eq!(
            NodeInfo::compile(&mut i, &node).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn node_name_conflict_matches_upstream_prefilter() {
        let names = |sets: &[&[&str]]| NodeSelectorTermInput {
            match_expressions: Vec::new(),
            match_fields: sets
                .iter()
                .map(|v| crate::input::RequirementInput::new("metadata.name", "In", v))
                .collect(),
        };
        assert!(node_name_terms_conflict(&[names(&[&["a"], &["b"]])]));
        assert!(node_name_terms_conflict(&[
            names(&[&["a"], &["b"]]),
            names(&[&["c"], &["d"]])
        ]));
        assert!(!node_name_terms_conflict(&[names(&[&["a", "b"], &["b"]])]));
        assert!(!node_name_terms_conflict(&[
            names(&[&["a"], &["b"]]),
            names(&[&["c"]])
        ]));
        // A term without name fields admits every node.
        assert!(!node_name_terms_conflict(&[
            names(&[&["a"], &["b"]]),
            NodeSelectorTermInput::expr("zone", "In", &["z"])
        ]));
        assert!(!node_name_terms_conflict(&[]));
    }

    #[test]
    fn milli_rounding_is_away_from_zero() {
        assert_eq!(milli_to_value(1), 1);
        assert_eq!(milli_to_value(1000), 1);
        assert_eq!(milli_to_value(1001), 2);
        assert_eq!(milli_to_value(-1), -1);
        assert_eq!(milli_to_value(0), 0);
    }

    #[test]
    fn scalar_resource_names() {
        assert!(is_scalar_resource_name("nvidia.com/gpu"));
        assert!(is_scalar_resource_name("hugepages-2Mi"));
        assert!(is_scalar_resource_name("kubernetes.io/batteries"));
        assert!(is_scalar_resource_name("attachable-volumes-csi-x"));
        assert!(!is_scalar_resource_name("cpu"));
        assert!(!is_scalar_resource_name("requests.example.com/foo"));
        assert!(!is_scalar_resource_name("foo"));
    }
}
