//! Resource allocation manager: kubelet admission against node allocatable
//! and in-place pod resize (KEP-1287). A port of the decision logic of
//! upstream `pkg/kubelet/allocation/allocation_manager.go` and the
//! `noderesources` fit check behind `pkg/kubelet/lifecycle/predicate.go`.
//!
//! Three per-container resource views exist, exactly as upstream:
//!
//! * **desired** — `spec.containers[].resources` of the API object;
//! * **allocated** — what the kubelet admitted. Containers are always
//!   created from, and `status.containerStatuses[].allocatedResources`
//!   reports, the allocation. A resize the node cannot fit *now* stays
//!   desired-only (`PodResizePending`, reason `Deferred`) and is retried on
//!   every pod sync;
//! * **actuated** — what was last written to the container's cgroup
//!   (`status.containerStatuses[].resources`). `actuated != allocated` on a
//!   running container is `PodResizeInProgress`.
//!
//! State invariants:
//!
//! * `admitted` holds the aggregate cpu / memory requests of every pod that
//!   was admitted and has not finished its cleanup; a pod is only admitted
//!   (or grown) when the sum over all *other active* admitted pods plus its
//!   own request fits node allocatable, so the active total never exceeds
//!   allocatable through this manager. A pod whose containers are all
//!   stopped is inactive ([`AllocationManager::deactivate`], upstream
//!   `filterOutInactivePods`): like the scheduler, admission stops counting
//!   it while its sandbox / volumes are still torn down;
//! * allocated and actuated state are checkpointed (`allocated_pods_state`,
//!   `actuated_pods_state`, the upstream file names) before the decision is
//!   returned, so a restarted kubelet resumes from what it admitted — never
//!   from a newer, not yet admitted spec;
//! * [`AllocationManager::retain`] drops every pod that no longer exists;
//! * a new pod whose `hostPort` collides with one bound by another admitted,
//!   not yet terminated pod is rejected (`NodePorts`, upstream
//!   `generalFilter` → `nodeports.fitsPorts`), after the resource fit.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;

use crate::allocation_retry::{PendingResize, ResizeWaker};
use crate::api::PodObj;
use crate::checkpoint::CheckpointDir;
use crate::config::NodeResources;
use crate::error::{ErrorKind, Result, err};
use crate::status::is_sidecar;

/// Checkpoint of the allocated resources (upstream file name).
pub const ALLOCATED_FILE: &str = "allocated_pods_state";
/// Checkpoint of the actuated resources (upstream file name).
pub const ACTUATED_FILE: &str = "actuated_pods_state";
/// Sidecar checkpoint recording UIDs of admitted `spec.hostNetwork: true` pods.
///
/// Kept separate from [`ALLOCATED_FILE`] so `allocated_pods_state` stays
/// byte-compatible with earlier binaries on rollback (older decoders reject
/// unknown tags in `allocated_pods_state` as corrupt). A missing, unreadable,
/// or corrupt sidecar never fails kubelet startup and degrades to
/// `SandboxNetworkMode::Unknown` on API-less teardown (skipping CNI `DEL`).
pub const HOST_NETWORK_FILE: &str = "host_network_pods_state";
/// Upstream `v1.PodReasonInfeasible`.
pub const REASON_INFEASIBLE: &str = "Infeasible";
/// Upstream `v1.PodReasonDeferred`.
pub const REASON_DEFERRED: &str = "Deferred";
/// Upstream message of `IsInPlacePodVerticalScalingAllowed` on a platform
/// that cannot resize in place.
pub const UNSUPPORTED_MESSAGE: &str = "In-place pod resize is not supported on this node";

/// The resizable resources (cpu / memory requests and limits) of one container.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContainerAlloc {
    /// `requests.cpu`.
    pub cpu_request: Option<Quantity>,
    /// `limits.cpu`.
    pub cpu_limit: Option<Quantity>,
    /// `requests.memory`.
    pub memory_request: Option<Quantity>,
    /// `limits.memory`.
    pub memory_limit: Option<Quantity>,
}

fn invalid_quantity(field: &str, q: &Quantity) -> Rejection {
    Rejection {
        reason: "InvalidResourceQuantity".to_owned(),
        message: format!("unrepresentable {field} quantity {:?}", q.as_str()),
    }
}

fn try_milli(field: &str, q: Option<&Quantity>) -> std::result::Result<i64, Rejection> {
    let Some(q) = q else {
        return Ok(0);
    };
    q.as_milli_i64()
        .filter(|v| *v >= 0)
        .ok_or_else(|| invalid_quantity(field, q))
}

fn try_bytes(field: &str, q: Option<&Quantity>) -> std::result::Result<i64, Rejection> {
    let Some(q) = q else {
        return Ok(0);
    };
    q.as_bytes_i64()
        .filter(|v| *v >= 0)
        .ok_or_else(|| invalid_quantity(field, q))
}

fn checked_add(field: &str, a: i64, b: i64) -> std::result::Result<i64, Rejection> {
    a.checked_add(b).ok_or_else(|| Rejection {
        reason: "InvalidResourceQuantity".to_owned(),
        message: format!("aggregate {field} request overflows i64"),
    })
}

fn validate_req_block(
    prefix: &str,
    r: &v1::ResourceRequirements,
) -> std::result::Result<(), Rejection> {
    if let Some(req) = r.requests.as_ref() {
        let _ = try_milli(&format!("{prefix}.requests.cpu"), req.get("cpu"))?;
        let _ = try_bytes(&format!("{prefix}.requests.memory"), req.get("memory"))?;
    }
    if let Some(lim) = r.limits.as_ref() {
        let _ = try_milli(&format!("{prefix}.limits.cpu"), lim.get("cpu"))?;
        let _ = try_bytes(&format!("{prefix}.limits.memory"), lim.get("memory"))?;
    }
    Ok(())
}

/// Validates that every present `cpu` / `memory` request and limit on `pod`
/// (containers, init containers, pod-level `spec.resources`, and `spec.overhead`)
/// is representable in millicores / bytes without overflow or negative values.
///
/// # Errors
/// Any present `cpu` / `memory` quantity fails conversion.
pub fn validate_pod_quantities(pod: &v1::Pod) -> std::result::Result<(), Rejection> {
    for c in &pod.spec.init_containers {
        validate_req_block(&format!("initContainers[{}]", c.name), &c.resources)?;
    }
    for c in pod.spec.containers.iter().flatten() {
        validate_req_block(&format!("containers[{}]", c.name), &c.resources)?;
    }
    if let Some(r) = pod.spec.resources.as_deref() {
        validate_req_block("spec.resources", r)?;
    }
    if let Some(o) = pod.spec.overhead.as_ref() {
        let _ = try_milli("spec.overhead.cpu", o.get("cpu"))?;
        let _ = try_bytes("spec.overhead.memory", o.get("memory"))?;
    }
    Ok(())
}

fn same_q(a: Option<&Quantity>, b: Option<&Quantity>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => match (a.as_nanos_i128(), b.as_nanos_i128()) {
            (Some(x), Some(y)) => x == y,
            _ => a.as_str() == b.as_str(),
        },
        _ => false,
    }
}

fn put(map: &mut Option<BTreeMap<String, Quantity>>, key: &str, q: Option<&Quantity>) {
    match q {
        Some(q) => {
            map.get_or_insert_with(BTreeMap::new)
                .insert(key.to_owned(), q.clone());
        }
        None => {
            if let Some(m) = map.as_mut() {
                m.remove(key);
            }
        }
    }
}

impl ContainerAlloc {
    /// The resizable part of `r`.
    #[must_use]
    pub fn of(r: &v1::ResourceRequirements) -> Self {
        let get = |m: &Option<BTreeMap<String, Quantity>>, k: &str| {
            m.as_ref().and_then(|m| m.get(k)).cloned()
        };
        Self {
            cpu_request: get(&r.requests, "cpu"),
            cpu_limit: get(&r.limits, "cpu"),
            memory_request: get(&r.requests, "memory"),
            memory_limit: get(&r.limits, "memory"),
        }
    }

    /// Overwrites the resizable part of `r` (every other resource is immutable).
    pub fn apply(&self, r: &mut v1::ResourceRequirements) {
        put(&mut r.requests, "cpu", self.cpu_request.as_ref());
        put(&mut r.requests, "memory", self.memory_request.as_ref());
        put(&mut r.limits, "cpu", self.cpu_limit.as_ref());
        put(&mut r.limits, "memory", self.memory_limit.as_ref());
    }

    /// Semantic (value) equality, like upstream `apiequality.Semantic`.
    #[must_use]
    pub fn same(&self, o: &Self) -> bool {
        self.same_cpu(o) && self.same_memory(o)
    }

    /// cpu request and limit are equal.
    #[must_use]
    pub fn same_cpu(&self, o: &Self) -> bool {
        same_q(self.cpu_request.as_ref(), o.cpu_request.as_ref())
            && same_q(self.cpu_limit.as_ref(), o.cpu_limit.as_ref())
    }

    /// memory request and limit are equal.
    #[must_use]
    pub fn same_memory(&self, o: &Self) -> bool {
        same_q(self.memory_request.as_ref(), o.memory_request.as_ref())
            && same_q(self.memory_limit.as_ref(), o.memory_limit.as_ref())
    }

    /// As `ResourceRequirements` (cpu / memory only).
    #[must_use]
    pub fn requirements(&self) -> v1::ResourceRequirements {
        let mut r = v1::ResourceRequirements::default();
        self.apply(&mut r);
        r
    }

    /// Effective container allocation for cgroup actuation and resize-restart
    /// comparison (upstream `kuberuntime_manager.go`
    /// `containerResourcesFromRequirements` + `kubeutil.GetLimits`): an absent
    /// or zero container CPU/memory limit inherits the pod-level limit.
    #[must_use]
    pub fn effective_with_pod(&self, pod: Option<&Self>) -> Self {
        let pick_limit = |c: Option<&Quantity>, p: Option<&Quantity>| match c {
            Some(q) if !q.is_zero() => Some(q.clone()),
            _ => p.filter(|q| !q.is_zero()).cloned(),
        };
        Self {
            cpu_request: self.cpu_request.clone(),
            memory_request: self.memory_request.clone(),
            cpu_limit: pick_limit(
                self.cpu_limit.as_ref(),
                pod.and_then(|p| p.cpu_limit.as_ref()),
            ),
            memory_limit: pick_limit(
                self.memory_limit.as_ref(),
                pod.and_then(|p| p.memory_limit.as_ref()),
            ),
        }
    }

    /// `true` when none of the four resizable cpu/memory fields are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cpu_request.is_none()
            && self.cpu_limit.is_none()
            && self.memory_request.is_none()
            && self.memory_limit.is_none()
    }

    fn fields(&self) -> [Option<&Quantity>; 4] {
        [
            self.cpu_request.as_ref(),
            self.cpu_limit.as_ref(),
            self.memory_request.as_ref(),
            self.memory_limit.as_ref(),
        ]
    }
}

/// Allocation of every (init and app) container of one pod, by name.
pub type PodAlloc = BTreeMap<String, ContainerAlloc>;

/// The desired allocation of `pod` (its spec).
#[must_use]
pub fn pod_alloc_of(pod: &v1::Pod) -> PodAlloc {
    pod.spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten())
        .map(|c| (c.name.clone(), ContainerAlloc::of(&c.resources)))
        .collect()
}

pub(crate) fn same_alloc(a: &PodAlloc, b: &PodAlloc) -> bool {
    a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|o| v.same(o)))
}

/// The desired pod-level resizable resources (`spec.resources`), or `None`
/// when no pod-level cpu/memory request or limit is set.
#[must_use]
pub fn pod_level_alloc_of(pod: &v1::Pod) -> Option<ContainerAlloc> {
    let r = pod.spec.resources.as_deref()?;
    let a = ContainerAlloc::of(r);
    (!a.is_empty()).then_some(a)
}

pub(crate) fn same_opt_alloc(a: Option<&ContainerAlloc>, b: Option<&ContainerAlloc>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.same(y),
        _ => false,
    }
}

/// Upstream `UpdatePodFromAllocation`: `pod` with every container's
/// resizable resources replaced by the allocation (the same `Arc` when
/// nothing differs). Preserves any existing pod-level `spec.resources`.
#[must_use]
pub fn update_pod_from_allocation(pod: &Arc<PodObj>, alloc: &PodAlloc) -> Arc<PodObj> {
    let existing_pod_alloc = pod_level_alloc_of(pod);
    update_pod_from_allocation_with_pod_level(pod, alloc, existing_pod_alloc.as_ref())
}

/// Like [`update_pod_from_allocation`], also projecting pod-level
/// `spec.resources` strictly from the accepted `pod_alloc` — including an
/// explicitly absent (`None`) pod-level allocation, so an unaccepted/deferred
/// first pod-level resize never leaks into the projected pod.
#[must_use]
pub fn update_pod_from_allocation_with_pod_level(
    pod: &Arc<PodObj>,
    alloc: &PodAlloc,
    pod_alloc: Option<&ContainerAlloc>,
) -> Arc<PodObj> {
    let containers_same = same_alloc(&pod_alloc_of(pod), alloc);
    let pod_same = same_opt_alloc(pod_level_alloc_of(pod).as_ref(), pod_alloc);
    if containers_same && pod_same {
        return Arc::clone(pod);
    }
    let mut p = (**pod).clone();
    let spec = &mut p.spec;
    for c in spec
        .init_containers
        .iter_mut()
        .chain(spec.containers.iter_mut().flatten())
    {
        if let Some(a) = alloc.get(&c.name) {
            a.apply(&mut c.resources);
        }
    }
    match pod_alloc {
        Some(pa) => {
            let r = spec
                .resources
                .get_or_insert_with(|| Box::new(v1::ResourceRequirements::default()));
            pa.apply(r);
        }
        None => {
            if let Some(r) = spec.resources.as_deref_mut() {
                ContainerAlloc::default().apply(r);
                if r.requests.as_ref().is_none_or(BTreeMap::is_empty)
                    && r.limits.as_ref().is_none_or(BTreeMap::is_empty)
                {
                    spec.resources = None;
                }
            }
        }
    }
    Arc::new(p)
}

/// Fallible upstream `resource.PodRequests` for cpu (milli) and memory (bytes):
/// rejects unrepresentable or overflowing quantities instead of substituting 0.
///
/// # Errors
/// Any quantity fails conversion or aggregate requests overflow `i64`.
pub fn try_pod_requests(pod: &v1::Pod) -> std::result::Result<(i64, i64), Rejection> {
    let req = |prefix: &str, c: &v1::Container| -> std::result::Result<(i64, i64), Rejection> {
        let r = c.resources.requests.as_ref();
        Ok((
            try_milli(
                &format!("{prefix}[{}].requests.cpu", c.name),
                r.and_then(|m| m.get("cpu")),
            )?,
            try_bytes(
                &format!("{prefix}[{}].requests.memory", c.name),
                r.and_then(|m| m.get("memory")),
            )?,
        ))
    };
    let (mut cpu, mut mem) = (0i64, 0i64);
    for c in pod.spec.containers.iter().flatten() {
        let (c_cpu, c_mem) = req("containers", c)?;
        cpu = checked_add("cpu", cpu, c_cpu)?;
        mem = checked_add("memory", mem, c_mem)?;
    }
    let (mut side_cpu, mut side_mem) = (0i64, 0i64);
    let (mut init_cpu, mut init_mem) = (0i64, 0i64);
    for c in &pod.spec.init_containers {
        let (c_cpu, c_mem) = req("initContainers", c)?;
        if is_sidecar(c) {
            side_cpu = checked_add("cpu", side_cpu, c_cpu)?;
            side_mem = checked_add("memory", side_mem, c_mem)?;
            init_cpu = init_cpu.max(side_cpu);
            init_mem = init_mem.max(side_mem);
        } else {
            init_cpu = init_cpu.max(checked_add("cpu", c_cpu, side_cpu)?);
            init_mem = init_mem.max(checked_add("memory", c_mem, side_mem)?);
        }
    }
    cpu = checked_add("cpu", cpu, side_cpu)?.max(init_cpu);
    mem = checked_add("memory", mem, side_mem)?.max(init_mem);
    if let Some(r) = pod
        .spec
        .resources
        .as_deref()
        .and_then(|r| r.requests.as_ref())
    {
        if let Some(q) = r.get("cpu") {
            cpu = try_milli("spec.resources.requests.cpu", Some(q))?;
        }
        if let Some(q) = r.get("memory") {
            mem = try_bytes("spec.resources.requests.memory", Some(q))?;
        }
    }
    if let Some(o) = pod.spec.overhead.as_ref() {
        cpu = checked_add("cpu", cpu, try_milli("spec.overhead.cpu", o.get("cpu"))?)?;
        mem = checked_add(
            "memory",
            mem,
            try_bytes("spec.overhead.memory", o.get("memory"))?,
        )?;
    }
    Ok((cpu, mem))
}

/// Upstream `resource.PodRequests` for cpu (milli) and memory (bytes):
/// `max(sum(app) + sum(sidecars), max(init_i + sidecars before i))`, or the
/// pod-level request when set, plus pod overhead. Unrepresentable values
/// saturate to `i64::MAX` (never `0`).
#[must_use]
pub fn pod_requests(pod: &v1::Pod) -> (i64, i64) {
    try_pod_requests(pod).unwrap_or((i64::MAX, i64::MAX))
}

pub use crate::pod_resources::{
    aggregate_container_memory_requests, is_pod_level_requests_set, is_pod_level_requirements_set,
    is_pod_level_resources_set, pod_requests_list,
};

/// A pod the node cannot admit (upstream `PodAdmitResult{Admit: false}`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rejection {
    /// `OutOfcpu`, `OutOfmemory`, `OutOfpods`, `NodePorts`, …
    pub reason: String,
    /// Upstream `InsufficientResourceError` text.
    pub message: String,
}

/// Failure of [`AllocationManager::add_pod`]: either a permanent admission
/// rejection (insufficient resources / invalid quantity) or a retryable
/// checkpoint persistence failure (the pod was NOT admitted in memory).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdmitError {
    /// Permanent admission rejection (`OutOfcpu`, `OutOfmemory`, `OutOfpods`,
    /// `InvalidResourceQuantity`).
    Rejected(Rejection),
    /// Checkpoint write failed; the pod was NOT admitted and admission must be
    /// retried before starting any container.
    Persist(String),
    /// F-304: the pod does not fit (or claims host ports) only because pods
    /// admitted before a kubelet restart are not reconciled yet: one of them
    /// may be a finished pod whose containers are already stopped (inactive),
    /// whose host ports are not re-registered yet. The pod was NOT admitted;
    /// admission is retried, and the rejection becomes final only once
    /// every restored pod is reconciled (see `State::unreconciled`).
    Deferred(Rejection),
}

impl From<Rejection> for AdmitError {
    fn from(r: Rejection) -> Self {
        Self::Rejected(r)
    }
}

/// Outcome of [`AllocationManager::resize`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResizeDecision {
    /// Desired == allocated: nothing to do.
    Unchanged,
    /// The allocation was updated and checkpointed to the desired resources.
    Accepted,
    /// The resize cannot be allocated (now): `PodResizePending`.
    Pending {
        /// [`REASON_DEFERRED`] or [`REASON_INFEASIBLE`].
        reason: &'static str,
        /// Human readable cause.
        message: String,
    },
    /// Checkpoint persistence failed; the allocation was rolled back and NOT
    /// acknowledged, so the caller retries on the next sync.
    Error(String),
}

#[derive(Debug, Default)]
pub(crate) struct State {
    pub(crate) allocated: BTreeMap<String, PodAlloc>,
    /// Pod-level `spec.resources` allocation (`R\t...`).
    pub(crate) pod_allocated: BTreeMap<String, ContainerAlloc>,
    /// Central deferred-resize retry queue (in memory only).
    pub(crate) pending_resizes: BTreeMap<String, PendingResize>,
    actuated: BTreeMap<String, PodAlloc>,
    /// Pod-level `spec.resources` actuated state (`R\t...`).
    pod_actuated: BTreeMap<String, ContainerAlloc>,
    /// Containers whose last cgroup update failed and must be reconciled against
    /// the runtime even if desired resources revert to the last known value (`D\t...`).
    actuation_dirty: BTreeMap<String, HashSet<String>>,
    /// Pods whose parent-cgroup update failed and must be reconciled (`DP\t...`).
    pod_actuation_dirty: HashSet<String>,
    /// Persisted `RestartContainer` resize obligations: `uid -> container -> old_container_id`
    /// (`K\t...`). Written BEFORE stopping `old_container_id` and cleared ONLY AFTER
    /// its replacement container starts, so a kubelet restart after an exit-0 stop
    /// never completes an `OnFailure` Job prematurely.
    resize_restart: BTreeMap<String, BTreeMap<String, String>>,
    /// Aggregate `(cpu milli, memory bytes)` requests of admitted pods.
    pub(crate) admitted: BTreeMap<String, (i64, i64)>,
    /// Admitted pods whose containers are all stopped while their worker
    /// still tears down sandbox / volumes / logs (upstream
    /// `IsPodKnownTerminated`, excluded by `filterOutInactivePods`). They no
    /// longer count against `pods` / cpu / memory admission of OTHER pods —
    /// the scheduler already released them when the terminal phase was
    /// published — but keep their allocation, checkpoints and host ports
    /// until [`AllocationManager::remove_pod`]. In memory only: a restarted
    /// kubelet counts them again until their cleanup finishes.
    pub(crate) inactive: BTreeSet<String>,
    /// F-304: pods restored from `allocated_pods_state` at startup that their
    /// worker has not reconciled yet. In memory only, seeded by
    /// [`AllocationManager::new`]. A restored pod is reconciled when it is
    /// re-admitted ([`AllocationManager::add_pod`]: still active, its host
    /// ports re-registered), deactivated (containers confirmed stopped),
    /// removed or dropped by [`AllocationManager::retain`]. Until then the
    /// manager cannot tell whether it still counts (a finished Job awaiting
    /// teardown does not, upstream `filterOutInactivePods` /
    /// `pod_workers.go` issue 105523), so a NEW pod that would fit without
    /// the unreconciled pods is deferred, never terminally rejected.
    unreconciled: BTreeSet<String>,
    /// One deadline shared by all workers. Armed on the first admission
    /// after restore, when the informer has actually delivered pods.
    reconcile_until: Option<tokio::time::Instant>,
    /// Host ports bound by admitted pods (only pods that have any). Not
    /// checkpointed. A restarted worker calls
    /// [`AllocationManager::reclaim_host_ports`] even for a terminal pod
    /// that will never be re-admitted.
    host_ports: BTreeMap<String, Vec<HostPort>>,
    /// Admitted pods running in the host network namespace (`spec.hostNetwork: true`),
    /// persisted in the [`HOST_NETWORK_FILE`] sidecar so [`ALLOCATED_FILE`] stays
    /// byte-compatible with earlier binaries on rollback. Mirrors upstream kubelet
    /// checkpointing `hostNetwork` in sandbox config so orphan retry sweeps after
    /// sandbox removal still know to skip CNI `DEL` until the allocation release is
    /// durably persisted.
    host_network: BTreeSet<String>,
    /// Previous write to `ALLOCATED_FILE` failed and must be retried.
    pub(crate) allocated_dirty: bool,
    /// Previous write to `ACTUATED_FILE` failed and must be retried.
    actuated_dirty: bool,
    /// Previous write to `HOST_NETWORK_FILE` failed (or startup saw a corrupt
    /// sidecar) and must be rewritten on the next host-network update/release.
    host_network_dirty: bool,
}

/// Upstream `nodeports.Name`: the admission rejection reason of a pod whose
/// `hostPort` is already bound by another admitted pod.
pub const REASON_NODE_PORTS: &str = "NodePorts";

/// Upstream `PredicateFailureError{NodePorts, nodeports.ErrReason}.Error()`.
pub const MSG_NODE_PORTS: &str =
    "Predicate NodePorts failed: node(s) didn't have free ports for the requested pod ports";

/// F-304: how long after the first admission attempt a rejection caused only by restored,
/// not yet reconciled pods is deferred. A restored pod that never reconciles
/// (its runtime is down, its stop can never be confirmed) holds deferred
/// pods back at most this long; then they get their final admission
/// decision with the unreconciled pods counted as active.
pub const RECONCILE_GRACE: core::time::Duration = core::time::Duration::from_secs(120);

/// F-304: the message of a host-port admission deferred until the pods
/// admitted before a kubelet restart have re-registered their host ports.
pub const MSG_PORTS_UNRECONCILED: &str =
    "waiting for pods admitted before the kubelet restart to re-register their host ports";

/// Upstream `framework.DefaultBindAllHostIP`.
const BIND_ALL_HOST_IP: &str = "0.0.0.0";

/// A `containerPorts[].hostIP`, parsed ONCE ([`parse_host_ip`]) for both
/// admission ([`host_ports`]) and forwarding ([`pod_port_mappings`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostIp {
    /// Omitted (`""`): every host address.
    Omitted,
    /// An IP literal. `0.0.0.0` and `::` stay explicit (each keeps its
    /// address family).
    Ip(std::net::IpAddr),
}

/// Parses a `hostIP`: only the empty string is [`HostIp::Omitted`];
/// anything else must be exactly an IP literal — surrounding or
/// whitespace-only input, a host name, … are `None`.
#[must_use]
pub fn parse_host_ip(raw: &str) -> Option<HostIp> {
    if raw.is_empty() {
        return Some(HostIp::Omitted);
    }
    raw.parse::<std::net::IpAddr>().ok().map(HostIp::Ip)
}

/// One `(hostIP, protocol, hostPort)` a pod binds on the node, sanitized like
/// upstream `HostPortInfo.sanitize` (empty IP = `0.0.0.0`, empty protocol =
/// `TCP`), its IP canonicalised by [`parse_host_ip`] (an unparseable one
/// counts as `0.0.0.0`: it conflicts with every address — fail closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPort {
    ip: String,
    protocol: String,
    port: i32,
}

impl HostPort {
    /// Upstream `HostPortInfo.CheckConflict`: a wildcard IP conflicts with
    /// the same `(protocol, port)` on any IP; a specific IP conflicts with
    /// the same IP or the wildcard.
    fn conflicts(&self, other: &Self) -> bool {
        self.port == other.port
            && self.protocol == other.protocol
            && (self.ip == other.ip || self.ip == BIND_ALL_HOST_IP || other.ip == BIND_ALL_HOST_IP)
    }
}

/// Upstream `schedutil.GetHostPorts`: every `hostPort > 0` of the app
/// containers and of the restartable (sidecar) init containers, which run
/// for the pod's whole life.
#[must_use]
pub fn host_ports(pod: &v1::Pod) -> Vec<HostPort> {
    let sidecars = pod.spec.init_containers.iter().filter(|c| is_sidecar(c));
    let apps = pod.spec.containers.iter().flatten();
    sidecars
        .chain(apps)
        .flat_map(|c| c.ports.iter())
        .filter(|p| p.host_port > 0)
        .map(|p| HostPort {
            ip: match parse_host_ip(&p.host_ip) {
                Some(HostIp::Ip(ip)) => ip.to_string(),
                Some(HostIp::Omitted) | None => BIND_ALL_HOST_IP.to_owned(),
            },
            protocol: if p.protocol.is_empty() {
                "TCP".to_owned()
            } else {
                p.protocol.clone()
            },
            port: p.host_port,
        })
        .collect()
}

/// The `hostPort` forwards the pod network must install for `pod`
/// (upstream `generatePodSandboxConfig` → `MakePortMappings` →
/// CRI `PortMapping` → CNI `runtimeConfig.portMappings`), over the same
/// containers as [`host_ports`] (app containers and restartable sidecar init
/// containers, which run for the pod's whole life).
///
/// Every admitted `(hostIP, hostPort, protocol)` tuple becomes its own
/// mapping, so pods sharing a `hostPort` on a different `hostIP` and/or
/// protocol each get their own forward (the CNI plugin keys its rules by the
/// sandbox, never by port). Fail closed: an entry whose `hostPort` /
/// `containerPort` is outside `1..=65535`, whose protocol is not
/// `TCP` / `UDP` / `SCTP`, or whose `hostIP` is not exactly an IP literal
/// ([`parse_host_ip`], the parser admission uses too) is **not** forwarded
/// (never widened to a wildcard or another protocol). Only an omitted
/// `hostIP` becomes the empty (every-address) host IP; explicit `0.0.0.0`
/// and `::` are passed on as such, so `portmap` keeps their address family
/// on dual-stack pods. Exact duplicates are dropped. `hostNetwork` pods get
/// none (the container binds the host port itself; CNI is never called).
#[must_use]
pub fn pod_port_mappings(pod: &v1::Pod) -> Vec<crate::runtime::HostPortMapping> {
    use crate::runtime::{HostPortMapping, PortProtocol};
    if pod.spec.host_network {
        return Vec::new();
    }
    let sidecars = pod.spec.init_containers.iter().filter(|c| is_sidecar(c));
    let apps = pod.spec.containers.iter().flatten();
    let mut out: Vec<HostPortMapping> = Vec::new();
    for p in sidecars.chain(apps).flat_map(|c| c.ports.iter()) {
        let (Ok(host_port), Ok(container_port)) =
            (u16::try_from(p.host_port), u16::try_from(p.container_port))
        else {
            continue;
        };
        if host_port == 0 || container_port == 0 {
            continue;
        }
        let Some(protocol) = PortProtocol::parse(&p.protocol) else {
            continue;
        };
        let host_ip = match parse_host_ip(&p.host_ip) {
            Some(HostIp::Omitted) => String::new(),
            Some(HostIp::Ip(ip)) => ip.to_string(),
            None => continue,
        };
        let m = HostPortMapping {
            host_port,
            container_port,
            protocol,
            host_ip,
        };
        if !out.contains(&m) {
            out.push(m);
        }
    }
    out
}

/// Upstream `nodeports.fitsPorts` over the admitted pods other than `uid`.
fn host_ports_conflict(st: &State, uid: &str, want: &[HostPort]) -> bool {
    !want.is_empty()
        && st
            .host_ports
            .iter()
            .filter(|(u, _)| u.as_str() != uid)
            .flat_map(|(_, used)| used.iter())
            .any(|used| want.iter().any(|w| w.conflicts(used)))
}

/// Records the host ports `uid` binds (no entry for a pod without any).
fn register_host_ports(st: &mut State, uid: &str, ports: Vec<HostPort>) {
    if ports.is_empty() {
        st.host_ports.remove(uid);
    } else {
        st.host_ports.insert(uid.to_owned(), ports);
    }
}

/// See the module documentation.
#[derive(Debug)]
pub struct AllocationManager {
    cpu_milli: i64,
    memory_bytes: i64,
    max_pods: usize,
    store: Arc<CheckpointDir>,
    /// Serialises checkpoint writers so `state` is never held across blocking `fsync`.
    io_lock: Mutex<()>,
    state: Mutex<State>,
    persist_failures: AtomicU64,
    /// F-307: admissions answered [`AdmitError::Deferred`] since start.
    deferred_admissions: AtomicU64,
    pub(crate) resize_waker: ResizeWaker,
}

fn insufficient(resource: &str, requested: i64, used: i64, capacity: i64) -> Rejection {
    Rejection {
        reason: format!("OutOf{resource}"),
        message: format!(
            "Node didn't have enough resource: {resource}, requested: {requested}, used: \
             {used}, capacity: {capacity}"
        ),
    }
}

fn encode_q(q: Option<&Quantity>) -> &str {
    q.map_or("-", |q| {
        if q.as_str().is_empty() {
            "0"
        } else {
            q.as_str()
        }
    })
}

fn decode_q(s: &str) -> Option<Option<Quantity>> {
    if s == "-" {
        return Some(None);
    }
    Quantity::parse(s).ok().map(Some)
}

fn encode_allocs(out: &mut String, m: &BTreeMap<String, PodAlloc>) {
    for (uid, pod) in m {
        for (name, a) in pod {
            let [cr, cl, mr, ml] = a.fields().map(encode_q);
            {
                let piece = format!("C\t{uid}\t{name}\t{cr}\t{cl}\t{mr}\t{ml}\n");
                out.push_str(&piece);
            }
        }
    }
}

fn encode_pod_allocs(out: &mut String, m: &BTreeMap<String, ContainerAlloc>) {
    for (uid, a) in m {
        let [cr, cl, mr, ml] = a.fields().map(encode_q);
        let piece = format!("R\t{uid}\t{cr}\t{cl}\t{mr}\t{ml}\n");
        out.push_str(&piece);
    }
}

fn encode_host_network(set: &BTreeSet<String>) -> String {
    let mut out = String::from("v1\n");
    for uid in set {
        let piece = format!("H\t{uid}\n");
        out.push_str(&piece);
    }
    out
}

fn decode_host_network(raw: &[u8]) -> Option<BTreeSet<String>> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != "v1" {
        return None;
    }
    let mut set = BTreeSet::new();
    for line in lines {
        let mut parts = line.split('\t');
        let Some("H") = parts.next() else {
            return None;
        };
        let uid = parts.next().filter(|u| !u.is_empty())?;
        if parts.next().is_some() {
            return None;
        }
        set.insert(uid.to_owned());
    }
    Some(set)
}

fn decode(raw: &[u8]) -> Option<State> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != "v1" {
        return None;
    }
    let mut st = State::default();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["P", uid, cpu, mem] => {
                st.admitted
                    .insert((*uid).to_owned(), (cpu.parse().ok()?, mem.parse().ok()?));
            }
            ["C", uid, name, cr, cl, mr, ml] => {
                let a = ContainerAlloc {
                    cpu_request: decode_q(cr)?,
                    cpu_limit: decode_q(cl)?,
                    memory_request: decode_q(mr)?,
                    memory_limit: decode_q(ml)?,
                };
                st.allocated
                    .entry((*uid).to_owned())
                    .or_default()
                    .insert((*name).to_owned(), a);
            }
            ["R", uid, cr, cl, mr, ml] => {
                let a = ContainerAlloc {
                    cpu_request: decode_q(cr)?,
                    cpu_limit: decode_q(cl)?,
                    memory_request: decode_q(mr)?,
                    memory_limit: decode_q(ml)?,
                };
                st.pod_allocated.insert((*uid).to_owned(), a);
            }
            ["D", uid, name] => {
                st.actuation_dirty
                    .entry((*uid).to_owned())
                    .or_default()
                    .insert((*name).to_owned());
            }
            ["DP", uid] => {
                st.pod_actuation_dirty.insert((*uid).to_owned());
            }
            ["K", uid, name, old_id] => {
                st.resize_restart
                    .entry((*uid).to_owned())
                    .or_default()
                    .insert((*name).to_owned(), (*old_id).to_owned());
            }
            _ => return None,
        }
    }
    Some(st)
}

impl AllocationManager {
    /// Builds the manager for a node with `resources`, resuming from the
    /// checkpoints in `store`. A missing checkpoint starts empty; an
    /// unreadable or corrupt checkpoint fails closed (`Err`) so the kubelet
    /// never silently forgets admitted allocations and grants a deferred resize
    /// without a kernel update.
    ///
    /// # Errors
    /// Either checkpoint file exists but cannot be read or decoded.
    pub fn new(resources: &NodeResources, store: Arc<CheckpointDir>) -> Result<Self> {
        let load = |name: &str| -> Result<State> {
            match store.load(name)? {
                Some(raw) => decode(&raw).ok_or_else(|| {
                    err(
                        ErrorKind::Invalid,
                        format!("allocation checkpoint {name} is corrupt"),
                    )
                }),
                None => Ok(State::default()),
            }
        };
        let mut state = load(ALLOCATED_FILE)?;
        let act = load(ACTUATED_FILE)?;
        state.actuated = act.allocated;
        state.pod_actuated = act.pod_allocated;
        state.actuation_dirty = act.actuation_dirty;
        state.pod_actuation_dirty = act.pod_actuation_dirty;
        state.resize_restart = act.resize_restart;
        // Sidecar host-network checkpoint: missing, unreadable, or corrupt
        // files NEVER fail kubelet startup; affected pods degrade safely to
        // `SandboxNetworkMode::Unknown` on API-less teardown (skipping CNI DEL).
        let (host_network, host_network_dirty) = match store.load(HOST_NETWORK_FILE) {
            Ok(Some(raw)) => match decode_host_network(&raw) {
                Some(set) => (set, false),
                None => (BTreeSet::new(), true),
            },
            Ok(None) => (BTreeSet::new(), false),
            Err(_) => (BTreeSet::new(), true),
        };
        state.host_network = host_network;
        state.host_network_dirty = host_network_dirty;
        // Actuated / dirty / restart state of a pod without an allocation is meaningless.
        let State {
            allocated,
            pod_allocated,
            actuated,
            pod_actuated,
            actuation_dirty,
            pod_actuation_dirty,
            resize_restart,
            admitted,
            host_network,
            ..
        } = &mut state;
        pod_allocated.retain(|uid, _| allocated.contains_key(uid));
        actuated.retain(|uid, _| allocated.contains_key(uid));
        pod_actuated.retain(|uid, _| allocated.contains_key(uid));
        actuation_dirty.retain(|uid, _| allocated.contains_key(uid));
        pod_actuation_dirty.retain(|uid| allocated.contains_key(uid));
        resize_restart.retain(|uid, _| allocated.contains_key(uid));
        admitted.retain(|uid, _| allocated.contains_key(uid));
        host_network.retain(|uid| allocated.contains_key(uid));
        state.unreconciled = state.admitted.keys().cloned().collect();
        Ok(Self {
            cpu_milli: (resources.cpu_millis - resources.reserved_cpu_millis).max(0),
            memory_bytes: (resources.memory_bytes - resources.reserved_memory_bytes).max(0),
            max_pods: usize::try_from(resources.pods).unwrap_or(usize::MAX),
            store,
            io_lock: Mutex::new(()),
            state: Mutex::new(state),
            persist_failures: AtomicU64::new(0),
            deferred_admissions: AtomicU64::new(0),
            resize_waker: ResizeWaker::default(),
        })
    }

    /// Replaces [`RECONCILE_GRACE`]: the reconciliation window now ends
    /// `grace` after this call.
    #[must_use]
    pub fn with_reconcile_grace(self, grace: core::time::Duration) -> Self {
        self.lock().reconcile_until = Some(tokio::time::Instant::now() + grace);
        self
    }

    /// F-304: `true` while restored pods other than `uid` are not reconciled
    /// and the reconciliation window is open.
    fn reconciling(st: &State, uid: &str) -> bool {
        st.unreconciled.iter().any(|u| u != uid)
            && st
                .reconcile_until
                .is_some_and(|end| tokio::time::Instant::now() < end)
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn io_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.io_lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Checkpoint loads / writes that failed since start.
    #[must_use]
    pub fn persist_failures(&self) -> u64 {
        self.persist_failures.load(Ordering::Relaxed)
    }

    /// F-307: admissions deferred since start (each retry of a deferred pod
    /// counts once): a bounded retry cadence keeps this small.
    #[must_use]
    pub fn deferred_admissions(&self) -> u64 {
        self.deferred_admissions.load(Ordering::Relaxed)
    }

    /// Heap bytes held for the tracked pods: every pod UID, container name
    /// and quantity string, plus the map entries themselves (B-tree node
    /// slack is not counted). The per-pod memory budget of this module is
    /// asserted on this figure.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        fn quantity(q: Option<&Quantity>) -> usize {
            q.map_or(0, |q| q.as_str().len())
        }
        fn pods(m: &BTreeMap<String, PodAlloc>) -> usize {
            m.iter()
                .map(|(uid, alloc)| {
                    let containers: usize = alloc
                        .iter()
                        .map(|(name, c)| {
                            core::mem::size_of::<(String, ContainerAlloc)>()
                                + name.capacity()
                                + quantity(c.cpu_request.as_ref())
                                + quantity(c.cpu_limit.as_ref())
                                + quantity(c.memory_request.as_ref())
                                + quantity(c.memory_limit.as_ref())
                        })
                        .sum();
                    core::mem::size_of::<(String, PodAlloc)>() + uid.capacity() + containers
                })
                .sum()
        }
        let st = self.lock();
        let admitted: usize = st
            .admitted
            .keys()
            .map(|uid| core::mem::size_of::<(String, (i64, i64))>() + uid.capacity())
            .sum();
        let ports: usize = st
            .host_ports
            .iter()
            .map(|(uid, ps)| {
                core::mem::size_of::<(String, Vec<HostPort>)>()
                    + uid.capacity()
                    + ps.capacity() * core::mem::size_of::<HostPort>()
                    + ps.iter()
                        .map(|p| p.ip.capacity() + p.protocol.capacity())
                        .sum::<usize>()
            })
            .sum();
        let uid_sets: usize = st
            .host_network
            .iter()
            .chain(&st.inactive)
            .chain(&st.unreconciled)
            .map(|uid| core::mem::size_of::<String>() + uid.capacity())
            .sum();
        pods(&st.allocated) + pods(&st.actuated) + admitted + ports + uid_sets
    }

    /// Encodes the allocation or actuation checkpoint while holding `st`, drops
    /// `st` across the blocking `fsync` write so concurrent readers never block
    /// on disk latency, then re-acquires `st` to update dirty flags.
    ///
    /// Callers MUST hold [`Self::io_lock`] across the call so writers remain
    /// strictly serialized.
    pub(crate) fn persist_guard<'a>(
        &'a self,
        st: std::sync::MutexGuard<'a, State>,
        allocated: bool,
    ) -> (std::sync::MutexGuard<'a, State>, Result<()>) {
        let mut out = String::from("v1\n");
        let name = if allocated {
            for (uid, (cpu, mem)) in &st.admitted {
                let piece = format!("P\t{uid}\t{cpu}\t{mem}\n");
                out.push_str(&piece);
            }
            encode_allocs(&mut out, &st.allocated);
            encode_pod_allocs(&mut out, &st.pod_allocated);
            ALLOCATED_FILE
        } else {
            encode_allocs(&mut out, &st.actuated);
            encode_pod_allocs(&mut out, &st.pod_actuated);
            for (uid, names) in &st.actuation_dirty {
                for cname in names {
                    let piece = format!("D\t{uid}\t{cname}\n");
                    out.push_str(&piece);
                }
            }
            for uid in &st.pod_actuation_dirty {
                let piece = format!("DP\t{uid}\n");
                out.push_str(&piece);
            }
            for (uid, map) in &st.resize_restart {
                for (cname, old_id) in map {
                    let piece = format!("K\t{uid}\t{cname}\t{old_id}\n");
                    out.push_str(&piece);
                }
            }
            ACTUATED_FILE
        };
        drop(st);
        let res = self.store.store_synced(name, out.as_bytes());
        let mut st = self.lock();
        match res {
            Ok(()) => {
                if allocated {
                    st.allocated_dirty = false;
                } else {
                    st.actuated_dirty = false;
                }
                (st, Ok(()))
            }
            Err(e) => {
                self.persist_failures.fetch_add(1, Ordering::Relaxed);
                if allocated {
                    st.allocated_dirty = true;
                } else {
                    st.actuated_dirty = true;
                }
                (st, Err(e))
            }
        }
    }

    fn persist_host_network_guard<'a>(
        &'a self,
        st: std::sync::MutexGuard<'a, State>,
    ) -> (std::sync::MutexGuard<'a, State>, Result<()>) {
        let out = encode_host_network(&st.host_network);
        drop(st);
        let res = self.store.store_synced(HOST_NETWORK_FILE, out.as_bytes());
        let mut st = self.lock();
        match res {
            Ok(()) => {
                st.host_network_dirty = false;
                (st, Ok(()))
            }
            Err(e) => {
                self.persist_failures.fetch_add(1, Ordering::Relaxed);
                st.host_network_dirty = true;
                (st, Err(e))
            }
        }
    }

    /// Upstream `fitsRequest` over the active admitted pods other than `uid`
    /// (pods marked by [`Self::deactivate`] are skipped).
    pub(crate) fn fits(
        &self,
        st: &State,
        uid: &str,
        cpu: i64,
        mem: i64,
        adding: bool,
    ) -> Result<(), Rejection> {
        self.fits_skipping(st, uid, (cpu, mem), adding, None)
    }

    /// [`Self::fits`], also skipping the pods in `skip` (if any).
    fn fits_skipping(
        &self,
        st: &State,
        uid: &str,
        (cpu, mem): (i64, i64),
        adding: bool,
        skip: Option<&BTreeSet<String>>,
    ) -> Result<(), Rejection> {
        let others = st.admitted.iter().filter(|(u, _)| {
            u.as_str() != uid
                && !st.inactive.contains(u.as_str())
                && !skip.is_some_and(|s| s.contains(u.as_str()))
        });
        let (mut used_cpu, mut used_mem, mut count) = (0i64, 0i64, 0usize);
        for (_, (c, m)) in others {
            used_cpu = used_cpu.saturating_add(*c);
            used_mem = used_mem.saturating_add(*m);
            count += 1;
        }
        if adding && count >= self.max_pods {
            let n = |v: usize| i64::try_from(v).unwrap_or(i64::MAX);
            return Err(insufficient("pods", 1, n(count), n(self.max_pods)));
        }
        if cpu > 0 && cpu > self.cpu_milli.saturating_sub(used_cpu) {
            return Err(insufficient("cpu", cpu, used_cpu, self.cpu_milli));
        }
        if mem > 0 && mem > self.memory_bytes.saturating_sub(used_mem) {
            return Err(insufficient("memory", mem, used_mem, self.memory_bytes));
        }
        Ok(())
    }

    /// F-304: a capacity rejection of a new pod is final unless the pod
    /// would fit once the not yet reconciled restored pods are skipped (one
    /// of them may be inactive): then admission is deferred and retried.
    fn final_or_deferred(
        &self,
        st: &State,
        uid: &str,
        req: (i64, i64),
        r: Rejection,
    ) -> AdmitError {
        if Self::reconciling(st, uid)
            && self
                .fits_skipping(st, uid, req, true, Some(&st.unreconciled))
                .is_ok()
        {
            self.deferred_admissions.fetch_add(1, Ordering::Relaxed);
            AdmitError::Deferred(r)
        } else {
            AdmitError::Rejected(r)
        }
    }

    /// Upstream `AddPod`: admits `pod` at its allocated resources (the
    /// checkpoint is the source of truth after a kubelet restart; a pod
    /// that was already admitted is never rejected again) or, for a new
    /// pod, at its spec resources if they fit and are durably checkpointed.
    ///
    /// Persisted to `allocated_pods_state` **before** returning `Ok`: if
    /// persistence fails, in-memory state is rolled back and
    /// [`AdmitError::Persist`] is returned so the caller retries.
    ///
    /// # Errors
    /// [`AdmitError::Rejected`] when quantities are invalid or do not fit;
    /// [`AdmitError::Persist`] when the checkpoint cannot be written.
    pub fn add_pod(&self, pod: &Arc<PodObj>) -> std::result::Result<PodAlloc, AdmitError> {
        self.add_pod_with_devices(pod, None)
    }

    pub(crate) fn add_pod_with_devices(
        &self,
        pod: &Arc<PodObj>,
        devices: Option<&crate::devices::DeviceManager>,
    ) -> std::result::Result<PodAlloc, AdmitError> {
        let uid = pod.metadata.uid.as_str();
        let _io = self.io_lock();
        let mut st = self.lock();
        // A slow initial LIST must not consume the window before any pod
        // can reconcile. Retries and later arrivals never extend it.
        let wait_for_device = devices.is_some_and(|dm| dm.waiting_for_devices(pod));
        if !st.unreconciled.is_empty() || wait_for_device {
            st.reconcile_until
                .get_or_insert_with(|| tokio::time::Instant::now() + RECONCILE_GRACE);
        }
        // RC15-01: use the same bounded restart window as CPU and ports.
        // Check before committing any fit reservation or calling Allocate.
        // A crash can also leave a fit checkpoint without device allocations.
        if wait_for_device
            && st
                .reconcile_until
                .is_some_and(|end| tokio::time::Instant::now() < end)
        {
            self.deferred_admissions.fetch_add(1, Ordering::Relaxed);
            return Err(AdmitError::Deferred(Rejection {
                reason: crate::devices::REASON_UNEXPECTED_ADMISSION.to_owned(),
                message: "waiting for restored device allocations".to_owned(),
            }));
        }
        if let Some(alloc) = st.allocated.get(uid).cloned() {
            let pod_alloc = st.pod_allocated.get(uid).cloned();
            let projected =
                update_pod_from_allocation_with_pod_level(pod, &alloc, pod_alloc.as_ref());
            let (cpu, mem) = try_pod_requests(&projected)?;
            let prev = st.admitted.get(uid).copied();
            if pod.spec.host_network && (!st.host_network.contains(uid) || st.host_network_dirty) {
                let inserted = st.host_network.insert(uid.to_owned());
                let was_hn_dirty = st.host_network_dirty;
                let (next_st, res) = self.persist_host_network_guard(st);
                st = next_st;
                if let Err(e) = res {
                    if inserted {
                        st.host_network.remove(uid);
                    }
                    st.host_network_dirty = was_hn_dirty || inserted;
                    return Err(AdmitError::Persist(e.to_string()));
                }
            }
            if prev != Some((cpu, mem)) || st.allocated_dirty {
                let was_dirty = st.allocated_dirty;
                st.admitted.insert(uid.to_owned(), (cpu, mem));
                let (next_st, res) = self.persist_guard(st, true);
                st = next_st;
                if let Err(e) = res {
                    match prev {
                        Some(old) => {
                            st.admitted.insert(uid.to_owned(), old);
                        }
                        None => {
                            st.admitted.remove(uid);
                        }
                    }
                    st.allocated_dirty = was_dirty || prev != Some((cpu, mem));
                    return Err(AdmitError::Persist(e.to_string()));
                }
            }
            // Restarted kubelet: the checkpoint carries no host ports, so the
            // re-admitted pod re-claims its own (host ports are immutable).
            if !st.host_ports.contains_key(uid) {
                register_host_ports(&mut st, uid, host_ports(pod));
            }
            st.unreconciled.remove(uid);
            return Ok(alloc);
        }
        validate_pod_quantities(pod)?;
        let (cpu, mem) = try_pod_requests(pod)?;
        if let Err(r) = self.fits(&st, uid, cpu, mem, true) {
            return Err(self.final_or_deferred(&st, uid, (cpu, mem), r));
        }
        let ports = host_ports(pod);
        if !ports.is_empty() && Self::reconciling(&st, uid) {
            // A restored pod's ports may be unknown until its worker
            // starts. Wait for reconciliation before deciding conflicts.
            self.deferred_admissions.fetch_add(1, Ordering::Relaxed);
            return Err(AdmitError::Deferred(Rejection {
                reason: REASON_NODE_PORTS.to_owned(),
                message: MSG_PORTS_UNRECONCILED.to_owned(),
            }));
        }
        if host_ports_conflict(&st, uid, &ports) {
            return Err(AdmitError::Rejected(Rejection {
                reason: REASON_NODE_PORTS.to_owned(),
                message: MSG_NODE_PORTS.to_owned(),
            }));
        }
        let alloc = pod_alloc_of(pod);
        let pod_alloc = pod_level_alloc_of(pod);
        if pod.spec.host_network {
            let was_hn_dirty = st.host_network_dirty;
            st.host_network.insert(uid.to_owned());
            let (next_st, res) = self.persist_host_network_guard(st);
            st = next_st;
            if let Err(e) = res {
                st.host_network.remove(uid);
                st.host_network_dirty = was_hn_dirty;
                return Err(AdmitError::Persist(e.to_string()));
            }
        }
        let was_dirty = st.allocated_dirty;
        st.allocated.insert(uid.to_owned(), alloc.clone());
        if let Some(pa) = pod_alloc {
            st.pod_allocated.insert(uid.to_owned(), pa);
        }
        st.admitted.insert(uid.to_owned(), (cpu, mem));
        let (next_st, res) = self.persist_guard(st, true);
        st = next_st;
        if let Err(e) = res {
            st.allocated.remove(uid);
            st.pod_allocated.remove(uid);
            st.admitted.remove(uid);
            st.allocated_dirty = was_dirty;
            if pod.spec.host_network {
                st.host_network.remove(uid);
                let (_st, _res) = self.persist_host_network_guard(st);
            }
            return Err(AdmitError::Persist(e.to_string()));
        }
        register_host_ports(&mut st, uid, ports);
        Ok(alloc)
    }

    /// Snapshot of pod UIDs that currently hold any allocation/actuation record.
    #[must_use]
    pub fn uids(&self) -> Vec<String> {
        let st = self.lock();
        let mut out: BTreeSet<String> = st.allocated.keys().cloned().collect();
        out.extend(st.pod_allocated.keys().cloned());
        out.extend(st.admitted.keys().cloned());
        out.extend(st.actuated.keys().cloned());
        out.extend(st.pod_actuated.keys().cloned());
        out.extend(st.host_network.iter().cloned());
        out.into_iter().collect()
    }

    /// The container allocation of pod `uid`.
    #[must_use]
    pub fn allocated(&self, uid: &str) -> Option<PodAlloc> {
        self.lock().allocated.get(uid).cloned()
    }

    /// `true` when `uid` was admitted with `spec.hostNetwork: true` and its
    /// allocation release has not yet been durably persisted.
    ///
    /// Mirrors upstream kubelet checkpointing `hostNetwork` in sandbox config:
    /// orphan teardown consults this before running CNI `DEL`, so a retry sweep
    /// after sandbox removal (when the runtime's on-host marker is already gone)
    /// still knows never to invoke CNI `DEL`.
    #[must_use]
    pub fn is_host_network(&self, uid: &str) -> bool {
        self.lock().host_network.contains(uid)
    }

    /// The pod-level `spec.resources` allocation of pod `uid`.
    #[must_use]
    pub fn pod_level_alloc(&self, uid: &str) -> Option<ContainerAlloc> {
        self.lock().pod_allocated.get(uid).cloned()
    }

    /// Last resources confirmed written to container `name`'s cgroup.
    #[must_use]
    pub fn actuated(&self, uid: &str, name: &str) -> Option<ContainerAlloc> {
        self.lock()
            .actuated
            .get(uid)
            .and_then(|p| p.get(name))
            .cloned()
    }

    /// Last pod-level resources confirmed written to `pod-<uid>`'s parent cgroup.
    #[must_use]
    pub fn pod_level_actuated(&self, uid: &str) -> Option<ContainerAlloc> {
        self.lock().pod_actuated.get(uid).cloned()
    }

    /// `true` if container `name`'s last cgroup update failed and requires
    /// reconciliation against the runtime even when desired == last known.
    #[must_use]
    pub fn is_actuation_dirty(&self, uid: &str, name: &str) -> bool {
        self.lock()
            .actuation_dirty
            .get(uid)
            .is_some_and(|s| s.contains(name))
    }

    /// `true` if pod `uid`'s parent cgroup update failed and requires
    /// reconciliation.
    #[must_use]
    pub fn is_pod_actuation_dirty(&self, uid: &str) -> bool {
        self.lock().pod_actuation_dirty.contains(uid)
    }

    /// Records the resources container `name` now runs with and persists
    /// `actuated_pods_state`. Always retries persistence while `actuated_dirty`
    /// is set, even if `a` matches the in-memory value.
    ///
    /// # Errors
    /// Checkpoint write failed (the dirty flag stays armed for retry).
    pub fn set_actuated(&self, uid: &str, name: &str, a: ContainerAlloc) -> Result<()> {
        let _io = self.io_lock();
        let mut st = self.lock();
        let dirty_ctr = st
            .actuation_dirty
            .get(uid)
            .is_some_and(|s| s.contains(name));
        let unchanged = st
            .actuated
            .get(uid)
            .and_then(|p| p.get(name))
            .is_some_and(|old| *old == a);
        if unchanged && !dirty_ctr && !st.actuated_dirty {
            return Ok(());
        }
        st.actuated
            .entry(uid.to_owned())
            .or_default()
            .insert(name.to_owned(), a);
        if let Some(s) = st.actuation_dirty.get_mut(uid) {
            s.remove(name);
            if s.is_empty() {
                st.actuation_dirty.remove(uid);
            }
        }
        let (_st, res) = self.persist_guard(st, false);
        res
    }

    /// Marks container `name`'s cgroup actuation state dirty after a runtime
    /// update failure (optionally clearing the confirmed actuated record when
    /// a partial write may have altered the kernel limit) and checkpoints
    /// `actuated_pods_state` so reconciliation survives a revert or restart.
    ///
    /// # Errors
    /// Checkpoint write failed (in-memory invalidation still stays active and
    /// `actuated_dirty` stays armed for retry).
    pub fn invalidate_actuated(&self, uid: &str, name: &str, clear_value: bool) -> Result<()> {
        let _io = self.io_lock();
        let mut st = self.lock();
        if clear_value {
            if let Some(pod) = st.actuated.get_mut(uid) {
                pod.remove(name);
                if pod.is_empty() {
                    st.actuated.remove(uid);
                }
            }
        }
        st.actuation_dirty
            .entry(uid.to_owned())
            .or_default()
            .insert(name.to_owned());
        let (_st, res) = self.persist_guard(st, false);
        res
    }

    /// Records confirmed pod-level parent-cgroup actuation and checkpoints it.
    ///
    /// # Errors
    /// Checkpoint write failed.
    pub fn set_pod_level_actuated(&self, uid: &str, a: ContainerAlloc) -> Result<()> {
        let _io = self.io_lock();
        let mut st = self.lock();
        let dirty = st.pod_actuation_dirty.contains(uid);
        let unchanged = st.pod_actuated.get(uid).is_some_and(|old| *old == a);
        if unchanged && !dirty && !st.actuated_dirty {
            return Ok(());
        }
        st.pod_actuated.insert(uid.to_owned(), a);
        st.pod_actuation_dirty.remove(uid);
        let (_st, res) = self.persist_guard(st, false);
        res
    }

    /// Marks pod `uid`'s parent-cgroup actuation dirty (and optionally clears
    /// the confirmed record) after a failed parent cgroup update.
    ///
    /// # Errors
    /// Checkpoint write failed.
    pub fn invalidate_pod_actuated(&self, uid: &str, clear_value: bool) -> Result<()> {
        let _io = self.io_lock();
        let mut st = self.lock();
        if clear_value {
            st.pod_actuated.remove(uid);
        }
        st.pod_actuation_dirty.insert(uid.to_owned());
        let (_st, res) = self.persist_guard(st, false);
        res
    }

    /// Forgets pod `uid`'s confirmed pod-level parent-cgroup actuation (and
    /// any dirty mark) because its sandbox — and with it the pod parent cgroup
    /// — is being replaced. A fresh parent cgroup starts with the kernel
    /// defaults (unlimited), so the next sync must treat pod-level limits as
    /// never applied and actuate them before any container starts.
    ///
    /// # Errors
    /// Checkpoint write failed (in-memory state is rolled back, so the caller
    /// must not create the replacement sandbox yet).
    pub fn reset_pod_level_actuation(&self, uid: &str) -> Result<()> {
        let _io = self.io_lock();
        let mut st = self.lock();
        let old = st.pod_actuated.remove(uid);
        let old_dirty = st.pod_actuation_dirty.remove(uid);
        if old.is_none() && !old_dirty && !st.actuated_dirty {
            return Ok(());
        }
        let was_dirty = st.actuated_dirty;
        let (mut st, res) = self.persist_guard(st, false);
        if let Err(e) = res {
            if let Some(v) = old {
                st.pod_actuated.insert(uid.to_owned(), v);
            }
            if old_dirty {
                st.pod_actuation_dirty.insert(uid.to_owned());
            }
            st.actuated_dirty = was_dirty;
            return Err(e);
        }
        Ok(())
    }

    /// Persists a `RestartContainer` resize obligation against `old_id` to
    /// `actuated_pods_state` **before** the container is stopped, so a kubelet
    /// restart after an exit-0 stop still recreates the container instead of
    /// completing an `OnFailure` Job.
    ///
    /// # Errors
    /// Checkpoint write failed (in-memory state is rolled back).
    pub fn record_resize_restart(&self, uid: &str, name: &str, old_id: &str) -> Result<()> {
        let _io = self.io_lock();
        let mut st = self.lock();
        let prev = st
            .resize_restart
            .get(uid)
            .and_then(|m| m.get(name))
            .cloned();
        if prev.as_deref() == Some(old_id) && !st.actuated_dirty {
            return Ok(());
        }
        let was_dirty = st.actuated_dirty;
        st.resize_restart
            .entry(uid.to_owned())
            .or_default()
            .insert(name.to_owned(), old_id.to_owned());
        let (mut st, res) = self.persist_guard(st, false);
        if let Err(e) = res {
            match prev {
                Some(old) => {
                    st.resize_restart
                        .entry(uid.to_owned())
                        .or_default()
                        .insert(name.to_owned(), old);
                }
                None => {
                    if let Some(m) = st.resize_restart.get_mut(uid) {
                        m.remove(name);
                        if m.is_empty() {
                            st.resize_restart.remove(uid);
                        }
                    }
                }
            }
            st.actuated_dirty = was_dirty;
            return Err(e);
        }
        Ok(())
    }

    /// Clears a persisted `RestartContainer` resize obligation once the
    /// replacement container has started.
    ///
    /// # Errors
    /// Checkpoint write failed (`actuated_dirty` stays armed for retry).
    pub fn clear_resize_restart(&self, uid: &str, name: &str) -> Result<()> {
        let _io = self.io_lock();
        let mut st = self.lock();
        let (removed, empty) = match st.resize_restart.get_mut(uid) {
            Some(m) => {
                let had = m.remove(name).is_some();
                (had, m.is_empty())
            }
            None => (false, false),
        };
        if empty {
            st.resize_restart.remove(uid);
        }
        if !removed && !st.actuated_dirty {
            return Ok(());
        }
        let (_st, res) = self.persist_guard(st, false);
        res
    }

    /// The old container ID that still owes a `RestartContainer` resize restart.
    #[must_use]
    pub fn resize_restart_id(&self, uid: &str, name: &str) -> Option<String> {
        self.lock()
            .resize_restart
            .get(uid)
            .and_then(|m| m.get(name))
            .cloned()
    }

    /// `true` if any container of pod `uid` still owes a `RestartContainer`
    /// resize restart.
    #[must_use]
    pub fn has_resize_restart(&self, uid: &str) -> bool {
        self.lock()
            .resize_restart
            .get(uid)
            .is_some_and(|m| !m.is_empty())
    }

    /// Upstream `RemovePod`: the pod terminated (or was cleaned up as an
    /// orphan); its requests no longer count and its checkpoints are dropped.
    ///
    /// Rolls back in-memory removal if checkpoint persistence fails so callers
    /// (such as orphan cleanup) keep the release pending until durable.
    ///
    /// # Errors
    /// Either checkpoint could not be persisted.
    pub fn remove_pod(&self, uid: &str) -> Result<()> {
        let io = self.io_lock();
        let mut st = self.lock();
        let old_alloc = st.allocated.remove(uid);
        let old_pod_alloc = st.pod_allocated.remove(uid);
        let old_admitted = st.admitted.remove(uid);
        let alloc_changed =
            old_alloc.is_some() || old_pod_alloc.is_some() || old_admitted.is_some();
        if alloc_changed || st.allocated_dirty {
            let was_dirty = st.allocated_dirty;
            let (next_st, res) = self.persist_guard(st, true);
            st = next_st;
            if let Err(e) = res {
                if let Some(v) = old_alloc {
                    st.allocated.insert(uid.to_owned(), v);
                }
                if let Some(v) = old_pod_alloc {
                    st.pod_allocated.insert(uid.to_owned(), v);
                }
                if let Some(v) = old_admitted {
                    st.admitted.insert(uid.to_owned(), v);
                }
                st.allocated_dirty = was_dirty;
                return Err(e);
            }
        }
        st.inactive.remove(uid);
        st.unreconciled.remove(uid);
        st.host_ports.remove(uid);
        st.pending_resizes.remove(uid);
        let old_act = st.actuated.remove(uid);
        let old_pod_act = st.pod_actuated.remove(uid);
        let old_dirty = st.actuation_dirty.remove(uid);
        let old_pod_dirty = st.pod_actuation_dirty.remove(uid);
        let old_restart = st.resize_restart.remove(uid);
        let act_changed = old_act.is_some()
            || old_pod_act.is_some()
            || old_dirty.is_some()
            || old_pod_dirty
            || old_restart.is_some();
        if act_changed || st.actuated_dirty {
            let was_dirty = st.actuated_dirty;
            let (next_st, res) = self.persist_guard(st, false);
            st = next_st;
            if let Err(e) = res {
                if let Some(v) = old_act {
                    st.actuated.insert(uid.to_owned(), v);
                }
                if let Some(v) = old_pod_act {
                    st.pod_actuated.insert(uid.to_owned(), v);
                }
                if let Some(v) = old_dirty {
                    st.actuation_dirty.insert(uid.to_owned(), v);
                }
                if old_pod_dirty {
                    st.pod_actuation_dirty.insert(uid.to_owned());
                }
                if let Some(v) = old_restart {
                    st.resize_restart.insert(uid.to_owned(), v);
                }
                st.actuated_dirty = was_dirty;
                return Err(e);
            }
        }
        // Clear host-network sidecar LAST so `is_host_network(uid)` remains
        // `true` across any retry triggered by `ALLOCATED_FILE` or
        // `ACTUATED_FILE` persistence failures.
        let old_host_network = st.host_network.remove(uid);
        if old_host_network || st.host_network_dirty {
            let was_hn_dirty = st.host_network_dirty;
            let (next_st, res) = self.persist_host_network_guard(st);
            st = next_st;
            if let Err(e) = res {
                if old_host_network {
                    st.host_network.insert(uid.to_owned());
                }
                st.host_network_dirty = was_hn_dirty || old_host_network;
                return Err(e);
            }
        }
        drop(st);
        drop(io);
        let _ = self.retry_pending_resizes();
        Ok(())
    }

    /// Upstream `RemoveOrphanedPods`: forgets every pod not in `known`.
    ///
    /// Rolls back in-memory state and returns `Err` if persisting either
    /// checkpoint fails, so the orphan sweep keeps retrying until durable.
    ///
    /// # Errors
    /// Checkpoint persistence failed.
    pub fn retain(&self, known: &HashSet<String>) -> Result<()> {
        let io = self.io_lock();
        let mut st = self.lock();
        let alloc_changed = st.allocated.keys().any(|u| !known.contains(u))
            || st.pod_allocated.keys().any(|u| !known.contains(u))
            || st.admitted.keys().any(|u| !known.contains(u));
        if alloc_changed || st.allocated_dirty {
            let snap_alloc = st.allocated.clone();
            let snap_pod = st.pod_allocated.clone();
            let snap_adm = st.admitted.clone();
            let was_dirty = st.allocated_dirty;
            st.allocated.retain(|u, _| known.contains(u));
            st.pod_allocated.retain(|u, _| known.contains(u));
            st.admitted.retain(|u, _| known.contains(u));
            let (next_st, res) = self.persist_guard(st, true);
            st = next_st;
            if let Err(e) = res {
                st.allocated = snap_alloc;
                st.pod_allocated = snap_pod;
                st.admitted = snap_adm;
                st.allocated_dirty = was_dirty;
                return Err(e);
            }
        }
        st.inactive.retain(|u| known.contains(u));
        st.unreconciled.retain(|u| known.contains(u));
        st.pending_resizes.retain(|u, _| known.contains(u));
        st.host_ports.retain(|u, _| known.contains(u));
        let act_changed = st.actuated.keys().any(|u| !known.contains(u))
            || st.pod_actuated.keys().any(|u| !known.contains(u))
            || st.actuation_dirty.keys().any(|u| !known.contains(u))
            || st.pod_actuation_dirty.iter().any(|u| !known.contains(u))
            || st.resize_restart.keys().any(|u| !known.contains(u));
        if act_changed || st.actuated_dirty {
            let snap_act = st.actuated.clone();
            let snap_pod_act = st.pod_actuated.clone();
            let snap_dirty = st.actuation_dirty.clone();
            let snap_pod_dirty = st.pod_actuation_dirty.clone();
            let snap_restart = st.resize_restart.clone();
            let was_dirty = st.actuated_dirty;
            st.actuated.retain(|u, _| known.contains(u));
            st.pod_actuated.retain(|u, _| known.contains(u));
            st.actuation_dirty.retain(|u, _| known.contains(u));
            st.pod_actuation_dirty.retain(|u| known.contains(u));
            st.resize_restart.retain(|u, _| known.contains(u));
            let (next_st, res) = self.persist_guard(st, false);
            st = next_st;
            if let Err(e) = res {
                st.actuated = snap_act;
                st.pod_actuated = snap_pod_act;
                st.actuation_dirty = snap_dirty;
                st.pod_actuation_dirty = snap_pod_dirty;
                st.resize_restart = snap_restart;
                st.actuated_dirty = was_dirty;
                return Err(e);
            }
        }
        let hn_changed = st.host_network.iter().any(|u| !known.contains(u));
        if hn_changed || st.host_network_dirty {
            let snap_hn = st.host_network.clone();
            let was_hn_dirty = st.host_network_dirty;
            st.host_network.retain(|u| known.contains(u));
            let (next_st, res) = self.persist_host_network_guard(st);
            st = next_st;
            if let Err(e) = res {
                st.host_network = snap_hn;
                st.host_network_dirty = was_hn_dirty || hn_changed;
                return Err(e);
            }
        }
        drop(st);
        drop(io);
        let _ = self.retry_pending_resizes();
        Ok(())
    }

    /// Upstream `filterOutInactivePods` for a pod whose containers are all
    /// stopped (`IsPodKnownTerminated`): from now on it no longer counts
    /// against the `pods` / cpu / memory admission of other pods, matching
    /// the scheduler, which stops counting it once its terminal phase is
    /// published. Its allocation, checkpoints and host ports are kept until
    /// [`Self::remove_pod`] after the full cleanup. No-op for a pod that is
    /// not admitted. In memory only (nothing is persisted): after a kubelet
    /// restart the pod counts again until its cleanup finishes, which only
    /// over-counts.
    pub fn deactivate(&self, uid: &str) {
        let freed = {
            let mut st = self.lock();
            let newly_inactive = st.admitted.contains_key(uid) && !st.inactive.contains(uid);
            if newly_inactive {
                st.inactive.insert(uid.to_owned());
            }
            st.unreconciled.remove(uid);
            st.pending_resizes.remove(uid);
            newly_inactive
        };
        if freed {
            let _ = self.retry_pending_resizes();
        }
    }

    /// F-307: re-registers the host ports of `pod` when it holds an
    /// allocation (admitted before a kubelet restart: host ports are not
    /// checkpointed) and none are registered for it. Its worker calls this
    /// as soon as it starts, so a restored pod that is only torn down (a
    /// terminal pod is never re-admitted) still holds its ports until
    /// [`Self::remove_pod`], like a pod deactivated without a restart. Host
    /// ports are immutable, so the spec's ports are the admitted ones.
    pub fn reclaim_host_ports(&self, pod: &Arc<PodObj>) {
        let uid = pod.metadata.uid.as_str();
        let _io = self.io_lock();
        let mut st = self.lock();
        if st.allocated.contains_key(uid) && !st.host_ports.contains_key(uid) {
            register_host_ports(&mut st, uid, host_ports(pod));
        }
    }

    /// F-304: pods restored at startup that are not reconciled yet (see
    /// [`AdmitError::Deferred`]).
    #[must_use]
    pub fn unreconciled(&self) -> usize {
        self.lock().unreconciled.len()
    }

    /// `(cpu milli, memory bytes)` requested by all admitted pods.
    #[must_use]
    pub fn admitted_total(&self) -> (i64, i64) {
        self.lock()
            .admitted
            .values()
            .fold((0, 0), |(c, m), (pc, pm)| {
                (c.saturating_add(*pc), m.saturating_add(*pm))
            })
    }
}

/// Parses `MemTotal: <N> kB` from `/proc/meminfo` into bytes.
fn parse_memtotal_bytes(meminfo: &str) -> Option<i64> {
    for line in meminfo.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib = rest.split_ascii_whitespace().next()?.parse::<i64>().ok()?;
        if kib > 0 {
            return kib.checked_mul(1024);
        }
    }
    None
}

/// Counts CPUs in a Linux cpulist (`"0-3,6,8-9"` → `7`).
fn parse_cpuset_count(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut total = 0i64;
    for part in s.split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            let a: i64 = a.parse().ok()?;
            let b: i64 = b.parse().ok()?;
            if b < a {
                return None;
            }
            total = total.checked_add(b - a + 1)?;
        } else {
            let _: i64 = part.parse().ok()?;
            total = total.checked_add(1)?;
        }
    }
    (total > 0).then_some(total)
}

/// Parses cgroup v2 `cpu.max` (`"<quota> <period>"`) into effective millicores
/// (`None` when `"max"` or unreadable).
fn parse_cgroup_cpu_max_millis(s: &str) -> Option<i64> {
    let mut it = s.split_ascii_whitespace();
    let quota_str = it.next()?;
    if quota_str == "max" {
        return None;
    }
    let quota: i64 = quota_str.parse().ok()?;
    let period: i64 = it.next()?.parse().ok()?;
    if quota <= 0 || period <= 0 {
        return None;
    }
    let millis = i128::from(quota).checked_mul(1000)? / i128::from(period);
    i64::try_from(millis.max(1)).ok()
}

/// Walks every directory from `start` up to (and including) `mount` and collects
/// the tightest cgroup v2 `(cpu_millis, memory_bytes)` cap along the hierarchy.
fn cgroup_hierarchy_caps(mount: &Path, start: &Path) -> (Option<i64>, Option<i64>) {
    let mut cpu_cap: Option<i64> = None;
    let mut mem_cap: Option<i64> = None;
    let mut cur = start.to_path_buf();
    loop {
        if let Ok(s) = std::fs::read_to_string(cur.join("cpu.max")) {
            if let Some(m) = parse_cgroup_cpu_max_millis(&s) {
                cpu_cap = Some(cpu_cap.map_or(m, |c| c.min(m)));
            }
        }
        if let Ok(s) = std::fs::read_to_string(cur.join("cpuset.cpus.effective")) {
            if let Some(n) = parse_cpuset_count(&s).and_then(|c| c.checked_mul(1000)) {
                cpu_cap = Some(cpu_cap.map_or(n, |c| c.min(n)));
            }
        }
        if let Ok(s) = std::fs::read_to_string(cur.join("memory.max")) {
            let trimmed = s.trim();
            if trimmed != "max" {
                if let Ok(b) = trimmed.parse::<i64>() {
                    if b > 0 {
                        mem_cap = Some(mem_cap.map_or(b, |c| c.min(b)));
                    }
                }
            }
        }
        if cur == mount || !cur.pop() || !cur.starts_with(mount) {
            break;
        }
    }
    (cpu_cap, mem_cap)
}

/// Reads total filesystem bytes of `path` (or its nearest existing ancestor)
/// via `statvfs`.
#[cfg(target_os = "linux")]
fn fs_capacity_bytes(path: &Path) -> Option<i64> {
    let mut cur: Option<&Path> = Some(path);
    while let Some(p) = cur {
        if let Ok(st) = rk_mount::rustix::fs::statvfs(p) {
            let total = u128::from(st.f_blocks).checked_mul(u128::from(st.f_frsize))?;
            if total > 0 {
                return i64::try_from(total.min(i64::MAX as u128)).ok();
            }
        }
        cur = p.parent();
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn fs_capacity_bytes(_path: &Path) -> Option<i64> {
    None
}

/// Derives effective [`NodeResources`] from injectable host + cgroup inputs
/// (unit-testable without host privileges or real cgroupfs).
#[must_use]
pub fn detect_host_resources_from(
    meminfo: Option<&str>,
    self_cgroup: Option<&str>,
    cgroup_mount: &Path,
    cgroup_parent: Option<&Path>,
    host_cpus: Option<usize>,
    fs_bytes: Option<i64>,
) -> NodeResources {
    let def = NodeResources::default();
    let mut cpu_millis = host_cpus
        .and_then(|n| i64::try_from(n).ok())
        .filter(|&n| n > 0)
        .and_then(|n| n.checked_mul(1000))
        .unwrap_or(def.cpu_millis);
    let mut memory_bytes = meminfo
        .and_then(parse_memtotal_bytes)
        .unwrap_or(def.memory_bytes);

    let mut apply_cg = |dir: &Path| {
        let (cg_cpu, cg_mem) = cgroup_hierarchy_caps(cgroup_mount, dir);
        if let Some(c) = cg_cpu {
            cpu_millis = cpu_millis.min(c);
        }
        if let Some(m) = cg_mem {
            memory_bytes = memory_bytes.min(m);
        }
    };
    if let Some(rel) = self_cgroup {
        let trimmed = rel.trim().trim_start_matches('/');
        let start = if trimmed.is_empty() {
            cgroup_mount.to_path_buf()
        } else {
            cgroup_mount.join(trimmed)
        };
        apply_cg(&start);
    }
    if let Some(parent) = cgroup_parent {
        if parent.starts_with(cgroup_mount) {
            apply_cg(parent);
        }
    }

    let ephemeral_storage_bytes = fs_bytes
        .filter(|&b| b > 0)
        .unwrap_or(def.ephemeral_storage_bytes);
    NodeResources {
        cpu_millis: cpu_millis.max(1),
        memory_bytes: memory_bytes.max(1),
        ephemeral_storage_bytes,
        pods: def.pods,
        reserved_cpu_millis: 0,
        reserved_memory_bytes: 0,
    }
}

/// Derives effective [`NodeResources`] from the real Linux host (`/proc/meminfo`,
/// `available_parallelism`, `statvfs` on `data_dir`) capped by the active
/// cgroup v2 hierarchy (`/proc/self/cgroup` and optional `cgroup_parent` under
/// `/sys/fs/cgroup`), falling back per-resource to [`NodeResources::default`]
/// only when unreadable.
#[must_use]
pub fn detect_host_resources(data_dir: &Path, cgroup_parent: Option<&Path>) -> NodeResources {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok();
    let self_cg = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        });
    let cpus = std::thread::available_parallelism()
        .ok()
        .map(core::num::NonZeroUsize::get);
    let fs_bytes = fs_capacity_bytes(data_dir);
    detect_host_resources_from(
        meminfo.as_deref(),
        self_cg.as_deref(),
        Path::new("/sys/fs/cgroup"),
        cgroup_parent,
        cpus,
        fs_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &str) -> Quantity {
        Quantity::parse(s).unwrap()
    }

    fn container(name: &str, cpu: &str, mem: &str) -> v1::Container {
        let rl = |c: &str, m: &str| {
            Some(BTreeMap::from([
                ("cpu".to_owned(), q(c)),
                ("memory".to_owned(), q(m)),
            ]))
        };
        v1::Container {
            name: name.to_owned(),
            resources: v1::ResourceRequirements {
                requests: rl(cpu, mem),
                limits: rl(cpu, mem),
                ..v1::ResourceRequirements::default()
            },
            ..v1::Container::default()
        }
    }

    fn pod(uid: &str, cs: Vec<v1::Container>) -> Arc<PodObj> {
        let mut p = v1::Pod::default();
        p.metadata.uid = uid.to_owned();
        p.metadata.name = uid.to_owned();
        p.spec.containers = Some(cs);
        Arc::new(crate::api::Typed(p))
    }

    fn node(cpu: i64, mem: i64) -> NodeResources {
        NodeResources {
            cpu_millis: cpu,
            memory_bytes: mem,
            pods: 3,
            ..NodeResources::default()
        }
    }

    fn mgr(cpu: i64, mem: i64) -> AllocationManager {
        AllocationManager::new(&node(cpu, mem), Arc::new(CheckpointDir::in_memory())).unwrap()
    }

    const GI: i64 = 1 << 30;

    /// Per-pod memory of the state this module and [`crate::userns`] add,
    /// measured on the live managers: 100 admitted two-container pods
    /// (36-byte UIDs), each with its actuated record and a user-namespace
    /// range. Budget of the build-graph node: 1 MiB per pod.
    #[test]
    fn per_pod_state_is_measured_and_small() {
        use crate::userns::{USERNS_FILE, UserNsManager};
        const PODS: usize = 100;
        let store = Arc::new(CheckpointDir::in_memory());
        let res = NodeResources {
            cpu_millis: 1_000_000,
            memory_bytes: 1 << 50,
            pods: 110,
            ..NodeResources::default()
        };
        let alloc = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let userns = UserNsManager::new(110, Arc::clone(&store)).unwrap();
        let add = |i: usize| {
            let uid = format!("{i:08x}-0000-4000-8000-000000000000");
            let cs = vec![
                container("app", "250m", "256Mi"),
                container("sidecar", "100m", "64Mi"),
            ];
            for (name, c) in alloc.add_pod(&pod(&uid, cs)).unwrap() {
                alloc.set_actuated(&uid, &name, c).unwrap();
            }
            userns.get_or_create(&uid).unwrap();
        };
        let measure = || {
            let disk: usize = [ALLOCATED_FILE, ACTUATED_FILE, USERNS_FILE]
                .iter()
                .map(|f| store.load(f).unwrap().map_or(0, |b| b.len()))
                .sum();
            (alloc.heap_bytes() + userns.heap_bytes(), disk)
        };
        add(0);
        let (heap_one, disk_one) = measure();
        for i in 1..=PODS {
            add(i);
        }
        let (heap, disk) = measure();
        let heap_per_pod = (heap - heap_one) / PODS;
        let disk_per_pod = (disk - disk_one) / PODS;
        // The pod worker adds two `Option<PodCondition>` (resize) and a few
        // flags per pod on top of the manager state.
        let worker = 2 * core::mem::size_of::<Option<v1::PodCondition>>() + 64;
        assert!(
            (256..2048).contains(&(heap_per_pod + worker)),
            "heap {heap_per_pod} B/pod + worker {worker} B"
        );
        assert!(
            (64..1024).contains(&disk_per_pod),
            "checkpoint {disk_per_pod} B/pod"
        );
    }

    /// Upstream `TestPodRequests`-style cases: sidecars add to every later
    /// init container and to the app containers.
    #[test]
    fn pod_requests_follow_the_upstream_init_and_sidecar_formula() {
        let mut p = v1::Pod::default();
        p.spec.containers = Some(vec![container("a", "100m", "100Mi")]);
        let mut side = container("s", "200m", "50Mi");
        side.restart_policy = Some("Always".to_owned());
        p.spec.init_containers = vec![
            container("i1", "500m", "10Mi"),
            side,
            container("i2", "150m", "300Mi"),
        ];
        // max(app 100 + sidecar 200, i1 500, i2 150 + sidecar 200) = 500m;
        // max(100Mi + 50Mi, 10Mi, 300Mi + 50Mi) = 350Mi.
        assert_eq!(pod_requests(&p), (500, 350 << 20));
        p.spec.overhead = Some(BTreeMap::from([("cpu".to_owned(), q("50m"))]));
        assert_eq!(pod_requests(&p).0, 550);
    }

    #[test]
    fn admission_rejects_what_does_not_fit_with_the_upstream_message() {
        let m = mgr(2000, 4 * GI);
        assert!(
            m.add_pod(&pod("a", vec![container("c", "1500m", "1Gi")]))
                .is_ok()
        );
        let AdmitError::Rejected(r) = m
            .add_pod(&pod("b", vec![container("c", "600m", "1Gi")]))
            .unwrap_err()
        else {
            panic!("expected Rejected");
        };
        assert_eq!(r.reason, "OutOfcpu");
        assert_eq!(
            r.message,
            "Node didn't have enough resource: cpu, requested: 600, used: 1500, capacity: 2000"
        );
        let AdmitError::Rejected(r) = m
            .add_pod(&pod("b", vec![container("c", "100m", "4Gi")]))
            .unwrap_err()
        else {
            panic!("expected Rejected");
        };
        assert_eq!(r.reason, "OutOfmemory");
        assert_eq!(m.admitted_total(), (1500, GI));
        // A terminated pod frees its requests.
        m.remove_pod("a").unwrap();
        assert!(
            m.add_pod(&pod("b", vec![container("c", "600m", "1Gi")]))
                .is_ok()
        );
    }

    #[test]
    fn admission_enforces_max_pods() {
        let m = mgr(2000, 4 * GI);
        for uid in ["a", "b", "c"] {
            assert!(
                m.add_pod(&pod(uid, vec![container("c", "1m", "1Mi")]))
                    .is_ok()
            );
        }
        let AdmitError::Rejected(r) = m
            .add_pod(&pod("d", vec![container("c", "1m", "1Mi")]))
            .unwrap_err()
        else {
            panic!("expected Rejected");
        };
        assert_eq!(r.reason, "OutOfpods");
    }

    /// F-279: a pod whose containers are all stopped (`deactivate`, upstream
    /// `IsPodKnownTerminated`) stops counting against the pods / cpu /
    /// memory admission of OTHER pods while its cleanup still runs — the
    /// scheduler released it at its terminal phase — yet keeps its
    /// allocation and host ports until `remove_pod`.
    #[test]
    fn stopped_pods_no_longer_count_against_admission_until_removed() {
        let m = mgr(2000, 4 * GI); // pods: 3
        assert!(
            m.add_pod(&pod("done", vec![container("c", "1500m", "3Gi")]))
                .is_ok()
        );
        for uid in ["a", "b"] {
            assert!(
                m.add_pod(&pod(uid, vec![container("c", "1m", "1Mi")]))
                    .is_ok()
            );
        }
        let full = |uid: &str| {
            let Err(AdmitError::Rejected(r)) =
                m.add_pod(&pod(uid, vec![container("c", "1m", "1Mi")]))
            else {
                panic!("{uid}: expected Rejected");
            };
            r
        };
        let r = full("early");
        assert_eq!(r.reason, "OutOfpods");
        assert_eq!(
            r.message,
            "Node didn't have enough resource: pods, requested: 1, used: 3, capacity: 3"
        );
        // An unknown UID is a no-op.
        m.deactivate("nope");
        assert_eq!(full("still").reason, "OutOfpods");

        m.deactivate("done");
        assert!(
            m.add_pod(&pod("next", vec![container("c", "1500m", "3Gi")]))
                .is_ok(),
            "a stopped pod's pod slot, cpu and memory must be free for admission"
        );
        assert_eq!(
            m.allocated("done").map(|a| a.len()),
            Some(1),
            "the stopped pod keeps its allocation until remove_pod"
        );
        // The stopped pod is not double-released: the node is full again.
        assert_eq!(full("late").reason, "OutOfpods");
        m.remove_pod("done").unwrap();
        assert!(m.allocated("done").is_none());
        assert!(
            m.add_pod(&pod("after", vec![container("c", "1m", "1Mi")]))
                .is_err(),
            "removing an inactive pod frees nothing twice"
        );
        // An active pod's resources still count: cpu is exhausted by `next`.
        m.remove_pod("a").unwrap();
        let Err(AdmitError::Rejected(r)) =
            m.add_pod(&pod("cpu", vec![container("c", "600m", "1Mi")]))
        else {
            panic!("expected Rejected");
        };
        assert_eq!(r.reason, "OutOfcpu");
    }

    /// F-304 (rc12 Astra RC12-03): every admitted pod is restored from the
    /// checkpoint after a kubelet restart and counts again, including a
    /// finished Job whose cleanup is still pending (`inactive` is in memory
    /// only). A new pod that fits once that Job is known stopped is
    /// deferred, never terminally rejected, until the restored pods are
    /// reconciled; then it is admitted.
    #[test]
    fn a_restart_defers_capacity_rejections_until_restored_pods_reconcile() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = node(2000, 4 * GI); // pods: 3
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let done = pod("done", vec![container("c", "1500m", "3Gi")]);
        let running = pod("running", vec![container("c", "1m", "1Mi")]);
        let other = pod("other", vec![container("c", "1m", "1Mi")]);
        for p in [&done, &running, &other] {
            m.add_pod(p).unwrap();
        }
        assert_eq!(m.unreconciled(), 0, "nothing is restored on a fresh start");
        m.deactivate("done");
        drop(m);

        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        assert_eq!(m.unreconciled(), 3);
        let new = pod("new", vec![container("c", "1500m", "3Gi")]);
        let Err(AdmitError::Deferred(r)) = m.add_pod(&new) else {
            panic!("a pod that fits once `done` is reconciled must be deferred");
        };
        assert_eq!(r.reason, "OutOfpods");
        // The restored active pods re-admit (and stay counted); the decision
        // still waits on `done`.
        m.add_pod(&running).unwrap();
        m.add_pod(&other).unwrap();
        assert_eq!(m.unreconciled(), 1);
        assert!(matches!(m.add_pod(&new), Err(AdmitError::Deferred(_))));
        assert!(
            m.allocated("new").is_none(),
            "a deferred pod is not admitted"
        );
        // `done`'s containers are confirmed stopped: it no longer counts.
        m.deactivate("done");
        assert_eq!(m.unreconciled(), 0);
        m.add_pod(&new).unwrap();
        assert!(
            m.allocated("done").is_some(),
            "the finished pod keeps its allocation until remove_pod"
        );
    }

    /// F-304: once the restored pods are reconciled and still count, the
    /// rejection is final; a pod that could not fit even without any
    /// restored pod is rejected at once; a restored pod that is removed or
    /// gone from the API is reconciled too.
    #[test]
    fn a_restart_rejects_for_good_what_does_not_fit_after_reconciliation() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = node(2000, 4 * GI);
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let busy = pod("busy", vec![container("c", "1500m", "1Gi")]);
        m.add_pod(&busy).unwrap();
        m.add_pod(&pod("gone", vec![container("c", "1m", "1Mi")]))
            .unwrap();
        drop(m);

        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let huge = pod("huge", vec![container("c", "3", "1Gi")]);
        let Err(AdmitError::Rejected(r)) = m.add_pod(&huge) else {
            panic!("a pod over node allocatable is rejected at once");
        };
        assert_eq!(r.reason, "OutOfcpu");
        let new = pod("new", vec![container("c", "1500m", "1Gi")]);
        assert!(matches!(m.add_pod(&new), Err(AdmitError::Deferred(_))));
        m.add_pod(&busy).unwrap();
        // `gone` vanished while the kubelet was down.
        m.retain(&HashSet::from(["busy".to_owned()])).unwrap();
        assert_eq!(m.unreconciled(), 0);
        let Err(AdmitError::Rejected(r)) = m.add_pod(&new) else {
            panic!("`busy` still runs: the rejection is final");
        };
        assert_eq!(r.reason, "OutOfcpu");
        m.remove_pod("busy").unwrap();
        m.add_pod(&new).unwrap();
    }

    /// F-304: the deferral is bounded. A restored pod that never
    /// reconciles (stop never confirmed, runtime down) counts again once the
    /// reconciliation window closed, and the rejection is final.
    #[test]
    fn a_restart_deferral_ends_with_the_reconcile_window() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = node(2000, 4 * GI);
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        m.add_pod(&pod("stuck", vec![container("c", "1500m", "1Gi")]))
            .unwrap();
        m.add_pod(&port_pod("ports", &[("", "", 21017)], None))
            .unwrap();
        drop(m);

        let open = AllocationManager::new(&res, Arc::clone(&store))
            .unwrap()
            .with_reconcile_grace(core::time::Duration::from_secs(3600));
        let new = pod("new", vec![container("c", "1500m", "1Gi")]);
        assert!(matches!(open.add_pod(&new), Err(AdmitError::Deferred(_))));
        drop(open);

        let closed = AllocationManager::new(&res, store)
            .unwrap()
            .with_reconcile_grace(core::time::Duration::ZERO);
        assert_eq!(closed.unreconciled(), 2, "nothing reconciled the pods");
        let Err(AdmitError::Rejected(r)) = closed.add_pod(&new) else {
            panic!("after the window the unreconciled pod counts: final rejection");
        };
        assert_eq!(r.reason, "OutOfcpu");
        // A host-port pod is decided too (its own port is free).
        closed
            .add_pod(&port_pod("web", &[("", "", 8080)], None))
            .unwrap();
    }

    /// F-304 / RC12-03 "keep port ownership": host ports are not
    /// checkpointed, so after a restart a restored pod's ports are unknown
    /// until its worker starts. A new pod claiming host ports is deferred
    /// meanwhile instead of being admitted onto a port a restored pod may
    /// hold.
    #[test]
    fn a_restart_defers_host_port_pods_until_restored_ports_are_known() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = NodeResources {
            pods: 110,
            ..node(4000, 4 * GI)
        };
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let holder = port_pod("holder", &[("", "", 21017)], None);
        m.add_pod(&holder).unwrap();
        drop(m);

        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let ss = port_pod("ss-0", &[("", "", 21017)], None);
        let Err(AdmitError::Deferred(r)) = m.add_pod(&ss) else {
            panic!("a host-port pod must wait for the restored pods' ports");
        };
        assert_eq!(r.reason, REASON_NODE_PORTS);
        assert_eq!(r.message, MSG_PORTS_UNRECONCILED);
        // Pods without host ports are not held back by unknown ports.
        m.add_pod(&pod("plain", vec![container("c", "1m", "1Mi")]))
            .unwrap();
        m.add_pod(&holder).unwrap();
        assert!(node_ports_rejected(&m, &ss), "the holder still binds 21017");
    }

    /// F-307: a restored pod that is only torn down (terminal: never
    /// re-admitted) re-claims its host ports when its worker starts, so
    /// once it is reconciled (its stop confirmed) a new pod still cannot
    /// take its port before [`AllocationManager::remove_pod`], like a pod
    /// deactivated without a restart. Reclaiming is a no-op for a pod
    /// without an allocation, and every deferral is counted.
    #[test]
    fn a_restored_terminal_pod_keeps_its_host_ports_until_removed() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = NodeResources {
            pods: 110,
            ..node(4000, 4 * GI)
        };
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let job = port_pod("job", &[("", "", 21017)], None);
        m.add_pod(&job).unwrap();
        // Without a restart: deactivated, the port stays bound.
        m.deactivate("job");
        assert!(np(&m, "same", &[("", "", 21017)]), "inactive, still bound");
        drop(m);

        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let next = port_pod("next", &[("", "", 21017)], None);
        assert!(matches!(m.add_pod(&next), Err(AdmitError::Deferred(_))));
        assert_eq!(m.deferred_admissions(), 1);
        // The terminal pod's worker starts: it reclaims, then confirms the
        // stop (reconciled) without ever re-admitting.
        m.reclaim_host_ports(&job);
        m.reclaim_host_ports(&next);
        assert!(m.allocated("next").is_none(), "reclaim never admits");
        m.deactivate("job");
        assert_eq!(m.unreconciled(), 0);
        assert!(
            node_ports_rejected(&m, &next),
            "F-307: the restored terminal pod still binds 21017"
        );
        assert_eq!(
            m.deferred_admissions(),
            1,
            "a final decision is not a deferral"
        );
        m.remove_pod("job").unwrap();
        m.add_pod(&next).unwrap();
    }

    fn port_pod(uid: &str, ports: &[(&str, &str, i32)], sidecar: Option<i32>) -> Arc<PodObj> {
        let mut c = container("c", "1m", "1Mi");
        c.ports = ports
            .iter()
            .map(|&(ip, proto, port)| v1::ContainerPort {
                host_ip: ip.to_owned(),
                protocol: proto.to_owned(),
                host_port: port,
                container_port: 80,
                ..v1::ContainerPort::default()
            })
            .collect();
        let mut p = (*pod(uid, vec![c])).clone();
        for (name, restart, port) in [
            ("sidecar", Some("Always"), sidecar),
            ("init", None, Some(7000)),
        ] {
            let Some(port) = port else { continue };
            let mut ic = container(name, "1m", "1Mi");
            ic.restart_policy = restart.map(str::to_owned);
            ic.ports = vec![v1::ContainerPort {
                host_port: port,
                container_port: port,
                ..v1::ContainerPort::default()
            }];
            p.0.spec.init_containers.push(ic);
        }
        Arc::new(p)
    }

    fn node_ports_rejected(m: &AllocationManager, p: &Arc<PodObj>) -> bool {
        match m.add_pod(p) {
            Err(AdmitError::Rejected(r)) => {
                assert_eq!(r.reason, REASON_NODE_PORTS);
                assert_eq!(r.message, MSG_NODE_PORTS);
                true
            }
            Ok(_) => false,
            Err(e) => panic!("unexpected {e:?}"),
        }
    }

    fn np(m: &AllocationManager, uid: &str, ports: &[(&str, &str, i32)]) -> bool {
        node_ports_rejected(m, &port_pod(uid, ports, None))
    }

    /// Conformance `[sig-apps] StatefulSet … Should recreate evicted
    /// statefulset`: a pod pinned (`nodeName`) to a node where another
    /// admitted pod already binds its `hostPort` is rejected at kubelet
    /// admission (`NodePorts`, upstream `HostPortInfo.CheckConflict`
    /// semantics) so the StatefulSet controller sees it `Failed` and
    /// recreates it; once the holder terminates the port is free again.
    #[test]
    fn admission_rejects_conflicting_host_ports() {
        let res = NodeResources {
            pods: 110,
            ..node(4000, 4 * GI)
        };
        let store = Arc::new(CheckpointDir::in_memory());
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        // Empty IP / protocol sanitize to 0.0.0.0 / TCP.
        assert!(!np(&m, "holder", &[("", "", 21017)]));
        assert!(np(&m, "ss-0", &[("", "TCP", 21017)]));
        assert!(np(&m, "ip", &[("10.0.0.1", "", 21017)]));
        // Another protocol does not conflict; re-admitting the holder never
        // conflicts with itself.
        assert!(!np(&m, "udp", &[("", "UDP", 21017)]));
        assert!(!np(&m, "holder", &[("", "", 21017)]));
        // Specific IPs conflict only with the same IP or the wildcard.
        assert!(!np(&m, "a1", &[("10.0.0.1", "TCP", 8080)]));
        assert!(!np(&m, "a2", &[("10.0.0.2", "TCP", 8080)]));
        assert!(np(&m, "a3", &[("10.0.0.2", "TCP", 8080)]));
        assert!(np(&m, "any", &[("", "TCP", 8080)]));
        // A restartable (sidecar) init container's host port counts; a
        // plain init container's (7000 in every `port_pod`) does not.
        assert!(!node_ports_rejected(&m, &port_pod("side", &[], Some(9000))));
        assert!(np(&m, "side2", &[("", "", 9000)]));
        // Pods without host ports are never NodePorts-rejected.
        assert!(!np(&m, "plain", &[]));
        // A rejected pod never held the port; a terminated holder frees it.
        m.remove_pod("holder").unwrap();
        assert!(!np(&m, "ss-0b", &[("", "", 21017)]));
        drop(m);

        // After a kubelet restart the re-admitted pod re-claims its port.
        let m = AllocationManager::new(&res, store).unwrap();
        assert!(!np(&m, "ss-0b", &[("", "", 21017)]));
        // F-304: the other restored pods' host ports are unknown until they
        // are reconciled, so a new host-port pod is deferred, not decided.
        assert!(matches!(
            m.add_pod(&port_pod("late", &[("", "", 21017)], None)),
            Err(AdmitError::Deferred(ref r)) if r.message == MSG_PORTS_UNRECONCILED
        ));
        m.retain(&HashSet::from(["ss-0b".to_owned()])).unwrap();
        assert!(np(&m, "late", &[("", "", 21017)]));
        m.retain(&HashSet::new()).unwrap();
        assert!(!np(&m, "late", &[("", "", 21017)]));
    }

    fn mapping(
        ip: &str,
        proto: crate::runtime::PortProtocol,
        host: u16,
        cont: u16,
    ) -> crate::runtime::HostPortMapping {
        crate::runtime::HostPortMapping {
            host_port: host,
            container_port: cont,
            protocol: proto,
            host_ip: ip.to_owned(),
        }
    }

    /// Conformance `[sig-network] HostPort validates that there is no
    /// conflict between pods with same hostPort but different hostIP and
    /// protocol`: `pod1` (`127.0.0.1`/TCP), `pod2` (node IP/TCP) and `pod3`
    /// (node IP/UDP) share `hostPort` 54323. Each pod forwards exactly its
    /// own `(hostIP, hostPort, protocol)` tuple to its `containerPort` —
    /// nothing is widened to a wildcard IP or another protocol, so the three
    /// sandboxes' CNI `portmap` rules never clobber one another.
    #[test]
    fn port_mappings_keep_host_ip_and_protocol_per_pod() {
        use crate::runtime::PortProtocol::{Tcp, Udp};
        let one = |ip: &str, proto: &str| -> v1::Pod {
            let mut c = container("agnhost", "1m", "1Mi");
            c.ports = vec![v1::ContainerPort {
                host_ip: ip.to_owned(),
                protocol: proto.to_owned(),
                host_port: 54323,
                container_port: 8080,
                ..v1::ContainerPort::default()
            }];
            pod("p", vec![c]).0.clone()
        };
        assert_eq!(
            pod_port_mappings(&one("127.0.0.1", "TCP")),
            vec![mapping("127.0.0.1", Tcp, 54323, 8080)]
        );
        assert_eq!(
            pod_port_mappings(&one("192.168.104.4", "TCP")),
            vec![mapping("192.168.104.4", Tcp, 54323, 8080)]
        );
        assert_eq!(
            pod_port_mappings(&one("192.168.104.4", "UDP")),
            vec![mapping("192.168.104.4", Udp, 54323, 8080)]
        );
        // Only an omitted host IP means every address; explicit wildcards
        // keep their literal (and address family); empty protocol = TCP.
        for (ip, want) in [("", ""), ("0.0.0.0", "0.0.0.0"), ("::", "::")] {
            assert_eq!(
                pod_port_mappings(&one(ip, "")),
                vec![mapping(want, Tcp, 54323, 8080)],
                "{ip:?}"
            );
        }
        // Whitespace is never trimmed into an address: not forwarded.
        for ip in [" 0.0.0.0 ", " ", "\t", "127.0.0.1 "] {
            assert!(pod_port_mappings(&one(ip, "")).is_empty(), "{ip:?}");
        }
        // IPv6 literals are canonicalised.
        assert_eq!(
            pod_port_mappings(&one("fd00:0::1", "UDP")),
            vec![mapping("fd00::1", Udp, 54323, 8080)]
        );
    }

    /// Admission and forwarding parse `hostIP` identically
    /// ([`parse_host_ip`]): the same canonical address, and an input
    /// forwarding refuses is admitted as the all-addresses wildcard (it
    /// conflicts with every address on that port).
    #[test]
    fn host_ip_is_parsed_identically_for_admission_and_forwarding() {
        assert_eq!(parse_host_ip(""), Some(HostIp::Omitted));
        assert_eq!(
            parse_host_ip("::"),
            Some(HostIp::Ip(std::net::Ipv6Addr::UNSPECIFIED.into()))
        );
        for bad in [" ", " 0.0.0.0", "0.0.0.0 ", "localhost", "10.0.0.1/32"] {
            assert_eq!(parse_host_ip(bad), None, "{bad:?}");
        }
        let one = |ip: &str| -> v1::Pod {
            let mut c = container("c", "1m", "1Mi");
            c.ports = vec![v1::ContainerPort {
                host_ip: ip.to_owned(),
                host_port: 54323,
                container_port: 8080,
                ..v1::ContainerPort::default()
            }];
            pod("p", vec![c]).0.clone()
        };
        let ips =
            |ip: &str| -> Vec<String> { host_ports(&one(ip)).into_iter().map(|h| h.ip).collect() };
        assert_eq!(ips("fd00:0::1"), ["fd00::1"]);
        assert_eq!(
            pod_port_mappings(&one("fd00:0::1"))
                .into_iter()
                .map(|m| m.host_ip)
                .collect::<Vec<_>>(),
            ["fd00::1"]
        );
        assert_eq!(ips(""), [BIND_ALL_HOST_IP]);
        assert_eq!(ips(" 127.0.0.1"), [BIND_ALL_HOST_IP], "fail closed");
        assert!(pod_port_mappings(&one(" 127.0.0.1")).is_empty());
        assert_eq!(ips("::"), ["::"]);
    }

    /// Fail closed: only well-formed `hostPort > 0` entries are forwarded;
    /// anything unparseable is dropped (never forwarded on a wildcard or as
    /// TCP), duplicates collapse, plain init containers and `hostNetwork`
    /// pods get none, restartable sidecars count like app containers.
    #[test]
    fn port_mappings_fail_closed_and_skip_unforwarded_containers() {
        use crate::runtime::PortProtocol::{Sctp, Tcp};
        let port = |ip: &str, proto: &str, host: i32, cont: i32| v1::ContainerPort {
            host_ip: ip.to_owned(),
            protocol: proto.to_owned(),
            host_port: host,
            container_port: cont,
            ..v1::ContainerPort::default()
        };
        let mut c = container("c", "1m", "1Mi");
        c.ports = vec![
            port("", "TCP", 0, 80),             // no hostPort: not forwarded
            port("", "TCP", 8080, 80),          // forwarded
            port("", "TCP", 8080, 80),          // exact duplicate
            port("", "tcp", 8081, 80),          // unknown spelling
            port("not-an-ip", "TCP", 8082, 80), // bad hostIP
            port("", "TCP", 70000, 80),         // out of range
            port("", "TCP", 8083, 0),           // no containerPort
            port("", "TCP", -1, 80),            // negative
            port("10.0.0.1", "SCTP", 8084, 84), // forwarded
        ];
        let mut p = pod("p", vec![c]).0.clone();
        let mut init = container("init", "1m", "1Mi");
        init.ports = vec![port("", "TCP", 7000, 7000)];
        let mut side = container("side", "1m", "1Mi");
        side.restart_policy = Some("Always".to_owned());
        side.ports = vec![port("", "TCP", 9000, 9001)];
        p.spec.init_containers = vec![init, side];
        assert_eq!(
            pod_port_mappings(&p),
            vec![
                mapping("", Tcp, 9000, 9001),
                mapping("", Tcp, 8080, 80),
                mapping("10.0.0.1", Sctp, 8084, 84),
            ]
        );
        p.spec.host_network = true;
        assert!(pod_port_mappings(&p).is_empty());
    }

    /// Upstream `TestHandlePodResourcesResize` cases: CPU and memory decrease
    /// (expect InProgress); CPU increase with memory decrease (expect
    /// InProgress); CPU increase beyond current capacity (expect Deferred);
    /// memory increase beyond node capacity (expect Deferred); no resize.
    #[test]
    fn handle_pod_resources_resize() {
        let m = mgr(4000, 4 * GI);
        m.add_pod(&pod("p", vec![container("c1", "1000m", "1Gi")]))
            .unwrap();
        m.add_pod(&pod("other", vec![container("c", "2000m", "1Gi")]))
            .unwrap();
        let unchanged = pod("p", vec![container("c1", "1", "1Gi")]);
        assert_eq!(m.resize(&unchanged, true), ResizeDecision::Unchanged);

        let down = pod("p", vec![container("c1", "500m", "500Mi")]);
        assert_eq!(m.resize(&down, true), ResizeDecision::Accepted);
        assert_eq!(m.allocated("p").unwrap(), pod_alloc_of(&down));

        let mixed = pod("p", vec![container("c1", "1500m", "256Mi")]);
        assert_eq!(m.resize(&mixed, true), ResizeDecision::Accepted);

        let too_much_cpu = pod("p", vec![container("c1", "2500m", "256Mi")]);
        assert_eq!(
            m.resize(&too_much_cpu, true),
            ResizeDecision::Pending {
                reason: REASON_DEFERRED,
                message: "Node didn't have enough resource: cpu, requested: 2500, used: 2000, \
                          capacity: 4000"
                    .to_owned(),
            }
        );
        // A deferred resize never changes the allocation.
        assert_eq!(m.allocated("p").unwrap(), pod_alloc_of(&mixed));

        let too_much_mem = pod("p", vec![container("c1", "1500m", "8Gi")]);
        let ResizeDecision::Pending { reason, message } = m.resize(&too_much_mem, true) else {
            panic!("expected pending");
        };
        assert_eq!(reason, REASON_DEFERRED);
        assert!(message.contains("memory, requested: 8589934592, used: 1073741824"));

        // The deferred resize is admitted once the other pod is gone.
        m.remove_pod("other").unwrap();
        assert_eq!(m.resize(&too_much_cpu, true), ResizeDecision::Accepted);
    }

    #[test]
    fn a_runtime_without_in_place_updates_makes_resizes_infeasible() {
        let m = mgr(4000, 4 * GI);
        m.add_pod(&pod("p", vec![container("c1", "1", "1Gi")]))
            .unwrap();
        let up = pod("p", vec![container("c1", "2", "1Gi")]);
        assert_eq!(
            m.resize(&up, false),
            ResizeDecision::Pending {
                reason: REASON_INFEASIBLE,
                message: UNSUPPORTED_MESSAGE.to_owned(),
            }
        );
    }

    /// Upstream `TestUpdatePodFromAllocation`.
    #[test]
    fn update_pod_from_allocation_overrides_only_resizable_resources() {
        let mut c = container("c1", "2", "2Gi");
        c.resources
            .limits
            .as_mut()
            .unwrap()
            .insert("example.com/gpu".to_owned(), q("1"));
        let desired = pod("p", vec![c, container("c2", "1", "1Gi")]);
        let allocated = pod_alloc_of(&pod(
            "p",
            vec![container("c1", "1", "1Gi"), container("c2", "1", "1Gi")],
        ));
        let got = update_pod_from_allocation(&desired, &allocated);
        let cs = got.spec.containers.as_ref().unwrap();
        let c1 = &cs.first().unwrap().resources;
        assert_eq!(ContainerAlloc::of(c1), *allocated.get("c1").unwrap());
        assert!(c1.limits.as_ref().unwrap().contains_key("example.com/gpu"));
        // Nothing to change: the very same object is returned.
        let same = update_pod_from_allocation(&got, &allocated);
        assert!(Arc::ptr_eq(&same, &got));
    }

    /// Blocker 6 unit regression: when the accepted pod-level allocation is
    /// explicitly absent (`None`), projection strips unaccepted/deferred API
    /// pod-level cpu/memory resources while preserving non-resizable resources.
    #[test]
    fn update_pod_from_allocation_clears_unaccepted_first_pod_level_resize() {
        let mut desired = (*pod("p", vec![container("c1", "500m", "512Mi")])).clone();
        let mut reqs = BTreeMap::new();
        reqs.insert("cpu".to_owned(), q("4"));
        reqs.insert("memory".to_owned(), q("4Gi"));
        let mut lims = BTreeMap::new();
        lims.insert("memory".to_owned(), q("4Gi"));
        lims.insert("hugepages-2Mi".to_owned(), q("16Mi"));
        desired.spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: Some(reqs),
            limits: Some(lims),
            ..v1::ResourceRequirements::default()
        }));
        let desired = Arc::new(desired);
        let allocated = pod_alloc_of(&desired);
        let projected = update_pod_from_allocation_with_pod_level(&desired, &allocated, None);
        assert!(
            pod_level_alloc_of(&projected).is_none(),
            "deferred first pod-level resize must not leak into projected pod"
        );
        assert!(
            projected
                .spec
                .resources
                .as_deref()
                .and_then(|r| r.limits.as_ref())
                .is_some_and(|m| m.contains_key("hugepages-2Mi")),
            "non-resizable pod-level resource must be preserved"
        );
    }

    /// Behaviour across a kubelet restart: the checkpointed allocation (not
    /// the newer spec) is what the pod is re-admitted with, admitted
    /// requests still count before any worker re-added its pod, and the
    /// actuated state survives.
    #[test]
    fn allocation_survives_a_kubelet_restart() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = node(4000, 4 * GI);
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let p = pod("p", vec![container("c1", "1", "1Gi")]);
        m.add_pod(&p).unwrap();
        m.add_pod(&pod("big", vec![container("c", "2500m", "1Gi")]))
            .unwrap();
        m.set_actuated(
            "p",
            "c1",
            ContainerAlloc::of(&container("c1", "1", "1Gi").resources),
        )
        .unwrap();
        drop(m);

        let m = AllocationManager::new(&res, store).unwrap();
        assert_eq!(m.persist_failures(), 0);
        assert_eq!(m.admitted_total(), (3500, 2 * GI));
        // The spec was resized while the kubelet was down: the pod is
        // admitted with what was allocated, and the resize is deferred
        // because `big` (not re-added yet) still counts.
        let resized = pod("p", vec![container("c1", "2", "1Gi")]);
        let alloc = m.add_pod(&resized).unwrap();
        assert_eq!(alloc, pod_alloc_of(&p));
        assert!(matches!(
            m.resize(&resized, true),
            ResizeDecision::Pending {
                reason: REASON_DEFERRED,
                ..
            }
        ));
        assert_eq!(
            m.actuated("p", "c1"),
            Some(ContainerAlloc::of(&container("c1", "1", "1Gi").resources))
        );
        // Pods that vanished while the kubelet was down are forgotten; the
        // released capacity immediately retries and admits the pending resize.
        m.retain(&HashSet::from(["p".to_owned()])).unwrap();
        assert_eq!(m.admitted_total(), (2000, GI));
        assert_eq!(m.resize(&resized, true), ResizeDecision::Unchanged);
    }

    #[test]
    fn a_corrupt_checkpoint_fails_closed() {
        let store = Arc::new(CheckpointDir::in_memory());
        store
            .store(ALLOCATED_FILE, b"v1\nC\tp\tc\tnot-a-quantity\t-\t-\t-\n")
            .unwrap();
        assert!(AllocationManager::new(&node(1000, GI), Arc::clone(&store)).is_err());
        store.store(ALLOCATED_FILE, b"v1\n").unwrap();
        store
            .store(ACTUATED_FILE, b"v1\nC\tp\tc\tnot-a-quantity\t-\t-\t-\n")
            .unwrap();
        assert!(AllocationManager::new(&node(1000, GI), store).is_err());
    }

    #[test]
    fn failed_checkpoint_writes_are_not_acknowledged_and_retry_dirty_actuated() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = node(4000, 4 * GI);
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        let p = pod("p", vec![container("c1", "1", "1Gi")]);
        m.add_pod(&p).unwrap();

        // Fail checkpoint writes: add_pod and resize MUST NOT acknowledge or mutate in-memory state.
        store.set_fail_writes(true);
        let p2 = pod("p2", vec![container("c1", "500m", "256Mi")]);
        assert!(matches!(m.add_pod(&p2), Err(AdmitError::Persist(_))));
        assert!(m.allocated("p2").is_none());
        assert_eq!(m.admitted_total(), (1000, GI));
        let up = pod("p", vec![container("c1", "2", "1Gi")]);
        assert!(matches!(m.resize(&up, true), ResizeDecision::Error(_)));
        assert_eq!(m.allocated("p").unwrap(), pod_alloc_of(&p));
        assert_eq!(m.admitted_total(), (1000, GI));

        // Fail actuated write: identical subsequent call MUST retry persistence once writable.
        let a = ContainerAlloc::of(&container("c1", "1", "1Gi").resources);
        assert!(m.set_actuated("p", "c1", a.clone()).is_err());
        store.set_fail_writes(false);
        assert!(m.set_actuated("p", "c1", a.clone()).is_ok());
        drop(m);

        // Restart confirms the retried actuated write reached durable storage.
        let m2 = AllocationManager::new(&res, store).unwrap();
        assert_eq!(m2.actuated("p", "c1"), Some(a));
    }

    #[test]
    fn unrepresentable_quantities_are_rejected_before_admission_and_resize() {
        let m = mgr(4000, 4 * GI);
        // Positive CPU quantity overflowing i64 millicores: must NOT become 0.
        let huge = pod(
            "huge",
            vec![container("c1", "99999999999999999999", "64Mi")],
        );
        let AdmitError::Rejected(r) = m.add_pod(&huge).unwrap_err() else {
            panic!("expected Rejected");
        };
        assert_eq!(r.reason, "InvalidResourceQuantity");
        assert_eq!(m.admitted_total(), (0, 0));

        // Valid pod resized to an overflowing memory quantity must be Infeasible.
        let ok = pod("ok", vec![container("c1", "100m", "64Mi")]);
        m.add_pod(&ok).unwrap();
        let huge_mem = pod(
            "ok",
            vec![container("c1", "100m", "99999999999999999999999")],
        );
        assert!(matches!(
            m.resize(&huge_mem, true),
            ResizeDecision::Pending {
                reason: REASON_INFEASIBLE,
                ..
            }
        ));
    }

    #[test]
    fn detect_host_resources_applies_cgroup_v2_caps() {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("rk-alloc-cg-{}-{n}", std::process::id()));
        let sub = root.join("kubepods").join("slice");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(root.join("memory.max"), "max\n").unwrap();
        std::fs::write(
            root.join("kubepods").join("memory.max"),
            format!("{}\n", 6 * GI),
        )
        .unwrap();
        std::fs::write(sub.join("cpu.max"), "300000 100000\n").unwrap();
        let meminfo = "MemTotal:       16777216 kB\nMemFree:         8388608 kB\n";

        let r = detect_host_resources_from(
            Some(meminfo),
            Some("/kubepods/slice"),
            &root,
            None,
            Some(8),
            Some(50 * GI),
        );
        assert_eq!(r.cpu_millis, 3000, "capped by cgroup cpu.max");
        assert_eq!(r.memory_bytes, 6 * GI, "capped by ancestor memory.max");
        assert_eq!(r.ephemeral_storage_bytes, 50 * GI);

        // Without cgroup caps, full host capacity is derived (not fixed 2 CPU / 4 GiB).
        let uncapped =
            detect_host_resources_from(Some(meminfo), None, &root, None, Some(8), Some(50 * GI));
        assert_eq!(uncapped.cpu_millis, 8000);
        assert_eq!(uncapped.memory_bytes, 16 * GI);
        drop(std::fs::remove_dir_all(&root));
    }

    #[test]
    fn host_network_flag_persists_across_restart_and_rolls_back_on_remove_failure() {
        let store = Arc::new(CheckpointDir::in_memory());
        let m1 = AllocationManager::new(&node(4_000, 8 * GI), Arc::clone(&store)).unwrap();
        let mut p_hn = v1::Pod::default();
        p_hn.metadata.uid = "uid-hn".to_owned();
        p_hn.spec.host_network = true;
        p_hn.spec.containers = Some(vec![container("c1", "500m", "100Mi")]);
        m1.add_pod(&Arc::new(crate::api::Typed(p_hn))).unwrap();
        m1.add_pod(&pod("uid-cni", vec![container("c1", "500m", "100Mi")]))
            .unwrap();
        assert!(m1.is_host_network("uid-hn"));
        assert!(!m1.is_host_network("uid-cni"));

        // Reload from checkpoint: host_network survives kubelet restart.
        let m2 = AllocationManager::new(&node(4_000, 8 * GI), Arc::clone(&store)).unwrap();
        assert!(m2.is_host_network("uid-hn"));
        assert!(!m2.is_host_network("uid-cni"));

        // Failed remove_pod persist MUST roll back host_network so a retry sweep
        // still skips CNI DEL.
        store.set_fail_writes(true);
        assert!(m2.remove_pod("uid-hn").is_err());
        assert!(
            m2.is_host_network("uid-hn"),
            "host_network must stay recorded until remove_pod durably persists"
        );

        // Once writes heal, remove_pod durably clears host_network.
        store.set_fail_writes(false);
        m2.remove_pod("uid-hn").unwrap();
        assert!(!m2.is_host_network("uid-hn"));
        let m3 = AllocationManager::new(&node(4_000, 8 * GI), Arc::clone(&store)).unwrap();
        assert!(!m3.is_host_network("uid-hn"));
    }

    /// Astra R1 P1 BLOCKER regression: rolling back to base `3e6dad9f` after
    /// admitting a `hostNetwork: true` pod MUST succeed — `allocated_pods_state`
    /// must remain byte-compatible with the unmodified `3e6dad9f` v1 decoder
    /// (which rejects any unknown record tag as a corrupt checkpoint and aborts
    /// shipped Rt startup).
    #[test]
    fn allocated_pods_state_is_byte_compatible_with_3e6dad9f_base_decoder() {
        /// Frozen copy of `3e6dad9f:crates/rk-kubelet/src/allocation.rs:decode`
        /// acceptance rules (only P, C, R, D, DP, K tags under header `v1`).
        #[allow(clippy::type_complexity)]
        fn decode_base_3e6dad9f(
            raw: &[u8],
        ) -> Option<(BTreeMap<String, (i64, i64)>, BTreeMap<String, PodAlloc>)> {
            let text = core::str::from_utf8(raw).ok()?;
            let mut lines = text.lines();
            if lines.next()? != "v1" {
                return None;
            }
            let mut admitted = BTreeMap::new();
            let mut allocated: BTreeMap<String, PodAlloc> = BTreeMap::new();
            for line in lines {
                let f: Vec<&str> = line.split('\t').collect();
                match f.as_slice() {
                    ["P", uid, cpu, mem] => {
                        admitted.insert((*uid).to_owned(), (cpu.parse().ok()?, mem.parse().ok()?));
                    }
                    ["C", uid, name, cr, cl, mr, ml] => {
                        let a = ContainerAlloc {
                            cpu_request: decode_q(cr)?,
                            cpu_limit: decode_q(cl)?,
                            memory_request: decode_q(mr)?,
                            memory_limit: decode_q(ml)?,
                        };
                        allocated
                            .entry((*uid).to_owned())
                            .or_default()
                            .insert((*name).to_owned(), a);
                    }
                    ["R", _uid, cr, cl, mr, ml] => {
                        let _ = (decode_q(cr)?, decode_q(cl)?, decode_q(mr)?, decode_q(ml)?);
                    }
                    ["D", _, _] | ["DP", _] | ["K", _, _, _] => {}
                    _ => return None,
                }
            }
            Some((admitted, allocated))
        }

        const MI: i64 = 1 << 20;
        let store = Arc::new(CheckpointDir::in_memory());
        let m = AllocationManager::new(&node(4_000, 8 * GI), Arc::clone(&store)).unwrap();
        let mut p_hn = v1::Pod::default();
        p_hn.metadata.uid = "uid-hn".to_owned();
        p_hn.spec.host_network = true;
        p_hn.spec.containers = Some(vec![container("app", "500m", "100Mi")]);
        m.add_pod(&Arc::new(crate::api::Typed(p_hn))).unwrap();
        m.add_pod(&pod("uid-cni", vec![container("web", "250m", "64Mi")]))
            .unwrap();

        let raw = store
            .load(ALLOCATED_FILE)
            .unwrap()
            .expect("allocated_pods_state written");
        let (admitted, allocated) = decode_base_3e6dad9f(&raw).unwrap_or_else(|| {
            panic!(
                "base 3e6dad9f decoder rejected allocated_pods_state:\n{}",
                String::from_utf8_lossy(&raw)
            )
        });
        assert_eq!(admitted.get("uid-hn"), Some(&(500, 100 * MI)));
        assert_eq!(admitted.get("uid-cni"), Some(&(250, 64 * MI)));
        assert!(allocated.contains_key("uid-hn"));
        assert!(allocated.contains_key("uid-cni"));
    }

    #[test]
    fn missing_corrupt_or_unreadable_host_network_sidecar_never_fails_startup() {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        const MI: i64 = 1 << 20;
        let root = std::env::temp_dir().join(format!(
            "rk-alloc-hn-sidecar-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        drop(std::fs::remove_dir_all(&root));
        let store = Arc::new(CheckpointDir::open(&root).unwrap());
        let m = AllocationManager::new(&node(4_000, 8 * GI), Arc::clone(&store)).unwrap();
        let mut p_hn = v1::Pod::default();
        p_hn.metadata.uid = "uid-hn".to_owned();
        p_hn.spec.host_network = true;
        p_hn.spec.containers = Some(vec![container("app", "500m", "100Mi")]);
        m.add_pod(&Arc::new(crate::api::Typed(p_hn))).unwrap();
        let sidecar = root.join(HOST_NETWORK_FILE);
        assert!(sidecar.is_file(), "sidecar checkpoint written to disk");

        // 1. Missing sidecar: startup succeeds, allocations preserved, mode degrades to Unknown.
        std::fs::remove_file(&sidecar).unwrap();
        let m_missing = AllocationManager::new(&node(4_000, 8 * GI), Arc::clone(&store)).unwrap();
        assert_eq!(m_missing.admitted_total(), (500, 100 * MI));
        assert!(!m_missing.is_host_network("uid-hn"));

        // 2. Corrupt checksum / bytes on disk: startup still succeeds.
        std::fs::write(&sidecar, b"corrupt-raw-bytes\n").unwrap();
        let m_corrupt = AllocationManager::new(&node(4_000, 8 * GI), Arc::clone(&store)).unwrap();
        assert_eq!(m_corrupt.admitted_total(), (500, 100 * MI));
        assert!(!m_corrupt.is_host_network("uid-hn"));

        // 3. Unreadable sidecar (directory at file path): startup still succeeds.
        std::fs::remove_file(&sidecar).unwrap();
        std::fs::create_dir(&sidecar).unwrap();
        let m_unreadable =
            AllocationManager::new(&node(4_000, 8 * GI), Arc::clone(&store)).unwrap();
        assert_eq!(m_unreadable.admitted_total(), (500, 100 * MI));
        assert!(!m_unreadable.is_host_network("uid-hn"));

        drop(std::fs::remove_dir_all(&root));
    }
}
