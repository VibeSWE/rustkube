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
//!   was admitted and has not terminated; a pod is only admitted (or grown)
//!   when the sum over all *other* admitted pods plus its own request fits
//!   node allocatable, so the admitted total never exceeds allocatable
//!   through this manager;
//! * allocated and actuated state are checkpointed (`allocated_pods_state`,
//!   `actuated_pods_state`, the upstream file names) before the decision is
//!   returned, so a restarted kubelet resumes from what it admitted — never
//!   from a newer, not yet admitted spec;
//! * [`AllocationManager::retain`] drops every pod that no longer exists.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;

use crate::api::PodObj;
use crate::checkpoint::CheckpointDir;
use crate::config::NodeResources;
use crate::status::is_sidecar;

/// Checkpoint of the allocated resources (upstream file name).
pub const ALLOCATED_FILE: &str = "allocated_pods_state";
/// Checkpoint of the actuated resources (upstream file name).
pub const ACTUATED_FILE: &str = "actuated_pods_state";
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

fn milli(q: Option<&Quantity>) -> i64 {
    q.and_then(Quantity::as_milli_i64).unwrap_or(0)
}

fn bytes(q: Option<&Quantity>) -> i64 {
    q.and_then(Quantity::as_bytes_i64).unwrap_or(0)
}

fn same_q(a: Option<&Quantity>, b: Option<&Quantity>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.as_nanos_i128() == b.as_nanos_i128(),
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

fn same_alloc(a: &PodAlloc, b: &PodAlloc) -> bool {
    a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|o| v.same(o)))
}

/// Upstream `UpdatePodFromAllocation`: `pod` with every container's
/// resizable resources replaced by the allocation (the same `Arc` when
/// nothing differs).
#[must_use]
pub fn update_pod_from_allocation(pod: &Arc<PodObj>, alloc: &PodAlloc) -> Arc<PodObj> {
    if same_alloc(&pod_alloc_of(pod), alloc) {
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
    Arc::new(p)
}

/// Upstream `resource.PodRequests` for cpu (milli) and memory (bytes):
/// `max(sum(app) + sum(sidecars), max(init_i + sidecars before i))`, or the
/// pod-level request when set, plus pod overhead.
#[must_use]
pub fn pod_requests(pod: &v1::Pod) -> (i64, i64) {
    let req = |c: &v1::Container| {
        let r = c.resources.requests.as_ref();
        (
            milli(r.and_then(|m| m.get("cpu"))),
            bytes(r.and_then(|m| m.get("memory"))),
        )
    };
    let (mut cpu, mut mem) = (0i64, 0i64);
    for c in pod.spec.containers.iter().flatten() {
        let (c_cpu, c_mem) = req(c);
        cpu = cpu.saturating_add(c_cpu);
        mem = mem.saturating_add(c_mem);
    }
    let (mut side_cpu, mut side_mem) = (0i64, 0i64);
    let (mut init_cpu, mut init_mem) = (0i64, 0i64);
    for c in &pod.spec.init_containers {
        let (c_cpu, c_mem) = req(c);
        if is_sidecar(c) {
            side_cpu = side_cpu.saturating_add(c_cpu);
            side_mem = side_mem.saturating_add(c_mem);
            init_cpu = init_cpu.max(side_cpu);
            init_mem = init_mem.max(side_mem);
        } else {
            init_cpu = init_cpu.max(c_cpu.saturating_add(side_cpu));
            init_mem = init_mem.max(c_mem.saturating_add(side_mem));
        }
    }
    cpu = cpu.saturating_add(side_cpu).max(init_cpu);
    mem = mem.saturating_add(side_mem).max(init_mem);
    if let Some(r) = pod
        .spec
        .resources
        .as_deref()
        .and_then(|r| r.requests.as_ref())
    {
        if let Some(q) = r.get("cpu") {
            cpu = milli(Some(q));
        }
        if let Some(q) = r.get("memory") {
            mem = bytes(Some(q));
        }
    }
    if let Some(o) = pod.spec.overhead.as_ref() {
        cpu = cpu.saturating_add(milli(o.get("cpu")));
        mem = mem.saturating_add(bytes(o.get("memory")));
    }
    (cpu, mem)
}

/// A pod the node cannot admit (upstream `PodAdmitResult{Admit: false}`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rejection {
    /// `OutOfcpu`, `OutOfmemory`, `OutOfpods`, …
    pub reason: String,
    /// Upstream `InsufficientResourceError` text.
    pub message: String,
}

/// Outcome of [`AllocationManager::resize`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResizeDecision {
    /// Desired == allocated: nothing to do.
    Unchanged,
    /// The allocation was updated to the desired resources.
    Accepted,
    /// The resize cannot be allocated (now): `PodResizePending`.
    Pending {
        /// [`REASON_DEFERRED`] or [`REASON_INFEASIBLE`].
        reason: &'static str,
        /// Human readable cause.
        message: String,
    },
}

#[derive(Debug, Default)]
struct State {
    allocated: BTreeMap<String, PodAlloc>,
    actuated: BTreeMap<String, PodAlloc>,
    /// Aggregate `(cpu milli, memory bytes)` requests of admitted pods.
    admitted: BTreeMap<String, (i64, i64)>,
}

/// See the module documentation.
#[derive(Debug)]
pub struct AllocationManager {
    cpu_milli: i64,
    memory_bytes: i64,
    max_pods: usize,
    store: Arc<CheckpointDir>,
    state: Mutex<State>,
    persist_failures: AtomicU64,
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
            _ => return None,
        }
    }
    Some(st)
}

impl AllocationManager {
    /// Builds the manager for a node with `resources`, resuming from the
    /// checkpoints in `store`. A missing checkpoint starts empty; a corrupt
    /// one is discarded (every pod is then re-admitted at its spec
    /// resources) and counted in [`Self::persist_failures`].
    #[must_use]
    pub fn new(resources: &NodeResources, store: Arc<CheckpointDir>) -> Self {
        let mut failures = 0;
        let mut load = |name: &str| match store.load(name) {
            Ok(Some(raw)) => decode(&raw).unwrap_or_else(|| {
                failures += 1;
                State::default()
            }),
            Ok(None) => State::default(),
            Err(_) => {
                failures += 1;
                State::default()
            }
        };
        let mut state = load(ALLOCATED_FILE);
        state.actuated = load(ACTUATED_FILE).allocated;
        // Actuated state of a pod without an allocation is meaningless.
        let State {
            allocated,
            actuated,
            admitted,
        } = &mut state;
        actuated.retain(|uid, _| allocated.contains_key(uid));
        admitted.retain(|uid, _| allocated.contains_key(uid));
        Self {
            cpu_milli: resources.cpu_millis - resources.reserved_cpu_millis,
            memory_bytes: resources.memory_bytes - resources.reserved_memory_bytes,
            max_pods: usize::try_from(resources.pods).unwrap_or(usize::MAX),
            store,
            state: Mutex::new(state),
            persist_failures: AtomicU64::new(failures),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Checkpoint loads / writes that failed since start.
    #[must_use]
    pub fn persist_failures(&self) -> u64 {
        self.persist_failures.load(Ordering::Relaxed)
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
        pods(&st.allocated) + pods(&st.actuated) + admitted
    }

    fn persist(&self, st: &State, allocated: bool) {
        let mut out = String::from("v1\n");
        let name = if allocated {
            for (uid, (cpu, mem)) in &st.admitted {
                {
                    let piece = format!("P\t{uid}\t{cpu}\t{mem}\n");
                    out.push_str(&piece);
                }
            }
            encode_allocs(&mut out, &st.allocated);
            ALLOCATED_FILE
        } else {
            encode_allocs(&mut out, &st.actuated);
            ACTUATED_FILE
        };
        if self.store.store(name, out.as_bytes()).is_err() {
            self.persist_failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Upstream `fitsRequest` over the admitted pods other than `uid`.
    fn fits(
        &self,
        st: &State,
        uid: &str,
        cpu: i64,
        mem: i64,
        adding: bool,
    ) -> Result<(), Rejection> {
        let others = st.admitted.iter().filter(|(u, _)| u.as_str() != uid);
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

    /// Upstream `AddPod`: admits `pod` at its allocated resources (the
    /// checkpoint is the source of truth after a kubelet restart; a pod
    /// that was already admitted is never rejected again) or, for a new
    /// pod, at its spec resources if they fit.
    ///
    /// # Errors
    /// The pod does not fit node allocatable.
    pub fn add_pod(&self, pod: &Arc<PodObj>) -> Result<PodAlloc, Rejection> {
        let uid = pod.metadata.uid.as_str();
        let mut st = self.lock();
        if let Some(alloc) = st.allocated.get(uid).cloned() {
            let (cpu, mem) = pod_requests(&update_pod_from_allocation(pod, &alloc));
            if st.admitted.insert(uid.to_owned(), (cpu, mem)) != Some((cpu, mem)) {
                self.persist(&st, true);
            }
            return Ok(alloc);
        }
        let (cpu, mem) = pod_requests(pod);
        self.fits(&st, uid, cpu, mem, true)?;
        let alloc = pod_alloc_of(pod);
        st.allocated.insert(uid.to_owned(), alloc.clone());
        st.admitted.insert(uid.to_owned(), (cpu, mem));
        self.persist(&st, true);
        Ok(alloc)
    }

    /// Upstream `handlePodResourcesResize`: decides whether the desired
    /// resources of an admitted `pod` can become its allocation.
    /// `supported` is whether the runtime can update resources in place.
    pub fn resize(&self, pod: &Arc<PodObj>, supported: bool) -> ResizeDecision {
        let uid = pod.metadata.uid.as_str();
        let mut st = self.lock();
        let desired = pod_alloc_of(pod);
        match st.allocated.get(uid) {
            Some(a) if !same_alloc(a, &desired) => {}
            _ => return ResizeDecision::Unchanged,
        }
        if !supported {
            return ResizeDecision::Pending {
                reason: REASON_INFEASIBLE,
                message: UNSUPPORTED_MESSAGE.to_owned(),
            };
        }
        let (cpu, mem) = pod_requests(pod);
        if let Err(r) = self.fits(&st, uid, cpu, mem, false) {
            return ResizeDecision::Pending {
                reason: REASON_DEFERRED,
                message: r.message,
            };
        }
        st.allocated.insert(uid.to_owned(), desired);
        st.admitted.insert(uid.to_owned(), (cpu, mem));
        self.persist(&st, true);
        ResizeDecision::Accepted
    }

    /// The allocation of pod `uid`.
    #[must_use]
    pub fn allocated(&self, uid: &str) -> Option<PodAlloc> {
        self.lock().allocated.get(uid).cloned()
    }

    /// Last resources written to container `name`'s cgroup.
    #[must_use]
    pub fn actuated(&self, uid: &str, name: &str) -> Option<ContainerAlloc> {
        self.lock()
            .actuated
            .get(uid)
            .and_then(|p| p.get(name))
            .cloned()
    }

    /// Records the resources container `name` now runs with.
    pub fn set_actuated(&self, uid: &str, name: &str, a: ContainerAlloc) {
        let mut st = self.lock();
        let pod = st.actuated.entry(uid.to_owned()).or_default();
        if pod.get(name).is_some_and(|old| *old == a) {
            return;
        }
        pod.insert(name.to_owned(), a);
        self.persist(&st, false);
    }

    /// Upstream `RemovePod`: the pod terminated (or was rejected); its
    /// requests no longer count and its checkpoints are dropped.
    pub fn remove_pod(&self, uid: &str) {
        let mut st = self.lock();
        let a = st.allocated.remove(uid).is_some() | st.admitted.remove(uid).is_some();
        let b = st.actuated.remove(uid).is_some();
        if a {
            self.persist(&st, true);
        }
        if b {
            self.persist(&st, false);
        }
    }

    /// Upstream `RemoveOrphanedPods`: forgets every pod not in `known`.
    pub fn retain(&self, known: &HashSet<String>) {
        let mut st = self.lock();
        let before = (st.allocated.len(), st.admitted.len(), st.actuated.len());
        st.allocated.retain(|u, _| known.contains(u));
        st.admitted.retain(|u, _| known.contains(u));
        st.actuated.retain(|u, _| known.contains(u));
        if (st.allocated.len(), st.admitted.len()) != (before.0, before.1) {
            self.persist(&st, true);
        }
        if st.actuated.len() != before.2 {
            self.persist(&st, false);
        }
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
        AllocationManager::new(&node(cpu, mem), Arc::new(CheckpointDir::in_memory()))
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
        let alloc = AllocationManager::new(&res, Arc::clone(&store));
        let userns = UserNsManager::new(110, Arc::clone(&store)).unwrap();
        let add = |i: usize| {
            let uid = format!("{i:08x}-0000-4000-8000-000000000000");
            let cs = vec![
                container("app", "250m", "256Mi"),
                container("sidecar", "100m", "64Mi"),
            ];
            for (name, c) in alloc.add_pod(&pod(&uid, cs)).unwrap() {
                alloc.set_actuated(&uid, &name, c);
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
        let r = m
            .add_pod(&pod("b", vec![container("c", "600m", "1Gi")]))
            .unwrap_err();
        assert_eq!(r.reason, "OutOfcpu");
        assert_eq!(
            r.message,
            "Node didn't have enough resource: cpu, requested: 600, used: 1500, capacity: 2000"
        );
        let r = m
            .add_pod(&pod("b", vec![container("c", "100m", "4Gi")]))
            .unwrap_err();
        assert_eq!(r.reason, "OutOfmemory");
        assert_eq!(m.admitted_total(), (1500, GI));
        // A terminated pod frees its requests.
        m.remove_pod("a");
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
        let r = m
            .add_pod(&pod("d", vec![container("c", "1m", "1Mi")]))
            .unwrap_err();
        assert_eq!(r.reason, "OutOfpods");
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
        m.remove_pod("other");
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

    /// Behaviour across a kubelet restart: the checkpointed allocation (not
    /// the newer spec) is what the pod is re-admitted with, admitted
    /// requests still count before any worker re-added its pod, and the
    /// actuated state survives.
    #[test]
    fn allocation_survives_a_kubelet_restart() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = node(4000, 4 * GI);
        let m = AllocationManager::new(&res, Arc::clone(&store));
        let p = pod("p", vec![container("c1", "1", "1Gi")]);
        m.add_pod(&p).unwrap();
        m.add_pod(&pod("big", vec![container("c", "2500m", "1Gi")]))
            .unwrap();
        m.set_actuated(
            "p",
            "c1",
            ContainerAlloc::of(&container("c1", "1", "1Gi").resources),
        );
        drop(m);

        let m = AllocationManager::new(&res, store);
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
        // Pods that vanished while the kubelet was down are forgotten.
        m.retain(&HashSet::from(["p".to_owned()]));
        assert_eq!(m.admitted_total(), (1000, GI));
        assert_eq!(m.resize(&resized, true), ResizeDecision::Accepted);
    }

    #[test]
    fn a_corrupt_checkpoint_is_discarded_and_counted() {
        let store = Arc::new(CheckpointDir::in_memory());
        store
            .store(ALLOCATED_FILE, b"v1\nC\tp\tc\tnot-a-quantity\t-\t-\t-\n")
            .unwrap();
        let m = AllocationManager::new(&node(1000, GI), store);
        assert_eq!(m.persist_failures(), 1);
        assert_eq!(m.allocated("p"), None);
    }
}
