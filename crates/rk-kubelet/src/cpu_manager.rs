//! Static CPU manager (`KubeletConfiguration.cpuManagerPolicy: static`).
//!
//! A container of a `Guaranteed` pod asking for whole CPUs gets them
//! exclusively: they are taken from the shared pool at admission, recorded in
//! [`STATE_FILE`] before the pod may start, and given back once its
//! containers are gone. Every other container runs on the shared pool, which
//! [`reconcile_loop`] follows as it shrinks and grows. Reserved CPUs are part
//! of the shared pool and never become exclusive.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rk_api_core::core_v1 as v1;

use crate::checkpoint::CheckpointDir;
use crate::config::KubeletConfig;
use crate::context::{KubeletEnv, Shared};
use crate::error::{ErrorKind, Result, err};
use crate::runtime::PodRuntime as _;

/// Name of the state file in the kubelet root directory. As upstream, a node
/// must be drained and this file deleted to change the policy.
pub const STATE_FILE: &str = "cpu_manager_state";
const STATE_HEADER: &str = "v1 static";
/// Upstream `UnexpectedAdmissionError`.
const REASON: &str = "UnexpectedAdmissionError";

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A set of logical CPU ids; displays as a kernel list (`0,2-3`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CpuSet(BTreeSet<u32>);

impl CpuSet {
    /// Parses a kernel list. `None` for anything malformed, a descending
    /// range or an id above any real CPU.
    #[must_use]
    pub fn parse(list: &str) -> Option<Self> {
        const MAX_ID: u32 = 8191;
        let mut set = BTreeSet::new();
        for part in list.trim().split(',').filter(|_| !list.trim().is_empty()) {
            let (lo, hi) = part.split_once('-').unwrap_or((part, part));
            let (lo, hi) = (lo.parse::<u32>().ok()?, hi.parse::<u32>().ok()?);
            if lo > hi || hi > MAX_ID {
                return None;
            }
            set.extend(lo..=hi);
        }
        Some(Self(set))
    }

    /// Number of CPUs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set has no CPU.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The ids, ascending.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.iter().copied()
    }

    fn minus(&self, other: &Self) -> Self {
        Self(self.0.difference(&other.0).copied().collect())
    }

    fn contains_all(&self, other: &Self) -> bool {
        self.0.is_superset(&other.0)
    }
}

impl fmt::Display for CpuSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut sep = "";
        let mut ids = self.iter().peekable();
        while let Some(lo) = ids.next() {
            let mut hi = lo;
            while let Some(next) = ids.next_if(|n| *n == hi + 1) {
                hi = next;
            }
            if lo == hi {
                write!(f, "{sep}{lo}")?;
            } else {
                write!(f, "{sep}{lo}-{hi}")?;
            }
            sep = ",";
        }
        Ok(())
    }
}

/// The online CPUs, grouped the way they share hardware.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Topology {
    /// Logical CPU to (socket, core).
    cpus: BTreeMap<u32, (u32, u32)>,
}

impl Topology {
    /// Reads the host's topology from sysfs.
    ///
    /// # Errors
    /// The list of online CPUs cannot be read.
    pub fn from_host() -> Result<Self> {
        Self::from_sysfs(Path::new("/sys/devices/system/cpu"))
    }

    /// [`Self::from_host`] over the `cpu` directory `root`.
    ///
    /// # Errors
    /// As [`Self::from_host`].
    pub fn from_sysfs(root: &Path) -> Result<Self> {
        let online = std::fs::read_to_string(root.join("online"))
            .ok()
            .and_then(|s| CpuSet::parse(&s))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err(ErrorKind::Invalid, "cannot read the online CPUs"))?;
        let id = |cpu: u32, name: &str| {
            std::fs::read_to_string(root.join(format!("cpu{cpu}/topology/{name}")))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
        };
        // Without topology files every CPU is its own core.
        let cpus = online.iter().map(|c| {
            let socket = id(c, "physical_package_id").unwrap_or(0);
            (c, (socket, id(c, "core_id").unwrap_or(c)))
        });
        Ok(Self {
            cpus: cpus.collect(),
        })
    }

    fn online(&self) -> CpuSet {
        CpuSet(self.cpus.keys().copied().collect())
    }

    /// Picks `n` of `free` (upstream `takeByTopologyNUMAPacked`): whole
    /// sockets, then whole cores, then single threads, preferring cores
    /// already partly in use. `None` when there are not enough.
    fn take(&self, free: &CpuSet, n: usize) -> Option<CpuSet> {
        if free.len() < n {
            return None;
        }
        let mut taken = CpuSet::default();
        let mut left = free.clone();
        for by_socket in [true, false] {
            let key = |c: u32| {
                let (socket, core) = self.cpus.get(&c).copied().unwrap_or((0, c));
                (socket, if by_socket { 0 } else { core })
            };
            let mut groups: BTreeMap<_, Vec<u32>> = BTreeMap::new();
            for c in self.cpus.keys() {
                groups.entry(key(*c)).or_default().push(*c);
            }
            for group in groups.values() {
                let whole = group.iter().all(|c| left.0.contains(c));
                if whole && taken.len() + group.len() <= n {
                    taken.0.extend(group);
                    left = left.minus(&taken);
                }
            }
        }
        // Threads of the fullest cores first, so free cores stay whole.
        let mut threads: Vec<(usize, u32)> = left
            .iter()
            .map(|c| {
                let core = self.cpus.get(&c);
                let free_here = left.iter().filter(|o| self.cpus.get(o) == core).count();
                (free_here, c)
            })
            .collect();
        threads.sort_unstable();
        let missing = n - taken.len();
        taken
            .0
            .extend(threads.iter().take(missing).map(|(_, c)| *c));
        Some(taken)
    }
}

/// pod uid → container name → CPUs.
type Assignments = BTreeMap<String, BTreeMap<String, CpuSet>>;

fn encode(online: &CpuSet, assigned: &Assignments) -> Vec<u8> {
    let mut out = format!("{STATE_HEADER}\nonline {online}\n");
    for (uid, containers) in assigned {
        for (name, cpus) in containers {
            let _ignored = fmt::Write::write_fmt(&mut out, format_args!("{uid} {name} {cpus}\n"));
        }
    }
    out.into_bytes()
}

fn decode(raw: &[u8]) -> Option<(CpuSet, Assignments)> {
    let mut lines = core::str::from_utf8(raw).ok()?.lines();
    if lines.next()? != STATE_HEADER {
        return None;
    }
    let online = CpuSet::parse(lines.next()?.strip_prefix("online ")?)?;
    let mut assigned = Assignments::new();
    for line in lines {
        let mut f = line.split(' ');
        let (uid, name, cpus) = (f.next()?, f.next()?, CpuSet::parse(f.next()?)?);
        if f.next().is_some() || cpus.is_empty() {
            return None;
        }
        let pod = assigned.entry(uid.to_owned()).or_default();
        pod.insert(name.to_owned(), cpus);
    }
    Some((online, assigned))
}

/// Why a pod got no CPUs.
#[derive(Debug)]
pub(crate) enum CpuAdmitError {
    /// Not enough: reason and message of the rejection.
    Rejected(String, String),
    /// The state could not be written; retry admission.
    Persist(String),
}

/// The CPUs a container of `pod` gets exclusively (0: it shares).
fn exclusive_cpus(pod: &v1::Pod, c: &v1::Container) -> usize {
    if crate::pod_resources::is_pod_level_resources_set(pod)
        || crate::status::qos_class(pod) != "Guaranteed"
    {
        return 0;
    }
    let cpu = |m: &Option<BTreeMap<String, rk_api_meta::Quantity>>| {
        m.as_ref()
            .and_then(|m| m.get("cpu"))
            .and_then(rk_api_meta::Quantity::as_milli_i64)
    };
    // A Guaranteed request may be left to default from its limit.
    cpu(&c.resources.requests)
        .or_else(|| cpu(&c.resources.limits))
        .filter(|m| *m > 0 && m % 1000 == 0)
        .and_then(|m| usize::try_from(m / 1000).ok())
        .unwrap_or(0)
}

/// The static policy's state.
pub struct CpuManager {
    topology: Topology,
    reserved: CpuSet,
    assigned: Mutex<Assignments>,
    store: CheckpointDir,
    /// The shared pool or an assignment changed.
    pub(crate) changed: tokio::sync::Notify,
}

impl CpuManager {
    /// The manager `config` asks for; `None` for the `none` policy. `known`:
    /// the admitted pods, any other pod's CPUs are given back.
    ///
    /// # Errors
    /// The static policy without reserved CPUs, or a state file written
    /// under another policy or on other CPUs.
    pub fn from_config(config: &KubeletConfig, known: &[String]) -> Result<Option<Self>> {
        let on_disk = config
            .checkpoints
            .as_ref()
            .is_some_and(|c| c.is_disk_backed());
        if !config.cpu_manager_static {
            let old = config.root_dir.join(STATE_FILE);
            let ours =
                on_disk && std::fs::read(old).is_ok_and(|b| b.starts_with(STATE_HEADER.as_bytes()));
            return if ours {
                Err(refused("the state was written under the static policy"))
            } else {
                Ok(None)
            };
        }
        let store = if on_disk {
            CheckpointDir::open(&config.root_dir)?
        } else {
            CheckpointDir::in_memory()
        };
        let topology = match &config.cpu_topology {
            Some(t) => t.clone(),
            None => Topology::from_host()?,
        };
        Self::new(topology, config, store, known).map(Some)
    }

    fn new(
        topology: Topology,
        config: &KubeletConfig,
        store: CheckpointDir,
        known: &[String],
    ) -> Result<Self> {
        let online = topology.online();
        let reserved = if config.reserved_system_cpus.is_empty() {
            let millis = u64::try_from(config.resources.reserved_cpu_millis).unwrap_or(0);
            let n = usize::try_from(millis.div_ceil(1000)).unwrap_or(usize::MAX);
            topology.take(&online, n)
        } else {
            Some(config.reserved_system_cpus.clone()).filter(|r| online.contains_all(r))
        };
        let reserved = reserved.filter(|r| !r.is_empty()).ok_or_else(|| {
            err(
                ErrorKind::Invalid,
                "the static CPU manager policy needs reservedSystemCPUs or a CPU reservation \
                 the online CPUs can satisfy",
            )
        })?;
        let mut assigned = match store.load(STATE_FILE)? {
            None => Assignments::new(),
            Some(raw) => match decode(&raw) {
                Some((then, assigned)) if then == online => assigned,
                Some((then, _)) => {
                    return Err(refused(&format!("online CPUs were {then}, now {online}")));
                }
                None => return Err(refused("the state is not readable")),
            },
        };
        assigned.retain(|uid, _| known.contains(uid));
        let taken = assigned.values().flat_map(BTreeMap::values);
        if taken.into_iter().any(|c| !c.0.is_disjoint(&reserved.0)) {
            return Err(refused("a reserved CPU is assigned to a container"));
        }
        store.store_synced(STATE_FILE, &encode(&online, &assigned))?;
        Ok(Self {
            topology,
            reserved,
            assigned: Mutex::new(assigned),
            store,
            changed: tokio::sync::Notify::new(),
        })
    }

    fn free(&self, assigned: &Assignments) -> CpuSet {
        let mut free = self.allocatable();
        for cpus in assigned.values().flat_map(BTreeMap::values) {
            free = free.minus(cpus);
        }
        free
    }

    /// The CPUs that can become exclusive (upstream `GetAllocatableCPUs`).
    #[must_use]
    pub fn allocatable(&self) -> CpuSet {
        self.topology.online().minus(&self.reserved)
    }

    /// The CPUs `container` of pod `uid` holds exclusively.
    #[must_use]
    pub fn exclusive(&self, uid: &str, container: &str) -> Option<CpuSet> {
        lock(&self.assigned).get(uid)?.get(container).cloned()
    }

    /// Whether a container of pod `uid` holds CPUs exclusively.
    #[must_use]
    pub fn pins(&self, uid: &str) -> bool {
        lock(&self.assigned).contains_key(uid)
    }

    /// The CPUs `container` of pod `uid` runs on now.
    #[must_use]
    pub fn cpus_of(&self, uid: &str, container: &str) -> CpuSet {
        let assigned = lock(&self.assigned);
        match assigned.get(uid).and_then(|p| p.get(container)) {
            Some(own) => own.clone(),
            None => {
                let mut shared = self.free(&assigned);
                shared.0.extend(self.reserved.iter());
                shared
            }
        }
    }

    /// Takes the exclusive CPUs of `pod`, all or none. Containers that
    /// already hold theirs (a restarted kubelet) keep them.
    pub(crate) fn admit(&self, pod: &v1::Pod) -> core::result::Result<(), CpuAdmitError> {
        let uid = &pod.metadata.uid;
        let mut assigned = lock(&self.assigned);
        let mut next = assigned.clone();
        // An init container's CPUs serve the containers after it; those of a
        // sidecar stay its own.
        let mut reusable = CpuSet::default();
        let init = pod.spec.init_containers.iter().map(|c| (c, true));
        let app = pod.spec.containers.iter().flatten().map(|c| (c, false));
        for (c, init) in init.chain(app) {
            let want = exclusive_cpus(pod, c);
            if want == 0 {
                continue;
            }
            let held = next.get(uid).and_then(|p| p.get(&c.name)).cloned();
            let cpus = if let Some(held) = held {
                held
            } else {
                let free = self.free(&next);
                let reused = reusable.len().min(want);
                let picked = self
                    .topology
                    .take(&reusable, reused)
                    .zip(self.topology.take(&free, want - reused));
                let Some((mut cpus, new)) = picked else {
                    return Err(CpuAdmitError::Rejected(
                        REASON.to_owned(),
                        format!(
                            "Allocate failed due to not enough cpus available to satisfy request: \
                             requested={want}, available={}, which is unexpected",
                            free.len() + reusable.len()
                        ),
                    ));
                };
                cpus.0.extend(new.iter());
                cpus
            };
            if init && !crate::status::is_sidecar(c) {
                reusable.0.extend(cpus.iter());
            } else {
                reusable = reusable.minus(&cpus);
            }
            let own = next.entry(uid.clone()).or_default();
            own.insert(c.name.clone(), cpus);
        }
        if next != *assigned {
            self.persist(&next)
                .map_err(|e| CpuAdmitError::Persist(e.to_string()))?;
            *assigned = next;
            self.changed.notify_one();
        }
        Ok(())
    }

    /// Gives back the CPUs of pod `uid`, whose containers are gone. `false`:
    /// the state could not be written, nothing was given back.
    pub(crate) fn release(&self, uid: &str) -> bool {
        let mut assigned = lock(&self.assigned);
        if !assigned.contains_key(uid) {
            return true;
        }
        let mut next = assigned.clone();
        next.remove(uid);
        if self.persist(&next).is_err() {
            return false;
        }
        *assigned = next;
        self.changed.notify_one();
        true
    }

    fn persist(&self, assigned: &Assignments) -> Result<()> {
        let body = encode(&self.topology.online(), assigned);
        self.store.store_synced(STATE_FILE, &body)
    }
}

#[cold]
#[inline(never)]
fn refused(why: &str) -> crate::error::Error {
    err(
        ErrorKind::Invalid,
        format!(
            "cannot restore the CPU manager state: {why}; drain this node and delete \
             {STATE_FILE} in the kubelet root directory"
        ),
    )
}

/// Keeps every running container on its CPUs: at every
/// `cpuManagerReconcilePeriod` and whenever the shared pool changes.
pub(crate) async fn reconcile_loop<E: KubeletEnv>(sh: Arc<Shared<E>>) {
    let Some(cm) = &sh.cpus else { return };
    let mut shutdown = sh.shutdown.clone();
    // Container id to the CPUs it was last given.
    let mut applied: HashMap<String, CpuSet> = HashMap::new();
    while !*shutdown.borrow() {
        if let Ok(all) = sh.deps.runtime.list_containers(None).await {
            applied.retain(|id, _| all.iter().any(|c| c.id == *id && c.is_running()));
            for c in all.iter().filter(|c| c.is_running()) {
                let want = cm.cpus_of(&c.pod_uid, &c.name);
                if applied.get(&c.id) == Some(&want) {
                    continue;
                }
                // It may have exited meanwhile; anything else is retried.
                let list = want.to_string();
                if sh
                    .deps
                    .runtime
                    .set_container_cpuset(&c.id, &list)
                    .await
                    .is_ok()
                {
                    applied.insert(c.id.clone(), want);
                }
            }
        }
        tokio::select! {
            () = tokio::time::sleep(sh.config.cpu_manager_reconcile_period) => {}
            () = cm.changed.notified() => {}
            _ = shutdown.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sockets` × `cores` × 2 threads; siblings are `n` and `n + half`.
    fn smt(sockets: u32, cores: u32) -> Topology {
        let half = sockets * cores;
        let cpus = (0..half * 2).map(|c| (c, ((c % half) / cores, (c % half) % cores)));
        Topology {
            cpus: cpus.collect(),
        }
    }

    fn set(s: &str) -> CpuSet {
        CpuSet::parse(s).unwrap()
    }

    fn config(reserved: &str) -> KubeletConfig {
        let mut c = KubeletConfig::new("n");
        c.cpu_manager_static = true;
        c.reserved_system_cpus = set(reserved);
        c
    }

    fn manager(store: CheckpointDir, reserved: &str, known: &[String]) -> Result<CpuManager> {
        CpuManager::new(smt(1, 4), &config(reserved), store, known)
    }

    fn container(name: &str, cpu: &str, sidecar: bool) -> v1::Container {
        let q = |s: &str| rk_api_meta::Quantity::parse(s).unwrap();
        let r = Some(BTreeMap::from([
            ("cpu".to_owned(), q(cpu)),
            ("memory".to_owned(), q("64Mi")),
        ]));
        let mut c = v1::Container {
            name: name.to_owned(),
            restart_policy: sidecar.then(|| "Always".to_owned()),
            ..Default::default()
        };
        c.resources.requests.clone_from(&r);
        c.resources.limits = r;
        c
    }

    fn pod(uid: &str, init: Vec<v1::Container>, app: Vec<v1::Container>) -> v1::Pod {
        let mut p = v1::Pod::default();
        p.metadata.uid = uid.to_owned();
        p.spec.init_containers = init;
        p.spec.containers = Some(app);
        p
    }

    #[test]
    fn cpu_lists_round_trip() {
        for s in ["", "0", "0,2-3", "1-7,9"] {
            assert_eq!(set(s).to_string(), s);
        }
        for bad in ["a", "3-1", "1,,2", "0-9999"] {
            assert!(CpuSet::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn whole_sockets_then_cores_then_threads_are_preferred() {
        let t = smt(2, 2); // Cores 0+4, 1+5 | 2+6, 3+7.
        assert_eq!(t.take(&t.online(), 4), Some(set("0-1,4-5")));
        assert_eq!(t.take(&set("1-7"), 2), Some(set("1,5")), "a whole core");
        assert_eq!(t.take(&set("1-7"), 1), Some(set("4")), "a split core");
        assert_eq!(t.take(&set("1-2"), 3), None);
    }

    #[test]
    fn sidecar_reuses_the_init_cpu_and_the_app_gets_its_own() {
        let m = manager(CheckpointDir::in_memory(), "0", &[]).unwrap();
        let p = pod(
            "u",
            vec![container("init", "1", false), container("side", "1", true)],
            vec![container("app", "1", false)],
        );
        m.admit(&p).unwrap();
        let [init, side, app] = ["init", "side", "app"].map(|c| m.exclusive("u", c).unwrap());
        assert_eq!(init, side);
        assert_eq!(app.len(), 1);
        assert_ne!(app, side);
        assert!(!app.0.contains(&0), "reserved");
        // The shared pool keeps the reserved CPU and loses the exclusive ones.
        let shared = m.cpus_of("other", "c");
        assert_eq!(shared, set("0-7").minus(&side).minus(&app));
        assert!(m.release("u"));
        assert_eq!(m.cpus_of("other", "c"), set("0-7"));
    }

    /// Upstream `updateCPUsToReuse` / `removeStaleState`: the app reuses what the
    /// init container had, and the CPUs it has no use for stay the init
    /// container's until the pod is gone. They are neither lent to the shared pool
    /// nor counted twice.
    #[test]
    fn an_init_container_keeps_the_cpus_the_app_does_not_need() {
        let m = manager(CheckpointDir::in_memory(), "0", &[]).unwrap();
        let p = pod(
            "u",
            vec![container("init", "3", false)],
            vec![container("app", "1", false)],
        );
        m.admit(&p).unwrap();
        let [init, app] = ["init", "app"].map(|c| m.exclusive("u", c).unwrap());
        assert_eq!((init.len(), app.len()), (3, 1));
        assert!(init.contains_all(&app), "reused");
        assert_eq!(m.cpus_of("other", "c"), set("0-7").minus(&init));
        // Seven can be exclusive: four are left, not six.
        let next = |uid, cpus| pod(uid, vec![], vec![container("c", cpus, false)]);
        assert!(m.admit(&next("v", "5")).is_err());
        m.admit(&next("v", "4")).unwrap();
        assert!(m.release("u"));
        assert_eq!(m.free(&lock(&m.assigned)), init, "all given back at once");
    }

    #[test]
    fn only_whole_cpus_of_guaranteed_pods_are_exclusive() {
        let m = manager(CheckpointDir::in_memory(), "0", &[]).unwrap();
        m.admit(&pod("frac", vec![], vec![container("c", "1500m", false)]))
            .unwrap();
        let mut burst = container("c", "2", false);
        burst.resources.limits = None;
        m.admit(&pod("burst", vec![], vec![burst])).unwrap();
        assert!(!m.pins("frac") && !m.pins("burst"));
    }

    #[test]
    fn a_pod_that_does_not_fit_takes_nothing() {
        let m = manager(CheckpointDir::in_memory(), "0", &[]).unwrap();
        let app = vec![container("a", "4", false), container("b", "4", false)];
        let e = m.admit(&pod("u", vec![], app)).unwrap_err();
        assert!(matches!(e, CpuAdmitError::Rejected(r, m)
            if r == REASON && m.contains("requested=4, available=3")));
        assert!(!m.pins("u"));
        assert_eq!(m.free(&lock(&m.assigned)), set("1-7"));
    }

    #[test]
    fn a_failed_state_write_is_not_an_allocation() {
        let m = manager(CheckpointDir::in_memory(), "0", &[]).unwrap();
        let p = pod("u", vec![], vec![container("c", "2", false)]);
        m.store.set_fail_writes(true);
        assert!(matches!(m.admit(&p), Err(CpuAdmitError::Persist(_))));
        assert!(!m.pins("u"));
        m.store.set_fail_writes(false);
        m.admit(&p).unwrap();
        m.store.set_fail_writes(true);
        assert!(!m.release("u"), "kept until the release is durable");
        assert!(m.pins("u"));
    }

    #[test]
    fn assignments_survive_a_restart_and_a_changed_setup_is_refused() {
        let dir = std::env::temp_dir().join(format!("rk-cpu-state-{}", std::process::id()));
        let _old = std::fs::remove_dir_all(&dir);
        let open = || CheckpointDir::open(&dir).unwrap();
        let known = ["keep".to_owned()];
        let m = manager(open(), "0", &[]).unwrap();
        for uid in ["keep", "gone"] {
            m.admit(&pod(uid, vec![], vec![container("c", "2", false)]))
                .unwrap();
        }
        let held = m.exclusive("keep", "c").unwrap();
        drop(m);
        let m = manager(open(), "0", &known).unwrap();
        assert_eq!(m.exclusive("keep", "c"), Some(held.clone()));
        assert!(!m.pins("gone"), "a pod the kubelet no longer knows");
        drop(m);

        // A CPU in use became reserved; the machine changed; the policy too.
        assert!(manager(open(), &held.to_string(), &known).is_err());
        assert!(CpuManager::new(smt(1, 2), &config("0"), open(), &known).is_err());
        let mut none = KubeletConfig::new("n");
        none.root_dir.clone_from(&dir);
        none.checkpoints = Some(Arc::new(open()));
        assert!(CpuManager::from_config(&none, &known).is_err());
        std::fs::remove_file(dir.join(STATE_FILE)).unwrap();
        assert!(CpuManager::from_config(&none, &known).unwrap().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_static_policy_needs_reserved_cpus() {
        assert!(manager(CheckpointDir::in_memory(), "", &[]).is_err());
        assert!(manager(CheckpointDir::in_memory(), "12", &[]).is_err());
        let mut c = config("");
        c.resources.reserved_cpu_millis = 1200;
        let m = CpuManager::new(smt(1, 4), &c, CheckpointDir::in_memory(), &[]).unwrap();
        assert_eq!(m.reserved, set("0,4"), "rounded up to one whole core");
    }
}
