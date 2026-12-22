//! Deterministic simulation of the container/sandbox join: a seeded world
//! mutates between the join's reads, and every answer is checked against the
//! truth at the last container read. The one-pass joins this replaces run on
//! the same seeds and must fail (negative controls).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rk_csi_node::{Code, Status};
use rk_kubelet::runtime::{ContainerInfo, ContainerRunState, SandboxInfo};

use super::{
    LABEL_CONTAINER_NAME, LABEL_POD_NAME, LABEL_POD_NAMESPACE, LABEL_POD_UID, LabelledContainer,
    MAX_JOIN_ATTEMPTS, RuntimeLister, apply_selector, list_labelled,
};

const SEEDS: u64 = 20_000;

type Labels = BTreeMap<String, String>;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap_or(0)
    }
    fn pick<T: Clone>(&mut self, xs: &[T]) -> Option<T> {
        if xs.is_empty() {
            return None;
        }
        xs.get(self.below(xs.len())).cloned()
    }
}

struct World {
    rng: Rng,
    /// Largest number of events between two reads (0 = quiescent).
    churn: usize,
    /// Whether a sandbox record may vanish under a live container.
    orphans: bool,
    next: usize,
    /// Every pod ever created: a UID never changes its name.
    identity: BTreeMap<String, (String, String)>,
    sandboxes: BTreeSet<String>,
    containers: BTreeMap<String, ContainerInfo>,
    /// What the last reads returned.
    seen_containers: Vec<ContainerInfo>,
    seen_sandboxes: BTreeSet<String>,
    container_reads: usize,
}

impl World {
    fn new(seed: u64, churn: usize, orphans: bool) -> Self {
        let mut w = Self {
            rng: Rng(seed),
            churn,
            orphans,
            next: 0,
            identity: BTreeMap::new(),
            sandboxes: BTreeSet::new(),
            containers: BTreeMap::new(),
            seen_containers: Vec::new(),
            seen_sandboxes: BTreeSet::new(),
            container_reads: 0,
        };
        for _ in 0..6 {
            w.event();
        }
        w
    }

    fn event(&mut self) {
        let live: Vec<String> = self.sandboxes.iter().cloned().collect();
        match self.rng.below(if self.orphans { 7 } else { 6 }) {
            // A pod starts. Two names in two namespaces, so a recreated pod
            // reuses its predecessor's name under a new UID.
            0 | 1 => {
                self.next += 1;
                let uid = format!("uid-{}", self.next);
                let name = format!("pod-{}", self.rng.below(2));
                let ns = format!("ns-{}", self.rng.below(2));
                self.identity.insert(uid.clone(), (name, ns));
                self.sandboxes.insert(uid.clone());
                self.add_container(uid);
            }
            2 => {
                if let Some(uid) = self.rng.pick(&live) {
                    self.add_container(uid);
                }
            }
            3 => {
                let ids: Vec<String> = self.containers.keys().cloned().collect();
                if let Some(id) = self.rng.pick(&ids) {
                    self.containers.remove(&id);
                }
            }
            // A pod is removed: containers first, then its sandbox.
            4 | 5 => {
                if let Some(uid) = self.rng.pick(&live) {
                    self.containers.retain(|_, c| c.pod_uid != uid);
                    self.sandboxes.remove(&uid);
                }
            }
            _ => {
                if let Some(uid) = self.rng.pick(&live) {
                    self.sandboxes.remove(&uid);
                }
            }
        }
    }

    fn add_container(&mut self, uid: String) {
        self.next += 1;
        let id = format!("c-{}", self.next);
        let name = format!("app-{}", self.rng.below(2));
        self.containers.insert(
            id.clone(),
            ContainerInfo {
                id,
                pod_uid: uid,
                name,
                attempt: 0,
                state: ContainerRunState::Running,
                created_ns: 1,
                started_ns: 1,
                exit: None,
                logs_drained: None,
            },
        );
    }

    fn churn(&mut self) {
        for _ in 0..self.rng.below(self.churn + 1) {
            self.event();
        }
    }

    fn selector(&mut self) -> Labels {
        let mut s = Labels::new();
        if self.rng.below(4) != 0 {
            s.insert(
                LABEL_POD_NAME.to_owned(),
                format!("pod-{}", self.rng.below(3)),
            );
        }
        if self.rng.below(2) == 0 {
            s.insert(
                LABEL_POD_NAMESPACE.to_owned(),
                format!("ns-{}", self.rng.below(2)),
            );
        }
        if self.rng.below(4) == 0 {
            s.insert(
                LABEL_CONTAINER_NAME.to_owned(),
                format!("app-{}", self.rng.below(2)),
            );
        }
        if self.rng.below(8) == 0 {
            s.insert(
                LABEL_POD_UID.to_owned(),
                format!("uid-{}", 1 + self.rng.below(6)),
            );
        }
        s
    }

    fn truth(&self, c: &ContainerInfo) -> Labels {
        let (name, ns) = self.identity.get(&c.pod_uid).cloned().unwrap_or_default();
        Labels::from([
            (LABEL_POD_NAME.to_owned(), name),
            (LABEL_POD_NAMESPACE.to_owned(), ns),
            (LABEL_POD_UID.to_owned(), c.pod_uid.clone()),
            (LABEL_CONTAINER_NAME.to_owned(), c.name.clone()),
        ])
    }

    /// Ids the selector truly matches among the last container read.
    fn expected(&self, sel: &Labels) -> BTreeSet<String> {
        self.seen_containers
            .iter()
            .filter(|c| {
                let t = self.truth(c);
                sel.iter().all(|(k, v)| t.get(k) == Some(v))
            })
            .map(|c| c.id.clone())
            .collect()
    }
}

struct Sim(Mutex<World>);

impl Sim {
    fn lock(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl RuntimeLister for Sim {
    async fn containers(&self, pod_uid: Option<&str>) -> rk_kubelet::Result<Vec<ContainerInfo>> {
        let mut w = self.lock();
        w.churn();
        w.container_reads += 1;
        w.seen_containers = w
            .containers
            .values()
            .filter(|c| pod_uid.is_none_or(|u| u == c.pod_uid))
            .cloned()
            .collect();
        Ok(w.seen_containers.clone())
    }

    async fn sandboxes(&self) -> rk_kubelet::Result<Vec<SandboxInfo>> {
        let mut w = self.lock();
        w.churn();
        w.seen_sandboxes = w.sandboxes.clone();
        Ok(w.sandboxes
            .iter()
            .map(|uid| {
                let (name, namespace) = w.identity.get(uid).cloned().unwrap_or_default();
                SandboxInfo {
                    pod_uid: uid.clone(),
                    name,
                    namespace,
                    ready: true,
                    created_ns: 1,
                    runtime_handler: None,
                    user_namespace: None,
                    user_ns: None,
                    host_pid: None,
                    host_ipc: None,
                    share_pid: None,
                    host_network: None,
                }
            })
            .collect())
    }
}

fn ids(cs: &[LabelledContainer]) -> BTreeSet<String> {
    cs.iter().map(|c| c.info.id.clone()).collect()
}

async fn select(sim: &Sim, sel: &Labels) -> Result<Vec<LabelledContainer>, Status> {
    apply_selector(list_labelled(sim, None).await?, sel)
}

/// `None` = the answer is right; otherwise why it is wrong.
fn check(w: &World, sel: &Labels, got: &Result<Vec<LabelledContainer>, Status>) -> Option<String> {
    match got {
        Ok(cs) => {
            let want = w.expected(sel);
            if ids(cs) != want {
                return Some(format!("selected {:?}, want {want:?}", ids(cs)));
            }
            cs.iter().find_map(|c| {
                let truth = w.truth(&c.info);
                c.labels
                    .iter()
                    .any(|(k, v)| truth.get(k) != Some(v))
                    .then(|| format!("wrong labels {:?}, want {truth:?}", c.labels))
            })
        }
        Err(e) if e.code() != Code::Unavailable => Some(format!("unexpected error {e:?}")),
        Err(_) => {
            let justified = w
                .seen_containers
                .iter()
                .any(|c| !w.seen_sandboxes.contains(&c.pod_uid));
            (!justified).then(|| "Unavailable although every pod was resolved".to_owned())
        }
    }
}

#[tokio::test]
async fn selector_answers_match_the_last_container_read_or_fail_retryably() {
    let (mut ok, mut empty, mut unavailable, mut retried) = (0u64, 0u64, 0u64, 0u64);
    for seed in 0..SEEDS {
        let mut world = World::new(seed, 3, seed % 2 == 0);
        let sel = world.selector();
        let sim = Sim(Mutex::new(world));
        let got = select(&sim, &sel).await;
        let w = sim.lock();
        if let Some(why) = check(&w, &sel, &got) {
            panic!("seed {seed}, selector {sel:?}: {why}");
        }
        assert!(w.container_reads <= MAX_JOIN_ATTEMPTS, "seed {seed}");
        retried += u64::from(w.container_reads > 1);
        match got {
            Ok(cs) if cs.is_empty() => empty += 1,
            Ok(_) => ok += 1,
            Err(_) => unavailable += 1,
        }
    }
    // Every outcome is really exercised.
    for (what, n) in [
        ("ok", ok),
        ("empty", empty),
        ("unavailable", unavailable),
        ("retried", retried),
    ] {
        assert!(n > SEEDS / 200, "only {n} {what} runs of {SEEDS}");
    }
}

/// Liveness: once the runtime is quiescent and consistent, one pass answers.
#[tokio::test]
async fn quiescent_world_always_answers_in_one_pass() {
    for seed in 0..SEEDS / 4 {
        let mut world = World::new(seed, 0, false);
        let sel = world.selector();
        let sim = Sim(Mutex::new(world));
        let got = select(&sim, &sel).await;
        let w = sim.lock();
        assert!(got.is_ok(), "seed {seed}: {got:?}");
        assert_eq!(check(&w, &sel, &got), None, "seed {seed}");
        assert_eq!(w.container_reads, 1, "seed {seed}");
    }
}

/// The unfiltered listing never drops a container, resolved or not.
#[tokio::test]
async fn unfiltered_listing_is_complete() {
    for seed in 0..SEEDS / 4 {
        let sim = Sim(Mutex::new(World::new(seed, 3, true)));
        let got = select(&sim, &Labels::new()).await;
        let w = sim.lock();
        assert!(got.is_ok(), "seed {seed}: {got:?}");
        assert_eq!(check(&w, &Labels::new(), &got), None, "seed {seed}");
    }
}

/// Negative controls: treating a missing label as "no match" (the old
/// behaviour, whose containers carried no pod name at all) and a single-pass
/// join both report live containers as gone.
#[tokio::test]
async fn naive_joins_fail_the_same_checks() {
    fn missing_is_no_match(cs: Vec<LabelledContainer>, sel: &Labels) -> Vec<LabelledContainer> {
        cs.into_iter()
            .filter(|c| sel.iter().all(|(k, v)| c.labels.get(k) == Some(v)))
            .collect()
    }
    let (mut no_pod_labels, mut silent) = (0u64, 0u64);
    for seed in 0..SEEDS {
        let mut world = World::new(seed, 3, false);
        let sel = world.selector();
        let sim = Sim(Mutex::new(world));

        let listed = sim.containers(None).await.expect("list containers");
        let unlabelled = listed
            .iter()
            .map(|c| LabelledContainer::new(c.clone(), None))
            .collect();
        let got = Ok(missing_is_no_match(unlabelled, &sel));
        no_pod_labels += u64::from(check(&sim.lock(), &sel, &got).is_some());

        let pods: BTreeMap<String, (String, String)> = sim
            .sandboxes()
            .await
            .expect("list sandboxes")
            .into_iter()
            .map(|s| (s.pod_uid, (s.name, s.namespace)))
            .collect();
        let joined = listed
            .into_iter()
            .map(|c| {
                let pod = pods.get(&c.pod_uid);
                LabelledContainer::new(c.clone(), pod)
            })
            .collect();
        let got = Ok(missing_is_no_match(joined, &sel));
        silent += u64::from(check(&sim.lock(), &sel, &got).is_some());
    }
    assert!(no_pod_labels > 0, "the old labels passed every check");
    assert!(silent > 0, "the silent join passed every check");
}
