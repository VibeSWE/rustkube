//! W5b seeded fault-schedule simulation of the real workload controllers.
//!
//! Upstream `test/integration/{deployment,replicaset,job,statefulset}` boots
//! kube-controller-manager in-process and asserts controller invariants
//! against a live apiserver. Here every scenario runs the real
//! [`rk_controller_manager::ControllerManager`] against the in-memory
//! [`FakeServer`] while a seeded [`Chaos`] schedule plays kubelet (pods go
//! Ready, flap, fail, succeed or are deleted), delays the pod watch (held
//! events, released in order), restarts the controller manager mid-flight
//! and mutates the workload spec. Oracles are checked on every write the
//! fake server observes and again after quiescence.
//!
//! Every choice comes from one SplitMix64 seed. The controllers still run on
//! a multi-threaded Tokio runtime, so a seed replays the same fault schedule
//! but not the same interleaving. On failure the panic names the seed and
//! the last schedule steps; replay with `RK_DST_SEED=<seed>`, sweep with
//! `RK_DST_ITERS=<n>` (default: a few seeds, CI-bounded).

mod deployment;
mod disruption;
mod job;
mod statefulset;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_core::Pod;
use rk_client_api::{
    ContentFormat, NamespaceScope, ObjectRef, RequestContext, ResourceObject, RkClient,
    Subresource, UpdateOptions,
};
use rk_controller_manager::{ControllerName, Kube, ManagerHandle};
use rk_controller_runtime::ManualRuntimeClock;

use super::{FakeServer, config_with, manual_clock, ready_condition, start, stop};

/// SplitMix64: every schedule decision flows from one seed.
pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(super) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`0` when `n == 0`).
    pub(super) fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    /// Uniform in `lo..=hi`.
    pub(super) fn range(&mut self, lo: i32, hi: i32) -> i32 {
        lo + i32::try_from(self.below(usize::try_from(hi - lo + 1).unwrap())).unwrap()
    }

    /// `true` with probability `permille / 1000`.
    pub(super) fn chance(&mut self, permille: usize) -> bool {
        self.below(1000) < permille
    }

    pub(super) fn pick<'a, T>(&mut self, xs: &'a [T]) -> Option<&'a T> {
        let i = self.below(xs.len());
        xs.get(i)
    }
}

/// Seeds to run: `RK_DST_SEED` replays one, `RK_DST_ITERS` sweeps that many
/// consecutive seeds from `base` (default `default_iters`).
pub(super) fn seeds(base: u64, default_iters: u64) -> Vec<u64> {
    if let Some(s) = std::env::var("RK_DST_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return vec![s];
    }
    let n = std::env::var("RK_DST_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default_iters);
    (0..n).map(|i| base + i).collect()
}

/// Shared list of oracle violations recorded by fake-server observers (an
/// observer must never panic while the server is mid-write).
#[derive(Clone, Default)]
pub(super) struct Violations(Arc<Mutex<Vec<String>>>);

impl Violations {
    pub(super) fn push(&self, v: String) {
        self.0.lock().unwrap().push(v);
    }

    pub(super) fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// The fault schedule driver: kubelet stand-in, watch delays, restarts.
pub(super) struct Chaos {
    pub(super) server: FakeServer,
    pub(super) clock: Arc<ManualRuntimeClock>,
    pub(super) rng: Rng,
    pub(super) seed: u64,
    pub(super) ns: String,
    controllers: Vec<ControllerName>,
    handle: Option<ManagerHandle>,
    pods_held: bool,
    trace: VecDeque<String>,
    pub(super) violations: Violations,
}

impl Chaos {
    pub(super) async fn new(seed: u64, ns: &str, controllers: &[ControllerName]) -> Self {
        let server = FakeServer::new();
        server.set_kubelet(false);
        super::make_ns(&server, ns).await;
        let clock = manual_clock();
        let handle = start(&server, config_with(controllers, &clock)).await;
        Self {
            server,
            clock,
            rng: Rng::new(seed),
            seed,
            ns: ns.to_owned(),
            controllers: controllers.to_vec(),
            handle: Some(handle),
            pods_held: false,
            trace: VecDeque::new(),
            violations: Violations::default(),
        }
    }

    pub(super) fn note(&mut self, step: String) {
        if self.trace.len() == 40 {
            self.trace.pop_front();
        }
        self.trace.push_back(step);
    }

    /// Panics with the seed, the recorded violations and the last steps.
    pub(super) fn check(&mut self, what: &str) {
        let v = self.violations.take();
        if !v.is_empty() {
            self.fail(&format!("{what}: {} violation(s): {v:#?}", v.len()));
        }
    }

    pub(super) fn fail(&self, msg: &str) -> ! {
        panic!(
            "DST seed {} (replay: RK_DST_SEED={}): {msg}\nlast steps: {:#?}\nSTATE:{}",
            self.seed,
            self.seed,
            self.trace,
            self.server.dump(&self.ns)
        );
    }

    /// Holds (or releases, in order) the pod watch stream.
    pub(super) fn toggle_pod_watch(&mut self) {
        if self.pods_held {
            self.server.release_watch_events("", "pods");
            self.note("release pod watch".to_owned());
        } else {
            self.server.hold_watch_events("", "pods");
            self.note("hold pod watch".to_owned());
        }
        self.pods_held = !self.pods_held;
    }

    pub(super) fn release_pod_watch(&mut self) {
        if self.pods_held {
            self.toggle_pod_watch();
        }
    }

    /// Stops the controller manager and starts a fresh one (empty caches,
    /// expectations and queues; state is re-LISTed). Held watch events are
    /// released first: a real apiserver never replays events older than a
    /// new watch's starting resourceVersion.
    pub(super) async fn restart(&mut self) {
        self.release_pod_watch();
        if let Some(h) = self.handle.take() {
            stop(h).await;
        }
        self.note("restart controller manager".to_owned());
        self.handle = Some(start(&self.server, config_with(&self.controllers, &self.clock)).await);
    }

    pub(super) async fn shutdown(mut self) {
        self.release_pod_watch();
        if let Some(h) = self.handle.take() {
            stop(h).await;
        }
    }

    /// Lets the controllers run for a random 1–15 ms of real time.
    pub(super) async fn pause(&mut self) {
        let ms = 1 + self.rng.below(15);
        tokio::time::sleep(Duration::from_millis(u64::try_from(ms).unwrap())).await;
    }

    /// Live (not deleting) pods of the namespace, by name.
    pub(super) fn live_pods(&self) -> Vec<Pod> {
        let mut pods: Vec<Pod> = self
            .server
            .list::<Pod>(Some(&self.ns))
            .into_iter()
            .filter(|p| p.metadata.deletion_timestamp.is_none())
            .collect();
        pods.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        pods
    }

    /// Writes `pod.status` with an optimistic-concurrency check (the
    /// kubelet never overwrites a newer pod, e.g. one already deleting).
    pub(super) async fn cas_status(&self, pod: Pod) -> bool {
        let target = ObjectRef::new(
            Kube::<Pod>::gvr(),
            NamespaceScope::namespaced(pod.metadata.namespace.clone()),
            &pod.metadata.name,
        );
        let body = Kube::new(pod).encode(ContentFormat::Json).unwrap();
        self.server
            .update_subresource(
                &RequestContext::default(),
                &target,
                &Subresource::Status,
                body,
                &UpdateOptions::default(),
            )
            .await
            .is_ok()
    }

    /// Kubelet: `Running` + `Ready=True` (since long ago, so `Available`).
    pub(super) async fn make_ready(&mut self, mut pod: Pod) -> bool {
        "Running".clone_into(&mut pod.status.phase);
        pod.status.conditions = vec![ready_condition(
            true,
            rk_api_meta::Time::from_unix_seconds(1_000_000),
        )];
        let name = pod.metadata.name.clone();
        let ok = self.cas_status(pod).await;
        self.note(format!("ready {name}: {ok}"));
        ok
    }

    /// Kubelet: `Running` but `Ready=False`.
    pub(super) async fn make_unready(&mut self, mut pod: Pod) -> bool {
        "Running".clone_into(&mut pod.status.phase);
        pod.status.conditions = vec![ready_condition(false, rk_api_meta::Time::default())];
        let name = pod.metadata.name.clone();
        let ok = self.cas_status(pod).await;
        self.note(format!("unready {name}: {ok}"));
        ok
    }

    /// Kubelet: terminal `phase` with container `c` exiting `code`.
    pub(super) async fn terminate(&mut self, mut pod: Pod, phase: &str, code: i32) -> bool {
        use rk_api_core::{ContainerState, ContainerStateTerminated, ContainerStatus};
        pod.status.phase = phase.to_owned();
        pod.status.conditions = vec![ready_condition(false, rk_api_meta::Time::default())];
        pod.status.container_statuses = vec![ContainerStatus {
            name: "c".to_owned(),
            state: ContainerState {
                terminated: Some(Box::new(ContainerStateTerminated {
                    exit_code: code,
                    ..ContainerStateTerminated::default()
                })),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        }];
        let name = pod.metadata.name.clone();
        let ok = self.cas_status(pod).await;
        self.note(format!("{phase} {name} (exit {code}): {ok}"));
        ok
    }

    /// Deletes a pod (graceful delete; finalizers still gate removal).
    pub(super) async fn delete_pod(&mut self, name: &str) -> bool {
        let ok = self
            .server
            .delete_obj::<Pod>(&self.ns, name, None)
            .await
            .is_ok();
        self.note(format!("delete {name}: {ok}"));
        ok
    }

    /// Drives every live pod `Ready` until `done()` holds, within `budget`
    /// real time; fails with the seed otherwise.
    /// `done` answers `Err(gap)` while the target state is not reached.
    pub(super) async fn converge(
        &mut self,
        what: &str,
        budget: Duration,
        mut done: impl FnMut(&FakeServer) -> Result<(), String>,
    ) {
        self.release_pod_watch();
        let deadline = std::time::Instant::now() + budget;
        let mut gap = String::new();
        while std::time::Instant::now() < deadline {
            match done(&self.server) {
                Ok(()) => return,
                Err(g) => gap = g,
            }
            for p in self.live_pods() {
                if p.status.phase.is_empty() || (!is_ready(&p) && p.status.phase == "Running") {
                    self.make_ready(p).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.fail(&format!("did not converge: {what}: {gap}"));
    }
}

pub(super) fn is_ready(p: &Pod) -> bool {
    p.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

pub(super) fn is_terminal(p: &Pod) -> bool {
    p.status.phase == "Succeeded" || p.status.phase == "Failed"
}

/// UID of the pod's controller owner.
pub(super) fn controller_uid(meta: &rk_api_meta::ObjectMeta) -> Option<&str> {
    meta.owner_references
        .iter()
        .find(|r| r.controller == Some(true))
        .map(|r| r.uid.as_str())
}
