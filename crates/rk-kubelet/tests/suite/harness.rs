//! Shared test harness: fakes + a kubelet on tokio (usually paused) time.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::{
    FakeApiServer, FakeEnv, FakeImages, FakeNetwork, FakeRuntime, FakeVolumes, RuntimeOp,
};
use rk_kubelet::runtime::ContainerInfo;
use rk_kubelet::{Clock, Deps, Kubelet, KubeletConfig, SharedClock, TokioClock};
use tokio::time::Instant;

pub const NODE: &str = "node-1";
pub const NS: &str = "default";
pub const HOST_IP: &str = "192.168.1.10";

pub struct Harness {
    pub api: FakeApiServer,
    pub rt: Arc<FakeRuntime>,
    pub images: Arc<FakeImages>,
    pub vols: Arc<FakeVolumes>,
    pub net: Arc<FakeNetwork>,
    pub clock: SharedClock,
    pub config: KubeletConfig,
    pub kubelet: Kubelet<FakeEnv>,
}

pub fn base_wall() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

pub fn config() -> KubeletConfig {
    let mut c = KubeletConfig::new(NODE);
    c.internal_ips = vec![HOST_IP.to_owned()];
    // Hermetic: never inventory / reap the host's real `/var/log/pods`
    // (the orphan sweep lists pod log directories). A per-process path
    // that does not exist unless a test creates it.
    c.log_root = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-logs-{}-absent",
        std::process::id()
    ));
    c
}

impl Harness {
    pub fn deps(&self) -> Deps<FakeEnv> {
        Deps {
            client: Arc::new(self.api.clone()),
            runtime: Arc::clone(&self.rt),
            images: Arc::clone(&self.images),
            volumes: Arc::clone(&self.vols),
            network: Arc::clone(&self.net),
            clock: Arc::clone(&self.clock),
        }
    }

    /// Fakes + kubelet (not started).
    pub fn build(config: KubeletConfig) -> Self {
        Self::build_with_clock(config, Arc::new(TokioClock::new(base_wall())))
    }

    /// Fakes + kubelet (not started) over an explicit wall clock.
    pub fn build_with_clock(config: KubeletConfig, clock: SharedClock) -> Self {
        let api = FakeApiServer::new(Arc::clone(&clock));
        let rt = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
        let images = Arc::new(FakeImages::default());
        let vols = Arc::new(FakeVolumes::default());
        let net = Arc::new(FakeNetwork::default());
        let deps = Deps::<FakeEnv> {
            client: Arc::new(api.clone()),
            runtime: Arc::clone(&rt),
            images: Arc::clone(&images),
            volumes: Arc::clone(&vols),
            network: Arc::clone(&net),
            clock: Arc::clone(&clock),
        };
        let kubelet = Kubelet::new(deps, config.clone()).expect("kubelet");
        Self {
            api,
            rt,
            images,
            vols,
            net,
            clock,
            config,
            kubelet,
        }
    }

    pub async fn start_with(config: KubeletConfig) -> Self {
        let h = Self::build(config);
        h.kubelet.start().await.expect("start");
        h
    }

    pub async fn start() -> Self {
        Self::start_with(config()).await
    }

    /// Simulates a kubelet process restart over the same runtime / API.
    pub async fn restart_kubelet(&mut self) {
        self.kubelet.shutdown().await;
        let next = Kubelet::new(self.deps(), self.config.clone()).expect("kubelet");
        self.kubelet = next;
        self.kubelet.start().await.expect("restart");
    }

    pub fn create_pod(&self, pod: &v1::Pod) -> v1::Pod {
        self.api.create(pod).expect("create pod")
    }

    pub fn pod(&self, name: &str) -> Option<v1::Pod> {
        self.api.get::<v1::Pod>(NS, name)
    }

    pub fn events(&self) -> Vec<v1::Event> {
        self.api.list::<v1::Event>()
    }

    pub fn has_event(&self, reason: &str, needle: &str) -> bool {
        self.events()
            .iter()
            .any(|e| e.reason == reason && e.message.contains(needle))
    }

    pub fn containers_named(&self, uid: &str, name: &str) -> Vec<ContainerInfo> {
        let mut v: Vec<ContainerInfo> = self
            .rt
            .containers()
            .into_iter()
            .filter(|c| c.pod_uid == uid && c.name == name)
            .collect();
        v.sort_by_key(|c| c.attempt);
        v
    }

    pub fn ops_matching(&self, prefix: &str) -> Vec<RuntimeOp> {
        self.rt
            .ops()
            .into_iter()
            .filter(|o| o.op.starts_with(prefix))
            .collect()
    }

    pub fn op_index(&self, prefix: &str) -> Option<usize> {
        self.rt
            .op_names()
            .iter()
            .position(|o| o.starts_with(prefix))
    }
}

/// A [`TokioClock`] whose wall time can be stepped **backwards** (NTP step,
/// admin `date -s`) while tokio's monotonic time keeps going.
#[derive(Debug)]
pub struct SteppedClock {
    inner: TokioClock,
    back: std::sync::Mutex<Duration>,
}

impl SteppedClock {
    pub fn new() -> Self {
        Self {
            inner: TokioClock::new(base_wall()),
            back: std::sync::Mutex::new(Duration::ZERO),
        }
    }

    /// Steps the wall clock back by `d`.
    pub fn step_back(&self, d: Duration) {
        *self.back.lock().expect("clock") += d;
    }
}

impl Clock for SteppedClock {
    fn now(&self) -> SystemTime {
        self.inner.now() - *self.back.lock().expect("clock")
    }
}

/// Polls `f` every 50 ms of (virtual) time until it holds or `max` elapses.
pub async fn wait_until(what: &str, max: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + max;
    loop {
        if f() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits (at most 30 s of real time) for `f` while a blocked volume setup
/// holds the paused clock: no `sleep` ends then, but other tasks still run.
pub async fn wait_until_clock_held(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        std::thread::sleep(Duration::from_millis(1));
        tokio::task::yield_now().await;
    }
}

pub fn container(name: &str) -> v1::Container {
    v1::Container {
        name: name.to_owned(),
        image: format!("registry.local/{name}:1.0"),
        ..v1::Container::default()
    }
}

pub fn pod(name: &str, containers: Vec<v1::Container>) -> v1::Pod {
    let mut p = v1::Pod::default();
    name.clone_into(&mut p.metadata.name);
    NS.clone_into(&mut p.metadata.namespace);
    NODE.clone_into(&mut p.spec.node_name);
    p.spec.containers = Some(containers);
    p
}

pub fn condition(p: &v1::Pod, ty: &str) -> Option<String> {
    p.status
        .conditions
        .iter()
        .find(|c| c.type_ == ty)
        .map(|c| c.status.clone())
}

pub fn status_of<'a>(p: &'a v1::Pod, name: &str) -> Option<&'a v1::ContainerStatus> {
    p.status
        .container_statuses
        .iter()
        .chain(&p.status.init_container_statuses)
        .find(|s| s.name == name)
}

pub fn waiting_reason(p: &v1::Pod, name: &str) -> Option<String> {
    status_of(p, name)
        .and_then(|s| s.state.waiting.as_ref())
        .map(|w| w.reason.clone())
}

pub fn exec_handler(cmd: &[&str]) -> Option<Box<v1::ExecAction>> {
    Some(Box::new(v1::ExecAction {
        command: cmd.iter().map(|s| (*s).to_owned()).collect(),
    }))
}

pub fn exec_probe(cmd: &[&str], period: i32, failure: i32) -> Box<v1::Probe> {
    Box::new(v1::Probe {
        probe_handler: v1::ProbeHandler {
            exec: exec_handler(cmd),
            ..v1::ProbeHandler::default()
        },
        period_seconds: period,
        failure_threshold: failure,
        ..v1::Probe::default()
    })
}
