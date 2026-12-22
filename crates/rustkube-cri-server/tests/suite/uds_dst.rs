//! Seeded simulation over the real Unix socket: a stock `tonic` CRI client
//! drives the server while the runtime behind it changes, the server restarts
//! and junk connections arrive. Every answer is checked against a model of the
//! runtime. The interleavings inside one RPC are simulated separately, next to
//! the join itself (`src/identity_dst.rs`).

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_kubelet::fake::{FakeImages, FakeRuntime};
use rk_kubelet::runtime::{ContainerConfig, PodRuntime as _, SandboxConfig};
use rustkube_cri_client::{CriClient, CriEndpoint, CriError, CriTimeouts, proto as cri};
use rustkube_cri_server::{CriServerConfig, GrpcServerHandle, serve_readonly};

const POD_NAME: &str = "io.kubernetes.pod.name";
const POD_NAMESPACE: &str = "io.kubernetes.pod.namespace";
const POD_UID: &str = "io.kubernetes.pod.uid";
const CONTAINER_NAME: &str = "io.kubernetes.container.name";
const UNAVAILABLE: i32 = 14;
const INTERNAL: i32 = 13;
const NOT_FOUND: i32 = 5;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap_or(0)
    }
    fn pick(&mut self, xs: Vec<String>) -> Option<String> {
        let i = self.below(xs.len().max(1));
        xs.into_iter().nth(i)
    }
}

struct Node {
    sock: PathBuf,
    rt: Arc<FakeRuntime>,
    imgs: Arc<FakeImages>,
}

impl Node {
    fn new(dir: &Path) -> Self {
        Self {
            sock: dir.join("containerd.sock"),
            rt: Arc::new(FakeRuntime::default()),
            imgs: Arc::new(FakeImages::default()),
        }
    }

    fn serve(&self) -> GrpcServerHandle {
        let cfg = CriServerConfig::new(self.sock.clone());
        serve_readonly(&cfg, Arc::clone(&self.rt), Arc::clone(&self.imgs)).expect("serve")
    }

    fn client(&self) -> CriClient {
        let ep = CriEndpoint::parse(&format!("cri:{}", self.sock.display())).expect("endpoint");
        CriClient::connect(ep, CriTimeouts::default()).expect("connect")
    }

    async fn add_pod(&self, uid: &str, name: &str, namespace: &str) {
        let cfg = SandboxConfig {
            pod_uid: uid.to_owned(),
            name: name.to_owned(),
            namespace: namespace.to_owned(),
            ..SandboxConfig::default()
        };
        self.rt.create_sandbox(&cfg).await.expect("create sandbox");
    }

    async fn add_container(&self, uid: &str, name: &str, attempt: usize, start: bool) -> String {
        let id = format!("{uid}:{name}:{attempt}");
        let cfg = ContainerConfig {
            id: id.clone(),
            pod_uid: uid.to_owned(),
            name: name.to_owned(),
            attempt: u32::try_from(attempt).expect("attempt"),
            ..ContainerConfig::default()
        };
        self.rt.create_container(&cfg).await.expect("create");
        if start {
            self.rt.start_container(&id).await.expect("start");
        }
        id
    }
}

fn selector<const N: usize>(pairs: [(&str, &str); N]) -> cri::ContainerFilter {
    cri::ContainerFilter {
        label_selector: pairs
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        ..cri::ContainerFilter::default()
    }
}

fn code<T>(r: &Result<T, CriError>) -> Option<i32> {
    r.as_ref().err().map(|e| e.code() as i32)
}

fn ids(cs: &[cri::Container]) -> BTreeSet<String> {
    cs.iter().map(|c| c.id.clone()).collect()
}

#[derive(Clone)]
struct ModelContainer {
    labels: BTreeMap<String, String>,
    running: bool,
}

#[derive(Default)]
struct Model {
    next: usize,
    pods: BTreeMap<String, (String, String)>,
    containers: BTreeMap<String, ModelContainer>,
}

impl Model {
    fn matching(&self, f: &cri::ContainerFilter) -> BTreeSet<String> {
        self.containers
            .iter()
            .filter(|(id, c)| {
                (f.id.is_empty() || f.id == **id)
                    && (f.pod_sandbox_id.is_empty()
                        || c.labels.get(POD_UID) == Some(&f.pod_sandbox_id))
                    && f.state.as_ref().is_none_or(|s| {
                        (s.state == cri::ContainerState::ContainerRunning as i32) == c.running
                    })
                    && f.label_selector
                        .iter()
                        .all(|(k, v)| c.labels.get(k) == Some(v))
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn filter(&self, rng: &mut Rng) -> cri::ContainerFilter {
        let mut f = selector([]);
        if rng.below(4) != 0 {
            let name = format!("pod-{}", rng.below(3));
            f.label_selector.insert(POD_NAME.to_owned(), name);
        }
        if rng.below(2) == 0 {
            let ns = format!("ns-{}", rng.below(2));
            f.label_selector.insert(POD_NAMESPACE.to_owned(), ns);
        }
        if rng.below(4) == 0 {
            f.label_selector
                .insert(CONTAINER_NAME.to_owned(), "app-0".to_owned());
        }
        if rng.below(6) == 0 {
            f.pod_sandbox_id = rng
                .pick(self.pods.keys().cloned().collect())
                .unwrap_or_default();
        }
        if rng.below(6) == 0 {
            f.id = rng
                .pick(self.containers.keys().cloned().collect())
                .unwrap_or_default();
        }
        if rng.below(4) == 0 {
            let state = if rng.below(2) == 0 {
                cri::ContainerState::ContainerRunning
            } else {
                cri::ContainerState::ContainerCreated
            };
            f.state = Some(cri::ContainerStateValue {
                state: state as i32,
            });
        }
        f
    }

    async fn event(&mut self, node: &Node, rng: &mut Rng) {
        match rng.below(6) {
            0 | 1 => {
                self.next += 1;
                let uid = format!("uid-{}", self.next);
                let pod = (
                    format!("pod-{}", rng.below(2)),
                    format!("ns-{}", rng.below(2)),
                );
                node.add_pod(&uid, &pod.0, &pod.1).await;
                self.pods.insert(uid, pod);
            }
            2 | 3 => {
                let Some(uid) = rng.pick(self.pods.keys().cloned().collect()) else {
                    return;
                };
                self.next += 1;
                let name = format!("app-{}", rng.below(2));
                let running = rng.below(3) != 0;
                let id = node.add_container(&uid, &name, self.next, running).await;
                let (pod, ns) = self.pods.get(&uid).cloned().expect("live pod");
                let labels = [
                    (POD_NAME, pod),
                    (POD_NAMESPACE, ns),
                    (POD_UID, uid),
                    (CONTAINER_NAME, name),
                ];
                let labels = labels.map(|(k, v)| (k.to_owned(), v)).into();
                self.containers
                    .insert(id, ModelContainer { labels, running });
            }
            4 => {
                if let Some(id) = rng.pick(self.containers.keys().cloned().collect()) {
                    node.rt.remove_container(&id).await.expect("remove");
                    self.containers.remove(&id);
                }
            }
            _ => {
                if let Some(uid) = rng.pick(self.pods.keys().cloned().collect()) {
                    let mine = cri::ContainerFilter {
                        pod_sandbox_id: uid.clone(),
                        ..cri::ContainerFilter::default()
                    };
                    for id in self.matching(&mine) {
                        node.rt.remove_container(&id).await.expect("remove");
                        self.containers.remove(&id);
                    }
                    node.rt.remove_sandbox(&uid).await.expect("remove sandbox");
                    self.pods.remove(&uid);
                }
            }
        }
    }

    async fn check(&self, client: &CriClient, rng: &mut Rng, ctx: &str) {
        let f = self.filter(rng);
        let got = client.list_containers(Some(f.clone())).await;
        let got = got.unwrap_or_else(|e| panic!("{ctx}: list {f:?}: {e:?}"));
        assert_eq!(ids(&got), self.matching(&f), "{ctx}: filter {f:?}");
        for c in &got {
            let want = self.containers.get(&c.id).expect("modelled");
            assert_eq!(c.labels, want.labels, "{ctx}: labels of {}", c.id);
        }

        let all = client.list_containers(None).await.expect("list all");
        let model: BTreeSet<String> = self.containers.keys().cloned().collect();
        assert_eq!(ids(&all), model, "{ctx}: unfiltered");

        let pods = client.list_pod_sandbox(None).await.expect("list pods");
        let pods: BTreeSet<String> = pods.into_iter().map(|p| p.id).collect();
        let model: BTreeSet<String> = self.pods.keys().cloned().collect();
        assert_eq!(pods, model, "{ctx}: sandboxes");

        if let Some(id) = rng.pick(self.containers.keys().cloned().collect()) {
            let st = client.container_status(&id).await.expect("status");
            let want = self.containers.get(&id).expect("modelled");
            assert_eq!(st.labels, want.labels, "{ctx}: status labels of {id}");
        }
        let gone = client.container_status("uid-0:never:0").await;
        assert_eq!(code(&gone), Some(NOT_FOUND), "{ctx}: {gone:?}");
    }
}

/// A connection that is not HTTP/2, or never speaks; returned so the caller
/// can hold it open.
fn junk_connection(sock: &Path, rng: &mut Rng) -> UnixStream {
    let mut s = UnixStream::connect(sock).expect("junk connect");
    let len = rng.below(64);
    let bytes: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
    // The server may already have hung up on the first bytes.
    drop(s.write_all(&bytes));
    s
}

/// The client's channel reconnects lazily: the first call after a restart may
/// see the old connection close.
async fn wait_ready(client: &CriClient, ctx: &str) {
    for _ in 0..100 {
        if client.version().await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{ctx}: client never reconnected");
}

#[tokio::test]
async fn socket_answers_match_the_runtime_across_churn_restarts_and_junk() {
    for seed in 0..6u64 {
        let dir = tempfile::tempdir().expect("tempdir");
        let node = Node::new(dir.path());
        let mut rng = Rng(seed);
        let mut model = Model::default();
        let mut server = node.serve();
        let client = node.client();
        let mut held = Vec::new();
        for step in 0..150 {
            let ctx = format!("seed {seed} step {step}");
            match rng.below(20) {
                0 => {
                    server.shutdown(Duration::from_secs(2)).await;
                    assert!(!node.sock.exists(), "{ctx}: socket left behind");
                    let down = client.list_containers(None).await;
                    assert!(down.is_err(), "{ctx}: answered while down: {down:?}");
                    if rng.below(2) == 0 {
                        // A crashed predecessor's socket file is replaced.
                        drop(UnixListener::bind(&node.sock).expect("stale socket"));
                    }
                    server = node.serve();
                    wait_ready(&client, &ctx).await;
                }
                1 => held.push(junk_connection(&node.sock, &mut rng)),
                2 => drop(junk_connection(&node.sock, &mut rng)),
                3 => {
                    // A runtime read failure is an error, never "no containers".
                    model.event(&node, &mut rng).await;
                    node.rt.fail_list_containers(1);
                    let r = client.list_containers(None).await;
                    assert_eq!(code(&r), Some(INTERNAL), "{ctx}: {r:?}");
                    if !model.containers.is_empty() {
                        node.rt.fail_list_sandboxes(1);
                        let r = client
                            .list_containers(Some(selector([(POD_NAME, "pod-0")])))
                            .await;
                        assert_eq!(code(&r), Some(INTERNAL), "{ctx}: {r:?}");
                    }
                }
                _ => model.event(&node, &mut rng).await,
            }
            model.check(&client, &mut rng, &ctx).await;
        }
        assert!(model.next > 40, "seed {seed}: world barely moved");
        drop(held);
        server.shutdown(Duration::from_secs(2)).await;
        assert!(!node.sock.exists());
    }
}

/// Upstream `waitForAllContainerRemoval` polls with exactly this selector and
/// takes an empty list as "all removed", so a live pod's containers must never
/// be missing, whatever other pods do and however many clients ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_pod_is_never_reported_gone_under_concurrent_churn() {
    let dir = tempfile::tempdir().expect("tempdir");
    let node = Arc::new(Node::new(dir.path()));
    node.add_pod("stable", "web", "prod").await;
    let keep = node.add_container("stable", "app", 0, true).await;
    let server = node.serve();

    let stop = Arc::new(AtomicBool::new(false));
    let churn = tokio::spawn({
        let (node, stop) = (Arc::clone(&node), Arc::clone(&stop));
        async move {
            let mut n = 0usize;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                let uid = format!("churn-{n}");
                // Same name, other namespace: must not leak into the answer.
                node.add_pod(&uid, "web", "dev").await;
                let id = node.add_container(&uid, "app", 0, false).await;
                tokio::task::yield_now().await;
                node.rt.remove_container(&id).await.expect("remove");
                node.rt.remove_sandbox(&uid).await.expect("remove sandbox");
                tokio::task::yield_now().await;
            }
            n
        }
    });

    let clients: Vec<_> = (0..6)
        .map(|_| {
            let node = Arc::clone(&node);
            let keep = keep.clone();
            tokio::spawn(async move {
                let client = node.client();
                let mut answered = 0u32;
                for _ in 0..300 {
                    let r = client
                        .list_containers(Some(selector([
                            (POD_NAME, "web"),
                            (POD_NAMESPACE, "prod"),
                        ])))
                        .await;
                    match r {
                        Ok(cs) => {
                            assert_eq!(ids(&cs), BTreeSet::from([keep.clone()]));
                            answered += 1;
                        }
                        Err(e) => assert_eq!(e.code() as i32, UNAVAILABLE, "{e:?}"),
                    }
                }
                answered
            })
        })
        .collect();
    for c in clients {
        let answered = c.await.expect("client");
        assert!(answered > 0, "a client never got an answer");
    }
    stop.store(true, Ordering::Relaxed);
    assert!(churn.await.expect("churn") > 10);

    node.rt
        .stop_container(&keep, Duration::ZERO)
        .await
        .expect("stop");
    node.rt.remove_container(&keep).await.expect("remove");
    let gone = node
        .client()
        .list_containers(Some(selector([(POD_NAME, "web"), (POD_NAMESPACE, "prod")])))
        .await
        .expect("list");
    assert!(gone.is_empty(), "removed container still listed: {gone:?}");
    server.shutdown(Duration::from_secs(2)).await;
}

/// A container whose sandbox record lacks the pod identity is shown unlabelled, and only the
/// selectors that depend on the missing labels fail.
#[tokio::test]
async fn unresolved_pod_fails_only_the_selectors_that_need_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let node = Node::new(dir.path());
    let server = node.serve();
    let client = node.client();
    node.add_pod("lost", "", "").await;
    let id = node.add_container("lost", "app", 0, false).await;

    let all = client.list_containers(None).await.expect("list all");
    assert_eq!(ids(&all), BTreeSet::from([id.clone()]));
    let labels = &all.first().expect("one").labels;
    assert!(!labels.contains_key(POD_NAME) && !labels.contains_key(POD_NAMESPACE));

    let by_uid = client
        .list_containers(Some(selector([(POD_UID, "lost")])))
        .await
        .expect("by uid");
    assert_eq!(ids(&by_uid), BTreeSet::from([id]));

    let by_name = client
        .list_containers(Some(selector([(POD_NAME, "web")])))
        .await;
    assert_eq!(code(&by_name), Some(UNAVAILABLE), "{by_name:?}");

    // Another field already excludes it: decided without the pod.
    let excluded = client
        .list_containers(Some(selector([(POD_NAME, "web"), (CONTAINER_NAME, "x")])))
        .await
        .expect("excluded by container name");
    assert!(excluded.is_empty());
    let mut other = selector([(POD_NAME, "web")]);
    other.id = "someone-else".to_owned();
    let excluded = client.list_containers(Some(other)).await.expect("other id");
    assert!(excluded.is_empty());
    server.shutdown(Duration::from_secs(2)).await;
}
