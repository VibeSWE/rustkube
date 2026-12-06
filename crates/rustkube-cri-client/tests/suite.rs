//! Single integration-test binary for `rustkube-cri-client`: an in-process
//! mock CRI v1 server (`runtime.v1.RuntimeService` + `runtime.v1.ImageService`
//! served by `tonic` on a real Unix domain socket) driving the full pod
//! lifecycle, `cri:<socket>` handler routing, deadline / error propagation and
//! socket path validation.

#![allow(clippy::large_futures, clippy::too_many_lines, unreachable_pub)]

use core::convert::Infallible;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rk_kubelet::ErrorKind;
use rk_kubelet::fake::FakeRuntime;
use rk_kubelet::router::Backend;
use rk_kubelet::runtime::{
    ContainerConfig, ContainerRunState, ImageRef, Mount, PodRuntime, ResourceLimits, SandboxConfig,
    SecurityConfig, container_id,
};
use rustkube_cri_client::proto::{
    AttachRequest, AttachResponse, Container, ContainerFilter, ContainerState, ContainerStatus,
    ContainerStatusRequest, ContainerStatusResponse, CreateContainerRequest,
    CreateContainerResponse, ExecRequest, ExecResponse, ExecSyncRequest, ExecSyncResponse, Image,
    ImageStatusRequest, ImageStatusResponse, ListContainersRequest, ListContainersResponse,
    ListPodSandboxRequest, ListPodSandboxResponse, NamespaceMode, PodIp, PodSandbox,
    PodSandboxNetworkStatus, PodSandboxState, PodSandboxStatus, PodSandboxStatusRequest,
    PodSandboxStatusResponse, PortForwardRequest, PortForwardResponse, PullImageRequest,
    PullImageResponse, RemoveContainerRequest, RemoveContainerResponse, RemovePodSandboxRequest,
    RemovePodSandboxResponse, RunPodSandboxRequest, RunPodSandboxResponse, StartContainerRequest,
    StartContainerResponse, StopContainerRequest, StopContainerResponse, StopPodSandboxRequest,
    StopPodSandboxResponse, VersionRequest, VersionResponse, image_service, runtime_service,
};
use rustkube_cri_client::runtime::{
    LABEL_CONTAINER_ID, LABEL_CONTAINER_NAME, LABEL_MANAGED, LABEL_POD_UID,
};
use rustkube_cri_client::{
    CriClient, CriEndpoint, CriPodRuntime, CriRuntimeConfig, CriTimeouts, HandlerSpec, cri_router,
};
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic::{Code, Status};

// ============================================================================
// Scratch directories (canonical, so socket paths pass validation)
// ============================================================================

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("temp dir");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = base.join(format!(
            "rkcri-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0).is_err();
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

// ============================================================================
// Mock CRI runtime state
// ============================================================================

#[derive(Default)]
struct MockState {
    seq: u64,
    sandboxes: BTreeMap<String, PodSandbox>,
    sandbox_ips: HashMap<String, String>,
    containers: BTreeMap<String, (Container, ContainerStatus)>,
    images: BTreeMap<String, String>,
    calls: Vec<String>,
    faults: HashMap<String, VecDeque<Status>>,
    delays: HashMap<String, VecDeque<Duration>>,
    run_requests: Vec<RunPodSandboxRequest>,
    create_requests: Vec<CreateContainerRequest>,
    pull_requests: Vec<PullImageRequest>,
}

#[derive(Default)]
struct Mock {
    st: Mutex<MockState>,
}

fn method_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn not_found(what: &str, id: &str) -> Status {
    Status::not_found(format!("{what} {id:?} not found"))
}

fn selected(labels: &BTreeMap<String, String>, sel: &BTreeMap<String, String>) -> bool {
    sel.iter().all(|(k, v)| labels.get(k) == Some(v))
}

#[allow(clippy::result_large_err, clippy::needless_pass_by_value)]
impl Mock {
    fn st(&self) -> MutexGuard<'_, MockState> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn calls(&self) -> Vec<String> {
        self.st().calls.clone()
    }

    fn count(&self, method: &str) -> usize {
        self.st().calls.iter().filter(|c| *c == method).count()
    }

    /// The next call of `method` fails with `status`.
    fn fail(&self, method: &str, status: Status) {
        self.st()
            .faults
            .entry(method.to_owned())
            .or_default()
            .push_back(status);
    }

    /// The next call of `method` is answered only after `d`.
    fn delay(&self, method: &str, d: Duration) {
        self.st()
            .delays
            .entry(method.to_owned())
            .or_default()
            .push_back(d);
    }

    fn add_image(&self, image: &str) {
        self.st()
            .images
            .insert(image.to_owned(), format!("sha256:{:064x}", image.len()));
    }

    fn next_id(st: &mut MockState, prefix: &str) -> String {
        st.seq += 1;
        format!("{prefix}{:04}", st.seq)
    }

    fn version(&self, _r: VersionRequest) -> Result<VersionResponse, Status> {
        Ok(VersionResponse {
            version: "0.1.0".to_owned(),
            runtime_name: "mock-cri".to_owned(),
            runtime_version: "1.0.0".to_owned(),
            runtime_api_version: "v1".to_owned(),
        })
    }

    fn run_pod_sandbox(&self, r: RunPodSandboxRequest) -> Result<RunPodSandboxResponse, Status> {
        let mut st = self.st();
        let cfg = r
            .config
            .clone()
            .ok_or_else(|| Status::invalid_argument("config is required"))?;
        let id = Self::next_id(&mut st, "sb");
        let host_net = cfg
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .and_then(|s| s.namespace_options.as_ref())
            .is_some_and(|n| n.network == NamespaceMode::Node as i32);
        if !host_net {
            let ip = format!("10.244.0.{}", st.seq);
            st.sandbox_ips.insert(id.clone(), ip);
        }
        st.sandboxes.insert(
            id.clone(),
            PodSandbox {
                id: id.clone(),
                metadata: cfg.metadata.clone(),
                state: PodSandboxState::SandboxReady as i32,
                created_at: now_ns(),
                labels: cfg.labels.clone(),
                annotations: cfg.annotations.clone(),
                runtime_handler: r.runtime_handler.clone(),
            },
        );
        st.run_requests.push(r);
        Ok(RunPodSandboxResponse { pod_sandbox_id: id })
    }

    fn stop_pod_sandbox(&self, r: StopPodSandboxRequest) -> Result<StopPodSandboxResponse, Status> {
        let mut st = self.st();
        let sb = st
            .sandboxes
            .get_mut(&r.pod_sandbox_id)
            .ok_or_else(|| not_found("sandbox", &r.pod_sandbox_id))?;
        sb.state = PodSandboxState::SandboxNotready as i32;
        let now = now_ns();
        for (c, s) in st.containers.values_mut() {
            if c.pod_sandbox_id == r.pod_sandbox_id
                && c.state == ContainerState::ContainerRunning as i32
            {
                c.state = ContainerState::ContainerExited as i32;
                s.state = c.state;
                s.exit_code = 137;
                s.finished_at = now;
            }
        }
        Ok(StopPodSandboxResponse {})
    }

    fn remove_pod_sandbox(
        &self,
        r: RemovePodSandboxRequest,
    ) -> Result<RemovePodSandboxResponse, Status> {
        let mut st = self.st();
        if st.sandboxes.remove(&r.pod_sandbox_id).is_none() {
            return Err(not_found("sandbox", &r.pod_sandbox_id));
        }
        st.containers
            .retain(|_, (c, _)| c.pod_sandbox_id != r.pod_sandbox_id);
        Ok(RemovePodSandboxResponse {})
    }

    fn pod_sandbox_status(
        &self,
        r: PodSandboxStatusRequest,
    ) -> Result<PodSandboxStatusResponse, Status> {
        let st = self.st();
        let sb = st
            .sandboxes
            .get(&r.pod_sandbox_id)
            .ok_or_else(|| not_found("sandbox", &r.pod_sandbox_id))?;
        let ip = st.sandbox_ips.get(&sb.id).cloned().unwrap_or_default();
        Ok(PodSandboxStatusResponse {
            status: Some(PodSandboxStatus {
                id: sb.id.clone(),
                metadata: sb.metadata.clone(),
                state: sb.state,
                created_at: sb.created_at,
                network: Some(PodSandboxNetworkStatus {
                    ip,
                    additional_ips: vec![PodIp {
                        ip: "fd00::7".to_owned(),
                    }],
                }),
                labels: sb.labels.clone(),
                annotations: sb.annotations.clone(),
                runtime_handler: sb.runtime_handler.clone(),
            }),
            info: BTreeMap::new(),
        })
    }

    fn list_pod_sandbox(&self, r: ListPodSandboxRequest) -> Result<ListPodSandboxResponse, Status> {
        let st = self.st();
        let f = r.filter.unwrap_or_default();
        let items = st
            .sandboxes
            .values()
            .filter(|s| f.id.is_empty() || s.id == f.id)
            .filter(|s| f.state.is_none_or(|v| v.state == s.state))
            .filter(|s| selected(&s.labels, &f.label_selector))
            .cloned()
            .collect();
        Ok(ListPodSandboxResponse { items })
    }

    fn create_container(
        &self,
        r: CreateContainerRequest,
    ) -> Result<CreateContainerResponse, Status> {
        let mut st = self.st();
        let sb = st
            .sandboxes
            .get(&r.pod_sandbox_id)
            .ok_or_else(|| not_found("sandbox", &r.pod_sandbox_id))?;
        if sb.state != PodSandboxState::SandboxReady as i32 {
            return Err(Status::failed_precondition("sandbox is not ready"));
        }
        let cfg = r
            .config
            .clone()
            .ok_or_else(|| Status::invalid_argument("config is required"))?;
        let image = cfg.image.clone().unwrap_or_default();
        if !st.images.contains_key(&image.image) {
            return Err(Status::not_found(format!(
                "image {:?} not found",
                image.image
            )));
        }
        let id = Self::next_id(&mut st, "ctr");
        let now = now_ns();
        let c = Container {
            id: id.clone(),
            pod_sandbox_id: r.pod_sandbox_id.clone(),
            metadata: cfg.metadata.clone(),
            image: Some(image.clone()),
            state: ContainerState::ContainerCreated as i32,
            created_at: now,
            labels: cfg.labels.clone(),
            annotations: cfg.annotations.clone(),
            ..Container::default()
        };
        let s = ContainerStatus {
            id: id.clone(),
            metadata: cfg.metadata.clone(),
            state: c.state,
            created_at: now,
            image: Some(image),
            labels: cfg.labels.clone(),
            log_path: cfg.log_path.clone(),
            ..ContainerStatus::default()
        };
        st.containers.insert(id.clone(), (c, s));
        st.create_requests.push(r);
        Ok(CreateContainerResponse { container_id: id })
    }

    fn start_container(&self, r: StartContainerRequest) -> Result<StartContainerResponse, Status> {
        let mut st = self.st();
        let (c, s) = st
            .containers
            .get_mut(&r.container_id)
            .ok_or_else(|| not_found("container", &r.container_id))?;
        if c.state != ContainerState::ContainerCreated as i32 {
            return Err(Status::failed_precondition("container is not created"));
        }
        c.state = ContainerState::ContainerRunning as i32;
        s.state = c.state;
        s.started_at = now_ns();
        Ok(StartContainerResponse {})
    }

    fn stop_container(&self, r: StopContainerRequest) -> Result<StopContainerResponse, Status> {
        let mut st = self.st();
        let (c, s) = st
            .containers
            .get_mut(&r.container_id)
            .ok_or_else(|| not_found("container", &r.container_id))?;
        if c.state == ContainerState::ContainerRunning as i32 {
            c.state = ContainerState::ContainerExited as i32;
            s.state = c.state;
            s.exit_code = 0;
            s.reason = "Completed".to_owned();
            s.finished_at = now_ns();
        }
        Ok(StopContainerResponse {})
    }

    fn remove_container(
        &self,
        r: RemoveContainerRequest,
    ) -> Result<RemoveContainerResponse, Status> {
        let mut st = self.st();
        st.containers
            .remove(&r.container_id)
            .ok_or_else(|| not_found("container", &r.container_id))?;
        Ok(RemoveContainerResponse {})
    }

    fn list_containers(&self, r: ListContainersRequest) -> Result<ListContainersResponse, Status> {
        let st = self.st();
        let f: ContainerFilter = r.filter.unwrap_or_default();
        let containers = st
            .containers
            .values()
            .map(|(c, _)| c)
            .filter(|c| f.id.is_empty() || c.id == f.id)
            .filter(|c| f.pod_sandbox_id.is_empty() || c.pod_sandbox_id == f.pod_sandbox_id)
            .filter(|c| f.state.is_none_or(|v| v.state == c.state))
            .filter(|c| selected(&c.labels, &f.label_selector))
            .cloned()
            .collect();
        Ok(ListContainersResponse { containers })
    }

    fn container_status(
        &self,
        r: ContainerStatusRequest,
    ) -> Result<ContainerStatusResponse, Status> {
        let st = self.st();
        let (_, s) = st
            .containers
            .get(&r.container_id)
            .ok_or_else(|| not_found("container", &r.container_id))?;
        Ok(ContainerStatusResponse {
            status: Some(s.clone()),
            info: BTreeMap::new(),
        })
    }

    fn running(&self, id: &str) -> Result<(), Status> {
        let st = self.st();
        let (c, _) = st
            .containers
            .get(id)
            .ok_or_else(|| not_found("container", id))?;
        if c.state == ContainerState::ContainerRunning as i32 {
            Ok(())
        } else {
            Err(Status::failed_precondition("container is not running"))
        }
    }

    fn exec(&self, r: ExecRequest) -> Result<ExecResponse, Status> {
        self.running(&r.container_id)?;
        Ok(ExecResponse {
            url: format!(
                "http://127.0.0.1:10010/exec/{}?tty={}",
                r.container_id, r.tty
            ),
        })
    }

    fn attach(&self, r: AttachRequest) -> Result<AttachResponse, Status> {
        self.running(&r.container_id)?;
        Ok(AttachResponse {
            url: format!("http://127.0.0.1:10010/attach/{}", r.container_id),
        })
    }

    fn port_forward(&self, r: PortForwardRequest) -> Result<PortForwardResponse, Status> {
        if !self.st().sandboxes.contains_key(&r.pod_sandbox_id) {
            return Err(not_found("sandbox", &r.pod_sandbox_id));
        }
        Ok(PortForwardResponse {
            url: format!(
                "http://127.0.0.1:10010/portforward/{}?ports={:?}",
                r.pod_sandbox_id, r.port
            ),
        })
    }

    fn image_status(&self, r: ImageStatusRequest) -> Result<ImageStatusResponse, Status> {
        let st = self.st();
        let name = r.image.unwrap_or_default().image;
        let image = st.images.get(&name).map(|id| Image {
            id: id.clone(),
            repo_tags: vec![name.clone()],
            ..Image::default()
        });
        Ok(ImageStatusResponse {
            image,
            info: BTreeMap::new(),
        })
    }

    fn pull_image(&self, r: PullImageRequest) -> Result<PullImageResponse, Status> {
        let name = r.image.clone().unwrap_or_default().image;
        if name.starts_with("private/") {
            return Err(Status::unauthenticated("pull access denied"));
        }
        self.add_image(&name);
        let mut st = self.st();
        st.pull_requests.push(r);
        let image_ref = st.images.get(&name).cloned().unwrap_or_default();
        Ok(PullImageResponse { image_ref })
    }
}

/// `ExecSync`: `sleep` waits for the CRI timeout and then fails with
/// `DeadlineExceeded` (containerd behaviour); `fail` exits 3; anything else
/// echoes its argv on stdout and writes `err` on stderr.
#[allow(clippy::result_large_err)]
async fn exec_sync(mock: Arc<Mock>, r: ExecSyncRequest) -> Result<ExecSyncResponse, Status> {
    mock.running(&r.container_id)?;
    match r.cmd.first().map(String::as_str) {
        Some("sleep") => {
            let secs = u64::try_from(r.timeout).unwrap_or(0).max(1);
            tokio::time::sleep(Duration::from_secs(secs)).await;
            Err(Status::deadline_exceeded("command timed out"))
        }
        Some("fail") => Ok(ExecSyncResponse {
            stdout: Vec::new(),
            stderr: b"boom".to_vec(),
            exit_code: 3,
        }),
        _ => Ok(ExecSyncResponse {
            stdout: r.cmd.join(" ").into_bytes(),
            stderr: b"err".to_vec(),
            exit_code: 0,
        }),
    }
}

// ============================================================================
// tonic plumbing: one routing service per CRI service, sharing the mock
// ============================================================================

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// A mock RPC implementation: a plain synchronous `Mock` method, or an
/// async one (only `ExecSync`, which honours its timeout).
enum Call<Req, Resp> {
    Sync(fn(&Mock, Req) -> Result<Resp, Status>),
    Async(fn(Arc<Mock>, Req) -> BoxFuture<Result<Resp, Status>>),
}

impl<Req, Resp> Clone for Call<Req, Resp> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Req, Resp> Copy for Call<Req, Resp> {}

/// Applies the injected delay / fault of `method`, then runs `f`.
struct Handler<Req, Resp> {
    mock: Arc<Mock>,
    method: String,
    f: Call<Req, Resp>,
}

impl<Req: Send + 'static, Resp: Send + 'static> UnaryService<Req> for Handler<Req, Resp> {
    type Response = Resp;
    type Future = BoxFuture<Result<tonic::Response<Resp>, Status>>;

    fn call(&mut self, request: tonic::Request<Req>) -> Self::Future {
        let mock = Arc::clone(&self.mock);
        let method = self.method.clone();
        let f = self.f;
        Box::pin(async move {
            let (delay, fault) = {
                let mut st = mock.st();
                st.calls.push(method.clone());
                let delay = st.delays.get_mut(&method).and_then(VecDeque::pop_front);
                let fault = st.faults.get_mut(&method).and_then(VecDeque::pop_front);
                (delay, fault)
            };
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            if let Some(status) = fault {
                return Err(status);
            }
            let out = match f {
                Call::Sync(f) => f(&mock, request.into_inner()),
                Call::Async(f) => f(mock, request.into_inner()).await,
            };
            out.map(tonic::Response::new)
        })
    }
}

async fn unary<Req, Resp>(
    mock: Arc<Mock>,
    path: &str,
    f: Call<Req, Resp>,
    req: http::Request<BoxBody>,
) -> http::Response<BoxBody>
where
    Req: prost::Message + Default + Send + 'static,
    Resp: prost::Message + Send + 'static,
{
    let mut grpc = Grpc::new(ProstCodec::<Resp, Req>::default());
    let handler = Handler {
        mock,
        method: method_name(path).to_owned(),
        f,
    };
    grpc.unary(handler, req).await
}

async fn route(mock: Arc<Mock>, req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let path = req.uri().path().to_owned();
    match path.as_str() {
        runtime_service::VERSION => unary(mock, &path, Call::Sync(Mock::version), req).await,
        runtime_service::RUN_POD_SANDBOX => {
            unary(mock, &path, Call::Sync(Mock::run_pod_sandbox), req).await
        }
        runtime_service::STOP_POD_SANDBOX => {
            unary(mock, &path, Call::Sync(Mock::stop_pod_sandbox), req).await
        }
        runtime_service::REMOVE_POD_SANDBOX => {
            unary(mock, &path, Call::Sync(Mock::remove_pod_sandbox), req).await
        }
        runtime_service::POD_SANDBOX_STATUS => {
            unary(mock, &path, Call::Sync(Mock::pod_sandbox_status), req).await
        }
        runtime_service::LIST_POD_SANDBOX => {
            unary(mock, &path, Call::Sync(Mock::list_pod_sandbox), req).await
        }
        runtime_service::CREATE_CONTAINER => {
            unary(mock, &path, Call::Sync(Mock::create_container), req).await
        }
        runtime_service::START_CONTAINER => {
            unary(mock, &path, Call::Sync(Mock::start_container), req).await
        }
        runtime_service::STOP_CONTAINER => {
            unary(mock, &path, Call::Sync(Mock::stop_container), req).await
        }
        runtime_service::REMOVE_CONTAINER => {
            unary(mock, &path, Call::Sync(Mock::remove_container), req).await
        }
        runtime_service::LIST_CONTAINERS => {
            unary(mock, &path, Call::Sync(Mock::list_containers), req).await
        }
        runtime_service::CONTAINER_STATUS => {
            unary(mock, &path, Call::Sync(Mock::container_status), req).await
        }
        runtime_service::EXEC_SYNC => {
            let f: fn(Arc<Mock>, ExecSyncRequest) -> BoxFuture<Result<ExecSyncResponse, Status>> =
                |mock, r| Box::pin(exec_sync(mock, r));
            unary(mock, &path, Call::Async(f), req).await
        }
        runtime_service::EXEC => unary(mock, &path, Call::Sync(Mock::exec), req).await,
        runtime_service::ATTACH => unary(mock, &path, Call::Sync(Mock::attach), req).await,
        runtime_service::PORT_FORWARD => {
            unary(mock, &path, Call::Sync(Mock::port_forward), req).await
        }
        image_service::IMAGE_STATUS => {
            unary(mock, &path, Call::Sync(Mock::image_status), req).await
        }
        image_service::PULL_IMAGE => unary(mock, &path, Call::Sync(Mock::pull_image), req).await,
        _ => Status::unimplemented(format!("unknown method {path}")).into_http(),
    }
}

macro_rules! cri_service {
    ($ty:ident, $name:literal) => {
        #[derive(Clone)]
        struct $ty(Arc<Mock>);

        impl NamedService for $ty {
            const NAME: &'static str = $name;
        }

        impl tower_service::Service<http::Request<BoxBody>> for $ty {
            type Response = http::Response<BoxBody>;
            type Error = Infallible;
            type Future = BoxFuture<Result<Self::Response, Infallible>>;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
                let mock = Arc::clone(&self.0);
                Box::pin(async move { Ok(route(mock, req).await) })
            }
        }
    };
}

cri_service!(RuntimeSvc, "runtime.v1.RuntimeService");
cri_service!(ImageSvc, "runtime.v1.ImageService");

/// A running mock CRI server on `<dir>/cri.sock`.
struct MockServer {
    mock: Arc<Mock>,
    socket: PathBuf,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    _dir: TempDir,
}

impl MockServer {
    async fn start(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let socket = dir.path().join("cri.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let mock = Arc::new(Mock::default());
        let (tx, rx) = oneshot::channel::<()>();
        let (rt, img) = (RuntimeSvc(Arc::clone(&mock)), ImageSvc(Arc::clone(&mock)));
        let task = tokio::spawn(async move {
            let served = tonic::transport::Server::builder()
                .add_service(rt)
                .add_service(img)
                .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                    let _closed = rx.await.is_err();
                })
                .await;
            assert!(served.is_ok(), "mock CRI server failed: {served:?}");
        });
        Self {
            mock,
            socket,
            shutdown: Some(tx),
            task: Some(task),
            _dir: dir,
        }
    }

    fn handler(&self) -> String {
        format!("cri:{}", self.socket.display())
    }

    fn endpoint(&self) -> CriEndpoint {
        CriEndpoint::parse(&self.handler()).expect("endpoint")
    }

    async fn stop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _gone = tx.send(()).is_err();
        }
        if let Some(t) = self.task.take() {
            t.await.expect("server task");
        }
    }
}

fn fast_timeouts() -> CriTimeouts {
    CriTimeouts {
        connect: Duration::from_secs(2),
        request: Duration::from_millis(1500),
        pull: Duration::from_secs(5),
    }
}

fn runtime_config(log_root: &Path) -> CriRuntimeConfig {
    CriRuntimeConfig {
        log_root: log_root.to_path_buf(),
        cgroup_parent: "/kubepods".to_owned(),
        timeouts: fast_timeouts(),
    }
}

fn sandbox(uid: &str, handler: &str) -> SandboxConfig {
    SandboxConfig {
        pod_uid: uid.to_owned(),
        name: format!("pod-{uid}"),
        namespace: "default".to_owned(),
        hostname: format!("pod-{uid}"),
        host_network: false,
        share_pid: false,
        runtime_handler: handler.to_owned(),
    }
}

fn container(uid: &str, name: &str, log_root: &Path) -> ContainerConfig {
    let id = container_id(uid, name, 0);
    let log_path = log_root
        .join(format!("default_pod-{uid}_{uid}"))
        .join(name)
        .join("0.log");
    ContainerConfig {
        pod_uid: uid.to_owned(),
        pod_name: format!("pod-{uid}"),
        pod_namespace: "default".to_owned(),
        name: name.to_owned(),
        attempt: 0,
        id,
        image: ImageRef {
            image: "docker.io/library/busybox:1.36".to_owned(),
            image_id: "docker.io/library/busybox@sha256:abc".to_owned(),
            ..ImageRef::default()
        },
        argv: vec!["sh".to_owned(), "-c".to_owned(), "sleep 3600".to_owned()],
        env: vec![("A".to_owned(), "1".to_owned())],
        working_dir: "/work".to_owned(),
        mounts: vec![Mount {
            host_path: PathBuf::from("/var/lib/kubelet/pods/x/volumes/data"),
            root: None,
            sub_path: String::new(),
            container_path: "/data".to_owned(),
            read_only: true,
            atomic_writer: false,
        }],
        security: SecurityConfig {
            uid: 1000,
            gid: 2000,
            groups: vec![3000],
            readonly_rootfs: true,
            no_new_privs: true,
            privileged: false,
            capabilities: 1 << 10,
        },
        resources: ResourceLimits {
            memory_max: 64 << 20,
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            pids_max: 64,
        },
        log_path: log_path.to_string_lossy().into_owned(),
        tty: false,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn full_pod_lifecycle_over_a_unix_socket() {
    let mut srv = MockServer::start("life").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");

    // Version.
    let v = rt.client().version().await.expect("version");
    assert_eq!(
        (v.runtime_name.as_str(), v.runtime_api_version.as_str()),
        ("mock-cri", "v1")
    );

    // Sandbox: created once, idempotent, labelled and owned by its runtime.
    let uid = "uid-1";
    rt.create_sandbox(&sandbox(uid, "")).await.expect("sandbox");
    rt.create_sandbox(&sandbox(uid, ""))
        .await
        .expect("idempotent");
    assert_eq!(srv.mock.count("RunPodSandbox"), 1, "Ready sandbox reused");
    let run = srv
        .mock
        .st()
        .run_requests
        .first()
        .cloned()
        .expect("run request");
    let cfg = run.config.expect("config");
    let meta = cfg.metadata.expect("metadata");
    assert_eq!((meta.uid.as_str(), meta.attempt), (uid, 0));
    assert_eq!(cfg.labels.get(LABEL_POD_UID).map(String::as_str), Some(uid));
    assert_eq!(
        cfg.labels.get(LABEL_MANAGED).map(String::as_str),
        Some("true")
    );
    assert_eq!(
        Path::new(&cfg.log_directory),
        logs.path().join("default_pod-uid-1_uid-1")
    );
    assert_eq!(cfg.hostname, "pod-uid-1");
    let linux = cfg.linux.expect("linux");
    assert_eq!(linux.cgroup_parent, "/kubepods");
    let ns = linux
        .security_context
        .and_then(|s| s.namespace_options)
        .expect("namespaces");
    assert_eq!(ns.network, NamespaceMode::Pod as i32);
    assert_eq!(ns.pid, NamespaceMode::Container as i32);
    assert_eq!(run.runtime_handler, "", "remote default handler");

    let sbs = rt.list_sandboxes().await.expect("list sandboxes");
    assert_eq!(sbs.len(), 1);
    assert!(
        sbs.iter()
            .all(|s| s.ready && s.pod_uid == uid && s.name == "pod-uid-1")
    );
    let ips = rt
        .sandbox_ips(uid)
        .await
        .expect("ips")
        .expect("runtime-owned network");
    assert_eq!(ips.len(), 2);
    assert!(ips.first().is_some_and(|ip| ip.starts_with("10.244.0.")));
    assert_eq!(ips.get(1).map(String::as_str), Some("fd00::7"));

    // Container: the image is pulled through the CRI ImageService first.
    let c = container(uid, "app", logs.path());
    rt.create_container(&c).await.expect("create container");
    let calls = srv.mock.calls();
    let pos = |m: &str| calls.iter().position(|c| c == m);
    assert!(
        pos("ImageStatus") < pos("PullImage") && pos("PullImage") < pos("CreateContainer"),
        "{calls:?}"
    );
    let pull = srv.mock.st().pull_requests.first().cloned().expect("pull");
    assert!(pull.auth.is_none(), "anonymous pull");
    assert_eq!(
        pull.image.map(|i| i.image).as_deref(),
        Some("docker.io/library/busybox:1.36")
    );
    let create = srv
        .mock
        .st()
        .create_requests
        .first()
        .cloned()
        .expect("create");
    let cc = create.config.expect("container config");
    assert_eq!(cc.command, c.argv);
    assert!(cc.args.is_empty());
    assert_eq!(cc.working_dir, "/work");
    assert_eq!(cc.envs.len(), 1);
    assert_eq!(
        cc.log_path, "app/0.log",
        "relative to the sandbox log directory"
    );
    assert_eq!(cc.labels.get(LABEL_CONTAINER_ID), Some(&c.id));
    assert_eq!(
        cc.labels.get(LABEL_CONTAINER_NAME).map(String::as_str),
        Some("app")
    );
    let mount = cc.mounts.first().expect("mount");
    assert_eq!(
        (mount.container_path.as_str(), mount.readonly),
        ("/data", true)
    );
    let lc = cc.linux.expect("linux");
    let res = lc.resources.expect("resources");
    assert_eq!(
        (res.memory_limit_in_bytes, res.cpu_quota, res.cpu_period),
        (64 << 20, 50_000, 100_000)
    );
    let sec = lc.security_context.expect("security");
    assert_eq!(sec.run_as_user.map(|v| v.value), Some(1000));
    assert_eq!(sec.run_as_group.map(|v| v.value), Some(2000));
    assert_eq!(sec.supplemental_groups, [3000]);
    assert!(sec.readonly_rootfs && sec.no_new_privs && !sec.privileged);
    let caps = sec.capabilities.expect("caps");
    assert_eq!(caps.drop_capabilities, ["ALL"]);
    assert_eq!(caps.add_capabilities, ["CAP_NET_BIND_SERVICE"]);
    assert_eq!(
        create.sandbox_config.map(|s| s.log_directory),
        Some(cfg.log_directory.clone())
    );

    // Created → Running.
    let listed = rt.list_containers(Some(uid)).await.expect("list");
    assert_eq!(listed.len(), 1);
    assert!(
        listed
            .iter()
            .all(|i| i.state == ContainerRunState::Created && i.id == c.id)
    );
    rt.start_container(&c.id).await.expect("start");
    let running = rt.list_containers(None).await.expect("list all");
    let info = running.first().expect("container");
    assert!(info.is_running());
    assert_eq!(
        (info.name.as_str(), info.attempt, info.pod_uid.as_str()),
        ("app", 0, uid)
    );
    assert!(info.started_ns > 0);

    // ExecSync + streaming URLs.
    let r = rt
        .exec_sync(
            &c.id,
            &["echo".to_owned(), "hi".to_owned()],
            Duration::from_secs(5),
        )
        .await
        .expect("exec");
    assert_eq!((r.exit_code, r.timed_out), (0, false));
    assert_eq!(r.output, b"echo hierr");
    let r = rt
        .exec_sync(&c.id, &["fail".to_owned()], Duration::from_secs(5))
        .await
        .expect("exec fail");
    assert_eq!((r.exit_code, r.output.as_slice()), (3, b"boom".as_slice()));
    let cri_id = srv
        .mock
        .st()
        .containers
        .keys()
        .next()
        .cloned()
        .expect("cri id");
    let url = rt
        .exec_url(&c.id, &["sh".to_owned()], true, true, true, false)
        .await
        .expect("exec url");
    assert_eq!(
        url,
        format!("http://127.0.0.1:10010/exec/{cri_id}?tty=true")
    );
    let url = rt
        .attach_url(&c.id, false, false, true, true)
        .await
        .expect("attach url");
    assert!(url.ends_with(&format!("/attach/{cri_id}")), "{url}");
    let url = rt
        .port_forward_url(uid, &[8080])
        .await
        .expect("port-forward url");
    assert!(
        url.contains("/portforward/sb") && url.ends_with("[8080]"),
        "{url}"
    );

    // Stop → Exited(0) → remove (twice: NotFound is success).
    rt.stop_container(&c.id, Duration::from_millis(1500))
        .await
        .expect("stop");
    let exited = rt.list_containers(Some(uid)).await.expect("list");
    let e = exited.first().expect("exited");
    assert_eq!(e.state, ContainerRunState::Exited);
    assert!(e.succeeded());
    assert_eq!(
        e.exit.as_ref().map(|x| x.reason.as_str()),
        Some("Completed")
    );
    rt.remove_container(&c.id).await.expect("remove");
    rt.remove_container(&c.id)
        .await
        .expect("remove is idempotent");
    assert!(
        rt.list_containers(Some(uid))
            .await
            .expect("list")
            .is_empty()
    );

    // A second container is killed by the sandbox stop.
    let c2 = container(uid, "side", logs.path());
    rt.create_container(&c2).await.expect("create side");
    assert_eq!(
        srv.mock.count("PullImage"),
        1,
        "present image is not pulled again"
    );
    rt.start_container(&c2.id).await.expect("start side");
    rt.stop_sandbox(uid, Duration::from_secs(1))
        .await
        .expect("stop sandbox");
    let sbs = rt.list_sandboxes().await.expect("list");
    assert!(sbs.iter().all(|s| !s.ready), "sandbox stopped");
    assert!(
        rt.list_containers(Some(uid))
            .await
            .expect("list")
            .iter()
            .all(|i| i.state == ContainerRunState::Exited)
    );
    rt.remove_sandbox(uid).await.expect("remove sandbox");
    rt.remove_sandbox(uid)
        .await
        .expect("remove sandbox is idempotent");
    assert!(rt.list_sandboxes().await.expect("list").is_empty());
    assert!(
        srv.mock.st().containers.is_empty(),
        "containers removed with the sandbox"
    );

    // Re-creating after removal starts a new attempt; a stopped one counts.
    rt.create_sandbox(&sandbox(uid, ""))
        .await
        .expect("recreate");
    rt.stop_sandbox(uid, Duration::ZERO).await.expect("stop");
    rt.create_sandbox(&sandbox(uid, ""))
        .await
        .expect("next attempt");
    let attempts: Vec<u32> = srv
        .mock
        .st()
        .run_requests
        .iter()
        .filter_map(|r| r.config.as_ref()?.metadata.as_ref().map(|m| m.attempt))
        .collect();
    assert_eq!(attempts, [0, 0, 1]);
    assert!(rt.take_events().is_none(), "no CRI event stream");
    srv.stop().await;
}

#[tokio::test]
async fn foreign_sandboxes_are_never_touched() {
    let mut srv = MockServer::start("foreign").await;
    let logs = TempDir::new("logs");
    // Another CRI client's sandbox (no rustkube label) on the same runtime.
    let client = CriClient::connect(srv.endpoint(), fast_timeouts()).expect("client");
    let mut cfg = rustkube_cri_client::proto::PodSandboxConfig::default();
    cfg.labels
        .insert(LABEL_POD_UID.to_owned(), "uid-x".to_owned());
    client
        .run_pod_sandbox(cfg, "")
        .await
        .expect("foreign sandbox");

    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    assert!(rt.list_sandboxes().await.expect("list").is_empty());
    rt.remove_sandbox("uid-x").await.expect("no-op");
    rt.stop_sandbox("uid-x", Duration::ZERO)
        .await
        .expect("no-op");
    assert_eq!(srv.mock.st().sandboxes.len(), 1, "foreign sandbox kept");
    assert_eq!(srv.mock.count("RemovePodSandbox"), 0);
    srv.stop().await;
}

#[tokio::test]
async fn host_network_and_shared_pid_map_to_cri_namespaces() {
    let mut srv = MockServer::start("ns").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    let mut sb = sandbox("uid-h", "");
    sb.host_network = true;
    sb.share_pid = true;
    rt.create_sandbox(&sb).await.expect("sandbox");
    let run = srv.mock.st().run_requests.first().cloned().expect("run");
    let cfg = run.config.expect("config");
    assert_eq!(cfg.hostname, "", "hostNetwork keeps the node hostname");
    let ns = cfg
        .linux
        .and_then(|l| l.security_context)
        .and_then(|s| s.namespace_options)
        .expect("ns");
    assert_eq!(
        (ns.network, ns.pid),
        (NamespaceMode::Node as i32, NamespaceMode::Pod as i32)
    );
    // Containers inherit the sandbox namespaces (rebuilt from annotations).
    srv.mock.add_image("docker.io/library/busybox:1.36");
    let c = container("uid-h", "app", logs.path());
    rt.create_container(&c).await.expect("create");
    assert_eq!(
        srv.mock.count("PullImage"),
        0,
        "present image is not pulled"
    );
    let create = srv
        .mock
        .st()
        .create_requests
        .first()
        .cloned()
        .expect("create");
    let cns = create
        .config
        .and_then(|c| c.linux)
        .and_then(|l| l.security_context)
        .and_then(|s| s.namespace_options)
        .expect("container ns");
    assert_eq!((cns.network, cns.pid), (ns.network, ns.pid));
    let ips = rt.sandbox_ips("uid-h").await.expect("ips").expect("owned");
    assert_eq!(ips, ["fd00::7"], "no pod IP for hostNetwork, only extras");
    srv.stop().await;
}

#[tokio::test]
async fn cri_handlers_are_routed_and_unknown_handlers_fail_closed() {
    let mut a = MockServer::start("route-a").await;
    let mut b = MockServer::start("route-b").await;
    let logs = TempDir::new("logs");
    let default = Arc::new(FakeRuntime::default());
    let named = format!("k3s={}#runc", a.handler());
    let bare = b.handler();
    let router = cri_router(
        Arc::clone(&default),
        &["runc"],
        &[named.as_str(), bare.as_str()],
        &runtime_config(logs.path()),
    )
    .expect("router");
    assert_eq!(router.handlers(), ["", "runc", "k3s", bare.as_str()]);

    // Named handler → server A (remote handler forwarded).
    router
        .create_sandbox(&sandbox("p-a", "k3s"))
        .await
        .expect("k3s");
    assert_eq!(a.mock.count("RunPodSandbox"), 1);
    assert_eq!(
        a.mock
            .st()
            .run_requests
            .first()
            .map(|r| r.runtime_handler.clone())
            .as_deref(),
        Some("runc")
    );
    // Bare `cri:<socket>` handler → server B.
    router
        .create_sandbox(&sandbox("p-b", &bare))
        .await
        .expect("bare cri");
    assert_eq!(b.mock.count("RunPodSandbox"), 1);
    // Default and its alias → the in-process default runtime.
    router
        .create_sandbox(&sandbox("p-d", ""))
        .await
        .expect("default");
    router
        .create_sandbox(&sandbox("p-r", "runc"))
        .await
        .expect("alias");
    assert_eq!(default.sandbox_uids(), ["p-d", "p-r"]);
    assert_eq!(router.pod_backend("p-a"), Some(Backend::Alternate(0)));
    assert_eq!(router.pod_backend("p-b"), Some(Backend::Alternate(1)));

    // Unknown handlers — including an unconfigured `cri:` socket — fail
    // closed before any runtime is contacted.
    let other = format!(
        "cri:{}",
        a.socket.parent().expect("dir").join("other.sock").display()
    );
    for h in ["kata", other.as_str()] {
        let e = router
            .create_sandbox(&sandbox("p-x", h))
            .await
            .expect_err("unconfigured handler");
        assert_eq!(e.kind(), ErrorKind::Config, "{e}");
        assert!(e.detail().contains("is configured"), "{e}");
    }
    assert_eq!(
        a.mock.count("RunPodSandbox") + b.mock.count("RunPodSandbox"),
        2
    );
    assert!(default.sandbox_ready("p-x").is_none());

    // Container lifecycle through the router lands on server A.
    let c = container("p-a", "app", logs.path());
    router.create_container(&c).await.expect("create");
    router.start_container(&c.id).await.expect("start");
    let r = router
        .exec_sync(&c.id, &["true".to_owned()], Duration::from_secs(5))
        .await
        .expect("exec");
    assert_eq!(r.exit_code, 0);
    assert_eq!(a.mock.count("ExecSync"), 1);
    assert_eq!(b.mock.count("CreateContainer"), 0);
    let ips = router
        .sandbox_ips("p-a")
        .await
        .expect("ips")
        .expect("owned by CRI");
    assert!(!ips.is_empty());
    assert!(
        router.sandbox_ips("p-d").await.expect("ips").is_none(),
        "default runtime: kubelet CNI"
    );
    let all = router.list_sandboxes().await.expect("all");
    assert_eq!(all.len(), 4);

    // Kubelet restart: a fresh router rediscovers owners from the runtimes.
    let restarted = cri_router(
        Arc::clone(&default),
        &["runc"],
        &[named.as_str(), bare.as_str()],
        &runtime_config(logs.path()),
    )
    .expect("router");
    assert_eq!(restarted.pod_backend("p-a"), None);
    let listed = restarted.list_containers(Some("p-a")).await.expect("list");
    assert!(listed.iter().any(|i| i.id == c.id && i.is_running()));
    restarted
        .stop_container(&c.id, Duration::from_secs(1))
        .await
        .expect("stop");
    restarted.remove_sandbox("p-a").await.expect("remove");
    restarted.remove_sandbox("p-b").await.expect("remove");
    assert!(a.mock.st().sandboxes.is_empty());
    assert!(b.mock.st().sandboxes.is_empty());
    assert_eq!(default.sandbox_uids(), ["p-d", "p-r"], "default untouched");
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn deadlines_and_errors_propagate() {
    let mut srv = MockServer::start("err").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");

    // A wedged runtime: the local deadline fires (request timeout 1.5 s).
    srv.mock.delay("ListPodSandbox", Duration::from_secs(10));
    let t0 = Instant::now();
    let e = rt.list_sandboxes().await.expect_err("deadline");
    assert_eq!(e.kind(), ErrorKind::Timeout, "{e}");
    assert!(e.detail().contains("DeadlineExceeded"), "{e}");
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "bounded by the deadline"
    );

    // gRPC status codes map onto kubelet error kinds.
    srv.mock
        .fail("RunPodSandbox", Status::unavailable("runtime is down"));
    let e = rt
        .create_sandbox(&sandbox("u1", ""))
        .await
        .expect_err("unavailable");
    assert_eq!(e.kind(), ErrorKind::Runtime);
    assert!(
        e.detail()
            .contains("RunPodSandbox: rpc error: code = Unavailable desc = runtime is down"),
        "{e}"
    );
    srv.mock
        .fail("RunPodSandbox", Status::invalid_argument("bad config"));
    let e = rt
        .create_sandbox(&sandbox("u1", ""))
        .await
        .expect_err("invalid");
    assert_eq!(e.kind(), ErrorKind::Invalid);
    rt.create_sandbox(&sandbox("u1", ""))
        .await
        .expect("recovers");

    // Image pull failures surface; nothing is created.
    let mut c = container("u1", "app", logs.path());
    c.image.image = "private/app:1".to_owned();
    let e = rt.create_container(&c).await.expect_err("pull denied");
    assert!(e.detail().contains("Unauthenticated"), "{e}");
    assert_eq!(srv.mock.count("CreateContainer"), 0);

    // subPath mounts and stray log paths fail closed before the runtime.
    let mut c = container("u1", "app", logs.path());
    if let Some(m) = c.mounts.first_mut() {
        m.sub_path = "nested".to_owned();
    }
    let e = rt.create_container(&c).await.expect_err("subPath");
    assert_eq!(e.kind(), ErrorKind::Unsupported);
    let mut c = container("u1", "app", logs.path());
    c.log_path = "/elsewhere/0.log".to_owned();
    let e = rt.create_container(&c).await.expect_err("log path");
    assert_eq!(e.kind(), ErrorKind::Config);
    assert_eq!(srv.mock.count("CreateContainer"), 0);

    // No ready sandbox → NotFound.
    let e = rt
        .create_container(&container("nope", "app", logs.path()))
        .await
        .expect_err("no sandbox");
    assert_eq!(e.kind(), ErrorKind::NotFound);

    // ExecSync: a command outliving its timeout reports `timed_out`.
    let c = container("u1", "app", logs.path());
    rt.create_container(&c).await.expect("create");
    rt.start_container(&c.id).await.expect("start");
    let r = rt
        .exec_sync(&c.id, &["sleep".to_owned()], Duration::from_secs(1))
        .await
        .expect("exec timeout is a result");
    assert!(r.timed_out && r.exit_code == -1, "{r:?}");
    // Unknown container ids.
    let e = rt
        .exec_sync("k-unknown-0", &["true".to_owned()], Duration::from_secs(1))
        .await
        .expect_err("unknown");
    assert_eq!(e.kind(), ErrorKind::NotFound);
    rt.stop_container("k-unknown-0", Duration::ZERO)
        .await
        .expect("stop of an unknown container is a no-op");
    // A container the runtime lost meanwhile: NotFound is success.
    srv.mock.fail("StopContainer", Status::not_found("gone"));
    rt.stop_container(&c.id, Duration::ZERO)
        .await
        .expect("NotFound is success");
    srv.mock
        .fail("StartContainer", Status::internal("oci runtime error"));
    let c2 = container("u1", "c2", logs.path());
    rt.create_container(&c2).await.expect("create");
    let e = rt.start_container(&c2.id).await.expect_err("start fails");
    assert_eq!(e.kind(), ErrorKind::Runtime);
    assert!(e.detail().contains("oci runtime error"), "{e}");

    // Runtime gone: calls fail fast with Unavailable (socket removed, so the
    // dial is refused by re-verification).
    srv.stop().await;
    let _gone = std::fs::remove_file(&srv.socket).is_err();
    let fresh = CriPodRuntime::new(
        CriClient::connect(
            CriEndpoint::parse(&srv.handler()).expect("parse"),
            fast_timeouts(),
        )
        .unwrap_or_else(|_| rt.client().clone()),
        runtime_config(logs.path()),
    );
    let e = fresh.list_sandboxes().await.expect_err("runtime down");
    assert!(
        matches!(e.kind(), ErrorKind::Runtime | ErrorKind::Timeout),
        "{e}"
    );
}

#[tokio::test]
async fn socket_paths_are_strictly_validated() {
    let mut srv = MockServer::start("val").await;
    let dir = srv.socket.parent().expect("dir").to_path_buf();

    // Lexical rules.
    for bad in [
        "cri:relative.sock".to_owned(),
        format!("cri:{}/../cri.sock", dir.display()),
        format!("cri:{}/./cri.sock", dir.display()),
        format!("cri:{}//cri.sock", dir.display()),
        format!("cri:{}/cri.sock/", dir.display()),
        format!("unix://{}/cri.sock", dir.display()),
    ] {
        assert!(CriEndpoint::parse(&bad).is_err(), "{bad} must be rejected");
        assert!(HandlerSpec::parse(&bad).is_err(), "{bad} must be rejected");
    }

    // File-system rules: symlink, regular file, missing.
    let link = dir.join("link.sock");
    std::os::unix::fs::symlink(&srv.socket, &link).expect("symlink");
    let e = CriEndpoint::parse(&format!("cri:{}", link.display()))
        .expect("lexically fine")
        .verify()
        .expect_err("symlink");
    assert!(e.message().contains("symlink"), "{e}");
    let file = dir.join("file.sock");
    std::fs::write(&file, b"").expect("file");
    let e = CriEndpoint::parse(&format!("cri:{}", file.display()))
        .expect("lexically fine")
        .verify()
        .expect_err("regular file");
    assert!(e.message().contains("not a Unix domain socket"), "{e}");
    let missing = CriEndpoint::parse(&format!("cri:{}", dir.join("missing.sock").display()))
        .expect("lexically fine");
    assert!(missing.verify().is_err());
    // A symlinked parent directory is not canonical either.
    let link_dir = dir.join("dirlink");
    std::os::unix::fs::symlink(&dir, &link_dir).expect("dir symlink");
    let via = CriEndpoint::parse(&format!("cri:{}/cri.sock", link_dir.display())).expect("lexical");
    assert!(via.verify().is_err(), "symlinked directory component");

    // The real socket passes; the router refuses every invalid entry.
    srv.endpoint().verify().expect("real socket");
    let logs = TempDir::new("logs");
    let cfg = runtime_config(logs.path());
    let default = Arc::new(FakeRuntime::default());
    for entry in [
        format!("cri:{}", link.display()),
        format!("cri:{}", file.display()),
        format!("Bad_Name={}", srv.handler()),
        format!("k3s={}/x/../cri.sock", srv.handler()),
    ] {
        let e = cri_router(Arc::clone(&default), &[], &[entry.as_str()], &cfg)
            .map(|_| ())
            .expect_err("invalid entry");
        assert_eq!(e.kind(), ErrorKind::Config, "{entry}: {e}");
    }
    let dup = srv.handler();
    let e = cri_router(
        Arc::clone(&default),
        &[],
        &[dup.as_str(), dup.as_str()],
        &cfg,
    )
    .map(|_| ())
    .expect_err("duplicate");
    assert_eq!(e.kind(), ErrorKind::Invalid);

    // Swapping the socket for a symlink after start-up: the next dial is
    // refused by re-verification (the lazy channel has not connected yet).
    let client = CriClient::connect(srv.endpoint(), fast_timeouts()).expect("client");
    let moved = dir.join("moved.sock");
    std::fs::rename(&srv.socket, &moved).expect("move socket");
    std::os::unix::fs::symlink(&moved, &srv.socket).expect("swap in a symlink");
    let e = client.version().await.expect_err("re-verified on dial");
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert!(e.detail().contains("symlink"), "{e}");
    srv.stop().await;
}
