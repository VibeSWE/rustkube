//! `--features cri` release-path gate (Astra R6 P1, rule 4): a real
//! [`SingleNodeServer`] in [`RuntimeMode::Cri`] (the shipped
//! `--cri-endpoint` wiring: `CriPodRuntime` with the production `/proc` probe,
//! `rustkube-oci` images, host volumes) against a mock CRI v1 runtime on a
//! real Unix socket. A Pod with a `hostPath` volume (never a kubelet-private
//! path, so always staged) is scheduled; the server must refuse it before
//! any `CreateContainer` reaches the runtime.
//!
//! The runtime's identity is real: its listening socket is `listen()`ed by
//! a helper child process (this test binary, [`cri_peer_helper`]), so the
//! kubelet's `SO_PEERCRED` peer is that child. With `CAP_SYS_ADMIN` +
//! `CAP_SYS_CHROOT` the child `chroot`s into a peer root whose first
//! pathname component is an absolute symlink back to the host
//! (`/<top> -> /<top>`): the R6 lookup through `/proc/<pid>/root` followed
//! it to the kubelet's staged inode and let `CreateContainer` proceed; the
//! `openat2(RESOLVE_IN_ROOT)` lookup resolves it inside the peer's root and
//! the staged-entry verdict refuses the mount. Without those capabilities
//! the bind staging itself is refused (still before `CreateContainer`);
//! `RK_CRI_GATE_REQUIRE_PRIVILEGED=1` makes that a failure (gate runs).

// The mock `tonic` server's futures are test-only.
#![allow(clippy::large_futures)]

use core::convert::Infallible;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rk_api_core::{
    Container as PodContainer, HostPathVolumeSource, Pod, PodSpec, Volume, VolumeMount,
    VolumeSource,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::{
    CreateOptions, GetOptions, Identity, NamespaceScope, RequestContext, RkClient as _,
};
use rk_client_remote::RemoteClient;
use rk_kubelet::api::{PodObj, Typed};
use rustkube_cri_client::proto::{
    Container, ContainerFilter, ContainerState, ContainerStatus, ContainerStatusRequest,
    ContainerStatusResponse, CreateContainerRequest, CreateContainerResponse, Image,
    ImageStatusRequest, ImageStatusResponse, ListContainersRequest, ListContainersResponse,
    ListImagesRequest, ListImagesResponse, ListPodSandboxRequest, ListPodSandboxResponse,
    PodSandbox, PodSandboxNetworkStatus, PodSandboxState, PodSandboxStatus,
    PodSandboxStatusRequest, PodSandboxStatusResponse, PullImageRequest, PullImageResponse,
    RemoveContainerRequest, RemoveContainerResponse, RemovePodSandboxRequest,
    RemovePodSandboxResponse, RunPodSandboxRequest, RunPodSandboxResponse, RuntimeCondition,
    RuntimeHandler, RuntimeStatus, StartContainerRequest, StartContainerResponse, StatusRequest,
    StatusResponse, StopContainerRequest, StopContainerResponse, StopPodSandboxRequest,
    StopPodSandboxResponse, VersionRequest, VersionResponse, image_service, runtime_service,
};
use rustkube_server_single::{RuntimeMode, ServerConfig, SingleNodeServer, StorageMode};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::Status;
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::server::{Grpc, NamedService, UnaryService};

/// Environment of the [`cri_peer_helper`] child: the root it `chroot`s
/// into (empty: none).
const PEER_ENV: &str = "RK_CRI_GATE_PEER_ROOT";
/// First stdout line of a listening [`cri_peer_helper`].
const PEER_READY: &str = "RK-CRI-PEER-READY";

// ============================================================================
// Helpers
// ============================================================================

fn sha256_ref(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let d = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = String::from("sha256:");
    for b in d.as_ref() {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0xf)]));
    }
    out
}

/// `true` if this process holds effective capability `bit`.
fn has_cap(bit: u32) -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:"))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        })
        .is_some_and(|caps| caps & (1 << bit) != 0)
}

const CAP_SYS_CHROOT: u32 = 18;
const CAP_SYS_ADMIN: u32 = 21;

fn private_dir(path: &Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
}

// ============================================================================
// Mock OCI registry (plain HTTP, one single-layer image)
// ============================================================================

struct Registry {
    /// `host:port` (an `--insecure-registry` entry).
    host: String,
    task: JoinHandle<()>,
}

/// Serves `<host>/cri-gate/app:1`: an empty uncompressed layer for this
/// host's architecture.
async fn start_registry() -> Registry {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let layer = vec![0_u8; 1024]; // an empty tar (two zero blocks)
    let layer_digest = sha256_ref(&layer);
    let config = format!(
        r#"{{"architecture":"{arch}","os":"linux","config":{{"Cmd":["/bin/app"]}},"rootfs":{{"type":"layers","diff_ids":["{layer_digest}"]}}}}"#
    )
    .into_bytes();
    let config_digest = sha256_ref(&config);
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer_digest}","size":{}}}]}}"#,
        config.len(),
        layer.len()
    )
    .into_bytes();
    let manifest_digest = sha256_ref(&manifest);
    let mut files: HashMap<String, (&'static str, Vec<u8>)> = HashMap::new();
    for reference in ["1", manifest_digest.as_str()] {
        files.insert(
            format!("/v2/cri-gate/app/manifests/{reference}"),
            (
                "application/vnd.oci.image.manifest.v1+json",
                manifest.clone(),
            ),
        );
    }
    for (digest, body) in [(layer_digest, layer), (config_digest, config)] {
        files.insert(
            format!("/v2/cri-gate/app/blobs/{digest}"),
            ("application/octet-stream", body),
        );
    }
    let files = Arc::new(files);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let files = Arc::clone(&files);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: http::Request<Incoming>| {
                    let files = Arc::clone(&files);
                    async move {
                        let resp = match files.get(req.uri().path()) {
                            Some((ct, body)) => http::Response::builder()
                                .status(200)
                                .header(http::header::CONTENT_TYPE, *ct)
                                .header("docker-content-digest", sha256_ref(body))
                                .body(Full::new(Bytes::from(body.clone()))),
                            None if req.uri().path() == "/v2/" => http::Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(b"{}"))),
                            None => http::Response::builder()
                                .status(404)
                                .body(Full::new(Bytes::from_static(b"not found"))),
                        };
                        Ok::<_, Infallible>(resp.unwrap())
                    }
                });
                let _closed = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await
                    .is_err();
            });
        }
    });
    Registry {
        host: addr.to_string(),
        task,
    }
}

// ============================================================================
// Mock CRI v1 runtime
// ============================================================================

#[derive(Default)]
struct MockState {
    seq: u64,
    sandboxes: BTreeMap<String, PodSandbox>,
    containers: BTreeMap<String, (Container, ContainerStatus)>,
    images: Vec<Image>,
    calls: Vec<String>,
}

#[derive(Default)]
struct Mock {
    st: Mutex<MockState>,
}

fn not_found(what: &str, id: &str) -> Status {
    Status::not_found(format!("{what} {id:?} not found"))
}

fn selected(labels: &BTreeMap<String, String>, sel: &BTreeMap<String, String>) -> bool {
    sel.iter().all(|(k, v)| labels.get(k) == Some(v))
}

fn names(img: &Image, r: &str) -> bool {
    img.id == r || img.repo_tags.iter().any(|t| t == r) || img.repo_digests.iter().any(|d| d == r)
}

#[allow(
    clippy::result_large_err,
    clippy::needless_pass_by_value,
    clippy::unnecessary_wraps
)]
impl Mock {
    fn st(&self) -> MutexGuard<'_, MockState> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count(&self, method: &str) -> usize {
        self.st().calls.iter().filter(|c| *c == method).count()
    }

    fn calls(&self) -> Vec<String> {
        self.st().calls.clone()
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

    fn status(&self, _r: StatusRequest) -> Result<StatusResponse, Status> {
        let ready = |t: &str| RuntimeCondition {
            r#type: t.to_owned(),
            status: true,
            ..RuntimeCondition::default()
        };
        Ok(StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![ready("RuntimeReady"), ready("NetworkReady")],
            }),
            runtime_handlers: vec![RuntimeHandler {
                name: String::new(),
                ..RuntimeHandler::default()
            }],
            ..StatusResponse::default()
        })
    }

    fn run_pod_sandbox(&self, r: RunPodSandboxRequest) -> Result<RunPodSandboxResponse, Status> {
        let cfg = r
            .config
            .ok_or_else(|| Status::invalid_argument("config is required"))?;
        let mut st = self.st();
        let id = Self::next_id(&mut st, "sb");
        st.sandboxes.insert(
            id.clone(),
            PodSandbox {
                id: id.clone(),
                metadata: cfg.metadata,
                state: PodSandboxState::SandboxReady as i32,
                created_at: 1,
                labels: cfg.labels,
                annotations: cfg.annotations,
                runtime_handler: r.runtime_handler,
            },
        );
        Ok(RunPodSandboxResponse { pod_sandbox_id: id })
    }

    fn stop_pod_sandbox(&self, r: StopPodSandboxRequest) -> Result<StopPodSandboxResponse, Status> {
        let mut st = self.st();
        let sb = st
            .sandboxes
            .get_mut(&r.pod_sandbox_id)
            .ok_or_else(|| not_found("sandbox", &r.pod_sandbox_id))?;
        sb.state = PodSandboxState::SandboxNotready as i32;
        Ok(StopPodSandboxResponse {})
    }

    fn remove_pod_sandbox(
        &self,
        r: RemovePodSandboxRequest,
    ) -> Result<RemovePodSandboxResponse, Status> {
        let mut st = self.st();
        st.sandboxes.remove(&r.pod_sandbox_id);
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
        Ok(PodSandboxStatusResponse {
            status: Some(PodSandboxStatus {
                id: sb.id.clone(),
                metadata: sb.metadata.clone(),
                state: sb.state,
                created_at: sb.created_at,
                network: Some(PodSandboxNetworkStatus {
                    ip: "10.244.0.7".to_owned(),
                    additional_ips: Vec::new(),
                }),
                labels: sb.labels.clone(),
                annotations: sb.annotations.clone(),
                runtime_handler: sb.runtime_handler.clone(),
                ..PodSandboxStatus::default()
            }),
            ..PodSandboxStatusResponse::default()
        })
    }

    fn list_pod_sandbox(&self, r: ListPodSandboxRequest) -> Result<ListPodSandboxResponse, Status> {
        let f = r.filter.unwrap_or_default();
        let items = self
            .st()
            .sandboxes
            .values()
            .filter(|s| f.id.is_empty() || s.id == f.id)
            .filter(|s| f.state.is_none_or(|v| v.state == s.state))
            .filter(|s| selected(&s.labels, &f.label_selector))
            .cloned()
            .collect();
        Ok(ListPodSandboxResponse { items })
    }

    /// Records the request; the gate under test must never get here.
    fn create_container(
        &self,
        r: CreateContainerRequest,
    ) -> Result<CreateContainerResponse, Status> {
        let cfg = r
            .config
            .ok_or_else(|| Status::invalid_argument("config is required"))?;
        let mut st = self.st();
        let id = Self::next_id(&mut st, "ctr");
        let c = Container {
            id: id.clone(),
            pod_sandbox_id: r.pod_sandbox_id,
            metadata: cfg.metadata.clone(),
            image: cfg.image.clone(),
            state: ContainerState::ContainerCreated as i32,
            labels: cfg.labels.clone(),
            annotations: cfg.annotations.clone(),
            ..Container::default()
        };
        let s = ContainerStatus {
            id: id.clone(),
            metadata: cfg.metadata,
            state: c.state,
            image: cfg.image,
            labels: cfg.labels,
            mounts: cfg.mounts,
            log_path: cfg.log_path,
            ..ContainerStatus::default()
        };
        st.containers.insert(id.clone(), (c, s));
        Ok(CreateContainerResponse { container_id: id })
    }

    fn start_container(&self, r: StartContainerRequest) -> Result<StartContainerResponse, Status> {
        let mut st = self.st();
        let (c, s) = st
            .containers
            .get_mut(&r.container_id)
            .ok_or_else(|| not_found("container", &r.container_id))?;
        c.state = ContainerState::ContainerRunning as i32;
        s.state = c.state;
        Ok(StartContainerResponse {})
    }

    fn stop_container(&self, r: StopContainerRequest) -> Result<StopContainerResponse, Status> {
        let mut st = self.st();
        if let Some((c, s)) = st.containers.get_mut(&r.container_id) {
            c.state = ContainerState::ContainerExited as i32;
            s.state = c.state;
        }
        Ok(StopContainerResponse {})
    }

    fn remove_container(
        &self,
        r: RemoveContainerRequest,
    ) -> Result<RemoveContainerResponse, Status> {
        self.st().containers.remove(&r.container_id);
        Ok(RemoveContainerResponse {})
    }

    fn list_containers(&self, r: ListContainersRequest) -> Result<ListContainersResponse, Status> {
        let f: ContainerFilter = r.filter.unwrap_or_default();
        let containers = self
            .st()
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
            ..ContainerStatusResponse::default()
        })
    }

    fn image_status(&self, r: ImageStatusRequest) -> Result<ImageStatusResponse, Status> {
        let name = r.image.unwrap_or_default().image;
        let image = self.st().images.iter().find(|i| names(i, &name)).cloned();
        Ok(ImageStatusResponse {
            image,
            ..ImageStatusResponse::default()
        })
    }

    fn list_images(&self, _r: ListImagesRequest) -> Result<ListImagesResponse, Status> {
        Ok(ListImagesResponse {
            images: self.st().images.clone(),
        })
    }

    /// Stores the pinned reference it is asked for (`repo@sha256:…`).
    fn pull_image(&self, r: PullImageRequest) -> Result<PullImageResponse, Status> {
        let name = r.image.unwrap_or_default().image;
        let img = Image {
            id: sha256_ref(name.as_bytes()),
            repo_digests: if name.contains('@') {
                vec![name.clone()]
            } else {
                Vec::new()
            },
            repo_tags: if name.contains('@') {
                Vec::new()
            } else {
                vec![name.clone()]
            },
            size: 1,
            ..Image::default()
        };
        let image_ref = img.id.clone();
        let mut st = self.st();
        if !st.images.iter().any(|i| i.id == img.id) {
            st.images.push(img);
        }
        Ok(PullImageResponse { image_ref })
    }
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

#[allow(clippy::result_large_err)]
type MockFn<Req, Resp> = fn(&Mock, Req) -> Result<Resp, Status>;

struct Handler<Req, Resp> {
    mock: Arc<Mock>,
    method: String,
    f: MockFn<Req, Resp>,
}

impl<Req: Send + 'static, Resp: Send + 'static> UnaryService<Req> for Handler<Req, Resp> {
    type Response = Resp;
    type Future = BoxFuture<Result<tonic::Response<Resp>, Status>>;

    fn call(&mut self, request: tonic::Request<Req>) -> Self::Future {
        let mock = Arc::clone(&self.mock);
        let method = self.method.clone();
        let f = self.f;
        Box::pin(async move {
            mock.st().calls.push(method);
            f(&mock, request.into_inner()).map(tonic::Response::new)
        })
    }
}

async fn unary<Req, Resp>(
    mock: Arc<Mock>,
    path: &str,
    f: MockFn<Req, Resp>,
    req: http::Request<BoxBody>,
) -> http::Response<BoxBody>
where
    Req: prost::Message + Default + Send + 'static,
    Resp: prost::Message + Send + 'static,
{
    let mut grpc = Grpc::new(ProstCodec::<Resp, Req>::default());
    let method = path.rsplit('/').next().unwrap_or(path).to_owned();
    grpc.unary(Handler { mock, method, f }, req).await
}

async fn route(mock: Arc<Mock>, req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let path = req.uri().path().to_owned();
    let p = path.as_str();
    match p {
        runtime_service::VERSION => unary(mock, p, Mock::version, req).await,
        runtime_service::STATUS => unary(mock, p, Mock::status, req).await,
        runtime_service::RUN_POD_SANDBOX => unary(mock, p, Mock::run_pod_sandbox, req).await,
        runtime_service::STOP_POD_SANDBOX => unary(mock, p, Mock::stop_pod_sandbox, req).await,
        runtime_service::REMOVE_POD_SANDBOX => unary(mock, p, Mock::remove_pod_sandbox, req).await,
        runtime_service::POD_SANDBOX_STATUS => unary(mock, p, Mock::pod_sandbox_status, req).await,
        runtime_service::LIST_POD_SANDBOX => unary(mock, p, Mock::list_pod_sandbox, req).await,
        runtime_service::CREATE_CONTAINER => unary(mock, p, Mock::create_container, req).await,
        runtime_service::START_CONTAINER => unary(mock, p, Mock::start_container, req).await,
        runtime_service::STOP_CONTAINER => unary(mock, p, Mock::stop_container, req).await,
        runtime_service::REMOVE_CONTAINER => unary(mock, p, Mock::remove_container, req).await,
        runtime_service::LIST_CONTAINERS => unary(mock, p, Mock::list_containers, req).await,
        runtime_service::CONTAINER_STATUS => unary(mock, p, Mock::container_status, req).await,
        image_service::IMAGE_STATUS => unary(mock, p, Mock::image_status, req).await,
        image_service::PULL_IMAGE => unary(mock, p, Mock::pull_image, req).await,
        image_service::LIST_IMAGES => unary(mock, p, Mock::list_images, req).await,
        _ => {
            mock.st().calls.push(path.clone());
            Status::unimplemented(format!("unknown method {path}")).into_http()
        }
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

// ============================================================================
// The CRI runtime's process: a helper child that `listen()`s (and chroots)
// ============================================================================

/// Kills the helper child when the test ends (also on a panic).
struct PeerChild(Child);

impl Drop for PeerChild {
    fn drop(&mut self) {
        let _gone = self.0.kill().is_err();
        let _reaped = self.0.wait().is_err();
    }
}

/// Not a test of its own: re-executed by
/// [`cri_staging_gate_refuses_before_create_container_through_the_server`]
/// with [`PEER_ENV`] set and an unlistened Unix socket as stdin. It
/// `listen()`s on it (so `SO_PEERCRED` of every connection names this
/// process), optionally `chroot`s into the given root, reports readiness
/// and stays alive while its parent does.
#[test]
#[allow(clippy::print_stdout)]
fn cri_peer_helper() {
    let Ok(root) = std::env::var(PEER_ENV) else {
        return;
    };
    let stdin = std::io::stdin();
    rustix::net::listen(&stdin, 64).expect("listen on the inherited socket");
    let chrooted = !root.is_empty();
    if chrooted {
        rustix::process::chroot(root.as_str()).expect("chroot into the peer root");
        rustix::process::chdir("/").expect("chdir /");
    }
    println!("{PEER_READY} chroot={}", u8::from(chrooted));
    std::io::stdout().flush().expect("flush");
    let parent = rustix::process::getppid();
    while rustix::process::getppid() == parent {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A mock CRI runtime on `socket` whose listening socket belongs to a
/// [`cri_peer_helper`] child (chrooted into `peer_root` when given).
struct PeerRuntime {
    mock: Arc<Mock>,
    child: PeerChild,
    chrooted: bool,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl PeerRuntime {
    async fn start(socket: &Path, peer_root: Option<&Path>) -> Self {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let sock: OwnedFd = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&sock, &SocketAddrUnix::new(socket).unwrap()).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["cri_gate::cri_peer_helper", "--exact", "--nocapture"])
            .env(
                PEER_ENV,
                peer_root.map_or_else(String::new, |p| p.display().to_string()),
            )
            .stdin(Stdio::from(sock.try_clone().unwrap()))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let child = PeerChild(child);
        let ready = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .find(|l| l.starts_with(PEER_READY))
            .expect("the CRI peer helper never became ready");
        let chrooted = ready.ends_with("chroot=1");

        let listener = std::os::unix::net::UnixListener::from(sock);
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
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
            child,
            chrooted,
            shutdown: Some(tx),
            task: Some(task),
        }
    }

    fn pid(&self) -> u32 {
        self.child.0.id()
    }

    async fn stop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _gone = tx.send(()).is_err();
        }
        if let Some(t) = self.task.take() {
            t.await.unwrap();
        }
    }
}

// ============================================================================
// The gate
// ============================================================================

fn hostpath_pod(image: &str, host_dir: &Path) -> PodObj {
    Typed(Pod {
        type_meta: Pod::type_meta(),
        metadata: ObjectMeta {
            name: "cri-staged".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            automount_service_account_token: Some(false),
            containers: Some(vec![PodContainer {
                name: "app".to_owned(),
                image: image.to_owned(),
                image_pull_policy: "IfNotPresent".to_owned(),
                volume_mounts: vec![VolumeMount {
                    name: "data".to_owned(),
                    mount_path: "/data".to_owned(),
                    ..VolumeMount::default()
                }],
                ..PodContainer::default()
            }]),
            volumes: vec![Volume {
                name: "data".to_owned(),
                volume_source: VolumeSource {
                    host_path: Some(Box::new(HostPathVolumeSource {
                        path: host_dir.display().to_string(),
                        type_: Some("Directory".to_owned()),
                    })),
                    ..VolumeSource::default()
                },
            }],
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}

/// `(reason, message)` of the Pod's first waiting container.
async fn waiting_state(remote: &RemoteClient, ctx: &RequestContext) -> Option<(String, String)> {
    let pod = remote
        .get_typed::<PodObj>(
            ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "cri-staged",
            &GetOptions::default(),
        )
        .await
        .ok()?;
    let w = pod
        .0
        .status
        .container_statuses
        .first()?
        .state
        .waiting
        .as_ref()?;
    Some((w.reason.clone(), w.message.clone()))
}

/// Astra R6 P1 (rule 4): the shipped server, built `--features cri` and
/// configured like `--cri-endpoint`, refuses a staged volume the CRI
/// runtime's own view does not prove **before** `CreateContainer`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cri_staging_gate_refuses_before_create_container_through_the_server() {
    let dir = tempfile::TempDir::new().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let socket = base.join("cri.sock");
    let staging_root = base.join("kubelet-private").join("cri-staging");
    private_dir(&staging_root);
    let host_data = base.join("host-data");
    private_dir(&host_data);

    // The runtime's root: `/<top>` is an absolute symlink to `/<top>`, so a
    // walk restarting at the kubelet's root reaches the staged host inode.
    let privileged = has_cap(CAP_SYS_ADMIN) && has_cap(CAP_SYS_CHROOT);
    let peer_root = base.join("peer-root");
    private_dir(&peer_root);
    let top = staging_root.components().nth(1).unwrap();
    std::os::unix::fs::symlink(Path::new("/").join(top), peer_root.join(top)).unwrap();
    let mut runtime = PeerRuntime::start(&socket, privileged.then_some(peer_root.as_path())).await;
    assert_eq!(runtime.chrooted, privileged);

    if runtime.chrooted {
        // The escape is real: the unconfined R6 lookup through
        // `/proc/<pid>/root` lands on the kubelet's staging root, the
        // confined `openat2(RESOLVE_IN_ROOT)` lookup does not.
        let proc_root = PathBuf::from(format!("/proc/{}/root", runtime.pid()));
        let host = std::fs::symlink_metadata(&staging_root).unwrap();
        let unconfined =
            std::fs::symlink_metadata(proc_root.join(staging_root.strip_prefix("/").unwrap()))
                .unwrap();
        assert_eq!(
            (unconfined.dev(), unconfined.ino()),
            (host.dev(), host.ino())
        );
        assert!(
            rustkube_cri_client::visibility::stat_in_root_dir(&proc_root, &staging_root).is_err()
        );
    }

    let registry = start_registry().await;
    let mut cfg = ServerConfig::for_tests(base.join("data"));
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "cri-node".to_owned();
    cfg.local_csi = false;
    cfg.insecure_registries = vec![registry.host.clone()];
    cfg.runtime = RuntimeMode::Cri {
        socket: socket.clone(),
        staging_root: staging_root.clone(),
    };
    let handle = Box::pin(SingleNodeServer::start(cfg)).await.unwrap();
    assert!(handle.fake_kubelet().is_none(), "the CRI kubelet is real");
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let image = format!("{}/cri-gate/app:1", registry.host);
    Box::pin(remote.create_typed(
        &ctx,
        &hostpath_pod(&image, &host_data),
        &CreateOptions::default(),
    ))
    .await
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(60);
    let (reason, message) = loop {
        let w = Box::pin(waiting_state(&remote, &ctx)).await;
        if let Some((reason, message)) = w.as_ref() {
            if reason == "CreateContainerError" {
                break (reason.clone(), message.clone());
            }
        }
        assert!(
            Instant::now() < deadline,
            "no CreateContainerError: waiting={w:?} CRI calls={:?}",
            runtime.mock.calls()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(reason, "CreateContainerError");

    // The CRI path ran up to the gate (sandbox, image pinned in the
    // runtime), and nothing was ever created.
    let mock = Arc::clone(&runtime.mock);
    assert!(mock.count("RunPodSandbox") >= 1, "{:?}", mock.calls());
    assert!(mock.count("PullImage") >= 1, "{:?}", mock.calls());
    assert_eq!(
        mock.count("CreateContainer"),
        0,
        "refused before CreateContainer: {:?}",
        mock.calls()
    );
    if runtime.chrooted {
        // The staged-entry verdict of the runtime's own view (pid named).
        assert!(message.contains("would not be visible"), "{message}");
        assert!(
            message.contains(&format!(
                "CRI runtime (pid {}) is not proven to resolve",
                runtime.pid()
            )),
            "{message}"
        );
    } else {
        assert!(
            std::env::var("RK_CRI_GATE_REQUIRE_PRIVILEGED").as_deref() != Ok("1"),
            "RK_CRI_GATE_REQUIRE_PRIVILEGED=1: the staged-entry verdict needs CAP_SYS_ADMIN + CAP_SYS_CHROOT: {message}"
        );
        // Unprivileged, the bind staging itself fails closed first.
        assert!(message.contains("cannot stage"), "{message}");
    }

    Box::pin(handle.shutdown()).await.unwrap();
    runtime.stop().await;
    assert_eq!(mock.count("CreateContainer"), 0, "{:?}", mock.calls());
    registry.task.abort();
    // Every refused attempt detached its staged mount.
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let staged = staging_root.display().to_string();
    assert!(
        !mountinfo.lines().any(|l| l.contains(&staged)),
        "a staged mount leaked:\n{mountinfo}"
    );
}
