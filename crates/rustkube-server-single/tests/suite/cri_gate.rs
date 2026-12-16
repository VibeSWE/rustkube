//! `--features cri` release-path gate (Astra R6 P1, rule 4): a real
//! [`SingleNodeServer`] in [`RuntimeMode::Cri`] (the shipped
//! `--cri-endpoint` wiring: `CriPodRuntime` with the production `/proc` probe,
//! `rustkube-oci` images, host volumes) against a mock CRI v1 runtime on a
//! real Unix socket. A Pod with a `hostPath` volume (never a kubelet-private
//! path, so always staged) is scheduled; unless the runtime's own view
//! proves the staged mount, the server must refuse it before any
//! `CreateContainer` reaches the runtime.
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
//! the outcome differs and is asserted as such ([`CapMode`], Astra R7 P1):
//! with `CAP_SYS_ADMIN` alone the volume is staged but the un-chrooted peer
//! legitimately resolves it in the server's root, so `CreateContainer` is
//! issued and the Pod runs (then is torn down without a leaked mount);
//! without a working bind mount (no `CAP_SYS_ADMIN`, or an LSM / seccomp
//! policy denying `mount(2)` despite it, as Docker's default `AppArmor`
//! profile does: a real bind-mount probe decides, Astra R8 P1) the bind
//! staging itself is refused (still before `CreateContainer`).
//! `RK_CRI_GATE_REQUIRE_PRIVILEGED=1` makes both a failure (the
//! chroot-refusal gate must run).

// The mock `tonic` server's futures are test-only.
#![allow(clippy::large_futures)]

use core::convert::Infallible;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt as _;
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
    Container as PodContainer, ContainerState as PodContainerState, HostPathVolumeSource, Pod,
    PodSpec, Volume, VolumeMount, VolumeSource,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::{
    CreateOptions, DeleteOptions, GetOptions, Identity, NamespaceScope, RequestContext,
    RkClient as _,
};
use rk_client_remote::RemoteClient;
use rk_kubelet::api::{PodObj, Typed};
use rustkube_cri_client::proto::{
    Container, ContainerFilter, ContainerState, ContainerStatus, ContainerStatusRequest,
    ContainerStatusResponse, CreateContainerRequest, CreateContainerResponse, Image,
    ImageStatusRequest, ImageStatusResponse, ListContainersRequest, ListContainersResponse,
    ListImagesRequest, ListImagesResponse, ListPodSandboxRequest, ListPodSandboxResponse, Mount,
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
    /// Namespace options each `RunPodSandbox` requested, echoed back in
    /// `PodSandboxStatus.linux` like a real runtime does.
    sandbox_ns: BTreeMap<String, rustkube_cri_client::proto::NamespaceOption>,
    containers: BTreeMap<String, (Container, ContainerStatus)>,
    images: Vec<Image>,
    /// Every mount any `CreateContainer` request handed over.
    created_mounts: Vec<Mount>,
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

    fn created_mounts(&self) -> Vec<Mount> {
        self.st().created_mounts.clone()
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
        if let Some(ns) = cfg
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .and_then(|s| s.namespace_options.clone())
        {
            st.sandbox_ns.insert(id.clone(), ns);
        }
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
        st.sandbox_ns.remove(&r.pod_sandbox_id);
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
                linux: Some(rustkube_cri_client::proto::LinuxPodSandboxStatus {
                    namespaces: Some(rustkube_cri_client::proto::Namespace {
                        options: st.sandbox_ns.get(&sb.id).cloned(),
                    }),
                }),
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

    /// Records the request: the gate under test must refuse before it
    /// unless the runtime's own view proves the staged mount.
    fn create_container(
        &self,
        r: CreateContainerRequest,
    ) -> Result<CreateContainerResponse, Status> {
        let cfg = r
            .config
            .ok_or_else(|| Status::invalid_argument("config is required"))?;
        let mut st = self.st();
        let id = Self::next_id(&mut st, "ctr");
        st.created_mounts.extend(cfg.mounts.iter().cloned());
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

/// The Pod's first container state (`None`: no status yet).
async fn first_state(remote: &RemoteClient, ctx: &RequestContext) -> Option<PodContainerState> {
    let pod = remote
        .get_typed::<PodObj>(
            ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "cri-staged",
            &GetOptions::default(),
        )
        .await
        .ok()?;
    Some(pod.0.status.container_statuses.first()?.state.clone())
}

/// `true` when `RK_CRI_GATE_REQUIRE_PRIVILEGED=1` (the gate must run).
fn require_privileged() -> bool {
    std::env::var("RK_CRI_GATE_REQUIRE_PRIVILEGED").as_deref() == Ok("1")
}

/// The real host-capability outcomes of the gate's peer / staging setup
/// (Astra R7 P1, rule 5): each has its own correct server verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CapMode {
    /// `CAP_SYS_ADMIN` + `CAP_SYS_CHROOT`: the volume is staged and the peer
    /// is chrooted into the escape-symlink root, so the staged-entry
    /// verdict refuses it before `CreateContainer`.
    Chroot,
    /// `CAP_SYS_ADMIN` without `CAP_SYS_CHROOT`: the volume is staged, but
    /// the peer stays in the server's root and legitimately resolves the
    /// staged inode, so `CreateContainer` is correctly issued.
    StageOnly,
    /// No working bind mount (no `CAP_SYS_ADMIN`, or an LSM / seccomp
    /// policy denies `mount(2)` despite it): the bind staging itself is
    /// refused before `CreateContainer`.
    NoStage,
}

impl CapMode {
    /// Staging needs both the capability and a bind mount the kernel / LSM
    /// actually permits (Astra R8 P1: Docker's default `AppArmor` profile
    /// denies `mount` even with `CAP_SYS_ADMIN`).
    const fn classify(sys_admin: bool, sys_chroot: bool, mount_probe_ok: bool) -> Self {
        match (sys_admin && mount_probe_ok, sys_chroot) {
            (true, true) => Self::Chroot,
            (true, false) => Self::StageOnly,
            (false, _) => Self::NoStage,
        }
    }

    /// The host's mode, with a one-line account of why. `probe_dir` (inside
    /// the gate's temporary directory) hosts a self-contained bind-mount
    /// probe and is removed again.
    fn detect(probe_dir: &Path) -> (Self, String) {
        let (sys_admin, sys_chroot) = (has_cap(CAP_SYS_ADMIN), has_cap(CAP_SYS_CHROOT));
        let probe = bind_mount_probe(probe_dir);
        let mode = Self::classify(sys_admin, sys_chroot, probe.is_ok());
        let why = match probe {
            Err(e) if sys_admin => format!(
                "bind mount(2) is blocked by the kernel/LSM despite CAP_SYS_ADMIN (e.g. an \
                 AppArmor or seccomp `deny mount` policy): {e}"
            ),
            probe => format!(
                "CAP_SYS_ADMIN={sys_admin} CAP_SYS_CHROOT={sys_chroot} bind-mount probe={probe:?}"
            ),
        };
        (mode, why)
    }

    /// Why `RK_CRI_GATE_REQUIRE_PRIVILEGED=1` fails this mode (`None`: the
    /// chroot-refusal gate runs).
    const fn privileged_gap(self) -> Option<&'static str> {
        match self {
            Self::Chroot => None,
            Self::StageOnly => Some(
                "CAP_SYS_CHROOT is required for the chroot-refusal gate (CAP_SYS_ADMIN alone \
                 stages the volume, but the peer stays in the server's root and resolves it)",
            ),
            Self::NoStage => Some(
                "CAP_SYS_ADMIN with a bind mount the kernel/LSM permits (bind staging) and \
                 CAP_SYS_CHROOT (peer chroot) are required for the chroot-refusal gate",
            ),
        }
    }
}

/// Bind-mounts `dir/probe-src` onto `dir/probe-dst` and detaches it again;
/// `EPERM` / `EACCES` (no `CAP_SYS_ADMIN`, or an LSM / seccomp denial) is
/// the probe's answer, any other failure is a broken host. `dir` and both
/// subdirectories are removed again.
fn bind_mount_probe(dir: &Path) -> rustix::io::Result<()> {
    let (src, dst) = (dir.join("probe-src"), dir.join("probe-dst"));
    private_dir(&src);
    private_dir(&dst);
    let mounted = rustix::mount::mount_bind(&src, &dst);
    if mounted.is_ok() {
        rustix::mount::unmount(&dst, rustix::mount::UnmountFlags::DETACH)
            .expect("detach the bind-mount probe");
    }
    for d in [src.as_path(), dst.as_path(), dir] {
        std::fs::remove_dir(d).unwrap();
    }
    if let Err(e) = mounted {
        assert!(
            e == rustix::io::Errno::PERM || e == rustix::io::Errno::ACCESS,
            "unexpected bind-mount probe failure: {e}"
        );
    }
    mounted
}

#[test]
fn cap_mode_classifies_the_three_host_outcomes() {
    assert_eq!(CapMode::classify(true, true, true), CapMode::Chroot);
    assert_eq!(CapMode::classify(true, false, true), CapMode::StageOnly);
    assert_eq!(CapMode::classify(false, true, false), CapMode::NoStage);
    assert_eq!(CapMode::classify(false, false, false), CapMode::NoStage);
    // Astra R8 P1: an LSM / seccomp `deny mount` despite CAP_SYS_ADMIN
    // cannot stage, whatever the chroot capability.
    assert_eq!(CapMode::classify(true, false, false), CapMode::NoStage);
    assert_eq!(CapMode::classify(true, true, false), CapMode::NoStage);
    assert!(CapMode::Chroot.privileged_gap().is_none());
    assert!(
        CapMode::StageOnly
            .privileged_gap()
            .is_some_and(|w| w.starts_with("CAP_SYS_CHROOT is required"))
    );
    assert!(CapMode::NoStage.privileged_gap().is_some());
}

/// Decodes a `mountinfo` path field: the kernel's `mangle_path` writes
/// space, tab, newline and backslash as 3-digit octal escapes (`\040`,
/// `\011`, `\012`, `\134`); any other byte is literal.
fn unmangle(field: &str) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let oct = |d: &u8| (b'0'..=b'7').contains(d);
    let mut rest = field.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        rest = match (b, tail) {
            (b'\\', [h @ b'0'..=b'3', m, l, after @ ..]) if oct(m) && oct(l) => {
                out.push(((h - b'0') << 6) | ((m - b'0') << 3) | (l - b'0'));
                after
            }
            _ => {
                out.push(b);
                tail
            }
        };
    }
    PathBuf::from(OsString::from_vec(out))
}

/// Lines of `mountinfo` whose (decoded) mount point lies beneath
/// `staging_root` (Astra R8 P1: a raw-line search misses escaped paths).
fn parse_staged_mounts(mountinfo: &str, staging_root: &Path) -> Vec<String> {
    mountinfo
        .lines()
        .filter(|l| {
            l.split(' ')
                .nth(4)
                .is_some_and(|mp| unmangle(mp).starts_with(staging_root))
        })
        .map(str::to_owned)
        .collect()
}

/// [`parse_staged_mounts`] of this process's `/proc/self/mountinfo`.
fn staged_mounts(staging_root: &Path) -> Vec<String> {
    parse_staged_mounts(
        &std::fs::read_to_string("/proc/self/mountinfo").unwrap(),
        staging_root,
    )
}

#[test]
fn staged_mounts_decode_escaped_mount_points() {
    let staged = "36 25 0:32 /host-data /var/tmp/cri\\040gate/stage/pod-1/vol rw,relatime \
                  shared:1 - ext4 /dev/sda1 rw";
    let mountinfo = [
        staged,
        // A sibling whose name only shares a string prefix.
        "37 25 0:33 / /var/tmp/cri\\040gate/stagex rw - tmpfs tmpfs rw",
        // The staging root named only in the root field, mounted elsewhere.
        "38 25 0:32 /var/tmp/cri\\040gate/stage /mnt rw - ext4 /dev/sda1 rw",
        "39 25 0:34 / /proc rw - proc proc rw",
    ]
    .join("\n");
    assert_eq!(
        parse_staged_mounts(&mountinfo, Path::new("/var/tmp/cri gate/stage")),
        [staged]
    );
    assert!(parse_staged_mounts(&mountinfo, Path::new("/var/tmp/cri\\040gate/stage")).is_empty());
    assert_eq!(
        unmangle("/a\\011b\\012c\\134d\\9e\\04"),
        Path::new("/a\tb\nc\\d\\9e\\04")
    );
}

/// Astra R6 P1 (rule 4): the shipped server, built `--features cri` and
/// configured like `--cri-endpoint`, refuses a staged volume the CRI
/// runtime's own view does not prove **before** `CreateContainer`.
/// Astra R7 P1 (rule 5): when the runtime's view does prove it (staging
/// possible, peer not chrooted), the same server creates the container.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cri_staging_gate_refuses_before_create_container_through_the_server() {
    let dir = tempfile::TempDir::new().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let (mode, why) = CapMode::detect(&base.join("mount-probe"));
    if let Some(gap) = mode.privileged_gap() {
        assert!(
            !require_privileged(),
            "RK_CRI_GATE_REQUIRE_PRIVILEGED=1 ({mode:?}; {why}): {gap}"
        );
    }
    let socket = base.join("cri.sock");
    let staging_root = base.join("kubelet-private").join("cri-staging");
    private_dir(&staging_root);
    let host_data = base.join("host-data");
    private_dir(&host_data);

    // The runtime's root: `/<top>` is an absolute symlink to `/<top>`, so a
    // walk restarting at the kubelet's root reaches the staged host inode.
    let privileged = mode == CapMode::Chroot;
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
    // F-340 (R2-11): the CRI kubelet keeps its container history in the
    // durable checkpoint directory, never in memory.
    let checkpoints = base.join("data").join("kubelet").join("checkpoints");
    assert!(
        checkpoints.is_dir(),
        "the CRI kubelet opened no durable checkpoint directory at {}",
        checkpoints.display()
    );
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

    let mock = Arc::clone(&runtime.mock);
    let deadline = Instant::now() + Duration::from_secs(60);
    match mode {
        CapMode::Chroot | CapMode::NoStage => {
            let message = loop {
                let s = Box::pin(first_state(&remote, &ctx)).await;
                if let Some(w) = s.as_ref().and_then(|s| s.waiting.as_ref()) {
                    if w.reason == "CreateContainerError" {
                        break w.message.clone();
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "{mode:?}: no CreateContainerError: state={s:?} CRI calls={:?}",
                    mock.calls()
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            // The CRI path ran up to the gate (sandbox, image pinned in
            // the runtime), and nothing was ever created.
            assert!(mock.count("RunPodSandbox") >= 1, "{:?}", mock.calls());
            assert!(mock.count("PullImage") >= 1, "{:?}", mock.calls());
            assert_eq!(
                mock.count("CreateContainer"),
                0,
                "refused before CreateContainer: {:?}",
                mock.calls()
            );
            if mode == CapMode::Chroot {
                // The staged-entry verdict of the runtime's own view (pid
                // named).
                assert!(message.contains("would not be visible"), "{message}");
                assert!(
                    message.contains(&format!(
                        "CRI runtime (pid {}) is not proven to resolve",
                        runtime.pid()
                    )),
                    "{message}"
                );
            } else {
                // Without CAP_SYS_ADMIN the bind staging itself fails
                // closed first.
                assert!(message.contains("cannot stage"), "{message}");
            }
        }
        CapMode::StageOnly => {
            // The un-chrooted peer resolves the staged inode in its (the
            // server's) root: the container is created and started.
            loop {
                let s = Box::pin(first_state(&remote, &ctx)).await;
                if s.as_ref().is_some_and(|s| s.running.is_some()) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "{mode:?}: the staged Pod never ran: state={s:?} CRI calls={:?}",
                    mock.calls()
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(mock.count("RunPodSandbox") >= 1, "{:?}", mock.calls());
            assert!(mock.count("PullImage") >= 1, "{:?}", mock.calls());
            assert!(mock.count("CreateContainer") >= 1, "{:?}", mock.calls());
            assert!(mock.count("StartContainer") >= 1, "{:?}", mock.calls());
            // The runtime got the staged bind mount, not the host path.
            let mounts = mock.created_mounts();
            assert!(
                mounts.iter().any(|m| m.container_path == "/data"
                    && Path::new(&m.host_path).starts_with(&staging_root)),
                "{mounts:?}"
            );
            assert!(!staged_mounts(&staging_root).is_empty());

            // Clean teardown: deleting the Pod removes its sandbox and
            // detaches every staged mount.
            Box::pin(remote.delete_typed::<PodObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "cri-staged",
                &DeleteOptions::default(),
            ))
            .await
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            while mock.count("RemovePodSandbox") == 0 || !staged_mounts(&staging_root).is_empty() {
                assert!(
                    Instant::now() < deadline,
                    "{mode:?}: no clean teardown: staged={:?} CRI calls={:?}",
                    staged_mounts(&staging_root),
                    mock.calls()
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }

    let created = mock.count("CreateContainer");
    Box::pin(handle.shutdown()).await.unwrap();
    runtime.stop().await;
    assert_eq!(mock.count("CreateContainer"), created, "{:?}", mock.calls());
    registry.task.abort();
    // Every refused attempt (and every removed container) detached its
    // staged mount.
    let leaked = staged_mounts(&staging_root);
    assert!(leaked.is_empty(), "a staged mount leaked: {leaked:#?}");
}
