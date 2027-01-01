//! Typed CRI v1 gRPC client (`runtime.v1.RuntimeService` +
//! `runtime.v1.ImageService`) over a Unix domain socket.
//!
//! Built on `tonic::client::Grpc` with a lazily (re)connecting channel whose
//! connector re-runs [`CriEndpoint::verify`] before every dial, so a socket
//! swapped for a symlink or a non-socket after start-up is refused. Every
//! call carries both a `grpc-timeout` header and a local deadline
//! ([`CriTimeouts`]); a local expiry surfaces as `DeadlineExceeded`.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use http::uri::PathAndQuery;
use hyper_util::rt::TokioIo;
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tonic::client::Grpc;
use tonic::codec::ProstCodec;
use tonic::transport::{Channel, Endpoint};

#[cfg(windows)]
use crate::endpoint::WINDOWS_PIPE_SECURITY_IDENTIFICATION_FLAGS;
use crate::endpoint::{CriEndpoint, EndpointError};
use crate::error::CriError;
use crate::proto::{
    AttachRequest, AttachResponse, AuthConfig, Container, ContainerFilter, ContainerStatus,
    ContainerStatusRequest, ContainerStatusResponse, CreateContainerRequest,
    CreateContainerResponse, ExecRequest, ExecResponse, ExecSyncRequest, ExecSyncResponse, Image,
    ImageFilter, ImageSpec, ImageStatusRequest, ImageStatusResponse, LinuxContainerResources,
    ListContainersRequest, ListContainersResponse, ListImagesRequest, ListImagesResponse,
    ListMetricDescriptorsRequest, ListMetricDescriptorsResponse, ListPodSandboxMetricsRequest,
    ListPodSandboxMetricsResponse, ListPodSandboxRequest, ListPodSandboxResponse, MetricDescriptor,
    PodSandbox, PodSandboxConfig, PodSandboxFilter, PodSandboxMetrics, PodSandboxStatusRequest,
    PodSandboxStatusResponse, PortForwardRequest, PortForwardResponse, PullImageRequest,
    PullImageResponse, RemoveContainerRequest, RemoveContainerResponse, RemoveImageRequest,
    RemoveImageResponse, RemovePodSandboxRequest, RemovePodSandboxResponse, RunPodSandboxRequest,
    RunPodSandboxResponse, RuntimeConfigRequest, RuntimeConfigResponse, StartContainerRequest,
    StartContainerResponse, StatusRequest, StatusResponse, StopContainerRequest,
    StopContainerResponse, StopPodSandboxRequest, StopPodSandboxResponse,
    UpdateContainerResourcesRequest, UpdateContainerResourcesResponse, VersionRequest,
    VersionResponse, image_service, runtime_service,
};

mod list;

/// CRI API version this client speaks.
pub const CRI_API_VERSION: &str = "v1";

/// Largest CRI response accepted (upstream kubelet `maxMsgSize`, 16 MiB).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Per-call deadlines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CriTimeouts {
    /// Dialing the socket.
    pub connect: Duration,
    /// Every runtime / image-status call (upstream
    /// `--runtime-request-timeout`, default 2 min). `StopContainer` and
    /// `ExecSync` add their own grace / command timeout on top.
    pub request: Duration,
    /// `PullImage`.
    pub pull: Duration,
}

impl Default for CriTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            request: Duration::from_secs(120),
            pull: Duration::from_secs(30 * 60),
        }
    }
}

/// Dials the (re-verified) CRI Unix socket for the lazy `tonic` channel.
#[cfg(unix)]
#[derive(Clone, Debug)]
struct UdsConnector {
    endpoint: Arc<CriEndpoint>,
    vm_socket_hardening: bool,
}

#[cfg(unix)]
impl tower_service::Service<Uri> for UdsConnector {
    type Response = TokioIo<UnixStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let ep = Arc::clone(&self.endpoint);
        let vm_hardening = self.vm_socket_hardening;
        Box::pin(async move {
            ep.verify().map_err(io::Error::other)?;
            if vm_hardening {
                crate::vm_bridge::verify_vm_socket_permissions(ep.socket())
                    .map_err(io::Error::other)?;
            }
            let stream = UnixStream::connect(ep.socket()).await?;
            if vm_hardening {
                let cred = stream.peer_cred()?;
                let euid = rustix::process::geteuid().as_raw();
                crate::vm_bridge::verify_vm_peer_uid(euid, cred.uid())
                    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
            }
            Ok(TokioIo::new(stream))
        })
    }
}

/// Dials the (re-verified) local Windows named pipe with anti-impersonation
/// SQOS flags (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`).
#[cfg(windows)]
#[derive(Clone, Debug)]
struct NamedPipeConnector(Arc<CriEndpoint>);

#[cfg(windows)]
impl tower_service::Service<Uri> for NamedPipeConnector {
    type Response = TokioIo<NamedPipeClient>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        const ERROR_PIPE_BUSY: i32 = 231;
        const MAX_BUSY_RETRIES: u32 = 16;
        let ep = Arc::clone(&self.0);
        Box::pin(async move {
            ep.verify().map_err(io::Error::other)?;
            let pipe = ep
                .windows_pipe()
                .ok_or_else(|| io::Error::other("expected a Windows named pipe endpoint"))?;
            let mut opts = ClientOptions::new();
            // Security invariant (`RustKube.N4WindowsNamedPipe::client_sqos_forbids_impersonation`):
            // Cap SQOS at SECURITY_IDENTIFICATION so a rogue pipe server can never
            // impersonate NT AUTHORITY\SYSTEM via ImpersonateNamedPipeClient.
            opts.security_qos_flags(WINDOWS_PIPE_SECURITY_IDENTIFICATION_FLAGS);
            let mut attempts = 0u32;
            let mut backoff_ms = 50u64;
            loop {
                match opts.open(pipe) {
                    Ok(client) => return Ok(TokioIo::new(client)),
                    Err(e)
                        if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                            && attempts < MAX_BUSY_RETRIES =>
                    {
                        attempts += 1;
                        // PERF-ALLOW(fast-polling-timer): Win32 ERROR_PIPE_BUSY requires brief bounded backoff while containerd spawns the next named-pipe instance.
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(250);
                    }
                    Err(e) => return Err(e),
                }
            }
        })
    }
}

/// Typed CRI v1 client (cheap to clone; clones share one connection).
#[derive(Clone, Debug)]
pub struct CriClient {
    grpc: Grpc<Channel>,
    endpoint: Arc<CriEndpoint>,
    timeouts: CriTimeouts,
    streaming_lists: Arc<list::StreamingLists>,
    #[cfg(unix)]
    vm_socket_hardening: bool,
}

impl CriClient {
    /// Verifies `endpoint` ([`CriEndpoint::verify`]) and builds a lazily
    /// connecting client. Must be called inside a Tokio runtime (the
    /// channel's worker task is spawned on it).
    ///
    /// # Errors
    /// [`EndpointError`] if the socket fails verification.
    pub fn connect(endpoint: CriEndpoint, timeouts: CriTimeouts) -> Result<Self, EndpointError> {
        Self::connect_inner(endpoint, timeouts, false)
    }

    /// Like [`Self::connect`], and additionally enforces macOS VM CRI socket
    /// permission, parent-directory, and `SO_PEERCRED` UID hardening on every
    /// dial (initial connect, reconnect, and `peer_pid`).
    ///
    /// # Errors
    /// [`EndpointError`] if the socket fails verification, or `Err` detail if
    /// initial VM socket hardening fails.
    pub fn connect_with_vm_hardening(
        endpoint: CriEndpoint,
        timeouts: CriTimeouts,
    ) -> Result<Self, String> {
        if !endpoint.is_windows_pipe() {
            crate::vm_bridge::verify_vm_socket_permissions(endpoint.socket())
                .map_err(|e| format!("VM CRI socket security check: {e}"))?;
        }
        Self::connect_inner(endpoint, timeouts, true).map_err(|e| e.to_string())
    }

    fn connect_inner(
        endpoint: CriEndpoint,
        timeouts: CriTimeouts,
        vm_socket_hardening: bool,
    ) -> Result<Self, EndpointError> {
        endpoint.verify()?;
        let endpoint = Arc::new(endpoint);
        let builder = Endpoint::from_static("http://cri.sock")
            .connect_timeout(timeouts.connect)
            .initial_stream_window_size(1024 * 1024)
            .initial_connection_window_size(2 * 1024 * 1024);
        #[cfg(unix)]
        let channel = builder.connect_with_connector_lazy(UdsConnector {
            endpoint: Arc::clone(&endpoint),
            vm_socket_hardening,
        });
        #[cfg(windows)]
        let channel =
            builder.connect_with_connector_lazy(NamedPipeConnector(Arc::clone(&endpoint)));
        let grpc = Grpc::new(channel)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        #[cfg(not(unix))]
        let _ = vm_socket_hardening;
        Ok(Self {
            grpc,
            endpoint,
            timeouts,
            streaming_lists: Arc::default(),
            #[cfg(unix)]
            vm_socket_hardening,
        })
    }

    /// The endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &CriEndpoint {
        &self.endpoint
    }

    /// PID of the process serving the endpoint: `SO_PEERCRED` of a fresh
    /// connection to the re-verified socket (`None` when the kernel reports
    /// none, e.g. a peer in another PID namespace).
    ///
    /// # Errors
    /// [`CriError`] (`Unavailable`) if the socket fails verification or
    /// cannot be dialled within [`CriTimeouts::connect`].
    pub async fn peer_pid(&self) -> Result<Option<u32>, CriError> {
        #[cfg(unix)]
        {
            const METHOD: &str = "SO_PEERCRED";
            let unavailable = |e: &dyn core::fmt::Display| {
                CriError::new(tonic::Code::Unavailable, METHOD, e.to_string())
            };
            self.endpoint.verify().map_err(|e| unavailable(&e))?;
            if self.vm_socket_hardening {
                crate::vm_bridge::verify_vm_socket_permissions(self.endpoint.socket())
                    .map_err(|e| unavailable(&e))?;
            }
            let stream = tokio::time::timeout(
                self.timeouts.connect,
                UnixStream::connect(self.endpoint.socket()),
            )
            .await
            .map_err(|_elapsed| CriError::timeout(METHOD, self.timeouts.connect))?
            .map_err(|e| unavailable(&e))?;
            let cred = stream.peer_cred().map_err(|e| unavailable(&e))?;
            if self.vm_socket_hardening {
                let euid = rustix::process::geteuid().as_raw();
                crate::vm_bridge::verify_vm_peer_uid(euid, cred.uid())
                    .map_err(|e| unavailable(&e))?;
            }
            Ok(cred
                .pid()
                .and_then(|p| u32::try_from(p).ok())
                .filter(|p| *p > 0))
        }
        #[cfg(not(unix))]
        {
            Ok(None)
        }
    }

    /// The deadlines.
    #[must_use]
    pub fn timeouts(&self) -> CriTimeouts {
        self.timeouts
    }

    /// One unary call bounded by `deadline` (header + local timer).
    ///
    /// # Errors
    /// The received status, `Unavailable` when the socket cannot be dialed,
    /// or `DeadlineExceeded` once `deadline` elapsed.
    pub async fn unary<Req, Resp>(
        &self,
        method: &'static str,
        req: Req,
        deadline: Duration,
    ) -> Result<Resp, CriError>
    where
        Req: prost::Message + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
    {
        let mut grpc = self.grpc.clone();
        let started = std::time::Instant::now();
        let call = Box::pin(async move {
            grpc.ready().await.map_err(|e| unavailable(method, &e))?;
            let mut request = tonic::Request::new(req);
            request.set_timeout(deadline);
            grpc.unary(
                request,
                PathAndQuery::from_static(method),
                ProstCodec::<Req, Resp>::default(),
            )
            .await
            .map(tonic::Response::into_inner)
            .map_err(|s| received(method, &s, started, deadline))
        });
        tokio::time::timeout(deadline, call)
            .await
            .unwrap_or_else(|_elapsed| Err(CriError::timeout(method, deadline)))
    }

    async fn call<Req, Resp>(&self, method: &'static str, req: Req) -> Result<Resp, CriError>
    where
        Req: prost::Message + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
    {
        self.unary(method, req, self.timeouts.request).await
    }

    // ---------------------------------------------------------------- runtime

    /// `Version`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn version(&self) -> Result<VersionResponse, CriError> {
        let req = VersionRequest {
            version: CRI_API_VERSION.to_owned(),
        };
        self.call(runtime_service::VERSION, req).await
    }

    /// `Status`: runtime conditions (`RuntimeReady`, `NetworkReady`), the
    /// runtime handlers it serves and its features (`verbose` adds `info`).
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn status(&self, verbose: bool) -> Result<StatusResponse, CriError> {
        self.call(runtime_service::STATUS, StatusRequest { verbose })
            .await
    }

    /// `RuntimeConfig`: the runtime's global configuration (its cgroup
    /// driver). Runtimes predating the RPC answer `Unimplemented`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn runtime_config(&self) -> Result<RuntimeConfigResponse, CriError> {
        self.call(runtime_service::RUNTIME_CONFIG, RuntimeConfigRequest {})
            .await
    }

    /// `ListMetricDescriptors`: the names, help and label names of the metrics
    /// in [`Self::list_pod_sandbox_metrics`].
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn list_metric_descriptors(&self) -> Result<Vec<MetricDescriptor>, CriError> {
        let resp: ListMetricDescriptorsResponse = self
            .call(
                runtime_service::LIST_METRIC_DESCRIPTORS,
                ListMetricDescriptorsRequest {},
            )
            .await?;
        Ok(resp.descriptors)
    }

    /// `ListPodSandboxMetrics`: the runtime's cAdvisor metrics of every pod.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn list_pod_sandbox_metrics(&self) -> Result<Vec<PodSandboxMetrics>, CriError> {
        let resp: ListPodSandboxMetricsResponse = self
            .call(
                runtime_service::LIST_POD_SANDBOX_METRICS,
                ListPodSandboxMetricsRequest {},
            )
            .await?;
        Ok(resp.pod_metrics)
    }

    /// `RunPodSandbox`: returns the sandbox id.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn run_pod_sandbox(
        &self,
        config: PodSandboxConfig,
        runtime_handler: &str,
    ) -> Result<String, CriError> {
        let req = RunPodSandboxRequest {
            config: Some(config),
            runtime_handler: runtime_handler.to_owned(),
        };
        let resp: RunPodSandboxResponse = self.call(runtime_service::RUN_POD_SANDBOX, req).await?;
        Ok(resp.pod_sandbox_id)
    }

    /// `StopPodSandbox`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn stop_pod_sandbox(&self, id: &str) -> Result<(), CriError> {
        let req = StopPodSandboxRequest {
            pod_sandbox_id: id.to_owned(),
        };
        let _: StopPodSandboxResponse = self.call(runtime_service::STOP_POD_SANDBOX, req).await?;
        Ok(())
    }

    /// `RemovePodSandbox`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn remove_pod_sandbox(&self, id: &str) -> Result<(), CriError> {
        let req = RemovePodSandboxRequest {
            pod_sandbox_id: id.to_owned(),
        };
        let _: RemovePodSandboxResponse =
            self.call(runtime_service::REMOVE_POD_SANDBOX, req).await?;
        Ok(())
    }

    /// `PodSandboxStatus`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn pod_sandbox_status(&self, id: &str) -> Result<PodSandboxStatusResponse, CriError> {
        let req = PodSandboxStatusRequest {
            pod_sandbox_id: id.to_owned(),
            verbose: false,
        };
        self.call(runtime_service::POD_SANDBOX_STATUS, req).await
    }

    /// `UpdateContainerResources`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn update_container_resources(
        &self,
        id: &str,
        linux: LinuxContainerResources,
    ) -> Result<(), CriError> {
        let req = UpdateContainerResourcesRequest {
            container_id: id.to_owned(),
            linux: Some(linux),
        };
        let _: UpdateContainerResourcesResponse = self
            .call(runtime_service::UPDATE_CONTAINER_RESOURCES, req)
            .await?;
        Ok(())
    }

    /// `StreamPodSandboxes`, or `ListPodSandbox` for a runtime without it.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn list_pod_sandbox(
        &self,
        filter: Option<PodSandboxFilter>,
    ) -> Result<Vec<PodSandbox>, CriError> {
        self.list(
            &self.streaming_lists.runtime,
            list::ListRpc {
                stream: runtime_service::STREAM_POD_SANDBOXES,
                unary: runtime_service::LIST_POD_SANDBOX,
            },
            ListPodSandboxRequest { filter },
            |r: ListPodSandboxResponse| r.items,
        )
        .await
    }

    /// `CreateContainer`: returns the runtime's container id.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn create_container(&self, req: CreateContainerRequest) -> Result<String, CriError> {
        let resp: CreateContainerResponse =
            self.call(runtime_service::CREATE_CONTAINER, req).await?;
        Ok(resp.container_id)
    }

    /// `StartContainer`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn start_container(&self, id: &str) -> Result<(), CriError> {
        let req = StartContainerRequest {
            container_id: id.to_owned(),
        };
        let _: StartContainerResponse = self.call(runtime_service::START_CONTAINER, req).await?;
        Ok(())
    }

    /// `StopContainer` with a `grace` period (rounded up to whole seconds);
    /// the call deadline is `request + grace` (upstream semantics).
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn stop_container(&self, id: &str, grace: Duration) -> Result<(), CriError> {
        let req = StopContainerRequest {
            container_id: id.to_owned(),
            timeout: ceil_secs(grace),
        };
        let deadline = self.timeouts.request.saturating_add(grace);
        let _: StopContainerResponse = self
            .unary(runtime_service::STOP_CONTAINER, req, deadline)
            .await?;
        Ok(())
    }

    /// `RemoveContainer`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn remove_container(&self, id: &str) -> Result<(), CriError> {
        let req = RemoveContainerRequest {
            container_id: id.to_owned(),
        };
        let _: RemoveContainerResponse = self.call(runtime_service::REMOVE_CONTAINER, req).await?;
        Ok(())
    }

    /// `StreamContainers`, or `ListContainers` for a runtime without it.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn list_containers(
        &self,
        filter: Option<ContainerFilter>,
    ) -> Result<Vec<Container>, CriError> {
        self.list(
            &self.streaming_lists.runtime,
            list::ListRpc {
                stream: runtime_service::STREAM_CONTAINERS,
                unary: runtime_service::LIST_CONTAINERS,
            },
            ListContainersRequest { filter },
            |r: ListContainersResponse| r.containers,
        )
        .await
    }

    /// `ContainerStatus` (`NotFound` when the runtime has no such container).
    ///
    /// # Errors
    /// See [`Self::unary`]; a response without a status is `Internal`.
    pub async fn container_status(&self, id: &str) -> Result<ContainerStatus, CriError> {
        let req = ContainerStatusRequest {
            container_id: id.to_owned(),
            verbose: false,
        };
        let resp: ContainerStatusResponse =
            self.call(runtime_service::CONTAINER_STATUS, req).await?;
        resp.status.ok_or_else(|| {
            CriError::new(
                tonic::Code::Internal,
                runtime_service::CONTAINER_STATUS,
                format!("runtime returned no status for container {id}"),
            )
        })
    }

    /// `ExecSync` bounded by `timeout` (`0` = none; rounded up to whole
    /// seconds); the call deadline is `request + timeout`.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn exec_sync(
        &self,
        id: &str,
        cmd: &[String],
        timeout: Duration,
    ) -> Result<ExecSyncResponse, CriError> {
        let req = ExecSyncRequest {
            container_id: id.to_owned(),
            cmd: cmd.to_vec(),
            timeout: ceil_secs(timeout),
        };
        let deadline = self.timeouts.request.saturating_add(timeout);
        self.unary(runtime_service::EXEC_SYNC, req, deadline).await
    }

    /// `Exec`: the streaming-server URL serving the session.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn exec(&self, req: ExecRequest) -> Result<String, CriError> {
        let resp: ExecResponse = self.call(runtime_service::EXEC, req).await?;
        Ok(resp.url)
    }

    /// `Attach`: the streaming-server URL serving the session.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn attach(&self, req: AttachRequest) -> Result<String, CriError> {
        let resp: AttachResponse = self.call(runtime_service::ATTACH, req).await?;
        Ok(resp.url)
    }

    /// `PortForward`: the streaming-server URL serving the session.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn port_forward(&self, sandbox_id: &str, ports: &[i32]) -> Result<String, CriError> {
        let req = PortForwardRequest {
            pod_sandbox_id: sandbox_id.to_owned(),
            port: ports.to_vec(),
        };
        let resp: PortForwardResponse = self.call(runtime_service::PORT_FORWARD, req).await?;
        Ok(resp.url)
    }

    // ------------------------------------------------------------------ image

    /// `ImageSpec` naming `image` for this endpoint's remote runtime
    /// handler ([`CriEndpoint::remote_handler`], `ImageSpec.runtime_handler`):
    /// a runtime with per-handler image stores (KEP-4216) resolves, pulls
    /// and removes images of the handler the pods run on.
    #[must_use]
    pub fn image_spec(&self, image: &str) -> ImageSpec {
        image_spec_for(image, self.endpoint.remote_handler())
    }

    /// `ImageStatus`: `None` when the image is not present.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn image_status(&self, image: &str) -> Result<Option<Image>, CriError> {
        let req = ImageStatusRequest {
            image: Some(self.image_spec(image)),
            verbose: false,
        };
        let resp: ImageStatusResponse = self.call(image_service::IMAGE_STATUS, req).await?;
        Ok(resp.image)
    }

    /// `StreamImages`, or `ListImages` for a runtime without it: every image,
    /// or only those matching `filter` (an image reference or id) when given.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn list_images(&self, filter: Option<&str>) -> Result<Vec<Image>, CriError> {
        let req = ListImagesRequest {
            filter: filter.map(|f| ImageFilter {
                image: Some(self.image_spec(f)),
            }),
        };
        self.list(
            &self.streaming_lists.image,
            list::ListRpc {
                stream: image_service::STREAM_IMAGES,
                unary: image_service::LIST_IMAGES,
            },
            req,
            |r: ListImagesResponse| r.images,
        )
        .await
    }

    /// `RemoveImage` (an image reference or id). Upstream runtimes treat an
    /// absent image as success.
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn remove_image(&self, image: &str) -> Result<(), CriError> {
        let req = RemoveImageRequest {
            image: Some(self.image_spec(image)),
        };
        let _: RemoveImageResponse = self.call(image_service::REMOVE_IMAGE, req).await?;
        Ok(())
    }

    /// `PullImage` (bounded by [`CriTimeouts::pull`]): the image reference.
    /// `auth` is sent as `PullImageRequest.auth` (never logged: its `Debug`
    /// redacts every secret, and a runtime error echoing any of its secrets
    /// or an authorization token is scrubbed before it is returned —
    /// [`rk_kubelet::runtime::redact_credentials`]).
    ///
    /// # Errors
    /// See [`Self::unary`].
    pub async fn pull_image(
        &self,
        image: &str,
        auth: Option<AuthConfig>,
        sandbox_config: Option<PodSandboxConfig>,
    ) -> Result<String, CriError> {
        let scrub = auth.as_ref().map(registry_auth_of);
        let req = PullImageRequest {
            image: Some(self.image_spec(image)),
            auth,
            sandbox_config,
        };
        let resp: PullImageResponse = self
            .unary(image_service::PULL_IMAGE, req, self.timeouts.pull)
            .await
            .map_err(|e| e.redacted(scrub.as_ref()))?;
        Ok(resp.image_ref)
    }
}

/// The socket could not be dialled.
#[cold]
#[inline(never)]
fn unavailable(method: &'static str, e: &tonic::transport::Error) -> CriError {
    CriError::new(
        tonic::Code::Unavailable,
        method,
        format!("connection error: {e}"),
    )
}

/// The error for a received status; the client's own `grpc-timeout` expiry
/// is `DeadlineExceeded`.
#[cold]
#[inline(never)]
fn received(
    method: &'static str,
    s: &tonic::Status,
    started: std::time::Instant,
    deadline: Duration,
) -> CriError {
    if s.code() == tonic::Code::Cancelled
        && s.message() == "Timeout expired"
        && started.elapsed() >= deadline.saturating_sub(Duration::from_millis(50))
    {
        CriError::timeout(method, deadline)
    } else {
        CriError::status(method, s)
    }
}

/// The kubelet view of a CRI `AuthConfig` (same fields).
fn registry_auth_of(a: &AuthConfig) -> rk_kubelet::runtime::RegistryAuth {
    rk_kubelet::runtime::RegistryAuth {
        username: a.username.clone(),
        password: a.password.clone(),
        auth: a.auth.clone(),
        server_address: a.server_address.clone(),
        identity_token: a.identity_token.clone(),
        registry_token: a.registry_token.clone(),
    }
}

/// `ImageSpec` naming `image` (the runtime's default handler).
#[must_use]
pub fn image_spec(image: &str) -> ImageSpec {
    image_spec_for(image, "")
}

/// `ImageSpec` naming `image` for remote runtime handler `runtime_handler`.
#[must_use]
pub fn image_spec_for(image: &str, runtime_handler: &str) -> ImageSpec {
    ImageSpec {
        image: image.to_owned(),
        user_specified_image: image.to_owned(),
        runtime_handler: runtime_handler.to_owned(),
        ..ImageSpec::default()
    }
}

/// Whole seconds, rounded up, saturating at `i64::MAX`.
#[must_use]
pub fn ceil_secs(d: Duration) -> i64 {
    let secs = d.as_secs().saturating_add(u64::from(d.subsec_nanos() > 0));
    i64::try_from(secs).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_timeouts_up() {
        assert_eq!(ceil_secs(Duration::ZERO), 0);
        assert_eq!(ceil_secs(Duration::from_millis(1)), 1);
        assert_eq!(ceil_secs(Duration::from_secs(30)), 30);
        assert_eq!(ceil_secs(Duration::from_millis(30_001)), 31);
        assert_eq!(ceil_secs(Duration::MAX), i64::MAX);
    }
}
