//! In-process gRPC-over-UDS mocks for integration tests:
//!
//! * [`MockRegistrar`]: behaves like stock `node-driver-registrar` — serves
//!   `pluginregistration.Registration` on a socket in `plugins_registry` and
//!   records `NotifyRegistrationStatus`.
//! * [`MockCsiDriver`]: a CSI v1 Identity + Node service with spec-level
//!   validation (`FAILED_PRECONDITION` when publishing an unstaged volume or
//!   unstaging a volume that still has publications), idempotent operations,
//!   call recording, scripted fault injection ([`Fault`]) and an optional
//!   mount hook so callers can mirror "mounts" into a fake mount table.
//!
//! Both speak real HTTP/2 gRPC (hyper server) so the production
//! [`UdsChannel`](crate::grpc::UdsChannel) is exercised end to end.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Either, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::UnixListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::csi::{
    GetPluginCapabilitiesResponse, GetPluginInfoResponse, IDENTITY_GET_PLUGIN_CAPABILITIES,
    IDENTITY_GET_PLUGIN_INFO, IDENTITY_PROBE, NODE_EXPAND_VOLUME, NODE_GET_CAPABILITIES,
    NODE_GET_INFO, NODE_GET_VOLUME_STATS, NODE_PUBLISH_VOLUME, NODE_STAGE_VOLUME,
    NODE_UNPUBLISH_VOLUME, NODE_UNSTAGE_VOLUME, NodeExpandVolumeRequest, NodeExpandVolumeResponse,
    NodeGetCapabilitiesResponse, NodeGetInfoResponse, NodeGetVolumeStatsRequest,
    NodeGetVolumeStatsResponse, NodePublishVolumeRequest, NodePublishVolumeResponse, NodeRpcType,
    NodeServiceCapability, NodeStageVolumeRequest, NodeStageVolumeResponse,
    NodeUnpublishVolumeRequest, NodeUnpublishVolumeResponse, NodeUnstageVolumeRequest,
    NodeUnstageVolumeResponse, PluginCapability, PluginServiceType, ProbeResponse, Topology,
    UsageUnit, VolumeCondition, VolumeUsage,
};
use crate::grpc::{decode_unary_frame, encode_frame};
use crate::proto::Message;
use crate::registration::{
    CSI_PLUGIN_TYPE, PluginInfo, REGISTRATION_GET_INFO, REGISTRATION_NOTIFY_STATUS,
    RegistrationStatus, RegistrationStatusResponse,
};
use crate::status::{Code, Status, encode_grpc_message};

/// A unary gRPC service.
pub trait GrpcHandler: Send + Sync + 'static {
    /// Handles `method` with the raw request message.
    fn call(
        &self,
        method: &str,
        request: Bytes,
    ) -> impl Future<Output = Result<Vec<u8>, Status>> + Send;
}

/// A running UDS gRPC server. Dropping it stops accepting, aborts the server
/// task and unlinks the socket.
#[derive(Debug)]
pub struct GrpcServerHandle {
    path: PathBuf,
    task: JoinHandle<()>,
}

impl GrpcServerHandle {
    /// Socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for GrpcServerHandle {
    fn drop(&mut self) {
        self.task.abort();
        // Best effort, test-only cleanup.
        let _removed = std::fs::remove_file(&self.path);
    }
}

type RespBody = Either<
    Full<Bytes>,
    http_body_util::combinators::WithTrailers<
        Full<Bytes>,
        std::future::Ready<Option<Result<HeaderMap, Infallible>>>,
    >,
>;

fn status_headers(status: &Status, headers: &mut HeaderMap) {
    headers.insert("grpc-status", HeaderValue::from(status.code().as_i32()));
    if let Ok(v) = HeaderValue::from_str(&encode_grpc_message(status.message())) {
        headers.insert("grpc-message", v);
    }
}

async fn handle<H: GrpcHandler>(handler: Arc<H>, req: Request<Incoming>) -> Response<RespBody> {
    let method = req.uri().path().to_owned();
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => return trailers_only(&Status::new(Code::Internal, e.to_string())),
    };
    let result = match decode_unary_frame(body) {
        Ok(msg) => handler.call(&method, msg).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(bytes) => {
            let frame = match encode_frame(&bytes) {
                Ok(f) => f,
                Err(status) => return trailers_only(&status),
            };
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static("0"));
            let body = Full::new(frame).with_trailers(std::future::ready(Some(Ok(trailers))));
            let mut resp = Response::new(Either::Right(body));
            resp.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc"),
            );
            resp
        }
        // Errors use the trailers-only form, like grpc-go.
        Err(status) => trailers_only(&status),
    }
}

fn trailers_only(status: &Status) -> Response<RespBody> {
    let mut resp = Response::new(Either::Left(Full::new(Bytes::new())));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    status_headers(status, resp.headers_mut());
    resp
}

/// Binds `path` (replacing a stale socket) and serves `handler`.
///
/// # Errors
/// Bind failures.
pub fn serve_uds<H: GrpcHandler>(path: &Path, handler: Arc<H>) -> io::Result<GrpcServerHandle> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    let task = tokio::spawn(async move {
        // Connection tasks live in a JoinSet owned by the accept loop, so
        // aborting the server (drop of the handle) also kills every live
        // connection, like a real driver process exiting.
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        continue;
                    };
                    let handler = Arc::clone(&handler);
                    conns.spawn(async move {
                        let svc = hyper::service::service_fn(move |req| {
                            let handler = Arc::clone(&handler);
                            async move { Ok::<_, Infallible>(handle(handler, req).await) }
                        });
                        let _served = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
                Some(_finished) = conns.join_next(), if !conns.is_empty() => {}
            }
        }
    });
    Ok(GrpcServerHandle {
        path: path.to_owned(),
        task,
    })
}

fn decode<M: Message>(bytes: &[u8]) -> Result<M, Status> {
    M::decode(bytes).map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))
}

// ------------------------------------------------------------ registrar

#[derive(Debug)]
struct RegistrarState {
    info: PluginInfo,
    get_info_calls: Mutex<usize>,
    status: watch::Sender<Option<RegistrationStatus>>,
}

/// Stand-in for stock `node-driver-registrar`.
#[derive(Clone, Debug)]
pub struct MockRegistrar {
    state: Arc<RegistrarState>,
}

impl MockRegistrar {
    /// Announces `info`.
    #[must_use]
    pub fn new(info: PluginInfo) -> Self {
        let (status, _) = watch::channel(None);
        Self {
            state: Arc::new(RegistrarState {
                info,
                get_info_calls: Mutex::new(0),
                status,
            }),
        }
    }

    /// A `CSIPlugin` announcing `name` at CSI `endpoint`, supporting `1.0.0`.
    #[must_use]
    pub fn csi(name: &str, endpoint: &Path) -> Self {
        Self::new(PluginInfo {
            r#type: CSI_PLUGIN_TYPE.to_owned(),
            name: name.to_owned(),
            endpoint: endpoint.to_string_lossy().into_owned(),
            supported_versions: vec!["1.0.0".to_owned()],
        })
    }

    /// Serves the registration socket at `path`.
    ///
    /// # Errors
    /// Bind failures.
    pub fn serve(&self, path: &Path) -> io::Result<GrpcServerHandle> {
        serve_uds(path, Arc::new(self.clone()))
    }

    /// Number of `GetInfo` calls received.
    #[must_use]
    pub fn get_info_calls(&self) -> usize {
        *self
            .state
            .get_info_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Last `NotifyRegistrationStatus` received.
    #[must_use]
    pub fn last_status(&self) -> Option<RegistrationStatus> {
        self.state.status.borrow().clone()
    }

    /// Waits for a `NotifyRegistrationStatus` (`None` on timeout).
    pub async fn wait_for_status(&self, timeout: Duration) -> Option<RegistrationStatus> {
        let mut rx = self.state.status.subscribe();
        let wait = async {
            loop {
                if let Some(s) = rx.borrow_and_update().clone() {
                    return Some(s);
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        };
        tokio::time::timeout(timeout, wait).await.ok().flatten()
    }
}

impl GrpcHandler for MockRegistrar {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match method {
            REGISTRATION_GET_INFO => {
                *self
                    .state
                    .get_info_calls
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) += 1;
                Ok(self.state.info.encode_to_vec())
            }
            REGISTRATION_NOTIFY_STATUS => {
                let status: RegistrationStatus = decode(&request)?;
                self.state.status.send_replace(Some(status));
                Ok(RegistrationStatusResponse {}.encode_to_vec())
            }
            other => Err(Status::new(
                Code::Unimplemented,
                format!("unknown method {other}"),
            )),
        }
    }
}

// ------------------------------------------------------------ CSI driver

/// Static identity / node info of a [`MockCsiDriver`].
#[derive(Clone, Debug)]
pub struct MockCsiConfig {
    /// Driver name.
    pub name: String,
    /// Vendor version.
    pub vendor_version: String,
    /// `NodeGetInfo.node_id`.
    pub node_id: String,
    /// `NodeGetInfo.max_volumes_per_node`.
    pub max_volumes_per_node: i64,
    /// `NodeGetInfo.accessible_topology`.
    pub topology: BTreeMap<String, String>,
    /// Node RPC capabilities.
    pub capabilities: Vec<NodeRpcType>,
}

impl MockCsiConfig {
    /// A staging-capable driver named `name`.
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            vendor_version: "1.2.3".to_owned(),
            node_id: "mock-node-1".to_owned(),
            max_volumes_per_node: 0,
            topology: BTreeMap::new(),
            capabilities: vec![
                NodeRpcType::StageUnstageVolume,
                NodeRpcType::GetVolumeStats,
                NodeRpcType::ExpandVolume,
            ],
        }
    }
}

/// A recorded RPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockCall {
    /// Full method path.
    pub method: String,
    /// Volume id (empty for identity calls).
    pub volume_id: String,
    /// Target / staging / volume path argument.
    pub path: String,
}

/// Effect of an applied (successful) volume operation, for mount mirroring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountEvent {
    /// `NodeStageVolume` mounted `path`.
    Staged {
        /// Volume id.
        volume_id: String,
        /// Staging path.
        path: String,
    },
    /// `NodeUnstageVolume` unmounted `path`.
    Unstaged {
        /// Volume id.
        volume_id: String,
        /// Staging path.
        path: String,
    },
    /// `NodePublishVolume` mounted `path`.
    Published {
        /// Volume id.
        volume_id: String,
        /// Target path.
        path: String,
    },
    /// `NodeUnpublishVolume` unmounted `path`.
    Unpublished {
        /// Volume id.
        volume_id: String,
        /// Target path.
        path: String,
    },
}

/// A scripted fault.
#[derive(Clone, Debug)]
pub enum Fault {
    /// Fail with `code` / `message` without applying anything.
    Fail(Code, String),
    /// Sleep before handling normally.
    Delay(Duration),
    /// Never answer (the caller's deadline / cancellation must fire).
    Hang,
    /// Apply the operation (mount event fires) and then never answer: models
    /// a kubelet crash right after the driver did the work.
    ApplyThenHang,
}

type MountHook = Arc<dyn Fn(&MountEvent) + Send + Sync>;

#[derive(Default)]
struct DriverState {
    calls: Vec<MockCall>,
    faults: BTreeMap<String, VecDeque<Fault>>,
    /// `(method, volume id)`-targeted faults (checked before `faults`).
    volume_faults: BTreeMap<(String, String), VecDeque<Fault>>,
    /// volume id -> staging path.
    staged: BTreeMap<String, String>,
    /// target path -> volume id.
    published: BTreeMap<String, String>,
    in_flight: BTreeMap<String, u32>,
    max_in_flight_per_volume: u32,
    /// Every decoded `NodeStageVolume` request, in arrival order.
    stage_requests: Vec<NodeStageVolumeRequest>,
    /// Every decoded `NodePublishVolume` request, in arrival order.
    publish_requests: Vec<NodePublishVolumeRequest>,
}

struct DriverInner {
    config: MockCsiConfig,
    state: Mutex<DriverState>,
    hook: Mutex<Option<MountHook>>,
}

/// Mock CSI v1 driver. Cheap to clone (shared state).
#[derive(Clone)]
pub struct MockCsiDriver {
    inner: Arc<DriverInner>,
}

impl std::fmt::Debug for MockCsiDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockCsiDriver")
            .field("name", &self.inner.config.name)
            .finish_non_exhaustive()
    }
}

/// Decrements the per-volume in-flight counter when dropped (also on
/// cancellation of a hung call).
struct InFlight {
    driver: MockCsiDriver,
    volume_id: String,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut st = self.driver.lock();
        if let Some(n) = st.in_flight.get_mut(&self.volume_id) {
            *n = n.saturating_sub(1);
        }
    }
}

impl MockCsiDriver {
    /// A driver with `config`.
    #[must_use]
    pub fn new(config: MockCsiConfig) -> Self {
        Self {
            inner: Arc::new(DriverInner {
                config,
                state: Mutex::new(DriverState::default()),
                hook: Mutex::new(None),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DriverState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Driver name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inner.config.name
    }

    /// Serves the CSI socket at `path`.
    ///
    /// # Errors
    /// Bind failures.
    pub fn serve(&self, path: &Path) -> io::Result<GrpcServerHandle> {
        serve_uds(path, Arc::new(self.clone()))
    }

    /// Queues `fault` for the next call(s) of `method` (FIFO, one per call).
    pub fn inject(&self, method: &str, fault: Fault) {
        self.lock()
            .faults
            .entry(method.to_owned())
            .or_default()
            .push_back(fault);
    }

    /// Queues `fault` for the next call of `method` on `volume_id` only.
    pub fn inject_for_volume(&self, method: &str, volume_id: &str, fault: Fault) {
        self.lock()
            .volume_faults
            .entry((method.to_owned(), volume_id.to_owned()))
            .or_default()
            .push_back(fault);
    }

    /// Queues `times` `Fail(code, message)` faults for `method`.
    pub fn fail_next(&self, method: &str, code: Code, message: &str, times: usize) {
        for _ in 0..times {
            self.inject(method, Fault::Fail(code, message.to_owned()));
        }
    }

    /// Drops every queued fault.
    pub fn clear_faults(&self) {
        let mut st = self.lock();
        st.faults.clear();
        st.volume_faults.clear();
    }

    /// Installs a hook fired on every applied stage/publish/unpublish/unstage.
    pub fn set_mount_hook(&self, hook: impl Fn(&MountEvent) + Send + Sync + 'static) {
        *self
            .inner
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(hook));
    }

    /// Every recorded call.
    #[must_use]
    pub fn calls(&self) -> Vec<MockCall> {
        self.lock().calls.clone()
    }

    /// Number of calls of `method`.
    #[must_use]
    pub fn call_count(&self, method: &str) -> usize {
        self.lock()
            .calls
            .iter()
            .filter(|c| c.method == method)
            .count()
    }

    /// Currently staged `volume id -> staging path`.
    #[must_use]
    pub fn staged(&self) -> BTreeMap<String, String> {
        self.lock().staged.clone()
    }

    /// Currently published `target path -> volume id`.
    #[must_use]
    pub fn published(&self) -> BTreeMap<String, String> {
        self.lock().published.clone()
    }

    /// Every `NodeStageVolume` request received (decoded), in arrival order.
    #[must_use]
    pub fn stage_requests(&self) -> Vec<NodeStageVolumeRequest> {
        self.lock().stage_requests.clone()
    }

    /// Every `NodePublishVolume` request received (decoded), in arrival order.
    #[must_use]
    pub fn publish_requests(&self) -> Vec<NodePublishVolumeRequest> {
        self.lock().publish_requests.clone()
    }

    /// Highest number of concurrent volume RPCs observed on one volume id.
    #[must_use]
    pub fn max_in_flight_per_volume(&self) -> u32 {
        self.lock().max_in_flight_per_volume
    }

    fn fire(&self, event: &MountEvent) {
        let hook = self
            .inner
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(event);
        }
    }

    fn enter(
        &self,
        method: &str,
        volume_id: &str,
        path: &str,
    ) -> (Option<Fault>, Option<InFlight>) {
        let mut st = self.lock();
        st.calls.push(MockCall {
            method: method.to_owned(),
            volume_id: volume_id.to_owned(),
            path: path.to_owned(),
        });
        let fault = st
            .volume_faults
            .get_mut(&(method.to_owned(), volume_id.to_owned()))
            .and_then(VecDeque::pop_front)
            .or_else(|| st.faults.get_mut(method).and_then(VecDeque::pop_front));
        let guard = if volume_id.is_empty() {
            None
        } else {
            let n = st.in_flight.entry(volume_id.to_owned()).or_insert(0);
            *n += 1;
            let n = *n;
            st.max_in_flight_per_volume = st.max_in_flight_per_volume.max(n);
            Some(InFlight {
                driver: self.clone(),
                volume_id: volume_id.to_owned(),
            })
        };
        (fault, guard)
    }

    fn has_cap(&self, cap: NodeRpcType) -> bool {
        self.inner.config.capabilities.contains(&cap)
    }

    fn apply_stage(&self, req: &NodeStageVolumeRequest) -> Result<Option<MountEvent>, Status> {
        if req.volume_id.is_empty() || req.staging_target_path.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "volume_id and staging_target_path are required",
            ));
        }
        if req.volume_capability.is_none() {
            return Err(Status::new(
                Code::InvalidArgument,
                "volume_capability is required",
            ));
        }
        if !self.has_cap(NodeRpcType::StageUnstageVolume) {
            return Err(Status::new(
                Code::Unimplemented,
                "NodeStageVolume unsupported",
            ));
        }
        // Decide under the lock, format any error after releasing it.
        let conflict = {
            let mut st = self.lock();
            match st.staged.get(&req.volume_id) {
                Some(p) if *p == req.staging_target_path => return Ok(None),
                Some(p) => Some(p.clone()),
                None => {
                    st.staged
                        .insert(req.volume_id.clone(), req.staging_target_path.clone());
                    None
                }
            }
        };
        match conflict {
            Some(p) => Err(Status::new(
                Code::AlreadyExists,
                format!("volume {} already staged at {p}", req.volume_id),
            )),
            None => Ok(Some(MountEvent::Staged {
                volume_id: req.volume_id.clone(),
                path: req.staging_target_path.clone(),
            })),
        }
    }

    fn apply_unstage(&self, req: &NodeUnstageVolumeRequest) -> Result<Option<MountEvent>, Status> {
        if req.volume_id.is_empty() || req.staging_target_path.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "volume_id and staging_target_path are required",
            ));
        }
        let removed = {
            let mut st = self.lock();
            if st.published.values().any(|v| *v == req.volume_id) {
                None
            } else {
                Some(st.staged.remove(&req.volume_id))
            }
        };
        let Some(removed) = removed else {
            return Err(Status::new(
                Code::FailedPrecondition,
                format!("volume {} is still published", req.volume_id),
            ));
        };
        Ok(removed.map(|path| MountEvent::Unstaged {
            volume_id: req.volume_id.clone(),
            path,
        }))
    }

    fn apply_publish(&self, req: &NodePublishVolumeRequest) -> Result<Option<MountEvent>, Status> {
        if req.volume_id.is_empty() || req.target_path.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "volume_id and target_path are required",
            ));
        }
        if req.volume_capability.is_none() {
            return Err(Status::new(
                Code::InvalidArgument,
                "volume_capability is required",
            ));
        }
        enum Verdict {
            Done,
            NotStaged,
            Holds(String),
            Applied,
        }
        let needs_stage = self.has_cap(NodeRpcType::StageUnstageVolume);
        let verdict = {
            let mut st = self.lock();
            if needs_stage && st.staged.get(&req.volume_id) != Some(&req.staging_target_path) {
                Verdict::NotStaged
            } else {
                match st.published.get(&req.target_path) {
                    Some(v) if *v == req.volume_id => Verdict::Done,
                    Some(v) => Verdict::Holds(v.clone()),
                    None => {
                        st.published
                            .insert(req.target_path.clone(), req.volume_id.clone());
                        Verdict::Applied
                    }
                }
            }
        };
        match verdict {
            Verdict::Done => Ok(None),
            Verdict::NotStaged => Err(Status::new(
                Code::FailedPrecondition,
                format!(
                    "volume {} is not staged at {:?}",
                    req.volume_id, req.staging_target_path
                ),
            )),
            Verdict::Holds(v) => Err(Status::new(
                Code::AlreadyExists,
                format!("target {} already holds volume {v}", req.target_path),
            )),
            Verdict::Applied => Ok(Some(MountEvent::Published {
                volume_id: req.volume_id.clone(),
                path: req.target_path.clone(),
            })),
        }
    }

    fn apply_unpublish(
        &self,
        req: &NodeUnpublishVolumeRequest,
    ) -> Result<Option<MountEvent>, Status> {
        if req.volume_id.is_empty() || req.target_path.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "volume_id and target_path are required",
            ));
        }
        let mut st = self.lock();
        Ok(st
            .published
            .remove(&req.target_path)
            .map(|_| MountEvent::Unpublished {
                volume_id: req.volume_id.clone(),
                path: req.target_path.clone(),
            }))
    }

    /// Runs a volume op through the fault script: `apply` mutates state and
    /// returns the mount event to fire.
    async fn volume_op(
        &self,
        method: &str,
        volume_id: &str,
        path: &str,
        apply: impl FnOnce() -> Result<Option<MountEvent>, Status>,
    ) -> Result<(), Status> {
        let (fault, _guard) = self.enter(method, volume_id, path);
        let hang_after_apply = matches!(fault, Some(Fault::ApplyThenHang));
        match fault {
            Some(Fault::Fail(code, msg)) => return Err(Status::new(code, msg)),
            Some(Fault::Delay(d)) => tokio::time::sleep(d).await,
            Some(Fault::Hang) => std::future::pending::<()>().await,
            Some(Fault::ApplyThenHang) | None => {}
        }
        if let Some(ev) = apply()? {
            self.fire(&ev);
        }
        if hang_after_apply {
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    async fn identity_op(&self, method: &str) -> Result<(), Status> {
        let (fault, _guard) = self.enter(method, "", "");
        match fault {
            Some(Fault::Fail(code, msg)) => Err(Status::new(code, msg)),
            Some(Fault::Delay(d)) => {
                tokio::time::sleep(d).await;
                Ok(())
            }
            Some(Fault::Hang | Fault::ApplyThenHang) => std::future::pending().await,
            None => Ok(()),
        }
    }
}

impl GrpcHandler for MockCsiDriver {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match method {
            IDENTITY_GET_PLUGIN_INFO
            | IDENTITY_GET_PLUGIN_CAPABILITIES
            | IDENTITY_PROBE
            | NODE_GET_CAPABILITIES
            | NODE_GET_INFO => self.identity_call(method).await,
            _ => self.volume_call(method, &request).await,
        }
    }
}

impl MockCsiDriver {
    async fn identity_call(&self, method: &str) -> Result<Vec<u8>, Status> {
        let cfg = &self.inner.config;
        match method {
            IDENTITY_GET_PLUGIN_INFO => {
                self.identity_op(method).await?;
                Ok(GetPluginInfoResponse {
                    name: cfg.name.clone(),
                    vendor_version: cfg.vendor_version.clone(),
                    manifest: BTreeMap::new(),
                }
                .encode_to_vec())
            }
            IDENTITY_GET_PLUGIN_CAPABILITIES => {
                self.identity_op(method).await?;
                Ok(GetPluginCapabilitiesResponse {
                    capabilities: vec![PluginCapability::service(
                        PluginServiceType::VolumeAccessibilityConstraints,
                    )],
                }
                .encode_to_vec())
            }
            IDENTITY_PROBE => {
                self.identity_op(method).await?;
                Ok(ProbeResponse::default().encode_to_vec())
            }
            NODE_GET_CAPABILITIES => {
                self.identity_op(method).await?;
                Ok(NodeGetCapabilitiesResponse {
                    capabilities: cfg
                        .capabilities
                        .iter()
                        .map(|&c| NodeServiceCapability::rpc(c))
                        .collect(),
                }
                .encode_to_vec())
            }
            NODE_GET_INFO => {
                self.identity_op(method).await?;
                Ok(NodeGetInfoResponse {
                    node_id: cfg.node_id.clone(),
                    max_volumes_per_node: cfg.max_volumes_per_node,
                    accessible_topology: (!cfg.topology.is_empty()).then(|| Topology {
                        segments: cfg.topology.clone(),
                    }),
                }
                .encode_to_vec())
            }
            other => Err(Status::new(
                Code::Unimplemented,
                format!("unknown service method {other}"),
            )),
        }
    }

    async fn volume_call(&self, method: &str, request: &[u8]) -> Result<Vec<u8>, Status> {
        match method {
            NODE_STAGE_VOLUME => {
                let req: NodeStageVolumeRequest = decode(request)?;
                self.lock().stage_requests.push(req.clone());
                self.volume_op(method, &req.volume_id, &req.staging_target_path, || {
                    self.apply_stage(&req)
                })
                .await?;
                Ok(NodeStageVolumeResponse {}.encode_to_vec())
            }
            NODE_UNSTAGE_VOLUME => {
                let req: NodeUnstageVolumeRequest = decode(request)?;
                self.volume_op(method, &req.volume_id, &req.staging_target_path, || {
                    self.apply_unstage(&req)
                })
                .await?;
                Ok(NodeUnstageVolumeResponse {}.encode_to_vec())
            }
            NODE_PUBLISH_VOLUME => {
                let req: NodePublishVolumeRequest = decode(request)?;
                self.lock().publish_requests.push(req.clone());
                self.volume_op(method, &req.volume_id, &req.target_path, || {
                    self.apply_publish(&req)
                })
                .await?;
                Ok(NodePublishVolumeResponse {}.encode_to_vec())
            }
            NODE_UNPUBLISH_VOLUME => {
                let req: NodeUnpublishVolumeRequest = decode(request)?;
                self.volume_op(method, &req.volume_id, &req.target_path, || {
                    self.apply_unpublish(&req)
                })
                .await?;
                Ok(NodeUnpublishVolumeResponse {}.encode_to_vec())
            }
            NODE_GET_VOLUME_STATS => {
                let req: NodeGetVolumeStatsRequest = decode(request)?;
                self.volume_op(method, &req.volume_id, &req.volume_path, || Ok(None))
                    .await?;
                let known = {
                    let st = self.lock();
                    st.published
                        .get(&req.volume_path)
                        .is_some_and(|v| *v == req.volume_id)
                        || st.staged.get(&req.volume_id) == Some(&req.volume_path)
                };
                if !known {
                    return Err(Status::new(
                        Code::NotFound,
                        format!("volume {} not found at {}", req.volume_id, req.volume_path),
                    ));
                }
                Ok(NodeGetVolumeStatsResponse {
                    usage: vec![
                        VolumeUsage {
                            available: 3 << 30,
                            total: 4 << 30,
                            used: 1 << 30,
                            unit: UsageUnit::Bytes.as_i32(),
                        },
                        VolumeUsage {
                            available: 900,
                            total: 1000,
                            used: 100,
                            unit: UsageUnit::Inodes.as_i32(),
                        },
                    ],
                    volume_condition: Some(VolumeCondition {
                        abnormal: false,
                        message: "healthy".to_owned(),
                    }),
                }
                .encode_to_vec())
            }
            NODE_EXPAND_VOLUME => {
                let req: NodeExpandVolumeRequest = decode(request)?;
                self.volume_op(method, &req.volume_id, &req.volume_path, || Ok(None))
                    .await?;
                let bytes = req
                    .capacity_range
                    .as_ref()
                    .map_or(0, |c| c.required_bytes.max(c.limit_bytes));
                Ok(NodeExpandVolumeResponse {
                    capacity_bytes: bytes,
                }
                .encode_to_vec())
            }
            other => Err(Status::new(
                Code::Unimplemented,
                format!("unknown service method {other}"),
            )),
        }
    }
}

/// Mount points mirrored from [`MountEvent`]s (handy as a fake mount table).
#[derive(Clone, Debug, Default)]
pub struct MountMirror {
    mounts: Arc<Mutex<BTreeSet<PathBuf>>>,
}

impl MountMirror {
    /// Empty mirror.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies one event.
    pub fn apply(&self, event: &MountEvent) {
        let mut m = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
        match event {
            MountEvent::Staged { path, .. } | MountEvent::Published { path, .. } => {
                m.insert(PathBuf::from(path));
            }
            MountEvent::Unstaged { path, .. } | MountEvent::Unpublished { path, .. } => {
                m.remove(Path::new(path));
            }
        }
    }

    /// Adds a mount point directly.
    pub fn insert(&self, path: impl Into<PathBuf>) {
        self.mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.into());
    }

    /// Current mount points.
    #[must_use]
    pub fn mount_points(&self) -> BTreeSet<PathBuf> {
        self.mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
