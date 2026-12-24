//! Single integration-test binary for `rustkube-cri-client`: an in-process
//! mock CRI v1 server (`runtime.v1.RuntimeService` + `runtime.v1.ImageService`
//! served by `tonic` on a real Unix domain socket) driving the full pod
//! lifecycle, `cri:<socket>` handler routing, deadline / error propagation,
//! socket path validation and the Astra R1 regressions (handler provenance on
//! a shared socket, privileged sandboxes, pinned mount / image identity,
//! default masked paths, `CONTAINER_UNKNOWN`, an unavailable alternate, and
//! `Status` / `ListImages` / `RemoveImage`) and the Astra R2 regressions
//! (mount host-path invariant, pod user namespaces, cold-start / legacy /
//! reconfigured ownership, handler validation, `ImageSpec.runtime_handler`,
//! pull credentials, `ErrImageNeverPull`, `RuntimeReady`) and the Astra R3
//! regressions (proven user namespaces and handler capability, foreign live
//! sandboxes, `hostPath` staging, descriptor-anchored and owner-scoped
//! staging, staged-mount visibility, retried unstaging, scrubbed pull
//! errors).

#![allow(clippy::expect_used)]
#![allow(clippy::large_futures, clippy::too_many_lines, unreachable_pub)]

use core::convert::Infallible;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rk_kubelet::ErrorKind;
use rk_kubelet::fake::FakeRuntime;
use rk_kubelet::router::Backend;
use rk_kubelet::runtime::{
    ContainerConfig, ContainerRunState, IdMapping, ImageRef, Mount, PodNamespaceModes, PodRuntime,
    RegistryAuth, ResourceLimits, SandboxConfig, SandboxInfo, SecurityConfig, UserNamespaceMapping,
    VolumeHandle, container_id, fnv1a64,
};
use rustkube_cri_client::proto::{
    AttachRequest, AttachResponse, AuthConfig, CgroupDriver, Container, ContainerFilter,
    ContainerState, ContainerStatus, ContainerStatusRequest, ContainerStatusResponse,
    CreateContainerRequest, CreateContainerResponse, ExecRequest, ExecResponse, ExecSyncRequest,
    ExecSyncResponse, Image, ImageStatusRequest, ImageStatusResponse, LinuxRuntimeConfiguration,
    ListContainersRequest, ListContainersResponse, ListImagesRequest, ListImagesResponse,
    ListPodSandboxRequest, ListPodSandboxResponse, NamespaceMode, PodIp, PodSandbox,
    PodSandboxNetworkStatus, PodSandboxState, PodSandboxStatus, PodSandboxStatusRequest,
    PodSandboxStatusResponse, PortForwardRequest, PortForwardResponse, PullImageRequest,
    PullImageResponse, RemoveContainerRequest, RemoveContainerResponse, RemoveImageRequest,
    RemoveImageResponse, RemovePodSandboxRequest, RemovePodSandboxResponse, RunPodSandboxRequest,
    RunPodSandboxResponse, RuntimeCondition, RuntimeConfigRequest, RuntimeConfigResponse,
    RuntimeFeatures, RuntimeHandler, RuntimeHandlerFeatures, RuntimeStatus, StartContainerRequest,
    StartContainerResponse, StatusRequest, StatusResponse, StopContainerRequest,
    StopContainerResponse, StopPodSandboxRequest, StopPodSandboxResponse, UserNamespace,
    VersionRequest, VersionResponse, image_service, runtime_service,
};
use rustkube_cri_client::runtime::{
    ANNOTATION_PRIVILEGED, ANNOTATION_USERNS, DEFAULT_MASKED_PATHS, DEFAULT_READONLY_PATHS,
    LABEL_CONTAINER_ID, LABEL_CONTAINER_NAME, LABEL_MANAGED, LABEL_POD_UID, LABEL_RUNTIME_HANDLER,
    SYSTEMD_DEFAULT_CGROUP_PARENT,
};
use rustkube_cri_client::{
    CriClient, CriEndpoint, CriPodRuntime, CriRuntimeConfig, CriTimeouts, HandlerSpec,
    MountNamespaceProbe, cri_router,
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
        // Kubelet-private (`0700`): volume paths under it are handed to the
        // runtime as is (the mount host-path invariant).
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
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

#[path = "suite/f340_r8.rs"]
mod f340_r8;
#[path = "suite/list_streaming.rs"]
mod list_streaming;

#[derive(Default)]
struct MockState {
    recovery: Option<f340_r8::Recovery>,
    /// The streaming list RPCs (`None` = `Unimplemented`, a runtime
    /// predating them).
    streams: Option<list_streaming::Streams>,
    seq: u64,
    sandboxes: BTreeMap<String, PodSandbox>,
    sandbox_ips: HashMap<String, String>,
    containers: BTreeMap<String, (Container, ContainerStatus)>,
    images: Vec<Image>,
    /// What `PullImage` of a reference stores instead of the real content
    /// (a registry serving other bytes than the kubelet authorized).
    pull_serves: HashMap<String, Image>,
    calls: Vec<String>,
    faults: HashMap<String, VecDeque<Status>>,
    delays: HashMap<String, VecDeque<Duration>>,
    run_requests: Vec<RunPodSandboxRequest>,
    create_requests: Vec<CreateContainerRequest>,
    pull_requests: Vec<PullImageRequest>,
    image_status_requests: Vec<ImageStatusRequest>,
    /// `Status` reports `RuntimeReady: false`.
    not_ready: bool,
    /// `private/…` pulls succeed with exactly this `(username, password)`.
    registry_creds: Option<(String, String)>,
    /// Remote handlers (besides `kata`) whose `Status` features report
    /// `user_namespaces: true`.
    userns_handlers: Vec<String>,
    /// `PodSandboxStatus` omits the sandbox's namespace options (a runtime
    /// that ignored `userns_options`).
    hide_sandbox_namespaces: bool,
    /// Namespace options each sandbox was run with.
    sandbox_ns: HashMap<String, rustkube_cri_client::proto::NamespaceOption>,
    /// A denied pull echoes the request's credential in its error.
    pull_echoes_auth: bool,
    /// `RuntimeConfig` answer (`None` = `Unimplemented`, a runtime
    /// predating the RPC).
    runtime_config: Option<RuntimeConfigResponse>,
    /// Override for `StatusResponse.features` (`None` uses default `supplemental_groups_policy: true`).
    status_features: Option<Option<RuntimeFeatures>>,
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

/// `true` if `r` names `img` (id, tag or repo digest).
fn names(img: &Image, r: &str) -> bool {
    img.id == r || img.repo_tags.iter().any(|t| t == r) || img.repo_digests.iter().any(|d| d == r)
}

fn fake_digest(s: &str) -> String {
    let h = fnv1a64(&[s.as_bytes()]);
    format!("sha256:{h:016x}{h:016x}{h:016x}{h:016x}")
}

/// A canonical, pinned volume root at `dir` (as the kubelet hands it over).
fn pinned_volume(dir: &Path) -> VolumeHandle {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .expect("volume dir");
    VolumeHandle::new(OwnedFd::from(
        std::fs::File::open(dir).expect("open volume"),
    ))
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

    /// Stores image `tag` whose content is `digest_ref` (`repo@sha256:…`).
    fn add_image(&self, tag: &str, digest_ref: &str) {
        self.st().images.push(Image {
            id: fake_digest(digest_ref),
            repo_tags: vec![tag.to_owned()],
            repo_digests: vec![digest_ref.to_owned()],
            size: 1,
            ..Image::default()
        });
    }

    /// `PullImage` of `r` stores `img` (other content than requested).
    fn serve_on_pull(&self, r: &str, img: Image) {
        self.st().pull_serves.insert(r.to_owned(), img);
    }

    fn image(&self, r: &str) -> Option<Image> {
        self.st().images.iter().find(|i| names(i, r)).cloned()
    }

    /// Forces a container's reported state (e.g. `CONTAINER_UNKNOWN`).
    fn set_state(&self, cri_id: &str, state: ContainerState, exit_code: i32) {
        let mut st = self.st();
        if let Some((c, s)) = st.containers.get_mut(cri_id) {
            c.state = state as i32;
            s.state = state as i32;
            s.exit_code = exit_code;
        }
    }

    fn status(&self, r: StatusRequest) -> Result<StatusResponse, Status> {
        let cond = |t: &str| RuntimeCondition {
            r#type: t.to_owned(),
            status: true,
            reason: String::new(),
            message: String::new(),
        };
        let (userns, not_ready, status_features) = {
            let st = self.st();
            (st.userns_handlers.clone(), st.not_ready, st.status_features)
        };
        let handler = |n: &str| RuntimeHandler {
            name: n.to_owned(),
            features: Some(RuntimeHandlerFeatures {
                recursive_read_only_mounts: true,
                user_namespaces: n == "kata" || userns.iter().any(|h| h == n),
            }),
        };
        Ok(StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![
                    RuntimeCondition {
                        status: !not_ready,
                        ..cond("RuntimeReady")
                    },
                    cond("NetworkReady"),
                ],
            }),
            info: if r.verbose {
                BTreeMap::from([("config".to_owned(), "{}".to_owned())])
            } else {
                BTreeMap::new()
            },
            runtime_handlers: vec![handler(""), handler("runc"), handler("kata")],
            features: match status_features {
                Some(override_features) => override_features,
                None => Some(RuntimeFeatures {
                    supplemental_groups_policy: true,
                    user_namespaces_host_network: false,
                    mount_options: false,
                }),
            },
        })
    }

    fn list_images(&self, r: ListImagesRequest) -> Result<ListImagesResponse, Status> {
        let want = r.filter.and_then(|f| f.image).map(|i| i.image);
        let images = self
            .st()
            .images
            .iter()
            .filter(|i| want.as_deref().is_none_or(|w| names(i, w)))
            .cloned()
            .collect();
        Ok(ListImagesResponse { images })
    }

    fn remove_image(&self, r: RemoveImageRequest) -> Result<RemoveImageResponse, Status> {
        let name = r.image.unwrap_or_default().image;
        // Absent images are success (upstream runtimes).
        self.st().images.retain(|i| !names(i, &name));
        Ok(RemoveImageResponse {})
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

    fn runtime_config(&self, _r: RuntimeConfigRequest) -> Result<RuntimeConfigResponse, Status> {
        self.st()
            .runtime_config
            .ok_or_else(|| Status::unimplemented("unknown method RuntimeConfig"))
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
                metadata: cfg.metadata.clone(),
                state: PodSandboxState::SandboxReady as i32,
                created_at: now_ns(),
                labels: cfg.labels.clone(),
                annotations: cfg.annotations,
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
        let linux = (!st.hide_sandbox_namespaces).then(|| {
            rustkube_cri_client::proto::LinuxPodSandboxStatus {
                namespaces: Some(rustkube_cri_client::proto::Namespace {
                    options: st.sandbox_ns.get(&sb.id).cloned(),
                }),
            }
        });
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
                linux,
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
        if !st.images.iter().any(|i| names(i, &image.image)) {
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
            mounts: cfg.mounts.clone(),
            log_path: cfg.log_path,
            ..ContainerStatus::default()
        };
        if let Some(recovery) = &mut st.recovery {
            recovery.created(&c, &s);
        }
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
        let debugger = c.metadata.as_ref().is_some_and(|m| m.name == "debugger");
        if debugger && st.recovery.as_mut().is_some_and(f340_r8::Recovery::started) {
            st.containers.remove(&r.container_id);
            return Err(Status::unavailable("reply lost after debugger ran"));
        }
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
            "Completed".clone_into(&mut s.reason);
            s.finished_at = now_ns();
        }
        Ok(StopContainerResponse {})
    }

    fn remove_container(
        &self,
        r: RemoveContainerRequest,
    ) -> Result<RemoveContainerResponse, Status> {
        let mut st = self.st();
        if let Some(recovery) = &mut st.recovery {
            recovery.removing(&r.container_id);
        }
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
        self.st().image_status_requests.push(r.clone());
        let name = r.image.unwrap_or_default().image;
        Ok(ImageStatusResponse {
            image: self.image(&name),
            info: BTreeMap::new(),
        })
    }

    /// Stores the content of `r` (a tag or `repo@digest`) and returns its id
    /// (`PullImageResponse.image_ref` == `Image.id`).
    fn pull_image(&self, r: PullImageRequest) -> Result<PullImageResponse, Status> {
        let name = r.image.clone().unwrap_or_default().image;
        let mut st = self.st();
        if name.starts_with("private/") {
            let given = r
                .auth
                .as_ref()
                .map(|a| (a.username.clone(), a.password.clone()));
            if st.registry_creds.is_none() || given != st.registry_creds {
                if st.pull_echoes_auth {
                    let a = r.auth.unwrap_or_default();
                    return Err(Status::unauthenticated(format!(
                        "pull access denied: registry rejected user {:?} password {:?} identity token {:?} registry token {:?} (Authorization: Basic {}; Bearer {})",
                        a.username,
                        a.password,
                        a.identity_token,
                        a.registry_token,
                        a.auth,
                        a.registry_token
                    )));
                }
                return Err(Status::unauthenticated("pull access denied"));
            }
        }
        let img = st.pull_serves.get(&name).cloned().unwrap_or_else(|| {
            let repo = name.split_once('@').map_or(name.as_str(), |(r, _)| r);
            let digest_ref = if name.contains('@') {
                name.clone()
            } else {
                format!("{repo}@{}", fake_digest(&name))
            };
            Image {
                id: fake_digest(&digest_ref),
                repo_tags: if name.contains('@') {
                    Vec::new()
                } else {
                    vec![name.clone()]
                },
                repo_digests: vec![digest_ref],
                size: 1,
                ..Image::default()
            }
        });
        let image_ref = img.id.clone();
        match st.images.iter_mut().find(|i| i.id == img.id) {
            Some(have) => {
                have.repo_tags.extend(img.repo_tags);
                have.repo_digests.extend(img.repo_digests);
            }
            None => st.images.push(img),
        }
        st.pull_requests.push(r);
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
        runtime_service::STATUS => unary(mock, &path, Call::Sync(Mock::status), req).await,
        runtime_service::RUNTIME_CONFIG => {
            unary(mock, &path, Call::Sync(Mock::runtime_config), req).await
        }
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
        runtime_service::STREAM_POD_SANDBOXES => {
            list_streaming::serve(mock, &path, Mock::list_pod_sandbox, req).await
        }
        runtime_service::STREAM_CONTAINERS => {
            list_streaming::serve(mock, &path, Mock::list_containers, req).await
        }
        image_service::STREAM_IMAGES => {
            list_streaming::serve(mock, &path, Mock::list_images, req).await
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
        image_service::LIST_IMAGES => unary(mock, &path, Call::Sync(Mock::list_images), req).await,
        image_service::REMOVE_IMAGE => {
            unary(mock, &path, Call::Sync(Mock::remove_image), req).await
        }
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
        private_root: log_root.to_path_buf(),
        staging_root: log_root.join("cri-staging"),
        allow_windows_host_process: false,
        vm_mount_translator: None,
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
        ..SandboxConfig::default()
    }
}

/// The kubelet-authorized digest of the test image.
const BUSYBOX_ID: &str = "docker.io/library/busybox@sha256:abc";
const BUSYBOX_TAG: &str = "docker.io/library/busybox:1.36";

/// The pinned volume directory of container `name` of pod `uid`.
fn volume_dir(log_root: &Path, uid: &str, name: &str) -> PathBuf {
    log_root.join(format!("vol-{uid}-{name}"))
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
            image: BUSYBOX_TAG.to_owned(),
            image_id: BUSYBOX_ID.to_owned(),
            ..ImageRef::default()
        },
        image_pull_policy: "IfNotPresent".to_owned(),
        pull_auth: None,
        argv: vec!["sh".to_owned(), "-c".to_owned(), "sleep 3600".to_owned()],
        env: vec![("A".to_owned(), "1".to_owned())],
        working_dir: "/work".to_owned(),
        devices: Vec::new(),
        mounts: vec![Mount {
            host_path: volume_dir(log_root, uid, name),
            root: Some(pinned_volume(&volume_dir(log_root, uid, name))),
            sub_path: String::new(),
            container_path: "/data".to_owned(),
            read_only: true,
            non_recursive_read_only: false,
            atomic_writer: false,
            // A kubelet-materialised volume beneath the private root.
            kubelet_managed: true,
            create_missing_sub_path: true,
            is_host_path: false,
            propagation: Default::default(),
        }],
        security: SecurityConfig {
            uid: 1000,
            gid: 2000,
            groups: vec![3000],
            readonly_rootfs: true,
            no_new_privs: true,
            privileged: false,
            capabilities: 1 << 10,
            unmasked_proc_mount: false,
            ..SecurityConfig::default()
        },
        resources: ResourceLimits {
            memory_max: 64 << 20,
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            pids_max: 64,
            ..ResourceLimits::default()
        },
        log_path: log_path.to_string_lossy().into_owned(),
        stdin: false,
        stdin_once: false,
        tty: false,
        pid_target: None,
        pod_namespaces: Some(PodNamespaceModes::default()),
        stop_signal: None,
        oom_score_adj: None,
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
    rt.create_sandbox(&sandbox(uid, rt.handler()))
        .await
        .expect("sandbox");
    rt.create_sandbox(&sandbox(uid, rt.handler()))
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
        Some(BUSYBOX_ID),
        "pulled by the kubelet-authorized digest, never the mutable tag"
    );
    let create = srv
        .mock
        .st()
        .create_requests
        .first()
        .cloned()
        .expect("create");
    let cc = create.config.expect("container config");
    let pinned = srv.mock.image(BUSYBOX_ID).expect("pulled image");
    let spec = cc.image.clone().expect("image spec");
    assert_eq!(spec.image, pinned.id, "created from the verified image id");
    assert_eq!(spec.user_specified_image, BUSYBOX_TAG);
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
    assert_eq!(
        Path::new(&mount.host_path),
        volume_dir(logs.path(), uid, "app")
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
    assert!(
        DEFAULT_MASKED_PATHS
            .iter()
            .all(|p| sec.masked_paths.iter().any(|m| m == p))
    );
    assert_eq!(sec.readonly_paths, DEFAULT_READONLY_PATHS);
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
    rt.create_sandbox(&sandbox(uid, rt.handler()))
        .await
        .expect("recreate");
    rt.stop_sandbox(uid, Duration::ZERO).await.expect("stop");
    rt.create_sandbox(&sandbox(uid, rt.handler()))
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
    let mut sb = sandbox("uid-h", rt.handler());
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
    // Containers get the sandbox's verified namespaces (its status checked
    // against the Pod's requested modes).
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let c = ContainerConfig {
        pod_namespaces: Some(PodNamespaceModes {
            host_network: true,
            share_pid: true,
            ..PodNamespaceModes::default()
        }),
        ..container("uid-h", "app", logs.path())
    };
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

/// Conformance `HostPort … same hostPort but different hostIP and
/// protocol`: a CRI runtime receives exactly the kubelet-validated
/// `(host_ip, host_port, container_port, protocol)` forwards in
/// `RunPodSandbox`, and `CreateContainer` carries the very same sandbox
/// `port_mappings` (rebuilt from the sandbox record, never re-derived).
#[tokio::test]
async fn host_port_mappings_reach_run_pod_sandbox_and_create_container() {
    use rk_kubelet::runtime::{HostPortMapping, PortProtocol};
    use rustkube_cri_client::proto::{PortMapping, Protocol};
    let mut srv = MockServer::start("ports").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    let mut sb = sandbox("uid-p", rt.handler());
    sb.port_mappings = vec![
        HostPortMapping {
            host_port: 54323,
            container_port: 8080,
            protocol: PortProtocol::Tcp,
            host_ip: "127.0.0.1".to_owned(),
        },
        HostPortMapping {
            host_port: 54323,
            container_port: 8080,
            protocol: PortProtocol::Udp,
            host_ip: "192.168.104.4".to_owned(),
        },
        HostPortMapping {
            host_port: 9000,
            container_port: 9001,
            protocol: PortProtocol::Sctp,
            host_ip: String::new(),
        },
    ];
    rt.create_sandbox(&sb).await.expect("sandbox");
    let want = vec![
        PortMapping {
            protocol: Protocol::Tcp as i32,
            container_port: 8080,
            host_port: 54323,
            host_ip: "127.0.0.1".to_owned(),
        },
        PortMapping {
            protocol: Protocol::Udp as i32,
            container_port: 8080,
            host_port: 54323,
            host_ip: "192.168.104.4".to_owned(),
        },
        PortMapping {
            protocol: Protocol::Sctp as i32,
            container_port: 9001,
            host_port: 9000,
            host_ip: String::new(),
        },
    ];
    let run = srv.mock.st().run_requests.first().cloned().expect("run");
    assert_eq!(run.config.expect("config").port_mappings, want);
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let c = container("uid-p", "app", logs.path());
    rt.create_container(&c).await.expect("create");
    let create = srv
        .mock
        .st()
        .create_requests
        .first()
        .cloned()
        .expect("create");
    assert_eq!(
        create.sandbox_config.expect("sandbox config").port_mappings,
        want
    );
    // A sandbox without forwards carries none.
    let plain = sandbox("uid-q", rt.handler());
    rt.create_sandbox(&plain).await.expect("plain sandbox");
    let run = srv.mock.st().run_requests.get(1).cloned().expect("run");
    assert!(run.config.expect("config").port_mappings.is_empty());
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
        .create_sandbox(&sandbox("u1", rt.handler()))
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
        .create_sandbox(&sandbox("u1", rt.handler()))
        .await
        .expect_err("invalid");
    assert_eq!(e.kind(), ErrorKind::Invalid);
    rt.create_sandbox(&sandbox("u1", rt.handler()))
        .await
        .expect("recovers");

    // Image pull failures surface; nothing is created.
    let mut c = container("u1", "app", logs.path());
    c.image.image = "private/app:1".to_owned();
    c.image.image_id = "private/app@sha256:abc".to_owned();
    let e = rt.create_container(&c).await.expect_err("pull denied");
    assert!(e.detail().contains("Unauthenticated"), "{e}");
    assert_eq!(srv.mock.count("CreateContainer"), 0);

    // Missing read-only subPath mounts and stray log paths fail closed before
    // the runtime.
    let mut c = container("u1", "app", logs.path());
    if let Some(m) = c.mounts.first_mut() {
        m.sub_path = "nested".to_owned();
        m.read_only = true;
    }
    let e = rt
        .create_container(&c)
        .await
        .expect_err("ro missing subPath");
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(!volume_dir(logs.path(), "u1", "app").join("nested").exists());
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

// ============================================================================
// Astra R1 regressions
// ============================================================================

/// A backend serving `RuntimeClass` handler `name` on `srv`'s socket with
/// remote handler `remote`.
fn shared_backend(srv: &MockServer, name: &str, remote: &str, logs: &Path) -> CriPodRuntime {
    let spec = HandlerSpec::parse(&format!("{name}={}#{remote}", srv.handler())).expect("spec");
    CriPodRuntime::connect_named(spec.handler, spec.endpoint, runtime_config(logs))
        .expect("connect")
}

fn uids(v: &[rk_kubelet::runtime::SandboxInfo]) -> Vec<&str> {
    v.iter().map(|s| s.pod_uid.as_str()).collect()
}

/// Blocker 3: two handlers on ONE CRI socket never list, reuse, adopt or
/// remove each other's sandboxes / containers — also after a restart and
/// against a forged provenance label.
#[tokio::test]
async fn handlers_sharing_one_socket_never_claim_each_other() {
    let mut srv = MockServer::start("shared").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let fast = shared_backend(&srv, "fast", "runc", logs.path());
    let kata = shared_backend(&srv, "kata", "kata", logs.path());

    fast.create_sandbox(&sandbox("p1", "fast"))
        .await
        .expect("p1");
    kata.create_sandbox(&sandbox("p2", "kata"))
        .await
        .expect("p2");
    assert_eq!(uids(&fast.list_sandboxes().await.expect("list")), ["p1"]);
    assert_eq!(uids(&kata.list_sandboxes().await.expect("list")), ["p2"]);
    assert!(kata.pod_sandbox("p1", "kata").await.expect("p1").is_none());
    let p1 = fast
        .pod_sandbox("p1", "fast")
        .await
        .expect("p1")
        .expect("own");
    assert_eq!(p1.runtime_handler.as_deref(), Some("fast"));

    // A pod moved to another handler never runs beside the other handler's
    // live sandbox (Astra R3 P1-5), never claims it, and once that one is
    // stopped gets its own sandbox with a fresh, unique attempt.
    fast.create_sandbox(&sandbox("p3", "fast"))
        .await
        .expect("fast p3");
    let e = kata
        .create_sandbox(&sandbox("p3", "kata"))
        .await
        .expect_err("fast's p3 is still live");
    assert!(e.to_string().contains("second live sandbox"), "{e}");
    fast.stop_sandbox("p3", Duration::ZERO)
        .await
        .expect("stop fast p3");
    kata.create_sandbox(&sandbox("p3", "kata"))
        .await
        .expect("kata p3");
    let runs: Vec<(String, u32, Option<String>)> = srv
        .mock
        .st()
        .run_requests
        .iter()
        .filter_map(|r| {
            let cfg = r.config.as_ref()?;
            let meta = cfg.metadata.as_ref()?;
            (meta.uid == "p3").then(|| {
                (
                    r.runtime_handler.clone(),
                    meta.attempt,
                    cfg.labels.get(LABEL_RUNTIME_HANDLER).cloned(),
                )
            })
        })
        .collect();
    assert_eq!(
        runs,
        [
            ("runc".to_owned(), 0, Some("fast".to_owned())),
            ("kata".to_owned(), 1, Some("kata".to_owned())),
        ]
    );

    // Containers are scoped the same way.
    let c = container("p1", "app", logs.path());
    fast.create_container(&c).await.expect("create");
    assert!(kata.list_containers(None).await.expect("list").is_empty());
    assert!(
        kata.list_containers(Some("p1"))
            .await
            .expect("list")
            .is_empty()
    );
    kata.stop_container(&c.id, Duration::ZERO)
        .await
        .expect("not ours: no-op");
    assert_eq!(srv.mock.count("StopContainer"), 0);

    // A sandbox claiming the kata label but run by another remote handler is
    // not kata's.
    let client = CriClient::connect(srv.endpoint(), fast_timeouts()).expect("client");
    let forged = rustkube_cri_client::proto::PodSandboxConfig {
        labels: BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_RUNTIME_HANDLER.to_owned(), "kata".to_owned()),
            (LABEL_POD_UID.to_owned(), "p9".to_owned()),
        ]),
        ..rustkube_cri_client::proto::PodSandboxConfig::default()
    };
    client
        .run_pod_sandbox(forged, "runc")
        .await
        .expect("forged sandbox");

    // Restart: fresh backends rediscover exactly their own pods.
    let fast = shared_backend(&srv, "fast", "runc", logs.path());
    let kata = shared_backend(&srv, "kata", "kata", logs.path());
    assert_eq!(
        uids(&fast.list_sandboxes().await.expect("list")),
        ["p1", "p3"]
    );
    assert_eq!(
        uids(&kata.list_sandboxes().await.expect("list")),
        ["p2", "p3"]
    );
    assert!(kata.pod_sandbox("p9", "kata").await.expect("p9").is_none());
    assert_eq!(
        fast.list_containers(None)
            .await
            .expect("list")
            .iter()
            .map(|i| i.id.as_str())
            .collect::<Vec<_>>(),
        [c.id.as_str()]
    );
    kata.remove_sandbox("p1").await.expect("not ours: no-op");
    kata.remove_sandbox("p3").await.expect("kata p3");
    let left: Vec<Option<String>> = srv
        .mock
        .st()
        .sandboxes
        .values()
        .filter(|s| s.labels.get(LABEL_POD_UID).map(String::as_str) == Some("p3"))
        .map(|s| s.labels.get(LABEL_RUNTIME_HANDLER).cloned())
        .collect();
    assert_eq!(left, [Some("fast".to_owned())], "fast's p3 survives");
    assert_eq!(srv.mock.st().sandboxes.len(), 4);
    srv.stop().await;
}

/// Blocker 9: a pod with a privileged container gets a privileged sandbox
/// (containerd refuses a privileged container in an unprivileged one), and
/// containers created later see it in `sandbox_config`.
#[tokio::test]
async fn privileged_pods_request_a_privileged_sandbox() {
    let mut srv = MockServer::start("priv").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("plain", rt.handler()))
        .await
        .expect("plain");
    let mut sb = sandbox("priv", rt.handler());
    sb.privileged = true;
    rt.create_sandbox(&sb).await.expect("privileged");
    let privileged: Vec<bool> = srv
        .mock
        .st()
        .run_requests
        .iter()
        .map(|r| {
            r.config
                .as_ref()
                .and_then(|c| c.linux.as_ref())
                .and_then(|l| l.security_context.as_ref())
                .is_some_and(|s| s.privileged)
        })
        .collect();
    assert_eq!(privileged, [false, true]);
    let run = srv.mock.st().run_requests.get(1).cloned().expect("run");
    assert_eq!(
        run.config
            .as_ref()
            .and_then(|c| c.annotations.get(ANNOTATION_PRIVILEGED))
            .map(String::as_str),
        Some("true")
    );

    let mut c = container("priv", "app", logs.path());
    c.security.privileged = true;
    rt.create_container(&c).await.expect("privileged container");
    let create = srv
        .mock
        .st()
        .create_requests
        .first()
        .cloned()
        .expect("create");
    let sandbox_privileged = create
        .sandbox_config
        .and_then(|s| s.linux)
        .and_then(|l| l.security_context)
        .is_some_and(|s| s.privileged);
    assert!(
        sandbox_privileged,
        "rebuilt sandbox config stays privileged"
    );
    let sec = create
        .config
        .and_then(|c| c.linux)
        .and_then(|l| l.security_context)
        .expect("security");
    assert!(sec.privileged && sec.capabilities.is_none());
    srv.stop().await;
}

/// Blocker 6: the image the runtime runs is the digest the kubelet
/// authorized — a re-pointed tag or a registry serving other content is
/// refused, and `Never` / `Always` are honored.
#[tokio::test]
async fn image_identity_and_pull_policy_are_pinned() {
    const EVIL: &str = "docker.io/library/busybox@sha256:e7e7";
    let mut srv = MockServer::start("image").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");

    // `Never` without a local copy: ErrImageNeverPull, nothing pulled.
    let mut c = container("u", "app", logs.path());
    c.image_pull_policy = "Never".to_owned();
    let e = rt.create_container(&c).await.expect_err("absent");
    assert_eq!(e.kind(), ErrorKind::ImageNeverPull, "{e}");
    assert!(e.detail().contains("pull policy of Never"), "{e}");

    // The tag now names other content: `Never` refuses it ...
    srv.mock.add_image(BUSYBOX_TAG, EVIL);
    let e = rt.create_container(&c).await.expect_err("re-pointed tag");
    // Astra R2 P2-1: a `Never` mismatch is upstream's `ErrImageNeverPull`.
    assert_eq!(e.kind(), ErrorKind::ImageNeverPull, "{e}");
    assert!(
        e.detail().contains("not the image the kubelet authorized"),
        "{e}"
    );
    assert_eq!(srv.mock.count("PullImage"), 0);
    assert_eq!(srv.mock.count("CreateContainer"), 0);

    // ... a registry serving other bytes for the digest is refused ...
    srv.mock.serve_on_pull(
        BUSYBOX_ID,
        Image {
            id: fake_digest(EVIL),
            repo_digests: vec![EVIL.to_owned()],
            ..Image::default()
        },
    );
    c.image_pull_policy = "IfNotPresent".to_owned();
    let e = rt.create_container(&c).await.expect_err("wrong content");
    assert_eq!(e.kind(), ErrorKind::Image, "{e}");
    assert_eq!(srv.mock.count("PullImage"), 1);
    assert_eq!(srv.mock.count("CreateContainer"), 0);

    // ... and the authorized digest is pulled by digest, never by tag.
    srv.mock.st().pull_serves.clear();
    rt.create_container(&c).await.expect("authorized digest");
    let pulled: Vec<String> = srv
        .mock
        .st()
        .pull_requests
        .iter()
        .filter_map(|r| r.image.as_ref().map(|i| i.image.clone()))
        .collect();
    assert_eq!(pulled, [BUSYBOX_ID, BUSYBOX_ID]);
    let good = srv.mock.image(BUSYBOX_ID).expect("authorized image");
    assert_ne!(good.id, fake_digest(EVIL));
    let create = srv
        .mock
        .st()
        .create_requests
        .first()
        .cloned()
        .expect("create");
    assert_eq!(
        create.config.and_then(|c| c.image).map(|i| i.image),
        Some(good.id.clone())
    );

    // `Never` now finds it locally; `Always` pulls again although present.
    let mut c2 = container("u", "never", logs.path());
    c2.image_pull_policy = "Never".to_owned();
    rt.create_container(&c2).await.expect("never, present");
    assert_eq!(srv.mock.count("PullImage"), 2);
    let mut c3 = container("u", "always", logs.path());
    c3.image_pull_policy = "Always".to_owned();
    rt.create_container(&c3).await.expect("always");
    assert_eq!(srv.mock.count("PullImage"), 3);
    srv.stop().await;
}

/// Blocker 4: the CRI mount source is the pinned volume — proven at create
/// and again right before start; unpinned roots, symlinks and replaced
/// directories are refused.
#[tokio::test]
async fn mounts_keep_the_pinned_volume_identity() {
    let mut srv = MockServer::start("mounts").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    let expect_volume = |e: rk_kubelet::Error| {
        assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
    };

    // No pinned root.
    let mut c = container("u", "unpinned", logs.path());
    if let Some(m) = c.mounts.first_mut() {
        m.root = None;
    }
    expect_volume(rt.create_container(&c).await.expect_err("unpinned"));

    // Replaced by another directory after pinning.
    let c = container("u", "swapped", logs.path());
    let dir = volume_dir(logs.path(), "u", "swapped");
    std::fs::rename(&dir, logs.path().join("swapped-old")).expect("rename");
    std::fs::create_dir(&dir).expect("impostor");
    expect_volume(rt.create_container(&c).await.expect_err("replaced"));

    // Replaced by a symlink to the original.
    let c = container("u", "linked", logs.path());
    let dir = volume_dir(logs.path(), "u", "linked");
    let moved = logs.path().join("linked-real");
    std::fs::rename(&dir, &moved).expect("rename");
    std::os::unix::fs::symlink(&moved, &dir).expect("symlink");
    expect_volume(rt.create_container(&c).await.expect_err("symlink"));
    assert_eq!(srv.mock.count("CreateContainer"), 0);

    // Replaced between create and start: refuse until worker cleanup.
    let c = container("u", "late", logs.path());
    rt.create_container(&c).await.expect("create");
    let dir = volume_dir(logs.path(), "u", "late");
    std::fs::rename(&dir, logs.path().join("late-old")).expect("rename");
    std::fs::create_dir(&dir).expect("impostor");
    expect_volume(rt.start_container(&c.id).await.expect_err("replaced"));
    expect_volume(rt.start_container(&c.id).await.expect_err("still replaced"));
    assert_eq!(srv.mock.count("StartContainer"), 0);
    assert_eq!(srv.mock.count("RemoveContainer"), 0);
    rt.remove_container(&c.id).await.expect("worker cleanup");
    assert_eq!(srv.mock.count("RemoveContainer"), 1);
    assert!(
        rt.list_containers(Some("u"))
            .await
            .expect("list")
            .is_empty()
    );

    // Intact: created and started.
    let ok = container("u", "ok", logs.path());
    rt.create_container(&ok).await.expect("create");
    rt.start_container(&ok.id).await.expect("start");

    // Kubelet restart between create and start: the pin is gone, so a
    // container with mounts must be recreated rather than started blind.
    let orphan = container("u", "orphan", logs.path());
    rt.create_container(&orphan).await.expect("create");
    let restarted =
        CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    expect_volume(
        restarted
            .start_container(&orphan.id)
            .await
            .expect_err("unpinned"),
    );
    assert_eq!(srv.mock.count("StartContainer"), 1);
    srv.stop().await;
}

/// The security context of the `n`-th `CreateContainer` request.
fn created_security(
    srv: &MockServer,
    n: usize,
) -> rustkube_cri_client::proto::LinuxContainerSecurityContext {
    srv.mock
        .st()
        .create_requests
        .get(n)
        .and_then(|r| r.config.as_ref()?.linux.as_ref()?.security_context.clone())
        .expect("security context")
}

fn userns_mapping(host: u32) -> UserNamespaceMapping {
    let ids = vec![IdMapping {
        host_id: host,
        container_id: 0,
        length: 65_536,
    }];
    UserNamespaceMapping {
        uids: ids.clone(),
        gids: ids,
    }
}

/// Blocker 5 + Astra R2 P1-2: default masked / readonly `/proc` paths;
/// `procMount: Unmasked` only inside a pod user namespace whose mapping
/// reaches the runtime (`NamespaceOption.userns_options`, sandbox and
/// container), and `hostUsers: false` without a valid mapping fails closed
/// before the runtime is contacted.
#[tokio::test]
async fn unmasked_proc_mount_requires_a_propagated_user_namespace() {
    let mut srv = MockServer::start("procmount").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");

    // Host user namespace: default masks; `Unmasked` is refused.
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    rt.create_container(&container("u", "default", logs.path()))
        .await
        .expect("default");
    let sec = created_security(&srv, 0);
    assert!(
        DEFAULT_MASKED_PATHS
            .iter()
            .all(|p| sec.masked_paths.iter().any(|m| m == p))
    );
    assert_eq!(sec.readonly_paths.len(), DEFAULT_READONLY_PATHS.len());
    assert!(
        sec.namespace_options
            .is_some_and(|n| n.userns_options.is_none()),
        "host user namespace"
    );
    let mut c = container("u", "unmasked", logs.path());
    c.security.unmasked_proc_mount = true;
    let e = rt.create_container(&c).await.expect_err("no userns");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    assert!(e.detail().contains("user namespace"), "{e}");
    assert_eq!(srv.mock.count("CreateContainer"), 1);

    // `hostUsers: false` without (or with an invalid) mapping: refused
    // before `RunPodSandbox`.
    let mut required = sandbox("req", rt.handler());
    required.user_namespace_required = true;
    let e = rt.create_sandbox(&required).await.expect_err("no mapping");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    let mut root = sandbox("root", rt.handler());
    root.user_namespace = Some(userns_mapping(0));
    let e = rt.create_sandbox(&root).await.expect_err("maps host root");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    assert_eq!(srv.mock.count("RunPodSandbox"), 1);

    // A valid mapping reaches the sandbox and every container.
    let mapping = userns_mapping(100_000);
    let want = UserNamespace {
        mode: NamespaceMode::Pod as i32,
        uids: vec![rustkube_cri_client::proto::IdMapping {
            host_id: 100_000,
            container_id: 0,
            length: 65_536,
        }],
        gids: vec![rustkube_cri_client::proto::IdMapping {
            host_id: 100_000,
            container_id: 0,
            length: 65_536,
        }],
    };
    let mut userns = sandbox("userns", rt.handler());
    userns.user_namespace_required = true;
    userns.user_namespace = Some(mapping.clone());
    // Astra R3 P1-4: the (default) remote handler does not report
    // `user_namespaces`: refused before `RunPodSandbox`.
    let e = rt
        .create_sandbox(&userns)
        .await
        .expect_err("handler without user-namespace support");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    assert!(e.detail().contains("user-namespace support"), "{e}");
    assert_eq!(srv.mock.count("RunPodSandbox"), 1);
    srv.mock.st().userns_handlers.push(String::new());
    rt.create_sandbox(&userns).await.expect("userns sandbox");
    let run = srv.mock.st().run_requests.get(1).cloned().expect("run");
    let cfg = run.config.expect("config");
    assert!(cfg.annotations.contains_key(ANNOTATION_USERNS));
    let ns = cfg
        .linux
        .and_then(|l| l.security_context)
        .and_then(|s| s.namespace_options)
        .expect("sandbox ns");
    assert_eq!(ns.userns_options.as_ref(), Some(&want));
    let mut c = container("userns", "unmasked", logs.path());
    c.security.unmasked_proc_mount = true;
    rt.create_container(&c).await.expect("unmasked in a userns");
    let sec = created_security(&srv, 1);
    assert!(sec.masked_paths.is_empty() && sec.readonly_paths.is_empty());
    assert_eq!(
        sec.namespace_options.and_then(|n| n.userns_options),
        Some(want.clone())
    );
    let create = srv
        .mock
        .st()
        .create_requests
        .get(1)
        .cloned()
        .expect("create");
    let sandbox_ns = create
        .sandbox_config
        .and_then(|s| s.linux)
        .and_then(|l| l.security_context)
        .and_then(|s| s.namespace_options)
        .and_then(|n| n.userns_options);
    assert_eq!(sandbox_ns, Some(want), "rebuilt sandbox config keeps it");
    srv.stop().await;
}

/// Astra R3 P1-4 / P1-3: the `procMount: Unmasked` gate, sandbox reuse
/// and the reported [`SandboxInfo::user_namespace`] trust a pod user
/// namespace only when the handler affirmatively supports user namespaces
/// *and* the runtime reports exactly the recorded mapping — never the
/// client's own annotation alone.
#[tokio::test]
async fn user_namespaces_are_proven_by_handler_capability_and_runtime_status() {
    let mut srv = MockServer::start("usernsproof").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    srv.mock.st().userns_handlers.push(String::new());
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    let mapping = userns_mapping(200_000);
    let mut userns = sandbox("p", rt.handler());
    userns.user_namespace_required = true;
    userns.user_namespace = Some(mapping.clone());
    rt.create_sandbox(&userns).await.expect("userns sandbox");
    let seen = rt
        .pod_sandbox("p", rt.handler())
        .await
        .expect("observe")
        .expect("p");
    assert_eq!(seen.user_namespace.as_ref(), Some(&mapping), "proven");
    let unmasked = |name: &str| {
        let mut c = container("p", name, logs.path());
        c.security.unmasked_proc_mount = true;
        c
    };
    rt.create_container(&unmasked("ok"))
        .await
        .expect("proven userns");
    assert_eq!(srv.mock.count("CreateContainer"), 1);

    // P1-4: the handler stops advertising `user_namespaces` — the
    // annotation alone no longer passes the gate.
    srv.mock.st().userns_handlers.clear();
    for name in ["unsupported", "unsupported-default"] {
        let mut c = unmasked(name);
        c.security.unmasked_proc_mount = name == "unsupported";
        let e = rt.create_container(&c).await.expect_err("unproven userns");
        assert_eq!(e.kind(), ErrorKind::Config, "{e}");
        assert!(e.detail().contains("user namespace"), "{e}");
    }
    assert_eq!(srv.mock.count("CreateContainer"), 1, "nothing created");
    assert!(
        rt.pod_sandbox("p", rt.handler())
            .await
            .expect("observe")
            .expect("p")
            .user_namespace
            .is_none()
    );

    // P1-3: the runtime does not report the user namespace — the Ready
    // sandbox is not reused for the userns pod (no second RunPodSandbox).
    srv.mock.st().userns_handlers.push(String::new());
    srv.mock.st().hide_sandbox_namespaces = true;
    let e = rt
        .create_sandbox(&userns)
        .await
        .expect_err("unproven sandbox reused");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    assert!(e.detail().contains("not reused"), "{e}");
    assert!(rt.create_container(&unmasked("hidden")).await.is_err());
    assert_eq!(srv.mock.count("RunPodSandbox"), 1);
    srv.mock.st().hide_sandbox_namespaces = false;
    rt.create_sandbox(&userns).await.expect("proven: reused");
    assert_eq!(srv.mock.count("RunPodSandbox"), 1, "reused, not re-run");

    // A Ready host-userns sandbox is never reused for a userns request.
    rt.create_sandbox(&sandbox("h", rt.handler()))
        .await
        .expect("host userns sandbox");
    let mut wants = sandbox("h", rt.handler());
    wants.user_namespace_required = true;
    wants.user_namespace = Some(mapping);
    let e = rt
        .create_sandbox(&wants)
        .await
        .expect_err("host-userns sandbox reused");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    assert!(
        rt.pod_sandbox("h", rt.handler())
            .await
            .expect("observe")
            .expect("h")
            .user_namespace
            .is_none()
    );
    assert_eq!(srv.mock.count("RunPodSandbox"), 2);
    srv.stop().await;
}

/// Blocker 8: `CONTAINER_UNKNOWN` is neither a success nor an exit, and
/// stopping the pod stops it.
#[tokio::test]
async fn unknown_containers_are_never_reported_as_succeeded() {
    let mut srv = MockServer::start("unknown").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    let c = container("u", "init", logs.path());
    rt.create_container(&c).await.expect("create");
    rt.start_container(&c.id).await.expect("start");
    let cri = srv.mock.st().containers.keys().next().cloned().expect("id");
    srv.mock
        .set_state(&cri, ContainerState::ContainerUnknown, 0);
    let listed = rt.list_containers(Some("u")).await.expect("list");
    let info = listed.first().expect("container");
    assert_eq!(info.state, ContainerRunState::Unknown);
    assert!(!info.succeeded() && !info.is_running() && info.may_be_running());
    assert!(info.exit.is_none(), "no exit code for an unknown state");
    rt.stop_sandbox("u", Duration::ZERO).await.expect("stop");
    assert_eq!(srv.mock.count("StopContainer"), 1, "unknown is stopped");
    srv.stop().await;
}

/// Blocker 10: `RuntimeService.Status`, `ImageService.ListImages` and
/// `ImageService.RemoveImage` round-trip over the wire.
#[tokio::test]
async fn status_list_images_and_remove_image_round_trip() {
    let mut srv = MockServer::start("rpcs").await;
    let client = CriClient::connect(srv.endpoint(), fast_timeouts()).expect("client");

    let s = client.status(true).await.expect("status");
    let conds: Vec<(String, bool)> = s
        .status
        .as_ref()
        .map(|st| {
            st.conditions
                .iter()
                .map(|c| (c.r#type.clone(), c.status))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        conds,
        [
            ("RuntimeReady".to_owned(), true),
            ("NetworkReady".to_owned(), true)
        ]
    );
    assert_eq!(s.info.get("config").map(String::as_str), Some("{}"));
    let handlers: Vec<(&str, bool)> = s
        .runtime_handlers
        .iter()
        .map(|h| {
            (
                h.name.as_str(),
                h.features.as_ref().is_some_and(|f| f.user_namespaces),
            )
        })
        .collect();
    assert_eq!(handlers, [("", false), ("runc", false), ("kata", true)]);
    assert!(s.features.is_some_and(|f| f.supplemental_groups_policy));
    assert!(client.status(false).await.expect("status").info.is_empty());
    srv.mock.fail("Status", Status::unavailable("runtime down"));
    assert!(client.status(false).await.is_err());

    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    srv.mock.add_image(
        "docker.io/library/alpine:3",
        "docker.io/library/alpine@sha256:a1",
    );
    assert_eq!(client.list_images(None).await.expect("all").len(), 2);
    let one = client.list_images(Some(BUSYBOX_TAG)).await.expect("filter");
    assert_eq!(
        one.iter()
            .map(|i| i.repo_digests.clone())
            .collect::<Vec<_>>(),
        [vec![BUSYBOX_ID.to_owned()]]
    );
    client.remove_image(BUSYBOX_TAG).await.expect("remove");
    client
        .remove_image(BUSYBOX_TAG)
        .await
        .expect("absent: idempotent");
    let left = client.list_images(None).await.expect("all");
    assert_eq!(
        left.iter().map(|i| i.repo_tags.clone()).collect::<Vec<_>>(),
        [vec!["docker.io/library/alpine:3".to_owned()]]
    );
    for m in ["Status", "ListImages", "RemoveImage"] {
        assert!(srv.mock.count(m) >= 1, "{m} reached the server");
    }
    srv.stop().await;
}

/// Blocker 7: an unavailable alternate CRI runtime neither stalls nor fails
/// native pods (scoped observation, node readiness from the default) while
/// the whole-node inventory stays strict.
#[tokio::test]
async fn native_pods_are_served_while_an_alternate_is_down() {
    let mut srv = MockServer::start("down").await;
    let logs = TempDir::new("logs");
    let default = Arc::new(FakeRuntime::default());
    let alt = srv.handler();
    let router = cri_router(
        Arc::clone(&default),
        &["runc"],
        &[alt.as_str()],
        &runtime_config(logs.path()),
    )
    .expect("router");
    router
        .create_sandbox(&sandbox("native", ""))
        .await
        .expect("native");
    router
        .create_sandbox(&sandbox("remote", &alt))
        .await
        .expect("remote");
    srv.stop().await;

    let t0 = Instant::now();
    assert!(
        router.runtime_ready().await,
        "node readiness: default runtime"
    );
    let native = router
        .pod_sandbox("native", "")
        .await
        .expect("native pod observed")
        .expect("present");
    assert_eq!((native.pod_uid.as_str(), native.ready), ("native", true));
    assert_eq!(native.runtime_handler.as_deref(), Some(""));
    router
        .create_sandbox(&sandbox("native-2", "runc"))
        .await
        .expect("new native pod");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "native path never waits on the alternate"
    );
    assert!(router.runtime_handler_matches("", "runc"));
    assert!(!router.runtime_handler_matches("", &alt));
    assert!(router.pod_sandbox("remote", &alt).await.is_err());
    assert!(
        router.list_sandboxes().await.is_err(),
        "whole-node inventory stays strict"
    );
    assert_eq!(default.sandbox_uids(), ["native", "native-2"]);

    // Astra R2 P1-3: a kubelet restarted while the alternate is down cannot
    // rule out a live sandbox there, so an uncached pod is never created on
    // the default runtime (no second live sandbox): it fails closed.
    let cold = cri_router(
        Arc::clone(&default),
        &["runc"],
        &[alt.as_str()],
        &runtime_config(logs.path()),
    )
    .expect("router");
    for uid in ["remote", "cold"] {
        let e = cold
            .create_sandbox(&sandbox(uid, ""))
            .await
            .expect_err("inventory incomplete");
        assert!(e.detail().contains("startup inventory"), "{e}");
    }
    assert!(!cold.is_inventoried());
    assert_eq!(default.sandbox_uids(), ["native", "native-2"]);
}

// ============================================================================
// Astra R2 regressions
// ============================================================================

/// The `n`-th `CreateContainer` mount host path.
fn created_mount(srv: &MockServer, n: usize) -> PathBuf {
    srv.mock
        .st()
        .create_requests
        .get(n)
        .and_then(|r| r.config.as_ref()?.mounts.first().cloned())
        .map(|m| PathBuf::from(m.host_path))
        .expect("mount")
}

/// `CAP_SYS_ADMIN` (bit 21) is in this process's effective capability set
/// (`/proc/self/status` `CapEff`): staging (`open_tree` / `move_mount`)
/// must then succeed.
fn has_cap_sys_admin() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_owned()))
        })
        .and_then(|hex| u64::from_str_radix(&hex, 16).ok())
        .is_some_and(|caps| caps & (1 << 21) != 0)
}

/// Creates `dir` (and missing parents) kubelet-private (`0700`).
fn private_dirs(dir: &Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .expect("private dirs");
}

/// P1-1 + Astra R3 P2-1: a kubelet-managed volume under the
/// kubelet-private `0700` root is handed to the runtime as is; a `hostPath`
/// whose parent is mutable (world-writable) is staged — the runtime gets a
/// kubelet-private path naming the pinned inode, removed with the
/// container. With `CAP_SYS_ADMIN` the full staged branch (bind, inode
/// identity, start, unstage) is **required**; only without it is the clean
/// `Volume` refusal before `CreateContainer` accepted.
#[tokio::test]
async fn mount_sources_are_private_paths_or_staged_pins() {
    let mut srv = MockServer::start("stage").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");

    // Private: passed as is.
    let private = container("u", "private", logs.path());
    rt.create_container(&private).await.expect("private volume");
    assert_eq!(
        created_mount(&srv, 0),
        volume_dir(logs.path(), "u", "private")
    );

    // hostPath below a world-writable (non-sticky) directory: another user
    // could swap any component between the check and the runtime's bind.
    let shared = TempDir::new("shared");
    std::fs::set_permissions(shared.path(), std::fs::Permissions::from_mode(0o777))
        .expect("chmod 0777");
    let vol = shared.path().join("hostpath");
    let mut c = container("u", "hostpath", logs.path());
    if let Some(m) = c.mounts.first_mut() {
        m.root = Some(pinned_volume(&vol));
        m.host_path.clone_from(&vol);
        m.kubelet_managed = false;
    }
    let res = rt.create_container(&c).await;
    if has_cap_sys_admin() {
        res.expect("CAP_SYS_ADMIN: the hostPath volume must be staged");
        let staged = created_mount(&srv, 1);
        let dir = rt.staging_dir("u", Some(&c.id)).expect("staging dir");
        assert_eq!(staged, dir.join("0"), "owner-scoped staging path");
        assert_ne!(staged, vol, "never the mutable path");
        let (a, b) = (
            std::fs::metadata(&staged).expect("staged"),
            std::fs::metadata(&vol).expect("volume"),
        );
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()), "the pinned inode");
        rt.start_container(&c.id).await.expect("start");
        rt.remove_container(&c.id).await.expect("remove");
        assert!(!staged.exists(), "unstaged with the container");
        rt.remove_sandbox("u").await.expect("remove sandbox");
        assert!(
            !rt.staging_dir("u", None).expect("dir").exists(),
            "pod staging dir removed"
        );
    } else {
        let e = res.expect_err("no CAP_SYS_ADMIN: refused");
        assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
        assert!(e.detail().contains("cannot be staged"), "{e}");
        assert_eq!(
            srv.mock.count("CreateContainer"),
            1,
            "refused before create"
        );
    }
    srv.stop().await;
}

/// Astra R3 P1-6: a `hostPath` volume is never handed over by path, even
/// one beneath the kubelet-private root whose parents pass every ownership
/// and mode check (a workload may see those parents through another
/// writable volume): it is staged from its pinned inode, or refused. The
/// same location marked kubelet-managed is handed over as is.
#[tokio::test]
async fn host_path_volumes_never_take_the_direct_path() {
    let mut srv = MockServer::start("hostpath").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    let mut hp = container("u", "hp", logs.path());
    if let Some(m) = hp.mounts.first_mut() {
        m.kubelet_managed = false;
    }
    let inside = volume_dir(logs.path(), "u", "hp");
    match rt.create_container(&hp).await {
        Ok(()) => {
            assert!(has_cap_sys_admin(), "staged only with mount privileges");
            let handed = created_mount(&srv, 0);
            assert_ne!(handed, inside, "never the hostPath itself");
            assert!(handed.starts_with(rt.staging_dir("u", Some(&hp.id)).expect("dir")));
        }
        Err(e) => {
            assert!(!has_cap_sys_admin(), "{e}");
            assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
            assert!(e.detail().contains("not a kubelet-managed volume"), "{e}");
            assert_eq!(
                srv.mock.count("CreateContainer"),
                0,
                "refused before create"
            );
        }
    }
    let managed = container("u", "managed", logs.path());
    rt.create_container(&managed)
        .await
        .expect("kubelet-managed");
    let n = srv.mock.count("CreateContainer") - 1;
    assert_eq!(
        created_mount(&srv, n),
        volume_dir(logs.path(), "u", "managed")
    );
    // Detach any staged mount before the mock goes (privileged runs).
    rt.remove_sandbox("u").await.expect("remove sandbox");
    srv.stop().await;
}

/// CRI `subPath` support: a non-empty `subPath` is resolved once via
/// `Mount::pin_source()` and **always** staged from its pinned inode under
/// `staging_root` (never handed to CRI by joined path, even for
/// `kubelet_managed` volumes). Read-only missing `subPath`s are refused
/// without creating anything; symlink / escape `subPath`s are refused;
/// `subPath` combined with a propagating `mountPropagation` is refused
/// without creating anything; unproven staging visibility refuses before
/// creation.
#[tokio::test]
async fn sub_path_mounts_are_staged_from_the_pinned_inode() {
    use rk_kubelet::runtime::MountPropagation as P;

    let mut srv = MockServer::start("subpath").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&SandboxConfig {
        privileged: true,
        ..sandbox("u", rt.handler())
    })
    .await
    .expect("sandbox");

    // 1. Read-only missing subPath is refused (`Config`) and creates nothing,
    //    even if `create_missing_sub_path` is set.
    let mut ro_missing = container("u", "ro-missing", logs.path());
    let ro_vol = volume_dir(logs.path(), "u", "ro-missing");
    if let Some(m) = ro_missing.mounts.first_mut() {
        m.sub_path = "absent/dir".to_owned();
        m.read_only = true;
        m.create_missing_sub_path = true;
    }
    let e = rt
        .create_container(&ro_missing)
        .await
        .expect_err("ro missing subPath");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    assert!(!ro_vol.join("absent").exists(), "must create nothing");
    assert_nothing_staged(&rt.staging_dir("u", Some(&ro_missing.id)).expect("dir"));

    // 2. Symlink and escape subPaths on non-atomic-writer volumes are refused
    //    (`Config`) before `CreateContainer` and stage nothing.
    let outside = TempDir::new("subpath-outside");
    let escape_target = outside.path().join("secret");
    std::fs::write(&escape_target, b"nope").expect("outside file");
    let sym_vol = volume_dir(logs.path(), "u", "sym");
    std::fs::create_dir_all(sym_vol.join("real")).expect("real dir");
    std::os::unix::fs::symlink(&escape_target, sym_vol.join("escape-link"))
        .expect("escape symlink");
    std::os::unix::fs::symlink(sym_vol.join("real"), sym_vol.join("in-tree-link"))
        .expect("in-tree symlink");
    for (label, bad) in [
        ("dotdot", "../escape"),
        ("abs", "/etc/passwd"),
        ("escape-link", "escape-link"),
        ("in-tree-link", "in-tree-link"),
    ] {
        let mut c = container("u", "sym", logs.path());
        if let Some(m) = c.mounts.first_mut() {
            m.sub_path = bad.to_owned();
        }
        let e = rt.create_container(&c).await.expect_err(label);
        assert_eq!(e.kind(), ErrorKind::Config, "{label}: {e}");
        assert_nothing_staged(&rt.staging_dir("u", Some(&c.id)).expect("dir"));
    }

    // 3. subPath + mountPropagation != None is refused (`Unsupported`) even on
    //    a privileged writable container where propagation alone is authorized,
    //    and creates no missing subPath directory.
    for (name, prop) in [
        ("prop-h2c", P::HostToContainer),
        ("prop-bidi", P::Bidirectional),
    ] {
        let mut c = container("u", name, logs.path());
        c.security.privileged = true;
        let vol = volume_dir(logs.path(), "u", name);
        if let Some(m) = c.mounts.first_mut() {
            m.kubelet_managed = false;
            m.is_host_path = true;
            m.read_only = false;
            m.sub_path = "would-not-create".to_owned();
            m.create_missing_sub_path = true;
            m.propagation = prop;
        }
        let e = rt.create_container(&c).await.expect_err(name);
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{name}: {e}");
        assert!(
            !vol.join("would-not-create").exists(),
            "{name}: refused subPath+propagation must create nothing"
        );
        assert_nothing_staged(&rt.staging_dir("u", Some(&c.id)).expect("dir"));
    }
    assert_eq!(
        srv.mock.count("CreateContainer"),
        0,
        "all refused before CreateContainer"
    );

    // 4. Unproven staging visibility refuses a subPath mount (`Volume`,
    //    "would not be visible") BEFORE creating a missing writable subPath,
    //    even for a kubelet-managed volume.
    let hidden = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path()))
        .expect("connect")
        .with_mount_namespace_probe(Arc::new(OtherMountNamespace::new(false, PeerView::Pinned)));
    hidden
        .create_sandbox(&sandbox("u-hidden", hidden.handler()))
        .await
        .expect("hidden sandbox");
    let mut c_hidden = container("u-hidden", "sub-hidden", logs.path());
    let hidden_vol = volume_dir(logs.path(), "u-hidden", "sub-hidden");
    if let Some(m) = c_hidden.mounts.first_mut() {
        m.sub_path = "never-created".to_owned();
        m.create_missing_sub_path = true;
    }
    let e = hidden
        .create_container(&c_hidden)
        .await
        .expect_err("unproven visibility");
    assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
    assert!(e.detail().contains("would not be visible"), "{e}");
    assert!(
        !hidden_vol.join("never-created").exists(),
        "unproven visibility must not create subPath"
    );
    assert_nothing_staged(
        &hidden
            .staging_dir("u-hidden", Some(&c_hidden.id))
            .expect("dir"),
    );
    hidden
        .remove_sandbox("u-hidden")
        .await
        .expect("remove hidden sandbox");

    // 5. Kubelet-managed volume with existing directory subPath, existing
    //    read-only file subPath, atomic-writer ConfigMap-style subPath, and
    //    hostPath writable missing subPath: NEVER handed by joined path;
    //    always staged from the pinned target inode (or refused with `Volume`
    //    without `CAP_SYS_ADMIN`).
    let mut created_idx = 0usize;

    // 5a. Kubelet-managed directory subPath (never handed directly by joined path).
    let mut km_dir = container("u", "km-dir", logs.path());
    let km_vol = volume_dir(logs.path(), "u", "km-dir");
    let km_sub = km_vol.join("nested/dir");
    std::fs::create_dir_all(&km_sub).expect("km sub dir");
    if let Some(m) = km_dir.mounts.first_mut() {
        m.sub_path = "nested/dir".to_owned();
    }
    let res = rt.create_container(&km_dir).await;
    if has_cap_sys_admin() {
        res.expect("CAP_SYS_ADMIN: km-dir subPath must be staged");
        let staged = created_mount(&srv, created_idx);
        created_idx += 1;
        let dir = rt.staging_dir("u", Some(&km_dir.id)).expect("staging dir");
        assert_eq!(staged, dir.join("0"), "staged under staging_root");
        assert_ne!(staged, km_sub, "never the joined subPath");
        let (a, b, r) = (
            std::fs::metadata(&staged).expect("staged"),
            std::fs::metadata(&km_sub).expect("sub"),
            std::fs::metadata(&km_vol).expect("vol root"),
        );
        assert_eq!(
            (a.dev(), a.ino()),
            (b.dev(), b.ino()),
            "pinned subPath inode"
        );
        assert_ne!(
            (a.dev(), a.ino()),
            (r.dev(), r.ino()),
            "not the volume root"
        );
        rt.start_container(&km_dir.id).await.expect("start km-dir");
        rt.remove_container(&km_dir.id)
            .await
            .expect("remove km-dir");
        assert!(!staged.exists(), "unstaged on container removal");
    } else {
        let e = res.expect_err("no CAP_SYS_ADMIN: refused");
        assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
        assert!(e.detail().contains("cannot be staged"), "{e}");
    }

    // 5b. Read-only existing file subPath (kubelet-managed): works via staging
    //     and preserves read-only on the CRI mount.
    let mut ro_file = container("u", "ro-file", logs.path());
    let ro_file_vol = volume_dir(logs.path(), "u", "ro-file");
    let ro_target = ro_file_vol.join("config.toml");
    std::fs::write(&ro_target, b"mode = \"strict\"\n").expect("write ro file");
    if let Some(m) = ro_file.mounts.first_mut() {
        m.sub_path = "config.toml".to_owned();
        m.read_only = true;
        m.create_missing_sub_path = false;
    }
    let res = rt.create_container(&ro_file).await;
    if has_cap_sys_admin() {
        res.expect("CAP_SYS_ADMIN: ro file subPath must be staged");
        let staged = created_mount(&srv, created_idx);
        let cri_mount = srv
            .mock
            .st()
            .create_requests
            .get(created_idx)
            .and_then(|r| r.config.as_ref()?.mounts.first().cloned())
            .expect("cri mount");
        created_idx += 1;
        assert!(cri_mount.readonly, "read-only preserved");
        assert_ne!(staged, ro_target, "never the joined file path");
        let (a, b) = (
            std::fs::metadata(&staged).expect("staged"),
            std::fs::metadata(&ro_target).expect("target"),
        );
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()), "pinned file inode");
        rt.start_container(&ro_file.id)
            .await
            .expect("start ro-file");
        rt.remove_container(&ro_file.id)
            .await
            .expect("remove ro-file");
        assert!(!staged.exists(), "unstaged on container removal");
    } else {
        let e = res.expect_err("no CAP_SYS_ADMIN: refused");
        assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
        assert!(e.detail().contains("cannot be staged"), "{e}");
    }

    // 5c. Atomic-writer (ConfigMap/Secret `..data` symlink) read-only subPath:
    //     follows internal `..data` symlink once via `pin_source()` and stages
    //     the concrete target inode.
    let mut aw = container("u", "aw-cm", logs.path());
    let aw_vol = volume_dir(logs.path(), "u", "aw-cm");
    let gen_dir = aw_vol.join("..2026_12_15_00_00_00.1");
    std::fs::create_dir(&gen_dir).expect("gen dir");
    let concrete = gen_dir.join("key");
    std::fs::write(&concrete, b"secret-val").expect("write key");
    std::os::unix::fs::symlink("..2026_12_15_00_00_00.1", aw_vol.join("..data"))
        .expect("..data symlink");
    std::os::unix::fs::symlink("..data/key", aw_vol.join("key")).expect("key symlink");
    if let Some(m) = aw.mounts.first_mut() {
        m.sub_path = "key".to_owned();
        m.read_only = true;
        m.atomic_writer = true;
        m.create_missing_sub_path = false;
    }
    let res = rt.create_container(&aw).await;
    if has_cap_sys_admin() {
        res.expect("CAP_SYS_ADMIN: atomic_writer subPath must be staged");
        let staged = created_mount(&srv, created_idx);
        created_idx += 1;
        assert_ne!(staged, aw_vol.join("key"), "never the symlink path");
        assert_ne!(staged, concrete, "never the concrete path directly");
        let (a, b) = (
            std::fs::metadata(&staged).expect("staged"),
            std::fs::metadata(&concrete).expect("concrete"),
        );
        assert_eq!(
            (a.dev(), a.ino()),
            (b.dev(), b.ino()),
            "pinned atomic_writer inode"
        );
        rt.start_container(&aw.id).await.expect("start aw");
        rt.remove_container(&aw.id).await.expect("remove aw");
        assert!(!staged.exists(), "unstaged on container removal");
    } else {
        let e = res.expect_err("no CAP_SYS_ADMIN: refused");
        assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
        assert!(e.detail().contains("cannot be staged"), "{e}");
    }

    // 5d. hostPath with writable missing subPath: created beneath the pinned
    //     hostPath root and staged from its pinned inode.
    let shared = TempDir::new("hp-sub-shared");
    std::fs::set_permissions(shared.path(), std::fs::Permissions::from_mode(0o777))
        .expect("chmod 0777");
    let hp_vol = shared.path().join("hostpath");
    let mut hp = container("u", "hp-sub", logs.path());
    if let Some(m) = hp.mounts.first_mut() {
        m.root = Some(pinned_volume(&hp_vol));
        m.host_path.clone_from(&hp_vol);
        m.kubelet_managed = false;
        m.is_host_path = true;
        m.read_only = false;
        m.sub_path = "created/sub".to_owned();
        m.create_missing_sub_path = true;
    }
    let res = rt.create_container(&hp).await;
    let hp_created = hp_vol.join("created/sub");
    if has_cap_sys_admin() {
        res.expect("CAP_SYS_ADMIN: hostPath subPath must be staged");
        assert!(hp_created.is_dir(), "writable missing subPath created");
        let staged = created_mount(&srv, created_idx);
        let dir = rt.staging_dir("u", Some(&hp.id)).expect("staging dir");
        assert_eq!(staged, dir.join("0"), "staged under staging_root");
        assert_ne!(staged, hp_created, "never the joined hostPath");
        let (a, b) = (
            std::fs::metadata(&staged).expect("staged"),
            std::fs::metadata(&hp_created).expect("created subPath"),
        );
        assert_eq!(
            (a.dev(), a.ino()),
            (b.dev(), b.ino()),
            "pinned subPath inode"
        );
        rt.start_container(&hp.id).await.expect("start hp-sub");
        rt.remove_container(&hp.id).await.expect("remove hp-sub");
        assert!(!staged.exists(), "unstaged on container removal");
    } else {
        let e = res.expect_err("no CAP_SYS_ADMIN: refused");
        assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
        assert!(e.detail().contains("cannot be staged"), "{e}");
        assert_eq!(
            srv.mock.count("CreateContainer"),
            0,
            "nothing created without CAP_SYS_ADMIN"
        );
    }

    rt.remove_sandbox("u").await.expect("remove sandbox");
    srv.stop().await;
}

/// A propagating `hostPath` (a CSI node plugin's `plugins` / `pods` dirs)
/// can never be staged (a staged clone is `rprivate`): with an authorized
/// `mountPropagation` (the policy every layer shares) it is handed over
/// **directly** by its verified host path with the CRI propagation, proven
/// in the runtime's own view and again before `StartContainer`; an
/// unauthorized one is refused before `CreateContainer`.
#[tokio::test]
async fn propagating_host_paths_are_handed_directly_when_authorized() {
    use rk_kubelet::runtime::MountPropagation as P;
    let mut srv = MockServer::start("prophp").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    // The sandbox of a pod with a privileged container is privileged.
    rt.create_sandbox(&SandboxConfig {
        privileged: true,
        ..sandbox("u", rt.handler())
    })
    .await
    .expect("sandbox");
    let mk = |name: &str, p: P, privileged: bool, ro: bool| {
        let mut c = container("u", name, logs.path());
        c.security.privileged = privileged;
        if let Some(m) = c.mounts.first_mut() {
            m.kubelet_managed = false;
            m.is_host_path = true;
            m.read_only = ro;
            m.propagation = p;
        }
        c
    };
    for (name, p, privileged, ro, why) in [
        ("unpriv", P::Bidirectional, false, false, "privileged"),
        ("bidiro", P::Bidirectional, true, true, "read-only"),
    ] {
        let e = rt
            .create_container(&mk(name, p, privileged, ro))
            .await
            .expect_err(name);
        assert_eq!(e.kind(), ErrorKind::Config, "{name}: {e}");
        assert!(e.detail().contains(why), "{name}: {e}");
    }
    assert_eq!(
        srv.mock.count("CreateContainer"),
        0,
        "refused before create"
    );
    for (i, (name, p, privileged, ro)) in [
        ("bidi", P::Bidirectional, true, false),
        ("h2c", P::HostToContainer, true, false),
        ("h2c-unpriv", P::HostToContainer, false, false),
        ("h2c-ro", P::HostToContainer, false, true),
    ]
    .into_iter()
    .enumerate()
    {
        let c = mk(name, p, privileged, ro);
        rt.create_container(&c).await.expect(name);
        let m = srv
            .mock
            .st()
            .create_requests
            .get(i)
            .and_then(|r| r.config.as_ref()?.mounts.first().cloned())
            .expect("mount");
        assert_eq!(
            PathBuf::from(&m.host_path),
            volume_dir(logs.path(), "u", name),
            "{name}: handed over directly, never staged"
        );
        assert_eq!(
            m.propagation,
            rustkube_cri_client::runtime::cri_propagation(p) as i32,
            "{name}"
        );
        rt.start_container(&c.id)
            .await
            .expect("start re-proves the host path");
    }
    rt.remove_sandbox("u").await.expect("remove sandbox");
    srv.stop().await;
}

/// A runtime in the kubelet's mount namespace whose own view of every
/// path is the real one until `swapped`, then another inode.
#[derive(Debug)]
struct SwappableView(Arc<std::sync::atomic::AtomicBool>);

impl MountNamespaceProbe for SwappableView {
    fn mount_ns(&self, _pid: Option<u32>) -> std::io::Result<(u64, u64)> {
        Ok((9, 1))
    }

    fn mountinfo(&self, _pid: Option<u32>) -> std::io::Result<String> {
        Ok("22 1 0:21 / / rw shared:7 - ext4 /dev/sda1 rw\n".to_owned())
    }

    fn stat_in_root(&self, _pid: u32, path: &std::path::Path) -> std::io::Result<(u64, u64)> {
        if self.0.load(Ordering::SeqCst) {
            return Ok((0, 0));
        }
        std::fs::symlink_metadata(path).map(|m| (m.dev(), m.ino()))
    }
}

/// Astra R2: a directly handed propagating `hostPath` is re-proven in the
/// runtime's own view right before `StartContainer` — a runtime mount swap
/// between create and start is refused (`Volume`) and the container is
/// removed by the worker, never started.
#[tokio::test]
async fn direct_host_path_runtime_view_is_reproven_at_start() {
    use rk_kubelet::runtime::MountPropagation as P;
    let mut srv = MockServer::start("propswap").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let swapped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path()))
        .expect("connect")
        .with_mount_namespace_probe(Arc::new(SwappableView(Arc::clone(&swapped))));
    rt.create_sandbox(&SandboxConfig {
        privileged: true,
        ..sandbox("u", rt.handler())
    })
    .await
    .expect("sandbox");
    let mut c = container("u", "bidi", logs.path());
    c.security.privileged = true;
    if let Some(m) = c.mounts.first_mut() {
        m.kubelet_managed = false;
        m.is_host_path = true;
        m.read_only = false;
        m.propagation = P::Bidirectional;
    }
    rt.create_container(&c).await.expect("create");
    assert_eq!(srv.mock.count("CreateContainer"), 1);
    swapped.store(true, Ordering::SeqCst);
    let e = rt.start_container(&c.id).await.expect_err("swapped view");
    assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
    assert!(e.detail().contains("another inode"), "{e}");
    assert_eq!(srv.mock.count("StartContainer"), 0, "never started");
    assert_eq!(srv.mock.count("RemoveContainer"), 0, "kept for checkpoint");
    rt.remove_container(&c.id).await.expect("worker cleanup");
    assert_eq!(srv.mock.count("RemoveContainer"), 1, "removed");
    rt.remove_sandbox("u").await.expect("remove sandbox");
    srv.stop().await;
}

/// Astra R3 P1-7: staging cleanup (run before every container create and
/// on removal) and setup are anchored at verified directory descriptors: a
/// symlink planted in a pre-existing staging hierarchy (pod level, or the
/// staging root itself) fails closed and nothing outside the verified
/// directory is ever removed or changed.
#[tokio::test]
async fn symlinked_staging_hierarchies_are_never_followed() {
    use std::os::unix::fs::symlink;
    let mut srv = MockServer::start("stagesym").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    let c = container("u", "app", logs.path());
    let victim = logs.path().join("victim");
    std::fs::create_dir_all(victim.join(&c.id).join("0")).expect("victim");
    std::fs::write(victim.join(&c.id).join("keep"), b"x").expect("victim file");
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let intact = |why: &str| {
        assert!(victim.join(&c.id).join("0").is_dir(), "{why}");
        assert!(victim.join(&c.id).join("keep").is_file(), "{why}");
        let mode = std::fs::metadata(&victim)
            .expect("victim")
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755, "{why}: never chmodded");
    };
    // `<staging_root>/<owner>/u` is a symlink to the victim.
    let pod_dir = rt.staging_dir("u", None).expect("dir");
    private_dirs(pod_dir.parent().expect("owner dir"));
    symlink(&victim, &pod_dir).expect("symlink");
    let e = rt
        .create_container(&c)
        .await
        .expect_err("symlinked pod dir");
    assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
    assert_eq!(srv.mock.count("CreateContainer"), 0);
    intact("create");
    assert!(rt.remove_sandbox("u").await.is_err(), "fails closed");
    intact("remove_sandbox");

    // The staging root itself is a symlink.
    let victim2 = logs.path().join("victim2");
    std::fs::create_dir_all(victim2.join("entry")).expect("victim2");
    let link = logs.path().join("staging-link");
    symlink(&victim2, &link).expect("symlink");
    let cfg = CriRuntimeConfig {
        staging_root: link,
        ..runtime_config(logs.path())
    };
    let rt2 = CriPodRuntime::connect(srv.endpoint(), cfg).expect("connect");
    rt2.create_sandbox(&sandbox("v", rt2.handler()))
        .await
        .expect("sandbox");
    let mut hp = container("v", "hp", logs.path());
    if let Some(m) = hp.mounts.first_mut() {
        m.kubelet_managed = false;
    }
    assert!(rt2.create_container(&hp).await.is_err());
    assert!(victim2.join("entry").is_dir(), "victim2 untouched");
    assert_eq!(
        std::fs::read_dir(&victim2).expect("victim2").count(),
        1,
        "nothing created through the symlink"
    );
    assert_eq!(srv.mock.count("CreateContainer"), 0);
    srv.stop().await;
}

/// Astra R3 P1-8: staged mounts belong to a persistent backend owner: one
/// backend's sandbox removal (even with zero owned CRI objects) never
/// detaches another backend's staged mounts of the same pod UID.
#[tokio::test]
async fn staging_cleanup_is_scoped_to_the_backend_owner() {
    let mut srv = MockServer::start("stageowner").await;
    let logs = TempDir::new("logs");
    let fast = shared_backend(&srv, "fast", "runc", logs.path());
    let kata = shared_backend(&srv, "kata", "kata", logs.path());
    assert_ne!(fast.owner_key(), kata.owner_key());
    assert_eq!(
        fast.owner_key(),
        shared_backend(&srv, "fast", "runc", logs.path()).owner_key(),
        "persistent across restarts"
    );
    // A pending staged mount of `fast` (e.g. between create and start).
    let staged = fast.staging_dir("p", Some("ctr-1")).expect("dir").join("0");
    private_dirs(&staged);
    assert!(staged.starts_with(logs.path().join("cri-staging").join(fast.owner_key())));
    kata.remove_sandbox("p").await.expect("nothing of kata's");
    assert!(staged.is_dir(), "another backend's staging is untouched");
    assert_eq!(srv.mock.count("RemovePodSandbox"), 0);
    fast.remove_sandbox("p").await.expect("own staging");
    assert!(!staged.exists(), "its owner detaches it");
    assert!(!fast.staging_dir("p", None).expect("dir").exists());
    srv.stop().await;
}

/// What the CRI runtime's own filesystem view resolves a staged path to.
#[derive(Clone, Copy, Debug)]
enum PeerView {
    /// The kubelet's own inode (`symlink_metadata` here): the pinned root.
    Pinned,
    /// Another inode.
    Elsewhere,
    /// The lookup fails (`NotFound` under a `chroot`, `PermissionDenied`,
    /// `Unsupported`, ...).
    Fails(std::io::ErrorKind),
}

/// A CRI runtime (pid given) in another mount namespace with either no
/// propagation from the staging root's mount or a slave of it — or, with
/// `same_ns`, in the kubelet's namespace — whose own view resolves every
/// staged path as `view` says.
#[derive(Debug)]
struct OtherMountNamespace {
    propagated: bool,
    view: PeerView,
    same_ns: bool,
}

impl OtherMountNamespace {
    fn new(propagated: bool, view: PeerView) -> Self {
        Self {
            propagated,
            view,
            same_ns: false,
        }
    }
}

impl MountNamespaceProbe for OtherMountNamespace {
    fn mount_ns(&self, pid: Option<u32>) -> std::io::Result<(u64, u64)> {
        Ok(if pid.is_some() && !self.same_ns {
            (9, 2)
        } else {
            (9, 1)
        })
    }

    fn mountinfo(&self, pid: Option<u32>) -> std::io::Result<String> {
        Ok(match (self.propagated, pid.is_some()) {
            (true, false) => "22 1 0:21 / / rw shared:7 - ext4 /dev/sda1 rw\n",
            (true, true) => "40 39 0:21 / / rw master:7 - ext4 /dev/sda1 rw\n",
            (false, _) => "22 1 0:21 / / rw - ext4 /dev/sda1 rw\n",
        }
        .to_owned())
    }

    fn stat_in_root(&self, _pid: u32, path: &std::path::Path) -> std::io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt as _;
        match self.view {
            PeerView::Pinned => std::fs::symlink_metadata(path).map(|m| (m.dev(), m.ino())),
            PeerView::Elsewhere => Ok((0, 0)),
            PeerView::Fails(kind) => Err(kind.into()),
        }
    }
}

/// Asserts that no staged entry is left in `dir` (absent or empty); any
/// other `read_dir` failure is surfaced.
fn assert_nothing_staged(dir: &std::path::Path) {
    match std::fs::read_dir(dir) {
        Ok(mut d) => assert!(d.next().is_none(), "nothing left staged in {dir:?}"),
        Err(e) => assert_eq!(
            e.kind(),
            std::io::ErrorKind::NotFound,
            "read_dir {dir:?}: {e}"
        ),
    }
}

/// Astra R3 P1-9: a staged mount is only handed to a runtime proven to see
/// it — another mount namespace without propagation from the staging root
/// fails closed (`Volume`, nothing staged, no `CreateContainer`); proven
/// propagation (or the same namespace) passes the visibility gate.
#[tokio::test]
async fn staged_mounts_require_proven_runtime_visibility() {
    let mut srv = MockServer::start("visible").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let hostpath = |uid: &str| {
        let mut c = container(uid, "hp", logs.path());
        if let Some(m) = c.mounts.first_mut() {
            m.kubelet_managed = false;
        }
        c
    };
    let hidden = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path()))
        .expect("connect")
        .with_mount_namespace_probe(Arc::new(OtherMountNamespace::new(false, PeerView::Pinned)));
    hidden
        .create_sandbox(&sandbox("u", hidden.handler()))
        .await
        .expect("sandbox");
    let c = hostpath("u");
    let e = hidden.create_container(&c).await.expect_err("invisible");
    assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
    assert!(e.detail().contains("would not be visible"), "{e}");
    assert!(e.detail().contains("not shared"), "{e}");
    assert_eq!(srv.mock.count("CreateContainer"), 0);
    assert!(
        !hidden.staging_dir("u", Some(&c.id)).expect("dir").exists(),
        "nothing staged"
    );
    // Kubelet-managed volumes never need staging: unaffected.
    hidden
        .create_container(&container("u", "managed", logs.path()))
        .await
        .expect("no staging needed");

    let shared = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path()))
        .expect("connect")
        .with_mount_namespace_probe(Arc::new(OtherMountNamespace::new(true, PeerView::Pinned)));
    shared
        .create_sandbox(&sandbox("w", shared.handler()))
        .await
        .expect("sandbox");
    match shared.create_container(&hostpath("w")).await {
        Ok(()) => assert!(has_cap_sys_admin()),
        Err(e) => {
            assert!(!has_cap_sys_admin(), "{e}");
            assert!(!e.detail().contains("would not be visible"), "{e}");
            assert!(e.detail().contains("cannot stage"), "{e}");
        }
    }

    // Astra R4/R5 P1: visibility proven (propagated `mountinfo`, or the
    // same mount namespace under another root), but the runtime's own view
    // resolves the staged pathname to another inode, nothing, or cannot be
    // inspected at all: refused (`Volume`) before `CreateContainer`.
    use std::io::ErrorKind::{NotFound, PermissionDenied, Unsupported};
    let refused = [
        (false, PeerView::Elsewhere, "another inode"),
        (false, PeerView::Fails(PermissionDenied), "not proven"),
        (false, PeerView::Fails(Unsupported), "not proven"),
        (true, PeerView::Elsewhere, "another inode"),
        (true, PeerView::Fails(NotFound), "not proven"),
        (true, PeerView::Fails(Unsupported), "not proven"),
    ];
    for (n, (same_ns, view, why)) in refused.into_iter().enumerate() {
        let uid = format!("x{n}");
        let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path()))
            .expect("connect")
            .with_mount_namespace_probe(Arc::new(OtherMountNamespace {
                propagated: true,
                view,
                same_ns,
            }));
        rt.create_sandbox(&sandbox(&uid, rt.handler()))
            .await
            .expect("sandbox");
        let before = srv.mock.count("CreateContainer");
        let c = hostpath(&uid);
        let e = rt
            .create_container(&c)
            .await
            .expect_err("staged inode not proven in the runtime's view");
        assert_eq!(e.kind(), ErrorKind::Volume, "{view:?}: {e}");
        if has_cap_sys_admin() {
            assert!(e.detail().contains("would not be visible"), "{e}");
            assert!(e.detail().contains(why), "{view:?}: {e}");
        } else {
            assert!(e.detail().contains("cannot stage"), "{e}");
        }
        assert_eq!(
            srv.mock.count("CreateContainer"),
            before,
            "refused before create"
        );
        assert_nothing_staged(&rt.staging_dir(&uid, Some(&c.id)).expect("dir"));
        rt.remove_sandbox(&uid).await.expect("remove sandbox");
    }

    // Detach any staged mount before the mock goes (privileged runs).
    shared.remove_sandbox("w").await.expect("remove sandbox");
    hidden.remove_sandbox("u").await.expect("remove sandbox");
    srv.stop().await;
}

/// Astra R3 P2-2: a removal whose unstaging failed keeps the container's
/// cleanup state, so the retried removal still detaches the staged mount
/// instead of returning `Ok` and leaking it.
#[tokio::test]
async fn retried_container_removal_detaches_a_failed_unstage() {
    let mut srv = MockServer::start("unstage").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    let c = container("u", "app", logs.path());
    rt.create_container(&c).await.expect("create");
    // A staged entry that cannot be removed yet (busy / not empty).
    let dir = rt.staging_dir("u", Some(&c.id)).expect("dir");
    private_dirs(&dir.join("0"));
    std::fs::write(dir.join("0").join("busy"), b"x").expect("blocker");
    let e = rt
        .remove_container(&c.id)
        .await
        .expect_err("unstage failed");
    assert_eq!(e.kind(), ErrorKind::Volume, "{e}");
    assert_eq!(srv.mock.count("RemoveContainer"), 1);
    assert!(dir.join("0").exists(), "still staged");
    std::fs::remove_file(dir.join("0").join("busy")).expect("unblock");
    rt.remove_container(&c.id).await.expect("retried removal");
    assert!(!dir.exists(), "the retry detached it");
    assert_eq!(srv.mock.count("RemoveContainer"), 1, "already gone");
    rt.remove_container(&c.id).await.expect("idempotent");
    srv.stop().await;
}

/// P1-4 + Astra merge P1-1: sandboxes / containers created by the R1 backend
/// (managed, no handler label) belong to the backend whose remote handler is
/// the CRI-reported `runtime_handler` for lifecycle/teardown (never another
/// handler on the same socket), while reporting `runtime_handler: None` so a
/// named `RuntimeClass` handler never adopts an unlabelled legacy sandbox
/// without recorded provenance (preventing silent adoption across handler
/// renames).
#[tokio::test]
async fn r1_legacy_objects_preserve_none_provenance_and_matching_ownership() {
    let mut srv = MockServer::start("legacy").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let client = CriClient::connect(srv.endpoint(), fast_timeouts()).expect("client");
    let labels = BTreeMap::from([
        (LABEL_MANAGED.to_owned(), "true".to_owned()),
        (LABEL_POD_UID.to_owned(), "legacy".to_owned()),
    ]);
    let sb_cfg = rustkube_cri_client::proto::PodSandboxConfig {
        metadata: Some(rustkube_cri_client::proto::PodSandboxMetadata {
            name: "pod-legacy".to_owned(),
            uid: "legacy".to_owned(),
            namespace: "default".to_owned(),
            attempt: 0,
        }),
        labels: labels.clone(),
        ..rustkube_cri_client::proto::PodSandboxConfig::default()
    };
    let sb_id = client
        .run_pod_sandbox(sb_cfg.clone(), "runc")
        .await
        .expect("R1 sandbox");
    let id = container_id("legacy", "app", 0);
    let mut c_labels = labels;
    c_labels.insert(LABEL_CONTAINER_ID.to_owned(), id.clone());
    c_labels.insert(LABEL_CONTAINER_NAME.to_owned(), "app".to_owned());
    let cri = client
        .create_container(CreateContainerRequest {
            pod_sandbox_id: sb_id,
            config: Some(rustkube_cri_client::proto::ContainerConfig {
                metadata: Some(rustkube_cri_client::proto::ContainerMetadata {
                    name: "app".to_owned(),
                    attempt: 0,
                }),
                image: Some(client.image_spec(BUSYBOX_ID)),
                labels: c_labels,
                ..rustkube_cri_client::proto::ContainerConfig::default()
            }),
            sandbox_config: Some(sb_cfg),
        })
        .await
        .expect("R1 container");
    client.start_container(&cri).await.expect("start");

    let fast = shared_backend(&srv, "fast", "runc", logs.path());
    let kata = shared_backend(&srv, "kata", "kata", logs.path());
    assert_eq!(
        uids(&fast.list_sandboxes().await.expect("list")),
        ["legacy"]
    );
    assert!(kata.list_sandboxes().await.expect("list").is_empty());
    let own = fast
        .pod_sandbox("legacy", "fast")
        .await
        .expect("observe")
        .expect("owned for lifecycle/teardown");
    assert_eq!(
        (own.ready, own.runtime_handler.as_deref()),
        (true, None),
        "legacy sandbox without LABEL_RUNTIME_HANDLER must report None provenance"
    );
    assert!(
        !fast.sandbox_matches_handler(&own, "fast"),
        "named handler must not adopt an unlabelled legacy sandbox"
    );
    assert_eq!(
        fast.create_sandbox(&sandbox("legacy", "fast"))
            .await
            .expect_err("named create_sandbox must refuse to reuse unlabelled legacy sandbox")
            .kind(),
        rk_kubelet::ErrorKind::Config
    );
    assert!(
        kata.pod_sandbox("legacy", "kata")
            .await
            .expect("observe")
            .is_none()
    );
    let listed = fast.list_containers(Some("legacy")).await.expect("list");
    assert!(
        listed.iter().any(|i| i.id == id && i.is_running()),
        "{listed:?}"
    );
    assert!(kata.list_containers(None).await.expect("list").is_empty());

    // The other handler never stops or removes them ...
    kata.stop_container(&id, Duration::ZERO)
        .await
        .expect("no-op");
    kata.remove_sandbox("legacy").await.expect("no-op");
    assert_eq!(srv.mock.count("StopContainer"), 0);
    assert_eq!(srv.mock.count("RemovePodSandbox"), 0);
    // ... the matching one manages them.
    fast.stop_container(&id, Duration::ZERO)
        .await
        .expect("stop");
    assert_eq!(srv.mock.count("StopContainer"), 1);
    fast.remove_sandbox("legacy").await.expect("remove");
    assert!(srv.mock.st().sandboxes.is_empty());
    srv.stop().await;
}

/// P1-5: containers are only ever operated on through a parent sandbox
/// this backend owns — a handler reconfigured to another remote handler
/// never lists, execs into, stops or removes the old runtime's containers
/// (their handler label alone is not enough).
#[tokio::test]
async fn reconfigured_handler_never_touches_the_old_runtimes_containers() {
    let mut srv = MockServer::start("reconf").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let old = shared_backend(&srv, "fast", "runc", logs.path());
    old.create_sandbox(&sandbox("p1", "fast"))
        .await
        .expect("sandbox");
    let c = container("p1", "app", logs.path());
    old.create_container(&c).await.expect("create");
    old.start_container(&c.id).await.expect("start");

    // Same `RuntimeClass` handler name, now another remote handler.
    let new = shared_backend(&srv, "fast", "crun", logs.path());
    assert!(new.list_sandboxes().await.expect("list").is_empty());
    assert!(new.list_containers(None).await.expect("list").is_empty());
    assert!(
        new.list_containers(Some("p1"))
            .await
            .expect("list")
            .is_empty()
    );
    let e = new
        .exec_sync(&c.id, &["true".to_owned()], Duration::from_secs(1))
        .await
        .expect_err("not ours");
    assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
    new.stop_container(&c.id, Duration::ZERO)
        .await
        .expect("no-op");
    new.remove_container(&c.id).await.expect("no-op");
    new.remove_sandbox("p1").await.expect("no-op");
    for m in [
        "StopContainer",
        "RemoveContainer",
        "RemovePodSandbox",
        "ExecSync",
    ] {
        assert_eq!(srv.mock.count(m), 0, "{m}");
    }
    // Astra R3 P1-5: while the old handler's sandbox of the pod is still
    // live, the new handler refuses to create a second live sandbox for
    // the same UID (a creation conflict) — and still never touches it.
    let e = new
        .create_sandbox(&sandbox("p1", "fast"))
        .await
        .expect_err("second live sandbox");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    assert!(e.detail().contains("second live sandbox"), "{e}");
    assert_eq!(srv.mock.count("RunPodSandbox"), 1, "no second sandbox");
    assert!(new.list_sandboxes().await.expect("list").is_empty());
    assert_eq!(srv.mock.st().containers.len(), 1, "old container kept");
    for m in [
        "StopContainer",
        "RemoveContainer",
        "StopPodSandbox",
        "RemovePodSandbox",
    ] {
        assert_eq!(srv.mock.count(m), 0, "{m}");
    }
    // A stopped old sandbox whose container still runs (e.g. a runtime
    // that left it behind) is live too.
    let old_sb = srv
        .mock
        .st()
        .sandboxes
        .keys()
        .next()
        .cloned()
        .expect("old sandbox");
    if let Some(sb) = srv.mock.st().sandboxes.get_mut(&old_sb) {
        sb.state = PodSandboxState::SandboxNotready as i32;
    }
    assert!(new.create_sandbox(&sandbox("p1", "fast")).await.is_err());
    assert_eq!(srv.mock.count("RunPodSandbox"), 1);
    // Once its own handler tore it down, the pod is created under the new
    // remote handler, which still never adopts the old container.
    old.stop_sandbox("p1", Duration::ZERO)
        .await
        .expect("old stop");
    new.create_sandbox(&sandbox("p1", "fast"))
        .await
        .expect("sandbox");
    assert!(
        new.list_containers(Some("p1"))
            .await
            .expect("list")
            .is_empty()
    );
    assert_eq!(srv.mock.st().containers.len(), 1, "old container kept");
    srv.stop().await;
}

/// P1-6: a backend validates the requested handler itself (Config error,
/// no `RunPodSandbox`); the empty handler only when it serves the default.
#[tokio::test]
async fn backends_refuse_handlers_they_do_not_serve() {
    let mut srv = MockServer::start("handler").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    let fast = shared_backend(&srv, "fast", "runc", logs.path());
    for (backend, h) in [(&rt, ""), (&rt, "kata"), (&fast, "runc"), (&fast, "")] {
        let e = backend
            .create_sandbox(&sandbox("x", h))
            .await
            .expect_err("unserved handler");
        assert_eq!(e.kind(), ErrorKind::Config, "{h:?}: {e}");
        assert!(e.detail().contains("does not serve"), "{e}");
    }
    assert_eq!(srv.mock.count("RunPodSandbox"), 0);
    let default = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path()))
        .expect("connect")
        .serving_default();
    default
        .create_sandbox(&sandbox("d", ""))
        .await
        .expect("default");
    default
        .create_sandbox(&sandbox("e", default.handler()))
        .await
        .expect("own handler");
    assert_eq!(srv.mock.count("RunPodSandbox"), 2);
    srv.stop().await;
}

/// P1-7: `ImageSpec.runtime_handler` names the remote handler on
/// `ImageStatus`, `PullImage` and `CreateContainer` (per-handler image
/// stores, e.g. containerd snapshotters per runtime class).
#[tokio::test]
async fn image_specs_carry_the_remote_runtime_handler() {
    let mut srv = MockServer::start("imghandler").await;
    let logs = TempDir::new("logs");
    let kata = shared_backend(&srv, "kata", "kata", logs.path());
    kata.create_sandbox(&sandbox("k", "kata"))
        .await
        .expect("sandbox");
    kata.create_container(&container("k", "app", logs.path()))
        .await
        .expect("create");
    {
        let st = srv.mock.st();
        let handlers = |v: Vec<Option<String>>| {
            assert!(!v.is_empty());
            assert!(v.iter().all(|h| h.as_deref() == Some("kata")), "{v:?}");
        };
        handlers(
            st.image_status_requests
                .iter()
                .map(|r| r.image.as_ref().map(|i| i.runtime_handler.clone()))
                .collect(),
        );
        handlers(
            st.pull_requests
                .iter()
                .map(|r| r.image.as_ref().map(|i| i.runtime_handler.clone()))
                .collect(),
        );
        handlers(
            st.create_requests
                .iter()
                .map(|r| {
                    r.config
                        .as_ref()
                        .and_then(|c| c.image.as_ref())
                        .map(|i| i.runtime_handler.clone())
                })
                .collect(),
        );
    }
    srv.stop().await;
}

/// P1-8: the pod's registry credential reaches `PullImageRequest.auth`
/// (private registry, `Always`), and is redacted in every `Debug` output.
#[tokio::test]
async fn private_pulls_present_the_pod_credentials() {
    let mut srv = MockServer::start("auth").await;
    let logs = TempDir::new("logs");
    srv.mock.st().registry_creds = Some(("robot".to_owned(), "s3cr3t-pw".to_owned()));
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    let private = |name: &str, auth: Option<RegistryAuth>| {
        let mut c = container("u", name, logs.path());
        c.image.image = "private/app:1".to_owned();
        c.image.image_id = "private/app@sha256:abc".to_owned();
        c.image_pull_policy = "Always".to_owned();
        c.pull_auth = auth;
        c
    };
    let auth = |pw: &str| RegistryAuth {
        username: "robot".to_owned(),
        password: pw.to_owned(),
        auth: String::new(),
        server_address: String::new(),
        identity_token: String::new(),
        registry_token: String::new(),
    };

    // Anonymous or wrong credential: denied, nothing created.
    for c in [private("anon", None), private("wrong", Some(auth("nope")))] {
        let e = rt.create_container(&c).await.expect_err("denied");
        assert!(e.detail().contains("Unauthenticated"), "{e}");
    }
    assert_eq!(srv.mock.count("CreateContainer"), 0);

    let c = private("app", Some(auth("s3cr3t-pw")));
    rt.create_container(&c).await.expect("authenticated pull");
    let pull = srv.mock.st().pull_requests.last().cloned().expect("pull");
    assert_eq!(
        pull.auth.as_ref(),
        Some(&AuthConfig {
            username: "robot".to_owned(),
            password: "s3cr3t-pw".to_owned(),
            ..AuthConfig::default()
        })
    );
    for shown in [format!("{pull:?}"), format!("{c:?}")] {
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }
    assert_eq!(srv.mock.count("CreateContainer"), 1);
    srv.stop().await;
}

/// Astra R3 P2-3: a runtime's `PullImage` error echoing the pod's
/// credential (password, tokens, `auth`, `Authorization` headers) is
/// scrubbed before it leaves the backend (it becomes the pod Event and the
/// container's `waiting` message).
#[tokio::test]
async fn pull_errors_never_carry_the_pod_credential() {
    let mut srv = MockServer::start("authecho").await;
    let logs = TempDir::new("logs");
    srv.mock.st().registry_creds = Some(("robot".to_owned(), "s3cr3t-pw".to_owned()));
    srv.mock.st().pull_echoes_auth = true;
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    let mut c = container("u", "app", logs.path());
    c.image.image = "private/app:1".to_owned();
    c.image.image_id = "private/app@sha256:abc".to_owned();
    c.image_pull_policy = "Always".to_owned();
    c.pull_auth = Some(RegistryAuth {
        username: "robot".to_owned(),
        password: "Wr0ng-s3cret-pw".to_owned(),
        auth: "cm9ib3Q6V3IwbmctczNjcmV0LXB3".to_owned(),
        server_address: String::new(),
        identity_token: "idt-0123456789".to_owned(),
        registry_token: "reg.tok.987654".to_owned(),
    });
    let e = rt.create_container(&c).await.expect_err("denied");
    let shown = format!("{e} / {e:?} / {}", e.detail());
    assert!(shown.contains("pull access denied"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
    for secret in [
        "Wr0ng-s3cret-pw",
        "cm9ib3Q6V3IwbmctczNjcmV0LXB3",
        "idt-0123456789",
        "reg.tok.987654",
    ] {
        assert!(!shown.contains(secret), "{secret} leaked: {shown}");
    }
    // The runtime really received (and echoed) the credential.
    let pull = srv.mock.st().pull_requests.len();
    assert_eq!(pull, 0, "denied pulls are not recorded");
    assert_eq!(srv.mock.count("PullImage"), 1);
    assert_eq!(srv.mock.count("CreateContainer"), 0);
    srv.stop().await;
}

/// P2-3: `runtime_ready` is `RuntimeService.Status` reporting
/// `RuntimeReady: true` (not mere reachability).
#[tokio::test]
async fn runtime_ready_follows_the_runtime_ready_condition() {
    let mut srv = MockServer::start("ready").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    assert!(rt.runtime_ready().await);
    srv.mock.st().not_ready = true;
    assert!(
        !rt.runtime_ready().await,
        "reachable but RuntimeReady=false"
    );
    srv.mock.st().not_ready = false;
    srv.mock.fail("Status", Status::unavailable("down"));
    assert!(!rt.runtime_ready().await, "unreachable");
    assert!(rt.runtime_ready().await);
    srv.stop().await;
}

/// Astra R1 P1-5 / R2 P1-2: the observed PID / IPC / network namespace
/// modes of `SandboxInfo` come from the runtime's own record
/// (`PodSandboxStatus.linux.namespaces.options`), never from the creation
/// annotations: a sandbox whose status reports other modes than its
/// annotations claim is reported with the STATUS modes, and one whose
/// status omits the namespace options reports every mode as unknown
/// (`None`), which the kubelet never treats as private / `false`.
#[tokio::test]
async fn sandbox_info_reports_status_namespace_modes() {
    let srv = MockServer::start("nsmodes").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&SandboxConfig {
        host_pid: true,
        host_ipc: true,
        ..sandbox("hp", rt.handler())
    })
    .await
    .expect("host-namespace sandbox");
    rt.create_sandbox(&SandboxConfig {
        share_pid: true,
        host_network: true,
        ..sandbox("sp", rt.handler())
    })
    .await
    .expect("shared-pid sandbox");
    rt.create_sandbox(&sandbox("pl", rt.handler()))
        .await
        .expect("plain sandbox");
    let modes = |s: Option<SandboxInfo>| {
        let s = s.expect("sandbox");
        (s.host_pid, s.host_ipc, s.share_pid, s.host_network)
    };
    let observed = |uid: &'static str| rt.pod_sandbox(uid, rt.handler());
    let (t, f) = (Some(true), Some(false));
    assert_eq!(modes(observed("hp").await.expect("hp")), (t, t, f, f));
    assert_eq!(modes(observed("sp").await.expect("sp")), (f, f, t, t));
    assert_eq!(modes(observed("pl").await.expect("pl")), (f, f, f, f));

    // The runtime's record wins over the (forgeable) creation annotations:
    // `hp`'s status now says private PID / IPC namespaces.
    {
        let mut st = srv.mock.st();
        let id = st
            .sandboxes
            .values()
            .find(|s| s.labels.get("io.kubernetes.pod.uid").map(String::as_str) == Some("hp"))
            .map(|s| s.id.clone())
            .expect("hp id");
        let ns = st.sandbox_ns.get_mut(&id).expect("hp namespace options");
        ns.pid = NamespaceMode::Container as i32;
        ns.ipc = NamespaceMode::Pod as i32;
    }
    assert_eq!(modes(observed("hp").await.expect("hp")), (f, f, f, f));
    // Astra R3 P1-2: containers get the sandbox's VERIFIED namespace
    // options — the discrepancy with the requested hostPID / hostIPC modes
    // fails closed; a consistent sandbox passes its reported options on.
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let req = |host_pid, host_ipc, share_pid, host_network| {
        Some(PodNamespaceModes {
            host_network,
            host_pid,
            host_ipc,
            share_pid,
        })
    };
    let e = rt
        .create_container(&ContainerConfig {
            pod_namespaces: req(true, true, false, false),
            ..container("hp", "app", logs.path())
        })
        .await
        .expect_err("namespace discrepancy");
    assert!(e.detail().contains("namespace modes"), "{e}");
    // Astra R4 P1-1: verified against the POD's requested modes, not the
    // sandbox's own record — a sandbox whose status and annotations agree
    // (private namespaces) is refused for a Pod requesting hostPID, and a
    // container without requested modes is refused outright.
    let e = rt
        .create_container(&ContainerConfig {
            pod_namespaces: req(true, false, false, false),
            ..container("pl", "app", logs.path())
        })
        .await
        .expect_err("pod requests hostPID, sandbox is private");
    assert!(e.detail().contains("its Pod requests"), "{e}");
    let e = rt
        .create_container(&ContainerConfig {
            pod_namespaces: None,
            ..container("pl", "app", logs.path())
        })
        .await
        .expect_err("unknown requested modes");
    assert!(e.detail().contains("requested namespace"), "{e}");
    rt.create_container(&ContainerConfig {
        pod_namespaces: req(false, false, true, true),
        ..container("sp", "app", logs.path())
    })
    .await
    .expect("consistent sandbox");
    let last = srv
        .mock
        .st()
        .create_requests
        .last()
        .cloned()
        .expect("create");
    // Astra R5 P2-1: the request's sandbox_config carries the very same
    // verified namespace options as the container.
    let sns = last
        .sandbox_config
        .clone()
        .and_then(|c| c.linux)
        .and_then(|l| l.security_context)
        .and_then(|s| s.namespace_options)
        .expect("sandbox ns");
    let cns = last
        .config
        .and_then(|c| c.linux)
        .and_then(|l| l.security_context)
        .and_then(|s| s.namespace_options)
        .expect("container ns");
    assert_eq!(
        (sns.network, sns.pid, sns.ipc),
        (cns.network, cns.pid, cns.ipc)
    );
    assert_eq!(
        (cns.network, cns.pid, cns.ipc),
        (
            NamespaceMode::Node as i32,
            NamespaceMode::Pod as i32,
            NamespaceMode::Pod as i32
        )
    );

    // No reported namespace options: unknown, never `false`.
    srv.mock.st().hide_sandbox_namespaces = true;
    assert_eq!(
        modes(observed("pl").await.expect("pl")),
        (None, None, None, None)
    );
    srv.mock.st().hide_sandbox_namespaces = false;

    // A listing carries no status: unknown there too.
    let list = rt.list_sandboxes().await.expect("list");
    assert!(
        list.iter()
            .all(|s| s.host_pid.is_none() && s.host_ipc.is_none() && s.share_pid.is_none()),
        "{list:?}"
    );
}

// ============================================================================
// Cgroup parent derived from CRI `RuntimeConfig` (systemd-cgroup containerd)
// ============================================================================

/// [`runtime_config`] with no configured cgroup parent (auto-detect).
fn auto_cgroup_config(log_root: &Path) -> CriRuntimeConfig {
    CriRuntimeConfig {
        cgroup_parent: String::new(),
        ..runtime_config(log_root)
    }
}

fn driver(d: CgroupDriver) -> Option<RuntimeConfigResponse> {
    Some(RuntimeConfigResponse {
        linux: Some(LinuxRuntimeConfiguration {
            cgroup_driver: d as i32,
        }),
    })
}

/// `cgroup_parent` of every `RunPodSandbox` the mock received.
fn run_cgroup_parents(mock: &Mock) -> Vec<String> {
    mock.st()
        .run_requests
        .iter()
        .map(|r| {
            r.config
                .as_ref()
                .and_then(|c| c.linux.as_ref())
                .map(|l| l.cgroup_parent.clone())
                .expect("linux sandbox config")
        })
        .collect()
}

/// Real-containerd `test-crictl` blocker: a `SystemdCgroup = true`
/// runtime rejects the default `/k8s.io/<id>` path, so with no configured
/// parent a systemd-driver runtime gets `kubepods.slice` for every sandbox
/// AND in the sandbox config of `CreateContainer` (containerd derives the
/// container's `kubepods.slice:cri-containerd:<id>` from it). The driver is
/// asked once.
#[tokio::test]
async fn systemd_driver_runtime_gets_the_kubepods_slice_parent() {
    let mut srv = MockServer::start("cg-systemd").await;
    srv.mock.st().runtime_config = driver(CgroupDriver::Systemd);
    let logs = TempDir::new("logs");
    let rt =
        CriPodRuntime::connect(srv.endpoint(), auto_cgroup_config(logs.path())).expect("connect");
    assert_eq!(rt.cgroup_parent(), "", "not derived before first use");
    rt.create_sandbox(&sandbox("uid-a", rt.handler()))
        .await
        .expect("sandbox a");
    rt.create_sandbox(&sandbox("uid-b", rt.handler()))
        .await
        .expect("sandbox b");
    assert_eq!(SYSTEMD_DEFAULT_CGROUP_PARENT, "kubepods.slice");
    assert_eq!(
        run_cgroup_parents(&srv.mock),
        ["kubepods.slice", "kubepods.slice"]
    );
    assert_eq!(rt.cgroup_parent(), "kubepods.slice");
    let calls = srv.mock.calls();
    let pos = |m: &str| calls.iter().position(|c| c == m);
    assert!(pos("RuntimeConfig") < pos("RunPodSandbox"), "{calls:?}");

    rt.create_container(&container("uid-a", "app", logs.path()))
        .await
        .expect("create container");
    let create = srv
        .mock
        .st()
        .create_requests
        .first()
        .cloned()
        .expect("create");
    let parent = create
        .sandbox_config
        .and_then(|c| c.linux)
        .map(|l| l.cgroup_parent);
    assert_eq!(parent.as_deref(), Some("kubepods.slice"));
    assert_eq!(srv.mock.count("RuntimeConfig"), 1, "cached: {calls:?}");
    srv.stop().await;
}

/// A cgroupfs-driver runtime, one stating no driver (no `linux`), and one
/// predating the RPC (`Unimplemented`) all keep the runtime default `""`
/// — asked once, never failing the sandbox.
#[tokio::test]
async fn non_systemd_or_legacy_runtime_keeps_the_runtime_default_parent() {
    let cases = [
        ("cg-cgroupfs", driver(CgroupDriver::Cgroupfs)),
        ("cg-nolinux", Some(RuntimeConfigResponse { linux: None })),
        ("cg-unimpl", None),
    ];
    for (tag, answer) in cases {
        let mut srv = MockServer::start(tag).await;
        srv.mock.st().runtime_config = answer;
        let logs = TempDir::new("logs");
        let rt = CriPodRuntime::connect(srv.endpoint(), auto_cgroup_config(logs.path()))
            .expect("connect");
        rt.create_sandbox(&sandbox("uid-a", rt.handler()))
            .await
            .expect("sandbox a");
        rt.create_sandbox(&sandbox("uid-b", rt.handler()))
            .await
            .expect("sandbox b");
        assert_eq!(run_cgroup_parents(&srv.mock), ["", ""], "{tag}");
        assert_eq!(rt.cgroup_parent(), "", "{tag}");
        assert_eq!(srv.mock.count("RuntimeConfig"), 1, "{tag}: asked once");
        srv.stop().await;
    }
}

/// A configured parent is sent as is; `RuntimeConfig` is never asked.
#[tokio::test]
async fn configured_cgroup_parent_overrides_runtime_config_detection() {
    let mut srv = MockServer::start("cg-explicit").await;
    srv.mock.st().runtime_config = driver(CgroupDriver::Systemd);
    let logs = TempDir::new("logs");
    let cfg = CriRuntimeConfig {
        cgroup_parent: "rustkube.slice".to_owned(),
        ..runtime_config(logs.path())
    };
    let rt = CriPodRuntime::connect(srv.endpoint(), cfg).expect("connect");
    assert_eq!(rt.cgroup_parent(), "rustkube.slice");
    rt.create_sandbox(&sandbox("uid-a", rt.handler()))
        .await
        .expect("sandbox");
    assert_eq!(run_cgroup_parents(&srv.mock), ["rustkube.slice"]);
    assert_eq!(srv.mock.count("RuntimeConfig"), 0);
    srv.stop().await;
}

/// A transient `RuntimeConfig` failure fails the sandbox creation
/// (retryable, nothing sent) instead of caching the runtime default a
/// systemd runtime would reject; the retry asks again. An unknown driver
/// fails closed (upstream kubelet too).
#[tokio::test]
async fn runtime_config_failures_are_not_cached() {
    let mut srv = MockServer::start("cg-transient").await;
    srv.mock.st().runtime_config = driver(CgroupDriver::Systemd);
    srv.mock
        .fail("RuntimeConfig", Status::unavailable("starting up"));
    let logs = TempDir::new("logs");
    let rt =
        CriPodRuntime::connect(srv.endpoint(), auto_cgroup_config(logs.path())).expect("connect");
    let err = rt
        .create_sandbox(&sandbox("uid-a", rt.handler()))
        .await
        .expect_err("transient RuntimeConfig failure");
    assert_eq!(err.kind(), ErrorKind::Runtime, "{err}");
    assert_eq!(srv.mock.count("RunPodSandbox"), 0);
    assert_eq!(rt.cgroup_parent(), "", "failure not cached");
    rt.create_sandbox(&sandbox("uid-a", rt.handler()))
        .await
        .expect("retried sandbox");
    assert_eq!(run_cgroup_parents(&srv.mock), ["kubepods.slice"]);
    assert_eq!(srv.mock.count("RuntimeConfig"), 2);
    srv.stop().await;

    let mut srv = MockServer::start("cg-unknown").await;
    srv.mock.st().runtime_config = Some(RuntimeConfigResponse {
        linux: Some(LinuxRuntimeConfiguration { cgroup_driver: 7 }),
    });
    let logs = TempDir::new("logs");
    let rt =
        CriPodRuntime::connect(srv.endpoint(), auto_cgroup_config(logs.path())).expect("connect");
    let err = rt
        .create_sandbox(&sandbox("uid-a", rt.handler()))
        .await
        .expect_err("unknown cgroup driver");
    assert!(err.to_string().contains("unknown cgroup driver 7"), "{err}");
    assert_eq!(srv.mock.count("RunPodSandbox"), 0);
    srv.stop().await;
}

/// Astra 6.3 H5 regression: external CRI `supplemental_groups_policy_support`
/// reports exactly what CRI `StatusResponse.features` advertises (`true`,
/// `false`, or `None`), and `CreateContainer` sends `Strict` vs `Merge` on
/// `LinuxContainerSecurityContext.supplemental_groups_policy` (field 17).
#[tokio::test]
async fn supplemental_groups_policy_capability_and_wire_context() {
    let mut srv = MockServer::start("sgp-cap").await;
    let logs = TempDir::new("logs");
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");

    // 1. Default mock advertises `supplemental_groups_policy: true`.
    assert_eq!(rt.supplemental_groups_policy_support().await, Some(true));

    // 2. Runtime explicitly reports `supplemental_groups_policy: false`.
    srv.mock.st().status_features = Some(Some(RuntimeFeatures {
        supplemental_groups_policy: false,
        user_namespaces_host_network: false,
        mount_options: false,
    }));
    assert_eq!(rt.supplemental_groups_policy_support().await, Some(false));

    // 3. Older CRI runtime omits `StatusResponse.features` altogether -> `None`.
    srv.mock.st().status_features = Some(None);
    assert_eq!(rt.supplemental_groups_policy_support().await, None);

    // 4. Outgoing `CreateContainer` carries `Strict` (1) vs `Merge` (0).
    rt.create_sandbox(&sandbox("uid-sgp", rt.handler()))
        .await
        .expect("sandbox");
    let mut c_strict = container("uid-sgp", "c-strict", logs.path());
    c_strict.security.supplemental_groups_policy =
        rk_kubelet::runtime::SupplementalGroupsPolicy::Strict;
    rt.create_container(&c_strict).await.expect("create strict");
    let mut c_merge = container("uid-sgp", "c-merge", logs.path());
    c_merge.security.supplemental_groups_policy =
        rk_kubelet::runtime::SupplementalGroupsPolicy::Merge;
    rt.create_container(&c_merge).await.expect("create merge");

    let reqs = srv.mock.st().create_requests.clone();
    assert_eq!(reqs.len(), 2);
    let policy_of = |req: &CreateContainerRequest| {
        req.config
            .as_ref()
            .and_then(|c| c.linux.as_ref())
            .and_then(|l| l.security_context.as_ref())
            .map(|sc| sc.supplemental_groups_policy)
    };
    assert_eq!(
        policy_of(&reqs[0]),
        Some(rustkube_cri_client::proto::SupplementalGroupsPolicy::Strict as i32)
    );
    assert_eq!(
        policy_of(&reqs[1]),
        Some(rustkube_cri_client::proto::SupplementalGroupsPolicy::Merge as i32)
    );
    srv.stop().await;
}

/// N8/N9 end-to-end test: macOS VM CRI bridge translates sandbox `log_directory`
/// and container `CriMount.host_path` from `<host_root>` to `<guest_root>`,
/// preserves relative `log_path`, refuses mounts outside `<host_root>` at the
/// translator layer, enforces `0600` socket / `0700` parent hardening on initial
/// connect and subsequent fresh dials, and reports `CriPodNetwork::ready()`.
#[tokio::test]
async fn vm_bridge_end_to_end_translation_and_socket_hardening() {
    use rk_kubelet::runtime::PodNetwork as _;

    let mut srv = MockServer::start("vm-bridge-e2e").await;

    // 1. Overly permissive socket modes are rejected (0660 for non-root owner; 0644 always).
    if rustix::process::geteuid().as_raw() != 0 {
        std::fs::set_permissions(&srv.socket, std::fs::Permissions::from_mode(0o660))
            .expect("chmod");
        let err = CriClient::connect_with_vm_hardening(srv.endpoint(), fast_timeouts())
            .expect_err("0660 user-owned VM CRI socket must be rejected");
        assert!(err.contains("allow group access"), "{err}");
    }
    std::fs::set_permissions(&srv.socket, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let err = CriClient::connect_with_vm_hardening(srv.endpoint(), fast_timeouts())
        .expect_err("0644 world-readable VM CRI socket must be rejected");
    assert!(err.contains("allow world access"), "{err}");

    // 2. Group-writable immediate parent dir is rejected even with a 0600 socket.
    std::fs::set_permissions(&srv.socket, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    std::fs::set_permissions(srv._dir.path(), std::fs::Permissions::from_mode(0o775))
        .expect("chmod parent");
    let err = CriClient::connect_with_vm_hardening(srv.endpoint(), fast_timeouts())
        .expect_err("group-writable immediate parent dir must be rejected");
    assert!(err.contains("writable by group/other"), "{err}");
    std::fs::set_permissions(srv._dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("restore parent");

    // 3. Hardened 0600 socket in 0700 dir connects cleanly and reports NetworkReady.
    let client =
        CriClient::connect_with_vm_hardening(srv.endpoint(), fast_timeouts()).expect("connect");
    let net = rustkube_cri_client::CriPodNetwork::new(client.clone());
    assert!(net.ready().await);

    // 4. Sandbox + Container paths translate cleanly from host_root -> /mnt/rk-vm.
    // Keep `private_root = shared` and `host_root = shared/vm` so a sibling
    // `shared/other` passes `check_private_path` and reaches the translator check.
    let shared = TempDir::new("vm-shared");
    let vm_dir = shared.path().join("vm");
    std::fs::create_dir_all(&vm_dir).expect("mkdir vm");
    std::fs::set_permissions(&vm_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod vm");
    let host_root = vm_dir.to_str().expect("utf8");
    let tr = rustkube_cri_client::VmMountTranslator::new(host_root, "/mnt/rk-vm").expect("tr");
    let mut cfg = runtime_config(&vm_dir);
    cfg.private_root = shared.path().to_path_buf();
    cfg.vm_mount_translator = Some(tr);
    let rt = CriPodRuntime::new(client.clone(), cfg);

    rt.create_sandbox(&sandbox("uid-vm1", rt.handler()))
        .await
        .expect("create sandbox");
    let run_req = srv.mock.st().run_requests.last().cloned().expect("run req");
    let sb_log_dir = run_req.config.expect("sb cfg").log_directory;
    assert_eq!(sb_log_dir, "/mnt/rk-vm/default_pod-uid-vm1_uid-vm1");

    let c_ok = container("uid-vm1", "app", &vm_dir);
    rt.create_container(&c_ok).await.expect("create container");
    let c_req = srv
        .mock
        .st()
        .create_requests
        .last()
        .cloned()
        .expect("create req");
    let c_cfg = c_req.config.expect("c cfg");
    assert_eq!(c_cfg.log_path, "app/0.log");
    assert_eq!(
        c_cfg.mounts.first().map(|m| m.host_path.as_str()),
        Some("/mnt/rk-vm/vol-uid-vm1-app")
    );

    // 5. A kubelet-private mount outside host_root fails specifically in VmMountTranslator.
    let sibling = shared.path().join("other");
    std::fs::create_dir_all(&sibling).expect("mkdir sibling");
    std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o700))
        .expect("chmod sibling");
    let mut c_escape = container("uid-vm1", "escape", &vm_dir);
    let outside_vol = volume_dir(&sibling, "uid-vm1", "escape");
    if let Some(m) = c_escape.mounts.first_mut() {
        m.host_path.clone_from(&outside_vol);
        m.root = Some(pinned_volume(&outside_vol));
    }
    let before = srv.mock.st().create_requests.len();
    let err = rt
        .create_container(&c_escape)
        .await
        .expect_err("escaped mount must fail closed");
    assert!(
        err.to_string().contains("outside VM shared host_root"),
        "expected translator confinement error, got: {err}"
    );
    assert_eq!(
        srv.mock.st().create_requests.len(),
        before,
        "escaped mount must fail closed before reaching CRI"
    );

    // 6. Post-connect socket permission regression is caught on subsequent fresh dials.
    std::fs::set_permissions(&srv.socket, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let err = client
        .peer_pid()
        .await
        .expect_err("fresh dial after socket chmod 0644 must be rejected");
    assert!(
        err.to_string().contains("allow world access"),
        "expected socket permission failure, got: {err}"
    );

    srv.stop().await;
}
