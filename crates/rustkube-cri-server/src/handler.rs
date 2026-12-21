//! Read-only CRI v1 `GrpcHandler` implementation over `rk-kubelet` traits.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rk_csi_node::proto::Message;
use rk_csi_node::server::{GrpcHandler, decode_request};
use rk_csi_node::{Code, Status};
use rk_kubelet::runtime::{ContainerInfo, ContainerRunState, ImageService, PodRuntime, SandboxInfo};

use crate::policy::{AccessMode, RpcDisposition, classify_method};
use crate::proto;

/// CRI v1 gRPC handler backed by any `rk-kubelet` [`PodRuntime`] and
/// [`ImageService`]. Defaults to [`AccessMode::ReadOnly`]; opt-in hardened
/// read-write mode is constructed via [`Self::with_access_mode`].
#[derive(Debug)]
pub struct CriReadOnlyHandler<R, I> {
    pub(crate) runtime: Arc<R>,
    pub(crate) images: Arc<I>,
    runtime_name: String,
    runtime_version: String,
    image_fs_root: Option<PathBuf>,
    pub(crate) access_mode: AccessMode,
}

impl<R, I> CriReadOnlyHandler<R, I> {
    /// Creates a strictly read-only CRI v1 handler.
    #[must_use]
    pub fn new(
        runtime: Arc<R>,
        images: Arc<I>,
        runtime_name: String,
        runtime_version: String,
        image_fs_root: Option<PathBuf>,
    ) -> Self {
        Self::with_access_mode(
            runtime,
            images,
            runtime_name,
            runtime_version,
            image_fs_root,
            AccessMode::ReadOnly,
        )
    }

    /// Creates a CRI v1 handler enforcing `access_mode`.
    #[must_use]
    pub fn with_access_mode(
        runtime: Arc<R>,
        images: Arc<I>,
        runtime_name: String,
        runtime_version: String,
        image_fs_root: Option<PathBuf>,
        access_mode: AccessMode,
    ) -> Self {
        Self {
            runtime,
            images,
            runtime_name,
            runtime_version,
            image_fs_root,
            access_mode,
        }
    }
}

fn to_cri_sandbox_state(ready: bool) -> i32 {
    if ready {
        proto::SANDBOX_READY
    } else {
        proto::SANDBOX_NOTREADY
    }
}

fn to_cri_container_state(state: ContainerRunState) -> i32 {
    match state {
        ContainerRunState::Created => proto::CONTAINER_CREATED,
        ContainerRunState::Running => proto::CONTAINER_RUNNING,
        ContainerRunState::Exited => proto::CONTAINER_EXITED,
        ContainerRunState::Unknown => proto::CONTAINER_UNKNOWN,
    }
}

fn ns_to_i64(ns: u64) -> i64 {
    i64::try_from(ns).unwrap_or(i64::MAX)
}

fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

fn sandbox_labels(sb: &SandboxInfo) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert("io.kubernetes.pod.name".to_owned(), sb.name.clone());
    labels.insert(
        "io.kubernetes.pod.namespace".to_owned(),
        sb.namespace.clone(),
    );
    labels.insert("io.kubernetes.pod.uid".to_owned(), sb.pod_uid.clone());
    labels
}

fn container_labels(c: &ContainerInfo) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert("io.kubernetes.container.name".to_owned(), c.name.clone());
    labels.insert("io.kubernetes.pod.uid".to_owned(), c.pod_uid.clone());
    labels
}

fn labels_match(actual: &BTreeMap<String, String>, selector: &BTreeMap<String, String>) -> bool {
    selector
        .iter()
        .all(|(k, want)| actual.get(k).is_some_and(|got| got == want))
}

pub(crate) fn map_rt_err(op: &str, e: &rk_kubelet::Error) -> Status {
    Status::new(Code::Internal, format!("{op}: {e}"))
}

fn sandbox_to_proto(sb: &SandboxInfo) -> proto::PodSandbox {
    proto::PodSandbox {
        id: sb.pod_uid.clone(),
        metadata: Some(proto::PodSandboxMetadata {
            name: sb.name.clone(),
            uid: sb.pod_uid.clone(),
            namespace: sb.namespace.clone(),
            attempt: 0,
        }),
        state: to_cri_sandbox_state(sb.ready),
        created_at: ns_to_i64(sb.created_ns),
        labels: sandbox_labels(sb),
        annotations: BTreeMap::new(),
        runtime_handler: sb.runtime_handler.clone().unwrap_or_default(),
    }
}

fn container_to_proto(c: &ContainerInfo) -> proto::Container {
    proto::Container {
        id: c.id.clone(),
        pod_sandbox_id: c.pod_uid.clone(),
        metadata: Some(proto::ContainerMetadata {
            name: c.name.clone(),
            attempt: c.attempt,
        }),
        image: None,
        image_ref: String::new(),
        state: to_cri_container_state(c.state),
        created_at: ns_to_i64(c.created_ns),
        labels: container_labels(c),
        annotations: BTreeMap::new(),
        image_id: String::new(),
    }
}

fn container_status_to_proto(c: &ContainerInfo) -> proto::ContainerStatus {
    let (finished_at, exit_code, reason, message) = match &c.exit {
        Some(ex) => (
            ns_to_i64(ex.finished_ns),
            ex.code,
            ex.reason.clone(),
            String::new(),
        ),
        None => (0, 0, String::new(), String::new()),
    };
    // Security invariant (`RustKube.N2CriServerSecurity::readonly_status_never_exposes_env_secrets`):
    // Container environment variables (which may hold Secret values) are NEVER serialized here.
    proto::ContainerStatus {
        id: c.id.clone(),
        metadata: Some(proto::ContainerMetadata {
            name: c.name.clone(),
            attempt: c.attempt,
        }),
        state: to_cri_container_state(c.state),
        created_at: ns_to_i64(c.created_ns),
        started_at: ns_to_i64(c.started_ns),
        finished_at,
        exit_code,
        image: None,
        image_ref: String::new(),
        reason,
        message,
        labels: container_labels(c),
        annotations: BTreeMap::new(),
        log_path: String::new(),
        image_id: String::new(),
    }
}

fn container_stats_to_proto(c: &ContainerInfo) -> proto::ContainerStats {
    proto::ContainerStats {
        attributes: Some(proto::ContainerAttributes {
            id: c.id.clone(),
            metadata: Some(proto::ContainerMetadata {
                name: c.name.clone(),
                attempt: c.attempt,
            }),
            labels: container_labels(c),
            annotations: BTreeMap::new(),
        }),
    }
}

fn sandbox_stats_to_proto(sb: &SandboxInfo) -> proto::PodSandboxStats {
    proto::PodSandboxStats {
        attributes: Some(proto::PodSandboxAttributes {
            id: sb.pod_uid.clone(),
            metadata: Some(proto::PodSandboxMetadata {
                name: sb.name.clone(),
                uid: sb.pod_uid.clone(),
                namespace: sb.namespace.clone(),
                attempt: 0,
            }),
            labels: sandbox_labels(sb),
            annotations: BTreeMap::new(),
        }),
    }
}

impl<R: PodRuntime, I: ImageService> CriReadOnlyHandler<R, I> {
    async fn handle_version(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let _req: proto::VersionRequest = decode_request(&raw)?;
        let resp = proto::VersionResponse {
            version: "0.1.0".to_owned(),
            runtime_name: self.runtime_name.clone(),
            runtime_version: self.runtime_version.clone(),
            runtime_api_version: "v1".to_owned(),
        };
        Ok(resp.encode_to_vec())
    }

    async fn handle_status(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let _req: proto::StatusRequest = decode_request(&raw)?;
        let ready = self.runtime.runtime_ready().await;
        let resp = proto::StatusResponse {
            status: Some(proto::RuntimeStatus {
                conditions: vec![
                    proto::RuntimeCondition {
                        r#type: "RuntimeReady".to_owned(),
                        status: ready,
                        reason: if ready {
                            String::new()
                        } else {
                            "RuntimeNotReady".to_owned()
                        },
                        message: String::new(),
                    },
                    proto::RuntimeCondition {
                        r#type: "NetworkReady".to_owned(),
                        status: ready,
                        reason: String::new(),
                        message: String::new(),
                    },
                ],
            }),
            info: BTreeMap::new(),
        };
        Ok(resp.encode_to_vec())
    }

    async fn handle_list_pod_sandbox(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ListPodSandboxRequest = decode_request(&raw)?;
        let sandboxes = self
            .runtime
            .list_sandboxes()
            .await
            .map_err(|e| map_rt_err("list_sandboxes", &e))?;
        let items = sandboxes
            .iter()
            .filter(|sb| {
                let Some(f) = &req.filter else {
                    return true;
                };
                if !f.id.is_empty() && sb.pod_uid != f.id {
                    return false;
                }
                if let Some(sv) = &f.state {
                    if to_cri_sandbox_state(sb.ready) != sv.state {
                        return false;
                    }
                }
                f.label_selector.is_empty()
                    || labels_match(&sandbox_labels(sb), &f.label_selector)
            })
            .map(sandbox_to_proto)
            .collect();
        Ok(proto::ListPodSandboxResponse { items }.encode_to_vec())
    }

    async fn handle_pod_sandbox_status(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::PodSandboxStatusRequest = decode_request(&raw)?;
        if req.pod_sandbox_id.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "pod_sandbox_id is required",
            ));
        }
        let sandboxes = self
            .runtime
            .list_sandboxes()
            .await
            .map_err(|e| map_rt_err("list_sandboxes", &e))?;
        let Some(sb) = sandboxes.into_iter().find(|s| s.pod_uid == req.pod_sandbox_id) else {
            return Err(Status::new(
                Code::NotFound,
                format!("pod sandbox {:?} not found", req.pod_sandbox_id),
            ));
        };
        let ips = self
            .runtime
            .sandbox_ips(&sb.pod_uid)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let network = if ips.is_empty() {
            None
        } else {
            let primary = ips.first().cloned().unwrap_or_default();
            let additional_ips = ips.into_iter().map(|ip| proto::PodIp { ip }).collect();
            Some(proto::PodSandboxNetworkStatus {
                ip: primary,
                additional_ips,
            })
        };
        let status = proto::PodSandboxStatus {
            id: sb.pod_uid.clone(),
            metadata: Some(proto::PodSandboxMetadata {
                name: sb.name.clone(),
                uid: sb.pod_uid.clone(),
                namespace: sb.namespace.clone(),
                attempt: 0,
            }),
            state: to_cri_sandbox_state(sb.ready),
            created_at: ns_to_i64(sb.created_ns),
            network,
            labels: sandbox_labels(&sb),
            annotations: BTreeMap::new(),
            runtime_handler: sb.runtime_handler.unwrap_or_default(),
        };
        Ok(proto::PodSandboxStatusResponse {
            status: Some(status),
            info: BTreeMap::new(),
        }
        .encode_to_vec())
    }

    async fn handle_list_containers(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ListContainersRequest = decode_request(&raw)?;
        let pod_filter = req
            .filter
            .as_ref()
            .map(|f| f.pod_sandbox_id.as_str())
            .filter(|s| !s.is_empty());
        let containers = self
            .runtime
            .list_containers(pod_filter)
            .await
            .map_err(|e| map_rt_err("list_containers", &e))?;
        let items = containers
            .iter()
            .filter(|c| {
                let Some(f) = &req.filter else {
                    return true;
                };
                if !f.id.is_empty() && c.id != f.id {
                    return false;
                }
                if !f.pod_sandbox_id.is_empty() && c.pod_uid != f.pod_sandbox_id {
                    return false;
                }
                if let Some(sv) = &f.state {
                    if to_cri_container_state(c.state) != sv.state {
                        return false;
                    }
                }
                f.label_selector.is_empty()
                    || labels_match(&container_labels(c), &f.label_selector)
            })
            .map(container_to_proto)
            .collect();
        Ok(proto::ListContainersResponse { containers: items }.encode_to_vec())
    }

    async fn handle_container_status(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ContainerStatusRequest = decode_request(&raw)?;
        if req.container_id.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "container_id is required",
            ));
        }
        let containers = self
            .runtime
            .list_containers(None)
            .await
            .map_err(|e| map_rt_err("list_containers", &e))?;
        let Some(c) = containers.into_iter().find(|c| c.id == req.container_id) else {
            return Err(Status::new(
                Code::NotFound,
                format!("container {:?} not found", req.container_id),
            ));
        };
        Ok(proto::ContainerStatusResponse {
            status: Some(container_status_to_proto(&c)),
            info: BTreeMap::new(),
        }
        .encode_to_vec())
    }

    async fn handle_container_stats(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ContainerStatsRequest = decode_request(&raw)?;
        if req.container_id.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "container_id is required",
            ));
        }
        let containers = self
            .runtime
            .list_containers(None)
            .await
            .map_err(|e| map_rt_err("list_containers", &e))?;
        let Some(c) = containers.into_iter().find(|c| c.id == req.container_id) else {
            return Err(Status::new(
                Code::NotFound,
                format!("container {:?} not found", req.container_id),
            ));
        };
        Ok(proto::ContainerStatsResponse {
            stats: Some(container_stats_to_proto(&c)),
        }
        .encode_to_vec())
    }

    async fn handle_list_container_stats(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ListContainerStatsRequest = decode_request(&raw)?;
        let pod_filter = req
            .filter
            .as_ref()
            .map(|f| f.pod_sandbox_id.as_str())
            .filter(|s| !s.is_empty());
        let containers = self
            .runtime
            .list_containers(pod_filter)
            .await
            .map_err(|e| map_rt_err("list_containers", &e))?;
        let stats = containers
            .iter()
            .filter(|c| {
                let Some(f) = &req.filter else {
                    return true;
                };
                if !f.id.is_empty() && c.id != f.id {
                    return false;
                }
                if !f.pod_sandbox_id.is_empty() && c.pod_uid != f.pod_sandbox_id {
                    return false;
                }
                f.label_selector.is_empty()
                    || labels_match(&container_labels(c), &f.label_selector)
            })
            .map(container_stats_to_proto)
            .collect();
        Ok(proto::ListContainerStatsResponse { stats }.encode_to_vec())
    }

    async fn handle_pod_sandbox_stats(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::PodSandboxStatsRequest = decode_request(&raw)?;
        if req.pod_sandbox_id.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "pod_sandbox_id is required",
            ));
        }
        let sandboxes = self
            .runtime
            .list_sandboxes()
            .await
            .map_err(|e| map_rt_err("list_sandboxes", &e))?;
        let Some(sb) = sandboxes.into_iter().find(|s| s.pod_uid == req.pod_sandbox_id) else {
            return Err(Status::new(
                Code::NotFound,
                format!("pod sandbox {:?} not found", req.pod_sandbox_id),
            ));
        };
        Ok(proto::PodSandboxStatsResponse {
            stats: Some(sandbox_stats_to_proto(&sb)),
        }
        .encode_to_vec())
    }

    async fn handle_list_pod_sandbox_stats(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ListPodSandboxStatsRequest = decode_request(&raw)?;
        let sandboxes = self
            .runtime
            .list_sandboxes()
            .await
            .map_err(|e| map_rt_err("list_sandboxes", &e))?;
        let stats = sandboxes
            .iter()
            .filter(|sb| {
                let Some(f) = &req.filter else {
                    return true;
                };
                if !f.id.is_empty() && sb.pod_uid != f.id {
                    return false;
                }
                f.label_selector.is_empty()
                    || labels_match(&sandbox_labels(sb), &f.label_selector)
            })
            .map(sandbox_stats_to_proto)
            .collect();
        Ok(proto::ListPodSandboxStatsResponse { stats }.encode_to_vec())
    }

    async fn handle_image_status(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ImageStatusRequest = decode_request(&raw)?;
        let image_name = req.image.as_ref().map_or("", |i| i.image.as_str());
        if image_name.is_empty() {
            return Err(Status::new(Code::InvalidArgument, "image is required"));
        }
        let found = self
            .images
            .image_status(image_name)
            .await
            .map_err(|e| map_rt_err("image_status", &e))?;
        let image = found.map(|img| proto::Image {
            id: img.image_id.clone(),
            repo_tags: vec![img.image.clone()],
            repo_digests: if img.image_id.contains('@') {
                vec![img.image_id.clone()]
            } else {
                Vec::new()
            },
            size: 0,
            username: img.user,
            spec: Some(proto::ImageSpec {
                image: img.image,
                image_ref: img.image_id,
                ..proto::ImageSpec::default()
            }),
            pinned: false,
        });
        Ok(proto::ImageStatusResponse {
            image,
            info: BTreeMap::new(),
        }
        .encode_to_vec())
    }

    async fn handle_list_images(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ListImagesRequest = decode_request(&raw)?;
        let mut images = Vec::new();
        if let Some(name) = req
            .filter
            .as_ref()
            .and_then(|f| f.image.as_ref())
            .map(|s| s.image.as_str())
            .filter(|s| !s.is_empty())
        {
            if let Some(img) = self
                .images
                .image_status(name)
                .await
                .map_err(|e| map_rt_err("image_status", &e))?
            {
                images.push(proto::Image {
                    id: img.image_id.clone(),
                    repo_tags: vec![img.image.clone()],
                    repo_digests: if img.image_id.contains('@') {
                        vec![img.image_id.clone()]
                    } else {
                        Vec::new()
                    },
                    size: 0,
                    username: img.user,
                    spec: Some(proto::ImageSpec {
                        image: img.image,
                        image_ref: img.image_id,
                        ..proto::ImageSpec::default()
                    }),
                    pinned: false,
                });
            }
        }
        Ok(proto::ListImagesResponse { images }.encode_to_vec())
    }

    async fn handle_image_fs_info(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let _req: proto::ImageFsInfoRequest = decode_request(&raw)?;
        let mut image_filesystems = Vec::new();
        if let Some(root) = &self.image_fs_root {
            if let Ok(st) = rustix::fs::statvfs(root) {
                #[allow(clippy::useless_conversion)]
                let used_bytes = u64::from(st.f_blocks)
                    .saturating_sub(u64::from(st.f_bfree))
                    .saturating_mul(u64::from(st.f_frsize));
                #[allow(clippy::useless_conversion)]
                let inodes_used = u64::from(st.f_files).saturating_sub(u64::from(st.f_ffree));
                image_filesystems.push(proto::FilesystemUsage {
                    timestamp: now_unix_nanos(),
                    fs_id: Some(proto::FilesystemIdentifier {
                        mountpoint: root.display().to_string(),
                    }),
                    used_bytes: Some(proto::UInt64Value { value: used_bytes }),
                    inodes_used: Some(proto::UInt64Value { value: inodes_used }),
                });
            }
        }
        Ok(proto::ImageFsInfoResponse { image_filesystems }.encode_to_vec())
    }
}

impl<R: PodRuntime, I: ImageService> GrpcHandler for CriReadOnlyHandler<R, I> {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match classify_method(self.access_mode, method) {
            RpcDisposition::PermissionDenied => {
                return Err(Status::new(
                    Code::PermissionDenied,
                    format!("CRI RPC {method} is disabled by socket access policy"),
                ));
            }
            RpcDisposition::Unimplemented => {
                return Err(Status::new(
                    Code::Unimplemented,
                    format!("CRI method {method} is not supported"),
                ));
            }
            RpcDisposition::AllowReadOnly
            | RpcDisposition::AllowLifecycle
            | RpcDisposition::AllowExecSync => {}
        }
        match method {
            "/runtime.v1.RuntimeService/Version" => self.handle_version(request).await,
            "/runtime.v1.RuntimeService/Status" => self.handle_status(request).await,
            "/runtime.v1.RuntimeService/ListPodSandbox" => {
                self.handle_list_pod_sandbox(request).await
            }
            "/runtime.v1.RuntimeService/PodSandboxStatus" => {
                self.handle_pod_sandbox_status(request).await
            }
            "/runtime.v1.RuntimeService/ListContainers" => {
                self.handle_list_containers(request).await
            }
            "/runtime.v1.RuntimeService/ContainerStatus" => {
                self.handle_container_status(request).await
            }
            "/runtime.v1.RuntimeService/ContainerStats" => {
                self.handle_container_stats(request).await
            }
            "/runtime.v1.RuntimeService/ListContainerStats" => {
                self.handle_list_container_stats(request).await
            }
            "/runtime.v1.RuntimeService/PodSandboxStats" => {
                self.handle_pod_sandbox_stats(request).await
            }
            "/runtime.v1.RuntimeService/ListPodSandboxStats" => {
                self.handle_list_pod_sandbox_stats(request).await
            }
            "/runtime.v1.ImageService/ImageStatus" => self.handle_image_status(request).await,
            "/runtime.v1.ImageService/ListImages" => self.handle_list_images(request).await,
            "/runtime.v1.ImageService/ImageFsInfo" => self.handle_image_fs_info(request).await,
            "/runtime.v1.RuntimeService/RunPodSandbox" => {
                self.handle_run_pod_sandbox(request).await
            }
            "/runtime.v1.RuntimeService/StopPodSandbox" => {
                self.handle_stop_pod_sandbox(request).await
            }
            "/runtime.v1.RuntimeService/RemovePodSandbox" => {
                self.handle_remove_pod_sandbox(request).await
            }
            "/runtime.v1.RuntimeService/CreateContainer" => {
                self.handle_create_container(request).await
            }
            "/runtime.v1.RuntimeService/StartContainer" => {
                self.handle_start_container(request).await
            }
            "/runtime.v1.RuntimeService/StopContainer" => {
                self.handle_stop_container(request).await
            }
            "/runtime.v1.RuntimeService/RemoveContainer" => {
                self.handle_remove_container(request).await
            }
            "/runtime.v1.ImageService/PullImage" => self.handle_pull_image(request).await,
            "/runtime.v1.RuntimeService/ExecSync" => self.handle_exec_sync(request).await,
            _ => Err(Status::new(
                Code::Unimplemented,
                format!("CRI method {method} is not supported"),
            )),
        }
    }
}
