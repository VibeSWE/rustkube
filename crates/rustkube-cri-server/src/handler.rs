//! Read-only CRI v1 `GrpcHandler` implementation over `rk-kubelet` traits.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rk_csi_node::proto::Message;
use rk_csi_node::server::{GrpcHandler, MessageStream, decode_request};
use rk_csi_node::{Code, Status};
use rk_kubelet::runtime::{ContainerRunState, ImageService, PodRuntime, SandboxInfo};

use crate::identity::{
    LABEL_POD_NAME, LABEL_POD_NAMESPACE, LABEL_POD_UID, LabelledContainer, apply_selector,
    list_labelled,
};
use crate::policy::{AccessMode, LIST_STREAMING_METHODS, RpcDisposition, classify_method};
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
    pub(crate) pods: Option<rk_kubelet::KubeletPodLookup>,
    pub(crate) metrics: Option<crate::MetricsSource>,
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
            pods: None,
            metrics: None,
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

fn sandbox_labels(
    sb: &SandboxInfo,
    recorded: Option<BTreeMap<String, String>>,
    pods: Option<&rk_kubelet::KubeletPodLookup>,
) -> BTreeMap<String, String> {
    // Creation-time labels, as CRI defines them. The live pod only stands in
    // for a sandbox created before labels were recorded.
    let mut labels = recorded
        .or_else(|| {
            let lookup = pods?;
            let (pod, _) = lookup.pod_and_status(&sb.namespace, &sb.name)?;
            if lookup.runtime_uid(&pod.0.metadata.uid) != sb.pod_uid {
                return None;
            }
            pod.0.metadata.labels.clone()
        })
        .unwrap_or_default();
    // The runtime's identity always wins over user-provided labels.
    labels.insert(LABEL_POD_NAME.to_owned(), sb.name.clone());
    labels.insert(LABEL_POD_NAMESPACE.to_owned(), sb.namespace.clone());
    labels.insert(LABEL_POD_UID.to_owned(), sb.pod_uid.clone());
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

fn image_to_proto(image: String, image_id: String, username: String) -> proto::Image {
    proto::Image {
        id: image_id.clone(),
        repo_tags: vec![image.clone()],
        repo_digests: if image_id.contains('@') {
            vec![image_id.clone()]
        } else {
            Vec::new()
        },
        size: 0,
        username,
        spec: Some(proto::ImageSpec {
            image,
            image_ref: image_id,
            ..proto::ImageSpec::default()
        }),
        pinned: false,
    }
}

fn sandbox_to_proto(sb: &SandboxInfo, labels: BTreeMap<String, String>) -> proto::PodSandbox {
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
        labels,
        annotations: BTreeMap::new(),
        runtime_handler: sb.runtime_handler.clone().unwrap_or_default(),
    }
}

fn container_to_proto(lc: &LabelledContainer) -> proto::Container {
    let c = &lc.info;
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
        labels: lc.labels.clone(),
        annotations: BTreeMap::new(),
        image_id: String::new(),
    }
}

fn container_status_to_proto(lc: &LabelledContainer) -> proto::ContainerStatus {
    let c = &lc.info;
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
        labels: lc.labels.clone(),
        annotations: BTreeMap::new(),
        log_path: String::new(),
        image_id: String::new(),
    }
}

fn container_stats_to_proto(lc: &LabelledContainer) -> proto::ContainerStats {
    let c = &lc.info;
    proto::ContainerStats {
        attributes: Some(proto::ContainerAttributes {
            id: c.id.clone(),
            metadata: Some(proto::ContainerMetadata {
                name: c.name.clone(),
                attempt: c.attempt,
            }),
            labels: lc.labels.clone(),
            annotations: BTreeMap::new(),
        }),
    }
}

fn sandbox_stats_to_proto(
    sb: &SandboxInfo,
    labels: BTreeMap<String, String>,
) -> proto::PodSandboxStats {
    proto::PodSandboxStats {
        attributes: Some(proto::PodSandboxAttributes {
            id: sb.pod_uid.clone(),
            metadata: Some(proto::PodSandboxMetadata {
                name: sb.name.clone(),
                uid: sb.pod_uid.clone(),
                namespace: sb.namespace.clone(),
                attempt: 0,
            }),
            labels,
            annotations: BTreeMap::new(),
        }),
    }
}

impl<R: PodRuntime, I: ImageService> CriReadOnlyHandler<R, I> {
    async fn labels_of(&self, sb: &SandboxInfo) -> BTreeMap<String, String> {
        let recorded = self.runtime.sandbox_labels(&sb.pod_uid).await;
        sandbox_labels(sb, recorded, self.pods.as_ref())
    }

    /// Sandboxes passing `keep` and the label selector, with their labels.
    async fn select_sandboxes(
        &self,
        keep: impl Fn(&SandboxInfo) -> bool,
        selector: &BTreeMap<String, String>,
    ) -> Result<Vec<(SandboxInfo, BTreeMap<String, String>)>, Status> {
        let mut out = Vec::new();
        for sb in self
            .runtime
            .list_sandboxes()
            .await
            .map_err(|e| map_rt_err("list_sandboxes", &e))?
        {
            if !keep(&sb) {
                continue;
            }
            let labels = self.labels_of(&sb).await;
            if labels_match(&labels, selector) {
                out.push((sb, labels));
            }
        }
        Ok(out)
    }

    /// The socket's access policy for `method`, unary or streaming.
    fn check_access(&self, method: &str) -> Result<(), Status> {
        match classify_method(self.access_mode, method) {
            RpcDisposition::PermissionDenied => Err(Status::new(
                Code::PermissionDenied,
                format!("CRI RPC {method} is disabled by socket access policy"),
            )),
            RpcDisposition::Unimplemented => Err(Status::new(
                Code::Unimplemented,
                format!("CRI method {method} is not supported"),
            )),
            RpcDisposition::AllowReadOnly
            | RpcDisposition::AllowLifecycle
            | RpcDisposition::AllowExecSync => Ok(()),
        }
    }

    /// `Unavailable` while the runtime is down: clients validate a new
    /// connection with this call (cri-client `NewRemoteRuntimeService`), and
    /// this socket outlives the runtime behind it.
    async fn handle_version(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let _req: proto::VersionRequest = decode_request(&raw)?;
        if !self.runtime.runtime_ready().await {
            return Err(Status::new(
                Code::Unavailable,
                "the container runtime is not running".to_owned(),
            ));
        }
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

    pub(crate) async fn pod_sandbox_items(
        &self,
        raw: &[u8],
    ) -> Result<Vec<proto::PodSandbox>, Status> {
        let req: proto::ListPodSandboxRequest = decode_request(raw)?;
        let f = req.filter.unwrap_or_default();
        Ok(self
            .select_sandboxes(
                |sb| {
                    (f.id.is_empty() || sb.pod_uid == f.id)
                        && f.state
                            .as_ref()
                            .is_none_or(|sv| to_cri_sandbox_state(sb.ready) == sv.state)
                },
                &f.label_selector,
            )
            .await?
            .into_iter()
            .map(|(sb, labels)| sandbox_to_proto(&sb, labels))
            .collect())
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
        let Some(sb) = sandboxes
            .into_iter()
            .find(|s| s.pod_uid == req.pod_sandbox_id)
        else {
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
            labels: self.labels_of(&sb).await,
            annotations: BTreeMap::new(),
            runtime_handler: sb.runtime_handler.unwrap_or_default(),
        };
        Ok(proto::PodSandboxStatusResponse {
            status: Some(status),
            info: BTreeMap::new(),
        }
        .encode_to_vec())
    }

    /// Containers passing a list filter; every other field narrows the set
    /// before the label selector, so an unresolved container the request
    /// already excludes never fails it.
    async fn select_containers(
        &self,
        id: &str,
        pod_uid: &str,
        state: Option<i32>,
        selector: &BTreeMap<String, String>,
    ) -> Result<Vec<LabelledContainer>, Status> {
        let pod_filter = (!pod_uid.is_empty()).then_some(pod_uid);
        let mut containers = list_labelled(&*self.runtime, pod_filter).await?;
        containers.retain(|c| {
            (id.is_empty() || c.info.id == id)
                && (pod_uid.is_empty() || c.info.pod_uid == pod_uid)
                && state.is_none_or(|s| to_cri_container_state(c.info.state) == s)
        });
        apply_selector(containers, selector)
    }

    async fn find_container(&self, id: &str) -> Result<LabelledContainer, Status> {
        if id.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "container_id is required",
            ));
        }
        list_labelled(&*self.runtime, None)
            .await?
            .into_iter()
            .find(|c| c.info.id == id)
            .ok_or_else(|| Status::new(Code::NotFound, format!("container {id:?} not found")))
    }

    pub(crate) async fn container_items(
        &self,
        raw: &[u8],
    ) -> Result<Vec<proto::Container>, Status> {
        let req: proto::ListContainersRequest = decode_request(raw)?;
        let f = req.filter.unwrap_or_default();
        Ok(self
            .select_containers(
                &f.id,
                &f.pod_sandbox_id,
                f.state.as_ref().map(|s| s.state),
                &f.label_selector,
            )
            .await?
            .iter()
            .map(container_to_proto)
            .collect())
    }

    async fn handle_container_status(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ContainerStatusRequest = decode_request(&raw)?;
        let c = self.find_container(&req.container_id).await?;
        Ok(proto::ContainerStatusResponse {
            status: Some(container_status_to_proto(&c)),
            info: BTreeMap::new(),
        }
        .encode_to_vec())
    }

    async fn handle_container_stats(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ContainerStatsRequest = decode_request(&raw)?;
        let c = self.find_container(&req.container_id).await?;
        Ok(proto::ContainerStatsResponse {
            stats: Some(container_stats_to_proto(&c)),
        }
        .encode_to_vec())
    }

    pub(crate) async fn container_stats_items(
        &self,
        raw: &[u8],
    ) -> Result<Vec<proto::ContainerStats>, Status> {
        let req: proto::ListContainerStatsRequest = decode_request(raw)?;
        let f = req.filter.unwrap_or_default();
        Ok(self
            .select_containers(&f.id, &f.pod_sandbox_id, None, &f.label_selector)
            .await?
            .iter()
            .map(container_stats_to_proto)
            .collect())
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
        let Some(sb) = sandboxes
            .into_iter()
            .find(|s| s.pod_uid == req.pod_sandbox_id)
        else {
            return Err(Status::new(
                Code::NotFound,
                format!("pod sandbox {:?} not found", req.pod_sandbox_id),
            ));
        };
        Ok(proto::PodSandboxStatsResponse {
            stats: Some(sandbox_stats_to_proto(&sb, self.labels_of(&sb).await)),
        }
        .encode_to_vec())
    }

    pub(crate) async fn pod_sandbox_stats_items(
        &self,
        raw: &[u8],
    ) -> Result<Vec<proto::PodSandboxStats>, Status> {
        let req: proto::ListPodSandboxStatsRequest = decode_request(raw)?;
        let f = req.filter.unwrap_or_default();
        Ok(self
            .select_sandboxes(
                |sb| f.id.is_empty() || sb.pod_uid == f.id,
                &f.label_selector,
            )
            .await?
            .into_iter()
            .map(|(sb, labels)| sandbox_stats_to_proto(&sb, labels))
            .collect())
    }

    async fn handle_image_status(&self, raw: Bytes) -> Result<Vec<u8>, Status> {
        let req: proto::ImageStatusRequest = decode_request(&raw)?;
        let image_name = req.image.as_ref().map_or("", |i| i.image.as_str());
        if image_name.is_empty() {
            return Err(Status::new(Code::InvalidArgument, "image is required"));
        }
        let image = self
            .images
            .image_status(image_name)
            .await
            .map_err(|e| map_rt_err("image_status", &e))?
            .map(|img| image_to_proto(img.image, img.image_id, img.user));
        Ok(proto::ImageStatusResponse {
            image,
            info: BTreeMap::new(),
        }
        .encode_to_vec())
    }

    pub(crate) async fn image_items(&self, raw: &[u8]) -> Result<Vec<proto::Image>, Status> {
        let req: proto::ListImagesRequest = decode_request(raw)?;
        let name = req
            .filter
            .and_then(|f| f.image)
            .map(|s| s.image)
            .unwrap_or_default();
        if name.is_empty() {
            return Ok(self
                .images
                .list_images()
                .await
                .map_err(|e| map_rt_err("list_images", &e))?
                .into_iter()
                .map(|img| image_to_proto(img.image, img.image_id, String::new()))
                .collect());
        }
        Ok(self
            .images
            .image_status(&name)
            .await
            .map_err(|e| map_rt_err("image_status", &e))?
            .map(|img| image_to_proto(img.image, img.image_id, img.user))
            .into_iter()
            .collect())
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

impl<R: PodRuntime, I: ImageService> CriReadOnlyHandler<R, I> {
    /// The methods that change something, already admitted by
    /// [`Self::check_access`].
    async fn call_write(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match method {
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
            "/runtime.v1.RuntimeService/StopContainer" => self.handle_stop_container(request).await,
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

impl<R: PodRuntime, I: ImageService> GrpcHandler for CriReadOnlyHandler<R, I> {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        self.check_access(method)?;
        match method {
            "/runtime.v1.RuntimeService/Version" => self.handle_version(request).await,
            "/runtime.v1.RuntimeService/Status" => self.handle_status(request).await,
            "/runtime.v1.RuntimeService/ListPodSandbox" => {
                let items = self.pod_sandbox_items(&request).await?;
                Ok(proto::ListPodSandboxResponse { items }.encode_to_vec())
            }
            "/runtime.v1.RuntimeService/PodSandboxStatus" => {
                self.handle_pod_sandbox_status(request).await
            }
            "/runtime.v1.RuntimeService/ListContainers" => {
                let containers = self.container_items(&request).await?;
                Ok(proto::ListContainersResponse { containers }.encode_to_vec())
            }
            "/runtime.v1.RuntimeService/ContainerStatus" => {
                self.handle_container_status(request).await
            }
            "/runtime.v1.RuntimeService/ContainerStats" => {
                self.handle_container_stats(request).await
            }
            "/runtime.v1.RuntimeService/ListContainerStats" => {
                let stats = self.container_stats_items(&request).await?;
                Ok(proto::ListContainerStatsResponse { stats }.encode_to_vec())
            }
            "/runtime.v1.RuntimeService/PodSandboxStats" => {
                self.handle_pod_sandbox_stats(request).await
            }
            "/runtime.v1.RuntimeService/ListPodSandboxStats" => {
                let stats = self.pod_sandbox_stats_items(&request).await?;
                Ok(proto::ListPodSandboxStatsResponse { stats }.encode_to_vec())
            }
            "/runtime.v1.RuntimeService/ListMetricDescriptors" => {
                self.handle_metric_descriptors(&request).await
            }
            "/runtime.v1.RuntimeService/ListPodSandboxMetrics" => {
                self.handle_pod_sandbox_metrics(&request).await
            }
            "/runtime.v1.ImageService/ImageStatus" => self.handle_image_status(request).await,
            "/runtime.v1.ImageService/ListImages" => {
                let images = self.image_items(&request).await?;
                Ok(proto::ListImagesResponse { images }.encode_to_vec())
            }
            "/runtime.v1.ImageService/ImageFsInfo" => self.handle_image_fs_info(request).await,
            _ => self.call_write(method, request).await,
        }
    }

    fn is_streaming(&self, method: &str) -> bool {
        LIST_STREAMING_METHODS.contains(&method)
    }

    async fn call_streaming(&self, method: &str, request: Bytes) -> Result<MessageStream, Status> {
        self.check_access(method)?;
        self.stream_list(method, &request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sandbox from before labels were recorded takes those of its live
    /// pod; recorded ones win; the runtime's identity wins over both.
    #[test]
    fn live_pod_labels_only_stand_in_for_missing_ones() {
        let mut pod = rk_api_core::core_v1::Pod::default();
        pod.metadata.uid = "u1".to_owned();
        pod.metadata.name = "web".to_owned();
        pod.metadata.namespace = "ns".to_owned();
        pod.metadata.labels = Some(
            [
                ("from".to_owned(), "api".to_owned()),
                (LABEL_POD_UID.to_owned(), "wrong".to_owned()),
            ]
            .into(),
        );
        let pods = rk_kubelet::KubeletPodLookup::from_pods(vec![pod]);
        let mut sb = SandboxInfo {
            pod_uid: "u1".to_owned(),
            name: "web".to_owned(),
            namespace: "ns".to_owned(),
            ready: true,
            created_ns: 0,
            runtime_handler: None,
            user_namespace: None,
            user_ns: None,
            host_pid: None,
            host_ipc: None,
            share_pid: None,
            host_network: None,
        };
        let labels = sandbox_labels(&sb, None, Some(&pods));
        assert_eq!(labels.get("from").map(String::as_str), Some("api"));
        assert_eq!(labels.get(LABEL_POD_UID).map(String::as_str), Some("u1"));
        let recorded = BTreeMap::from([("from".to_owned(), "disk".to_owned())]);
        let labels = sandbox_labels(&sb, Some(recorded), Some(&pods));
        assert_eq!(labels.get("from").map(String::as_str), Some("disk"));
        // Another pod of the same name.
        "u2".clone_into(&mut sb.pod_uid);
        assert!(!sandbox_labels(&sb, None, Some(&pods)).contains_key("from"));
    }
}
