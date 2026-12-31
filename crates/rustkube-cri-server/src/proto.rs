//! Wire-accurate read-only CRI v1 protobuf messages (`package runtime.v1`),
//! encoded with `rk-csi-node`'s zero-`prost` proto3 codec.
//!
//! Field tags match `k8s.io/cri-api/pkg/apis/runtime/v1/api.proto` and
//! `rustkube-cri-client/src/proto.rs` 1:1.

#![allow(missing_docs)]

use std::collections::BTreeMap;

use rk_csi_node::proto_message;

/// `PodSandboxState.SANDBOX_READY`.
pub const SANDBOX_READY: i32 = 0;
/// `PodSandboxState.SANDBOX_NOTREADY`.
pub const SANDBOX_NOTREADY: i32 = 1;

/// `ContainerState.CONTAINER_CREATED`.
pub const CONTAINER_CREATED: i32 = 0;
/// `ContainerState.CONTAINER_RUNNING`.
pub const CONTAINER_RUNNING: i32 = 1;
/// `ContainerState.CONTAINER_EXITED`.
pub const CONTAINER_EXITED: i32 = 2;
/// `ContainerState.CONTAINER_UNKNOWN`.
pub const CONTAINER_UNKNOWN: i32 = 3;

/// `MetricType.COUNTER`.
pub const METRIC_COUNTER: i32 = 0;
/// `MetricType.GAUGE`.
pub const METRIC_GAUGE: i32 = 1;

/// `NamespaceMode.POD` (shared by all containers in the pod).
pub const NAMESPACE_MODE_POD: i32 = 0;
/// `NamespaceMode.CONTAINER` (private to one container).
pub const NAMESPACE_MODE_CONTAINER: i32 = 1;
/// `NamespaceMode.NODE` (host namespace — forbidden in N3 RW mode).
pub const NAMESPACE_MODE_NODE: i32 = 2;
/// `NamespaceMode.TARGET` (another container's namespace).
pub const NAMESPACE_MODE_TARGET: i32 = 3;

proto_message! {
    VersionRequest {
        1 => version: String = string,
    }
}

proto_message! {
    VersionResponse {
        1 => version: String = string,
        2 => runtime_name: String = string,
        3 => runtime_version: String = string,
        4 => runtime_api_version: String = string,
    }
}

proto_message! {
    StatusRequest {
        1 => verbose: bool = boolean,
    }
}

proto_message! {
    RuntimeCondition {
        1 => r#type: String = string,
        2 => status: bool = boolean,
        3 => reason: String = string,
        4 => message: String = string,
    }
}

proto_message! {
    RuntimeStatus {
        1 => conditions: Vec<RuntimeCondition> = messages,
    }
}

proto_message! {
    StatusResponse {
        1 => status: Option<RuntimeStatus> = message,
        2 => info: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    PodSandboxMetadata {
        1 => name: String = string,
        2 => uid: String = string,
        3 => namespace: String = string,
        4 => attempt: u32 = uint32,
    }
}

proto_message! {
    PodSandboxStateValue {
        1 => state: i32 = int32,
    }
}

proto_message! {
    PodSandboxFilter {
        1 => id: String = string,
        2 => state: Option<PodSandboxStateValue> = message,
        3 => label_selector: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    ListPodSandboxRequest {
        1 => filter: Option<PodSandboxFilter> = message,
    }
}

proto_message! {
    PodSandbox {
        1 => id: String = string,
        2 => metadata: Option<PodSandboxMetadata> = message,
        3 => state: i32 = int32,
        4 => created_at: i64 = int64,
        5 => labels: BTreeMap<String, String> = string_map,
        6 => annotations: BTreeMap<String, String> = string_map,
        7 => runtime_handler: String = string,
    }
}

proto_message! {
    ListPodSandboxResponse {
        1 => items: Vec<PodSandbox> = messages,
    }
}

proto_message! {
    PodSandboxStatusRequest {
        1 => pod_sandbox_id: String = string,
        2 => verbose: bool = boolean,
    }
}

proto_message! {
    PodIp {
        1 => ip: String = string,
    }
}

proto_message! {
    PodSandboxNetworkStatus {
        1 => ip: String = string,
        2 => additional_ips: Vec<PodIp> = messages,
    }
}

proto_message! {
    PodSandboxStatus {
        1 => id: String = string,
        2 => metadata: Option<PodSandboxMetadata> = message,
        3 => state: i32 = int32,
        4 => created_at: i64 = int64,
        5 => network: Option<PodSandboxNetworkStatus> = message,
        7 => labels: BTreeMap<String, String> = string_map,
        8 => annotations: BTreeMap<String, String> = string_map,
        9 => runtime_handler: String = string,
    }
}

proto_message! {
    PodSandboxStatusResponse {
        1 => status: Option<PodSandboxStatus> = message,
        2 => info: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    ContainerMetadata {
        1 => name: String = string,
        2 => attempt: u32 = uint32,
    }
}

proto_message! {
    ImageSpec {
        1 => image: String = string,
        2 => annotations: BTreeMap<String, String> = string_map,
        18 => user_specified_image: String = string,
        19 => runtime_handler: String = string,
        20 => image_ref: String = string,
    }
}

proto_message! {
    ContainerStateValue {
        1 => state: i32 = int32,
    }
}

proto_message! {
    ContainerFilter {
        1 => id: String = string,
        2 => state: Option<ContainerStateValue> = message,
        3 => pod_sandbox_id: String = string,
        4 => label_selector: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    ListContainersRequest {
        1 => filter: Option<ContainerFilter> = message,
    }
}

proto_message! {
    Container {
        1 => id: String = string,
        2 => pod_sandbox_id: String = string,
        3 => metadata: Option<ContainerMetadata> = message,
        4 => image: Option<ImageSpec> = message,
        5 => image_ref: String = string,
        6 => state: i32 = int32,
        7 => created_at: i64 = int64,
        8 => labels: BTreeMap<String, String> = string_map,
        9 => annotations: BTreeMap<String, String> = string_map,
        10 => image_id: String = string,
    }
}

proto_message! {
    ListContainersResponse {
        1 => containers: Vec<Container> = messages,
    }
}

proto_message! {
    ContainerStatusRequest {
        1 => container_id: String = string,
        2 => verbose: bool = boolean,
    }
}

proto_message! {
    ContainerStatus {
        1 => id: String = string,
        2 => metadata: Option<ContainerMetadata> = message,
        3 => state: i32 = int32,
        4 => created_at: i64 = int64,
        5 => started_at: i64 = int64,
        6 => finished_at: i64 = int64,
        7 => exit_code: i32 = int32,
        8 => image: Option<ImageSpec> = message,
        9 => image_ref: String = string,
        10 => reason: String = string,
        11 => message: String = string,
        12 => labels: BTreeMap<String, String> = string_map,
        13 => annotations: BTreeMap<String, String> = string_map,
        15 => log_path: String = string,
        17 => image_id: String = string,
    }
}

proto_message! {
    ContainerStatusResponse {
        1 => status: Option<ContainerStatus> = message,
        2 => info: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    UInt64Value {
        1 => value: u64 = uint64,
    }
}

proto_message! {
    ContainerAttributes {
        1 => id: String = string,
        2 => metadata: Option<ContainerMetadata> = message,
        3 => labels: BTreeMap<String, String> = string_map,
        4 => annotations: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    ContainerStats {
        1 => attributes: Option<ContainerAttributes> = message,
    }
}

proto_message! {
    ContainerStatsRequest {
        1 => container_id: String = string,
    }
}

proto_message! {
    ContainerStatsResponse {
        1 => stats: Option<ContainerStats> = message,
    }
}

proto_message! {
    ContainerStatsFilter {
        1 => id: String = string,
        2 => pod_sandbox_id: String = string,
        3 => label_selector: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    ListContainerStatsRequest {
        1 => filter: Option<ContainerStatsFilter> = message,
    }
}

proto_message! {
    ListContainerStatsResponse {
        1 => stats: Vec<ContainerStats> = messages,
    }
}

proto_message! {
    PodSandboxAttributes {
        1 => id: String = string,
        2 => metadata: Option<PodSandboxMetadata> = message,
        3 => labels: BTreeMap<String, String> = string_map,
        4 => annotations: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    PodSandboxStats {
        1 => attributes: Option<PodSandboxAttributes> = message,
    }
}

proto_message! {
    PodSandboxStatsRequest {
        1 => pod_sandbox_id: String = string,
    }
}

proto_message! {
    PodSandboxStatsResponse {
        1 => stats: Option<PodSandboxStats> = message,
    }
}

proto_message! {
    PodSandboxStatsFilter {
        1 => id: String = string,
        2 => label_selector: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    ListPodSandboxStatsRequest {
        1 => filter: Option<PodSandboxStatsFilter> = message,
    }
}

proto_message! {
    ListPodSandboxStatsResponse {
        1 => stats: Vec<PodSandboxStats> = messages,
    }
}

proto_message! {
    ImageFilter {
        1 => image: Option<ImageSpec> = message,
    }
}

proto_message! {
    ListImagesRequest {
        1 => filter: Option<ImageFilter> = message,
    }
}

proto_message! {
    Image {
        1 => id: String = string,
        2 => repo_tags: Vec<String> = strings,
        3 => repo_digests: Vec<String> = strings,
        4 => size: u64 = uint64,
        6 => username: String = string,
        7 => spec: Option<ImageSpec> = message,
        8 => pinned: bool = boolean,
    }
}

proto_message! {
    ListImagesResponse {
        1 => images: Vec<Image> = messages,
    }
}

proto_message! {
    ImageStatusRequest {
        1 => image: Option<ImageSpec> = message,
        2 => verbose: bool = boolean,
    }
}

proto_message! {
    ImageStatusResponse {
        1 => image: Option<Image> = message,
        2 => info: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    ImageFsInfoRequest {}
}

proto_message! {
    FilesystemIdentifier {
        1 => mountpoint: String = string,
    }
}

proto_message! {
    FilesystemUsage {
        1 => timestamp: i64 = int64,
        2 => fs_id: Option<FilesystemIdentifier> = message,
        3 => used_bytes: Option<UInt64Value> = message,
        4 => inodes_used: Option<UInt64Value> = message,
    }
}

proto_message! {
    ImageFsInfoResponse {
        1 => image_filesystems: Vec<FilesystemUsage> = messages,
    }
}

proto_message! {
    Int64Value {
        1 => value: i64 = int64,
    }
}

proto_message! {
    NamespaceOption {
        1 => network: i32 = int32,
        2 => pid: i32 = int32,
        3 => ipc: i32 = int32,
        4 => target_id: String = string,
    }
}

proto_message! {
    LinuxSandboxSecurityContext {
        1 => namespace_options: Option<NamespaceOption> = message,
        6 => privileged: bool = boolean,
    }
}

proto_message! {
    LinuxPodSandboxConfig {
        1 => cgroup_parent: String = string,
        2 => security_context: Option<LinuxSandboxSecurityContext> = message,
        3 => sysctls: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    PodSandboxConfig {
        1 => metadata: Option<PodSandboxMetadata> = message,
        2 => hostname: String = string,
        3 => log_directory: String = string,
        6 => labels: BTreeMap<String, String> = string_map,
        7 => annotations: BTreeMap<String, String> = string_map,
        8 => linux: Option<LinuxPodSandboxConfig> = message,
    }
}

proto_message! {
    RunPodSandboxRequest {
        1 => config: Option<PodSandboxConfig> = message,
        2 => runtime_handler: String = string,
    }
}

proto_message! {
    RunPodSandboxResponse {
        1 => pod_sandbox_id: String = string,
    }
}

proto_message! {
    StopPodSandboxRequest {
        1 => pod_sandbox_id: String = string,
    }
}

proto_message! {
    StopPodSandboxResponse {}
}

proto_message! {
    RemovePodSandboxRequest {
        1 => pod_sandbox_id: String = string,
    }
}

proto_message! {
    RemovePodSandboxResponse {}
}

proto_message! {
    KeyValue {
        1 => key: String = string,
        2 => value: String = string,
    }
}

proto_message! {
    Mount {
        1 => container_path: String = string,
        2 => host_path: String = string,
        3 => readonly: bool = boolean,
        4 => selinux_relabel: bool = boolean,
        5 => propagation: i32 = int32,
    }
}

proto_message! {
    Device {
        1 => container_path: String = string,
        2 => host_path: String = string,
        3 => permissions: String = string,
    }
}

proto_message! {
    LinuxContainerSecurityContext {
        2 => privileged: bool = boolean,
        3 => namespace_options: Option<NamespaceOption> = message,
        5 => run_as_user: Option<Int64Value> = message,
        7 => readonly_rootfs: bool = boolean,
        11 => no_new_privs: bool = boolean,
        12 => run_as_group: Option<Int64Value> = message,
    }
}

proto_message! {
    LinuxContainerConfig {
        2 => security_context: Option<LinuxContainerSecurityContext> = message,
    }
}

proto_message! {
    ContainerConfig {
        1 => metadata: Option<ContainerMetadata> = message,
        2 => image: Option<ImageSpec> = message,
        3 => command: Vec<String> = strings,
        4 => args: Vec<String> = strings,
        5 => working_dir: String = string,
        6 => envs: Vec<KeyValue> = messages,
        7 => mounts: Vec<Mount> = messages,
        8 => devices: Vec<Device> = messages,
        9 => labels: BTreeMap<String, String> = string_map,
        10 => annotations: BTreeMap<String, String> = string_map,
        11 => log_path: String = string,
        12 => stdin: bool = boolean,
        13 => stdin_once: bool = boolean,
        14 => tty: bool = boolean,
        15 => linux: Option<LinuxContainerConfig> = message,
    }
}

proto_message! {
    CreateContainerRequest {
        1 => pod_sandbox_id: String = string,
        2 => config: Option<ContainerConfig> = message,
        3 => sandbox_config: Option<PodSandboxConfig> = message,
    }
}

proto_message! {
    CreateContainerResponse {
        1 => container_id: String = string,
    }
}

proto_message! {
    StartContainerRequest {
        1 => container_id: String = string,
    }
}

proto_message! {
    StartContainerResponse {}
}

proto_message! {
    StopContainerRequest {
        1 => container_id: String = string,
        2 => timeout: i64 = int64,
    }
}

proto_message! {
    StopContainerResponse {}
}

proto_message! {
    RemoveContainerRequest {
        1 => container_id: String = string,
    }
}

proto_message! {
    RemoveContainerResponse {}
}

proto_message! {
    ExecSyncRequest {
        1 => container_id: String = string,
        2 => cmd: Vec<String> = strings,
        3 => timeout: i64 = int64,
    }
}

proto_message! {
    ExecSyncResponse {
        1 => stdout: Vec<u8> = bytes,
        2 => stderr: Vec<u8> = bytes,
        3 => exit_code: i32 = int32,
    }
}

proto_message! {
    PullImageRequest {
        1 => image: Option<ImageSpec> = message,
    }
}

proto_message! {
    PullImageResponse {
        1 => image_ref: String = string,
    }
}

proto_message! {
    DoubleValue {
        /// `double value = 1`, as its bits.
        1 => bits: u64 = double_bits,
    }
}

proto_message! {
    ListMetricDescriptorsRequest {}
}

proto_message! {
    MetricDescriptor {
        1 => name: String = string,
        2 => help: String = string,
        3 => label_keys: Vec<String> = strings,
    }
}

proto_message! {
    ListMetricDescriptorsResponse {
        1 => descriptors: Vec<MetricDescriptor> = messages,
    }
}

proto_message! {
    ListPodSandboxMetricsRequest {}
}

proto_message! {
    Metric {
        1 => name: String = string,
        2 => timestamp: i64 = int64,
        3 => metric_type: i32 = int32,
        4 => label_values: Vec<String> = strings,
        5 => value: Option<UInt64Value> = message,
        6 => double_value: Option<DoubleValue> = message,
    }
}

proto_message! {
    ContainerMetrics {
        1 => container_id: String = string,
        2 => metrics: Vec<Metric> = messages,
    }
}

proto_message! {
    PodSandboxMetrics {
        1 => pod_sandbox_id: String = string,
        2 => metrics: Vec<Metric> = messages,
        3 => container_metrics: Vec<ContainerMetrics> = messages,
    }
}

proto_message! {
    ListPodSandboxMetricsResponse {
        1 => pod_metrics: Vec<PodSandboxMetrics> = messages,
    }
}
