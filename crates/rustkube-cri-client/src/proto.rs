//! Wire-accurate subset of the CRI v1 protobuf API (`package runtime.v1`,
//! `k8s.io/cri-api/pkg/apis/runtime/v1/api.proto`, Kubernetes v1.37).
//!
//! Hand-written `prost` messages (no `protoc` at build time). Every message,
//! field name, tag and scalar type matches upstream exactly; fields this
//! client never sets or reads are omitted, which is wire-compatible
//! (proto3 decoders skip unknown fields, and an omitted field encodes as its
//! default). Field semantics are documented upstream; the per-message docs
//! below only note RustKube-specific usage.

// Field docs live in upstream `api.proto` (names and tags are 1:1).
#![allow(missing_docs)]

use std::collections::BTreeMap;

/// `runtime.v1.RuntimeService` method paths.
pub mod runtime_service {
    /// `Version`.
    pub const VERSION: &str = "/runtime.v1.RuntimeService/Version";
    /// `Status`.
    pub const STATUS: &str = "/runtime.v1.RuntimeService/Status";
    /// `RunPodSandbox`.
    pub const RUN_POD_SANDBOX: &str = "/runtime.v1.RuntimeService/RunPodSandbox";
    /// `StopPodSandbox`.
    pub const STOP_POD_SANDBOX: &str = "/runtime.v1.RuntimeService/StopPodSandbox";
    /// `RemovePodSandbox`.
    pub const REMOVE_POD_SANDBOX: &str = "/runtime.v1.RuntimeService/RemovePodSandbox";
    /// `PodSandboxStatus`.
    pub const POD_SANDBOX_STATUS: &str = "/runtime.v1.RuntimeService/PodSandboxStatus";
    /// `ListPodSandbox`.
    pub const LIST_POD_SANDBOX: &str = "/runtime.v1.RuntimeService/ListPodSandbox";
    /// `StreamPodSandboxes`: `ListPodSandbox` as a stream.
    pub const STREAM_POD_SANDBOXES: &str = "/runtime.v1.RuntimeService/StreamPodSandboxes";
    /// `CreateContainer`.
    pub const CREATE_CONTAINER: &str = "/runtime.v1.RuntimeService/CreateContainer";
    /// `StartContainer`.
    pub const START_CONTAINER: &str = "/runtime.v1.RuntimeService/StartContainer";
    /// `StopContainer`.
    pub const STOP_CONTAINER: &str = "/runtime.v1.RuntimeService/StopContainer";
    /// `RemoveContainer`.
    pub const REMOVE_CONTAINER: &str = "/runtime.v1.RuntimeService/RemoveContainer";
    /// `ListContainers`.
    pub const LIST_CONTAINERS: &str = "/runtime.v1.RuntimeService/ListContainers";
    /// `StreamContainers`: `ListContainers` as a stream.
    pub const STREAM_CONTAINERS: &str = "/runtime.v1.RuntimeService/StreamContainers";
    /// `ContainerStatus`.
    pub const CONTAINER_STATUS: &str = "/runtime.v1.RuntimeService/ContainerStatus";
    /// `ListMetricDescriptors`.
    pub const LIST_METRIC_DESCRIPTORS: &str = "/runtime.v1.RuntimeService/ListMetricDescriptors";
    /// `ListPodSandboxMetrics`.
    pub const LIST_POD_SANDBOX_METRICS: &str = "/runtime.v1.RuntimeService/ListPodSandboxMetrics";
    /// `UpdateContainerResources`.
    pub const UPDATE_CONTAINER_RESOURCES: &str =
        "/runtime.v1.RuntimeService/UpdateContainerResources";
    /// `ExecSync`.
    pub const EXEC_SYNC: &str = "/runtime.v1.RuntimeService/ExecSync";
    /// `Exec`.
    pub const EXEC: &str = "/runtime.v1.RuntimeService/Exec";
    /// `Attach`.
    pub const ATTACH: &str = "/runtime.v1.RuntimeService/Attach";
    /// `PortForward`.
    pub const PORT_FORWARD: &str = "/runtime.v1.RuntimeService/PortForward";
    /// `RuntimeConfig` (the runtime's cgroup driver; upstream kubelet asks
    /// once at start-up).
    pub const RUNTIME_CONFIG: &str = "/runtime.v1.RuntimeService/RuntimeConfig";
}

/// `runtime.v1.ImageService` method paths.
pub mod image_service {
    /// `ImageStatus`.
    pub const IMAGE_STATUS: &str = "/runtime.v1.ImageService/ImageStatus";
    /// `PullImage`.
    pub const PULL_IMAGE: &str = "/runtime.v1.ImageService/PullImage";
    /// `ListImages`.
    pub const LIST_IMAGES: &str = "/runtime.v1.ImageService/ListImages";
    /// `StreamImages`: `ListImages` as a stream.
    pub const STREAM_IMAGES: &str = "/runtime.v1.ImageService/StreamImages";
    /// `RemoveImage`.
    pub const REMOVE_IMAGE: &str = "/runtime.v1.ImageService/RemoveImage";
}

/// `VersionRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct VersionRequest {
    #[prost(string, tag = "1")]
    pub version: String,
}

/// `VersionResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct VersionResponse {
    #[prost(string, tag = "1")]
    pub version: String,
    #[prost(string, tag = "2")]
    pub runtime_name: String,
    #[prost(string, tag = "3")]
    pub runtime_version: String,
    #[prost(string, tag = "4")]
    pub runtime_api_version: String,
}

/// `NamespaceMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum NamespaceMode {
    /// Shared by every container of the pod.
    Pod = 0,
    /// Private to one container.
    Container = 1,
    /// The node's namespace.
    Node = 2,
    /// Another container's namespace (`target_id`).
    Target = 3,
}

/// `IDMapping` (one contiguous user-namespace ID range).
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct IdMapping {
    #[prost(uint32, tag = "1")]
    pub host_id: u32,
    #[prost(uint32, tag = "2")]
    pub container_id: u32,
    #[prost(uint32, tag = "3")]
    pub length: u32,
}

/// `UserNamespace` (`mode = POD` with `uids` / `gids` for a pod user
/// namespace, `NODE` = the host user namespace).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UserNamespace {
    #[prost(enumeration = "NamespaceMode", tag = "1")]
    pub mode: i32,
    #[prost(message, repeated, tag = "2")]
    pub uids: Vec<IdMapping>,
    #[prost(message, repeated, tag = "3")]
    pub gids: Vec<IdMapping>,
}

/// `NamespaceOption`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct NamespaceOption {
    #[prost(enumeration = "NamespaceMode", tag = "1")]
    pub network: i32,
    #[prost(enumeration = "NamespaceMode", tag = "2")]
    pub pid: i32,
    #[prost(enumeration = "NamespaceMode", tag = "3")]
    pub ipc: i32,
    #[prost(string, tag = "4")]
    pub target_id: String,
    /// The pod user namespace (unset = the runtime's default, the host's).
    #[prost(message, optional, tag = "5")]
    pub userns_options: Option<UserNamespace>,
}

/// `Int64Value`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct Int64Value {
    #[prost(int64, tag = "1")]
    pub value: i64,
}

/// `PodSandboxMetadata`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodSandboxMetadata {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub uid: String,
    #[prost(string, tag = "3")]
    pub namespace: String,
    #[prost(uint32, tag = "4")]
    pub attempt: u32,
}

/// `LinuxSandboxSecurityContext`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LinuxSandboxSecurityContext {
    #[prost(message, optional, tag = "1")]
    pub namespace_options: Option<NamespaceOption>,
    #[prost(bool, tag = "6")]
    pub privileged: bool,
}

/// `LinuxPodSandboxConfig`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LinuxPodSandboxConfig {
    #[prost(string, tag = "1")]
    pub cgroup_parent: String,
    #[prost(message, optional, tag = "2")]
    pub security_context: Option<LinuxSandboxSecurityContext>,
    /// Pod `securityContext.sysctls` the runtime applies in the sandbox.
    #[prost(btree_map = "string, string", tag = "3")]
    pub sysctls: BTreeMap<String, String>,
}

/// CRI `Protocol` of a [`PortMapping`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Protocol {
    /// `TCP`.
    Tcp = 0,
    /// `UDP`.
    Udp = 1,
    /// `SCTP`.
    Sctp = 2,
}

/// `PortMapping`: one `hostPort` forward of the sandbox.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PortMapping {
    #[prost(enumeration = "Protocol", tag = "1")]
    pub protocol: i32,
    #[prost(int32, tag = "2")]
    pub container_port: i32,
    #[prost(int32, tag = "3")]
    pub host_port: i32,
    #[prost(string, tag = "4")]
    pub host_ip: String,
}

/// `WindowsSandboxSecurityContext` (`PodSandboxConfig.windows.security_context`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct WindowsSandboxSecurityContext {
    #[prost(string, tag = "1")]
    pub run_as_username: String,
    #[prost(string, tag = "2")]
    pub credential_spec: String,
    #[prost(bool, tag = "3")]
    pub host_process: bool,
}

/// `WindowsPodSandboxConfig` (`PodSandboxConfig.windows`, tag 9).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct WindowsPodSandboxConfig {
    #[prost(message, optional, tag = "1")]
    pub security_context: Option<WindowsSandboxSecurityContext>,
}

/// `DNSConfig` (`PodSandboxConfig.dns_config`, tag 4).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct DnsConfig {
    #[prost(string, repeated, tag = "1")]
    pub servers: Vec<String>,
    #[prost(string, repeated, tag = "2")]
    pub searches: Vec<String>,
    #[prost(string, repeated, tag = "3")]
    pub options: Vec<String>,
}

/// `PodSandboxConfig`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodSandboxConfig {
    #[prost(message, optional, tag = "1")]
    pub metadata: Option<PodSandboxMetadata>,
    #[prost(string, tag = "2")]
    pub hostname: String,
    #[prost(string, tag = "3")]
    pub log_directory: String,
    #[prost(message, optional, tag = "4")]
    pub dns_config: Option<DnsConfig>,
    #[prost(message, repeated, tag = "5")]
    pub port_mappings: Vec<PortMapping>,
    #[prost(btree_map = "string, string", tag = "6")]
    pub labels: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "7")]
    pub annotations: BTreeMap<String, String>,
    #[prost(message, optional, tag = "8")]
    pub linux: Option<LinuxPodSandboxConfig>,
    #[prost(message, optional, tag = "9")]
    pub windows: Option<WindowsPodSandboxConfig>,
}

/// `RunPodSandboxRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RunPodSandboxRequest {
    #[prost(message, optional, tag = "1")]
    pub config: Option<PodSandboxConfig>,
    #[prost(string, tag = "2")]
    pub runtime_handler: String,
}

/// `RunPodSandboxResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RunPodSandboxResponse {
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
}

/// `StopPodSandboxRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct StopPodSandboxRequest {
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
}

/// `StopPodSandboxResponse`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct StopPodSandboxResponse {}

/// `RemovePodSandboxRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RemovePodSandboxRequest {
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
}

/// `RemovePodSandboxResponse`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct RemovePodSandboxResponse {}

/// `PodSandboxStatusRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodSandboxStatusRequest {
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
    #[prost(bool, tag = "2")]
    pub verbose: bool,
}

/// `PodIP`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodIp {
    #[prost(string, tag = "1")]
    pub ip: String,
}

/// `PodSandboxNetworkStatus`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodSandboxNetworkStatus {
    #[prost(string, tag = "1")]
    pub ip: String,
    #[prost(message, repeated, tag = "2")]
    pub additional_ips: Vec<PodIp>,
}

/// `PodSandboxState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum PodSandboxState {
    /// `SANDBOX_READY`.
    SandboxReady = 0,
    /// `SANDBOX_NOTREADY`.
    SandboxNotready = 1,
}

/// `Namespace` (`PodSandboxStatus.linux.namespaces`): the namespace
/// options the runtime applied to the sandbox.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Namespace {
    #[prost(message, optional, tag = "2")]
    pub options: Option<NamespaceOption>,
}

/// `LinuxPodSandboxStatus`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LinuxPodSandboxStatus {
    #[prost(message, optional, tag = "1")]
    pub namespaces: Option<Namespace>,
}

/// `PodSandboxStatus`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodSandboxStatus {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<PodSandboxMetadata>,
    #[prost(enumeration = "PodSandboxState", tag = "3")]
    pub state: i32,
    #[prost(int64, tag = "4")]
    pub created_at: i64,
    #[prost(message, optional, tag = "5")]
    pub network: Option<PodSandboxNetworkStatus>,
    /// The runtime's record of the sandbox's Linux namespaces (its user
    /// namespace in `namespaces.options.userns_options`).
    #[prost(message, optional, tag = "6")]
    pub linux: Option<LinuxPodSandboxStatus>,
    #[prost(btree_map = "string, string", tag = "7")]
    pub labels: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "8")]
    pub annotations: BTreeMap<String, String>,
    #[prost(string, tag = "9")]
    pub runtime_handler: String,
}

/// `PodSandboxStatusResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodSandboxStatusResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<PodSandboxStatus>,
    #[prost(btree_map = "string, string", tag = "2")]
    pub info: BTreeMap<String, String>,
}

/// `PodSandboxStateValue`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct PodSandboxStateValue {
    #[prost(enumeration = "PodSandboxState", tag = "1")]
    pub state: i32,
}

/// `PodSandboxFilter`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodSandboxFilter {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(message, optional, tag = "2")]
    pub state: Option<PodSandboxStateValue>,
    #[prost(btree_map = "string, string", tag = "3")]
    pub label_selector: BTreeMap<String, String>,
}

/// `ListPodSandboxRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ListPodSandboxRequest {
    #[prost(message, optional, tag = "1")]
    pub filter: Option<PodSandboxFilter>,
}

/// `PodSandbox`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PodSandbox {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<PodSandboxMetadata>,
    #[prost(enumeration = "PodSandboxState", tag = "3")]
    pub state: i32,
    #[prost(int64, tag = "4")]
    pub created_at: i64,
    #[prost(btree_map = "string, string", tag = "5")]
    pub labels: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "6")]
    pub annotations: BTreeMap<String, String>,
    #[prost(string, tag = "7")]
    pub runtime_handler: String,
}

/// `ListPodSandboxResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ListPodSandboxResponse {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<PodSandbox>,
}

/// `ImageSpec`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ImageSpec {
    #[prost(string, tag = "1")]
    pub image: String,
    #[prost(btree_map = "string, string", tag = "2")]
    pub annotations: BTreeMap<String, String>,
    #[prost(string, tag = "18")]
    pub user_specified_image: String,
    #[prost(string, tag = "19")]
    pub runtime_handler: String,
    #[prost(string, tag = "20")]
    pub image_ref: String,
}

/// `KeyValue` (environment variable).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct KeyValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

/// `MountPropagation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum MountPropagation {
    /// `PROPAGATION_PRIVATE`.
    PropagationPrivate = 0,
    /// `PROPAGATION_HOST_TO_CONTAINER`.
    PropagationHostToContainer = 1,
    /// `PROPAGATION_BIDIRECTIONAL`.
    PropagationBidirectional = 2,
}

/// `Mount`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Mount {
    #[prost(string, tag = "1")]
    pub container_path: String,
    #[prost(string, tag = "2")]
    pub host_path: String,
    #[prost(bool, tag = "3")]
    pub readonly: bool,
    #[prost(bool, tag = "4")]
    pub selinux_relabel: bool,
    #[prost(enumeration = "MountPropagation", tag = "5")]
    pub propagation: i32,
}

/// `ContainerMetadata`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ContainerMetadata {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(uint32, tag = "2")]
    pub attempt: u32,
}

/// `LinuxContainerResources`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LinuxContainerResources {
    #[prost(int64, tag = "1")]
    pub cpu_period: i64,
    #[prost(int64, tag = "2")]
    pub cpu_quota: i64,
    #[prost(int64, tag = "3")]
    pub cpu_shares: i64,
    #[prost(int64, tag = "4")]
    pub memory_limit_in_bytes: i64,
    #[prost(int64, tag = "5")]
    pub oom_score_adj: i64,
    #[prost(string, tag = "6")]
    pub cpuset_cpus: String,
    #[prost(btree_map = "string, string", tag = "9")]
    pub unified: BTreeMap<String, String>,
}

/// `Capability`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Capability {
    #[prost(string, repeated, tag = "1")]
    pub add_capabilities: Vec<String>,
    #[prost(string, repeated, tag = "2")]
    pub drop_capabilities: Vec<String>,
}

/// `LinuxContainerSecurityContext`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LinuxContainerSecurityContext {
    #[prost(message, optional, tag = "1")]
    pub capabilities: Option<Capability>,
    #[prost(bool, tag = "2")]
    pub privileged: bool,
    #[prost(message, optional, tag = "3")]
    pub namespace_options: Option<NamespaceOption>,
    #[prost(message, optional, tag = "5")]
    pub run_as_user: Option<Int64Value>,
    #[prost(bool, tag = "7")]
    pub readonly_rootfs: bool,
    #[prost(int64, repeated, tag = "8")]
    pub supplemental_groups: Vec<i64>,
    /// Deprecated `AppArmor` profile string (`runtime/default`,
    /// `unconfined`, `localhost/<name>`; empty = none), still sent next to
    /// [`Self::apparmor`] for runtimes that predate field 16, as upstream.
    #[prost(string, tag = "9")]
    pub apparmor_profile: String,
    #[prost(bool, tag = "11")]
    pub no_new_privs: bool,
    #[prost(message, optional, tag = "12")]
    pub run_as_group: Option<Int64Value>,
    /// Paths masked inside the container (empty = none, which a runtime
    /// with proc-mount support honours literally).
    #[prost(string, repeated, tag = "13")]
    pub masked_paths: Vec<String>,
    /// Paths mounted read-only inside the container.
    #[prost(string, repeated, tag = "14")]
    pub readonly_paths: Vec<String>,
    /// Seccomp profile (`None` = unconfined/runtime default).
    #[prost(message, optional, tag = "15")]
    pub seccomp: Option<SecurityProfile>,
    /// `AppArmor` profile (`None` = the runtime's default).
    #[prost(message, optional, tag = "16")]
    pub apparmor: Option<SecurityProfile>,
    /// How supplemental groups of the first container processes are calculated
    /// ([`SupplementalGroupsPolicy`]).
    #[prost(enumeration = "SupplementalGroupsPolicy", tag = "17")]
    pub supplemental_groups_policy: i32,
}

/// CRI `SupplementalGroupsPolicy` (`LinuxContainerSecurityContext.supplemental_groups_policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SupplementalGroupsPolicy {
    /// `Merge` (proto3 default): merge image groups with configured supplemental groups.
    Merge = 0,
    /// `Strict`: use only explicitly configured supplemental groups.
    Strict = 1,
}

impl From<rk_kubelet::runtime::SupplementalGroupsPolicy> for SupplementalGroupsPolicy {
    fn from(p: rk_kubelet::runtime::SupplementalGroupsPolicy) -> Self {
        match p {
            rk_kubelet::runtime::SupplementalGroupsPolicy::Merge => Self::Merge,
            rk_kubelet::runtime::SupplementalGroupsPolicy::Strict => Self::Strict,
        }
    }
}

/// CRI `SecurityProfile` (seccomp / `AppArmor`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SecurityProfile {
    /// [`ProfileType`].
    #[prost(enumeration = "ProfileType", tag = "1")]
    pub profile_type: i32,
    /// Profile name for [`ProfileType::Localhost`].
    #[prost(string, tag = "2")]
    pub localhost_ref: String,
}

/// CRI `SecurityProfile.ProfileType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ProfileType {
    /// `RuntimeDefault`.
    RuntimeDefault = 0,
    /// `Unconfined`.
    Unconfined = 1,
    /// `Localhost`.
    Localhost = 2,
}

/// `LinuxContainerConfig`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LinuxContainerConfig {
    #[prost(message, optional, tag = "1")]
    pub resources: Option<LinuxContainerResources>,
    #[prost(message, optional, tag = "2")]
    pub security_context: Option<LinuxContainerSecurityContext>,
}

/// CRI `Device` (`ContainerConfig.devices`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Device {
    #[prost(string, tag = "1")]
    pub container_path: String,
    #[prost(string, tag = "2")]
    pub host_path: String,
    #[prost(string, tag = "3")]
    pub permissions: String,
}

/// `WindowsContainerResources` (`WindowsContainerConfig.resources`, tag 1).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct WindowsContainerResources {
    #[prost(int64, tag = "1")]
    pub cpu_shares: i64,
    #[prost(int64, tag = "2")]
    pub cpu_count: i64,
    #[prost(int64, tag = "3")]
    pub cpu_maximum: i64,
    #[prost(int64, tag = "4")]
    pub memory_limit_in_bytes: i64,
    #[prost(int64, tag = "5")]
    pub rootfs_size_in_bytes: i64,
}

/// `WindowsContainerSecurityContext` (`WindowsContainerConfig.security_context`, tag 2).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct WindowsContainerSecurityContext {
    #[prost(string, tag = "1")]
    pub run_as_username: String,
    #[prost(string, tag = "2")]
    pub credential_spec: String,
    #[prost(bool, tag = "3")]
    pub host_process: bool,
}

/// `WindowsContainerConfig` (`ContainerConfig.windows`, tag 16).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct WindowsContainerConfig {
    #[prost(message, optional, tag = "1")]
    pub resources: Option<WindowsContainerResources>,
    #[prost(message, optional, tag = "2")]
    pub security_context: Option<WindowsContainerSecurityContext>,
}

/// `ContainerConfig`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ContainerConfig {
    #[prost(message, optional, tag = "1")]
    pub metadata: Option<ContainerMetadata>,
    #[prost(message, optional, tag = "2")]
    pub image: Option<ImageSpec>,
    #[prost(string, repeated, tag = "3")]
    pub command: Vec<String>,
    #[prost(string, repeated, tag = "4")]
    pub args: Vec<String>,
    #[prost(string, tag = "5")]
    pub working_dir: String,
    #[prost(message, repeated, tag = "6")]
    pub envs: Vec<KeyValue>,
    #[prost(message, repeated, tag = "7")]
    pub mounts: Vec<Mount>,
    #[prost(message, repeated, tag = "8")]
    pub devices: Vec<Device>,
    #[prost(btree_map = "string, string", tag = "9")]
    pub labels: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "10")]
    pub annotations: BTreeMap<String, String>,
    #[prost(string, tag = "11")]
    pub log_path: String,
    #[prost(bool, tag = "12")]
    pub stdin: bool,
    #[prost(bool, tag = "13")]
    pub stdin_once: bool,
    #[prost(bool, tag = "14")]
    pub tty: bool,
    #[prost(message, optional, tag = "15")]
    pub linux: Option<LinuxContainerConfig>,
    #[prost(message, optional, tag = "16")]
    pub windows: Option<WindowsContainerConfig>,
}

/// `CreateContainerRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct CreateContainerRequest {
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
    #[prost(message, optional, tag = "2")]
    pub config: Option<ContainerConfig>,
    #[prost(message, optional, tag = "3")]
    pub sandbox_config: Option<PodSandboxConfig>,
}

/// `CreateContainerResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct CreateContainerResponse {
    #[prost(string, tag = "1")]
    pub container_id: String,
}

/// `StartContainerRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct StartContainerRequest {
    #[prost(string, tag = "1")]
    pub container_id: String,
}

/// `StartContainerResponse`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct StartContainerResponse {}

/// `UpdateContainerResourcesRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpdateContainerResourcesRequest {
    #[prost(string, tag = "1")]
    pub container_id: String,
    #[prost(message, optional, tag = "2")]
    pub linux: Option<LinuxContainerResources>,
}

/// `UpdateContainerResourcesResponse`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct UpdateContainerResourcesResponse {}

/// `StopContainerRequest` (`timeout` in seconds).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct StopContainerRequest {
    #[prost(string, tag = "1")]
    pub container_id: String,
    #[prost(int64, tag = "2")]
    pub timeout: i64,
}

/// `StopContainerResponse`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct StopContainerResponse {}

/// `RemoveContainerRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RemoveContainerRequest {
    #[prost(string, tag = "1")]
    pub container_id: String,
}

/// `RemoveContainerResponse`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct RemoveContainerResponse {}

/// `ContainerState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ContainerState {
    /// `CONTAINER_CREATED`.
    ContainerCreated = 0,
    /// `CONTAINER_RUNNING`.
    ContainerRunning = 1,
    /// `CONTAINER_EXITED`.
    ContainerExited = 2,
    /// `CONTAINER_UNKNOWN`.
    ContainerUnknown = 3,
}

/// `ContainerStateValue`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct ContainerStateValue {
    #[prost(enumeration = "ContainerState", tag = "1")]
    pub state: i32,
}

/// `ContainerFilter`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ContainerFilter {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(message, optional, tag = "2")]
    pub state: Option<ContainerStateValue>,
    #[prost(string, tag = "3")]
    pub pod_sandbox_id: String,
    #[prost(btree_map = "string, string", tag = "4")]
    pub label_selector: BTreeMap<String, String>,
}

/// `ListContainersRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ListContainersRequest {
    #[prost(message, optional, tag = "1")]
    pub filter: Option<ContainerFilter>,
}

/// `Container`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Container {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub pod_sandbox_id: String,
    #[prost(message, optional, tag = "3")]
    pub metadata: Option<ContainerMetadata>,
    #[prost(message, optional, tag = "4")]
    pub image: Option<ImageSpec>,
    #[prost(string, tag = "5")]
    pub image_ref: String,
    #[prost(enumeration = "ContainerState", tag = "6")]
    pub state: i32,
    #[prost(int64, tag = "7")]
    pub created_at: i64,
    #[prost(btree_map = "string, string", tag = "8")]
    pub labels: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "9")]
    pub annotations: BTreeMap<String, String>,
    #[prost(string, tag = "10")]
    pub image_id: String,
}

/// `ListContainersResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ListContainersResponse {
    #[prost(message, repeated, tag = "1")]
    pub containers: Vec<Container>,
}

/// `ContainerStatusRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ContainerStatusRequest {
    #[prost(string, tag = "1")]
    pub container_id: String,
    #[prost(bool, tag = "2")]
    pub verbose: bool,
}

/// `ContainerStatus`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ContainerStatus {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<ContainerMetadata>,
    #[prost(enumeration = "ContainerState", tag = "3")]
    pub state: i32,
    #[prost(int64, tag = "4")]
    pub created_at: i64,
    #[prost(int64, tag = "5")]
    pub started_at: i64,
    #[prost(int64, tag = "6")]
    pub finished_at: i64,
    #[prost(int32, tag = "7")]
    pub exit_code: i32,
    #[prost(message, optional, tag = "8")]
    pub image: Option<ImageSpec>,
    #[prost(string, tag = "9")]
    pub image_ref: String,
    #[prost(string, tag = "10")]
    pub reason: String,
    #[prost(string, tag = "11")]
    pub message: String,
    #[prost(btree_map = "string, string", tag = "12")]
    pub labels: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "13")]
    pub annotations: BTreeMap<String, String>,
    #[prost(message, repeated, tag = "14")]
    pub mounts: Vec<Mount>,
    #[prost(string, tag = "15")]
    pub log_path: String,
    #[prost(string, tag = "17")]
    pub image_id: String,
}

/// `ContainerStatusResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ContainerStatusResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<ContainerStatus>,
    #[prost(btree_map = "string, string", tag = "2")]
    pub info: BTreeMap<String, String>,
}

/// `ExecSyncRequest` (`timeout` in seconds, `0` = none).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ExecSyncRequest {
    #[prost(string, tag = "1")]
    pub container_id: String,
    #[prost(string, repeated, tag = "2")]
    pub cmd: Vec<String>,
    #[prost(int64, tag = "3")]
    pub timeout: i64,
}

/// `ExecSyncResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ExecSyncResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub stdout: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub stderr: Vec<u8>,
    #[prost(int32, tag = "3")]
    pub exit_code: i32,
}

/// `ExecRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ExecRequest {
    #[prost(string, tag = "1")]
    pub container_id: String,
    #[prost(string, repeated, tag = "2")]
    pub cmd: Vec<String>,
    #[prost(bool, tag = "3")]
    pub tty: bool,
    #[prost(bool, tag = "4")]
    pub stdin: bool,
    #[prost(bool, tag = "5")]
    pub stdout: bool,
    #[prost(bool, tag = "6")]
    pub stderr: bool,
}

/// `ExecResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ExecResponse {
    #[prost(string, tag = "1")]
    pub url: String,
}

/// `AttachRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AttachRequest {
    #[prost(string, tag = "1")]
    pub container_id: String,
    #[prost(bool, tag = "2")]
    pub stdin: bool,
    #[prost(bool, tag = "3")]
    pub tty: bool,
    #[prost(bool, tag = "4")]
    pub stdout: bool,
    #[prost(bool, tag = "5")]
    pub stderr: bool,
}

/// `AttachResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AttachResponse {
    #[prost(string, tag = "1")]
    pub url: String,
}

/// `PortForwardRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PortForwardRequest {
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
    #[prost(int32, repeated, tag = "2")]
    pub port: Vec<i32>,
}

/// `PortForwardResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PortForwardResponse {
    #[prost(string, tag = "1")]
    pub url: String,
}

/// `ImageStatusRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ImageStatusRequest {
    #[prost(message, optional, tag = "1")]
    pub image: Option<ImageSpec>,
    #[prost(bool, tag = "2")]
    pub verbose: bool,
}

/// `Image`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Image {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, repeated, tag = "2")]
    pub repo_tags: Vec<String>,
    #[prost(string, repeated, tag = "3")]
    pub repo_digests: Vec<String>,
    #[prost(uint64, tag = "4")]
    pub size: u64,
    #[prost(message, optional, tag = "5")]
    pub uid: Option<Int64Value>,
    #[prost(string, tag = "6")]
    pub username: String,
    #[prost(message, optional, tag = "7")]
    pub spec: Option<ImageSpec>,
    #[prost(bool, tag = "8")]
    pub pinned: bool,
}

/// `ImageStatusResponse` (`image` unset = not present).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ImageStatusResponse {
    #[prost(message, optional, tag = "1")]
    pub image: Option<Image>,
    #[prost(btree_map = "string, string", tag = "2")]
    pub info: BTreeMap<String, String>,
}

/// `AuthConfig`. Its `Debug` output redacts every secret (upstream marks
/// them `debug_redact`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
#[prost(skip_debug)]
pub struct AuthConfig {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub password: String,
    #[prost(string, tag = "3")]
    pub auth: String,
    #[prost(string, tag = "4")]
    pub server_address: String,
    #[prost(string, tag = "5")]
    pub identity_token: String,
    #[prost(string, tag = "6")]
    pub registry_token: String,
}

impl core::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let redact = |s: &str| if s.is_empty() { "" } else { "<redacted>" };
        f.debug_struct("AuthConfig")
            .field("username", &self.username)
            .field("password", &redact(&self.password))
            .field("auth", &redact(&self.auth))
            .field("server_address", &self.server_address)
            .field("identity_token", &redact(&self.identity_token))
            .field("registry_token", &redact(&self.registry_token))
            .finish()
    }
}

/// `PullImageRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PullImageRequest {
    #[prost(message, optional, tag = "1")]
    pub image: Option<ImageSpec>,
    #[prost(message, optional, tag = "2")]
    pub auth: Option<AuthConfig>,
    #[prost(message, optional, tag = "3")]
    pub sandbox_config: Option<PodSandboxConfig>,
}

/// `PullImageResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PullImageResponse {
    #[prost(string, tag = "1")]
    pub image_ref: String,
}

/// `StatusRequest`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct StatusRequest {
    #[prost(bool, tag = "1")]
    pub verbose: bool,
}

/// `RuntimeCondition` (`RuntimeReady`, `NetworkReady`, ...).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RuntimeCondition {
    #[prost(string, tag = "1")]
    pub r#type: String,
    #[prost(bool, tag = "2")]
    pub status: bool,
    #[prost(string, tag = "3")]
    pub reason: String,
    #[prost(string, tag = "4")]
    pub message: String,
}

/// `RuntimeStatus`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RuntimeStatus {
    #[prost(message, repeated, tag = "1")]
    pub conditions: Vec<RuntimeCondition>,
}

/// `RuntimeHandlerFeatures`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct RuntimeHandlerFeatures {
    #[prost(bool, tag = "1")]
    pub recursive_read_only_mounts: bool,
    #[prost(bool, tag = "2")]
    pub user_namespaces: bool,
}

/// `RuntimeHandler` (`name` empty = the default handler).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RuntimeHandler {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(message, optional, tag = "2")]
    pub features: Option<RuntimeHandlerFeatures>,
}

/// `RuntimeFeatures`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct RuntimeFeatures {
    #[prost(bool, tag = "1")]
    pub supplemental_groups_policy: bool,
    #[prost(bool, tag = "2")]
    pub user_namespaces_host_network: bool,
    #[prost(bool, tag = "3")]
    pub mount_options: bool,
}

/// `StatusResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct StatusResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<RuntimeStatus>,
    #[prost(btree_map = "string, string", tag = "2")]
    pub info: BTreeMap<String, String>,
    #[prost(message, repeated, tag = "3")]
    pub runtime_handlers: Vec<RuntimeHandler>,
    #[prost(message, optional, tag = "4")]
    pub features: Option<RuntimeFeatures>,
}

/// `RuntimeConfigRequest` (empty).
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct RuntimeConfigRequest {}

/// `CgroupDriver`. Note `Systemd` is the proto3 default (`0`): a
/// [`RuntimeConfigResponse`] without `linux` says nothing about the driver
/// (upstream kubelet then keeps its own setting), while a present but empty
/// `linux` reports `Systemd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum CgroupDriver {
    /// systemd cgroup driver (`SystemdCgroup = true` in containerd).
    Systemd = 0,
    /// cgroupfs cgroup driver.
    Cgroupfs = 1,
}

/// `LinuxRuntimeConfiguration`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct LinuxRuntimeConfiguration {
    #[prost(enumeration = "CgroupDriver", tag = "1")]
    pub cgroup_driver: i32,
}

/// `RuntimeConfigResponse`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct RuntimeConfigResponse {
    #[prost(message, optional, tag = "1")]
    pub linux: Option<LinuxRuntimeConfiguration>,
}

/// `ImageFilter`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ImageFilter {
    #[prost(message, optional, tag = "1")]
    pub image: Option<ImageSpec>,
}

/// `ListImagesRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ListImagesRequest {
    #[prost(message, optional, tag = "1")]
    pub filter: Option<ImageFilter>,
}

/// `ListImagesResponse`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ListImagesResponse {
    #[prost(message, repeated, tag = "1")]
    pub images: Vec<Image>,
}

/// `RemoveImageRequest`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RemoveImageRequest {
    #[prost(message, optional, tag = "1")]
    pub image: Option<ImageSpec>,
}

/// `RemoveImageResponse`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct RemoveImageResponse {}

#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct ListMetricDescriptorsRequest {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ListMetricDescriptorsResponse {
    #[prost(message, repeated, tag = "1")]
    pub descriptors: Vec<MetricDescriptor>,
}

/// Name, help and label names of a [`Metric`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct MetricDescriptor {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub help: String,
    #[prost(string, repeated, tag = "3")]
    pub label_keys: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct ListPodSandboxMetricsRequest {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ListPodSandboxMetricsResponse {
    #[prost(message, repeated, tag = "1")]
    pub pod_metrics: Vec<PodSandboxMetrics>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PodSandboxMetrics {
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
    #[prost(message, repeated, tag = "2")]
    pub metrics: Vec<Metric>,
    #[prost(message, repeated, tag = "3")]
    pub container_metrics: Vec<ContainerMetrics>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ContainerMetrics {
    #[prost(string, tag = "1")]
    pub container_id: String,
    #[prost(message, repeated, tag = "2")]
    pub metrics: Vec<Metric>,
}

/// One sample; `label_values` follow the descriptor's `label_keys`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Metric {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(int64, tag = "2")]
    pub timestamp: i64,
    /// `MetricType`: 0 counter, 1 gauge.
    #[prost(int32, tag = "3")]
    pub metric_type: i32,
    #[prost(string, repeated, tag = "4")]
    pub label_values: Vec<String>,
    #[prost(message, optional, tag = "5")]
    pub value: Option<UInt64Value>,
    #[prost(message, optional, tag = "6")]
    pub double_value: Option<DoubleValue>,
}

#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct UInt64Value {
    #[prost(uint64, tag = "1")]
    pub value: u64,
}

#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct DoubleValue {
    #[prost(double, tag = "1")]
    pub value: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<M: prost::Message + Default + PartialEq + core::fmt::Debug>(m: &M) -> Vec<u8> {
        let bytes = m.encode_to_vec();
        assert_eq!(&M::decode(bytes.as_slice()).expect("decode"), m);
        bytes
    }

    #[test]
    fn status_list_and_remove_image_messages_match_upstream_tags() {
        assert_eq!(round_trip(&StatusRequest { verbose: true }), [0x08, 0x01]);
        let resp = StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![RuntimeCondition {
                    r#type: "RuntimeReady".to_owned(),
                    status: true,
                    reason: String::new(),
                    message: String::new(),
                }],
            }),
            info: BTreeMap::from([("config".to_owned(), "{}".to_owned())]),
            runtime_handlers: vec![RuntimeHandler {
                name: "kata".to_owned(),
                features: Some(RuntimeHandlerFeatures {
                    recursive_read_only_mounts: true,
                    user_namespaces: false,
                }),
            }],
            features: Some(RuntimeFeatures {
                supplemental_groups_policy: true,
                user_namespaces_host_network: false,
                mount_options: true,
            }),
        };
        let bytes = round_trip(&resp);
        // status = 1 (len), runtime_handlers = 3 (len), features = 4 (len).
        assert_eq!(bytes.first(), Some(&0x0a));
        assert!(
            bytes
                .windows(6)
                .any(|w| w == [0x1a, 0x0a, 0x0a, 0x04, b'k', b'a'])
        );
        assert!(bytes.ends_with(&[0x22, 0x04, 0x08, 0x01, 0x18, 0x01]));

        let spec = ImageSpec {
            image: "a".to_owned(),
            ..ImageSpec::default()
        };
        let list = ListImagesRequest {
            filter: Some(ImageFilter {
                image: Some(spec.clone()),
            }),
        };
        assert_eq!(
            round_trip(&list),
            [0x0a, 0x05, 0x0a, 0x03, 0x0a, 0x01, b'a']
        );
        let images = ListImagesResponse {
            images: vec![Image {
                id: "sha256:1".to_owned(),
                repo_digests: vec!["r@sha256:2".to_owned()],
                ..Image::default()
            }],
        };
        round_trip(&images);
        let rm = RemoveImageRequest { image: Some(spec) };
        assert_eq!(round_trip(&rm), [0x0a, 0x03, 0x0a, 0x01, b'a']);
        assert!(round_trip(&RemoveImageResponse {}).is_empty());
    }

    #[test]
    fn userns_options_image_handler_and_auth_match_upstream_tags() {
        let ns = NamespaceOption {
            userns_options: Some(UserNamespace {
                mode: NamespaceMode::Pod as i32,
                uids: vec![IdMapping {
                    host_id: 1,
                    container_id: 2,
                    length: 3,
                }],
                gids: vec![IdMapping {
                    host_id: 4,
                    container_id: 0,
                    length: 5,
                }],
            }),
            ..NamespaceOption::default()
        };
        // userns_options = 5 (len 14): mode POD (0) is the default and
        // omitted; uids = 2 (len 6: host_id = 1, container_id = 2,
        // length = 3); gids = 3 (len 4: container_id 0 omitted).
        assert_eq!(
            round_trip(&ns),
            [
                0x2a, 0x0e, 0x12, 0x06, 0x08, 0x01, 0x10, 0x02, 0x18, 0x03, 0x1a, 0x04, 0x08, 0x04,
                0x18, 0x05
            ]
        );
        let node = UserNamespace {
            mode: NamespaceMode::Node as i32,
            ..UserNamespace::default()
        };
        assert_eq!(round_trip(&node), [0x08, 0x02]);
        // ImageSpec.runtime_handler = 19 (two-byte key 0x9a 0x01).
        let spec = ImageSpec {
            runtime_handler: "kata".to_owned(),
            ..ImageSpec::default()
        };
        assert_eq!(
            round_trip(&spec),
            [0x9a, 0x01, 0x04, b'k', b'a', b't', b'a']
        );
        // PullImageRequest.auth = 2: username = 1, password = 2,
        // identity_token = 5, registry_token = 6; Debug redacts.
        let pull = PullImageRequest {
            auth: Some(AuthConfig {
                username: "u".to_owned(),
                password: "p".to_owned(),
                auth: String::new(),
                server_address: String::new(),
                identity_token: "i".to_owned(),
                registry_token: "r".to_owned(),
            }),
            ..PullImageRequest::default()
        };
        assert_eq!(
            round_trip(&pull),
            [
                0x12, 0x0c, 0x0a, 0x01, b'u', 0x12, 0x01, b'p', 0x2a, 0x01, b'i', 0x32, 0x01, b'r'
            ]
        );
        let shown = format!("{pull:?}");
        assert!(
            !shown.contains("\"p\"") && shown.contains("<redacted>"),
            "{shown}"
        );
    }

    #[test]
    fn masked_and_readonly_paths_use_tags_13_and_14() {
        let sc = LinuxContainerSecurityContext {
            masked_paths: vec!["/m".to_owned()],
            readonly_paths: vec!["/r".to_owned()],
            ..LinuxContainerSecurityContext::default()
        };
        assert_eq!(
            round_trip(&sc),
            [0x6a, 0x02, b'/', b'm', 0x72, 0x02, b'/', b'r']
        );
        // F-286: deprecated `apparmor_profile` = 9 (string), then
        // `apparmor` = 16 (len): profile_type = 1, localhost_ref = 2.
        let aa = LinuxContainerSecurityContext {
            apparmor_profile: "localhost/p".to_owned(),
            apparmor: Some(SecurityProfile {
                profile_type: ProfileType::Localhost as i32,
                localhost_ref: "p".to_owned(),
            }),
            ..LinuxContainerSecurityContext::default()
        };
        let mut want = vec![0x4a, 0x0b];
        want.extend_from_slice(b"localhost/p");
        want.extend_from_slice(&[0x82, 0x01, 0x05, 0x08, 0x02, 0x12, 0x01, b'p']);
        assert_eq!(round_trip(&aa), want);
        let st = ContainerStatus {
            mounts: vec![Mount {
                host_path: "/h".to_owned(),
                ..Mount::default()
            }],
            ..ContainerStatus::default()
        };
        // mounts = 14 (len): Mount.host_path = 2.
        assert_eq!(round_trip(&st), [0x72, 0x04, 0x12, 0x02, b'/', b'h']);
        // KEP-3619: `supplemental_groups_policy` = 17 (varint): Merge=0 (omitted), Strict=1.
        let sgp = LinuxContainerSecurityContext {
            supplemental_groups_policy: SupplementalGroupsPolicy::Strict as i32,
            ..LinuxContainerSecurityContext::default()
        };
        assert_eq!(round_trip(&sgp), [0x88, 0x01, 0x01]);
    }
}
