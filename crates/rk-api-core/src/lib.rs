//! # `rk-api-core` — Tier 0 `v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `core/v1`
//!   (243 messages, API group the legacy core group `""`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for Pod, Service, Namespace, ConfigMap, Secret, ServiceAccount, Node, Endpoints and Binding
//!   (idempotent; each rule mirrors a row of the generated `DEFAULTS` table).
//! * [`resource`]: upstream `PodRequests` / `PodLimits` and the container
//!   aggregates they build on.
//! * [`validation`]: upstream `Validate*` / `Validate*Update` ports for Pod, Service, Namespace, ConfigMap, Secret, ServiceAccount, Node, Endpoints and Binding,
//!   returning `rk_api_meta::validation::ErrorList`.
//!
//! Zero async, zero I/O, zero `unsafe`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod defaults;
pub mod resource;
pub mod restart;
pub mod template;
pub mod validation;
pub mod warnings;
#[rustfmt::skip]
pub mod generated;

pub use rk_api_meta::semantic::semantic_eq;

pub use generated::core_v1;
pub use generated::core_v1::{
    AWSElasticBlockStoreVolumeSource, Affinity, AppArmorProfile, AttachedVolume,
    AzureDiskVolumeSource, AzureFilePersistentVolumeSource, AzureFileVolumeSource, Binding,
    CSIPersistentVolumeSource, CSIVolumeSource, Capabilities, CephFSPersistentVolumeSource,
    CephFSVolumeSource, CgroupOptions, CinderPersistentVolumeSource, CinderVolumeSource,
    ClientIPConfig, ClusterTrustBundleProjection, ComponentCondition, ComponentStatus,
    ComponentStatusList, ConfigMap, ConfigMapEnvSource, ConfigMapKeySelector, ConfigMapList,
    ConfigMapNodeConfigSource, ConfigMapProjection, ConfigMapVolumeSource, Container,
    ContainerExtendedResourceRequest, ContainerImage, ContainerPort, ContainerResizePolicy,
    ContainerRestartRule, ContainerRestartRuleOnExitCodes, ContainerState, ContainerStateRunning,
    ContainerStateTerminated, ContainerStateWaiting, ContainerStatus, ContainerUser,
    DaemonEndpoint, DownwardAPIProjection, DownwardAPIVolumeFile, DownwardAPIVolumeSource,
    EmptyDirVolumeSource, EndpointAddress, EndpointPort, EndpointSubset, Endpoints, EndpointsList,
    EnvFromSource, EnvVar, EnvVarSource, EphemeralContainer, EphemeralContainerCommon,
    EphemeralVolumeSource, Event, EventList, EventSeries, EventSource, EvictionResponder,
    ExecAction, ExtraNodeAllocatableResource, FCVolumeSource, FileKeySelector,
    FlexPersistentVolumeSource, FlexVolumeSource, FlockerVolumeSource,
    GCEPersistentDiskVolumeSource, GRPCAction, GitRepoVolumeSource,
    GlusterfsPersistentVolumeSource, GlusterfsVolumeSource, HTTPGetAction, HTTPHeader, HostAlias,
    HostIP, HostPathVolumeSource, ISCSIPersistentVolumeSource, ISCSIVolumeSource,
    ImageVolumeSource, ImageVolumeStatus, KeyToPath, Lifecycle, LifecycleHandler, LimitRange,
    LimitRangeItem, LimitRangeList, LimitRangeSpec, LinuxContainerUser, List, LoadBalancerIngress,
    LoadBalancerStatus, LocalObjectReference, LocalVolumeSource, ModifyVolumeStatus,
    NFSVolumeSource, Namespace, NamespaceCondition, NamespaceList, NamespaceSpec, NamespaceStatus,
    Node, NodeAddress, NodeAffinity, NodeCondition, NodeConfigSource, NodeConfigStatus,
    NodeDaemonEndpoints, NodeFeatures, NodeList, NodePodPreemptionPolicy, NodeProxyOptions,
    NodeRuntimeHandler, NodeRuntimeHandlerFeatures, NodeSelector, NodeSelectorRequirement,
    NodeSelectorTerm, NodeSpec, NodeStatus, NodeSwapStatus, NodeSystemInfo, ObjectFieldSelector,
    ObjectReference, PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimCondition,
    PersistentVolumeClaimList, PersistentVolumeClaimSpec, PersistentVolumeClaimStatus,
    PersistentVolumeClaimTemplate, PersistentVolumeClaimVolumeSource, PersistentVolumeList,
    PersistentVolumeSource, PersistentVolumeSpec, PersistentVolumeStatus,
    PhotonPersistentDiskVolumeSource, Pod, PodAffinity, PodAffinityTerm, PodAntiAffinity,
    PodAttachOptions, PodCertificateProjection, PodCondition, PodDNSConfig, PodDNSConfigOption,
    PodExecOptions, PodExtendedResourceClaimStatus, PodIP, PodList, PodLogOptions, PodOS,
    PodPortForwardOptions, PodProxyOptions, PodReadinessGate, PodResourceClaim,
    PodResourceClaimStatus, PodSchedulingGate, PodSchedulingGroup, PodSecurityContext, PodSpec,
    PodStatus, PodTemplate, PodTemplateList, PodTemplateSpec, PodVolumeStatus, PortStatus,
    PortworxVolumeSource, PreferredSchedulingTerm, Probe, ProbeHandler, ProjectedVolumeSource,
    QuobyteVolumeSource, RBDPersistentVolumeSource, RBDVolumeSource, RangeAllocation,
    ReplicationController, ReplicationControllerCondition, ReplicationControllerList,
    ReplicationControllerSpec, ReplicationControllerStatus, ResourceClaim, ResourceFieldSelector,
    ResourceHealth, ResourceQuota, ResourceQuotaList, ResourceQuotaSpec, ResourceQuotaStatus,
    ResourceRequirements, ResourceStatus, SELinuxOptions, ScaleIOPersistentVolumeSource,
    ScaleIOVolumeSource, ScopeSelector, ScopedResourceSelectorRequirement, SeccompProfile, Secret,
    SecretEnvSource, SecretKeySelector, SecretList, SecretProjection, SecretReference,
    SecretVolumeSource, SecurityContext, SecurityProfileOCI, SecurityProfileOCIBase,
    SerializedReference, Service, ServiceAccount, ServiceAccountList,
    ServiceAccountTokenProjection, ServiceList, ServicePort, ServiceProxyOptions, ServiceSpec,
    ServiceStatus, SessionAffinityConfig, SleepAction, StorageOSPersistentVolumeSource,
    StorageOSVolumeSource, Sysctl, TCPSocketAction, Taint, Toleration,
    TopologySelectorLabelRequirement, TopologySelectorTerm, TopologySpreadConstraint,
    TypedLocalObjectReference, TypedObjectReference, Volume, VolumeDevice, VolumeHealthCondition,
    VolumeHealthStatus, VolumeMount, VolumeMountStatus, VolumeNodeAffinity, VolumeProjection,
    VolumeResourceRequirements, VolumeSource, VolumeStatus, VsphereVirtualDiskVolumeSource,
    WeightedPodAffinityTerm, WindowsSecurityContextOptions,
};
pub use generated::core_v1::{GROUP, VERSION};

/// `apiVersion` of every kind in this crate (`v1`).
pub const API_VERSION: &str = "v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: core_v1;
    Binding => "bindings", namespaced;
    ComponentStatus => "componentstatuses", cluster, list ComponentStatusList;
    ConfigMap => "configmaps", namespaced, list ConfigMapList;
    Endpoints => "endpoints", namespaced, list EndpointsList;
    Event => "events", namespaced, list EventList;
    LimitRange => "limitranges", namespaced, list LimitRangeList;
    Namespace => "namespaces", cluster, list NamespaceList;
    Node => "nodes", cluster, list NodeList;
    PersistentVolumeClaim => "persistentvolumeclaims", namespaced, list PersistentVolumeClaimList;
    PersistentVolume => "persistentvolumes", cluster, list PersistentVolumeList;
    Pod => "pods", namespaced, list PodList;
    PodTemplate => "podtemplates", namespaced, list PodTemplateList;
    ReplicationController => "replicationcontrollers", namespaced, list ReplicationControllerList;
    ResourceQuota => "resourcequotas", namespaced, list ResourceQuotaList;
    Secret => "secrets", namespaced, list SecretList;
    ServiceAccount => "serviceaccounts", namespaced, list ServiceAccountList;
    Service => "services", namespaced, list ServiceList;
}
