//! Unified enum-dispatched [`KubeletEnv`] and [`NodeClient`] types.
//!
//! Instead of monomorphizing the ~50k-line `rk-kubelet` crate four times
//! (`{Rt, Fake} × {Server Loopback, Agent Remote}`) and `rk-scheduler` three
//! times (`Single Loopback`, `HA Fenced Loopback`, `Remote`), the shipped
//! `rustkube` multicall binary wires ONE [`UnifiedKubeletEnv`] and ONE
//! [`NodeClient`] (`TransportClient<AuditingLoopback<ServerStore>, RemoteClient>`).
//!
//! Dispatch is static (`enum` match, zero `dyn`, zero heap allocation), adding
//! a single predicted branch per runtime/API boundary call while eliminating
//! megabytes of duplicate `.text` and improving instruction-cache locality.

use core::marker::PhantomData;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rk_client_api::{RkClient, TransportClient};
use rk_client_remote::RemoteClient;
use rk_kubelet::adapters::{CniNetwork, OciImageService};
use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::runtime::{
    AppArmorConfinement, AppArmorProfile, ContainerConfig, ExecResult, ImageRef, ImageService,
    LeakedRootfsInventory, LocalhostAppArmorSupport, NetworkAttachment, PodIps, PodMemoryUsage,
    PodNetwork, PodRuntime, RegistryAuth, ResourceLimits, RuntimeEvent, SandboxConfig, SandboxInfo,
    SandboxNetworkMode, SeccompProfile, TeardownHold, VolumeHandle,
};
use rk_kubelet::volumes::{
    CsiExpandOutcome, CsiVolume, HostVolumeManager, ImageVolume, PodVolumes, VolumeManager,
    VolumePlan,
};
use rk_kubelet::{KubeletEnv, Result};
use rustkube_kubelet_rt::RtPodRuntime;
use tokio::sync::mpsc;

use crate::audit::AuditingLoopback;
use crate::store::ServerStore;

/// Shared API client for [`rk_kubelet::Kubelet`] and [`rk_scheduler::Scheduler`]
/// across single-node server, HA server, `rustkube agent`, and `rustkube scheduler`.
pub type NodeClient = TransportClient<AuditingLoopback<ServerStore>, RemoteClient>;

/// Unified [`KubeletEnv`] shared by both `rustkube server` and `rustkube agent`.
pub type UnifiedKubeletEnv = NodeKubeletEnv<NodeClient>;

/// Enum-dispatched [`KubeletEnv`] parameterized only by its API client `C`.
#[derive(Debug)]
pub struct NodeKubeletEnv<C>(PhantomData<fn() -> C>);

impl<C: RkClient + 'static> KubeletEnv for NodeKubeletEnv<C> {
    type Client = C;
    type Runtime = NodePodRuntime;
    type Images = NodeImageService;
    type Volumes = NodeVolumeManager;
    type Network = NodePodNetwork;
}

/// Static enum dispatch over production `rustkube-rt`, in-memory `FakeRuntime`,
/// and opt-in CRI (`--features cri`) container runtimes.
#[derive(Clone, Debug)]
pub enum NodePodRuntime {
    /// Production `rustkube-rt` backend.
    Rt(Arc<RtPodRuntime>),
    /// In-memory fake runtime (`--fake-runtime`).
    Fake(Arc<FakeRuntime>),
    /// Opt-in CRI v1 runtime (`--features cri`).
    #[cfg(feature = "cri")]
    Cri(Arc<rustkube_cri_client::CriPodRuntime>),
}

macro_rules! dispatch_rt {
    ($self:expr, $r:ident => $body:expr) => {
        match $self {
            Self::Rt($r) => $body,
            Self::Fake($r) => $body,
            #[cfg(feature = "cri")]
            Self::Cri($r) => $body,
        }
    };
}

macro_rules! dispatch_rt_async {
    ($self:expr, $r:ident => $body:expr) => {
        match $self {
            Self::Rt($r) => $body.await,
            Self::Fake($r) => $body.await,
            #[cfg(feature = "cri")]
            Self::Cri($r) => $body.await,
        }
    };
}

impl PodRuntime for NodePodRuntime {
    async fn create_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        dispatch_rt_async!(self, r => r.create_sandbox(cfg))
    }

    fn check_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        dispatch_rt!(self, r => r.check_sandbox(cfg))
    }

    async fn stop_sandbox(&self, pod_uid: &str, grace: Duration) -> Result<()> {
        dispatch_rt_async!(self, r => r.stop_sandbox(pod_uid, grace))
    }

    async fn remove_sandbox(&self, pod_uid: &str) -> Result<()> {
        dispatch_rt_async!(self, r => r.remove_sandbox(pod_uid))
    }

    async fn release_container_filesystems(&self, pod_uid: &str) -> Result<()> {
        dispatch_rt_async!(self, r => r.release_container_filesystems(pod_uid))
    }

    async fn unstage_all_staging_mounts(&self) -> Result<()> {
        dispatch_rt_async!(self, r => r.unstage_all_staging_mounts())
    }

    async fn stop_sandbox_held(
        &self,
        pod_uid: &str,
        grace: Duration,
        hold: TeardownHold,
    ) -> Result<()> {
        dispatch_rt_async!(self, r => r.stop_sandbox_held(pod_uid, grace, hold))
    }

    async fn remove_sandbox_held(&self, pod_uid: &str, hold: TeardownHold) -> Result<()> {
        dispatch_rt_async!(self, r => r.remove_sandbox_held(pod_uid, hold))
    }

    async fn stop_container_held(
        &self,
        id: &str,
        grace: Duration,
        hold: TeardownHold,
    ) -> Result<()> {
        dispatch_rt_async!(self, r => r.stop_container_held(id, grace, hold))
    }

    async fn list_sandboxes(&self) -> Result<Vec<SandboxInfo>> {
        dispatch_rt_async!(self, r => r.list_sandboxes())
    }

    async fn pod_sandbox(
        &self,
        pod_uid: &str,
        runtime_handler: &str,
    ) -> Result<Option<SandboxInfo>> {
        dispatch_rt_async!(self, r => r.pod_sandbox(pod_uid, runtime_handler))
    }

    fn runtime_handler_matches(&self, recorded: &str, requested: &str) -> bool {
        dispatch_rt!(self, r => r.runtime_handler_matches(recorded, requested))
    }

    fn sandbox_matches_handler(&self, sandbox: &SandboxInfo, requested: &str) -> bool {
        dispatch_rt!(self, r => r.sandbox_matches_handler(sandbox, requested))
    }

    async fn runtime_ready(&self) -> bool {
        dispatch_rt_async!(self, r => r.runtime_ready())
    }

    async fn create_container(&self, cfg: &ContainerConfig) -> Result<()> {
        dispatch_rt_async!(self, r => r.create_container(cfg))
    }

    async fn start_container(&self, id: &str) -> Result<()> {
        dispatch_rt_async!(self, r => r.start_container(id))
    }

    async fn stop_container(&self, id: &str, grace: Duration) -> Result<()> {
        dispatch_rt_async!(self, r => r.stop_container(id, grace))
    }

    async fn remove_container(&self, id: &str) -> Result<()> {
        dispatch_rt_async!(self, r => r.remove_container(id))
    }

    fn supports_resource_update(&self) -> bool {
        dispatch_rt!(self, r => r.supports_resource_update())
    }

    async fn update_container_resources(&self, id: &str, limits: &ResourceLimits) -> Result<()> {
        dispatch_rt_async!(self, r => r.update_container_resources(id, limits))
    }

    async fn cpuset_support(&self) -> Option<bool> {
        dispatch_rt_async!(self, r => r.cpuset_support())
    }

    async fn single_process_oom_support(&self) -> Option<bool> {
        dispatch_rt_async!(self, r => r.single_process_oom_support())
    }

    async fn set_container_cpuset(&self, id: &str, cpus: &str) -> Result<()> {
        dispatch_rt_async!(self, r => r.set_container_cpuset(id, cpus))
    }

    async fn update_pod_resources(&self, pod_uid: &str, limits: &ResourceLimits) -> Result<()> {
        dispatch_rt_async!(self, r => r.update_pod_resources(pod_uid, limits))
    }

    async fn pod_memory_usage(&self, pod_uid: &str, ids: &[String]) -> Option<PodMemoryUsage> {
        dispatch_rt_async!(self, r => r.pod_memory_usage(pod_uid, ids))
    }

    fn supports_user_namespaces(&self) -> bool {
        dispatch_rt!(self, r => r.supports_user_namespaces())
    }

    fn supports_runtime_handler(&self, runtime_handler: &str) -> bool {
        dispatch_rt!(self, r => r.supports_runtime_handler(runtime_handler))
    }

    fn supports_user_namespaces_for_handler(&self, runtime_handler: &str) -> bool {
        dispatch_rt!(self, r => r.supports_user_namespaces_for_handler(runtime_handler))
    }

    fn supports_recursive_read_only_for_handler(&self, runtime_handler: &str) -> bool {
        dispatch_rt!(self, r => r.supports_recursive_read_only_for_handler(runtime_handler))
    }

    fn runtime_handler_names(&self) -> Vec<String> {
        dispatch_rt!(self, r => r.runtime_handler_names())
    }

    async fn device_mappings_support(&self) -> Option<bool> {
        dispatch_rt_async!(self, r => r.device_mappings_support())
    }

    fn supports_seccomp_profile(&self, profile: &SeccompProfile) -> bool {
        dispatch_rt!(self, r => r.supports_seccomp_profile(profile))
    }

    fn supports_apparmor_profile(&self, profile: &AppArmorProfile) -> bool {
        dispatch_rt!(self, r => r.supports_apparmor_profile(profile))
    }

    async fn apparmor_confinement(&self, id: &str) -> Result<AppArmorConfinement> {
        dispatch_rt_async!(self, r => r.apparmor_confinement(id))
    }

    async fn localhost_apparmor_support(&self) -> LocalhostAppArmorSupport {
        dispatch_rt_async!(self, r => r.localhost_apparmor_support())
    }

    async fn device_cgroup_support(&self) -> Option<bool> {
        dispatch_rt_async!(self, r => r.device_cgroup_support())
    }

    async fn supplemental_groups_policy_support(&self) -> Option<bool> {
        dispatch_rt_async!(self, r => r.supplemental_groups_policy_support())
    }

    fn supports_pid_target(&self) -> bool {
        dispatch_rt!(self, r => r.supports_pid_target())
    }

    async fn reclaim_rootfs_cache(&self) -> Result<usize> {
        dispatch_rt_async!(self, r => r.reclaim_rootfs_cache())
    }

    async fn list_containers(
        &self,
        pod_uid: Option<&str>,
    ) -> Result<Vec<rk_kubelet::runtime::ContainerInfo>> {
        dispatch_rt_async!(self, r => r.list_containers(pod_uid))
    }

    async fn exec_sync(&self, id: &str, cmd: &[String], timeout: Duration) -> Result<ExecResult> {
        dispatch_rt_async!(self, r => r.exec_sync(id, cmd, timeout))
    }

    async fn list_leaked_pod_uids(&self) -> Result<LeakedRootfsInventory> {
        dispatch_rt_async!(self, r => r.list_leaked_pod_uids())
    }

    async fn list_offline_pod_uids(&self) -> Result<Vec<String>> {
        dispatch_rt_async!(self, r => r.list_offline_pod_uids())
    }

    async fn kill_pod_offline(&self, pod_uid: &str, hold: TeardownHold) -> Result<()> {
        dispatch_rt_async!(self, r => r.kill_pod_offline(pod_uid, hold))
    }

    async fn release_pod_offline(&self, pod_uid: &str, hold: TeardownHold) -> Result<()> {
        dispatch_rt_async!(self, r => r.release_pod_offline(pod_uid, hold))
    }

    async fn sandbox_labels(
        &self,
        pod_uid: &str,
    ) -> Option<std::collections::BTreeMap<String, String>> {
        dispatch_rt_async!(self, r => r.sandbox_labels(pod_uid))
    }

    async fn container_image(&self, pod_uid: &str, name: &str) -> Option<String> {
        dispatch_rt_async!(self, r => r.container_image(pod_uid, name))
    }

    async fn sandbox_ips(&self, pod_uid: &str) -> Result<Option<Vec<String>>> {
        dispatch_rt_async!(self, r => r.sandbox_ips(pod_uid))
    }

    async fn sandbox_network_mode(&self, pod_uid: &str) -> Result<SandboxNetworkMode> {
        dispatch_rt_async!(self, r => r.sandbox_network_mode(pod_uid))
    }

    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>> {
        dispatch_rt!(self, r => r.take_events())
    }

    fn sandbox_netns(&self, pod_uid: &str) -> PathBuf {
        dispatch_rt!(self, r => r.sandbox_netns(pod_uid))
    }
}

/// Static enum dispatch over OCI and in-memory fake image services.
#[derive(Clone, Debug)]
pub enum NodeImageService {
    /// Production `rustkube-oci` image service.
    Oci(Arc<OciImageService>),
    /// In-memory fake image service (`--fake-runtime`).
    Fake(Arc<FakeImages>),
}

impl ImageService for NodeImageService {
    async fn image_status(&self, image: &str) -> Result<Option<ImageRef>> {
        match self {
            Self::Oci(i) => i.image_status(image).await,
            Self::Fake(i) => i.image_status(image).await,
        }
    }

    async fn pull_image(&self, image: &str, pull_secrets: &[Vec<u8>]) -> Result<ImageRef> {
        match self {
            Self::Oci(i) => i.pull_image(image, pull_secrets).await,
            Self::Fake(i) => i.pull_image(image, pull_secrets).await,
        }
    }

    fn credential_ids(&self, image: &str, pull_secrets: &[Vec<u8>]) -> Vec<String> {
        match self {
            Self::Oci(i) => i.credential_ids(image, pull_secrets),
            Self::Fake(i) => i.credential_ids(image, pull_secrets),
        }
    }

    fn registry_auth(&self, image: &str, pull_secrets: &[Vec<u8>]) -> Option<RegistryAuth> {
        match self {
            Self::Oci(i) => i.registry_auth(image, pull_secrets),
            Self::Fake(i) => i.registry_auth(image, pull_secrets),
        }
    }

    async fn reclaim_unused(&self, in_use: &HashSet<String>) -> Result<usize> {
        match self {
            Self::Oci(i) => i.reclaim_unused(in_use).await,
            Self::Fake(i) => i.reclaim_unused(in_use).await,
        }
    }

    async fn reclaim_images(
        &self,
        images: &HashSet<String>,
        in_use: &HashSet<String>,
    ) -> Result<usize> {
        match self {
            Self::Oci(i) => i.reclaim_images(images, in_use).await,
            Self::Fake(i) => i.reclaim_images(images, in_use).await,
        }
    }

    async fn list_images(&self) -> Result<Vec<rk_kubelet::runtime::ListedImage>> {
        match self {
            Self::Oci(i) => i.list_images().await,
            Self::Fake(i) => i.list_images().await,
        }
    }
}

/// Static enum dispatch over host and in-memory fake volume managers.
#[derive(Clone, Debug)]
pub enum NodeVolumeManager {
    /// Production host volume manager (`rk-mount` / `rk-projected` / CSI).
    Host(Arc<HostVolumeManager>),
    /// In-memory fake volume manager (`--fake-runtime`).
    Fake(Arc<FakeVolumes>),
}

macro_rules! dispatch_vol {
    ($self:expr, $v:ident => $body:expr) => {
        match $self {
            Self::Host($v) => $body,
            Self::Fake($v) => $body,
        }
    };
}

impl VolumeManager for NodeVolumeManager {
    fn setup(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<PodVolumes> {
        dispatch_vol!(self, v => v.setup(pod_uid, plans))
    }

    fn teardown(&self, pod_uid: &str) -> Result<()> {
        dispatch_vol!(self, v => v.teardown(pod_uid))
    }

    fn list_pods(&self) -> Result<Vec<String>> {
        dispatch_vol!(self, v => v.list_pods())
    }

    fn release_memory_volumes(
        &self,
        pod_uid: &str,
        trusted_memory_empty_dirs: &BTreeSet<String>,
    ) -> Result<usize> {
        dispatch_vol!(self, v => v.release_memory_volumes(pod_uid, trusted_memory_empty_dirs))
    }

    fn resize_memory_volume(&self, pod_uid: &str, name: &str, bytes: u64) -> Result<()> {
        dispatch_vol!(self, v => v.resize_memory_volume(pod_uid, name, bytes))
    }

    fn write_pod_file(
        &self,
        pod_uid: &str,
        name: &str,
        content: &[u8],
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        dispatch_vol!(self, v => v.write_pod_file(pod_uid, name, content))
    }

    fn create_termination_log(
        &self,
        pod_uid: &str,
        file: &str,
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        dispatch_vol!(self, v => v.create_termination_log(pod_uid, file))
    }

    fn read_termination_log(
        &self,
        pod_uid: &str,
        file: &str,
        max: usize,
    ) -> Result<Option<Vec<u8>>> {
        dispatch_vol!(self, v => v.read_termination_log(pod_uid, file, max))
    }

    fn write_termination_source(&self, pod_uid: &str, file: &str, record: &[u8]) -> Result<()> {
        dispatch_vol!(self, v => v.write_termination_source(pod_uid, file, record))
    }

    fn read_termination_source(&self, pod_uid: &str, file: &str) -> Result<Option<Vec<u8>>> {
        dispatch_vol!(self, v => v.read_termination_source(pod_uid, file))
    }

    fn volumes_in_use(&self) -> Vec<String> {
        dispatch_vol!(self, v => v.volumes_in_use())
    }

    fn volumes_in_use_synced(&self) -> core::result::Result<(), String> {
        dispatch_vol!(self, v => v.volumes_in_use_synced())
    }

    fn retain_unrecorded(&self, stored: &[String], out: &mut Vec<String>) {
        dispatch_vol!(self, v => v.retain_unrecorded(stored,out));
    }

    fn mark_volumes_reported_in_use(&self, names: &[String]) {
        dispatch_vol!(self, v => v.mark_volumes_reported_in_use(names));
    }

    fn csi_published(&self, pod_uid: &str, volume_name: &str, volume: &CsiVolume) -> bool {
        dispatch_vol!(self, v => v.csi_published(pod_uid, volume_name, volume))
    }

    fn csi_publication_intact(&self, pod_uid: &str, volume_name: &str, volume: &CsiVolume) -> bool {
        dispatch_vol!(self, v => v.csi_publication_intact(pod_uid, volume_name, volume))
    }

    fn refresh_csi(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<()> {
        dispatch_vol!(self, v => v.refresh_csi(pod_uid, plans))
    }

    fn hold_csi_targets(&self, pod_uid: &str, volumes: &BTreeSet<String>) {
        dispatch_vol!(self, v => v.hold_csi_targets(pod_uid, volumes));
    }

    fn recorded_image_volumes(&self, pod_uid: &str) -> Result<BTreeMap<String, ImageVolume>> {
        dispatch_vol!(self, v => v.recorded_image_volumes(pod_uid))
    }

    fn image_volume_gc_roots(&self) -> Result<Vec<String>> {
        dispatch_vol!(self, v => v.image_volume_gc_roots())
    }

    fn expand_csi(
        &self,
        pod_uid: &str,
        volume_name: &str,
        required_bytes: i64,
        secrets: &BTreeMap<String, String>,
    ) -> Result<CsiExpandOutcome> {
        dispatch_vol!(self, v => v.expand_csi(pod_uid, volume_name, required_bytes, secrets))
    }

    fn csi_expand_supported(&self, pod_uid: &str, volume_name: &str) -> Result<bool> {
        dispatch_vol!(self, v => v.csi_expand_supported(pod_uid, volume_name))
    }

    fn shutdown(&self) {
        dispatch_vol!(self, v => v.shutdown());
    }
}

/// Static enum dispatch over CNI, in-memory fake, and opt-in CRI pod networks.
#[derive(Clone, Debug)]
pub enum NodePodNetwork {
    /// Production CNI pod network (`rk-cni`).
    Cni(Arc<CniNetwork>),
    /// In-memory fake pod network (`--fake-runtime`).
    Fake(Arc<FakeNetwork>),
    /// Opt-in CRI runtime-owned pod network (`--features cri`).
    #[cfg(feature = "cri")]
    Cri(Arc<crate::cri::CriRuntimeNetwork>),
}

macro_rules! dispatch_net {
    ($self:expr, $n:ident => $body:expr) => {
        match $self {
            Self::Cni($n) => $body,
            Self::Fake($n) => $body,
            #[cfg(feature = "cri")]
            Self::Cri($n) => $body,
        }
    };
}

macro_rules! dispatch_net_async {
    ($self:expr, $n:ident => $body:expr) => {
        match $self {
            Self::Cni($n) => $body.await,
            Self::Fake($n) => $body.await,
            #[cfg(feature = "cri")]
            Self::Cri($n) => $body.await,
        }
    };
}

impl PodNetwork for NodePodNetwork {
    async fn setup(&self, att: &NetworkAttachment) -> Result<PodIps> {
        dispatch_net_async!(self, n => n.setup(att))
    }

    async fn teardown(&self, att: &NetworkAttachment) -> Result<()> {
        dispatch_net_async!(self, n => n.teardown(att))
    }

    async fn teardown_held(&self, att: &NetworkAttachment, hold: TeardownHold) -> Result<()> {
        dispatch_net_async!(self, n => n.teardown_held(att, hold))
    }

    async fn status(&self, pod_uid: &str) -> Result<Option<PodIps>> {
        dispatch_net_async!(self, n => n.status(pod_uid))
    }

    async fn attached(&self, pod_uid: &str) -> Result<bool> {
        dispatch_net_async!(self, n => PodNetwork::attached(&**n, pod_uid))
    }

    async fn ready(&self) -> bool {
        dispatch_net_async!(self, n => n.ready())
    }

    fn ready_epoch(&self) -> u64 {
        dispatch_net!(self, n => n.ready_epoch())
    }

    async fn wait_ready_changed(&self, seen: u64) {
        dispatch_net_async!(self, n => n.wait_ready_changed(seen));
    }
}

/// Static enum dispatch over production `NetlinkNftBackend` and in-memory
/// `FakeNftBackend` so `rk-proxy` compiles once for both server and agent.
#[cfg(target_os = "linux")]
pub enum NodeNftBackend {
    /// Production Linux `NETLINK_NETFILTER` backend.
    Netlink(rk_proxy::rk_proxy_nft::NetlinkNftBackend),
    /// In-memory fake backend for agent tests.
    Fake(Arc<rk_proxy::rk_proxy_nft::FakeNftBackend>),
}

#[cfg(target_os = "linux")]
impl core::fmt::Debug for NodeNftBackend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Netlink(_) => f.write_str("NodeNftBackend::Netlink"),
            Self::Fake(_) => f.write_str("NodeNftBackend::Fake"),
        }
    }
}

#[cfg(target_os = "linux")]
impl rk_proxy::rk_proxy_nft::NftBackend for NodeNftBackend {
    fn apply_transaction(
        &self,
        txn: &rk_proxy::rk_proxy_nft::NftTransaction,
    ) -> core::result::Result<rk_proxy::rk_proxy_nft::CommitStats, rk_proxy::rk_proxy_nft::NftError>
    {
        match self {
            Self::Netlink(b) => b.apply_transaction(txn),
            Self::Fake(b) => b.apply_transaction(txn),
        }
    }

    fn get_genid(&self) -> core::result::Result<u32, rk_proxy::rk_proxy_nft::NftError> {
        match self {
            Self::Netlink(b) => b.get_genid(),
            Self::Fake(b) => b.get_genid(),
        }
    }

    fn list_table_objects(
        &self,
        table: &str,
    ) -> core::result::Result<
        rk_proxy::rk_proxy_nft::TableInventory,
        rk_proxy::rk_proxy_nft::NftError,
    > {
        match self {
            Self::Netlink(b) => b.list_table_objects(table),
            Self::Fake(b) => b.list_table_objects(table),
        }
    }

    fn probe_table_owner(
        &self,
        table: &str,
    ) -> core::result::Result<
        rk_proxy::rk_proxy_nft::TableOwnerProbe,
        rk_proxy::rk_proxy_nft::NftError,
    > {
        match self {
            Self::Netlink(b) => b.probe_table_owner(table),
            Self::Fake(b) => b.probe_table_owner(table),
        }
    }

    fn apply_transaction_at_genid(
        &self,
        txn: &rk_proxy::rk_proxy_nft::NftTransaction,
        genid: u32,
    ) -> core::result::Result<rk_proxy::rk_proxy_nft::CommitStats, rk_proxy::rk_proxy_nft::NftError>
    {
        match self {
            Self::Netlink(b) => b.apply_transaction_at_genid(txn, genid),
            Self::Fake(b) => b.apply_transaction_at_genid(txn, genid),
        }
    }

    fn max_datagram_bytes(&self) -> usize {
        match self {
            Self::Netlink(b) => b.max_datagram_bytes(),
            Self::Fake(b) => b.max_datagram_bytes(),
        }
    }

    fn default_conntrack_cleaner(
        &self,
    ) -> core::result::Result<
        Option<Box<dyn rk_proxy::rk_proxy_nft::ConntrackCleaner>>,
        rk_proxy::rk_proxy_nft::NftError,
    > {
        match self {
            Self::Netlink(b) => b.default_conntrack_cleaner(),
            Self::Fake(b) => b.default_conntrack_cleaner(),
        }
    }

    fn capabilities(&self) -> rk_proxy::rk_proxy_nft::NftCapabilities {
        match self {
            Self::Netlink(b) => b.capabilities(),
            Self::Fake(b) => b.capabilities(),
        }
    }

    fn fallback_local_ipv4_addrs(&self) -> Vec<std::net::Ipv4Addr> {
        match self {
            Self::Netlink(b) => b.fallback_local_ipv4_addrs(),
            Self::Fake(b) => b.fallback_local_ipv4_addrs(),
        }
    }
}

// kube-proxy's one-hour TCP CLOSE_WAIT timeout keeps half-closed Service
// connections alive while the application finishes sending its response.
// Leave longer administrator settings alone. Never create a missing sysctl.
#[cfg(target_os = "linux")]
fn configure_close_wait(path: &std::path::Path) -> std::io::Result<()> {
    use std::io::Write;
    const SECONDS: u32 = 3600;
    let current = std::fs::read_to_string(path)?
        .trim()
        .parse::<u32>()
        .map_err(std::io::Error::other)?;
    if current < SECONDS {
        let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
        file.write_all(format!("{SECONDS}\n").as_bytes())?;
    }
    Ok(())
}

/// Opens a production netlink [`rk_proxy::ProxyController`] backed by
/// [`NodeNftBackend::Netlink`] (attaching the hybrid eBPF fast path when
/// [`rk_proxy::ProxyMode::Hybrid`] is configured).
///
/// # Errors
/// [`rk_proxy::ProxyError`] if netlink or applier initialization fails.
#[cfg(target_os = "linux")]
pub fn open_node_netlink_proxy(
    config: rk_proxy::ProxyControllerConfig,
) -> core::result::Result<rk_proxy::ProxyController<NodeNftBackend>, rk_proxy::ProxyError> {
    let backend = NodeNftBackend::Netlink(rk_proxy::rk_proxy_nft::NetlinkNftBackend::open()?);
    let hybrid = (config.mode == rk_proxy::ProxyMode::Hybrid).then(|| config.ebpf.clone());
    let controller = rk_proxy::ProxyController::new(config, backend)?;
    // Only the live proxy owns this network namespace's conntrack settings.
    // Restricted containers may have a read-only /proc/sys. Keep serving
    // Services there and report the missing tuning.
    if let Err(error) = configure_close_wait(std::path::Path::new(
        "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_close_wait",
    )) {
        crate::log::warn(
            "proxy",
            "conntrack_close_wait",
            format!("error={}", crate::log::quote_value(&error.to_string())),
        );
    }
    Ok(match hybrid {
        Some(ebpf) => controller.with_fast_path(rk_proxy::rk_proxy_ebpf::open_hybrid(ebpf)),
        None => controller,
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use rk_kubelet::runtime::PodRuntime;
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    use rustkube_kubelet_rt::{RtPodRuntime, RtRuntimeConfig};
    use rustkube_rt::api::{
        self as rapi, ErrorCode, Frame, Request, Response, SandboxSpec, SandboxState, SandboxStatus,
    };
    use rustkube_rt::ids::PodUid;

    use super::NodePodRuntime;

    /// A scripted rt on a unix socket: `rb-a`'s sandbox state could not be
    /// established (`Unknown` in the scoped list; every unscoped list fails,
    /// as rustkube-rt answers it), `rb-b`'s is `Ready`.
    fn scripted_rt(dir: &Path) -> PathBuf {
        let sock = dir.join("rt.sock");
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socket");
        rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).expect("addr")).expect("bind");
        rustix::net::listen(&listener, 8).expect("listen");
        let sandbox = |pod: &str, state| SandboxStatus {
            spec: SandboxSpec {
                pod_uid: PodUid::new(pod).expect("uid"),
                name: pod.into(),
                namespace: "ns".into(),
                hostname: pod.into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            },
            state,
            created_ns: 1,
        };
        let list = vec![
            sandbox("rb-a", SandboxState::Unknown),
            sandbox("rb-b", SandboxState::Ready),
        ];
        std::thread::spawn(move || {
            while let Ok(conn) = rustix::net::accept(&listener) {
                let list = list.clone();
                std::thread::spawn(move || {
                    let (mut rbuf, mut wbuf) = (Vec::new(), Vec::new());
                    while let Ok(Some((n, _))) =
                        rustkube_rt::transport::recv_frame(&conn, &mut rbuf)
                    {
                        let Ok((ver, Frame::Request { req_id, req })) =
                            rapi::decode_frame_version(rbuf.get(..n).unwrap_or(&[]))
                        else {
                            return;
                        };
                        let (ver, resp) = match req {
                            Request::Version => (
                                rapi::API_VERSION_V1,
                                Response::Version {
                                    api: rapi::API_VERSION_V3,
                                    anchor_proto: 1,
                                    generation: 1,
                                    pid: 1,
                                    exit_info: String::new(),
                                    resource_update: false,
                                },
                            ),
                            Request::Capabilities => (
                                ver,
                                Response::Capabilities {
                                    bits: rapi::CAP_SANDBOX_UNKNOWN,
                                },
                            ),
                            Request::ListSandboxesV3 => (
                                ver,
                                Response::SandboxesV2 {
                                    list: list.clone(),
                                    more: false,
                                },
                            ),
                            Request::ListSandboxes | Request::ListSandboxesV2 => (
                                ver,
                                Response::Error {
                                    code: ErrorCode::Unavailable,
                                    message: "sandbox rb-a state could not be verified: \
                                              EACCES; retry"
                                        .into(),
                                },
                            ),
                            _ => (
                                ver,
                                Response::Error {
                                    code: ErrorCode::Unsupported,
                                    message: "scripted".into(),
                                },
                            ),
                        };
                        assert!(rapi::encode_frame_version(
                            &mut wbuf,
                            ver,
                            &Frame::Response { req_id, resp }
                        ));
                        if rustkube_rt::transport::send_frame(&conn, &wbuf, &[]).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        sock
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_close_wait_defaults_and_existing_policy() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("close_wait");
        assert!(super::configure_close_wait(&file).is_err());
        assert!(!file.exists());
        for (before, after) in [
            ("60\n", "3600\n"),
            ("3600\n", "3600\n"),
            ("7200\n", "7200\n"),
        ] {
            std::fs::write(&file, before).unwrap();
            super::configure_close_wait(&file).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), after);
        }
        std::fs::write(&file, "unknown").unwrap();
        assert!(super::configure_close_wait(&file).is_err());
        assert_eq!(std::fs::read_to_string(file).unwrap(), "unknown");
    }

    /// F-340 (F340-R3-10) through the enum the node runs: `runtime_ready`
    /// and `pod_sandbox` reach `RtPodRuntime`'s scoped overrides. A dropped
    /// forward falls back to the trait defaults, which use the fail-closed
    /// unscoped list: the runtime would read down and every pod's sandbox
    /// lookup would fail.
    #[tokio::test]
    async fn f340_rt_overrides_are_forwarded_by_the_node_runtime() {
        let dir = tempfile::tempdir().expect("dir");
        let rt = RtPodRuntime::new(RtRuntimeConfig {
            socket: scripted_rt(dir.path()),
            state_dir: dir.path().to_path_buf(),
            ..RtRuntimeConfig::default()
        });
        let node = NodePodRuntime::Rt(Arc::new(rt));
        assert!(
            node.runtime_ready().await,
            "one unknown sandbox: the runtime reads down (RuntimeReady not forwarded)"
        );
        let b = node
            .pod_sandbox("rb-b", "")
            .await
            .expect("rb-b's sandbox lookup (pod_sandbox not forwarded)");
        assert_eq!(b.map(|s| s.pod_uid).as_deref(), Some("rb-b"));
        let a = node
            .pod_sandbox("rb-a", "")
            .await
            .expect_err("rb-a's own unknown sandbox is never absent or used");
        assert!(
            a.detail().contains("could not be verified; retry"),
            "{}",
            a.detail()
        );
    }
}

#[cfg(test)]
mod csi_delegation_tests {
    use std::sync::Mutex;

    use rk_kubelet::volumes::CsiVolumeHost;

    use super::*;

    /// Records what reaches the CSI host.
    #[derive(Default)]
    struct Recording(Mutex<Vec<String>>);

    impl CsiVolumeHost for Recording {
        fn publish(
            &self,
            _pod_uid: &str,
            _volumes: &[(&str, &CsiVolume)],
        ) -> Result<BTreeMap<String, PathBuf>> {
            Ok(BTreeMap::new())
        }
        fn unpublish(&self, _pod_uid: &str) -> Result<()> {
            Ok(())
        }
        fn volumes_in_use_synced(&self) -> core::result::Result<(), String> {
            Err("reconstruction incomplete".into())
        }
        fn retain_unrecorded(&self, stored: &[String], out: &mut Vec<String>) {
            out.extend_from_slice(stored);
        }
        fn mark_volumes_reported_in_use(&self, names: &[String]) {
            self.0.lock().unwrap().extend(names.iter().cloned());
        }
        fn has_publication(&self, pod_uid: &str, volume_name: &str, _v: &CsiVolume) -> bool {
            (pod_uid, volume_name) == ("p", "data")
        }
    }

    /// rc17 audit2 r10 (A): the node's enum-dispatched volume manager
    /// forwards the reportedInUse protocol (and the CSI publication checks)
    /// to the host, never the trait's permissive defaults.
    #[test]
    fn node_volume_manager_forwards_the_csi_status_protocol() {
        let tmp = tempfile::tempdir().unwrap();
        let host = Arc::new(Recording::default());
        let shared: Arc<dyn CsiVolumeHost> = host.clone();
        let vm = NodeVolumeManager::Host(Arc::new(
            HostVolumeManager::new(tmp.path(), false).with_csi(shared),
        ));
        assert_eq!(
            vm.volumes_in_use_synced(),
            Err("reconstruction incomplete".to_owned())
        );
        let mut retained = Vec::new();
        vm.retain_unrecorded(&["held".to_owned()], &mut retained);
        assert_eq!(retained, ["held"]);
        vm.mark_volumes_reported_in_use(&["kubernetes.io/csi/d^h".to_owned()]);
        assert_eq!(*host.0.lock().unwrap(), ["kubernetes.io/csi/d^h"]);
        assert!(vm.csi_published("p", "data", &CsiVolume::default()));
        assert!(vm.refresh_csi("p", &[]).is_ok());
    }
}
