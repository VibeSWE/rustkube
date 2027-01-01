//! Kubelet `PodResourcesLister` UDS gRPC server (`k8s.io/kubelet/pkg/apis/podresources/v1`
//! and `v1alpha1`), served at `<kubelet_root>/pod-resources/kubelet.sock`.
//!
//! Exposes active pod container device/DRA allocations (`List`, `Get`) and
//! node allocatable resources (`GetAllocatableResources`) while recording the
//! upstream `kubelet_pod_resources_endpoint_requests_*` Prometheus counters.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rk_api_core::core_v1 as v1;
use rk_csi_node::proto::Message;
use rk_csi_node::proto_message;
use rk_csi_node::server::{GrpcHandler, serve_uds};
use rk_csi_node::{Code, Status};
use rk_metrics::PodResourcesApiVersion;
use tokio::task::JoinHandle;

use crate::context::{KubeletEnv, Shared};

/// `/v1.PodResourcesLister/List`.
pub const POD_RESOURCES_V1_LIST: &str = "/v1.PodResourcesLister/List";
/// `/v1.PodResourcesLister/GetAllocatableResources`.
pub const POD_RESOURCES_V1_GET_ALLOCATABLE: &str = "/v1.PodResourcesLister/GetAllocatableResources";
/// `/v1.PodResourcesLister/Get`.
pub const POD_RESOURCES_V1_GET: &str = "/v1.PodResourcesLister/Get";
/// `/v1alpha1.PodResourcesLister/List` (wire-compatible subset of `v1`).
pub const POD_RESOURCES_V1ALPHA1_LIST: &str = "/v1alpha1.PodResourcesLister/List";

proto_message! {
    /// `ListPodResourcesRequest` (empty).
    ListPodResourcesRequest {}
}

proto_message! {
    /// `AllocatableResourcesRequest` (empty).
    AllocatableResourcesRequest {}
}

proto_message! {
    /// `GetPodResourcesRequest`.
    GetPodResourcesRequest {
        /// Pod name.
        1 => pod_name: String = string,
        /// Pod namespace.
        2 => pod_namespace: String = string,
    }
}

proto_message! {
    /// `NUMANode`.
    NumaNode {
        /// NUMA node ID.
        1 => id: i64 = int64,
    }
}

proto_message! {
    /// `TopologyInfo`.
    TopologyInfo {
        /// NUMA nodes.
        1 => nodes: Vec<NumaNode> = messages,
    }
}

proto_message! {
    /// `ContainerDevices`.
    ContainerDevices {
        /// Resource name (e.g. `example.com/gpu`).
        1 => resource_name: String = string,
        /// Device IDs.
        2 => device_ids: Vec<String> = strings,
        /// Optional NUMA topology.
        3 => topology: Option<TopologyInfo> = message,
    }
}

proto_message! {
    /// `ContainerMemory`.
    ContainerMemory {
        /// Memory type (`"memory"` or `"hugepages-2Mi"`, etc.).
        1 => memory_type: String = string,
        /// Size in bytes.
        2 => size: u64 = uint64,
        /// Optional NUMA topology.
        3 => topology: Option<TopologyInfo> = message,
    }
}

proto_message! {
    /// `CDIDevice`.
    CdiDevice {
        /// Fully qualified CDI device name (`vendor/class=device`).
        1 => name: String = string,
    }
}

proto_message! {
    /// `ClaimResource` (DRA).
    ClaimResource {
        /// CDI devices resolved for this claim resource.
        1 => cdi_devices: Vec<CdiDevice> = messages,
        /// DRA driver name.
        2 => driver_name: String = string,
        /// Resource pool name.
        3 => pool_name: String = string,
        /// Device name.
        4 => device_name: String = string,
        /// Optional share ID (DRA v1).
        5 => share_id: String = string,
    }
}

proto_message! {
    /// `DynamicResource` (DRA).
    DynamicResource {
        /// ResourceClaim name.
        2 => claim_name: String = string,
        /// ResourceClaim namespace.
        3 => claim_namespace: String = string,
        /// Claim device entries.
        4 => claim_resources: Vec<ClaimResource> = messages,
    }
}

proto_message! {
    /// `ContainerResources`.
    ContainerResources {
        /// Container name.
        1 => name: String = string,
        /// Device-plugin devices.
        2 => devices: Vec<ContainerDevices> = messages,
        /// Exclusive CPU IDs.
        3 => cpu_ids: Vec<i64> = int64s,
        /// Memory / hugepages blocks.
        4 => memory: Vec<ContainerMemory> = messages,
        /// DRA dynamic resources.
        5 => dynamic_resources: Vec<DynamicResource> = messages,
    }
}

proto_message! {
    /// `PodResources`.
    PodResources {
        /// Pod name.
        1 => name: String = string,
        /// Pod namespace.
        2 => namespace: String = string,
        /// Per-container resources.
        3 => containers: Vec<ContainerResources> = messages,
        /// Pod-level exclusive CPU IDs.
        4 => cpu_ids: Vec<i64> = int64s,
        /// Pod-level memory blocks.
        5 => memory: Vec<ContainerMemory> = messages,
    }
}

proto_message! {
    /// `ListPodResourcesResponse`.
    ListPodResourcesResponse {
        /// Resources for all active pods.
        1 => pod_resources: Vec<PodResources> = messages,
    }
}

proto_message! {
    /// `AllocatableResourcesResponse`.
    AllocatableResourcesResponse {
        /// Allocatable device-plugin devices.
        1 => devices: Vec<ContainerDevices> = messages,
        /// Allocatable CPU IDs.
        2 => cpu_ids: Vec<i64> = int64s,
        /// Allocatable memory blocks.
        3 => memory: Vec<ContainerMemory> = messages,
    }
}

proto_message! {
    /// `GetPodResourcesResponse`.
    GetPodResourcesResponse {
        /// Resources for the requested pod.
        1 => pod_resources: Option<PodResources> = message,
    }
}

struct PodResourcesHandler<E: KubeletEnv> {
    shared: Arc<Shared<E>>,
}

/// The containers a `PodResourcesLister` version reports (M4): `v1` lists
/// restartable (sidecar) init containers and regular containers, never
/// ordinary init containers (upstream `server_v1.go` `List` / `Get`);
/// `v1alpha1` lists regular containers only (`server_v1alpha1.go`).
pub(crate) fn listed_containers(
    pod: &v1::Pod,
    version: PodResourcesApiVersion,
) -> impl Iterator<Item = &v1::Container> {
    let sidecars = pod
        .spec
        .init_containers
        .iter()
        .filter(move |c| version == PodResourcesApiVersion::V1 && crate::status::is_sidecar(c));
    sidecars.chain(pod.spec.containers.iter().flatten())
}

impl<E: KubeletEnv> PodResourcesHandler<E> {
    fn build_pod_resources(&self, pod: &v1::Pod, version: PodResourcesApiVersion) -> PodResources {
        let mut containers = Vec::new();
        for c in listed_containers(pod, version) {
            let devices = self
                .shared
                .devices
                .as_ref()
                .map(|dm| {
                    dm.pod_devices(&pod.metadata.uid, &c.name)
                        .into_iter()
                        .map(|(resource_name, device_ids)| ContainerDevices {
                            resource_name,
                            device_ids,
                            topology: None,
                        })
                        .collect()
                })
                .unwrap_or_default();

            let dynamic_resources = match (&self.shared.dra, version) {
                (Some(dra), PodResourcesApiVersion::V1) => dra
                    .container_dynamic_resources(pod, c)
                    .into_iter()
                    .map(|dr| DynamicResource {
                        claim_name: dr.claim_name,
                        claim_namespace: dr.claim_namespace,
                        claim_resources: dr
                            .claim_resources
                            .into_iter()
                            .map(|cr| ClaimResource {
                                cdi_devices: cr
                                    .cdi_devices
                                    .into_iter()
                                    .map(|name| CdiDevice { name })
                                    .collect(),
                                driver_name: cr.driver_name,
                                pool_name: cr.pool_name,
                                device_name: cr.device_name,
                                share_id: cr.share_id,
                            })
                            .collect(),
                    })
                    .collect(),
                _ => Vec::new(),
            };

            containers.push(ContainerResources {
                name: c.name.clone(),
                devices,
                cpu_ids: self
                    .shared
                    .cpus
                    .as_ref()
                    .and_then(|m| m.exclusive(&pod.metadata.uid, &c.name))
                    .map(|s| s.iter().map(i64::from).collect())
                    .unwrap_or_default(),
                memory: Vec::new(),
                dynamic_resources,
            });
        }
        PodResources {
            name: pod.metadata.name.clone(),
            namespace: pod.metadata.namespace.clone(),
            containers,
            cpu_ids: Vec::new(),
            memory: Vec::new(),
        }
    }

    /// `List` for `version`. Upstream counts a `v1` `List` in both
    /// `requests_total{v1}` and `requests_list{v1}`, a `v1alpha1` `List` only
    /// in `requests_total{v1alpha1}` (M5).
    fn handle_list(&self, version: PodResourcesApiVersion) -> Result<Vec<u8>, Status> {
        let km = rk_metrics::global().kubelet();
        km.pod_resources_endpoint_requests_total.inc(version);
        if version == PodResourcesApiVersion::V1 {
            km.pod_resources_endpoint_requests_list.inc(version);
        }

        let pods = crate::manager::active_pods(&self.shared);
        let pod_resources = pods
            .iter()
            .map(|sp| self.build_pod_resources(&sp.pod.0, version))
            .collect();
        Ok(ListPodResourcesResponse { pod_resources }.encode_to_vec())
    }

    fn handle_get_allocatable(&self) -> Result<Vec<u8>, Status> {
        let km = rk_metrics::global().kubelet();
        km.pod_resources_endpoint_requests_total
            .inc(PodResourcesApiVersion::V1);
        km.pod_resources_endpoint_requests_get_allocatable
            .inc(PodResourcesApiVersion::V1);

        let devices = self
            .shared
            .devices
            .as_ref()
            .map(|dm| {
                dm.allocatable_devices()
                    .into_iter()
                    .map(|(resource_name, device_ids)| ContainerDevices {
                        resource_name,
                        device_ids,
                        topology: None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let alloc_mem = self
            .shared
            .config
            .resources
            .memory_bytes
            .saturating_sub(self.shared.config.resources.reserved_memory_bytes);
        let memory = u64::try_from(alloc_mem)
            .ok()
            .filter(|&bytes| bytes > 0)
            .map(|size| {
                vec![ContainerMemory {
                    memory_type: "memory".to_owned(),
                    size,
                    topology: None,
                }]
            })
            .unwrap_or_default();

        Ok(AllocatableResourcesResponse {
            devices,
            cpu_ids: self
                .shared
                .cpus
                .as_ref()
                .map(|m| m.allocatable().iter().map(i64::from).collect())
                .unwrap_or_default(),
            memory,
        }
        .encode_to_vec())
    }

    fn handle_get(&self, body: &[u8]) -> Result<Vec<u8>, Status> {
        let km = rk_metrics::global().kubelet();
        let v1 = PodResourcesApiVersion::V1;
        km.pod_resources_endpoint_requests_total.inc(v1);
        km.pod_resources_endpoint_requests_get.inc(v1);

        let req = match GetPodResourcesRequest::decode(body) {
            Ok(req) => req,
            Err(e) => {
                km.pod_resources_endpoint_errors_get.inc(v1);
                return Err(Status::new(
                    Code::InvalidArgument,
                    format!("decode GetPodResourcesRequest: {e}"),
                ));
            }
        };
        let pods = crate::manager::active_pods(&self.shared);
        let found = pods.iter().find(|sp| {
            sp.pod.0.metadata.name == req.pod_name
                && sp.pod.0.metadata.namespace == req.pod_namespace
        });
        let Some(sp) = found else {
            km.pod_resources_endpoint_errors_get.inc(v1);
            return Err(Status::new(
                Code::NotFound,
                format!("pod {}/{} not found", req.pod_namespace, req.pod_name),
            ));
        };
        Ok(GetPodResourcesResponse {
            pod_resources: Some(self.build_pod_resources(&sp.pod.0, v1)),
        }
        .encode_to_vec())
    }
}

impl<E: KubeletEnv> GrpcHandler for PodResourcesHandler<E> {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match method {
            POD_RESOURCES_V1_LIST => self.handle_list(PodResourcesApiVersion::V1),
            POD_RESOURCES_V1ALPHA1_LIST => self.handle_list(PodResourcesApiVersion::V1Alpha1),
            POD_RESOURCES_V1_GET_ALLOCATABLE => self.handle_get_allocatable(),
            POD_RESOURCES_V1_GET => self.handle_get(request.as_ref()),
            other => Err(Status::new(
                Code::Unimplemented,
                format!("unknown podresources method {other}"),
            )),
        }
    }
}

/// Starts optional kubelet node daemons (DRA `ResourceSlice` cleaner and
/// `PodResourcesLister` UDS gRPC server) and pushes their handles onto `tasks`.
pub(crate) fn spawn_node_daemons<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    tasks: &mut Vec<JoinHandle<()>>,
) {
    let workers = Arc::clone(sh);
    let wake = move |uids: &[String]| {
        for waker in uids.iter().filter_map(|u| workers.registry.waker(u)) {
            waker.notify_one();
        }
    };
    if let Some(dra) = &sh.dra {
        tasks.push(dra.spawn_for_kubelet(sh));
        tasks.push(dra.spawn_health_monitor(Arc::new(wake.clone()), sh.shutdown.clone()));
    }
    if let Some(switched) = sh.device_switch.as_ref().map(|s| s.switched()) {
        let sh = Arc::clone(sh);
        tasks.push(tokio::spawn(async move {
            if let Some(devices) = &sh.devices {
                devices
                    .follow_health(switched, wake, sh.shutdown.clone())
                    .await;
            }
        }));
    }
    if let Some(h) = spawn_for_kubelet(sh) {
        tasks.push(h);
    }
}

/// First delay before re-binding a PodResources socket that failed to bind.
const BIND_RETRY_INITIAL: Duration = Duration::from_millis(100);
/// Cap of the bind retry delay.
const BIND_RETRY_CAP: Duration = Duration::from_secs(30);

#[allow(clippy::print_stderr)]
fn warn(msg: core::fmt::Arguments<'_>) {
    eprintln!("kubelet podresources: {msg}");
}

/// Creates the socket's parent directory (mode `0750`).
///
/// # Errors
/// The directory cannot be created or its mode set.
fn ensure_socket_parent(sock_path: &Path) -> std::io::Result<()> {
    let Some(parent) = sock_path.parent() else {
        return Ok(());
    };
    std::fs::create_dir_all(parent)?;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))
}

/// Whether a failed bind may succeed later (M7): a missing or unwritable
/// directory, a live or leftover listener, or a file in the way can all be
/// fixed while the kubelet runs; an unusable path (`InvalidInput`, e.g. too
/// long for `sun_path`) cannot.
fn bind_retryable(e: &std::io::Error) -> bool {
    e.kind() != std::io::ErrorKind::InvalidInput
}

/// Delay before bind attempt `attempt + 1`: doubling from
/// [`BIND_RETRY_INITIAL`], capped at [`BIND_RETRY_CAP`].
fn bind_retry_delay(attempt: u32) -> Duration {
    let factor = 1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX);
    BIND_RETRY_INITIAL
        .checked_mul(factor)
        .map_or(BIND_RETRY_CAP, |d| d.min(BIND_RETRY_CAP))
}

/// Binds `sock_path`, reporting every directory or bind failure and retrying
/// recoverable ones with bounded backoff until `shutdown` (M7). `None` on
/// shutdown or a permanent failure.
async fn bind_with_retry<H: GrpcHandler>(
    sock_path: &Path,
    handler: &Arc<H>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<rk_csi_node::server::GrpcServerHandle> {
    let mut attempt = 0u32;
    loop {
        if *shutdown.borrow() {
            return None;
        }
        let res = ensure_socket_parent(sock_path)
            .map_err(|e| (format!("create socket directory: {e}"), true))
            .and_then(|()| {
                serve_uds(sock_path, Arc::clone(handler))
                    .map_err(|e| (format!("bind: {e}"), bind_retryable(&e)))
            });
        let (why, retryable) = match res {
            Ok(srv) => {
                if attempt > 0 {
                    warn(format_args!(
                        "serving {} after {attempt} failed attempts",
                        sock_path.display()
                    ));
                }
                return Some(srv);
            }
            Err(e) => e,
        };
        if !retryable {
            warn(format_args!(
                "endpoint {} unavailable (not retried): {why}",
                sock_path.display()
            ));
            return None;
        }
        let delay = bind_retry_delay(attempt);
        attempt = attempt.saturating_add(1);
        warn(format_args!(
            "endpoint {} unavailable, retrying in {delay:?}: {why}",
            sock_path.display()
        ));
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() {
                    return None;
                }
            }
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// Starts the kubelet `PodResourcesLister` UDS gRPC server when
/// `sh.config.pod_resources_socket` is configured, shutting it down cleanly
/// when `sh.shutdown` triggers. Setup and bind failures are reported and
/// retried ([`bind_with_retry`]).
pub(crate) fn spawn_for_kubelet<E: KubeletEnv>(sh: &Arc<Shared<E>>) -> Option<JoinHandle<()>> {
    let sock_path: PathBuf = sh.config.pod_resources_socket.clone()?;
    let shared = Arc::clone(sh);
    let mut shutdown = sh.shutdown.clone();
    Some(tokio::spawn(async move {
        let handler = Arc::new(PodResourcesHandler { shared });
        let Some(srv) = bind_with_retry(&sock_path, &handler, &mut shutdown).await else {
            return;
        };
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        srv.shutdown(Duration::from_secs(2)).await;
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_retry_is_bounded_and_skips_permanent_errors() {
        assert_eq!(bind_retry_delay(0), BIND_RETRY_INITIAL);
        assert_eq!(bind_retry_delay(1), BIND_RETRY_INITIAL * 2);
        assert_eq!(bind_retry_delay(30), BIND_RETRY_CAP);
        assert_eq!(bind_retry_delay(u32::MAX), BIND_RETRY_CAP);
        use std::io::{Error, ErrorKind};
        assert!(bind_retryable(&Error::from(ErrorKind::AddrInUse)));
        assert!(bind_retryable(&Error::from(ErrorKind::AlreadyExists)));
        assert!(bind_retryable(&Error::from(ErrorKind::NotFound)));
        assert!(!bind_retryable(&Error::from(ErrorKind::InvalidInput)));
    }

    /// M4: `v1` drops ordinary init containers (keeps sidecars); `v1alpha1`
    /// lists regular containers only.
    #[test]
    fn listed_containers_follow_the_api_version() {
        let named = |n: &str, restart: Option<&str>| v1::Container {
            name: n.to_owned(),
            restart_policy: restart.map(str::to_owned),
            ..v1::Container::default()
        };
        let mut pod = v1::Pod::default();
        pod.spec.init_containers = vec![named("init", None), named("sidecar", Some("Always"))];
        pod.spec.containers = Some(vec![named("app", None)]);
        let names =
            |v| -> Vec<String> { listed_containers(&pod, v).map(|c| c.name.clone()).collect() };
        assert_eq!(names(PodResourcesApiVersion::V1), ["sidecar", "app"]);
        assert_eq!(names(PodResourcesApiVersion::V1Alpha1), ["app"]);
    }

    #[test]
    fn list_and_get_messages_roundtrip() {
        let resp = ListPodResourcesResponse {
            pod_resources: vec![PodResources {
                name: "p1".to_owned(),
                namespace: "default".to_owned(),
                containers: vec![ContainerResources {
                    name: "app".to_owned(),
                    devices: vec![ContainerDevices {
                        resource_name: "example.com/gpu".to_owned(),
                        device_ids: vec!["gpu-0".to_owned()],
                        topology: Some(TopologyInfo {
                            nodes: vec![NumaNode { id: 0 }],
                        }),
                    }],
                    cpu_ids: vec![0, 1],
                    memory: vec![ContainerMemory {
                        memory_type: "memory".to_owned(),
                        size: 1024 * 1024,
                        topology: None,
                    }],
                    dynamic_resources: vec![DynamicResource {
                        claim_name: "claim-a".to_owned(),
                        claim_namespace: "default".to_owned(),
                        claim_resources: vec![ClaimResource {
                            cdi_devices: vec![CdiDevice {
                                name: "test.io/gpu=0".to_owned(),
                            }],
                            driver_name: "test.io".to_owned(),
                            pool_name: "node-1".to_owned(),
                            device_name: "gpu0".to_owned(),
                            share_id: "s1".to_owned(),
                        }],
                    }],
                }],
                cpu_ids: vec![0, 1],
                memory: Vec::new(),
            }],
        };
        let bytes = resp.encode_to_vec();
        let decoded = ListPodResourcesResponse::decode(&bytes).expect("decode");
        assert_eq!(decoded, resp);

        let req = GetPodResourcesRequest {
            pod_name: "p1".to_owned(),
            pod_namespace: "default".to_owned(),
        };
        let req_dec = GetPodResourcesRequest::decode(&req.encode_to_vec()).expect("decode req");
        assert_eq!(req_dec, req);
    }
}
