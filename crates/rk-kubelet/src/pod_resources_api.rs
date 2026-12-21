//! Kubelet `PodResourcesLister` UDS gRPC server (`k8s.io/kubelet/pkg/apis/podresources/v1`
//! and `v1alpha1`), served at `<kubelet_root>/pod-resources/kubelet.sock`.
//!
//! Exposes active pod container device/DRA allocations (`List`, `Get`) and
//! node allocatable resources (`GetAllocatableResources`) while recording the
//! upstream `kubelet_pod_resources_endpoint_requests_*` Prometheus counters.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use rk_api_core::core_v1 as v1;
use rk_csi_node::proto::Message;
use rk_csi_node::proto_message;
use rk_csi_node::server::{GrpcHandler, serve_uds};
use rk_csi_node::{Code, Status};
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

impl<E: KubeletEnv> PodResourcesHandler<E> {
    fn build_pod_resources(&self, pod: &v1::Pod) -> PodResources {
        let mut containers = Vec::new();
        for c in pod
            .spec
            .init_containers
            .iter()
            .chain(pod.spec.containers.iter().flatten())
        {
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

            let dynamic_resources = self
                .shared
                .dra
                .as_ref()
                .map(|dra| {
                    dra.container_dynamic_resources(pod, c)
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
                        .collect()
                })
                .unwrap_or_default();

            containers.push(ContainerResources {
                name: c.name.clone(),
                devices,
                cpu_ids: Vec::new(),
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

    fn handle_list(&self) -> Result<Vec<u8>, Status> {
        let km = rk_metrics::global().kubelet();
        km.pod_resources_endpoint_requests_total.inc();
        km.pod_resources_endpoint_requests_list.inc();

        let pods = crate::manager::active_pods(&self.shared);
        let pod_resources = pods
            .iter()
            .map(|sp| self.build_pod_resources(&sp.pod.0))
            .collect();
        Ok(ListPodResourcesResponse { pod_resources }.encode_to_vec())
    }

    fn handle_get_allocatable(&self) -> Result<Vec<u8>, Status> {
        let km = rk_metrics::global().kubelet();
        km.pod_resources_endpoint_requests_total.inc();
        km.pod_resources_endpoint_requests_get_allocatable.inc();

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
            cpu_ids: Vec::new(),
            memory,
        }
        .encode_to_vec())
    }

    fn handle_get(&self, body: &[u8]) -> Result<Vec<u8>, Status> {
        let km = rk_metrics::global().kubelet();
        km.pod_resources_endpoint_requests_total.inc();
        km.pod_resources_endpoint_requests_get.inc();

        let req = match GetPodResourcesRequest::decode(body) {
            Ok(req) => req,
            Err(e) => {
                km.pod_resources_endpoint_errors_get.inc();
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
            km.pod_resources_endpoint_errors_get.inc();
            return Err(Status::new(
                Code::NotFound,
                format!("pod {}/{} not found", req.pod_namespace, req.pod_name),
            ));
        };
        Ok(GetPodResourcesResponse {
            pod_resources: Some(self.build_pod_resources(&sp.pod.0)),
        }
        .encode_to_vec())
    }
}

impl<E: KubeletEnv> GrpcHandler for PodResourcesHandler<E> {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match method {
            POD_RESOURCES_V1_LIST | POD_RESOURCES_V1ALPHA1_LIST => self.handle_list(),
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
    if let Some(dra) = &sh.dra {
        tasks.push(dra.spawn_for_kubelet(sh));
    }
    if let Some(h) = spawn_for_kubelet(sh) {
        tasks.push(h);
    }
}

fn ensure_socket_parent(sock_path: &std::path::Path) {
    if let Some(parent) = sock_path.parent() {
        if std::fs::create_dir_all(parent).is_ok() {
            drop(std::fs::set_permissions(
                parent,
                std::fs::Permissions::from_mode(0o750),
            ));
        }
    }
}

/// Starts the kubelet `PodResourcesLister` UDS gRPC server when
/// `sh.config.pod_resources_socket` is configured, shutting it down cleanly
/// when `sh.shutdown` triggers.
pub(crate) fn spawn_for_kubelet<E: KubeletEnv>(sh: &Arc<Shared<E>>) -> Option<JoinHandle<()>> {
    let sock_path: PathBuf = sh.config.pod_resources_socket.clone()?;
    ensure_socket_parent(&sock_path);
    let shared = Arc::clone(sh);
    let mut shutdown = sh.shutdown.clone();
    Some(tokio::spawn(async move {
        let handler = Arc::new(PodResourcesHandler { shared });
        let Ok(srv) = serve_uds(&sock_path, handler) else {
            return;
        };
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        srv.shutdown(std::time::Duration::from_secs(2)).await;
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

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
