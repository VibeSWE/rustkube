//! Kubelet `PodResources` gRPC API (`k8s.io/kubelet/pkg/apis/podresources/v1`):
//! serves `List`, `GetAllocatableResources`, and `Get` over a Unix domain
//! socket (`pod-resources/kubelet.sock`) using `rk-csi-node`'s hand-rolled
//! proto3 codec and HTTP/2 UDS server (zero `tonic`/`prost` dependencies).

use std::future::Future;
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rk_csi_node::proto::Message as _;
use rk_csi_node::proto_message;
use rk_csi_node::server::{GrpcHandler, GrpcServerHandle, decode_request, serve_uds};
use rk_csi_node::{Code, Status};

use crate::api::TopologyInfo;
use crate::registry::DeviceRegistry;

/// Default directory for the kubelet PodResources Unix socket.
pub const DEFAULT_POD_RESOURCES_DIR: &str = "/var/lib/kubelet/pod-resources";
/// Socket file name inside the PodResources directory.
pub const POD_RESOURCES_SOCKET: &str = "kubelet.sock";

/// `/v1.PodResourcesLister/List`.
pub const LIST: &str = "/v1.PodResourcesLister/List";
/// `/v1.PodResourcesLister/GetAllocatableResources`.
pub const GET_ALLOCATABLE_RESOURCES: &str = "/v1.PodResourcesLister/GetAllocatableResources";
/// `/v1.PodResourcesLister/Get`.
pub const GET: &str = "/v1.PodResourcesLister/Get";

proto_message! {
    /// `ListPodResourcesRequest`.
    ListPodResourcesRequest {}
}

proto_message! {
    /// `AllocatableResourcesRequest`.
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
    /// `ContainerDevices`: device IDs allocated to one container (or allocatable on the node).
    ContainerDevices {
        /// Extended resource name (e.g. `nvidia.com/gpu`).
        1 => resource_name: String = string,
        /// Device IDs.
        2 => device_ids: Vec<String> = strings,
        /// Optional NUMA topology info.
        3 => topology: Option<TopologyInfo> = message,
    }
}

proto_message! {
    /// `ContainerMemory`: memory block info for a container or node.
    ContainerMemory {
        /// Memory type (`memory` or `hugepages-*`).
        1 => memory_type: String = string,
        /// Size in bytes.
        2 => size: u64 = uint64,
        /// Optional NUMA topology info.
        3 => topology: Option<TopologyInfo> = message,
    }
}

proto_message! {
    /// `ContainerResources`: resources allocated to one container.
    ContainerResources {
        /// Container name.
        1 => name: String = string,
        /// Allocated devices.
        2 => devices: Vec<ContainerDevices> = messages,
        /// Allocated CPU IDs.
        3 => cpu_ids: Vec<i64> = int64s,
        /// Allocated memory blocks.
        4 => memory: Vec<ContainerMemory> = messages,
    }
}

proto_message! {
    /// `PodResources`: resources allocated to one pod on this node.
    PodResources {
        /// Pod name.
        1 => name: String = string,
        /// Pod namespace.
        2 => namespace: String = string,
        /// Container resource entries.
        3 => containers: Vec<ContainerResources> = messages,
    }
}

proto_message! {
    /// `ListPodResourcesResponse`.
    ListPodResourcesResponse {
        /// Active pods and their allocated resources.
        1 => pod_resources: Vec<PodResources> = messages,
    }
}

proto_message! {
    /// `AllocatableResourcesResponse`.
    AllocatableResourcesResponse {
        /// Allocatable devices across all registered device plugins.
        1 => devices: Vec<ContainerDevices> = messages,
        /// Allocatable CPU IDs on the node.
        2 => cpu_ids: Vec<i64> = int64s,
        /// Allocatable memory blocks on the node.
        3 => memory: Vec<ContainerMemory> = messages,
    }
}

proto_message! {
    /// `GetPodResourcesResponse`.
    GetPodResourcesResponse {
        /// Matching pod's resources.
        1 => pod_resources: Option<PodResources> = message,
    }
}

/// Callback supplying active pods' allocated container resources on this node.
pub type PodResourcesSnapshotFn = Arc<dyn Fn() -> Vec<PodResources> + Send + Sync>;

/// Running `v1.PodResourcesLister` gRPC server bound to a Unix domain socket.
#[derive(Debug)]
pub struct PodResourcesServer {
    socket_path: PathBuf,
    handle: GrpcServerHandle,
}

impl PodResourcesServer {
    /// Starts the `v1.PodResourcesLister` server at `<dir>/kubelet.sock`.
    ///
    /// # Errors
    /// Directory creation or UDS bind failures.
    pub fn start(
        dir: &Path,
        registry: Arc<DeviceRegistry>,
        pods_snapshot: PodResourcesSnapshotFn,
        allocatable_cpus: Vec<i64>,
        allocatable_memory_bytes: u64,
    ) -> io::Result<Self> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o750);
        builder.create(dir)?;
        let socket_path = dir.join(POD_RESOURCES_SOCKET);
        let handler = Arc::new(PodResourcesHandler {
            registry,
            pods_snapshot,
            allocatable_cpus,
            allocatable_memory_bytes,
        });
        let handle = serve_uds(&socket_path, handler)?;
        Ok(Self {
            socket_path,
            handle,
        })
    }

    /// Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Stops accepting connections and removes the socket file.
    pub async fn shutdown(self) {
        self.handle.shutdown(Duration::from_secs(5)).await;
        let path = self.socket_path;
        drop(
            tokio::task::spawn_blocking(move || {
                drop(std::fs::remove_file(&path));
            })
            .await,
        );
    }
}

struct PodResourcesHandler {
    registry: Arc<DeviceRegistry>,
    pods_snapshot: PodResourcesSnapshotFn,
    allocatable_cpus: Vec<i64>,
    allocatable_memory_bytes: u64,
}

impl PodResourcesHandler {
    fn allocatable_devices(&self) -> Vec<ContainerDevices> {
        let mut out = Vec::new();
        for view in self.registry.resources() {
            if !view.usable() {
                continue;
            }
            let device_ids: Vec<String> = view.healthy_ids().map(str::to_owned).collect();
            if !device_ids.is_empty() {
                out.push(ContainerDevices {
                    resource_name: view.name,
                    device_ids,
                    topology: None,
                });
            }
        }
        out
    }
}

impl GrpcHandler for PodResourcesHandler {
    fn call(&self, path: &str, req: Bytes) -> impl Future<Output = Result<Vec<u8>, Status>> + Send {
        let result = match path {
            LIST => decode_request::<ListPodResourcesRequest>(&req).map(|_| {
                let resp = ListPodResourcesResponse {
                    pod_resources: (self.pods_snapshot)(),
                };
                resp.encode_to_vec()
            }),
            GET_ALLOCATABLE_RESOURCES => {
                decode_request::<AllocatableResourcesRequest>(&req).map(|_| {
                    let memory = if self.allocatable_memory_bytes > 0 {
                        vec![ContainerMemory {
                            memory_type: "memory".to_owned(),
                            size: self.allocatable_memory_bytes,
                            topology: None,
                        }]
                    } else {
                        Vec::new()
                    };
                    let resp = AllocatableResourcesResponse {
                        devices: self.allocatable_devices(),
                        cpu_ids: self.allocatable_cpus.clone(),
                        memory,
                    };
                    resp.encode_to_vec()
                })
            }
            GET => decode_request::<GetPodResourcesRequest>(&req).and_then(|r| {
                let found = (self.pods_snapshot)()
                    .into_iter()
                    .find(|p| p.name == r.pod_name && p.namespace == r.pod_namespace);
                match found {
                    Some(pod) => {
                        let resp = GetPodResourcesResponse {
                            pod_resources: Some(pod),
                        };
                        Ok(resp.encode_to_vec())
                    }
                    None => Err(Status::new(
                        Code::NotFound,
                        format!("pod {}/{} not found", r.pod_namespace, r.pod_name),
                    )),
                }
            }),
            _ => Err(Status::new(
                Code::Unimplemented,
                format!("unknown PodResourcesLister method {path}"),
            )),
        };
        async move { result }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Device, DevicePluginOptions, HEALTHY, ListAndWatchResponse};
    use rk_csi_node::grpc::UdsChannel;

    #[tokio::test]
    async fn pod_resources_lister_serves_list_allocatable_and_get_over_uds() {
        let dir = tempfile::tempdir().unwrap();
        let reg = Arc::new(DeviceRegistry::new(16));
        let dummy_sock = dir.path().join("plugin.sock");
        let dummy_ch = Arc::new(UdsChannel::new(&dummy_sock));
        assert!(
            reg.activate(
                "nvidia.com/gpu",
                1,
                &dummy_sock,
                DevicePluginOptions::default(),
                &dummy_ch,
            )
            .is_some()
        );
        reg.update(
            "nvidia.com/gpu",
            1,
            &ListAndWatchResponse {
                devices: vec![
                    Device {
                        id: "gpu-0".to_owned(),
                        health: HEALTHY.to_owned(),
                        topology: None,
                    },
                    Device {
                        id: "gpu-1".to_owned(),
                        health: HEALTHY.to_owned(),
                        topology: None,
                    },
                ],
            },
        );

        let snapshot: PodResourcesSnapshotFn = Arc::new(|| {
            vec![PodResources {
                name: "trainer-0".to_owned(),
                namespace: "ml".to_owned(),
                containers: vec![ContainerResources {
                    name: "train".to_owned(),
                    devices: vec![ContainerDevices {
                        resource_name: "nvidia.com/gpu".to_owned(),
                        device_ids: vec!["gpu-0".to_owned()],
                        topology: None,
                    }],
                    cpu_ids: vec![0, 1],
                    memory: Vec::new(),
                }],
            }]
        });

        let srv = PodResourcesServer::start(
            dir.path(),
            Arc::clone(&reg),
            snapshot,
            vec![0, 1, 2, 3],
            8 * 1024 * 1024 * 1024,
        )
        .unwrap();

        let ch = UdsChannel::new(srv.socket_path());
        let timeout = Duration::from_secs(5);

        let list: ListPodResourcesResponse = ch
            .unary(LIST, &ListPodResourcesRequest {}, timeout)
            .await
            .unwrap();
        assert_eq!(list.pod_resources.len(), 1);
        assert_eq!(list.pod_resources[0].name, "trainer-0");
        assert_eq!(
            list.pod_resources[0].containers[0].devices[0].device_ids,
            vec!["gpu-0"]
        );

        let alloc: AllocatableResourcesResponse = ch
            .unary(
                GET_ALLOCATABLE_RESOURCES,
                &AllocatableResourcesRequest {},
                timeout,
            )
            .await
            .unwrap();
        assert_eq!(alloc.cpu_ids, vec![0, 1, 2, 3]);
        assert_eq!(alloc.devices.len(), 1);
        assert_eq!(alloc.devices[0].device_ids, vec!["gpu-0", "gpu-1"]);

        let got: GetPodResourcesResponse = ch
            .unary(
                GET,
                &GetPodResourcesRequest {
                    pod_name: "trainer-0".to_owned(),
                    pod_namespace: "ml".to_owned(),
                },
                timeout,
            )
            .await
            .unwrap();
        assert_eq!(got.pod_resources.unwrap().name, "trainer-0");

        let miss = ch
            .unary::<_, GetPodResourcesResponse>(
                GET,
                &GetPodResourcesRequest {
                    pod_name: "missing".to_owned(),
                    pod_namespace: "ml".to_owned(),
                },
                timeout,
            )
            .await
            .unwrap_err();
        assert_eq!(miss.code(), Code::NotFound);

        srv.shutdown().await;
    }
}
