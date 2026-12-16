//! Device plugin API `k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1`
//! (proto package `v1beta1`): the kubelet's `Registration` service and the
//! plugin's `DevicePlugin` service, field numbers as in upstream `api.proto`.

use std::collections::BTreeMap;

use rk_csi_node::proto_message;

/// The only API version the kubelet accepts (`SupportedVersions`).
pub const VERSION: &str = "v1beta1";
/// The kubelet's registration socket name inside the device-plugin directory.
pub const KUBELET_SOCKET: &str = "kubelet.sock";
/// Upstream `DevicePluginPath`: stock plugins (as their DaemonSets) hostPath
/// mount this directory and dial `kubelet.sock` in it, whatever the kubelet's
/// own root directory is.
pub const DEFAULT_DEVICE_PLUGIN_DIR: &str = "/var/lib/kubelet/device-plugins";
/// `Device.health` of a usable device.
pub const HEALTHY: &str = "Healthy";
/// `Device.health` of an unusable device.
pub const UNHEALTHY: &str = "Unhealthy";

/// `/v1beta1.Registration/Register` (served by the kubelet).
pub const REGISTER: &str = "/v1beta1.Registration/Register";
/// `/v1beta1.DevicePlugin/GetDevicePluginOptions`.
pub const GET_DEVICE_PLUGIN_OPTIONS: &str = "/v1beta1.DevicePlugin/GetDevicePluginOptions";
/// `/v1beta1.DevicePlugin/ListAndWatch` (server streaming).
pub const LIST_AND_WATCH: &str = "/v1beta1.DevicePlugin/ListAndWatch";
/// `/v1beta1.DevicePlugin/GetPreferredAllocation`.
pub const GET_PREFERRED_ALLOCATION: &str = "/v1beta1.DevicePlugin/GetPreferredAllocation";
/// `/v1beta1.DevicePlugin/Allocate`.
pub const ALLOCATE: &str = "/v1beta1.DevicePlugin/Allocate";
/// `/v1beta1.DevicePlugin/PreStartContainer`.
pub const PRE_START_CONTAINER: &str = "/v1beta1.DevicePlugin/PreStartContainer";

proto_message! {
    /// `DevicePluginOptions`.
    DevicePluginOptions {
        /// `PreStartContainer` must be called before each container start.
        1 => pre_start_required: bool = boolean,
        /// The plugin serves `GetPreferredAllocation`.
        2 => get_preferred_allocation_available: bool = boolean,
    }
}

proto_message! {
    /// `RegisterRequest`.
    RegisterRequest {
        /// API version ([`VERSION`]).
        1 => version: String = string,
        /// Plugin socket name, relative to the device-plugin directory.
        2 => endpoint: String = string,
        /// Extended resource name (`vendor-domain/resource`).
        3 => resource_name: String = string,
        /// Plugin options.
        4 => options: Option<DevicePluginOptions> = message,
    }
}

proto_message! {
    /// `Empty`.
    Empty {}
}

proto_message! {
    /// `NUMANode`.
    NumaNode {
        /// NUMA node id.
        1 => id: i64 = int64,
    }
}

proto_message! {
    /// `TopologyInfo`.
    TopologyInfo {
        /// NUMA nodes the device is attached to.
        1 => nodes: Vec<NumaNode> = messages,
    }
}

proto_message! {
    /// `Device`.
    Device {
        /// Device id (unique within the resource).
        1 => id: String = string,
        /// [`HEALTHY`] or [`UNHEALTHY`].
        2 => health: String = string,
        /// NUMA affinity.
        3 => topology: Option<TopologyInfo> = message,
    }
}

proto_message! {
    /// `ListAndWatchResponse`: the plugin's full device list.
    ListAndWatchResponse {
        /// Every device of the resource.
        1 => devices: Vec<Device> = messages,
    }
}

proto_message! {
    /// `ContainerPreferredAllocationRequest`.
    ContainerPreferredAllocationRequest {
        /// Devices the kubelet may pick from.
        1 => available_device_ids: Vec<String> = strings,
        /// Devices the allocation must contain.
        2 => must_include_device_ids: Vec<String> = strings,
        /// Number of devices to allocate.
        3 => allocation_size: i32 = int32,
    }
}

proto_message! {
    /// `PreferredAllocationRequest`.
    PreferredAllocationRequest {
        /// One request per container.
        1 => container_requests: Vec<ContainerPreferredAllocationRequest> = messages,
    }
}

proto_message! {
    /// `ContainerPreferredAllocationResponse`.
    ContainerPreferredAllocationResponse {
        /// The plugin's preferred devices.
        1 => device_ids: Vec<String> = strings,
    }
}

proto_message! {
    /// `PreferredAllocationResponse`.
    PreferredAllocationResponse {
        /// One response per container request.
        1 => container_responses: Vec<ContainerPreferredAllocationResponse> = messages,
    }
}

proto_message! {
    /// `ContainerAllocateRequest`.
    ContainerAllocateRequest {
        /// Devices allocated to the container.
        1 => devices_ids: Vec<String> = strings,
    }
}

proto_message! {
    /// `AllocateRequest`.
    AllocateRequest {
        /// One request per container.
        1 => container_requests: Vec<ContainerAllocateRequest> = messages,
    }
}

proto_message! {
    /// `Mount`: a host path bind-mounted into the container.
    Mount {
        /// Path in the container.
        1 => container_path: String = string,
        /// Path on the host.
        2 => host_path: String = string,
        /// Read-only bind.
        3 => read_only: bool = boolean,
    }
}

proto_message! {
    /// `DeviceSpec`: a host device node exposed in the container.
    DeviceSpec {
        /// Path in the container.
        1 => container_path: String = string,
        /// Device node on the host.
        2 => host_path: String = string,
        /// cgroup permissions, a subset of `rwm`.
        3 => permissions: String = string,
    }
}

proto_message! {
    /// `CDIDevice`: a fully qualified CDI device name.
    CdiDevice {
        /// `vendor.com/class=name`.
        1 => name: String = string,
    }
}

proto_message! {
    /// `ContainerAllocateResponse`.
    ContainerAllocateResponse {
        /// Environment variables.
        1 => envs: BTreeMap<String, String> = string_map,
        /// Bind mounts.
        2 => mounts: Vec<Mount> = messages,
        /// Device nodes.
        3 => devices: Vec<DeviceSpec> = messages,
        /// Container annotations.
        4 => annotations: BTreeMap<String, String> = string_map,
        /// CDI device names.
        5 => cdi_devices: Vec<CdiDevice> = messages,
    }
}

proto_message! {
    /// `AllocateResponse`.
    AllocateResponse {
        /// One response per container request.
        1 => container_responses: Vec<ContainerAllocateResponse> = messages,
    }
}

proto_message! {
    /// `PreStartContainerRequest`.
    PreStartContainerRequest {
        /// Devices allocated to the container.
        1 => devices_ids: Vec<String> = strings,
    }
}

proto_message! {
    /// `PreStartContainerResponse`.
    PreStartContainerResponse {}
}

/// `v1helper.IsExtendedResourceName`: a domain-prefixed name outside the
/// `kubernetes.io/` namespace, not a `requests.` quota name, and a valid
/// qualified name once `requests.` is prepended.
#[must_use]
pub fn is_extended_resource_name(name: &str) -> bool {
    if !name.contains('/') || name.contains("kubernetes.io/") || name.starts_with("requests.") {
        return false;
    }
    rk_api_meta::validation::is_qualified_name(&format!("requests.{name}")).is_empty()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use rk_csi_node::proto::Message as _;

    use super::*;

    #[test]
    fn extended_resource_names_follow_upstream() {
        for ok in [
            "gpu.intel.com/i915",
            "nvidia.com/gpu",
            "example.com/foo-bar_1",
        ] {
            assert!(is_extended_resource_name(ok), "{ok}");
        }
        for bad in [
            "cpu",
            "memory",
            "kubernetes.io/foo",
            "example.kubernetes.io/foo",
            "requests.example.com/foo",
            "example.com/",
            "/foo",
            "example.com/a/b",
            "Example_Com/foo",
            "",
        ] {
            assert!(!is_extended_resource_name(bad), "{bad}");
        }
    }

    /// Wire bytes of a `RegisterRequest` / `ContainerAllocateResponse` as
    /// grpc-go encodes them (field order, nested options, map entries).
    #[test]
    fn messages_round_trip_with_upstream_field_numbers() {
        let reg = RegisterRequest {
            version: VERSION.into(),
            endpoint: "p.sock".into(),
            resource_name: "a.b/c".into(),
            options: Some(DevicePluginOptions {
                pre_start_required: false,
                get_preferred_allocation_available: true,
            }),
        };
        let bytes = reg.encode_to_vec();
        assert_eq!(
            bytes,
            b"\x0a\x07v1beta1\x12\x06p.sock\x1a\x05a.b/c\x22\x02\x10\x01".to_vec()
        );
        assert_eq!(RegisterRequest::decode(&bytes).unwrap(), reg);
        let resp = ContainerAllocateResponse {
            envs: BTreeMap::from([("K".to_owned(), "V".to_owned())]),
            devices: vec![DeviceSpec {
                container_path: "/dev/dri/card0".into(),
                host_path: "/dev/dri/card0".into(),
                permissions: "rw".into(),
            }],
            cdi_devices: vec![CdiDevice {
                name: "intel.cdi.k8s.io/gpu=card0".into(),
            }],
            ..ContainerAllocateResponse::default()
        };
        let back = ContainerAllocateResponse::decode(&resp.encode_to_vec()).unwrap();
        assert_eq!(back, resp);
    }
}
