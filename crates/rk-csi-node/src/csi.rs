//! CSI v1 (`csi.v1`) Identity + Node service messages, field-number exact to
//! `container-storage-interface/spec` `csi.proto` v1.x.
//!
//! Enum-typed fields are carried as raw `i32` (proto3 open enums: unknown
//! values from newer drivers survive a decode/encode roundtrip); typed views
//! are provided by [`NodeRpcType`], [`AccessModeKind`], [`PluginServiceType`],
//! [`VolumeExpansionType`] and [`UsageUnit`].

use std::collections::BTreeMap;

use crate::proto_message;

/// `/csi.v1.Identity/GetPluginInfo`.
pub const IDENTITY_GET_PLUGIN_INFO: &str = "/csi.v1.Identity/GetPluginInfo";
/// `/csi.v1.Identity/GetPluginCapabilities`.
pub const IDENTITY_GET_PLUGIN_CAPABILITIES: &str = "/csi.v1.Identity/GetPluginCapabilities";
/// `/csi.v1.Identity/Probe`.
pub const IDENTITY_PROBE: &str = "/csi.v1.Identity/Probe";
/// `/csi.v1.Node/NodeStageVolume`.
pub const NODE_STAGE_VOLUME: &str = "/csi.v1.Node/NodeStageVolume";
/// `/csi.v1.Node/NodeUnstageVolume`.
pub const NODE_UNSTAGE_VOLUME: &str = "/csi.v1.Node/NodeUnstageVolume";
/// `/csi.v1.Node/NodePublishVolume`.
pub const NODE_PUBLISH_VOLUME: &str = "/csi.v1.Node/NodePublishVolume";
/// `/csi.v1.Node/NodeUnpublishVolume`.
pub const NODE_UNPUBLISH_VOLUME: &str = "/csi.v1.Node/NodeUnpublishVolume";
/// `/csi.v1.Node/NodeGetVolumeStats`.
pub const NODE_GET_VOLUME_STATS: &str = "/csi.v1.Node/NodeGetVolumeStats";
/// `/csi.v1.Node/NodeExpandVolume`.
pub const NODE_EXPAND_VOLUME: &str = "/csi.v1.Node/NodeExpandVolume";
/// `/csi.v1.Node/NodeGetCapabilities`.
pub const NODE_GET_CAPABILITIES: &str = "/csi.v1.Node/NodeGetCapabilities";
/// `/csi.v1.Node/NodeGetInfo`.
pub const NODE_GET_INFO: &str = "/csi.v1.Node/NodeGetInfo";

// ---------------------------------------------------------------- Identity

proto_message! {
    /// `GetPluginInfoRequest {}`.
    GetPluginInfoRequest {}
}

proto_message! {
    /// `GetPluginInfoResponse`.
    GetPluginInfoResponse {
        /// Driver name (`csi.example.com`).
        1 => name: String = string,
        /// Driver version.
        2 => vendor_version: String = string,
        /// Opaque manifest.
        3 => manifest: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `GetPluginCapabilitiesRequest {}`.
    GetPluginCapabilitiesRequest {}
}

proto_message! {
    /// `PluginCapability.Service`.
    PluginCapabilityService {
        /// [`PluginServiceType`] as `i32`.
        1 => r#type: i32 = int32,
    }
}

proto_message! {
    /// `PluginCapability.VolumeExpansion`.
    PluginCapabilityVolumeExpansion {
        /// [`VolumeExpansionType`] as `i32`.
        1 => r#type: i32 = int32,
    }
}

proto_message! {
    /// `PluginCapability { oneof type { Service service = 1; VolumeExpansion volume_expansion = 2; } }`.
    PluginCapability {
        /// `service` arm.
        1 => service: Option<PluginCapabilityService> = message,
        /// `volume_expansion` arm.
        2 => volume_expansion: Option<PluginCapabilityVolumeExpansion> = message,
    }
}

proto_message! {
    /// `GetPluginCapabilitiesResponse`.
    GetPluginCapabilitiesResponse {
        /// Advertised capabilities.
        1 => capabilities: Vec<PluginCapability> = messages,
    }
}

proto_message! {
    /// `ProbeRequest {}`.
    ProbeRequest {}
}

proto_message! {
    /// `google.protobuf.BoolValue`.
    BoolValue {
        /// Wrapped value.
        1 => value: bool = boolean,
    }
}

proto_message! {
    /// `ProbeResponse`.
    ProbeResponse {
        /// `None` means "ready" per the CSI spec.
        1 => ready: Option<BoolValue> = message,
    }
}

impl ProbeResponse {
    /// CSI semantics: an unset `ready` is equivalent to `true`.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.as_ref().is_none_or(|b| b.value)
    }
}

/// `PluginCapability.Service.Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PluginServiceType {
    /// `UNKNOWN = 0`.
    Unknown,
    /// `CONTROLLER_SERVICE = 1`.
    ControllerService,
    /// `VOLUME_ACCESSIBILITY_CONSTRAINTS = 2`.
    VolumeAccessibilityConstraints,
    /// `GROUP_CONTROLLER_SERVICE = 3`.
    GroupControllerService,
}

impl PluginServiceType {
    /// Wire value.
    #[must_use]
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Unknown => 0,
            Self::ControllerService => 1,
            Self::VolumeAccessibilityConstraints => 2,
            Self::GroupControllerService => 3,
        }
    }

    /// Typed view of a wire value (`Unknown` for unrecognised values).
    #[must_use]
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::ControllerService,
            2 => Self::VolumeAccessibilityConstraints,
            3 => Self::GroupControllerService,
            _ => Self::Unknown,
        }
    }
}

/// `PluginCapability.VolumeExpansion.Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VolumeExpansionType {
    /// `UNKNOWN = 0`.
    Unknown,
    /// `ONLINE = 1`.
    Online,
    /// `OFFLINE = 2`.
    Offline,
}

impl VolumeExpansionType {
    /// Wire value.
    #[must_use]
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Unknown => 0,
            Self::Online => 1,
            Self::Offline => 2,
        }
    }

    /// Typed view of a wire value.
    #[must_use]
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Online,
            2 => Self::Offline,
            _ => Self::Unknown,
        }
    }
}

// ---------------------------------------------------------------- shared

proto_message! {
    /// `VolumeCapability.BlockVolume {}`.
    BlockVolume {}
}

proto_message! {
    /// `VolumeCapability.MountVolume`.
    MountVolume {
        /// Filesystem type (`ext4`, `xfs`, ...); empty means driver default.
        1 => fs_type: String = string,
        /// Extra mount flags.
        2 => mount_flags: Vec<String> = strings,
        /// `VOLUME_MOUNT_GROUP`: the pod `fsGroup` as a decimal string.
        3 => volume_mount_group: String = string,
    }
}

proto_message! {
    /// `VolumeCapability.AccessMode`.
    AccessMode {
        /// [`AccessModeKind`] as `i32`.
        1 => mode: i32 = int32,
    }
}

proto_message! {
    /// `VolumeCapability { oneof access_type { block = 1; mount = 2; } AccessMode access_mode = 3; }`.
    VolumeCapability {
        /// Raw block access.
        1 => block: Option<BlockVolume> = message,
        /// Filesystem access.
        2 => mount: Option<MountVolume> = message,
        /// Access mode.
        3 => access_mode: Option<AccessMode> = message,
    }
}

impl VolumeCapability {
    /// A filesystem capability.
    #[must_use]
    pub fn mount(fs_type: &str, mount_flags: Vec<String>, mode: AccessModeKind) -> Self {
        Self {
            block: None,
            mount: Some(MountVolume {
                fs_type: fs_type.to_owned(),
                mount_flags,
                volume_mount_group: String::new(),
            }),
            access_mode: Some(AccessMode {
                mode: mode.as_i32(),
            }),
        }
    }

    /// A raw-block capability.
    #[must_use]
    pub fn block(mode: AccessModeKind) -> Self {
        Self {
            block: Some(BlockVolume {}),
            mount: None,
            access_mode: Some(AccessMode {
                mode: mode.as_i32(),
            }),
        }
    }
}

/// `VolumeCapability.AccessMode.Mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessModeKind {
    /// `UNKNOWN = 0`.
    Unknown,
    /// `SINGLE_NODE_WRITER = 1` (`ReadWriteOnce`).
    SingleNodeWriter,
    /// `SINGLE_NODE_READER_ONLY = 2`.
    SingleNodeReaderOnly,
    /// `MULTI_NODE_READER_ONLY = 3` (`ReadOnlyMany`).
    MultiNodeReaderOnly,
    /// `MULTI_NODE_SINGLE_WRITER = 4`.
    MultiNodeSingleWriter,
    /// `MULTI_NODE_MULTI_WRITER = 5` (`ReadWriteMany`).
    MultiNodeMultiWriter,
    /// `SINGLE_NODE_SINGLE_WRITER = 6` (`ReadWriteOncePod`).
    SingleNodeSingleWriter,
    /// `SINGLE_NODE_MULTI_WRITER = 7`.
    SingleNodeMultiWriter,
}

impl AccessModeKind {
    /// Wire value.
    #[must_use]
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Unknown => 0,
            Self::SingleNodeWriter => 1,
            Self::SingleNodeReaderOnly => 2,
            Self::MultiNodeReaderOnly => 3,
            Self::MultiNodeSingleWriter => 4,
            Self::MultiNodeMultiWriter => 5,
            Self::SingleNodeSingleWriter => 6,
            Self::SingleNodeMultiWriter => 7,
        }
    }

    /// Typed view of a wire value.
    #[must_use]
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::SingleNodeWriter,
            2 => Self::SingleNodeReaderOnly,
            3 => Self::MultiNodeReaderOnly,
            4 => Self::MultiNodeSingleWriter,
            5 => Self::MultiNodeMultiWriter,
            6 => Self::SingleNodeSingleWriter,
            7 => Self::SingleNodeMultiWriter,
            _ => Self::Unknown,
        }
    }

    /// Kubelet mapping of a PV/PVC access mode string (upstream
    /// `asCSIAccessModeV1`; `supportsSingleNodeMultiWriter` selects the
    /// `SINGLE_NODE_*` variants for `ReadWriteOnce` / `ReadWriteOncePod`).
    #[must_use]
    pub fn from_k8s(mode: &str, supports_single_node_multi_writer: bool) -> Self {
        match (mode, supports_single_node_multi_writer) {
            ("ReadWriteOnce" | "ReadWriteOncePod", false) => Self::SingleNodeWriter,
            ("ReadWriteOnce", true) => Self::SingleNodeMultiWriter,
            ("ReadWriteOncePod", true) => Self::SingleNodeSingleWriter,
            ("ReadOnlyMany", _) => Self::MultiNodeReaderOnly,
            ("ReadWriteMany", _) => Self::MultiNodeMultiWriter,
            _ => Self::Unknown,
        }
    }
}

proto_message! {
    /// `Topology`.
    Topology {
        /// Topology segments (`topology.kubernetes.io/zone` → `z1`).
        1 => segments: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `CapacityRange`.
    CapacityRange {
        /// Minimum size in bytes.
        1 => required_bytes: i64 = int64,
        /// Maximum size in bytes.
        2 => limit_bytes: i64 = int64,
    }
}

// ---------------------------------------------------------------- Node

proto_message! {
    /// `NodeStageVolumeRequest`.
    NodeStageVolumeRequest {
        /// Volume id (PV `volumeHandle`).
        1 => volume_id: String = string,
        /// `VolumeAttachment.status.attachmentMetadata`.
        2 => publish_context: BTreeMap<String, String> = string_map,
        /// Global staging path.
        3 => staging_target_path: String = string,
        /// Capability.
        4 => volume_capability: Option<VolumeCapability> = message,
        /// `nodeStageSecretRef` contents.
        5 => secrets: BTreeMap<String, String> = string_map,
        /// PV `volumeAttributes`.
        6 => volume_context: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `NodeStageVolumeResponse {}`.
    NodeStageVolumeResponse {}
}

proto_message! {
    /// `NodeUnstageVolumeRequest`.
    NodeUnstageVolumeRequest {
        /// Volume id.
        1 => volume_id: String = string,
        /// Global staging path.
        2 => staging_target_path: String = string,
    }
}

proto_message! {
    /// `NodeUnstageVolumeResponse {}`.
    NodeUnstageVolumeResponse {}
}

proto_message! {
    /// `NodePublishVolumeRequest`.
    NodePublishVolumeRequest {
        /// Volume id.
        1 => volume_id: String = string,
        /// Attachment metadata.
        2 => publish_context: BTreeMap<String, String> = string_map,
        /// Staging path (empty when the driver lacks `STAGE_UNSTAGE_VOLUME`).
        3 => staging_target_path: String = string,
        /// Per-pod target path.
        4 => target_path: String = string,
        /// Capability.
        5 => volume_capability: Option<VolumeCapability> = message,
        /// Publish read-only.
        6 => readonly: bool = boolean,
        /// `nodePublishSecretRef` contents.
        7 => secrets: BTreeMap<String, String> = string_map,
        /// Volume attributes (+ pod info when `podInfoOnMount`).
        8 => volume_context: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `NodePublishVolumeResponse {}`.
    NodePublishVolumeResponse {}
}

proto_message! {
    /// `NodeUnpublishVolumeRequest`.
    NodeUnpublishVolumeRequest {
        /// Volume id.
        1 => volume_id: String = string,
        /// Per-pod target path.
        2 => target_path: String = string,
    }
}

proto_message! {
    /// `NodeUnpublishVolumeResponse {}`.
    NodeUnpublishVolumeResponse {}
}

proto_message! {
    /// `NodeGetVolumeStatsRequest`.
    NodeGetVolumeStatsRequest {
        /// Volume id.
        1 => volume_id: String = string,
        /// Any path the volume is published at.
        2 => volume_path: String = string,
        /// Staging path (optional).
        3 => staging_target_path: String = string,
    }
}

proto_message! {
    /// `VolumeUsage`.
    VolumeUsage {
        /// Available units.
        1 => available: i64 = int64,
        /// Total units.
        2 => total: i64 = int64,
        /// Used units.
        3 => used: i64 = int64,
        /// [`UsageUnit`] as `i32`.
        4 => unit: i32 = int32,
    }
}

proto_message! {
    /// `VolumeCondition`.
    VolumeCondition {
        /// Abnormal volume.
        1 => abnormal: bool = boolean,
        /// Explanation.
        2 => message: String = string,
    }
}

proto_message! {
    /// `NodeGetVolumeStatsResponse`.
    NodeGetVolumeStatsResponse {
        /// Usage per unit.
        1 => usage: Vec<VolumeUsage> = messages,
        /// `VOLUME_CONDITION` health.
        2 => volume_condition: Option<VolumeCondition> = message,
    }
}

/// `VolumeUsage.Unit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UsageUnit {
    /// `UNKNOWN = 0`.
    Unknown,
    /// `BYTES = 1`.
    Bytes,
    /// `INODES = 2`.
    Inodes,
}

impl UsageUnit {
    /// Wire value.
    #[must_use]
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Unknown => 0,
            Self::Bytes => 1,
            Self::Inodes => 2,
        }
    }

    /// Typed view of a wire value.
    #[must_use]
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Bytes,
            2 => Self::Inodes,
            _ => Self::Unknown,
        }
    }
}

proto_message! {
    /// `NodeExpandVolumeRequest`.
    NodeExpandVolumeRequest {
        /// Volume id.
        1 => volume_id: String = string,
        /// Published path.
        2 => volume_path: String = string,
        /// New size.
        3 => capacity_range: Option<CapacityRange> = message,
        /// Staging path.
        4 => staging_target_path: String = string,
        /// Capability.
        5 => volume_capability: Option<VolumeCapability> = message,
        /// `nodeExpandSecretRef` contents.
        6 => secrets: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `NodeExpandVolumeResponse`.
    NodeExpandVolumeResponse {
        /// Resulting size.
        1 => capacity_bytes: i64 = int64,
    }
}

proto_message! {
    /// `NodeGetCapabilitiesRequest {}`.
    NodeGetCapabilitiesRequest {}
}

proto_message! {
    /// `NodeServiceCapability.RPC`.
    NodeServiceCapabilityRpc {
        /// [`NodeRpcType`] as `i32`.
        1 => r#type: i32 = int32,
    }
}

proto_message! {
    /// `NodeServiceCapability { oneof type { RPC rpc = 1; } }`.
    NodeServiceCapability {
        /// `rpc` arm.
        1 => rpc: Option<NodeServiceCapabilityRpc> = message,
    }
}

impl NodeServiceCapability {
    /// An RPC capability.
    #[must_use]
    pub fn rpc(kind: NodeRpcType) -> Self {
        Self {
            rpc: Some(NodeServiceCapabilityRpc {
                r#type: kind.as_i32(),
            }),
        }
    }
}

proto_message! {
    /// `NodeGetCapabilitiesResponse`.
    NodeGetCapabilitiesResponse {
        /// Advertised capabilities.
        1 => capabilities: Vec<NodeServiceCapability> = messages,
    }
}

/// `NodeServiceCapability.RPC.Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeRpcType {
    /// `UNKNOWN = 0`.
    Unknown,
    /// `STAGE_UNSTAGE_VOLUME = 1`.
    StageUnstageVolume,
    /// `GET_VOLUME_STATS = 2`.
    GetVolumeStats,
    /// `EXPAND_VOLUME = 3`.
    ExpandVolume,
    /// `VOLUME_CONDITION = 4`.
    VolumeCondition,
    /// `SINGLE_NODE_MULTI_WRITER = 5`.
    SingleNodeMultiWriter,
    /// `VOLUME_MOUNT_GROUP = 6`.
    VolumeMountGroup,
}

impl NodeRpcType {
    /// Wire value.
    #[must_use]
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Unknown => 0,
            Self::StageUnstageVolume => 1,
            Self::GetVolumeStats => 2,
            Self::ExpandVolume => 3,
            Self::VolumeCondition => 4,
            Self::SingleNodeMultiWriter => 5,
            Self::VolumeMountGroup => 6,
        }
    }

    /// Typed view of a wire value.
    #[must_use]
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::StageUnstageVolume,
            2 => Self::GetVolumeStats,
            3 => Self::ExpandVolume,
            4 => Self::VolumeCondition,
            5 => Self::SingleNodeMultiWriter,
            6 => Self::VolumeMountGroup,
            _ => Self::Unknown,
        }
    }
}

proto_message! {
    /// `NodeGetInfoRequest {}`.
    NodeGetInfoRequest {}
}

proto_message! {
    /// `NodeGetInfoResponse`.
    NodeGetInfoResponse {
        /// Driver-specific node id (becomes `CSINode.spec.drivers[].nodeID`).
        1 => node_id: String = string,
        /// Attach limit (`0` = unlimited).
        2 => max_volumes_per_node: i64 = int64,
        /// Node topology.
        3 => accessible_topology: Option<Topology> = message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Message;

    #[test]
    fn node_stage_request_matches_protoc_layout() {
        let req = NodeUnstageVolumeRequest {
            volume_id: "v".into(),
            staging_target_path: "/s".into(),
        };
        assert_eq!(req.encode_to_vec(), [0x0a, 1, b'v', 0x12, 2, b'/', b's']);
    }

    #[test]
    fn capability_roundtrip() {
        let caps = NodeGetCapabilitiesResponse {
            capabilities: vec![
                NodeServiceCapability::rpc(NodeRpcType::StageUnstageVolume),
                NodeServiceCapability::rpc(NodeRpcType::VolumeMountGroup),
            ],
        };
        let back = NodeGetCapabilitiesResponse::decode(&caps.encode_to_vec()).unwrap();
        assert_eq!(back, caps);
        let cap = VolumeCapability::mount(
            "ext4",
            vec!["noatime".into()],
            AccessModeKind::SingleNodeWriter,
        );
        assert_eq!(VolumeCapability::decode(&cap.encode_to_vec()).unwrap(), cap);
    }

    #[test]
    fn access_mode_mapping() {
        assert_eq!(
            AccessModeKind::from_k8s("ReadWriteOnce", false),
            AccessModeKind::SingleNodeWriter
        );
        assert_eq!(
            AccessModeKind::from_k8s("ReadWriteOncePod", true),
            AccessModeKind::SingleNodeSingleWriter
        );
        assert_eq!(
            AccessModeKind::from_k8s("ReadWriteMany", true),
            AccessModeKind::MultiNodeMultiWriter
        );
        for v in 0..8 {
            assert_eq!(AccessModeKind::from_i32(v).as_i32(), v);
            assert_eq!(NodeRpcType::from_i32(v.min(6)).as_i32(), v.min(6));
        }
        assert!(ProbeResponse::default().is_ready());
        assert!(
            !ProbeResponse {
                ready: Some(BoolValue { value: false })
            }
            .is_ready()
        );
    }
}
