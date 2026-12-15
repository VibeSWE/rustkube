//! CSI v1 (`csi.v1`) Identity + Node service messages, field-number exact to
//! `container-storage-interface/spec` `csi.proto` v1.x.
//!
//! Enum-typed fields are carried as raw `i32` (proto3 open enums: unknown
//! values from newer drivers survive a decode/encode roundtrip); typed views
//! are provided by [`NodeRpcType`], [`AccessModeKind`], [`PluginServiceType`],
//! [`VolumeExpansionType`] and [`UsageUnit`]. Multi-arm `oneof`s
//! ([`AccessType`], [`PluginCapabilityType`]) are Rust enums.

use std::collections::BTreeMap;

use crate::proto::{DecodeError, Decoder, Message, WireType, field};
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

/// `PluginCapability.type` oneof (exactly one arm on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginCapabilityType {
    /// `Service service = 1`.
    Service(PluginCapabilityService),
    /// `VolumeExpansion volume_expansion = 2`.
    VolumeExpansion(PluginCapabilityVolumeExpansion),
}

/// `PluginCapability { oneof type { Service service = 1; VolumeExpansion volume_expansion = 2; } }`.
///
/// The `oneof` is a Rust enum: encoding emits at most one arm and decoding
/// follows protobuf semantics (a repeated arm merges into itself, a different
/// arm replaces the previous one: last arm wins).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginCapability {
    /// The `type` oneof (`None` when unset or an unknown arm).
    pub r#type: Option<PluginCapabilityType>,
}

impl PluginCapability {
    /// A `service` capability.
    #[must_use]
    pub fn service(kind: PluginServiceType) -> Self {
        Self {
            r#type: Some(PluginCapabilityType::Service(PluginCapabilityService {
                r#type: kind.as_i32(),
            })),
        }
    }

    /// The `service` arm, if set.
    #[must_use]
    pub fn as_service(&self) -> Option<&PluginCapabilityService> {
        match &self.r#type {
            Some(PluginCapabilityType::Service(s)) => Some(s),
            _ => None,
        }
    }

    /// The `volume_expansion` arm, if set.
    #[must_use]
    pub fn as_volume_expansion(&self) -> Option<&PluginCapabilityVolumeExpansion> {
        match &self.r#type {
            Some(PluginCapabilityType::VolumeExpansion(v)) => Some(v),
            _ => None,
        }
    }
}

impl Message for PluginCapability {
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        match &self.r#type {
            Some(PluginCapabilityType::Service(m)) => field::message::encode_present(1, m, buf),
            Some(PluginCapabilityType::VolumeExpansion(m)) => {
                field::message::encode_present(2, m, buf);
            }
            None => {}
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        dec: &mut Decoder<'_>,
    ) -> Result<(), DecodeError> {
        match tag {
            1 => {
                let mut arm = match self.r#type.take() {
                    Some(PluginCapabilityType::Service(m)) => Some(m),
                    _ => None,
                };
                field::message::merge(&mut arm, wire, dec)?;
                self.r#type = arm.map(PluginCapabilityType::Service);
                Ok(())
            }
            2 => {
                let mut arm = match self.r#type.take() {
                    Some(PluginCapabilityType::VolumeExpansion(m)) => Some(m),
                    _ => None,
                };
                field::message::merge(&mut arm, wire, dec)?;
                self.r#type = arm.map(PluginCapabilityType::VolumeExpansion);
                Ok(())
            }
            _ => dec.skip(wire),
        }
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

/// `VolumeCapability.access_type` oneof (exactly one arm on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessType {
    /// `BlockVolume block = 1`: raw block access.
    Block(BlockVolume),
    /// `MountVolume mount = 2`: filesystem access.
    Mount(MountVolume),
}

/// `VolumeCapability { oneof access_type { block = 1; mount = 2; } AccessMode access_mode = 3; }`.
///
/// `access_type` is a Rust enum: encoding emits exactly the one set arm and
/// decoding follows protobuf `oneof` semantics (the same arm twice merges, a
/// different arm replaces the earlier one: last arm wins).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeCapability {
    /// The `access_type` oneof (`None` when unset).
    pub access_type: Option<AccessType>,
    /// Access mode.
    pub access_mode: Option<AccessMode>,
}

impl Message for VolumeCapability {
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        match &self.access_type {
            Some(AccessType::Block(m)) => field::message::encode_present(1, m, buf),
            Some(AccessType::Mount(m)) => field::message::encode_present(2, m, buf),
            None => {}
        }
        field::message::encode(3, &self.access_mode, buf);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        dec: &mut Decoder<'_>,
    ) -> Result<(), DecodeError> {
        match tag {
            1 => {
                let mut arm = match self.access_type.take() {
                    Some(AccessType::Block(m)) => Some(m),
                    _ => None,
                };
                field::message::merge(&mut arm, wire, dec)?;
                self.access_type = arm.map(AccessType::Block);
                Ok(())
            }
            2 => {
                let mut arm = match self.access_type.take() {
                    Some(AccessType::Mount(m)) => Some(m),
                    _ => None,
                };
                field::message::merge(&mut arm, wire, dec)?;
                self.access_type = arm.map(AccessType::Mount);
                Ok(())
            }
            3 => field::message::merge(&mut self.access_mode, wire, dec),
            _ => dec.skip(wire),
        }
    }
}

impl VolumeCapability {
    /// A filesystem capability.
    #[must_use]
    pub fn mount(fs_type: &str, mount_flags: Vec<String>, mode: AccessModeKind) -> Self {
        Self {
            access_type: Some(AccessType::Mount(MountVolume {
                fs_type: fs_type.to_owned(),
                mount_flags,
                volume_mount_group: String::new(),
            })),
            access_mode: Some(AccessMode {
                mode: mode.as_i32(),
            }),
        }
    }

    /// A raw-block capability.
    #[must_use]
    pub fn block(mode: AccessModeKind) -> Self {
        Self {
            access_type: Some(AccessType::Block(BlockVolume {})),
            access_mode: Some(AccessMode {
                mode: mode.as_i32(),
            }),
        }
    }

    /// The `mount` arm, if set.
    #[must_use]
    pub fn as_mount(&self) -> Option<&MountVolume> {
        match &self.access_type {
            Some(AccessType::Mount(m)) => Some(m),
            _ => None,
        }
    }

    /// The `mount` arm, mutably.
    pub fn as_mount_mut(&mut self) -> Option<&mut MountVolume> {
        match &mut self.access_type {
            Some(AccessType::Mount(m)) => Some(m),
            _ => None,
        }
    }

    /// Whether the `block` arm is set.
    #[must_use]
    pub fn is_block(&self) -> bool {
        matches!(self.access_type, Some(AccessType::Block(_)))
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

struct RedactedVolumeContext<'a>(&'a BTreeMap<String, String>);

impl core::fmt::Debug for RedactedVolumeContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut m = f.debug_map();
        for (k, v) in self.0 {
            if k == "csi.storage.k8s.io/serviceAccount.tokens" {
                m.entry(k, &"[REDACTED]");
            } else {
                m.entry(k, v);
            }
        }
        m.finish()
    }
}

proto_message! {
    @no_debug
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

impl core::fmt::Debug for NodeStageVolumeRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeStageVolumeRequest")
            .field("volume_id", &self.volume_id)
            .field("publish_context", &self.publish_context)
            .field("staging_target_path", &self.staging_target_path)
            .field("volume_capability", &self.volume_capability)
            .field("secrets_len", &self.secrets.len())
            .field(
                "volume_context",
                &RedactedVolumeContext(&self.volume_context),
            )
            .finish()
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
    @no_debug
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

impl core::fmt::Debug for NodePublishVolumeRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodePublishVolumeRequest")
            .field("volume_id", &self.volume_id)
            .field("publish_context", &self.publish_context)
            .field("staging_target_path", &self.staging_target_path)
            .field("target_path", &self.target_path)
            .field("volume_capability", &self.volume_capability)
            .field("readonly", &self.readonly)
            .field("secrets_len", &self.secrets.len())
            .field(
                "volume_context",
                &RedactedVolumeContext(&self.volume_context),
            )
            .finish()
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
    @no_debug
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

impl core::fmt::Debug for NodeExpandVolumeRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeExpandVolumeRequest")
            .field("volume_id", &self.volume_id)
            .field("volume_path", &self.volume_path)
            .field("capacity_range", &self.capacity_range)
            .field("staging_target_path", &self.staging_target_path)
            .field("volume_capability", &self.volume_capability)
            .field("secrets_len", &self.secrets.len())
            .finish()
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

    #[test]
    fn access_type_oneof_last_arm_wins_in_both_wire_orders() {
        // mount{fs_type:"x"} then block{}: block wins.
        let mount_then_block = [0x12, 3, 0x0a, 1, b'x', 0x0a, 0];
        let cap = VolumeCapability::decode(&mount_then_block).unwrap();
        assert!(cap.is_block());
        assert_eq!(cap.as_mount(), None);
        // block{} then mount{fs_type:"x"}: mount wins.
        let block_then_mount = [0x0a, 0, 0x12, 3, 0x0a, 1, b'x'];
        let cap = VolumeCapability::decode(&block_then_mount).unwrap();
        assert!(!cap.is_block());
        assert_eq!(cap.as_mount().map(|m| m.fs_type.as_str()), Some("x"));
        // Encoding emits exactly the one arm.
        assert_eq!(cap.encode_to_vec(), [0x12, 3, 0x0a, 1, b'x']);
        // The same arm twice merges (protobuf message-merge semantics).
        let merged = [0x12, 3, 0x0a, 1, b'x', 0x12, 3, 0x12, 1, b'f'];
        let cap = VolumeCapability::decode(&merged).unwrap();
        let m = cap.as_mount().unwrap();
        assert_eq!(
            (m.fs_type.as_str(), m.mount_flags.as_slice()),
            ("x", &["f".to_owned()][..])
        );
        let block = VolumeCapability::block(AccessModeKind::SingleNodeWriter);
        assert_eq!(block.encode_to_vec(), [0x0a, 0, 0x1a, 2, 0x08, 1]);
        assert_eq!(
            VolumeCapability::decode(&block.encode_to_vec()).unwrap(),
            block
        );
    }

    #[test]
    fn plugin_capability_oneof_last_arm_wins_in_both_wire_orders() {
        // service{type:1} then volume_expansion{type:1}.
        let svc_then_exp = [0x0a, 2, 0x08, 1, 0x12, 2, 0x08, 1];
        let cap = PluginCapability::decode(&svc_then_exp).unwrap();
        assert_eq!(cap.as_service(), None);
        assert_eq!(
            cap.as_volume_expansion()
                .map(|v| VolumeExpansionType::from_i32(v.r#type)),
            Some(VolumeExpansionType::Online)
        );
        assert_eq!(cap.encode_to_vec(), [0x12, 2, 0x08, 1]);
        let exp_then_svc = [0x12, 2, 0x08, 1, 0x0a, 2, 0x08, 1];
        let cap = PluginCapability::decode(&exp_then_svc).unwrap();
        assert_eq!(cap.as_volume_expansion(), None);
        assert_eq!(
            cap.as_service()
                .map(|s| PluginServiceType::from_i32(s.r#type)),
            Some(PluginServiceType::ControllerService)
        );
        assert_eq!(
            cap,
            PluginCapability::service(PluginServiceType::ControllerService)
        );
        assert_eq!(cap.encode_to_vec(), [0x0a, 2, 0x08, 1]);
        // Unknown arms are skipped.
        assert_eq!(
            PluginCapability::decode(&[0x1a, 0]).unwrap(),
            PluginCapability::default()
        );
    }
}
