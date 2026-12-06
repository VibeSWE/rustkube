//! CSI v1 `Controller` service messages (`csi.v1`), field-number exact to
//! `container-storage-interface/spec` `csi.proto` v1.x, built on
//! `rk-csi-node`'s hand-rolled proto3 codec (ADR-020: no `prost`/`tonic`).
//!
//! Identity and Node messages are re-used from [`rk_csi_node::csi`]; this
//! module only adds what the controller side needs. Multi-arm `oneof`s
//! ([`VolumeContentSource`]) are Rust enums with hand-written
//! [`Message`] impls (one arm on encode, last arm wins on decode).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rk_csi_node::csi::{CapacityRange, Topology, VolumeCapability, VolumeCondition};
use rk_csi_node::proto::{DecodeError, Decoder, Message, WireType, field};
use rk_csi_node::proto_message;

/// `/csi.v1.Controller/CreateVolume`.
pub const CONTROLLER_CREATE_VOLUME: &str = "/csi.v1.Controller/CreateVolume";
/// `/csi.v1.Controller/DeleteVolume`.
pub const CONTROLLER_DELETE_VOLUME: &str = "/csi.v1.Controller/DeleteVolume";
/// `/csi.v1.Controller/ValidateVolumeCapabilities`.
pub const CONTROLLER_VALIDATE_VOLUME_CAPABILITIES: &str =
    "/csi.v1.Controller/ValidateVolumeCapabilities";
/// `/csi.v1.Controller/ListVolumes`.
pub const CONTROLLER_LIST_VOLUMES: &str = "/csi.v1.Controller/ListVolumes";
/// `/csi.v1.Controller/GetCapacity`.
pub const CONTROLLER_GET_CAPACITY: &str = "/csi.v1.Controller/GetCapacity";
/// `/csi.v1.Controller/ControllerGetCapabilities`.
pub const CONTROLLER_GET_CAPABILITIES: &str = "/csi.v1.Controller/ControllerGetCapabilities";
/// `/csi.v1.Controller/CreateSnapshot`.
pub const CONTROLLER_CREATE_SNAPSHOT: &str = "/csi.v1.Controller/CreateSnapshot";
/// `/csi.v1.Controller/DeleteSnapshot`.
pub const CONTROLLER_DELETE_SNAPSHOT: &str = "/csi.v1.Controller/DeleteSnapshot";
/// `/csi.v1.Controller/ListSnapshots`.
pub const CONTROLLER_LIST_SNAPSHOTS: &str = "/csi.v1.Controller/ListSnapshots";
/// `/csi.v1.Controller/ControllerExpandVolume`.
pub const CONTROLLER_EXPAND_VOLUME: &str = "/csi.v1.Controller/ControllerExpandVolume";

// ------------------------------------------------------------ wrappers

proto_message! {
    /// `google.protobuf.Int64Value`.
    Int64Value {
        /// Wrapped value.
        1 => value: i64 = int64,
    }
}

proto_message! {
    /// `google.protobuf.Timestamp`.
    Timestamp {
        /// Seconds since the Unix epoch.
        1 => seconds: i64 = int64,
        /// Nanoseconds within the second.
        2 => nanos: i32 = int32,
    }
}

// ------------------------------------------------------------ content source

proto_message! {
    /// `VolumeContentSource.SnapshotSource`.
    SnapshotSource {
        /// Snapshot to restore.
        1 => snapshot_id: String = string,
    }
}

proto_message! {
    /// `VolumeContentSource.VolumeSource`.
    VolumeSource {
        /// Volume to clone.
        1 => volume_id: String = string,
    }
}

/// `VolumeContentSource.type` oneof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentSourceType {
    /// `SnapshotSource snapshot = 1`.
    Snapshot(SnapshotSource),
    /// `VolumeSource volume = 2`.
    Volume(VolumeSource),
}

/// `VolumeContentSource { oneof type { snapshot = 1; volume = 2; } }`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeContentSource {
    /// The `type` oneof (`None` when unset or an unknown arm).
    pub r#type: Option<ContentSourceType>,
}

impl VolumeContentSource {
    /// Restore from `snapshot_id`.
    #[must_use]
    pub fn snapshot(snapshot_id: &str) -> Self {
        Self {
            r#type: Some(ContentSourceType::Snapshot(SnapshotSource {
                snapshot_id: snapshot_id.to_owned(),
            })),
        }
    }

    /// Clone `volume_id`.
    #[must_use]
    pub fn volume(volume_id: &str) -> Self {
        Self {
            r#type: Some(ContentSourceType::Volume(VolumeSource {
                volume_id: volume_id.to_owned(),
            })),
        }
    }
}

impl Message for VolumeContentSource {
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        match &self.r#type {
            Some(ContentSourceType::Snapshot(m)) => field::message::encode_present(1, m, buf),
            Some(ContentSourceType::Volume(m)) => field::message::encode_present(2, m, buf),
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
                    Some(ContentSourceType::Snapshot(m)) => Some(m),
                    _ => None,
                };
                field::message::merge(&mut arm, wire, dec)?;
                self.r#type = arm.map(ContentSourceType::Snapshot);
                Ok(())
            }
            2 => {
                let mut arm = match self.r#type.take() {
                    Some(ContentSourceType::Volume(m)) => Some(m),
                    _ => None,
                };
                field::message::merge(&mut arm, wire, dec)?;
                self.r#type = arm.map(ContentSourceType::Volume);
                Ok(())
            }
            _ => dec.skip(wire),
        }
    }
}

// ------------------------------------------------------------ volumes

proto_message! {
    /// `TopologyRequirement`.
    TopologyRequirement {
        /// Hard constraints: the volume MUST be accessible from one of these.
        1 => requisite: Vec<Topology> = messages,
        /// Soft preferences, in order.
        2 => preferred: Vec<Topology> = messages,
    }
}

proto_message! {
    /// `Volume`.
    Volume {
        /// Provisioned size (`0` = unknown).
        1 => capacity_bytes: i64 = int64,
        /// Driver-assigned id (PV `volumeHandle`).
        2 => volume_id: String = string,
        /// Opaque attributes passed back on every node call.
        3 => volume_context: BTreeMap<String, String> = string_map,
        /// The source the volume was pre-populated from.
        4 => content_source: Option<VolumeContentSource> = message,
        /// Where the volume is reachable from.
        5 => accessible_topology: Vec<Topology> = messages,
    }
}

proto_message! {
    /// `CreateVolumeRequest`.
    CreateVolumeRequest {
        /// CO-chosen idempotency name (`pvc-<uid>`).
        1 => name: String = string,
        /// Requested size.
        2 => capacity_range: Option<CapacityRange> = message,
        /// Capabilities the volume must support.
        3 => volume_capabilities: Vec<VolumeCapability> = messages,
        /// StorageClass `parameters` (+ `csi.storage.k8s.io/pvc/*` extras).
        4 => parameters: BTreeMap<String, String> = string_map,
        /// Provisioner secrets.
        5 => secrets: BTreeMap<String, String> = string_map,
        /// Pre-population source.
        6 => volume_content_source: Option<VolumeContentSource> = message,
        /// Topology constraints.
        7 => accessibility_requirements: Option<TopologyRequirement> = message,
        /// `VolumeAttributesClass` parameters.
        8 => mutable_parameters: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `CreateVolumeResponse`.
    CreateVolumeResponse {
        /// The volume.
        1 => volume: Option<Volume> = message,
    }
}

proto_message! {
    /// `DeleteVolumeRequest`.
    DeleteVolumeRequest {
        /// Volume id.
        1 => volume_id: String = string,
        /// Secrets.
        2 => secrets: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `DeleteVolumeResponse {}`.
    DeleteVolumeResponse {}
}

proto_message! {
    /// `ValidateVolumeCapabilitiesRequest`.
    ValidateVolumeCapabilitiesRequest {
        /// Volume id.
        1 => volume_id: String = string,
        /// Volume context.
        2 => volume_context: BTreeMap<String, String> = string_map,
        /// Capabilities to check.
        3 => volume_capabilities: Vec<VolumeCapability> = messages,
        /// Parameters.
        4 => parameters: BTreeMap<String, String> = string_map,
        /// Secrets.
        5 => secrets: BTreeMap<String, String> = string_map,
        /// Mutable parameters.
        6 => mutable_parameters: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `ValidateVolumeCapabilitiesResponse.Confirmed`.
    ValidateVolumeCapabilitiesConfirmed {
        /// Confirmed context.
        1 => volume_context: BTreeMap<String, String> = string_map,
        /// Confirmed capabilities.
        2 => volume_capabilities: Vec<VolumeCapability> = messages,
        /// Confirmed parameters.
        3 => parameters: BTreeMap<String, String> = string_map,
        /// Confirmed mutable parameters.
        4 => mutable_parameters: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `ValidateVolumeCapabilitiesResponse`.
    ValidateVolumeCapabilitiesResponse {
        /// Set iff every capability is supported.
        1 => confirmed: Option<ValidateVolumeCapabilitiesConfirmed> = message,
        /// Why not.
        2 => message: String = string,
    }
}

proto_message! {
    /// `ListVolumesRequest`.
    ListVolumesRequest {
        /// Page size (`0` = no limit).
        1 => max_entries: i32 = int32,
        /// Continuation token from a previous page.
        2 => starting_token: String = string,
    }
}

proto_message! {
    /// `ListVolumesResponse.VolumeStatus`.
    ListVolumesVolumeStatus {
        /// Nodes the volume is published to.
        1 => published_node_ids: Vec<String> = strings,
        /// Health.
        2 => volume_condition: Option<VolumeCondition> = message,
    }
}

proto_message! {
    /// `ListVolumesResponse.Entry`.
    ListVolumesEntry {
        /// Volume.
        1 => volume: Option<Volume> = message,
        /// Status.
        2 => status: Option<ListVolumesVolumeStatus> = message,
    }
}

proto_message! {
    /// `ListVolumesResponse`.
    ListVolumesResponse {
        /// One page.
        1 => entries: Vec<ListVolumesEntry> = messages,
        /// Next page token (empty: last page).
        2 => next_token: String = string,
    }
}

proto_message! {
    /// `GetCapacityRequest`.
    GetCapacityRequest {
        /// Capabilities the capacity must support.
        1 => volume_capabilities: Vec<VolumeCapability> = messages,
        /// StorageClass parameters.
        2 => parameters: BTreeMap<String, String> = string_map,
        /// Topology segment asked about.
        3 => accessible_topology: Option<Topology> = message,
    }
}

proto_message! {
    /// `GetCapacityResponse`.
    GetCapacityResponse {
        /// Bytes available for new volumes.
        1 => available_capacity: i64 = int64,
        /// Largest single volume.
        2 => maximum_volume_size: Option<Int64Value> = message,
        /// Smallest single volume.
        3 => minimum_volume_size: Option<Int64Value> = message,
    }
}

proto_message! {
    /// `ControllerGetCapabilitiesRequest {}`.
    ControllerGetCapabilitiesRequest {}
}

proto_message! {
    /// `ControllerServiceCapability.RPC`.
    ControllerServiceCapabilityRpc {
        /// [`ControllerRpcType`] as `i32`.
        1 => r#type: i32 = int32,
    }
}

proto_message! {
    /// `ControllerServiceCapability { oneof type { RPC rpc = 1; } }`.
    ControllerServiceCapability {
        /// `rpc` arm.
        1 => rpc: Option<ControllerServiceCapabilityRpc> = message,
    }
}

impl ControllerServiceCapability {
    /// An RPC capability.
    #[must_use]
    pub fn rpc(kind: ControllerRpcType) -> Self {
        Self {
            rpc: Some(ControllerServiceCapabilityRpc {
                r#type: kind.as_i32(),
            }),
        }
    }
}

proto_message! {
    /// `ControllerGetCapabilitiesResponse`.
    ControllerGetCapabilitiesResponse {
        /// Advertised capabilities.
        1 => capabilities: Vec<ControllerServiceCapability> = messages,
    }
}

/// `ControllerServiceCapability.RPC.Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControllerRpcType {
    /// `UNKNOWN = 0`.
    Unknown,
    /// `CREATE_DELETE_VOLUME = 1`.
    CreateDeleteVolume,
    /// `PUBLISH_UNPUBLISH_VOLUME = 2`.
    PublishUnpublishVolume,
    /// `LIST_VOLUMES = 3`.
    ListVolumes,
    /// `GET_CAPACITY = 4`.
    GetCapacity,
    /// `CREATE_DELETE_SNAPSHOT = 5`.
    CreateDeleteSnapshot,
    /// `LIST_SNAPSHOTS = 6`.
    ListSnapshots,
    /// `CLONE_VOLUME = 7`.
    CloneVolume,
    /// `PUBLISH_READONLY = 8`.
    PublishReadonly,
    /// `EXPAND_VOLUME = 9`.
    ExpandVolume,
    /// `LIST_VOLUMES_PUBLISHED_NODES = 10`.
    ListVolumesPublishedNodes,
    /// `VOLUME_CONDITION = 11`.
    VolumeCondition,
    /// `GET_VOLUME = 12`.
    GetVolume,
    /// `SINGLE_NODE_MULTI_WRITER = 13`.
    SingleNodeMultiWriter,
    /// `MODIFY_VOLUME = 14`.
    ModifyVolume,
}

impl ControllerRpcType {
    const TABLE: [Self; 15] = [
        Self::Unknown,
        Self::CreateDeleteVolume,
        Self::PublishUnpublishVolume,
        Self::ListVolumes,
        Self::GetCapacity,
        Self::CreateDeleteSnapshot,
        Self::ListSnapshots,
        Self::CloneVolume,
        Self::PublishReadonly,
        Self::ExpandVolume,
        Self::ListVolumesPublishedNodes,
        Self::VolumeCondition,
        Self::GetVolume,
        Self::SingleNodeMultiWriter,
        Self::ModifyVolume,
    ];

    /// Wire value.
    #[must_use]
    pub fn as_i32(self) -> i32 {
        Self::TABLE
            .iter()
            .position(|&k| k == self)
            .and_then(|i| i32::try_from(i).ok())
            .unwrap_or(0)
    }

    /// Typed view of a wire value (`Unknown` for unrecognised values).
    #[must_use]
    pub fn from_i32(v: i32) -> Self {
        usize::try_from(v)
            .ok()
            .and_then(|i| Self::TABLE.get(i).copied())
            .unwrap_or(Self::Unknown)
    }
}

// ------------------------------------------------------------ snapshots

proto_message! {
    /// `Snapshot`.
    Snapshot {
        /// Size of the snapshot's data.
        1 => size_bytes: i64 = int64,
        /// Driver-assigned id.
        2 => snapshot_id: String = string,
        /// Source volume.
        3 => source_volume_id: String = string,
        /// When the point-in-time copy was cut.
        4 => creation_time: Option<Timestamp> = message,
        /// Usable as a restore source.
        5 => ready_to_use: bool = boolean,
        /// Group snapshot id (unused).
        6 => group_snapshot_id: String = string,
    }
}

proto_message! {
    /// `CreateSnapshotRequest`.
    CreateSnapshotRequest {
        /// Volume to snapshot.
        1 => source_volume_id: String = string,
        /// CO-chosen idempotency name.
        2 => name: String = string,
        /// Secrets.
        3 => secrets: BTreeMap<String, String> = string_map,
        /// `VolumeSnapshotClass` parameters.
        4 => parameters: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `CreateSnapshotResponse`.
    CreateSnapshotResponse {
        /// The snapshot.
        1 => snapshot: Option<Snapshot> = message,
    }
}

proto_message! {
    /// `DeleteSnapshotRequest`.
    DeleteSnapshotRequest {
        /// Snapshot id.
        1 => snapshot_id: String = string,
        /// Secrets.
        2 => secrets: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `DeleteSnapshotResponse {}`.
    DeleteSnapshotResponse {}
}

proto_message! {
    /// `ListSnapshotsRequest`.
    ListSnapshotsRequest {
        /// Page size (`0` = no limit).
        1 => max_entries: i32 = int32,
        /// Continuation token.
        2 => starting_token: String = string,
        /// Filter by source volume.
        3 => source_volume_id: String = string,
        /// Filter by id.
        4 => snapshot_id: String = string,
        /// Secrets.
        5 => secrets: BTreeMap<String, String> = string_map,
    }
}

proto_message! {
    /// `ListSnapshotsResponse.Entry`.
    ListSnapshotsEntry {
        /// Snapshot.
        1 => snapshot: Option<Snapshot> = message,
    }
}

proto_message! {
    /// `ListSnapshotsResponse`.
    ListSnapshotsResponse {
        /// One page.
        1 => entries: Vec<ListSnapshotsEntry> = messages,
        /// Next page token.
        2 => next_token: String = string,
    }
}

// ------------------------------------------------------------ expansion

proto_message! {
    /// `ControllerExpandVolumeRequest`.
    ControllerExpandVolumeRequest {
        /// Volume id.
        1 => volume_id: String = string,
        /// New size.
        2 => capacity_range: Option<CapacityRange> = message,
        /// Secrets.
        3 => secrets: BTreeMap<String, String> = string_map,
        /// Capability.
        4 => volume_capability: Option<VolumeCapability> = message,
    }
}

proto_message! {
    /// `ControllerExpandVolumeResponse`.
    ControllerExpandVolumeResponse {
        /// Resulting size.
        1 => capacity_bytes: i64 = int64,
        /// Whether `NodeExpandVolume` must follow.
        2 => node_expansion_required: bool = boolean,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_source_oneof_roundtrip_and_last_arm_wins() {
        let snap = VolumeContentSource::snapshot("s1");
        // field 1 (len 4) { field 1 "s1" }
        assert_eq!(snap.encode_to_vec(), [0x0a, 4, 0x0a, 2, b's', b'1']);
        assert_eq!(
            VolumeContentSource::decode(&snap.encode_to_vec()).unwrap(),
            snap
        );
        let mut both = snap.encode_to_vec();
        both.extend_from_slice(&VolumeContentSource::volume("v").encode_to_vec());
        assert_eq!(
            VolumeContentSource::decode(&both).unwrap(),
            VolumeContentSource::volume("v")
        );
    }

    #[test]
    fn controller_rpc_table_is_wire_exact() {
        for v in 0..15 {
            assert_eq!(ControllerRpcType::from_i32(v).as_i32(), v);
        }
        assert_eq!(ControllerRpcType::ExpandVolume.as_i32(), 9);
        assert_eq!(ControllerRpcType::from_i32(99), ControllerRpcType::Unknown);
    }

    #[test]
    fn create_volume_request_roundtrip() {
        let req = CreateVolumeRequest {
            name: "pvc-1".into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_content_source: Some(VolumeContentSource::snapshot("snap")),
            parameters: BTreeMap::from([("k".into(), "v".into())]),
            ..CreateVolumeRequest::default()
        };
        assert_eq!(
            CreateVolumeRequest::decode(&req.encode_to_vec()).unwrap(),
            req
        );
        // `name` is field 1 exactly as protoc lays it out.
        assert_eq!(
            CreateVolumeRequest {
                name: "a".into(),
                ..CreateVolumeRequest::default()
            }
            .encode_to_vec(),
            [0x0a, 1, b'a']
        );
    }
}
