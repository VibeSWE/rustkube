//! Dynamic Resource Allocation (DRA) kubelet plugin wire protocol, client,
//! and live driver registry (`k8s.io/kubelet/pkg/apis/dra/{v1,v1beta1}`).
//!
//! Wire shapes follow upstream Kubernetes v1.37.3 `dra/v1/api.proto` and
//! `dra/v1beta1/api.proto`. Both versions share identical field numbers;
//! `v1` adds optional `Device.share_id = 5`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::broadcast;

use crate::dra_health::{DraHealthVersion, NodeWatchResourcesRequest, NodeWatchResourcesResponse};
use crate::grpc::{Streaming, UdsChannel};
use crate::proto::{DecodeError, Decoder, Message, WireType, encode_varint};
use crate::proto_message;
use crate::status::Status;

/// `PluginInfo.supported_versions` token for `dra/v1`.
pub const DRA_V1_SERVICE: &str = "v1.DRAPlugin";
/// `PluginInfo.supported_versions` token for `dra/v1beta1`.
pub const DRA_V1BETA1_SERVICE: &str = "v1beta1.DRAPlugin";

/// `/k8s.io.kubelet.pkg.apis.dra.v1.DRAPlugin/NodePrepareResources`.
pub const DRA_V1_PREPARE: &str = "/k8s.io.kubelet.pkg.apis.dra.v1.DRAPlugin/NodePrepareResources";
/// `/k8s.io.kubelet.pkg.apis.dra.v1.DRAPlugin/NodeUnprepareResources`.
pub const DRA_V1_UNPREPARE: &str =
    "/k8s.io.kubelet.pkg.apis.dra.v1.DRAPlugin/NodeUnprepareResources";
/// `/k8s.io.kubelet.pkg.apis.dra.v1beta1.DRAPlugin/NodePrepareResources`.
pub const DRA_V1BETA1_PREPARE: &str =
    "/k8s.io.kubelet.pkg.apis.dra.v1beta1.DRAPlugin/NodePrepareResources";
/// `/k8s.io.kubelet.pkg.apis.dra.v1beta1.DRAPlugin/NodeUnprepareResources`.
pub const DRA_V1BETA1_UNPREPARE: &str =
    "/k8s.io.kubelet.pkg.apis.dra.v1beta1.DRAPlugin/NodeUnprepareResources";

/// Upstream `defaultClientCallTimeout` (`pkg/kubelet/cm/dra/plugin/dra_plugin.go`).
pub const DEFAULT_DRA_RPC_TIMEOUT: Duration = Duration::from_secs(45);

/// Negotiated DRA kubelet plugin gRPC service version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DraApiVersion {
    /// `v1beta1.DRAPlugin`.
    V1Beta1,
    /// `v1.DRAPlugin`.
    V1,
}

impl DraApiVersion {
    /// Service name token advertised in `PluginInfo.supported_versions`.
    #[must_use]
    pub const fn service_name(self) -> &'static str {
        match self {
            Self::V1 => DRA_V1_SERVICE,
            Self::V1Beta1 => DRA_V1BETA1_SERVICE,
        }
    }

    /// Full gRPC method path for `NodePrepareResources`.
    #[must_use]
    pub const fn prepare_method(self) -> &'static str {
        match self {
            Self::V1 => DRA_V1_PREPARE,
            Self::V1Beta1 => DRA_V1BETA1_PREPARE,
        }
    }

    /// Full gRPC method path for `NodeUnprepareResources`.
    #[must_use]
    pub const fn unprepare_method(self) -> &'static str {
        match self {
            Self::V1 => DRA_V1_UNPREPARE,
            Self::V1Beta1 => DRA_V1BETA1_UNPREPARE,
        }
    }
}

/// Picks the first DRA service in the plugin's advertised
/// `supported_versions` order that the kubelet also supports, matching
/// upstream `DRAPluginManager.validateSupportedServices`
/// (`pkg/kubelet/cm/dra/plugin/dra_plugin_manager.go`): the plugin lists its
/// most preferred service first, so `["v1beta1.DRAPlugin", "v1.DRAPlugin"]`
/// negotiates `v1beta1`.
#[must_use]
pub fn negotiate_dra_version(versions: &[String]) -> Option<DraApiVersion> {
    versions.iter().find_map(|v| match v.as_str() {
        DRA_V1_SERVICE => Some(DraApiVersion::V1),
        DRA_V1BETA1_SERVICE => Some(DraApiVersion::V1Beta1),
        _ => None,
    })
}

proto_message! {
    /// `Claim` (`dra/{v1,v1beta1}/api.proto`).
    DraClaim {
        /// `ResourceClaim.metadata.namespace`.
        1 => namespace: String = string,
        /// `ResourceClaim.metadata.uid`.
        2 => uid: String = string,
        /// `ResourceClaim.metadata.name`.
        3 => name: String = string,
    }
}

proto_message! {
    /// `NodePrepareResourcesRequest`.
    NodePrepareResourcesRequest {
        /// Claims to prepare on this node.
        1 => claims: Vec<DraClaim> = messages,
    }
}

proto_message! {
    /// `NodeUnprepareResourcesRequest`.
    NodeUnprepareResourcesRequest {
        /// Claims to unprepare on this node.
        1 => claims: Vec<DraClaim> = messages,
    }
}

proto_message! {
    /// `Device` returned by `NodePrepareResources`.
    DraDevice {
        /// Request names inside the claim (empty means all requests).
        1 => request_names: Vec<String> = strings,
        /// Pool name.
        2 => pool_name: String = string,
        /// Device name.
        3 => device_name: String = string,
        /// CDI device IDs (`<vendor>/<class>=<name>`).
        4 => cdi_device_ids: Vec<String> = strings,
        /// Optional share ID (`dra/v1` only; ignored on `v1beta1`).
        5 => share_id: String = string,
    }
}

proto_message! {
    /// `NodePrepareResourceResponse` (per-claim result).
    NodePrepareResourceResponse {
        /// Prepared devices for this claim.
        1 => devices: Vec<DraDevice> = messages,
        /// Non-empty when preparation failed for this claim.
        2 => error: String = string,
    }
}

proto_message! {
    /// `NodeUnprepareResourceResponse` (per-claim result).
    NodeUnprepareResourceResponse {
        /// Non-empty when unpreparation failed for this claim.
        1 => error: String = string,
    }
}

proto_message! {
    /// Internal protobuf map entry for `NodePrepareResourcesResponse.claims`.
    PrepareMapEntry {
        /// ResourceClaim UID key.
        1 => key: String = string,
        /// Per-claim preparation result.
        2 => value: Option<NodePrepareResourceResponse> = message,
    }
}

proto_message! {
    /// Internal protobuf map entry for `NodeUnprepareResourcesResponse.claims`.
    UnprepareMapEntry {
        /// ResourceClaim UID key.
        1 => key: String = string,
        /// Per-claim unpreparation result.
        2 => value: Option<NodeUnprepareResourceResponse> = message,
    }
}

/// `NodePrepareResourcesResponse` (`map<string, NodePrepareResourceResponse> claims = 1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodePrepareResourcesResponse {
    /// Results keyed by `ResourceClaim.metadata.uid`.
    pub claims: BTreeMap<String, NodePrepareResourceResponse>,
}

impl Message for NodePrepareResourcesResponse {
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        for (k, v) in &self.claims {
            let entry = PrepareMapEntry {
                key: k.clone(),
                value: Some(v.clone()),
            };
            let bytes = entry.encode_to_vec();
            encode_varint((1u64 << 3) | 2, buf);
            encode_varint(bytes.len() as u64, buf);
            buf.extend_from_slice(&bytes);
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        dec: &mut Decoder<'_>,
    ) -> Result<(), DecodeError> {
        if tag == 1 {
            if wire != WireType::Len {
                return Err(DecodeError::new("unexpected wire type for DRA claims map"));
            }
            let bytes = dec.read_len_delimited()?;
            let entry = PrepareMapEntry::decode(bytes)?;
            self.claims
                .insert(entry.key, entry.value.unwrap_or_default());
            Ok(())
        } else {
            dec.skip(wire)
        }
    }
}

/// `NodeUnprepareResourcesResponse` (`map<string, NodeUnprepareResourceResponse> claims = 1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeUnprepareResourcesResponse {
    /// Results keyed by `ResourceClaim.metadata.uid`.
    pub claims: BTreeMap<String, NodeUnprepareResourceResponse>,
}

impl Message for NodeUnprepareResourcesResponse {
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        for (k, v) in &self.claims {
            let entry = UnprepareMapEntry {
                key: k.clone(),
                value: Some(v.clone()),
            };
            let bytes = entry.encode_to_vec();
            encode_varint((1u64 << 3) | 2, buf);
            encode_varint(bytes.len() as u64, buf);
            buf.extend_from_slice(&bytes);
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        dec: &mut Decoder<'_>,
    ) -> Result<(), DecodeError> {
        if tag == 1 {
            if wire != WireType::Len {
                return Err(DecodeError::new("unexpected wire type for DRA claims map"));
            }
            let bytes = dec.read_len_delimited()?;
            let entry = UnprepareMapEntry::decode(bytes)?;
            self.claims
                .insert(entry.key, entry.value.unwrap_or_default());
            Ok(())
        } else {
            dec.skip(wire)
        }
    }
}

/// Typed DRA kubelet plugin gRPC client over one UDS endpoint.
#[derive(Clone, Debug)]
pub struct DraPluginClient {
    channel: Arc<UdsChannel>,
    version: DraApiVersion,
    timeout: Duration,
}

impl DraPluginClient {
    /// Creates a DRA client for `endpoint` speaking `version`.
    #[must_use]
    pub fn new(endpoint: impl Into<PathBuf>, version: DraApiVersion, timeout: Duration) -> Self {
        Self {
            channel: UdsChannel::new(endpoint),
            version,
            timeout,
        }
    }

    /// Socket path dialed by this client.
    #[must_use]
    pub fn endpoint(&self) -> &Path {
        self.channel.path()
    }

    /// Negotiated DRA API version.
    #[must_use]
    pub const fn api_version(&self) -> DraApiVersion {
        self.version
    }

    /// Calls `DRAPlugin.NodePrepareResources`.
    ///
    /// # Errors
    /// gRPC status on transport or server failure.
    pub async fn node_prepare_resources(
        &self,
        claims: Vec<DraClaim>,
    ) -> Result<NodePrepareResourcesResponse, Status> {
        let req = NodePrepareResourcesRequest { claims };
        self.channel
            .unary(self.version.prepare_method(), &req, self.timeout)
            .await
    }

    /// Calls `DRAPlugin.NodeUnprepareResources`.
    ///
    /// # Errors
    /// gRPC status on transport or server failure.
    pub async fn node_unprepare_resources(
        &self,
        claims: Vec<DraClaim>,
    ) -> Result<NodeUnprepareResourcesResponse, Status> {
        let req = NodeUnprepareResourcesRequest { claims };
        self.channel
            .unary(self.version.unprepare_method(), &req, self.timeout)
            .await
    }

    /// Opens `DRAResourceHealth.NodeWatchResources`. Waits for as long as the
    /// driver takes to answer: gRPC servers send the response headers with the
    /// first report, which may only come when a device changes.
    ///
    /// # Errors
    /// gRPC status on transport or server failure; `UNIMPLEMENTED` when the
    /// driver does not report health.
    pub async fn node_watch_resources(
        &self,
        version: DraHealthVersion,
    ) -> Result<Streaming<NodeWatchResourcesResponse>, Status> {
        let req = NodeWatchResourcesRequest::default();
        self.channel
            .server_streaming(version.watch_method(), &req, Duration::MAX)
            .await
    }
}

/// One registered DRA plugin instance discovered via `plugins_registry`.
#[derive(Clone, Debug)]
pub struct RegisteredDraPlugin {
    /// Driver name (`PluginInfo.name`).
    pub name: String,
    /// gRPC UDS endpoint serving `DRAPlugin`.
    pub endpoint: PathBuf,
    /// Socket in `plugins_registry` that announced this plugin.
    pub registration_socket: PathBuf,
    /// Negotiated service version (`v1` or `v1beta1`).
    pub api_version: DraApiVersion,
    /// Raw `supported_versions` announced in `GetInfo`.
    pub supported_versions: Vec<String>,
    /// Multiplexed client for `NodePrepareResources` / `NodeUnprepareResources`.
    pub client: DraPluginClient,
}

/// Lifecycle notification emitted by [`DraPluginRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DraRegistryEvent {
    /// A DRA plugin registered for `driver`.
    Registered {
        /// DRA driver name.
        driver: String,
        /// Registration socket.
        socket: PathBuf,
    },
    /// A DRA plugin deregistered for `driver`; `remaining` is the number of
    /// plugin sockets still registered for this driver (`0` triggers delayed
    /// `ResourceSlice` wiping in the kubelet).
    Deregistered {
        /// DRA driver name.
        driver: String,
        /// Registration socket.
        socket: PathBuf,
        /// Remaining active plugin instances for `driver`.
        remaining: usize,
    },
}

/// Thread-safe registry of live DRA plugins discovered by [`crate::PluginWatcher`].
///
/// Mirrors upstream `DRAPluginManager`: a single driver name may temporarily
/// have multiple sockets during rolling plugin restarts; lookups return the
/// most recently registered instance.
#[derive(Clone, Debug)]
pub struct DraPluginRegistry {
    drivers: Arc<RwLock<BTreeMap<String, Vec<Arc<RegisteredDraPlugin>>>>>,
    events: broadcast::Sender<DraRegistryEvent>,
}

impl Default for DraPluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DraPluginRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(64);
        Self {
            drivers: Arc::new(RwLock::new(BTreeMap::new())),
            events,
        }
    }

    /// Subscribes to registration/deregistration events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<DraRegistryEvent> {
        self.events.subscribe()
    }

    /// Registers `plugin`, replacing any previous entry with the same
    /// `registration_socket` and appending as the latest instance for its driver.
    pub fn register(&self, plugin: RegisteredDraPlugin) {
        let driver = plugin.name.clone();
        let socket = plugin.registration_socket.clone();
        let entry = Arc::new(plugin);
        {
            let mut map = self
                .drivers
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let list = map.entry(driver.clone()).or_default();
            list.retain(|p| p.registration_socket != socket);
            list.push(entry);
        }
        let _sent = self
            .events
            .send(DraRegistryEvent::Registered { driver, socket });
    }

    /// Deregisters the instance registered through `socket` (or all instances
    /// of `driver` when `socket` is `None`). Returns `true` if anything changed.
    pub fn deregister(&self, driver: &str, socket: Option<&Path>) -> bool {
        let remaining = {
            let mut map = self
                .drivers
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(list) = map.get_mut(driver) else {
                return false;
            };
            let before = list.len();
            match socket {
                Some(s) => list.retain(|p| p.registration_socket != s),
                None => list.clear(),
            }
            if list.len() == before {
                return false;
            }
            let rem = list.len();
            if rem == 0 {
                map.remove(driver);
            }
            rem
        };
        let _sent = self.events.send(DraRegistryEvent::Deregistered {
            driver: driver.to_owned(),
            socket: socket.map_or_else(PathBuf::new, Path::to_path_buf),
            remaining,
        });
        true
    }

    /// Returns the most recently registered plugin for `driver`, if any.
    #[must_use]
    pub fn get(&self, driver: &str) -> Option<Arc<RegisteredDraPlugin>> {
        let map = self
            .drivers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(driver).and_then(|list| list.last()).cloned()
    }

    /// Returns the driver name registered through `socket`, if any.
    #[must_use]
    pub fn driver_for_socket(&self, socket: &Path) -> Option<String> {
        let map = self
            .drivers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (driver, list) in map.iter() {
            if list.iter().any(|p| p.registration_socket == socket) {
                return Some(driver.clone());
            }
        }
        None
    }

    /// Returns all currently registered `(driver, registration_socket)` pairs.
    #[must_use]
    pub fn entries(&self) -> Vec<(String, PathBuf)> {
        let map = self
            .drivers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for (driver, list) in map.iter() {
            for p in list {
                out.push((driver.clone(), p.registration_socket.clone()));
            }
        }
        out
    }

    /// Every registered plugin instance.
    #[must_use]
    pub fn plugins(&self) -> Vec<Arc<RegisteredDraPlugin>> {
        let map = self
            .drivers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.values().flatten().cloned().collect()
    }

    /// Returns true if at least one plugin is registered for `driver`.
    #[must_use]
    pub fn has_driver(&self, driver: &str) -> bool {
        self.get(driver).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dra_version_follows_plugin_advertised_order() {
        let v = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        // Upstream picks the first kubelet-supported service in the plugin's order.
        assert_eq!(
            negotiate_dra_version(&v(&["v1beta1.DRAPlugin", "v1.DRAPlugin"])),
            Some(DraApiVersion::V1Beta1)
        );
        assert_eq!(
            negotiate_dra_version(&v(&["v1.DRAPlugin", "v1beta1.DRAPlugin"])),
            Some(DraApiVersion::V1)
        );
        // Unknown services are skipped, not fatal.
        assert_eq!(
            negotiate_dra_version(&v(&["v2.DRAPlugin", "v1beta1.DRAPlugin"])),
            Some(DraApiVersion::V1Beta1)
        );
        assert_eq!(
            negotiate_dra_version(&v(&["v1beta1.DRAPlugin"])),
            Some(DraApiVersion::V1Beta1)
        );
        assert_eq!(negotiate_dra_version(&v(&["1.0.0"])), None);
        assert_eq!(negotiate_dra_version(&[]), None);
    }

    #[test]
    fn prepare_and_unprepare_responses_roundtrip() {
        let mut prep = NodePrepareResourcesResponse::default();
        prep.claims.insert(
            "claim-uid-1".to_owned(),
            NodePrepareResourceResponse {
                devices: vec![DraDevice {
                    request_names: vec!["req-a".to_owned()],
                    pool_name: "node-1".to_owned(),
                    device_name: "gpu-0".to_owned(),
                    cdi_device_ids: vec!["example.com/gpu=gpu-0".to_owned()],
                    share_id: "share-1".to_owned(),
                }],
                error: String::new(),
            },
        );
        prep.claims.insert(
            "claim-uid-2".to_owned(),
            NodePrepareResourceResponse {
                devices: Vec::new(),
                error: "device busy".to_owned(),
            },
        );
        let decoded = NodePrepareResourcesResponse::decode(&prep.encode_to_vec()).unwrap();
        assert_eq!(decoded, prep);

        let mut unprep = NodeUnprepareResourcesResponse::default();
        unprep.claims.insert(
            "claim-uid-1".to_owned(),
            NodeUnprepareResourceResponse::default(),
        );
        unprep.claims.insert(
            "claim-uid-2".to_owned(),
            NodeUnprepareResourceResponse {
                error: "cleanup error".to_owned(),
            },
        );
        let decoded_unprep =
            NodeUnprepareResourcesResponse::decode(&unprep.encode_to_vec()).unwrap();
        assert_eq!(decoded_unprep, unprep);
    }

    #[test]
    fn registry_supports_multi_socket_rolling_upgrade() {
        let reg = DraPluginRegistry::new();
        let make = |sock: &str, ver: DraApiVersion| RegisteredDraPlugin {
            name: "test.dra.io".to_owned(),
            endpoint: PathBuf::from(sock),
            registration_socket: PathBuf::from(sock),
            api_version: ver,
            supported_versions: vec![ver.service_name().to_owned()],
            client: DraPluginClient::new(sock, ver, DEFAULT_DRA_RPC_TIMEOUT),
        };
        reg.register(make("/tmp/a.sock", DraApiVersion::V1Beta1));
        reg.register(make("/tmp/b.sock", DraApiVersion::V1));
        assert_eq!(
            reg.get("test.dra.io").unwrap().api_version,
            DraApiVersion::V1
        );
        assert!(reg.deregister("test.dra.io", Some(Path::new("/tmp/b.sock"))));
        assert_eq!(
            reg.get("test.dra.io").unwrap().api_version,
            DraApiVersion::V1Beta1
        );
        assert!(reg.deregister("test.dra.io", Some(Path::new("/tmp/a.sock"))));
        assert!(reg.get("test.dra.io").is_none());
    }
}
