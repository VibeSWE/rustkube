//! Typed CSI v1 Identity/Node and kubelet plugin-registration clients.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::csi::{
    GetPluginCapabilitiesRequest, GetPluginCapabilitiesResponse, GetPluginInfoRequest,
    GetPluginInfoResponse, IDENTITY_GET_PLUGIN_CAPABILITIES, IDENTITY_GET_PLUGIN_INFO,
    IDENTITY_PROBE, NODE_EXPAND_VOLUME, NODE_GET_CAPABILITIES, NODE_GET_INFO,
    NODE_GET_VOLUME_STATS, NODE_PUBLISH_VOLUME, NODE_STAGE_VOLUME, NODE_UNPUBLISH_VOLUME,
    NODE_UNSTAGE_VOLUME, NodeExpandVolumeRequest, NodeExpandVolumeResponse,
    NodeGetCapabilitiesRequest, NodeGetCapabilitiesResponse, NodeGetInfoRequest,
    NodeGetInfoResponse, NodeGetVolumeStatsRequest, NodeGetVolumeStatsResponse,
    NodePublishVolumeRequest, NodePublishVolumeResponse, NodeStageVolumeRequest,
    NodeStageVolumeResponse, NodeUnpublishVolumeRequest, NodeUnpublishVolumeResponse,
    NodeUnstageVolumeRequest, NodeUnstageVolumeResponse, ProbeRequest, ProbeResponse,
};
use crate::grpc::UdsChannel;
use crate::proto::Message;
use crate::registration::{
    InfoRequest, PluginInfo, REGISTRATION_GET_INFO, REGISTRATION_NOTIFY_STATUS, RegistrationStatus,
    RegistrationStatusResponse,
};
use crate::status::Status;

/// Default per-RPC deadline for control RPCs (upstream `csiTimeout` is 2m for
/// stage/publish; identity calls use much shorter budgets).
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(120);

/// CSI v1 Identity + Node client over one UDS endpoint. Cheap to clone; all
/// clones multiplex one HTTP/2 connection.
#[derive(Clone, Debug)]
pub struct CsiNodeClient {
    channel: Arc<UdsChannel>,
    timeout: Duration,
}

impl CsiNodeClient {
    /// Client for the CSI socket at `endpoint` (dialled lazily) with
    /// per-RPC deadline `timeout`.
    #[must_use]
    pub fn new(endpoint: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            channel: UdsChannel::new(endpoint),
            timeout,
        }
    }

    /// The same connection with a different per-RPC deadline.
    #[must_use]
    pub fn with_timeout(&self, timeout: Duration) -> Self {
        Self {
            channel: Arc::clone(&self.channel),
            timeout,
        }
    }

    /// Endpoint path.
    #[must_use]
    pub fn endpoint(&self) -> &Path {
        self.channel.path()
    }

    /// Per-RPC deadline.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn call<Req: Message, Resp: Message>(
        &self,
        method: &str,
        req: &Req,
    ) -> Result<Resp, Status> {
        self.channel.unary(method, req, self.timeout).await
    }

    /// `Identity.GetPluginInfo`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn get_plugin_info(&self) -> Result<GetPluginInfoResponse, Status> {
        self.call(IDENTITY_GET_PLUGIN_INFO, &GetPluginInfoRequest {})
            .await
    }

    /// `Identity.GetPluginCapabilities`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn get_plugin_capabilities(&self) -> Result<GetPluginCapabilitiesResponse, Status> {
        self.call(
            IDENTITY_GET_PLUGIN_CAPABILITIES,
            &GetPluginCapabilitiesRequest {},
        )
        .await
    }

    /// `Identity.Probe`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn probe(&self) -> Result<ProbeResponse, Status> {
        self.call(IDENTITY_PROBE, &ProbeRequest {}).await
    }

    /// `Node.NodeGetCapabilities`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn node_get_capabilities(&self) -> Result<NodeGetCapabilitiesResponse, Status> {
        self.call(NODE_GET_CAPABILITIES, &NodeGetCapabilitiesRequest {})
            .await
    }

    /// `Node.NodeGetInfo`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn node_get_info(&self) -> Result<NodeGetInfoResponse, Status> {
        self.call(NODE_GET_INFO, &NodeGetInfoRequest {}).await
    }

    /// `Node.NodeStageVolume`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn node_stage_volume(
        &self,
        req: &NodeStageVolumeRequest,
    ) -> Result<NodeStageVolumeResponse, Status> {
        self.call(NODE_STAGE_VOLUME, req).await
    }

    /// `Node.NodeUnstageVolume`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn node_unstage_volume(
        &self,
        req: &NodeUnstageVolumeRequest,
    ) -> Result<NodeUnstageVolumeResponse, Status> {
        self.call(NODE_UNSTAGE_VOLUME, req).await
    }

    /// `Node.NodePublishVolume`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn node_publish_volume(
        &self,
        req: &NodePublishVolumeRequest,
    ) -> Result<NodePublishVolumeResponse, Status> {
        self.call(NODE_PUBLISH_VOLUME, req).await
    }

    /// `Node.NodeUnpublishVolume`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn node_unpublish_volume(
        &self,
        req: &NodeUnpublishVolumeRequest,
    ) -> Result<NodeUnpublishVolumeResponse, Status> {
        self.call(NODE_UNPUBLISH_VOLUME, req).await
    }

    /// `Node.NodeGetVolumeStats`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn node_get_volume_stats(
        &self,
        req: &NodeGetVolumeStatsRequest,
    ) -> Result<NodeGetVolumeStatsResponse, Status> {
        self.call(NODE_GET_VOLUME_STATS, req).await
    }

    /// `Node.NodeExpandVolume`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn node_expand_volume(
        &self,
        req: &NodeExpandVolumeRequest,
    ) -> Result<NodeExpandVolumeResponse, Status> {
        self.call(NODE_EXPAND_VOLUME, req).await
    }
}

/// Client for a plugin's kubelet registration socket.
#[derive(Clone, Debug)]
pub struct RegistrationClient {
    channel: Arc<UdsChannel>,
    timeout: Duration,
}

impl RegistrationClient {
    /// Client for the registration socket at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            channel: UdsChannel::new(path),
            timeout,
        }
    }

    /// `Registration.GetInfo`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn get_info(&self) -> Result<PluginInfo, Status> {
        self.channel
            .unary(REGISTRATION_GET_INFO, &InfoRequest {}, self.timeout)
            .await
    }

    /// `Registration.NotifyRegistrationStatus`.
    ///
    /// # Errors
    /// gRPC status.
    pub async fn notify_registration_status(
        &self,
        registered: bool,
        error: &str,
    ) -> Result<(), Status> {
        let req = RegistrationStatus {
            plugin_registered: registered,
            error: error.to_owned(),
        };
        self.channel
            .unary::<_, RegistrationStatusResponse>(REGISTRATION_NOTIFY_STATUS, &req, self.timeout)
            .await
            .map(drop)
    }
}
