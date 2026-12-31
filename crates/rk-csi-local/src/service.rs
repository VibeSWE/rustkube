//! Out-of-process face of the driver: CSI v1 gRPC over a Unix domain socket
//! (`rk-csi-node`'s hyper HTTP/2 server, the same wire stack the kubelet's
//! `CsiNodeClient` speaks) plus a kubelet plugin-registration socket so the
//! kubelet's `PluginWatcher` discovers the built-in driver exactly like a
//! third-party one behind stock `node-driver-registrar`.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use rk_csi_node::csi::{
    GetPluginCapabilitiesRequest, GetPluginInfoRequest, IDENTITY_GET_PLUGIN_CAPABILITIES,
    IDENTITY_GET_PLUGIN_INFO, IDENTITY_PROBE, NODE_EXPAND_VOLUME, NODE_GET_CAPABILITIES,
    NODE_GET_INFO, NODE_GET_VOLUME_STATS, NODE_PUBLISH_VOLUME, NODE_STAGE_VOLUME,
    NODE_UNPUBLISH_VOLUME, NODE_UNSTAGE_VOLUME, NodeGetCapabilitiesRequest, NodeGetInfoRequest,
    ProbeRequest,
};
use rk_csi_node::grpc::UdsChannel;
use rk_csi_node::proto::Message;
use rk_csi_node::registration::{
    CSI_PLUGIN_TYPE, InfoRequest, PluginInfo, REGISTRATION_GET_INFO, REGISTRATION_NOTIFY_STATUS,
    RegistrationStatus, RegistrationStatusResponse,
};
use rk_csi_node::server::{GrpcHandler, GrpcServerHandle, decode_request, serve_uds};
use rk_csi_node::{Code, Status};

use crate::driver::LocalDriver;
use crate::error;
use crate::proto::{
    CONTROLLER_CREATE_SNAPSHOT, CONTROLLER_CREATE_VOLUME, CONTROLLER_DELETE_SNAPSHOT,
    CONTROLLER_DELETE_VOLUME, CONTROLLER_EXPAND_VOLUME, CONTROLLER_GET_CAPABILITIES,
    CONTROLLER_GET_CAPACITY, CONTROLLER_LIST_SNAPSHOTS, CONTROLLER_LIST_VOLUMES,
    CONTROLLER_VALIDATE_VOLUME_CAPABILITIES, ControllerExpandVolumeRequest,
    ControllerExpandVolumeResponse, ControllerGetCapabilitiesRequest,
    ControllerGetCapabilitiesResponse, CreateSnapshotRequest, CreateSnapshotResponse,
    CreateVolumeRequest, CreateVolumeResponse, DeleteSnapshotRequest, DeleteSnapshotResponse,
    DeleteVolumeRequest, DeleteVolumeResponse, GetCapacityRequest, GetCapacityResponse,
    ListSnapshotsRequest, ListSnapshotsResponse, ListVolumesRequest, ListVolumesResponse,
    ValidateVolumeCapabilitiesRequest, ValidateVolumeCapabilitiesResponse,
};

impl LocalDriver {
    /// Runs a synchronous driver operation on Tokio's blocking pool, at
    /// most [`LocalDriverConfig::max_blocking_ops`](crate::LocalDriverConfig)
    /// at a time (the permit travels with the blocking task, so a caller
    /// that gives up does not free a slot before the work ends).
    ///
    /// # Errors
    /// The operation's status; `UNAVAILABLE` once the driver is shutting
    /// down; `INTERNAL` if the blocking task panicked.
    pub async fn run_blocking<T, F>(&self, f: F) -> Result<T, Status>
    where
        T: Send + 'static,
        F: FnOnce(&LocalDriver) -> Result<T, Status> + Send + 'static,
    {
        let permit = Arc::clone(&self.inner.blocking)
            .acquire_owned()
            .await
            .map_err(|_closed| error::status(Code::Unavailable, "driver is shutting down"))?;
        let d = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f(&d)
        })
        .await
        .map_err(|e| error::internal("driver task", e))?
    }

    async fn unary<Req, Resp>(
        &self,
        request: &[u8],
        op: fn(&LocalDriver, &Req) -> Result<Resp, Status>,
    ) -> Result<Vec<u8>, Status>
    where
        Req: Message + Send + 'static,
        Resp: Message + Send + 'static,
    {
        let req: Req = decode_request(request)?;
        self.run_blocking(move |d| op(d, &req))
            .await
            .map(|r| r.encode_to_vec())
    }

    /// Dispatches one CSI v1 unary call (`/csi.v1.<Service>/<Method>`).
    ///
    /// # Errors
    /// The RPC's status; `UNIMPLEMENTED` for unknown methods.
    pub async fn dispatch(&self, method: &str, request: &[u8]) -> Result<Vec<u8>, Status> {
        match method {
            IDENTITY_GET_PLUGIN_INFO => {
                let _req: GetPluginInfoRequest = decode_request(request)?;
                Ok(self.get_plugin_info().encode_to_vec())
            }
            IDENTITY_GET_PLUGIN_CAPABILITIES => {
                let _req: GetPluginCapabilitiesRequest = decode_request(request)?;
                Ok(self.get_plugin_capabilities().encode_to_vec())
            }
            IDENTITY_PROBE => {
                let _req: ProbeRequest = decode_request(request)?;
                Ok(self.probe().encode_to_vec())
            }
            NODE_GET_CAPABILITIES => {
                let _req: NodeGetCapabilitiesRequest = decode_request(request)?;
                Ok(self.node_get_capabilities().encode_to_vec())
            }
            NODE_GET_INFO => {
                let _req: NodeGetInfoRequest = decode_request(request)?;
                Ok(self.node_get_info().encode_to_vec())
            }
            NODE_STAGE_VOLUME => self.unary(request, Self::node_stage_volume).await,
            NODE_UNSTAGE_VOLUME => self.unary(request, Self::node_unstage_volume).await,
            NODE_PUBLISH_VOLUME => self.unary(request, Self::node_publish_volume).await,
            NODE_UNPUBLISH_VOLUME => self.unary(request, Self::node_unpublish_volume).await,
            NODE_GET_VOLUME_STATS => self.unary(request, Self::node_get_volume_stats).await,
            NODE_EXPAND_VOLUME => self.unary(request, Self::node_expand_volume).await,
            CONTROLLER_GET_CAPABILITIES => {
                let _req: ControllerGetCapabilitiesRequest = decode_request(request)?;
                Ok(self.controller_get_capabilities().encode_to_vec())
            }
            CONTROLLER_CREATE_VOLUME => self.unary(request, Self::create_volume).await,
            CONTROLLER_DELETE_VOLUME => self.unary(request, Self::delete_volume).await,
            CONTROLLER_VALIDATE_VOLUME_CAPABILITIES => {
                self.unary(request, Self::validate_volume_capabilities)
                    .await
            }
            CONTROLLER_LIST_VOLUMES => self.unary(request, Self::list_volumes).await,
            CONTROLLER_GET_CAPACITY => self.unary(request, Self::get_capacity).await,
            CONTROLLER_CREATE_SNAPSHOT => self.unary(request, Self::create_snapshot).await,
            CONTROLLER_DELETE_SNAPSHOT => self.unary(request, Self::delete_snapshot).await,
            CONTROLLER_LIST_SNAPSHOTS => self.unary(request, Self::list_snapshots).await,
            CONTROLLER_EXPAND_VOLUME => self.unary(request, Self::controller_expand_volume).await,
            other => Err(error::status(
                Code::Unimplemented,
                format!("unknown method {other}"),
            )),
        }
    }
}

struct Snapshotter(LocalDriver);

impl GrpcHandler for Snapshotter {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match method {
            IDENTITY_GET_PLUGIN_INFO
            | IDENTITY_GET_PLUGIN_CAPABILITIES
            | IDENTITY_PROBE
            | CONTROLLER_GET_CAPABILITIES
            | CONTROLLER_CREATE_SNAPSHOT
            | CONTROLLER_DELETE_SNAPSHOT
            | CONTROLLER_LIST_SNAPSHOTS => self.0.dispatch(method, &request).await,
            _ => Err(error::status(Code::Unimplemented, "snapshotter endpoint")),
        }
    }
}

/// Serve only identity and snapshot RPCs on a private socket shared with a
/// trusted external-snapshotter. Never expose node or volume mutation RPCs.
///
/// # Errors
/// Returns socket bind errors.
pub fn serve_snapshotter(driver: &LocalDriver, path: &Path) -> std::io::Result<ServedDriver> {
    Ok(ServedDriver {
        csi: rk_csi_node::server::serve_uds_with(
            path,
            Arc::new(Snapshotter(driver.clone())),
            rk_csi_node::server::ServeOptions {
                socket_mode: Some(0o600),
                ..Default::default()
            },
        )?,
        registration: None,
    })
}

impl GrpcHandler for LocalDriver {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        self.dispatch(method, &request).await
    }
}

/// Production `pluginregistration.Registration` service for the built-in
/// driver (what stock `node-driver-registrar` does for external drivers).
#[derive(Debug)]
pub struct RegistrationService {
    info: PluginInfo,
    last: Mutex<Option<RegistrationStatus>>,
}

impl RegistrationService {
    /// Announces CSI driver `name` served at `endpoint`.
    #[must_use]
    pub fn new(name: &str, endpoint: &Path) -> Self {
        Self {
            info: PluginInfo {
                r#type: CSI_PLUGIN_TYPE.to_owned(),
                name: name.to_owned(),
                endpoint: endpoint.to_string_lossy().into_owned(),
                supported_versions: vec!["1.0.0".to_owned()],
            },
            last: Mutex::new(None),
        }
    }

    /// The kubelet's last `NotifyRegistrationStatus`.
    #[must_use]
    pub fn last_status(&self) -> Option<RegistrationStatus> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl GrpcHandler for RegistrationService {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match method {
            REGISTRATION_GET_INFO => {
                let _req: InfoRequest = decode_request(&request)?;
                Ok(self.info.encode_to_vec())
            }
            REGISTRATION_NOTIFY_STATUS => {
                let st: RegistrationStatus = decode_request(&request)?;
                *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(st);
                Ok(RegistrationStatusResponse {}.encode_to_vec())
            }
            other => Err(error::status(
                Code::Unimplemented,
                format!("unknown method {other}"),
            )),
        }
    }
}

/// A served driver: the CSI socket and (optionally) its registration
/// socket. Dropping it stops both servers and unlinks the sockets.
#[derive(Debug)]
pub struct ServedDriver {
    csi: GrpcServerHandle,
    registration: Option<(GrpcServerHandle, Arc<RegistrationService>)>,
}

impl ServedDriver {
    /// CSI socket.
    #[must_use]
    pub fn csi_socket(&self) -> &Path {
        self.csi.path()
    }

    /// The registration service, when served.
    #[must_use]
    pub fn registration(&self) -> Option<&RegistrationService> {
        self.registration.as_ref().map(|(_, s)| s.as_ref())
    }

    /// Stops accepting, drains in-flight calls for up to `grace`, then
    /// unlinks the sockets (only if they are still this server's).
    pub async fn shutdown(self, grace: Duration) {
        if let Some((reg, _)) = self.registration {
            reg.shutdown(grace).await;
        }
        self.csi.shutdown(grace).await;
    }
}

/// Serves `driver` on `csi_socket` and, when given, announces it on
/// `registration_socket` (normally
/// `/var/lib/kubelet/plugins_registry/<driver>-reg.sock`).
///
/// # Errors
/// Bind failures.
pub fn serve(
    driver: &LocalDriver,
    csi_socket: &Path,
    registration_socket: Option<&Path>,
) -> std::io::Result<ServedDriver> {
    let csi = serve_uds(csi_socket, Arc::new(driver.clone()))?;
    let registration = match registration_socket {
        Some(p) => {
            let svc = Arc::new(RegistrationService::new(driver.name(), csi_socket));
            Some((serve_uds(p, Arc::clone(&svc))?, svc))
        }
        None => None,
    };
    Ok(ServedDriver { csi, registration })
}

/// CSI v1 Controller client over UDS (the kubelet only needs the Node
/// service, which `rk_csi_node::CsiNodeClient` covers; this is the
/// provisioner / snapshotter / resizer side).
#[derive(Clone, Debug)]
pub struct ControllerClient {
    channel: Arc<UdsChannel>,
    timeout: Duration,
}

macro_rules! controller_rpc {
    ($(#[$m:meta])* $fn:ident, $method:expr, $req:ty, $resp:ty) => {
        $(#[$m])*
        ///
        /// # Errors
        /// gRPC status.
        pub async fn $fn(&self, req: &$req) -> Result<$resp, Status> {
            self.channel.unary($method, req, self.timeout).await
        }
    };
}

impl ControllerClient {
    /// Client for `endpoint` with per-RPC deadline `timeout`.
    #[must_use]
    pub fn new(endpoint: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            channel: UdsChannel::new(endpoint),
            timeout,
        }
    }

    controller_rpc!(
        /// `ControllerGetCapabilities`.
        get_capabilities,
        CONTROLLER_GET_CAPABILITIES,
        ControllerGetCapabilitiesRequest,
        ControllerGetCapabilitiesResponse
    );
    controller_rpc!(
        /// `CreateVolume`.
        create_volume,
        CONTROLLER_CREATE_VOLUME,
        CreateVolumeRequest,
        CreateVolumeResponse
    );
    controller_rpc!(
        /// `DeleteVolume`.
        delete_volume,
        CONTROLLER_DELETE_VOLUME,
        DeleteVolumeRequest,
        DeleteVolumeResponse
    );
    controller_rpc!(
        /// `ValidateVolumeCapabilities`.
        validate_volume_capabilities,
        CONTROLLER_VALIDATE_VOLUME_CAPABILITIES,
        ValidateVolumeCapabilitiesRequest,
        ValidateVolumeCapabilitiesResponse
    );
    controller_rpc!(
        /// `ListVolumes`.
        list_volumes,
        CONTROLLER_LIST_VOLUMES,
        ListVolumesRequest,
        ListVolumesResponse
    );
    controller_rpc!(
        /// `GetCapacity`.
        get_capacity,
        CONTROLLER_GET_CAPACITY,
        GetCapacityRequest,
        GetCapacityResponse
    );
    controller_rpc!(
        /// `CreateSnapshot`.
        create_snapshot,
        CONTROLLER_CREATE_SNAPSHOT,
        CreateSnapshotRequest,
        CreateSnapshotResponse
    );
    controller_rpc!(
        /// `DeleteSnapshot`.
        delete_snapshot,
        CONTROLLER_DELETE_SNAPSHOT,
        DeleteSnapshotRequest,
        DeleteSnapshotResponse
    );
    controller_rpc!(
        /// `ListSnapshots`.
        list_snapshots,
        CONTROLLER_LIST_SNAPSHOTS,
        ListSnapshotsRequest,
        ListSnapshotsResponse
    );
    controller_rpc!(
        /// `ControllerExpandVolume`.
        expand_volume,
        CONTROLLER_EXPAND_VOLUME,
        ControllerExpandVolumeRequest,
        ControllerExpandVolumeResponse
    );
}
