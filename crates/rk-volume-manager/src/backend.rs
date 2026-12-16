//! The CSI operation seam between the reconciler and real drivers.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rk_csi_node::csi::{
    NodeExpandVolumeRequest, NodePublishVolumeRequest, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
};
use rk_csi_node::{Code, CsiPluginRegistry, NodeCapabilities, RegisteredCsiDriver, Status};

use crate::types::{CsiVolumeSpec, PodUid};

/// The CSI operation [`VolumeBackend::refresh_spec`] is asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CsiOperation {
    /// `NodeStageVolume` on behalf of these desired pods (the stage's
    /// consumers).
    Stage {
        /// Pods the stage is for.
        consumers: Vec<PodUid>,
    },
    /// `NodePublishVolume` into this pod.
    Publish {
        /// Pod the publication is for.
        pod: PodUid,
        /// Refresh of a confirmed live publication, independent of
        /// the first device use gate.
        live: bool,
    },
}

/// CSI node operations used by the volume manager.
///
/// Implementations must be idempotent per the CSI spec (the reconciler
/// re-issues calls whose outcome is uncertain after timeouts or crashes).
/// [`CsiRegistryBackend`] is the production implementation; tests plug in
/// fault-injecting fakes.
pub trait VolumeBackend: Send + Sync + 'static {
    /// `NodeGetCapabilities` of `driver` (`UNAVAILABLE` while unregistered).
    fn node_capabilities(
        &self,
        driver: &str,
    ) -> impl Future<Output = Result<NodeCapabilities, Status>> + Send;

    /// `NodeStageVolume`.
    fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> impl Future<Output = Result<(), Status>> + Send;

    /// `NodeUnstageVolume`.
    fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> impl Future<Output = Result<(), Status>> + Send;

    /// `NodePublishVolume`.
    fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> impl Future<Output = Result<(), Status>> + Send;

    /// `NodeUnpublishVolume`.
    fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> impl Future<Output = Result<(), Status>> + Send;

    /// Re-derives `spec` from current state immediately before `op` runs
    /// (upstream re-reads the PV, its node affinity, the `CSIDriver`
    /// `fsGroupPolicy` and the node secrets inside every mount operation,
    /// never from the plan that queued it): `Ok(Some(spec))` replaces the
    /// planned spec for this attempt only, `Ok(None)` keeps it. An error
    /// holds the operation before anything is written or sent; it is
    /// retried with the usual back-off, so it must be `UNAVAILABLE`-like
    /// and carry no secret. The default keeps every spec.
    fn refresh_spec(
        &self,
        op: CsiOperation,
        spec: &CsiVolumeSpec,
    ) -> impl Future<Output = Result<Option<CsiVolumeSpec>, Status>> + Send {
        let _ = (op, spec);
        core::future::ready(Ok(None))
    }

    /// The source of `driver`'s symlink publication of `volume_id` at
    /// `target`, when the driver itself publishes by symlink and records
    /// that publication (rc17 audit2 RC16FC-05-J-capture): a target that is
    /// a symlink is captured as the publication only when its text is
    /// exactly this source. The default (`None`: no driver publishes by
    /// symlink) refuses every symlink; mount publications are verified
    /// against the mount table instead. Called on the blocking pool.
    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        let _ = (driver, volume_id, target);
        None
    }

    /// `NodeExpandVolume`, returning the driver-reported
    /// `capacity_bytes` (`0`: not reported). Only called for drivers that
    /// advertise `EXPAND_VOLUME`. The default answers `UNIMPLEMENTED`
    /// without contacting any driver (backends that never expand).
    fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> impl Future<Output = Result<i64, Status>> + Send {
        let detail = format!(
            "NodeExpandVolume of volume {} (driver {driver}) is not supported by this backend",
            req.volume_id
        );
        core::future::ready(Err(Status::new(Code::Unimplemented, detail)))
    }
}

/// [`VolumeBackend`] over drivers registered by `rk-csi-node`'s
/// `PluginWatcher`.
#[derive(Clone, Debug)]
pub struct CsiRegistryBackend {
    registry: CsiPluginRegistry,
    timeout: Option<Duration>,
}

impl CsiRegistryBackend {
    /// Backend over `registry` using each driver's configured RPC deadline.
    #[must_use]
    pub fn new(registry: CsiPluginRegistry) -> Self {
        Self {
            registry,
            timeout: None,
        }
    }

    /// Overrides the per-RPC deadline for volume operations.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The registry.
    #[must_use]
    pub fn registry(&self) -> &CsiPluginRegistry {
        &self.registry
    }

    fn driver(&self, name: &str) -> Result<std::sync::Arc<RegisteredCsiDriver>, Status> {
        self.registry.get(name).ok_or_else(|| {
            Status::new(
                Code::Unavailable,
                format!("driver name {name} not found in the list of registered CSI drivers"),
            )
        })
    }

    fn client(&self, name: &str) -> Result<rk_csi_node::CsiNodeClient, Status> {
        let d = self.driver(name)?;
        Ok(match self.timeout {
            Some(t) => d.client.with_timeout(t),
            None => d.client.clone(),
        })
    }
}

impl VolumeBackend for CsiRegistryBackend {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        // Registration cached the capabilities; avoid an RPC per volume.
        Ok(self.driver(driver)?.capabilities)
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.client(driver)?.node_stage_volume(&req).await.map(drop)
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.client(driver)?
            .node_unstage_volume(&req)
            .await
            .map(drop)
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.client(driver)?
            .node_publish_volume(&req)
            .await
            .map(drop)
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.client(driver)?
            .node_unpublish_volume(&req)
            .await
            .map(drop)
    }

    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        self.client(driver)?
            .node_expand_volume(&req)
            .await
            .map(|r| r.capacity_bytes)
    }
}
