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

    /// Whether `driver` is permitted to publish a volume as an ordinary
    /// directory at `target_path` without creating a kernel mount point (for
    /// example, the upstream Kubernetes CSI mock driver creates `target_path`
    /// and returns OK without calling `mount(2)`).
    ///
    /// Built-in local drivers keep the default `false` (strict mount or
    /// declared-symlink enforcement); external gRPC CSI drivers registered
    /// through [`CsiRegistryBackend`] override this to `true` while still
    /// verifying mount-ID and inode identity (`RootKind::Mount` vs
    /// `RootKind::Directory`) and rejecting unreported symlinks.
    fn allows_directory_publication(&self, driver: &str) -> bool {
        let _ = driver;
        false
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
    /// The manager's actual CSI root (`<kubelet_root>/csi` in this server):
    /// when set, requests to a driver registered with the legacy
    /// `/var/lib/kubelet` layout are rewritten from these actual paths to
    /// that logical layout, which external driver pods bind in their own
    /// mount namespace.
    legacy_kubelet_root: Option<PathBuf>,
}

impl CsiRegistryBackend {
    /// Backend over `registry` using each driver's configured RPC deadline.
    #[must_use]
    pub fn new(registry: CsiPluginRegistry) -> Self {
        Self {
            registry,
            timeout: None,
            legacy_kubelet_root: None,
        }
    }

    /// Overrides the per-RPC deadline for volume operations.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Enables translation of the manager's actual CSI root to the upstream
    /// `/var/lib/kubelet` namespace for drivers registered from a legacy
    /// `/var/lib/kubelet/...` endpoint.
    #[must_use]
    pub fn with_legacy_kubelet_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.legacy_kubelet_root = Some(root.into());
        self
    }

    /// Rewrites `path` for `driver` when both the driver uses the legacy
    /// `/var/lib/kubelet` layout and `path` is under this manager's actual
    /// CSI root.
    fn plugin_path(&self, driver: &RegisteredCsiDriver, path: &mut String) {
        if !driver.legacy_kubelet_paths {
            return;
        }
        let Some(root) = &self.legacy_kubelet_root else {
            return;
        };
        let Ok(rest) = Path::new(path.as_str()).strip_prefix(root) else {
            return;
        };
        *path = Path::new("/var/lib/kubelet")
            .join(rest)
            .to_string_lossy()
            .into_owned();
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

    fn client_for(&self, d: &RegisteredCsiDriver) -> rk_csi_node::CsiNodeClient {
        match self.timeout {
            Some(t) => d.client.with_timeout(t),
            None => d.client.clone(),
        }
    }
}

impl VolumeBackend for CsiRegistryBackend {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        // Registration cached the capabilities; avoid an RPC per volume.
        Ok(self.driver(driver)?.capabilities)
    }

    fn allows_directory_publication(&self, _driver: &str) -> bool {
        true
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        mut req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        let d = self.driver(driver)?;
        self.plugin_path(&d, &mut req.staging_target_path);
        self.client_for(&d).node_stage_volume(&req).await.map(drop)
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        mut req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        let d = self.driver(driver)?;
        self.plugin_path(&d, &mut req.staging_target_path);
        self.client_for(&d)
            .node_unstage_volume(&req)
            .await
            .map(drop)
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        mut req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        let d = self.driver(driver)?;
        self.plugin_path(&d, &mut req.staging_target_path);
        self.plugin_path(&d, &mut req.target_path);
        self.client_for(&d)
            .node_publish_volume(&req)
            .await
            .map(drop)
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        mut req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        let d = self.driver(driver)?;
        self.plugin_path(&d, &mut req.target_path);
        self.client_for(&d)
            .node_unpublish_volume(&req)
            .await
            .map(drop)
    }

    async fn node_expand_volume(
        &self,
        driver: &str,
        mut req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        let d = self.driver(driver)?;
        self.plugin_path(&d, &mut req.volume_path);
        self.plugin_path(&d, &mut req.staging_target_path);
        self.client_for(&d)
            .node_expand_volume(&req)
            .await
            .map(|r| r.capacity_bytes)
    }
}
