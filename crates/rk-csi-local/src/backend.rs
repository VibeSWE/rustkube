//! In-process adapter to the kubelet volume manager: [`LocalDriver`]
//! implements `rk_volume_manager::VolumeBackend` directly (no socket, no
//! gRPC encode/decode), and [`HybridBackend`] routes the built-in driver's
//! names in-process while every other CSI driver keeps going through
//! `rk-csi-node`'s plugin registry (`CsiRegistryBackend`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rk_csi_node::csi::{
    NodeExpandVolumeRequest, NodePublishVolumeRequest, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
};
use rk_csi_node::{Code, NodeCapabilities, Status};
use rk_volume_manager::VolumeBackend;

use crate::driver::LocalDriver;
use crate::error;

impl LocalDriver {
    fn check_name(&self, driver: &str) -> Result<(), Status> {
        if driver == self.name() {
            Ok(())
        } else {
            Err(error::status(
                Code::Unavailable,
                format!(
                    "driver {driver} is not served by the built-in {}",
                    self.name()
                ),
            ))
        }
    }
}

impl VolumeBackend for LocalDriver {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.check_name(driver)?;
        Ok(NodeCapabilities::from_response(
            &self.node_get_capabilities(),
        ))
    }

    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        if driver != self.name() {
            return None;
        }
        self.symlink_publication_source(volume_id, target)
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.check_name(driver)?;
        self.run_blocking(move |d| d.node_stage_volume(&req).map(drop))
            .await
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.check_name(driver)?;
        self.run_blocking(move |d| d.node_unstage_volume(&req).map(drop))
            .await
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.check_name(driver)?;
        self.run_blocking(move |d| d.node_publish_volume(&req).map(drop))
            .await
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.check_name(driver)?;
        self.run_blocking(move |d| d.node_unpublish_volume(&req).map(drop))
            .await
    }

    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        self.check_name(driver)?;
        self.run_blocking(move |d| d.node_expand_volume(&req).map(|r| r.capacity_bytes))
            .await
    }
}

/// Routes the built-in driver in-process and everything else to
/// `fallback` (normally `rk_volume_manager::CsiRegistryBackend`).
#[derive(Clone, Debug)]
pub struct HybridBackend<B> {
    local: Option<LocalDriver>,
    names: BTreeSet<String>,
    /// Why the built-in driver is not served in-process (when `local` is
    /// `None`): surfaced on a request naming it instead of falling through
    /// to the external plugin registry.
    local_error: Option<String>,
    fallback: B,
}

impl<B: VolumeBackend> HybridBackend<B> {
    /// `local` answers for its own name; `fallback` for the rest.
    #[must_use]
    pub fn new(local: LocalDriver, fallback: B) -> Self {
        let names = BTreeSet::from([local.name().to_owned()]);
        Self {
            local: Some(local),
            names,
            local_error: None,
            fallback,
        }
    }

    /// No built-in driver: `local_name` (when given) is answered with
    /// `Unavailable` carrying `reason`, and every other driver goes to
    /// `fallback` (so external CSI drivers work even when the built-in local
    /// driver is disabled or failed to open).
    #[must_use]
    pub fn without_local(
        local_name: impl Into<String>,
        reason: impl Into<String>,
        fallback: B,
    ) -> Self {
        Self {
            local: None,
            names: BTreeSet::from([local_name.into()]),
            local_error: Some(reason.into()),
            fallback,
        }
    }

    /// The built-in driver, when one is served in-process.
    #[must_use]
    pub fn local(&self) -> Option<&LocalDriver> {
        self.local.as_ref()
    }

    /// The fallback backend.
    #[must_use]
    pub fn fallback(&self) -> &B {
        &self.fallback
    }

    fn is_local(&self, driver: &str) -> bool {
        self.names.contains(driver)
    }

    fn local_unavailable(&self, driver: &str) -> Status {
        Status::new(
            Code::Unavailable,
            self.local_error.clone().unwrap_or_else(|| {
                format!("the built-in CSI driver {driver} is not served on this node")
            }),
        )
    }
}

impl<B: VolumeBackend> VolumeBackend for HybridBackend<B> {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        if self.is_local(driver) {
            let Some(local) = &self.local else {
                return Err(self.local_unavailable(driver));
            };
            local.node_capabilities(driver).await
        } else {
            self.fallback.node_capabilities(driver).await
        }
    }

    /// The built-in driver answers from its own publication record; every
    /// other driver from the fallback (none publishes by symlink today).
    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        if self.is_local(driver) {
            VolumeBackend::publication_link(self.local()?, driver, volume_id, target)
        } else {
            self.fallback.publication_link(driver, volume_id, target)
        }
    }

    fn allows_directory_publication(&self, driver: &str) -> bool {
        if self.is_local(driver) {
            self.local()
                .is_some_and(|l| VolumeBackend::allows_directory_publication(l, driver))
        } else {
            self.fallback.allows_directory_publication(driver)
        }
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        if self.is_local(driver) {
            let Some(local) = &self.local else {
                return Err(self.local_unavailable(driver));
            };
            VolumeBackend::node_stage_volume(local, driver, req).await
        } else {
            self.fallback.node_stage_volume(driver, req).await
        }
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        if self.is_local(driver) {
            let Some(local) = &self.local else {
                return Err(self.local_unavailable(driver));
            };
            VolumeBackend::node_unstage_volume(local, driver, req).await
        } else {
            self.fallback.node_unstage_volume(driver, req).await
        }
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        if self.is_local(driver) {
            let Some(local) = &self.local else {
                return Err(self.local_unavailable(driver));
            };
            VolumeBackend::node_publish_volume(local, driver, req).await
        } else {
            self.fallback.node_publish_volume(driver, req).await
        }
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        if self.is_local(driver) {
            let Some(local) = &self.local else {
                return Err(self.local_unavailable(driver));
            };
            VolumeBackend::node_unpublish_volume(local, driver, req).await
        } else {
            self.fallback.node_unpublish_volume(driver, req).await
        }
    }

    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        if self.is_local(driver) {
            let Some(local) = &self.local else {
                return Err(self.local_unavailable(driver));
            };
            VolumeBackend::node_expand_volume(local, driver, req).await
        } else {
            self.fallback.node_expand_volume(driver, req).await
        }
    }
}
