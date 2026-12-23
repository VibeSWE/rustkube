//! Fail-closed non-Linux stub for Dynamic Resource Allocation (DRA).
//!
//! Linux DRA plugins rely on `rk-csi-node` Unix-domain plugin registration and
//! CDI device nodes. On non-Linux hosts, this module keeps [`DraPluginRegistry`]
//! and [`DraManager`] portable while failing closed whenever a pod requires DRA
//! claim preparation.

use std::sync::Arc;

use rk_api_core::core_v1 as v1;
use rk_client_api::{RequestContext, RkClient};

use crate::checkpoint::CheckpointDir;
use crate::config::KubeletConfig;
use crate::devices::DeviceRunOptions;
use crate::error::{Error, ErrorKind, Result, err};

/// Placeholder DRA plugin registry on non-Linux hosts (always empty).
#[derive(Clone, Debug, Default)]
pub struct DraPluginRegistry;

/// Fail-closed DRA manager on non-Linux hosts.
#[derive(Debug)]
pub struct DraManager;

impl DraManager {
    /// Returns `None` unless DRA plugins were explicitly configured.
    #[must_use]
    pub fn from_config(config: &KubeletConfig, _checkpoints: &Arc<CheckpointDir>) -> Option<Self> {
        config.dra_plugins.as_ref().map(|_| Self)
    }

    /// Checkpointed pod UIDs (always empty on non-Linux hosts).
    #[must_use]
    pub fn pod_uids(&self) -> Vec<String> {
        Vec::new()
    }

    /// Prepares DRA claims for `pod`, failing closed if the pod requests any
    /// `resourceClaims`.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Unsupported`] if the pod declares resource claims.
    pub async fn prepare_pod<C: RkClient + ?Sized>(
        &self,
        _client: &C,
        _ctx: &RequestContext,
        pod: &v1::Pod,
    ) -> Result<()> {
        if !pod.spec.resource_claims.is_empty() {
            return Err(err(
                ErrorKind::Unsupported,
                "DRA resourceClaims are not supported on non-Linux hosts",
            ));
        }
        Ok(())
    }

    /// No claim is ever prepared here, so none holds a successor back.
    pub(crate) async fn predecessor_conflict<C: RkClient + ?Sized>(
        &self,
        _client: &C,
        _ctx: &RequestContext,
        _pod: &v1::Pod,
    ) -> Option<Error> {
        None
    }

    /// DRA device health (none on non-Linux hosts).
    pub(crate) fn resource_health(
        &self,
        _pod: &v1::Pod,
        _container: &v1::Container,
    ) -> Vec<v1::ResourceStatus> {
        Vec::new()
    }

    /// Unprepares DRA claims for `uid` (no-op on non-Linux hosts).
    ///
    /// # Errors
    /// Never fails.
    pub async fn unprepare_pod(&self, _uid: &str) -> Result<()> {
        Ok(())
    }

    /// Applies DRA container options (fails closed if the container references
    /// resource claims).
    ///
    /// # Errors
    /// Returns [`ErrorKind::Unsupported`] if the container requests DRA claims.
    pub async fn apply_container_options(
        &self,
        opts: DeviceRunOptions,
        _pod: &v1::Pod,
        container: &v1::Container,
    ) -> Result<DeviceRunOptions> {
        if container
            .resources
            .claims
            .as_ref()
            .is_some_and(|c| !c.is_empty())
        {
            return Err(err(
                ErrorKind::Unsupported,
                "DRA container resource claims are not supported on non-Linux hosts",
            ));
        }
        Ok(opts)
    }
}
