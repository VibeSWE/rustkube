//! Fail-closed non-Linux stub for kubelet device plugins.
//!
//! Linux kubelet device plugins rely on Linux character/block device nodes and
//! Unix-domain registration sockets (`rk-device-plugin`). On non-Linux hosts,
//! this module keeps the shared configuration/runtime types portable while
//! refusing any device plugin allocation (fail closed).

use std::io;
use std::sync::Arc;

use rk_api_core::core_v1 as v1;

use crate::checkpoint::CheckpointDir;
use crate::error::{ErrorKind, Result, err};
use crate::runtime::{DeviceMapping, Mount};

/// Upstream admission reason for every device allocation failure.
pub const REASON_UNEXPECTED_ADMISSION: &str = "UnexpectedAdmissionError";
/// Node event reason when the device-plugin service starts, stops or fails.
pub const REASON_DEVICE_PLUGIN_SERVICE: &str = "DevicePluginService";

/// A bind mount requested by a device/CDI plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginMount {
    /// Host path, as the plugin gave it.
    pub host_path: String,
    /// Absolute path in the container.
    pub container_path: String,
    /// Read-only bind.
    pub read_only: bool,
}

/// Container runtime options contributed by device/DRA plugins.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceRunOptions {
    /// Device node mappings.
    pub devices: Vec<DeviceMapping>,
    /// Extra plugin bind mounts.
    pub mounts: Vec<PluginMount>,
    /// Extra plugin environment variables.
    pub envs: Vec<(String, String)>,
    /// Warnings to report once.
    pub warnings: Vec<String>,
}

/// Host factory for device plugins (unsupported on non-Linux hosts).
pub trait DevicePluginHost: Send + Sync + 'static {
    /// Starts serving device plugins (always fails closed on non-Linux hosts).
    ///
    /// # Errors
    /// Always returns `Unsupported` on non-Linux hosts.
    fn start(&self) -> io::Result<Arc<dyn DevicePlugins>>;
}

/// Device plugin registry interface (empty on non-Linux hosts).
pub trait DevicePlugins: Send + Sync + 'static {}

/// Handle to a configured device-plugin host.
#[derive(Clone)]
pub struct DevicePluginsHandle(pub Arc<dyn DevicePluginHost>);

impl core::fmt::Debug for DevicePluginsHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DevicePluginsHandle")
    }
}

/// What [`PluginSwitch::follow`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwitchChange {
    /// No transition occurred.
    None,
    /// The service started.
    Started,
    /// The service stopped.
    Stopped,
    /// The service could not start.
    Failed(String),
}

/// Fail-closed device plugin switch on non-Linux hosts.
pub struct PluginSwitch {
    _host: Arc<dyn DevicePluginHost>,
}

impl core::fmt::Debug for PluginSwitch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PluginSwitch")
            .field("running", &false)
            .finish()
    }
}

impl PluginSwitch {
    /// Creates a stopped switch.
    #[must_use]
    pub fn new(host: Arc<dyn DevicePluginHost>) -> Self {
        Self { _host: host }
    }

    /// Always refuses device plugin startup on non-Linux hosts.
    #[must_use]
    pub fn follow(&self, capable: Option<bool>) -> SwitchChange {
        if capable == Some(true) {
            SwitchChange::Failed("device plugins are not supported on non-Linux hosts".to_owned())
        } else {
            SwitchChange::None
        }
    }
}

impl DevicePlugins for PluginSwitch {}

/// Failure of device admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceAdmitError {
    /// Permanent rejection: `(reason, message)`.
    Rejected(String, String),
    /// Checkpoint persistence failed.
    Persist(String),
}

/// Pending admission guard (always fails closed on non-Linux hosts).
#[derive(Debug)]
pub struct PendingAdmission;

impl PendingAdmission {
    /// Refuses allocation on non-Linux hosts.
    ///
    /// # Errors
    /// Always returns [`DeviceAdmitError::Rejected`].
    pub async fn allocate(self) -> std::result::Result<(), DeviceAdmitError> {
        Err(DeviceAdmitError::Rejected(
            REASON_UNEXPECTED_ADMISSION.to_owned(),
            "device plugins are not supported on non-Linux hosts".to_owned(),
        ))
    }
}

/// Fail-closed device manager on non-Linux hosts.
#[derive(Debug)]
pub struct DeviceManager;

impl DeviceManager {
    /// Constructs a fail-closed device manager stub.
    #[must_use]
    pub fn new(
        _plugins: Arc<dyn DevicePlugins>,
        _checkpoints: Arc<CheckpointDir>,
        _known_uids: Vec<String>,
    ) -> Self {
        Self
    }

    /// Former node resources (always empty on non-Linux hosts).
    #[must_use]
    pub fn former_node_resources(_checkpoints: &CheckpointDir) -> Vec<(String, usize, usize)> {
        Vec::new()
    }

    /// Adopts node resources (no-op on non-Linux hosts).
    pub fn adopt_node_resources(&self, _node: &v1::Node) {}

    /// Syncs registered plugins (no-op on non-Linux hosts).
    ///
    /// # Errors
    /// Never fails.
    pub fn sync_registered(&self) -> Result<()> {
        Ok(())
    }

    /// Advertised device resources (always empty on non-Linux hosts).
    #[must_use]
    pub fn node_resources(&self) -> Vec<(String, usize, usize)> {
        Vec::new()
    }

    /// Checkpointed pod UIDs (always empty on non-Linux hosts).
    #[must_use]
    pub fn uids(&self) -> Vec<String> {
        Vec::new()
    }

    /// Removes a pod's device allocations (no-op on non-Linux hosts).
    ///
    /// # Errors
    /// Never fails.
    pub fn remove_pod(&self, _uid: &str) -> Result<()> {
        Ok(())
    }

    /// Deactivates a pod's device allocations (no-op on non-Linux hosts).
    pub fn deactivate(&self, _uid: &str) {}

    /// Whether a pod is waiting for devices (always `false`).
    #[must_use]
    pub fn waiting_for_devices(&self, _pod: &v1::Pod) -> bool {
        false
    }

    /// Device health (none on non-Linux hosts).
    pub(crate) fn resource_health(
        &self,
        _pod: &v1::Pod,
        _container: &v1::Container,
    ) -> Vec<v1::ResourceStatus> {
        Vec::new()
    }

    /// Unknown extended resource requests (always empty).
    #[must_use]
    pub fn unknown_requests<'a>(&self, _pod: &'a v1::Pod) -> Vec<&'a str> {
        Vec::new()
    }

    /// Begins pod admission.
    pub async fn begin_admission(&self, _pod: &v1::Pod) -> PendingAdmission {
        PendingAdmission
    }

    /// Resolves container device options (always empty unless requested).
    ///
    /// # Errors
    /// Never fails on empty allocations.
    pub async fn run_options(
        &self,
        _pod: &v1::Pod,
        _container: &v1::Container,
    ) -> std::result::Result<DeviceRunOptions, String> {
        Ok(DeviceRunOptions::default())
    }
}

/// Prepends plugin environment variables before container environment variables.
#[must_use]
pub fn with_plugin_env(
    plugin_envs: Vec<(String, String)>,
    mut container_envs: Vec<(String, String)>,
) -> Vec<(String, String)> {
    if plugin_envs.is_empty() {
        return container_envs;
    }
    let mut out = plugin_envs;
    out.append(&mut container_envs);
    out
}

/// Rejects plugin host mounts on non-Linux hosts (fail closed).
///
/// # Errors
/// Returns [`ErrorKind::Unsupported`] whenever `plugin_mounts` is non-empty.
pub async fn with_plugin_mounts_async(
    plugin_mounts: Vec<PluginMount>,
    container_mounts: Vec<Mount>,
) -> Result<Vec<Mount>> {
    if !plugin_mounts.is_empty() {
        return Err(err(
            ErrorKind::Unsupported,
            "device plugin mounts are not supported on non-Linux hosts",
        ));
    }
    Ok(container_mounts)
}
