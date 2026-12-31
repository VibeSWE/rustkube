//! The device-plugin service follows the runtime (F-300): [`PluginSwitch`]
//! starts the registration service (`kubelet.sock`) once the runtime says
//! it creates device nodes, and drops it (every plugin session ends, the
//! socket is unlinked) when a later runtime says it cannot, as after a
//! runtime restart onto older bytes. The kubelet re-asks on every health
//! check, so a runtime restarted onto newer bytes starts it too.
//!
//! While it is stopped no resource is served: a pod requesting a resource
//! registered before (the checkpoint keeps the names) is rejected at
//! admission, and a container needing its checkpointed devices fails with
//! `CreateContainerConfigError` until the service runs again. Running
//! containers keep their devices.

use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rk_device_plugin::WatchedPlugins;
use rk_device_plugin::api::{ContainerAllocateResponse, ContainerPreferredAllocationRequest};
use tokio::sync::watch;

use super::{DeviceCall, DevicePlugins, PluginResource};

/// Starts the device-plugin registration service.
pub trait DevicePluginHost: Send + Sync + 'static {
    /// Starts serving; the service stops when the returned value is dropped.
    ///
    /// # Errors
    /// The service cannot start (directory, socket). `AddrInUse` and
    /// `WouldBlock` indicate another listener owns the registration path.
    fn start(&self) -> io::Result<Arc<dyn DevicePlugins>>;

    /// Also serves the plugins the kubelet's plugin watcher finds, from the
    /// next [`Self::start`] on.
    fn serve_watched(&self, _watched: WatchedPlugins) {}
}

/// [`DevicePluginHost`] over a device-plugin directory.
#[derive(Debug)]
pub(super) struct ServedDir {
    pub(super) config: rk_device_plugin::DevicePluginConfig,
    pub(super) watched: OnceLock<WatchedPlugins>,
}

impl DevicePluginHost for ServedDir {
    fn start(&self) -> io::Result<Arc<dyn DevicePlugins>> {
        match rk_device_plugin::DevicePluginManager::start(self.config.clone()) {
            Ok(m) => {
                if let Some(watched) = self.watched.get() {
                    m.serve_watched(watched);
                }
                Ok(Arc::new(m))
            }
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!(
                    "cannot serve device plugins in {}: {e}",
                    self.config.dir.display()
                ),
            )),
        }
    }

    fn serve_watched(&self, watched: WatchedPlugins) {
        // Set once, while the kubelet is put together.
        let _set = self.watched.set(watched);
    }
}

/// What [`PluginSwitch::follow`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwitchChange {
    /// Nothing (or a start failure already reported).
    None,
    /// The service started.
    Started,
    /// The service stopped: the runtime cannot create device nodes.
    Stopped,
    /// The service could not start (reported once per distinct error).
    Failed(String),
}

#[derive(Default)]
struct SwitchState {
    running: Option<Arc<dyn DevicePlugins>>,
    failed: Option<String>,
    foreign_listener: bool,
}

/// The device plugins while the service runs, none otherwise.
pub struct PluginSwitch {
    host: Arc<dyn DevicePluginHost>,
    state: Mutex<SwitchState>,
    /// Bumped when the service starts or stops.
    switched: watch::Sender<u64>,
}

impl core::fmt::Debug for PluginSwitch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PluginSwitch")
            .field("running", &self.is_running())
            .finish_non_exhaustive()
    }
}

#[cold]
#[inline(never)]
fn stopped() -> String {
    "the device plugin service is stopped: the container runtime cannot create device nodes"
        .to_owned()
}

impl PluginSwitch {
    /// Stopped until [`Self::follow`] sees a capable runtime.
    #[must_use]
    pub fn new(host: Arc<dyn DevicePluginHost>) -> Self {
        Self {
            host,
            state: Mutex::new(SwitchState::default()),
            switched: watch::channel(0).0,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SwitchState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The service runs.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.lock().running.is_some()
    }

    /// Changes when the service starts or stops.
    pub(crate) fn switched(&self) -> watch::Receiver<u64> {
        self.switched.subscribe()
    }

    fn announce(&self) {
        self.switched.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn current(&self) -> Option<Arc<dyn DevicePlugins>> {
        self.lock().running.clone()
    }

    /// Starts or stops the service to match the runtime: `Some(true)`
    /// starts it (retried on every call until it starts), `Some(false)`
    /// stops it, `None` (not known now) keeps it as it is. After a socket
    /// collision, stay disabled until kubelet restart. Otherwise a routine
    /// health check could claim the socket while the other kubelet restarts.
    pub fn follow(&self, capable: Option<bool>) -> SwitchChange {
        let mut st = self.lock();
        if st.foreign_listener {
            return SwitchChange::None;
        }
        match (capable, st.running.is_some()) {
            (Some(true), false) => match self.host.start() {
                Ok(p) => {
                    st.running = Some(p);
                    st.failed = None;
                    drop(st);
                    self.announce();
                    SwitchChange::Started
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::WouldBlock
                    ) =>
                {
                    st.foreign_listener = true;
                    SwitchChange::Failed(format!(
                        "{e}. Device plugins disabled until kubelet restart. Use a separate \
                         --device-plugin-dir or set it to an empty string on a shared host."
                    ))
                }
                Err(e) => {
                    let msg = e.to_string();
                    if st.failed.as_ref() == Some(&msg) {
                        return SwitchChange::None;
                    }
                    st.failed = Some(msg.clone());
                    SwitchChange::Failed(msg)
                }
            },
            (Some(false), true) => {
                let old = st.running.take();
                drop(st);
                drop(old);
                self.announce();
                SwitchChange::Stopped
            }
            _ => SwitchChange::None,
        }
    }
}

impl DevicePlugins for PluginSwitch {
    fn resource(&self, name: &str) -> Option<PluginResource> {
        self.current()?.resource(name)
    }

    fn preferred<'a>(
        &'a self,
        resource: &'a str,
        req: ContainerPreferredAllocationRequest,
    ) -> DeviceCall<'a, Vec<String>> {
        let p = self.current();
        Box::pin(async move {
            match p {
                Some(p) => p.preferred(resource, req).await,
                None => Err(stopped()),
            }
        })
    }

    fn allocate<'a>(
        &'a self,
        resource: &'a str,
        ids: Vec<String>,
    ) -> DeviceCall<'a, ContainerAllocateResponse> {
        let p = self.current();
        Box::pin(async move {
            match p {
                Some(p) => p.allocate(resource, ids).await,
                None => Err(stopped()),
            }
        })
    }

    fn pre_start<'a>(&'a self, resource: &'a str, ids: Vec<String>) -> DeviceCall<'a, ()> {
        let p = self.current();
        Box::pin(async move {
            match p {
                Some(p) => p.pre_start(resource, ids).await,
                None => Err(stopped()),
            }
        })
    }

    fn resource_names(&self) -> Vec<String> {
        self.current()
            .map(|p| p.resource_names())
            .unwrap_or_default()
    }

    fn changes(&self) -> Option<watch::Receiver<u64>> {
        self.current()?.changes()
    }
}

#[cfg(test)]
mod tests;
