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

use std::sync::{Arc, Mutex, PoisonError};

use rk_device_plugin::api::{ContainerAllocateResponse, ContainerPreferredAllocationRequest};

use super::{DeviceCall, DevicePlugins, PluginResource};

/// Starts the device-plugin registration service.
pub trait DevicePluginHost: Send + Sync + 'static {
    /// Starts serving; the service stops when the returned value is dropped.
    ///
    /// # Errors
    /// The service cannot start (directory, socket).
    fn start(&self) -> Result<Arc<dyn DevicePlugins>, String>;
}

impl DevicePluginHost for rk_device_plugin::DevicePluginConfig {
    fn start(&self) -> Result<Arc<dyn DevicePlugins>, String> {
        match rk_device_plugin::DevicePluginManager::start(self.clone()) {
            Ok(m) => Ok(Arc::new(m)),
            Err(e) => Err(format!(
                "cannot serve device plugins in {}: {e}",
                self.dir.display()
            )),
        }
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
}

/// The device plugins while the service runs, none otherwise.
pub struct PluginSwitch {
    host: Arc<dyn DevicePluginHost>,
    state: Mutex<SwitchState>,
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

    fn current(&self) -> Option<Arc<dyn DevicePlugins>> {
        self.lock().running.clone()
    }

    /// Starts or stops the service to match the runtime: `Some(true)`
    /// starts it (retried on every call until it starts), `Some(false)`
    /// stops it, `None` (not known now) keeps it as it is.
    pub fn follow(&self, capable: Option<bool>) -> SwitchChange {
        let mut st = self.lock();
        match (capable, st.running.is_some()) {
            (Some(true), false) => match self.host.start() {
                Ok(p) => {
                    st.running = Some(p);
                    st.failed = None;
                    SwitchChange::Started
                }
                Err(e) if st.failed.as_deref() == Some(e.as_str()) => SwitchChange::None,
                Err(e) => {
                    st.failed = Some(e.clone());
                    SwitchChange::Failed(e)
                }
            },
            (Some(false), true) => {
                let old = st.running.take();
                drop(st);
                drop(old);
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
}

#[cfg(test)]
mod tests;
