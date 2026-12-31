//! Device plugins that register through the kubelet's plugin registration
//! directory instead of `kubelet.sock` (upstream
//! `cm/devicemanager/plugin/v1beta1/handler.go`), as the SR-IOV network device
//! plugin does whenever that directory exists.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rk_csi_node::{Code, DevicePluginHandler, DeviceRegisterFuture, Status};
use tokio::task::JoinSet;

use crate::api::{VERSION, is_extended_resource_name};
use crate::manager::{Shared, connect};

struct Plugin {
    socket: PathBuf,
    endpoint: PathBuf,
    generation: u64,
}

#[derive(Default)]
struct State {
    manager: Weak<Shared>,
    plugins: BTreeMap<String, Plugin>,
}

/// Links the plugin watcher to the [`DevicePluginManager`] of the moment,
/// which stops and starts with what the runtime supports. A new manager gets
/// the plugins registered with the one before.
///
/// [`DevicePluginManager`]: crate::DevicePluginManager
#[derive(Clone, Default)]
pub struct WatchedPlugins(Arc<Mutex<State>>);

impl std::fmt::Debug for WatchedPlugins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchedPlugins")
            .field("plugins", &self.lock().plugins.len())
            .finish_non_exhaustive()
    }
}

impl WatchedPlugins {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn attach(&self, shared: &Arc<Shared>) {
        let known: Vec<_> = {
            let mut st = self.lock();
            st.manager = Arc::downgrade(shared);
            let plugins = st.plugins.iter();
            plugins
                .map(|(name, p)| (name.clone(), p.socket.clone(), p.endpoint.clone()))
                .collect()
        };
        let watched = self.clone();
        drop(tokio::spawn(async move {
            let mut connecting = JoinSet::new();
            for (resource, socket, endpoint) in known {
                let watched = watched.clone();
                connecting.spawn(async move {
                    // A plugin that is gone by now is dropped with its socket.
                    let _registered = watched.connect(&resource, &socket, &endpoint).await;
                });
            }
            while connecting.join_next().await.is_some() {}
        }));
    }

    async fn connect(&self, resource: &str, socket: &Path, endpoint: &Path) -> Result<(), Status> {
        let stopped = || Status::new(Code::Unavailable, "the device plugin service is stopped");
        let manager = self.lock().manager.upgrade().ok_or_else(stopped)?;
        let generation = connect(&manager, resource.to_owned(), endpoint.to_owned()).await?;
        let plugin = Plugin {
            socket: socket.to_owned(),
            endpoint: endpoint.to_owned(),
            generation,
        };
        let resource = resource.to_owned();
        let mut st = self.lock();
        if !std::ptr::eq(st.manager.as_ptr(), Arc::as_ptr(&manager)) {
            return Err(stopped());
        }
        st.plugins.insert(resource, plugin);
        Ok(())
    }
}

impl DevicePluginHandler for WatchedPlugins {
    fn validate(&self, resource: &str, versions: &[String]) -> Result<(), Status> {
        if !versions.iter().any(|v| v == VERSION) {
            let error = format!(
                "manager version, {VERSION}, is not among plugin supported versions {versions:?}"
            );
            return Err(Status::new(Code::InvalidArgument, error));
        }
        if !is_extended_resource_name(resource) {
            let error = format!("invalid name of device plugin socket: {resource}");
            return Err(Status::new(Code::InvalidArgument, error));
        }
        Ok(())
    }

    fn register<'a>(
        &'a self,
        resource: &'a str,
        socket: &'a Path,
        endpoint: &'a Path,
    ) -> DeviceRegisterFuture<'a> {
        Box::pin(self.connect(resource, socket, endpoint))
    }

    fn deregister(&self, resource: &str, socket: &Path) -> bool {
        let (manager, plugin) = {
            let mut st = self.lock();
            if st.plugins.get(resource).is_none_or(|p| p.socket != socket) {
                return false;
            }
            (st.manager.upgrade(), st.plugins.remove(resource))
        };
        if let (Some(manager), Some(plugin)) = (manager, plugin) {
            let error = "the plugin was deregistered".to_owned();
            manager.registry.release(resource, plugin.generation, error);
        }
        true
    }
}
