//! Device plugins that register through the kubelet's plugin registration
//! directory instead of `kubelet.sock` (upstream
//! `cm/devicemanager/plugin/v1beta1/handler.go`), as the SR-IOV network device
//! plugin does whenever that directory exists.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use rk_csi_node::{Code, DevicePluginHandler, DeviceRegisterFuture, Status};

use crate::api::{VERSION, is_extended_resource_name};
use crate::manager::{Shared, connect};

/// First pause before a failed reconnect is tried again (doubling).
const RECONNECT_MIN: Duration = Duration::from_millis(200);
/// Longest pause between reconnects.
const RECONNECT_MAX: Duration = Duration::from_secs(10);

struct Plugin {
    /// Distinguishes this registration from later ones of the resource.
    id: u64,
    socket: PathBuf,
    endpoint: PathBuf,
    /// What [`State::manager`] registered it as. `None` until it reconnected:
    /// the numbers of an earlier manager mean nothing to this one.
    generation: Option<u64>,
}

#[derive(Default)]
struct State {
    manager: Weak<Shared>,
    plugins: BTreeMap<String, Plugin>,
    last_id: u64,
}

impl State {
    fn serves(&self, manager: &Arc<Shared>) -> bool {
        std::ptr::eq(self.manager.as_ptr(), Arc::as_ptr(manager))
    }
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
            let plugins = st.plugins.iter_mut();
            plugins
                .map(|(name, p)| {
                    p.generation = None;
                    (name.clone(), p.id)
                })
                .collect()
        };
        for (resource, id) in known {
            let (watched, manager) = (self.clone(), Arc::downgrade(shared));
            // PERF-ALLOW(spawn-in-loop): one per registered device plugin.
            drop(tokio::spawn(async move {
                watched.reconnect(&resource, id, &manager).await;
            }));
        }
    }

    /// The endpoint of registration `id` of `resource` while `manager` still
    /// has to connect to it.
    fn unconnected(&self, resource: &str, id: u64, manager: &Arc<Shared>) -> Option<PathBuf> {
        let st = self.lock();
        let plugin = st.plugins.get(resource).filter(|p| p.id == id)?;
        // Registered meanwhile through `kubelet.sock`: the newest one wins.
        let taken = manager
            .registry
            .resource(resource)
            .is_some_and(|r| r.connected && r.endpoint != plugin.endpoint);
        (st.serves(manager) && !manager.stopped() && !taken).then(|| plugin.endpoint.clone())
    }

    /// Connects `manager` to registration `id`, which an earlier manager
    /// served, trying until it answers, is deregistered or is replaced. Its
    /// registration socket did not change, so the watcher will not do it.
    async fn reconnect(&self, resource: &str, id: u64, manager: &Weak<Shared>) {
        let mut pause = RECONNECT_MIN;
        loop {
            let Some(shared) = manager.upgrade() else {
                return;
            };
            let Some(endpoint) = self.unconnected(resource, id, &shared) else {
                return;
            };
            if let Ok(generation) = connect(&shared, resource.to_owned(), endpoint).await {
                let mut st = self.lock();
                let current = st.serves(&shared);
                let plugin = st.plugins.get_mut(resource);
                if let Some(plugin) = plugin.filter(|p| current && p.id == id) {
                    plugin.generation = Some(generation);
                    return;
                }
                drop(st);
                let error = "the plugin was deregistered".to_owned();
                shared.registry.release(resource, generation, error);
                return;
            }
            drop(shared);
            tokio::time::sleep(pause).await;
            pause = pause.saturating_mul(2).min(RECONNECT_MAX);
        }
    }

    async fn connect(&self, resource: &str, socket: &Path, endpoint: &Path) -> Result<(), Status> {
        let stopped = || Status::new(Code::Unavailable, "the device plugin service is stopped");
        let manager = self.lock().manager.upgrade().ok_or_else(stopped)?;
        let generation = connect(&manager, resource.to_owned(), endpoint.to_owned()).await?;
        let name = resource.to_owned();
        let mut plugin = Plugin {
            id: 0,
            socket: socket.to_owned(),
            endpoint: endpoint.to_owned(),
            generation: Some(generation),
        };
        let mut st = self.lock();
        if !st.serves(&manager) {
            return Err(stopped());
        }
        st.last_id += 1;
        plugin.id = st.last_id;
        st.plugins.insert(name, plugin);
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
        // One still reconnecting is released by [`Self::reconnect`].
        if let (Some(manager), Some(generation)) = (manager, plugin.and_then(|p| p.generation)) {
            let error = "the plugin was deregistered".to_owned();
            manager.registry.release(resource, generation, error);
        }
        true
    }
}
