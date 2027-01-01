//! Device-plugin device manager (upstream `pkg/kubelet/cm/devicemanager`,
//! F-300): admission-time allocation of plugin-served extended resources,
//! the `device_manager_state` checkpoint, and the per-container run options
//! (device nodes, bind mounts, environment) handed to the runtime.
//!
//! * **Admission** ([`DeviceManager::allocate_pod`]): per container (init
//!   containers first), the devices of a non-restartable init container are
//!   reused by later containers; the rest come from the resource's healthy,
//!   unallocated devices — the plugin's `GetPreferredAllocation` first when
//!   it advertises one — then `Allocate`. Any failure rejects the pod as
//!   upstream does: `UnexpectedAdmissionError`, "Allocate failed due to …,
//!   which is unexpected". A pod with `hostUsers: false` that requests a
//!   device resource is refused (device nodes are not mapped into user
//!   namespaces yet).
//! * **Durability**: the pod's new allocations are checkpointed
//!   ([`CheckpointDir::store_synced`]: `<name>.tmp` → `fsync` → `rename` →
//!   directory `fsync`) **before** admission returns, so before any of its
//!   containers is created. A failed write rolls the allocation back and the
//!   admission is retried. Container (re)creation — a restart, a kubelet
//!   restart, or a runtime that lost a created container's device fds —
//!   rebuilds the run options from the checkpointed `ContainerAllocateResponse`
//!   and never calls `Allocate` again.
//! * **Fail closed**: a `device_manager_state` that is corrupt or of an
//!   unknown version leaves every allocation unknown. Until each pod admitted
//!   before the restart is gone or confirmed to need no devices, no new device
//!   pod is admitted, and a container of such a pod that needs devices fails
//!   to start. Nothing is ever allocated twice.
//!
//! Checkpoint format (`v1`, FNV-1a trailer from [`CheckpointDir`]): one
//! `A\t<uid>\t<container>\t<resource>\t<ids>\t<response>` line per
//! allocation and one `R\t<resource>` line per resource a plugin ever
//! registered (upstream `RegisteredDevices`: after a restart, before the
//! plugin is back, such a resource has no devices and a pod asking for it
//! is refused rather than admitted without them), every field lower-case
//! hex (ids: comma-separated hex ids; response: the protobuf
//! `ContainerAllocateResponse`). Rollback: a kubelet
//! without a device manager ignores the file; it has no device support.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_csi_node::proto::Message as _;
use rk_device_plugin::api::{
    ContainerAllocateResponse, ContainerPreferredAllocationRequest, is_extended_resource_name,
};

use crate::checkpoint::CheckpointDir;
use crate::error::{ErrorKind, Result, err};
use crate::status::is_sidecar;

mod health;
mod options;
mod plugins;
mod switch;
pub use options::{
    DeviceRunOptions, MAX_DEVICES_PER_CONTAINER, PluginMount, with_plugin_env, with_plugin_mounts,
    with_plugin_mounts_async,
};
pub use rk_device_plugin::WatchedPlugins;
pub use switch::{DevicePluginHost, PluginSwitch, SwitchChange};

/// Checkpoint file name.
pub const CHECKPOINT_FILE: &str = "device_manager_state";
/// Durable plugin names survive loss of the allocation checkpoint. No device
/// IDs or Allocate responses are recovered from this file.
const RESOURCE_FILE: &str = "device_manager_resources";
/// On migration from a node with no ownership record, an administrator may
/// identify non-plugin resources with a comma-separated list. An observed
/// plugin registration always takes precedence.
pub const ADMIN_RESOURCES: &str = "rustkube.io/admin-extended-resources";
/// Node event reason when the device-plugin service starts, stops or
/// cannot start ([`PluginSwitch`]).
pub const REASON_DEVICE_PLUGIN_SERVICE: &str = "DevicePluginService";
/// Upstream admission reason for every device allocation failure.
pub const REASON_UNEXPECTED_ADMISSION: &str = "UnexpectedAdmissionError";
/// Deadline of each plugin call (upstream
/// `KubeletPreStartContainerRPCTimeoutInSecs`; upstream leaves `Allocate`
/// unbounded, a hung plugin would block admission forever).
pub const PLUGIN_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// A boxed plugin call.
pub type DeviceCall<'a, T> =
    Pin<Box<dyn Future<Output = std::result::Result<T, String>> + Send + 'a>>;

/// A plugin-served resource as the device manager sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginResource {
    /// Healthy device ids, in id order.
    pub healthy: Vec<String>,
    /// The other listed device ids, in id order.
    pub unhealthy: Vec<String>,
    /// Every listed device, healthy or not (node capacity).
    pub capacity: usize,
    /// The plugin is connected and answers (new allocations allowed).
    pub usable: bool,
    /// `GetPreferredAllocation` is served.
    pub preferred_allocation: bool,
    /// `PreStartContainer` must precede every container start.
    pub pre_start_required: bool,
}

/// The device-plugin registry and its calls (implemented over
/// [`rk_device_plugin::DevicePluginManager`]; faked in tests).
pub trait DevicePlugins: Send + Sync + 'static {
    /// Resource `name`, while a plugin serves it (or within its grace).
    fn resource(&self, name: &str) -> Option<PluginResource>;
    /// `GetPreferredAllocation` for one container.
    fn preferred<'a>(
        &'a self,
        resource: &'a str,
        req: ContainerPreferredAllocationRequest,
    ) -> DeviceCall<'a, Vec<String>>;
    /// `Allocate` for one container.
    fn allocate<'a>(
        &'a self,
        resource: &'a str,
        ids: Vec<String>,
    ) -> DeviceCall<'a, ContainerAllocateResponse>;
    /// `PreStartContainer`.
    fn pre_start<'a>(&'a self, resource: &'a str, ids: Vec<String>) -> DeviceCall<'a, ()>;
    /// Every resource a plugin currently serves (or within its grace).
    fn resource_names(&self) -> Vec<String>;
    /// Bumped whenever a device list changes; `None` while no plugin can be
    /// served.
    fn changes(&self) -> Option<tokio::sync::watch::Receiver<u64>>;
}

/// Starts the device plugins a kubelet uses
/// ([`crate::KubeletConfig::device_plugins`]) while its runtime can create
/// device nodes ([`PluginSwitch`]).
#[derive(Clone)]
pub struct DevicePluginsHandle(pub Arc<dyn DevicePluginHost>);

/// Upstream's device-plugin directory (`--device-plugin-dir` default).
pub const DEFAULT_PLUGIN_DIR: &str = rk_device_plugin::api::DEFAULT_DEVICE_PLUGIN_DIR;

impl DevicePluginsHandle {
    /// Serves `kubelet.sock` in `dir` (created 0750) while the runtime can
    /// create device nodes. Pre-existing `*.sock` sibling sockets are cleared
    /// only when `dir` is [`DEFAULT_PLUGIN_DIR`]; custom directories leave
    /// other sockets untouched.
    #[must_use]
    pub fn serve_dir(dir: impl Into<std::path::PathBuf>) -> Self {
        Self::serve_dir_with_cleanup(dir, false)
    }

    /// Like [`Self::serve_dir`], opting a custom dedicated directory in to
    /// removing pre-existing direct-child non-hidden `*.sock` sockets on start
    /// when `clear_plugin_sockets` is `true` (never use on a shared directory
    /// such as `/run`). [`DEFAULT_PLUGIN_DIR`] always enables cleanup.
    #[must_use]
    pub fn serve_dir_with_cleanup(
        dir: impl Into<std::path::PathBuf>,
        clear_plugin_sockets: bool,
    ) -> Self {
        let mut cfg = rk_device_plugin::DevicePluginConfig::new(dir);
        if clear_plugin_sockets {
            cfg.clear_plugin_sockets = true;
        }
        Self(Arc::new(switch::ServedDir {
            config: cfg,
            watched: std::sync::OnceLock::new(),
        }))
    }
}

impl core::fmt::Debug for DevicePluginsHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DevicePluginsHandle")
    }
}

#[cold]
#[inline(never)]
fn unregistered(resource: &str) -> String {
    format!("cannot allocate unregistered device {resource}")
}

/// Failure of [`DeviceManager::allocate_pod`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceAdmitError {
    /// Permanent rejection: `(reason, message)`.
    Rejected(String, String),
    /// The checkpoint write failed; nothing was recorded, retry admission.
    Persist(String),
}

#[cold]
#[inline(never)]
fn reject(why: impl core::fmt::Display) -> DeviceAdmitError {
    DeviceAdmitError::Rejected(
        REASON_UNEXPECTED_ADMISSION.to_owned(),
        format!("Allocate failed due to {why}, which is unexpected"),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    ids: Vec<String>,
    resp: Vec<u8>,
}

/// container → resource → allocation.
type PodDevices = BTreeMap<String, BTreeMap<String, Entry>>;

#[derive(Debug, Default)]
struct State {
    pods: BTreeMap<String, PodDevices>,
    /// Restored device holders pending re-admission or stop confirmation.
    /// A crash can leave these without an ordinary fit checkpoint.
    restored: BTreeSet<String>,
    /// An in-memory removal still needs to reach the checkpoint.
    removal_pending: bool,
    /// Terminated pods: their devices no longer count as in use.
    inactive: BTreeSet<String>,
    /// `Some` while the checkpoint was unreadable: the pods admitted before
    /// the restart that may still hold devices.
    suspects: Option<BTreeSet<String>>,
    /// Resources whose CDI names were already reported.
    cdi_warned: BTreeSet<String>,
    /// Every resource seen, including names retained across a failed write.
    registered: BTreeSet<String>,
    /// Legacy Node values whose source cannot be determined yet. These
    /// are never written into the allocation checkpoint as plugin records.
    uncertain: BTreeSet<String>,
    /// Explicit non-plugin names on the adopted Node. These only exempt
    /// otherwise unknown resources while allocation records are unavailable.
    admin_resources: BTreeSet<String>,
    /// Set at startup when the independent name inventory could not be loaded.
    migrate_names: bool,
    names_dirty: bool,
    /// Names that cannot back positive Node capacity until the next durable write.
    unpublished: BTreeSet<String>,
    /// Devices last listed as not healthy (not checkpointed).
    unhealthy: health::Unhealthy,
}

impl State {
    fn observe(&mut self, name: &str) {
        if !self.registered.contains(name) {
            self.uncertain.remove(name);
            self.names_dirty = true;
            self.unpublished.insert(name.to_owned());
            self.registered.insert(name.to_owned());
        }
    }

    // Resource names cannot contain tabs or newlines. Keep ownership
    // separate from allocations so one corrupt file cannot erase both.
    fn encode_names(&self) -> Option<String> {
        if !self.names_dirty {
            return None;
        }
        let mut data = String::from("v1\n");
        for (tag, names) in [('R', &self.registered), ('Q', &self.uncertain)] {
            for name in names {
                data.push(tag);
                data.push('\t');
                data.push_str(name);
                data.push('\n');
            }
        }
        Some(data)
    }

    fn in_use(&self, resource: &str) -> BTreeSet<String> {
        self.in_use_except(resource, &BTreeSet::new())
    }

    fn in_use_except(&self, resource: &str, skip: &BTreeSet<String>) -> BTreeSet<String> {
        self.pods
            .iter()
            .filter(|(uid, _)| !self.inactive.contains(*uid) && !skip.contains(*uid))
            .flat_map(|(_, cs)| cs.values())
            .filter_map(|rs| rs.get(resource))
            .flat_map(|e| e.ids.iter().cloned())
            .collect()
    }

    fn knows(&self, resource: &str) -> bool {
        self.pods
            .values()
            .flat_map(BTreeMap::values)
            .any(|rs| rs.contains_key(resource))
    }

    fn forget_suspect(&mut self, uid: &str) -> bool {
        let Some(s) = &mut self.suspects else {
            return false;
        };
        s.remove(uid);
        if s.is_empty() {
            self.suspects = None;
            return true;
        }
        false
    }
}

/// One container's device requests (upstream reads `limits`, which API
/// validation requires and equals `requests` for extended resources).
struct Wanted<'a> {
    name: &'a str,
    reusable_init: bool,
    resources: Vec<(String, usize)>,
}

fn load_names(store: &CheckpointDir) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
    let bytes = store.load(RESOURCE_FILE).ok()??;
    let mut lines = core::str::from_utf8(&bytes).ok()?.lines();
    if lines.next()? != "v1" {
        return None;
    }
    let mut registered = BTreeSet::new();
    let mut uncertain = BTreeSet::new();
    for line in lines {
        let (tag, name) = line.split_once('\t')?;
        if !is_extended_resource_name(name) {
            return None;
        }
        match tag {
            "R" => registered.insert(name.to_owned()),
            "Q" => uncertain.insert(name.to_owned()),
            _ => return None,
        };
    }
    Some((registered, uncertain))
}

/// Device-plugin device manager.
pub struct DeviceManager {
    plugins: Arc<dyn DevicePlugins>,
    store: Arc<CheckpointDir>,
    /// Serialises checkpoint writers so `state` is never held across blocking `fsync`.
    io_lock: Arc<Mutex<()>>,
    state: Arc<Mutex<State>>,
    /// Serialises admissions (upstream `ManagerImpl.mutex` around `Allocate`).
    admit: tokio::sync::Mutex<()>,
    load_error: Option<String>,
}

impl DeviceManager {
    /// Loads `device_manager_state`. When it is unreadable, `restored` (the
    /// pods admitted before the restart) become the suspects that keep
    /// device admission closed ([`Self::load_error`] says why).
    pub fn new(
        plugins: Arc<dyn DevicePlugins>,
        store: Arc<CheckpointDir>,
        restored: impl IntoIterator<Item = String>,
    ) -> Self {
        let inventory = load_names(&store);
        let loaded = store.load(CHECKPOINT_FILE).and_then(|raw| match raw {
            Some(raw) => decode(&raw),
            None if inventory
                .as_ref()
                .is_some_and(|(names, _)| !names.is_empty()) =>
            {
                Err(err(
                    ErrorKind::Volume,
                    "missing device allocation checkpoint",
                ))
            }
            None => Ok(Saved::default()),
        });
        let mut st = State::default();
        let load_error = match loaded {
            Ok(saved) => {
                st.restored = saved.pods.keys().cloned().collect();
                st.pods = saved.pods;
                st.registered = saved.registered;
                None
            }
            Err(e) => {
                let s: BTreeSet<String> = restored.into_iter().collect();
                st.suspects = (!s.is_empty()).then_some(s);
                Some(e.to_string())
            }
        };
        if let Some((names, uncertain)) = inventory {
            st.names_dirty = !st.registered.is_subset(&names);
            for name in names {
                if st.registered.insert(name.clone()) {
                    st.unpublished.insert(name);
                }
            }
            st.uncertain = uncertain.difference(&st.registered).cloned().collect();
        } else {
            st.migrate_names = true;
        }
        Self {
            plugins,
            store,
            io_lock: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(st)),
            admit: tokio::sync::Mutex::new(()),
            load_error,
        }
    }

    fn save_names_unlocked(store: &CheckpointDir, state: &Mutex<State>) -> Result<()> {
        let data = state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .encode_names();
        if let Some(data) = data {
            store.store_synced(RESOURCE_FILE, data.as_bytes())?;
            state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .names_dirty = false;
        }
        Ok(())
    }

    fn persist_unlocked(store: &CheckpointDir, state: &Mutex<State>) -> Result<()> {
        Self::save_names_unlocked(store, state)?;
        let encoded = {
            let st = state.lock().unwrap_or_else(PoisonError::into_inner);
            encode(&st.pods, &st.registered)
        };
        store.store_synced(CHECKPOINT_FILE, encoded.as_bytes())?;
        let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
        st.removal_pending = false;
        st.unpublished.clear();
        Ok(())
    }

    /// Called on the adopted Node before the pod informer can start workers.
    /// A legacy positive value alone cannot establish ownership. Quarantine
    /// it across restarts until the plugin registers or an administrator
    /// identifies it. Never override a durable device name this way.
    pub(crate) fn adopt_node_resources(&self, node: &v1::Node) {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let mut st = self.lock();
            if st.migrate_names {
                for (name, value) in node
                    .status
                    .allocatable
                    .iter()
                    .flatten()
                    .chain(node.status.capacity.iter().flatten())
                {
                    if is_extended_resource_name(name)
                        && !st.registered.contains(name)
                        && value.as_milli_i64() != Some(0)
                    {
                        st.uncertain.insert(name.clone());
                    }
                }
                st.migrate_names = false;
                st.names_dirty = true;
            }
            st.admin_resources.clear();
            if let Some(admin) = node
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(ADMIN_RESOURCES))
            {
                for name in admin.split(',').map(str::trim) {
                    if is_extended_resource_name(name) && !st.registered.contains(name) {
                        st.names_dirty |= st.uncertain.remove(name);
                        st.admin_resources.insert(name.to_owned());
                    }
                }
            }
        }
        // On failure keep the conservative view and retry on status sync.
        let _retry = Self::save_names_unlocked(&self.store, &self.state).is_err();
    }

    /// With device plugins off: every resource this node served before
    /// (the checkpointed names), reported `0` / `0` like
    /// [`Self::node_resources`] does for one no longer served, so a node
    /// that dropped `--device-plugin-dir` stops advertising devices it
    /// cannot give. None when the checkpoint is absent or unreadable.
    #[must_use]
    pub fn former_node_resources(store: &CheckpointDir) -> Vec<(String, usize, usize)> {
        let Ok(Some(raw)) = store.load(CHECKPOINT_FILE) else {
            return Vec::new();
        };
        let Ok(saved) = decode(&raw) else {
            return Vec::new();
        };
        saved
            .registered
            .into_iter()
            .filter(|n| is_extended_resource_name(n))
            .map(|n| (n, 0, 0))
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Why the checkpoint could not be loaded (report it once).
    #[must_use]
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Device admission is closed by an unreadable checkpoint.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.lock().suspects.is_some()
    }

    /// Pods with checkpointed device allocations.
    #[must_use]
    pub fn uids(&self) -> Vec<String> {
        self.lock().pods.keys().cloned().collect()
    }

    /// Devices of `resource` held by active pods.
    #[must_use]
    pub fn in_use(&self, resource: &str) -> usize {
        self.lock().in_use(resource).len()
    }

    /// Device-plugin allocations for one active container (`(resource_name, device_ids)`),
    /// backing kubelet's `PodResourcesLister` API (`List` / `Get`).
    #[must_use]
    pub(crate) fn pod_devices(&self, uid: &str, container: &str) -> Vec<(String, Vec<String>)> {
        let st = self.lock();
        if st.inactive.contains(uid) {
            return Vec::new();
        }
        st.pods
            .get(uid)
            .and_then(|cs| cs.get(container))
            .map(|rs| rs.iter().map(|(r, e)| (r.clone(), e.ids.clone())).collect())
            .unwrap_or_default()
    }

    /// Allocatable (healthy) devices advertised by all connected device plugins,
    /// backing kubelet's `PodResourcesLister/GetAllocatableResources`.
    #[must_use]
    pub(crate) fn allocatable_devices(&self) -> Vec<(String, Vec<String>)> {
        let mut out = Vec::new();
        for name in self.plugins.resource_names() {
            if let Some(res) = self.plugins.resource(&name) {
                if !res.healthy.is_empty() {
                    out.push((name, res.healthy));
                }
            }
        }
        out
    }

    /// During restart, a completed pod may still hold a checkpoint while
    /// its worker confirms the stop. Defer only if releasing those holders
    /// would make the entire request fit. Never give their IDs to a caller.
    pub(crate) fn waiting_for_devices(&self, pod: &v1::Pod) -> bool {
        if pod.spec.host_users == Some(false) || !requests_extended(pod) {
            return false;
        }
        let st = self.lock();
        if st.restored.is_empty()
            || st.suspects.is_some()
            || st.pods.contains_key(&pod.metadata.uid)
        {
            return false;
        }
        // Non-restartable init containers release their IDs for reuse.
        let mut counts = BTreeMap::<String, (usize, usize)>::new();
        for w in self.wanted(&st, pod) {
            for (name, n) in w.resources {
                let (held, peak) = counts.entry(name).or_default();
                let need = held.saturating_add(n);
                *peak = (*peak).max(need);
                if !w.reusable_init {
                    *held = need;
                }
            }
        }
        let mut waiting = false;
        for (name, (_, peak)) in counts {
            let Some(view) = self.plugins.resource(&name).filter(|r| r.usable) else {
                return false;
            };
            let fits = |busy: BTreeSet<String>| {
                view.healthy.iter().filter(|id| !busy.contains(*id)).count() >= peak
            };
            if !fits(st.in_use(&name)) {
                if !fits(st.in_use_except(&name, &st.restored)) {
                    return false;
                }
                waiting = true;
            }
        }
        waiting
    }

    /// `(resource, capacity, allocatable)` of every device resource for
    /// `Node.status` (upstream `GetCapacity`): a served resource reports
    /// every listed device, allocatable its healthy ones while the plugin
    /// is usable (none while it is disconnected or unresponsive); one
    /// served before but not now (its plugin gone, or the service stopped
    /// for a runtime that cannot create device nodes) reports `0` / `0`,
    /// so the scheduler stops placing pods that need it. Checkpoint newly
    /// observed names before reporting any positive capacity for them.
    #[must_use]
    pub fn node_resources(&self) -> Vec<(String, usize, usize)> {
        // Registration can race the health check. Never append live names
        // after taking the checkpoint snapshot. A failed write only withholds
        // newly discovered resources, without withdrawing durable ones.
        let _retry = self.sync_registered().is_err();
        let (names, unpublished) = {
            let st = self.lock();
            let mut names = st.registered.clone();
            names.extend(st.uncertain.iter().cloned());
            let mut unpublished = st.unpublished.clone();
            unpublished.extend(st.uncertain.iter().cloned());
            if st.suspects.is_some() {
                unpublished.clone_from(&names);
            }
            (names, unpublished)
        };
        names
            .into_iter()
            .filter(|n| is_extended_resource_name(n))
            .map(|n| match self.plugins.resource(&n) {
                Some(r) if !unpublished.contains(&n) => {
                    let alloc = if r.usable { r.healthy.len() } else { 0 };
                    (n, r.capacity.max(alloc), alloc)
                }
                _ => (n, 0, 0),
            })
            .collect()
    }

    fn is_device_resource(&self, st: &State, name: &str) -> bool {
        is_extended_resource_name(name)
            && ((st.suspects.is_some() && !st.admin_resources.contains(name))
                || st.uncertain.contains(name)
                || st.registered.contains(name)
                || self.plugins.resource(name).is_some()
                || st.knows(name))
    }

    /// A pre-bound Pod can bypass scheduling. If registration was never
    /// persisted, the Node's zero capacity can be the only surviving record
    /// of a withdrawn resource. Never take ownership of an admin resource.
    pub(crate) fn unknown_requests<'a>(&self, pod: &'a v1::Pod) -> Vec<&'a str> {
        let mut unknown = Vec::new();
        for (name, q) in extended_limits(pod) {
            if devices_in(q) != Some(0) && !self.is_device_resource(&self.lock(), name) {
                unknown.push(name.as_str());
            }
        }
        unknown
    }

    /// Records every resource the plugins now serve (upstream checkpoints
    /// `RegisteredDevices` on each device update). Called before every
    /// admission and with each node status update. Never written while the
    /// checkpoint is unreadable (that would turn unknown allocations into
    /// "none" across a restart).
    ///
    /// # Errors
    /// The checkpoint write failed (the names are kept in memory and the
    /// write is retried with the next change).
    pub fn sync_registered(&self) -> Result<()> {
        let names = self.plugins.resource_names();
        Self::sync_registered_inner(&self.io_lock, &self.store, &self.state, names)
    }

    fn sync_registered_inner(
        io_lock: &Mutex<()>,
        store: &CheckpointDir,
        state: &Mutex<State>,
        names: Vec<String>,
    ) -> Result<()> {
        let _io = io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let needs_persist = {
            let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
            for n in names {
                st.observe(&n);
            }
            (!st.unpublished.is_empty() || st.removal_pending) && st.suspects.is_none()
        };
        Self::save_names_unlocked(store, state)?;
        if !needs_persist {
            return Ok(());
        }
        Self::persist_unlocked(store, state)
    }

    async fn sync_registered_async(&self) -> Result<()> {
        let names = self.plugins.resource_names();
        if !self.store.is_disk_backed() {
            return Self::sync_registered_inner(&self.io_lock, &self.store, &self.state, names);
        }
        let io_lock = Arc::clone(&self.io_lock);
        let store = Arc::clone(&self.store);
        let state = Arc::clone(&self.state);
        tokio::task::spawn_blocking(move || {
            Self::sync_registered_inner(&io_lock, &store, &state, names)
        })
        .await
        .map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("device sync_registered task: {e}"),
            )
        })?
    }

    fn wanted<'p>(&self, st: &State, pod: &'p v1::Pod) -> Vec<Wanted<'p>> {
        let init = pod.spec.init_containers.iter().map(|c| (c, !is_sidecar(c)));
        let main = pod.spec.containers.iter().flatten().map(|c| (c, false));
        init.chain(main)
            .map(|(c, reusable_init)| Wanted {
                name: &c.name,
                reusable_init,
                resources: c
                    .resources
                    .limits
                    .iter()
                    .flatten()
                    .filter(|(name, _)| {
                        self.is_device_resource(st, name) && !is_dra_backed(pod, &c.name, name)
                    })
                    .filter_map(|(name, q)| Some((name.clone(), devices_in(q)?)))
                    .filter(|(_, n)| *n > 0)
                    .collect(),
            })
            .filter(|w| !w.resources.is_empty())
            .collect()
    }

    /// Hold the same async guard from the pre-fit availability check through
    /// Allocate and checkpoint commit. Ordinary pods need no plugin RPC.
    pub(crate) async fn begin_admission<'a>(&'a self, pod: &'a v1::Pod) -> DeviceAdmission<'a> {
        let serial = if requests_extended(pod) {
            Some(self.admit.lock().await)
        } else {
            None
        };
        DeviceAdmission {
            manager: self,
            pod,
            _serial: serial,
        }
    }

    /// Upstream `Allocate` admit handler for `pod` (already fit-checked).
    ///
    /// # Errors
    /// [`DeviceAdmitError::Rejected`] when the pod's devices cannot be
    /// allocated; [`DeviceAdmitError::Persist`] when the checkpoint write
    /// failed (nothing recorded).
    pub async fn allocate_pod(&self, pod: &v1::Pod) -> std::result::Result<(), DeviceAdmitError> {
        self.begin_admission(pod).await.allocate().await
    }

    async fn allocate_serialized(
        &self,
        pod: &v1::Pod,
    ) -> std::result::Result<(), DeviceAdmitError> {
        let uid = pod.metadata.uid.as_str();
        let _retried_later = self.sync_registered_async().await.is_err();
        let (wanted, reopened) = {
            let mut st = self.lock();
            // A restored pod with only administrator resources cannot be
            // holding a device. Include init containers, and let a known
            // or returning plugin override an administrator declaration.
            let reopened = if st.suspects.is_some()
                && extended_limits(pod).all(|(name, _)| !self.is_device_resource(&st, name))
            {
                st.forget_suspect(uid)
            } else {
                false
            };
            (self.wanted(&st, pod), reopened)
        };
        if reopened {
            let io_lock = Arc::clone(&self.io_lock);
            let store = Arc::clone(&self.store);
            let state = Arc::clone(&self.state);
            let reopen_job = move || {
                let _io = io_lock.lock().unwrap_or_else(PoisonError::into_inner);
                {
                    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
                    st.pods.clear();
                    st.removal_pending = true;
                }
                Self::persist_unlocked(&store, &state)
            };
            if self.store.is_disk_backed() {
                drop(tokio::task::spawn_blocking(reopen_job).await);
            } else {
                drop(reopen_job());
            }
        }
        if wanted.is_empty() {
            return Ok(());
        }
        if pod.spec.host_users == Some(false) {
            let names: BTreeSet<&str> = wanted
                .iter()
                .flat_map(|w| w.resources.iter().map(|(r, _)| r.as_str()))
                .collect();
            return Err(reject(format_args!(
                "device plugin resources ({}) are not supported in a pod with hostUsers: false",
                names.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
        if let Some(s) = &self.lock().suspects {
            if s.contains(uid) {
                return Ok(());
            }
            return Err(reject(format_args!(
                "device allocations are unknown ({CHECKPOINT_FILE} was unreadable): new device \
                 pods are refused until the {} pods admitted before the restart are gone",
                s.len()
            )));
        }
        let fresh = self.allocate_containers(uid, &wanted).await?;
        if fresh.is_empty() {
            return Ok(());
        }
        let uid_owned = uid.to_owned();
        let io_lock = Arc::clone(&self.io_lock);
        let store = Arc::clone(&self.store);
        let state = Arc::clone(&self.state);
        let commit_job = move || {
            let _io = io_lock.lock().unwrap_or_else(PoisonError::into_inner);
            let before = {
                let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
                let before = st.pods.get(&uid_owned).cloned();
                // A plugin may have appeared between sync_registered and pick.
                for (_, name, _) in &fresh {
                    st.observe(name);
                }
                let pod_devs = st.pods.entry(uid_owned.clone()).or_default();
                for (c, r, e) in fresh {
                    pod_devs.entry(c).or_default().insert(r, e);
                }
                before
            };
            if let Err(e) = Self::persist_unlocked(&store, &state) {
                let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
                match before {
                    Some(b) => st.pods.insert(uid_owned, b),
                    None => st.pods.remove(&uid_owned),
                };
                return Err(DeviceAdmitError::Persist(e.to_string()));
            }
            Ok(())
        };
        if !self.store.is_disk_backed() {
            return commit_job();
        }
        tokio::task::spawn_blocking(commit_job)
            .await
            .map_err(|e| DeviceAdmitError::Persist(format!("device persist task: {e}")))?
    }

    async fn allocate_containers(
        &self,
        uid: &str,
        wanted: &[Wanted<'_>],
    ) -> std::result::Result<Vec<(String, String, Entry)>, DeviceAdmitError> {
        let mut reuse: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut fresh: Vec<(String, String, Entry)> = Vec::new();
        for w in wanted {
            for (res, n) in &w.resources {
                let have = self
                    .lock()
                    .pods
                    .get(uid)
                    .and_then(|p| p.get(w.name))
                    .and_then(|c| c.get(res))
                    .map(|e| e.ids.clone());
                let ids = match have {
                    Some(ids) if ids.len() == *n => ids,
                    Some(ids) => {
                        return Err(reject(format_args!(
                            "pod {uid}, container {} changed request for resource {res} from {} \
                             to {n}",
                            w.name,
                            ids.len()
                        )));
                    }
                    None => {
                        let pool = reuse.get(res).cloned().unwrap_or_default();
                        let ids = self.pick(res, *n, &pool, &fresh).await?;
                        let resp = self
                            .plugins
                            .allocate(res, ids.clone())
                            .await
                            .map_err(reject)?;
                        let entry = Entry {
                            ids: ids.clone(),
                            resp: resp.encode_to_vec(),
                        };
                        fresh.push((w.name.to_owned(), res.clone(), entry));
                        ids
                    }
                };
                let pool = reuse.entry(res.clone()).or_default();
                if w.reusable_init {
                    pool.extend(ids);
                } else {
                    for id in &ids {
                        pool.remove(id);
                    }
                }
            }
        }
        Ok(fresh)
    }

    /// Upstream `devicesToAllocate`: reusable init-container devices first,
    /// then the plugin's preferred devices, then the rest in id order.
    async fn pick(
        &self,
        res: &str,
        n: usize,
        reusable: &BTreeSet<String>,
        fresh: &[(String, String, Entry)],
    ) -> std::result::Result<Vec<String>, DeviceAdmitError> {
        // A registered resource whose plugin is not back yet has no devices
        // (upstream restores it from the checkpoint with none).
        let view = match self.plugins.resource(res) {
            Some(v) => v,
            None if self.lock().registered.contains(res) => PluginResource::default(),
            None => return Err(reject(unregistered(res))),
        };
        let mut chosen: Vec<String> = reusable.iter().take(n).cloned().collect();
        if chosen.len() == n {
            return Ok(chosen);
        }
        let mut busy = self.lock().in_use(res);
        busy.extend(
            fresh
                .iter()
                .filter(|(_, r, _)| r == res)
                .flat_map(|(_, _, e)| e.ids.iter().cloned()),
        );
        busy.extend(chosen.iter().cloned());
        let available: Vec<String> = if view.usable {
            view.healthy
                .into_iter()
                .filter(|id| !busy.contains(id))
                .collect()
        } else {
            Vec::new()
        };
        let missing = n - chosen.len();
        if available.len() < missing {
            return Err(reject(format_args!(
                "requested number of devices unavailable for {res}. Requested: {n}, Available: {}",
                available.len() + chosen.len()
            )));
        }
        if view.preferred_allocation {
            let req = ContainerPreferredAllocationRequest {
                available_device_ids: chosen.iter().chain(&available).cloned().collect(),
                must_include_device_ids: chosen.clone(),
                allocation_size: i32::try_from(n).unwrap_or(i32::MAX),
            };
            let preferred = self.plugins.preferred(res, req).await.map_err(reject)?;
            for id in preferred {
                if chosen.len() < n && available.contains(&id) && !chosen.contains(&id) {
                    chosen.push(id);
                }
            }
        }
        for id in available {
            if chosen.len() == n {
                break;
            }
            if !chosen.contains(&id) {
                chosen.push(id);
            }
        }
        Ok(chosen)
    }

    /// The pod's containers are all stopped: its devices are free for other
    /// pods (upstream counts only active pods). Kept until [`Self::remove_pod`].
    pub fn deactivate(&self, uid: &str) {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let reopened = {
            let mut st = self.lock();
            st.restored.remove(uid);
            st.inactive.insert(uid.to_owned());
            let reopened = st.forget_suspect(uid);
            if reopened {
                st.pods.clear();
                st.removal_pending = true;
            }
            reopened
        };
        if reopened {
            let _stale = Self::persist_unlocked(&self.store, &self.state).is_err();
        }
    }

    /// Forgets `uid`'s allocations (pod cleaned up).
    ///
    /// # Errors
    /// The checkpoint write failed; the allocation is still forgotten in
    /// memory, but even an otherwise empty retry must flush it.
    pub fn remove_pod(&self, uid: &str) -> Result<()> {
        self.retain_where(|u| u != uid)
    }

    /// Forgets every pod not in `known`.
    ///
    /// # Errors
    /// As [`Self::remove_pod`].
    pub fn retain(&self, known: &HashSet<String>) -> Result<()> {
        self.retain_where(|u| known.contains(u))
    }

    fn retain_where(&self, keep: impl Fn(&str) -> bool) -> Result<()> {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let needs_persist = {
            let mut st = self.lock();
            let before = st.pods.len();
            st.pods.retain(|u, _| keep(u));
            st.restored.retain(|u| keep(u));
            st.inactive.retain(|u| keep(u));
            let gone: Vec<String> = st
                .suspects
                .iter()
                .flatten()
                .filter(|u| !keep(u))
                .cloned()
                .collect();
            let mut reopened = false;
            for u in &gone {
                reopened |= st.forget_suspect(u);
            }
            if reopened {
                st.pods.clear();
            }
            st.removal_pending |= st.pods.len() != before || reopened;
            st.removal_pending
        };
        if !needs_persist {
            return Ok(());
        }
        Self::persist_unlocked(&self.store, &self.state)
    }
}

/// A device admission is scoped to one pod. Dropping it releases the
/// serialization guard even if the worker is cancelled in a plugin call.
pub(crate) struct DeviceAdmission<'a> {
    manager: &'a DeviceManager,
    pod: &'a v1::Pod,
    _serial: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl DeviceAdmission<'_> {
    pub(crate) async fn allocate(self) -> std::result::Result<(), DeviceAdmitError> {
        self.manager.allocate_serialized(self.pod).await?;
        self.manager.lock().restored.remove(&self.pod.metadata.uid);
        Ok(())
    }
}

/// Upstream `isDRAExtendedResource`: the scheduler satisfied `container`'s
/// request for `resource` with a `ResourceClaim`
/// (`status.extendedResourceClaimStatus`), so the DRA manager provides the
/// devices and no device plugin is asked for them.
fn is_dra_backed(pod: &v1::Pod, container: &str, resource: &str) -> bool {
    pod.status
        .extended_resource_claim_status
        .as_deref()
        .and_then(|s| s.request_mappings.as_deref())
        .is_some_and(|maps| {
            maps.iter()
                .any(|m| m.container_name == container && m.resource_name == resource)
        })
}

/// The extended resources of `pod` a device plugin has to provide.
fn extended_limits(pod: &v1::Pod) -> impl Iterator<Item = (&String, &rk_api_meta::Quantity)> {
    pod.spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten())
        .flat_map(|c| {
            let limits = c.resources.limits.iter().flatten();
            limits.filter(|(name, _)| !is_dra_backed(pod, &c.name, name))
        })
        .filter(|(name, _)| is_extended_resource_name(name))
}

fn requests_extended(pod: &v1::Pod) -> bool {
    extended_limits(pod).next().is_some()
}

/// Device count of a quantity, rounded up like upstream `Quantity.Value()`.
fn devices_in(q: &rk_api_meta::Quantity) -> Option<usize> {
    let milli = q.as_milli_i64()?;
    usize::try_from(milli.checked_add(999)? / 1000).ok()
}

pub(crate) fn hex(b: &[u8]) -> String {
    use core::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _infallible = write!(s, "{x:02x}");
            s
        })
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

fn unhex_str(s: &str) -> Option<String> {
    String::from_utf8(unhex(s)?).ok()
}

/// The checkpointed state.
#[derive(Debug, Default, PartialEq, Eq)]
struct Saved {
    pods: BTreeMap<String, PodDevices>,
    registered: BTreeSet<String>,
}

fn encode(pods: &BTreeMap<String, PodDevices>, registered: &BTreeSet<String>) -> String {
    let mut out = String::from("v1\n");
    for r in registered {
        let line = format!("R\t{}\n", hex(r.as_bytes()));
        out.push_str(&line);
    }
    for (uid, cs) in pods {
        for (c, rs) in cs {
            for (r, e) in rs {
                let ids: Vec<String> = e.ids.iter().map(|i| hex(i.as_bytes())).collect();
                let line = format!(
                    "A\t{}\t{}\t{}\t{}\t{}\n",
                    hex(uid.as_bytes()),
                    hex(c.as_bytes()),
                    hex(r.as_bytes()),
                    ids.join(","),
                    hex(&e.resp)
                );
                out.push_str(&line);
            }
        }
    }
    out
}

fn decode(raw: &[u8]) -> Result<Saved> {
    let bad = |why: &str| {
        err(
            ErrorKind::Volume,
            format!("checkpoint {CHECKPOINT_FILE}: {why}"),
        )
    };
    let text = core::str::from_utf8(raw).map_err(|_utf8| bad("not UTF-8"))?;
    let mut lines = text.lines();
    if lines.next() != Some("v1") {
        return Err(bad("unknown version"));
    }
    let mut saved = Saved::default();
    let field = |s: &str| unhex_str(s).ok_or_else(|| bad("malformed field"));
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        if let ["R", r] = f.as_slice() {
            saved.registered.insert(field(r)?);
            continue;
        }
        let ["A", uid, c, r, ids, resp] = f.as_slice() else {
            return Err(bad("malformed record"));
        };
        let ids = if ids.is_empty() {
            Vec::new()
        } else {
            ids.split(',').map(field).collect::<Result<Vec<_>>>()?
        };
        let entry = Entry {
            ids,
            resp: unhex(resp).ok_or_else(|| bad("malformed response"))?,
        };
        // Older allocations can predate the registration record.
        let resource = field(r)?;
        saved.registered.insert(resource.clone());
        saved
            .pods
            .entry(field(uid)?)
            .or_default()
            .entry(field(c)?)
            .or_default()
            .insert(resource, entry);
    }
    Ok(saved)
}

#[cfg(test)]
mod tests;
