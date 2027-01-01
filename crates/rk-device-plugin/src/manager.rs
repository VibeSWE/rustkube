//! The kubelet side of device plugins (upstream `devicemanager` +
//! `plugin/v1beta1`): the `Registration` server on `kubelet.sock`, one
//! `ListAndWatch` session per resource and the device registry it feeds.
//!
//! * `Register` is validated like upstream (`v1beta1` only, an extended
//!   resource name, and — stricter than upstream — an endpoint that is a plain
//!   socket name inside the device-plugin directory). Like upstream
//!   (`handler.go` `Connect`), the plugin is dialled and its
//!   `GetDevicePluginOptions` read within [`DevicePluginConfig::call_timeout`]
//!   **before** `Register` answers, so a plugin that cannot be reached gets the
//!   error and retries; `ListAndWatch` then runs in the background.
//! * A later `Register` of the same resource (a plugin restart) replaces the
//!   older session: the older session ends its stream (`RST_STREAM`) without
//!   marking the resource disconnected. Registrations are ordered by arrival,
//!   so a slow older dial never overrides a newer one (it gets an error).
//! * When the stream ends or breaks (the plugin died), the resource is
//!   **disconnected**: its devices stay listed (capacity) but none is
//!   allocatable; after [`DevicePluginConfig::grace`] (upstream
//!   `endpointStopGracePeriod`, 5 min) without a new registration it is
//!   removed. A re-registration within the grace reconnects it.
//! * A **hung** plugin (socket open, nothing answers) is not visible on an idle
//!   `ListAndWatch` stream (devices only change rarely, and the HTTP/2 client
//!   sends no keepalive), so each session probes `GetDevicePluginOptions`
//!   every [`DevicePluginConfig::probe_interval`] within
//!   [`DevicePluginConfig::call_timeout`]: a failed probe makes the resource
//!   unresponsive (nothing allocatable, capacity kept) until a probe succeeds
//!   again. The stream itself is kept, so a plugin that recovers needs no
//!   re-registration.
//! * Stopping the manager ends every live session (each drops its stream,
//!   which resets it at the plugin) and unlinks `kubelet.sock`.
//!
//! Nothing is persisted here: the registry is rebuilt from the plugins'
//! re-registrations after a restart. When
//! [`DevicePluginConfig::clear_plugin_sockets`] is enabled (default only for
//! [`DEFAULT_DEVICE_PLUGIN_DIR`]), pre-existing direct-child non-hidden
//! `*.sock` sockets in the non-symlink device-plugin directory are removed
//! after binding `kubelet.sock` (upstream kubelet's restart signal), so
//! plugins watching either `kubelet.sock` or their own socket re-register.

use std::future::Future;
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rk_csi_node::grpc::UdsChannel;
use rk_csi_node::proto::Message as _;
use rk_csi_node::server::{
    GrpcHandler, GrpcServerHandle, decode_request, serve_uds, serve_uds_clearing_siblings,
};
use rk_csi_node::{Code, Status};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::api::{
    DEFAULT_DEVICE_PLUGIN_DIR, DevicePluginOptions, Empty, GET_DEVICE_PLUGIN_OPTIONS,
    KUBELET_SOCKET, LIST_AND_WATCH, ListAndWatchResponse, REGISTER, RegisterRequest, VERSION,
    is_extended_resource_name,
};
use crate::registry::{DevicePluginEvent, DeviceRegistry, ResourceView};
use crate::watched::WatchedPlugins;

/// Deadline of `GetDevicePluginOptions`, of opening `ListAndWatch` and of
/// each liveness probe.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Interval of the liveness probe.
pub const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// Upstream `endpointStopGracePeriod`.
pub const DEFAULT_GRACE: Duration = Duration::from_secs(5 * 60);
/// How often disconnected resources are checked against the grace.
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// Most resources tracked at once (registrations beyond are refused).
pub const DEFAULT_MAX_RESOURCES: usize = 128;

/// Manager settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicePluginConfig {
    /// Device-plugin directory: `kubelet.sock` and the plugin sockets.
    pub dir: PathBuf,
    /// See [`DEFAULT_CALL_TIMEOUT`].
    pub call_timeout: Duration,
    /// See [`DEFAULT_PROBE_INTERVAL`].
    pub probe_interval: Duration,
    /// See [`DEFAULT_GRACE`].
    pub grace: Duration,
    /// See [`DEFAULT_SWEEP_INTERVAL`].
    pub sweep_interval: Duration,
    /// See [`DEFAULT_MAX_RESOURCES`].
    pub max_resources: usize,
    /// Remove pre-existing direct-child, non-hidden `*.sock` Unix sockets in
    /// `dir` after binding `kubelet.sock` (upstream kubelet's restart signal
    /// for plugins that watch their own socket, such as `intel-gpu-plugin`).
    ///
    /// Defaults to `true` only for [`DEFAULT_DEVICE_PLUGIN_DIR`]; defaults to
    /// `false` for custom directories so a shared path such as `/run` never
    /// has unrelated `*.sock` listeners removed.
    pub clear_plugin_sockets: bool,
}

fn is_default_device_plugin_dir(dir: &Path) -> bool {
    dir.components()
        .eq(Path::new(DEFAULT_DEVICE_PLUGIN_DIR).components())
}

impl DevicePluginConfig {
    /// Defaults with the device-plugin directory `dir`.
    ///
    /// [`Self::clear_plugin_sockets`] is enabled only when `dir` is
    /// [`DEFAULT_DEVICE_PLUGIN_DIR`]; custom paths default to `false` (use
    /// [`Self::with_clear_plugin_sockets`] only for a dedicated directory).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let clear_plugin_sockets = is_default_device_plugin_dir(&dir);
        Self {
            dir,
            call_timeout: DEFAULT_CALL_TIMEOUT,
            probe_interval: DEFAULT_PROBE_INTERVAL,
            grace: DEFAULT_GRACE,
            sweep_interval: DEFAULT_SWEEP_INTERVAL,
            max_resources: DEFAULT_MAX_RESOURCES,
            clear_plugin_sockets,
        }
    }

    /// Sets [`Self::clear_plugin_sockets`]. Enable only for a dedicated
    /// device-plugin directory (never a shared directory such as `/run`).
    #[must_use]
    pub fn with_clear_plugin_sockets(mut self, clear: bool) -> Self {
        self.clear_plugin_sockets = clear;
        self
    }
}

impl Default for DevicePluginConfig {
    /// Defaults in [`DEFAULT_DEVICE_PLUGIN_DIR`].
    fn default() -> Self {
        Self::new(DEFAULT_DEVICE_PLUGIN_DIR)
    }
}
pub(crate) struct Shared {
    cfg: DevicePluginConfig,
    pub(crate) registry: DeviceRegistry,
    next_gen: AtomicU64,
    stop: watch::Sender<bool>,
}

impl Shared {
    pub(crate) fn stopped(&self) -> bool {
        *self.stop.borrow()
    }
}

/// The running device-plugin manager. Dropping it stops every session and
/// unlinks `kubelet.sock` (prefer [`shutdown`](Self::shutdown)).
pub struct DevicePluginManager {
    shared: Arc<Shared>,
    server: Option<GrpcServerHandle>,
    sweeper: JoinHandle<()>,
}

impl std::fmt::Debug for DevicePluginManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevicePluginManager")
            .field("dir", &self.shared.cfg.dir)
            .finish_non_exhaustive()
    }
}

impl DevicePluginManager {
    /// Creates the directory and serves `kubelet.sock` in it (replacing a stale
    /// socket left by an earlier kubelet). When
    /// [`DevicePluginConfig::clear_plugin_sockets`] is enabled (default only
    /// for [`DEFAULT_DEVICE_PLUGIN_DIR`]), pre-existing direct-child
    /// non-hidden `*.sock` Unix sockets in the pinned non-symlink directory
    /// are then unlinked so plugins watching their own socket restart and
    /// and register again. Symlinks, non-sockets, lock files and nested
    /// directories are left untouched, and nothing is removed if a live
    /// kubelet already serves `kubelet.sock`. Must run inside a Tokio runtime.
    ///
    /// # Errors
    /// Directory creation or bind failures; `AddrInUse` if a live kubelet
    /// already serves the socket.
    pub fn start(cfg: DevicePluginConfig) -> io::Result<Self> {
        // Upstream creates the directory 0750.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(&cfg.dir)?;
        let socket = cfg.dir.join(KUBELET_SOCKET);
        let clear_plugin_sockets = cfg.clear_plugin_sockets;
        let shared = Arc::new(Shared {
            registry: DeviceRegistry::new(cfg.max_resources),
            cfg,
            next_gen: AtomicU64::new(0),
            stop: watch::channel(false).0,
        });
        let handler = Arc::new(Registration {
            shared: Arc::clone(&shared),
        });
        let server = if clear_plugin_sockets {
            serve_uds_clearing_siblings(&socket, handler)?
        } else {
            serve_uds(&socket, handler)?
        };
        let sweeper = tokio::spawn(sweep(Arc::clone(&shared)));
        Ok(Self {
            shared,
            server: Some(server),
            sweeper,
        })
    }

    /// Also serves the plugins of the plugin registration directory:
    /// `watched` hands them to this manager from now on.
    pub fn serve_watched(&self, watched: &WatchedPlugins) {
        watched.attach(&self.shared);
    }

    /// `kubelet.sock`.
    #[must_use]
    pub fn socket_path(&self) -> PathBuf {
        self.shared.cfg.dir.join(KUBELET_SOCKET)
    }

    /// The device registry (capacity, allocatable, plugin channels).
    #[must_use]
    pub fn registry(&self) -> &DeviceRegistry {
        &self.shared.registry
    }

    /// Every registered resource, by name.
    #[must_use]
    pub fn resources(&self) -> Vec<ResourceView> {
        self.shared.registry.resources()
    }

    /// One resource.
    #[must_use]
    pub fn resource(&self, name: &str) -> Option<ResourceView> {
        self.shared.registry.resource(name)
    }

    /// The connection to `name`'s plugin (for `Allocate` and friends).
    #[must_use]
    pub fn channel(&self, name: &str) -> Option<Arc<UdsChannel>> {
        self.shared.registry.channel(name)
    }

    /// Bumped on every registry change (node status refresh).
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.shared.registry.changes()
    }

    /// Manager events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<DevicePluginEvent> {
        self.shared.registry.subscribe()
    }

    /// Ends every session, stops serving and unlinks `kubelet.sock`.
    pub async fn shutdown(mut self) {
        self.shared.stop.send_replace(true);
        self.sweeper.abort();
        if let Some(server) = self.server.take() {
            server.shutdown(Duration::from_secs(1)).await;
        }
    }
}

impl Drop for DevicePluginManager {
    fn drop(&mut self) {
        self.shared.stop.send_replace(true);
        self.sweeper.abort();
    }
}

async fn sweep(shared: Arc<Shared>) {
    let mut stop = shared.stop.subscribe();
    loop {
        tokio::select! {
            () = tokio::time::sleep(shared.cfg.sweep_interval) => shared.registry.sweep_expired(shared.cfg.grace),
            _ = stop.changed() => return,
        }
    }
}

/// The `Registration` service on `kubelet.sock`.
struct Registration {
    shared: Arc<Shared>,
}

impl GrpcHandler for Registration {
    fn call(
        &self,
        method: &str,
        request: Bytes,
    ) -> impl Future<Output = Result<Vec<u8>, Status>> + Send {
        let shared = Arc::clone(&self.shared);
        let unknown = (method != REGISTER).then(|| format!("unknown method {method}"));
        async move {
            if let Some(error) = unknown {
                return Err(Status::new(Code::Unimplemented, error));
            }
            // Boxed: keeps the handler future under the `large_futures` threshold.
            Box::pin(register(&shared, &request)).await
        }
    }
}

#[cold]
#[inline(never)]
fn refuse(shared: &Shared, resource: String, error: String) -> Status {
    shared.registry.emit(DevicePluginEvent::Rejected {
        resource,
        error: error.clone(),
    });
    Status::new(Code::Unknown, error)
}

/// `Register`: validate, dial the plugin and read its options (upstream
/// `Connect`, any failure goes back to the plugin as `UNKNOWN`, like the plain
/// Go error upstream returns), own the resource, then follow `ListAndWatch`
/// in the background.
async fn register(shared: &Arc<Shared>, raw: &[u8]) -> Result<Vec<u8>, Status> {
    let req: RegisterRequest = decode_request(raw)?;
    if let Err(error) = validate(&req) {
        return Err(refuse(shared, req.resource_name, error));
    }
    let endpoint = shared.cfg.dir.join(&req.endpoint);
    connect(shared, req.resource_name, endpoint).await?;
    Ok(Empty {}.encode_to_vec())
}

/// Upstream `connectClient`: dials the plugin of `resource` at `endpoint` and
/// follows it. Returns the generation of the registration.
pub(crate) async fn connect(
    shared: &Arc<Shared>,
    resource: String,
    endpoint: PathBuf,
) -> Result<u64, Status> {
    let refuse = |resource: String, error: String| refuse(shared, resource, error);
    if !shared.registry.has_room_for(&resource) {
        let max = shared.cfg.max_resources;
        let error = format!("more than {max} device-plugin resources");
        return Err(Status::new(Code::ResourceExhausted, error));
    }
    let generation = shared
        .next_gen
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let channel = UdsChannel::new(&endpoint);
    let timeout = shared.cfg.call_timeout;
    let options = match channel
        .unary::<Empty, DevicePluginOptions>(GET_DEVICE_PLUGIN_OPTIONS, &Empty {}, timeout)
        .await
    {
        Ok(options) => options,
        Err(status) => {
            let error = format!(
                "failed to get device plugin options: {status} ({})",
                endpoint.display()
            );
            return Err(refuse(resource, error));
        }
    };
    let registry = &shared.registry;
    let Some(owner) = registry.activate(&resource, generation, &endpoint, options, &channel) else {
        let error = if registry.has_room_for(&resource) {
            format!("a newer registration of {resource} took over")
        } else {
            format!(
                "more than {} device-plugin resources",
                shared.cfg.max_resources
            )
        };
        return Err(refuse(resource, error));
    };
    registry.emit(DevicePluginEvent::Registered {
        resource: resource.clone(),
        endpoint,
    });
    drop(tokio::spawn(session(
        Arc::clone(shared),
        resource,
        channel,
        owner,
        generation,
    )));
    Ok(generation)
}

/// Upstream `Register` validation, plus a plain-name endpoint.
fn validate(req: &RegisterRequest) -> Result<(), String> {
    if req.version != VERSION {
        return Err(format!(
            "requested API version {:?} is not supported by kubelet. Supported versions are [{VERSION:?}]",
            req.version
        ));
    }
    if !is_extended_resource_name(&req.resource_name) {
        return Err(format!(
            "the ResourceName {:?} is invalid",
            req.resource_name
        ));
    }
    let e = req.endpoint.as_str();
    if e.is_empty() || e == "." || e == ".." || e.contains('/') || e.contains('\0') {
        return Err(format!(
            "the endpoint {e:?} must be a socket name in the device-plugin directory"
        ));
    }
    Ok(())
}

/// One registration's `ListAndWatch`: follow the device list and probe the
/// plugin until the stream ends, a newer registration takes over or the
/// manager stops.
async fn session(
    shared: Arc<Shared>,
    resource: String,
    channel: Arc<UdsChannel>,
    mut owner: watch::Receiver<u64>,
    generation: u64,
) {
    let mut stop = shared.stop.subscribe();
    if *stop.borrow_and_update() {
        return;
    }
    let open = channel.server_streaming::<Empty, ListAndWatchResponse>(
        LIST_AND_WATCH,
        &Empty {},
        shared.cfg.call_timeout,
    );
    // Boxed: keeps the session future under the `large_futures` threshold.
    let mut stream = match Box::pin(open).await {
        Ok(stream) => stream,
        Err(status) => {
            let error = format!("ListAndWatch: {status}");
            shared.registry.disconnect(&resource, generation, error);
            return;
        }
    };
    let every = shared.cfg.probe_interval;
    let mut probe = tokio::time::interval_at(Instant::now() + every, every);
    probe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let error = loop {
        // `Streaming::message` only awaits the next body frame, so losing
        // the race to another branch drops no message. Biased order ensures
        // shutdown, takeover, or a ended/errored `ListAndWatch` stream always
        // takes precedence over a periodic liveness probe tick.
        tokio::select! {
            biased;
            _ = stop.changed() => return,
            changed = owner.changed() => {
                if changed.is_err() || *owner.borrow_and_update() != generation {
                    return; // replaced (or removed): the new owner reports.
                }
            }
            msg = stream.message() => match msg {
                Ok(Some(resp)) => shared.registry.update(&resource, generation, &resp),
                Ok(None) => break "ListAndWatch ended".to_owned(),
                Err(status) => break format!("ListAndWatch: {status}"),
            },
            _ = probe.tick() => {
                let call = Box::pin(channel.unary::<Empty, DevicePluginOptions>(
                    GET_DEVICE_PLUGIN_OPTIONS,
                    &Empty {},
                    shared.cfg.call_timeout,
                ));
                // A slow probe never holds up a stop or a takeover.
                let ok = tokio::select! {
                    r = call => r.is_ok(),
                    _ = owner.changed() => return,
                    _ = stop.changed() => return,
                };
                shared.registry.set_responsive(&resource, generation, ok);
            }
        }
    };
    shared.registry.disconnect(&resource, generation, error);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn req(version: &str, endpoint: &str, resource: &str) -> RegisterRequest {
        RegisterRequest {
            version: version.into(),
            endpoint: endpoint.into(),
            resource_name: resource.into(),
            options: None,
        }
    }

    #[test]
    fn register_validation_matches_upstream_and_confines_the_endpoint() {
        assert_eq!(
            validate(&req(
                VERSION,
                "gpu.intel.com-i915.sock",
                "gpu.intel.com/i915"
            )),
            Ok(())
        );
        let v = validate(&req("v1alpha", "p.sock", "a.b/c")).unwrap_err();
        assert!(v.contains("is not supported by kubelet"), "{v}");
        for bad in ["cpu", "kubernetes.io/gpu", "requests.a.b/c"] {
            let e = validate(&req(VERSION, "p.sock", bad)).unwrap_err();
            assert!(e.contains("is invalid"), "{bad}: {e}");
        }
        for bad in [
            "",
            ".",
            "..",
            "../kubelet.sock",
            "sub/p.sock",
            "/abs.sock",
            "a\0b",
        ] {
            let e = validate(&req(VERSION, bad, "a.b/c")).unwrap_err();
            assert!(e.contains("socket name"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn clear_plugin_sockets_defaults_only_to_upstream_dir() {
        assert!(DevicePluginConfig::default().clear_plugin_sockets);
        assert!(DevicePluginConfig::new(DEFAULT_DEVICE_PLUGIN_DIR).clear_plugin_sockets);
        assert!(
            DevicePluginConfig::new(format!("{DEFAULT_DEVICE_PLUGIN_DIR}/")).clear_plugin_sockets
        );
        assert!(!DevicePluginConfig::new("/run").clear_plugin_sockets);
        assert!(!DevicePluginConfig::new("/run/dp").clear_plugin_sockets);
        assert!(
            !DevicePluginConfig::new("/var/lib/kubelet/device-plugins/../../run")
                .clear_plugin_sockets
        );
        assert!(
            DevicePluginConfig::new("/run/dp")
                .with_clear_plugin_sockets(true)
                .clear_plugin_sockets
        );
        assert!(
            !DevicePluginConfig::new(DEFAULT_DEVICE_PLUGIN_DIR)
                .with_clear_plugin_sockets(false)
                .clear_plugin_sockets
        );
    }
}
