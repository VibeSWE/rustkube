//! The kubelet side of device plugins (upstream `devicemanager` +
//! `plugin/v1beta1`): the `Registration` server on `kubelet.sock`, one
//! `ListAndWatch` session per resource and the device registry it feeds.
//!
//! * `Register` is validated like upstream (`v1beta1` only, an extended
//!   resource name, and — stricter than upstream — an endpoint that is a plain
//!   socket name inside the device-plugin directory), answered at once, and the
//!   plugin is dialled in the background (`GetDevicePluginOptions`, then
//!   `ListAndWatch`).
//! * A later `Register` of the same resource (a plugin restart) replaces the
//!   older session once it is connected: the older session ends its stream
//!   (`RST_STREAM`) without marking the resource disconnected. Registrations
//!   are ordered by arrival, so a slow older dial never overrides a newer one.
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
//! re-registrations after a restart (they watch `kubelet.sock` being
//! re-created).

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rk_csi_node::grpc::{Streaming, UdsChannel};
use rk_csi_node::proto::Message as _;
use rk_csi_node::server::{GrpcHandler, GrpcServerHandle, decode_request, serve_uds};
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
}

impl DevicePluginConfig {
    /// Defaults with the device-plugin directory `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            call_timeout: DEFAULT_CALL_TIMEOUT,
            probe_interval: DEFAULT_PROBE_INTERVAL,
            grace: DEFAULT_GRACE,
            sweep_interval: DEFAULT_SWEEP_INTERVAL,
            max_resources: DEFAULT_MAX_RESOURCES,
        }
    }
}

impl Default for DevicePluginConfig {
    /// Defaults in [`DEFAULT_DEVICE_PLUGIN_DIR`].
    fn default() -> Self {
        Self::new(DEFAULT_DEVICE_PLUGIN_DIR)
    }
}
struct Shared {
    cfg: DevicePluginConfig,
    registry: DeviceRegistry,
    next_gen: AtomicU64,
    stop: watch::Sender<bool>,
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
    /// Creates the directory and serves `kubelet.sock` in it (a stale socket
    /// left by an earlier kubelet is replaced, so plugins see it re-created
    /// and register again). Must run inside a Tokio runtime.
    ///
    /// # Errors
    /// Directory creation or bind failures; `AddrInUse` if a live kubelet
    /// already serves the socket.
    pub fn start(cfg: DevicePluginConfig) -> io::Result<Self> {
        std::fs::create_dir_all(&cfg.dir)?;
        let socket = cfg.dir.join(KUBELET_SOCKET);
        let shared = Arc::new(Shared {
            registry: DeviceRegistry::new(cfg.max_resources),
            cfg,
            next_gen: AtomicU64::new(0),
            stop: watch::channel(false).0,
        });
        let server = serve_uds(
            &socket,
            Arc::new(Registration {
                shared: Arc::clone(&shared),
            }),
        )?;
        let sweeper = tokio::spawn(sweep(Arc::clone(&shared)));
        Ok(Self {
            shared,
            server: Some(server),
            sweeper,
        })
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
        let result = if method == REGISTER {
            self.register(&request)
        } else {
            Err(Status::new(
                Code::Unimplemented,
                format!("unknown method {method}"),
            ))
        };
        std::future::ready(result)
    }
}

impl Registration {
    fn register(&self, raw: &[u8]) -> Result<Vec<u8>, Status> {
        let req: RegisterRequest = decode_request(raw)?;
        if let Err(error) = validate(&req) {
            self.shared.registry.emit(DevicePluginEvent::Rejected {
                resource: req.resource_name,
                error: error.clone(),
            });
            // grpc-go maps the plain Go error upstream returns to UNKNOWN.
            return Err(Status::new(Code::Unknown, error));
        }
        if !self.shared.registry.has_room_for(&req.resource_name) {
            let max = self.shared.cfg.max_resources;
            let error = format!("more than {max} device-plugin resources");
            return Err(Status::new(Code::ResourceExhausted, error));
        }
        let generation = self
            .shared
            .next_gen
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        drop(tokio::spawn(session(
            Arc::clone(&self.shared),
            req,
            generation,
        )));
        Ok(Empty {}.encode_to_vec())
    }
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

/// Dials the plugin: options, then the `ListAndWatch` stream.
async fn connect(
    channel: &UdsChannel,
    timeout: Duration,
) -> Result<(DevicePluginOptions, Streaming<ListAndWatchResponse>), Status> {
    let options = channel
        .unary::<Empty, DevicePluginOptions>(GET_DEVICE_PLUGIN_OPTIONS, &Empty {}, timeout)
        .await?;
    let stream = channel
        .server_streaming(LIST_AND_WATCH, &Empty {}, timeout)
        .await?;
    Ok((options, stream))
}

/// One registration: connect, own the resource, follow its device list and
/// probe the plugin until the stream ends, a newer registration takes over
/// or the manager stops.
async fn session(shared: Arc<Shared>, req: RegisterRequest, generation: u64) {
    let resource = req.resource_name;
    let endpoint = shared.cfg.dir.join(&req.endpoint);
    let channel = UdsChannel::new(&endpoint);
    let mut stop = shared.stop.subscribe();
    if *stop.borrow_and_update() {
        return;
    }
    // Boxed: keeps the session future under the `large_futures` threshold.
    let (options, mut stream) = match Box::pin(connect(&channel, shared.cfg.call_timeout)).await {
        Ok(v) => v,
        Err(status) => {
            let error = format!("dial {}: {status}", endpoint.display());
            shared
                .registry
                .emit(DevicePluginEvent::Rejected { resource, error });
            return;
        }
    };
    let Some(mut owner) = shared
        .registry
        .activate(&resource, generation, &endpoint, options, &channel)
    else {
        return;
    };
    shared.registry.emit(DevicePluginEvent::Registered {
        resource: resource.clone(),
        endpoint,
    });
    let every = shared.cfg.probe_interval;
    let mut probe = tokio::time::interval_at(Instant::now() + every, every);
    probe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let error = loop {
        // `Streaming::message` only awaits the next body frame, so losing
        // the race to another branch drops no message.
        tokio::select! {
            msg = stream.message() => match msg {
                Ok(Some(resp)) => shared.registry.update(&resource, generation, &resp),
                Ok(None) => break "ListAndWatch ended".to_owned(),
                Err(status) => break format!("ListAndWatch: {status}"),
            },
            changed = owner.changed() => {
                if changed.is_err() || *owner.borrow_and_update() != generation {
                    return; // replaced (or removed): the new owner reports.
                }
            }
            _ = stop.changed() => return,
            _ = probe.tick() => {
                let ok = Box::pin(channel.unary::<Empty, DevicePluginOptions>(
                    GET_DEVICE_PLUGIN_OPTIONS,
                    &Empty {},
                    shared.cfg.call_timeout,
                ))
                .await
                .is_ok();
                shared.registry.set_responsive(&resource, generation, ok);
            }
        }
    };
    shared.registry.disconnect(&resource, generation, error);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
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
}
