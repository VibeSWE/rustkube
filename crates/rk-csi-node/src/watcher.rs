//! `plugins_registry` watcher and kubelet plugin-registration handshake.
//!
//! Discovery is event driven: an `inotify` watch (`IN_CREATE | IN_MOVED_TO |
//! IN_DELETE | IN_MOVED_FROM`) on the registry directory, preceded by a full
//! scan so sockets created before the kubelet started are picked up. If
//! `inotify` is unavailable (or the queue overflows / the directory is
//! replaced) the watcher falls back to rescanning on an interval. Sockets are
//! tracked by `(path, inode)` so a plugin that restarts and re-binds its
//! socket is registered again; the registration of the previous socket at
//! that path stays committed until the new one is accepted (it is then
//! swapped in atomically) and is only dropped once the path is gone.
//!
//! For every new `*.sock` the watcher runs the upstream kubelet handshake
//! (what stock `node-driver-registrar` expects):
//! 1. `Registration.GetInfo` (retried briefly: the socket file appears at
//!    `bind(2)`, slightly before `listen(2)`),
//! 2. validates `type == "CSIPlugin"`, a non-empty name and a `1.x`
//!    `supported_versions` entry,
//! 3. dials the CSI endpoint: `NodeGetInfo` (non-empty `node_id`),
//!    `NodeGetCapabilities`, best-effort `GetPluginInfo`,
//! 4. runs the optional [`RegistrationHook`] on the *candidate* (the
//!    kubelet's `nodeInfoManager.InstallCSIDriver` step: validating and
//!    publishing the driver into the node's `CSINode`), bounded by
//!    [`PluginWatcherConfig::hook_timeout`], then commits the driver into
//!    the [`CsiPluginRegistry`] and calls `NotifyRegistrationStatus(true)`.
//!    Any failure is reported with `NotifyRegistrationStatus(false, error)`
//!    instead. F-321 r9, as the kubelet: once the plugin is identified,
//!    any failure (a CSI call, a rejected or timed-out candidate, a failed
//!    acknowledgement) unregisters its name outright
//!    ([`CsiPluginRegistry::deregister`] without a socket), an earlier
//!    registration of the same driver included.
//!
//! `DevicePlugin` registrations go to the [`DevicePluginHandler`], when the
//! watcher has one, in place of steps 2-4.
//!
//! Transient handshake failures (and a failed `NotifyRegistrationStatus(true)`,
//! which deregisters the name) are retried with capped exponential
//! backoff for as long as the socket inode exists — there is no attempt cap.
//! On startup, registry entries announced through a socket in the watched
//! directory that no longer registers are deregistered. Shutdown is observed
//! between (and during) handshakes, never only after a full rescan.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::future::Future;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use rustix::fs::inotify;
use tokio::io::unix::AsyncFd;
use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinHandle;

use crate::client::{CsiNodeClient, RegistrationClient};
use crate::dra::{
    DEFAULT_DRA_RPC_TIMEOUT, DraPluginClient, DraPluginRegistry, RegisteredDraPlugin,
    negotiate_dra_version,
};
use crate::registration::{
    CSI_PLUGIN_TYPE, DEVICE_PLUGIN_TYPE, DRA_PLUGIN_TYPE, highest_supported_csi_version,
};
use crate::registry::{CsiPluginRegistry, NodeCapabilities, RegisteredCsiDriver};
use crate::status::{Code, Status};

/// Future returned by [`RegistrationHook::before_commit`].
pub type HookFuture = Pin<Box<dyn Future<Output = Result<(), Status>> + Send + 'static>>;

/// Runs after a successful handshake on the *candidate* driver, before it
/// is committed into the registry and before `NotifyRegistrationStatus(true)`
/// (upstream `csi.RegistrationHandler.RegisterPlugin` → `InstallCSIDriver`).
///
/// While the hook runs, the registry still holds whatever was registered
/// before (e.g. the working registration a re-registering plugin replaces),
/// so mounts keep resolving. `Ok` commits the candidate; an `Err` (or a
/// timeout) unregisters the name, an earlier registration included, as
/// upstream `RegisterPlugin` does on an `InstallCSIDriver` error (F-321
/// r9), and is reported to the plugin with
/// `NotifyRegistrationStatus(false, message)`; a transient status
/// ([`Status::is_transient`]) is retried with the handshake backoff while
/// the socket exists. The watcher bounds the whole call (including any
/// lock the hook waits for) by [`PluginWatcherConfig::hook_timeout`]
/// (`DEADLINE_EXCEEDED`, transient); shutdown also cancels it.
pub trait RegistrationHook: Send + Sync + 'static {
    /// Validates and publishes `candidate` (not yet in the registry).
    fn before_commit(&self, candidate: Arc<RegisteredCsiDriver>) -> HookFuture;
}

/// Default [`PluginWatcherConfig::hook_timeout`].
pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(30);

/// Upstream kubelet plugin registration directory.
pub const DEFAULT_PLUGINS_REGISTRY_DIR: &str = "/var/lib/kubelet/plugins_registry";

/// Watcher configuration.
#[derive(Clone, Debug)]
pub struct PluginWatcherConfig {
    /// Directory to watch (`/var/lib/kubelet/plugins_registry`).
    pub dir: PathBuf,
    /// Per-RPC deadline for handshake calls.
    pub rpc_timeout: Duration,
    /// Per-RPC deadline baked into registered [`CsiNodeClient`]s.
    pub csi_rpc_timeout: Duration,
    /// Rescan interval when `inotify` is unavailable.
    pub fallback_poll_interval: Duration,
    /// Skip `inotify` and always poll (tests / exotic filesystems).
    pub force_polling: bool,
    /// `GetInfo` attempts while a freshly created socket is not yet listening.
    pub dial_attempts: u32,
    /// First delay before re-running a failed (transient) handshake.
    pub retry_initial_backoff: Duration,
    /// Cap of the exponential handshake retry backoff (retries never stop
    /// while the socket exists).
    pub retry_max_backoff: Duration,
    /// Deadline of one [`RegistrationHook::before_commit`] call; a stalled
    /// hook cannot block further registrations and deregistrations.
    pub hook_timeout: Duration,
}

impl PluginWatcherConfig {
    /// Defaults for `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            rpc_timeout: Duration::from_secs(10),
            csi_rpc_timeout: crate::client::DEFAULT_RPC_TIMEOUT,
            fallback_poll_interval: Duration::from_secs(1),
            force_polling: false,
            dial_attempts: 10,
            retry_initial_backoff: Duration::from_millis(500),
            retry_max_backoff: Duration::from_secs(122),
            hook_timeout: DEFAULT_HOOK_TIMEOUT,
        }
    }
}

/// Observable watcher activity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatcherEvent {
    /// Handshake completed; driver is in the registry.
    Registered {
        /// Driver name.
        driver: String,
        /// Registration socket.
        socket: PathBuf,
    },
    /// Socket removed (or replaced); driver removed from the registry.
    Deregistered {
        /// Driver name.
        driver: String,
        /// Registration socket.
        socket: PathBuf,
    },
    /// Handshake failed; the plugin was told via
    /// `NotifyRegistrationStatus(false, error)` when reachable.
    Rejected {
        /// Registration socket.
        socket: PathBuf,
        /// Reason.
        error: String,
    },
}

#[derive(Clone, Debug)]
struct Tracked {
    ino: u64,
    driver: Option<String>,
    kind: PluginKind,
    /// Last failure was transient (`UNAVAILABLE`, `DEADLINE_EXCEEDED`, ...)
    /// or a failed acknowledgement.
    retryable: bool,
    /// Consecutive failed handshakes on this inode.
    failures: u32,
    /// Earliest time of the next retry.
    next_retry: Instant,
}

/// Which registry holds a registered plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PluginKind {
    Csi,
    Dra,
    Device,
}

enum Handshaken {
    Csi(RegisteredCsiDriver),
    Dra(RegisteredDraPlugin),
    /// The resource, registered with the [`DevicePluginHandler`].
    Device(String),
}

/// Future of [`DevicePluginHandler::register`].
pub type DeviceRegisterFuture<'a> = Pin<Box<dyn Future<Output = Result<(), Status>> + Send + 'a>>;

/// The device manager's side of `DevicePlugin` registrations found in the
/// plugin registration directory (upstream `cm/devicemanager/plugin/v1beta1`
/// `handler.go`).
pub trait DevicePluginHandler: Send + Sync + 'static {
    /// Upstream `ValidatePlugin`.
    ///
    /// # Errors
    /// `resource` or `versions` are not acceptable.
    fn validate(&self, resource: &str, versions: &[String]) -> Result<(), Status>;

    /// Upstream `RegisterPlugin`: connects to the plugin at `endpoint`,
    /// announced through the registration socket `socket`.
    fn register<'a>(
        &'a self,
        resource: &'a str,
        socket: &'a Path,
        endpoint: &'a Path,
    ) -> DeviceRegisterFuture<'a>;

    /// Upstream `DeRegisterPlugin`: `false` when `resource` is not registered
    /// through `socket`.
    fn deregister(&self, resource: &str, socket: &Path) -> bool;
}

/// Why a handshake did not produce a candidate ([`PluginWatcher::add`]).
enum Refusal {
    /// `GetInfo` failed or announced an unusable plugin: nothing named.
    Unidentified(Status),
    /// F-321 r10 (R9-3): upstream `ValidatePlugin` refused the plugin
    /// before registration started: no cleanup, any incumbent of the name
    /// stays; retried while the socket exists (eligible once the incumbent
    /// left).
    Invalid(Status),
    /// A CSI call of upstream `RegisterPlugin` failed: the name is
    /// unregistered (`unregisterDriver(name)`).
    Failed(Status, String),
}

/// Upstream `validateDriverName` (`pkg/kubelet/cm/dra/plugin`): a DRA driver
/// name follows the rules of a CSI driver name.
fn validate_dra_driver_name(name: &str) -> Result<(), Status> {
    const MAX_LEN: usize = 63;
    let why = if name.is_empty() {
        "Required value".to_owned()
    } else if name.len() > MAX_LEN {
        format!("Too long: may not be more than {MAX_LEN} bytes")
    } else {
        let errors = rk_api_meta::validation::is_dns1123_subdomain(&name.to_ascii_lowercase());
        if errors.is_empty() {
            return Ok(());
        }
        format!("Invalid value: {name:?}: {}", errors.join("; "))
    };
    Err(Status::new(
        Code::InvalidArgument,
        format!("invalid DRA driver name: driverName: {why}"),
    ))
}

/// Capped exponential backoff after `failures` consecutive failures.
fn retry_delay(config: &PluginWatcherConfig, failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(20);
    config
        .retry_initial_backoff
        .saturating_mul(1u32 << shift)
        .min(config.retry_max_backoff)
}

/// Watches `plugins_registry` and drives registration into a
/// [`CsiPluginRegistry`].
pub struct PluginWatcher {
    config: PluginWatcherConfig,
    registry: CsiPluginRegistry,
    dra_registry: Option<DraPluginRegistry>,
    devices: Option<Arc<dyn DevicePluginHandler>>,
    hook: Option<Arc<dyn RegistrationHook>>,
    events: broadcast::Sender<WatcherEvent>,
    tracked: BTreeMap<PathBuf, Tracked>,
    /// Set while directory enumeration keeps failing: `(failures, next
    /// attempt)`. Existing registrations are preserved meanwhile.
    rescan_retry: Option<(u32, Instant)>,
    /// Stale registrations of a previous instance were reconciled (needs
    /// one successful enumeration first).
    stale_reconciled: bool,
}

impl core::fmt::Debug for PluginWatcher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PluginWatcher")
            .field("config", &self.config)
            .field("hook", &self.hook.is_some())
            .field("tracked", &self.tracked.len())
            .finish_non_exhaustive()
    }
}

/// Handle to a spawned [`PluginWatcher`]; dropping it stops the watcher.
#[derive(Debug)]
pub struct PluginWatcherHandle {
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    events: broadcast::Sender<WatcherEvent>,
}

impl PluginWatcherHandle {
    /// Subscribes to watcher events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<WatcherEvent> {
        self.events.subscribe()
    }

    /// Stops the watcher and waits for it to exit.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _sent = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _joined = task.await;
        }
    }
}

impl Drop for PluginWatcherHandle {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

fn is_candidate(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|n| n.ends_with(".sock") && !n.starts_with('.'))
}

/// Socket inode of `path`, `None` if it is missing or not a socket.
fn socket_inode(path: &Path) -> Option<u64> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.file_type().is_socket())
        .map(|m| m.ino())
}

/// Snapshot of `(path, inode)` for every candidate socket in `dir`.
fn scan_dir(dir: &Path) -> io::Result<BTreeMap<PathBuf, u64>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !is_candidate(&entry.file_name()) {
            continue;
        }
        let path = entry.path();
        if let Some(ino) = socket_inode(&path) {
            out.insert(path, ino);
        }
    }
    Ok(out)
}

fn init_inotify(dir: &Path) -> io::Result<AsyncFd<OwnedFd>> {
    let fd = inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC)?;
    inotify::add_watch(
        &fd,
        dir,
        inotify::WatchFlags::CREATE
            | inotify::WatchFlags::MOVED_TO
            | inotify::WatchFlags::DELETE
            | inotify::WatchFlags::MOVED_FROM
            | inotify::WatchFlags::DELETE_SELF
            | inotify::WatchFlags::MOVE_SELF
            | inotify::WatchFlags::ONLYDIR,
    )?;
    // `AsyncFd::new` is deprecated in favour of the `unsafe` `register`
    // because a borrowed fd could be closed behind the reactor's back. Here
    // the `OwnedFd` is moved into the `AsyncFd` and never exposed, so the
    // I/O-safety precondition holds and the crate stays `forbid(unsafe_code)`.
    #[allow(deprecated)]
    AsyncFd::new(fd)
}

/// What a batch of inotify events asks the watcher to do.
#[derive(Debug, Default)]
struct InotifyBatch {
    changed: BTreeSet<PathBuf>,
    /// Paths whose previous socket was unlinked / moved away in this batch.
    /// A re-bound socket can reuse the freed inode number, so the inode
    /// alone cannot prove that the registrar restarted (upstream kubelet
    /// likewise re-registers on every create).
    removed: BTreeSet<PathBuf>,
    rescan: bool,
    lost_watch: bool,
    retry: bool,
}

/// Drains every queued event (non-blocking). `WouldBlock` when none.
fn read_inotify(fd: &OwnedFd, dir: &Path, batch: &mut InotifyBatch) -> io::Result<()> {
    let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
    let mut reader = inotify::Reader::new(fd, &mut buf);
    let mut got_any = false;
    loop {
        match reader.next() {
            Ok(event) => {
                got_any = true;
                let flags = event.events();
                if flags.contains(inotify::ReadFlags::QUEUE_OVERFLOW) {
                    batch.rescan = true;
                }
                if flags.intersects(
                    inotify::ReadFlags::DELETE_SELF
                        | inotify::ReadFlags::MOVE_SELF
                        | inotify::ReadFlags::IGNORED,
                ) {
                    batch.lost_watch = true;
                    batch.rescan = true;
                }
                if let Some(name) = event.file_name() {
                    let name = OsStr::from_bytes(name.to_bytes());
                    if is_candidate(name) {
                        let path = dir.join(name);
                        if flags
                            .intersects(inotify::ReadFlags::DELETE | inotify::ReadFlags::MOVED_FROM)
                        {
                            batch.removed.insert(path.clone());
                        }
                        batch.changed.insert(path);
                    }
                }
            }
            Err(rustix::io::Errno::AGAIN) if got_any => return Ok(()),
            Err(rustix::io::Errno::AGAIN) => return Err(io::ErrorKind::WouldBlock.into()),
            Err(e) => return Err(e.into()),
        }
    }
}

impl PluginWatcher {
    /// A watcher feeding `registry`.
    #[must_use]
    pub fn new(config: PluginWatcherConfig, registry: CsiPluginRegistry) -> Self {
        let (events, _) = broadcast::channel(64);
        Self {
            config,
            registry,
            dra_registry: None,
            devices: None,
            hook: None,
            events,
            tracked: BTreeMap::new(),
            rescan_retry: None,
            stale_reconciled: false,
        }
    }

    /// Enables kubelet `DRAPlugin` registration into `dra_registry`.
    #[must_use]
    pub fn with_dra_registry(mut self, dra_registry: DraPluginRegistry) -> Self {
        self.dra_registry = Some(dra_registry);
        self
    }

    /// Hands `DevicePlugin` registrations to `devices`.
    #[must_use]
    pub fn with_device_plugins(mut self, devices: Arc<dyn DevicePluginHandler>) -> Self {
        self.devices = Some(devices);
        self
    }

    /// Runs `hook` for every successful handshake before acknowledging the
    /// registration (see [`RegistrationHook`]).
    #[must_use]
    pub fn with_registration_hook(mut self, hook: Arc<dyn RegistrationHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Subscribes to watcher events (subscribe before [`Self::spawn`] to see
    /// the initial scan).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<WatcherEvent> {
        self.events.subscribe()
    }

    /// Runs the watcher on the current Tokio runtime.
    #[must_use]
    pub fn spawn(self) -> PluginWatcherHandle {
        let (tx, rx) = oneshot::channel();
        let events = self.events.clone();
        let task = tokio::spawn(self.run(rx));
        PluginWatcherHandle {
            shutdown: Some(tx),
            task: Some(task),
            events,
        }
    }

    fn emit(&self, event: WatcherEvent) {
        let _receivers = self.events.send(event);
    }

    /// Watch loop until `shutdown` resolves (or its sender is dropped).
    ///
    /// Every await (initial scan, handshakes, retries) races `shutdown`, so a
    /// stop request is honoured promptly even while sockets hang.
    pub async fn run(mut self, mut shutdown: oneshot::Receiver<()>) {
        let dir = self.config.dir.clone();
        // A failure here is tolerated: the directory may appear later and the
        // polling fallback picks it up.
        let _created = {
            let dir = dir.clone();
            tokio::task::spawn_blocking(move || std::fs::create_dir_all(&dir)).await
        };
        let mut notify = if self.config.force_polling {
            None
        } else {
            init_inotify(&dir).ok()
        };
        tokio::select! {
            biased;
            _ = &mut shutdown => return,
            () = self.startup() => {}
        }
        let mut poll = tokio::time::interval(self.config.fallback_poll_interval);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let batch = tokio::select! {
                biased;
                _ = &mut shutdown => break,
                batch = next_batch(notify.as_ref(), &dir) => batch,
                _ = poll.tick() => InotifyBatch {
                    rescan: notify.is_none(),
                    retry: true,
                    ..InotifyBatch::default()
                },
            };
            if batch.lost_watch {
                notify = None;
            }
            if batch.rescan && notify.is_none() && !self.config.force_polling {
                notify = init_inotify(&dir).ok();
            }
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                () = self.process(batch) => {}
            }
        }
    }

    /// Initial scan, then (once an enumeration has succeeded) drops registry
    /// entries announced through sockets of this directory that did not
    /// (re-)register.
    async fn startup(&mut self) {
        self.rescan().await;
    }

    /// Deregisters every driver whose registration socket lives in the
    /// watched directory but is not a tracked, registered socket (left over
    /// from a previous watcher instance or a socket removed while no watcher
    /// ran).
    fn reconcile_stale_registrations(&mut self) {
        for name in self.registry.names() {
            let Some(d) = self.registry.get(&name) else {
                continue;
            };
            let socket = d.registration_socket.clone();
            if socket.parent() != Some(self.config.dir.as_path()) {
                continue;
            }
            let live = self.tracked.get(&socket).is_some_and(|t| {
                t.kind == PluginKind::Csi && t.driver.as_deref() == Some(name.as_str())
            });
            if !live && self.registry.deregister(&name, Some(&socket)) {
                self.emit(WatcherEvent::Deregistered {
                    driver: name,
                    socket,
                });
            }
        }
        if let Some(dra) = &self.dra_registry {
            for (name, socket) in dra.entries() {
                if socket.parent() != Some(self.config.dir.as_path()) {
                    continue;
                }
                let live = self.tracked.get(&socket).is_some_and(|t| {
                    t.kind == PluginKind::Dra && t.driver.as_deref() == Some(name.as_str())
                });
                if !live && dra.deregister(&name, Some(&socket)) {
                    self.emit(WatcherEvent::Deregistered {
                        driver: name,
                        socket,
                    });
                }
            }
        }
    }

    async fn process(&mut self, batch: InotifyBatch) {
        let retry_rescan = batch.retry
            && self
                .rescan_retry
                .is_some_and(|(_, at)| at <= Instant::now());
        if batch.rescan || retry_rescan {
            self.rescan().await;
        }
        for path in batch.changed {
            // An unlinked socket is replaced even if the new one reused its
            // inode number.
            let replaced = batch.removed.contains(&path);
            self.reconcile_path(&path, replaced).await;
        }
        if batch.retry {
            self.retry_failed().await;
        }
    }

    /// Re-runs the handshake for sockets whose last attempt failed with a
    /// transient status (or whose acknowledgement failed), with capped
    /// exponential backoff and no attempt limit while the socket exists.
    async fn retry_failed(&mut self) {
        let now = Instant::now();
        let due: Vec<(PathBuf, u64, u32)> = self
            .tracked
            .iter()
            .filter(|(_, t)| t.driver.is_none() && t.retryable && t.next_retry <= now)
            .map(|(p, t)| (p.clone(), t.ino, t.failures))
            .collect();
        for (path, ino, failures) in due {
            self.tracked.remove(&path);
            self.add(path.clone(), ino, None).await;
            if let Some(t) = self.tracked.get_mut(&path) {
                if t.driver.is_none() {
                    t.failures = failures.saturating_add(1);
                    t.next_retry = Instant::now() + retry_delay(&self.config, t.failures);
                }
            }
        }
    }

    /// Re-enumerates the directory and converges tracking. An enumeration
    /// I/O error (other than the directory being gone) never counts as
    /// "every socket vanished": existing registrations are preserved and the
    /// enumeration is retried with capped exponential backoff.
    async fn rescan(&mut self) {
        let dir = self.config.dir.clone();
        let scanned = tokio::task::spawn_blocking(move || scan_dir(&dir))
            .await
            .unwrap_or_else(|e| Err(io::Error::other(e.to_string())));
        let current = match scanned {
            Ok(current) => current,
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(_) => {
                let failures = self.rescan_retry.map_or(0, |(f, _)| f).saturating_add(1);
                let at = Instant::now() + retry_delay(&self.config, failures);
                self.rescan_retry = Some((failures, at));
                return;
            }
        };
        self.rescan_retry = None;
        let gone: Vec<PathBuf> = self
            .tracked
            .keys()
            .filter(|p| !current.contains_key(*p))
            .cloned()
            .collect();
        for path in gone {
            self.remove(&path);
        }
        for (path, ino) in current {
            self.observe(path, Some(ino), false).await;
        }
        if !self.stale_reconciled {
            self.stale_reconciled = true;
            self.reconcile_stale_registrations();
            // Every socket of this first successful enumeration had its
            // handshake attempt (awaited above): the registry now lists
            // exactly the live drivers.
            self.registry.mark_initial_scan_complete();
        }
    }

    async fn reconcile_path(&mut self, path: &Path, replaced: bool) {
        let ino = {
            let path = path.to_owned();
            tokio::task::spawn_blocking(move || socket_inode(&path))
                .await
                .ok()
                .flatten()
        };
        self.observe(path.to_owned(), ino, replaced).await;
    }

    /// Converges tracking for `path` given its current socket inode
    /// (`replaced`: the previous socket at `path` was unlinked meanwhile).
    /// A new socket at a tracked path is handshaken while the registration
    /// of the previous one stays committed ([`Self::add`] swaps it); so is a
    /// socket at an untracked path the registry already holds a driver for
    /// (a watcher restarted over an existing registry).
    async fn observe(&mut self, path: PathBuf, ino: Option<u64>, replaced: bool) {
        match (self.tracked.get(&path).map(|t| t.ino), ino) {
            (Some(old), Some(new)) if old == new && !replaced => {}
            (Some(_), Some(new)) => {
                let prior = self
                    .tracked
                    .remove(&path)
                    .and_then(|t| t.driver.map(|d| (d, t.kind)));
                self.add(path, new, prior).await;
            }
            (None, Some(new)) => {
                let prior = self.registered_through(&path);
                self.add(path, new, prior).await;
            }
            (Some(_), None) => self.remove(&path),
            (None, None) => {}
        }
    }

    fn remove(&mut self, path: &Path) {
        let Some(t) = self.tracked.remove(path) else {
            return;
        };
        if let Some(driver) = t.driver {
            self.deregister_from(driver, t.kind, path);
        }
    }

    /// The registered driver announced through the socket at `path`, if any.
    fn registered_through(&self, path: &Path) -> Option<(String, PluginKind)> {
        if let Some(name) = self.registry.names().into_iter().find(|name| {
            self.registry
                .get(name)
                .is_some_and(|d| d.registration_socket == path)
        }) {
            return Some((name, PluginKind::Csi));
        }
        self.dra_registry
            .as_ref()
            .and_then(|dra| dra.driver_for_socket(path))
            .map(|name| (name, PluginKind::Dra))
    }

    /// Deregisters `driver` if it is still registered through `path`.
    fn deregister_from(&self, driver: String, kind: PluginKind, path: &Path) {
        let removed = match kind {
            PluginKind::Csi => self.registry.deregister(&driver, Some(path)),
            PluginKind::Dra => self
                .dra_registry
                .as_ref()
                .is_some_and(|dra| dra.deregister(&driver, Some(path))),
            PluginKind::Device => self
                .devices
                .as_ref()
                .is_some_and(|devices| devices.deregister(&driver, path)),
        };
        if removed {
            self.emit(WatcherEvent::Deregistered {
                driver,
                socket: path.to_owned(),
            });
        }
    }

    /// Handshakes the socket at `path`; `prior` is the driver registered
    /// through a previous socket at `path`: replaced when the new socket
    /// registers the same driver, deregistered otherwise (F-321 r9: a
    /// predecessor is never kept, as upstream, whose reconciler
    /// deregisters a replaced socket's plugin). A failure once registration
    /// started (the plugin identified and validated) unregisters its name
    /// (upstream `RegisterPlugin` calls `unregisterDriver(name)` on a
    /// `NodeGetInfo` error); a refused validation (R9-3) leaves the
    /// registry as it is.
    async fn add(&mut self, path: PathBuf, ino: u64, prior: Option<(String, PluginKind)>) {
        let reg = RegistrationClient::new(path.clone(), self.config.rpc_timeout);
        let (driver, kind, retryable) = match self.handshake(&reg, &path).await {
            Ok(Handshaken::Csi(driver)) => {
                let (name, retryable) = Box::pin(self.publish(&reg, &path, driver)).await;
                (name, PluginKind::Csi, retryable)
            }
            Ok(Handshaken::Dra(plugin)) => {
                let (name, retryable) = self.publish_dra(&reg, &path, plugin).await;
                (name, PluginKind::Dra, retryable)
            }
            Ok(Handshaken::Device(resource)) => {
                let (name, retryable) = self.acknowledge_device(&reg, &path, resource).await;
                (name, PluginKind::Device, retryable)
            }
            Err(refusal) => {
                let (status, retryable) = match refusal {
                    Refusal::Unidentified(status) => {
                        let transient = status.is_transient();
                        (status, transient)
                    }
                    Refusal::Invalid(status) => (status, true),
                    Refusal::Failed(status, name) => {
                        let _removed = self.registry.deregister(&name, None);
                        let transient = status.is_transient();
                        (status, transient)
                    }
                };
                let error = status.message().to_owned();
                // Best effort: the plugin may already be gone.
                let _notified = reg.notify_registration_status(false, &error).await;
                self.emit(WatcherEvent::Rejected {
                    socket: path.clone(),
                    error,
                });
                (None, PluginKind::Csi, retryable)
            }
        };
        if let Some((prior_name, prior_kind)) =
            prior.filter(|(p, d)| driver.as_ref() != Some(p) || *d != kind)
        {
            self.deregister_from(prior_name, prior_kind, &path);
        }
        self.tracked.insert(
            path,
            Tracked {
                ino,
                driver,
                kind,
                retryable,
                failures: 1,
                next_retry: Instant::now() + retry_delay(&self.config, 1),
            },
        );
    }

    /// Tells the device plugin behind `path` that `resource` is registered;
    /// one that cannot be told is dropped and tried again.
    async fn acknowledge_device(
        &self,
        reg: &RegistrationClient,
        path: &Path,
        resource: String,
    ) -> (Option<String>, bool) {
        let socket = path.to_owned();
        match reg.notify_registration_status(true, "").await {
            Ok(()) => {
                let driver = resource.clone();
                self.emit(WatcherEvent::Registered { driver, socket });
                (Some(resource), false)
            }
            Err(e) => {
                self.deregister_from(resource, PluginKind::Device, path);
                let error = format!("NotifyRegistrationStatus: {e}");
                self.emit(WatcherEvent::Rejected { socket, error });
                (None, true)
            }
        }
    }

    async fn publish_dra(
        &self,
        reg: &RegistrationClient,
        path: &Path,
        plugin: RegisteredDraPlugin,
    ) -> (Option<String>, bool) {
        let Some(dra) = &self.dra_registry else {
            return (None, false);
        };
        let name = plugin.name.clone();
        dra.register(plugin);
        match reg.notify_registration_status(true, "").await {
            Ok(()) => {
                self.emit(WatcherEvent::Registered {
                    driver: name.clone(),
                    socket: path.to_owned(),
                });
                (Some(name), false)
            }
            Err(e) => {
                let _deregistered = dra.deregister(&name, Some(path));
                self.emit(WatcherEvent::Rejected {
                    socket: path.to_owned(),
                    error: format!("NotifyRegistrationStatus: {e}"),
                });
                (None, true)
            }
        }
    }

    /// Runs the hook on the handshaken candidate, commits it into the
    /// registry and acknowledges the registration. Returns the registered
    /// name (`None` when rejected, or deregistered after a failed
    /// acknowledgement) and whether a failure is retryable.
    async fn publish(
        &mut self,
        reg: &RegistrationClient,
        path: &Path,
        driver: RegisteredCsiDriver,
    ) -> (Option<String>, bool) {
        let name = driver.name.clone();
        let candidate = Arc::new(driver);
        if let Err(status) = self.run_hook(Arc::clone(&candidate)).await {
            // F-321 r9: never committed, and `name` is unregistered, an
            // earlier registration included (upstream `RegisterPlugin` calls
            // `unregisterDriver(name)` when `InstallCSIDriver` fails).
            let _removed = self.registry.deregister(&name, None);
            let error = format!("register CSI driver {name}: {}", status.message());
            let _notified = reg.notify_registration_status(false, &error).await;
            self.emit(WatcherEvent::Rejected {
                socket: path.to_owned(),
                error,
            });
            return (None, status.is_transient());
        }
        let _replaced = self.registry.register_arc(Arc::clone(&candidate));
        match reg.notify_registration_status(true, "").await {
            Ok(()) => {
                self.emit(WatcherEvent::Registered {
                    driver: name.clone(),
                    socket: path.to_owned(),
                });
                (Some(name), false)
            }
            Err(e) => {
                // The plugin never learnt it is registered: drop `name`
                // outright, the entry the candidate replaced included, as
                // the kubelet does (`DeRegisterPlugin(name)` on a failed
                // success notification, then `unregisterDriver(name)` with
                // no endpoint or prior-registration check), and retry with
                // backoff while the socket exists.
                let _deregistered = self.registry.deregister(&name, None);
                self.emit(WatcherEvent::Rejected {
                    socket: path.to_owned(),
                    error: format!("NotifyRegistrationStatus: {e}"),
                });
                (None, true)
            }
        }
    }

    /// Runs the registration hook (if any) on `candidate`, bounded by
    /// [`PluginWatcherConfig::hook_timeout`].
    async fn run_hook(&self, candidate: Arc<RegisteredCsiDriver>) -> Result<(), Status> {
        let Some(hook) = self.hook.as_ref() else {
            return Ok(());
        };
        let name = candidate.name.clone();
        let timeout = self.config.hook_timeout;
        match tokio::time::timeout(timeout, hook.before_commit(candidate)).await {
            Ok(res) => res,
            Err(_elapsed) => Err(Status::new(
                Code::DeadlineExceeded,
                format!("publishing driver {name} timed out after {timeout:?}"),
            )),
        }
    }

    async fn get_info_with_retry(
        &self,
        reg: &RegistrationClient,
    ) -> Result<crate::registration::PluginInfo, Status> {
        let mut delay = Duration::from_millis(20);
        let mut attempt = 1;
        loop {
            match reg.get_info().await {
                Err(e) if e.code() == Code::Unavailable && attempt < self.config.dial_attempts => {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_millis(500));
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    /// `GetInfo` and validation (upstream `ValidatePlugin`: the plugin's
    /// type and versions, then [`Self::validate`] against an incumbent of
    /// its name), then the CSI calls of upstream `RegisterPlugin`; a failure
    /// of the latter names the identified driver (its name is unregistered,
    /// [`Self::add`]); a refused validation has no cleanup.
    async fn handshake(
        &self,
        reg: &RegistrationClient,
        socket: &Path,
    ) -> Result<Handshaken, Refusal> {
        let info = self.identify(reg).await.map_err(Refusal::Unidentified)?;
        if info.r#type == DRA_PLUGIN_TYPE {
            let plugin = self.connect_dra(info, socket).map_err(Refusal::Invalid)?;
            return Ok(Handshaken::Dra(plugin));
        }
        if info.r#type == DEVICE_PLUGIN_TYPE {
            return Box::pin(self.connect_device(info, socket))
                .await
                .map(Handshaken::Device)
                .map_err(Refusal::Invalid);
        }
        self.validate(&info, socket).map_err(Refusal::Invalid)?;
        let name = info.name.clone();
        self.connect(info, socket)
            .await
            .map(Handshaken::Csi)
            .map_err(|s| Refusal::Failed(s, name))
    }

    /// F-321 r10 (R9-3): upstream `ValidatePlugin` (v1.37.3
    /// `csi_plugin.go` `validateVersions`, before `RegisterPlugin`, see
    /// `operation_generator.go`): a driver of the same name registered
    /// through another socket stays unless this plugin's highest supported
    /// CSI version is strictly newer than the incumbent's. A plugin at the
    /// incumbent's own socket is its replacement (upstream's reconciler
    /// deregisters a replaced socket's plugin before registering the new
    /// one), validated by version alone.
    fn validate(
        &self,
        info: &crate::registration::PluginInfo,
        socket: &Path,
    ) -> Result<(), Status> {
        let Some(incumbent) = self.registry.get(&info.name) else {
            return Ok(());
        };
        if incumbent.registration_socket == socket {
            return Ok(());
        }
        let new = highest_supported_csi_version(&info.supported_versions);
        let old = highest_supported_csi_version(&incumbent.supported_versions);
        if new > old {
            return Ok(());
        }
        Err(Status::new(
            Code::AlreadyExists,
            format!(
                "validation failed for CSI driver {} at socket {}: another driver with the same \
                 name is already registered with a higher or equal supported version {:?}",
                info.name,
                socket.display(),
                incumbent.supported_versions
            ),
        ))
    }

    async fn identify(
        &self,
        reg: &RegistrationClient,
    ) -> Result<crate::registration::PluginInfo, Status> {
        let info = self.get_info_with_retry(reg).await?;
        if info.r#type == DRA_PLUGIN_TYPE && self.dra_registry.is_some() {
            validate_dra_driver_name(&info.name)?;
            if info.endpoint.is_empty() {
                return Err(Status::new(
                    Code::InvalidArgument,
                    "empty DRA plugin endpoint",
                ));
            }
            if negotiate_dra_version(&info.supported_versions).is_none() {
                return Err(Status::new(
                    Code::InvalidArgument,
                    format!(
                        "none of the DRA versions {:?} are supported by the kubelet (want v1.DRAPlugin or v1beta1.DRAPlugin)",
                        info.supported_versions
                    ),
                ));
            }
            return Ok(info);
        }
        if info.r#type == DEVICE_PLUGIN_TYPE && self.devices.is_some() {
            return Ok(info);
        }
        if info.r#type != CSI_PLUGIN_TYPE {
            return Err(Status::new(
                Code::InvalidArgument,
                format!("no handler registered for plugin type: {}", info.r#type),
            ));
        }
        if info.name.is_empty() {
            return Err(Status::new(Code::InvalidArgument, "plugin name is empty"));
        }
        if highest_supported_csi_version(&info.supported_versions).is_none() {
            return Err(Status::new(
                Code::InvalidArgument,
                format!(
                    "none of the versions specified {:?} are supported by the kubelet (want 1.x)",
                    info.supported_versions
                ),
            ));
        }
        Ok(info)
    }

    /// Validates and registers a device plugin with the device manager.
    /// Returns its resource.
    async fn connect_device(
        &self,
        info: crate::registration::PluginInfo,
        socket: &Path,
    ) -> Result<String, Status> {
        let devices = self.devices.as_ref().ok_or_else(|| {
            Status::new(Code::InvalidArgument, "device plugins are not supported")
        })?;
        devices.validate(&info.name, &info.supported_versions)?;
        let endpoint = if info.endpoint.is_empty() {
            socket.to_owned()
        } else {
            let raw = info.endpoint.trim_start_matches("unix://");
            confined_device_endpoint(&self.config.dir, raw)?
        };
        devices.register(&info.name, socket, &endpoint).await?;
        Ok(info.name)
    }

    fn connect_dra(
        &self,
        info: crate::registration::PluginInfo,
        socket: &Path,
    ) -> Result<RegisteredDraPlugin, Status> {
        let api_version = negotiate_dra_version(&info.supported_versions)
            .ok_or_else(|| Status::new(Code::InvalidArgument, "unsupported DRA version"))?;
        let (endpoint, _) = translate_registration_endpoint(
            &self.config.dir,
            info.endpoint.trim_start_matches("unix://"),
        )?;
        verify_endpoint_on_disk_confinement(&allowed_endpoint_roots(&self.config.dir), &endpoint)?;
        let client = DraPluginClient::new(endpoint.clone(), api_version, DEFAULT_DRA_RPC_TIMEOUT);
        Ok(RegisteredDraPlugin {
            name: info.name,
            endpoint,
            registration_socket: socket.to_owned(),
            api_version,
            supported_versions: info.supported_versions,
            client,
        })
    }

    async fn connect(
        &self,
        info: crate::registration::PluginInfo,
        socket: &Path,
    ) -> Result<RegisteredCsiDriver, Status> {
        let (endpoint, legacy_kubelet_paths) = if info.endpoint.is_empty() {
            (socket.to_owned(), false)
        } else {
            let (ep, legacy) = translate_registration_endpoint(
                &self.config.dir,
                info.endpoint.trim_start_matches("unix://"),
            )?;
            verify_endpoint_on_disk_confinement(&allowed_endpoint_roots(&self.config.dir), &ep)?;
            (ep, legacy)
        };
        let client = CsiNodeClient::new(endpoint.clone(), self.config.rpc_timeout);
        let node = client.node_get_info().await.map_err(|e| {
            Status::new(
                e.code(),
                format!("NodeGetInfo for {}: {}", info.name, e.message()),
            )
        })?;
        if node.node_id.is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                format!("driver {} returned an empty node_id", info.name),
            ));
        }
        let caps = client.node_get_capabilities().await.map_err(|e| {
            Status::new(
                e.code(),
                format!("NodeGetCapabilities for {}: {}", info.name, e.message()),
            )
        })?;
        let vendor_version = client
            .get_plugin_info()
            .await
            .map(|p| p.vendor_version)
            .unwrap_or_default();
        Ok(RegisteredCsiDriver {
            name: info.name,
            endpoint,
            registration_socket: socket.to_owned(),
            supported_versions: info.supported_versions,
            vendor_version,
            node_id: node.node_id,
            max_volumes_per_node: (node.max_volumes_per_node > 0)
                .then_some(node.max_volumes_per_node),
            topology: node
                .accessible_topology
                .map(|t| t.segments)
                .unwrap_or_default(),
            capabilities: NodeCapabilities::from_response(&caps),
            legacy_kubelet_paths,
            client: client.with_timeout(self.config.csi_rpc_timeout),
        })
    }
}

/// Upstream's kubelet root, which plugin manifests name whatever this node's is.
const UPSTREAM_KUBELET_ROOT: &str = "/var/lib/kubelet";

/// `<kubelet_root>` of a watched `<kubelet_root>/plugins_registry`.
fn kubelet_root(plugins_dir: &Path) -> &Path {
    plugins_dir
        .parent()
        .unwrap_or_else(|| Path::new(UPSTREAM_KUBELET_ROOT))
}

/// Where device plugins put their sockets, besides [`allowed_endpoint_roots`]:
/// `device-plugins` of this node's kubelet root and the upstream directory,
/// which the kubelet serves `kubelet.sock` in by default. Unlike the CSI
/// directories it is never remapped. No CSI or DRA endpoint may be there.
fn device_endpoint_roots(plugins_dir: &Path) -> [PathBuf; 2] {
    [kubelet_root(plugins_dir), Path::new(UPSTREAM_KUBELET_ROOT)]
        .map(|root| root.join("device-plugins"))
}

/// The socket of a device plugin announced as `raw`, confined lexically and on
/// disk to [`device_endpoint_roots`] or [`allowed_endpoint_roots`].
fn confined_device_endpoint(plugins_dir: &Path, raw: &str) -> Result<PathBuf, Status> {
    let path = plain_endpoint(raw)?;
    let roots = device_endpoint_roots(plugins_dir);
    if roots.iter().any(|root| is_strictly_beneath(path, root)) {
        verify_endpoint_on_disk_confinement(&roots, path)?;
        return Ok(path.to_owned());
    }
    let (endpoint, _) = translate_registration_endpoint(plugins_dir, raw)?;
    verify_endpoint_on_disk_confinement(&allowed_endpoint_roots(plugins_dir), &endpoint)?;
    Ok(endpoint)
}

fn allowed_endpoint_roots(plugins_dir: &Path) -> [PathBuf; 3] {
    let kubelet_root = kubelet_root(plugins_dir);
    [
        plugins_dir.to_path_buf(),
        kubelet_root.join("plugins"),
        kubelet_root.join("csi"),
    ]
}

fn is_strictly_beneath(path: &Path, root: &Path) -> bool {
    path.strip_prefix(root)
        .is_ok_and(|rem| !rem.as_os_str().is_empty())
}

/// Refuses an existing `endpoint` that a symlink takes out of `roots`.
fn verify_endpoint_on_disk_confinement(roots: &[PathBuf], endpoint: &Path) -> Result<(), Status> {
    let Ok(canon_ep) = std::fs::canonicalize(endpoint) else {
        return Ok(());
    };
    let confined = roots.iter().any(|root| {
        std::fs::canonicalize(root)
            .is_ok_and(|canon_root| is_strictly_beneath(&canon_ep, &canon_root))
    });
    if !confined {
        return Err(Status::new(
            Code::InvalidArgument,
            format!(
                "registration endpoint {} resolves outside allowed kubelet plugin directories",
                endpoint.display()
            ),
        ));
    }
    Ok(())
}

/// An announced endpoint as an absolute path without NUL bytes or `..`.
fn plain_endpoint(raw: &str) -> Result<&Path, Status> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(Status::new(
            Code::InvalidArgument,
            "registration endpoint is empty or contains NUL",
        ));
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(Status::new(
            Code::InvalidArgument,
            format!("registration endpoint {raw:?} must be an absolute path"),
        ));
    }
    if path.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return Err(Status::new(
            Code::InvalidArgument,
            format!("registration endpoint {raw:?} contains disallowed traversal segment"),
        ));
    }
    Ok(path)
}

/// Maps and confines a driver's announced CSI endpoint into this node's actual
/// layout. The watched directory is `<kubelet_root>/plugins_registry`.
///
/// Rejects NUL bytes, relative paths, `.` / `..` traversal components, and any
/// path outside `<kubelet_root>/{plugins_registry,plugins,csi}`.
///
/// External CSI driver manifests bind their hostPaths under the upstream
/// `/var/lib/kubelet` prefix; the kubelet maps those sources to
/// `<kubelet_root>/csi/{pods,plugins}` (and `<kubelet_root>/plugins_registry`),
/// so a registrar reporting `/var/lib/kubelet/plugins/<driver>/csi.sock`
/// means `<kubelet_root>/csi/plugins/<driver>/csi.sock` on this host. Returns
/// whether the legacy layout was detected.
fn translate_registration_endpoint(
    plugins_dir: &Path,
    raw: &str,
) -> Result<(PathBuf, bool), Status> {
    let path = plain_endpoint(raw)?;
    let kubelet_root = kubelet_root(plugins_dir);
    let (mapped, legacy) = if let Ok(rest) = path.strip_prefix(UPSTREAM_KUBELET_ROOT) {
        let first = rest
            .components()
            .next()
            .map(std::path::Component::as_os_str);
        if rest.as_os_str().is_empty() {
            return Err(Status::new(
                Code::InvalidArgument,
                "CSI registration endpoint cannot be /var/lib/kubelet itself",
            ));
        }
        let mapped = if first == Some(OsStr::new("plugins_registry"))
            || first == Some(OsStr::new("csi"))
        {
            kubelet_root.join(rest)
        } else if first == Some(OsStr::new("plugins")) {
            kubelet_root.join("csi").join(rest)
        } else {
            return Err(Status::new(
                Code::InvalidArgument,
                format!(
                    "legacy CSI registration endpoint {raw:?} must be under plugins/, plugins_registry/, or csi/"
                ),
            ));
        };
        (mapped, true)
    } else {
        (path.to_path_buf(), false)
    };
    let roots = allowed_endpoint_roots(plugins_dir);
    if !roots.iter().any(|root| is_strictly_beneath(&mapped, root)) {
        return Err(Status::new(
            Code::InvalidArgument,
            format!("CSI registration endpoint {raw:?} escapes allowed kubelet plugin directories"),
        ));
    }
    Ok((mapped, legacy))
}

async fn next_batch(notify: Option<&AsyncFd<OwnedFd>>, dir: &Path) -> InotifyBatch {
    let Some(afd) = notify else {
        return std::future::pending().await;
    };
    loop {
        let Ok(mut guard) = afd.readable().await else {
            return InotifyBatch {
                rescan: true,
                lost_watch: true,
                ..InotifyBatch::default()
            };
        };
        let mut batch = InotifyBatch::default();
        match guard.try_io(|inner| read_inotify(inner.get_ref(), dir, &mut batch)) {
            Ok(Ok(())) => return batch,
            Ok(Err(_)) => {
                return InotifyBatch {
                    rescan: true,
                    lost_watch: true,
                    ..InotifyBatch::default()
                };
            }
            Err(_would_block) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_backoff_is_capped_and_unbounded_in_attempts() {
        let mut c = PluginWatcherConfig::new("/x");
        c.retry_initial_backoff = Duration::from_millis(100);
        c.retry_max_backoff = Duration::from_secs(1);
        assert_eq!(retry_delay(&c, 1), Duration::from_millis(100));
        assert_eq!(retry_delay(&c, 2), Duration::from_millis(200));
        assert_eq!(retry_delay(&c, 4), Duration::from_millis(800));
        assert_eq!(retry_delay(&c, 5), Duration::from_secs(1));
        assert_eq!(retry_delay(&c, u32::MAX), Duration::from_secs(1));
    }

    #[test]
    fn candidate_names() {
        assert!(is_candidate(OsStr::new("csi-hostpath-reg.sock")));
        assert!(!is_candidate(OsStr::new(".hidden.sock")));
        assert!(!is_candidate(OsStr::new("README")));
        assert!(!is_candidate(OsStr::new("x.sock.tmp")));
    }

    #[test]
    fn legacy_kubelet_endpoints_map_to_the_actual_csi_layout() {
        let reg = Path::new("/data/kubelet/plugins_registry");
        let (p, legacy) =
            translate_registration_endpoint(reg, "/var/lib/kubelet/plugins/csi-mock/csi.sock")
                .expect("valid legacy plugins endpoint");
        assert!(legacy);
        assert_eq!(p, Path::new("/data/kubelet/csi/plugins/csi-mock/csi.sock"));
        let (p, legacy) =
            translate_registration_endpoint(reg, "/var/lib/kubelet/plugins_registry/x.sock")
                .expect("valid legacy registry endpoint");
        assert!(legacy);
        assert_eq!(p, Path::new("/data/kubelet/plugins_registry/x.sock"));
        let actual = "/data/kubelet/plugins/seaweedfs/csi.sock";
        let (p, legacy) =
            translate_registration_endpoint(reg, actual).expect("valid direct plugins endpoint");
        assert!(!legacy);
        assert_eq!(p, Path::new(actual));
    }

    #[test]
    fn exploit_csi_endpoint_traversal_and_outside_root_rejected() {
        let reg = Path::new("/data/kubelet/plugins_registry");
        for bad in [
            "/var/run/docker.sock",
            "/run/containerd/containerd.sock",
            "/var/lib/kubelet/plugins/../../../var/run/docker.sock",
            "/data/kubelet/plugins/../other/evil.sock",
            "/data/kubelet/plugins/a\0b.sock",
            "relative/csi.sock",
            "/var/lib/kubelet/pods/uid/evil.sock",
            "/data/kubelet/plugins",
            "/var/lib/kubelet",
        ] {
            let err = translate_registration_endpoint(reg, bad).expect_err(bad);
            assert_eq!(err.code(), Code::InvalidArgument, "bad endpoint {bad:?}");
        }
    }

    #[test]
    fn device_plugin_endpoints_are_confined_to_their_own_directories() {
        let reg = Path::new("/data/kubelet/plugins_registry");
        for ok in [
            "/var/lib/kubelet/device-plugins/gpu.sock",
            "/data/kubelet/device-plugins/gpu.sock",
            "/data/kubelet/plugins_registry/gpu.sock",
        ] {
            assert_eq!(
                confined_device_endpoint(reg, ok).expect(ok),
                Path::new(ok),
                "never remapped"
            );
        }
        for bad in [
            "/var/lib/kubelet/device-plugins",
            "/var/lib/kubelet/device-plugins/../pods/x.sock",
            "/var/lib/kubelet/device-plugins-2/x.sock",
            "/var/lib/kubelet/pods/uid/x.sock",
            "/other/device-plugins/x.sock",
            "device-plugins/x.sock",
            "/var/lib/kubelet/device-plugins/a\0b.sock",
            "/run/containerd/containerd.sock",
        ] {
            let err = confined_device_endpoint(reg, bad).expect_err(bad);
            assert_eq!(err.code(), Code::InvalidArgument, "{bad:?}");
        }
        // The directory stays closed to CSI and DRA endpoints.
        for csi in [
            "/var/lib/kubelet/device-plugins/gpu.sock",
            "/data/kubelet/device-plugins/gpu.sock",
        ] {
            assert!(translate_registration_endpoint(reg, csi).is_err(), "{csi}");
        }
    }

    #[test]
    fn a_device_plugin_symlink_cannot_leave_its_directory() {
        let root = tempfile::tempdir().expect("tempdir");
        let reg = root.path().join("plugins_registry");
        let plugins = root.path().join("device-plugins");
        let outside = root.path().join("outside");
        for dir in [&reg, &plugins, &outside] {
            std::fs::create_dir(dir).expect("dir");
        }
        std::fs::write(plugins.join("real.sock"), "").expect("file");
        std::fs::write(outside.join("evil.sock"), "").expect("file");
        let link = |to: &Path, name: &str| {
            let at = plugins.join(name);
            std::os::unix::fs::symlink(to, &at).expect("link");
            at
        };
        let check = |p: &Path| confined_device_endpoint(&reg, p.to_str().expect("utf-8"));
        assert!(check(&link(&plugins.join("real.sock"), "alias.sock")).is_ok());
        assert!(check(&link(&outside.join("evil.sock"), "evil.sock")).is_err());
        let dir = link(&outside, "dir");
        assert!(check(&dir.join("evil.sock")).is_err());
    }
}
