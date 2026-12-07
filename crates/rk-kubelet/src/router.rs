//! `RuntimeClass` handler dispatch: [`RuntimeRouter`] is a [`PodRuntime`]
//! that sends each pod to the backend serving its resolved runtime handler
//! ([`SandboxConfig::runtime_handler`]).
//!
//! * The **default** backend serves the empty handler (no
//!   `runtimeClassName`) plus any explicitly configured alias (e.g. `runc`,
//!   the handler upstream conformance `RuntimeClass` fixtures name).
//! * **Alternate** backends (for example `rustkube-cri-client`'s
//!   `CriPodRuntime` for `cri:<unix-socket>` handlers) serve exactly the
//!   handler names they were registered under.
//! * Every other handler fails closed: `create_sandbox` returns
//!   [`ErrorKind::Config`] (`no runtime for "<handler>" is configured`, the
//!   upstream containerd wording) **before** any backend is contacted, so a
//!   pod can never silently run on a runtime it did not ask for.
//!
//! Ownership is tracked by pod UID (sandbox) and kubelet container id. After
//! a kubelet restart the maps are empty: listing calls rebuild them from
//! every backend, lookups of an unknown owner probe each backend's listing,
//! and idempotent teardown of an owner that no backend reports (`NotFound`
//! is success) fans out to every backend.
//!
//! Cold start (one live sandbox per pod UID): the owner maps are only
//! authoritative for a backend once it was fully inventoried (every sandbox
//! *and* container listed) by this router. Until every backend was, a pod
//! UID without a recorded owner is never observed through — nor created on
//! — one backend alone: [`PodRuntime::pod_sandbox`] and
//! [`PodRuntime::create_sandbox`] first inventory every backend not yet
//! inventoried and fail (retried by the pod worker) while any of them
//! cannot be listed. So a cold-started pod worker sees a live sandbox of
//! its pod on any backend (and tears it down before creating one
//! elsewhere) and can never create a second live sandbox for the UID.
//!
//! Availability: once inventoried, a pod worker observes its sandbox
//! through [`PodRuntime::pod_sandbox`], which asks only the recorded owner
//! (else the backend serving the requested handler), so an alternate that
//! becomes unavailable later never stalls pods of the default runtime; node
//! `RuntimeReady` ([`PodRuntime::runtime_ready`]) follows the default
//! runtime only. The whole-node inventory ([`PodRuntime::list_sandboxes`],
//! orphan sweep) stays strict and fails while any backend cannot be listed.

use core::future::Future;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::error::{ErrorKind, Result, err};
use crate::runtime::{
    ContainerConfig, ContainerInfo, ExecResult, LeakedRootfsInventory, PodRuntime, RuntimeEvent,
    SandboxConfig, SandboxInfo, TeardownHold,
};

/// Which backend owns a pod / container.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Backend {
    /// The node's default runtime.
    Default,
    /// The alternate runtime registered at this index
    /// ([`RuntimeRouter::with_handler`] order).
    Alternate(usize),
}

/// Capacity of the merged event channel ([`RuntimeRouter::take_events`]).
const MERGED_EVENTS_CAP: usize = 1024;
/// Default per-backend timeout for cold-start inventory probes so a wedged
/// backend cannot block discovery or forced teardown on healthy backends.
const DEFAULT_INVENTORY_TIMEOUT: Duration = Duration::from_secs(5);

/// Result of one backend's cold-start inventory probe.
type BackendInventory = (Backend, Result<(Vec<SandboxInfo>, Vec<ContainerInfo>)>);

/// Static dispatcher from `RuntimeClass` handlers to runtime backends (see
/// the module docs). `D` is the default runtime, `A` the alternate backend
/// type (one instance per configured handler).
pub struct RuntimeRouter<D, A> {
    default: Arc<D>,
    default_handlers: Vec<String>,
    alternates: Vec<(String, Arc<A>)>,
    /// Pod and container owners under **one** mutex: every path that
    /// records or reads both maps takes exactly this lock, so no lock-order
    /// inversion between them can exist (Astra R3 P1-1).
    owners: Mutex<Owners>,
    /// Backends whose every sandbox / container was listed (and recorded)
    /// by this router: for them, an unrecorded pod UID owns nothing.
    inventoried: Mutex<Vec<Backend>>,
    /// Per-backend timeout for cold-start inventory probes.
    inventory_timeout: Duration,
}

impl<D, A> core::fmt::Debug for RuntimeRouter<D, A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RuntimeRouter")
            .field("default_handlers", &self.default_handlers)
            .field(
                "alternates",
                &self.alternates.iter().map(|(h, _)| h).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// Ownership records of a [`RuntimeRouter`] (one lock for both maps).
#[derive(Debug, Default)]
struct Owners {
    /// Pod UID → owner.
    pods: HashMap<String, Backend>,
    /// Container id → (owner, pod UID).
    containers: HashMap<String, (Backend, String)>,
}

impl Owners {
    /// Records container `id` of `pod_uid` (and its pod) as `b`'s unless
    /// already recorded.
    fn record_container(&mut self, b: Backend, id: &str, pod_uid: &str) {
        self.pods.entry(pod_uid.to_owned()).or_insert(b);
        self.containers
            .entry(id.to_owned())
            .or_insert_with(|| (b, pod_uid.to_owned()));
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fail-closed rejection of an unconfigured handler.
#[cold]
#[inline(never)]
fn unconfigured(handler: &str) -> crate::error::Error {
    err(
        ErrorKind::Config,
        format!("failed to get sandbox runtime: no runtime for {handler:?} is configured"),
    )
}

impl<D: PodRuntime, A: PodRuntime> RuntimeRouter<D, A> {
    /// Router serving only the empty (default) handler from `default`.
    #[must_use]
    pub fn new(default: Arc<D>) -> Self {
        Self {
            default,
            default_handlers: vec![String::new()],
            alternates: Vec::new(),
            owners: Mutex::new(Owners::default()),
            inventoried: Mutex::new(Vec::new()),
            inventory_timeout: DEFAULT_INVENTORY_TIMEOUT,
        }
    }

    /// Overrides the per-backend timeout for cold-start inventory probes.
    #[must_use]
    pub fn with_inventory_timeout(mut self, timeout: Duration) -> Self {
        self.inventory_timeout = timeout;
        self
    }

    /// Also serves `handler` (e.g. `runc`) from the default runtime.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`] if `handler` is already configured.
    pub fn with_default_handler(mut self, handler: &str) -> Result<Self> {
        self.ensure_unconfigured(handler)?;
        self.default_handlers.push(handler.to_owned());
        Ok(self)
    }

    /// Serves `handler` from `backend`.
    ///
    /// # Errors
    /// [`ErrorKind::Invalid`] if `handler` is empty or already configured.
    pub fn with_handler(mut self, handler: &str, backend: Arc<A>) -> Result<Self> {
        if handler.is_empty() {
            return Err(err(
                ErrorKind::Invalid,
                "the empty runtime handler always belongs to the default runtime",
            ));
        }
        self.ensure_unconfigured(handler)?;
        self.alternates.push((handler.to_owned(), backend));
        Ok(self)
    }

    fn ensure_unconfigured(&self, handler: &str) -> Result<()> {
        if self.resolve(handler).is_some() {
            return Err(err(
                ErrorKind::Invalid,
                format!("runtime handler {handler:?} is configured twice"),
            ));
        }
        Ok(())
    }

    /// The backend serving `handler`, `None` if unconfigured (fail closed).
    #[must_use]
    pub fn resolve(&self, handler: &str) -> Option<Backend> {
        if self.default_handlers.iter().any(|h| h == handler) {
            return Some(Backend::Default);
        }
        self.alternates
            .iter()
            .position(|(h, _)| h == handler)
            .map(Backend::Alternate)
    }

    /// Configured handler names (default ones first).
    #[must_use]
    pub fn handlers(&self) -> Vec<&str> {
        self.default_handlers
            .iter()
            .chain(self.alternates.iter().map(|(h, _)| h))
            .map(String::as_str)
            .collect()
    }

    /// The default runtime.
    #[must_use]
    pub fn default_runtime(&self) -> &Arc<D> {
        &self.default
    }

    /// The alternate runtime registered for `handler`.
    #[must_use]
    pub fn alternate(&self, handler: &str) -> Option<&Arc<A>> {
        self.alternates
            .iter()
            .find(|(h, _)| h == handler)
            .map(|(_, b)| b)
    }

    /// Recorded owner of `pod_uid` (no probing).
    #[must_use]
    pub fn pod_backend(&self, pod_uid: &str) -> Option<Backend> {
        lock(&self.owners).pods.get(pod_uid).copied()
    }

    /// Recorded owner of container `id` (no probing).
    #[must_use]
    pub fn container_backend(&self, id: &str) -> Option<Backend> {
        lock(&self.owners).containers.get(id).map(|(b, _)| *b)
    }

    fn all(&self) -> impl Iterator<Item = Backend> {
        core::iter::once(Backend::Default).chain((0..self.alternates.len()).map(Backend::Alternate))
    }

    fn alt(&self, i: usize) -> Result<&Arc<A>> {
        self.alternates
            .get(i)
            .map(|(_, b)| b)
            .ok_or_else(|| err(ErrorKind::Runtime, "runtime router: stale backend index"))
    }

    /// Normalizes a sandbox reported by the default backend: any recorded
    /// handler the default backend confirms is native
    /// (`self.default.runtime_handler_matches(h, "")`) is normalized to
    /// `Some("")`; `None` (legacy unknown provenance) and any conflicting
    /// recorded handler name are preserved verbatim.
    fn normalize_default_sandbox(&self, s: &mut SandboxInfo) {
        if let Some(h) = &mut s.runtime_handler {
            if self.default.runtime_handler_matches(h, "") {
                h.clear();
            }
        }
    }

    async fn list_sandboxes_of(&self, b: Backend) -> Result<Vec<SandboxInfo>> {
        let timeout = self.inventory_timeout;
        match b {
            Backend::Default => {
                let mut list =
                    tokio::time::timeout(timeout, Box::pin(self.default.list_sandboxes()))
                        .await
                        .unwrap_or_else(|_| {
                            Err(err(
                                ErrorKind::Runtime,
                                format!(
                                    "runtime router: default backend list_sandboxes timed out after {timeout:?}"
                                ),
                            ))
                        })?;
                for s in &mut list {
                    self.normalize_default_sandbox(s);
                }
                Ok(list)
            }
            Backend::Alternate(i) => {
                let alt = self.alt(i)?;
                tokio::time::timeout(timeout, Box::pin(alt.list_sandboxes()))
                    .await
                    .unwrap_or_else(|_| {
                        let handler = self
                            .alternates
                            .get(i)
                            .map_or("", |(h, _)| h.as_str());
                        Err(err(
                            ErrorKind::Runtime,
                            format!(
                                "runtime router: alternate {handler:?} list_sandboxes timed out after {timeout:?}"
                            ),
                        ))
                    })
            }
        }
    }

    async fn list_containers_of(
        &self,
        b: Backend,
        pod_uid: Option<&str>,
    ) -> Result<Vec<ContainerInfo>> {
        match b {
            Backend::Default => Box::pin(self.default.list_containers(pod_uid)).await,
            Backend::Alternate(i) => Box::pin(self.alt(i)?.list_containers(pod_uid)).await,
        }
    }

    /// Owner of `pod_uid`: the recorded one, else the first backend listing
    /// a sandbox (or container) of it. `Ok(None)` = no backend knows it.
    async fn owner_of_pod(&self, pod_uid: &str) -> Result<Option<Backend>> {
        if let Some(b) = self.pod_backend(pod_uid) {
            return Ok(Some(b));
        }
        for b in self.all() {
            let has_sandbox = self
                .list_sandboxes_of(b)
                .await?
                .iter()
                .any(|s| s.pod_uid == pod_uid);
            let owns = has_sandbox || !self.list_containers_of(b, Some(pod_uid)).await?.is_empty();
            if owns {
                lock(&self.owners).pods.insert(pod_uid.to_owned(), b);
                return Ok(Some(b));
            }
        }
        Ok(None)
    }

    /// Owner of container `id`: the recorded one, else the first backend
    /// listing it. `Ok(None)` = no backend knows it.
    async fn owner_of_container(&self, id: &str) -> Result<Option<Backend>> {
        if let Some(b) = self.container_backend(id) {
            return Ok(Some(b));
        }
        for b in self.all() {
            if let Some(c) = self
                .list_containers_of(b, None)
                .await?
                .into_iter()
                .find(|c| c.id == id)
            {
                let mut owners = lock(&self.owners);
                owners.pods.entry(c.pod_uid.clone()).or_insert(b);
                owners.containers.insert(id.to_owned(), (b, c.pod_uid));
                return Ok(Some(b));
            }
        }
        Ok(None)
    }

    /// `true` once every backend was fully inventoried ([`Self::inventory`]).
    #[must_use]
    pub fn is_inventoried(&self) -> bool {
        let done = lock(&self.inventoried);
        self.all().all(|b| done.contains(&b))
    }

    /// Lists every sandbox and container of each backend not inventoried
    /// yet and records their owners; from then on an unrecorded pod UID
    /// owns nothing on that backend (every later sandbox is created through
    /// this router, which records it first).
    ///
    /// # Errors
    /// The first backend that cannot be listed (it stays un-inventoried;
    /// every healthy backend still keeps its inventory).
    pub async fn inventory(&self) -> Result<()> {
        match self.inventory_available(None).await {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Best-effort concurrent inventory across every backend not yet
    /// inventoried, with an independent per-backend timeout: a wedged or
    /// unavailable backend cannot block probing healthy backends later in the
    /// list. Every healthy backend that completes has its sandboxes and
    /// containers recorded and is marked inventoried.
    ///
    /// When `focus_pod` is `Some(uid)`, returns immediately once any healthy
    /// backend confirms ownership of `uid` (aborting still-pending probes for
    /// wedged backends instead of waiting for their timeout). Otherwise waits
    /// for every probe to finish or time out and returns the first error.
    async fn inventory_available(&self, focus_pod: Option<&str>) -> Option<crate::error::Error> {
        let pending: Vec<Backend> = {
            let done = lock(&self.inventoried);
            self.all().filter(|b| !done.contains(b)).collect()
        };
        if pending.is_empty() {
            return None;
        }
        let mut set = tokio::task::JoinSet::new();
        for b in pending {
            self.spawn_inventory_probe(&mut set, b);
        }
        let mut first_err = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((b, Ok((sandboxes, containers)))) => {
                    {
                        let mut owners = lock(&self.owners);
                        for s in &sandboxes {
                            owners.pods.entry(s.pod_uid.clone()).or_insert(b);
                        }
                        for c in &containers {
                            owners.record_container(b, &c.id, &c.pod_uid);
                        }
                    }
                    let mut done = lock(&self.inventoried);
                    if !done.contains(&b) {
                        done.push(b);
                    }
                    drop(done);
                    if let Some(uid) = focus_pod {
                        if self.pod_backend(uid).is_some() {
                            set.abort_all();
                            return None;
                        }
                    }
                }
                Ok((_b, Err(e))) => {
                    first_err.get_or_insert(e);
                }
                Err(join_err) => {
                    first_err.get_or_insert_with(|| {
                        err(
                            ErrorKind::Runtime,
                            format!("runtime router: inventory task failed: {join_err}"),
                        )
                    });
                }
            }
        }
        first_err
    }

    fn spawn_inventory_probe(&self, set: &mut tokio::task::JoinSet<BackendInventory>, b: Backend) {
        let timeout = self.inventory_timeout;
        match b {
            Backend::Default => {
                let rt = Arc::clone(&self.default);
                set.spawn(async move {
                    let res = tokio::time::timeout(timeout, async {
                        let s = Box::pin(rt.list_sandboxes()).await?;
                        let c = Box::pin(rt.list_containers(None)).await?;
                        Ok((s, c))
                    })
                    .await
                    .unwrap_or_else(|_| {
                        Err(err(
                            ErrorKind::Runtime,
                            format!(
                                "runtime router: default backend inventory timed out after {timeout:?}"
                            ),
                        ))
                    });
                    (b, res)
                });
            }
            Backend::Alternate(i) => {
                let Some((handler, rt)) = self.alternates.get(i) else {
                    return;
                };
                let handler = handler.clone();
                let rt = Arc::clone(rt);
                set.spawn(async move {
                    let res = tokio::time::timeout(timeout, async {
                        let s = Box::pin(rt.list_sandboxes()).await?;
                        let c = Box::pin(rt.list_containers(None)).await?;
                        Ok((s, c))
                    })
                    .await
                    .unwrap_or_else(|_| {
                        Err(err(
                            ErrorKind::Runtime,
                            format!(
                                "runtime router: alternate {handler:?} inventory timed out after {timeout:?}"
                            ),
                        ))
                    });
                    (b, res)
                });
            }
        }
    }

    /// Queries one backend's authoritative [`PodRuntime::pod_sandbox`] for
    /// `pod_uid` and records ownership when a sandbox is returned.
    async fn pod_sandbox_on(
        &self,
        target: Backend,
        pod_uid: &str,
        runtime_handler: &str,
    ) -> Result<Option<SandboxInfo>> {
        let found = match target {
            Backend::Default => {
                let mut s = Box::pin(self.default.pod_sandbox(pod_uid, "")).await?;
                if let Some(s) = &mut s {
                    self.normalize_default_sandbox(s);
                }
                s
            }
            Backend::Alternate(i) => {
                let h = if runtime_handler.is_empty() {
                    self.alternates
                        .get(i)
                        .map_or("", |(handler, _)| handler.as_str())
                } else {
                    runtime_handler
                };
                Box::pin(self.alt(i)?.pod_sandbox(pod_uid, h)).await?
            }
        };
        if found.is_some() {
            lock(&self.owners)
                .pods
                .entry(pod_uid.to_owned())
                .or_insert(target);
        }
        Ok(found)
    }

    /// The recorded owner of `pod_uid` — after inventorying every backend
    /// first when none is recorded (cold start), so an unrecorded UID
    /// really owns nothing anywhere.
    ///
    /// # Errors
    /// [`Self::inventory`] failures (fail closed: the caller retries).
    async fn settled_owner(&self, pod_uid: &str) -> Result<Option<Backend>> {
        if let Some(b) = self.pod_backend(pod_uid) {
            return Ok(Some(b));
        }
        if !self.is_inventoried() {
            Box::pin(self.inventory()).await.map_err(|e| {
                err(
                    e.kind(),
                    format!(
                        "runtime router: cannot rule out a live sandbox of pod {pod_uid} on another runtime before the startup inventory completes: {}",
                        e.detail()
                    ),
                )
            })?;
        }
        Ok(self.pod_backend(pod_uid))
    }

    /// Runs an idempotent teardown on the owner of `pod_uid`, or on every
    /// backend when none reports it (each treats `NotFound` as success).
    async fn on_pod_owner_or_all<F, Fut>(&self, pod_uid: &str, f: F) -> Result<()>
    where
        F: Fn(Backend) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        // An inconclusive probe never skips a backend.
        let owner = self.owner_of_pod(pod_uid).await.unwrap_or_default();
        let targets: Vec<Backend> = owner.map_or_else(|| self.all().collect(), |b| vec![b]);
        let mut first_err = None;
        for b in targets {
            if let Err(e) = Box::pin(f(b)).await {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Drops every record of a removed pod.
    fn forget_pod(&self, pod_uid: &str) {
        let mut owners = lock(&self.owners);
        owners.pods.remove(pod_uid);
        owners.containers.retain(|_, (_, uid)| uid != pod_uid);
    }
}

#[allow(clippy::manual_async_fn)]
impl<D: PodRuntime, A: PodRuntime> PodRuntime for RuntimeRouter<D, A> {
    fn create_sandbox(&self, cfg: &SandboxConfig) -> impl Future<Output = Result<()>> + Send {
        async move {
            let Some(b) = self.resolve(&cfg.runtime_handler) else {
                return Err(unconfigured(&cfg.runtime_handler));
            };
            // A pod never moves between runtimes while any state of it is
            // left in another one (its RuntimeClass changed only via
            // delete + recreate, which is a new UID). Cold start: every
            // backend is inventoried first, so a sandbox left on another
            // backend is always found.
            if let Some(prev) = self.settled_owner(&cfg.pod_uid).await? {
                if prev != b {
                    return Err(err(
                        ErrorKind::Config,
                        format!(
                            "pod {} still owns state in another runtime (handler {:?} requested)",
                            cfg.pod_uid, cfg.runtime_handler
                        ),
                    ));
                }
            }
            // Recorded before the call: a failed creation is cleaned up
            // through `remove_sandbox`, which must reach the same backend.
            lock(&self.owners).pods.insert(cfg.pod_uid.clone(), b);
            match b {
                // Every default alias names the default runtime itself.
                Backend::Default => {
                    let native = SandboxConfig {
                        runtime_handler: String::new(),
                        ..cfg.clone()
                    };
                    Box::pin(self.default.create_sandbox(&native)).await
                }
                Backend::Alternate(i) => Box::pin(self.alt(i)?.create_sandbox(cfg)).await,
            }
        }
    }

    fn check_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        let Some(b) = self.resolve(&cfg.runtime_handler) else {
            return Err(unconfigured(&cfg.runtime_handler));
        };
        match b {
            Backend::Default => {
                let native = SandboxConfig {
                    runtime_handler: String::new(),
                    ..cfg.clone()
                };
                self.default.check_sandbox(&native)
            }
            Backend::Alternate(i) => self.alt(i)?.check_sandbox(cfg),
        }
    }

    fn stop_sandbox(
        &self,
        pod_uid: &str,
        grace: Duration,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            self.on_pod_owner_or_all(pod_uid, |b| async move {
                match b {
                    Backend::Default => Box::pin(self.default.stop_sandbox(pod_uid, grace)).await,
                    Backend::Alternate(i) => {
                        Box::pin(self.alt(i)?.stop_sandbox(pod_uid, grace)).await
                    }
                }
            })
            .await
        }
    }

    fn remove_sandbox(&self, pod_uid: &str) -> impl Future<Output = Result<()>> + Send {
        async move {
            let r = self
                .on_pod_owner_or_all(pod_uid, |b| async move {
                    match b {
                        Backend::Default => Box::pin(self.default.remove_sandbox(pod_uid)).await,
                        Backend::Alternate(i) => {
                            Box::pin(self.alt(i)?.remove_sandbox(pod_uid)).await
                        }
                    }
                })
                .await;
            if r.is_ok() {
                self.forget_pod(pod_uid);
            }
            r
        }
    }

    fn release_container_filesystems(
        &self,
        pod_uid: &str,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            self.on_pod_owner_or_all(pod_uid, |b| async move {
                match b {
                    Backend::Default => {
                        Box::pin(self.default.release_container_filesystems(pod_uid)).await
                    }
                    Backend::Alternate(i) => {
                        Box::pin(self.alt(i)?.release_container_filesystems(pod_uid)).await
                    }
                }
            })
            .await
        }
    }

    fn stop_sandbox_held(
        &self,
        pod_uid: &str,
        grace: Duration,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            self.on_pod_owner_or_all(pod_uid, |b| {
                let hold = Arc::clone(&hold);
                async move {
                    match b {
                        Backend::Default => {
                            Box::pin(self.default.stop_sandbox_held(pod_uid, grace, hold)).await
                        }
                        Backend::Alternate(i) => {
                            Box::pin(self.alt(i)?.stop_sandbox_held(pod_uid, grace, hold)).await
                        }
                    }
                }
            })
            .await
        }
    }

    fn remove_sandbox_held(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            let r = self
                .on_pod_owner_or_all(pod_uid, |b| {
                    let hold = Arc::clone(&hold);
                    async move {
                        match b {
                            Backend::Default => {
                                Box::pin(self.default.remove_sandbox_held(pod_uid, hold)).await
                            }
                            Backend::Alternate(i) => {
                                Box::pin(self.alt(i)?.remove_sandbox_held(pod_uid, hold)).await
                            }
                        }
                    }
                })
                .await;
            if r.is_ok() {
                self.forget_pod(pod_uid);
            }
            r
        }
    }

    fn stop_container_held(
        &self,
        id: &str,
        grace: Duration,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            let owner = self.owner_of_container(id).await.ok().flatten();
            let targets: Vec<Backend> = owner.map_or_else(|| self.all().collect(), |b| vec![b]);
            let mut first_err = None;
            for b in targets {
                let hold = Arc::clone(&hold);
                let r = match b {
                    Backend::Default => {
                        Box::pin(self.default.stop_container_held(id, grace, hold)).await
                    }
                    Backend::Alternate(i) => match self.alt(i) {
                        Ok(a) => Box::pin(a.stop_container_held(id, grace, hold)).await,
                        Err(e) => Err(e),
                    },
                };
                if let Err(e) = r {
                    first_err.get_or_insert(e);
                }
            }
            first_err.map_or(Ok(()), Err)
        }
    }

    fn list_sandboxes(&self) -> impl Future<Output = Result<Vec<SandboxInfo>>> + Send {
        async move {
            let mut out = Vec::new();
            for b in self.all() {
                let got = self.list_sandboxes_of(b).await?;
                {
                    let mut owners = lock(&self.owners);
                    for s in &got {
                        owners.pods.entry(s.pod_uid.clone()).or_insert(b);
                    }
                }
                out.extend(got);
            }
            Ok(out)
        }
    }

    /// Asks only the recorded owner of `pod_uid`, else the backend serving
    /// `runtime_handler` (else the default runtime for an unconfigured
    /// one): never every backend, so an unavailable alternate cannot stall
    /// the pods of another runtime once the startup inventory completed
    /// (before that, an unrecorded pod first inventories every backend and
    /// fails while one cannot be listed — see the module docs). The reported
    /// [`SandboxInfo::runtime_handler`] is the backend's own record, so a
    /// sandbox held by another backend than the requested one never
    /// matches ([`Self::runtime_handler_matches`]).
    fn pod_sandbox(
        &self,
        pod_uid: &str,
        runtime_handler: &str,
    ) -> impl Future<Output = Result<Option<SandboxInfo>>> + Send {
        async move {
            // Fast path: the owner is already recorded — query ONLY it so an
            // unrelated unavailable backend never interferes.
            if let Some(owner) = self.pod_backend(pod_uid) {
                return self.pod_sandbox_on(owner, pod_uid, runtime_handler).await;
            }
            // Cold start: probe every healthy un-inventoried backend so an
            // unrelated alternate outage cannot mask an existing sandbox on a
            // healthy backend (e.g. forced teardown of an unisolated sandbox).
            // If no healthy backend owns `pod_uid` and any backend errored,
            // fail closed so no duplicate sandbox can be created.
            if !self.is_inventoried() {
                let first_err = Box::pin(self.inventory_available(Some(pod_uid))).await;
                if let Some(owner) = self.pod_backend(pod_uid) {
                    return self.pod_sandbox_on(owner, pod_uid, runtime_handler).await;
                }
                if let Some(e) = first_err {
                    return Err(err(
                        e.kind(),
                        format!(
                            "runtime router: cannot rule out a live sandbox of pod {pod_uid} on another runtime before the startup inventory completes: {}",
                            e.detail()
                        ),
                    ));
                }
            }
            let target = self.resolve(runtime_handler).unwrap_or(Backend::Default);
            self.pod_sandbox_on(target, pod_uid, runtime_handler).await
        }
    }

    /// Both handlers are served by the same backend (every default alias is
    /// the default runtime; an alternate decides for itself).
    fn runtime_handler_matches(&self, recorded: &str, requested: &str) -> bool {
        match (self.resolve(recorded), self.resolve(requested)) {
            (Some(Backend::Default), Some(Backend::Default)) => true,
            (Some(Backend::Alternate(a)), Some(Backend::Alternate(b))) if a == b => self
                .alternates
                .get(a)
                .is_some_and(|(_, alt)| alt.runtime_handler_matches(recorded, requested)),
            _ => false,
        }
    }

    /// Requires BOTH the sandbox's owning backend AND its recorded handler
    /// provenance to match `requested`. A legacy sandbox (`runtime_handler: None`)
    /// is accepted ONLY when `requested` is empty (`""`) and the sandbox is
    /// owned by `Backend::Default` — never when owned by an alternate runtime
    /// or when a named handler (including a default alias) is requested.
    fn sandbox_matches_handler(&self, sandbox: &SandboxInfo, requested: &str) -> bool {
        let Some(req_backend) = self.resolve(requested) else {
            return false;
        };
        if self.pod_backend(&sandbox.pod_uid) != Some(req_backend) {
            return false;
        }
        match req_backend {
            Backend::Default => {
                if sandbox.runtime_handler.is_none() && !requested.is_empty() {
                    return false;
                }
                self.default.sandbox_matches_handler(sandbox, "")
            }
            Backend::Alternate(i) => {
                if sandbox.runtime_handler.is_none() {
                    return false;
                }
                self.alternates
                    .get(i)
                    .is_some_and(|(_, alt)| alt.sandbox_matches_handler(sandbox, requested))
            }
        }
    }

    /// The node's default runtime only: an optional alternate being down
    /// never turns the node `NotReady`.
    fn runtime_ready(&self) -> impl Future<Output = bool> + Send {
        self.default.runtime_ready()
    }

    fn create_container(&self, cfg: &ContainerConfig) -> impl Future<Output = Result<()>> + Send {
        async move {
            let Some(b) = self.owner_of_pod(&cfg.pod_uid).await? else {
                return Err(err(
                    ErrorKind::NotFound,
                    format!("no runtime owns a sandbox of pod {}", cfg.pod_uid),
                ));
            };
            lock(&self.owners)
                .containers
                .insert(cfg.id.clone(), (b, cfg.pod_uid.clone()));
            match b {
                Backend::Default => Box::pin(self.default.create_container(cfg)).await,
                Backend::Alternate(i) => Box::pin(self.alt(i)?.create_container(cfg)).await,
            }
        }
    }

    fn start_container(&self, id: &str) -> impl Future<Output = Result<()>> + Send {
        async move {
            match self.owner_of_container(id).await? {
                Some(Backend::Default) => Box::pin(self.default.start_container(id)).await,
                Some(Backend::Alternate(i)) => Box::pin(self.alt(i)?.start_container(id)).await,
                None => Err(err(
                    ErrorKind::NotFound,
                    format!("container {id} not found"),
                )),
            }
        }
    }

    fn stop_container(&self, id: &str, grace: Duration) -> impl Future<Output = Result<()>> + Send {
        async move {
            let owner = self.owner_of_container(id).await.ok().flatten();
            let targets: Vec<Backend> = owner.map_or_else(|| self.all().collect(), |b| vec![b]);
            let mut first_err = None;
            for b in targets {
                let r = match b {
                    Backend::Default => Box::pin(self.default.stop_container(id, grace)).await,
                    Backend::Alternate(i) => match self.alt(i) {
                        Ok(a) => Box::pin(a.stop_container(id, grace)).await,
                        Err(e) => Err(e),
                    },
                };
                // Fanned-out stops of an id a backend never had are
                // `NotFound` there; only the owner's verdict matters.
                match r {
                    Err(e) if owner.is_none() && e.is_not_found() => {}
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                    Ok(()) => {}
                }
            }
            first_err.map_or(Ok(()), Err)
        }
    }

    fn remove_container(&self, id: &str) -> impl Future<Output = Result<()>> + Send {
        async move {
            let owner = self.owner_of_container(id).await.ok().flatten();
            let targets: Vec<Backend> = owner.map_or_else(|| self.all().collect(), |b| vec![b]);
            let mut first_err = None;
            for b in targets {
                let r = match b {
                    Backend::Default => Box::pin(self.default.remove_container(id)).await,
                    Backend::Alternate(i) => match self.alt(i) {
                        Ok(a) => Box::pin(a.remove_container(id)).await,
                        Err(e) => Err(e),
                    },
                };
                if let Err(e) = r {
                    first_err.get_or_insert(e);
                }
            }
            if first_err.is_none() {
                lock(&self.owners).containers.remove(id);
            }
            first_err.map_or(Ok(()), Err)
        }
    }

    fn supports_resource_update(&self) -> bool {
        self.default.supports_resource_update()
    }

    fn update_container_resources(
        &self,
        id: &str,
        limits: &crate::runtime::ResourceLimits,
    ) -> impl Future<Output = Result<()>> + Send {
        let limits = *limits;
        async move {
            match self.owner_of_container(id).await? {
                Some(Backend::Default) => {
                    Box::pin(self.default.update_container_resources(id, &limits)).await
                }
                Some(Backend::Alternate(i)) => {
                    Box::pin(self.alt(i)?.update_container_resources(id, &limits)).await
                }
                None => Err(err(
                    ErrorKind::NotFound,
                    format!("container {id} not found"),
                )),
            }
        }
    }

    fn update_pod_resources(
        &self,
        pod_uid: &str,
        limits: &crate::runtime::ResourceLimits,
    ) -> impl Future<Output = Result<()>> + Send {
        let limits = *limits;
        async move {
            match self.owner_of_pod(pod_uid).await? {
                Some(Backend::Default) => {
                    Box::pin(self.default.update_pod_resources(pod_uid, &limits)).await
                }
                Some(Backend::Alternate(i)) => {
                    Box::pin(self.alt(i)?.update_pod_resources(pod_uid, &limits)).await
                }
                None => Err(err(
                    ErrorKind::NotFound,
                    format!("no runtime owns a sandbox of pod {pod_uid}"),
                )),
            }
        }
    }

    fn supports_user_namespaces(&self) -> bool {
        self.default.supports_user_namespaces()
    }

    fn supports_runtime_handler(&self, runtime_handler: &str) -> bool {
        self.resolve(runtime_handler).is_some()
    }

    fn supports_user_namespaces_for_handler(&self, runtime_handler: &str) -> bool {
        match self.resolve(runtime_handler) {
            Some(Backend::Default) => self.default.supports_user_namespaces(),
            Some(Backend::Alternate(i)) => self.alternates.get(i).is_some_and(|(_, a)| {
                a.supports_user_namespaces_for_handler(runtime_handler)
                    || a.supports_user_namespaces()
            }),
            None => false,
        }
    }

    fn supports_seccomp_profile(&self, profile: &crate::runtime::SeccompProfile) -> bool {
        self.default.supports_seccomp_profile(profile)
    }

    fn supports_pid_target(&self) -> bool {
        self.default.supports_pid_target()
    }

    fn reclaim_rootfs_cache(&self) -> impl Future<Output = Result<usize>> + Send {
        async move {
            let mut total = 0usize;
            let mut first_err = None;
            for b in self.all() {
                let r = match b {
                    Backend::Default => Box::pin(self.default.reclaim_rootfs_cache()).await,
                    Backend::Alternate(i) => match self.alt(i) {
                        Ok(a) => Box::pin(a.reclaim_rootfs_cache()).await,
                        Err(e) => Err(e),
                    },
                };
                match r {
                    Ok(n) => total = total.saturating_add(n),
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
            }
            if let Some(e) = first_err {
                return Err(e);
            }
            Ok(total)
        }
    }

    fn list_containers(
        &self,
        pod_uid: Option<&str>,
    ) -> impl Future<Output = Result<Vec<ContainerInfo>>> + Send {
        async move {
            let targets: Vec<Backend> = match pod_uid.and_then(|u| self.pod_backend(u)) {
                Some(b) => vec![b],
                None => self.all().collect(),
            };
            let mut out = Vec::new();
            for b in targets {
                let got = self.list_containers_of(b, pod_uid).await?;
                {
                    let mut owners = lock(&self.owners);
                    for c in &got {
                        owners.record_container(b, &c.id, &c.pod_uid);
                    }
                }
                out.extend(got);
            }
            Ok(out)
        }
    }

    fn exec_sync(
        &self,
        id: &str,
        cmd: &[String],
        timeout: Duration,
    ) -> impl Future<Output = Result<ExecResult>> + Send {
        async move {
            match self.owner_of_container(id).await? {
                Some(Backend::Default) => Box::pin(self.default.exec_sync(id, cmd, timeout)).await,
                Some(Backend::Alternate(i)) => {
                    Box::pin(self.alt(i)?.exec_sync(id, cmd, timeout)).await
                }
                None => Err(err(
                    ErrorKind::NotFound,
                    format!("container {id} not found"),
                )),
            }
        }
    }

    fn list_leaked_pod_uids(&self) -> impl Future<Output = Result<LeakedRootfsInventory>> + Send {
        async move {
            let mut inv = Box::pin(self.default.list_leaked_pod_uids()).await?;
            for (_, a) in &self.alternates {
                let more = Box::pin(a.list_leaked_pod_uids()).await?;
                inv.pod_uids.extend(more.pod_uids);
                inv.unreadable_markers = inv
                    .unreadable_markers
                    .saturating_add(more.unreadable_markers);
            }
            inv.pod_uids.sort_unstable();
            inv.pod_uids.dedup();
            Ok(inv)
        }
    }

    fn list_offline_pod_uids(&self) -> impl Future<Output = Result<Vec<String>>> + Send {
        async move {
            let mut out = Box::pin(self.default.list_offline_pod_uids()).await?;
            for (_, a) in &self.alternates {
                out.extend(Box::pin(a.list_offline_pod_uids()).await?);
            }
            out.sort_unstable();
            out.dedup();
            Ok(out)
        }
    }

    fn kill_pod_offline(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            // Offline paths never probe a (possibly dead) runtime: only the
            // recorded owner, else the default runtime's on-host state.
            match self.pod_backend(pod_uid) {
                Some(Backend::Alternate(i)) => {
                    Box::pin(self.alt(i)?.kill_pod_offline(pod_uid, hold)).await
                }
                _ => Box::pin(self.default.kill_pod_offline(pod_uid, hold)).await,
            }
        }
    }

    fn release_pod_offline(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            match self.pod_backend(pod_uid) {
                Some(Backend::Alternate(i)) => {
                    Box::pin(self.alt(i)?.release_pod_offline(pod_uid, hold)).await
                }
                _ => Box::pin(self.default.release_pod_offline(pod_uid, hold)).await,
            }
        }
    }

    fn sandbox_host_network(&self, pod_uid: &str) -> impl Future<Output = Result<bool>> + Send {
        async move {
            // Offline-safe like `kill_pod_offline`: only the recorded owner,
            // else the default runtime's on-host state; never a probe.
            match self.pod_backend(pod_uid) {
                Some(Backend::Alternate(i)) => {
                    Box::pin(self.alt(i)?.sandbox_host_network(pod_uid)).await
                }
                _ => Box::pin(self.default.sandbox_host_network(pod_uid)).await,
            }
        }
    }

    fn sandbox_ips(
        &self,
        pod_uid: &str,
    ) -> impl Future<Output = Result<Option<Vec<String>>>> + Send {
        async move {
            match self.owner_of_pod(pod_uid).await? {
                Some(Backend::Alternate(i)) => Box::pin(self.alt(i)?.sandbox_ips(pod_uid)).await,
                _ => Box::pin(self.default.sandbox_ips(pod_uid)).await,
            }
        }
    }

    /// Merges every backend's event stream. With a single stream it is
    /// returned as is; several are forwarded into one bounded channel by
    /// tasks on the current Tokio runtime (without a runtime only the
    /// default backend's stream is returned, the others rely on resyncs).
    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>> {
        let mut rxs: Vec<mpsc::Receiver<RuntimeEvent>> = Vec::new();
        rxs.extend(self.default.take_events());
        for (_, a) in &self.alternates {
            rxs.extend(a.take_events());
        }
        if rxs.len() <= 1 {
            return rxs.pop();
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return rxs.into_iter().next();
        };
        let (tx, rx) = mpsc::channel(MERGED_EVENTS_CAP);
        for mut src in rxs {
            let tx = tx.clone();
            drop(handle.spawn(async move {
                while let Some(ev) = src.recv().await {
                    if tx.send(ev).await.is_err() {
                        break;
                    }
                }
            }));
        }
        Some(rx)
    }

    fn sandbox_netns(&self, pod_uid: &str) -> PathBuf {
        match self.pod_backend(pod_uid) {
            Some(Backend::Alternate(i)) => match self.alternates.get(i) {
                Some((_, a)) => a.sandbox_netns(pod_uid),
                None => self.default.sandbox_netns(pod_uid),
            },
            _ => self.default.sandbox_netns(pod_uid),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeRuntime;

    fn alt_runtime(handler: &str) -> Arc<FakeRuntime> {
        let rt = Arc::new(FakeRuntime::default());
        rt.allow_runtime_handler(handler);
        rt
    }

    fn router() -> RuntimeRouter<FakeRuntime, FakeRuntime> {
        RuntimeRouter::new(Arc::new(FakeRuntime::default()))
            .with_default_handler("runc")
            .expect("runc")
            .with_handler("cri:/run/x.sock", alt_runtime("cri:/run/x.sock"))
            .expect("cri")
    }

    fn sandbox(uid: &str, handler: &str) -> SandboxConfig {
        SandboxConfig {
            pod_uid: uid.to_owned(),
            name: uid.to_owned(),
            namespace: "default".to_owned(),
            runtime_handler: handler.to_owned(),
            ..SandboxConfig::default()
        }
    }

    #[tokio::test]
    async fn routes_by_handler_and_fails_closed() {
        let r = router();
        assert_eq!(r.resolve(""), Some(Backend::Default));
        assert_eq!(r.resolve("runc"), Some(Backend::Default));
        assert_eq!(r.resolve("cri:/run/x.sock"), Some(Backend::Alternate(0)));
        assert_eq!(r.resolve("kata"), None);

        r.create_sandbox(&sandbox("a", "")).await.expect("default");
        r.create_sandbox(&sandbox("b", "cri:/run/x.sock"))
            .await
            .expect("alternate");
        let e = r
            .create_sandbox(&sandbox("c", "kata"))
            .await
            .expect_err("unconfigured handler");
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(e.detail().contains("no runtime for \"kata\""), "{e}");
        assert_eq!(r.pod_backend("c"), None, "rejected before any backend");

        let d = r.default_runtime().list_sandboxes().await.expect("list");
        let a = r
            .alternate("cri:/run/x.sock")
            .expect("alt")
            .list_sandboxes()
            .await
            .expect("list");
        assert_eq!(
            d.iter().map(|s| s.pod_uid.as_str()).collect::<Vec<_>>(),
            ["a"]
        );
        assert_eq!(
            a.iter().map(|s| s.pod_uid.as_str()).collect::<Vec<_>>(),
            ["b"]
        );
        assert_eq!(r.list_sandboxes().await.expect("all").len(), 2);

        // A pod never switches runtimes while state of it remains.
        let e = r
            .create_sandbox(&sandbox("b", ""))
            .await
            .expect_err("moved pod");
        assert_eq!(e.kind(), ErrorKind::Config);

        r.remove_sandbox("b").await.expect("remove");
        assert_eq!(r.pod_backend("b"), None);
        assert!(
            r.alternate("cri:/run/x.sock")
                .expect("alt")
                .list_sandboxes()
                .await
                .expect("list")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn rediscovers_owners_after_restart_and_fans_out_teardown() {
        let alt = alt_runtime("cri:/run/x.sock");
        let def = Arc::new(FakeRuntime::default());
        alt.create_sandbox(&sandbox("p", "cri:/run/x.sock"))
            .await
            .expect("pre-existing");
        // A fresh router (kubelet restart) knows nothing yet.
        let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
            .with_handler("cri:/run/x.sock", Arc::clone(&alt))
            .expect("cri");
        assert_eq!(r.pod_backend("p"), None);
        assert_eq!(
            r.owner_of_pod("p").await.expect("probe"),
            Some(Backend::Alternate(0))
        );
        // Unknown pods: idempotent teardown reaches every backend.
        r.remove_sandbox("ghost")
            .await
            .expect("NotFound is success");
        r.remove_sandbox("p").await.expect("remove");
        assert!(alt.list_sandboxes().await.expect("list").is_empty());
        // Duplicate / empty alternate registrations are rejected.
        assert!(r.ensure_unconfigured("cri:/run/x.sock").is_err());
        assert!(r.ensure_unconfigured("").is_err());
        let dup = RuntimeRouter::<FakeRuntime, FakeRuntime>::new(Arc::clone(&def))
            .with_handler("", Arc::clone(&alt));
        assert_eq!(
            dup.map(|_| ()).expect_err("empty").kind(),
            ErrorKind::Invalid
        );
    }
    #[tokio::test]
    async fn pod_observation_is_owner_scoped_and_survives_a_down_alternate() {
        let def = Arc::new(FakeRuntime::default());
        let alt = alt_runtime("kata");
        let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
            .with_default_handler("runc")
            .expect("runc")
            .with_handler("kata", Arc::clone(&alt))
            .expect("kata");
        // Startup inventory while every backend answers; afterwards an
        // alternate going down never stalls native pods.
        r.inventory().await.expect("inventory");
        assert!(r.is_inventoried());
        alt.set_healthy(false);
        // Native pods create and reconcile while the alternate is down.
        r.create_sandbox(&sandbox("n", "")).await.expect("native");
        let seen = r
            .pod_sandbox("n", "")
            .await
            .expect("scoped")
            .expect("found");
        assert!(seen.ready);
        let seen_h = seen.runtime_handler.as_deref().unwrap_or("");
        assert!(r.runtime_handler_matches(seen_h, ""));
        assert!(r.runtime_handler_matches(seen_h, "runc"));
        assert!(!r.runtime_handler_matches(seen_h, "kata"));
        assert!(r.runtime_ready().await, "the default runtime decides");
        // The whole-node inventory stays strict.
        assert!(r.list_sandboxes().await.is_err());
        // Default aliases reach the default runtime as the native handler.
        r.create_sandbox(&sandbox("a", "runc"))
            .await
            .expect("alias");
        assert_eq!(
            def.sandbox_config("a").map(|c| c.runtime_handler),
            Some(String::new())
        );

        // A restarted router: the pod is found on its recorded owner only;
        // a sandbox of another backend never matches the requested handler.
        alt.set_healthy(true);
        alt.create_sandbox(&sandbox("k", "kata"))
            .await
            .expect("kata");
        let fresh: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
            .with_handler("kata", Arc::clone(&alt))
            .expect("kata");
        let k = fresh
            .pod_sandbox("k", "kata")
            .await
            .expect("ok")
            .expect("k");
        assert_eq!(k.runtime_handler.as_deref(), Some("kata"));
        let kh = k.runtime_handler.as_deref().unwrap_or("");
        assert!(fresh.runtime_handler_matches(kh, "kata"));
        assert!(!fresh.runtime_handler_matches(kh, ""));
        assert_eq!(fresh.pod_backend("k"), Some(Backend::Alternate(0)));
        // Cold start inventoried every backend: the native sandbox of `n`
        // is reported (as the default handler), so it never matches `kata`.
        let n = fresh
            .pod_sandbox("n", "kata")
            .await
            .expect("ok")
            .expect("n is found on its real owner");
        assert!(!fresh.runtime_handler_matches(n.runtime_handler.as_deref().unwrap_or(""), "kata"));
        assert_eq!(fresh.pod_backend("n"), Some(Backend::Default));
        assert!(!fresh.runtime_handler_matches("", "unconfigured"));
    }

    /// Astra R2 P1-3: a cold-started router (empty owner cache) never lets
    /// an uncached pod with a live sandbox on backend A create a second
    /// sandbox on backend B — it fails closed while A cannot be listed and
    /// otherwise reports A's sandbox (torn down by the worker) first.
    #[tokio::test]
    async fn cold_start_never_creates_a_second_live_sandbox() {
        let def = Arc::new(FakeRuntime::default());
        let alt = alt_runtime("kata");
        alt.create_sandbox(&sandbox("p", "kata"))
            .await
            .expect("live sandbox on A");
        let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
            .with_handler("kata", Arc::clone(&alt))
            .expect("kata");
        let on_default = |uid: &str| def.sandbox_config(uid).is_some();

        // A unreachable during the cold start: fail closed, nothing created.
        alt.set_healthy(false);
        assert!(r.pod_sandbox("p", "").await.is_err());
        assert!(r.create_sandbox(&sandbox("p", "")).await.is_err());
        assert!(!on_default("p"), "no second sandbox on B");
        assert!(!r.is_inventoried());

        // A reachable: its live sandbox is reported to the worker (and does
        // not serve the requested default handler) and blocks creation on B.
        alt.set_healthy(true);
        let seen = r
            .pod_sandbox("p", "")
            .await
            .expect("inventory")
            .expect("A's sandbox");
        assert!(seen.ready);
        assert!(!r.runtime_handler_matches(seen.runtime_handler.as_deref().unwrap_or(""), ""));
        let e = r
            .create_sandbox(&sandbox("p", ""))
            .await
            .expect_err("owned by A");
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(!on_default("p"));

        // After the worker's teardown the pod is created on B; later
        // outages of A no longer stall native pods.
        r.remove_sandbox("p").await.expect("teardown");
        r.create_sandbox(&sandbox("p", "")).await.expect("on B");
        assert!(on_default("p"));
        alt.set_healthy(false);
        r.create_sandbox(&sandbox("q", "")).await.expect("native");
        assert!(r.pod_sandbox("q", "").await.expect("ok").is_some());
    }

    /// Astra R3 P1-1: `inventory()` and `list_containers()` record pod and
    /// container owners concurrently; with both maps under one mutex they
    /// can never deadlock (formerly AB-BA: `pods` → `containers` vs
    /// `containers` → `pods`). Many fresh routers race both paths on a
    /// multi-threaded runtime under a deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_inventory_and_container_listing_never_deadlock() {
        let def = Arc::new(FakeRuntime::default());
        let alt = alt_runtime("kata");
        for i in 0..16 {
            let uid = format!("p{i}");
            let (rt, handler) = if i % 2 == 0 {
                (&def, "")
            } else {
                (&alt, "kata")
            };
            rt.create_sandbox(&sandbox(&uid, handler))
                .await
                .expect("sandbox");
            for c in 0..4 {
                let name = format!("c{c}");
                let cfg = ContainerConfig {
                    pod_uid: uid.clone(),
                    name: name.clone(),
                    id: crate::runtime::container_id(&uid, &name, 0),
                    ..ContainerConfig::default()
                };
                rt.create_container(&cfg).await.expect("container");
            }
        }
        let race = async {
            for _ in 0..64 {
                let r: Arc<RuntimeRouter<FakeRuntime, FakeRuntime>> = Arc::new(
                    RuntimeRouter::new(Arc::clone(&def))
                        .with_handler("kata", Arc::clone(&alt))
                        .expect("kata"),
                );
                let mut tasks = Vec::new();
                for t in 0..8 {
                    let r = Arc::clone(&r);
                    tasks.push(tokio::spawn(async move {
                        if t % 2 == 0 {
                            r.inventory().await.map(|()| 0)
                        } else {
                            r.list_containers(None).await.map(|v| v.len())
                        }
                    }));
                }
                for t in tasks {
                    t.await.expect("join").expect("listed");
                }
                assert!(r.is_inventoried());
                assert_eq!(
                    r.container_backend(&crate::runtime::container_id("p1", "c0", 0)),
                    Some(Backend::Alternate(0))
                );
                assert_eq!(r.pod_backend("p0"), Some(Backend::Default));
            }
        };
        tokio::time::timeout(Duration::from_secs(60), race)
            .await
            .expect("no deadlock between inventory() and list_containers()");
    }

    /// Astra merge P1-2: an alternate-owned legacy sandbox (`runtime_handler: None`)
    /// must NEVER be accepted for a default (`""`) pod, and `Backend::Default`
    /// must preserve conflicting recorded handler names instead of clearing them.
    #[tokio::test]
    async fn router_enforces_owner_and_preserves_conflicting_default_handler() {
        let def = Arc::new(FakeRuntime::default());
        let alt = alt_runtime("kata");

        // 1. Alternate owns a Ready legacy sandbox with `runtime_handler: None`.
        alt.create_sandbox(&sandbox("alt-legacy", "kata"))
            .await
            .expect("alt sandbox");
        alt.set_sandbox_handler_provenance("alt-legacy", None);

        // 2. Default owns a Ready legacy sandbox with `runtime_handler: None`.
        def.create_sandbox(&sandbox("def-legacy", ""))
            .await
            .expect("def legacy");
        def.set_sandbox_handler_provenance("def-legacy", None);

        // 3. Default owns a Ready sandbox with a conflicting recorded handler name.
        def.create_sandbox(&sandbox("def-conflict", ""))
            .await
            .expect("def conflict");
        def.set_sandbox_handler_provenance("def-conflict", Some("kata".to_owned()));

        let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
            .with_default_handler("runc")
            .expect("runc")
            .with_handler("kata", Arc::clone(&alt))
            .expect("kata");

        // Alternate legacy sandbox: observed on Alternate(0) with `None`,
        // rejected for `""`, `"runc"`, AND `"kata"`.
        let seen_alt = r
            .pod_sandbox("alt-legacy", "")
            .await
            .expect("ok")
            .expect("found on alt");
        assert_eq!(seen_alt.runtime_handler, None);
        assert_eq!(r.pod_backend("alt-legacy"), Some(Backend::Alternate(0)));
        assert!(!r.sandbox_matches_handler(&seen_alt, ""));
        assert!(!r.sandbox_matches_handler(&seen_alt, "runc"));
        assert!(!r.sandbox_matches_handler(&seen_alt, "kata"));

        // Default legacy sandbox: accepted ONLY for `""`, never for named `"runc"` or `"kata"`.
        let seen_def_legacy = r
            .pod_sandbox("def-legacy", "")
            .await
            .expect("ok")
            .expect("found on def");
        assert_eq!(seen_def_legacy.runtime_handler, None);
        assert_eq!(r.pod_backend("def-legacy"), Some(Backend::Default));
        assert!(r.sandbox_matches_handler(&seen_def_legacy, ""));
        assert!(!r.sandbox_matches_handler(&seen_def_legacy, "runc"));
        assert!(!r.sandbox_matches_handler(&seen_def_legacy, "kata"));

        // Default sandbox with conflicting recorded handler `"kata"`:
        // evidence is preserved (NOT cleared to `Some("")`) and rejected for all handlers.
        let seen_conflict = r
            .pod_sandbox("def-conflict", "")
            .await
            .expect("ok")
            .expect("found on def");
        assert_eq!(seen_conflict.runtime_handler.as_deref(), Some("kata"));
        assert_eq!(r.pod_backend("def-conflict"), Some(Backend::Default));
        assert!(!r.sandbox_matches_handler(&seen_conflict, ""));
        assert!(!r.sandbox_matches_handler(&seen_conflict, "runc"));
        assert!(!r.sandbox_matches_handler(&seen_conflict, "kata"));

        // Whole-node `list_sandboxes` also preserves the conflicting name.
        let listed = r.list_sandboxes().await.expect("list");
        let listed_conflict = listed
            .iter()
            .find(|s| s.pod_uid == "def-conflict")
            .expect("listed");
        assert_eq!(listed_conflict.runtime_handler.as_deref(), Some("kata"));
        assert!(!r.sandbox_matches_handler(listed_conflict, ""));
        assert!(!r.sandbox_matches_handler(listed_conflict, "kata"));
    }
}
