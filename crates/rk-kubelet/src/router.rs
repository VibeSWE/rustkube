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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::error::{ErrorKind, Result, err};
use crate::runtime::{
    ContainerConfig, ContainerInfo, ExecResult, LeakedRootfsInventory, PodMemoryUsage, PodRuntime,
    RuntimeEvent, RuntimeEventKind, SandboxConfig, SandboxInfo, SandboxNetworkMode, TeardownHold,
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
/// Default per-call wait bound for cold-start inventory probes so a wedged
/// backend cannot stall discovery or forced teardown on healthy backends.
/// Exceeding this bound fails the caller closed **without** cancelling the
/// in-flight probe (the backend's own CRI request timeout governs it —
/// upstream `pkg/kubelet/kubelet.go:416` `--runtime-request-timeout`, 2 min
/// default in `rustkube-cri-client`'s `CriTimeouts::request`), so a
/// slow-but-healthy backend still finishes its startup inventory and unblocks
/// pod creation without a kubelet restart.
const DEFAULT_INVENTORY_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-backend cold-start inventory probe state.
enum BackendProbe {
    /// Not yet inventoried and no probe task is running.
    Idle,
    /// One background probe task is running for this backend. `attempt`
    /// identifies the generation; `abort` cancels it when the router drops.
    InFlight {
        attempt: u64,
        abort: tokio::task::AbortHandle,
    },
    /// Every sandbox and container of this backend was listed and recorded.
    Done,
}

/// Slot for one backend's single-flight cold-start inventory probe.
struct ProbeSlot {
    state: BackendProbe,
    next_attempt: u64,
    last_err: Option<(ErrorKind, String)>,
}

impl ProbeSlot {
    const fn new() -> Self {
        Self {
            state: BackendProbe::Idle,
            next_attempt: 0,
            last_err: None,
        }
    }
}

/// Shared ownership and per-backend single-flight cold-start probe state.
///
/// Lock discipline: `owners` and `probes` are never held simultaneously. A
/// completed probe records all sandboxes and containers under `owners`, drops
/// `owners`, then transitions its slot to [`BackendProbe::Done`] under
/// `probes` and bumps `epoch_tx`.
struct RouterShared {
    /// Pod and container owners under **one** mutex: every path that
    /// records or reads both maps takes exactly this lock, so no lock-order
    /// inversion between them can exist (Astra R3 P1-1).
    owners: Mutex<Owners>,
    /// Per-backend cold-start inventory slots indexed by [`backend_slot`].
    probes: Mutex<Vec<ProbeSlot>>,
    /// Bumped whenever any backend probe transitions out of `InFlight`.
    epoch_tx: watch::Sender<u64>,
}

impl RouterShared {
    fn new() -> Self {
        let (epoch_tx, _epoch_rx) = watch::channel(0u64);
        Self {
            owners: Mutex::new(Owners::default()),
            probes: Mutex::new(vec![ProbeSlot::new()]),
            epoch_tx,
        }
    }

    fn bump_epoch(&self) {
        self.epoch_tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

const fn backend_slot(b: Backend) -> usize {
    match b {
        Backend::Default => 0,
        Backend::Alternate(i) => i.saturating_add(1),
    }
}

/// Ensures a cancelled or panicking inventory probe task clears its
/// `InFlight` slot and wakes waiters.
struct ProbeGuard {
    shared: Arc<RouterShared>,
    idx: usize,
    attempt: u64,
    finished: bool,
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        {
            let mut probes = lock(&self.shared.probes);
            if let Some(slot) = probes.get_mut(self.idx) {
                let matches_attempt = matches!(
                    slot.state,
                    BackendProbe::InFlight { attempt, .. } if attempt == self.attempt
                );
                if matches_attempt {
                    slot.state = BackendProbe::Idle;
                    slot.last_err = Some((
                        ErrorKind::Runtime,
                        "runtime router: inventory probe task terminated unexpectedly".to_owned(),
                    ));
                }
            }
        }
        self.shared.bump_epoch();
    }
}

fn finish_backend_probe(
    guard: &mut ProbeGuard,
    b: Backend,
    res: Result<(Vec<SandboxInfo>, Vec<ContainerInfo>)>,
) {
    match res {
        Ok((sandboxes, containers)) => {
            {
                let mut owners = lock(&guard.shared.owners);
                for s in &sandboxes {
                    owners.pods.entry(s.pod_uid.clone()).or_insert(b);
                }
                for c in &containers {
                    owners.record_container(b, &c.id, &c.pod_uid);
                }
            }
            let mut probes = lock(&guard.shared.probes);
            if let Some(slot) = probes.get_mut(guard.idx) {
                slot.state = BackendProbe::Done;
                slot.last_err = None;
            }
        }
        Err(e) => {
            let mut probes = lock(&guard.shared.probes);
            if let Some(slot) = probes.get_mut(guard.idx) {
                let matches_attempt = matches!(
                    slot.state,
                    BackendProbe::InFlight { attempt, .. } if attempt == guard.attempt
                );
                if matches_attempt {
                    slot.state = BackendProbe::Idle;
                    slot.last_err = Some((e.kind(), e.detail().to_owned()));
                }
            }
        }
    }
    guard.finished = true;
    guard.shared.bump_epoch();
}

/// Static dispatcher from `RuntimeClass` handlers to runtime backends (see
/// the module docs). `D` is the default runtime, `A` the alternate backend
/// type (one instance per configured handler).
pub struct RuntimeRouter<D, A> {
    default: Arc<D>,
    default_handlers: Vec<String>,
    alternates: Vec<(String, Arc<A>)>,
    /// Shared ownership maps and single-flight cold-start inventory probes.
    shared: Arc<RouterShared>,
    /// Per-call wait bound for cold-start inventory probes (in-flight probes
    /// keep running in the background past this bound and are aborted on drop).
    inventory_timeout: Duration,
    /// `true` only while the default backend's own event stream is open.
    default_events_active: Arc<AtomicBool>,
}

impl<D, A> Drop for RuntimeRouter<D, A> {
    fn drop(&mut self) {
        let mut probes = lock(&self.shared.probes);
        for slot in probes.iter_mut() {
            match core::mem::replace(&mut slot.state, BackendProbe::Idle) {
                BackendProbe::InFlight { abort, .. } => abort.abort(),
                other => slot.state = other,
            }
        }
    }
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
            shared: Arc::new(RouterShared::new()),
            inventory_timeout: DEFAULT_INVENTORY_TIMEOUT,
            default_events_active: Arc::new(AtomicBool::new(false)),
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
        lock(&self.shared.probes).push(ProbeSlot::new());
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
        lock(&self.shared.owners).pods.get(pod_uid).copied()
    }

    /// Recorded owner of container `id` (no probing).
    #[must_use]
    pub fn container_backend(&self, id: &str) -> Option<Backend> {
        lock(&self.shared.owners)
            .containers
            .get(id)
            .map(|(b, _)| *b)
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
        match b {
            Backend::Default => {
                let mut list = Box::pin(self.default.list_sandboxes()).await?;
                for s in &mut list {
                    self.normalize_default_sandbox(s);
                }
                Ok(list)
            }
            Backend::Alternate(i) => Box::pin(self.alt(i)?.list_sandboxes()).await,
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

    /// Owner of `pod_uid`: the recorded one, else discovered via concurrent
    /// cold-start inventory (when not yet inventoried) or per-backend lookup.
    /// `Ok(None)` = no backend knows it.
    async fn owner_of_pod(&self, pod_uid: &str) -> Result<Option<Backend>> {
        if let Some(b) = self.pod_backend(pod_uid) {
            return Ok(Some(b));
        }
        if !self.is_inventoried() {
            let first_err = Box::pin(self.inventory_available(Some(pod_uid))).await;
            if let Some(b) = self.pod_backend(pod_uid) {
                return Ok(Some(b));
            }
            if let Some(e) = first_err {
                return Err(e);
            }
            return Ok(None);
        }
        for b in self.all() {
            let has_sandbox = self
                .list_sandboxes_of(b)
                .await?
                .iter()
                .any(|s| s.pod_uid == pod_uid);
            let owns = has_sandbox || !self.list_containers_of(b, Some(pod_uid)).await?.is_empty();
            if owns {
                lock(&self.shared.owners).pods.insert(pod_uid.to_owned(), b);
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
                let mut owners = lock(&self.shared.owners);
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
        let probes = lock(&self.shared.probes);
        self.all().all(|b| {
            probes
                .get(backend_slot(b))
                .is_some_and(|slot| matches!(slot.state, BackendProbe::Done))
        })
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

    /// Concurrent single-flight cold-start inventory across every backend not
    /// yet inventoried: at most one background probe task runs per backend,
    /// bounded only by the backend's own request timeout (never cancelled when
    /// a caller's wait hits `inventory_timeout`) and aborted cleanly when the
    /// router is dropped.
    ///
    /// Every healthy backend that completes has its sandboxes and containers
    /// recorded and is marked inventoried. When `focus_pod` is `Some(uid)`,
    /// returns immediately once any healthy backend confirms ownership of
    /// `uid` while leaving other still-running probes alive in the background.
    /// Otherwise waits up to `inventory_timeout` for every tracked probe to
    /// finish and returns the first error (failing closed while any backend's
    /// inventory remains unknown).
    async fn inventory_available(&self, focus_pod: Option<&str>) -> Option<crate::error::Error> {
        let mut epoch_rx = self.shared.epoch_tx.subscribe();
        let mut tracked: Vec<(Backend, u64)> = Vec::new();
        {
            let mut probes = lock(&self.shared.probes);
            for b in self.all() {
                let Some(slot) = probes.get_mut(backend_slot(b)) else {
                    continue;
                };
                match &slot.state {
                    BackendProbe::Done => {}
                    BackendProbe::InFlight { attempt, .. } => {
                        tracked.push((b, *attempt));
                    }
                    BackendProbe::Idle => {
                        slot.next_attempt = slot.next_attempt.wrapping_add(1);
                        let attempt = slot.next_attempt;
                        if let Some(abort) = self.spawn_backend_probe(b, attempt) {
                            slot.state = BackendProbe::InFlight { attempt, abort };
                            tracked.push((b, attempt));
                        }
                    }
                }
            }
        }
        if tracked.is_empty() {
            return None;
        }

        let deadline = tokio::time::Instant::now() + self.inventory_timeout;
        loop {
            if focus_pod.is_some_and(|uid| self.pod_backend(uid).is_some()) {
                return None;
            }
            let (first_in_flight, first_err) = self.inspect_tracked_probes(&tracked);
            if first_in_flight.is_none() {
                return first_err;
            }
            match tokio::time::timeout_at(deadline, epoch_rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => {
                    if focus_pod.is_some_and(|uid| self.pod_backend(uid).is_some()) {
                        return None;
                    }
                    let (still_running, first_err) = self.inspect_tracked_probes(&tracked);
                    return match (still_running, first_err) {
                        (_, Some(e)) => Some(e),
                        (Some(b), None) => Some(self.inventory_timeout_error(b)),
                        (None, None) => None,
                    };
                }
            }
        }
    }

    fn inspect_tracked_probes(
        &self,
        tracked: &[(Backend, u64)],
    ) -> (Option<Backend>, Option<crate::error::Error>) {
        let probes = lock(&self.shared.probes);
        let mut first_in_flight = None;
        let mut first_err = None;
        for &(b, target_attempt) in tracked {
            let Some(slot) = probes.get(backend_slot(b)) else {
                continue;
            };
            match &slot.state {
                BackendProbe::Done => {}
                BackendProbe::InFlight { attempt, .. } if *attempt == target_attempt => {
                    first_in_flight.get_or_insert(b);
                }
                BackendProbe::Idle | BackendProbe::InFlight { .. } => {
                    if first_err.is_none() {
                        first_err = Some(match &slot.last_err {
                            Some((kind, detail)) => err(*kind, detail.clone()),
                            None => {
                                err(ErrorKind::Runtime, "runtime router: inventory probe failed")
                            }
                        });
                    }
                }
            }
        }
        (first_in_flight, first_err)
    }

    #[cold]
    #[inline(never)]
    fn inventory_timeout_error(&self, b: Backend) -> crate::error::Error {
        let timeout = self.inventory_timeout;
        match b {
            Backend::Default => err(
                ErrorKind::Runtime,
                format!(
                    "runtime router: default backend inventory timed out after {timeout:?} (probe still running)"
                ),
            ),
            Backend::Alternate(i) => {
                let handler = self.alternates.get(i).map_or("", |(h, _)| h.as_str());
                err(
                    ErrorKind::Runtime,
                    format!(
                        "runtime router: alternate {handler:?} inventory timed out after {timeout:?} (probe still running)"
                    ),
                )
            }
        }
    }

    fn spawn_backend_probe(&self, b: Backend, attempt: u64) -> Option<tokio::task::AbortHandle> {
        let shared = Arc::clone(&self.shared);
        let idx = backend_slot(b);
        match b {
            Backend::Default => {
                let rt = Arc::clone(&self.default);
                let handle = tokio::spawn(async move {
                    let mut guard = ProbeGuard {
                        shared,
                        idx,
                        attempt,
                        finished: false,
                    };
                    let res = async {
                        let s = Box::pin(rt.list_sandboxes()).await?;
                        let c = Box::pin(rt.list_containers(None)).await?;
                        Ok((s, c))
                    }
                    .await;
                    finish_backend_probe(&mut guard, b, res);
                });
                Some(handle.abort_handle())
            }
            Backend::Alternate(i) => {
                let (_, rt) = self.alternates.get(i)?;
                let rt = Arc::clone(rt);
                let handle = tokio::spawn(async move {
                    let mut guard = ProbeGuard {
                        shared,
                        idx,
                        attempt,
                        finished: false,
                    };
                    let res = async {
                        let s = Box::pin(rt.list_sandboxes()).await?;
                        let c = Box::pin(rt.list_containers(None)).await?;
                        Ok((s, c))
                    }
                    .await;
                    finish_backend_probe(&mut guard, b, res);
                });
                Some(handle.abort_handle())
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
            lock(&self.shared.owners)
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
        let mut owners = lock(&self.shared.owners);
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
            lock(&self.shared.owners)
                .pods
                .insert(cfg.pod_uid.clone(), b);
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

    fn unstage_all_staging_mounts(&self) -> impl Future<Output = Result<()>> + Send {
        async move {
            // Pure filesystem cleanup across every backend — never invokes
            // `on_pod_owner_or_all` / runtime inventory probes, so a wedged
            // backend cannot stall offline shutdown.
            let mut first_err = None;
            if let Err(e) = Box::pin(self.default.unstage_all_staging_mounts()).await {
                first_err.get_or_insert(e);
            }
            for (_, alt) in &self.alternates {
                if let Err(e) = Box::pin(alt.unstage_all_staging_mounts()).await {
                    first_err.get_or_insert(e);
                }
            }
            first_err.map_or(Ok(()), Err)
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
            // Cold start: run the concurrent non-cancelling inventory first so
            // a wedged backend returns promptly at `inventory_timeout` (e.g.
            // during `Kubelet::start`'s initial orphan sweep) without hanging
            // startup or cancelling a slow-but-healthy backend's probe.
            if !self.is_inventoried() {
                Box::pin(self.inventory()).await?;
            }
            let mut out = Vec::new();
            for b in self.all() {
                let got = self.list_sandboxes_of(b).await?;
                {
                    let mut owners = lock(&self.shared.owners);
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
            lock(&self.shared.owners)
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
                lock(&self.shared.owners).containers.remove(id);
            }
            first_err.map_or(Ok(()), Err)
        }
    }

    fn supports_resource_update(&self) -> bool {
        self.default.supports_resource_update()
            || self
                .alternates
                .iter()
                .any(|(_, a)| a.supports_resource_update())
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

    async fn pod_memory_usage(&self, pod_uid: &str, ids: &[String]) -> Option<PodMemoryUsage> {
        match self.owner_of_pod(pod_uid).await.ok()?? {
            Backend::Default => Box::pin(self.default.pod_memory_usage(pod_uid, ids)).await,
            Backend::Alternate(i) => {
                Box::pin(self.alt(i).ok()?.pod_memory_usage(pod_uid, ids)).await
            }
        }
    }

    fn device_mappings_support(&self) -> impl Future<Output = Option<bool>> + Send {
        self.default.device_mappings_support()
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

    fn supports_recursive_read_only_for_handler(&self, runtime_handler: &str) -> bool {
        match self.resolve(runtime_handler) {
            // Every handler resolved to the default backend runs as its
            // own default handler.
            Some(Backend::Default) => self.default.supports_recursive_read_only_for_handler(""),
            Some(Backend::Alternate(i)) => self
                .alternates
                .get(i)
                .is_some_and(|(_, a)| a.supports_recursive_read_only_for_handler(runtime_handler)),
            None => false,
        }
    }

    /// Every configured handler ([`Self::handlers`]): the default ones,
    /// then the alternates.
    fn runtime_handler_names(&self) -> Vec<String> {
        self.handlers().into_iter().map(str::to_owned).collect()
    }

    fn supports_seccomp_profile(&self, profile: &crate::runtime::SeccompProfile) -> bool {
        self.default.supports_seccomp_profile(profile)
            || self
                .alternates
                .iter()
                .any(|(_, a)| a.supports_seccomp_profile(profile))
    }

    fn supports_apparmor_profile(&self, profile: &crate::runtime::AppArmorProfile) -> bool {
        self.default.supports_apparmor_profile(profile)
            || self
                .alternates
                .iter()
                .any(|(_, a)| a.supports_apparmor_profile(profile))
    }

    /// F-301: the default backend's device cgroup.
    fn device_cgroup_support(&self) -> impl Future<Output = Option<bool>> + Send {
        self.default.device_cgroup_support()
    }

    /// KEP-3619: the default backend's `SupplementalGroupsPolicy` capability.
    fn supplemental_groups_policy_support(&self) -> impl Future<Output = Option<bool>> + Send {
        self.default.supplemental_groups_policy_support()
    }

    /// F-303: the default backend applies `AppArmor` profiles.
    fn localhost_apparmor_support(
        &self,
    ) -> impl Future<Output = crate::runtime::LocalhostAppArmorSupport> + Send {
        self.default.localhost_apparmor_support()
    }

    /// F-303: read from the backend owning `id`.
    fn apparmor_confinement(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<crate::runtime::AppArmorConfinement>> + Send {
        async move {
            match self.owner_of_container(id).await? {
                Some(Backend::Default) => Box::pin(self.default.apparmor_confinement(id)).await,
                Some(Backend::Alternate(i)) => {
                    Box::pin(self.alt(i)?.apparmor_confinement(id)).await
                }
                None => Err(err(
                    ErrorKind::NotFound,
                    format!("container {id} not found"),
                )),
            }
        }
    }

    fn supports_pid_target(&self) -> bool {
        self.default.supports_pid_target()
            || self.alternates.iter().any(|(_, a)| a.supports_pid_target())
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
                    let mut owners = lock(&self.shared.owners);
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

    fn sandbox_network_mode(
        &self,
        pod_uid: &str,
    ) -> impl Future<Output = Result<SandboxNetworkMode>> + Send {
        async move {
            // Offline-safe like `kill_pod_offline`: only the recorded owner,
            // else the default runtime's on-host state; never a probe.
            match self.pod_backend(pod_uid) {
                Some(Backend::Alternate(i)) => {
                    Box::pin(self.alt(i)?.sandbox_network_mode(pod_uid)).await
                }
                _ => Box::pin(self.default.sandbox_network_mode(pod_uid)).await,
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
        let default_rx = self.default.take_events();
        let has_default = default_rx.is_some();
        self.default_events_active
            .store(has_default, Ordering::Release);
        let mut alt_rxs: Vec<mpsc::Receiver<RuntimeEvent>> = Vec::new();
        for (_, a) in &self.alternates {
            alt_rxs.extend(a.take_events());
        }
        let total = usize::from(has_default) + alt_rxs.len();
        if total == 0 {
            return None;
        }
        if total == 1 {
            return default_rx.or_else(|| alt_rxs.pop());
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return default_rx.or_else(|| alt_rxs.into_iter().next());
        };
        let (tx, rx) = mpsc::channel(MERGED_EVENTS_CAP);
        if let Some(mut src) = default_rx {
            let tx = tx.clone();
            let active = Arc::clone(&self.default_events_active);
            drop(handle.spawn(async move {
                while let Some(ev) = src.recv().await {
                    if tx.send(ev).await.is_err() {
                        break;
                    }
                }
                active.store(false, Ordering::Release);
                drop(
                    tx.send(RuntimeEvent {
                        pod_uid: String::new(),
                        container_id: String::new(),
                        kind: RuntimeEventKind::ResyncAll,
                    })
                    .await,
                );
            }));
        }
        for mut src in alt_rxs {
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

    fn default_events_active(&self) -> bool {
        self.default_events_active.load(Ordering::Acquire) && self.default.default_events_active()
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

    /// F-287: recursive read-only support is the owning backend's; an
    /// unknown handler has none.
    #[test]
    fn recursive_read_only_support_follows_the_owning_backend() {
        let default = Arc::new(FakeRuntime::default());
        default.set_recursive_read_only(true);
        let r = RuntimeRouter::new(default)
            .with_default_handler("runc")
            .expect("runc")
            .with_handler("cri:/run/x.sock", alt_runtime("cri:/run/x.sock"))
            .expect("cri");
        assert!(r.supports_recursive_read_only_for_handler(""));
        assert!(r.supports_recursive_read_only_for_handler("runc"));
        assert!(!r.supports_recursive_read_only_for_handler("cri:/run/x.sock"));
        assert!(!r.supports_recursive_read_only_for_handler("kata"));
        assert!(!router().supports_recursive_read_only_for_handler(""));
    }

    /// F-292: `node.status.runtimeHandlers` lists every configured handler
    /// (default ones first) with exactly the recursive read-only and user
    /// namespace support the kubelet enforces for it.
    #[test]
    fn node_runtime_handlers_advertise_each_backends_features() {
        let default = Arc::new(FakeRuntime::default());
        default.set_recursive_read_only(true);
        let r = RuntimeRouter::new(default)
            .with_default_handler("runc")
            .expect("runc")
            .with_handler("cri:/run/x.sock", alt_runtime("cri:/run/x.sock"))
            .expect("cri");
        let got = crate::node::runtime_handlers(&r)
            .into_iter()
            .map(|h| {
                let f = h.features.unwrap_or_default();
                (h.name, f.recursive_read_only_mounts, f.user_namespaces)
            })
            .collect::<Vec<_>>();
        let want = |name: &str, rro: bool| (name.to_owned(), Some(rro), Some(false));
        assert_eq!(
            got,
            [
                want("", true),
                want("runc", true),
                want("cri:/run/x.sock", false)
            ]
        );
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

    /// D-4 regression: a slow-but-healthy backend whose first `list_sandboxes`
    /// takes 6s (> `DEFAULT_INVENTORY_TIMEOUT` of 5s) must fail closed while
    /// the probe is in flight, keep the probe running instead of cancelling it,
    /// mark the backend inventoried once it finishes at 6s, and unblock pod
    /// creation without a kubelet restart.
    #[tokio::test(start_paused = true)]
    async fn router_slow_healthy_backend_unblocks_pod_creation() {
        let def = Arc::new(FakeRuntime::default());
        let alt = alt_runtime("kata");
        alt.create_sandbox(&sandbox("existing-on-alt", "kata"))
            .await
            .expect("pre-existing alt sandbox");
        alt.delay_first_list_sandboxes(Duration::from_secs(6));

        let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
            .with_handler("kata", Arc::clone(&alt))
            .expect("kata");

        // At t=5s the 6s probe is still in flight: fail closed, nothing created.
        let first_err = r
            .create_sandbox(&sandbox("p-default", ""))
            .await
            .expect_err("must fail closed before 6s list completes");
        assert!(
            first_err.detail().contains("timed out"),
            "expected timeout error, got: {first_err}"
        );
        assert!(
            def.sandbox_config("p-default").is_none(),
            "fail-closed: no sandbox created while alternate inventory is unknown"
        );
        assert!(!r.is_inventoried());

        // Retry immediately at t=5s: must attach to the still-running probe
        // (not cancel/restart it), finish at t=6s, and unblock pod creation.
        r.create_sandbox(&sandbox("p-default", ""))
            .await
            .expect("slow healthy backend must unblock pod creation once its 6s list finishes");
        assert!(r.is_inventoried());
        assert!(def.sandbox_config("p-default").is_some());
        assert_eq!(
            alt.list_sandboxes_started(),
            1,
            "single-flight: slow probe must run once without cancel-and-restart"
        );
        // The slow backend's pre-existing sandbox was also recorded so a
        // duplicate sandbox on default is still refused.
        let dup_err = r
            .create_sandbox(&sandbox("existing-on-alt", ""))
            .await
            .expect_err("pre-existing alt sandbox must not be duplicated on default");
        assert_eq!(dup_err.kind(), ErrorKind::Config);
        assert!(def.sandbox_config("existing-on-alt").is_none());
    }

    /// D-4 safety + cleanup: a backend whose `list_sandboxes` never finishes
    /// keeps pod creation fail-closed forever, spawns at most one probe task
    /// across retries, and aborts that task cleanly when the router is dropped.
    #[tokio::test(start_paused = true)]
    async fn router_wedged_backend_keeps_pod_creation_blocked_and_cleans_up_on_drop() {
        let def = Arc::new(FakeRuntime::default());
        let alt = alt_runtime("kata");
        alt.set_wedged(true);

        let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
            .with_handler("kata", Arc::clone(&alt))
            .expect("kata");

        for attempt in 0..3 {
            let e = r
                .create_sandbox(&sandbox("p-blocked", ""))
                .await
                .expect_err("wedged backend must keep pod creation blocked");
            assert!(
                e.detail().contains("timed out"),
                "attempt {attempt}: expected timeout, got: {e}"
            );
            assert!(
                def.sandbox_config("p-blocked").is_none(),
                "attempt {attempt}: fail-closed must prevent sandbox creation"
            );
            assert!(!r.is_inventoried());
        }
        assert_eq!(
            alt.list_sandboxes_started(),
            1,
            "retries must reuse the single in-flight probe without leaking tasks"
        );
        assert_eq!(alt.active_list_sandboxes(), 1);

        drop(r);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            alt.active_list_sandboxes(),
            0,
            "wedged inventory probe must terminate cleanly on router drop"
        );
    }

    /// Concurrent probing: three backends that each take 3s must finish in ~3s
    /// (under the 5s timeout), not 9s sequentially.
    #[tokio::test(start_paused = true)]
    async fn router_probes_backends_concurrently() {
        let def = Arc::new(FakeRuntime::default());
        let alt_a = alt_runtime("kata");
        let alt_b = alt_runtime("gvisor");
        def.delay_first_list_sandboxes(Duration::from_secs(3));
        alt_a.delay_first_list_sandboxes(Duration::from_secs(3));
        alt_b.delay_first_list_sandboxes(Duration::from_secs(3));

        let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
            .with_handler("kata", Arc::clone(&alt_a))
            .expect("kata")
            .with_handler("gvisor", Arc::clone(&alt_b))
            .expect("gvisor");

        let start = tokio::time::Instant::now();
        r.create_sandbox(&sandbox("p-fast", ""))
            .await
            .expect("concurrent 3s probes must complete within 5s timeout");
        assert!(r.is_inventoried());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "expected concurrent ~3s completion, elapsed {:?}",
            start.elapsed()
        );
    }

    /// Background completion & single-flight: after a caller times out at 5s,
    /// the background probe finishes on its own at 6s without needing another
    /// caller to drive it, and concurrent callers share the single probe task.
    #[tokio::test(start_paused = true)]
    async fn router_background_probe_completes_and_dedups_concurrent_callers() {
        let def = Arc::new(FakeRuntime::default());
        let alt = alt_runtime("kata");
        alt.delay_first_list_sandboxes(Duration::from_secs(6));

        let r: Arc<RuntimeRouter<FakeRuntime, FakeRuntime>> = Arc::new(
            RuntimeRouter::new(Arc::clone(&def))
                .with_handler("kata", Arc::clone(&alt))
                .expect("kata"),
        );

        // Four concurrent callers all hit the 5s wait bound while sharing one probe.
        let mut tasks = Vec::new();
        for i in 0..4 {
            let r = Arc::clone(&r);
            tasks.push(tokio::spawn(async move {
                r.create_sandbox(&sandbox(&format!("p-{i}"), "")).await
            }));
        }
        for t in tasks {
            let e = t
                .await
                .expect("join")
                .expect_err("must fail closed while 6s probe is still running");
            assert!(e.detail().contains("timed out"), "{e}");
        }
        assert!(!r.is_inventoried());
        assert_eq!(alt.list_sandboxes_started(), 1);

        // Advance past t=6s with no caller driving the router: background probe
        // completes on its own and marks the router inventoried.
        tokio::time::advance(Duration::from_secs(2)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(r.is_inventoried());
        assert_eq!(alt.active_list_sandboxes(), 0);

        let before = tokio::time::Instant::now();
        r.create_sandbox(&sandbox("p-after", ""))
            .await
            .expect("inventoried router unblocks pod creation immediately");
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert_eq!(alt.list_sandboxes_started(), 1);
    }
}
