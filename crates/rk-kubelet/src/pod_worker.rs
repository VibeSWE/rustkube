//! Per-pod-UID worker: `Gated → Syncing → Terminating → Terminated`.
//!
//! One worker owns exactly one pod UID for its whole life. A delete +
//! recreate of the same `namespace/name` produces a *new* worker that stays
//! [`WorkerStage::Gated`] until the predecessor reached
//! [`WorkerStage::Terminated`], and every runtime / volume / network /
//! status operation is keyed by the UID, so the two incarnations can never
//! corrupt each other.
//!
//! `sync_pod` converges the runtime towards the spec in upstream order:
//! active-deadline check → volumes → sandbox → network (CNI or
//! `hostNetwork`) → liveness / startup probe kills → init containers
//! (sequential; KEP-753 sidecars started until `started`) → app containers
//! (`restartPolicy` + CrashLoopBackOff) → `pods/status`. `terminate` runs
//! `preStop` hooks bounded by the grace period, stops app containers in
//! parallel, then sidecars in reverse order, tears down the sandbox, network
//! and volumes **from observed state** (runtime sandboxes, CNI attachments,
//! volume directories — not just what this process created), writes the
//! final status and finally deletes the API object (UID precondition) when
//! `deletionTimestamp` is set. Any failed cleanup step is retried with
//! back-off and the UID stays [`WorkerStage::Terminating`] (holding the
//! same-name gate) until every step succeeded.
//!
//! A worker that starts for a pod whose API `status.phase` is already
//! `Succeeded` / `Failed` (kubelet restart after a Job finished) never
//! recreates a sandbox or reruns containers; it only cleans up and keeps the
//! recorded terminal status (upstream `pod_workers.go`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::Time;
use rk_client_api::{GetOptions, NamespaceScope, RkClient};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::allocation::{
    AdmitError, ContainerAlloc, PodAlloc, REASON_INFEASIBLE, ResizeDecision,
    update_pod_from_allocation_with_pod_level,
};
use crate::api::{PodObj, RuntimeClassObj, SecretObj, system_time_ns, time_to_system, to_time};
use crate::config::defaults;
use crate::context::{KubeletEnv, PodUpdate, Shared, WorkerStage};
use crate::dns::{read_host_resolv_conf, read_host_resolv_conf_raw, render_pod_resolv_conf};
use crate::downward::{PodRuntimeFacts, expand};
use crate::error::{Error, ErrorKind, Result, err};
use crate::events::{EventTarget, EventType, reason};
use crate::eviction::EvictionRequest;
use crate::lifecycle::{
    backoff_key, container_argv, kubernetes_service_env, log_path, pod_grace, pod_resource_limits,
    probe_kill_grace, pull_backoff_key, pull_policy, resolve_env_with_service, resource_limits,
    security_config, should_restart,
};
use crate::probes::{ProbeKind, ProbeTarget, run_hook};
use crate::runtime::{
    ContainerConfig, ContainerInfo, ContainerRunState, ImageRef, ImageService, Mount,
    NetworkAttachment, PodNetwork, PodRuntime, SandboxConfig, SandboxInfo, TeardownHold,
    VolumeHandle, container_id,
};
use crate::status::{
    ContainerView, PodStatusInput, compute_pod_status, is_sidecar, is_terminal_phase,
    regular_containers_done, restart_policy,
};
use crate::termination_order::TerminationOrdering;
use crate::volumes::{
    PodVolumes, VolumeManager, VolumeSources, container_mounts, fetch_volume_sources_with,
    forced_read_only, plan_volumes,
};

/// Finished pod UIDs remembered to ignore late informer events.
pub(crate) const FINISHED_TOMBSTONES: usize = 1024;

/// Delay before re-showing `ImagePullBackOff` after a failed pull.
const PULL_FAILURE_RESYNC: Duration = Duration::from_secs(1);

/// First retry delay after a failed bound-token refresh.
pub(crate) const TOKEN_RETRY_INITIAL: Duration = Duration::from_secs(1);
/// Cap of the bound-token refresh retry back-off.
pub(crate) const TOKEN_RETRY_MAX: Duration = Duration::from_secs(30);

/// Wake-up delay of the bound-token refresh, and whether an armed retry
/// back-off (`retry_at`) must be kept.
///
/// * Token not due by the wall clock (`wall < deadline`: refreshed, or the
///   wall clock was stepped backwards after a failed refresh): wake at the
///   deadline and **drop** the retry — an elapsed retry instant must never
///   become a `0` wake-up while nothing is due (that was a tight spin).
/// * Due with a retry armed: wake at the retry (immediately once elapsed —
///   the next pass then actually refreshes and re-arms or clears it).
/// * Due without a retry (no attempt made): never sooner than
///   [`TOKEN_RETRY_INITIAL`].
#[must_use]
pub(crate) fn token_wake(
    deadline: SystemTime,
    wall: SystemTime,
    retry_at: Option<Instant>,
    now: Instant,
) -> (Duration, bool) {
    let until = deadline.duration_since(wall).unwrap_or(Duration::ZERO);
    if !until.is_zero() {
        return (until, false);
    }
    match retry_at {
        Some(at) => (at.saturating_duration_since(now), true),
        None => (TOKEN_RETRY_INITIAL, false),
    }
}

/// Next token-refresh retry delay: `1 s → 2 s → … → 30 s` (never `0`).
#[must_use]
pub(crate) fn next_token_retry(prev: Option<Duration>) -> Duration {
    prev.map_or(TOKEN_RETRY_INITIAL, |d| d.saturating_mul(2))
        .clamp(TOKEN_RETRY_INITIAL, TOKEN_RETRY_MAX)
}

/// `FailedPostStartHook` event message (upstream: hook output / argv are
/// never recorded, they may carry secrets).
pub(crate) const HOOK_FAILED_POST_START: &str = "PostStartHook failed";
/// `FailedPreStopHook` event message (see [`HOOK_FAILED_POST_START`]).
pub(crate) const HOOK_FAILED_PRE_STOP: &str = "PreStopHook failed";

/// Latest two incarnations of one container name.
#[derive(Clone, Debug, Default)]
pub(crate) struct Incarnations {
    pub(crate) current: Option<ContainerInfo>,
    pub(crate) previous: Option<ContainerInfo>,
}

/// Groups runtime containers by name (newest attempt first); returns the
/// groups and the ids of older incarnations to garbage-collect.
pub(crate) fn group_containers(
    mut list: Vec<ContainerInfo>,
) -> (HashMap<String, Incarnations>, Vec<String>) {
    list.sort_by(|a, b| a.name.cmp(&b.name).then(b.attempt.cmp(&a.attempt)));
    let mut groups: HashMap<String, Incarnations> = HashMap::new();
    let mut garbage = Vec::new();
    for c in list {
        let g = groups.entry(c.name.clone()).or_default();
        if g.current.is_none() {
            g.current = Some(c);
        } else if g.previous.is_none() {
            g.previous = Some(c);
        } else {
            garbage.push(c.id);
        }
    }
    (groups, garbage)
}

/// Go-style duration (`10s`, `1m20s`, `5m0s`) used in back-off messages.
#[must_use]
pub(crate) fn go_duration(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s}s")
    } else {
        format!("{}m{}s", s / 60, s % 60)
    }
}

fn field_path(c: &v1::Container, init: bool) -> String {
    if init {
        format!("spec.initContainers{{{}}}", c.name)
    } else {
        format!("spec.containers{{{}}}", c.name)
    }
}

/// Highest init-container index already known to have been reached on the
/// current sandbox, recovered from runtime containers: any app container means
/// all init containers completed (`init_containers.len()`); any init container
/// at index `i` means every earlier init container `0..i` already passed its
/// initialization gate (upstream `computeInitContainerActions`).
fn observed_init_progress(pod: &v1::Pod, groups: &HashMap<String, Incarnations>) -> usize {
    let init_len = pod.spec.init_containers.len();
    if app_containers(pod)
        .iter()
        .any(|c| groups.contains_key(&c.name))
    {
        return init_len;
    }
    for (i, c) in pod.spec.init_containers.iter().enumerate().rev() {
        if groups.contains_key(&c.name) {
            return i;
        }
    }
    0
}

fn app_containers(pod: &v1::Pod) -> &[v1::Container] {
    pod.spec.containers.as_deref().unwrap_or(&[])
}

/// `(spec, is_init)` of container `name`.
fn find_spec<'a>(pod: &'a v1::Pod, name: &str) -> Option<(&'a v1::Container, bool)> {
    pod.spec
        .init_containers
        .iter()
        .find(|c| c.name == name)
        .map(|c| (c, true))
        .or_else(|| {
            app_containers(pod)
                .iter()
                .find(|c| c.name == name)
                .map(|c| (c, false))
        })
}

/// Event `fieldPath` of ephemeral container `name`, if `pod` has one.
fn ephemeral_field_path(pod: &v1::Pod, name: &str) -> Option<String> {
    pod.spec
        .ephemeral_containers
        .iter()
        .any(|e| e.ephemeral_container_common.name == name)
        .then(|| format!("spec.ephemeralContainers{{{name}}}"))
}

fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let piece = format!("\\u{:04x}", u32::from(c));
                out.push_str(&piece);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_resources(out: &mut String, r: &v1::ResourceRequirements) {
    out.push('{');
    let mut first = true;
    for (key, list) in [("limits", &r.limits), ("requests", &r.requests)] {
        let Some(list) = list.as_ref().filter(|m| !m.is_empty()) else {
            continue;
        };
        if !first {
            out.push(',');
        }
        first = false;
        {
            let piece = format!("\"{key}\":{{");
            out.push_str(&piece);
        }
        for (i, (k, v)) in list.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            json_str(out, k);
            out.push(':');
            json_str(
                out,
                if v.as_str().is_empty() {
                    "0"
                } else {
                    v.as_str()
                },
            );
        }
        out.push('}');
    }
    out.push('}');
}

/// Upstream `events.podResizeMessage`: `<prefix>: <json summary>` of the
/// pod's container resources, generation and (optional) error.
pub(crate) fn resize_message(prefix: &str, pod: &v1::Pod, error: &str) -> String {
    let mut out = format!("{prefix}: {{");
    let groups = [
        ("initContainers", pod.spec.init_containers.as_slice()),
        ("containers", app_containers(pod)),
    ];
    for (key, list) in groups {
        if list.is_empty() {
            continue;
        }
        {
            let piece = format!("\"{key}\":[");
            out.push_str(&piece);
        }
        for (i, c) in list.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            json_str(&mut out, &c.name);
            out.push_str(",\"resources\":");
            json_resources(&mut out, &c.resources);
            out.push('}');
        }
        out.push_str("],");
    }
    {
        let piece = format!("\"generation\":{}", pod.metadata.generation);
        out.push_str(&piece);
    }
    if !error.is_empty() {
        out.push_str(",\"error\":");
        json_str(&mut out, error);
    }
    out.push('}');
    out
}

#[derive(Debug, Default)]
struct PodState {
    start_time: Option<Time>,
    sandbox_ready: bool,
    sandbox_attempted: bool,
    sandbox_retry_at: Option<Instant>,
    pod_ips: Vec<String>,
    volumes: Option<PodVolumes>,
    /// Materialised per-pod `/etc/resolv.conf` `(host_path, pinned_handle)`.
    resolv_conf: Option<(PathBuf, VolumeHandle)>,
    /// Sources **as materialised** by the last successful `vols.setup`
    /// (token refresh deadlines included): a freshly fetched token only
    /// lands here once it is on disk.
    sources: Option<Arc<VolumeSources>>,
    /// ConfigMaps / Secrets must be re-read before the next container
    /// config is built (tokens are kept: they are only refreshed together
    /// with their materialisation).
    sources_stale: bool,
    waiting: HashMap<String, (String, String)>,
    image_ids: HashMap<String, String>,
    post_started: HashSet<String>,
    reported_backoff: HashSet<String>,
    pull_failed_at: HashMap<String, Instant>,
    initialized: bool,
    adopted: bool,
    failed: Option<(String, String)>,
    terminal: bool,
    /// The API already recorded a terminal phase when this worker started:
    /// nothing is (re)started and the recorded status is preserved.
    recorded_terminal: bool,
    next_wake: Option<Duration>,
    /// Next periodic rematerialisation of mutable volumes.
    volumes_refresh_at: Option<Instant>,
    /// Back-off after a failed bound-token refresh (`None` = no failure).
    token_retry: Option<(Instant, Duration)>,
    /// Containers killed by a failed liveness / startup probe (restarted
    /// unless `restartPolicy: Never`, whatever their exit code).
    probe_killed: HashSet<String>,
    /// Containers killed because their spec changed (restarted regardless of policy).
    spec_changed: HashSet<String>,
    /// Image each running container id was created from.
    started_image: HashMap<String, String>,
    /// Resources this pod was admitted with (upstream "allocated"): what
    /// its containers are created from, whatever a newer spec asks for.
    alloc: Option<PodAlloc>,
    /// `PodResizePending` (the desired resources are not allocated yet).
    resize_pending: Option<v1::PodCondition>,
    /// `PodResizeInProgress` (allocated resources not yet actuated).
    resize_in_progress: Option<v1::PodCondition>,
    /// The eviction manager evicted this pod.
    evicted: Option<EvictionRequest>,
    /// Ephemeral container name → container id whose pid namespace it joins.
    pid_targets: HashMap<String, String>,
    /// Ephemeral containers already warned about an unsupported target.
    target_warned: HashSet<String>,
    /// The fail-closed `hostUsers: false` event was recorded.
    userns_warned: bool,
    /// Pod-level `spec.resources` allocation (`None` when unset).
    pod_alloc: Option<ContainerAlloc>,
    /// Highest init-container index whose one-time initialization gate has
    /// already been passed on the current sandbox (so a later crash/restart of
    /// an earlier sidecar never re-blocks later init or app containers). Also
    /// recovered from later runtime containers on adoption (upstream
    /// `computeInitContainerActions`) and reset when the sandbox is invalidated.
    init_progress: usize,
}

enum Outcome {
    Continue,
    Terminate,
}

/// Result of [`Worker::ensure_image`].
enum ImageOutcome {
    /// Image available to this pod.
    Ready(ImageRef),
    /// Waiting `(reason, message)` (`ErrImagePull`, `ImagePullBackOff`, …).
    Waiting(String, String),
    /// The pod was deleted / became terminal meanwhile: abort startup.
    Aborted,
}

#[derive(Default)]
struct ResizeSync {
    killed: bool,
    initial_pod_cgroup_error: Option<String>,
}

/// The worker for one pod UID.
pub(crate) struct Worker<E: KubeletEnv> {
    sh: Arc<Shared<E>>,
    uid: String,
    rx: watch::Receiver<PodUpdate>,
    wake: Arc<Notify>,
    shutdown: watch::Receiver<bool>,
    /// The pod with its **allocated** resources (upstream: what `SyncPod`
    /// works from): identical to [`Self::api_pod`] unless a resize is pending.
    pod: Arc<PodObj>,
    /// Latest pod object from the API (the desired state).
    api_pod: Arc<PodObj>,
    removed: bool,
    st: PodState,
    /// Trusted ingestion source assigned by the kubelet's config channel.
    source: crate::eviction::PodSource,
}

/// Runs the worker for `uid` to completion (or kubelet shutdown).
pub(crate) async fn run_worker<E: KubeletEnv>(
    sh: Arc<Shared<E>>,
    uid: String,
    rx: watch::Receiver<PodUpdate>,
    wake: Arc<Notify>,
) {
    let (pod, source) = {
        let u = rx.borrow();
        (Arc::clone(&u.pod), u.source)
    };
    let shutdown = sh.shutdown.clone();
    let mut w = Worker {
        sh,
        uid,
        rx,
        wake,
        shutdown,
        api_pod: Arc::clone(&pod),
        pod,
        removed: false,
        st: PodState::default(),
        source,
    };
    Box::pin(w.run()).await;
}

impl<E: KubeletEnv> Worker<E> {
    fn shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Pulls the latest desired state. A pod the API reports `Succeeded` /
    /// `Failed` (upstream `pod_workers.go`: terminal is terminal, e.g. a Job
    /// finished before a kubelet restart, or a pod marked failed while it
    /// waited behind its same-name predecessor) never (re)starts anything:
    /// it only cleans up and keeps the recorded status.
    fn refresh(&mut self) {
        let u = self.rx.borrow_and_update().clone();
        self.source = u.source;
        if u.pod.metadata.uid == self.uid && !Arc::ptr_eq(&u.pod, &self.api_pod) {
            let ephemeral_appended = u.pod.spec.ephemeral_containers.len()
                > self.api_pod.spec.ephemeral_containers.len();
            self.api_pod = u.pod;
            self.reproject();
            if ephemeral_appended {
                self.st.sources_stale = true;
            }
        }
        if u.removed {
            self.removed = true;
        }
        if !self.st.terminal && is_terminal_phase(&self.pod.status.phase) {
            self.st.terminal = true;
            self.st.recorded_terminal = true;
        }
    }

    /// Recomputes [`Self::pod`] from the API pod and the allocation.
    fn reproject(&mut self) {
        self.pod = match &self.st.alloc {
            Some(a) => update_pod_from_allocation_with_pod_level(
                &self.api_pod,
                a,
                self.st.pod_alloc.as_ref(),
            ),
            None => Arc::clone(&self.api_pod),
        };
    }

    /// Kubelet admission (upstream `HandlePodAdditions` → `canAdmitPod`):
    /// the eviction manager's pressure check, then the fit against node
    /// allocatable. A rejected pod never starts anything and is reported
    /// `Failed` with the rejection reason (upstream `rejectPod`). A transient
    /// checkpoint persistence failure leaves `alloc = None` so the sync loop
    /// retries admission without acknowledging uncheckpointed state.
    async fn admit(&mut self) {
        if self.should_terminate() {
            return;
        }
        let verdict = match self
            .sh
            .eviction
            .admit_with_source(&self.api_pod, self.source)
        {
            Ok(()) => self.sh.alloc.add_pod(&self.api_pod),
            Err(r) => Err(AdmitError::Rejected(r)),
        };
        match verdict {
            Ok(alloc) => {
                self.st.alloc = Some(alloc);
                self.st.pod_alloc = self.sh.alloc.pod_level_alloc(&self.uid);
                self.reproject();
            }
            Err(AdmitError::Rejected(r)) => {
                self.record("", EventType::Warning, &r.reason, &r.message)
                    .await;
                self.st.failed = Some((r.reason, format!("Pod was rejected: {}", r.message)));
            }
            Err(AdmitError::Persist(msg)) => {
                self.record(
                    "",
                    EventType::Warning,
                    reason::FAILED_SYNC,
                    &format!("failed to checkpoint pod allocation: {msg}"),
                )
                .await;
            }
        }
    }

    /// Resumes an eviction decision checkpointed before a kubelet restart
    /// (called before admission and before `sync_pod` so an evicted pod can
    /// never be restarted after a crash between container teardown and the
    /// terminal status write).
    fn resume_eviction(&mut self) {
        if self.st.evicted.is_some() {
            return;
        }
        let Some(req) = self.sh.eviction_ckpt.get(&self.uid) else {
            return;
        };
        if !self.st.recorded_terminal {
            self.st.failed = Some((crate::eviction::REASON.to_owned(), req.message.clone()));
        }
        self.st.evicted = Some(req);
    }

    /// Picks up an eviction decided by the eviction manager: persists the
    /// decision to [`EvictionCheckpoint`] **before** consuming the request or
    /// performing destructive teardown, so a kubelet restart mid-teardown
    /// resumes termination rather than restarting the pod.
    async fn check_eviction(&mut self) {
        if self.st.evicted.is_some() || self.st.terminal {
            return;
        }
        let Some(req) = self.sh.eviction.peek_request(&self.uid) else {
            return;
        };
        if let Err(e) = self.sh.eviction_ckpt.record(&req) {
            self.record(
                "",
                EventType::Warning,
                reason::FAILED_SYNC,
                &format!("failed to checkpoint eviction decision: {e}"),
            )
            .await;
            self.set_wake(Duration::from_secs(2));
            return;
        }
        let req = self.sh.eviction.take_request(&self.uid).unwrap_or(req);
        self.record(
            "",
            EventType::Warning,
            crate::eviction::REASON,
            &req.message,
        )
        .await;
        self.st.failed = Some((crate::eviction::REASON.to_owned(), req.message.clone()));
        self.st.evicted = Some(req);
    }

    fn should_terminate(&self) -> bool {
        self.removed
            || self.pod.metadata.deletion_timestamp.is_some()
            || self.st.terminal
            || self.st.failed.is_some()
    }

    fn set_wake(&mut self, d: Duration) {
        self.st.next_wake = Some(self.st.next_wake.map_or(d, |w| w.min(d)));
    }

    /// Waits for a pod update, a wake-up, `d`, or shutdown. `false` on shutdown.
    async fn wait(&mut self, d: Duration) -> bool {
        if self.shutting_down() {
            return false;
        }
        let woke = tokio::select! {
            r = self.rx.changed() => Some(r.is_err()),
            () = self.wake.notified() => Some(false),
            () = tokio::time::sleep(d) => Some(false),
            _ = self.shutdown.changed() => None,
        };
        match woke {
            None => false,
            Some(closed) => {
                if closed {
                    self.removed = true;
                }
                !self.shutting_down()
            }
        }
    }

    /// Waits while the orphan sweep is tearing down state of this UID.
    async fn wait_not_reaping(&mut self) -> bool {
        loop {
            let notified = self.sh.reaped.notified();
            if !self.sh.is_reaping(&self.uid) {
                return !self.shutting_down();
            }
            tokio::select! {
                () = notified => {}
                _ = self.shutdown.changed() => return false,
            }
        }
    }

    async fn run(&mut self) {
        if self.sh.registry.is_gated(&self.uid) {
            let reg = &self.sh.registry;
            tokio::select! {
                () = reg.wait_ungated(&self.uid) => {}
                _ = self.shutdown.changed() => return,
            }
        }
        if self.shutting_down() || !self.wait_not_reaping().await {
            return;
        }
        // Re-read the pod *after* the predecessor gate: it may have become
        // `Succeeded` / `Failed` (or been deleted) while it waited, and the
        // copy taken at spawn time is stale.
        self.refresh();
        self.resume_eviction();
        self.admit().await;
        self.sh.registry.set_stage(&self.uid, WorkerStage::Syncing);
        let resync = self.sh.config.pod_resync;
        loop {
            self.refresh();
            self.check_eviction().await;
            if self.should_terminate() {
                break;
            }
            let wait = match Box::pin(self.sync_pod()).await {
                Ok(Outcome::Terminate) => break,
                Ok(Outcome::Continue) => self.st.next_wake.take().unwrap_or(resync).min(resync),
                Err(e) => {
                    self.st.next_wake = None;
                    self.record(
                        "",
                        EventType::Warning,
                        reason::FAILED_SYNC,
                        &format!("error syncing pod: {e}"),
                    )
                    .await;
                    resync.min(Duration::from_secs(2))
                }
            };
            if !self.wait(wait).await {
                return;
            }
        }
        if self.shutting_down() {
            return;
        }
        if Box::pin(self.terminate()).await {
            Box::pin(self.finish()).await;
        }
    }

    /// Re-reads the latest desired state; `true` if startup must stop
    /// (deleted, terminal, failed or shutting down).
    fn aborted(&mut self) -> bool {
        self.refresh();
        self.should_terminate() || self.shutting_down()
    }

    async fn record(&self, field_path: &str, ty: EventType, why: &str, msg: &str) {
        let target = EventTarget::pod(&self.pod, field_path);
        self.sh.recorder.record(&target, ty, why, msg).await;
    }

    fn facts(&self) -> PodRuntimeFacts {
        let r = &self.sh.config.resources;
        PodRuntimeFacts {
            host_ip: self.sh.config.host_ip().to_owned(),
            pod_ips: self.st.pod_ips.clone(),
            node_cpu_millis: r.cpu_millis - r.reserved_cpu_millis,
            node_memory_bytes: r.memory_bytes - r.reserved_memory_bytes,
        }
    }

    fn probe_host(&self) -> String {
        self.st
            .pod_ips
            .first()
            .cloned()
            .unwrap_or_else(|| self.sh.config.host_ip().to_owned())
    }

    fn attachment(&self) -> NetworkAttachment {
        NetworkAttachment {
            pod_uid: self.uid.clone(),
            name: self.pod.metadata.name.clone(),
            namespace: self.pod.metadata.namespace.clone(),
            netns: self.sh.deps.runtime.sandbox_netns(&self.uid),
        }
    }

    /// Converts a runtime wall-clock timestamp to a tokio instant.
    fn instant_of(&self, ns: u64) -> Instant {
        let now_ns = system_time_ns(self.sh.deps.clock.now());
        let ago = Duration::from_nanos(now_ns.saturating_sub(ns));
        let now = Instant::now();
        now.checked_sub(ago).unwrap_or(now)
    }

    /// Cached sources, re-read if absent or stale. A stale re-read keeps
    /// every materialised bound token (and its refresh deadline): tokens are
    /// only ever refreshed by [`Self::refresh_volumes`], which commits the
    /// new deadline once the token is on disk.
    async fn sources(&mut self) -> Result<Arc<VolumeSources>> {
        if !self.st.sources_stale {
            if let Some(s) = &self.st.sources {
                return Ok(Arc::clone(s));
            }
        }
        let s = self.fetch_sources(false).await?;
        self.st.sources = Some(Arc::clone(&s));
        self.st.sources_stale = false;
        Ok(s)
    }

    /// Re-reads ConfigMaps / Secrets and returns the **pending** sources
    /// without committing them: with `refresh_tokens`, bound tokens whose
    /// refresh deadline passed are re-requested, and the caller commits the
    /// new deadline only after `vols.setup` materialised the token.
    async fn fetch_sources(&self, refresh_tokens: bool) -> Result<Arc<VolumeSources>> {
        let now = self.sh.deps.clock.now();
        fetch_volume_sources_with(
            &*self.sh.deps.client,
            &self.sh.ctx,
            &self.pod,
            self.st.sources.as_deref(),
            now,
            refresh_tokens,
        )
        .await
        .map(Arc::new)
    }

    // ------------------------------------------------------------------
    // sync
    // ------------------------------------------------------------------

    fn deadline_exceeded(&self, now: SystemTime) -> bool {
        let Some(ads) = self.pod.spec.active_deadline_seconds else {
            return false;
        };
        let Some(start) = self.st.start_time.as_ref().and_then(time_to_system) else {
            return false;
        };
        let limit = Duration::from_secs(u64::try_from(ads).unwrap_or(0));
        now.duration_since(start).unwrap_or(Duration::ZERO) >= limit
    }

    /// Retries deferred admission (after a transient checkpoint write failure).
    /// Returns `Ok(Some(Outcome::Terminate))` if rejected, `Ok(None)` once admitted.
    async fn ensure_admitted(&mut self) -> Result<Option<Outcome>> {
        if self.st.alloc.is_some() {
            return Ok(None);
        }
        self.admit().await;
        if self.should_terminate() {
            return Ok(Some(Outcome::Terminate));
        }
        if self.st.alloc.is_none() {
            return Err(err(
                ErrorKind::Volume,
                "pod allocation checkpoint pending retry",
            ));
        }
        Ok(None)
    }

    async fn sync_pod(&mut self) -> Result<Outcome> {
        let now = self.sh.deps.clock.now();
        if self.st.start_time.is_none() {
            self.st.start_time = Some(
                self.pod
                    .status
                    .start_time
                    .filter(|t| !t.is_zero())
                    .unwrap_or_else(|| to_time(now)),
            );
        }
        if self.deadline_exceeded(now) {
            self.st.failed = Some((
                "DeadlineExceeded".to_owned(),
                "Pod was active on the node longer than the specified deadline".to_owned(),
            ));
            self.record(
                "",
                EventType::Normal,
                "DeadlineExceeded",
                "Pod was active on the node longer than the specified deadline",
            )
            .await;
            return Ok(Outcome::Terminate);
        }
        if let Some(outcome) = self.ensure_admitted().await? {
            return Ok(outcome);
        }
        if self.st.sandbox_ready {
            Box::pin(self.reconcile_sandbox()).await?;
        }
        if !self.st.sandbox_ready && !Box::pin(self.ensure_sandbox()).await? {
            Box::pin(self.write_status(false)).await?;
            return Ok(Outcome::Continue);
        }
        Box::pin(self.maybe_refresh_volumes()).await;
        let mut groups = self.containers().await?;
        if !self.st.adopted {
            self.adopt(&groups);
        }
        let resize = Box::pin(self.sync_resize(&groups)).await;
        if let Some(reason) = resize.initial_pod_cgroup_error {
            Box::pin(self.write_status(false)).await.ok();
            return Err(err(
                ErrorKind::Runtime,
                format!("initial pod cgroup setup failed: {reason}"),
            ));
        }
        if Box::pin(self.kill_for_restart(&groups)).await || resize.killed {
            groups = self.containers().await?;
        }
        if !self.pod_work_done(&groups) {
            // Upstream `SyncPod` step 5: ephemeral containers are started before
            // the init containers, so a pod stuck in init can still be debugged.
            Box::pin(self.sync_ephemeral(&groups)).await?;
            if Box::pin(self.sync_init(&groups)).await? {
                Box::pin(self.sync_app(&groups)).await?;
            }
        }
        self.finish_completed_resize().await;
        let status = Box::pin(self.write_status(false)).await?;
        if is_terminal_phase(&status.phase)
            || (regular_containers_done(&self.pod, &status) && !self.restart_in_flight(&status))
        {
            self.st.terminal = true;
            return Ok(Outcome::Terminate);
        }
        Ok(Outcome::Continue)
    }

    async fn finish_completed_resize(&mut self) {
        if self.st.resize_in_progress.is_none() {
            return;
        }
        if let Ok(after) = self.containers().await {
            if self.all_actuated(&after) {
                self.st.resize_in_progress = None;
                let msg = resize_message("Pod resize completed", &self.pod, "");
                self.record("", EventType::Normal, "ResizeCompleted", &msg)
                    .await;
            }
        }
    }

    /// A kubelet-initiated restart (spec change, or a probe kill the policy
    /// restarts) is still owed to one of the reported containers: the pod is
    /// not done even if every container is currently terminated.
    fn restart_in_flight(&self, status: &v1::PodStatus) -> bool {
        let never = restart_policy(&self.pod) == "Never";
        status.container_statuses.iter().any(|s| {
            s.container_id
                .strip_prefix(crate::status::CONTAINER_ID_PREFIX)
                .is_some_and(|id| {
                    self.st.spec_changed.contains(id)
                        || (!never && self.st.probe_killed.contains(id))
                })
        })
    }

    /// The runtime's view of this pod's sandbox.
    async fn observe_sandbox(&self) -> Result<Option<SandboxInfo>> {
        Ok(self
            .sh
            .deps
            .runtime
            .list_sandboxes()
            .await?
            .into_iter()
            .find(|s| s.pod_uid == self.uid))
    }

    /// Resolves `spec.runtimeClassName` (via `node.k8s.io/v1` `RuntimeClass`)
    /// into the runtime handler string (`""` when no `RuntimeClass` is
    /// requested) and verifies that the runtime supports that handler.
    async fn resolve_runtime_handler(&self) -> Result<String> {
        let Some(rc_name) = self
            .pod
            .spec
            .runtime_class_name
            .as_deref()
            .filter(|s| !s.is_empty())
        else {
            return Ok(String::new());
        };
        let rc = self
            .sh
            .deps
            .client
            .get_typed::<RuntimeClassObj>(
                &self.sh.ctx,
                NamespaceScope::Cluster,
                rc_name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| {
                if e.is_not_found() {
                    err(
                        ErrorKind::NotFound,
                        format!("RuntimeClass {rc_name:?} not found"),
                    )
                } else {
                    err(
                        ErrorKind::Api,
                        format!("lookup RuntimeClass {rc_name:?}: {e}"),
                    )
                }
            })?;
        if rc.handler.is_empty() {
            return Err(err(
                ErrorKind::Config,
                format!("RuntimeClass {rc_name:?} has an empty handler"),
            ));
        }
        if !self.sh.deps.runtime.supports_runtime_handler(&rc.handler) {
            return Err(err(
                ErrorKind::Unsupported,
                format!(
                    "RuntimeClass {rc_name:?} handler {:?} is not supported by the container runtime",
                    rc.handler
                ),
            ));
        }
        Ok(rc.handler.clone())
    }

    /// Verifies that an observed sandbox has the exact runtime handler and
    /// user-namespace isolation required by this pod (`hostUsers: false` ⇒
    /// requested handler supports userns, pod passes KEP-127 validation, and
    /// sandbox's active mapping matches the pod's checkpointed range;
    /// host-users pod ⇒ sandbox has no userns).
    fn sandbox_user_ns_matches(&self, s: &SandboxInfo, runtime_handler: &str) -> bool {
        if s.runtime_handler != runtime_handler {
            return false;
        }
        if self.pod.spec.host_users != Some(false) {
            return s.user_ns.is_none();
        }
        if !self
            .sh
            .deps
            .runtime
            .supports_user_namespaces_for_handler(runtime_handler)
            || crate::userns::validate_pod_userns(&self.pod).is_err()
        {
            return false;
        }
        let Some(expected) = self.sh.userns.get(&self.uid) else {
            return false;
        };
        s.user_ns == Some(expected)
    }

    /// Verifies a sandbox believed ready against the runtime: a stopped,
    /// removed, not-ready, runtime-handler-mismatched, or user-namespace-
    /// mismatched sandbox (runtime restart, OOM of the pause-less holder,
    /// admin action) is torn down together with its now-stale CNI attachment
    /// so the regular path recreates both.
    async fn reconcile_sandbox(&mut self) -> Result<()> {
        let handler = match self.resolve_runtime_handler().await {
            Ok(h) => Some(h),
            // Transient API error: never destroy a healthy running sandbox on doubt.
            Err(e) if e.kind() == ErrorKind::Api => return Err(e),
            Err(_) => None,
        };
        if let Some(h) = handler.as_deref() {
            if self
                .observe_sandbox()
                .await?
                .is_some_and(|s| s.ready && self.sandbox_user_ns_matches(&s, h))
            {
                return Ok(());
            }
        }
        self.record(
            "",
            EventType::Normal,
            reason::SANDBOX_CHANGED,
            "Pod sandbox changed, it will be killed and re-created.",
        )
        .await;
        self.invalidate_sandbox().await;
        Ok(())
    }

    /// Forgets the sandbox: stops probes of its containers, detaches CNI
    /// and removes runtime leftovers. The replacement sandbox starts from
    /// scratch, so regular init containers run again before app containers
    /// (`initialized` is reset). A failed CNI `DEL` keeps the old sandbox
    /// (and its netns) and is retried with back-off — `ADD` never runs over
    /// a stale attachment. Returns `true` once the old sandbox is gone.
    async fn invalidate_sandbox(&mut self) -> bool {
        self.st.sandbox_ready = false;
        self.st.pod_ips.clear();
        self.st.initialized = false;
        self.st.init_progress = 0;
        let rt = Arc::clone(&self.sh.deps.runtime);
        if let Ok(list) = rt.list_containers(Some(&self.uid)).await {
            for c in &list {
                self.sh.probes.stop(&c.id);
            }
        }
        self.st.post_started.clear();
        if Box::pin(self.release_stale_sandbox()).await {
            true
        } else {
            self.retry_sandbox();
            false
        }
    }

    /// `true` unless the pod network positively reports no attachment
    /// state (committed, pending or deleting) for this UID.
    async fn network_attached(&self) -> bool {
        !matches!(self.sh.deps.network.attached(&self.uid).await, Ok(false))
    }

    /// Tears down a stale sandbox in upstream `StopPodSandbox` order:
    /// (1) stop and remove every container still in it (the production
    /// runtime refuses to remove a sandbox with live containers, and no
    /// detached workload may outlive it), (2) idempotent CNI `DEL` (always,
    /// unless `hostNetwork`: a lost journal never skips the IPAM release)
    /// while the netns is still pinned, (3) only then stop and remove the
    /// runtime sandbox. `false` (with a
    /// `FailedKillPod` event) if any step failed.
    async fn release_stale_sandbox(&mut self) -> bool {
        let rt = Arc::clone(&self.sh.deps.runtime);
        let pod = Arc::clone(&self.pod);
        let host = self.probe_host();
        if !kill_pod(&self.sh, &pod, pod_grace(&pod), &host, false).await {
            self.record(
                "",
                EventType::Warning,
                reason::FAILED_KILL_POD,
                "failed to stop containers of the stale pod sandbox",
            )
            .await;
            return false;
        }
        match rt.list_containers(Some(&self.uid)).await {
            Ok(list) => {
                for c in &list {
                    self.sh.probes.stop(&c.id);
                    self.st.started_image.remove(&c.id);
                    if let Err(e) = rt.remove_container(&c.id).await {
                        let msg = format!("failed to remove container {}: {}", c.name, e.detail());
                        self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                            .await;
                        return false;
                    }
                }
            }
            Err(e) => {
                let msg = format!("failed to list containers: {}", e.detail());
                self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                    .await;
                return false;
            }
        }
        // Idempotent CNI `DEL` whenever the pod uses the pod network — even
        // with no committed result / journal entry left (`attached` = false:
        // the journal was lost or wiped): the plugins (IPAM) may still hold
        // an allocation for this sandbox, and `DEL` of nothing is a no-op.
        if !self.pod.spec.host_network {
            let att = self.attachment();
            if let Err(e) = self.sh.deps.network.teardown(&att).await {
                let msg = format!("failed to tear down pod network: {}", e.detail());
                self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                    .await;
                return false;
            }
        }
        if let Err(e) = rt.stop_sandbox(&self.uid, Duration::ZERO).await {
            let msg = format!("failed to stop pod sandbox: {}", e.detail());
            self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                .await;
            return false;
        }
        if let Err(e) = rt.remove_sandbox(&self.uid).await {
            let msg = format!("failed to remove pod sandbox: {}", e.detail());
            self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                .await;
            return false;
        }
        true
    }

    /// Periodic rematerialisation of ConfigMap / Secret / downwardAPI /
    /// projected volumes through the atomic `..data` writer, and bound
    /// service-account token refresh at 80 % of their lifetime.
    async fn maybe_refresh_volumes(&mut self) {
        if self.st.volumes.is_none() {
            return;
        }
        let now = Instant::now();
        let wall = self.sh.deps.clock.now();
        let token_at = self
            .st
            .sources
            .as_ref()
            .and_then(|s| s.next_token_refresh());
        let periodic_due = self.st.volumes_refresh_at.is_none_or(|at| now >= at);
        // A failed refresh is retried with back-off, never in a tight loop.
        let retry_ok = self.st.token_retry.is_none_or(|(at, _)| now >= at);
        let token_due = retry_ok && token_at.is_some_and(|t| wall >= t);
        if periodic_due || token_due {
            match Box::pin(self.refresh_volumes()).await {
                Ok(()) => self.st.token_retry = None,
                Err(e) => {
                    if token_at.is_some_and(|t| wall >= t) {
                        let d = next_token_retry(self.st.token_retry.map(|(_, d)| d));
                        self.st.token_retry = Some((now + d, d));
                    }
                    let msg = format!("MountVolume.SetUp failed: {}", e.detail());
                    self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                        .await;
                }
            }
            if periodic_due {
                self.st.volumes_refresh_at = Some(now + self.sh.config.volume_refresh_interval);
            }
        }
        if let Some(at) = self.st.volumes_refresh_at {
            self.set_wake(at.saturating_duration_since(now));
        }
        let wall = self.sh.deps.clock.now();
        if let Some(t) = self
            .st
            .sources
            .as_ref()
            .and_then(|s| s.next_token_refresh())
        {
            // `sources` only carries the *materialised* deadline: after a
            // failed refresh it is still the old (due) one, so the short
            // retry back-off wins — never the deadline of a token that was
            // fetched but not written. A deadline no longer due (wall clock
            // stepped back) disarms the retry instead of spinning on it.
            let retry_at = self.st.token_retry.map(|(at, _)| at);
            let (d, keep_retry) = token_wake(t, wall, retry_at, Instant::now());
            if !keep_retry {
                self.st.token_retry = None;
            }
            self.set_wake(d);
        } else {
            self.st.token_retry = None;
        }
    }

    /// Fetch → plan → materialise; the fetched sources (and any new token
    /// refresh deadline) are committed **only after** `vols.setup`
    /// succeeded, so a failed write keeps the old, due deadline and the
    /// refresh is retried with the short back-off.
    async fn refresh_volumes(&mut self) -> Result<()> {
        let pending = self.fetch_sources(true).await?;
        let plans = plan_volumes(&self.pod, &pending, &self.facts())?;
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        let v = tokio::task::spawn_blocking(move || vols.setup(&uid, &plans))
            .await
            .map_err(|e| err(ErrorKind::Volume, format!("volume refresh task: {e}")))??;
        self.st.volumes = Some(v);
        self.st.sources = Some(pending);
        self.st.sources_stale = false;
        Ok(())
    }

    fn retry_sandbox(&mut self) {
        let key = format!("sandbox/{}/pod", self.uid);
        let now = Instant::now();
        let d = self.sh.backoff.next(&key, now);
        self.st.sandbox_retry_at = Some(now + d);
        self.set_wake(d);
    }

    async fn setup_volumes(&mut self) -> Result<bool> {
        if self.st.volumes.is_some() {
            return Ok(true);
        }
        let pending = self.fetch_sources(true).await?;
        let planned = plan_volumes(&self.pod, &pending, &self.facts());
        let plans = match planned {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("MountVolume.SetUp failed: {}", e.detail());
                self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                    .await;
                self.retry_sandbox();
                return Ok(false);
            }
        };
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        let resolv_path = self.sh.config.resolv_conf_path.clone();
        let kubelet_cfg = self.sh.config.clone();
        let pod_snapshot = Arc::clone(&self.pod);
        let res = tokio::task::spawn_blocking(move || {
            let v = vols.setup(&uid, &plans)?;
            // `hostNetwork` pods share the host's loopback (a stub resolver
            // is reachable); everyone else gets the pod-reachable upstream.
            let host_resolv = if pod_snapshot.spec.host_network {
                read_host_resolv_conf_raw(&resolv_path)
            } else {
                read_host_resolv_conf(&resolv_path)
            };
            let rendered =
                render_pod_resolv_conf(&pod_snapshot, &kubelet_cfg, host_resolv.as_deref())
                    .map_err(|e| err(ErrorKind::Config, format!("pod DNS config: {e}")))?;
            let resolv_file = match rendered {
                Some(content) => {
                    vols.write_pod_file(&uid, "etc-resolv.conf", content.as_bytes())?
                }
                None => None,
            };
            Ok::<_, Error>((v, resolv_file))
        })
        .await
        .map_err(|e| err(ErrorKind::Volume, format!("volume setup task: {e}")))
        .and_then(|r| r);
        match res {
            Ok((v, resolv_file)) => {
                self.st.volumes = Some(v);
                self.st.resolv_conf = resolv_file;
                // Materialised: commit the sources (and token deadlines).
                self.st.sources = Some(pending);
                self.st.sources_stale = false;
                self.st.volumes_refresh_at =
                    Some(Instant::now() + self.sh.config.volume_refresh_interval);
                Ok(true)
            }
            Err(e) => {
                let msg = format!("MountVolume.SetUp failed: {}", e.detail());
                self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                    .await;
                self.retry_sandbox();
                Ok(false)
            }
        }
    }

    /// Volumes → sandbox → network. `Ok(false)` = not ready yet (retry later).
    ///
    /// An existing sandbox (kubelet restart) is only adopted when the
    /// runtime reports it `Ready`; a not-ready leftover is removed first. A
    /// freshly created sandbox always gets a fresh CNI attachment (any
    /// cached / journaled attachment of a previous sandbox is torn down).
    /// KEP-127 (`hostUsers: false`): the pod's own ID range, `Some(None)`
    /// for a host-users pod, or `None` when the pod must not be started —
    /// the runtime has no user namespaces, or no range could be allocated
    /// and checkpointed (an event says why, once).
    async fn sandbox_user_ns(
        &mut self,
        runtime_handler: &str,
    ) -> Option<Option<crate::runtime::UserNsMapping>> {
        if self.pod.spec.host_users != Some(false) {
            return Some(None);
        }
        let mapping = if let Err(e) = crate::userns::validate_pod_userns(&self.pod) {
            Err(e)
        } else if self
            .sh
            .deps
            .runtime
            .supports_user_namespaces_for_handler(runtime_handler)
        {
            self.sh.userns.get_or_create(&self.uid)
        } else {
            Err(err(
                ErrorKind::Runtime,
                format!(
                    "user namespaces are not supported by runtime handler {runtime_handler:?} \
                     (pod has hostUsers: false)"
                ),
            ))
        };
        match mapping {
            Ok(m) => Some(Some(m)),
            Err(e) => {
                if !self.st.userns_warned {
                    self.st.userns_warned = true;
                    let msg = format!("Failed to create pod sandbox: {e}");
                    self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                        .await;
                }
                None
            }
        }
    }

    /// Creates the pod sandbox from `pod`'s spec and verifies the runtime
    /// reports it ready with exactly the requested user namespace and
    /// runtime handler. Marks the sandbox as attempted before creating it.
    async fn create_verified_sandbox(
        &mut self,
        pod: &PodObj,
        rt: &Arc<E::Runtime>,
        user_ns: Option<crate::runtime::UserNsMapping>,
        runtime_handler: &str,
    ) -> Result<()> {
        let cfg = SandboxConfig {
            pod_uid: self.uid.clone(),
            name: pod.metadata.name.clone(),
            namespace: pod.metadata.namespace.clone(),
            hostname: if pod.spec.hostname.is_empty() {
                pod.metadata.name.clone()
            } else {
                pod.spec.hostname.clone()
            },
            host_network: pod.spec.host_network,
            share_pid: pod.spec.share_process_namespace.unwrap_or(false),
            user_ns,
            runtime_handler: runtime_handler.to_owned(),
        };
        self.st.sandbox_attempted = true;
        match rt.create_sandbox(&cfg).await {
            Ok(()) => match self.observe_sandbox().await {
                Ok(Some(s))
                    if s.ready
                        && s.user_ns == cfg.user_ns
                        && s.runtime_handler == cfg.runtime_handler =>
                {
                    Ok(())
                }
                Ok(Some(s)) if s.ready => Err(err(
                    ErrorKind::Runtime,
                    "sandbox runtime handler or user namespace does not match requested isolation",
                )),
                Ok(_) => Err(err(
                    ErrorKind::Runtime,
                    "sandbox is not ready after creation",
                )),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        }
    }

    /// Observes the pod's current sandbox and resolves its `RuntimeClass`
    /// handler, tearing down any sandbox that cannot satisfy the requested
    /// isolation (wrong/unsupported handler or user namespace). Runs BEFORE
    /// volume setup so a pod whose required volume is missing (FailedMount)
    /// never keeps a previous kubelet's sandbox running under the wrong
    /// handler across every volume retry. `Ok(None)` ⇒ back off and retry;
    /// otherwise the (still valid) observed sandbox and resolved handler.
    async fn isolate_observed_sandbox(&mut self) -> Result<Option<(Option<SandboxInfo>, String)>> {
        let mut observed = self.observe_sandbox().await?;
        let runtime_handler = match self.resolve_runtime_handler().await {
            Ok(h) => h,
            Err(e) if e.kind() == ErrorKind::Api && observed.is_some() => return Err(e),
            Err(e) => {
                // Definitive RuntimeClass failure (not found, empty or
                // unsupported handler): a sandbox left by a previous kubelet
                // (e.g. a running default-handler sandbox) cannot satisfy the
                // pod's requested isolation, so tear it down exactly like
                // steady-state `reconcile_sandbox` would instead of leaving
                // the old workload running on the wrong handler on every retry.
                if observed.is_some() {
                    self.record(
                        "",
                        EventType::Normal,
                        reason::SANDBOX_CHANGED,
                        "Pod sandbox changed, it will be killed and re-created.",
                    )
                    .await;
                    Box::pin(self.invalidate_sandbox()).await;
                }
                let msg = format!("Failed to create pod sandbox: {e}");
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                self.retry_sandbox();
                return Ok(None);
            }
        };
        if observed
            .as_ref()
            .is_some_and(|s| !self.sandbox_user_ns_matches(s, &runtime_handler))
        {
            self.record(
                "",
                EventType::Normal,
                reason::SANDBOX_CHANGED,
                "Pod sandbox changed, it will be killed and re-created.",
            )
            .await;
            if !Box::pin(self.invalidate_sandbox()).await {
                return Ok(None);
            }
            observed = None;
        }
        Ok(Some((observed, runtime_handler)))
    }

    async fn ensure_sandbox(&mut self) -> Result<bool> {
        if let Some(at) = self.st.sandbox_retry_at {
            let now = Instant::now();
            if now < at {
                self.set_wake(at - now);
                return Ok(false);
            }
        }
        let pod = Arc::clone(&self.pod);
        let rt = Arc::clone(&self.sh.deps.runtime);
        let net = Arc::clone(&self.sh.deps.network);
        let Some((observed, runtime_handler)) = Box::pin(self.isolate_observed_sandbox()).await?
        else {
            return Ok(false);
        };
        if !self.setup_volumes().await? {
            return Ok(false);
        }
        let sandbox_ok = observed
            .as_ref()
            .is_some_and(|s| self.sandbox_user_ns_matches(s, &runtime_handler));
        let adopted: Option<Vec<String>> = match &observed {
            Some(s) if s.ready && sandbox_ok && pod.spec.host_network => Some(Vec::new()),
            Some(s) if s.ready && sandbox_ok => match net.status(&self.uid).await {
                Ok(Some(ips)) if !ips.ips.is_empty() => Some(ips.ips),
                Ok(_) => None,
                Err(e) => {
                    return Err(err(
                        e.kind(),
                        format!(
                            "pod network status is inconclusive (sandbox kept, retrying): {}",
                            e.detail()
                        ),
                    ));
                }
            },
            _ => None,
        };
        if adopted.is_none() {
            let stale_net = !pod.spec.host_network && self.network_attached().await;
            if (observed.is_some() || stale_net) && !Box::pin(self.release_stale_sandbox()).await {
                self.retry_sandbox();
                return Ok(false);
            }
            let Some(user_ns) = self.sandbox_user_ns(&runtime_handler).await else {
                self.retry_sandbox();
                return Ok(false);
            };
            // A replacement (or post-reboot) sandbox gets a fresh pod parent
            // cgroup with kernel-default (unlimited) limits: forget the old
            // pod-level actuation checkpoint BEFORE creating it so the next
            // resize sync re-applies pod-level limits and gates container
            // startup on that update, even when the desired allocation equals
            // the previously actuated one.
            if let Err(e) = self.sh.alloc.reset_pod_level_actuation(&self.uid) {
                let msg = format!(
                    "Failed to create pod sandbox: reset pod-level cgroup checkpoint: {}",
                    e.detail()
                );
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                self.retry_sandbox();
                return Ok(false);
            }
            let created = self
                .create_verified_sandbox(&pod, &rt, user_ns, &runtime_handler)
                .await;
            if let Err(e) = created {
                let msg = format!("Failed to create pod sandbox: {e}");
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                let _cleanup = rt.remove_sandbox(&self.uid).await.is_err();
                self.retry_sandbox();
                return Ok(false);
            }
        }
        self.st.sandbox_attempted = true;
        if pod.spec.host_network {
            self.st.pod_ips.clone_from(&self.sh.config.internal_ips);
        } else if !Box::pin(self.ensure_network(adopted)).await {
            return Ok(false);
        }
        self.st.sandbox_ready = true;
        self.st.sandbox_retry_at = None;
        self.sh.backoff.reset(&format!("sandbox/{}/pod", self.uid));
        Ok(true)
    }

    /// CNI `ADD` (or, for an adopted sandbox, reuse of its observed IPs);
    /// cleans up on failure.
    async fn ensure_network(&mut self, adopted: Option<Vec<String>>) -> bool {
        let net = Arc::clone(&self.sh.deps.network);
        if let Some(ips) = adopted.filter(|ips| !ips.is_empty()) {
            self.st.pod_ips = ips;
            return true;
        }
        let att = self.attachment();
        match net.setup(&att).await {
            Ok(ips) if !ips.ips.is_empty() => {
                self.st.pod_ips = ips.ips;
                true
            }
            res => {
                let detail = match res {
                    Err(e) => e.to_string(),
                    Ok(_) => "network plugin returned no IP".to_owned(),
                };
                let msg = format!(
                    "Failed to create pod sandbox: failed to setup network for sandbox {:?}: {detail}",
                    self.uid
                );
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                // Roll back the partial ADD. The sandbox (and its pinned
                // netns) is only removed once that `DEL` succeeded: a failed
                // rollback keeps it so the next attempt retries the teardown
                // (with back-off) against the same netns before any new ADD.
                match net.teardown(&att).await {
                    Ok(()) => {
                        let rt = Arc::clone(&self.sh.deps.runtime);
                        let _stop = rt.stop_sandbox(&self.uid, Duration::ZERO).await.is_err();
                        let _rm = rt.remove_sandbox(&self.uid).await.is_err();
                    }
                    Err(e) => {
                        let msg = format!(
                            "failed to roll back pod network after a failed ADD: {}",
                            e.detail()
                        );
                        self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                            .await;
                    }
                }
                self.retry_sandbox();
                false
            }
        }
    }

    async fn containers(&self) -> Result<HashMap<String, Incarnations>> {
        let rt = &self.sh.deps.runtime;
        let list = rt.list_containers(Some(&self.uid)).await?;
        let (groups, garbage) = group_containers(list);
        for id in garbage {
            let _gc = rt.remove_container(&id).await.is_err();
        }
        Ok(groups)
    }

    /// First sync (also after a kubelet restart): running containers are
    /// adopted as-is — postStart is not re-run and probes resume seeded from
    /// the last reported status, so nothing restarts.
    ///
    /// The image every current incarnation — running **or exited**, app or
    /// init — was created from is reconstructed from the last reported
    /// status (which reports that image, not the spec's). An exited app
    /// container whose exit was never reported as final (last reported
    /// `running`, or `waiting` on a replacement that failed to pull / start)
    /// and whose image no longer matches the spec was stopped for (or
    /// during) a spec change before its replacement started: the restart is
    /// still owed, whatever `restartPolicy` says. Regular init containers are
    /// re-run on an image mismatch by [`Self::sync_init`].
    fn adopt(&mut self, groups: &HashMap<String, Incarnations>) {
        self.st.adopted = true;
        let pod = Arc::clone(&self.pod);
        let reported: BTreeMap<&str, &v1::ContainerStatus> = pod
            .status
            .init_container_statuses
            .iter()
            .chain(&pod.status.container_statuses)
            .map(|s| (s.container_id.as_str(), s))
            .collect();
        if app_containers(&pod)
            .iter()
            .any(|c| groups.contains_key(&c.name))
        {
            self.st.initialized = true;
            self.st.init_progress = pod.spec.init_containers.len();
        } else {
            self.st.init_progress = self
                .st
                .init_progress
                .max(observed_init_progress(&pod, groups));
        }
        let now_ns = system_time_ns(self.sh.deps.clock.now());
        for inc in groups.values() {
            let Some(cur) = inc.current.as_ref() else {
                continue;
            };
            if cur.is_running() && ephemeral_field_path(&pod, &cur.name).is_some() {
                self.st.post_started.insert(cur.id.clone());
                continue;
            }
            let Some((spec, init)) = find_spec(&pod, &cur.name) else {
                continue;
            };
            // Unknown actuation (missing checkpoint or invalidated after a
            // partial write) is NEVER seeded from the desired spec: it stays
            // `None` until `sync_resize` reconciles it against the runtime.
            //
            // Persisted `RestartContainer` resize obligation: written against
            // the old container ID BEFORE the stop signal was sent and cleared
            // only AFTER the replacement starts. If `cur.id` is still that old
            // incarnation (e.g. an `OnFailure` container exited 0 on resize
            // stop before a kubelet restart), restore the restart obligation.
            if let Some(old_id) = self.sh.alloc.resize_restart_id(&self.uid, &cur.name) {
                if old_id == cur.id {
                    self.st.spec_changed.insert(cur.id.clone());
                } else if cur.started_ns > 0 {
                    self.sh
                        .alloc
                        .clear_resize_restart(&self.uid, &cur.name)
                        .ok();
                }
            }
            let full_id = format!("{}{}", crate::status::CONTAINER_ID_PREFIX, cur.id);
            let prev = reported.get(full_id.as_str());
            if let Some(s) = prev.filter(|s| !s.image.is_empty()) {
                // The image the container was created from (detects a spec
                // change made while the kubelet was down, or one whose
                // replacement had not started yet).
                self.st
                    .started_image
                    .insert(cur.id.clone(), s.image.clone());
                // Exited, but never reported as a final `terminated` exit
                // (still `running`, or `waiting` on its replacement: a
                // pull / start failure or back-off) and created from an
                // image the spec no longer has: a spec-change restart is owed.
                if cur.state == ContainerRunState::Exited
                    && !init
                    && s.state.terminated.is_none()
                    && s.image != spec.image
                {
                    self.st.spec_changed.insert(cur.id.clone());
                }
            }
            if !cur.is_running() {
                continue;
            }
            self.st.post_started.insert(cur.id.clone());
            if let Some(s) = prev.filter(|s| !s.image_id.is_empty()) {
                self.st
                    .image_ids
                    .insert(cur.name.clone(), s.image_id.clone());
            }
            if self.sh.probes.is_probing(&cur.id) {
                continue;
            }
            self.sh.probes.start(
                &self.sh.deps.runtime,
                ProbeTarget {
                    pod_uid: self.uid.clone(),
                    container_id: cur.id.clone(),
                    container: spec.clone(),
                    host: self.probe_host(),
                    running_for: Duration::from_nanos(now_ns.saturating_sub(cur.started_ns)),
                    seed_started: prev.is_some_and(|s| s.started == Some(true)),
                    seed_ready: prev.is_some_and(|s| s.ready),
                },
            );
        }
    }

    /// Kills running containers that must be recreated: a failed liveness /
    /// startup probe, or a spec (image) change. `true` if any was killed.
    async fn kill_for_restart(&mut self, groups: &HashMap<String, Incarnations>) -> bool {
        let pod = Arc::clone(&self.pod);
        let mut killed = false;
        for inc in groups.values() {
            let Some(cur) = inc.current.as_ref().filter(|c| c.is_running()) else {
                continue;
            };
            let Some((spec, _)) = find_spec(&pod, &cur.name) else {
                continue;
            };
            let changed = self
                .st
                .started_image
                .get(&cur.id)
                .is_some_and(|img| *img != spec.image);
            let (grace, msg) = if changed {
                self.st.spec_changed.insert(cur.id.clone());
                (
                    pod_grace(&pod),
                    format!(
                        "Container {} definition changed, will be restarted",
                        cur.name
                    ),
                )
            } else if let Some(kind) = self.sh.probes.unhealthy(&cur.id) {
                let probe = match kind {
                    ProbeKind::Startup => spec.startup_probe.as_deref(),
                    _ => spec.liveness_probe.as_deref(),
                };
                self.st.probe_killed.insert(cur.id.clone());
                (
                    probe_kill_grace(&pod, probe),
                    format!(
                        "Container {} failed {} probe, will be restarted",
                        cur.name,
                        kind.label().to_ascii_lowercase()
                    ),
                )
            } else {
                continue;
            };
            self.sh.probes.stop(&cur.id);
            let host = self.probe_host();
            let _stopped = kill_container(
                &self.sh,
                &pod,
                cur,
                &msg,
                &host,
                Kill {
                    deadline: Instant::now() + grace,
                    hooks: true,
                    ordering: None,
                },
            )
            .await;
            killed = true;
        }
        killed
    }

    fn resize_condition(
        &self,
        ty: &str,
        prev: Option<&v1::PodCondition>,
        why: &str,
        msg: &str,
    ) -> v1::PodCondition {
        // Upstream `updatedPodResizeCondition`: the transition time only
        // moves when the reason changes.
        let prev = prev.or_else(|| {
            self.api_pod
                .status
                .conditions
                .iter()
                .find(|c| c.type_ == ty)
        });
        let now = to_time(self.sh.deps.clock.now());
        let (probe, transition) = prev
            .filter(|p| p.reason == why)
            .map_or((now, now), |p| (p.last_probe_time, p.last_transition_time));
        v1::PodCondition {
            type_: ty.to_owned(),
            status: "True".to_owned(),
            observed_generation: self.api_pod.metadata.generation,
            last_probe_time: probe,
            last_transition_time: transition,
            reason: why.to_owned(),
            message: msg.to_owned(),
        }
    }

    /// Step 1 of [`Self::sync_resize`]: asks the allocation manager whether
    /// the desired (API) resources may replace the allocation and records
    /// the outcome (`PodResizePending` / `PodResizeInProgress`, events).
    /// Returns `true` when a resize was newly accepted (so the caller
    /// publishes `PodResizeInProgress` and `allocatedResources` before any
    /// runtime RPC).
    async fn allocate_resize(&mut self, supported: bool) -> bool {
        match self.sh.alloc.resize(&self.api_pod, supported) {
            ResizeDecision::Unchanged => {
                self.st.resize_pending = None;
                false
            }
            ResizeDecision::Accepted => {
                self.st.resize_pending = None;
                self.st.alloc = self.sh.alloc.allocated(&self.uid);
                self.st.pod_alloc = self.sh.alloc.pod_level_alloc(&self.uid);
                self.reproject();
                self.st.resize_in_progress =
                    Some(self.resize_condition("PodResizeInProgress", None, "", ""));
                let msg = resize_message("Pod resize started", &self.pod, "");
                self.record("", EventType::Normal, "ResizeStarted", &msg)
                    .await;
                true
            }
            ResizeDecision::Pending { reason, message } => {
                let prev = self.st.resize_pending.take();
                let cond =
                    self.resize_condition("PodResizePending", prev.as_ref(), reason, &message);
                let changed = prev.as_ref().is_none_or(|p| {
                    p.reason != cond.reason || p.observed_generation != cond.observed_generation
                });
                self.st.resize_pending = Some(cond);
                if changed {
                    let ev = if reason == REASON_INFEASIBLE {
                        "ResizeInfeasible"
                    } else {
                        "ResizeDeferred"
                    };
                    let msg =
                        resize_message(&format!("Pod resize {reason}"), &self.api_pod, &message);
                    self.record("", EventType::Warning, ev, &msg).await;
                }
                false
            }
            ResizeDecision::Error(e) => {
                // Checkpoint write failed: allocation was rolled back and NOT
                // acknowledged; surface an error event and retry on next sync.
                let msg = resize_message("Pod resize checkpoint error", &self.api_pod, &e);
                self.record("", EventType::Warning, "ResizeError", &msg)
                    .await;
                false
            }
        }
    }

    /// In-place pod resize (KEP-1287), upstream `handlePodResourcesResize`
    /// + `computePodResizeAction` / `doPodResizeAction`:
    ///
    /// 1. **allocate** — if the desired (API) resources (container or
    ///    pod-level) differ from the allocation, ask the allocation manager;
    ///    a resize that does not fit is `PodResizePending` (`Deferred` /
    ///    `Infeasible`) and a checkpoint failure is never acknowledged;
    /// 2. **publish acceptance** — before any runtime RPC or container kill,
    ///    publish pod status so clients observe `PodResizeInProgress` and the
    ///    new `allocatedResources` during slow actuation;
    /// 3. **actuate** — grow the pod parent cgroup before children, update or
    ///    restart containers (persisting any `RestartContainer` obligation
    ///    against the old container ID BEFORE stopping it, and invalidating
    ///    actuation on runtime failure so reverts/restarts still reconcile),
    ///    then shrink/finalize the pod parent cgroup after children;
    /// 4. **complete** — derive completion from observed actuation on every
    ///    reconciliation (clearing `PodResizeInProgress` even after an earlier
    ///    `Error` once everything converged).
    ///
    /// `true` if a container was killed (the caller re-lists).
    async fn sync_resize(&mut self, groups: &HashMap<String, Incarnations>) -> ResizeSync {
        if self.st.alloc.is_none() {
            return ResizeSync::default();
        }
        let rt = Arc::clone(&self.sh.deps.runtime);
        let supported = rt.supports_resource_update();
        let accepted = self.allocate_resize(supported).await;

        let pod = Arc::clone(&self.pod);
        // Compute pod-level actuation target strictly from the accepted
        // allocation (including an explicitly absent `None` allocation), never
        // falling back to unaccepted/deferred API requests.
        let pod_desired = self.st.pod_alloc.clone();
        let pod_actuated = self.sh.alloc.pod_level_actuated(&self.uid);
        let pod_dirty = self.sh.alloc.is_pod_actuation_dirty(&self.uid);
        let pod_needs_actuation = supported
            && pod_desired
                .as_ref()
                .is_some_and(|d| pod_dirty || pod_actuated.as_ref().is_none_or(|a| !d.same(a)));

        let ctrs_to_actuate = self.collect_resize_containers(&pod, groups, supported);

        let is_initial_pod_cgroup = pod_needs_actuation
            && !accepted
            && pod_actuated.is_none()
            && !pod_dirty
            && ctrs_to_actuate.is_empty()
            && self.st.resize_in_progress.is_none();
        let work_pending =
            (pod_needs_actuation && !is_initial_pod_cgroup) || !ctrs_to_actuate.is_empty();
        if accepted || (work_pending && self.st.resize_in_progress.is_none()) {
            if self.st.resize_in_progress.is_none() {
                self.st.resize_in_progress =
                    Some(self.resize_condition("PodResizeInProgress", None, "", ""));
            }
            // Publish accepted allocation and `PodResizeInProgress` BEFORE any
            // runtime RPC or container kill so clients observe in-flight resizes.
            Box::pin(self.write_status(false)).await.ok();
            if self.removed {
                return ResizeSync::default();
            }
        }

        let (mut error, desired_pod_lim, applied_pod_lim) = if pod_needs_actuation {
            self.actuate_pod_grow(&rt, pod_desired.as_ref(), pod_actuated.as_ref())
                .await
        } else {
            (None, None, None)
        };

        let mut killed = false;
        if error.is_none() {
            let (k, e) = self
                .actuate_resize_containers(&rt, &pod, &ctrs_to_actuate)
                .await;
            killed = k;
            error = e;
        }

        if error.is_none() && !killed && pod_needs_actuation {
            error = self
                .actuate_pod_shrink(&rt, pod_desired.as_ref(), desired_pod_lim, applied_pod_lim)
                .await;
        }

        // Gate initial container startup if required pod-level parent cgroup
        // limits have never been successfully applied to the runtime.
        let initial_pod_cgroup_error = if supported
            && pod_desired.is_some()
            && self.sh.alloc.pod_level_actuated(&self.uid).is_none()
        {
            Some(
                error
                    .clone()
                    .unwrap_or_else(|| "pod-level cgroup limits not applied".to_owned()),
            )
        } else {
            None
        };

        self.finalize_resize_status(&pod, groups, killed, error)
            .await;
        ResizeSync {
            killed,
            initial_pod_cgroup_error,
        }
    }

    fn collect_resize_containers(
        &self,
        pod: &PodObj,
        groups: &HashMap<String, Incarnations>,
        supported: bool,
    ) -> Vec<(
        v1::Container,
        ContainerInfo,
        ContainerAlloc,
        Option<ContainerAlloc>,
    )> {
        let mut out = Vec::new();
        for c in pod.spec.init_containers.iter().chain(app_containers(pod)) {
            if let Some(old_id) = self.sh.alloc.resize_restart_id(&self.uid, &c.name) {
                if groups
                    .get(&c.name)
                    .and_then(|g| g.current.as_ref())
                    .is_some_and(|cur| cur.id != old_id)
                {
                    self.sh.alloc.clear_resize_restart(&self.uid, &c.name).ok();
                }
            }
            if !supported {
                continue;
            }
            let Some(cur) = groups
                .get(&c.name)
                .and_then(|g| g.current.as_ref())
                .filter(|x| x.is_running())
            else {
                continue;
            };
            let desired = ContainerAlloc::of(&c.resources);
            let actuated = self.sh.alloc.actuated(&self.uid, &c.name);
            let dirty = self.sh.alloc.is_actuation_dirty(&self.uid, &c.name);
            if !dirty && actuated.as_ref().is_some_and(|a| desired.same(a)) {
                continue;
            }
            out.push((c.clone(), cur.clone(), desired, actuated));
        }
        // Order decreases before increases so sibling containers / parent cgroup
        // never transiently exceed parent limits (upstream `markContainerForUpdate`).
        out.sort_by_key(|(_, _, desired, actuated)| {
            let Some(cur) = actuated.as_ref() else {
                return 1u8;
            };
            let dec = |d: Option<&rk_api_meta::Quantity>, c: Option<&rk_api_meta::Quantity>| match (
                d.and_then(rk_api_meta::Quantity::as_nanos_i128),
                c.and_then(rk_api_meta::Quantity::as_nanos_i128),
            ) {
                (Some(dv), Some(cv)) => dv < cv,
                _ => false,
            };
            u8::from(
                !(dec(desired.memory_limit.as_ref(), cur.memory_limit.as_ref())
                    || dec(desired.cpu_limit.as_ref(), cur.cpu_limit.as_ref())
                    || dec(desired.cpu_request.as_ref(), cur.cpu_request.as_ref())),
            )
        });
        out
    }

    async fn actuate_pod_grow(
        &self,
        rt: &Arc<E::Runtime>,
        pod_desired: Option<&ContainerAlloc>,
        pod_actuated: Option<&ContainerAlloc>,
    ) -> (
        Option<String>,
        Option<crate::runtime::ResourceLimits>,
        Option<crate::runtime::ResourceLimits>,
    ) {
        let Some(pd) = pod_desired else {
            return (None, None, None);
        };
        let target = match pod_resource_limits(&pd.requirements()) {
            Ok(t) => t,
            Err(e) => return (Some(e.detail().to_owned()), None, None),
        };
        let Some(pre) = pod_grow_target(pod_actuated, target) else {
            return (None, Some(target), None);
        };
        match rt.update_pod_resources(&self.uid, &pre).await {
            Ok(()) => {
                if pre == target {
                    if let Err(e) = self.sh.alloc.set_pod_level_actuated(&self.uid, pd.clone()) {
                        return (Some(e.detail().to_owned()), Some(target), Some(pre));
                    }
                }
                (None, Some(target), Some(pre))
            }
            Err(e) => {
                let clear = e.kind() != ErrorKind::Invalid;
                self.sh.alloc.invalidate_pod_actuated(&self.uid, clear).ok();
                (Some(e.detail().to_owned()), Some(target), None)
            }
        }
    }

    async fn actuate_resize_containers(
        &mut self,
        rt: &Arc<E::Runtime>,
        pod: &PodObj,
        ctrs: &[(
            v1::Container,
            ContainerInfo,
            ContainerAlloc,
            Option<ContainerAlloc>,
        )],
    ) -> (bool, Option<String>) {
        let host = self.probe_host();
        let (mut killed, mut error): (bool, Option<String>) = (false, None);
        for (c, cur, desired, actuated) in ctrs {
            let restart = |res: &str| {
                c.resize_policy
                    .iter()
                    .any(|p| p.resource_name == res && p.restart_policy == "RestartContainer")
            };
            let needs_restart = actuated.as_ref().is_some_and(|act| {
                (!desired.same_cpu(act) && restart("cpu"))
                    || (!desired.same_memory(act) && restart("memory"))
            });
            if needs_restart {
                if let Err(e) = self
                    .sh
                    .alloc
                    .record_resize_restart(&self.uid, &c.name, &cur.id)
                {
                    error = Some(e.detail().to_owned());
                    continue;
                }
                self.st.spec_changed.insert(cur.id.clone());
                self.sh.probes.stop(&cur.id);
                let msg = format!("Container {} resize requires restart", c.name);
                let how = Kill {
                    deadline: Instant::now() + pod_grace(pod),
                    hooks: true,
                    ordering: None,
                };
                let _stopped = kill_container(&self.sh, pod, cur, &msg, &host, how).await;
                killed = true;
                continue;
            }
            let limits = match resource_limits(c) {
                Ok(l) => l,
                Err(e) => {
                    error = Some(e.detail().to_owned());
                    continue;
                }
            };
            match rt.update_container_resources(&cur.id, &limits).await {
                Ok(()) => {
                    if let Err(e) = self
                        .sh
                        .alloc
                        .set_actuated(&self.uid, &c.name, desired.clone())
                    {
                        error = Some(e.detail().to_owned());
                    }
                }
                Err(e) => {
                    let clear = e.kind() != ErrorKind::Invalid;
                    self.sh
                        .alloc
                        .invalidate_actuated(&self.uid, &c.name, clear)
                        .ok();
                    error = Some(e.detail().to_owned());
                }
            }
        }
        (killed, error)
    }

    async fn actuate_pod_shrink(
        &self,
        rt: &Arc<E::Runtime>,
        pod_desired: Option<&ContainerAlloc>,
        desired_pod_lim: Option<crate::runtime::ResourceLimits>,
        applied_pod_lim: Option<crate::runtime::ResourceLimits>,
    ) -> Option<String> {
        let (Some(pd), Some(target)) = (pod_desired, desired_pod_lim) else {
            return None;
        };
        if applied_pod_lim == Some(target) {
            return None;
        }
        match rt.update_pod_resources(&self.uid, &target).await {
            Ok(()) => self
                .sh
                .alloc
                .set_pod_level_actuated(&self.uid, pd.clone())
                .err()
                .map(|e| e.detail().to_owned()),
            Err(e) => {
                let clear = e.kind() != ErrorKind::Invalid;
                self.sh.alloc.invalidate_pod_actuated(&self.uid, clear).ok();
                Some(e.detail().to_owned())
            }
        }
    }

    async fn finalize_resize_status(
        &mut self,
        pod: &PodObj,
        groups: &HashMap<String, Incarnations>,
        killed: bool,
        error: Option<String>,
    ) {
        if let Some(e) = error {
            let prev = self.st.resize_in_progress.take();
            let cond = self.resize_condition("PodResizeInProgress", prev.as_ref(), "Error", &e);
            if prev.as_ref().is_none_or(|p| p.message != e) {
                let msg = resize_message("Pod resize error", pod, &e);
                self.record("", EventType::Warning, "ResizeError", &msg)
                    .await;
            }
            self.st.resize_in_progress = Some(cond);
        } else if !killed
            && self.all_actuated(groups)
            && self.st.resize_in_progress.take().is_some()
        {
            let msg = resize_message("Pod resize completed", pod, "");
            self.record("", EventType::Normal, "ResizeCompleted", &msg)
                .await;
        }
    }

    /// Upstream `IsPodResizeInProgress` (negated): no resize restart is owed,
    /// pod-level resources (if any) are cleanly actuated, and every running
    /// container cleanly matches its allocated resources.
    fn all_actuated(&self, groups: &HashMap<String, Incarnations>) -> bool {
        if self.sh.alloc.has_resize_restart(&self.uid) {
            return false;
        }
        let pod = &self.pod;
        if let Some(pd) = self.st.pod_alloc.as_ref() {
            if self.sh.alloc.is_pod_actuation_dirty(&self.uid)
                || self
                    .sh
                    .alloc
                    .pod_level_actuated(&self.uid)
                    .is_none_or(|a| !a.same(pd))
            {
                return false;
            }
        }
        let containers = pod.spec.init_containers.iter().chain(app_containers(pod));
        containers
            .filter(|c| {
                groups
                    .get(&c.name)
                    .and_then(|g| g.current.as_ref())
                    .is_some_and(ContainerInfo::is_running)
            })
            .all(|c| {
                !self.sh.alloc.is_actuation_dirty(&self.uid, &c.name)
                    && self
                        .sh
                        .alloc
                        .actuated(&self.uid, &c.name)
                        .is_some_and(|a| a.same(&ContainerAlloc::of(&c.resources)))
            })
    }

    /// Ephemeral containers (`kubectl debug`): each one is started **once**
    /// in the pod's sandbox (network / IPC / UTS namespaces, the pod's
    /// cgroup and volumes) and is never restarted, whatever it exits with.
    /// With `targetContainerName` it joins the process namespace of the
    /// target's running incarnation when the runtime supports that.
    async fn sync_ephemeral(&mut self, groups: &HashMap<String, Incarnations>) -> Result<()> {
        let pod = Arc::clone(&self.pod);
        for ec in &pod.spec.ephemeral_containers {
            let common = &ec.ephemeral_container_common;
            let mut attempt = 0;
            if let Some(inc) = groups.get(&common.name) {
                match inc.current.as_ref() {
                    // Never-started incarnation left by a kubelet crash between
                    // `create_container` and `start_container` (or a failed
                    // cleanup after a failed start): remove the orphan record
                    // and recreate it. Running or exited incarnations are never
                    // restarted (one-shot).
                    Some(x)
                        if x.state == ContainerRunState::Created
                            && x.attempt == 0
                            && inc.previous.is_none() =>
                    {
                        self.sh.deps.runtime.remove_container(&x.id).await?;
                        attempt = x.attempt;
                    }
                    _ => continue,
                }
            }
            let c = rk_api_core::validation::ephemeral_as_container(common);
            if !ec.target_container_name.is_empty() {
                let target = groups
                    .get(&ec.target_container_name)
                    .and_then(|g| g.current.as_ref())
                    .filter(|x| x.is_running());
                if !self.sh.deps.runtime.supports_pid_target() {
                    if self.st.target_warned.insert(common.name.clone()) {
                        let msg = format!(
                            "container runtime cannot join the process namespace of container                              {}: ephemeral container {} runs in its own process namespace",
                            ec.target_container_name, common.name
                        );
                        let fp = format!("spec.ephemeralContainers{{{}}}", common.name);
                        self.record(&fp, EventType::Warning, "TargetContainerUnsupported", &msg)
                            .await;
                    }
                } else if let Some(t) = target {
                    self.st
                        .pid_targets
                        .insert(common.name.clone(), t.id.clone());
                } else {
                    // Upstream: the target must be running to be joined.
                    self.st.pid_targets.remove(&common.name);
                    let msg = format!(
                        "target container {} is not running",
                        ec.target_container_name
                    );
                    self.set_waiting(&c, "CreateContainerConfigError", msg);
                    continue;
                }
            } else {
                self.st.pid_targets.remove(&common.name);
            }
            Box::pin(self.start(&c, attempt, false)).await?;
        }
        Ok(())
    }

    /// `true` if an exited container must be restarted: `restartPolicy`, or
    /// a kubelet-initiated kill (probe failure unless `Never`; spec change always).
    fn wants_restart(&self, policy: &str, x: &ContainerInfo) -> bool {
        let code = x.exit.as_ref().map_or(0, |e| e.code);
        should_restart(policy, code)
            || self.st.spec_changed.contains(&x.id)
            || (policy != "Never" && self.st.probe_killed.contains(&x.id))
    }

    fn started(&self, cur: &ContainerInfo, c: &v1::Container) -> bool {
        cur.is_running()
            && self.st.post_started.contains(&cur.id)
            && self.sh.probes.started(&cur.id, c)
    }

    /// `true` when no application or init work remains on this pod (every app
    /// container has exited and none wants a restart, or a regular init
    /// container failed under `restartPolicy: Never`), so sidecars must NOT be
    /// restarted (upstream `kuberuntime_manager.go` `keepCount == 0 &&
    /// len(ContainersToStart) == 0` and `kuberuntime_container.go` init failure).
    fn pod_work_done(&self, groups: &HashMap<String, Incarnations>) -> bool {
        self.app_work_done(groups) || self.init_failed_terminal(groups)
    }

    fn app_work_done(&self, groups: &HashMap<String, Incarnations>) -> bool {
        let apps = app_containers(&self.pod);
        if apps.is_empty() {
            return false;
        }
        let policy = restart_policy(&self.pod);
        if policy == "Always" {
            return false;
        }
        apps.iter().all(|c| {
            groups
                .get(&c.name)
                .and_then(|g| g.current.as_ref())
                .is_some_and(|x| {
                    x.state == ContainerRunState::Exited && !self.wants_restart(policy, x)
                })
        })
    }

    fn init_failed_terminal(&self, groups: &HashMap<String, Incarnations>) -> bool {
        if self.st.initialized || restart_policy(&self.pod) != "Never" {
            return false;
        }
        let progress = self
            .st
            .init_progress
            .max(observed_init_progress(&self.pod, groups));
        for (i, c) in self.pod.spec.init_containers.iter().enumerate() {
            if is_sidecar(c) || i < progress {
                continue;
            }
            if let Some(x) = groups.get(&c.name).and_then(|g| g.current.as_ref()) {
                if x.state == ContainerRunState::Exited
                    && !x.succeeded()
                    && !self.st.spec_changed.contains(&x.id)
                    && self
                        .st
                        .started_image
                        .get(&x.id)
                        .is_none_or(|img| *img == c.image)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Init containers in order. `Ok(true)` once every regular init
    /// container succeeded and every sidecar passed its initial startup gate.
    ///
    /// Initialization progress is tracked per-index (`init_progress`) and
    /// recovered from any later runtime container (`observed_init_progress`,
    /// upstream `computeInitContainerActions`), so a sidecar restarting after
    /// initialization moved past it never blocks remaining init or app
    /// containers — even across a kubelet restart.
    async fn sync_init(&mut self, groups: &HashMap<String, Incarnations>) -> Result<bool> {
        let pod = Arc::clone(&self.pod);
        let never = restart_policy(&pod) == "Never";
        let init_len = pod.spec.init_containers.len();
        if self.st.initialized {
            self.st.init_progress = init_len;
        } else {
            self.st.init_progress = self
                .st
                .init_progress
                .max(observed_init_progress(&pod, groups));
        }
        for (i, c) in pod.spec.init_containers.iter().enumerate() {
            let cur = groups.get(&c.name).and_then(|g| g.current.as_ref());
            let previously_initialized = self.st.initialized || i < self.st.init_progress;
            if is_sidecar(c) {
                let up = match cur {
                    Some(x) if x.is_running() => self.started(x, c),
                    Some(x) if x.state == ContainerRunState::Created => {
                        let _rm = self.sh.deps.runtime.remove_container(&x.id).await.is_err();
                        Box::pin(self.start(c, x.attempt, true)).await? && c.startup_probe.is_none()
                    }
                    Some(x) => {
                        Box::pin(self.restart(c, x, true)).await? && c.startup_probe.is_none()
                    }
                    None => Box::pin(self.start(c, 0, true)).await? && c.startup_probe.is_none(),
                };
                if up {
                    self.st.init_progress = self.st.init_progress.max(i + 1);
                }
                // Once initialization moved past this sidecar (or the pod
                // initialized), a restarting / backing-off sidecar never blocks
                // later init containers or app containers again.
                if !up && !previously_initialized {
                    return Ok(false);
                }
                continue;
            }
            if self.st.initialized || (previously_initialized && cur.is_none()) {
                continue;
            }
            match cur {
                // A regular init container killed for a spec change (or one
                // whose image no longer matches the spec) must run again
                // before any app container — even if it exited 0 on SIGTERM.
                Some(x)
                    if x.state == ContainerRunState::Exited
                        && (self.st.spec_changed.contains(&x.id)
                            || self
                                .st
                                .started_image
                                .get(&x.id)
                                .is_some_and(|img| *img != c.image)) =>
                {
                    if !self.st.spec_changed.contains(&x.id) {
                        self.st.spec_changed.insert(x.id.clone());
                    }
                    Box::pin(self.restart(c, x, true)).await?;
                    return Ok(false);
                }
                Some(x) if x.succeeded() => {
                    self.st.init_progress = self.st.init_progress.max(i + 1);
                }
                Some(x) if x.state == ContainerRunState::Exited => {
                    if !never || self.st.spec_changed.contains(&x.id) {
                        Box::pin(self.restart(c, x, true)).await?;
                    }
                    return Ok(false);
                }
                Some(x) if x.state == ContainerRunState::Created => {
                    let _rm = self.sh.deps.runtime.remove_container(&x.id).await.is_err();
                    Box::pin(self.start(c, x.attempt, true)).await?;
                    return Ok(false);
                }
                Some(_) => return Ok(false),
                None => {
                    Box::pin(self.start(c, 0, true)).await?;
                    return Ok(false);
                }
            }
        }
        self.st.init_progress = init_len;
        self.st.initialized = true;
        Ok(true)
    }

    /// App containers (`restartPolicy`, CrashLoopBackOff).
    async fn sync_app(&mut self, groups: &HashMap<String, Incarnations>) -> Result<()> {
        let pod = Arc::clone(&self.pod);
        let policy = restart_policy(&pod).to_owned();
        for c in app_containers(&pod) {
            match groups.get(&c.name).and_then(|g| g.current.as_ref()) {
                Some(x) if x.is_running() => {}
                Some(x) if x.state == ContainerRunState::Exited => {
                    if self.wants_restart(&policy, x) {
                        Box::pin(self.restart(c, x, false)).await?;
                    }
                }
                Some(x) => {
                    let _rm = self.sh.deps.runtime.remove_container(&x.id).await.is_err();
                    Box::pin(self.start(c, x.attempt, false)).await?;
                }
                None => {
                    Box::pin(self.start(c, 0, false)).await?;
                }
            }
        }
        Ok(())
    }

    /// Restarts an exited container subject to CrashLoopBackOff. `Ok(true)` if started.
    async fn restart(
        &mut self,
        c: &v1::Container,
        exited: &ContainerInfo,
        init: bool,
    ) -> Result<bool> {
        let key = backoff_key(&self.uid, &c.name);
        let since = self.instant_of(exited.exit.as_ref().map_or(0, |e| e.finished_ns));
        let now = Instant::now();
        if let Some(rem) = self.sh.backoff.remaining(&key, since, now) {
            let delay = self.sh.backoff.delay(&key).unwrap_or(rem);
            let m = &self.pod.metadata;
            let msg = format!(
                "back-off {} restarting failed container={} pod={}_{}({})",
                go_duration(delay),
                c.name,
                m.name,
                m.namespace,
                self.uid
            );
            self.st
                .waiting
                .insert(c.name.clone(), ("CrashLoopBackOff".to_owned(), msg));
            if self.st.reported_backoff.insert(exited.id.clone()) {
                let ev = format!(
                    "Back-off restarting failed container {} in pod {}_{}({})",
                    c.name, m.name, m.namespace, self.uid
                );
                self.record(
                    &field_path(c, init),
                    EventType::Warning,
                    reason::BACKOFF,
                    &ev,
                )
                .await;
            }
            self.set_wake(rem);
            return Ok(false);
        }
        self.sh.backoff.next(&key, now);
        self.sh.probes.stop(&exited.id);
        let next = exited.attempt.saturating_add(1);
        let started = Box::pin(self.start(c, next, init)).await?;
        // The kill markers (`spec_changed` / `probe_killed`) are only dropped
        // once the replacement container actually **started** (`start`
        // records `started_image` only after `start_container` succeeded):
        // a transient pull / create / start failure must retry the required
        // restart even under `OnFailure` / `Never` (a clean exit 0 alone
        // would not restart it).
        if self
            .st
            .started_image
            .contains_key(&container_id(&self.uid, &c.name, next))
        {
            self.st.probe_killed.remove(&exited.id);
            self.st.spec_changed.remove(&exited.id);
            self.st.started_image.remove(&exited.id);
        }
        Ok(started)
    }

    async fn pull_secrets(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for r in &self.pod.spec.image_pull_secrets {
            let got = self
                .sh
                .deps
                .client
                .get_typed::<SecretObj>(
                    &self.sh.ctx,
                    NamespaceScope::namespaced(self.pod.metadata.namespace.as_str()),
                    &r.name,
                    &GetOptions::default(),
                )
                .await;
            if let Ok(s) = got {
                if let Some(Some(b)) = s.0.data.as_ref().and_then(|d| d.get(".dockerconfigjson")) {
                    out.push(b.clone());
                }
            }
        }
        out
    }

    /// `imagePullPolicy` + ImagePullBackOff + credential provenance
    /// (upstream `EnsureImageExists`): a local image pulled with another
    /// pod's `imagePullSecrets` is only reused by pods presenting a matching
    /// registry credential; everyone else re-authenticates with the
    /// registry (`IfNotPresent`) or gets `ErrImageNeverPull` (`Never`).
    ///
    /// The desired state is re-read right before the registry pull (after
    /// the Secret lookup and the `Pulling` event): a pod deleted meanwhile
    /// never pulls ([`ImageOutcome::Aborted`]).
    async fn ensure_image(&mut self, c: &v1::Container, fp: &str) -> Result<ImageOutcome> {
        let image = c.image.as_str();
        let images = Arc::clone(&self.sh.deps.images);
        let present = images.image_status(image).await.ok().flatten();
        let policy = pull_policy(c);
        let secrets = if present.is_some() || policy != "Never" {
            self.pull_secrets().await
        } else {
            Vec::new()
        };
        let authorized = present
            .as_ref()
            .is_some_and(|img| img.access.allows(&images.credential_ids(image, &secrets)));
        match (policy, present.as_ref()) {
            ("Always", _) | (_, None) => {}
            (_, Some(img)) if authorized => {
                let msg = format!("Container image \"{image}\" already present on machine");
                self.record(fp, EventType::Normal, reason::PULLED, &msg)
                    .await;
                return Ok(ImageOutcome::Ready(img.clone()));
            }
            ("Never", Some(_)) => {
                let msg = format!(
                    "Container image \"{image}\" is present with pull policy of Never but does not have the proper auth to access the image"
                );
                self.record(fp, EventType::Warning, "ErrImageNeverPull", &msg)
                    .await;
                return Ok(ImageOutcome::Waiting("ErrImageNeverPull".to_owned(), msg));
            }
            // Present but pulled with credentials this pod does not hold:
            // re-authenticate with the registry before reuse.
            (_, Some(_)) => {}
        }
        if policy == "Never" {
            let msg =
                format!("Container image \"{image}\" is not present with pull policy of Never");
            self.record(fp, EventType::Warning, "ErrImageNeverPull", &msg)
                .await;
            return Ok(ImageOutcome::Waiting("ErrImageNeverPull".to_owned(), msg));
        }
        let key = pull_backoff_key(&self.uid, &c.name);
        if let Some(at) = self.st.pull_failed_at.get(&c.name).copied() {
            if let Some(rem) = self.sh.backoff.remaining(&key, at, Instant::now()) {
                let msg = format!("Back-off pulling image \"{image}\"");
                self.record(fp, EventType::Normal, reason::BACKOFF, &msg)
                    .await;
                self.set_wake(rem);
                return Ok(ImageOutcome::Waiting("ImagePullBackOff".to_owned(), msg));
            }
        }
        let msg = format!("Pulling image \"{image}\"");
        self.record(fp, EventType::Normal, reason::PULLING, &msg)
            .await;
        if self.aborted() {
            return Ok(ImageOutcome::Aborted);
        }
        let t0 = Instant::now();
        match images.pull_image(image, &secrets).await {
            Ok(img) => {
                self.sh.backoff.reset(&key);
                self.st.pull_failed_at.remove(&c.name);
                let msg = format!(
                    "Successfully pulled image \"{image}\" in {}ms",
                    t0.elapsed().as_millis()
                );
                self.record(fp, EventType::Normal, reason::PULLED, &msg)
                    .await;
                Ok(ImageOutcome::Ready(img))
            }
            Err(e) => {
                let now = Instant::now();
                self.sh.backoff.next(&key, now);
                self.st.pull_failed_at.insert(c.name.clone(), now);
                let msg = format!("Failed to pull image \"{image}\": {}", e.detail());
                self.record(fp, EventType::Warning, reason::FAILED, &msg)
                    .await;
                self.record(
                    fp,
                    EventType::Warning,
                    reason::FAILED,
                    "Error: ErrImagePull",
                )
                .await;
                self.set_wake(PULL_FAILURE_RESYNC);
                Ok(ImageOutcome::Waiting("ErrImagePull".to_owned(), msg))
            }
        }
    }

    fn build_config(
        &self,
        c: &v1::Container,
        attempt: u32,
        image: &ImageRef,
        sources: &VolumeSources,
    ) -> Result<ContainerConfig> {
        let pod = &self.pod;
        // Service env is resolved together with the container env so it is
        // visible to `$(VAR)` expansion while explicit user env wins.
        let service = match (
            self.sh.config.kubernetes_service_host.as_deref(),
            self.sh.config.kubernetes_service_port,
        ) {
            (Some(host), Some(port)) => kubernetes_service_env(host, port),
            _ => Vec::new(),
        };
        let env = resolve_env_with_service(pod, c, image, sources, &self.facts(), &service)?;
        let argv = container_argv(c, image, &env)?;
        let lookup = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let empty = PodVolumes::default();
        let vols = self.st.volumes.as_ref().unwrap_or(&empty);
        let mut mounts =
            container_mounts(c, vols, &forced_read_only(pod), &|s| expand(s, &lookup))?;
        if let Some((host_path, handle)) = &self.st.resolv_conf {
            if !mounts
                .iter()
                .any(|m| m.container_path == "/etc/resolv.conf")
            {
                mounts.push(Mount {
                    host_path: host_path.clone(),
                    root: Some(handle.clone()),
                    sub_path: String::new(),
                    container_path: "/etc/resolv.conf".to_owned(),
                    read_only: true,
                    atomic_writer: false,
                });
            }
        }
        Ok(ContainerConfig {
            pod_uid: self.uid.clone(),
            pod_name: pod.metadata.name.clone(),
            pod_namespace: pod.metadata.namespace.clone(),
            name: c.name.clone(),
            attempt,
            id: container_id(&self.uid, &c.name, attempt),
            image: image.clone(),
            argv,
            working_dir: if c.working_dir.is_empty() {
                image.working_dir.clone()
            } else {
                c.working_dir.clone()
            },
            env,
            mounts,
            security: {
                let sec = security_config(pod, c, image)?;
                if !self
                    .sh
                    .deps
                    .runtime
                    .supports_seccomp_profile(&sec.seccomp_profile)
                {
                    return Err(err(
                        ErrorKind::Unsupported,
                        format!(
                            "container {:?}: seccomp profile {:?} is not supported by the container runtime",
                            c.name, sec.seccomp_profile
                        ),
                    ));
                }
                sec
            },
            resources: resource_limits(c)?,
            log_path: log_path(&self.sh.config.log_root, pod, &c.name, attempt),
            tty: c.tty,
            pid_target: self.st.pid_targets.get(&c.name).cloned(),
        })
    }

    fn set_waiting(&mut self, c: &v1::Container, why: &str, msg: String) {
        self.st
            .waiting
            .insert(c.name.clone(), (why.to_owned(), msg));
    }

    /// Pull → create → start → postStart → probes. `Ok(true)` if running.
    ///
    /// The latest desired state is re-read before create, start and
    /// `postStart`, so a delete arriving during a slow pull aborts startup.
    async fn start(&mut self, c: &v1::Container, attempt: u32, init: bool) -> Result<bool> {
        if self.aborted() {
            return Ok(false);
        }
        let ephemeral = ephemeral_field_path(&self.pod, &c.name);
        let is_ephemeral = ephemeral.is_some();
        let fp = ephemeral.unwrap_or_else(|| field_path(c, init));
        let image = match Box::pin(self.ensure_image(c, &fp)).await? {
            ImageOutcome::Ready(i) => i,
            ImageOutcome::Waiting(why, msg) => {
                self.set_waiting(c, &why, msg);
                return Ok(false);
            }
            ImageOutcome::Aborted => return Ok(false),
        };
        self.st
            .image_ids
            .insert(c.name.clone(), image.image_id.clone());
        if self.aborted() {
            return Ok(false);
        }
        let sources = self.sources().await?;
        // `sources()` may have re-read ConfigMaps / Secrets (slow API).
        if self.aborted() {
            return Ok(false);
        }
        let cfg = match self.build_config(c, attempt, &image, &sources) {
            Ok(cfg) => cfg,
            Err(e) => {
                let msg = e.detail().to_owned();
                self.record(
                    &fp,
                    EventType::Warning,
                    reason::FAILED,
                    &format!("Error: {msg}"),
                )
                .await;
                self.set_waiting(c, "CreateContainerConfigError", msg);
                // Re-read ConfigMaps / Secrets on the next attempt.
                self.st.sources_stale = true;
                return Ok(false);
            }
        };
        let rt = Arc::clone(&self.sh.deps.runtime);
        if let Err(e) = rt.create_container(&cfg).await {
            let msg = e.detail().to_owned();
            self.record(
                &fp,
                EventType::Warning,
                reason::FAILED,
                &format!("Error: {msg}"),
            )
            .await;
            self.set_waiting(c, "CreateContainerError", msg);
            return Ok(false);
        }
        self.record(
            &fp,
            EventType::Normal,
            reason::CREATED,
            &format!("Created container {}", c.name),
        )
        .await;
        if self.aborted() {
            let _rm = rt.remove_container(&cfg.id).await.is_err();
            return Ok(false);
        }
        if let Err(e) = rt.start_container(&cfg.id).await {
            let msg = e.detail().to_owned();
            self.record(
                &fp,
                EventType::Warning,
                reason::FAILED,
                &format!("Error: {msg}"),
            )
            .await;
            // Removed without recording `started_image` or clearing any
            // kill marker: the required restart is retried.
            let _rm = rt.remove_container(&cfg.id).await.is_err();
            self.set_waiting(c, "RunContainerError", msg);
            return Ok(false);
        }
        self.st
            .started_image
            .insert(cfg.id.clone(), c.image.clone());
        if !is_ephemeral {
            // Clear any persisted `RestartContainer` resize obligation now that
            // the replacement container has started, and record its actuated resources.
            self.sh.alloc.clear_resize_restart(&self.uid, &c.name).ok();
            self.sh
                .alloc
                .set_actuated(&self.uid, &c.name, ContainerAlloc::of(&c.resources))
                .ok();
        }
        self.record(
            &fp,
            EventType::Normal,
            reason::STARTED,
            &format!("Started container {}", c.name),
        )
        .await;
        self.st.waiting.remove(&c.name);
        if self.aborted() {
            // Termination stops it; `postStart` never runs for a deleted pod.
            return Ok(false);
        }
        Box::pin(self.post_start(c, &cfg.id, &fp)).await
    }

    /// Runs `postStart` (the container is not `started` before it returns);
    /// a failed hook kills the container. Then starts the probes.
    async fn post_start(&mut self, c: &v1::Container, id: &str, fp: &str) -> Result<bool> {
        let rt = Arc::clone(&self.sh.deps.runtime);
        let host = self.probe_host();
        if let Some(h) = c.lifecycle.as_deref().and_then(|l| l.post_start.as_deref()) {
            let timeout = pod_grace(&self.pod).max(defaults::MIN_SIDECAR_GRACE);
            let out = run_hook(&*rt, id, h, c, &host, timeout).await;
            if !out.ok {
                // Upstream never puts hook output / argv in the event (secrets).
                self.record(
                    fp,
                    EventType::Warning,
                    reason::FAILED_POST_START_HOOK,
                    HOOK_FAILED_POST_START,
                )
                .await;
                let grace = pod_grace(&self.pod).max(defaults::MIN_SIDECAR_GRACE);
                rt.stop_container(id, grace).await?;
                return Ok(false);
            }
        }
        self.st.post_started.insert(id.to_owned());
        self.sh.probes.start(
            &rt,
            ProbeTarget {
                pod_uid: self.uid.clone(),
                container_id: id.to_owned(),
                container: c.clone(),
                host,
                running_for: Duration::ZERO,
                seed_started: false,
                seed_ready: false,
            },
        );
        Ok(true)
    }

    // ------------------------------------------------------------------
    // status
    // ------------------------------------------------------------------

    async fn image_id(&mut self, c: &v1::Container) -> String {
        if let Some(id) = self.st.image_ids.get(&c.name) {
            return id.clone();
        }
        match self.sh.deps.images.image_status(&c.image).await {
            Ok(Some(i)) => {
                self.st.image_ids.insert(c.name.clone(), i.image_id.clone());
                i.image_id
            }
            _ => String::new(),
        }
    }

    async fn view(
        &mut self,
        c: &v1::Container,
        groups: &HashMap<String, Incarnations>,
        terminating: bool,
    ) -> ContainerView {
        let inc = groups.get(&c.name).cloned().unwrap_or_default();
        let running = inc.current.as_ref().filter(|x| x.is_running());
        let started = running.is_some_and(|x| self.started(x, c));
        let ready = started && running.is_some_and(|x| self.sh.probes.ready(&x.id, c));
        let waiting = if terminating {
            None
        } else {
            self.st.waiting.get(&c.name).cloned()
        };
        // A stale waiting reason never masks a running container.
        let waiting = waiting.filter(|_| running.is_none());
        let never = restart_policy(&self.pod) == "Never";
        let restart_pending = !terminating
            && inc.current.as_ref().is_some_and(|x| {
                x.state == ContainerRunState::Exited
                    && (self.st.spec_changed.contains(&x.id)
                        || (!never && self.st.probe_killed.contains(&x.id)))
            });
        let started_image = inc
            .current
            .as_ref()
            .and_then(|x| self.st.started_image.get(&x.id).cloned());
        // `resources` is only reported by a runtime that can resize in place
        // AND only once the container's actuation is actually known (never
        // fabricated from desired spec when unknown / invalidated).
        let resources = (running.is_some() && self.sh.deps.runtime.supports_resource_update())
            .then(|| self.sh.alloc.actuated(&self.uid, &c.name))
            .flatten()
            .map(|a| {
                let mut r = c.resources.clone();
                a.apply(&mut r);
                r.claims.clear();
                r
            });
        let allocated = self
            .st
            .alloc
            .as_ref()
            .filter(|a| a.contains_key(&c.name))
            .and_then(|_| c.resources.requests.clone());
        ContainerView {
            resources,
            allocated,
            spec: c.clone(),
            sidecar: is_sidecar(c),
            started_image,
            current: inc.current,
            previous: inc.previous,
            waiting,
            started,
            ready,
            image_id: self.image_id(c).await,
            restart_pending,
        }
    }

    async fn write_status(&mut self, terminating: bool) -> Result<v1::PodStatus> {
        let groups = if self.st.sandbox_attempted || self.st.evicted.is_some() {
            self.containers().await?
        } else {
            HashMap::new()
        };
        let pod = Arc::clone(&self.pod);
        let mut input = PodStatusInput {
            sandbox_ready: self.st.sandbox_ready && !terminating,
            host_ip: self.sh.config.host_ip().to_owned(),
            pod_ips: self.st.pod_ips.clone(),
            start_time: self.st.start_time,
            terminating,
            failed: self.st.failed.clone(),
            ..PodStatusInput::default()
        };
        for c in &pod.spec.init_containers {
            let v = self.view(c, &groups, terminating).await;
            input.init.push(v);
        }
        for c in app_containers(&pod) {
            let v = self.view(c, &groups, terminating).await;
            input.app.push(v);
        }
        for ec in &pod.spec.ephemeral_containers {
            let c = rk_api_core::validation::ephemeral_as_container(&ec.ephemeral_container_common);
            let mut v = self.view(&c, &groups, terminating).await;
            // Ephemeral containers have no probes and are never `ready`.
            v.ready = false;
            v.resources = None;
            v.allocated = None;
            input.ephemeral.push(v);
        }
        input
            .owned_conditions
            .extend(self.st.resize_pending.iter().cloned());
        input
            .owned_conditions
            .extend(self.st.resize_in_progress.iter().cloned());
        if let Some(ev) = &self.st.evicted {
            // Upstream `evictPod`: `DisruptionTarget` / `TerminationByKubelet`.
            input.owned_conditions.push(v1::PodCondition {
                type_: "DisruptionTarget".to_owned(),
                status: "True".to_owned(),
                reason: "TerminationByKubelet".to_owned(),
                message: ev.message.clone(),
                ..v1::PodCondition::default()
            });
        }
        let mut status = compute_pod_status(&pod, &input, self.sh.deps.clock.now());
        if !terminating && !self.st.adopted && !self.st.sandbox_attempted {
            preserve_unobserved_container_statuses(&pod.status, &mut status);
        }
        let owns_disruption = self.st.evicted.is_some();
        if let crate::status::StatusWrite::Gone = self
            .sh
            .status
            .sync_with_disruption_target(&pod, &status, owns_disruption)
            .await?
        {
            self.removed = true;
        }
        Ok(status)
    }

    // ------------------------------------------------------------------
    // termination
    // ------------------------------------------------------------------

    /// Terminates the pod and cleans everything up, retrying failed steps
    /// with back-off. The UID is only marked [`WorkerStage::Terminated`]
    /// (releasing the same-name gate and allowing the API delete) once every
    /// step succeeded. `false` = kubelet shutdown interrupted cleanup.
    async fn terminate(&mut self) -> bool {
        self.sh
            .registry
            .set_stage(&self.uid, WorkerStage::Terminating);
        let mut delay = defaults::CLEANUP_RETRY_INITIAL;
        let mut first = true;
        let mut cleaned = false;
        loop {
            if !cleaned {
                cleaned = Box::pin(self.cleanup(first)).await;
                first = false;
            }
            if cleaned {
                // Upstream `RemovePod` / userns `Release`: the pod's containers are
                // gone, so its requests no longer count against node allocatable
                // and its ID range may be reused. Retry transient checkpoint write
                // failures before marking `Terminated` so neither resource leaks.
                let alloc_ok = self.sh.alloc.remove_pod(&self.uid).is_ok();
                let userns_ok = self.sh.userns.release(&self.uid).is_ok();
                let ev_ckpt_ok = self.sh.eviction_ckpt.release(&self.uid).is_ok();
                if alloc_ok && userns_ok && ev_ckpt_ok {
                    break;
                }
            }
            // Full back-off even when woken early (runtime events from the
            // failed teardown itself would otherwise turn this into a spin).
            let until = Instant::now() + delay;
            while let Some(left) = until
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            {
                if !self.wait(left).await {
                    return false;
                }
                self.refresh();
            }
            delay = (delay * 2).min(defaults::CLEANUP_RETRY_MAX);
        }
        self.sh
            .registry
            .set_stage(&self.uid, WorkerStage::Terminated);
        true
    }

    /// One cleanup pass driven by **observed** state (so a pod that was
    /// already deleting when this kubelet process started, or whose
    /// sandbox this process never created, is still fully torn down).
    /// `true` when every step succeeded.
    async fn cleanup(&mut self, first: bool) -> bool {
        let pod = Arc::clone(&self.pod);
        let mut ok = true;
        let grace = match (&self.st.evicted, first) {
            // Upstream `evictPod`: the eviction's grace period override.
            (Some(ev), true) => ev.grace,
            (None, true) => pod_grace(&pod),
            (_, false) => defaults::MIN_SIDECAR_GRACE,
        };
        // A container still running after the stop timeout keeps its
        // network and volumes: tearing down the netns / projected files
        // under a live workload is never done. Cleanup is retried (and the
        // kill re-attempted) with back-off.
        if !kill_pod(&self.sh, &pod, grace, &self.probe_host(), first).await {
            return false;
        }
        let rt = Arc::clone(&self.sh.deps.runtime);
        match rt.list_containers(Some(&self.uid)).await {
            Ok(list) => {
                for c in &list {
                    self.sh.probes.stop(&c.id);
                }
            }
            Err(_) => ok = false,
        }
        let net_released = self.stop_sandbox_and_network(&pod).await;
        ok &= net_released;
        if !self.removed && !self.st.recorded_terminal {
            if let Err(e) = Box::pin(self.write_status(true)).await {
                ok = false;
                self.record("", EventType::Warning, reason::FAILED_SYNC, &e.to_string())
                    .await;
            }
        }
        // The sandbox (and its pinned netns) is only stopped and removed
        // once CNI DEL succeeded, so a failed DEL is always retried against
        // the same live netns and the teardown state is never lost.
        if !net_released {
            ok = false;
        } else if let Err(e) = rt.remove_sandbox(&self.uid).await {
            ok = false;
            self.record(
                "",
                EventType::Warning,
                reason::FAILED_KILL_POD,
                &e.to_string(),
            )
            .await;
        }
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        let torn = tokio::task::spawn_blocking(move || vols.teardown(&uid)).await;
        if !matches!(torn, Ok(Ok(()))) {
            ok = false;
            self.record(
                "",
                EventType::Warning,
                "FailedUnmount",
                "volume teardown failed",
            )
            .await;
        }
        ok
    }

    /// Releases the CNI attachment of the observed (or possibly
    /// half-created) sandbox — committed *or* unfinished pending / deleting
    /// state, [`PodNetwork::attached`] — and only then stops the sandbox.
    ///
    /// Upstream `StopPodSandbox` order: the containers were already stopped
    /// by the caller, CNI `DEL` runs while the sandbox's network namespace
    /// is still pinned and live, and only once it succeeded is the sandbox
    /// stopped (which unpins the netns). A failed `DEL` leaves the sandbox
    /// untouched for the retry. `true` when both steps succeeded.
    async fn stop_sandbox_and_network(&mut self, pod: &v1::Pod) -> bool {
        let mut ok = true;
        let sandbox = match self.observe_sandbox().await {
            Ok(s) => s.is_some(),
            Err(_) => {
                ok = false;
                true
            }
        };
        if !pod.spec.host_network {
            let attached = sandbox || self.st.sandbox_attempted || self.network_attached().await;
            if attached {
                let att = self.attachment();
                if let Err(e) = self.sh.deps.network.teardown(&att).await {
                    self.record(
                        "",
                        EventType::Warning,
                        reason::FAILED_KILL_POD,
                        &e.to_string(),
                    )
                    .await;
                    return false;
                }
            }
        }
        if sandbox || self.st.sandbox_attempted {
            let rt = Arc::clone(&self.sh.deps.runtime);
            if let Err(e) = rt.stop_sandbox(&self.uid, Duration::ZERO).await {
                ok = false;
                self.record(
                    "",
                    EventType::Warning,
                    reason::FAILED_KILL_POD,
                    &e.to_string(),
                )
                .await;
            }
        }
        ok
    }

    /// After termination: delete the API object (if `deletionTimestamp` is
    /// set) or wait until it is removed; then forget the UID.
    async fn finish(&mut self) {
        loop {
            self.refresh();
            if self.removed {
                break;
            }
            if self.pod.metadata.deletion_timestamp.is_some()
                && self.sh.config.delete_terminated_pods
            {
                match self.sh.status.delete_pod(&self.pod).await {
                    Ok(_) => break,
                    Err(e) => {
                        self.record("", EventType::Warning, reason::FAILED_SYNC, &e.to_string())
                            .await;
                    }
                }
            }
            if !self.wait(self.sh.config.pod_resync).await {
                return;
            }
        }
        self.sh.status.forget(&self.uid);
        self.sh.backoff.forget_pod(&self.uid);
        self.sh.registry.remove(&self.uid);
        self.sh
            .senders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.uid);
        {
            let mut f = self
                .sh
                .finished
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if f.len() >= FINISHED_TOMBSTONES {
                f.pop_front();
            }
            f.push_back(self.uid.clone());
        }
        // Detach our own handle (the task is finishing).
        let _own = self
            .sh
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.uid);
    }
}

/// How [`kill_container`] stops a container.
#[derive(Clone, Copy)]
struct Kill<'a> {
    /// End of the grace period.
    deadline: Instant,
    /// Run the `preStop` hook.
    hooks: bool,
    /// Pod termination ordering (`None`: a single container is killed).
    ordering: Option<&'a TerminationOrdering>,
}

/// Stops one container (upstream `killContainer`): `Killing` event,
/// `preStop` (if `hooks`) bounded by `deadline`, then — with an `ordering`
/// — the wait for this container's turn, bounded by the same deadline, then
/// `SIGTERM` → `SIGKILL` after the remaining grace (≥ 2 s). `true` once the
/// runtime confirmed the stop (only then is `ordering` told the container
/// terminated).
async fn kill_container<E: KubeletEnv>(
    sh: &Shared<E>,
    pod: &v1::Pod,
    info: &ContainerInfo,
    message: &str,
    host: &str,
    how: Kill<'_>,
) -> bool {
    let Kill {
        deadline,
        hooks,
        ordering,
    } = how;
    let spec = find_spec(pod, &info.name);
    let fp = spec
        .map(|(c, init)| field_path(c, init))
        .or_else(|| ephemeral_field_path(pod, &info.name))
        .unwrap_or_default();
    let target = EventTarget::pod(pod, fp);
    sh.recorder
        .record(&target, EventType::Normal, reason::KILLING, message)
        .await;
    let rt = &sh.deps.runtime;
    if let Some((c, _)) = spec.filter(|_| hooks) {
        if let Some(h) = c.lifecycle.as_deref().and_then(|l| l.pre_stop.as_deref()) {
            let budget = deadline.saturating_duration_since(Instant::now());
            if !budget.is_zero() {
                let out =
                    tokio::time::timeout(budget, run_hook(&**rt, &info.id, h, c, host, budget))
                        .await;
                if !matches!(out, Ok(o) if o.ok) {
                    // Generic message: never leak hook argv / output.
                    sh.recorder
                        .record(
                            &target,
                            EventType::Warning,
                            reason::FAILED_PRE_STOP_HOOK,
                            HOOK_FAILED_PRE_STOP,
                        )
                        .await;
                }
            }
        }
    }
    if let Some(o) = ordering {
        o.wait_for_turn(&info.name, deadline).await;
    }
    let grace = deadline
        .saturating_duration_since(Instant::now())
        .max(defaults::MIN_SIDECAR_GRACE);
    let stopped = match rt.stop_container(&info.id, grace).await {
        Ok(()) => {
            if let Some(o) = ordering {
                o.container_terminated(&info.name);
            }
            true
        }
        Err(e) => {
            let msg = format!("error killing container {}: {e}", info.name);
            sh.recorder
                .record(&target, EventType::Warning, reason::FAILED_KILL_POD, &msg)
                .await;
            false
        }
    };
    sh.probes.stop(&info.id);
    stopped
}

/// Before the first observation of the pod's containers (kubelet restart:
/// not adopted yet, no sandbox attempted — e.g. volume setup failed on the
/// first sync), the computed container statuses carry no container ids.
/// Writing them would clobber the saved `containerStatuses` /
/// `initContainerStatuses` whose ids and images adoption relies on (an owed
/// spec-change restart is detected from them), so the saved ones — and the
/// saved `Running` phase they back — are kept until the containers are
/// actually observed.
fn preserve_unobserved_container_statuses(saved: &v1::PodStatus, next: &mut v1::PodStatus) {
    let observed_before = saved
        .container_statuses
        .iter()
        .chain(&saved.init_container_statuses)
        .any(|s| !s.container_id.is_empty());
    if !observed_before {
        return;
    }
    next.container_statuses
        .clone_from(&saved.container_statuses);
    next.init_container_statuses
        .clone_from(&saved.init_container_statuses);
    if next.phase == "Pending" && saved.phase == "Running" {
        next.phase.clone_from(&saved.phase);
    }
}

/// Graceful pod kill (upstream `killContainersWithSyncResult`): every
/// running container is killed concurrently — `Killing` event and `preStop`
/// at once — and KEP-753 sidecars are only *stopped* after every main
/// container and every later sidecar terminated, or when `grace` expired
/// ([`TerminationOrdering`]). `true` when every running container was
/// stopped.
async fn kill_pod<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    pod: &Arc<PodObj>,
    grace: Duration,
    host: &str,
    hooks: bool,
) -> bool {
    let uid = pod.metadata.uid.as_str();
    let Ok(list) = sh.deps.runtime.list_containers(Some(uid)).await else {
        return false;
    };
    let deadline = Instant::now() + grace;
    let running: Vec<ContainerInfo> = list.into_iter().filter(ContainerInfo::is_running).collect();
    let ordering = pod.spec.init_containers.iter().any(is_sidecar).then(|| {
        let names: Vec<&str> = running.iter().map(|c| c.name.as_str()).collect();
        Arc::new(TerminationOrdering::new(pod, &names))
    });
    let mut ok = true;
    let mut set = JoinSet::new();
    for info in running {
        let sh = Arc::clone(sh);
        let pod = Arc::clone(pod);
        let host = host.to_owned();
        let ordering = ordering.clone();
        set.spawn(async move {
            let msg = format!("Stopping container {}", info.name);
            let how = Kill {
                deadline,
                hooks,
                ordering: ordering.as_deref(),
            };
            kill_container(&sh, &pod, &info, &msg, &host, how).await
        });
    }
    while let Some(r) = set.join_next().await {
        ok &= r.unwrap_or(false);
    }
    ok
}

/// Kills and removes an orphaned pod (runtime sandbox, CNI state, leaked
/// rootfs or volumes with no API object) in upstream `StopPodSandbox`
/// order: (1) stop every container, (2) CNI `DEL` while the sandbox netns
/// is still pinned and live, (3) only then stop and remove the sandbox
/// (which also releases any leaked container rootfs), then the volumes.
///
/// `claim` (the orphan's reap claim) is handed to **every** destructive
/// step as a [`TeardownHold`]: container stops, CNI `DEL`
/// ([`PodNetwork::teardown_held`]), sandbox stop / removal
/// ([`PodRuntime::remove_sandbox_held`]) and the `spawn_blocking` volume
/// teardown. Each implementation that offloads to a blocking thread keeps
/// its clone until that job actually exited — even when this future is
/// dropped while the job is queued or running — so no pod worker for
/// `pod_uid` can be admitted (and create a sandbox, attachment or volumes)
/// before every abandoned destructive job is done.
pub(crate) async fn cleanup_orphan<E: KubeletEnv, C: Send + Sync + 'static>(
    sh: &Shared<E>,
    pod_uid: &str,
    claim: Arc<C>,
) -> Result<()> {
    teardown_pod_runtime(sh, pod_uid, Arc::clone(&claim)).await?;
    let hold = || -> TeardownHold { Arc::clone(&claim) as TeardownHold };
    let vols = Arc::clone(&sh.deps.volumes);
    let uid = pod_uid.to_owned();
    let held = hold();
    tokio::task::spawn_blocking(move || {
        let res = vols.teardown(&uid);
        drop(held);
        res
    })
    .await
    .map_err(|e| Error::new(ErrorKind::Volume, e.to_string()))?
}

/// The runtime half of [`cleanup_orphan`]: stops `pod_uid`'s running
/// containers, releases its pod network (CNI `DEL`), then stops and removes
/// its sandbox (netns unpin, rootfs overlay unmount, pod cgroup) — volumes
/// are left in place. Same claim contract as [`cleanup_orphan`].
pub(crate) async fn teardown_pod_runtime<E: KubeletEnv, C: Send + Sync + 'static>(
    sh: &Shared<E>,
    pod_uid: &str,
    claim: Arc<C>,
) -> Result<()> {
    let hold = || -> TeardownHold { Arc::clone(&claim) as TeardownHold };
    let rt = &sh.deps.runtime;
    let list = rt.list_containers(Some(pod_uid)).await?;
    for c in list.iter().filter(|c| c.is_running()) {
        rt.stop_container_held(&c.id, defaults::MIN_SIDECAR_GRACE, hold())
            .await?;
        sh.probes.stop(&c.id);
    }
    let att = NetworkAttachment {
        pod_uid: pod_uid.to_owned(),
        netns: rt.sandbox_netns(pod_uid),
        ..NetworkAttachment::default()
    };
    sh.deps.network.teardown_held(&att, hold()).await?;
    rt.stop_sandbox_held(pod_uid, Duration::ZERO, hold())
        .await?;
    rt.remove_sandbox_held(pod_uid, hold()).await
}

/// [`teardown_pod_runtime`] for a runtime that is **unreachable** (a
/// node-owned runtime died with live pods): stops the pod's processes
/// without it ([`crate::runtime::PodRuntime::kill_pod_offline`]), releases
/// the pod network (CNI `DEL` through the still-pinned netns), then
/// releases the on-host sandbox state (netns unpin, rootfs overlay unmount,
/// pod cgroup; [`crate::runtime::PodRuntime::release_pod_offline`]). The
/// first error wins. A failed CNI `DEL` stops BEFORE the release: the netns
/// pin is retained so the `DEL` can be retried against the same netns
/// (`crate::adapters` CNI retry contract). Same claim contract as
/// [`cleanup_orphan`].
pub(crate) async fn teardown_pod_offline<E: KubeletEnv, C: Send + Sync + 'static>(
    sh: &Shared<E>,
    pod_uid: &str,
    claim: Arc<C>,
) -> Result<()> {
    let hold = || -> TeardownHold { Arc::clone(&claim) as TeardownHold };
    let rt = &sh.deps.runtime;
    let mut first: Option<Error> = None;
    if let Err(e) = rt.kill_pod_offline(pod_uid, hold()).await {
        first.get_or_insert(e);
    }
    let att = NetworkAttachment {
        pod_uid: pod_uid.to_owned(),
        netns: rt.sandbox_netns(pod_uid),
        ..NetworkAttachment::default()
    };
    if let Err(e) = sh.deps.network.teardown_held(&att, hold()).await {
        // CNI retry contract: a failed `DEL` must be retried against the
        // SAME netns, so its pin (and the rest of the sandbox state) is
        // RETAINED — `release_pod_offline` (which unpins it) is skipped and
        // the error returned; a later teardown retries the `DEL` first.
        return Err(first.unwrap_or(e));
    }
    if let Err(e) = rt.release_pod_offline(pod_uid, hold()).await {
        first.get_or_insert(e);
    }
    first.map_or(Ok(()), Err)
}

/// Computes the parent-cgroup limits to apply BEFORE child containers when
/// growing (or initializing) pod-level `spec.resources`, or `None` when every
/// dimension is shrinking or unchanged.
fn pod_grow_target(
    pod_actuated: Option<&ContainerAlloc>,
    target: crate::runtime::ResourceLimits,
) -> Option<crate::runtime::ResourceLimits> {
    let Some(cur_pa) = pod_actuated else {
        return Some(target);
    };
    let Ok(cur_lim) = pod_resource_limits(&cur_pa.requirements()) else {
        return Some(target);
    };
    let grew_mem = (target.memory_max == 0 && cur_lim.memory_max > 0)
        || (cur_lim.memory_max > 0 && target.memory_max > cur_lim.memory_max);
    let grew_cpu = (target.cpu_quota_us == 0 && cur_lim.cpu_quota_us > 0)
        || (cur_lim.cpu_quota_us > 0 && target.cpu_quota_us > cur_lim.cpu_quota_us);
    let grew_shares = target.cpu_shares > cur_lim.cpu_shares;
    if !(grew_mem || grew_cpu || grew_shares) {
        return None;
    }
    Some(crate::runtime::ResourceLimits {
        memory_max: if grew_mem {
            target.memory_max
        } else {
            cur_lim.memory_max
        },
        cpu_quota_us: if grew_cpu {
            target.cpu_quota_us
        } else {
            cur_lim.cpu_quota_us
        },
        cpu_period_us: if grew_cpu {
            target.cpu_period_us
        } else {
            cur_lim.cpu_period_us
        },
        pids_max: 0,
        cpu_shares: if grew_shares {
            target.cpu_shares
        } else {
            cur_lim.cpu_shares
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::ContainerRunState;

    fn info(name: &str, attempt: u32) -> ContainerInfo {
        ContainerInfo {
            id: format!("{name}-{attempt}"),
            pod_uid: "u".to_owned(),
            name: name.to_owned(),
            attempt,
            state: ContainerRunState::Exited,
            created_ns: 0,
            started_ns: 0,
            exit: None,
        }
    }

    #[test]
    fn grouping_keeps_two_newest_and_collects_garbage() {
        let (g, garbage) =
            group_containers(vec![info("a", 0), info("a", 2), info("a", 1), info("b", 0)]);
        let a = g.get("a").expect("a");
        assert_eq!(a.current.as_ref().map(|c| c.attempt), Some(2));
        assert_eq!(a.previous.as_ref().map(|c| c.attempt), Some(1));
        assert_eq!(garbage, vec!["a-0".to_owned()]);
        assert!(g.get("b").is_some_and(|b| b.previous.is_none()));
    }

    /// R4 P2-8: a failed refresh arms a retry; the wall clock then steps
    /// backwards so the token is no longer due. The elapsed retry must not
    /// turn into a `0` wake-up (tight spin): the retry is disarmed and the
    /// worker sleeps until the (now future) deadline.
    #[test]
    fn backward_wall_clock_after_failed_token_refresh_never_spins() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let deadline = base;
        let now = Instant::now();
        // Due, retry armed 1 s out: wake at the retry, keep it.
        let retry_at = now + Duration::from_secs(1);
        assert_eq!(
            token_wake(deadline, base + Duration::from_secs(1), Some(retry_at), now),
            (Duration::from_secs(1), true)
        );
        // Retry elapsed, wall clock stepped back one hour: not due.
        let later = now + Duration::from_secs(5);
        let stepped_back = base - Duration::from_secs(3600);
        let (d, keep) = token_wake(deadline, stepped_back, Some(retry_at), later);
        assert!(!keep, "the stale retry is disarmed");
        assert_eq!(d, Duration::from_secs(3600), "sleeps until the deadline");
        assert!(!d.is_zero(), "never an immediate (spinning) wake-up");
        // Due, retry elapsed: refresh now (the pass then re-arms / clears).
        assert_eq!(
            token_wake(deadline, base, Some(retry_at), later),
            (Duration::ZERO, true)
        );
        // Due with nothing armed: never a 0 wake-up either.
        assert_eq!(
            token_wake(deadline, base, None, later),
            (TOKEN_RETRY_INITIAL, false)
        );
    }

    #[test]
    fn go_durations() {
        assert_eq!(go_duration(Duration::from_secs(10)), "10s");
        assert_eq!(go_duration(Duration::from_secs(80)), "1m20s");
        assert_eq!(go_duration(Duration::from_secs(300)), "5m0s");
    }
}
