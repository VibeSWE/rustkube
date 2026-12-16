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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::Time;
use rk_client_api::{GetOptions, ListOptions, NamespaceScope, RkClient};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::allocation::{
    AdmitError, ContainerAlloc, PodAlloc, REASON_INFEASIBLE, ResizeDecision,
    update_pod_from_allocation_with_pod_level,
};
use crate::api::{PodObj, ServiceObj, system_time_ns, time_to_system, to_time};
use crate::config::defaults;
use crate::container_journal::{Entry, Kind, Observed, Phase};
use crate::context::{KubeletEnv, PodUpdate, Shared, WorkerStage};
use crate::devices::DeviceRunOptions;
use crate::dns::{
    read_host_etc_hosts, read_host_resolv_conf, read_host_resolv_conf_raw, render_pod_hosts,
    render_pod_resolv_conf,
};
use crate::downward::{PodRuntimeFacts, expand};
use crate::error::{Error, ErrorKind, Result, err};
use crate::events::{EventTarget, EventType, reason};
use crate::eviction::EvictionRequest;
use crate::lifecycle::{
    backoff_key, container_argv, has_privileged_container, kubernetes_service_env, log_path,
    log_rel_path, pod_grace, pod_resource_limits, pod_service_env, probe_kill_grace,
    pull_backoff_key, pull_policy, resolve_env_with_service_and_volumes, resolve_stop_signal,
    resource_limits, restart_after_exit, restarts_on_failure, security_config_with_seccomp_default,
};
use crate::probes::{ProbeKind, ProbeTarget, run_hook};
use crate::runtime::{
    ContainerConfig, ContainerInfo, ContainerRunState, ImageRef, ImageService, Mount,
    NetworkAttachment, PodNamespaceModes, PodNetwork, PodRuntime, RegistryAuth, SandboxConfig,
    SandboxInfo, SandboxNetworkMode, TeardownHold, VolumeHandle, container_id, redact_credentials,
};
use crate::status::{
    ContainerView, HISTORY_CONDITION, PodStatusInput, PodStatusMemo, is_sidecar, is_terminal_phase,
    regular_containers_done_with, rejected_pod_status, restart_policy,
};
use crate::termination_order::TerminationOrdering;
use crate::volume_expansion::{
    ClaimVolume, ExpansionKey, ExpansionReport, NodeExpansionMemo, claim_volumes,
    expand_claim_volume,
};
use crate::volumes::{
    ClaimSource, CsiFetchCtx, CsiMaterialization, ImageVolume, InlineCsiSource, PodVolumes,
    RuntimeUse, SourceKey, VolumeKind, VolumeManager, VolumePlan, VolumeSources, container_mounts,
    fetch_cached_for_pod, forced_read_only, held_csi_volume_names, plan_independent_volumes,
    plan_resolved_csi_volumes, plan_volumes, pod_has_downward_api_volumes,
    pod_has_uncached_dynamic_volumes, volume_claim, waiting_claims,
};

/// Finished pod UIDs remembered to ignore late informer events.
pub(crate) const FINISHED_TOMBSTONES: usize = 1024;

/// What [`Worker::refresh_independent`] does besides delivering the
/// independent projections.
#[derive(Clone, Copy)]
struct Projections<'a> {
    /// The pod's claims that wait (`(volume, why)`).
    waiting: &'a [(String, String)],
    /// The wait is reported as `FailedMount`.
    report: bool,
    /// The pod's healthy existing CSI publications are refreshed too (no
    /// full setup follows that would republish them).
    csi: bool,
}

/// Puts the freshly materialised volumes of `fresh` (independent
/// projections) over `cur`, keeping every other entry (and its pinned
/// handle) of `cur` untouched.
fn overlay_volumes(cur: &mut PodVolumes, fresh: PodVolumes) {
    let PodVolumes {
        paths,
        handles,
        managed,
        kubelet_managed,
        host_paths,
        images,
        read_only,
    } = fresh;
    cur.paths.extend(paths);
    cur.handles.extend(handles);
    cur.managed.extend(managed);
    cur.kubelet_managed.extend(kubelet_managed);
    cur.host_paths.extend(host_paths);
    cur.images.extend(images);
    cur.read_only.extend(read_only);
}

/// Stamps the pod's observed runtime use onto every CSI plan (rc17 audit2
/// RC16FC-05-I: the CSI host decides an ambiguous live publication from
/// it).
fn stamp_runtime_use(plans: &mut [VolumePlan], runtime_use: RuntimeUse) {
    for p in plans {
        if let VolumeKind::Csi(v) = &mut p.kind {
            v.runtime_use = runtime_use;
        }
    }
}

/// Event reason of a device-plugin warning (F-300).
const REASON_DEVICE_PLUGIN: &str = "DevicePluginWarning";
/// What one pass of [`Worker::finish_cleanup`] left to do.
enum FinishStep {
    /// Everything local is done.
    Ready,
    /// Waiting for the final outcome to become durable or delivered.
    Poll,
    /// A step failed: retried with back-off.
    Backoff,
}

/// F-330 r4 (R3-2, R3-9): per-pod record section ([`crate::prior_checkpoint`])
/// holding the pod's final outcome: `<owns DisruptionTarget 0|1>\t<escaped
/// PodStatus JSON>` — the terminal status with every container's
/// terminated state and termination message. Written before anything that
/// releases its inputs (volume teardown, sandbox and log removal), replayed
/// by UID at worker start, released with the pod's other records once it
/// is delivered or the UID is gone.
const FINAL_OUTCOME: char = 'f';

/// Longest a pod whose termination message falls back to a container log
/// (`FallbackToLogsOnError`) holds back publishing its terminal phase while
/// the runtime still drains that container's output (`logs_drained ==
/// Some(false)`): bounded, so a runtime that never reports the drain cannot
/// wedge the pod, but long enough that a one-shot pod never publishes a
/// partial or empty fallback message as final.
const TERM_LOG_DRAIN_WAIT: Duration = Duration::from_secs(10);
/// Re-read interval of a termination message that is not final yet.
const TERM_LOG_DRAIN_POLL: Duration = Duration::from_millis(200);
/// F-330 r3: re-check interval of a terminated pod's status delivery before
/// its logs, sandbox and API object are removed (the delivery itself is
/// retried by the status publisher, never awaited by the worker).
const STATUS_DELIVERY_POLL: Duration = Duration::from_millis(200);

/// The volume mount an incarnation writes its termination message to, as
/// recorded (durably: [`crate::termination::SourceRecord`]) when its config
/// was built.
#[derive(Clone, Debug)]
struct TermVolume {
    /// The mount, with its `subPath` already resolved.
    mount: Mount,
    /// `(st_dev, st_ino)` of the inode bind-mounted at creation.
    ident: Option<(u64, u64)>,
}

/// `m` re-rooted at its resolved bind target ([`Mount::pin_source`]): the
/// pinned root becomes that very inode, the `subPath` is folded into
/// [`Mount::host_path`] and emptied. Every runtime then verifies the target's
/// own `(st_dev, st_ino)` at bind time (`rustkube-rt` `root_identity`, CRI
/// staging of the pinned fd) instead of re-resolving the `subPath` after the
/// kubelet identified it.
fn pin_bind_target(m: &Mount) -> Result<Mount> {
    m.pin_source()
}

/// Where an exited incarnation's termination message is read from.
enum TermSource {
    /// No file: no `terminationMessagePath` (or no valid file name).
    None,
    /// The kubelet's own per-incarnation file (`<container>.<attempt>`).
    Own(String),
    /// The volume mount that shadows `terminationMessagePath` — upstream
    /// `getTerminationMessage` reads the host side of the *first* mount at
    /// that path, which is where the container actually wrote.
    Volume(Box<TermVolume>),
    /// Not determinable (why): a shadowing volume whose durable record is
    /// missing or unreadable, or one restored after a kubelet restart before
    /// the pod's volumes are set up again.
    Unknown(String),
}

/// Delay before re-showing `ImagePullBackOff` after a failed pull.
const PULL_FAILURE_RESYNC: Duration = Duration::from_secs(1);
/// Re-sync delay while a container is in the indeterminate
/// [`ContainerRunState::Unknown`] state (stopped, waiting for a definite one).
const UNKNOWN_STATE_RESYNC: Duration = Duration::from_secs(2);
/// F-303: attempts to read an adopted `Localhost` container's `AppArmor`
/// label before it counts as unverifiable (and is stopped).
const CONFINEMENT_TRIES: u8 = 3;
/// F-303: delay between those attempts.
const CONFINEMENT_RETRY: Duration = Duration::from_secs(1);

/// First retry of a pod whose sandbox, volumes, network or container
/// config are not ready yet (a ConfigMap / Secret / token / runtime still
/// settling, e.g. under a pod burst).
pub(crate) const NOT_READY_RETRY_INITIAL: Duration = Duration::from_millis(100);
/// Cap of the fast not-ready retry: far below the `POD_RESYNC` (`10 s`) a
/// "not ready" early return used to sleep for.
pub(crate) const NOT_READY_RETRY_MAX: Duration = Duration::from_secs(1);
/// Fast retries (`100 + 200 + 400 + 800 ms`, then `1 s` each: ~17.5 s in all)
/// before a pod that is still not ready falls back to the regular back-off
/// (`backoff_initial` → `backoff_max`, or the pod resync), which bounds the
/// event / API load of a persistently broken pod exactly as before.
pub(crate) const NOT_READY_FAST_ATTEMPTS: u32 = 20;
/// Re-sync delay after a failed pod sync once the fast retries are spent.
const SYNC_ERROR_RESYNC: Duration = Duration::from_secs(2);

const _: () = assert!(NOT_READY_RETRY_INITIAL.as_millis() > 0);
const _: () = assert!(NOT_READY_RETRY_MAX.as_secs() < defaults::POD_RESYNC.as_secs());

/// Delay of the `attempt`-th (0-based) consecutive "not ready yet" retry:
/// `100 ms → 200 ms → 400 ms → 800 ms → 1 s …`; `None` once
/// [`NOT_READY_FAST_ATTEMPTS`] are spent (the caller's slow back-off rules).
/// Never `0`: no busy-wait.
#[must_use]
pub(crate) fn not_ready_retry_delay(attempt: u32) -> Option<Duration> {
    (attempt < NOT_READY_FAST_ATTEMPTS).then(|| {
        NOT_READY_RETRY_INITIAL
            .saturating_mul(1u32 << attempt.min(4))
            .min(NOT_READY_RETRY_MAX)
    })
}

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

/// The `FailedMount` event text, as upstream `VolumeToMount.GenerateError`
/// renders it ("<prefix> for volume %q : <cause>", the event's simple
/// message): a volume error (`volume "<name>": <cause>`, see
/// `volumes::plan_volumes`) names the volume, so node e2e's wait for
/// "MountVolume.SetUp failed for volume" sees it; an error tied to no one
/// volume keeps `<prefix>: <detail>`.
pub(crate) fn mount_failed_message(prefix: &str, detail: &str) -> String {
    let scoped = detail
        .strip_prefix("volume \"")
        .and_then(|rest| rest.split_once("\": "))
        .filter(|(name, _)| !name.is_empty() && !name.contains(['"', '\\']));
    match scoped {
        Some((name, cause)) => format!("{prefix} for volume \"{name}\" : {cause}"),
        None => format!("{prefix}: {detail}"),
    }
}

/// `metav1.Time` → nanoseconds since the epoch (`0` for the zero time).
fn time_ns(t: &Time) -> u64 {
    time_to_system(t).map_or(0, system_time_ns)
}

/// F-340 (R2-8): a container's state as observed after its
/// `StartContainer` failed.
#[derive(Debug, PartialEq)]
enum StartSeen {
    /// Never started: safe to remove, and the start is retried at the same
    /// attempt. F340-R3-4: `rustkube-rt`'s definite never-launched result
    /// (its launcher was never spawned) is this state.
    Created(Box<ContainerInfo>),
    /// Started after all (the reply was lost).
    Running,
    /// It ran and exited, or may have (`rustkube-rt` synthesizes exit 128
    /// once a launcher ran, whatever exit 128 alone would suggest): its
    /// record is kept and the restart policy decides.
    Exited,
    /// Listing failed, state unknown, or no record: nothing is removed.
    Inconclusive,
}

/// F-340: which list of the pod spec container `name` is in.
fn container_kind(pod: &v1::Pod, name: &str) -> Option<Kind> {
    if pod.spec.init_containers.iter().any(|c| c.name == name) {
        Some(Kind::Init)
    } else if app_containers(pod).iter().any(|c| c.name == name) {
        Some(Kind::App)
    } else if pod
        .spec
        .ephemeral_containers
        .iter()
        .any(|e| e.ephemeral_container_common.name == name)
    {
        Some(Kind::Ephemeral)
    } else {
        None
    }
}

/// F-340 r5 (coordinator ruling (1)): the run a published container
/// status shows, for a pod with no journal (`PodWorker::seed_uninitialized`):
/// the attempt it names ([`published_attempt`], its own id), and either
/// `Running` (published `running`: the runtime lost it) or the published
/// termination (`terminated`, else a back-off's `lastState`). `None` when
/// it shows no run. A rendering and seeding input only — never evidence
/// that anything completed or runs.
fn published_run(uid: &str, ps: &v1::ContainerStatus) -> Option<Observed> {
    let (next, ran) = published_attempt(ps);
    if !ran {
        return None;
    }
    let attempt = next.saturating_sub(1);
    let id = container_id(uid, &ps.name, attempt);
    if let Some(r) = ps.state.running.as_ref() {
        return Some(Observed {
            attempt,
            id,
            phase: Phase::Running,
            started_ns: time_ns(&r.started_at),
            exit: None,
        });
    }
    let t = ps
        .state
        .terminated
        .as_deref()
        .or(ps.last_state.terminated.as_deref())?;
    Some(Observed {
        attempt,
        id,
        phase: Phase::Exited,
        started_ns: time_ns(&t.started_at),
        exit: Some(crate::runtime::ContainerExit {
            code: t.exit_code,
            signal: t.signal,
            reason: t.reason.clone(),
            finished_ns: time_ns(&t.finished_at),
        }),
    })
}

/// Every published container status of `pod` (init, app, ephemeral).
fn published_statuses(pod: &v1::Pod) -> impl Iterator<Item = &v1::ContainerStatus> {
    let s = &pod.status;
    s.init_container_statuses
        .iter()
        .chain(&s.container_statuses)
        .chain(&s.ephemeral_container_statuses)
}

/// F-340 r4 (clarification (c)): from a published container status, the
/// lowest attempt number the container may start as next, and whether an
/// attempt is known to have run (the attempt before it). A hint that only
/// ever raises the number (an attempt id is never reused), never evidence
/// of an outcome. The attempt a published `running` / `terminated` state,
/// or a back-off's `lastState`, names is `restartCount`: next
/// `restartCount + 1`. A status that already counted a lost attempt
/// (upstream's 137 `ContainerStatusUnknown` with `restartCount + 1`:
/// [`MESSAGE_MISSING_WAS_RUNNING`] in `lastState`,
/// [`MESSAGE_UNKNOWN_WAS_RUNNING`] in `state`) names attempt
/// `restartCount - 1`: next `restartCount`, never counted twice.
///
/// [`MESSAGE_MISSING_WAS_RUNNING`]: crate::status::MESSAGE_MISSING_WAS_RUNNING
/// [`MESSAGE_UNKNOWN_WAS_RUNNING`]: crate::status::MESSAGE_UNKNOWN_WAS_RUNNING
fn published_attempt(ps: &v1::ContainerStatus) -> (u32, bool) {
    let rc = u32::try_from(ps.restart_count).unwrap_or(0);
    let counted = |t: Option<&v1::ContainerStateTerminated>, msg: &str| {
        t.is_some_and(|t| {
            t.exit_code == 137
                && t.reason == crate::status::REASON_STATUS_UNKNOWN
                && t.message == msg
        })
    };
    let state = ps.state.terminated.as_deref();
    let last = ps.last_state.terminated.as_deref();
    if counted(state, crate::status::MESSAGE_UNKNOWN_WAS_RUNNING)
        || (state.is_none() && counted(last, crate::status::MESSAGE_MISSING_WAS_RUNNING))
    {
        return (rc, rc > 0);
    }
    if ps.state.running.is_some() || state.is_some() || last.is_some() {
        (rc.saturating_add(1), true)
    } else {
        (rc, false)
    }
}

/// [`published_attempt`]'s floor for container `name` of `pod` (`0`
/// without a published status).
fn published_attempt_floor(pod: &v1::Pod, name: &str) -> u32 {
    let s = &pod.status;
    s.init_container_statuses
        .iter()
        .chain(&s.container_statuses)
        .chain(&s.ephemeral_container_statuses)
        .find(|ps| ps.name == name)
        .map_or(0, |ps| published_attempt(ps).0)
}

/// F-340: the `lastState.terminated` published for container `name` while
/// it ran as `id` (none when the published status names another container).
fn published_last_state(
    pod: &v1::Pod,
    name: &str,
    id: &str,
) -> Option<v1::ContainerStateTerminated> {
    let s = &pod.status;
    s.init_container_statuses
        .iter()
        .chain(&s.container_statuses)
        .chain(&s.ephemeral_container_statuses)
        .find(|ps| ps.name == name)
        .filter(|ps| {
            ps.container_id
                .strip_prefix(crate::status::CONTAINER_ID_PREFIX)
                .is_some_and(|p| p == id)
        })
        .and_then(|ps| ps.last_state.terminated.as_deref().cloned())
}

/// F-330: upstream `convertContainerStatus` with
/// `RestartAllContainersOnContainerExits` (`kubelet_pods.go:2345-2350`): the
/// `lastState.terminated` of container `name`, now running as `id`, taken
/// from its previous status — that status's own termination when it named
/// another container, else its `lastState`.
fn carried_last_state(pod: &v1::Pod, name: &str, id: &str) -> Option<v1::ContainerStateTerminated> {
    let s = &pod.status;
    let ps = s
        .init_container_statuses
        .iter()
        .chain(&s.container_statuses)
        .chain(&s.ephemeral_container_statuses)
        .find(|ps| ps.name == name)?;
    let same = ps
        .container_id
        .strip_prefix(crate::status::CONTAINER_ID_PREFIX)
        .is_some_and(|p| p == id);
    let own = ps.state.terminated.as_deref().filter(|_| !same);
    own.or(ps.last_state.terminated.as_deref()).cloned()
}

/// F-340: whether a journal attempt's termination has no message to read
/// back (rebuilt from the published status, or lost with its record).
fn quiet_attempt(a: &crate::container_journal::Attempt) -> bool {
    a.synthetic || a.id.is_empty()
}

/// The last reported container statuses (app and init) by container ID.
fn reported_by_id(pod: &v1::Pod) -> BTreeMap<&str, &v1::ContainerStatus> {
    pod.status
        .init_container_statuses
        .iter()
        .chain(&pod.status.container_statuses)
        .map(|s| (s.container_id.as_str(), s))
        .collect()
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

/// Maximum POSIX / RFC 1123 pod hostname length in bytes (upstream
/// `pkg/kubelet/kubelet_pods.go`: `truncatePodHostnameIfNeeded`).
pub(crate) const MAX_POD_HOSTNAME_LEN: usize = 63;

/// Truncates a pod hostname to at most [`MAX_POD_HOSTNAME_LEN`] bytes and
/// trims any trailing `'-'` or `'.'` characters (matching upstream Kubernetes
/// `pkg/kubelet/kubelet_pods.go:GeneratePodHostNameAndDomain`).
#[must_use]
pub(crate) fn truncate_pod_hostname(raw: &str) -> String {
    if raw.len() <= MAX_POD_HOSTNAME_LEN {
        return raw.to_owned();
    }
    let mut end = MAX_POD_HOSTNAME_LEN;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = raw.get(..end).unwrap_or(raw);
    let trimmed = truncated.trim_end_matches(['-', '.']);
    if trimmed.is_empty() {
        truncated.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Computes the pod hostname (upstream `GeneratePodHostNameAndDomain`):
/// `spec.hostnameOverride` if set (GA in v1.37; the pod then has no
/// domain), else `spec.hostname`, else `metadata.name`, truncated to
/// <= 63 bytes.
#[must_use]
pub(crate) fn pod_hostname(pod: &v1::Pod) -> String {
    let raw = match pod.spec.hostname_override.as_deref() {
        Some(o) => o,
        None if pod.spec.hostname.is_empty() => pod.metadata.name.as_str(),
        None => pod.spec.hostname.as_str(),
    };
    truncate_pod_hostname(raw)
}

/// Longest FQDN the kernel `nodename` field holds (upstream
/// `GetNodenameForKernel`: 64 bytes).
pub(crate) const MAX_POD_FQDN_LEN: usize = 64;

/// The sandbox UTS hostname (upstream `generatePodSandboxConfig`:
/// `GeneratePodHostNameAndDomain` then `GetNodenameForKernel`): the pod's
/// FQDN `<hostname>.<subdomain>.<ns>.svc.<clusterDomain>` when
/// `setHostnameAsFQDN: true` and the pod has a domain (a `subdomain` and
/// no `hostnameOverride`), else [`pod_hostname`]. An FQDN over
/// [`MAX_POD_FQDN_LEN`] bytes is upstream's error, which the caller reports
/// as `FailedCreatePodSandBox` while the pod stays `Pending`.
pub(crate) fn pod_kernel_hostname(
    pod: &v1::Pod,
    cluster_domain: &str,
) -> std::result::Result<String, String> {
    let hostname = pod_hostname(pod);
    let has_domain = pod.spec.hostname_override.is_none() && !pod.spec.subdomain.is_empty();
    if !has_domain || pod.spec.set_hostname_as_fqdn != Some(true) {
        return Ok(hostname);
    }
    let fqdn = format!(
        "{hostname}.{}.{}.svc.{}",
        pod.spec.subdomain,
        pod.metadata.namespace,
        cluster_domain.trim().trim_end_matches('.')
    );
    if fqdn.len() > MAX_POD_FQDN_LEN {
        return Err(format!(
            "failed to construct FQDN from pod hostname and cluster domain, FQDN {fqdn} is too \
             long ({MAX_POD_FQDN_LEN} characters is the max, {} characters requested)",
            fqdn.len()
        ));
    }
    Ok(fqdn)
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

/// Exact-equality test helper matching the default
/// [`PodRuntime::sandbox_matches_handler`] rule (`None` matches only `""`;
/// `Some(recorded)` must equal `required_handler`).
#[cfg(test)]
pub(crate) fn sandbox_matches_required_handler(
    sandbox: &SandboxInfo,
    required_handler: &str,
) -> bool {
    match sandbox.runtime_handler.as_deref() {
        None => required_handler.is_empty(),
        Some(recorded) => recorded == required_handler,
    }
}

/// `true` when the runtime proves the sandbox runs in a pod user namespace
/// with an isolating mapping ([`SandboxInfo::user_namespace`] or
/// [`SandboxInfo::user_ns`]).
fn sandbox_has_user_namespace(s: &SandboxInfo) -> bool {
    s.user_namespace
        .as_ref()
        .is_some_and(crate::runtime::UserNamespaceMapping::is_valid)
        || s.user_ns.is_some_and(|u| u.to_user_namespace().is_valid())
}

/// Returns `true` iff a post-create sandbox observation positively confirms
/// that a stale/unusable sandbox is present (`!ready`, handler mismatch, or
/// missing required user namespace) and should therefore be torn down via
/// [`Worker::release_stale_sandbox`].
///
/// Returns `false` for:
/// - `Ok(None)`: no sandbox exists;
/// - `Ok(Some(s))` when `s.ready`, its handler matches, and any required user
///   namespace is present (e.g. a healthy matching sandbox raced into existence
///   before a transient post-create observation error — retried through the
///   existing adoption checks);
/// - `Err(_)`: an inconclusive observation must never destroy a potentially
///   healthy pod.
fn post_create_sandbox_confirmed_stale_with(
    observed: &Result<Option<SandboxInfo>>,
    required_handler: &str,
    userns_required: bool,
    matches: impl FnOnce(&SandboxInfo, &str) -> bool,
) -> bool {
    matches!(
        observed,
        Ok(Some(s))
            if !s.ready
                || !matches(s, required_handler)
                || (userns_required && !sandbox_has_user_namespace(s))
    )
}

#[cfg(test)]
fn post_create_sandbox_confirmed_stale(
    observed: &Result<Option<SandboxInfo>>,
    required_handler: &str,
) -> bool {
    post_create_sandbox_confirmed_stale_with(
        observed,
        required_handler,
        false,
        sandbox_matches_required_handler,
    )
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

/// F-119: a container whose `StartContainer` call failed although the
/// runtime may have started it (the reply was lost: the adapter's receive
/// timeout, or a runtime restart between commit and reply). Kept until the
/// runtime reports that incarnation running (then it is confirmed as
/// started, see [`Worker::confirm_lost_starts`]) or no longer `Created`.
#[derive(Debug)]
struct UnconfirmedStart {
    /// The spec image it was created from (`started_image` on success).
    image: String,
    /// Resources it was created with (`None` for an ephemeral container,
    /// which has no allocation).
    alloc: Option<ContainerAlloc>,
}

/// Snapshot of inputs that affect disk-materialised pod volumes. When unchanged
/// on a periodic 60s refresh tick (and no SA token refresh is due), the worker
/// skips payload cloning and `spawn_blocking(|| vols.setup(...))`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct VolumeRefreshStamp {
    source_revs: Vec<(SourceKey, u64)>,
    downward_labels: Option<BTreeMap<String, String>>,
    downward_annotations: Option<BTreeMap<String, String>>,
    pod_ips: Vec<String>,
    host_ip: String,
    pod_generation: i64,
}

/// Notifies `node_status_loop` only when the active CSI `volumes_in_use` list
/// actually changed, avoiding spurious node-status wakes on non-CSI pods.
fn notify_volumes_if_changed<E: KubeletEnv>(sh: &Shared<E>, before: &[String]) {
    if sh.deps.volumes.volumes_in_use() != before {
        sh.volumes_changed.notify_one();
    }
}

/// RAII guard releasing a pod's `VolumeSourceCache` references when its worker
/// task exits (whether by normal completion, rejection, or shutdown).
struct VolumeCachePodGuard<E: KubeletEnv> {
    sh: Arc<Shared<E>>,
    uid: String,
}

impl<E: KubeletEnv> Drop for VolumeCachePodGuard<E> {
    fn drop(&mut self) {
        self.sh.volume_cache.release_pod(&self.uid);
    }
}

/// F340-R5-7 (coordinator r6 (B)): one container's effective attempt
/// ([`PodWorker::effective`]): what is scheduled, rendered and counted for
/// the phase.
#[derive(Clone, Debug, Default)]
struct Effective {
    /// The newest applicable attempt.
    current: Option<ContainerInfo>,
    /// The attempt before it (`lastState`).
    previous: Option<ContainerInfo>,
    /// `current` is the journal's record: the runtime lists no incarnation
    /// of the container, or only an older one.
    from_journal: bool,
    /// `current` is the kubelet's final decision on the listed attempt
    /// (F340-R4-12 / R5-6).
    decided: bool,
    /// `current` renders as observed: a runtime record, a durable real
    /// exit or a decision — never a recovery guess, a held seed or a
    /// published hint (those render from the published status).
    renderable: bool,
}

/// Coordinator r6 (C): what this worker does next with one container
/// ([`PodWorker::next_action`]).
#[derive(Clone, Debug)]
enum Next {
    /// Nothing is recorded of it: its first start.
    Start,
    /// Running: nothing to do.
    Keep,
    /// A never-started record (`Created`, or a definitely unstarted
    /// intent): started again as the same attempt.
    Retry(ContainerInfo),
    /// Exited, and its restart policy or an owed replacement runs it again.
    Restart(ContainerInfo),
    /// In the CRI unknown state: stopped before anything else.
    StopUnknown(ContainerInfo),
    /// Not run again: its history is uncertain ([`PodWorker::held`]).
    Held,
    /// Exited for good.
    Done,
}

/// F-312: a container whose create or start the runtime refused is not
/// tried again before `at`. The runtime events of that attempt (create,
/// remove) wake the worker at once, so pacing by the wake-up delay alone
/// retried it in a tight loop; every sync now waits the gate out.
#[derive(Clone, Copy, Debug)]
struct RetryGate {
    at: Instant,
    /// Report a failed start as `CrashLoopBackOff` during the delay.
    report_backoff: bool,
    /// The `BackOff` event of this gate was recorded.
    reported: bool,
}

/// F-349: the `preStop` hooks this worker already dispatched, by runtime
/// container ID, shared by every graceful kill of the worker: the
/// termination's attempts (retries after a failed inventory or stop,
/// replacements for a shorter grace), image / probe restarts,
/// restart-required resizes and stale-sandbox teardown. A hook is claimed
/// atomically (`compare_exchange`) right before it is dispatched, so it runs
/// at most once per container incarnation, also against a dropped attempt's
/// task still being polled and across a failed restart stop handed over to
/// the termination. A new container ID gets its own hook; entries of
/// incarnations a successful listing no longer shows are pruned
/// ([`Self::retain`]).
#[derive(Debug, Default)]
struct KillMarks(std::sync::Mutex<HashMap<String, Arc<AtomicBool>>>);

/// Upper bound of a kill grace measured on the monotonic clock (a larger
/// API grace waits the same, practically forever, and `Instant` arithmetic
/// cannot overflow). F-332 owns the grace arithmetic's overflow handling.
const MAX_KILL_GRACE: Duration = Duration::from_secs(10 * 365 * 24 * 3600);

impl KillMarks {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<AtomicBool>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Claims the `preStop` hook of `id`: `true` once per incarnation.
    fn claim_hook(&self, id: &str) -> bool {
        let claimed = Arc::clone(self.lock().entry(id.to_owned()).or_default());
        claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Forgets every incarnation a successful listing (`live`) no longer
    /// shows: it is gone and cannot run a hook again.
    fn retain(&self, live: &[ContainerInfo]) {
        self.lock().retain(|id, _| live.iter().any(|c| c.id == *id));
    }
}
#[derive(Debug, Default)]
struct PodState {
    /// F-340: the pod's container journal ([`crate::container_journal`]),
    /// by container name: loaded and seeded from the published status
    /// before anything else ([`Worker::ensure_journal`]), advanced from
    /// runtime records, written before every start and stop.
    journal: BTreeMap<String, Entry>,
    /// F-340: [`Self::journal`] is loaded, seeded and durably written.
    journal_ready: bool,
    /// F340-R4-6: the journal was loaded (and seeded) but not yet durably
    /// written: a retry keeps it.
    journal_loaded: bool,
    /// F-340: held containers already reported (`ContainerHistoryUnknown`).
    held_reported: HashSet<String>,
    /// F-340 full wipe ([`Worker::total_loss`]): one-shot containers whose
    /// published status was set aside; they start as never run (attempt
    /// from the log count only, as upstream `calcRestartCountByLogDir`).
    wiped: HashSet<String>,
    /// F-304: admission is deferred until the pods admitted before a kubelet
    /// restart are reconciled ([`AdmitError::Deferred`]); the event is
    /// recorded once per deferral.
    admit_deferred: bool,
    /// Last `compute_pod_status` result of [`Worker::write_status`], reused
    /// while the pod object and the status input are unchanged.
    status_memo: PodStatusMemo,
    start_time: Option<Time>,
    sandbox_ready_since: Option<Instant>,
    /// Delay for the next loss of a ready sandbox. Independent of setup
    /// retries, which reset as soon as creation succeeds.
    sandbox_loss_delay: Duration,
    /// Applies only to creation. A failed cleanup must still retry promptly.
    sandbox_recreate_at: Option<Instant>,
    sandbox_attempted: bool,
    /// F-340 (upstream `computePodActions`): the last sandbox decision was
    /// not to create one ([`Worker::sandbox_not_recreated`]).
    sandbox_withheld: bool,
    sandbox_retry_at: Option<Instant>,
    /// Consecutive "not ready yet" retries ([`not_ready_retry_delay`]):
    /// reset once the sandbox is ready and on every container start.
    not_ready_attempts: u32,
    /// The Pod's resolved `RuntimeClass` handler (`""` = default), cached
    /// when the sandbox is created / adopted: scopes [`PodRuntime::pod_sandbox`]
    /// observation to its backend and is re-validated against every later Ready
    /// observation ([`Worker::reconcile_sandbox`]).
    runtime_handler: Option<String>,
    pod_ips: Vec<String>,
    volumes: Option<PodVolumes>,
    /// Materialised per-pod `/etc/resolv.conf` `(host_path, pinned_handle)`.
    resolv_conf: Option<(PathBuf, VolumeHandle)>,
    /// Materialised per-pod `/etc/hosts` `(host_path, pinned_handle)`.
    etc_hosts: Option<(PathBuf, VolumeHandle)>,
    /// Pod IPs `etc_hosts` was rendered for: a re-created sandbox with new
    /// IPs re-renders it instead of serving stale entries.
    etc_hosts_ips: Option<Vec<String>>,
    /// Sources **as materialised** by the last successful `vols.setup`
    /// (token refresh deadlines included): a freshly fetched token only
    /// lands here once it is on disk.
    sources: Option<Arc<VolumeSources>>,
    /// ConfigMaps / Secrets must be re-read before the next container
    /// config is built (tokens are kept: they are only refreshed together
    /// with their materialisation).
    sources_stale: bool,
    waiting: HashMap<String, (String, String)>,
    /// Containers whose [`Self::waiting`] reason was set by an `image`
    /// volume that could not be pulled (cleared once every image volume
    /// resolved).
    image_volume_waiting: HashSet<String>,
    /// Final termination messages by runtime container id (an exited
    /// incarnation's file / log tail never changes once read).
    term_messages: HashMap<String, String>,
    /// The volume mount shadowing `terminationMessagePath`, by incarnation
    /// file name (`<container>.<attempt>`), recorded when its config was
    /// built (the kubelet then skipped its own termination-message bind).
    term_sources: HashMap<String, TermVolume>,
    /// When a log-fallback message was first read while the runtime still
    /// drained the container's output, by runtime container id.
    term_drain_since: HashMap<String, Instant>,
    /// Set (per status write) while a termination message is not final yet:
    /// a terminal phase is not published meanwhile (bounded by
    /// [`TERM_LOG_DRAIN_WAIT`]).
    term_pending: bool,
    image_ids: HashMap<String, String>,
    /// Effective Linux container user reported in `containerStatuses[].user`.
    container_users: HashMap<String, v1::ContainerUser>,
    post_started: HashSet<String>,
    /// Starts whose reply was lost, by runtime container id (F-119).
    unconfirmed_starts: HashMap<String, UnconfirmedStart>,
    reported_backoff: HashSet<String>,
    pull_failed_at: HashMap<String, Instant>,
    /// F-312: containers whose last create or start the runtime refused,
    /// by name ([`RetryGate`]).
    container_retry: HashMap<String, RetryGate>,
    initialized: bool,
    adopted: bool,
    /// F-330: the adoption evidence (images, owed restarts) was read from
    /// the API status before this worker published any status
    /// ([`Worker::capture_evidence`]).
    evidence_captured: bool,
    /// F-330: a status computed by this worker reached a terminal phase
    /// (published or still waiting for a final termination message): no
    /// container is started any more (upstream `syncPod` returns before
    /// `SyncPod` on a terminal phase, `kubelet.go:2121-2123`).
    starts_blocked: bool,
    /// F-330 r3/r4: the pod's record, log and volume removal waits until
    /// its final outcome is durable — recorded locally
    /// ([`Worker::record_final_outcome`]) or delivered — ([`Worker::finish`]);
    /// the UID stays [`WorkerStage::Stopped`] meanwhile.
    removal_deferred: bool,
    /// F-330 r4 (R3-2, R3-9): the final outcome is in the per-pod record
    /// (written this run, or replayed at start): the local status is final
    /// and no longer regenerated.
    final_recorded: bool,
    /// F-330 r3: the eviction checkpoint is released once the terminal
    /// status is delivered ([`Worker::finish`]).
    eviction_ckpt_deferred: bool,
    /// [`Worker::status_pod`] cache: (pod it was derived from, local status
    /// version, derived pod).
    status_pod: Option<(Arc<PodObj>, u64, Arc<PodObj>)>,
    failed: Option<(String, String)>,
    terminal: bool,
    /// The API already recorded a terminal phase when this worker started:
    /// nothing is (re)started and the recorded status is preserved.
    recorded_terminal: bool,
    /// `rt.remove_sandbox(&self.uid)` has already succeeded for this pod
    /// (skipped for completed pods until the pod itself is deleted so
    /// `pods/log` can still serve exited container logs).
    sandbox_removed: bool,
    /// `<log_root>/<ns>_<name>_<uid>` has already been removed on pod deletion.
    logs_removed: bool,
    /// [`PodRuntime::release_container_filesystems`] already succeeded for
    /// this completed pod (overlay rootfs + upper layers released while the
    /// stopped sandbox, container records and logs are retained).
    rootfs_released: bool,
    next_wake: Option<Duration>,
    /// Next periodic rematerialisation of mutable volumes.
    volumes_refresh_at: Option<Instant>,
    /// rc17 audit2 RC16FC-02-B: a fresh worker of a running pod whose claim
    /// waits refreshed its independent projections: they keep their own
    /// deadlines (token refresh, periodic), independent of the sandbox
    /// back-off, until a full volume setup succeeds.
    waiting_projections: bool,
    /// Mount-time CSI node expansion ([`crate::volume_expansion`]) still
    /// owed after the last fresh volume setup: the sandbox (and so every
    /// container) waits for it, like upstream's uncertain mount.
    mount_expansion_pending: bool,
    /// Per published claim volume (pod volume name, PV UID, claim UID):
    /// node-local expansion memory of the current publication (size
    /// applied on this node, terminal outcomes, final errors); reset by
    /// every fresh volume setup, stale keys dropped on every pass.
    expansion: HashMap<ExpansionKey, NodeExpansionMemo>,
    /// Per pod volume: last online node-expansion error reported (an
    /// unchanged error is not re-recorded on every refresh).
    expansion_error: HashMap<String, String>,
    /// Back-off after a failed bound-token refresh (`None` = no failure).
    token_retry: Option<(Instant, Duration)>,
    /// Back-off after an isolated CSI refresh error (`None` = no failure).
    /// Always advanced with post-await completion time on every failed attempt
    /// and cleared once healthy (PR52-A2-04-R2-02).
    csi_refresh_retry: Option<(Instant, Duration)>,
    /// Containers killed by a failed liveness / startup probe (restarted
    /// unless `restartPolicy: Never`, whatever their exit code).
    probe_killed: HashSet<String>,
    /// Containers killed because their spec changed (restarted regardless of policy).
    spec_changed: HashSet<String>,
    /// F-303: adopted running containers whose requested `Localhost`
    /// `AppArmor` confinement is not verified yet (no probes until it is).
    confinement_pending: HashSet<String>,
    /// F-303: adopted running containers that are not (provably) confined
    /// as requested, with why: killed and replaced through a confined create.
    confinement_failed: HashMap<String, String>,
    /// F-303: failed attempts to read a pending container's confinement
    /// (it is stopped after [`CONFINEMENT_TRIES`]).
    confinement_tries: HashMap<String, u8>,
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
    /// Terminated for a graceful node shutdown or a drain, with this grace.
    node_shutdown_grace: Option<(Duration, crate::node_shutdown::LeaveMode)>,
    /// The smallest node-shutdown / drain grace requested for this pod
    /// (also for an evicted pod, whose outcome stays the eviction).
    shutdown_grace: Option<Duration>,
    /// F-349: `preStop` hooks dispatched by any graceful kill of this
    /// worker, per container ID.
    kill_marks: Arc<KillMarks>,
    /// F-349: the effective grace of the kill attempt in flight or last
    /// failed (`None` once a kill succeeded). A strictly shorter one
    /// interrupts the inventory back-off for one prompt attempt.
    kill_pending: Option<Duration>,
    /// F-349: a node-shutdown / drain kill request was consumed since the
    /// current kill attempt was dispatched: a failed kill gets one prompt
    /// retry even when its effective grace is unchanged (upstream queues
    /// the new kill, `pod_workers.go:988-1003,1240-1248,1550-1565`).
    kill_requested: bool,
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
    /// Fingerprint of the last materialised volume inputs (skip unchanged 60s refreshes).
    volume_refresh_stamp: Option<VolumeRefreshStamp>,
    /// Set during `sync_pod` whenever a container is created, started, stopped,
    /// killed, or removed so `write_status` re-reads container state only when needed.
    containers_mutated: bool,
    /// `true` after a clean sync when the pod is healthy, Ready, and Running
    /// (eligible for steady-state [`defaults::STEADY_POD_RESYNC`] when PLEG is active).
    steady_running: bool,
}

impl PodState {
    /// Releases heavy ConfigMap / Secret / ClusterTrustBundle payload maps from
    /// [`Self::sources`] once volumes have been materialised and container
    /// environments resolved, keeping only lightweight steady-state metadata
    /// (`tokens`, `token_lifetimes`, `claims`, `pod_certificates`, `images`).
    fn release_source_payloads(&mut self) {
        if let Some(s) = self.sources.as_mut() {
            if Arc::make_mut(s).clear_payloads() {
                self.sources_stale = true;
            }
        }
    }

    /// Drops state that is no longer needed once containers are stopped and
    /// volume handles are being torn down, while keeping fields a cleanup retry
    /// (such as `write_terminating_status`) may still read.
    fn clear_for_cleanup(&mut self) {
        self.volumes = None;
        self.volume_refresh_stamp = None;
        self.resolv_conf = None;
        self.etc_hosts = None;
        self.etc_hosts_ips = None;
        self.sources = None;
        self.sources_stale = false;
        self.waiting = HashMap::new();
        self.image_volume_waiting = HashSet::new();
        self.term_sources = HashMap::new();
        self.container_users = HashMap::new();
        self.post_started = HashSet::new();
        self.unconfirmed_starts = HashMap::new();
        self.reported_backoff = HashSet::new();
        self.pull_failed_at = HashMap::new();
        self.expansion = HashMap::new();
        self.expansion_error = HashMap::new();
        self.probe_killed = HashSet::new();
        self.spec_changed = HashSet::new();
        self.pid_targets = HashMap::new();
        self.target_warned = HashSet::new();
    }

    /// Releases all non-essential per-pod allocations upon entering
    /// [`Worker::finish`], keeping only the completion/deletion flags
    /// (`sandbox_removed`, `logs_removed`, `rootfs_released`, `terminal`,
    /// `recorded_terminal`) that `finish()` still needs.
    fn clear_for_finish(&mut self) {
        self.clear_for_cleanup();
        self.status_memo = PodStatusMemo::default();
        self.runtime_handler = None;
        self.pod_ips = Vec::new();
        self.term_messages = HashMap::new();
        self.term_drain_since = HashMap::new();
        self.image_ids = HashMap::new();
        self.started_image = HashMap::new();
        self.alloc = None;
        self.pod_alloc = None;
        self.resize_pending = None;
        self.resize_in_progress = None;
        self.evicted = None;
        self.failed = None;
    }
}

/// `true` if `c` references any ConfigMap or Secret via `env` or `envFrom`.
fn container_uses_env_sources(c: &v1::Container) -> bool {
    c.env_from
        .iter()
        .any(|ef| ef.config_map_ref.is_some() || ef.secret_ref.is_some())
        || c.env.iter().any(|e| {
            e.value_from
                .as_ref()
                .is_some_and(|vf| vf.config_map_key_ref.is_some() || vf.secret_key_ref.is_some())
        })
}

enum Outcome {
    Continue,
    Terminate,
}

/// Result of [`Worker::ensure_image`].
enum ImageOutcome {
    /// Image available to this pod, with the registry credential the pull
    /// authenticates with ([`ContainerConfig::pull_auth`]).
    /// Boxed: a credential makes it far larger than the other variants.
    Ready(Box<(ImageRef, Option<RegistryAuth>)>),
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

/// Upstream `pkg/kubelet/lifecycle/predicate.go:137` rejection message when
/// `metadata.labels["kubernetes.io/os"]` does not match the node OS.
const MSG_POD_OS_SELECTOR_MISMATCH: &str =
    "Failed to admit pod as the `kubernetes.io/os` label doesn't match node label";

/// Upstream `pkg/kubelet/lifecycle/predicate.go:144` rejection message when
/// `spec.os.name` does not match the node OS.
const MSG_POD_OS_NOT_SUPPORTED: &str = "Failed to admit pod as the OS field doesn't match node OS";

/// Evaluates kubelet pod-OS admission predicates before a pod may create any
/// sandbox or container.
///
/// Mirrors upstream `pkg/kubelet/lifecycle/predicate.go:133-146,275-305`
/// (`predicateAdmitHandler.Admit`, `rejectPodAdmissionBasedOnOSSelector`,
/// `rejectPodAdmissionBasedOnOSField`).
pub(crate) fn admit_pod(pod: &v1::Pod) -> std::result::Result<(), (&'static str, &'static str)> {
    if pod
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(crate::node::labels::OS))
        .is_some_and(|os_label| os_label != crate::node::NODE_OS)
    {
        return Err((
            reason::POD_OS_SELECTOR_NODE_LABEL_DOES_NOT_MATCH,
            MSG_POD_OS_SELECTOR_MISMATCH,
        ));
    }
    if pod
        .spec
        .os
        .as_deref()
        .is_some_and(|pod_os| pod_os.name != crate::node::NODE_OS)
    {
        return Err((reason::POD_OS_NOT_SUPPORTED, MSG_POD_OS_NOT_SUPPORTED));
    }
    Ok(())
}

/// What [`Worker::refresh`] takes from the latest [`PodUpdate`].
struct PulledUpdate {
    source: crate::eviction::PodSource,
    removed: bool,
    /// The new API pod: same UID and a different object than `api_pod`.
    pod: Option<Arc<PodObj>>,
}

/// Marks the latest [`PodUpdate`] seen and extracts what changed relative
/// to the worker's current `api_pod`. Reads it under the channel borrow: no
/// `PodUpdate` clone, and the pod `Arc` is only cloned when it changed.
fn pull_update(
    rx: &mut watch::Receiver<PodUpdate>,
    uid: &str,
    api_pod: &Arc<PodObj>,
) -> PulledUpdate {
    let u = rx.borrow_and_update();
    let changed = u.pod.metadata.uid == uid && !Arc::ptr_eq(&u.pod, api_pod);
    PulledUpdate {
        source: u.source,
        removed: u.removed,
        pod: changed.then(|| Arc::clone(&u.pod)),
    }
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
    let _vol_cache_guard = VolumeCachePodGuard {
        sh: Arc::clone(&sh),
        uid: uid.clone(),
    };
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

    /// Runs a blocking closure off the async runtime, cancelling the await
    /// promptly when kubelet shutdown is signalled (`None` on shutdown).
    ///
    /// Dropping the `JoinHandle` detaches the blocking thread without
    /// interrupting any synchronous journal write; when the underlying
    /// [`VolumeManager`] honours [`VolumeManager::shutdown`], the blocking
    /// wait itself unblocks immediately too.
    async fn spawn_blocking_cancellable<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Option<std::result::Result<T, tokio::task::JoinError>> {
        let mut stop = self.shutdown.clone();
        if *stop.borrow() {
            return None;
        }
        let handle = tokio::task::spawn_blocking(f);
        tokio::select! {
            biased;
            _ = stop.changed() => None,
            res = handle => Some(res),
        }
    }

    /// Pulls the latest desired state. A pod the API reports `Succeeded` /
    /// `Failed` (upstream `pod_workers.go`: terminal is terminal, e.g. a Job
    /// finished before a kubelet restart, or a pod marked failed while it
    /// waited behind its same-name predecessor) never (re)starts anything:
    /// it only cleans up and keeps the recorded status.
    fn refresh(&mut self) {
        let u = pull_update(&mut self.rx, &self.uid, &self.api_pod);
        self.source = u.source;
        if let Some(pod) = u.pod {
            let ephemeral_appended =
                pod.spec.ephemeral_containers.len() > self.api_pod.spec.ephemeral_containers.len();
            self.api_pod = pod;
            self.reproject();
            if ephemeral_appended {
                // A newly used volume can have no projection revisions yet.
                self.st.volume_refresh_stamp = None;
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

    fn is_deleting(&self) -> bool {
        self.removed || self.pod.metadata.deletion_timestamp.is_some()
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
    /// Resource fit, then upstream `appArmorAdmitHandler` (F-286). A pod
    /// that fits but fails `AppArmor` admission never counts against other
    /// pods: its allocation is deactivated here.
    fn admit_fit_and_apparmor(&self) -> std::result::Result<PodAlloc, AdmitError> {
        let alloc = self
            .sh
            .alloc
            .add_pod_with_devices(&self.api_pod, self.sh.devices.as_ref())?;
        match crate::apparmor::admit(&self.api_pod, self.sh.apparmor_host) {
            Ok(()) => Ok(alloc),
            Err((reason, message)) => {
                self.sh.alloc.deactivate(&self.uid);
                Err(AdmitError::Rejected(crate::allocation::Rejection {
                    reason,
                    message,
                }))
            }
        }
    }

    /// Upstream device-manager admit handler (F-300), after the fit: a pod
    /// whose plugin devices cannot be allocated never counts against other
    /// pods. The allocation is checkpointed before this returns `Ok`.
    async fn admit_resources(&self) -> std::result::Result<PodAlloc, AdmitError> {
        let Some(dm) = &self.sh.devices else {
            return self.admit_fit_and_apparmor();
        };
        let admission = dm.begin_admission(&self.api_pod).await;
        let alloc = self.admit_fit_and_apparmor()?;
        let unknown = dm.unknown_requests(&self.api_pod);
        if !unknown.is_empty() {
            let node = Box::pin(self.sh.deps.client.get_typed::<crate::api::NodeObj>(
                &self.sh.ctx,
                NamespaceScope::Cluster,
                &self.sh.config.node_name,
                &GetOptions::default(),
            ))
            .await
            .map_err(|e| AdmitError::Persist(format!("read node device capacity: {e}")))?;
            if let Some(name) = unknown.into_iter().find(|name| {
                node.0
                    .status
                    .allocatable
                    .as_ref()
                    .and_then(|m| m.get(*name))
                    .is_some_and(|q| q.as_milli_i64() == Some(0))
            }) {
                self.sh.alloc.deactivate(&self.uid);
                return Err(AdmitError::Rejected(crate::allocation::Rejection {
                    reason: crate::devices::REASON_UNEXPECTED_ADMISSION.to_owned(),
                    message: format!("node reports no allocatable {name}"),
                }));
            }
        }
        match Box::pin(admission.allocate()).await {
            Ok(()) => Ok(alloc),
            Err(crate::devices::DeviceAdmitError::Rejected(reason, message)) => {
                self.sh.alloc.deactivate(&self.uid);
                Err(AdmitError::Rejected(crate::allocation::Rejection {
                    reason,
                    message,
                }))
            }
            Err(crate::devices::DeviceAdmitError::Persist(msg)) => Err(AdmitError::Persist(msg)),
        }
    }

    async fn admit(&mut self) {
        if self.should_terminate() {
            return;
        }
        let verdict = if self.sh.node_shutdown.is_active() {
            // Upstream `nodeshutdown` admit handler.
            Err(AdmitError::Rejected(crate::allocation::Rejection {
                reason: crate::node_shutdown::ADMIT_REASON.to_owned(),
                message: self.sh.node_shutdown.admit_message().to_owned(),
            }))
        } else {
            match self
                .sh
                .eviction
                .admit_with_source(&self.api_pod, self.source)
            {
                Ok(()) => Box::pin(self.admit_resources()).await,
                Err(r) => Err(AdmitError::Rejected(r)),
            }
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
            Err(AdmitError::Deferred(r)) => {
                if !self.st.admit_deferred {
                    self.st.admit_deferred = true;
                    let msg = format!(
                        "admission deferred until the pods admitted before the kubelet restart are reconciled: {}",
                        r.message
                    );
                    self.record("", EventType::Warning, reason::FAILED_SYNC, &msg)
                        .await;
                }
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
        self.check_node_shutdown();
        if self.st.evicted.is_some() || self.st.terminal || self.st.node_shutdown_grace.is_some() {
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

    /// Picks up a graceful-node-shutdown termination (upstream
    /// `nodeshutdown` `killPodFunc`): `Failed` / `Terminated` with a
    /// `DisruptionTarget`, killed with the group-capped grace. An evicted
    /// pod keeps its eviction outcome but its kill still takes a shorter
    /// shutdown grace (upstream `pod_workers.go:1014-1029`), and so does a
    /// terminal pod still tearing down (native sidecars of a finished Job:
    /// the shutdown manager only asks workers that have not terminated),
    /// keeping its result (upstream `nodeshutdown_manager.go:150-163`).
    fn check_node_shutdown(&mut self) {
        let Some((grace, mode)) = self.sh.node_shutdown.take_kill(&self.uid) else {
            return;
        };
        self.st.kill_requested = true;
        self.mark_node_shutdown(grace, mode);
    }

    /// Records a node-shutdown kill: its grace lowers the kill grace
    /// ([`Self::kill_grace`]); it becomes this pod's outcome (`Failed` /
    /// [`crate::node_shutdown::POD_REASON`], `DisruptionTarget`) unless the
    /// pod was already evicted, shut down or terminal.
    fn mark_node_shutdown(&mut self, grace: Duration, mode: crate::node_shutdown::LeaveMode) {
        self.st.shutdown_grace = Some(self.st.shutdown_grace.map_or(grace, |g| g.min(grace)));
        if self.st.node_shutdown_grace.is_some() || self.st.evicted.is_some() || self.st.terminal {
            return;
        }
        self.st.failed = Some((
            crate::node_shutdown::POD_REASON.to_owned(),
            mode.pod_message().to_owned(),
        ));
        self.st.node_shutdown_grace = Some((grace, mode));
    }

    /// F-349: the effective grace of a kill attempt, computed when it is
    /// dispatched (upstream `calculateEffectiveGracePeriod` /
    /// `killPodOptions`, `pod_workers.go:1000-1039`): the minimum of the
    /// present inputs, each kept independently — the latest pod update's
    /// `deletionGracePeriodSeconds` (else the spec's), the eviction override
    /// and the node-shutdown override (the group grace capped by the SPEC
    /// grace, never by a DELETE's, `nodeshutdown_manager.go:150-159`).
    fn kill_grace(&self) -> Duration {
        let mut g = pod_grace(&self.pod);
        if let Some(ev) = &self.st.evicted {
            g = g.min(ev.grace);
        }
        if let Some(s) = self.st.shutdown_grace {
            g = g.min(s);
        }
        g.min(MAX_KILL_GRACE)
    }

    /// Drains the queued pod update and node-shutdown requests: `true` when
    /// the effective grace ([`Self::kill_grace`]) is now strictly shorter
    /// than `current`, whatever time was already spent (upstream compares
    /// durations, `pod_workers.go:933-939,1009-1039`).
    fn grace_shortened(&mut self, current: Duration) -> bool {
        self.refresh();
        self.check_node_shutdown();
        self.kill_grace() < current
    }

    /// F-349: whether a failed kill skips the rest of its back-off for one
    /// prompt attempt: a node-shutdown / drain request consumed since it
    /// was dispatched (even with an unchanged effective grace), or an
    /// effective grace now strictly shorter than its own (upstream queues
    /// the new kill at once, `pod_workers.go:988-1003,1240-1248,
    /// 1550-1565`). Each request counts once and the back-off still grows,
    /// so repeated failures and ordinary wake-ups never spin.
    fn kill_retry_now(&mut self) -> bool {
        let Some(g) = self.st.kill_pending else {
            return false;
        };
        std::mem::take(&mut self.st.kill_requested) || self.kill_grace() < g
    }

    /// One kill attempt of the termination (upstream `SyncTerminatingPod`
    /// → `killPod`, `kubelet.go:2374-2387`), retried with back-off by
    /// [`Self::terminate`]. Lists the pod's containers, then, after that
    /// inventory succeeded, drains the queued pod update and node-shutdown
    /// requests and dispatches the kill with the effective grace computed
    /// now ([`Self::kill_grace`]). The pending inventory and the running
    /// kill record their effective grace; a pod update or shutdown request
    /// making it strictly shorter drops them and starts a replacement: a
    /// new inventory, then dispatch with the grace computed then (upstream
    /// cancels a terminating pod's sync for a shorter grace,
    /// `pod_workers.go:933-939`).
    /// A node shutdown also becomes the outcome of a pod it reaches this way
    /// (`Failed` / `DisruptionTarget`, applied after termination).
    ///
    /// As upstream, every attempt gets the current full effective grace: a
    /// retry is not charged the time earlier attempts spent. A container's
    /// `preStop` runs at most once ([`KillMarks`]); its hook, turn-wait and
    /// stop budget starts when that container's kill task runs ([`Stop`];
    /// events are queued, never awaited), and the hook's time is deducted
    /// from its stop grace (`kuberuntime_container.go:889-915`).
    /// An explicit zero grace runs no hook; every stop still gets at least
    /// [`defaults::MIN_SIDECAR_GRACE`].
    async fn kill_attempt(&mut self, host: &str) -> bool {
        let sh = Arc::clone(&self.sh);
        let wake = Arc::clone(&self.wake);
        let marks = Arc::clone(&self.st.kill_marks);
        let uid = self.uid.clone();
        let mut updates = true;
        loop {
            let mut current = self.kill_grace();
            self.st.kill_pending = Some(current);
            self.st.kill_requested = false;
            let mut listing = Box::pin(sh.deps.runtime.list_containers(Some(&uid)));
            let list = loop {
                if self.shutting_down() {
                    return false;
                }
                let notified = wake.notified();
                tokio::select! {
                    biased;
                    _ = self.shutdown.changed() => return false,
                    r = &mut listing => match r {
                        Ok(list) => break list,
                        Err(_) => return false,
                    },
                    () = notified => {}
                    r = self.rx.changed(), if updates => updates = r.is_ok(),
                }
                if self.grace_shortened(current) {
                    // The replacement inventory serves the requests
                    // consumed so far.
                    current = self.kill_grace();
                    self.st.kill_pending = Some(current);
                    self.st.kill_requested = false;
                    listing = Box::pin(sh.deps.runtime.list_containers(Some(&uid)));
                }
            };
            marks.retain(&list);
            self.refresh();
            self.check_node_shutdown();
            let pod = Arc::clone(&self.pod);
            let grace = self.kill_grace();
            self.st.kill_pending = Some(grace);
            self.st.kill_requested = false;
            let mode = KillMode::Graceful {
                grace,
                hooks: !grace.is_zero(),
            };
            let mut kill = Box::pin(kill_listed(&sh, &pod, list, mode, host, Some(&marks)));
            loop {
                if self.shutting_down() {
                    return false;
                }
                let notified = wake.notified();
                tokio::select! {
                    biased;
                    _ = self.shutdown.changed() => return false,
                    ok = &mut kill => {
                        if ok {
                            self.st.kill_pending = None;
                        }
                        return ok;
                    }
                    () = notified => {}
                    r = self.rx.changed(), if updates => updates = r.is_ok(),
                }
                if self.grace_shortened(grace) {
                    break;
                }
            }
        }
    }

    /// The kubelet-initiated disruption of this pod (eviction or node
    /// shutdown): its `DisruptionTarget` message and kill grace.
    fn kubelet_disruption(&self) -> Option<(&str, Duration)> {
        if let Some(ev) = &self.st.evicted {
            return Some((ev.message.as_str(), ev.grace));
        }
        self.st
            .node_shutdown_grace
            .map(|(g, mode)| (mode.pod_message(), g))
    }

    fn should_terminate(&self) -> bool {
        self.is_deleting() || self.st.terminal || self.st.failed.is_some()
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

    #[allow(clippy::cognitive_complexity)]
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
        // F-330 r4: a final outcome recorded before a kubelet restart.
        self.replay_final_outcome();
        // F-307: a pod admitted before a kubelet restart re-claims its host
        // ports now, before (or without: a terminal pod is only torn down)
        // re-admission, so no new pod takes them before its cleanup.
        self.sh.alloc.reclaim_host_ports(&self.api_pod);
        // A node-shutdown drain that reached this pod while it was gated
        // (upstream: an admitted pod, killed by `killPodFunc`) terminates it
        // as a shutdown kill, not as an admission rejection.
        self.check_node_shutdown();
        if !self.should_terminate() {
            // Upstream `nodeshutdown` admit handler → `rejectPod`: a pod that
            // arrives while the node shuts down is reported `Failed` /
            // `NodeShutdown` straight away. It never started, so nothing
            // waits for the runtime (busy stopping the drained pods) before
            // its status is written.
            let first = if self.sh.node_shutdown.is_active() {
                Err((
                    crate::node_shutdown::ADMIT_REASON,
                    self.sh.node_shutdown.admit_message().to_owned(),
                ))
            } else {
                admit_pod(&self.pod).map_err(|(why, msg)| (why, msg.to_owned()))
            };
            let rejected = first.and_then(|()| {
                // Upstream `sysctl.patternAllowlist` admit handler.
                crate::sysctl::admit(&self.pod, &self.sh.config.allowed_unsafe_sysctls)
                    .map_err(|msg| (crate::sysctl::FORBIDDEN_REASON, msg))
            });
            if let Err((why, msg)) = rejected {
                Box::pin(self.handle_os_rejection(why, &msg)).await;
                return;
            }
        }
        self.resume_eviction();
        self.admit().await;
        self.sh.registry.set_stage(&self.uid, WorkerStage::Syncing);
        let resync = self.sh.config.pod_resync;
        loop {
            if self.shutting_down() {
                return;
            }
            self.refresh();
            self.check_eviction().await;
            if self.should_terminate() {
                break;
            }
            let sync_result = Box::pin(self.sync_pod()).await;
            // Drop heavy ConfigMap / Secret / ClusterTrustBundle payload maps
            // immediately after each sync pass so steady-state workers do not
            // pin fetched payloads in memory for the pod's lifetime.
            self.st.release_source_payloads();
            if self.shutting_down() {
                return;
            }
            // Re-check termination right before sleeping in case a deletion
            // notification was consumed via `borrow_and_update()` during sync
            // (e.g. `aborted()` or `StatusWrite::Gone`).
            if self.should_terminate() {
                break;
            }
            // Only extend to `STEADY_POD_RESYNC` for default-runtime pods when
            // PLEG is active (pods selecting a `runtimeClassName` may be routed
            // to a CRI backend without an event stream).
            let effective_resync = if self.st.steady_running
                && self.sh.pleg_active()
                && self.sh.deps.runtime.default_events_active()
                && self.pod.spec.runtime_class_name.is_none()
                && resync >= defaults::POD_RESYNC
            {
                resync.max(defaults::STEADY_POD_RESYNC)
            } else {
                resync
            };
            let wait = match sync_result {
                Ok(Outcome::Terminate) => break,
                Ok(Outcome::Continue) => self
                    .st
                    .next_wake
                    .take()
                    .unwrap_or(effective_resync)
                    .min(effective_resync),
                Err(e) => {
                    self.st.steady_running = false;
                    self.st.next_wake = None;
                    self.record(
                        "",
                        EventType::Warning,
                        reason::FAILED_SYNC,
                        &format!("error syncing pod: {e}"),
                    )
                    .await;
                    self.next_not_ready_delay()
                        .unwrap_or(SYNC_ERROR_RESYNC)
                        .min(resync)
                }
            };
            if !self.wait(wait).await {
                return;
            }
        }
        if self.shutting_down() {
            return;
        }
        // Readiness delivery must not delay the kill or its shutdown
        // budget. The status manager already has the last observation.
        if self.is_deleting() && self.st.failed.is_none() {
            let pod = self.status_pod();
            if let Some(status) =
                crate::status::graceful_deletion_status(&pod, to_time(self.sh.deps.clock.now()))
            {
                self.record_status(&status, false);
            }
        }
        if Box::pin(self.terminate()).await {
            Box::pin(self.finish()).await;
        }
    }

    /// Handles a pod-OS admission rejection: if pre-existing runtime state
    /// (container, sandbox, or network attachment) already exists (e.g. across
    /// a kubelet restart/upgrade), tears it down through the normal terminate
    /// path before reaching `Terminated`/`finish` (upstream
    /// `pkg/kubelet/kubelet.go` `HandlePodAdditions`/`rejectPod` + pod worker
    /// terminating flow); otherwise records `Failed` via [`Self::reject_pod`]
    /// without touching the runtime.
    async fn handle_os_rejection(&mut self, why: &str, msg: &str) {
        if self.has_existing_runtime_state().await {
            self.record("", EventType::Warning, why, msg).await;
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
            self.st.sandbox_attempted = true;
            self.st.failed = Some((why.to_owned(), format!("Pod was rejected: {msg}")));
            self.st.terminal = true;
            if Box::pin(self.terminate()).await {
                Box::pin(self.finish()).await;
            }
            return;
        }
        if Box::pin(self.reject_pod(why, msg)).await {
            Box::pin(self.finish()).await;
        }
    }

    /// `true` if any sandbox, container, or non-host network attachment
    /// already exists for this pod (or if observing the runtime fails, failing
    /// closed so pre-upgrade runtime state is never left running).
    async fn has_existing_runtime_state(&self) -> bool {
        let has_containers = match self.sh.deps.runtime.list_containers(Some(&self.uid)).await {
            Ok(list) => !list.is_empty(),
            Err(_) => true,
        };
        if has_containers {
            return true;
        }
        if !matches!(self.observe_sandbox().await, Ok(None)) {
            return true;
        }
        !self.pod.spec.host_network && self.network_attached().await
    }

    /// Rejects a pod at kubelet admission when no runtime state exists, without
    /// ever invoking the runtime, volume manager, or network plugin.
    ///
    /// Mirrors upstream `pkg/kubelet/kubelet.go:2640-2648,2919-2931`
    /// (`Kubelet.rejectPod` → `statusManager.SetPodStatus` +
    /// `HandlePodAdditions`): F-330 r4 (R3-8) the `Failed` status is set in
    /// the LOCAL status manager and delivered by its publisher (retried with
    /// back-off, also with a deletion timestamp held by a finalizer); no
    /// status I/O is awaited here, so a kubelet shutdown never waits on an
    /// in-flight `GET` / `PUT`. [`Self::finish`] waits (interruptibly) for
    /// the delivery before any API delete.
    async fn reject_pod(&mut self, why: &str, msg: &str) -> bool {
        self.record("", EventType::Warning, why, msg).await;
        self.refresh();
        if !self.removed && !self.st.recorded_terminal {
            let pod = Arc::clone(&self.pod);
            let status = rejected_pod_status(&pod, why, msg, self.sh.deps.clock.now());
            self.sh.status.set_pod_status(&pod, &status, false);
            if self.sh.status.is_gone(&self.uid) {
                self.removed = true;
            }
        }
        self.st.terminal = true;
        self.st.sandbox_removed = true;
        self.st.logs_removed = true;
        self.sh
            .registry
            .set_stage(&self.uid, WorkerStage::Terminated);
        true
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
            port_mappings: crate::allocation::pod_port_mappings(&self.pod),
        }
    }

    /// Converts a runtime wall-clock timestamp to a tokio instant.
    fn instant_of(&self, ns: u64) -> Instant {
        let now_ns = system_time_ns(self.sh.deps.clock.now());
        let ago = Duration::from_nanos(now_ns.saturating_sub(ns));
        let now = Instant::now();
        now.checked_sub(ago).unwrap_or(now)
    }

    /// Cached sources for starting `c`, re-reading ConfigMaps / Secrets only
    /// when `c` actually references them via `env` / `envFrom` and they are
    /// absent or stale. A stale re-read keeps every materialised bound token
    /// (and its refresh deadline): tokens are only ever refreshed by
    /// [`Self::refresh_volumes`], which commits the new deadline once the
    /// token is on disk.
    async fn sources_for_container(&mut self, c: &v1::Container) -> Result<Arc<VolumeSources>> {
        if !container_uses_env_sources(c) {
            return Ok(self
                .st
                .sources
                .as_ref()
                .map_or_else(|| Arc::new(VolumeSources::default()), Arc::clone));
        }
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

    /// Which CSI volumes are already established on disk for this pod: only
    /// established publications may retain their prior resolved spec across a
    /// refresh failure (PR52-A2-04-R2-01).
    ///
    /// Unions `self.st.volumes` paths with host `csi_published` for any
    /// resolved CSI volume missing from `self.st.volumes` so a partially
    /// successful late setup (where one PVC published while a sibling timed
    /// out) retains its binding guard (PR52-A2-05-R4-01).
    async fn csi_materialization(&self) -> CsiMaterialization {
        let mut mounted: BTreeSet<String> = self
            .st
            .volumes
            .as_ref()
            .map(|v| v.paths.keys().cloned().collect())
            .unwrap_or_default();
        if let Some(prev) = &self.st.sources {
            if let Ok(plans) = plan_resolved_csi_volumes(&self.pod, prev, &self.facts()) {
                let missing: Vec<VolumePlan> = plans
                    .into_iter()
                    .filter(|p| !mounted.contains(&p.name))
                    .collect();
                if !missing.is_empty() {
                    let vols = Arc::clone(&self.sh.deps.volumes);
                    let uid = self.uid.clone();
                    let extra = self
                        .spawn_blocking_cancellable(move || {
                            missing
                                .into_iter()
                                .filter_map(|p| match p.kind {
                                    VolumeKind::Csi(v) if vols.csi_published(&uid, &p.name, &v) => {
                                        Some(p.name)
                                    }
                                    _ => None,
                                })
                                .collect::<Vec<String>>()
                        })
                        .await
                        .and_then(std::result::Result::ok)
                        .unwrap_or_default();
                    mounted.extend(extra);
                }
            }
        }
        if mounted.is_empty() {
            CsiMaterialization::Unmounted
        } else {
            CsiMaterialization::Mounted(mounted)
        }
    }

    /// Propagates explicit per-target CSI holds from `sources` to the volume
    /// manager even when no healthy sibling is being refreshed
    /// (PR52-A2-04-R4-01, PR52-A2-04-R4-02).
    async fn sync_csi_holds(&self, sources: &VolumeSources) -> Result<bool> {
        let held = held_csi_volume_names(&self.pod, sources);
        if held.is_empty() {
            return Ok(false);
        }
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        let Some(res) = self
            .spawn_blocking_cancellable(move || vols.hold_csi_targets(&uid, &held))
            .await
        else {
            return Ok(false);
        };
        res.map(|()| true)
            .map_err(|e| err(ErrorKind::Volume, format!("CSI target hold task: {e}")))
    }

    /// Preserves host-confirmed CSI publication identities from a failed
    /// aggregate setup (`setup_volumes`) without committing unmaterialized
    /// token deadlines (PR52-A2-05-R4-01).
    async fn retain_published_csi_identities(&mut self, pending: &VolumeSources) {
        if self.shutting_down() {
            return;
        }
        let Ok(plans) = plan_resolved_csi_volumes(&self.pod, pending, &self.facts()) else {
            return;
        };
        if plans.is_empty() {
            return;
        }
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        let published: BTreeSet<String> = self
            .spawn_blocking_cancellable(move || {
                plans
                    .into_iter()
                    .filter_map(|p| match p.kind {
                        VolumeKind::Csi(v) if vols.csi_published(&uid, &p.name, &v) => Some(p.name),
                        _ => None,
                    })
                    .collect()
            })
            .await
            .and_then(std::result::Result::ok)
            .unwrap_or_default();
        if published.is_empty() {
            return;
        }
        let mut next = self.st.sources.as_deref().cloned().unwrap_or_default();
        let mut changed = false;
        for vol in &self.pod.spec.volumes {
            if !published.contains(&vol.name) {
                continue;
            }
            if let Some((claim, _)) = volume_claim(&self.pod, vol) {
                if let Some(ClaimSource::Csi(csi)) = pending.claims.get(&claim) {
                    if !matches!(next.claims.get(&claim), Some(ClaimSource::Csi(_))) {
                        next.claims.insert(claim, ClaimSource::Csi(csi.clone()));
                        changed = true;
                    }
                }
            } else if vol.volume_source.csi.is_some() {
                if let Some(InlineCsiSource::Ready(csi)) = pending.inline_csi.get(&vol.name) {
                    if !matches!(
                        next.inline_csi.get(&vol.name),
                        Some(InlineCsiSource::Ready(_))
                    ) {
                        next.inline_csi
                            .insert(vol.name.clone(), InlineCsiSource::Ready(csi.clone()));
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.st.sources = Some(Arc::new(next));
        }
    }

    /// Re-reads ConfigMaps / Secrets and returns the **pending** sources
    /// without committing them: with `refresh_tokens`, bound tokens whose
    /// refresh deadline passed are re-requested, and the caller commits the
    /// new deadline only after `vols.setup` materialised the token.
    async fn fetch_sources(&mut self, refresh_tokens: bool) -> Result<Arc<VolumeSources>> {
        let now = self.sh.deps.clock.now();
        let established = self.csi_materialization().await;
        let fetch = CsiFetchCtx::new(
            &self.pod,
            self.st.sources.as_deref(),
            now,
            refresh_tokens,
            Some(&established),
        );
        let pending = fetch_cached_for_pod(
            &self.sh.deps.client,
            &self.sh.ctx,
            &fetch,
            &self.sh.volume_cache,
        )
        .await;
        // A container read can pause a target without materializing the
        // new sources. Only registering a fresh plan may release that hold.
        if self.sync_csi_holds(&pending.sources).await? {
            self.st.volume_refresh_stamp = None;
        }
        if !pending.sources.csi_refresh_errors.is_empty() {
            // A container read or failed projection may be the only signal
            // that a mounted target was paused. Schedule a fresh setup even
            // if its driver does not require periodic republishing.
            if self.st.csi_refresh_retry.is_none() {
                let d = next_token_retry(None);
                self.st.csi_refresh_retry = Some((Instant::now() + d, d));
            }
            let why: Vec<String> = pending
                .sources
                .csi_refresh_errors
                .iter()
                .map(|(name, err)| format!("volume {name:?}: {err}"))
                .collect();
            let msg = mount_failed_message("MountVolume.SetUp failed", &why.join("; "));
            self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                .await;
        }
        let result = pending
            .finish_cached(
                &self.sh.deps.client,
                &self.sh.ctx,
                &fetch,
                &self.sh.volume_cache,
            )
            .await;
        if !refresh_tokens {
            if let Some((at, _)) = self.st.csi_refresh_retry {
                self.set_wake(at.saturating_duration_since(Instant::now()));
            }
        }
        result.map(Arc::new)
    }

    // ------------------------------------------------------------------
    // sync
    // ------------------------------------------------------------------

    fn deadline_remaining(&self, now: SystemTime) -> Option<Duration> {
        let ads = self.pod.spec.active_deadline_seconds?;
        let start = self.st.start_time.as_ref().and_then(time_to_system)?;
        let limit = Duration::from_secs(u64::try_from(ads).unwrap_or(0));
        let elapsed = now.duration_since(start).unwrap_or(Duration::ZERO);
        Some(limit.saturating_sub(elapsed))
    }

    /// Retries deferred admission (after a transient checkpoint write failure,
    /// or while restart reconciliation defers it, F-304).
    /// Returns `Ok(Some(Outcome::Terminate))` if rejected, `Ok(None)` once
    /// admitted, and `Ok(Some(Outcome::Continue))` with a retry in
    /// [`SYNC_ERROR_RESYNC`] while still pending. F-307: pending is not a
    /// sync error; [`Self::admit`] already reported why (once per deferral,
    /// or per failed checkpoint write), so no generic `FailedSync` follows.
    async fn ensure_admitted(&mut self) -> Result<Option<Outcome>> {
        if self.st.alloc.is_some() {
            return Ok(None);
        }
        self.admit().await;
        if self.should_terminate() {
            return Ok(Some(Outcome::Terminate));
        }
        if self.st.alloc.is_none() {
            self.st.next_wake = Some(SYNC_ERROR_RESYNC);
            return Ok(Some(Outcome::Continue));
        }
        Ok(None)
    }

    async fn check_active_deadline(&mut self, now: SystemTime) -> bool {
        let Some(remaining) = self.deadline_remaining(now) else {
            return false;
        };
        if !remaining.is_zero() {
            self.set_wake(remaining);
            return false;
        }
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
        true
    }

    /// [`Self::ensure_admitted`], then F-330: the upstream `syncPod` order
    /// (`kubelet.go:2108-2135`, before volumes at `:2230` and container
    /// starts at `:2267`) — observe the runtime read-only, generate and
    /// publish the status from it and the previous API status, and return on
    /// a terminal phase before anything is set up or started. A status whose
    /// final termination message is still pending is not published yet, but
    /// still blocks every start ([`PodState::starts_blocked`]). An
    /// inconclusive runtime inventory fails the sync without any write.
    async fn admit_and_publish(&mut self) -> Result<Option<Outcome>> {
        if let Some(outcome) = self.ensure_admitted().await? {
            return Ok(Some(outcome));
        }
        // F-340: the journal is seeded (and durable) before any status is
        // published, any sandbox created, anything started or stopped.
        Box::pin(self.ensure_journal()).await?;
        let status = Box::pin(self.write_status(false)).await?;
        if self.removed || (self.st.starts_blocked && self.st.term_pending) {
            return Ok(Some(Outcome::Continue));
        }
        if is_terminal_phase(&status.phase) {
            self.st.terminal = true;
            return Ok(Some(Outcome::Terminate));
        }
        Ok(None)
    }

    /// Stamps the pod's start time; `true` once `activeDeadlineSeconds`
    /// passed (the pod is then failed, and the event recorded).
    async fn start_time_and_deadline(&mut self) -> bool {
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
        self.check_active_deadline(now).await
    }

    async fn sync_pod(&mut self) -> Result<Outcome> {
        if self.start_time_and_deadline().await {
            return Ok(Outcome::Terminate);
        }
        if let Some(outcome) = Box::pin(self.admit_and_publish()).await? {
            return Ok(outcome);
        }
        if let Some(outcome) = Box::pin(self.no_start_gate()).await? {
            return Ok(outcome);
        }
        if let Some(since) = self.st.sandbox_ready_since {
            Box::pin(self.reconcile_sandbox(since)).await?;
        }
        if self.st.sandbox_ready_since.is_none() && !Box::pin(self.ensure_sandbox()).await? {
            if self.shutting_down() {
                return Ok(Outcome::Continue);
            }
            return Box::pin(self.finish_without_sandbox()).await;
        }
        Box::pin(self.maybe_refresh_volumes()).await;
        if self.shutting_down() {
            return Ok(Outcome::Continue);
        }
        let mut groups = self.observe(true).await?;
        self.st.containers_mutated = false;
        Box::pin(self.adopt_and_verify(&groups)).await?;
        self.confirm_lost_starts(&groups);
        let resize = Box::pin(self.sync_resize(&groups)).await;
        if let Some(reason) = resize.initial_pod_cgroup_error {
            Box::pin(self.write_status_with_groups(false, Some(&groups)))
                .await
                .ok();
            return Err(err(
                ErrorKind::Runtime,
                format!("initial pod cgroup setup failed: {reason}"),
            ));
        }
        if Box::pin(self.publish_observed_generation(Some(&groups))).await {
            return Ok(Outcome::Continue);
        }
        groups = Box::pin(self.restart_kills(groups, resize.killed)).await?;
        self.st.containers_mutated = false;
        if !self.pod_work_done(&groups) {
            // Upstream `SyncPod` step 5: ephemeral containers are started before
            // the init containers, so a pod stuck in init can still be debugged.
            Box::pin(self.sync_ephemeral(&groups)).await?;
            if Box::pin(self.sync_init(&groups)).await? {
                Box::pin(self.sync_app(&groups)).await?;
            }
        }
        self.finish_completed_resize().await;
        let observed = (!self.st.containers_mutated).then_some(&groups);
        let status = Box::pin(self.write_status_with_groups(false, observed)).await?;
        self.st.steady_running = self.st.sandbox_ready_since.is_some()
            && self.pod.spec.active_deadline_seconds.is_none()
            && status.phase == "Running"
            && self.st.waiting.is_empty()
            && self.st.resize_in_progress.is_none()
            && self.st.resize_pending.is_none()
            && !self.st.term_pending
            && status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True");
        if self.st.term_pending {
            // A termination message still waits for its container log.
            return Ok(Outcome::Continue);
        }
        if is_terminal_phase(&status.phase)
            || (regular_containers_done_with(&self.pod, &status, |s| self.attempt_done(&s.name))
                && !self.restart_in_flight(&status))
        {
            self.st.terminal = true;
            return Ok(Outcome::Terminate);
        }
        Ok(Outcome::Continue)
    }

    /// The kills for restart, each followed by a fresh listing: returns the
    /// listing the start paths decide from. F340-R4-11: a container a resize
    /// just stopped (`resize_killed`: its `preStop` ran) is never stopped
    /// again from the stale snapshot: the runtime is listed afresh before
    /// any other restart kill.
    async fn restart_kills(
        &mut self,
        mut groups: HashMap<String, Incarnations>,
        resize_killed: bool,
    ) -> Result<HashMap<String, Incarnations>> {
        if resize_killed {
            groups = self.observe(true).await?;
        }
        if Box::pin(self.kill_for_restart(&groups)).await {
            groups = self.observe(true).await?;
        }
        Ok(groups)
    }

    /// Upstream `SyncPod` publishes the status (`SetPodStatus` stamps
    /// `observedGeneration = pod.Generation`) BEFORE the runtime kills,
    /// pulls and starts containers: a spec update must be observed even
    /// while its image pull or a long grace period blocks this worker. Like
    /// upstream's asynchronous status manager, a failed write never holds
    /// back the container work; the end-of-sync write reports it. `true`
    /// when the API no longer has the pod.
    async fn publish_observed_generation(
        &mut self,
        observed: Option<&HashMap<String, Incarnations>>,
    ) -> bool {
        if !self.observed_generation_behind() {
            return false;
        }
        Box::pin(self.write_status_with_groups(false, observed))
            .await
            .ok();
        self.removed
    }

    /// `true` when an earlier generation of this pod was published and the
    /// spec has moved past it — the published value is the status this
    /// kubelet last wrote, else the API's. A pod never published yet (first
    /// sync, generation 0 observed) is left to the regular end-of-sync write.
    fn observed_generation_behind(&self) -> bool {
        let published = self
            .sh
            .status
            .last_observed_generation(&self.uid)
            .unwrap_or(self.pod.status.observed_generation);
        published != 0 && published != self.pod.metadata.generation
    }

    async fn finish_completed_resize(&mut self) {
        if self.st.resize_in_progress.is_none() {
            return;
        }
        // F340-R4-5: merged whole and durable before it decides anything
        // ([`Self::observe`]).
        if let Ok(after) = self.observe(true).await {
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
        let policy = restart_policy(&self.pod);
        if app_containers(&self.pod)
            .iter()
            .any(|c| self.owes_replacement(&c.name))
        {
            return true;
        }
        status.container_statuses.iter().any(|s| {
            // Missing statuses can carry an unknown lastState even while
            // an unstarted successor or a full-wipe replay is pending.
            if s.state.waiting.is_some()
                && self
                    .st
                    .journal
                    .get(&s.name)
                    .is_none_or(|e| e.current.phase == Phase::Intent)
            {
                return true;
            }
            let one_shot =
                find_spec(&self.pod, &s.name).is_none_or(|(c, _)| !restarts_on_failure(c, policy));
            // A spent successor can be missing while the API still
            // renders its predecessor. A transient marker belongs only
            // to the attempt it stopped, just like a durable obligation.
            self.st
                .journal
                .get(&s.name)
                .filter(|e| !e.hint && !e.held)
                .map(|e| e.current.id.as_str())
                .or_else(|| {
                    s.container_id
                        .strip_prefix(crate::status::CONTAINER_ID_PREFIX)
                })
                .is_some_and(|id| {
                    self.st.spec_changed.contains(id)
                        || (!one_shot
                            && (self.st.probe_killed.contains(id) || self.journal_replace(id)))
                })
        })
    }

    /// `spec.runtimeClassName` → `node.k8s.io/v1` `RuntimeClass.handler`
    /// (upstream `RuntimeClassManager.LookupRuntimeHandler`): empty without
    /// a class; a missing or unreadable class fails sandbox creation (the
    /// sync retries with back-off) instead of falling back to the default
    /// runtime.
    async fn runtime_handler(&self) -> Result<String> {
        let Some(name) = self
            .pod
            .spec
            .runtime_class_name
            .as_deref()
            .filter(|n| !n.is_empty())
        else {
            return Ok(String::new());
        };
        self.sh
            .runtime_class_cache
            .lookup(&self.sh.deps.client, &self.sh.ctx, name)
            .await
    }

    /// The runtime's view of this pod's sandbox: scoped to the owning /
    /// requested backend once the handler is resolved (an unrelated,
    /// unavailable `RuntimeClass` backend never stalls this pod), else the
    /// strict whole-node listing (teardown of a pod whose handler was never
    /// resolved by this process must not miss any backend).
    /// Authoritative per-pod sandbox observation (`PodRuntime::pod_sandbox`,
    /// which verifies `SandboxInfo::user_namespace` on CRI backends and avoids
    /// whole-node `list_sandboxes` failures from unrelated backends).
    async fn observe_sandbox(&self) -> Result<Option<SandboxInfo>> {
        let rt = &self.sh.deps.runtime;
        let handler = self.st.runtime_handler.as_deref().unwrap_or("");
        rt.pod_sandbox(&self.uid, handler).await
    }

    /// Verifies that an observed sandbox has the exact runtime handler and
    /// user-namespace isolation required by this pod (`hostUsers: false` ⇒
    /// valid pod user namespace, pod passes KEP-127 validation, and if this
    /// kubelet checkpointed a range, the handler supports userns and the
    /// sandbox's active mapping matches that range; host-users pod ⇒ sandbox
    /// has no userns).
    fn sandbox_user_ns_matches(&self, s: &SandboxInfo, runtime_handler: &str) -> bool {
        // Astra R1 P1-5: PID / IPC namespace modes first (every caller —
        // adoption, post-create verification, reconcile — recreates on
        // `false`).
        if !sandbox_namespace_modes_match(&self.pod, s) {
            return false;
        }
        if !self
            .sh
            .deps
            .runtime
            .sandbox_matches_handler(s, runtime_handler)
        {
            return false;
        }
        if self.pod.spec.host_users != Some(false) {
            return s.user_ns.is_none() && s.user_namespace.is_none();
        }
        if !sandbox_has_user_namespace(s) || crate::userns::validate_pod_userns(&self.pod).is_err()
        {
            return false;
        }
        if let Some(expected) = self.sh.userns.get(&self.uid) {
            if !self
                .sh
                .deps
                .runtime
                .supports_user_namespaces_for_handler(runtime_handler)
            {
                return false;
            }
            let observed = s.user_ns.or_else(|| {
                s.user_namespace
                    .as_ref()
                    .and_then(crate::runtime::UserNamespaceMapping::to_user_ns)
            });
            return observed == Some(expected);
        }
        true
    }

    /// Verifies a sandbox believed ready against the runtime: a stopped,
    /// removed, not-ready, runtime-handler-mismatched, or user-namespace-
    /// mismatched sandbox (runtime restart, OOM of the pause-less holder,
    /// admin action) is torn down together with its now-stale CNI attachment
    /// so the regular path recreates both.
    ///
    /// A Ready sandbox must ALSO still carry the Pod's required handler
    /// provenance ([`PodRuntime::sandbox_matches_handler`]) and any required user
    /// namespace on every observation, not only at creation / adoption: a
    /// sandbox replaced between syncs (or whose observed handler became wrong
    /// or `None` for a named `RuntimeClass`) is refused with
    /// `FailedCreatePodSandBox` and torn down (CNI `DEL` before
    /// `remove_sandbox`) before any container (re)start; the regular path then
    /// recreates it with the right handler.
    async fn reconcile_sandbox(&mut self, ready_since: Instant) -> Result<()> {
        let observed = self.observe_sandbox().await?;
        let userns_missing = self.pod.spec.host_users == Some(false)
            && observed
                .as_ref()
                .is_some_and(|s| !sandbox_has_user_namespace(s));
        // Astra R4 P2-2 / R5 P2-3: the stale sandbox's OBSERVED `hostNetwork`
        // decides its CNI `DEL`; unknown or unobserved is `None`, which keeps
        // the (idempotent) `DEL` — never the Pod's own spec.
        let observed_hn = observed.as_ref().and_then(|s| s.host_network);
        if let Some(s) = observed.as_ref().filter(|s| s.ready) {
            if userns_missing {
                let msg = "Failed to create pod sandbox: running sandbox has no pod user namespace \
                           for hostUsers: false; refusing to start containers in it";
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, msg)
                    .await;
                self.invalidate_sandbox_with(KillMode::Forced, observed_hn)
                    .await;
                return Ok(());
            }
            if self.st.runtime_handler.is_none() {
                match self.runtime_handler().await {
                    Ok(h) => self.st.runtime_handler = Some(h),
                    Err(e) => {
                        let msg = format!("Failed to create pod sandbox: {}", e.detail());
                        self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                            .await;
                        return Err(err(
                            ErrorKind::Runtime,
                            "cannot verify the sandbox runtime handler (RuntimeClass unresolved)",
                        ));
                    }
                }
            }
            let required = self.st.runtime_handler.clone().unwrap_or_default();
            let rt = Arc::clone(&self.sh.deps.runtime);
            let handler_ok = rt.sandbox_matches_handler(s, &required);
            if !handler_ok {
                let msg = format!(
                    "Failed to create pod sandbox: running sandbox has runtime handler {:?} but the \
                     Pod requires {required:?}; refusing to start containers in it",
                    s.runtime_handler
                );
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                self.invalidate_sandbox(observed_hn).await;
                return Ok(());
            }
            if self.sandbox_user_ns_matches(s, &required) {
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
        let mode = if userns_missing {
            KillMode::Forced
        } else {
            KillMode::graceful(&self.pod)
        };
        let lost = observed.as_ref().is_none_or(|s| !s.ready);
        let uptime = ready_since.elapsed();
        self.invalidate_sandbox_with(mode, observed_hn).await;
        if lost {
            self.back_off_sandbox_loss(uptime);
        }
        Ok(())
    }

    /// Recover from an isolated runtime restart immediately. If each new
    /// sandbox dies shortly after creation, its own runtime events can wake
    /// the worker continuously. Keep a deadline across those notifications,
    /// even when the app started successfully in between losses.
    fn back_off_sandbox_loss(&mut self, uptime: Duration) {
        let cfg = &self.sh.config;
        let delay = if uptime >= cfg.backoff_reset {
            Duration::ZERO
        } else {
            self.st.sandbox_loss_delay
        };
        self.st.sandbox_loss_delay = delay
            .saturating_mul(2)
            .max(cfg.backoff_initial)
            .min(cfg.backoff_max);
        self.st.sandbox_recreate_at = (!delay.is_zero()).then(|| Instant::now() + delay);
    }

    /// Forgets the sandbox: stops probes of its containers, detaches CNI
    /// and removes runtime leftovers. The replacement sandbox starts from
    /// scratch, so regular init containers run again before app containers
    /// (`initialized` is reset). A failed CNI `DEL` keeps the old sandbox
    /// (and its netns) and is retried with back-off — `ADD` never runs over
    /// a stale attachment. Returns `true` once the old sandbox is gone.
    ///
    /// `sandbox_host_network` is the OBSERVED `hostNetwork` of the sandbox
    /// being released (`None` = unknown): CNI `DEL` is skipped only for a
    /// sandbox observed `Some(true)` (Astra R4 P2-2) — never decided by the
    /// Pod's own spec.
    async fn invalidate_sandbox(&mut self, sandbox_host_network: Option<bool>) -> bool {
        self.invalidate_sandbox_with(KillMode::graceful(&self.pod), sandbox_host_network)
            .await
    }

    async fn invalidate_sandbox_with(
        &mut self,
        mode: KillMode,
        sandbox_host_network: Option<bool>,
    ) -> bool {
        self.st.sandbox_ready_since = None;
        self.st.pod_ips.clear();
        self.st.initialized = false;
        self.st.init_progress = 0;
        self.stop_listed_probes().await;
        self.st.post_started.clear();
        if Box::pin(self.release_stale_sandbox(mode, sandbox_host_network)).await {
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
    ///
    /// `mode` is [`KillMode::Forced`] when the sandbox cannot honour the
    /// Pod's isolation ([`Self::refuse_sandbox`]): its containers are
    /// `SIGKILL`ed at once (zero grace, no `preStop`), never kept running
    /// for the Pod's `terminationGracePeriodSeconds`.
    ///
    /// `sandbox_host_network`: the OBSERVED network mode of the sandbox being
    /// released (Astra R3 P2-2) — CNI `DEL` is skipped only for a sandbox
    /// observed in the host network namespace (`Some(true)`); a pod-network
    /// (`Some(false)`) or unknown (`None`) one always gets the idempotent
    /// `DEL`, even for a `hostNetwork` pod (e.g. a mismatched leftover that
    /// was CNI-attached), so CNI IPs never leak.
    async fn release_stale_sandbox(
        &mut self,
        mode: KillMode,
        sandbox_host_network: Option<bool>,
    ) -> bool {
        // F-330 r3 (R2-3): initialization evidence belongs to the sandbox
        // that supplied it; a replacement sandbox starts from the first init
        // container (upstream `kuberuntime_manager.go:1358-1363`), whatever
        // path released the old one.
        self.st.initialized = false;
        self.st.init_progress = 0;
        let rt = Arc::clone(&self.sh.deps.runtime);
        let pod = Arc::clone(&self.pod);
        let host = self.probe_host();
        // F-340: removing the sandbox removes its container records
        // (rustkube-rt `RemoveSandbox`). Before anything is stopped — on
        // every stale-release path, warm or cold — the journal records every
        // container, a running one as needing a replacement (upstream picks
        // the containers to start from the pre-kill statuses); its real exit
        // is merged after the stop, the obligation kept. Without both writes
        // nothing is removed (retried).
        let captured = match Box::pin(self.ensure_journal()).await {
            Ok(()) => match self.observe_list().await {
                Ok(pre) => self.journal_before_stop(&pre).map(|()| pre),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        let list = match captured {
            Ok(list) => list,
            Err(e) => {
                let msg = format!("failed to record container history: {}", e.detail());
                self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                    .await;
                return false;
            }
        };
        // F340-R6-4: only dispatch stops from the inventory we just saved.
        // A second raw listing can reveal an exit and lose it during preStop.
        self.st.kill_marks.retain(&list);
        if !kill_listed(&self.sh, &pod, list, mode, &host, Some(&self.st.kill_marks)).await {
            self.record(
                "",
                EventType::Warning,
                reason::FAILED_KILL_POD,
                "failed to stop containers of the stale pod sandbox",
            )
            .await;
            return false;
        }
        // The real exits after the stop: merged and durable before any
        // record is removed ([`Self::observe_list`]).
        match self.observe_list().await.and_then(|list| {
            // Include records that first appeared during the stop.
            self.save_created(&list)?;
            Ok(list)
        }) {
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
                let msg = format!("failed to list or record containers: {}", e.detail());
                self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                    .await;
                return false;
            }
        }
        // Idempotent CNI `DEL` whenever the sandbox may use the pod network —
        // even with no committed result / journal entry left (`attached` =
        // false: the journal was lost or wiped): the plugins (IPAM) may still
        // hold an allocation for this sandbox, and `DEL` of nothing is a no-op.
        if sandbox_host_network != Some(true) {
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

    fn current_volume_refresh_stamp(&self) -> Option<VolumeRefreshStamp> {
        self.build_volume_refresh_stamp(self.sh.volume_cache.volume_source_revisions(&self.pod)?)
    }

    fn current_volume_refresh_stamp_if_unchanged(
        &self,
        expected_watch_seq: u64,
    ) -> Option<VolumeRefreshStamp> {
        let source_revs = self
            .sh
            .volume_cache
            .volume_source_revisions_if_unchanged(&self.pod, expected_watch_seq)?;
        self.build_volume_refresh_stamp(source_revs)
    }

    fn build_volume_refresh_stamp(
        &self,
        source_revs: Vec<(crate::volumes::SourceKey, u64)>,
    ) -> Option<VolumeRefreshStamp> {
        if pod_has_uncached_dynamic_volumes(&self.pod) {
            return None;
        }
        // A driver can require periodic publication, and a held target
        // needs a new resolution before it can resume.
        if self.st.sources.as_ref().is_some_and(|s| {
            s.claims.values().any(|c| {
                matches!(
                    c,
                    crate::volumes::ClaimSource::Csi(csi) if csi.requires_republish || csi.refresh_held
                )
            }) || s.inline_csi.values().any(|c| {
                matches!(
                    c,
                    crate::volumes::InlineCsiSource::Ready(csi) if csi.requires_republish || csi.refresh_held
                )
            })
        }) {
            return None;
        }
        let has_downward = pod_has_downward_api_volumes(&self.pod);
        Some(VolumeRefreshStamp {
            source_revs,
            downward_labels: has_downward
                .then(|| self.pod.metadata.labels.clone().unwrap_or_default()),
            downward_annotations: has_downward
                .then(|| self.pod.metadata.annotations.clone().unwrap_or_default()),
            pod_ips: if has_downward {
                self.st.pod_ips.clone()
            } else {
                Vec::new()
            },
            host_ip: if has_downward {
                self.sh.config.host_ip().to_owned()
            } else {
                String::new()
            },
            pod_generation: if has_downward {
                self.pod.metadata.generation
            } else {
                0
            },
        })
    }

    /// Periodic rematerialisation of ConfigMap / Secret / downwardAPI /
    /// projected volumes through the atomic `..data` writer, and bound
    /// service-account token refresh at 80 % of their lifetime.
    async fn maybe_refresh_volumes(&mut self) {
        if self.st.volumes.is_none() && !self.st.waiting_projections {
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
        let csi_retry_due = self.st.csi_refresh_retry.is_some_and(|(at, _)| now >= at);
        if periodic_due || token_due || csi_retry_due {
            let unchanged = !token_due
                && !csi_retry_due
                && self
                    .current_volume_refresh_stamp()
                    .is_some_and(|cur| self.st.volume_refresh_stamp.as_ref() == Some(&cur));
            // Projection revisions do not cover CSIDriver.spec.requiresRepublish.
            let check_drivers = self.st.sources.as_ref().is_some_and(|prev| {
                prev.claims
                    .values()
                    .any(|claim| matches!(claim, crate::volumes::ClaimSource::Csi(_)))
                    || !prev.inline_csi.is_empty()
            });
            if !unchanged || check_drivers {
                // The read itself can arm the first CSI retry. Only an
                // earlier failed attempt should increase its backoff.
                let previous_csi_delay = self.st.csi_refresh_retry.map(|(_, d)| d);
                let res = Box::pin(self.refresh_volumes(unchanged)).await;
                if self.shutting_down() {
                    return;
                }
                let done = Instant::now();
                match res {
                    Ok(csi_failed) => {
                        self.st.token_retry = None;
                        if csi_failed {
                            let d = next_token_retry(previous_csi_delay);
                            self.st.csi_refresh_retry = Some((done + d, d));
                        } else {
                            self.st.csi_refresh_retry = None;
                        }
                    }
                    Err(e) => {
                        if token_at.is_some_and(|t| wall >= t) {
                            let d = next_token_retry(self.st.token_retry.map(|(_, d)| d));
                            self.st.token_retry = Some((done + d, d));
                        }
                        // PR52-A2-04-R2-02: never leave an expired CSI retry
                        // deadline armed after a failed refresh attempt.
                        if self.st.csi_refresh_retry.is_some() {
                            let d = next_token_retry(previous_csi_delay);
                            self.st.csi_refresh_retry = Some((done + d, d));
                        }
                        let msg = mount_failed_message("MountVolume.SetUp failed", e.detail());
                        self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                            .await;
                    }
                }
            }
            if periodic_due {
                self.st.volumes_refresh_at =
                    Some(Instant::now() + self.sh.config.volume_refresh_interval);
                if !self.st.mount_expansion_pending && self.st.volumes.is_some() {
                    // Online expansion of the running pod's CSI claims
                    // (errors are recorded per volume, never fatal here).
                    Box::pin(self.expand_claim_volumes(true)).await.ok();
                }
            }
        }
        let now_after = Instant::now();
        if let Some(at) = self.st.volumes_refresh_at {
            self.set_wake(at.saturating_duration_since(now_after));
        }
        if let Some((at, _)) = self.st.csi_refresh_retry {
            self.set_wake(at.saturating_duration_since(now_after));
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

    /// Fetch → projections → plan → materialise. The independent
    /// projections (tokens, ConfigMaps, Secrets, downwardAPI) are delivered
    /// and committed first, whatever the claims' planning or setup does
    /// next (rc17 audit2 RC16FC-02-B: a renamed local source directory or a
    /// failing claim never lets a delivered token expire); the fetched
    /// sources are committed only once written, so a failed write keeps
    /// the old, due deadline and the refresh is retried with the short
    /// back-off. A failed full setup keeps every pinned root as it is and
    /// refreshes the pod's healthy existing CSI publications instead.
    ///
    /// Returns `Ok(true)` when independent projections succeeded but one or
    /// more isolated CSI refreshes failed (arming `csi_refresh_retry`), or
    /// `Ok(false)` when every refresh succeeded cleanly.
    async fn refresh_volumes(&mut self, unchanged: bool) -> Result<bool> {
        // A partial refresh may advance the token deadline while setup
        // still needs retrying. Restore the stamp only on complete success
        // or after confirming the stored bindings are unchanged.
        let previous_stamp = self.st.volume_refresh_stamp.take();
        // A refresh may (re)publish an image volume: shared image-GC gate.
        let sh = Arc::clone(&self.sh);
        let _publication = if has_image_volumes(&self.pod) {
            Some(sh.image_gc_gate.read().await)
        } else {
            None
        };
        let watch_seq_before = self.sh.volume_cache.watch_update_seq();
        let mut pending = self.fetch_sources(true).await?;
        let stamp_before_setup = self.current_volume_refresh_stamp_if_unchanged(watch_seq_before);
        if unchanged
            && previous_stamp.is_some()
            && previous_stamp == stamp_before_setup
            && pending.csi_refresh_errors.is_empty()
            && self.st.sources.as_ref().is_some_and(|prev| {
                prev.claims == pending.claims
                    && prev.inline_csi == pending.inline_csi
                    && prev.token_lifetimes == pending.token_lifetimes
                    && prev.tokens == pending.tokens
            })
            && self.csi_targets_intact(&pending).await
        {
            // The live driver policy still permits reuse. Keep the published
            // sources and avoid setting up all the pod's volumes again.
            self.st.volume_refresh_stamp = previous_stamp;
            return Ok(false);
        }
        let mut csi_failed = !pending.csi_refresh_errors.is_empty();
        let waiting = waiting_claims(&self.pod, &pending);
        let held = !waiting.is_empty();
        if held || self.st.volumes.is_some() {
            let refresh = Projections {
                waiting: &waiting,
                report: false,
                csi: held,
            };
            csi_failed |= Box::pin(self.refresh_independent(Arc::clone(&pending), refresh)).await?;
        }
        if held {
            self.st.sources = None;
            let cleared = Arc::make_mut(&mut pending).clear_payloads();
            self.st.sources = Some(pending);
            self.st.sources_stale = cleared;
            return Ok(csi_failed);
        }
        if self.st.volumes.is_none() {
            // A fresh worker whose volumes are not set up (its claim no
            // longer waits, or its setup failed): the full setup is retried
            // now (the next sync), refreshing the projections even if it
            // fails again ([`Self::refresh_held_projections`]).
            self.st.waiting_projections = false;
            self.st.sandbox_retry_at = None;
            self.set_wake(Duration::ZERO);
            return Ok(csi_failed);
        }
        match Box::pin(self.full_refresh(&pending)).await {
            Ok(v) => {
                // Drop the copy committed by `refresh_independent` before
                // releasing the payloads so the buffers are not cloned.
                self.st.sources = None;
                let cleared = Arc::make_mut(&mut pending).clear_payloads();
                self.st.volumes = Some(v);
                if !csi_failed {
                    self.st.volume_refresh_stamp = stamp_before_setup;
                }
                self.st.sources = Some(pending);
                self.st.sources_stale = cleared;
                Ok(csi_failed)
            }
            Err(e) => {
                if !self.shutting_down() {
                    let _ = self.refresh_csi_or_report().await;
                }
                Err(e)
            }
        }
    }

    /// A pinned path still guards the original binding after the driver loses
    /// its target. Only live, verified publications can skip the next setup.
    async fn csi_targets_intact(&self, pending: &VolumeSources) -> bool {
        let Some(mounted) = &self.st.volumes else {
            return false;
        };
        let Ok(plans) = plan_resolved_csi_volumes(&self.pod, pending, &self.facts()) else {
            return false;
        };
        if plans.is_empty() || plans.iter().any(|p| !mounted.paths.contains_key(&p.name)) {
            return false;
        }
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        self.spawn_blocking_cancellable(move || {
            plans.iter().all(|p| match &p.kind {
                VolumeKind::Csi(v) => vols.csi_publication_intact(&uid, &p.name, v),
                _ => false,
            })
        })
        .await
        .and_then(std::result::Result::ok)
        .unwrap_or(false)
    }

    /// The full plan and setup of a running pod's volumes from `pending`.
    async fn full_refresh(&self, pending: &VolumeSources) -> Result<PodVolumes> {
        let mut plans = plan_volumes(&self.pod, pending, &self.facts())?;
        stamp_runtime_use(&mut plans, RuntimeUse::InUse);
        let vols = Arc::clone(&self.sh.deps.volumes);
        let before_in_use = vols.volumes_in_use();
        let uid = self.uid.clone();
        let Some(v) = self
            .spawn_blocking_cancellable(move || vols.setup(&uid, &plans))
            .await
        else {
            return Err(err(ErrorKind::Volume, "kubelet shutting down"));
        };
        notify_volumes_if_changed(&self.sh, &before_in_use);
        v.map_err(|e| err(ErrorKind::Volume, format!("volume refresh task: {e}")))?
    }

    /// rc17 audit2 RC16FC-02-B: a claim of this running pod must wait (e.g.
    /// its PV's node affinity no longer admits the node): its pinned root,
    /// if this worker set it up, stays exactly as it is (never re-opened or
    /// created from a path), new mounts of it stay gated (a container that
    /// needs it cannot start), and only the independent projections
    /// (tokens, ConfigMaps, Secrets, downwardAPI) are refreshed and
    /// committed, so a running container never outlives its credentials.
    /// `report`: the wait is reported as `FailedMount` (a fresh worker,
    /// whose claim this process never set up; a claim this worker already
    /// mounted is not re-checked, as upstream never re-runs the mount
    /// operation of a mounted volume).
    async fn refresh_independent(
        &mut self,
        pending: Arc<VolumeSources>,
        refresh: Projections<'_>,
    ) -> Result<bool> {
        let Projections {
            waiting,
            report,
            csi,
        } = refresh;
        let plans = plan_independent_volumes(&self.pod, &pending, &self.facts())?;
        if !plans.is_empty() {
            let vols = Arc::clone(&self.sh.deps.volumes);
            let before_in_use = vols.volumes_in_use();
            let uid = self.uid.clone();
            let Some(v) = self
                .spawn_blocking_cancellable(move || vols.setup(&uid, &plans))
                .await
            else {
                return Ok(false);
            };
            notify_volumes_if_changed(&self.sh, &before_in_use);
            let fresh =
                v.map_err(|e| err(ErrorKind::Volume, format!("volume refresh task: {e}")))??;
            if let Some(cur) = self.st.volumes.as_mut() {
                overlay_volumes(cur, fresh);
            }
        }
        self.st.sources = Some(pending);
        self.st.sources_stale = false;
        if self.shutting_down() {
            return Ok(false);
        }
        // rc17 audit2 RC16FC-06-D: the pod's healthy CSI claims that are
        // already published refresh too (a recovered publication's
        // republish, `requiresRepublish`, rotated Secrets); new mounts stay
        // gated and a failure here never holds the projections above.
        let csi_failed = if csi {
            self.refresh_csi_or_report().await
        } else {
            false
        };
        if !report {
            return Ok(csi_failed);
        }
        let why: Vec<String> = waiting
            .iter()
            .map(|(name, why)| format!("volume {name:?}: {why}"))
            .collect();
        let msg = mount_failed_message("MountVolume.SetUp failed", &why.join("; "));
        self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
            .await;
        Ok(csi_failed)
    }

    /// rc17 audit2 RC16FC-06-D: refreshes the pod's resolved CSI claims
    /// that already have a publication (set up by this worker, or found by
    /// the CSI host, e.g. recovered after a restart or partially published
    /// during a late setup) through [`VolumeManager::refresh_csi`], while
    /// propagating explicit per-target holds (even with no healthy sibling)
    /// and excluding refresh-held entries (PR52-A2-04-R4-01,
    /// PR52-A2-04-R4-02, PR52-A2-05-R4-01).
    async fn refresh_existing_csi(&mut self) -> Result<()> {
        let sources = self.st.sources.clone().unwrap_or_default();
        let held = held_csi_volume_names(&self.pod, &sources);
        let plans = plan_resolved_csi_volumes(&self.pod, &sources, &self.facts())?;
        if plans.is_empty() && held.is_empty() {
            return Ok(());
        }
        let known: Option<BTreeSet<String>> = self
            .st
            .volumes
            .as_ref()
            .map(|v| v.paths.keys().cloned().collect());
        let vols = Arc::clone(&self.sh.deps.volumes);
        let before_in_use = vols.volumes_in_use();
        let uid = self.uid.clone();
        let Some(res) = self
            .spawn_blocking_cancellable(move || {
                if !held.is_empty() {
                    vols.hold_csi_targets(&uid, &held);
                }
                let mut existing: Vec<VolumePlan> = plans
                    .into_iter()
                    .filter(|p| match &p.kind {
                        VolumeKind::Csi(v) if !v.refresh_held => {
                            known.as_ref().is_some_and(|k| k.contains(&p.name))
                                || vols.csi_published(&uid, &p.name, v)
                        }
                        _ => false,
                    })
                    .collect();
                if existing.is_empty() {
                    return Ok(());
                }
                stamp_runtime_use(&mut existing, RuntimeUse::InUse);
                vols.refresh_csi(&uid, &existing)
            })
            .await
        else {
            return Ok(());
        };
        notify_volumes_if_changed(&self.sh, &before_in_use);
        res.map_err(|e| err(ErrorKind::Volume, format!("CSI refresh task: {e}")))?
    }

    /// Whether this pod's sandbox is running on the node (a verified
    /// running UID, e.g. one that survived a kubelet restart).
    async fn sandbox_running(&self) -> bool {
        self.observe_sandbox()
            .await
            .ok()
            .flatten()
            .is_some_and(|s| s.ready && s.pod_uid == self.uid)
    }

    /// Delay of the next consecutive "not ready yet" retry
    /// ([`not_ready_retry_delay`]), counting it; `None` once the fast
    /// retries are spent.
    fn next_not_ready_delay(&mut self) -> Option<Duration> {
        let d = not_ready_retry_delay(self.st.not_ready_attempts);
        self.st.not_ready_attempts = self.st.not_ready_attempts.saturating_add(1);
        d
    }

    /// Sandbox / volume / network setup is not ready yet: retried on the
    /// short [`not_ready_retry_delay`] back-off (never the `POD_RESYNC`),
    /// then on the regular back-off once the fast retries are spent. Pod
    /// updates in between never bypass it (`sandbox_retry_at`).
    fn retry_sandbox(&mut self) {
        let now = Instant::now();
        let d = match self.next_not_ready_delay() {
            Some(d) => d,
            None => {
                let key = format!("sandbox/{}/pod", self.uid);
                self.sh.backoff.next(&key, now)
            }
        };
        self.st.sandbox_retry_at = Some(now + d);
        self.set_wake(d);
    }

    /// A container could not be configured yet (`CreateContainerConfigError`:
    /// a ConfigMap / Secret / token still settling, no runtime call made):
    /// retried on the short not-ready back-off instead of waiting for the
    /// `POD_RESYNC`; once the fast retries are spent the pod resync paces it.
    fn retry_container(&mut self) {
        if let Some(d) = self.next_not_ready_delay() {
            self.set_wake(d);
        }
    }

    /// F-312: the runtime refused to create or start `c`. Retry after its
    /// CrashLoopBackOff delay (upstream: `10 s`, doubling, `5 min` cap,
    /// reset after `10 min` without a failure), never sooner.
    fn gate_container(&mut self, c: &v1::Container, report_backoff: bool) {
        let now = Instant::now();
        let d = self.sh.backoff.next(&backoff_key(&self.uid, &c.name), now);
        self.st.container_retry.insert(
            c.name.clone(),
            RetryGate {
                at: now + d,
                report_backoff,
                reported: false,
            },
        );
        self.set_wake(d);
    }

    /// F-312: `true` while `c` waits out a [`RetryGate`] (the wake-up is
    /// re-armed for its end). A refused start is reported as upstream's
    /// `CrashLoopBackOff` (and one `BackOff` event); a refused create or device bind keeps
    /// its `CreateContainerError`.
    async fn retry_gated(&mut self, c: &v1::Container, init: bool) -> bool {
        let Some(gate) = self.st.container_retry.get_mut(&c.name) else {
            return false;
        };
        let rem = gate.at.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            self.st.container_retry.remove(&c.name);
            return false;
        }
        if gate.report_backoff {
            let first = !core::mem::replace(&mut gate.reported, true);
            let delay = self
                .sh
                .backoff
                .delay(&backoff_key(&self.uid, &c.name))
                .unwrap_or(rem);
            self.report_backoff(c, init, delay, first).await;
        }
        self.set_wake(rem);
        true
    }

    async fn report_backoff(
        &mut self,
        c: &v1::Container,
        init: bool,
        delay: Duration,
        first: bool,
    ) {
        let m = &self.pod.metadata;
        let msg = format!(
            "back-off {} restarting failed container={} pod={}_{}({})",
            go_duration(delay),
            c.name,
            m.name,
            m.namespace,
            self.uid
        );
        self.set_waiting(c, "CrashLoopBackOff", msg);
        if first {
            let m = &self.pod.metadata;
            let ev = format!(
                "Back-off restarting failed container {} in pod {}_{}({})",
                c.name, m.name, m.namespace, self.uid
            );
            let fp =
                ephemeral_field_path(&self.pod, &c.name).unwrap_or_else(|| field_path(c, init));
            self.record(&fp, EventType::Warning, reason::BACKOFF, &ev)
                .await;
        }
    }

    async fn setup_volumes(&mut self) -> Result<bool> {
        if self.shutting_down() {
            return Ok(false);
        }
        if self.st.volumes.is_some() {
            return Ok(Box::pin(self.expand_on_mount()).await);
        }
        // The image-GC gate is held SHARED from the image-volume pull until
        // the setup below persisted the ownership records (the GC roots):
        // image GC never sweeps a layer pulled for a volume in between.
        let sh = Arc::clone(&self.sh);
        let publication = if has_image_volumes(&self.pod) {
            Some(sh.image_gc_gate.read().await)
        } else {
            None
        };
        // KEP-4639 image volumes are pulled before anything is materialised.
        let Some(images) = Box::pin(self.resolve_image_volumes()).await? else {
            return Ok(false);
        };
        let watch_seq_before = self.sh.volume_cache.watch_update_seq();
        let pending = self.fetch_sources(true).await?;
        let stamp_before_setup = self.current_volume_refresh_stamp_if_unchanged(watch_seq_before);
        let pending = if images.is_empty() {
            pending
        } else {
            let mut p = Arc::unwrap_or_clone(pending);
            p.images = images;
            Arc::new(p)
        };
        let waiting = waiting_claims(&self.pod, &pending);
        // A fresh worker of a pod still running on the node (e.g. after a
        // restart): its independent projections are refreshed first, and
        // from now on on their own deadlines, whatever its claims' reads,
        // planning or setup do (rc17 audit2 RC16FC-02-B). With a claim
        // waiting, its healthy CSI publications refresh too and its sandbox
        // and containers are left alone: nothing new is mounted or started
        // until the claim resolves.
        let running = self.sandbox_running().await;
        if running {
            let held = !waiting.is_empty();
            let refresh = Projections {
                waiting: &waiting,
                report: held,
                csi: held,
            };
            Box::pin(self.refresh_held_projections(Arc::clone(&pending), refresh)).await;
        }
        if running && !waiting.is_empty() {
            self.retry_sandbox();
            Box::pin(self.maybe_refresh_volumes()).await;
            return Ok(false);
        }
        let planned = plan_volumes(&self.pod, &pending, &self.facts());
        let mut plans = match planned {
            Ok(p) => p,
            Err(e) => {
                // Preserve any newly created in-flight PodCertificateRequests so
                // the next retry polls them instead of creating duplicates.
                if !pending.pod_certificates.is_empty() {
                    let mut next = self.st.sources.as_deref().cloned().unwrap_or_default();
                    for (k, v) in &pending.pod_certificates {
                        next.pod_certificates.insert(k.clone(), v.clone());
                    }
                    self.st.sources = Some(Arc::new(next));
                }
                Box::pin(self.setup_failed(&e, running)).await;
                return Ok(false);
            }
        };
        if plans.iter().any(|p| matches!(p.kind, VolumeKind::Csi(_))) {
            let runtime_use = match self.observe_sandbox().await {
                Ok(None) => RuntimeUse::NotInUse,
                Ok(Some(s)) if s.ready && s.pod_uid == self.uid => RuntimeUse::InUse,
                _ => RuntimeUse::Unknown,
            };
            stamp_runtime_use(&mut plans, runtime_use);
        }
        let Some(res) = self.materialize_volumes(plans).await else {
            return Ok(false);
        };
        match res {
            Ok((v, resolv_file)) => {
                self.st.volumes = Some(v);
                self.st.volume_refresh_stamp = if pending.csi_refresh_errors.is_empty() {
                    stamp_before_setup
                } else {
                    None
                };
                self.st.waiting_projections = false;
                self.st.resolv_conf = resolv_file;
                // Materialised: commit the sources (and token deadlines).
                self.st.sources = Some(pending);
                self.st.sources_stale = false;
                self.st.volumes_refresh_at =
                    Some(Instant::now() + self.sh.config.volume_refresh_interval);
                self.st.mount_expansion_pending = true;
                self.st.expansion.clear();
                // The ownership records are persisted: release the image-GC
                // gate before any (minutes-long) expansion RPC / API retry.
                drop(publication);
                if self.shutting_down() {
                    return Ok(false);
                }
                Ok(Box::pin(self.expand_on_mount()).await)
            }
            Err(e) => {
                if self.shutting_down() {
                    return Ok(false);
                }
                self.retain_published_csi_identities(&pending).await;
                Box::pin(self.setup_failed(&e, running)).await;
                Ok(false)
            }
        }
    }

    /// Runs `vols.setup` and renders `etc-resolv.conf` off the async runtime,
    /// returning `None` if kubelet shutdown cancels the wait.
    async fn materialize_volumes(
        &self,
        plans: Vec<VolumePlan>,
    ) -> Option<Result<(PodVolumes, Option<(PathBuf, VolumeHandle)>)>> {
        let vols = Arc::clone(&self.sh.deps.volumes);
        let before_in_use = vols.volumes_in_use();
        let uid = self.uid.clone();
        let resolv_path = self.sh.config.resolv_conf_path.clone();
        let kubelet_cfg = self.sh.config.clone();
        let pod_snapshot = Arc::clone(&self.pod);
        let res = self
            .spawn_blocking_cancellable(move || {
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
            .await?;
        notify_volumes_if_changed(&self.sh, &before_in_use);
        Some(
            res.map_err(|e| err(ErrorKind::Volume, format!("volume setup task: {e}")))
                .and_then(|r| r),
        )
    }

    /// A fresh worker's volume planning or setup failed: reported, and the
    /// sandbox retried with back-off. A running pod's projections were
    /// refreshed before the setup (and keep their own deadlines); its
    /// healthy existing CSI publications are refreshed here, since the
    /// failed setup republished none of them (rc17 audit2 RC16FC-02-B).
    async fn setup_failed(&mut self, e: &Error, running: bool) {
        let msg = mount_failed_message("MountVolume.SetUp failed", e.detail());
        self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
            .await;
        if running {
            let _ = self.refresh_csi_or_report().await;
        }
        self.retry_sandbox();
    }

    /// [`Self::refresh_existing_csi`], a failure reported as `FailedMount`.
    /// Returns `true` if `refresh_existing_csi` errored.
    async fn refresh_csi_or_report(&mut self) -> bool {
        if let Err(e) = Box::pin(self.refresh_existing_csi()).await {
            let msg = mount_failed_message("MountVolume.SetUp failed", e.detail());
            self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                .await;
            return true;
        }
        false
    }

    /// The projections of a fresh worker's running pod whose volume setup
    /// failed or waits: refreshed now, then on their own deadlines
    /// ([`Self::maybe_refresh_volumes`]), independent of the sandbox
    /// back-off.
    async fn refresh_held_projections(
        &mut self,
        pending: Arc<VolumeSources>,
        refresh: Projections<'_>,
    ) {
        if let Err(e) = Box::pin(self.refresh_independent(pending, refresh)).await {
            let msg = mount_failed_message("MountVolume.SetUp failed", e.detail());
            self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                .await;
        }
        if !self.st.waiting_projections {
            self.st.waiting_projections = true;
            self.st.volumes_refresh_at =
                Some(Instant::now() + self.sh.config.volume_refresh_interval);
        }
    }

    /// Upstream mount-time node expansion (`expandVolumeDuringMount`), owed
    /// once after every fresh volume setup: `false` (sandbox retried with
    /// back-off, `FailedMount` recorded) while it fails, so no container
    /// starts on a volume whose node expansion is still pending.
    async fn expand_on_mount(&mut self) -> bool {
        if self.shutting_down() {
            return false;
        }
        if !self.st.mount_expansion_pending {
            return true;
        }
        match Box::pin(self.expand_claim_volumes(false)).await {
            Ok(()) => {
                if self.shutting_down() {
                    return false;
                }
                self.st.mount_expansion_pending = false;
                true
            }
            Err(e) => {
                if self.shutting_down() {
                    return false;
                }
                let msg = mount_failed_message(
                    "MountVolume.Setup failed while expanding volume",
                    e.detail(),
                );
                self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                    .await;
                self.retry_sandbox();
                false
            }
        }
    }

    /// CSI node expansion + `pvc/status` reconciliation of every CSI-bound
    /// `persistentVolumeClaim` volume of the pod
    /// ([`crate::volume_expansion::expand_claim_volume`]); `online`: the pod
    /// is running (failures are recorded as `VolumeResizeFailed`).
    ///
    /// # Errors
    /// The first volume's retryable failure (every volume is attempted).
    async fn expand_claim_volumes(&mut self, online: bool) -> Result<()> {
        let Some(sources) = self.st.sources.clone() else {
            return Ok(());
        };
        let mut first: Option<Error> = None;
        let mut memos = core::mem::take(&mut self.st.expansion);
        for vol in claim_volumes(&self.pod, &sources) {
            if self.shutting_down() {
                self.st.expansion.extend(memos);
                return Ok(());
            }
            let key = vol.expansion_key();
            let mut memo = memos.remove(&key).unwrap_or_default();
            let (vols, uid, name) = (
                Arc::clone(&self.sh.deps.volumes),
                self.uid.clone(),
                vol.volume.clone(),
            );
            let supported = {
                let (vols, uid, name) = (Arc::clone(&vols), uid.clone(), name.clone());
                move || {
                    let (vols, uid, name) = (Arc::clone(&vols), uid.clone(), name.clone());
                    async move {
                        tokio::task::spawn_blocking(move || vols.csi_expand_supported(&uid, &name))
                            .await
                            .map_err(|e| {
                                err(ErrorKind::Volume, format!("volume capability task: {e}"))
                            })
                            .and_then(|r| r)
                    }
                }
            };
            let expand = move |bytes: i64, secrets: BTreeMap<String, String>| {
                let (vols, uid, name) = (Arc::clone(&vols), uid.clone(), name.clone());
                async move {
                    tokio::task::spawn_blocking(move || {
                        vols.expand_csi(&uid, &name, bytes, &secrets)
                    })
                    .await
                    .map_err(|e| err(ErrorKind::Volume, format!("volume expansion task: {e}")))
                    .and_then(|r| r)
                }
            };
            let now = self.sh.deps.clock.now();
            let (client, ctx) = (&*self.sh.deps.client, &self.sh.ctx);
            let mut stop = self.shutdown.clone();
            let res = {
                let fut = expand_claim_volume(client, ctx, &vol, &mut memo, now, supported, expand);
                tokio::select! {
                    biased;
                    _ = stop.changed() => {
                        self.st.expansion.insert(key, memo);
                        self.st.expansion.extend(memos);
                        return Ok(());
                    }
                    res = Box::pin(fut) => res,
                }
            };
            self.st.expansion.insert(key, memo);
            if self.shutting_down() {
                self.st.expansion.extend(memos);
                return Ok(());
            }
            match res {
                Ok(report) => {
                    self.st.expansion_error.remove(&vol.volume);
                    self.report_expansion(&vol, &report).await;
                }
                Err(e) => {
                    let repeated = self
                        .st
                        .expansion_error
                        .get(&vol.volume)
                        .is_some_and(|last| last == e.detail());
                    if online && !repeated {
                        let msg = format!(
                            "NodeExpandVolume.NodeExpandVolume failed for volume {:?}: {}",
                            vol.csi.pv_name,
                            e.detail()
                        );
                        self.record("", EventType::Warning, reason::VOLUME_RESIZE_FAILED, &msg)
                            .await;
                    }
                    self.st
                        .expansion_error
                        .insert(vol.volume.clone(), e.detail().to_owned());
                    first.get_or_insert(e);
                }
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Events for one [`ExpansionReport`] (upstream
    /// `FileSystemResizeSuccessful` / `FileSystemResizeFailed`).
    async fn report_expansion(&mut self, vol: &ClaimVolume, report: &ExpansionReport) {
        let pv = &vol.csi.pv_name;
        let (ty, why, msg) = match report {
            ExpansionReport::Expanded { .. } => (
                EventType::Normal,
                reason::FILE_SYSTEM_RESIZE_SUCCESSFUL,
                format!(
                    "MountVolume.NodeExpandVolume succeeded for volume {pv:?} {}",
                    self.sh.config.node_name
                ),
            ),
            ExpansionReport::ReadOnly { .. } => (
                EventType::Warning,
                reason::FILE_SYSTEM_RESIZE_FAILED,
                format!(
                    "MountVolume.NodeExpandVolume failed for volume {pv:?} requested read-only \
                     file system"
                ),
            ),
            ExpansionReport::FailedPrecondition { message, .. } => (
                EventType::Warning,
                reason::VOLUME_RESIZE_FAILED,
                format!("MountVolume.NodeExpandVolume failed for volume {pv:?}: {message}"),
            ),
            _ => return,
        };
        self.record("", ty, why, &msg).await;
    }

    /// KEP-4639 (`image` volumes, GA in 1.35): resolves the image of every
    /// `image` volume through the kubelet's image service with exactly the
    /// container-image policy ([`Self::ensure_image_ref`]: `pullPolicy`
    /// `Always` / `IfNotPresent` / `Never` — defaulted from the reference
    /// like a container image —, `imagePullSecrets`, credential provenance,
    /// pull back-off and `Pulling` / `Pulled` / `Failed` events).
    ///
    /// `Ok(None)` while any of them is unavailable: a `FailedMount` event
    /// names the volume and every container mounting it reports the pull
    /// reason (`ErrImagePull`, `ImagePullBackOff`, `ErrImageNeverPull`) as
    /// its waiting state, like upstream; the sync is retried (after the
    /// pull back-off). An empty `reference` or an unknown `pullPolicy` is
    /// never pulled.
    ///
    /// A volume the node still records for this pod UID
    /// ([`VolumeManager::recorded_image_volumes`]: a kubelet restart under
    /// a surviving pod) is ADOPTED as recorded — never re-pulled, even with
    /// `pullPolicy: Always` — so every container of one pod UID sees one
    /// image generation, as upstream (which pulls once per volume setup).
    async fn resolve_image_volumes(&mut self) -> Result<Option<BTreeMap<String, ImageVolume>>> {
        let wanted: Vec<(String, v1::ImageVolumeSource)> = self
            .pod
            .spec
            .volumes
            .iter()
            .filter_map(|v| {
                v.volume_source
                    .image
                    .as_deref()
                    .map(|i| (v.name.clone(), i.clone()))
            })
            .collect();
        let recorded = if wanted.is_empty() {
            BTreeMap::new()
        } else {
            let vols = Arc::clone(&self.sh.deps.volumes);
            let uid = self.uid.clone();
            let read = tokio::task::spawn_blocking(move || vols.recorded_image_volumes(&uid))
                .await
                .map_err(|e| err(ErrorKind::Volume, format!("image volume records task: {e}")))
                .and_then(|r| r);
            match read {
                Ok(r) => r,
                Err(e) => {
                    // Unreadable records: never guess a generation.
                    let msg = mount_failed_message("MountVolume.SetUp failed", e.detail());
                    self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                        .await;
                    self.retry_sandbox();
                    return Ok(None);
                }
            }
        };
        let mut out = BTreeMap::new();
        for (name, src) in wanted {
            if let Some(adopted) = recorded.get(&name).filter(|r| r.reference == src.reference) {
                out.insert(name, adopted.clone());
                continue;
            }
            let policy = crate::lifecycle::image_volume_pull_policy(&src);
            let outcome = match policy {
                _ if src.reference.trim().is_empty() => ImageOutcome::Waiting(
                    "ErrImagePull".to_owned(),
                    "image volume has an empty reference".to_owned(),
                ),
                None => ImageOutcome::Waiting(
                    "ErrImagePull".to_owned(),
                    format!("unsupported pullPolicy {:?}", src.pull_policy),
                ),
                Some(policy) => {
                    let key = format!("volume/{name}");
                    Box::pin(self.ensure_image_ref(&src.reference, policy, &key, "")).await?
                }
            };
            match outcome {
                ImageOutcome::Ready(ready) => {
                    let (img, _auth) = *ready;
                    out.insert(
                        name,
                        ImageVolume {
                            reference: src.reference,
                            image_id: img.image_id,
                            layers: img.layers,
                        },
                    );
                }
                ImageOutcome::Waiting(why, msg) => {
                    let detail =
                        format!("MountVolume.SetUp failed for volume {name:?} : {why}: {msg}");
                    self.record("", EventType::Warning, reason::FAILED_MOUNT, &detail)
                        .await;
                    // `ensure_image_ref` already scheduled the retry (pull
                    // back-off / failure resync), exactly as for a container.
                    self.set_waiting_for_volume(&name, &why, &msg);
                    return Ok(None);
                }
                ImageOutcome::Aborted => return Ok(None),
            }
        }
        // Every image volume resolved: drop the waiting reasons they set.
        for c in core::mem::take(&mut self.st.image_volume_waiting) {
            self.st.waiting.remove(&c);
        }
        Ok(Some(out))
    }

    /// Reports `(why, msg)` as the waiting state of every init / app
    /// container mounting volume `name`.
    fn set_waiting_for_volume(&mut self, name: &str, why: &str, msg: &str) {
        let pod = Arc::clone(&self.pod);
        let containers = pod
            .spec
            .init_containers
            .iter()
            .chain(pod.spec.containers.iter().flatten());
        for c in containers {
            if c.volume_mounts.iter().any(|m| m.name == name) {
                self.st
                    .waiting
                    .insert(c.name.clone(), (why.to_owned(), msg.to_owned()));
                self.st.image_volume_waiting.insert(c.name.clone());
            }
        }
    }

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

    /// IPs of an adoptable existing sandbox (kubelet restart), `None` if it
    /// must be (re)created.
    async fn adoptable_ips(&self, observed: Option<&SandboxInfo>) -> Result<Option<Vec<String>>> {
        let pod = Arc::clone(&self.pod);
        let rt = Arc::clone(&self.sh.deps.runtime);
        let net = Arc::clone(&self.sh.deps.network);
        // Adoption needs a Ready sandbox *and* (unless hostNetwork) its
        // observed pod IPs; a Ready but IP-less sandbox is stale and is
        // recreated rather than re-`ADD`ed.
        //
        // `status` distinguishes a confirmed missing / unready attachment
        // (`Ok(None)`: e.g. no committed result, or an interrupted `DEL` in
        // progress — torn down and re-`ADD`ed) from an inconclusive
        // observation (`Err`: e.g. a transient journal read error): the
        // latter never destroys a healthy Ready sandbox and its running
        // containers — the sync fails transiently and observation is retried.
        //
        // A runtime that owns pod networking (CRI: the runtime runs CNI
        // itself, [`PodRuntime::sandbox_ips`]) reports the IPs instead of
        // the kubelet's own attachment.
        let runtime_ips = match observed {
            Some(s) if s.ready && !pod.spec.host_network => {
                rt.sandbox_ips(&self.uid).await.map_err(|e| {
                    err(
                        e.kind(),
                        format!(
                            "runtime pod network status is inconclusive (sandbox kept, retrying): {}",
                            e.detail()
                        ),
                    )
                })?
            }
            _ => None,
        };
        Ok(match (observed, runtime_ips) {
            (Some(s), _) if s.ready && pod.spec.host_network => Some(Vec::new()),
            (Some(s), Some(ips)) if s.ready => (!ips.is_empty()).then_some(ips),
            (Some(s), None) if s.ready => match net.status(&self.uid).await {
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
        })
    }

    /// Volumes → sandbox → network. `Ok(false)` = not ready yet (retry later).
    ///
    /// An existing sandbox (kubelet restart) is only adopted when the
    /// runtime reports it `Ready`; a not-ready leftover is removed first. A
    /// freshly created sandbox always gets a fresh CNI attachment (any
    /// cached / journaled attachment of a previous sandbox is torn down).
    ///
    /// Before anything is adopted or created, the runtime must confirm it
    /// can honour the Pod's isolation ([`PodRuntime::check_sandbox`]): an
    /// existing sandbox of a Pod it cannot isolate (e.g. `hostUsers: false`
    /// on a runtime without user namespaces, left over from a kubelet that
    /// did not check) is torn down — never adopted — and no container is
    /// (re)started.
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    async fn ensure_sandbox(&mut self) -> Result<bool> {
        self.st.sandbox_withheld = false;
        if self.st.sandbox_retry_at.is_some() && self.st.waiting_projections {
            // rc17 audit2 RC16FC-02-B: a waiting claim's sandbox back-off
            // never delays the pod's projection deadlines (it may also find
            // the claim resolved and end the back-off).
            Box::pin(self.maybe_refresh_volumes()).await;
        }
        if let Some(at) = self.st.sandbox_retry_at {
            let now = Instant::now();
            if now < at {
                self.set_wake(at - now);
                return Ok(false);
            }
        }
        let Some(mut cfg) = Box::pin(self.prepare_sandbox_config()).await? else {
            return Ok(false);
        };
        let pod = Arc::clone(&self.pod);
        let rt = Arc::clone(&self.sh.deps.runtime);
        let userns_required = cfg.user_namespace_required;
        let runtime_handler = cfg.runtime_handler.clone();
        if !self.setup_volumes().await? {
            return Ok(false);
        }
        let observed = self.observe_sandbox().await?;
        let isolation_mismatch = userns_required
            && observed
                .as_ref()
                .is_some_and(|s| !sandbox_has_user_namespace(s));
        let changed = observed.as_ref().and_then(|s| {
            if userns_required && !sandbox_has_user_namespace(s) {
                // Astra R3 P1-3: a `hostUsers: false` pod is never adopted
                // into a sandbox (e.g. one left by an older kubelet) that
                // runs in the host user namespace.
                Some(
                    "the pod requires a user namespace (hostUsers: false) and the sandbox runs without one"
                        .to_owned(),
                )
            } else if !rt.sandbox_matches_handler(s, &runtime_handler) {
                Some(format!(
                    "sandbox runtime handler {:?} does not serve the requested handler {runtime_handler:?}",
                    s.runtime_handler
                ))
            } else if !sandbox_namespace_modes_match(&self.pod, s) {
                Some(namespace_modes_mismatch(&self.pod, s))
            } else if !self.sandbox_user_ns_matches(s, &runtime_handler) {
                Some("sandbox user namespace does not match requested isolation".to_owned())
            } else {
                None
            }
        });
        let adopted = if let Some(why) = changed {
            let msg = format!("Pod sandbox changed, it will be killed and re-created: {why}");
            self.record("", EventType::Normal, reason::SANDBOX_CHANGED, &msg)
                .await;
            None
        } else {
            self.adoptable_ips(observed.as_ref()).await?
        };
        if adopted.is_none() {
            let stale_net = !pod.spec.host_network && self.network_attached().await;
            let kill_mode = if isolation_mismatch {
                KillMode::Forced
            } else {
                KillMode::graceful(&pod)
            };
            let hn = observed.as_ref().and_then(|s| s.host_network);
            if (observed.is_some() || stale_net)
                && !Box::pin(self.release_stale_sandbox(kill_mode, hn)).await
            {
                self.retry_sandbox();
                return Ok(false);
            }
            self.st.sandbox_withheld = self.sandbox_not_recreated();
            if self.st.sandbox_withheld {
                return Ok(false);
            }
            if let Some(at) = self.st.sandbox_recreate_at {
                let remaining = at.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    self.set_wake(remaining);
                    return Ok(false);
                }
            }
            let Some(user_ns) = self.sandbox_user_ns(&runtime_handler).await else {
                self.retry_sandbox();
                return Ok(false);
            };
            cfg.user_ns = user_ns;
            if let Some(m) = user_ns {
                cfg.user_namespace = Some(m.to_user_namespace());
            }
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
            self.st.sandbox_attempted = true;
            // `create_sandbox` is idempotent: it also succeeds when a sandbox
            // for this UID appeared since the observation above — possibly
            // one created with ANOTHER handler (or with unknown `None`
            // provenance, or without a required user namespace). Provenance
            // and user-namespace isolation are therefore re-verified on the
            // post-create observation too, before any CNI `ADD` or container
            // start; a mismatch is refused (torn down below and retried),
            // never adopted.
            let created = self.create_and_verify_sandbox(&cfg).await;
            if let Err(e) = created {
                let msg = format!("Failed to create pod sandbox: {e}");
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                // Reserve ordered teardown (`StopPodSandbox`: stop/remove
                // containers, CNI `DEL`, then stop/remove sandbox) for a
                // follow-up observation that positively confirms a stale
                // sandbox (NotReady, handler mismatch, or missing userns). A
                // healthy Ready matching sandbox (e.g. raced into existence
                // before a transient post-create `list_sandboxes` error) or an
                // inconclusive `Err(_)` observation must NOT be torn down
                // here — retry through the existing adoption checks instead.
                // A failed `DEL` keeps a stale sandbox (and its netns) pinned
                // so the retry repeats the teardown first. Never a bare
                // `remove_sandbox` here.
                let follow_up = self.observe_sandbox().await;
                if post_create_sandbox_confirmed_stale_with(
                    &follow_up,
                    &cfg.runtime_handler,
                    cfg.user_namespace_required,
                    // Astra R2 P1-1: a mode mismatch is positively stale.
                    |s, req| {
                        rt.sandbox_matches_handler(s, req) && sandbox_namespace_modes_match(&pod, s)
                    },
                ) {
                    let mode = if cfg.user_namespace_required
                        && matches!(&follow_up, Ok(Some(s)) if !sandbox_has_user_namespace(s))
                    {
                        KillMode::Forced
                    } else {
                        KillMode::graceful(&pod)
                    };
                    let hn = match &follow_up {
                        Ok(Some(s)) => s.host_network,
                        Ok(None) | Err(_) => None,
                    };
                    let _released = Box::pin(self.release_stale_sandbox(mode, hn)).await;
                }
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
        if self.st.etc_hosts_ips.as_ref() != Some(&self.st.pod_ips) {
            let vols = Arc::clone(&self.sh.deps.volumes);
            let uid = self.uid.clone();
            let pod_snapshot = Arc::clone(&self.pod);
            let pod_ips = self.st.pod_ips.clone();
            let pod_ips_rendered = pod_ips.clone();
            let kubelet_cfg = self.sh.config.clone();
            let hosts_res = tokio::task::spawn_blocking(move || {
                let host_etc = if pod_snapshot.spec.host_network {
                    read_host_etc_hosts(std::path::Path::new("/etc/hosts"))
                } else {
                    None
                };
                match render_pod_hosts(&pod_snapshot, &pod_ips, &kubelet_cfg, host_etc.as_deref()) {
                    Some(content) => vols.write_pod_file(&uid, "etc-hosts", content.as_bytes()),
                    None => Ok(None),
                }
            })
            .await
            .map_err(|e| err(ErrorKind::Volume, format!("etc-hosts task: {e}")))
            .and_then(|r| r);
            match hosts_res {
                Ok(hosts_file) => {
                    self.st.etc_hosts = hosts_file;
                    self.st.etc_hosts_ips = Some(pod_ips_rendered);
                }
                Err(e) => {
                    let msg = format!("CreateEtcHosts failed: {}", e.detail());
                    self.record("", EventType::Warning, reason::FAILED_MOUNT, &msg)
                        .await;
                    self.retry_sandbox();
                    return Ok(false);
                }
            }
        }
        self.st.sandbox_ready_since = Some(Instant::now());
        self.st.sandbox_recreate_at = None;
        self.st.sandbox_retry_at = None;
        self.st.not_ready_attempts = 0;
        self.sh.backoff.reset(&format!("sandbox/{}/pod", self.uid));
        Ok(true)
    }

    /// Creates a sandbox and re-verifies that the observed Ready sandbox's
    /// handler provenance and required user-namespace isolation match `cfg`
    /// before any CNI `ADD` or container start.
    async fn create_and_verify_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        let rt = Arc::clone(&self.sh.deps.runtime);
        rt.create_sandbox(cfg).await?;
        match self.observe_sandbox().await? {
            Some(s) if s.ready => {
                if !rt.sandbox_matches_handler(&s, &cfg.runtime_handler) {
                    return Err(err(
                        ErrorKind::Runtime,
                        format!(
                            "sandbox observed after creation has runtime handler {:?} but the \
                             Pod requires {:?}; refusing to adopt it",
                            s.runtime_handler, cfg.runtime_handler
                        ),
                    ));
                }
                // Astra R2 P1-1: an `AlreadyExists` sandbox with other
                // PID / IPC modes never reaches CNI `ADD` or a container
                // start (the stale follow-up below then tears it down).
                if !sandbox_namespace_modes_match(&self.pod, &s) {
                    return Err(err(
                        ErrorKind::Runtime,
                        namespace_modes_mismatch(&self.pod, &s),
                    ));
                }
                if cfg.user_namespace_required && !sandbox_has_user_namespace(&s) {
                    return Err(err(
                        ErrorKind::Config,
                        "hostUsers: false: the runtime created a sandbox without a pod user namespace",
                    ));
                }
                if let Some(expected) = cfg.user_ns {
                    let observed = s.user_ns.or_else(|| {
                        s.user_namespace
                            .as_ref()
                            .and_then(crate::runtime::UserNamespaceMapping::to_user_ns)
                    });
                    if observed != Some(expected) {
                        return Err(err(
                            ErrorKind::Runtime,
                            "sandbox user namespace does not match requested isolation",
                        ));
                    }
                }
                Ok(())
            }
            _ => Err(err(
                ErrorKind::Runtime,
                "sandbox is not ready after creation",
            )),
        }
    }

    /// Runs the pre-adoption isolation gates before volume setup:
    /// 1. For `hostUsers: false`, inspects any existing sandbox via
    ///    [`PodRuntime::pod_sandbox`] and force-evicts an unisolated one
    ///    before `RuntimeClass` resolution or volume setup can defer it.
    /// 2. Resolves `spec.runtimeClassName` to its handler.
    /// 3. Confirms the target backend can honour the Pod's isolation via
    ///    [`PodRuntime::check_sandbox`].
    async fn prepare_sandbox_config(&mut self) -> Result<Option<SandboxConfig>> {
        let pod = Arc::clone(&self.pod);
        let rt = Arc::clone(&self.sh.deps.runtime);
        let evicted = if pod.spec.host_users == Some(false) {
            match Box::pin(self.evict_unisolated_sandbox()).await? {
                EvictOutcome::None => false,
                EvictOutcome::Evicted => true,
                EvictOutcome::Retry => return Ok(None),
            }
        } else {
            false
        };
        let runtime_handler = match self.runtime_handler().await {
            Ok(h) => h,
            Err(e) => {
                // Definitive RuntimeClass failure (not found or empty handler):
                // tear down any pre-existing sandbox so a previous kubelet's
                // sandbox never stays running under the wrong handler while
                // RuntimeClass or volume setup retries.
                let stale = if e.kind() == ErrorKind::Api {
                    None
                } else {
                    self.observe_sandbox().await?
                };
                if let Some(old) = stale {
                    self.record(
                        "",
                        EventType::Normal,
                        reason::SANDBOX_CHANGED,
                        "Pod sandbox changed, it will be killed and re-created.",
                    )
                    .await;
                    let _released = Box::pin(self.invalidate_sandbox(old.host_network)).await;
                }
                let msg = format!("Failed to create pod sandbox: {}", e.detail());
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                self.retry_sandbox();
                return Ok(None);
            }
        };
        self.st.runtime_handler = Some(runtime_handler.clone());
        let mut cfg = sandbox_config(&self.uid, &pod, runtime_handler);
        if !pod.spec.host_network {
            match pod_kernel_hostname(&pod, &self.sh.config.cluster_domain) {
                Ok(h) => cfg.hostname = h,
                Err(e) => {
                    let msg = format!("Failed to create pod sandbox: {e}");
                    self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                        .await;
                    self.retry_sandbox();
                    return Ok(None);
                }
            }
        }
        let precheck = if !rt.supports_runtime_handler(&cfg.runtime_handler) {
            Err(err(
                ErrorKind::Unsupported,
                format!(
                    "runtime handler {:?} is not supported by the container runtime",
                    cfg.runtime_handler
                ),
            ))
        } else {
            rt.check_sandbox(&cfg)
        };
        if let Err(e) = precheck {
            if evicted {
                let msg = format!("Failed to create pod sandbox: {e}");
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                self.retry_sandbox();
            } else {
                Box::pin(self.refuse_sandbox(&e)).await?;
            }
            return Ok(None);
        }
        if let Some(s) = self.observe_sandbox().await? {
            if !self.sandbox_user_ns_matches(&s, &cfg.runtime_handler) {
                let why = if !rt.sandbox_matches_handler(&s, &cfg.runtime_handler) {
                    format!(
                        "sandbox runtime handler {:?} does not serve the requested handler {:?}",
                        s.runtime_handler, cfg.runtime_handler
                    )
                } else if !sandbox_namespace_modes_match(&pod, &s) {
                    namespace_modes_mismatch(&pod, &s)
                } else {
                    "sandbox user namespace does not match requested isolation".to_owned()
                };
                let msg = format!("Pod sandbox changed, it will be killed and re-created: {why}");
                self.record("", EventType::Normal, reason::SANDBOX_CHANGED, &msg)
                    .await;
                let mode = if cfg.user_namespace_required && !sandbox_has_user_namespace(&s) {
                    KillMode::Forced
                } else {
                    KillMode::graceful(&pod)
                };
                if !Box::pin(self.invalidate_sandbox_with(mode, s.host_network)).await {
                    return Ok(None);
                }
            }
        }
        Ok(Some(cfg))
    }

    /// Inspects any existing sandbox of a `hostUsers: false` pod via the
    /// authoritative [`PodRuntime::pod_sandbox`] BEFORE `RuntimeClass`
    /// resolution or volume setup can fail and defer teardown: a sandbox
    /// lacking a confirmed pod user namespace is force-killed at once, never
    /// left running while `RuntimeClass` lookup or volume mounting retries.
    async fn evict_unisolated_sandbox(&mut self) -> Result<EvictOutcome> {
        let Some(s) = self.observe_sandbox().await? else {
            return Ok(EvictOutcome::None);
        };
        if sandbox_has_user_namespace(&s) {
            return Ok(EvictOutcome::None);
        }
        let msg = "Pod sandbox changed, it will be killed and re-created: \
                   the pod requires a user namespace (hostUsers: false) and the sandbox runs without one";
        self.record("", EventType::Normal, reason::SANDBOX_CHANGED, msg)
            .await;
        self.st.sandbox_attempted = true;
        self.stop_listed_probes().await;
        self.st.post_started.clear();
        if !Box::pin(self.release_stale_sandbox(KillMode::Forced, s.host_network)).await {
            self.retry_sandbox();
            return Ok(EvictOutcome::Retry);
        }
        Ok(EvictOutcome::Evicted)
    }

    /// The runtime cannot honour this Pod's isolation (`e` from
    /// [`PodRuntime::check_sandbox`]): fail closed. Any existing sandbox
    /// (and its CNI attachment) is torn down with every container in it —
    /// it is never adopted — and sandbox creation is retried with back-off
    /// (reporting `FailedCreatePodSandBox` each time), so no container of
    /// the Pod ever runs.
    async fn refuse_sandbox(&mut self, e: &Error) -> Result<()> {
        let observed = self.observe_sandbox().await?;
        let stale_net = !self.pod.spec.host_network && self.network_attached().await;
        if observed.is_some() || stale_net {
            if observed.is_some() {
                self.record(
                    "",
                    EventType::Normal,
                    reason::SANDBOX_CHANGED,
                    "Pod sandbox changed, it will be killed and re-created.",
                )
                .await;
            }
            // Containers are listed (and reported terminated) from now on.
            self.st.sandbox_attempted = true;
            self.stop_listed_probes().await;
            self.st.post_started.clear();
            // A failed teardown (`FailedKillPod`) is retried with the
            // back-off below; the sandbox is still never adopted.
            //
            // Forced (Astra R4 P1): a container of a sandbox that cannot
            // honour the Pod's isolation (e.g. running in the host user
            // namespace while `hostUsers: false` is required) is killed at
            // once — never left running for the Pod-selected
            // `terminationGracePeriodSeconds`, and no `preStop` runs in it.
            let hn = observed.as_ref().and_then(|s| s.host_network);
            let _released = Box::pin(self.release_stale_sandbox(KillMode::Forced, hn)).await;
        }
        let msg = format!("Failed to create pod sandbox: {e}");
        self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
            .await;
        self.retry_sandbox();
        Ok(())
    }

    /// CNI `ADD` (or, for an adopted sandbox, reuse of its observed IPs);
    /// cleans up on failure.
    async fn ensure_network(&mut self, adopted: Option<Vec<String>>) -> bool {
        let net = Arc::clone(&self.sh.deps.network);
        if let Some(ips) = adopted.filter(|ips| !ips.is_empty()) {
            self.st.pod_ips = ips;
            return true;
        }
        let rt = Arc::clone(&self.sh.deps.runtime);
        match rt.sandbox_ips(&self.uid).await {
            Ok(None) => {}
            Ok(Some(ips)) if !ips.is_empty() => {
                self.st.pod_ips = ips;
                return true;
            }
            res => {
                // The runtime owns the pod network but produced no usable
                // IP: the sandbox is recreated (with back-off), never
                // attached a second time by the kubelet's own CNI.
                let detail = match res {
                    Err(e) => e.to_string(),
                    Ok(_) => "runtime reported no pod IP".to_owned(),
                };
                let msg = format!(
                    "Failed to create pod sandbox: failed to get network status for sandbox {:?}: {detail}",
                    self.uid
                );
                self.record("", EventType::Warning, reason::FAILED_CREATE_SANDBOX, &msg)
                    .await;
                let _stop = rt.stop_sandbox(&self.uid, Duration::ZERO).await.is_err();
                let _rm = rt.remove_sandbox(&self.uid).await.is_err();
                self.retry_sandbox();
                return false;
            }
        }
        // F-208: no new pod network while NetworkPolicy enforcement of this
        // node is unverified (upstream `NetworkNotReady`); retried.
        if let Some(hold) = self.sh.health.snapshot().pod_network_holds.first() {
            let msg = format!("network is not ready: {}", hold.message());
            self.record("", EventType::Warning, reason::NETWORK_NOT_READY, &msg)
                .await;
            self.retry_sandbox();
            return false;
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

    /// F340-R5-4 (coordinator r6 (A)): the one observation funnel. Every
    /// successful runtime listing this worker takes while the pod may still
    /// start anything is merged **whole** into the journal (every record,
    /// the garbage past the two newest incarnations included; advance only,
    /// lost attempts recovered and completed regular init containers
    /// synthesized: [`Self::reconcile_entries`]) and durably written
    /// **before** this returns: no status, predicate, probe cleanup or
    /// garbage collection ever acts on a listing that is not durable.
    /// Garbage is removed only after that write, and only with `collect`
    /// (never before a sandbox was attempted: F-330 lists read-only then).
    /// `Err` (the listing or the write failed): the caller decides nothing
    /// from it. Before the journal is loaded nothing is merged
    /// ([`Self::ensure_journal`] reconciles its own listing).
    ///
    /// Outside it, by design: admission's [`Self::has_existing_runtime_state`]
    /// (no journal exists yet; it decides only admission), and the
    /// termination paths (`kill_attempt`, [`Self::cleanup`],
    /// [`Self::wait_logs_drained`], teardown), after which the pod never
    /// starts anything again.
    async fn observe(&mut self, collect: bool) -> Result<HashMap<String, Incarnations>> {
        let list = self.observe_list().await?;
        if collect {
            self.st.kill_marks.retain(&list);
        }
        let (groups, garbage) = group_containers(list);
        if collect {
            let rt = Arc::clone(&self.sh.deps.runtime);
            for id in garbage {
                let _gc = rt.remove_container(&id).await.is_err();
            }
        }
        Ok(groups)
    }

    /// [`Self::observe`] for a caller that needs every record (a teardown
    /// removes them all): the whole listing, merged and durable, nothing
    /// collected.
    async fn observe_list(&mut self) -> Result<Vec<ContainerInfo>> {
        let list = self
            .sh
            .deps
            .runtime
            .list_containers(Some(&self.uid))
            .await?;
        if self.st.journal_ready {
            self.journal_merge(&list);
            let (groups, _garbage) = group_containers(list.clone());
            self.reconcile_entries(&groups);
            self.persist_journal()?;
        }
        Ok(list)
    }

    /// Stops the probes of every container the runtime lists, from a
    /// funnelled listing ([`Self::observe`]; F340-R5-4: a probe cleanup's
    /// listing is evidence too). Nothing on a failed one (the teardown
    /// that follows stops them from its own listing).
    async fn stop_listed_probes(&mut self) {
        if let Ok(list) = self.observe_list().await {
            for c in &list {
                self.sh.probes.stop(&c.id);
            }
        }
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
        self.capture_evidence(groups);
        self.st.adopted = true;
        let pod = Arc::clone(&self.pod);
        let reported = reported_by_id(&pod);
        // F-330 r3 (R2-3): initialization is restored only here — from the
        // inventory of the sandbox this sync adopted (or just created),
        // never from an observation made before the sandbox was decided.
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
                // F-303: a `kubectl debug` container is checked like any
                // other kind (it never gets probes either way).
                if let Ok(crate::runtime::AppArmorProfile::Localhost(_)) =
                    crate::apparmor::resolve_by_name(&pod, &cur.name)
                {
                    self.st.confinement_pending.insert(cur.id.clone());
                }
                continue;
            }
            let Some((spec, _)) = find_spec(&pod, &cur.name) else {
                continue;
            };
            if !cur.is_running() {
                continue;
            }
            self.st.post_started.insert(cur.id.clone());
            let full_id = format!("{}{}", crate::status::CONTAINER_ID_PREFIX, cur.id);
            let prev = reported.get(full_id.as_str());
            // F-303: a container that predates the runtime's `Localhost`
            // support may run unconfined; it is not treated as running (no
            // probes) until `verify_adopted_confinement` checked it.
            // Only `Localhost` is checked (F-289 scope): the rest, and a
            // profile that does not resolve, are adopted as before.
            if let Ok(crate::runtime::AppArmorProfile::Localhost(_)) =
                crate::apparmor::resolve(&pod, &cur.name, spec.security_context.as_deref())
            {
                self.st.confinement_pending.insert(cur.id.clone());
                continue;
            }
            self.start_adopted_probes(cur, spec, prev.copied(), now_ns);
        }
    }

    /// F-330: the part of adoption read from the last API status — the image
    /// each current incarnation was created from, owed spec-change
    /// restarts and image IDs — captured ONCE, from the
    /// observation behind this worker's first status write, i.e. before it
    /// publishes anything that could replace that evidence. Nothing is
    /// started, stopped or probed (only a stale resize-restart checkpoint is
    /// cleared, as adoption always did).
    fn capture_evidence(&mut self, groups: &HashMap<String, Incarnations>) {
        if self.st.evidence_captured {
            return;
        }
        self.st.evidence_captured = true;
        let pod = Arc::clone(&self.pod);
        let reported = reported_by_id(&pod);
        for inc in groups.values() {
            let Some(cur) = inc.current.as_ref() else {
                continue;
            };
            let Some((spec, init)) = find_spec(&pod, &cur.name) else {
                continue;
            };
            // A still-listed predecessor may also be the last published
            // running image. Do not reconstruct its spent restart marker.
            let superseded = self
                .st
                .journal
                .get(&cur.name)
                .is_some_and(|e| !e.held && !e.hint && e.current.attempt > cur.attempt);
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
                    if !superseded {
                        self.st.spec_changed.insert(cur.id.clone());
                    }
                } else if cur.started_ns > 0 {
                    self.sh
                        .alloc
                        .clear_resize_restart(&self.uid, &cur.name)
                        .ok();
                }
            }
            let full_id = format!("{}{}", crate::status::CONTAINER_ID_PREFIX, cur.id);
            let prev = reported.get(full_id.as_str());
            // A status PUT may never have succeeded. Match both ID and
            // attempt, so an older listed exit cannot borrow a successor's
            // image or revive a spent replacement.
            let recorded = self
                .st
                .journal
                .get(&cur.name)
                .filter(|e| e.current.id == cur.id && e.current.attempt == cur.attempt)
                .and_then(|e| e.image.as_ref());
            if let Some(image) = recorded
                .or_else(|| prev.map(|s| &s.image))
                .filter(|s| !s.is_empty())
            {
                // The image the container was created from (detects a spec
                // change made while the kubelet was down, or one whose
                // replacement had not started yet).
                self.st.started_image.insert(cur.id.clone(), image.clone());
                // Exited, but never reported as a final `terminated` exit
                // (still `running`, or `waiting` on its replacement: a
                // pull / start failure or back-off) and created from an
                // image the spec no longer has: a spec-change restart is owed.
                if cur.state == ContainerRunState::Exited
                    && !init
                    && !superseded
                    && prev.is_some_and(|s| s.state.terminated.is_none())
                    && *image != spec.image
                {
                    self.st.spec_changed.insert(cur.id.clone());
                }
            }
            if !cur.is_running() {
                continue;
            }
            if let Some(s) = prev.filter(|s| !s.image_id.is_empty()) {
                self.st
                    .image_ids
                    .insert(cur.name.clone(), s.image_id.clone());
            }
        }
    }

    /// Resumes probing an adopted running container, seeded from its last
    /// reported status.
    fn start_adopted_probes(
        &self,
        cur: &ContainerInfo,
        spec: &v1::Container,
        prev: Option<&v1::ContainerStatus>,
        now_ns: u64,
    ) {
        if self.sh.probes.is_probing(&cur.id) {
            return;
        }
        self.sh.probes.start(
            &self.sh.deps.runtime,
            spec,
            ProbeTarget {
                pod_uid: self.uid.clone(),
                container_id: cur.id.clone(),
                container_name: Arc::from(spec.name.as_str()),
                host: self.probe_host(),
                running_for: Duration::from_nanos(now_ns.saturating_sub(cur.started_ns)),
                seed_started: prev.is_some_and(|s| s.started == Some(true)),
                seed_ready: prev.is_some_and(|s| s.ready),
            },
        );
    }

    /// Adopts the runtime's containers once ([`Self::adopt`]), then checks
    /// the confinement of those still pending ([`Self::verify_adopted_confinement`]).
    /// F-330 r3: then regenerates the local status from `groups` — the very
    /// inventory the starts of this sync are dispatched from — against the
    /// local status (upstream `kubelet_pods.go:1926-1933`), so a container
    /// that vanished since the sync's first observation is accounted for
    /// before any start: a terminal phase blocks them
    /// ([`PodState::starts_blocked`]).
    async fn adopt_and_verify(&mut self, groups: &HashMap<String, Incarnations>) -> Result<()> {
        if !self.st.adopted {
            self.adopt(groups);
        }
        Box::pin(self.verify_adopted_confinement(groups)).await;
        let status = Box::pin(self.compute_status(groups, false)).await?;
        self.record_status(&status, false);
        Ok(())
    }

    /// F-303: checks each adopted running container that requests a
    /// `Localhost` `AppArmor` profile against the runtime's report of its
    /// init process's label, whatever its kind (regular, init, sidecar or
    /// ephemeral). A verified one resumes probing (an ephemeral one has
    /// none); a mismatched or unverifiable one is marked for
    /// [`Self::kill_for_restart`] (fail closed): replaced through a confined
    /// create, or for an ephemeral container stopped and never replaced.
    async fn verify_adopted_confinement(&mut self, groups: &HashMap<String, Incarnations>) {
        if self.st.confinement_pending.is_empty() {
            return;
        }
        let pod = Arc::clone(&self.pod);
        let now_ns = system_time_ns(self.sh.deps.clock.now());
        let pending = std::mem::take(&mut self.st.confinement_pending);
        for inc in groups.values() {
            let Some(cur) = inc
                .current
                .as_ref()
                .filter(|c| c.is_running() && pending.contains(&c.id))
            else {
                continue;
            };
            // `None`: an ephemeral container (never probed, never replaced).
            let found = find_spec(&pod, &cur.name).map(|(spec, init)| (spec.clone(), init));
            let fp = match &found {
                Some((spec, init)) => field_path(spec, *init),
                None => match ephemeral_field_path(&pod, &cur.name) {
                    Some(fp) => fp,
                    None => continue,
                },
            };
            let requested = crate::apparmor::resolve_by_name(&pod, &cur.name);
            let verdict = match &requested {
                Ok(r) => crate::apparmor::adopt_verdict(&*self.sh.deps.runtime, &cur.id, r).await,
                Err(why) => crate::apparmor::AdoptVerdict::Stop(why.clone()),
            };
            let why = match verdict {
                crate::apparmor::AdoptVerdict::Keep => {
                    self.st.confinement_tries.remove(&cur.id);
                    let Some((spec, _)) = &found else {
                        continue;
                    };
                    let full_id = format!("{}{}", crate::status::CONTAINER_ID_PREFIX, cur.id);
                    let prev = pod
                        .status
                        .init_container_statuses
                        .iter()
                        .chain(&pod.status.container_statuses)
                        .find(|s| s.container_id == full_id);
                    self.start_adopted_probes(cur, spec, prev, now_ns);
                    continue;
                }
                crate::apparmor::AdoptVerdict::Retry(why) => {
                    let tries = self.st.confinement_tries.entry(cur.id.clone()).or_default();
                    *tries = tries.saturating_add(1);
                    if *tries < CONFINEMENT_TRIES {
                        self.st.confinement_pending.insert(cur.id.clone());
                        self.set_wake(CONFINEMENT_RETRY);
                        continue;
                    }
                    why
                }
                crate::apparmor::AdoptVerdict::Stop(why) => why,
            };
            self.st.confinement_tries.remove(&cur.id);
            let m = &pod.metadata;
            crate::apparmor::warn_not_enforced(
                &format!("{}/{}", m.namespace, m.name),
                &cur.name,
                requested
                    .as_ref()
                    .unwrap_or(&crate::runtime::AppArmorProfile::Unset),
                &why,
            );
            self.record(
                &fp,
                EventType::Warning,
                reason::APPARMOR_NOT_ENFORCED,
                &format!(
                    "Container {} is not confined by its requested AppArmor profile: {why}",
                    cur.name
                ),
            )
            .await;
            self.st.confinement_failed.insert(cur.id.clone(), why);
        }
    }

    /// F-303: stops an adopted ephemeral container that is not (provably)
    /// confined by its requested `Localhost` profile. Ephemeral containers
    /// are one-shot, so it is never replaced ([`Self::sync_ephemeral`]
    /// skips an exited incarnation).
    async fn stop_unconfined_ephemeral(
        &self,
        pod: &v1::Pod,
        cur: &ContainerInfo,
        why: &str,
    ) -> bool {
        let msg = format!(
            "Container {} is not confined by its requested AppArmor profile ({why}), \
             will not be restarted",
            cur.name
        );
        self.sh.probes.stop(&cur.id);
        let host = self.probe_host();
        kill_container(
            &self.sh,
            pod,
            cur,
            &msg,
            &host,
            Kill {
                stop: Stop::graceful(pod_grace(pod), false),
                ordering: None,
                marks: Some(&self.st.kill_marks),
            },
        )
        .await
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
                // F340-R3-12: the decision is kept until the stop is confirmed.
                if let Some(why) = self.st.confinement_failed.get(&cur.id).cloned() {
                    if self.stop_unconfined_ephemeral(&pod, cur, &why).await {
                        self.st.confinement_failed.remove(&cur.id);
                    }
                    killed = true;
                }
                continue;
            };
            let changed = self
                .st
                .started_image
                .get(&cur.id)
                .is_some_and(|img| *img != spec.image);
            let unconfined = self.st.confinement_failed.get(&cur.id).cloned();
            let (grace, msg, forced) = if let Some(why) = unconfined {
                // F-303: replaced through a confined create whatever the
                // restart policy (an old runtime refuses that create).
                self.st.spec_changed.insert(cur.id.clone());
                let msg = format!(
                    "Container {} is not confined by its requested AppArmor profile ({why}), \
                     will be replaced",
                    cur.name
                );
                (pod_grace(&pod), msg, true)
            } else if changed {
                self.st.spec_changed.insert(cur.id.clone());
                let msg = format!(
                    "Container {} definition changed, will be restarted",
                    cur.name
                );
                (pod_grace(&pod), msg, true)
            } else if self.replace_forced(&cur.id) {
                // F340-R3-12: a replacement decided earlier (this process or
                // before a restart) whose stop was never confirmed.
                let msg = format!("Container {} will be replaced", cur.name);
                (pod_grace(&pod), msg, true)
            } else if let Some(kind) = self.sh.probes.unhealthy(&cur.id) {
                let probe = match kind {
                    ProbeKind::Startup => spec.startup_probe.as_deref(),
                    _ => spec.liveness_probe.as_deref(),
                };
                self.st.probe_killed.insert(cur.id.clone());
                let msg = format!(
                    "Container {} failed {} probe, will be restarted",
                    cur.name,
                    kind.label().to_ascii_lowercase()
                );
                (probe_kill_grace(&pod, probe), msg, false)
            } else {
                continue;
            };
            // F-340 rule 2: the replacement is durable before the stop (a
            // kubelet crash after it never reads a clean exit on SIGTERM as
            // completion); without that write it is not stopped (retried,
            // the decision kept).
            if !self.persist_replacement(cur, forced) {
                continue;
            }
            // Stop only liveness/startup for this exact container incarnation so
            // readiness keeps probing (and updating status) during `preStop`
            // until `kill_container` confirms `stop_container` and calls `stop`.
            self.sh.probes.stop_liveness_and_startup_for_id(&cur.id);
            let host = self.probe_host();
            let stopped = kill_container(
                &self.sh,
                &pod,
                cur,
                &msg,
                &host,
                Kill {
                    stop: Stop::graceful(grace, true),
                    ordering: None,
                    marks: Some(&self.st.kill_marks),
                },
            )
            .await;
            if stopped {
                self.st.confinement_failed.remove(&cur.id);
            }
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
                // Accepted resource allocations changed without necessarily
                // changing metadata.generation; invalidate volume refresh stamp
                // so downward API `resourceFieldRef` files re-materialise.
                self.st.volume_refresh_stamp = None;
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
                    .is_some_and(|cur| cur.id != old_id && cur.started_ns > 0)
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
                // F340-R3-5: the replacement is in the journal before the
                // stop; until it is, nothing is stopped (retried next sync).
                if !self.persist_replacement(cur, true) {
                    continue;
                }
                self.sh.probes.stop(&cur.id);
                let msg = format!("Container {} resize requires restart", c.name);
                let how = Kill {
                    stop: Stop::graceful(pod_grace(pod), true),
                    ordering: None,
                    marks: Some(&self.st.kill_marks),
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
            let c = rk_api_core::validation::ephemeral_as_container(common);
            let listed = groups.get(&common.name);
            let Some(attempt) = self.ephemeral_attempt(&common.name, listed).await else {
                continue;
            };
            // Astra R2 P2-1: upstream PID namespace precedence — `hostPID`
            // (NODE) and `shareProcessNamespace` (POD) win over
            // `targetContainerName`, so the target is never looked up (an
            // exited target must not block the debug container) and never
            // sent to the runtime.
            if pod_level_pid_namespace(&pod) {
                self.st.pid_targets.remove(&common.name);
            } else if !ec.target_container_name.is_empty() {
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
            Box::pin(self.start(&c, attempt, false, listed)).await?;
        }
        Ok(())
    }

    /// F340-R6-3: a debugger runs once. Select the newest durable attempt
    /// before applying any log or published count floor. An older orphan
    /// cannot authorize another start after execution or an ambiguous start.
    async fn ephemeral_attempt(&self, name: &str, listed: Option<&Incarnations>) -> Option<u32> {
        let Some(e) = self.st.journal.get(name) else {
            return if listed.is_none() {
                Some(self.first_attempt(name).await)
            } else {
                None
            };
        };
        if e.current.phase != Phase::Intent || e.held || e.last.is_some() {
            return None;
        }
        let mut unstarted = e.unstarted;
        if let Some(inc) = listed {
            for x in inc.previous.iter().chain(&inc.current) {
                if x.state != ContainerRunState::Created {
                    return None;
                }
                if x.attempt == e.current.attempt && x.id == e.current.id {
                    unstarted = true;
                }
            }
        }
        if !unstarted {
            return None;
        }
        let next = e.current.attempt.checked_add(1)?;
        Some(next.max(self.first_attempt(name).await))
    }

    /// A CRI unknown result and a journal's recovery guess carry no
    /// observed code. In particular a lost attempt's synthetic 255 must
    /// not trigger an exit rule. A real exit 255 remains eligible.
    fn exit_restarts(&self, c: &v1::Container, policy: &str, x: &ContainerInfo) -> bool {
        let lost = self
            .st
            .journal
            .get(&c.name)
            .is_some_and(|e| e.current.id == x.id && e.current.synthetic && !e.hint && !e.held);
        match &x.exit {
            Some(exit) if !lost && exit.reason != crate::status::REASON_STATUS_UNKNOWN => {
                restart_after_exit(c, policy, exit.code)
            }
            _ => restarts_on_failure(c, policy),
        }
    }

    /// The status write just reconciled and flushed the latest listing.
    /// Its API projection can still show an older exit or no exit at all.
    /// A pending intent, a live attempt or a retryable loss keeps sidecars
    /// alive. Held and hinted entries supply no worker evidence.
    fn attempt_done(&self, name: &str) -> Option<bool> {
        let e = self.st.journal.get(name)?;
        if e.held || e.hint || e.kind != Kind::App {
            return None;
        }
        let (c, _) = find_spec(&self.pod, name)?;
        Some(e.current.phase == Phase::Exited && !self.wants_restart(c, &e.info(&self.uid)))
    }

    /// A lost run can still have a real predecessor in API lastState.
    /// Only the current run decides whether the worker has finished.
    fn final_loss(&self, c: &v1::Container) -> bool {
        self.st.journal.get(&c.name).is_some_and(|e| {
            e.current.synthetic
                && !e.hint
                && !e.held
                && e.kind != Kind::Ephemeral
                && !self.wants_restart(c, &e.info(&self.uid))
        })
    }

    /// Real exits can match restart rules independently of a probe stop.
    /// The stop itself only obliges a restart under a restartable policy.
    fn wants_restart(&self, c: &v1::Container, x: &ContainerInfo) -> bool {
        let policy = restart_policy(&self.pod);
        self.exit_restarts(c, policy, x)
            || self.replace_forced(&x.id)
            || (restarts_on_failure(c, policy)
                && (self.st.probe_killed.contains(&x.id) || self.journal_replace(&x.id)))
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
    /// F-330: also once a computed phase was terminal
    /// ([`PodState::starts_blocked`]).
    fn pod_work_done(&self, groups: &HashMap<String, Incarnations>) -> bool {
        self.st.starts_blocked || self.app_work_done(groups) || self.init_failed_terminal(groups)
    }

    fn app_work_done(&self, groups: &HashMap<String, Incarnations>) -> bool {
        let apps = app_containers(&self.pod);
        if apps.is_empty() {
            return false;
        }
        apps.iter().all(|c| {
            self.effective(groups, &c.name)
                .current
                .is_some_and(|x| x.state == ContainerRunState::Exited && !self.wants_restart(c, &x))
        })
    }

    fn init_failed_terminal(&self, groups: &HashMap<String, Incarnations>) -> bool {
        if self.st.initialized {
            return false;
        }
        let policy = restart_policy(&self.pod);
        let progress = self
            .st
            .init_progress
            .max(observed_init_progress(&self.pod, groups));
        for (i, c) in self.pod.spec.init_containers.iter().enumerate() {
            if is_sidecar(c) || i < progress {
                continue;
            }
            let eff = self.effective(groups, &c.name);
            // F340-R5-6: the kubelet's own final decision: failed, whatever
            // a rule says about the code it is rendered with.
            if eff.decided {
                return true;
            }
            if let Some(x) = eff.current {
                if x.state == ContainerRunState::Exited
                    && !x.succeeded()
                    && !self.exit_restarts(c, policy, &x)
                    && !self.replace_forced(&x.id)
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
    /// One sidecar init container: `Ok(true)` once it is up (started, and
    /// past its startup gate).
    async fn sync_sidecar(
        &mut self,
        c: &v1::Container,
        cur: Option<&ContainerInfo>,
        groups: &HashMap<String, Incarnations>,
    ) -> Result<bool> {
        let gated = c.startup_probe.is_none();
        Ok(match cur {
            Some(x) if x.is_running() => self.started(x, c),
            Some(x) if x.state == ContainerRunState::Unknown => {
                self.stop_unknown(x).await;
                false
            }
            Some(x) if x.state == ContainerRunState::Created => {
                Box::pin(self.start(c, x.attempt, true, groups.get(&c.name))).await? && gated
            }
            Some(x) => Box::pin(self.restart(c, x, true)).await? && gated,
            // F-340: a sidecar the runtime lost restarts as `previous + 1`.
            None => match self.effective(groups, &c.name).current {
                // F340-R4-8: a definitely unstarted intent is retried as is.
                Some(p) if p.state == ContainerRunState::Created => {
                    Box::pin(self.start(c, p.attempt, true, None)).await? && gated
                }
                Some(p) => Box::pin(self.restart(c, &p, true)).await? && gated,
                None => {
                    let first = self.start_attempt(c).await;
                    Box::pin(self.start(c, first, true, None)).await? && gated
                }
            },
        })
    }

    /// F-340: a regular init container the runtime holds no record of (a
    /// replacement sandbox) runs again (upstream `computePodActions`), as
    /// `previous + 1` with the lost attempt as `lastState`; a failed one
    /// stays failed under `Never` ([`Self::init_failed_terminal`]).
    /// `Ok(true)`: initialization goes on past `c` — a held regular init
    /// container never blocks a `restartPolicy: Always` pod, and a held
    /// completed one never blocks any pod (F340-R3-7; reported, not run).
    async fn start_lost_init(
        &mut self,
        c: &v1::Container,
        groups: &HashMap<String, Incarnations>,
    ) -> Result<bool> {
        let pod = Arc::clone(&self.pod);
        let policy = restart_policy(&pod);
        match self.effective(groups, &c.name).current {
            // F340-R4-8: a definitely unstarted intent is retried as is.
            Some(p) if p.state == ContainerRunState::Created => {
                Box::pin(self.start(c, p.attempt, true, None)).await?;
            }
            Some(p)
                if !p.succeeded()
                    && !self.replace_forced(&p.id)
                    && !self.exit_restarts(c, policy, &p) => {}
            Some(p) => {
                if self.held(&c.name).await {
                    // A held completed one is done.
                    return Ok(policy == "Always" || p.succeeded());
                }
                Box::pin(self.restart(c, &p, true)).await?;
            }
            None => {
                let first = self.start_attempt(c).await;
                Box::pin(self.start(c, first, true, None)).await?;
            }
        }
        Ok(false)
    }

    async fn sync_init(&mut self, groups: &HashMap<String, Incarnations>) -> Result<bool> {
        let pod = Arc::clone(&self.pod);
        let policy = restart_policy(&pod).to_owned();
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
            // The effective attempt of a listed container (F340-R5-7: a
            // newer durable record outranks an older listed one; the
            // decision on it); a container the runtime lost is
            // [`Self::start_lost_init`]'s.
            let eff = self.effective(groups, &c.name);
            let listed = groups.contains_key(&c.name);
            let cur = if eff.decided || listed {
                eff.current.as_ref()
            } else {
                None
            };
            let previously_initialized = self.st.initialized || i < self.st.init_progress;
            if is_sidecar(c) {
                let up = Box::pin(self.sync_sidecar(c, cur, groups)).await?;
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
            // F340-R5-6: the kubelet's final decision on this init container
            // (failed): nothing runs past it and no rule is evaluated.
            if eff.decided {
                return Ok(false);
            }
            if !Box::pin(self.sync_regular_init(c, cur, groups, &policy)).await? {
                return Ok(false);
            }
            self.st.init_progress = self.st.init_progress.max(i + 1);
        }
        self.st.init_progress = init_len;
        self.st.initialized = true;
        Ok(true)
    }

    /// One regular init container of [`Self::sync_init`]: `Ok(true)` once
    /// it succeeded (initialization moves past it), else it is (re)started,
    /// stopped or waited for and the later containers wait.
    async fn sync_regular_init(
        &mut self,
        c: &v1::Container,
        cur: Option<&ContainerInfo>,
        groups: &HashMap<String, Incarnations>,
        policy: &str,
    ) -> Result<bool> {
        Ok(match cur {
            // A regular init container killed for a spec change (or one
            // whose image no longer matches the spec) must run again
            // before any app container — even if it exited 0 on SIGTERM.
            Some(x)
                if x.state == ContainerRunState::Exited
                    && (self.replace_forced(&x.id)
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
                false
            }
            Some(x) if x.succeeded() => true,
            // Indeterminate (CRI `CONTAINER_UNKNOWN`): never a success.
            // F340-R4-12: upstream `computeInitContainerActions`
            // (kuberuntime_container.go:1244-1262) counts it as failed:
            // under an effective `Never` (the policy alone decides; no
            // exit code exists to match a rule) the pod is killed with
            // no init container started again — the failed decision is
            // durable before the stop, so a clean exit on that stop
            // never authorizes the app. Otherwise it is stopped and
            // restarted.
            Some(x) if x.state == ContainerRunState::Unknown => {
                if crate::lifecycle::policy_restarts(c, policy) {
                    self.stop_unknown(x).await;
                } else {
                    let x = x.clone();
                    self.fail_unknown_init(&x).await;
                }
                false
            }
            Some(x) if x.state == ContainerRunState::Exited => {
                if self.exit_restarts(c, policy, x) || self.replace_forced(&x.id) {
                    Box::pin(self.restart(c, x, true)).await?;
                }
                false
            }
            Some(x) if x.state == ContainerRunState::Created => {
                Box::pin(self.start(c, x.attempt, true, groups.get(&c.name))).await?;
                false
            }
            Some(_) => false,
            // F-340: a replacement sandbox runs regular init containers
            // again (upstream `computePodActions`), as `previous + 1`
            // with the lost attempt as `lastState`; a failed one stays
            // failed under `Never` ([`Self::init_failed_terminal`]).
            // [parity] Upstream restarts from the first init container
            // whenever it re-creates the sandbox for remaining work
            // (`kuberuntime_manager.go`, `InitContainersToStart = [0]`),
            // so completed init containers run again then; a pod whose
            // sandbox is not re-created ([`Self::sandbox_not_recreated`])
            // runs nothing again.
            None => Box::pin(self.start_lost_init(c, groups)).await?,
        })
    }

    /// App containers (`restartPolicy`, CrashLoopBackOff), each acted on
    /// by [`Self::next_action`] at its effective attempt.
    async fn sync_app(&mut self, groups: &HashMap<String, Incarnations>) -> Result<()> {
        let pod = Arc::clone(&self.pod);
        for c in app_containers(&pod) {
            let eff = self.effective(groups, &c.name);
            match self.next_action(c, &eff) {
                Next::Keep | Next::Done => {}
                Next::Held => {
                    // Reported once.
                    let _held = self.held(&c.name).await;
                }
                Next::StopUnknown(x) => self.stop_unknown(&x).await,
                Next::Restart(x) => {
                    Box::pin(self.restart(c, &x, false)).await?;
                }
                Next::Retry(x) => {
                    let attempt = if eff.from_journal {
                        // No record to remove in the new sandbox. Apply the
                        // count floor only after selecting the retry.
                        x.attempt.max(self.first_attempt(&c.name).await)
                    } else {
                        x.attempt
                    };
                    Box::pin(self.start(c, attempt, false, groups.get(&c.name))).await?;
                }
                Next::Start => {
                    let first = self.start_attempt(c).await;
                    Box::pin(self.start(c, first, false, None)).await?;
                }
            }
        }
        Ok(())
    }

    /// Coordinator r6 (C): the one hold/restart decision for app container
    /// `c` at its effective attempt `eff` ([`Self::effective`]: the
    /// journal's attempt when the runtime lost it or holds only an older
    /// one, decided like an exited container). Running: kept. CRI unknown:
    /// stopped first. Exited: restarted when its effective restart policy
    /// or an owed replacement wants it ([`Self::wants_restart`]) unless it
    /// is held ([`Self::held_now`]); else done.
    ///
    /// F340-R4-7 (coordinator ruling r5, upstream parity): a `Created`
    /// record is retried whatever the restart policy — upstream
    /// `ShouldContainerBeRestarted` restarts a created (and an unknown)
    /// container regardless of policy (container/helpers.go:106-109), and
    /// containerd keeps the same window between its create and a payload's
    /// exec. A native launch the runtime cannot prove unlaunched is not
    /// `Created` (F340-R3-4): it is a run.
    fn next_action(&self, c: &v1::Container, eff: &Effective) -> Next {
        match eff.current.as_ref() {
            None => Next::Start,
            Some(x) if x.is_running() => Next::Keep,
            Some(x) if x.state == ContainerRunState::Unknown => Next::StopUnknown(x.clone()),
            Some(x) if x.state == ContainerRunState::Exited => {
                if !self.wants_restart(c, x) {
                    Next::Done
                } else if self.held_now(&c.name) {
                    Next::Held
                } else {
                    Next::Restart(x.clone())
                }
            }
            Some(x) => Next::Retry(x.clone()),
        }
    }

    /// F-340: upstream `computePodActions` when the sandbox must be
    /// (re-)created: nothing is created — no init container, sidecar, app or
    /// debug container runs again — for a `Never` pod any of whose
    /// containers could have started in an earlier sandbox. A journal of
    /// exclusively unissued first preparations still needs its first launch.
    /// Nor for a pod whose app containers were all created and none
    /// is to run again. F340-R5-2 (coordinator r6 (C)): "to run again" is
    /// the one hold/restart decision ([`Self::next_action`]) at each app's
    /// journal attempt — a held container that always restarts, a durable
    /// replacement owed whatever the policy (F340-R3-5) and a container
    /// never recorded all need the sandbox; a held one ([`Self::held_now`])
    /// or one done for good (a successful `OnFailure` one not stopped by
    /// the kubelet while running, under the effective policy: F340-R3-11)
    /// does not. Decided from the journal, which holds the statuses from
    /// before the teardown and survives a kubelet restart.
    fn sandbox_not_recreated(&self) -> bool {
        let j = &self.st.journal;
        if restart_policy(&self.pod) == "Never" {
            return j.values().any(|e| !e.unissued_first());
        }
        let none = HashMap::new();
        let apps = app_containers(&self.pod);
        let to_start = apps.iter().any(|c| {
            let eff = self.effective(&none, &c.name);
            !matches!(self.next_action(c, &eff), Next::Held | Next::Done)
        });
        !to_start && apps.iter().any(|c| j.contains_key(&c.name))
    }

    /// No sandbox this sync. Not ready yet: the status is published (retried).
    /// F-340, the sandbox is not re-created ([`Self::sandbox_not_recreated`]):
    /// every attempt the runtime holds no record of is recovered from the
    /// journal, held containers are reported, and the pod's status is
    /// published from it; a pod whose
    /// phase is then terminal is finished (upstream kills the pod and lets
    /// the status settle), any other one waits (upstream leaves a `Never`
    /// pod with an unstarted container `Pending`).
    async fn finish_without_sandbox(&mut self) -> Result<Outcome> {
        if !self.st.sandbox_withheld {
            // Not ready yet (retried): the status reports why.
            Box::pin(self.write_status(false)).await?;
            return Ok(Outcome::Continue);
        }
        let _groups = self.observe(true).await?;
        // Held containers are what keeps the sandbox away: reported here,
        // as no start path sees them.
        let held: Vec<String> = self
            .st
            .journal
            .iter()
            .filter(|(_, e)| e.held)
            .map(|(n, _)| n.clone())
            .collect();
        for name in held {
            self.held(&name).await;
        }
        let status = Box::pin(self.write_status(false)).await?;
        if is_terminal_phase(&status.phase) {
            self.st.terminal = true;
            return Ok(Outcome::Terminate);
        }
        Ok(Outcome::Continue)
    }

    /// F-340: the attempt (= `restartCount`) for a container with neither a
    /// runtime record nor a journal entry: upstream `startContainer` falls back
    /// to `calcRestartCountByLogDir` when the runtime has no status for it
    /// ([`crate::lifecycle::restart_count_from_log_dir`]: one past the
    /// highest attempt with a CRI log, `0` for a container that never ran).
    /// A count only; the directory is read off the async workers.
    async fn first_attempt(&self, name: &str) -> u32 {
        let log_root = self.sh.config.log_root.clone();
        let pod = Arc::clone(&self.pod);
        let floor = if self.st.wiped.contains(name) {
            0
        } else {
            published_attempt_floor(&self.api_pod, name)
        };
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            crate::lifecycle::restart_count_from_log_dir(&log_root, &pod, &name)
        })
        .await
        .unwrap_or(0)
        .max(floor)
    }

    /// F340-R5-7 (coordinator r6 (B)): the one effective-attempt selector
    /// for container `name`, used alike for scheduling, rendering and the
    /// phase: the newest applicable attempt, durable or listed, with the
    /// attempt before it as `lastState`.
    ///
    /// * The journal's decision on the listed attempt ([`Self::decided`]).
    /// * The journal's attempt when the runtime lists no incarnation of the
    ///   container, or only a strictly older one (a partial removal, a
    ///   stale snapshot: the journal never goes back) — unless it is a
    ///   published hint or a held seed. A held debugger run does outrank
    ///   a strictly older unstarted orphan, just as when seeding the hold.
    ///   The newer of its real `last` and the older listed exit is
    ///   the attempt before it.
    /// * Else the runtime's current incarnation.
    ///
    /// Only a runtime record, a durable real exit or a decision renders as
    /// observed; a recovery guess, a held seed and a hint render from the
    /// published status (upstream's missing-container fold).
    fn effective(&self, groups: &HashMap<String, Incarnations>, name: &str) -> Effective {
        let inc = groups.get(name).cloned().unwrap_or_default();
        let listed = Effective {
            renderable: inc.current.is_some(),
            current: inc.current.clone(),
            previous: inc.previous.clone(),
            ..Effective::default()
        };
        let Some(e) = self.st.journal.get(name) else {
            return listed;
        };
        if let Some(d) = self.decided(groups, name) {
            return Effective {
                current: Some(d),
                previous: inc.previous,
                from_journal: true,
                decided: true,
                renderable: true,
            };
        }
        let rt = inc.current.as_ref();
        if rt.is_some_and(|x| {
            let orphan = e.kind == Kind::Ephemeral && x.state == ContainerRunState::Created;
            x.attempt >= e.current.attempt || e.hint || (e.held && !orphan)
        }) {
            return listed;
        }
        let mut previous = e
            .last
            .as_ref()
            .filter(|l| !l.synthetic)
            .and_then(|_| e.last_info(&self.uid));
        if let Some(x) = rt.filter(|x| x.state == ContainerRunState::Exited) {
            if previous.as_ref().is_none_or(|p| x.attempt > p.attempt) {
                previous = Some(x.clone());
            }
        }
        Effective {
            current: Some(e.info(&self.uid)),
            previous,
            from_journal: true,
            decided: e.decided,
            renderable: e.current.phase == Phase::Exited
                && !quiet_attempt(&e.current)
                && !e.held
                && !e.hint,
        }
    }

    /// F340-R4-12 / R5-6: the journal's durable decision on the very attempt
    /// the runtime lists (a failed CRI-unknown regular init container under
    /// an effective `Never`, [`Self::fail_unknown_init`]) is final over any
    /// later runtime exit of it (a clean exit on the stop, or one with the
    /// very code it is rendered with): the persisted decision flag decides,
    /// never a comparison of exit codes.
    fn decided(&self, groups: &HashMap<String, Incarnations>, name: &str) -> Option<ContainerInfo> {
        let e = self.st.journal.get(name)?;
        let x = groups.get(name).and_then(|g| g.current.as_ref())?;
        (e.decided && x.id == e.current.id).then(|| e.info(&self.uid))
    }

    /// F340-R4-12: records (durably, before anything is stopped) that the
    /// CRI-unknown regular init container `x` failed and is not restarted
    /// (rendered as upstream renders an unknown container: 137 /
    /// `ContainerStatusUnknown`), then stops it. A failed write stops
    /// nothing (retried).
    async fn fail_unknown_init(&mut self, x: &ContainerInfo) {
        let now = system_time_ns(self.sh.deps.clock.now());
        let Some(e) = self
            .st
            .journal
            .get_mut(&x.name)
            .filter(|e| e.current.id == x.id)
        else {
            self.set_wake(UNKNOWN_STATE_RESYNC);
            return;
        };
        let _advanced = e.observe(&Observed::of(x));
        e.current.phase = Phase::Exited;
        e.current.exit = Some(crate::runtime::ContainerExit {
            code: 137,
            signal: 0,
            reason: crate::status::REASON_STATUS_UNKNOWN.to_owned(),
            finished_ns: now,
        });
        e.current.synthetic = false;
        e.replace = false;
        e.forced = false;
        // F340-R5-6: a decision, persisted as one (never an exit code a
        // restart rule could match).
        e.decided = true;
        if self.persist_journal().is_err() {
            self.set_wake(UNKNOWN_STATE_RESYNC);
            return;
        }
        self.st.containers_mutated = true;
        self.sh.probes.stop(&x.id);
        if let Err(e) = self
            .sh
            .deps
            .runtime
            .stop_container(&x.id, defaults::MIN_SIDECAR_GRACE)
            .await
        {
            let msg = format!(
                "failed to stop container {} in unknown state: {}",
                x.name,
                e.detail()
            );
            self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                .await;
        }
        self.set_wake(UNKNOWN_STATE_RESYNC);
    }

    /// F-340: the kubelet stopped attempt `id` while it ran (journal
    /// `replace`): it is restarted unless `Never`, even after a clean exit.
    fn journal_replace(&self, id: &str) -> bool {
        self.st
            .journal
            .values()
            .any(|e| e.replace && e.current.id == id)
    }

    /// F-340 rule 2: a replacement of attempt `id` owed whatever the restart
    /// policy, decided in this process (`spec_changed`) or durably before a
    /// stop: journal `forced`, or (F340-R3-5) the allocation-side
    /// `RestartContainer` obligation recorded against that attempt, which
    /// both survive a kubelet restart and a lost runtime.
    fn replace_forced(&self, id: &str) -> bool {
        self.st.spec_changed.contains(id)
            || self.st.journal.values().any(|e| {
                e.current.id == id
                    && (e.forced
                        || self
                            .sh
                            .alloc
                            .resize_restart_id(&self.uid, &e.name)
                            .is_some_and(|r| r == id))
            })
    }

    /// F-340 rule 2 (F340-R3-5, R3-6, R3-12): the one gate before every stop
    /// that replaces a running (or unknown) container: a kill for restart, a
    /// spec change, a `RestartContainer` resize, an unconfined adoption, a
    /// container in the CRI unknown state. The replacement (`forced`: owed
    /// whatever the restart policy) is merged into the journal and fsynced
    /// first. `false` if it is not durable (no live journal entry for this
    /// attempt yet, or the write failed): nothing may be stopped, and the
    /// caller keeps its decision and retries.
    fn persist_replacement(&mut self, cur: &ContainerInfo, forced: bool) -> bool {
        let Some(e) = self
            .st
            .journal
            .get_mut(&cur.name)
            .filter(|e| e.current.id == cur.id)
        else {
            return false;
        };
        let _advanced = e.observe(&Observed::of(cur));
        let live = matches!(e.current.phase, Phase::Running | Phase::Unknown);
        let _changed = e.mark_replace(forced);
        live && self.persist_journal().is_ok()
    }

    /// `name` restarts whatever it exits with (a sidecar, or an app
    /// container under `restartPolicy: Always`).
    fn always_restarts(&self, name: &str) -> bool {
        match find_spec(&self.pod, name) {
            Some((c, true)) => is_sidecar(c),
            Some((c, false)) => {
                c.restart_policy
                    .as_deref()
                    .unwrap_or_else(|| restart_policy(&self.pod))
                    == "Always"
            }
            None => false,
        }
    }

    /// F-340 fail-safe: `name`'s history is uncertain (a damaged journal,
    /// [`crate::prior_checkpoint`]) and it does not always restart: it is
    /// not run again; reported once.
    async fn held(&mut self, name: &str) -> bool {
        let held = self.held_now(name);
        if held && self.st.held_reported.insert(name.to_owned()) {
            let msg = format!(
                "no container history for this pod (a damaged checkpoint, or a pod from before \
                 this kubelet kept history): container {name} is not run again (its last attempt \
                 may have completed)"
            );
            self.record("", EventType::Warning, "ContainerHistoryUnknown", &msg)
                .await;
        }
        held
    }

    /// The hold itself ([`Self::held`] reports it): `name` is held and does
    /// not always restart.
    fn held_now(&self, name: &str) -> bool {
        self.st.journal.get(name).is_some_and(|e| e.held) && !self.always_restarts(name)
    }

    /// F-340: durably writes the journal (nothing when unchanged).
    fn persist_journal(&self) -> Result<()> {
        if !self.st.journal_ready {
            return Err(err(ErrorKind::Runtime, "container journal not loaded yet"));
        }
        let entries: Vec<Entry> = self.st.journal.values().cloned().collect();
        self.sh.prior_ckpt.record_journal(&self.uid, &entries)
    }

    /// F340-R4-2 / R4-4 (after the journal is seeded and durable,
    /// [`Self::ensure_journal`]): upstream `SyncPod` generates the pod status first
    /// and returns, before any sandbox or container work, when its phase is
    /// terminal (kubelet.go:2107-2125). Before a sandbox is ready, a pod
    /// that ran before (a journal, or a published container status) has
    /// its status generated from the runtime listing, the journal (a
    /// durable real exit renders as observed, [`Self::view`]) and the
    /// published status (a missing container folded as upstream does), with
    /// every container this worker will start counted as restarting
    /// ([`Self::will_start`]); a terminal phase is published and the worker
    /// terminates: nothing is created or started. Any other phase is
    /// published too when the runtime lists none of the pod's containers
    /// (upstream `SetPodStatus` precedes the runtime's `SyncPod`: a
    /// vanished running container is reported, 137
    /// `ContainerStatusUnknown`, before its replacement starts); like
    /// upstream's asynchronous status manager, a failed write of a
    /// non-terminal status never holds back the container work.
    async fn no_start_gate(&mut self) -> Result<Option<Outcome>> {
        Box::pin(self.ensure_journal()).await?;
        if self.st.sandbox_ready_since.is_some()
            || (self.st.journal.is_empty() && published_statuses(&self.pod).next().is_none())
        {
            return Ok(None);
        }
        let status = Box::pin(self.generate_status(false)).await?;
        if !is_terminal_phase(&status.phase) {
            // Only over a runtime that holds none of the pod's containers:
            // a listed one is reported once adopted (readiness seeded,
            // its state reconciled), never from this pre-adoption status.
            if self.observe(false).await.is_ok_and(|g| g.is_empty()) {
                Box::pin(self.write_status(false)).await.ok();
            }
            return Ok(None);
        }
        let status = Box::pin(self.write_status(false)).await?;
        if !is_terminal_phase(&status.phase) {
            return Ok(None);
        }
        self.st.terminal = true;
        Ok(Some(Outcome::Terminate))
    }

    /// F-330 (2) / F340-R4-10 / R5-5: app container `c` at its effective
    /// attempt `eff` is (re)started by this worker — the phase counts it as
    /// restarting, never as a final exit — per the one hold/restart
    /// decision ([`Self::next_action`]): a restart (its policy, or an owed
    /// replacement), an unknown one stopped first, a never-started record
    /// that replaces an earlier run (an outstanding replacement intent left
    /// `Created`, a failed retry setup: until it progresses past its
    /// intent), and a full-wipe replay through its unissued retries.
    /// Never while held or done, nor for a pod being deleted. A first
    /// never-started record is `waiting`, as upstream.
    fn will_start(&self, c: &v1::Container, eff: &Effective) -> bool {
        if self.pod.metadata.deletion_timestamp.is_some() {
            return false;
        }
        match self.next_action(c, eff) {
            Next::Start => self.st.wiped.contains(&c.name),
            Next::Restart(_) | Next::StopUnknown(_) => true,
            Next::Retry(_) => {
                eff.previous.is_some()
                    || self.st.journal.get(&c.name).is_some_and(|e| {
                        e.replace
                            || e.forced
                            || e.last.is_some()
                            || (eff.from_journal && self.pending_over_old_status(e))
                    })
            }
            Next::Keep | Next::Held | Next::Done => false,
        }
    }

    /// F340-R12-1: a missing, unissued attempt is still owed even if
    /// Create returned an error. The journal preserves that decision
    /// across worker restarts. Consult status only to keep an old exit
    /// (including a folded running state) from finalizing a retry that
    /// the worker already selected. A first preparation with no earlier
    /// run still counts as Waiting.
    fn pending_over_old_status(&self, e: &Entry) -> bool {
        if self.st.sandbox_withheld
            || e.held
            || e.hint
            || e.decided
            || !e.unstarted
            || e.current.phase != Phase::Intent
        {
            return false;
        }
        self.st.wiped.contains(&e.name)
            || self.pod.status.container_statuses.iter().any(|s| {
                s.name == e.name
                    && (s.state.running.is_some()
                        || s.state.terminated.is_some()
                        || s.last_state.terminated.is_some())
            })
    }

    /// F340-R4-10: a replacement of app container `name` is still owed by
    /// its durable journal obligation (forced whatever the policy, or a
    /// replacement of a stopped attempt the policy restarts, or a recorded
    /// `RestartContainer` resize), whether or not the runtime lists an
    /// incarnation: the pod is not done. The obligation rides on the
    /// replacement's intent until launch ([`Self::consume_retry`]) or a
    /// runtime observation past that intent.
    fn owes_replacement(&self, name: &str) -> bool {
        let Some(e) = self.st.journal.get(name) else {
            return false;
        };
        let restarts = find_spec(&self.pod, name)
            .is_some_and(|(c, _)| restarts_on_failure(c, restart_policy(&self.pod)));
        e.forced || (e.replace && restarts) || self.replace_forced(&e.current.id)
    }

    /// F-340: before this worker publishes a status, creates a sandbox, or
    /// starts or stops anything: the pod's journal is loaded, reconciled
    /// with a successful runtime listing, seeded when the pod has none
    /// ([`Self::seed_uninitialized`]; never from the published status
    /// otherwise: F-340 r5, only the journal and the runtime listing are
    /// evidence), and durably written. Until that succeeds nothing else
    /// happens (retried).
    async fn ensure_journal(&mut self) -> Result<()> {
        if self.st.journal_ready {
            return Ok(());
        }
        if self.sh.prior_ckpt.blocked() {
            return Err(err(
                ErrorKind::Runtime,
                "container history checkpoint is not readable yet (recovery pending)",
            ));
        }
        // F340-R4-6: a retry after a failed write keeps the evidence it
        // merged (never reloaded over from disk).
        let mut journal: BTreeMap<String, Entry> = if self.st.journal_loaded {
            core::mem::take(&mut self.st.journal)
        } else {
            self.sh
                .prior_ckpt
                .journal(&self.uid)
                .into_iter()
                .map(|e| (e.name.clone(), e))
                .collect()
        };
        // Rule 1 (a): the journal is reconciled against the runtime before
        // any status is published; a failed listing publishes nothing and
        // decides nothing (retried).
        let groups = match self.list_groups().await {
            Ok(g) => g,
            Err(e) => {
                if self.st.journal_loaded {
                    self.st.journal = journal;
                }
                return Err(e);
            }
        };
        let pod = Arc::clone(&self.pod);
        // Upstream `SyncPod` starts nothing for a pod whose API phase, or
        // whose phase generated over the empty runtime, is terminal
        // (kubelet.go:2121-2124): that pod keeps its history.
        let lost = self.total_loss(&journal, &groups);
        let wiped = lost
            && !is_terminal_phase(&pod.status.phase)
            && !is_terminal_phase(crate::status::phase_over_empty_runtime(&pod));
        let uncertain = self.sh.prior_ckpt.uncertain(&self.uid);
        let mut rerun = Vec::new();
        let mut restarting = Vec::new();
        if wiped {
            // Full wipe: upstream starts every container the runtime has no
            // status for (computePodActions), afresh; nothing is seeded, so
            // the sandbox is created as for a new pod.
            for ps in published_statuses(&pod) {
                if container_kind(&pod, &ps.name).is_none() || !published_attempt(ps).1 {
                    continue;
                }
                if self.one_shot(&ps.name) {
                    self.st.wiped.insert(ps.name.clone());
                }
                rerun.push(ps.name.clone());
            }
        } else if journal.is_empty() && !lost {
            restarting = self
                .seed_uninitialized(&mut journal, &groups, uncertain)
                .await;
        }
        // A full wipe whose generated phase is terminal seeds nothing: the
        // no-start gate publishes that phase before any sandbox or
        // container work (F340-R4-2, `Self::no_start_gate`).
        if uncertain {
            for entry in journal.values_mut() {
                entry.first_chain = false;
            }
        }
        self.st.journal = journal;
        self.reconcile_entries(&groups);
        self.st.journal_ready = true;
        if let Err(e) = self.persist_journal() {
            self.st.journal_ready = false;
            self.st.journal_loaded = true;
            return Err(e);
        }
        if uncertain {
            // The holds are durable: the pod's decisions no longer rest on
            // the lost history. A failed marker write keeps it uncertain
            // (the pod is seeded again after a restart only while it has
            // no journal).
            let _kept = self.sh.prior_ckpt.resolve_uncertain(&self.uid).is_err();
        }
        self.report_uncertain_restarts(&restarting).await;
        self.report_total_loss(&rerun).await;
        Ok(())
    }

    /// F-340 r5 (coordinator ruling (1)): a pod with no journal — one this
    /// kubelet never journaled (an earlier release's pod after an upgrade,
    /// a volatile store after a reboot) or whose journal was damaged and
    /// set aside — is seeded from its published status, as upstream's
    /// retained-reboot result, for every container the runtime holds no
    /// record of. For a debugger a strictly older Created orphan does
    /// not account for a newer published run. The published-state matrix
    /// (one-shot: an effective `Never` regular container, or
    /// an ephemeral one, [`Self::one_shot`]):
    ///
    /// | published            | one-shot                     | restartable                        |
    /// |----------------------|------------------------------|------------------------------------|
    /// | `running`            | held: never a start (\*)     | lost: recovered `255`, restarts by policy |
    /// | `terminated` 0       | held: never a start          | held: never a start unless it always restarts |
    /// | `terminated` n ≠ 0   | held: never a start          | the published exit (a hint, never rendered), restarts by policy |
    /// | back-off `lastState` | held: never a start          | as its `lastState` exit (a hint)   |
    /// | no run shown         | starts normally (†)          | starts normally                    |
    ///
    /// (\*) Rendered from the published status: a missing formerly running
    /// container gets upstream's 137 `ContainerStatusUnknown`
    /// (kubelet_pods.go:2660-2676), so a `Never` pod goes `Failed`; a
    /// published `terminated` stays as published. A held completed regular
    /// init container lets initialization go on (F340-R4-15).
    ///
    /// (†) In an uncertain pod (a damaged journal) a one-shot container with
    /// neither a runtime record nor a published run is held too: a log count
    /// is a floor, never evidence that no attempt ran (F340-R3-8).
    ///
    /// A held seed is never a start and never a synthetic failure of a
    /// completed run; the runtime's own record of the attempt, or a newer
    /// attempt, replaces it ([`Entry::observe`]). Returns, for an uncertain
    /// pod, the restartable names published running (they restart under
    /// their policy: [`Self::report_uncertain_restarts`]).
    async fn seed_uninitialized(
        &self,
        journal: &mut BTreeMap<String, Entry>,
        groups: &HashMap<String, Incarnations>,
        uncertain: bool,
    ) -> Vec<String> {
        let pod = Arc::clone(&self.pod);
        let mut restarting = Vec::new();
        for ps in published_statuses(&pod) {
            let Some(kind) = container_kind(&pod, &ps.name) else {
                continue;
            };
            let Some(o) = published_run(&self.uid, ps) else {
                continue;
            };
            if let Some(inc) = groups.get(&ps.name) {
                // With no journal, a newer published debugger run is
                // still a one-shot hold. A count alone never creates it.
                let older_orphan = kind == Kind::Ephemeral
                    && inc.current.as_ref().is_some_and(|x| {
                        x.state == ContainerRunState::Created && x.attempt < o.attempt
                    });
                if !older_orphan {
                    continue;
                }
            }
            let succeeded = o.exit.as_ref().is_some_and(|x| x.code == 0);
            let e = if self.one_shot(&ps.name) || succeeded {
                Entry::held_seed(&ps.name, kind, &o)
            } else {
                if uncertain && o.phase == Phase::Running {
                    restarting.push(ps.name.clone());
                }
                let mut e = Entry::first(&ps.name, kind, &o);
                // F340-R5-FAILED-LISTING-SEED: a published exit (upstream's
                // counted lost attempt included) decides by policy, but it
                // is no runtime evidence: never rendered as an observed
                // exit (the status keeps upstream's fold of the published
                // one: `restartCount`, `lastState`, kubelet_pods.go:2582-2590,
                // :2642), and the runtime's own record of the attempt
                // replaces it.
                e.current.synthetic = e.current.phase == Phase::Exited;
                // F340-R5-7: a hint, never outranking a runtime record.
                e.hint = true;
                e
            };
            journal.insert(ps.name.clone(), e);
        }
        if !uncertain {
            return restarting;
        }
        let names: Vec<String> = pod
            .spec
            .init_containers
            .iter()
            .chain(app_containers(&pod))
            .map(|c| c.name.clone())
            .chain(
                pod.spec
                    .ephemeral_containers
                    .iter()
                    .map(|e| e.ephemeral_container_common.name.clone()),
            )
            .collect();
        for name in names {
            if journal.contains_key(&name)
                || groups.contains_key(&name)
                || !self.one_shot(&name)
                || self.always_restarts(&name)
            {
                continue;
            }
            let Some(kind) = container_kind(&pod, &name) else {
                continue;
            };
            let attempt = self.first_attempt(&name).await.saturating_sub(1);
            let o = Observed {
                attempt,
                id: container_id(&self.uid, &name, attempt),
                phase: Phase::Running,
                ..Observed::default()
            };
            journal.insert(name.clone(), Entry::held_seed(&name, kind, &o));
        }
        restarting
    }

    /// F-340 full wipe — the one definition. User decision (rc17,
    /// 2026-12-14): when a pod's restart history is completely lost, both
    /// the runtime's and RustKube's retained container history, its `Never`
    /// (run-once) and ephemeral containers run again, as upstream does
    /// (`computePodActions` starts a container with no runtime status;
    /// ephemeral containers with no status are started). `OnFailure` /
    /// `Always` containers keep their recovery and restart (with
    /// [`Self::report_total_loss`]'s warning). Nothing runs again in a pod
    /// whose API phase, or whose phase generated over the empty runtime
    /// ([`crate::status::phase_over_empty_runtime`]: a `Never` container
    /// that was running reads as failed with 137), is terminal — upstream
    /// `SyncPod` returns first (checked by the caller). A positive
    /// determination, all of:
    ///
    /// * the kubelet's checkpoint directory carries the durable inventory
    ///   marker `origin=fresh`: it was absent on persistent storage and
    ///   created atomically with the marker before any pod work
    ///   ([`crate::prior_checkpoint::PriorCheckpoint::fresh_inventory`],
    ///   F340-R4-1) — an earlier release's directory, one on `tmpfs` and
    ///   the in-memory default never are;
    /// * this pod's history is not uncertain (a damaged file);
    /// * this pod has no journal entry (nothing was recorded by this
    ///   process either);
    /// * the runtime's listing of the pod succeeded and holds no record of
    ///   any of its containers.
    ///
    /// Never a wipe: runtime-only loss (an ordinary reboot that clears the
    /// runtime's run directory while the kubelet history survives), a
    /// directory without a fresh marker (an rc16 upgrade, `tmpfs`, the
    /// non-durable in-memory store), a damaged history (held: `seed_uninitialized`), and
    /// any read or listing error (nothing is decided until a read
    /// succeeds; a failed open read never becomes a wipe later).
    fn total_loss(
        &self,
        journal: &BTreeMap<String, Entry>,
        groups: &HashMap<String, Incarnations>,
    ) -> bool {
        self.sh.prior_ckpt.fresh_inventory()
            && !self.sh.prior_ckpt.uncertain(&self.uid)
            && journal.is_empty()
            && groups.is_empty()
    }

    /// F-340 full wipe ([`Self::total_loss`]): one Warning naming the
    /// containers whose published runs are no longer history — one-shot
    /// containers run again, restartable ones restart under their policy.
    /// [parity] upstream records no such event.
    async fn report_total_loss(&mut self, names: &[String]) {
        if names.is_empty() {
            return;
        }
        let msg = format!(
            "container history is gone (the runtime holds no record of the pod and the kubelet \
             history store was empty): containers {} run again",
            names.join(", ")
        );
        self.record("", EventType::Warning, "ContainerHistoryLost", &msg)
            .await;
    }

    /// F340-R3-7 / approved (e): container `name` is one-shot work, held
    /// while its history is uncertain: an ephemeral container or an
    /// effective `Never` container (init or app, [`restarts_on_failure`]).
    /// Anything else may run more than once (upstream at-least-once
    /// `OnFailure` / `Always`): its lost attempt is recovered and restarted
    /// by policy. (A published completion is a hint, never evidence: rule 4.)
    fn one_shot(&self, name: &str) -> bool {
        let policy = restart_policy(&self.pod);
        match find_spec(&self.pod, name) {
            Some((c, true)) => !is_sidecar(c) && !restarts_on_failure(c, policy),
            Some((c, false)) => !restarts_on_failure(c, policy),
            None => true,
        }
    }

    /// F340-R3-7: one Warning for the restartable containers of an uncertain
    /// pod whose last exits are unknown (they restart, as upstream would).
    async fn report_uncertain_restarts(&mut self, names: &[String]) {
        if names.is_empty() {
            return;
        }
        let file = self
            .sh
            .prior_ckpt
            .damaged_file()
            .unwrap_or_else(|| crate::prior_checkpoint::PRIOR_FILE.to_owned());
        let msg = format!(
            "container history checkpoint was damaged (set aside as {file}): containers {} \
             restart under their restart policy (their last exits are unknown)",
            names.join(", ")
        );
        self.record("", EventType::Warning, "ContainerHistoryUnknown", &msg)
            .await;
    }

    /// F340-R3-7: `rustkube.io/ContainerHistoryUncertain` while any
    /// container is held ([`Self::held`]); `False` once the last hold is
    /// released (only for a pod that reported it; kept `False` from then
    /// on, as the condition is the kubelet's own on every write,
    /// [`crate::status::StatusManager`]). [parity] upstream has no
    /// such condition: it is informational, never part of `Ready` /
    /// `ContainersReady` and never a readiness gate unless a pod names it.
    fn history_condition(&self) -> Option<v1::PodCondition> {
        let held: Vec<&str> = self
            .st
            .journal
            .iter()
            .filter(|(n, e)| e.held && !self.always_restarts(n))
            .map(|(n, _)| n.as_str())
            .collect();
        let reported = self
            .pod
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == HISTORY_CONDITION);
        if held.is_empty() && !reported {
            return None;
        }
        let (status, reason, message) = if held.is_empty() {
            ("False", "HistoryResolved", String::new())
        } else {
            (
                "True",
                "HeldWithoutHistory",
                format!(
                    "containers {} are not run again: there is no container history for this \
                     pod (a damaged checkpoint, or a pod from before this kubelet kept history) \
                     and their last attempts may have completed",
                    held.join(", ")
                ),
            )
        };
        Some(v1::PodCondition {
            type_: HISTORY_CONDITION.to_owned(),
            status: status.to_owned(),
            reason: reason.to_owned(),
            message,
            ..v1::PodCondition::default()
        })
    }

    /// F-340: merges runtime records into the journal (advance only).
    fn journal_merge(&mut self, list: &[ContainerInfo]) {
        let pod = Arc::clone(&self.pod);
        let mut sorted: Vec<&ContainerInfo> = list.iter().collect();
        sorted.sort_by_key(|x| x.attempt);
        for x in sorted {
            let Some(kind) = container_kind(&pod, &x.name) else {
                continue;
            };
            let o = Observed::of(x);
            match self.st.journal.get_mut(&x.name) {
                Some(e) => {
                    e.observe(&o);
                }
                None => {
                    self.st
                        .journal
                        .insert(x.name.clone(), Entry::first(&x.name, kind, &o));
                }
            }
        }
    }

    /// F-340 rule 1: merges a reliable runtime listing into the journal
    /// (advance only) and recovers every attempt it no longer holds
    /// (exited `255` / `Unknown`). Upstream `kubelet_pods.go:2763-2775`:
    /// once any app container was created, a regular init container the
    /// runtime no longer holds exited normally — positive evidence
    /// (`0` / `Completed`), never a recovery guess.
    fn reconcile_entries(&mut self, groups: &HashMap<String, Incarnations>) {
        let listed: Vec<ContainerInfo> = groups
            .values()
            .flat_map(|g| g.previous.iter().chain(g.current.iter()))
            .cloned()
            .collect();
        self.journal_merge(&listed);
        let pod = Arc::clone(&self.pod);
        if app_containers(&pod)
            .iter()
            .any(|c| groups.contains_key(&c.name))
        {
            for c in pod.spec.init_containers.iter().filter(|c| !is_sidecar(c)) {
                if groups.contains_key(&c.name) {
                    continue;
                }
                let (attempt, id) = self.st.journal.get(&c.name).map_or_else(
                    || (0, container_id(&self.uid, &c.name, 0)),
                    |e| (e.current.attempt, e.current.id.clone()),
                );
                let done = Observed {
                    attempt,
                    id,
                    phase: Phase::Exited,
                    started_ns: 0,
                    exit: Some(crate::runtime::ContainerExit {
                        code: 0,
                        signal: 0,
                        reason: "Completed".to_owned(),
                        finished_ns: 0,
                    }),
                };
                match self.st.journal.get_mut(&c.name) {
                    // F340-R4-15: an app created after a held init is no
                    // evidence about that init (the hold let initialization
                    // go on): the hold, and its condition, stay.
                    Some(e) if e.held => {}
                    Some(e) => {
                        e.observe(&done);
                    }
                    None => {
                        let e = Entry::first(&c.name, Kind::Init, &done);
                        self.st.journal.insert(c.name.clone(), e);
                    }
                }
            }
        }
        let now = system_time_ns(self.sh.deps.clock.now());
        for e in self.st.journal.values_mut() {
            let kept = listed
                .iter()
                .any(|x| x.attempt == e.current.attempt && x.id == e.current.id);
            if !kept {
                e.recover_lost(now);
            }
        }
    }

    /// The pod's runtime records, grouped; read-only (nothing is collected).
    /// Only the journal loader's listing ([`Self::ensure_journal`], which
    /// reconciles and writes it itself); every other listing goes through
    /// [`Self::observe`].
    async fn list_groups(&self) -> Result<HashMap<String, Incarnations>> {
        let list = self
            .sh
            .deps
            .runtime
            .list_containers(Some(&self.uid))
            .await?;
        Ok(group_containers(list).0)
    }

    /// F-340: before the kubelet stops the containers of a stale sandbox,
    /// every listed container is in the journal and each running one needs
    /// a replacement (unless `Never`); durably written. Err: nothing is
    /// stopped.
    fn journal_before_stop(&mut self, list: &[ContainerInfo]) -> Result<()> {
        for x in list {
            if !matches!(
                x.state,
                ContainerRunState::Running | ContainerRunState::Unknown
            ) {
                continue;
            }
            if let Some(e) = self
                .st
                .journal
                .get_mut(&x.name)
                .filter(|e| e.current.id == x.id)
            {
                e.mark_replace(false);
            }
        }
        self.save_created(list)
    }

    /// F340-R6-2: removing an observed Created record must not turn it
    /// into a lost run. Only the matching intent qualifies, never an older
    /// orphan or an attempt already observed running or exited.
    fn save_created(&mut self, list: &[ContainerInfo]) -> Result<()> {
        for x in list
            .iter()
            .filter(|x| x.state == ContainerRunState::Created)
        {
            if let Some(e) = self.st.journal.get_mut(&x.name).filter(|e| {
                e.current.phase == Phase::Intent
                    && e.current.id == x.id
                    && e.current.attempt == x.attempt
            }) {
                e.unstarted = true;
            }
        }
        self.persist_journal()
    }

    /// F-340: durably records that `attempt` of container `name` (as `id`)
    /// is about to be started, before anything is created; the attempt
    /// never goes back. Returns the entry before it, for
    /// [`Self::journal_rollback`].
    fn journal_intend(
        &mut self,
        c: &v1::Container,
        attempt: u32,
        id: &str,
    ) -> Result<Option<Entry>> {
        let name = c.name.as_str();
        let before = self.st.journal.get(name).cloned();
        let kind = container_kind(&self.pod, name).unwrap_or_default();
        let newer = match self.st.journal.get_mut(name) {
            Some(e) => {
                let advanced = e.intend(attempt, id);
                if e.first_chain && self.sh.prior_ckpt.uncertain(&self.uid) {
                    e.first_chain = false;
                }
                advanced
            }
            None => {
                let o = Observed {
                    attempt,
                    id: id.to_owned(),
                    ..Observed::default()
                };
                // Local preparation precedes both Create and Start. Only
                // this worker can prove nonissuance here: external and
                // legacy intents must remain conservative.
                let mut entry = Entry::first(name, kind, &o);
                entry.unstarted = true;
                self.st.journal.insert(name.to_owned(), entry);
                true
            }
        };
        if !newer {
            return Err(err(
                ErrorKind::Runtime,
                format!(
                    "container {name}: attempt {attempt} is not newer than its recorded attempt {}",
                    before.as_ref().map_or(0, |e| e.current.attempt)
                ),
            ));
        }
        if let Some(entry) = self.st.journal.get_mut(name) {
            entry.image = Some(c.image.clone());
        }
        if let Err(e) = self.persist_journal() {
            self.journal_restore(name, before);
            return Err(e);
        }
        Ok(before)
    }

    fn journal_restore(&mut self, name: &str, before: Option<Entry>) {
        match before {
            Some(e) => {
                self.st.journal.insert(name.to_owned(), e);
            }
            None => {
                self.st.journal.remove(name);
            }
        }
    }

    /// F-340: restore the previous entry only if Create was never called
    /// or the never-started record was removed. An error from the runtime
    /// cannot establish that. A failed rollback leaves the durable intent,
    /// including any checkpointed proof of nonexecution.
    fn journal_rollback(&mut self, name: &str, before: Option<Entry>) {
        self.journal_restore(name, before);
        let _kept = self.persist_journal().is_err();
    }

    /// F-330 r3 (R2-7): the attempt to start a container the runtime has no
    /// record of: [`Self::first_attempt`] (the surviving log directory,
    /// upstream `calcRestartCountByLogDir`, `kuberuntime_container.go:223-244`)
    /// reconciled with the restart count already recorded in the LOCAL
    /// status — which counted a vanished incarnation once — so the history
    /// is never undercut (attempt 0 over lost logs) nor counted twice: the
    /// maximum of both.
    async fn start_attempt(&self, c: &v1::Container) -> u32 {
        let from_logs = self.first_attempt(&c.name).await;
        if self.st.wiped.contains(&c.name) {
            return from_logs;
        }
        let recorded = |st: &v1::PodStatus| {
            st.init_container_statuses
                .iter()
                .chain(&st.container_statuses)
                .filter(|cs| cs.name == c.name)
                .map(|cs| u32::try_from(cs.restart_count).unwrap_or(0))
                .max()
                .unwrap_or(0)
        };
        let recorded = match self.sh.status.local_status(&self.uid) {
            Some((_, s)) => recorded(&s),
            None => recorded(&self.pod.status),
        };
        from_logs.max(recorded)
    }

    /// Stops a container in the indeterminate [`ContainerRunState::Unknown`]
    /// state (upstream kills it before any restart, so two instances never
    /// run): the next sync acts on the definite state the runtime reports.
    /// F340-R3-6: upstream selects the restart first, whatever the restart
    /// policy (`ShouldContainerBeRestarted`, `container/helpers.go:96-109`;
    /// `computePodActions`, `kuberuntime_manager.go:1410-1428`), so the
    /// replacement is durable before the stop and survives a clean exit
    /// and a kubelet restart; without that write nothing is stopped.
    ///
    /// A regular init container is restarted only when its restart policy
    /// restarts on failure (`computeInitContainerActions`, an unknown state
    /// counts as failed: `kuberuntime_container.go:1243-1272`); an ephemeral
    /// container is never restarted.
    async fn stop_unknown(&mut self, x: &ContainerInfo) {
        let pod = Arc::clone(&self.pod);
        let forced = match find_spec(&pod, &x.name) {
            Some((c, true)) if !crate::status::is_sidecar(c) => {
                restarts_on_failure(c, restart_policy(&pod))
            }
            Some(_) => true,
            None => false,
        };
        if !self.persist_replacement(x, forced) {
            self.set_wake(UNKNOWN_STATE_RESYNC);
            return;
        }
        self.st.containers_mutated = true;
        self.sh.probes.stop(&x.id);
        if let Err(e) = self
            .sh
            .deps
            .runtime
            .stop_container(&x.id, defaults::MIN_SIDECAR_GRACE)
            .await
        {
            let msg = format!(
                "failed to stop container {} in unknown state: {}",
                x.name,
                e.detail()
            );
            self.record("", EventType::Warning, reason::FAILED_KILL_POD, &msg)
                .await;
        }
        self.set_wake(UNKNOWN_STATE_RESYNC);
    }

    /// Restarts an exited container subject to CrashLoopBackOff. `Ok(true)` if started.
    async fn restart(
        &mut self,
        c: &v1::Container,
        exited: &ContainerInfo,
        init: bool,
    ) -> Result<bool> {
        // A refused replacement waits from the failed attempt, even
        // when the old container exited long before that attempt.
        if self.retry_gated(c, init).await {
            return Ok(false);
        }
        let key = backoff_key(&self.uid, &c.name);
        let since = self.instant_of(exited.exit.as_ref().map_or(0, |e| e.finished_ns));
        let now = Instant::now();
        if let Some(rem) = self.sh.backoff.remaining(&key, since, now) {
            let delay = self.sh.backoff.delay(&key).unwrap_or(rem);
            let first = self.st.reported_backoff.insert(exited.id.clone());
            self.report_backoff(c, init, delay, first).await;
            self.set_wake(rem);
            return Ok(false);
        }
        self.sh.probes.stop(&exited.id);
        // F-340: the CRI logs left behind are a floor for the next attempt
        // (never an id or log reused after a lost or rebuilt history).
        let next = exited
            .attempt
            .saturating_add(1)
            .max(self.first_attempt(&c.name).await);
        let started = Box::pin(self.start(c, next, init, None)).await?;
        // A refused create/start already advanced this same backoff in
        // gate_container. Count the replacement attempt exactly once.
        if !self.st.container_retry.contains_key(&c.name) {
            self.sh.backoff.next(&key, now);
        }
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
        let ns = self.pod.metadata.namespace.as_str();
        for r in &self.pod.spec.image_pull_secrets {
            let got = self
                .sh
                .volume_cache
                .get_secret(&self.sh.deps.client, &self.sh.ctx, ns, &r.name)
                .await;
            if let Ok(Some(s)) = got {
                if let Some(b) = s
                    .data
                    .get(".dockerconfigjson")
                    .or_else(|| s.data.get(".dockercfg"))
                {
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
        Box::pin(self.ensure_image_ref(&c.image, pull_policy(c), &c.name, fp)).await
    }

    /// [`Self::ensure_image`] of `image` under `policy`, shared by container
    /// images and `image` volumes (upstream `EnsureImageExists` serves
    /// both): `key` names the pull back-off (a container name, or
    /// `volume/<name>` for an image volume — never a valid container name),
    /// `fp` the event's `fieldPath`.
    async fn ensure_image_ref(
        &mut self,
        image: &str,
        policy: &str,
        key: &str,
        fp: &str,
    ) -> Result<ImageOutcome> {
        let images = Arc::clone(&self.sh.deps.images);
        let present = images.image_status(image).await.ok().flatten();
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
                let auth = images.registry_auth(image, &secrets);
                return Ok(ImageOutcome::Ready(Box::new((img.clone(), auth))));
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
        let backoff_key = pull_backoff_key(&self.uid, key);
        if let Some(at) = self.st.pull_failed_at.get(key).copied() {
            if let Some(rem) = self.sh.backoff.remaining(&backoff_key, at, Instant::now()) {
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
                self.sh.backoff.reset(&backoff_key);
                self.st.pull_failed_at.remove(key);
                let msg = format!(
                    "Successfully pulled image \"{image}\" in {}ms",
                    t0.elapsed().as_millis()
                );
                self.record(fp, EventType::Normal, reason::PULLED, &msg)
                    .await;
                let auth = images.registry_auth(image, &secrets);
                Ok(ImageOutcome::Ready(Box::new((img, auth))))
            }
            Err(e) => {
                let now = Instant::now();
                self.sh.backoff.next(&backoff_key, now);
                self.st.pull_failed_at.insert(key.to_owned(), now);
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

    /// The container's service environment (upstream
    /// `getServiceEnvVarMap`, see [`pod_service_env`]): the
    /// `default/kubernetes` variables plus — unless `enableServiceLinks:
    /// false` — the Service-link variables of every Service in the pod's
    /// namespace, listed fresh before each container creation (a Service
    /// created before the pod is always visible).
    ///
    /// # Errors
    /// The Service list failed (the container is not created without its
    /// service environment; retried on the next sync).
    async fn service_env(&self) -> Result<Vec<(String, String)>> {
        if let Some(svc_inf) = self
            .sh
            .service_informer()
            .filter(rk_informer::SharedIndexInformer::has_synced)
        {
            let lister = svc_inf.lister();
            let master = match lister.get("default", "kubernetes") {
                Some(svc) => Some(crate::lifecycle::service_link_env(&svc.0)),
                None => match (
                    self.sh.config.kubernetes_service_host.as_deref(),
                    self.sh.config.kubernetes_service_port,
                ) {
                    (Some(host), Some(port)) => Some(kubernetes_service_env(host, port)),
                    // Master service absent from cache and no static config:
                    // fall back to a live GET so reconnect/relist gaps never
                    // silently emit an empty master service environment.
                    _ => None,
                },
            };
            if let Some(master) = master {
                if self.pod.spec.enable_service_links == Some(false) {
                    return Ok(pod_service_env(&self.pod, &[], &master));
                }
                let services: Vec<v1::Service> = lister
                    .list_namespace(self.pod.metadata.namespace.as_str())
                    .into_iter()
                    .map(|s| s.0.clone())
                    .collect();
                return Ok(pod_service_env(&self.pod, &services, &master));
            }
        }

        // Fallback when no Service informer is synced yet (e.g. startup race or
        // unit tests with mock clients that disallow Service list/watch).
        // Upstream `getServiceEnvVarMap`: the `default/kubernetes` master
        // Service is always resolved — whatever `enableServiceLinks` and the
        // pod's namespace — with the same formatter as every Service link.
        let master = match self
            .sh
            .deps
            .client
            .get_typed::<ServiceObj>(
                &self.sh.ctx,
                NamespaceScope::namespaced("default"),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
        {
            Ok(svc) => crate::lifecycle::service_link_env(&svc.0),
            // No master Service (yet): the statically configured endpoint.
            Err(e) if e.is_not_found() => match (
                self.sh.config.kubernetes_service_host.as_deref(),
                self.sh.config.kubernetes_service_port,
            ) {
                (Some(host), Some(port)) => kubernetes_service_env(host, port),
                _ => Vec::new(),
            },
            Err(e) => {
                return Err(err(
                    ErrorKind::Config,
                    format!(
                        "failed to get service default/kubernetes for the service environment: {e}"
                    ),
                ));
            }
        };
        if self.pod.spec.enable_service_links == Some(false) {
            return Ok(pod_service_env(&self.pod, &[], &master));
        }
        let list = self
            .sh
            .deps
            .client
            .list_typed::<ServiceObj>(
                &self.sh.ctx,
                NamespaceScope::namespaced(self.pod.metadata.namespace.as_str()),
                &ListOptions::default(),
            )
            .await
            .map_err(|e| {
                err(
                    ErrorKind::Config,
                    format!("failed to list services for the service environment: {e}"),
                )
            })?;
        let services: Vec<v1::Service> = list.items.into_iter().map(|s| s.0).collect();
        Ok(pod_service_env(&self.pod, &services, &master))
    }

    /// Creates the fresh termination-message file of incarnation `attempt`
    /// of `c` (none without a `terminationMessagePath`), see
    /// [`crate::volumes::VolumeManager::create_termination_log`].
    async fn termination_log(
        &self,
        c: &v1::Container,
        attempt: u32,
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        if c.termination_message_path.is_empty() {
            return Ok(None);
        }
        let Some(file) = crate::termination::file_name(&c.name, attempt) else {
            return Err(err(
                ErrorKind::Config,
                format!(
                    "container {:?}: invalid name for a termination-message file",
                    c.name
                ),
            ));
        };
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        tokio::task::spawn_blocking(move || vols.create_termination_log(&uid, &file))
            .await
            .map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("termination-message file task: {e}"),
                )
            })?
    }

    /// [`Self::service_env`] + [`Self::termination_log`] +
    /// [`Self::build_config`]: everything a container config needs.
    async fn prepare_config(
        &mut self,
        c: &v1::Container,
        attempt: u32,
        image: &ImageRef,
        pull_auth: Option<RegistryAuth>,
        sources: &VolumeSources,
    ) -> Result<ContainerConfig> {
        let service = Box::pin(self.service_env()).await?;
        let devices = Box::pin(self.device_options(c)).await?;
        let termination_log = Box::pin(self.termination_log(c, attempt)).await?;
        let own = termination_log.as_ref().map(|(_, h)| h.clone());
        let mut cfg = self.build_config(
            c,
            attempt,
            image,
            pull_auth,
            sources,
            &service,
            termination_log,
            devices,
        )?;
        // Upstream `makeMounts`: resolve every `subPath` while building the
        // container config, so an escaping symlink, an out-of-volume target
        // or a missing read-only subPath fails as `CreateContainerConfigError`
        // (the message names the subPath) before any runtime call. This also
        // creates a missing writable kubelet-managed subPath beneath the
        // pinned volume root, confined exactly as `Mount::open_source`.
        for mount in &cfg.mounts {
            if !mount.sub_path.is_empty() && mount.root.is_some() {
                mount
                    .open_source()
                    .map_err(|e| err(ErrorKind::Config, e.detail().to_owned()))?;
            }
        }
        self.st.container_users.insert(
            c.name.clone(),
            v1::ContainerUser {
                linux: Some(Box::new(v1::LinuxContainerUser {
                    uid: i64::from(cfg.security.uid),
                    gid: i64::from(cfg.security.gid),
                    supplemental_groups: cfg
                        .security
                        .groups
                        .iter()
                        .map(|&g| i64::from(g))
                        .collect(),
                })),
            },
        );
        // Upstream reads the termination message from the first mount at
        // `terminationMessagePath`: when that is a pod volume (the kubelet's
        // own bind was skipped), record it so status reads where the
        // container actually wrote — and hand the runtime that mount pinned
        // to the very inode recorded.
        if let Some(file) = crate::termination::file_name(&c.name, attempt) {
            let first = cfg
                .mounts
                .iter_mut()
                .find(|m| m.container_path == c.termination_message_path);
            // Ours only if it is the very handle the kubelet just created.
            let ours = |m: &Mount| own.is_some() && m.root == own;
            match first {
                Some(m) if !c.termination_message_path.is_empty() && !ours(m) => {
                    *m = Box::pin(self.record_term_source(file, m.clone())).await?;
                }
                _ => {
                    self.st.term_sources.remove(&file);
                }
            }
        }
        Ok(cfg)
    }

    /// Records (in memory, and durably via
    /// [`VolumeManager::write_termination_source`] **before** the container
    /// is created) that incarnation `file` writes its termination message to
    /// volume mount `mount`: the volume, the resolved `subPath` (so a
    /// `subPathExpr` survives a kubelet restart) and the identity of the
    /// inode that is bind-mounted (so a file swapped in at the same name is
    /// never read as the message). A mount that is no pod volume (nothing to
    /// re-resolve after a restart) is kept in memory only.
    ///
    /// Returns the mount to hand the runtime: pinned to that very inode
    /// ([`pin_bind_target`]), so the runtime's bind-time identity check
    /// (`root_identity`) proves the exact recorded inode and no file swapped
    /// in between creation and bind can be mounted instead.
    ///
    /// # Errors
    /// The target cannot be resolved or identified, or the durable record
    /// could not be written: the container is not created (retried) rather
    /// than started without a recorded identity.
    async fn record_term_source(&mut self, file: String, mount: Mount) -> Result<Mount> {
        let volume = self.st.volumes.as_ref().and_then(|pv| {
            pv.handles
                .iter()
                .find(|(_, h)| mount.root.as_ref() == Some(*h))
                .map(|(name, _)| name.clone())
        });
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        let f = file.clone();
        let (bound, ident) = tokio::task::spawn_blocking(move || {
            let pinned = pin_bind_target(&mount)?;
            let Some(root) = pinned.root.as_ref() else {
                return Err(err(
                    ErrorKind::Volume,
                    format!(
                        "identify the termination-message mount {:?}: volume root is not pinned",
                        mount.container_path
                    ),
                ));
            };
            let ident = crate::termination::ident_of(root).map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!(
                        "identify the termination-message mount {:?}: {e}",
                        mount.container_path
                    ),
                )
            })?;
            if let Some(volume) = volume {
                let rec = crate::termination::SourceRecord {
                    volume,
                    sub_path: mount.sub_path.clone(),
                    ident: Some(ident),
                };
                vols.write_termination_source(&uid, &f, rec.encode().as_bytes())?;
            }
            Ok::<_, Error>((pinned, ident))
        })
        .await
        .map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("termination-message source task: {e}"),
            )
        })??;
        self.st.term_sources.insert(
            file,
            TermVolume {
                mount: bound.clone(),
                ident: Some(ident),
            },
        );
        Ok(bound)
    }

    /// Upstream `GetDeviceRunContainerOptions` (F-300): the container's
    /// device-plugin allocations (`PreStartContainer` first where required),
    /// rebuilt from the checkpoint for every creation. Warnings (CDI names
    /// ignored) become a pod event once per resource.
    async fn device_options(&self, c: &v1::Container) -> Result<DeviceRunOptions> {
        let Some(dm) = &self.sh.devices else {
            return Ok(DeviceRunOptions::default());
        };
        let opts = Box::pin(dm.run_options(&self.pod, c))
            .await
            .map_err(|e| err(ErrorKind::Config, format!("container {:?}: {e}", c.name)))?;
        for w in &opts.warnings {
            self.record("", EventType::Warning, REASON_DEVICE_PLUGIN, w)
                .await;
        }
        if !opts.devices.is_empty()
            && self.sh.deps.runtime.device_mappings_support().await != Some(true)
        {
            return Err(err(
                ErrorKind::Unsupported,
                format!(
                    "container {:?}: device plugins: the container runtime cannot create device nodes",
                    c.name
                ),
            ));
        }
        Ok(opts)
    }

    /// The pod's kubelet-rendered `/etc/hosts`, unless a mount already
    /// covers that path.
    fn etc_hosts_mount(&self, mounts: &[Mount]) -> Option<Mount> {
        let (host_path, handle) = self.st.etc_hosts.as_ref()?;
        if mounts.iter().any(|m| m.container_path == "/etc/hosts") {
            return None;
        }
        Some(Mount {
            host_path: host_path.clone(),
            root: Some(handle.clone()),
            sub_path: String::new(),
            container_path: "/etc/hosts".to_owned(),
            read_only: false,
            atomic_writer: false,
            // Rendered by the kubelet into its pod directory.
            kubelet_managed: true,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: rk_mount::MountPropagation::None,
        })
    }

    fn build_container_security(
        &self,
        c: &v1::Container,
        image: &ImageRef,
    ) -> Result<crate::runtime::SecurityConfig> {
        let sec = security_config_with_seccomp_default(
            &self.pod,
            c,
            image,
            self.sh.config.seccomp_default,
        )?;
        self.check_apparmor(c, &sec.apparmor_profile)?;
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
        Ok(sec)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_config(
        &self,
        c: &v1::Container,
        attempt: u32,
        image: &ImageRef,
        pull_auth: Option<RegistryAuth>,
        sources: &VolumeSources,
        service: &[(String, String)],
        termination_log: Option<(PathBuf, VolumeHandle)>,
        devices: DeviceRunOptions,
    ) -> Result<ContainerConfig> {
        let pod = &self.pod;
        let empty = PodVolumes::default();
        let vols = self.st.volumes.as_ref().unwrap_or(&empty);
        // Service env is resolved together with the container env so it is
        // visible to `$(VAR)` expansion while explicit user env wins.
        let env = resolve_env_with_service_and_volumes(
            pod,
            c,
            image,
            sources,
            &self.facts(),
            service,
            Some(vols),
        )?;
        // Upstream: the device plugins' envs come first and the container's
        // win on a clash; command, args and `subPathExpr` see both.
        let env = crate::devices::with_plugin_env(devices.envs, env);
        let argv = container_argv(c, image, &env)?;
        let lookup = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let ro_vols = forced_read_only(pod);
        // F-287: `recursiveReadOnly: Enabled` only on a handler that binds
        // read-only mounts recursively (an unknown handler counts as none).
        let supports_rro = self.st.runtime_handler.as_deref().is_some_and(|h| {
            self.sh
                .deps
                .runtime
                .supports_recursive_read_only_for_handler(h)
        });
        crate::volumes::check_recursive_read_only(c, supports_rro)?;
        let volumes = container_mounts(
            c,
            vols,
            &ro_vols,
            pod.spec.host_users == Some(false),
            &|s| expand(s, &lookup),
        )?;
        let mut all_devices = devices.devices;
        all_devices.extend(crate::volumes::container_volume_devices(c, vols, &ro_vols)?);
        let mut mounts = crate::devices::with_plugin_mounts(&devices.mounts, volumes)?;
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
                    // Rendered by the kubelet into its pod directory.
                    kubelet_managed: true,
                    create_missing_sub_path: false,
                    is_host_path: false,
                    propagation: rk_mount::MountPropagation::None,
                });
            }
        }
        // Upstream `makeMounts`: the incarnation's own termination-message
        // file, read-write at `terminationMessagePath` (appended after the
        // volume mounts, like upstream). A volume the pod mounts at that
        // very path takes precedence (two binds on one destination would
        // fail the runtime's shadowing check).
        if let Some((host_path, handle)) = termination_log.filter(|_| {
            !mounts
                .iter()
                .any(|m| m.container_path == c.termination_message_path)
        }) {
            mounts.push(Mount {
                host_path,
                root: Some(handle),
                sub_path: String::new(),
                container_path: c.termination_message_path.clone(),
                read_only: false,
                atomic_writer: false,
                // Created by the kubelet in its pod directory.
                kubelet_managed: true,
                create_missing_sub_path: false,
                is_host_path: false,
                propagation: rk_mount::MountPropagation::None,
            });
        }
        mounts.extend(self.etc_hosts_mount(&mounts));
        Ok(ContainerConfig {
            pod_uid: self.uid.clone(),
            pod_name: pod.metadata.name.clone(),
            pod_namespace: pod.metadata.namespace.clone(),
            name: c.name.clone(),
            attempt,
            id: container_id(&self.uid, &c.name, attempt),
            image: image.clone(),
            image_pull_policy: pull_policy(c).to_owned(),
            pull_auth,
            argv,
            working_dir: if c.working_dir.is_empty() {
                image.working_dir.clone()
            } else {
                c.working_dir.clone()
            },
            env,
            mounts,
            devices: all_devices,
            security: self.build_container_security(c, image)?,
            resources: resource_limits(c)?,
            log_path: log_path(&self.sh.config.log_root, pod, &c.name, attempt),
            stdin: c.stdin,
            stdin_once: c.stdin_once,
            tty: c.tty,
            pid_target: self.st.pid_targets.get(&c.name).cloned(),
            pod_namespaces: Some(pod_namespace_modes(pod)),
            stop_signal: resolve_stop_signal(c, image),
        })
    }

    /// F-303: a `Localhost` `AppArmor` container is not created on a runtime
    /// that definitively cannot apply the profile (an adopted older runtime
    /// would reject or drop the create); the error says why
    /// ([`localhost_apparmor_gate`]).
    async fn localhost_apparmor_refusal(
        &self,
        c: &v1::Container,
        cfg: &ContainerConfig,
    ) -> Option<Error> {
        let crate::runtime::AppArmorProfile::Localhost(name) = &cfg.security.apparmor_profile
        else {
            return None;
        };
        let support = self.sh.deps.runtime.localhost_apparmor_support().await;
        localhost_apparmor_gate(&c.name, name, &support)
    }

    /// F-286: refuses an `AppArmor` profile the runtime cannot enforce.
    fn check_apparmor(
        &self,
        c: &v1::Container,
        profile: &crate::runtime::AppArmorProfile,
    ) -> Result<()> {
        if !self.sh.deps.runtime.supports_apparmor_profile(profile) {
            return Err(err(
                ErrorKind::Unsupported,
                format!(
                    "container {:?}: AppArmor profile {profile:?} is not supported by the container runtime",
                    c.name
                ),
            ));
        }
        Ok(())
    }

    fn set_waiting(&mut self, c: &v1::Container, why: &str, msg: String) {
        self.st
            .waiting
            .insert(c.name.clone(), (why.to_owned(), msg));
    }

    /// The runtime refused to create `c`: reported (event + waiting reason)
    /// and retried after the F-312 delay.
    async fn create_refused(
        &mut self,
        c: &v1::Container,
        cfg: &ContainerConfig,
        fp: &str,
        e: &Error,
    ) {
        // A runtime pulling with the pod's credential may echo it in its
        // error (Astra R3 P2-3): scrubbed before any Event / status.
        let msg = redact_credentials(e.detail(), cfg.pull_auth.as_ref());
        // A runtime with its own image store enforcing
        // `imagePullPolicy: Never` (absent or mismatched local image)
        // reports upstream's `ErrImageNeverPull`, not a create error.
        let why = if e.kind() == ErrorKind::ImageNeverPull {
            self.record(fp, EventType::Warning, "ErrImageNeverPull", &msg)
                .await;
            "ErrImageNeverPull"
        } else {
            self.record(
                fp,
                EventType::Warning,
                reason::FAILED,
                &format!("Error: {msg}"),
            )
            .await;
            "CreateContainerError"
        };
        self.set_waiting(c, why, msg);
        self.gate_container(c, false);
    }

    /// A failed removal leaves the record in place. Retry from a fresh
    /// inventory before allocating any successor ID.
    async fn prepare_retry(
        &mut self,
        c: &v1::Container,
        orphans: Option<&Incarnations>,
        ephemeral: bool,
    ) -> bool {
        let Some(listed) = orphans else {
            return true;
        };
        if let Err(e) = self.replace_created_retry(c, listed, ephemeral).await {
            let msg = format!("failed to replace unstarted container: {}", e.detail());
            self.set_waiting(c, "CreateContainerError", msg);
            self.retry_container();
            return false;
        }
        true
    }

    /// F340-R4-8 / R6-3: keep the observed orphans through all setup
    /// gates. Mark the current intent before removal. For a debugger with
    /// two Created attempts remove the older one first, so even a partial
    /// failure leaves the newest evidence available for the next sync.
    async fn replace_created_retry(
        &mut self,
        c: &v1::Container,
        listed: &Incarnations,
        ephemeral: bool,
    ) -> Result<()> {
        let Some(cur) = listed
            .current
            .as_ref()
            .filter(|x| x.state == ContainerRunState::Created)
        else {
            return Ok(());
        };
        if !ephemeral
            && self
                .st
                .journal
                .get(&c.name)
                .is_none_or(|e| e.current.id != cur.id)
        {
            // The retry came from a newer, unlisted intent.
            return Ok(());
        }
        self.save_created(core::slice::from_ref(cur))?;
        self.st.containers_mutated = true;
        if let Some(old) = listed.previous.as_ref().filter(|_| ephemeral) {
            self.sh.deps.runtime.remove_container(&old.id).await?;
        }
        self.sh.deps.runtime.remove_container(&cur.id).await
    }

    /// F340-R6-1: a replacement still awaiting launch is owed even across
    /// reboot. Spend that obligation and any definitely-unstarted retry in
    /// one durable write immediately before StartContainer. After issuance
    /// the payload may have run even if no subsequent listing survives.
    /// Only confirmed nonexecution can then restore the previous entry.
    fn consume_retry(&mut self, name: &str, id: &str) -> Result<()> {
        let Some(before) = self
            .st
            .journal
            .get_mut(name)
            .and_then(|e| e.consume_start(id))
        else {
            return Ok(());
        };
        if let Err(e) = self.persist_journal() {
            self.journal_restore(name, Some(before));
            return Err(e);
        }
        Ok(())
    }

    /// A journal write `start` depends on failed: reported (event and
    /// waiting reason). The caller chooses the retry delay based on
    /// whether the runtime already created a container.
    async fn history_not_written(&mut self, c: &v1::Container, fp: &str, e: &Error) {
        let msg = format!("failed to record container history: {}", e.detail());
        self.record(fp, EventType::Warning, reason::FAILED, &msg)
            .await;
        self.set_waiting(c, "CreateContainerError", msg);
    }

    /// Pull → create → start → postStart → probes. `Ok(true)` if running.
    /// The orphan inventory belongs to this sync only. A failed setup
    /// never leaves removal work cached for a later, different attempt.
    async fn start(
        &mut self,
        c: &v1::Container,
        attempt: u32,
        init: bool,
        orphans: Option<&Incarnations>,
    ) -> Result<bool> {
        if self.aborted() || self.retry_gated(c, init).await {
            return Ok(false);
        }
        let ephemeral = ephemeral_field_path(&self.pod, &c.name);
        let is_ephemeral = ephemeral.is_some();
        let fp = ephemeral.unwrap_or_else(|| field_path(c, init));
        let (image, pull_auth) = match Box::pin(self.ensure_image(c, &fp)).await? {
            ImageOutcome::Ready(ready) => *ready,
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
        let sources = self.sources_for_container(c).await?;
        // `sources_for_container()` may have re-read ConfigMaps / Secrets (slow API).
        if self.aborted() {
            return Ok(false);
        }
        let built = Box::pin(self.prepare_config(c, attempt, &image, pull_auth, &sources)).await;
        if self.aborted() {
            return Ok(false);
        }
        let cfg = match built {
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
                self.retry_container();
                return Ok(false);
            }
        };
        if !self.prepare_retry(c, orphans, is_ephemeral).await {
            return Ok(false);
        }
        // F-340 (R2-7): the attempt is durably recorded before anything is
        // created, so a crash after the start never runs it twice.
        let before = match self.journal_intend(c, attempt, &cfg.id) {
            Ok(before) => before,
            Err(e) => {
                self.history_not_written(c, &fp, &e).await;
                self.retry_container();
                return Ok(false);
            }
        };
        let rt = Arc::clone(&self.sh.deps.runtime);
        self.st.containers_mutated = true;
        if let Some(e) = self.localhost_apparmor_refusal(c, &cfg).await {
            self.create_refused(c, &cfg, &fp, &e).await;
            self.journal_rollback(&c.name, before);
            return Ok(false);
        }
        if let Err(e) = rt.create_container(&cfg).await {
            // F340-R11-1: Create may have committed or may still complete
            // after an empty listing. We have not issued Start. Keep the
            // synchronized preparation so a matching Created observation
            // retains that proof, including any debugger chain or duty.
            self.create_refused(c, &cfg, &fp, &e).await;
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
            if rt.remove_container(&cfg.id).await.is_ok() {
                self.journal_rollback(&c.name, before);
            }
            return Ok(false);
        }
        if let Err(e) = self.consume_retry(&c.name, &cfg.id) {
            self.history_not_written(c, &fp, &e).await;
            // The Created record and the durable unissued intent stay
            // available for retry. Gate removal and re-creation as well:
            // each removal wakes this worker even during a write outage.
            self.gate_container(c, false);
            return Ok(false);
        }
        let Some(run_post_start) =
            Box::pin(self.start_or_confirm(c, &cfg, &fp, is_ephemeral, before)).await
        else {
            return Ok(false);
        };
        self.st.unconfirmed_starts.remove(&cfg.id);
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
        self.clear_start_error(&c.name);
        if self.aborted() {
            // Termination stops it; `postStart` never runs for a deleted pod.
            return Ok(false);
        }
        if !run_post_start {
            self.begin_probes(c, &cfg.id, Duration::ZERO);
            return Ok(true);
        }
        Box::pin(self.post_start(c, &cfg.id, &fp)).await
    }

    /// `StartContainer` for `cfg`: `Some(true)` when it started (run
    /// `postStart`), `None` when it failed (the event, removal attempt,
    /// unconfirmed-start record, waiting reason and retry are done).
    ///
    /// F-119: a failed `StartContainer` may only have lost its reply
    /// (adapter receive timeout, runtime restart between commit and reply).
    /// A container the runtime reports running is started (`Some(false)`):
    /// it is never removed or started again, and — like upstream, which
    /// never re-runs a hook for a failed start — its `postStart` is not run.
    async fn start_or_confirm(
        &mut self,
        c: &v1::Container,
        cfg: &ContainerConfig,
        fp: &str,
        is_ephemeral: bool,
        before: Option<Entry>,
    ) -> Option<bool> {
        let rt = Arc::clone(&self.sh.deps.runtime);
        let Err(e) = rt.start_container(&cfg.id).await else {
            return Some(true);
        };
        let seen = self.observe_start(&cfg.id, before.as_ref()).await;
        if seen == StartSeen::Running {
            return Some(false);
        }
        let msg = e.detail().to_owned();
        // F-301: a refused device bind is a node condition, not a crash of
        // the payload: its own Warning reason, and `CreateContainerError`
        // (the container never ran) instead of `RunContainerError`.
        let device_refusal = e.kind() == ErrorKind::DeviceCgroupUnavailable;
        let (event, waiting) = if device_refusal {
            (reason::DEVICE_CGROUP_UNAVAILABLE, "CreateContainerError")
        } else {
            (reason::FAILED, "RunContainerError")
        };
        self.record(fp, EventType::Warning, event, &format!("Error: {msg}"))
            .await;
        // Removed without recording `started_image` or clearing any kill
        // marker: the required restart is retried. A runtime that started it
        // after all refuses the removal; the next sync then confirms the
        // start (`confirm_lost_starts`).
        //
        // F-340 (R2-8): only an incarnation confirmed never started is
        // removed (and its intent rolled back). One that exited ran: its
        // record and exit are kept (the journal advanced) and the restart
        // policy decides. An inconclusive observation (listing failed, state
        // unknown, record gone) removes nothing: the intent stays, recovered
        // as a lost attempt unless the runtime later reports it.
        match seen {
            StartSeen::Created(x) => {
                // The launch failed before execution. Save that evidence
                // before removing it, including when rollback later fails.
                if self.save_created(core::slice::from_ref(&*x)).is_ok()
                    && rt.remove_container(&cfg.id).await.is_ok()
                {
                    self.journal_rollback(&c.name, before);
                }
            }
            StartSeen::Exited => {
                // observe_start already made this exit durable.
                self.st.unconfirmed_starts.remove(&cfg.id);
                self.clear_start_error(&c.name);
                return None;
            }
            StartSeen::Running | StartSeen::Inconclusive => {}
        }
        self.st.unconfirmed_starts.insert(
            cfg.id.clone(),
            UnconfirmedStart {
                image: c.image.clone(),
                alloc: (!is_ephemeral).then(|| ContainerAlloc::of(&c.resources)),
            },
        );
        self.set_waiting(c, waiting, msg);
        // Both refusals use the F-312 delay. A device bind failed before
        // the payload ran, so keep its create error during the wait.
        self.gate_container(c, !device_refusal);
        None
    }

    /// F-340 (R2-8): what the runtime reports for container `id` after its
    /// `StartContainer` failed.
    async fn observe_start(&mut self, id: &str, before: Option<&Entry>) -> StartSeen {
        // F340-R4-5 / R5-4: the whole successful listing is evidence (a
        // sibling's exit included): merged and durable before it is
        // filtered ([`Self::observe_list`]); one that is not durable
        // decides nothing (the intent stays).
        let Ok(list) = self.observe_list().await else {
            return StartSeen::Inconclusive;
        };
        // Restore a spent first-launch chain only for a confirmed refusal
        // of that local successor. A conflicting listing cannot authorize
        // either that repair or rollback to the earlier preparation.
        if let Some(x) = list.iter().find(|x| {
            x.id == id
                && x.state == ContainerRunState::Created
                && before.is_some_and(|e| e.name == x.name && e.continues_first(x.attempt))
        }) {
            if self.sh.prior_ckpt.uncertain(&self.uid)
                || list.iter().any(|other| {
                    other.name == x.name
                        && (other.state != ContainerRunState::Created
                            || other.started_ns != 0
                            || (other.id != id && other.attempt >= x.attempt))
                })
            {
                return StartSeen::Inconclusive;
            }
            if let Some(e) = self.st.journal.get_mut(&x.name).filter(|e| {
                e.current.id == id
                    && e.current.attempt == x.attempt
                    && e.current.phase == Phase::Intent
            }) {
                e.unstarted = true;
                e.first_chain = true;
            }
        }
        match list.into_iter().find(|x| x.id == id) {
            Some(x) if x.is_running() => StartSeen::Running,
            Some(x) if x.state == ContainerRunState::Created => StartSeen::Created(Box::new(x)),
            Some(x) if x.state == ContainerRunState::Exited => StartSeen::Exited,
            Some(_) | None => StartSeen::Inconclusive,
        }
    }

    /// A confirmed launch (including one that already exited) supersedes
    /// failures from setup and any inconclusive StartContainer reply.
    fn clear_start_error(&mut self, name: &str) {
        self.st.waiting.remove(name);
        self.st.container_retry.remove(name);
        self.st.not_ready_attempts = 0;
    }

    /// F-119: an incarnation whose `StartContainer` reply was lost and that
    /// the runtime now reports running is confirmed as started exactly like
    /// a successful start, except that `postStart` is not run (upstream
    /// never re-runs it): its probes start, the stale `RunContainerError`
    /// is cleared and the replaced incarnation's kill markers are dropped.
    /// Nothing is created, started or removed. Records of incarnations that
    /// are no longer `Created` (exited, replaced, gone) are dropped.
    fn confirm_lost_starts(&mut self, groups: &HashMap<String, Incarnations>) {
        if self.st.unconfirmed_starts.is_empty() {
            return;
        }
        let pod = Arc::clone(&self.pod);
        let now_ns = system_time_ns(self.sh.deps.clock.now());
        let mut pending = core::mem::take(&mut self.st.unconfirmed_starts);
        for inc in groups.values() {
            let Some(cur) = inc.current.as_ref() else {
                continue;
            };
            let Some(lost) = pending.remove(&cur.id) else {
                continue;
            };
            if !cur.is_running() {
                if cur.state == ContainerRunState::Created {
                    // Not started (yet): the regular start path handles it.
                    self.st.unconfirmed_starts.insert(cur.id.clone(), lost);
                } else if cur.state == ContainerRunState::Exited {
                    self.clear_start_error(&cur.name);
                }
                continue;
            }
            if self.st.post_started.contains(&cur.id) {
                continue;
            }
            self.st.started_image.insert(cur.id.clone(), lost.image);
            if let Some(alloc) = lost.alloc {
                self.sh
                    .alloc
                    .clear_resize_restart(&self.uid, &cur.name)
                    .ok();
                self.sh.alloc.set_actuated(&self.uid, &cur.name, alloc).ok();
            }
            if let Some(prev) = inc.previous.as_ref() {
                // As `restart` does once the replacement started.
                self.st.probe_killed.remove(&prev.id);
                self.st.spec_changed.remove(&prev.id);
                self.st.started_image.remove(&prev.id);
            }
            self.clear_start_error(&cur.name);
            let running_for = Duration::from_nanos(now_ns.saturating_sub(cur.started_ns));
            match find_spec(&pod, &cur.name) {
                Some((spec, _)) => self.begin_probes(spec, &cur.id, running_for),
                // Ephemeral: no probes.
                None => {
                    self.st.post_started.insert(cur.id.clone());
                }
            }
        }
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
        self.begin_probes(c, id, Duration::ZERO);
        Ok(true)
    }

    /// Marks container `id` started (`postStart` done, or not owed) and
    /// starts its probes.
    fn begin_probes(&mut self, c: &v1::Container, id: &str, running_for: Duration) {
        self.st.post_started.insert(id.to_owned());
        if self.sh.probes.is_probing(id) {
            return;
        }
        self.sh.probes.start(
            &self.sh.deps.runtime,
            c,
            ProbeTarget {
                pod_uid: self.uid.clone(),
                container_id: id.to_owned(),
                container_name: Arc::from(c.name.as_str()),
                host: self.probe_host(),
                running_for,
                seed_started: false,
                seed_ready: false,
            },
        );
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

    fn prior_termination(
        &mut self,
        inc: &mut Incarnations,
        c: &v1::Container,
    ) -> (Option<v1::ContainerStateTerminated>, bool) {
        let mut last_state_carried = None;
        let mut quiet_previous = false;
        if let Some(e) = self.st.journal.get(&c.name) {
            let rt_attempt = inc.current.as_ref().map(|x| x.attempt);
            if inc.previous.is_none()
                && rt_attempt == Some(e.current.attempt)
                && e.last.as_ref().is_some_and(|l| !l.synthetic)
            {
                inc.previous = e.last_info(&self.uid);
                quiet_previous = e.last.as_ref().is_some_and(quiet_attempt);
                last_state_carried = published_last_state(&self.pod, &c.name, &e.current.id);
            }
        }
        // F-330: neither the runtime nor the journal knows an older attempt
        // of the current container: its `lastState` comes from the previous
        // status (the local one when there is one), as upstream
        // `convertContainerStatus` does (`kubelet_pods.go:2337-2351`,
        // `RestartAllContainersOnContainerExits`, beta and on by default in
        // v1.37). Never for a container run again after a full wipe, which
        // starts as never run.
        if inc.previous.is_none()
            && last_state_carried.is_none()
            && !self.st.wiped.contains(&c.name)
        {
            if let Some(cur) = inc.current.as_ref() {
                let pod = self.status_pod();
                last_state_carried = carried_last_state(&pod, &c.name, &cur.id);
            }
        }
        (last_state_carried, quiet_previous)
    }

    fn reported_readiness(
        &self,
        c: &v1::Container,
        running: Option<&ContainerInfo>,
    ) -> (bool, bool) {
        // F-330: before adoption (no probe results yet) a running container
        // the last status reported under the same ID keeps its reported
        // `started` / `ready` (upstream, `ChangeContainerStatusOnKubeletRestart`
        // off: `kubelet_pods.go` keeps `Started`, `prober_manager.go`
        // `setReadyStateOnKubeletRestart` keeps readiness); adoption then
        // seeds the probes from the same values.
        let reported = running.filter(|_| !self.st.adopted).and_then(|x| {
            let id = format!("{}{}", crate::status::CONTAINER_ID_PREFIX, x.id);
            published_statuses(&self.pod)
                .find(|s| s.name == c.name && s.container_id == id)
                .map(|s| (s.started == Some(true), s.ready))
        });
        let started = match reported {
            Some((started, _)) => started,
            None => running.is_some_and(|x| self.started(x, c)),
        };
        let ready = started
            && match reported {
                Some((_, ready)) => ready,
                None => running.is_some_and(|x| self.sh.probes.ready(&x.id, c)),
            };
        (started, ready)
    }

    async fn view(
        &mut self,
        c: &v1::Container,
        groups: &HashMap<String, Incarnations>,
        terminating: bool,
    ) -> ContainerView {
        let mut inc = groups.get(&c.name).cloned().unwrap_or_default();
        // F340-R4-4 / R5-7: the effective attempt ([`Self::effective`]) —
        // the decision on the listed attempt, or a durably observed real
        // exit newer than anything listed (with the attempt before it as
        // `lastState`) — renders as observed, so a delayed publication
        // converges on the result the scheduler acts on. Anything else
        // renders from the runtime listing, and a container it no longer
        // lists from its published status (upstream's 137 fold).
        let eff = self.effective(groups, &c.name);
        if eff.renderable && (eff.decided || eff.from_journal) {
            inc.current.clone_from(&eff.current);
            inc.previous.clone_from(&eff.previous);
        } else if eff.from_journal && self.st.journal.get(&c.name).is_some_and(|e| e.held) {
            // The held debugger is missing. Rendering an older Created
            // orphan here would erase the only published proof of its run
            // on a second recovery without a persistent journal.
            inc = Incarnations::default();
        }
        let (last_state_carried, quiet_previous) = self.prior_termination(&mut inc, c);
        let current_carried = None;
        let running = inc.current.as_ref().filter(|x| x.is_running());
        let (started, ready) = self.reported_readiness(c, running);
        let waiting = if terminating {
            None
        } else {
            self.st.waiting.get(&c.name).cloned()
        };
        // A stale waiting reason never masks a running container.
        let waiting = waiting.filter(|_| running.is_none());
        let never = !restarts_on_failure(c, restart_policy(&self.pod));
        let app = find_spec(&self.pod, &c.name).is_some_and(|(_, init)| !init);
        // F340-R5-5: an app's restart is pending exactly when the one
        // hold/restart decision restarts it ([`Self::will_start`]), so the
        // phase and the scheduler never disagree.
        let restart_pending = !terminating
            && if app {
                self.will_start(c, &eff)
            } else if eff.current.is_none() {
                // Full wipe: the empty-runtime phase already authorized a
                // new init. Do not turn its folded 137 into a final failure
                // before the first start, even across a failed image pull.
                self.pod.metadata.deletion_timestamp.is_none()
                    && self.st.wiped.contains(&c.name)
                    && find_spec(&self.pod, &c.name).is_some_and(|(_, init)| init)
            } else {
                // A forced init replacement survives a lost sandbox and
                // rides on the successor intent until the launch spend.
                !eff.decided
                    && self.pod.metadata.deletion_timestamp.is_none()
                    && eff.current.as_ref().is_some_and(|x| {
                        // sync_init retries a Created successor even after
                        // a definite refusal spent the original force flag.
                        // Its predecessor's exit cannot finish this init.
                        x.state == ContainerRunState::Created
                            || (x.state == ContainerRunState::Exited
                                && (self.replace_forced(&x.id)
                                    || (!never
                                        && (self.st.probe_killed.contains(&x.id)
                                            || self.journal_replace(&x.id)))))
                    })
            };
        // While a spec or resize replacement is owed, publishing its
        // predecessor as final would forbid the replacement's Running
        // transition on a Never or OnFailure pod (status_manager.go:853-889).
        // Keep the actual pull/backoff reason when present. The renderer
        // still filters stale reasons on final exits (F340-R6-6).
        let waiting = waiting.or_else(|| {
            (restart_pending
                && inc.current.as_ref().is_some_and(|x| {
                    x.state == ContainerRunState::Exited
                        && (self.replace_forced(&x.id) || self.owes_replacement(&c.name))
                }))
            .then(|| ("ContainerCreating".to_owned(), String::new()))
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
                r.claims = None;
                r
            });
        let allocated = self
            .st
            .alloc
            .as_ref()
            .filter(|a| a.contains_key(&c.name))
            .and_then(|_| c.resources.requests.clone());
        let current_message = match &inc.current {
            Some(x) => self.termination_message(c, x).await,
            None => String::new(),
        };
        let previous_message = match &inc.previous {
            Some(_) if quiet_previous || last_state_carried.is_some() => String::new(),
            Some(x) => self.termination_message(c, x).await,
            None => String::new(),
        };
        let supports_recursive_read_only = self.supports_recursive_read_only();
        let volume_mounts = crate::status::volume_mount_statuses(c, supports_recursive_read_only);
        ContainerView {
            current_message,
            previous_message,
            current_carried,
            last_state_carried,
            resources,
            allocated,
            name: c.name.clone(),
            image: c.image.clone(),
            sidecar: is_sidecar(c),
            started_image,
            current: inc.current,
            previous: inc.previous,
            waiting,
            started,
            ready,
            image_id: self.image_id(c).await,
            restart_pending,
            supports_recursive_read_only,
            volume_mounts,
            decided_failed: (eff.decided
                && find_spec(&self.pod, &c.name).is_some_and(|(_, init)| init))
                || (eff.from_journal && !restart_pending && self.final_loss(c)),
            user: self.st.container_users.get(&c.name).cloned(),
        }
    }

    /// F-292: whether this pod's runtime handler binds read-only mounts
    /// recursively (upstream `runtimeClassSupportsRecursiveReadOnlyMounts`).
    /// Before the handler was looked up, a pod without `runtimeClassName`
    /// runs on the default (empty) handler; any other pod reports `false`
    /// until its `RuntimeClass` was resolved.
    fn supports_recursive_read_only(&self) -> bool {
        let rt = &self.sh.deps.runtime;
        match self.st.runtime_handler.as_deref() {
            Some(h) => rt.supports_recursive_read_only_for_handler(h),
            None if self
                .pod
                .spec
                .runtime_class_name
                .as_deref()
                .is_none_or(str::is_empty) =>
            {
                rt.supports_recursive_read_only_for_handler("")
            }
            None => false,
        }
    }

    /// `terminated.message` of the exited incarnation `x` of `c` (upstream
    /// `convertToKubeContainerStatus` + `getTerminationMessage`): its
    /// termination-message source ([`Self::term_source`]), or — on
    /// `FallbackToLogsOnError` after a failed exit with an empty file — the
    /// tail of its CRI log. Cached per container id once final; a log
    /// fallback taken while the runtime still drains the container's output
    /// is re-read on a short wake-up (and holds back a terminal phase,
    /// bounded by [`TERM_LOG_DRAIN_WAIT`]).
    async fn termination_message(&mut self, c: &v1::Container, x: &ContainerInfo) -> String {
        if x.state != ContainerRunState::Exited {
            return String::new();
        }
        if let Some(m) = self.st.term_messages.get(&x.id) {
            return m.clone();
        }
        let (code, reason) = x
            .exit
            .as_ref()
            .map_or((137, String::new()), |e| (e.code, e.reason.clone()));
        let file = crate::termination::file_name(&c.name, x.attempt);
        let source = Box::pin(self.term_source(c, file.as_deref())).await;
        let unknown = matches!(source, TermSource::Unknown(_));
        let vols = Arc::clone(&self.sh.deps.volumes);
        let uid = self.uid.clone();
        let log_root = self.sh.config.log_root.clone();
        let log_rel = log_rel_path(&self.pod, &c.name, x.attempt);
        let term_path = c.termination_message_path.clone();
        let term_policy = c.termination_message_policy.clone();
        let read = tokio::task::spawn_blocking(move || {
            use std::os::fd::AsFd as _;

            use crate::termination::{FileRead, MAX_CONTAINER_TERMINATION_MESSAGE_LENGTH as MAX};
            let file = match source {
                TermSource::None => FileRead::Missing,
                TermSource::Own(f) => match vols.read_termination_log(&uid, &f, MAX) {
                    Ok(Some(d)) => FileRead::Data(d),
                    Ok(None) => FileRead::Missing,
                    Err(e) => FileRead::Error(e.detail().to_owned()),
                },
                TermSource::Volume(v) => match v.mount.open_source() {
                    Ok(fd) => {
                        match crate::termination::read_tail_recorded(fd.as_fd(), v.ident, MAX) {
                            Ok(d) => FileRead::Data(d),
                            Err(e) => FileRead::Error(e.to_string()),
                        }
                    }
                    Err(e) => FileRead::Error(e.detail().to_owned()),
                },
                TermSource::Unknown(why) => FileRead::Error(why),
            };
            let mut used_logs = false;
            let msg = crate::termination::select_message_with_policy(
                &term_path,
                &term_policy,
                code,
                &reason,
                file,
                || {
                    used_logs = true;
                    crate::termination::read_log_tail(&log_root, &log_rel)
                },
            );
            (msg, used_logs)
        })
        .await;
        let now = Instant::now();
        let not_final = match &read {
            Ok((_, used_logs)) => unknown || (*used_logs && x.logs_drained == Some(false)),
            Err(_) => true,
        };
        if not_final {
            let since = *self.st.term_drain_since.entry(x.id.clone()).or_insert(now);
            if now.duration_since(since) < TERM_LOG_DRAIN_WAIT {
                self.st.term_pending = true;
                self.set_wake(TERM_LOG_DRAIN_POLL);
                return read.map(|(m, _)| m).unwrap_or_default();
            }
        }
        let msg = read.map(|(m, _)| m).unwrap_or_default();
        self.st.term_drain_since.remove(&x.id);
        self.st.term_messages.insert(x.id.clone(), msg.clone());
        msg
    }

    /// Where incarnation file `file` of `c` writes its termination message
    /// (upstream: the first mount at `terminationMessagePath`): recorded
    /// when its config was built ([`Self::record_term_source`]); after a
    /// kubelet restart restored from that durable record — never re-derived
    /// from the spec, so a `subPathExpr` keeps its value from creation time
    /// and the mounted inode keeps its recorded identity.
    async fn term_source(&mut self, c: &v1::Container, file: Option<&str>) -> TermSource {
        let Some(file) = file.filter(|_| !c.termination_message_path.is_empty()) else {
            return TermSource::None;
        };
        if let Some(v) = self.st.term_sources.get(file) {
            return TermSource::Volume(Box::new(v.clone()));
        }
        let Some(vm) = c
            .volume_mounts
            .iter()
            .find(|vm| vm.mount_path == c.termination_message_path)
        else {
            return TermSource::Own(file.to_owned());
        };
        let vols = Arc::clone(&self.sh.deps.volumes);
        let (uid, f) = (self.uid.clone(), file.to_owned());
        let raw = match tokio::task::spawn_blocking(move || vols.read_termination_source(&uid, &f))
            .await
        {
            Ok(Ok(Some(raw))) => raw,
            Ok(Ok(None)) => {
                return TermSource::Unknown(format!(
                    "no termination-message source was recorded for volume mount {:?}",
                    vm.name
                ));
            }
            Ok(Err(e)) => return TermSource::Unknown(e.detail().to_owned()),
            Err(e) => return TermSource::Unknown(format!("termination-message source task: {e}")),
        };
        let Some(rec) = crate::termination::SourceRecord::parse(&raw) else {
            return TermSource::Unknown("malformed termination-message source record".to_owned());
        };
        let recorded;
        let pv = match self.st.volumes.as_ref() {
            Some(pv) => pv,
            None => match self.recorded_volume_root(&rec.volume).await {
                Ok(Some(pv)) => {
                    recorded = pv;
                    &recorded
                }
                Ok(None) => {
                    return TermSource::Unknown("pod volumes are not set up yet".to_owned());
                }
                Err(e) => return TermSource::Unknown(e.detail().to_owned()),
            },
        };
        let only = v1::Container {
            volume_mounts: vec![v1::VolumeMount {
                name: rec.volume,
                sub_path: rec.sub_path,
                sub_path_expr: String::new(),
                mount_propagation: None,
                ..vm.clone()
            }],
            ..v1::Container::default()
        };
        match container_mounts(
            &only,
            pv,
            &forced_read_only(&self.pod),
            self.pod.spec.host_users == Some(false),
            &|s| s.to_owned(),
        ) {
            Ok(ms) => match ms.into_iter().next() {
                Some(mut mount) => {
                    // Reading a termination message must never create
                    // anything: the subPath existed when the container
                    // started, and a fresh empty directory cannot hold the
                    // message. Only resolve what is already there.
                    mount.create_missing_sub_path = false;
                    let v = TermVolume {
                        mount,
                        ident: rec.ident,
                    };
                    self.st.term_sources.insert(file.to_owned(), v.clone());
                    TermSource::Volume(Box::new(v))
                }
                None => TermSource::Unknown("recorded volume mount did not resolve".to_owned()),
            },
            Err(e) => TermSource::Unknown(e.detail().to_owned()),
        }
    }

    /// F-330 r3 (R2-6, upstream reads the observed mount,
    /// `kuberuntime_container.go:552-565`): before (or without) a new volume
    /// setup, the already-materialised root of `volume`, pinned read-only
    /// ([`VolumeManager::existing_volume_root`]) — the recorded `subPath`
    /// and inode identity are then checked against it exactly as for a set
    /// up volume. `Ok(None)` when it cannot be found.
    async fn recorded_volume_root(&self, volume: &str) -> Result<Option<PodVolumes>> {
        let host_path = self
            .pod
            .spec
            .volumes
            .iter()
            .find(|v| v.name == volume)
            .and_then(|v| v.volume_source.host_path.as_ref())
            .map(|h| h.path.clone());
        let is_host_path = host_path.is_some();
        let vols = Arc::clone(&self.sh.deps.volumes);
        let (uid, name) = (self.uid.clone(), volume.to_owned());
        let root = tokio::task::spawn_blocking(move || {
            vols.existing_volume_root(&uid, &name, host_path.as_deref())
        })
        .await
        .map_err(|e| err(ErrorKind::Volume, format!("volume root task: {e}")))??;
        Ok(root.map(|(path, handle)| {
            let mut pv = PodVolumes::default();
            pv.paths.insert(volume.to_owned(), path);
            pv.handles.insert(volume.to_owned(), handle);
            if is_host_path {
                pv.host_paths.insert(volume.to_owned());
            }
            pv
        }))
    }

    /// [`Self::generate_status`] from a fresh read-only runtime observation
    /// (each container's ID, attempt and state; nothing is collected) — also
    /// before any sandbox was attempted — then [`Self::record_status`]. An
    /// inconclusive inventory (timeout, runtime error) generates nothing: a
    /// status with its history erased is never recorded.
    async fn write_status(&mut self, terminating: bool) -> Result<Arc<v1::PodStatus>> {
        self.write_status_with_groups(terminating, None).await
    }

    /// `true` when any regular, init, or restartable-init container of this pod
    /// is still `Running` or `Unknown` (`may_be_running`) in `groups` (not yet
    /// confirmed terminated). Consulted only before teardown confirms stops
    /// (`!terminating`) so an unresolvable `Unknown` container cannot wedge
    /// final terminal phase publication after `kill_attempt`.
    fn has_unterminated_containers(&self, groups: &HashMap<String, Incarnations>) -> bool {
        self.pod
            .spec
            .init_containers
            .iter()
            .chain(app_containers(&self.pod))
            .any(|c| {
                groups
                    .get(&c.name)
                    .and_then(|g| g.current.as_ref())
                    .is_some_and(ContainerInfo::may_be_running)
            })
    }

    /// Like [`Self::write_status`], reusing the container observation
    /// `observed` from the sync when no container was mutated since it, so the
    /// runtime is not listed a second time. Returns the internally computed
    /// status (driving teardown / no-start decisions) while external status
    /// publication gates terminal phases until all containers confirm exit.
    async fn write_status_with_groups(
        &mut self,
        terminating: bool,
        observed: Option<&HashMap<String, Incarnations>>,
    ) -> Result<Arc<v1::PodStatus>> {
        let owned;
        let groups = match observed {
            Some(g) => g,
            None => {
                owned = self.observe(false).await?;
                &owned
            }
        };
        let status = Box::pin(self.compute_status(groups, terminating)).await?;
        let unterminated = !terminating && self.has_unterminated_containers(groups);
        self.record_status_gated(&status, terminating, unterminated);
        Ok(status)
    }

    /// Records `status` locally
    /// ([`StatusManager::set_pod_status`](crate::status::StatusManager::set_pod_status));
    /// the API delivery is asynchronous.
    fn record_status(&mut self, status: &v1::PodStatus, terminating: bool) {
        self.record_status_gated(status, terminating, false);
    }

    /// Like [`Self::record_status`], passing `containers_unterminated` to the
    /// status manager's publication boundary. A terminal phase — or the final
    /// status of a terminating pod — whose termination message is not final
    /// yet is not recorded (bounded: see `TERM_LOG_DRAIN_WAIT`; cleanup
    /// waits for it in `write_terminating_status`).
    fn record_status_gated(
        &mut self,
        status: &v1::PodStatus,
        terminating: bool,
        containers_unterminated: bool,
    ) {
        if self.st.term_pending && (terminating || is_terminal_phase(&status.phase)) {
            return;
        }
        let owns_disruption = self.kubelet_disruption().is_some();
        self.sh.status.set_pod_status_gated(
            &self.pod,
            status,
            owns_disruption,
            containers_unterminated,
        );
        if self.sh.status.is_gone(&self.uid) {
            self.removed = true;
        }
    }

    /// The pod status this worker would publish now (upstream
    /// `generateAPIPodStatus`), nothing published.
    async fn generate_status(&mut self, terminating: bool) -> Result<Arc<v1::PodStatus>> {
        // Upstream caches GetPodStatus errors (pleg/generic.go:520-543)
        // and returns before SyncPod (pod_workers.go:1288-1295). Observe
        // without collecting, including before adoption. A failed listing
        // or journal flush must never publish an empty inventory.
        let groups = self.observe(false).await?;
        Box::pin(self.compute_status(&groups, terminating)).await
    }

    /// The pod as status generation sees it (upstream `generateAPIPodStatus`
    /// `oldPodStatus`, `kubelet_pods.go:1926-1933`): [`Self::pod`] with the
    /// local status and authoritative foreign conditions from the status
    /// manager when there is one — never an API snapshot or echo that may lag
    /// behind it (F330-R4-1). Cached per `(pod, local revision)`, so an
    /// unchanged pod keeps hitting the status memo.
    fn status_pod(&mut self) -> Arc<PodObj> {
        let rev = self.sh.status.local_revision(&self.uid);
        if rev > 0 {
            if let Some((base, r, derived)) = &self.st.status_pod {
                if Arc::ptr_eq(base, &self.pod) && *r == rev {
                    return Arc::clone(derived);
                }
            }
        }
        let Some((r, status)) = self.sh.status.status_for_generation(&self.pod.0) else {
            return Arc::clone(&self.pod);
        };
        let mut pod = (*self.pod).clone();
        pod.0.status = status;
        let derived = Arc::new(pod);
        if r > 0 {
            self.st.status_pod = Some((Arc::clone(&self.pod), r, Arc::clone(&derived)));
        }
        derived
    }

    /// F-330 r3 (R2-4): the sandbox readiness and pod IPs a status reports.
    /// Once this worker set the sandbox up, its own record. Before that (a
    /// kubelet restart, or setup still blocked), a read-only observation of
    /// the existing sandbox and attachment (upstream reports the observed
    /// sandbox IPs, `kubelet_pods.go:2119-2129`): a live adoptable sandbox
    /// keeps the pod `PodReadyToStartContainers` with its IPs (and in its
    /// Service endpoints), a confirmed missing or stale one clears them, and
    /// an inconclusive observation keeps the previous status's values until
    /// the loss is confirmed. `hostNetwork` pods report the node IPs
    /// (`kubelet_pods.go:2055-2066`).
    async fn status_network(&self, prev: &v1::PodStatus, terminating: bool) -> (bool, Vec<String>) {
        let host_network = self.pod.spec.host_network;
        let ips_for = |observed: Vec<String>| {
            if host_network {
                self.sh.config.internal_ips.clone()
            } else {
                observed
            }
        };
        if self.st.sandbox_ready_since.is_some() || !self.st.pod_ips.is_empty() {
            return (
                self.st.sandbox_ready_since.is_some() && !terminating,
                self.st.pod_ips.clone(),
            );
        }
        let keep = || {
            let ready = prev
                .conditions
                .iter()
                .any(|c| c.type_ == "PodReadyToStartContainers" && c.status == "True");
            let ips: Vec<String> = prev.pod_ips.iter().map(|ip| ip.ip.clone()).collect();
            (ready && !terminating, ips_for(ips))
        };
        // The handler is resolved while the sandbox is set up: before that,
        // a pod with a RuntimeClass cannot be looked up conclusively.
        if self.st.runtime_handler.is_none() && self.pod.spec.runtime_class_name.is_some() {
            return keep();
        }
        let Ok(observed) = self.observe_sandbox().await else {
            return keep();
        };
        match self.adoptable_ips(observed.as_ref()).await {
            Ok(Some(ips)) => (!terminating, ips_for(ips)),
            Ok(None) => (false, ips_for(Vec::new())),
            Err(_) => keep(),
        }
    }

    /// F-330 r3 (upstream `syncPod`, `kubelet.go:2108-2135`): generates the
    /// pod status from the observation `groups` and the local status
    /// ([`Self::status_pod`]); [`Self::record_status`] records it locally and
    /// the API delivery is asynchronous, so a `pods/status` outage never
    /// stops reconciliation — nor a kill: no status I/O is ever awaited,
    /// also for a terminating pod (its logs, sandbox and API object are only
    /// removed once the status is delivered, [`Self::finish`]). A terminal
    /// phase blocks every later start ([`PodState::starts_blocked`]).
    async fn compute_status(
        &mut self,
        groups: &HashMap<String, Incarnations>,
        terminating: bool,
    ) -> Result<Arc<v1::PodStatus>> {
        self.st.term_pending = false;
        if self.st.final_recorded {
            // The recorded final outcome stands (R3-2): never regenerated
            // from what teardown left behind.
            if let Some((_, status)) = self.sh.status.local_status(&self.uid) {
                return Ok(Arc::new(status));
            }
        }
        if !self.st.adopted {
            self.capture_evidence(groups);
        }
        let pod = self.status_pod();
        let (sandbox_ready, pod_ips) = self.status_network(&pod.status, terminating).await;
        let mut input = PodStatusInput {
            sandbox_ready,
            host_ip: self.sh.config.host_ip().to_owned(),
            pod_ips,
            start_time: self.st.start_time,
            terminating,
            failed: self.st.failed.clone(),
            ..PodStatusInput::default()
        };
        for c in &pod.spec.init_containers {
            let v = self.view(c, groups, terminating).await;
            input.init.push(v);
        }
        for c in app_containers(&pod) {
            let v = self.view(c, groups, terminating).await;
            input.app.push(v);
        }
        for ec in &pod.spec.ephemeral_containers {
            let c = rk_api_core::validation::ephemeral_as_container(&ec.ephemeral_container_common);
            let mut v = self.view(&c, groups, terminating).await;
            // Ephemeral containers have no probes and are never `ready`.
            v.ready = false;
            v.resources = None;
            v.allocated = None;
            input.ephemeral.push(v);
        }
        // Forget messages of incarnations the runtime no longer lists.
        let listed = || {
            groups
                .values()
                .flat_map(|g| g.current.iter().chain(g.previous.iter()))
        };
        self.st
            .term_messages
            .retain(|id, _| listed().any(|x| x.id == *id));
        self.st
            .term_drain_since
            .retain(|id, _| listed().any(|x| x.id == *id));
        // A source is recorded while its config is built and the container
        // is created in the same (sequential) start, so by any status write
        // it is listed unless its creation failed.
        self.st.term_sources.retain(|file, _| {
            listed().any(|x| {
                crate::termination::file_name(&x.name, x.attempt).as_deref() == Some(file.as_str())
            })
        });
        input
            .owned_conditions
            .extend(self.st.resize_pending.iter().cloned());
        input
            .owned_conditions
            .extend(self.st.resize_in_progress.iter().cloned());
        input.owned_conditions.extend(self.history_condition());
        if let Some((message, _)) = self.kubelet_disruption() {
            // Upstream `evictPod` / node shutdown: `DisruptionTarget` /
            // `TerminationByKubelet`.
            input.owned_conditions.push(v1::PodCondition {
                type_: "DisruptionTarget".to_owned(),
                status: "True".to_owned(),
                reason: "TerminationByKubelet".to_owned(),
                message: message.to_owned(),
                ..v1::PodCondition::default()
            });
        }
        let now = self.sh.deps.clock.now();
        let status = self.st.status_memo.compute(&pod, input, now);
        if is_terminal_phase(&status.phase) {
            self.st.starts_blocked = true;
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
        let mut cleaned = false;
        loop {
            if self.shutting_down() {
                return false;
            }
            if !cleaned {
                cleaned = Box::pin(self.cleanup()).await;
            }
            if self.shutting_down() {
                return false;
            }
            if cleaned {
                // Upstream `RemovePod` / userns `Release`: the pod's containers are
                // gone, so its requests no longer count against node allocatable
                // and its ID range may be reused. Retry transient checkpoint write
                // failures before marking `Terminated` so neither resource leaks.
                let alloc_ok = self.sh.release_devices(&self.uid)
                    && self.sh.alloc.remove_pod(&self.uid).is_ok();
                let userns_ok = self.sh.userns.release(&self.uid).is_ok();
                // F-330 r3: the eviction decision and the container
                // history stay checkpointed until the terminal status
                // recording them is delivered — a restart before that must
                // still know the pod was evicted and how its containers
                // ended ([`Self::finish`] releases them then).
                let ckpt_ok = if self.status_delivered() {
                    self.release_pod_checkpoints()
                } else {
                    self.st.eviction_ckpt_deferred = true;
                    true
                };
                if alloc_ok && userns_ok && ckpt_ok {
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
                if self.kill_retry_now() {
                    break;
                }
                if !self.wait(left).await {
                    return false;
                }
                self.refresh();
                // A shutdown reaching the pod now sets its outcome and
                // lowers the next attempt's grace (F-349).
                self.check_node_shutdown();
            }
            delay = (delay * 2).min(defaults::CLEANUP_RETRY_MAX);
        }
        self.mark_cleanup_stage();
        true
    }

    /// A durable outcome permits reclaiming the pod's resources. Only
    /// successful sandbox and log removal also releases its name (R4-2).
    fn mark_cleanup_stage(&self) {
        let stage = if self.st.removal_deferred {
            WorkerStage::Stopped
        } else if self.st.sandbox_removed && self.st.logs_removed {
            WorkerStage::Terminated
        } else {
            WorkerStage::Retained
        };
        self.sh.registry.set_stage(&self.uid, stage);
    }

    /// One cleanup pass driven by **observed** state (so a pod that was
    /// already deleting when this kubelet process started, or whose
    /// sandbox this process never created, is still fully torn down).
    /// `true` when every step succeeded.
    ///
    /// F-349: each pass makes one kill attempt ([`Self::kill_attempt`]):
    /// a pass whose inventory failed touched no container, and the next
    /// one gets the then-current full grace and still owes every hook not
    /// yet dispatched.
    async fn cleanup(&mut self) -> bool {
        let mut ok = true;
        // Upstream `SyncTerminatingPod` → `probeManager.StopLivenessAndStartup`
        // before `killPod` (`kubelet.go:2374`, regular containers only:
        // `prober_manager.go:249`), by pod identity, no listing. Readiness
        // keeps probing; its updates reach the local status straight from the
        // probe pump (`StatusManager::set_container_readiness`) and are
        // delivered by the status publisher, so neither this kill nor its
        // node-shutdown cap ever waits on status I/O.
        let apps = app_containers(&self.pod);
        self.sh
            .probes
            .stop_liveness_and_startup(&self.uid, |n| apps.iter().any(|c| c.name == n));
        // A container still running after the stop timeout keeps its
        // network and volumes: tearing down the netns / projected files
        // under a live workload is never done. Cleanup is retried (and the
        // kill re-attempted) with back-off.
        let host = self.probe_host();
        if !Box::pin(self.kill_attempt(&host)).await {
            return false;
        }
        if self.shutting_down() {
            return false;
        }
        let pod = Arc::clone(&self.pod);
        // Every container is stopped (upstream `IsPodKnownTerminated`): the
        // pod no longer counts against other pods' admission, like the
        // scheduler, which stops counting it once its terminal phase is
        // published (below, or already by the sync that saw its containers
        // exit). Its allocation is released by `remove_pod` after cleanup.
        if let Some(d) = &self.sh.devices {
            d.deactivate(&self.uid);
        }
        // Only clear the restart deferral once stopped devices are free.
        self.sh.alloc.deactivate(&self.uid);
        // Upstream `probeManager.RemovePod` once the containers are stopped
        // (`kubelet.go:2387`): by pod identity, so a container the runtime
        // no longer lists never keeps a probe worker.
        self.sh.probes.remove_pod(&self.uid);
        let net_released = self.stop_sandbox_and_network(&pod).await;
        ok &= net_released;
        // Termination messages final (their log fallback drained, bounded)
        // before the terminal status is published or any log is removed.
        let mut messages_final = true;
        if !self.removed && !self.st.recorded_terminal {
            messages_final = Box::pin(self.write_terminating_status()).await;
            ok &= messages_final;
        }
        // Re-check for a deletion that arrived while containers were stopping.
        self.refresh();
        // The sandbox (and its pinned netns) is only removed once CNI DEL
        // succeeded, so a failed DEL is always retried against the same live
        // netns and the teardown state is never lost.
        //
        // Completed (`Succeeded` / `Failed`) pods that have NOT been deleted
        // keep their stopped sandbox, exited container records and log files
        // until pod deletion so `pods/log` remains readable (upstream kubelet
        // container/log retention); deleting pods remove both immediately.
        // Their writable container filesystems (overlay mounts + upper
        // layers) are released right away, independently of that retention,
        // so completed Jobs kept for history hold no mounts or layer disk.
        //
        // F-330 r4 (R3-2): nothing that holds the pod's final outcome
        // (termination messages in volumes and logs, exited records) is
        // released before that outcome is durable: delivered, or recorded
        // in the per-pod record. If neither, the records, logs and volumes
        // stay; [`Self::finish`] removes them in this same order once it is
        // (never awaiting the API here).
        let defer = net_released
            && messages_final
            && !self.status_delivered()
            && !self.record_final_outcome();
        if !net_released {
            ok = false;
        } else if defer {
            self.st.removal_deferred = true;
        } else if self.is_deleting() && messages_final {
            if !Box::pin(self.remove_sandbox_and_logs()).await {
                ok = false;
            }
        } else if !Box::pin(self.release_container_filesystems()).await {
            ok = false;
        }
        if !messages_final {
            // Keep cached volume handles and mounted volumes intact until a
            // retry reads and publishes the container's volume-backed
            // termination message (`write_terminating_status`).
            return false;
        }
        if defer {
            return ok;
        }
        if self.shutting_down() {
            return false;
        }
        ok &= Box::pin(self.teardown_volumes()).await;
        ok
    }

    /// Tears down the pod's volumes (once its containers are stopped and,
    /// for a deleting pod, their records and logs removed). `false` (retried)
    /// on failure.
    async fn teardown_volumes(&mut self) -> bool {
        if self.shutting_down() {
            return false;
        }
        let mut ok = true;
        // Release every cached `O_PATH` `VolumeHandle` this worker holds on
        // the pod's volume / CSI mounts BEFORE `vols.teardown(&uid)`, so CSI
        // `NodeUnpublishVolume` (`umount`) is never blocked with `EBUSY` by
        // the kubelet process itself, and drop non-essential PodState maps.
        self.st.clear_for_cleanup();
        self.sh.volume_cache.release_pod(&self.uid);
        let vols = Arc::clone(&self.sh.deps.volumes);
        let before_in_use = vols.volumes_in_use();
        let uid = self.uid.clone();
        let Some(torn) = self
            .spawn_blocking_cancellable(move || vols.teardown(&uid))
            .await
        else {
            return false;
        };
        notify_volumes_if_changed(&self.sh, &before_in_use);
        if !matches!(torn, Ok(Ok(()))) {
            if self.shutting_down() {
                return false;
            }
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

    /// Publishes the terminating pod's status once every termination message
    /// is final: a log fallback whose output the runtime still drains
    /// (`logs_drained == Some(false)`) is re-read every
    /// [`TERM_LOG_DRAIN_POLL`] — the same bounded wait as a terminal phase
    /// ([`TERM_LOG_DRAIN_WAIT`], counted from the message's first read), so
    /// a deadline-exceeded or deleting pod never publishes a partial
    /// fallback message nor has its logs removed under it. `false` when the
    /// status write failed or a message is still not final (the cleanup
    /// back-off retries; logs stay).
    async fn write_terminating_status(&mut self) -> bool {
        let deadline = Instant::now() + TERM_LOG_DRAIN_WAIT + TERM_LOG_DRAIN_POLL;
        loop {
            if self.shutting_down() {
                return false;
            }
            if let Err(e) = Box::pin(self.write_status(true)).await {
                self.record("", EventType::Warning, reason::FAILED_SYNC, &e.to_string())
                    .await;
                return false;
            }
            if !self.st.term_pending || self.removed {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::select! {
                biased;
                _ = self.shutdown.changed() => return false,
                () = tokio::time::sleep(TERM_LOG_DRAIN_POLL) => {}
            }
        }
    }

    /// Before a deleting pod's exited container records and logs are removed:
    /// waits while the runtime still drains an exited container's output
    /// (`logs_drained == Some(false)`), re-listing every
    /// [`TERM_LOG_DRAIN_POLL`] and bounded by [`TERM_LOG_DRAIN_WAIT`] — the
    /// same budget as a terminal status. This also covers an API pod that is
    /// already gone (no status left to publish), whose cleanup would
    /// otherwise delete logs mid-drain. After the bound (a runtime that never
    /// reports the drain cannot wedge deletion), or when the runtime cannot
    /// be listed (the removal then fails and is retried), it proceeds.
    async fn wait_logs_drained(&self) {
        let rt = Arc::clone(&self.sh.deps.runtime);
        let mut stop = self.shutdown.clone();
        let deadline = Instant::now() + TERM_LOG_DRAIN_WAIT;
        loop {
            if *stop.borrow() {
                return;
            }
            let draining = match rt.list_containers(Some(&self.uid)).await {
                Ok(list) => list
                    .iter()
                    .any(|c| c.state == ContainerRunState::Exited && c.logs_drained == Some(false)),
                Err(_) => false,
            };
            if !draining || Instant::now() >= deadline {
                return;
            }
            tokio::select! {
                biased;
                _ = stop.changed() => return,
                () = tokio::time::sleep(TERM_LOG_DRAIN_POLL) => {}
            }
        }
    }

    /// Releases the writable container filesystems of a completed (not yet
    /// deleted) pod once ([`PodRuntime::release_container_filesystems`]):
    /// the stopped sandbox, exited container records and logs stay until
    /// deletion. `false` (retried by the cleanup back-off) on failure.
    async fn release_container_filesystems(&mut self) -> bool {
        if self.st.rootfs_released || self.st.sandbox_removed {
            return true;
        }
        let rt = Arc::clone(&self.sh.deps.runtime);
        if let Err(e) = rt.release_container_filesystems(&self.uid).await {
            self.record(
                "",
                EventType::Warning,
                reason::FAILED_KILL_POD,
                &e.to_string(),
            )
            .await;
            return false;
        }
        self.st.rootfs_released = true;
        true
    }

    /// Removes the runtime sandbox (and its exited container records) and the
    /// pod's CRI log directory `<log_root>/<ns>_<name>_<uid>` on pod deletion
    /// — only after the bounded log-drain wait ([`Self::wait_logs_drained`]).
    /// Tracks each step independently so a transient failure on one never
    /// double-runs the other on retry.
    async fn remove_sandbox_and_logs(&mut self) -> bool {
        if !self.st.sandbox_removed {
            Box::pin(self.wait_logs_drained()).await;
            if self.shutting_down() {
                return false;
            }
        }
        if !self.st.sandbox_removed {
            let rt = Arc::clone(&self.sh.deps.runtime);
            if let Err(e) = rt.remove_sandbox(&self.uid).await {
                self.record(
                    "",
                    EventType::Warning,
                    reason::FAILED_KILL_POD,
                    &e.to_string(),
                )
                .await;
                return false;
            }
            self.st.sandbox_removed = true;
        }
        if !self.st.logs_removed {
            let log_root = self.sh.config.log_root.clone();
            let ns = self.pod.metadata.namespace.clone();
            let name = self.pod.metadata.name.clone();
            let uid = self.uid.clone();
            let removed = tokio::task::spawn_blocking(move || {
                remove_pod_logs_dir(&log_root, &ns, &name, &uid)
            })
            .await;
            if !matches!(removed, Ok(Ok(()))) {
                self.record(
                    "",
                    EventType::Warning,
                    reason::FAILED_KILL_POD,
                    "pod log directory cleanup failed",
                )
                .await;
                return false;
            }
            self.st.logs_removed = true;
        }
        true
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

    /// Releases the pod's eviction and container-history checkpoints;
    /// `false` if either is still recorded.
    fn release_pod_checkpoints(&self) -> bool {
        let ev_ckpt_ok = self.sh.eviction_ckpt.release(&self.uid).is_ok();
        let prior_ok = self.sh.prior_ckpt.release(&self.uid).is_ok();
        ev_ckpt_ok && prior_ok
    }

    /// The removal [`Self::cleanup`] deferred, in its order: a deleting
    /// pod's records and logs (else its writable container filesystems),
    /// then its volumes. `false` (retried) on failure.
    async fn deferred_removal(&mut self) -> bool {
        let released = if self.is_deleting() {
            Box::pin(self.remove_sandbox_and_logs()).await
        } else {
            Box::pin(self.release_container_filesystems()).await
        };
        released && Box::pin(self.teardown_volumes()).await
    }

    /// F-330 r4 (R3-2, R3-9): durably records the pod's final outcome — the
    /// local status (terminal, or a deleting pod's final one), every
    /// container's terminated state and termination message included — in
    /// the per-pod record ([`FINAL_OUTCOME`]) before anything releases its
    /// inputs, so a kubelet restart before its delivery replays it
    /// ([`Self::replay_final_outcome`]) instead of recomputing it from what
    /// teardown left (or restarting a drained pod). Written once; the
    /// status is not regenerated afterwards. `false` when it could not be
    /// recorded (storage error, or over the record's per-section cap of
    /// [`crate::prior_checkpoint::MAX_SECTION`] bytes — e.g. many
    /// containers with maximal messages): the caller then keeps every
    /// input until the status is delivered (r3 behaviour, never lossy).
    fn record_final_outcome(&mut self) -> bool {
        if self.st.final_recorded {
            return true;
        }
        let Some((_, status)) = self.sh.status.local_status(&self.uid) else {
            return false;
        };
        let mut json = Vec::new();
        if rk_wire::encode_json(&status, &mut json).is_err() {
            return false;
        }
        let Ok(json) = String::from_utf8(json) else {
            return false;
        };
        let owns = u8::from(self.kubelet_disruption().is_some());
        let line = format!(
            "{owns}\t{}",
            crate::eviction_checkpoint::escape_field(&json)
        );
        if self
            .sh
            .prior_ckpt
            .record_section(&self.uid, FINAL_OUTCOME, &[line])
            .is_err()
        {
            return false;
        }
        self.st.final_recorded = true;
        true
    }

    /// F-330 r4 (R3-2, R3-9): at worker start, the final outcome a previous
    /// kubelet process recorded for this UID but may not have delivered
    /// becomes the local status again (the publisher delivers it) and the
    /// pod goes straight to termination: nothing is started again. An
    /// undecodable record still blocks every start (fail safe).
    fn replay_final_outcome(&mut self) {
        let Some(line) = self
            .sh
            .prior_ckpt
            .section(&self.uid, FINAL_OUTCOME)
            .into_iter()
            .next()
        else {
            return;
        };
        self.st.terminal = true;
        self.st.starts_blocked = true;
        let decoded = line.split_once('\t').and_then(|(owns, json)| {
            let json = crate::eviction_checkpoint::unescape_field(json)?;
            let mut warnings = Vec::new();
            let status: v1::PodStatus = rk_wire::decode_json(
                json.as_bytes(),
                &crate::api::decode_options(),
                &mut warnings,
            )
            .ok()?;
            Some((owns == "1", status))
        });
        if let Some((owns, status)) = decoded {
            self.sh.status.set_pod_status(&self.pod, &status, owns);
            self.st.final_recorded = true;
        }
    }

    /// `true` once nothing of this pod's status is left to deliver: the
    /// latest local status is in the API, or the API no longer has the pod.
    fn status_delivered(&self) -> bool {
        self.removed || self.sh.status.delivered(&self.uid)
    }

    /// Retry deferred teardown once its outcome is durable. A later
    /// deletion removes retained records even when a durably recorded
    /// status still awaits delivery. Keep the checkpoint until delivery.
    async fn finish_cleanup(&mut self) -> FinishStep {
        if self.st.removal_deferred {
            if !(self.status_delivered() || self.record_final_outcome()) {
                return FinishStep::Poll;
            }
            if !Box::pin(self.deferred_removal()).await {
                return FinishStep::Backoff;
            }
            self.st.removal_deferred = false;
            self.mark_cleanup_stage();
        }
        if self.is_deleting() && (!self.st.sandbox_removed || !self.st.logs_removed) {
            if !(self.status_delivered() || self.record_final_outcome()) {
                return FinishStep::Poll;
            }
            if !Box::pin(self.remove_sandbox_and_logs()).await {
                return FinishStep::Backoff;
            }
            self.mark_cleanup_stage();
        }
        if !self.status_delivered() {
            return FinishStep::Poll;
        }
        if self.st.eviction_ckpt_deferred {
            if !self.release_pod_checkpoints() {
                return FinishStep::Backoff;
            }
            self.st.eviction_ckpt_deferred = false;
        }
        FinishStep::Ready
    }

    /// After termination: retain stopped sandbox/container records and logs
    /// while a completed pod remains in the API; once deleted (`removed` or
    /// `deletionTimestamp` set), remove the retained sandbox and log files,
    /// delete the API object (if `deletionTimestamp` is set), then forget the
    /// UID.
    async fn finish(&mut self) {
        self.st.clear_for_finish();
        let mut cleanup_delay = defaults::CLEANUP_RETRY_INITIAL;
        loop {
            if self.shutting_down() {
                return;
            }
            self.refresh();
            if self.sh.status.is_gone(&self.uid) {
                self.removed = true;
            }
            match Box::pin(self.finish_cleanup()).await {
                FinishStep::Ready => cleanup_delay = defaults::CLEANUP_RETRY_INITIAL,
                FinishStep::Poll => {
                    if !self.wait(STATUS_DELIVERY_POLL).await {
                        return;
                    }
                    continue;
                }
                FinishStep::Backoff => {
                    if !self.wait(cleanup_delay).await {
                        return;
                    }
                    cleanup_delay = (cleanup_delay * 2).min(defaults::CLEANUP_RETRY_MAX);
                    continue;
                }
            }
            if self.shutting_down() {
                return;
            }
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
        drop(self.sh.eviction.take_request(&self.uid));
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

/// Outcome of [`Worker::evict_unisolated_sandbox`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EvictOutcome {
    /// No unisolated sandbox was present (absent or validly isolated).
    None,
    /// An unisolated sandbox was found and force-torn down cleanly.
    Evicted,
    /// Forced teardown failed and a retry was scheduled.
    Retry,
}

/// How [`kill_listed`] stops a Pod's running containers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KillMode {
    /// `preStop` (if `hooks`) and `SIGTERM` → `SIGKILL`, all bounded by
    /// `grace` (each container's stop grace is still at least
    /// [`defaults::MIN_SIDECAR_GRACE`]).
    Graceful { grace: Duration, hooks: bool },
    /// Fail-closed teardown of a sandbox that cannot honour the Pod's
    /// isolation: no `preStop`, zero grace — the runtime `SIGKILL`s every
    /// container at once. The Pod's `terminationGracePeriodSeconds` /
    /// `deletionGracePeriodSeconds` is never honoured.
    Forced,
}

impl KillMode {
    /// The Pod's own grace ([`pod_grace`]), no `preStop` hooks.
    fn graceful(pod: &v1::Pod) -> Self {
        Self::Graceful {
            grace: pod_grace(pod),
            hooks: false,
        }
    }
}

/// Slack added beyond `wait_budget + MIN_SIDECAR_GRACE` for the spawned
/// `preStop` hook execution lifetime so the inner runtime exec/HTTP/TCP/sleep
/// timeout never aborts the hook before `stop_container` finishes its minimum
/// `SIGTERM` → `SIGKILL` window. The hook task is always aborted when
/// `stop_container` confirms exit (or when `kill_container` is dropped).
const PRESTOP_HOOK_SLACK: Duration = Duration::from_secs(5);

/// RAII guard that aborts a spawned `preStop` hook task on drop (confirmed
/// container stop, stop error, or cancellation of `kill_container`), ensuring
/// no detached hook task is ever leaked.
struct HookGuard(tokio::task::JoinHandle<crate::probes::HandlerOutcome>);

impl Drop for HookGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How [`kill_container`] stops one container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// `preStop` (if `hooks`) wait budget and the KEP-753 turn wait bounded by
    /// the shared absolute `deadline` (computed once per pod termination in
    /// [`kill_listed`] so concurrent sidecars expire together), then
    /// `SIGTERM` → `SIGKILL` after the remaining grace (≥
    /// [`defaults::MIN_SIDECAR_GRACE`]).
    Graceful { deadline: Instant, hooks: bool },
    /// [`KillMode::Forced`]: no `preStop`, zero grace (immediate `SIGKILL`).
    Forced,
}

impl Stop {
    fn graceful(grace: Duration, hooks: bool) -> Self {
        Self::Graceful {
            deadline: Instant::now() + grace.min(MAX_KILL_GRACE),
            hooks: hooks && !grace.is_zero(),
        }
    }
}

/// Parameters for [`kill_container`].
#[derive(Clone, Copy)]
struct Kill<'a> {
    /// Stop mode (`Graceful` vs `Forced`).
    stop: Stop,
    /// Pod termination ordering (`None`: a single container or forced kill).
    ordering: Option<&'a TerminationOrdering>,
    /// F-349: the termination's per-container hook / stop state
    /// ([`KillMarks`]); `None` runs the hook whenever `hooks` says so.
    marks: Option<&'a KillMarks>,
}

/// Stops one container (upstream `killContainer`): `Killing` event, then per
/// `how.stop` either `preStop` (if `hooks`) bounded by `deadline`, optional
/// KEP-753 `ordering` turn wait, and `SIGTERM` → `SIGKILL` after the
/// remaining grace (≥ 2 s), or ([`Stop::Forced`]) an immediate `SIGKILL`
/// (zero grace, no hook). `true` once the runtime confirmed the stop (only
/// then is `ordering` told the container terminated).
async fn kill_container<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    pod: &v1::Pod,
    info: &ContainerInfo,
    message: &str,
    host: &str,
    how: Kill<'_>,
) -> bool {
    let Kill {
        stop,
        ordering,
        marks,
    } = how;
    let spec = find_spec(pod, &info.name);
    let fp = spec
        .map(|(c, init)| field_path(c, init))
        .or_else(|| ephemeral_field_path(pod, &info.name))
        .unwrap_or_default();
    let target = EventTarget::pod(pod, fp);
    // Queued in call order, never awaited (`events` module docs): the hook
    // and stop budget never pays for event I/O.
    sh.recorder
        .enqueue(&target, EventType::Normal, reason::KILLING, message);
    let rt = &sh.deps.runtime;
    let (deadline, hooks) = match stop {
        Stop::Graceful { deadline, hooks } => (Some(deadline), hooks),
        Stop::Forced => (None, false),
    };
    // `preStop` needs a running container (never exec'd into an `Unknown` one).
    // Three distinct budgets:
    //   1. wait_budget: `deadline - now`, how long termination waits for
    //      `preStop` before proceeding to `wait_for_turn` / `stop_container`.
    //   2. hook_lifetime: `wait_budget + MIN_SIDECAR_GRACE + PRESTOP_HOOK_SLACK`
    //      passed into `run_hook` so the inner exec/HTTP/TCP/sleep timeout does
    //      not abort a still-running hook at `deadline`; aborted via `HookGuard`
    //      once `stop_container` confirms exit (or on cancellation).
    //   3. stop grace: `(deadline - now).max(MIN_SIDECAR_GRACE)`.
    let mut hook_guard = if let (Some((c, _)), Some(deadline)) =
        (spec.filter(|_| hooks && info.is_running()), deadline)
    {
        if let Some(h) = c.lifecycle.as_deref().and_then(|l| l.pre_stop.as_deref()) {
            if marks.is_none_or(|m| m.claim_hook(&info.id)) {
                let wait_budget = deadline.saturating_duration_since(Instant::now());
                let hook_lifetime = wait_budget
                    .saturating_add(defaults::MIN_SIDECAR_GRACE)
                    .saturating_add(PRESTOP_HOOK_SLACK);
                let rt_hook = Arc::clone(rt);
                let cid = info.id.clone();
                let handler = h.clone();
                let container = c.clone();
                let hook_host = host.to_owned();
                let started = Arc::new(tokio::sync::Notify::new());
                let started_tx = Arc::clone(&started);
                let notified = started.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let mut guard = HookGuard(tokio::spawn(async move {
                    let mut fut = std::pin::pin!(run_hook(
                        &*rt_hook,
                        &cid,
                        &handler,
                        &container,
                        &hook_host,
                        hook_lifetime,
                    ));
                    // Poll once so the hook starts (and immediate hooks finish)
                    // even if this task's first poll arrived after `deadline`.
                    let first = std::future::poll_fn(|cx| {
                        let poll = fut.as_mut().poll(cx);
                        started_tx.notify_one();
                        std::task::Poll::Ready(poll)
                    })
                    .await;
                    match first {
                        std::task::Poll::Ready(out) => out,
                        std::task::Poll::Pending => fut.await,
                    }
                }));
                notified.await;
                let finished = tokio::select! {
                    biased;
                    res = &mut guard.0 => Some(res),
                    () = tokio::time::sleep_until(deadline) => None,
                };
                match finished {
                    Some(Ok(out)) => {
                        if !out.ok {
                            // Generic message: never leak hook argv / output.
                            sh.recorder.enqueue(
                                &target,
                                EventType::Warning,
                                reason::FAILED_PRE_STOP_HOOK,
                                HOOK_FAILED_PRE_STOP,
                            );
                        }
                        None
                    }
                    Some(Err(_)) => None,
                    // Wait budget expired while the hook is still running: keep
                    // it alive through the container stop window without
                    // emitting a spurious `FailedPreStopHook` (upstream
                    // `executePreStopHook` semantics).
                    None => Some(guard),
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    if let (Some(o), Some(deadline)) = (ordering, deadline) {
        o.wait_for_turn(&info.name, deadline).await;
    }
    let grace = deadline.map_or(Duration::ZERO, |d| {
        d.saturating_duration_since(Instant::now())
            .max(defaults::MIN_SIDECAR_GRACE)
    });
    match rt.stop_container(&info.id, grace).await {
        Ok(()) => {
            drop(hook_guard.take());
            if let Some(o) = ordering {
                o.container_terminated(&info.name);
            }
            // F-334: a confirmed stop is an unready observation (upstream
            // `worker.doProbe`: a non-running container reads `Failure`),
            // recorded locally at once, also on a runtime without an event
            // stream while sibling containers are still stopping. Probes
            // stop first, so no queued readiness update re-applies `true`
            // (`ProbeManager::apply_readiness`).
            sh.probes.stop(&info.id);
            let _changed = sh
                .status
                .set_container_readiness(&pod.metadata.uid, &info.id, false);
            true
        }
        Err(e) => {
            drop(hook_guard.take());
            // Possibly still alive: its probes keep running and readiness
            // keeps being published (the termination's `remove_pod` stops
            // them once it is gone).
            let msg = format!("error killing container {}: {e}", info.name);
            sh.recorder
                .enqueue(&target, EventType::Warning, reason::FAILED_KILL_POD, &msg);
            false
        }
    }
}

/// Graceful pod kill (upstream `killContainersWithSyncResult`): every
/// running container is killed concurrently — `Killing` event and `preStop`
/// at once — and KEP-753 sidecars are only *stopped* after every main
/// container and every later sidecar terminated, or when `grace` expired
/// ([`TerminationOrdering`]). `true` when every running container was
/// stopped.
/// The caller supplies the inventory and optional per-container hook
/// and stop state ([`KillMarks`]).
async fn kill_listed<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    pod: &Arc<PodObj>,
    list: Vec<ContainerInfo>,
    mode: KillMode,
    host: &str,
    marks: Option<&Arc<KillMarks>>,
) -> bool {
    // Compute one shared absolute pod termination deadline BEFORE spawning
    // concurrent container kill tasks so all sidecars in the termination group
    // expire and receive SIGKILL together.
    let stop = match mode {
        KillMode::Graceful { grace, hooks } => Stop::graceful(grace, hooks),
        KillMode::Forced => Stop::Forced,
    };
    // `Unknown` (CRI `CONTAINER_UNKNOWN`) may still run: it is stopped too,
    // before the caller releases the pod network.
    let running: Vec<ContainerInfo> = list
        .into_iter()
        .filter(ContainerInfo::may_be_running)
        .collect();
    let ordering = matches!(stop, Stop::Graceful { .. })
        .then(|| {
            pod.spec.init_containers.iter().any(is_sidecar).then(|| {
                let names: Vec<&str> = running.iter().map(|c| c.name.as_str()).collect();
                Arc::new(TerminationOrdering::new(pod, &names))
            })
        })
        .flatten();
    let mut ok = true;
    let mut set = JoinSet::new();
    for info in running {
        let sh = Arc::clone(sh);
        let pod = Arc::clone(pod);
        let host = host.to_owned();
        let ordering = ordering.clone();
        let marks = marks.cloned();
        set.spawn(async move {
            let msg = format!("Stopping container {}", info.name);
            let how = Kill {
                stop,
                ordering: ordering.as_deref(),
                marks: marks.as_deref(),
            };
            kill_container(&sh, &pod, &info, &msg, &host, how).await
        });
    }
    while let Some(r) = set.join_next().await {
        ok &= r.unwrap_or(false);
    }
    ok
}

/// Safely removes `<log_root>/<ns>_<name>_<uid>` without following symlinks or
/// crossing mount boundaries. A missing `log_root` or pod log directory is
/// already clean (`Ok(())`), and so is a component longer than `NAME_MAX`
/// (`ENAMETOOLONG`): a valid pod name of 211+ bytes yields a 256+ byte
/// `<ns>_<name>_<uid>` name that no directory can ever have carried, so
/// deletion must finalize instead of retrying forever.
pub(crate) fn remove_pod_logs_dir(
    log_root: &std::path::Path,
    namespace: &str,
    name: &str,
    uid: &str,
) -> Result<()> {
    use rk_mount::rustix::fs::{Mode, OFlags};
    if namespace.is_empty() || name.is_empty() || uid.is_empty() {
        return Ok(());
    }
    let pod_dir = format!("{namespace}_{name}_{uid}");
    if pod_dir == "." || pod_dir == ".." || pod_dir.contains('/') || pod_dir.contains('\0') {
        return Ok(());
    }
    let root_fd = match rk_mount::rustix::fs::open(
        log_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        // Hermetic tests / non-existent log root / unprivileged default `/var/log/pods`.
        Err(rk_mount::Errno::NOENT | rk_mount::Errno::ACCESS | rk_mount::Errno::PERM) => {
            return Ok(());
        }
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("open log_root {}: {e}", log_root.display()),
            ));
        }
    };
    match rk_mount::remove_tree_at(&root_fd, &pod_dir) {
        Ok(()) => Ok(()),
        // Over-long single component: it can never have been created.
        Err(e) if e.errno() == Some(rk_mount::Errno::NAMETOOLONG) => Ok(()),
        Err(e) => Err(err(
            ErrorKind::Volume,
            format!("remove pod log dir {pod_dir:?}: {e}"),
        )),
    }
}

/// `true` for a lowercase RFC 1123 name of `max` bytes at most (`[a-z0-9]`
/// plus the `extra` punctuation, alphanumeric first and last).
fn is_rfc1123_name(s: &str, max: usize, extra: &[u8]) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(c))
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last().is_some_and(u8::is_ascii_alphanumeric)
}

/// Parses a pod log directory name `<namespace>_<name>_<uid>` written by
/// this kubelet ([`crate::lifecycle::log_path`]): exactly three non-empty
/// `_`-separated parts, a DNS-1123 label namespace, a DNS-1123 subdomain pod
/// name and a UID of `[A-Za-z0-9-]` (no `_`, `/`, `.`). Anything else in the
/// log root is never treated as a pod's.
pub(crate) fn parse_pod_log_dir_name(dir: &str) -> Option<(&str, &str, &str)> {
    let mut parts = dir.split('_');
    let (ns, name, uid) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !is_rfc1123_name(ns, 63, b"-")
        || !is_rfc1123_name(name, 253, b"-.")
        || uid.is_empty()
        || uid.len() > 128
        || !uid.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return None;
    }
    Some((ns, name, uid))
}

/// `(namespace, name, uid)` of every validated pod log directory
/// ([`parse_pod_log_dir_name`]) directly under `log_root`, for the orphan
/// sweep: a pod whose runtime records and volumes are already gone but whose
/// log directory removal failed is still discovered and retried. A missing
/// or inaccessible `log_root` holds nothing (as in [`remove_pod_logs_dir`]).
///
/// # Errors
/// [`ErrorKind::Volume`] when `log_root` (or an entry) cannot be read: the
/// sweep stays pending instead of concluding that no log directory leaked.
pub(crate) fn list_pod_log_dirs(
    log_root: &std::path::Path,
) -> Result<Vec<(String, String, String)>> {
    use rk_mount::rustix::fs::{Dir, FileType, Mode, OFlags};
    let root_fd = match rk_mount::rustix::fs::open(
        log_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rk_mount::Errno::NOENT | rk_mount::Errno::ACCESS | rk_mount::Errno::PERM) => {
            return Ok(Vec::new());
        }
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("open log_root {}: {e}", log_root.display()),
            ));
        }
    };
    let dir = Dir::read_from(&root_fd).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("read log_root {}: {e}", log_root.display()),
        )
    })?;
    let mut out = Vec::new();
    for entry in dir {
        let entry =
            entry.map_err(|e| err(ErrorKind::Volume, format!("read log_root entry: {e}")))?;
        if !matches!(entry.file_type(), FileType::Directory | FileType::Unknown) {
            continue;
        }
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if let Some((ns, pod, uid)) = parse_pod_log_dir_name(name) {
            out.push((ns.to_owned(), pod.to_owned(), uid.to_owned()));
        }
    }
    Ok(out)
}

/// Safely removes any `<log_root>/*_<uid>` directories owned by an orphaned pod
/// UID without following symlinks or crossing mount boundaries.
pub(crate) fn remove_orphan_pod_logs(log_root: &std::path::Path, uid: &str) -> Result<()> {
    use rk_mount::rustix::fs::{Dir, Mode, OFlags};
    if uid.is_empty() || uid.contains('/') || uid.contains('\0') {
        return Ok(());
    }
    let root_fd = match rk_mount::rustix::fs::open(
        log_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rk_mount::Errno::NOENT | rk_mount::Errno::ACCESS | rk_mount::Errno::PERM) => {
            return Ok(());
        }
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("open log_root {}: {e}", log_root.display()),
            ));
        }
    };
    let suffix = format!("_{uid}");
    let mut matches = Vec::new();
    let dir = Dir::read_from(&root_fd).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("read log_root {}: {e}", log_root.display()),
        )
    })?;
    for entry in dir {
        let entry =
            entry.map_err(|e| err(ErrorKind::Volume, format!("read log_root entry: {e}")))?;
        if let Ok(name) = entry.file_name().to_str() {
            if name.ends_with(&suffix) && name.len() > suffix.len() {
                matches.push(name.to_owned());
            }
        }
    }
    for pod_dir in matches {
        rk_mount::remove_tree_at(&root_fd, &pod_dir).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("remove orphan pod log dir {pod_dir:?}: {e}"),
            )
        })?;
    }
    Ok(())
}

/// Kills and removes an orphaned pod (runtime sandbox, CNI state, leaked
/// rootfs, volumes or log dirs with no API object) in upstream `StopPodSandbox`
/// order: (1) stop every container, (2) CNI `DEL` while the sandbox netns
/// is still pinned and live, (3) only then stop and remove the sandbox
/// (which also releases any leaked container rootfs), then the volumes and
/// pod log directory.
///
/// `claim` (the orphan's reap claim) is handed to **every** destructive
/// step as a [`TeardownHold`]: container stops, CNI `DEL`
/// ([`PodNetwork::teardown_held`]), sandbox stop / removal
/// ([`PodRuntime::remove_sandbox_held`]) and the `spawn_blocking` volume/log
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
    let before_in_use = vols.volumes_in_use();
    let log_root = sh.config.log_root.clone();
    let uid = pod_uid.to_owned();
    let held = hold();
    let res = tokio::task::spawn_blocking(move || {
        let vol_res = vols.teardown(&uid);
        let log_res = remove_orphan_pod_logs(&log_root, &uid);
        drop(held);
        vol_res.and(log_res)
    })
    .await;
    notify_volumes_if_changed(sh, &before_in_use);
    res.map_err(|e| Error::new(ErrorKind::Volume, e.to_string()))?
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
    for c in list.iter().filter(|c| c.may_be_running()) {
        rt.stop_container_held(&c.id, defaults::MIN_SIDECAR_GRACE, hold())
            .await?;
        sh.probes.stop(&c.id);
    }
    release_api_less_pod_network(sh, pod_uid, hold()).await?;
    rt.stop_sandbox_held(pod_uid, Duration::ZERO, hold())
        .await?;
    rt.remove_sandbox_held(pod_uid, hold()).await
}

/// CNI `DEL` of a pod known only to the runtime / host (orphan sweep,
/// owned-runtime shutdown — online and offline).
///
/// Mirrors upstream kubelet checkpointing `hostNetwork` in sandbox config and
/// skipping CNI teardown for host-network sandboxes (Astra R1 BLOCKER #2 +
/// post-merge P0 on `cbc51413`):
/// 1. If the checkpointed allocation record marks `pod_uid` as `hostNetwork`
///    ([`crate::allocation::AllocationManager::is_host_network`]), skip CNI
///    `DEL` — this survives sandbox removal when checkpoint persistence fails
///    and triggers a retry sweep.
/// 2. Otherwise consult the runtime's on-host network mode
///    ([`PodRuntime::sandbox_network_mode`]):
///    - [`SandboxNetworkMode::Host`] skips CNI `DEL`.
///    - [`SandboxNetworkMode::Unknown`] (e.g. a retry sweep after sandbox
///      teardown already removed the marker, or a legacy checkpoint without a
///      sandbox/netns pin) **also** skips CNI `DEL` as a fail-safe default and
///      records the skip in `unknown_network_mode_skips` — a missing marker
///      must NEVER be read as "pod network" and invoke the default CNI plugin.
///    - Only [`SandboxNetworkMode::Pod`] invokes CNI `DEL`.
/// 3. An unreadable on-host marker fails the step (`Err`, retried), never
///    guesses either way.
async fn release_api_less_pod_network<E: KubeletEnv>(
    sh: &Shared<E>,
    pod_uid: &str,
    hold: TeardownHold,
) -> Result<()> {
    if sh.alloc.is_host_network(pod_uid) {
        drop(hold);
        return Ok(());
    }
    let rt = &sh.deps.runtime;
    match rt.sandbox_network_mode(pod_uid).await? {
        SandboxNetworkMode::Host => {
            drop(hold);
            return Ok(());
        }
        SandboxNetworkMode::Unknown => {
            sh.unknown_network_mode_skips
                .fetch_add(1, Ordering::Relaxed);
            drop(hold);
            return Ok(());
        }
        SandboxNetworkMode::Pod => {}
    }
    let att = NetworkAttachment {
        pod_uid: pod_uid.to_owned(),
        netns: rt.sandbox_netns(pod_uid),
        ..NetworkAttachment::default()
    };
    sh.deps.network.teardown_held(&att, hold).await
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
    if let Err(e) = release_api_less_pod_network(sh, pod_uid, hold()).await {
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

/// Whether `pod` declares any KEP-4639 `image` volume.
fn has_image_volumes(pod: &v1::Pod) -> bool {
    pod.spec
        .volumes
        .iter()
        .any(|v| v.volume_source.image.is_some())
}

/// Astra R1 P1-5: the observed PID / IPC namespace modes of sandbox `s`
/// (`hostPID`, `hostIPC`, `shareProcessNamespace`, as recorded by its
/// backend) are exactly what `pod` requests. Checked on restart adoption,
/// after (idempotent) creation and on every reconcile, so a pod is never
/// adopted into — or kept in — a pre-upgrade or mismatched sandbox (e.g. a
/// private-PID sandbox for a `hostPID` node-debug pod, or a host-PID one
/// for a regular pod); a mismatch is recreated.
pub(crate) fn sandbox_namespace_modes_match(pod: &v1::Pod, s: &SandboxInfo) -> bool {
    // Astra R2 P1-2: an unknown (`None`) mode never matches — neither
    // `false` nor `true` — so an unreported mode fails closed.
    s.host_pid == Some(pod.spec.host_pid)
        && s.host_ipc == Some(pod.spec.host_ipc)
        && s.share_pid == Some(pod.spec.share_process_namespace.unwrap_or(false))
        && s.host_network == Some(pod.spec.host_network)
}

/// `true` when every container of `pod` shares one pod-level PID namespace
/// (`hostPID`: the node's; `shareProcessNamespace`: the pod's) — the
/// upstream NODE / POD modes that take precedence over an ephemeral
/// container's `targetContainerName`.
fn pod_level_pid_namespace(pod: &v1::Pod) -> bool {
    pod.spec.host_pid || pod.spec.share_process_namespace == Some(true)
}

/// Event text for a [`sandbox_namespace_modes_match`] mismatch.
fn namespace_modes_mismatch(pod: &v1::Pod, s: &SandboxInfo) -> String {
    format!(
        "sandbox namespace modes (hostPID={}, hostIPC={}, shareProcessNamespace={}, \
         hostNetwork={}) do not match the pod (hostPID={}, hostIPC={}, \
         shareProcessNamespace={}, hostNetwork={})",
        mode_text(s.host_pid),
        mode_text(s.host_ipc),
        mode_text(s.share_pid),
        mode_text(s.host_network),
        pod.spec.host_pid,
        pod.spec.host_ipc,
        pod.spec.share_process_namespace.unwrap_or(false),
        pod.spec.host_network
    )
}

/// `true` / `false` / `unknown` for a [`namespace_modes_mismatch`] event.
fn mode_text(m: Option<bool>) -> &'static str {
    match m {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    }
}

/// The namespace modes `pod` requests ([`sandbox_config`] carries the same
/// ones), handed to the runtime with every container so it can verify the
/// sandbox against the Pod itself.
fn pod_namespace_modes(pod: &v1::Pod) -> PodNamespaceModes {
    PodNamespaceModes {
        host_network: pod.spec.host_network,
        host_pid: pod.spec.host_pid,
        host_ipc: pod.spec.host_ipc,
        share_pid: pod.spec.share_process_namespace.unwrap_or(false),
    }
}

/// The sandbox request of `pod` (uid `uid`), carrying every isolation
/// requirement the runtime must honour or refuse (`hostNetwork`, `hostPID`,
/// `hostIPC`, `shareProcessNamespace`, `runtimeClassName`, `privileged`,
/// `hostUsers: false`).
fn sandbox_config(uid: &str, pod: &v1::Pod, runtime_handler: String) -> SandboxConfig {
    SandboxConfig {
        pod_uid: uid.to_owned(),
        name: pod.metadata.name.clone(),
        namespace: pod.metadata.namespace.clone(),
        hostname: pod_hostname(pod),
        host_network: pod.spec.host_network,
        share_pid: pod.spec.share_process_namespace.unwrap_or(false),
        host_pid: pod.spec.host_pid,
        host_ipc: pod.spec.host_ipc,
        runtime_handler,
        privileged: has_privileged_container(pod),
        user_namespace_required: pod.spec.host_users == Some(false),
        user_namespace: None,
        user_ns: None,
        sysctls: crate::sysctl::pod_sysctls(pod),
        port_mappings: crate::allocation::pod_port_mappings(pod),
    }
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
    let grew_mem = cur_lim.memory_max > 0
        && (target.memory_max == 0 || target.memory_max > cur_lim.memory_max);
    let grew_cpu = cur_lim.cpu_quota_us > 0
        && (target.cpu_quota_us == 0 || target.cpu_quota_us > cur_lim.cpu_quota_us);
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

/// F-303's create gate for a `Localhost` `AppArmor` container, by the
/// runtime's support: `Missing` refuses it with
/// [`crate::runtime::APPARMOR_RESTART_HINT`]; `Unknown` (the probe failed,
/// e.g. the runtime is restarting) fails the create too, retried like any
/// create error, so the container never starts unconfined (F-289 r7);
/// `Applies` lets it through.
fn localhost_apparmor_gate(
    container: &str,
    profile: &str,
    support: &crate::runtime::LocalhostAppArmorSupport,
) -> Option<Error> {
    use crate::runtime::LocalhostAppArmorSupport as S;
    match support {
        S::Applies => None,
        S::Missing => Some(err(
            ErrorKind::Unsupported,
            format!(
                "container {container:?}: AppArmor profile localhost/{profile} cannot be applied: {}",
                crate::runtime::APPARMOR_RESTART_HINT
            ),
        )),
        S::Unknown(why) => Some(err(
            ErrorKind::Runtime,
            format!(
                "container {container:?}: AppArmor profile localhost/{profile}: whether the \
                 runtime applies it is not known yet ({why}); the create is retried"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::ContainerRunState;

    /// Audit F349-R4-3: each container's hook budget starts when its own
    /// kill task runs (upstream `kuberuntime_container.go:946-953`), never
    /// at a deadline shared by the parent. A 1 s graceful kill (a hard
    /// eviction's grace) of one running app with an immediate `preStop`:
    /// the parent spawns the task and waits; the task first runs 2 s later,
    /// past the old shared deadline, and still runs the hook before the
    /// stop.
    #[tokio::test(start_paused = true)]
    async fn a_late_first_poll_still_runs_the_hook() {
        use crate::fake::{FakeApiServer, FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
        let clock: crate::clock::SharedClock = Arc::new(crate::clock::TokioClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let rt = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
        let deps = crate::Deps::<crate::fake::FakeEnv> {
            client: Arc::new(FakeApiServer::new(Arc::clone(&clock))),
            runtime: Arc::clone(&rt),
            images: Arc::new(FakeImages::default()),
            volumes: Arc::new(FakeVolumes::default()),
            network: Arc::new(FakeNetwork::default()),
            clock,
        };
        let kubelet =
            crate::Kubelet::new(deps, crate::KubeletConfig::new("node-1")).expect("kubelet");
        rt.script(
            "app",
            crate::fake::ContainerScript::default()
                .with_exec(|_| (Duration::ZERO, 0, String::new())),
        );
        let _id = rt.start_container_out_of_band("uid-1", "web", "default", "app", "app:1");
        let mut p = v1::Pod::default();
        p.metadata.name = "web".to_owned();
        p.metadata.namespace = "default".to_owned();
        p.metadata.uid = "uid-1".to_owned();
        p.spec.containers = Some(vec![v1::Container {
            name: "app".to_owned(),
            image: "app:1".to_owned(),
            lifecycle: Some(Box::new(v1::Lifecycle {
                pre_stop: Some(Box::new(v1::LifecycleHandler {
                    exec: Some(Box::new(v1::ExecAction {
                        command: vec!["/bin/drain".to_owned()],
                    })),
                    ..v1::LifecycleHandler::default()
                })),
                ..v1::Lifecycle::default()
            })),
            ..v1::Container::default()
        }]);
        let pod = Arc::new(crate::api::Typed(p));
        let sh = kubelet.shared();
        let list = sh
            .deps
            .runtime
            .list_containers(Some("uid-1"))
            .await
            .expect("list");
        let marks = Arc::new(KillMarks::default());
        let mode = KillMode::Graceful {
            grace: Duration::from_secs(1),
            hooks: true,
        };
        let kill = kill_listed(sh, &pod, list, mode, "10.0.0.1", Some(&marks));
        tokio::pin!(kill);
        let first = std::future::poll_fn(|cx| std::task::Poll::Ready(kill.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "the parent waits on its spawned task");
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(kill.await, "stopped");
        let ops = rt.op_names();
        let exec = ops
            .iter()
            .position(|o| o.starts_with("exec app /bin/drain"));
        let stop = ops.iter().position(|o| o.starts_with("stop app#0"));
        assert!(
            exec.is_some_and(|e| stop.is_some_and(|s| e < s)),
            "hook lost to a late first poll of the container task: {ops:?}"
        );
    }

    /// F-289 r7 / F-303: the `Localhost` create gate refuses on `Missing`,
    /// fails (retryably) on `Unknown` instead of creating, and passes on
    /// `Applies`.
    #[test]
    fn localhost_apparmor_gate_by_support() {
        use crate::runtime::LocalhostAppArmorSupport as S;
        assert!(localhost_apparmor_gate("c", "p", &S::Applies).is_none());
        let missing = localhost_apparmor_gate("c", "p", &S::Missing).expect("refused");
        assert_eq!(missing.kind(), ErrorKind::Unsupported);
        assert!(
            missing
                .detail()
                .contains(crate::runtime::APPARMOR_RESTART_HINT)
        );
        let unknown = localhost_apparmor_gate("c", "p", &S::Unknown("connect: refused".into()))
            .expect("held");
        assert_eq!(unknown.kind(), ErrorKind::Runtime);
        assert!(
            unknown
                .detail()
                .contains("not known yet (connect: refused)")
        );
    }

    /// Upstream `VolumeToMount.GenerateError`'s event text: the volume is
    /// named ("for volume %q : <cause>"); errors tied to no volume keep
    /// "<prefix>: <detail>".
    #[test]
    fn mount_failed_message_names_the_volume_like_upstream() {
        let p = "MountVolume.SetUp failed";
        for (detail, want) in [
            (
                "volume \"cm\": ConfigMap \"cm-that-unblock-pod-condition\" not found",
                "MountVolume.SetUp failed for volume \"cm\" : ConfigMap \"cm-that-unblock-pod-condition\" not found",
            ),
            (
                "volume \"data\": mkdir x: exists",
                "MountVolume.SetUp failed for volume \"data\" : mkdir x: exists",
            ),
            (
                "pod DNS config: bad",
                "MountVolume.SetUp failed: pod DNS config: bad",
            ),
            ("volume \"\": x", "MountVolume.SetUp failed: volume \"\": x"),
            (
                "volume \"a\\\"b\": x",
                "MountVolume.SetUp failed: volume \"a\\\"b\": x",
            ),
            ("volume \"open", "MountVolume.SetUp failed: volume \"open"),
        ] {
            assert_eq!(mount_failed_message(p, detail), want, "{detail}");
        }
    }

    /// Upstream `GeneratePodHostNameAndDomain` + `GetNodenameForKernel`.
    #[test]
    fn kernel_hostname_honours_override_and_set_hostname_as_fqdn() {
        let mut p = v1::Pod::default();
        p.metadata.name = "web".into();
        p.metadata.namespace = "ns".into();
        assert_eq!(
            pod_kernel_hostname(&p, "cluster.local").as_deref(),
            Ok("web")
        );
        p.spec.hostname = "custom-host".into();
        p.spec.subdomain = "t".into();
        assert_eq!(
            pod_kernel_hostname(&p, "cluster.local").as_deref(),
            Ok("custom-host"),
            "a subdomain alone keeps the short name"
        );
        p.spec.set_hostname_as_fqdn = Some(true);
        assert_eq!(
            pod_kernel_hostname(&p, "cluster.local.").as_deref(),
            Ok("custom-host.t.ns.svc.cluster.local")
        );
        p.spec.hostname_override = Some("override.example.host".into());
        assert_eq!(pod_hostname(&p), "override.example.host");
        assert_eq!(
            pod_kernel_hostname(&p, "cluster.local").as_deref(),
            Ok("override.example.host"),
            "an override has no domain, so no FQDN"
        );
        p.spec.hostname_override = None;
        p.spec.hostname = "h".repeat(50);
        let e = pod_kernel_hostname(&p, "cluster.local").expect_err("too long");
        let fqdn = format!("{}.t.ns.svc.cluster.local", "h".repeat(50));
        assert_eq!(
            e,
            format!(
                "failed to construct FQDN from pod hostname and cluster domain, FQDN {fqdn} is \
                 too long (64 characters is the max, {} characters requested)",
                fqdn.len()
            )
        );
        p.spec.hostname = "h".repeat(64 - ".t.ns.svc.cluster.local".len());
        assert_eq!(
            pod_kernel_hostname(&p, "cluster.local").map(|h| h.len()),
            Ok(64),
            "exactly 64 bytes fits"
        );
    }

    /// Probe: [`PodUpdate`] clones made by the `refresh` channel read over
    /// 64 loop iterations with an unchanged update (every worker wake-up's
    /// steady state), plus the changed / foreign-UID cases it must keep.
    #[test]
    fn refresh_pull_update_clones_per_iteration() {
        use crate::eviction::PodSource;
        let mut pod = v1::Pod::default();
        pod.metadata.uid = "u1".to_owned();
        let api_pod = Arc::new(crate::api::Typed(pod));
        let (tx, mut rx) = watch::channel(PodUpdate {
            pod: Arc::clone(&api_pod),
            removed: false,
            source: PodSource::Api,
        });
        const ITERS: usize = 64;
        crate::context::POD_UPDATE_CLONES.with(|c| c.set(0));
        for _ in 0..ITERS {
            let u = pull_update(&mut rx, "u1", &api_pod);
            assert!(u.pod.is_none());
            assert!(!u.removed);
            assert_eq!(u.source, PodSource::Api);
        }
        let n = crate::context::POD_UPDATE_CLONES.with(std::cell::Cell::get);

        // A newer object of the same UID is handed over (with the flags).
        let next = Arc::new(crate::api::Typed(api_pod.0.clone()));
        tx.send(PodUpdate {
            pod: Arc::clone(&next),
            removed: true,
            source: PodSource::Static,
        })
        .unwrap();
        assert!(rx.has_changed().unwrap());
        let u = pull_update(&mut rx, "u1", &api_pod);
        assert!(!rx.has_changed().unwrap(), "the update is marked seen");
        assert!(u.pod.is_some_and(|p| Arc::ptr_eq(&p, &next)));
        assert!(u.removed);
        assert_eq!(u.source, PodSource::Static);
        // A same-name object of another UID never replaces the worker's pod.
        let u = pull_update(&mut rx, "u2", &api_pod);
        assert!(u.pod.is_none());
        assert!(u.removed);

        const REFRESH_POD_UPDATE_CLONES_BUDGET: usize = 0;
        assert_eq!(
            n, REFRESH_POD_UPDATE_CLONES_BUDGET,
            "REFRESH_POD_UPDATE_CLONES measured {n}"
        );
    }

    /// Pod-burst start latency: a "not ready yet" retry is short (well under
    /// `POD_RESYNC`), never `0` (no busy-wait) and stops after the fast
    /// attempts (the slow back-off takes over).
    #[test]
    fn not_ready_retry_is_short_bounded_and_finite() {
        let ms = |a| not_ready_retry_delay(a).map(|d| d.as_millis());
        assert_eq!(ms(0), Some(100));
        assert_eq!(ms(1), Some(200));
        assert_eq!(ms(2), Some(400));
        assert_eq!(ms(3), Some(800));
        assert_eq!(ms(4), Some(1000));
        assert_eq!(ms(NOT_READY_FAST_ATTEMPTS - 1), Some(1000));
        assert_eq!(ms(NOT_READY_FAST_ATTEMPTS), None);
        assert_eq!(ms(u32::MAX), None);
        for a in 0..NOT_READY_FAST_ATTEMPTS {
            let d = not_ready_retry_delay(a).expect("fast attempt");
            assert!(d >= NOT_READY_RETRY_INITIAL && d <= NOT_READY_RETRY_MAX);
            assert!(d < defaults::POD_RESYNC);
        }
        let fast: Duration = (0..NOT_READY_FAST_ATTEMPTS)
            .filter_map(not_ready_retry_delay)
            .sum();
        assert!(fast < Duration::from_secs(20), "{fast:?}");
    }

    /// Astra R2 P1-1: `hostUsers: false` reaches the runtime as a hard
    /// user-namespace requirement (unset / `true` never does).
    #[test]
    fn sandbox_config_carries_user_namespace_requirement() {
        let mut pod = v1::Pod::default();
        pod.metadata.name = "web".to_owned();
        pod.metadata.namespace = "ns".to_owned();
        assert!(!sandbox_config("u", &pod, String::new()).user_namespace_required);
        pod.spec.host_users = Some(true);
        assert!(!sandbox_config("u", &pod, String::new()).user_namespace_required);
        pod.spec.host_users = Some(false);
        let cfg = sandbox_config("u", &pod, String::new());
        assert!(cfg.user_namespace_required);
        assert!(cfg.user_namespace.is_none());
        assert_eq!(cfg.pod_uid, "u");
        assert_eq!(cfg.hostname, "web");
    }

    /// Astra R4 P1-1: every container carries the Pod's requested namespace
    /// modes (the runtime verifies the sandbox against them). Behavioral
    /// coverage (container configs, observed-`hostNetwork` stale-sandbox
    /// release) lives in `tests/suite/stale_sandbox.rs`.
    #[test]
    fn pod_namespace_modes_follow_the_pod_spec() {
        let mut pod = v1::Pod::default();
        assert_eq!(pod_namespace_modes(&pod), PodNamespaceModes::default());
        pod.spec.host_network = true;
        pod.spec.host_ipc = true;
        pod.spec.share_process_namespace = Some(true);
        assert_eq!(
            pod_namespace_modes(&pod),
            PodNamespaceModes {
                host_network: true,
                host_pid: false,
                host_ipc: true,
                share_pid: true,
            }
        );
    }

    /// `kubectl debug node/…` (`hostPID` / `hostIPC` / `hostNetwork`) and
    /// `kubectl debug --copy-to` (`shareProcessNamespace`) reach the runtime
    /// verbatim — never dropped on the way to the sandbox request.
    #[test]
    fn sandbox_config_carries_host_pid_ipc_and_shared_pid() {
        let mut pod = v1::Pod::default();
        pod.metadata.name = "node-debugger".to_owned();
        let cfg = sandbox_config("u", &pod, String::new());
        assert!(!cfg.host_pid && !cfg.host_ipc && !cfg.share_pid && !cfg.host_network);
        pod.spec.host_pid = true;
        pod.spec.host_ipc = true;
        pod.spec.host_network = true;
        let cfg = sandbox_config("u", &pod, String::new());
        assert!(cfg.host_pid && cfg.host_ipc && cfg.host_network && !cfg.share_pid);
        let mut copy = v1::Pod::default();
        copy.metadata.name = "app-copy".to_owned();
        copy.spec.share_process_namespace = Some(true);
        let cfg = sandbox_config("u", &copy, String::new());
        assert!(cfg.share_pid && !cfg.host_pid && !cfg.host_ipc);
    }

    /// Astra R1 P1-5: the observed namespace modes must equal the pod's,
    /// field by field; a pre-upgrade sandbox (all `false`) only matches a
    /// pod that requests none of them.
    #[test]
    fn sandbox_namespace_modes_match_field_by_field() {
        let info = |host_pid: bool, host_ipc: bool, share_pid: bool| SandboxInfo {
            pod_uid: "u".to_owned(),
            name: "p".to_owned(),
            namespace: "ns".to_owned(),
            ready: true,
            created_ns: 0,
            runtime_handler: Some(String::new()),
            user_namespace: None,
            user_ns: None,
            host_pid: Some(host_pid),
            host_ipc: Some(host_ipc),
            share_pid: Some(share_pid),
            host_network: Some(false),
        };
        let mut pod = v1::Pod::default();
        assert!(sandbox_namespace_modes_match(
            &pod,
            &info(false, false, false)
        ));
        for m in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert!(
                !sandbox_namespace_modes_match(&pod, &info(m.0, m.1, m.2)),
                "{m:?}"
            );
        }
        pod.spec.host_pid = true;
        pod.spec.host_ipc = true;
        assert!(!sandbox_namespace_modes_match(
            &pod,
            &info(false, false, false)
        ));
        assert!(!sandbox_namespace_modes_match(
            &pod,
            &info(true, false, false)
        ));
        assert!(sandbox_namespace_modes_match(
            &pod,
            &info(true, true, false)
        ));
        pod.spec.host_pid = false;
        pod.spec.host_ipc = false;
        pod.spec.share_process_namespace = Some(true);
        assert!(sandbox_namespace_modes_match(
            &pod,
            &info(false, false, true)
        ));
        assert!(!sandbox_namespace_modes_match(
            &pod,
            &info(false, false, false)
        ));
        let why = namespace_modes_mismatch(&pod, &info(false, false, false));
        assert!(
            why.contains("shareProcessNamespace=false")
                && why.contains("shareProcessNamespace=true"),
            "{why}"
        );
        // Astra R2 P1-2: an unknown mode matches neither `false` nor `true`.
        let pod = v1::Pod::default();
        for unknown in 0..4 {
            let mut s = info(false, false, false);
            match unknown {
                0 => s.host_pid = None,
                1 => s.host_ipc = None,
                2 => s.share_pid = None,
                _ => s.host_network = None,
            }
            assert!(!sandbox_namespace_modes_match(&pod, &s), "{unknown}");
            assert!(namespace_modes_mismatch(&pod, &s).contains("=unknown"));
        }
        // ... and a hostNetwork mismatch is a mismatch too.
        let mut hn = info(false, false, false);
        hn.host_network = Some(true);
        assert!(!sandbox_namespace_modes_match(&pod, &hn));
    }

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
            logs_drained: Some(true),
        }
    }

    /// R5 served P1-2: the shared provenance predicate used on BOTH sandbox
    /// observations (restart adoption and after the idempotent create).
    #[test]
    fn r5_served_p1_2_sandbox_handler_provenance_predicate() {
        let sb = |h: Option<&str>| SandboxInfo {
            pod_uid: "u".to_owned(),
            name: "p".to_owned(),
            namespace: "ns".to_owned(),
            ready: true,
            created_ns: 0,
            runtime_handler: h.map(str::to_owned),
            user_namespace: None,
            user_ns: None,
            host_pid: Some(false),
            host_ipc: Some(false),
            share_pid: Some(false),
            host_network: Some(false),
        };
        assert!(sandbox_matches_required_handler(&sb(Some("")), ""));
        assert!(sandbox_matches_required_handler(&sb(None), ""));
        assert!(!sandbox_matches_required_handler(&sb(Some("runsc")), ""));
        assert!(sandbox_matches_required_handler(
            &sb(Some("runsc")),
            "runsc"
        ));
        assert!(!sandbox_matches_required_handler(
            &sb(Some("kata")),
            "runsc"
        ));
        assert!(!sandbox_matches_required_handler(&sb(Some("")), "runsc"));
        assert!(!sandbox_matches_required_handler(&sb(None), "runsc"));
    }

    /// R7 served P1: post-create error cleanup tears down ONLY a positively
    /// confirmed stale sandbox (`NotReady` or wrong/unknown handler) — never
    /// a healthy matching Ready sandbox, `Ok(None)`, or an inconclusive `Err`.
    #[test]
    fn r7_served_p1_post_create_stale_predicate() {
        let sb = |ready: bool, h: Option<&str>| SandboxInfo {
            pod_uid: "u".to_owned(),
            name: "p".to_owned(),
            namespace: "ns".to_owned(),
            ready,
            created_ns: 0,
            runtime_handler: h.map(str::to_owned),
            user_namespace: None,
            user_ns: None,
            host_pid: Some(false),
            host_ipc: Some(false),
            share_pid: Some(false),
            host_network: Some(false),
        };
        assert!(!post_create_sandbox_confirmed_stale(&Ok(None), "runsc"));
        assert!(!post_create_sandbox_confirmed_stale(
            &Err(err(ErrorKind::Runtime, "transient")),
            "runsc"
        ));
        assert!(!post_create_sandbox_confirmed_stale(
            &Ok(Some(sb(true, Some("runsc")))),
            "runsc"
        ));
        assert!(!post_create_sandbox_confirmed_stale(
            &Ok(Some(sb(true, Some("")))),
            ""
        ));
        assert!(!post_create_sandbox_confirmed_stale(
            &Ok(Some(sb(true, None))),
            ""
        ));
        assert!(post_create_sandbox_confirmed_stale(
            &Ok(Some(sb(false, Some("runsc")))),
            "runsc"
        ));
        assert!(post_create_sandbox_confirmed_stale(
            &Ok(Some(sb(true, Some("kata")))),
            "runsc"
        ));
        assert!(post_create_sandbox_confirmed_stale(
            &Ok(Some(sb(true, None))),
            "runsc"
        ));
        assert!(post_create_sandbox_confirmed_stale(
            &Ok(Some(sb(true, Some("runsc")))),
            ""
        ));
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

    #[test]
    fn pod_hostname_truncates_to_63_bytes_and_trims_trailing_hyphens() {
        // Exactly 63 bytes: preserved verbatim.
        let exact = "a".repeat(63);
        assert_eq!(truncate_pod_hostname(&exact), exact);

        // 69-byte conformance pod name (`pod-update-activedeadlineseconds-<uuid>`).
        let long = "pod-update-activedeadlineseconds-12345678-1234-1234-1234-1234567890ab";
        assert_eq!(long.len(), 69);
        let got = truncate_pod_hostname(long);
        assert_eq!(got.len(), 63);
        assert!(!got.ends_with('-'));

        // 64-char name with `-` at byte 63 (index 62): trimmed to 62 chars.
        let trailing_dash = format!("{}-x", "a".repeat(62));
        assert_eq!(trailing_dash.len(), 64);
        let got_dash = truncate_pod_hostname(&trailing_dash);
        assert_eq!(got_dash, "a".repeat(62));
        assert!(got_dash.len() <= MAX_POD_HOSTNAME_LEN);
        assert!(!got_dash.ends_with('-'));

        // Multiple trailing `-` and `.` across the boundary are all trimmed.
        let trailing_punct = format!("{}--.z", "b".repeat(60));
        assert_eq!(truncate_pod_hostname(&trailing_punct), "b".repeat(60));

        // Explicit `spec.hostname` overrides `metadata.name`.
        let mut p = v1::Pod::default();
        p.metadata.name = trailing_dash;
        assert_eq!(pod_hostname(&p), "a".repeat(62));
        p.spec.hostname = "custom-host".to_owned();
        assert_eq!(pod_hostname(&p), "custom-host");
    }

    /// Astra R1 P1 (rule 3): a valid 211-byte pod name in `default` yields a
    /// 256-byte `<ns>_<name>_<uid>` component (> `NAME_MAX`): removal treats
    /// `ENAMETOOLONG` as already absent instead of failing forever, and
    /// leaves every other pod's logs alone.
    #[test]
    fn remove_pod_logs_dir_treats_an_over_long_component_as_absent() {
        let base = std::env::temp_dir().join(format!("rk-kubelet-longlog-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let log_root = base.join("logs");
        let keep = log_root.join("default_keep_uid-2").join("app");
        std::fs::create_dir_all(&keep).unwrap();
        let name = "a".repeat(211);
        let uid = "0b7c3a1e-6f2d-4c55-9a43-2d8f1e0c9b11";
        let component = format!("default_{name}_{uid}");
        assert_eq!(component.len(), 256);
        assert!(parse_pod_log_dir_name(&component).is_some(), "valid shape");
        remove_pod_logs_dir(&log_root, "default", &name, uid).unwrap();
        // Idempotent and still clean with a 253-byte (maximum) name.
        remove_pod_logs_dir(&log_root, "default", &"b".repeat(253), uid).unwrap();
        assert!(keep.exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn pod_log_dir_names_are_parsed_strictly() {
        assert_eq!(
            parse_pod_log_dir_name("default_web-0_0b7c3a1e-6f2d"),
            Some(("default", "web-0", "0b7c3a1e-6f2d"))
        );
        assert_eq!(
            parse_pod_log_dir_name("kube-system_coredns.v1_pod-0000002a"),
            Some(("kube-system", "coredns.v1", "pod-0000002a"))
        );
        for bad in [
            "",
            "default",
            "default_web",
            "default_web_uid_extra",
            "_web_uid",
            "default__uid",
            "default_web_",
            "Default_web_uid",
            "default_-web_uid",
            "default_web_u.id",
            "default_web_u/id",
            "..",
            ".rk-mkdir-1",
        ] {
            assert_eq!(parse_pod_log_dir_name(bad), None, "{bad:?}");
        }
    }

    /// Astra R1 P1 (rule 6): the orphan inventory lists every validated pod
    /// log directory (even with no other pod state left) and nothing else.
    #[test]
    fn list_pod_log_dirs_inventories_only_validated_pod_dirs() {
        let base = std::env::temp_dir().join(format!("rk-kubelet-loginv-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let log_root = base.join("logs");
        assert!(
            list_pod_log_dirs(&log_root).unwrap().is_empty(),
            "missing root"
        );
        for d in ["default_gone_uid-1", "ns2_live_uid-2", "not-a-pod-dir"] {
            std::fs::create_dir_all(log_root.join(d).join("app")).unwrap();
        }
        std::fs::write(log_root.join("default_file_uid-3"), b"x").unwrap();
        std::os::unix::fs::symlink(&base, log_root.join("default_link_uid-4")).unwrap();
        let mut got = list_pod_log_dirs(&log_root).unwrap();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("default".to_owned(), "gone".to_owned(), "uid-1".to_owned()),
                ("ns2".to_owned(), "live".to_owned(), "uid-2".to_owned()),
            ]
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn remove_pod_logs_dir_removes_only_target_and_refuses_root_symlink() {
        let base = std::env::temp_dir().join(format!("rk-kubelet-logclean-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let log_root = base.join("logs");
        let pod_dir = log_root.join("default_job_uid-1").join("app");
        let other_dir = log_root.join("default_keep_uid-2").join("app");
        std::fs::create_dir_all(&pod_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();
        std::fs::write(pod_dir.join("0.log"), b"done\n").unwrap();
        std::fs::write(other_dir.join("0.log"), b"keep\n").unwrap();

        remove_pod_logs_dir(&log_root, "default", "job", "uid-1").unwrap();
        assert!(!log_root.join("default_job_uid-1").exists());
        assert!(other_dir.join("0.log").exists());

        // Idempotent when already gone.
        remove_pod_logs_dir(&log_root, "default", "job", "uid-1").unwrap();

        // Symlinked `log_root` is refused (never followed).
        let link_root = base.join("logs-link");
        std::os::unix::fs::symlink(&log_root, &link_root).unwrap();
        assert!(remove_pod_logs_dir(&link_root, "default", "keep", "uid-2").is_err());
        assert!(other_dir.join("0.log").exists());

        std::fs::remove_dir_all(&base).ok();
    }
}
