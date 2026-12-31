//! Upstream-conformant `PodStatus` generation (pure) and the `pods/status`
//! writer.
//!
//! * [`compute_pod_status`]: `phase` (upstream `getPhase`, KEP-753 sidecars
//!   excluded from phase), conditions (`PodReadyToStartContainers`,
//!   `Initialized`, `ContainersReady`, `Ready`, `PodScheduled`) with stable
//!   `lastTransitionTime`, `hostIP(s)`, `podIP(s)`, `startTime`, `qosClass`,
//!   and per-container `state` / `lastState` / `restartCount` / `ready` /
//!   `started` / `image` / `imageID` / `containerID`.
//! * [`StatusManager`]: suppresses no-op writes, retries `409 Conflict` with a
//!   fresh `resourceVersion`, and refuses to write when the API object's UID
//!   differs from the worker's (a recreated same-name pod is never touched by
//!   its terminating predecessor). Fields a node may not change under
//!   `NodeRestriction` (`resourceClaimStatuses`, `extendedResourceClaimStatus`,
//!   `extraNodeAllocatableResources`) always come from the live object.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::Time;
use rk_client_api::{
    DeleteOptions, GetOptions, NamespaceScope, PatchBody, PatchOptions, Preconditions,
    RequestContext, RkClient,
};

use crate::api::{PodObj, ns_to_time, to_time};
use crate::error::{Error, ErrorKind, Result, err};
use crate::runtime::{ContainerInfo, ContainerRunState};

mod scheduler_evaluation;

#[cfg(test)]
thread_local! {
    /// Test-only probe: entries of the previous `pod.status.conditions`
    /// visited by [`pod_conditions`] (one per scan step / set probe).
    static COND_SCAN_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts one visit of a previous-status condition (a no-op outside tests).
#[inline]
fn cond_scan_step() {
    #[cfg(test)]
    COND_SCAN_STEPS.with(|c| c.set(c.get().saturating_add(1)));
}

/// Container-status prefix (`<runtime>://<id>`).
pub const CONTAINER_ID_PREFIX: &str = "rustkube://";

/// Kubelet-owned pod condition types.
pub const KUBELET_CONDITIONS: [&str; 4] = [
    "PodReadyToStartContainers",
    "Initialized",
    "ContainersReady",
    "Ready",
];

/// Conditions owned by the kubelet's resize logic: never copied from the
/// previous status (absent from the input = cleared).
pub const RESIZE_CONDITIONS: [&str; 2] = ["PodResizePending", "PodResizeInProgress"];

/// Everything the status generator knows about one container.
#[derive(Clone, Debug, Default)]
pub struct ContainerView {
    /// Container name (`spec.containers[].name`).
    pub name: String,
    /// Spec image (`spec.containers[].image`).
    pub image: String,
    /// KEP-753 restartable init container (sidecar).
    pub sidecar: bool,
    /// Latest runtime incarnation.
    pub current: Option<ContainerInfo>,
    /// Previous incarnation (for `lastState`).
    pub previous: Option<ContainerInfo>,
    /// Waiting reason/message chosen by the worker (`ContainerCreating`,
    /// `CrashLoopBackOff`, `ErrImagePull`, `ImagePullBackOff`,
    /// `CreateContainerConfigError`, …).
    pub waiting: Option<(String, String)>,
    /// `started` (running + startup probe passed).
    pub started: bool,
    /// `ready` (started + readiness probe passed).
    pub ready: bool,
    /// Resolved `imageID`.
    pub image_id: String,
    /// Spec image the current incarnation was actually created from (`None`
    /// = unknown / no incarnation): reported as `status.image`, so a
    /// restarted kubelet can tell a container created before a spec change
    /// from its replacement.
    pub started_image: Option<String>,
    /// The worker still owes another launch (restart policy, rule or
    /// kubelet-initiated replacement). A cached waiting reason alone
    /// cannot turn a final exit into a pending restart.
    pub restart_pending: bool,
    /// Resources the running container was last actuated with
    /// (`containerStatuses[].resources`); `None` when the runtime cannot
    /// update resources in place (upstream: no `resources` = node without
    /// resize support).
    pub resources: Option<v1::ResourceRequirements>,
    /// Allocated requests (`containerStatuses[].allocatedResources`).
    pub allocated: Option<std::collections::BTreeMap<String, rk_api_meta::Quantity>>,
    /// `state.terminated.message` of an exited [`Self::current`]
    /// ([`crate::termination::select_message`]).
    pub current_message: String,
    /// `lastState.terminated.message` of an exited [`Self::previous`].
    pub previous_message: String,
    /// F-340: the termination of an exited [`Self::current`] the runtime no
    /// longer holds, as published (rendered verbatim instead of one derived
    /// from `current`).
    pub current_carried: Option<v1::ContainerStateTerminated>,
    /// F-340: `lastState.terminated` as published — for a [`Self::previous`]
    /// the runtime no longer holds, or kept for the same container adopted
    /// with no older incarnation — rendered verbatim.
    pub last_state_carried: Option<v1::ContainerStateTerminated>,
    /// The pod's runtime handler binds read-only mounts recursively
    /// ([`crate::runtime::PodRuntime::supports_recursive_read_only_for_handler`]):
    /// resolves `volumeMounts[].recursiveReadOnly` of the status
    /// ([`volume_mount_statuses`]).
    pub supports_recursive_read_only: bool,
    /// Precomputed `containerStatuses[].volumeMounts` for this container
    /// ([`volume_mount_statuses`]), avoiding cloning the full `v1::Container`.
    pub volume_mounts: Vec<v1::VolumeMountStatus>,
    /// The current attempt failed for good: a persisted CRI-unknown
    /// init decision or a lost run the worker will not restart. Its API
    /// lastState can still describe a different, earlier attempt.
    pub decided_failed: bool,
    /// Effective Linux container user (`containerStatuses[].user`, KEP-3619).
    pub user: Option<v1::ContainerUser>,
    /// Health of the container's DRA devices
    /// (`containerStatuses[].allocatedResourcesStatus`, KEP-4680).
    pub resource_health: Vec<v1::ResourceStatus>,
}

/// Inputs to [`compute_pod_status`].
#[derive(Clone, Debug, Default)]
pub struct PodStatusInput {
    /// Init containers (spec order).
    pub init: Vec<ContainerView>,
    /// App containers (spec order).
    pub app: Vec<ContainerView>,
    /// Sandbox created and network configured.
    pub sandbox_ready: bool,
    /// `status.hostIP`.
    pub host_ip: String,
    /// Secondary host IP on a dual-stack node.
    pub secondary_host_ip: Option<String>,
    /// `status.podIPs`.
    pub pod_ips: Vec<String>,
    /// `status.startTime` (first time the kubelet acknowledged the pod).
    pub start_time: Option<Time>,
    /// The pod is being terminated (deletion or terminal phase reached):
    /// containers will not be restarted.
    pub terminating: bool,
    /// Pod-level failure (e.g. `activeDeadlineSeconds` exceeded): `(reason, message)`.
    pub failed: Option<(String, String)>,
    /// Message for `status.message` / `reason` when not failed.
    pub message: Option<(String, String)>,
    /// Ephemeral containers (`ephemeralContainerStatuses`).
    pub ephemeral: Vec<ContainerView>,
    /// Kubelet-owned extra conditions (`PodResizePending`,
    /// `PodResizeInProgress`, `DisruptionTarget`): they replace any
    /// same-typed condition of the previous status.
    pub owned_conditions: Vec<v1::PodCondition>,
    /// Pod-level allocated requests (`status.allocatedResources`, KEP-2837 /
    /// `InPlacePodLevelResourcesVerticalScaling`).
    pub allocated_resources: Option<BTreeMap<String, rk_api_meta::Quantity>>,
    /// Pod-level actuated/effective resources (`status.resources`).
    pub resources: Option<Box<v1::ResourceRequirements>>,
}

/// F340-R3-7: pod condition type reporting containers held because their
/// history was damaged ([`crate::prior_checkpoint`]). RustKube-specific
/// ([parity]: upstream has no such condition); informational only — never
/// part of `Ready` / `ContainersReady`, never a readiness gate unless a pod
/// names it, never read by the scheduler.
pub const HISTORY_CONDITION: &str = "rustkube.io/ContainerHistoryUncertain";

/// Effective pod `restartPolicy` (`""` → `Always`).
#[must_use]
pub fn restart_policy(pod: &v1::Pod) -> &str {
    match pod.spec.restart_policy.as_str() {
        "" => "Always",
        p => p,
    }
}

/// `true` for a KEP-753 sidecar.
#[must_use]
pub fn is_sidecar(c: &v1::Container) -> bool {
    c.restart_policy.as_deref() == Some("Always")
}

/// Upstream `kubecontainer.HasAnyRegularContainerStarted`: any app
/// container is running, terminated, or waiting to restart after a run.
#[must_use]
pub fn any_regular_container_started(input: &PodStatusInput) -> bool {
    input.app.iter().any(|v| {
        v.previous.is_some()
            || v.current.as_ref().is_some_and(|c| {
                matches!(
                    c.state,
                    ContainerRunState::Running | ContainerRunState::Exited
                )
            })
    })
}

/// Upstream `getPhase` (`kubelet_pods.go`), evaluated over the generated
/// container statuses exactly like the kubelet does, plus the
/// `TerminatePod` rule (a terminated pod never reports a non-terminal
/// phase) and sticky terminal phases (a recorded `Succeeded` / `Failed`
/// never goes back).
#[must_use]
pub fn compute_phase(pod: &v1::Pod, input: &PodStatusInput) -> &'static str {
    compute_phase_with_status(pod, &pod.status, input)
}

/// Like [`compute_phase`], reading previous status fields from `prev_status`
/// instead of `pod.status` so callers never have to clone `v1::Pod`.
#[must_use]
pub(crate) fn compute_phase_with_status(
    pod: &v1::Pod,
    prev_status: &v1::PodStatus,
    input: &PodStatusInput,
) -> &'static str {
    if input.failed.is_some() {
        return "Failed";
    }
    match prev_status.phase.as_str() {
        "Succeeded" => return "Succeeded",
        "Failed" => return "Failed",
        _ => {}
    }
    // F340-R5-6: upstream `failedInitializationNotRestartable`, decided by
    // the kubelet itself (never by a rule over the rendered 137).
    if input.init.iter().any(|v| v.decided_failed && !v.sidecar) {
        return "Failed";
    }
    // The same generated statuses as [`reconcile`], built straight into the
    // `(sidecar, status)` pairs `get_phase` reads (one allocation).
    let mut init: Vec<(bool, v1::ContainerStatus)> = input
        .init
        .iter()
        .map(|v| {
            (
                v.sidecar,
                init_container_status(v, "PodInitializing", Previous::init(pod, prev_status, v)),
            )
        })
        .collect();
    infer_completed_init(input, init.iter_mut().map(|(_, st)| st));
    let init_done = all_init_done(input, init.iter().map(|(_, st)| st), false);
    let app_default = if init_done {
        "ContainerCreating"
    } else {
        "PodInitializing"
    };
    let restarting = |v: &ContainerView, st: &mut v1::ContainerStatus| {
        // A runtime Unknown following Running has an API termination.
        // SyncPod checks that phase before the runtime can select a
        // replacement (kubelet_pods.go:2415-2435, kubelet.go:2121-2124).
        let unknown_exit = st.state.terminated.is_some()
            && v.current
                .as_ref()
                .is_some_and(|c| c.state == ContainerRunState::Unknown);
        if v.restart_pending && !input.terminating && !unknown_exit {
            st.state = v1::ContainerState {
                running: Some(Box::default()),
                ..v1::ContainerState::default()
            };
        }
    };
    for (v, (_, st)) in input.init.iter().zip(&mut init) {
        restarting(v, st);
    }
    let app: Vec<_> = input
        .app
        .iter()
        .map(|v| {
            let mut st = container_status(
                v,
                app_default,
                Previous::app(pod, prev_status, v, input.terminating),
            );
            restarting(v, &mut st);
            (v.decided_failed, st)
        })
        .collect();
    let phase = get_phase(
        pod,
        &init,
        &app,
        input.terminating,
        any_regular_container_started(input),
        PhaseSource::Reconciled,
    );
    if input.terminating && !is_terminal_phase(phase) {
        // Upstream `statusManager.TerminatePod`.
        return "Failed";
    }
    phase
}

/// Upstream message of the regular-init completion inference
/// (`kubelet_pods.go:2766-2768`).
pub const MESSAGE_INIT_INFERRED_COMPLETE: &str = "Unable to get init container status from container runtime and pod has been initialized, treat it as exited normally";

/// The API container statuses generated from the runtime observation and
/// the previous API status (upstream `convertToAPIContainerStatuses` for the
/// init and app lists), shared by the phase and the status so both always
/// see the same statuses.
struct Reconciled {
    init: Vec<v1::ContainerStatus>,
    app: Vec<v1::ContainerStatus>,
    /// Every init container is done (or a regular container started):
    /// app containers wait in `ContainerCreating`, not `PodInitializing`.
    init_done: bool,
}

/// `true` when a container's generated status completed with exit 0
/// (upstream `isInitContainerInitialized` for a regular init container).
fn init_succeeded(st: &v1::ContainerStatus) -> bool {
    st.state
        .terminated
        .as_ref()
        .is_some_and(|t| t.exit_code == 0)
}

/// Builds [`Reconciled`]. `terminal`: the phase is already known terminal
/// (a stopped sidecar then no longer holds initialization back).
fn reconcile(
    pod: &v1::Pod,
    prev_status: &v1::PodStatus,
    input: &PodStatusInput,
    terminal: bool,
) -> Reconciled {
    let mut init: Vec<v1::ContainerStatus> = input
        .init
        .iter()
        .map(|v| {
            let prev = Previous {
                terminating: input.terminating,
                ..Previous::init(pod, prev_status, v)
            };
            init_container_status(v, "PodInitializing", prev)
        })
        .collect();
    infer_completed_init(input, init.iter_mut());
    let init_done = all_init_done(input, init.iter(), terminal);
    let app = app_statuses(pod, prev_status, input, init_done);
    Reconciled {
        init,
        app,
        init_done,
    }
}

/// F-330 (upstream `kubelet_pods.go:2763-2775`): a regular init container
/// the runtime no longer has, while a regular container was created
/// (upstream `HasAnyRegularContainerCreated`: a created, running or exited
/// regular container), completed: never a failed or pending initialization
/// (which would stop a healthy app under `restartPolicy: Never`). Upstream
/// `prober_manager.UpdatePodStatus` then reports it ready. `init`: the
/// generated init statuses, in spec order.
fn infer_completed_init<'a>(
    input: &PodStatusInput,
    init: impl Iterator<Item = &'a mut v1::ContainerStatus>,
) {
    let app_created = input.app.iter().any(|v| {
        v.current.as_ref().is_some_and(|c| {
            matches!(
                c.state,
                ContainerRunState::Created | ContainerRunState::Running | ContainerRunState::Exited
            )
        })
    });
    if !app_created {
        return;
    }
    for (v, st) in input.init.iter().zip(init) {
        if !v.sidecar && !v.decided_failed && v.current.is_none() && st.state.waiting.is_some() {
            st.state = v1::ContainerState {
                terminated: Some(Box::new(v1::ContainerStateTerminated {
                    exit_code: 0,
                    reason: "Completed".to_owned(),
                    message: MESSAGE_INIT_INFERRED_COMPLETE.to_owned(),
                    ..v1::ContainerStateTerminated::default()
                })),
                ..v1::ContainerState::default()
            };
            st.ready = true;
        }
    }
}

/// Every init container is done by its generated status (a sidecar once
/// started, or once the phase is `terminal`), or a regular container
/// started: app containers then wait in `ContainerCreating`.
fn all_init_done<'a>(
    input: &PodStatusInput,
    mut init: impl Iterator<Item = &'a v1::ContainerStatus>,
    terminal: bool,
) -> bool {
    any_regular_container_started(input)
        || input.init.iter().all(|v| {
            let st = init.next();
            if v.sidecar {
                v.started || terminal
            } else {
                st.is_some_and(init_succeeded)
            }
        })
}

/// The generated app container statuses.
fn app_statuses(
    pod: &v1::Pod,
    prev_status: &v1::PodStatus,
    input: &PodStatusInput,
    init_done: bool,
) -> Vec<v1::ContainerStatus> {
    let app_default = if init_done {
        "ContainerCreating"
    } else {
        "PodInitializing"
    };
    input
        .app
        .iter()
        .map(|v| {
            container_status(
                v,
                app_default,
                Previous::app(pod, prev_status, v, input.terminating),
            )
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PhaseSource {
    Reconciled,
    /// Before full-wipe replay, upstream evaluates the folded API codes.
    EmptyRuntime,
}

/// Match the worker's exit decision. A status synthesized for an unknown
/// attempt carries no payload exit code for a restart rule to match.
fn restartable(
    pod: &v1::Pod,
    name: &str,
    exit: &v1::ContainerStateTerminated,
    source: PhaseSource,
) -> bool {
    let policy = restart_policy(pod);
    pod.spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten())
        .find(|c| c.name == name)
        .map_or_else(
            || crate::lifecycle::should_restart(policy, exit.exit_code),
            |c| {
                if exit.reason == REASON_RESTARTING_ALL {
                    true
                } else if source == PhaseSource::Reconciled && exit.reason == REASON_STATUS_UNKNOWN
                {
                    crate::lifecycle::restarts_on_failure(c, policy)
                } else {
                    crate::lifecycle::container_should_restart(c, &pod.spec, exit.exit_code)
                }
            },
        )
}

/// The regular init container half of [`get_phase`] (upstream
/// `pendingRegularInitContainers`, `failedInitializationNotRestartable`).
fn regular_init_counts(
    pod: &v1::Pod,
    init: &[(bool, v1::ContainerStatus)],
    source: PhaseSource,
) -> (u32, u32) {
    let (mut pending, mut failed_not_restartable) = (0u32, 0u32);
    for (_, s) in init.iter().filter(|(sidecar, _)| !*sidecar) {
        let failed = if s.state.running.is_some() {
            pending += 1;
            None
        } else if let Some(t) = &s.state.terminated {
            (t.exit_code != 0).then_some(t.as_ref())
        } else if s.state.waiting.is_some() {
            match &s.last_state.terminated {
                Some(t) => (t.exit_code != 0).then_some(t.as_ref()),
                None => {
                    pending += 1;
                    None
                }
            }
        } else {
            pending += 1;
            None
        };
        if failed.is_some_and(|exit| !restartable(pod, &s.name, exit, source)) {
            failed_not_restartable += 1;
        }
    }
    (pending, failed_not_restartable)
}

/// Literal port of upstream `getPhase` over API container statuses
/// (v1.37.3, `ContainerRestartRules` on: per-container restart policies
/// decide which stopped containers are restartable).
fn get_phase(
    pod: &v1::Pod,
    init: &[(bool, v1::ContainerStatus)],
    app: &[(bool, v1::ContainerStatus)],
    pod_is_terminal: bool,
    regular_started: bool,
    source: PhaseSource,
) -> &'static str {
    let (mut pending_initialization, failed_not_restartable) =
        regular_init_counts(pod, init, source);
    let (mut unknown, mut running, mut waiting, mut stopped, mut succeeded) =
        (0u32, 0u32, 0u32, 0u32, 0u32);
    for (_, s) in init.iter().filter(|(sidecar, _)| *sidecar) {
        if s.state.running.is_some() {
            if s.started != Some(true) {
                pending_initialization += 1;
            }
            running += 1;
        } else if s.state.terminated.is_some() {
            // Terminated sidecars do not count towards the phase.
        } else if s.state.waiting.is_some() {
            if s.last_state.terminated.is_none() {
                pending_initialization += 1;
                waiting += 1;
            }
        } else {
            pending_initialization += 1;
            unknown += 1;
        }
    }
    let mut stopped_not_restartable = 0u32;
    for (final_failure, s) in app {
        if *final_failure {
            stopped += 1;
            stopped_not_restartable += 1;
        } else if s.state.running.is_some() {
            running += 1;
        } else if let Some(t) = &s.state.terminated {
            stopped += 1;
            if !restartable(pod, &s.name, t, source) {
                stopped_not_restartable += 1;
            }
            if t.exit_code == 0 {
                succeeded += 1;
            }
        } else if s.state.waiting.is_some() {
            if let Some(t) = &s.last_state.terminated {
                stopped += 1;
                if !restartable(pod, &s.name, t, source) {
                    stopped_not_restartable += 1;
                }
            } else {
                waiting += 1;
            }
        } else {
            unknown += 1;
        }
    }
    if failed_not_restartable > 0 {
        return "Failed";
    }
    if (pending_initialization > 0 && !regular_started) || waiting > 0 {
        return "Pending";
    }
    if running > 0 && unknown == 0 {
        return "Running";
    }
    if running == 0 && stopped > 0 && unknown == 0 {
        if pod_is_terminal {
            return if stopped == succeeded {
                "Succeeded"
            } else {
                "Failed"
            };
        }
        if stopped != stopped_not_restartable {
            return "Running";
        }
        return if stopped == succeeded {
            "Succeeded"
        } else {
            "Failed"
        };
    }
    "Pending"
}

/// F-340 full wipe (user decision, rc17 2026-12-14): the phase upstream
/// `generateAPIPodStatus` computes for `pod` while the runtime holds none
/// of its containers — each published status folded exactly as
/// [`missing_container_status`] folds it (a terminated status is kept; a
/// running one turns `waiting` with `lastState` 137 /
/// [`MESSAGE_MISSING_WAS_RUNNING`]). Upstream `SyncPod` returns before
/// `computePodActions` when that phase is terminal (kubelet.go:2121-2124):
/// nothing is started again then.
#[must_use]
pub fn phase_over_empty_runtime(pod: &v1::Pod) -> &'static str {
    let fold = |name: &str, published: &[v1::ContainerStatus]| -> v1::ContainerStatus {
        let mut st = v1::ContainerStatus {
            name: name.to_owned(),
            state: waiting_state("ContainerCreating", ""),
            ..v1::ContainerStatus::default()
        };
        if let Some(old) = published.iter().find(|s| s.name == name) {
            if old.state.terminated.is_some() {
                return old.clone();
            }
            st.restart_count = old.restart_count;
            st.last_state = old.last_state.clone();
            if old.state.running.is_some() && st.last_state.terminated.is_none() {
                st.last_state.terminated = Some(Box::new(v1::ContainerStateTerminated {
                    exit_code: 137,
                    reason: REASON_STATUS_UNKNOWN.to_owned(),
                    message: MESSAGE_MISSING_WAS_RUNNING.to_owned(),
                    ..v1::ContainerStateTerminated::default()
                }));
            }
        }
        st
    };
    let init: Vec<(bool, v1::ContainerStatus)> = pod
        .spec
        .init_containers
        .iter()
        .map(|c| {
            (
                is_sidecar(c),
                fold(&c.name, &pod.status.init_container_statuses),
            )
        })
        .collect();
    let app: Vec<(bool, v1::ContainerStatus)> = pod
        .spec
        .containers
        .iter()
        .flatten()
        .map(|c| (false, fold(&c.name, &pod.status.container_statuses)))
        .collect();
    get_phase(pod, &init, &app, false, false, PhaseSource::EmptyRuntime)
}

/// Upstream `computePodActions` (`keepCount == 0`): every regular container
/// has terminated and none will be restarted under the pod's restart
/// policy, so the pod is killed — including still-running sidecars, which
/// must never keep a finished Job pod alive.
#[must_use]
pub fn regular_containers_done(pod: &v1::Pod, status: &v1::PodStatus) -> bool {
    // Once terminal, a missing app with a retained lastState has no
    // future launch. Before that, only the worker can decide its loss.
    regular_containers_done_with(pod, status, |s| {
        (status.phase == "Failed"
            && s.state.waiting.is_some()
            && s.container_id.is_empty()
            && s.last_state.terminated.is_some())
        .then_some(true)
    })
}

/// A worker decision on the current attempt takes precedence over the
/// rendered exit, which may belong to a predecessor. Without that evidence
/// use the ordinary status-only restart rule.
pub(crate) fn regular_containers_done_with(
    pod: &v1::Pod,
    status: &v1::PodStatus,
    completion: impl Fn(&v1::ContainerStatus) -> Option<bool>,
) -> bool {
    let spec_len = pod.spec.containers.as_ref().map_or(0, Vec::len);
    spec_len > 0
        && status.container_statuses.len() == spec_len
        && status.container_statuses.iter().all(|s| {
            if s.state.running.is_some() {
                return false;
            }
            if let Some(done) = completion(s) {
                return done;
            }
            let missing = s.state.waiting.is_some() && s.container_id.is_empty();
            s.state
                .terminated
                .as_deref()
                .or_else(|| {
                    s.last_state
                        .terminated
                        .as_deref()
                        .filter(|t| missing && t.reason == REASON_STATUS_UNKNOWN)
                })
                .is_some_and(|t| !restartable(pod, &s.name, t, PhaseSource::Reconciled))
        })
}

/// `true` for `Succeeded` / `Failed`.
#[must_use]
pub fn is_terminal_phase(phase: &str) -> bool {
    phase == "Succeeded" || phase == "Failed"
}

fn terminated(c: &ContainerInfo, message: &str) -> v1::ContainerStateTerminated {
    let exit = c.exit.clone().unwrap_or(crate::runtime::ContainerExit {
        code: 137,
        signal: 0,
        reason: "ContainerStatusUnknown".to_owned(),
        finished_ns: 0,
    });
    v1::ContainerStateTerminated {
        exit_code: exit.code,
        signal: exit.signal,
        reason: exit.reason,
        message: message.to_owned(),
        started_at: ns_to_time(c.started_ns),
        finished_at: ns_to_time(exit.finished_ns),
        container_id: format!("{CONTAINER_ID_PREFIX}{}", c.id),
    }
}

fn waiting_state(reason: &str, message: &str) -> v1::ContainerState {
    v1::ContainerState {
        waiting: Some(Box::new(v1::ContainerStateWaiting {
            reason: reason.to_owned(),
            message: message.to_owned(),
        })),
        ..v1::ContainerState::default()
    }
}

/// F-292 (upstream `convertToAPIContainerStatuses`, KEP-3857): one
/// `volumeMounts[]` status entry per spec `volumeMounts` entry (name, mount
/// path, `readOnly` as asked). A read-only mount reports
/// `recursiveReadOnly: Enabled` when it resolves recursive on this runtime
/// handler ([`crate::volumes::resolve_recursive_read_only`]) and `Disabled`
/// otherwise (also when it cannot be resolved: such a container is never
/// created); a writable mount reports none.
#[must_use]
pub fn volume_mount_statuses(
    c: &v1::Container,
    supports_recursive_read_only: bool,
) -> Vec<v1::VolumeMountStatus> {
    c.volume_mounts
        .iter()
        .map(|vm| v1::VolumeMountStatus {
            name: vm.name.clone(),
            mount_path: vm.mount_path.clone(),
            read_only: vm.read_only,
            recursive_read_only: vm.read_only.then(|| {
                let rro =
                    crate::volumes::resolve_recursive_read_only(vm, supports_recursive_read_only)
                        .unwrap_or(false);
                if rro { "Enabled" } else { "Disabled" }.to_owned()
            }),
            volume_status: None,
        })
        .collect()
}

/// Upstream `kubecontainer.ContainerReasonStatusUnknown`.
pub const REASON_STATUS_UNKNOWN: &str = "ContainerStatusUnknown";

/// Upstream container termination / waiting reason for `RestartAllContainersOnContainerExits`.
pub const REASON_RESTARTING_ALL: &str = "RestartingAllContainers";

/// Upstream `v1.AllContainersRestarting` pod condition type.
pub const ALL_CONTAINERS_RESTARTING_CONDITION: &str = "AllContainersRestarting";

/// Upstream `lastState.terminated.message` of a container the runtime no
/// longer lists although its previous status was `running`
/// (`pkg/kubelet/kubelet_pods.go:2670`, two spaces included).
pub const MESSAGE_MISSING_WAS_RUNNING: &str = "The container could not be located when the pod was deleted.  The container used to be Running";

/// Upstream `state.terminated.message` of a container the runtime lists in
/// an UNKNOWN state although its previous status was `running`
/// (`pkg/kubelet/kubelet_pods.go:2431`).
pub const MESSAGE_UNKNOWN_WAS_RUNNING: &str =
    "The container could not be located when the pod was terminated";

/// The previous API status of one container (upstream `oldStatuses`, from
/// `pod.status`) for a missing container, and whether deletion precludes
/// a pending restart.
#[derive(Clone, Copy)]
struct Previous<'a> {
    old: Option<&'a v1::ContainerStatus>,
    deleting: bool,
    /// The pod is terminating: no restart is owed any more (F-330 r3).
    terminating: bool,
}

impl<'a> Previous<'a> {
    fn find(pod: &v1::Pod, list: &'a [v1::ContainerStatus], v: &ContainerView) -> Self {
        Self {
            old: list.iter().find(|s| s.name == v.name),
            deleting: pod.metadata.deletion_timestamp.is_some(),
            terminating: false,
        }
    }

    fn init(pod: &v1::Pod, status: &'a v1::PodStatus, v: &ContainerView) -> Self {
        Self::find(pod, &status.init_container_statuses, v)
    }

    fn app(pod: &v1::Pod, status: &'a v1::PodStatus, v: &ContainerView, terminating: bool) -> Self {
        Self {
            terminating,
            ..Self::find(pod, &status.container_statuses, v)
        }
    }

    fn ephemeral(pod: &v1::Pod, status: &'a v1::PodStatus, v: &ContainerView) -> Self {
        Self::find(pod, &status.ephemeral_container_statuses, v)
    }
}

fn init_container_status(
    v: &ContainerView,
    default_waiting: &str,
    prev: Previous<'_>,
) -> v1::ContainerStatus {
    container_status_inner(v, default_waiting, true, prev)
}

fn container_status(
    v: &ContainerView,
    default_waiting: &str,
    prev: Previous<'_>,
) -> v1::ContainerStatus {
    container_status_inner(v, default_waiting, false, prev)
}

/// F-330: the status of a container the runtime does not list at all
/// (no incarnation), folded with its previous API status exactly like
/// upstream `convertToAPIContainerStatuses` (`pkg/kubelet/kubelet_pods.go`,
/// v1.37.3):
///
/// * previously `terminated`: the previous status is kept whole (`:2583-2585`),
///   container ID included; a restart reason chosen by the worker (upstream
///   `reasonCache`, `:2778-2800`) moves it to `lastState`;
/// * otherwise the default `waiting` state (no container ID, spec image)
///   with the previous `restartCount` and `lastState` (`:2586-2589`), and —
///   when it was `running` and has no recorded termination (`:2642-2664`) —
///   `lastState.terminated` = `ContainerStatusUnknown` / exit code 137 /
///   [`MESSAGE_MISSING_WAS_RUNNING`] (`:2668-2672`), with `restartCount + 1`
///   unless the pod is being deleted (`:2674-2677`). [`get_phase`] then counts
///   it as stopped (`:1812-1814`): `Running` under `Always` / `OnFailure`,
///   `Failed` under `Never` once no container runs.
///
/// A container the runtime does list never reaches this: its runtime state
/// (running included) is reported as observed.
fn missing_container_status(
    mut st: v1::ContainerStatus,
    v: &ContainerView,
    default_waiting: &str,
    regular_init: bool,
    prev: Previous<'_>,
) -> v1::ContainerStatus {
    // Upstream `ShouldContainerBeRestarted`: never once deleted.
    let reason = v.waiting.clone().filter(|_| !prev.deleting);
    match prev.old {
        Some(old) if old.state.terminated.is_some() => {
            let mut kept = old.clone();
            if let Some((r, m)) = reason {
                kept.last_state = std::mem::take(&mut kept.state);
                kept.state = waiting_state(&r, &m);
            }
            // Upstream `prober_manager.UpdatePodStatus`: never started while
            // not running; a regular init container that exited 0 is ready.
            kept.started = Some(false);
            if regular_init
                && kept
                    .state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 0)
            {
                kept.ready = true;
            }
            return kept;
        }
        Some(old) => {
            st.restart_count = old.restart_count;
            st.last_state = old.last_state.clone();
            if old.state.running.is_some() && st.last_state.terminated.is_none() {
                st.last_state.terminated = Some(Box::new(v1::ContainerStateTerminated {
                    exit_code: 137,
                    reason: REASON_STATUS_UNKNOWN.to_owned(),
                    message: MESSAGE_MISSING_WAS_RUNNING.to_owned(),
                    ..v1::ContainerStateTerminated::default()
                }));
                if !prev.deleting {
                    st.restart_count = st.restart_count.saturating_add(1);
                }
            }
        }
        None => {}
    }
    let (r, m) = reason.unwrap_or_else(|| (default_waiting.to_owned(), String::new()));
    st.state = waiting_state(&r, &m);
    st.started = Some(false);
    st
}

fn apply_unknown_container_state(
    st: &mut v1::ContainerStatus,
    v: &ContainerView,
    regular_init: bool,
    prev: Previous<'_>,
) {
    let was_running = prev.old.filter(|o| o.state.running.is_some());
    if let Some(old) = was_running {
        let term = v1::ContainerState {
            terminated: Some(Box::new(v1::ContainerStateTerminated {
                exit_code: 137,
                reason: REASON_STATUS_UNKNOWN.to_owned(),
                message: MESSAGE_UNKNOWN_WAS_RUNNING.to_owned(),
                ..v1::ContainerStateTerminated::default()
            })),
            ..v1::ContainerState::default()
        };
        st.restart_count = old.restart_count.saturating_add(1);
        if let Some((r, m)) = &v.waiting {
            st.last_state = term;
            st.state = waiting_state(r, m);
        } else {
            st.state = term;
        }
    } else if let Some(old) = prev.old.filter(|o| {
        o.state.terminated.is_some()
            && (o.container_id.is_empty() || o.container_id == st.container_id)
    }) {
        // Preserve an already-recorded termination for this same incarnation
        // (e.g. a prior Running -> ContainerStatusUnknown fold before teardown
        // finished) so a follow-up status write never regresses to Waiting and
        // fails `check_container_state_transition`.
        st.restart_count = old.restart_count;
        if let Some((r, m)) = &v.waiting {
            st.last_state = old.state.clone();
            st.state = waiting_state(r, m);
        } else {
            st.state = old.state.clone();
            st.last_state = old.last_state.clone();
            if regular_init
                && st
                    .state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 0)
            {
                st.ready = true;
            }
        }
    } else {
        let (r, m) = v.waiting.clone().unwrap_or_default();
        st.state = waiting_state(&r, &m);
    }
    st.started = Some(false);
}

fn container_status_inner(
    v: &ContainerView,
    default_waiting: &str,
    is_init: bool,
    prev: Previous<'_>,
) -> v1::ContainerStatus {
    let regular_init = is_init && !v.sidecar;
    let mut st = v1::ContainerStatus {
        allocated_resources: v.allocated.clone(),
        allocated_resources_status: v.resource_health.clone(),
        name: v.name.clone(),
        image: v.started_image.clone().unwrap_or_else(|| v.image.clone()),
        image_id: v.image_id.clone(),
        volume_mounts: v.volume_mounts.clone(),
        ..v1::ContainerStatus::default()
    };
    if let Some(t) = &v.last_state_carried {
        st.last_state = v1::ContainerState {
            terminated: Some(Box::new(t.clone())),
            ..v1::ContainerState::default()
        };
    } else if let Some(prev) = &v.previous {
        if prev.state == ContainerRunState::Exited {
            st.last_state = v1::ContainerState {
                terminated: Some(Box::new(terminated(prev, &v.previous_message))),
                ..v1::ContainerState::default()
            };
        }
    }
    match &v.current {
        None => return missing_container_status(st, v, default_waiting, regular_init, prev),
        Some(c) => {
            st.restart_count = i32::try_from(c.attempt).unwrap_or(i32::MAX);
            st.container_id = format!("{CONTAINER_ID_PREFIX}{}", c.id);
            st.user = v.user.clone().map(Box::new);
            match c.state {
                ContainerRunState::Running => {
                    st.state = v1::ContainerState {
                        running: Some(Box::new(v1::ContainerStateRunning {
                            started_at: ns_to_time(c.started_ns),
                        })),
                        ..v1::ContainerState::default()
                    };
                    if regular_init {
                        // Upstream `prober_manager.UpdatePodStatus`: a
                        // running regular (non-restartable) init container
                        // is started (`isContainerStarted`: running, and it
                        // can have no startup probe) but never ready while
                        // running; it turns ready only on a zero exit.
                        st.started = Some(true);
                        st.ready = false;
                    } else {
                        st.started = Some(v.started);
                        st.ready = v.ready;
                    }
                    st.resources = v.resources.clone().map(Box::new);
                }
                ContainerRunState::Exited => {
                    let term = v
                        .current_carried
                        .clone()
                        .unwrap_or_else(|| terminated(c, &v.current_message));
                    // F340-R6-6: a cached setup error must not hide a
                    // final exit. Only an outstanding restart can move an
                    // app's termination into lastState.
                    let waiting = v.waiting.as_ref().filter(|_| {
                        is_init || (v.restart_pending && !prev.deleting && !prev.terminating)
                    });
                    if let Some((r, m)) = waiting {
                        // Restart pending (back-off): Waiting + lastState = this exit.
                        st.state = waiting_state(r, m);
                        st.last_state = v1::ContainerState {
                            terminated: Some(Box::new(term)),
                            ..v1::ContainerState::default()
                        };
                        st.ready = false;
                    } else {
                        st.state = v1::ContainerState {
                            terminated: Some(Box::new(term)),
                            ..v1::ContainerState::default()
                        };
                        // Upstream `kubelet_pods.go`: a regular init container is
                        // reported `ready: true` once it terminates with exitCode 0.
                        st.ready = regular_init && c.succeeded();
                    }
                    st.started = Some(false);
                }
                ContainerRunState::Created => {
                    let (r, m) = v
                        .waiting
                        .clone()
                        .unwrap_or_else(|| ("ContainerCreating".to_owned(), String::new()));
                    st.state = waiting_state(&r, &m);
                    st.started = Some(false);
                }
                // Upstream `convertContainerStatus`: an unknown runtime
                // state whose previous status was `running` is terminated
                // 137 / `ContainerStatusUnknown` /
                // [`MESSAGE_UNKNOWN_WAS_RUNNING`] with the previous
                // `restartCount + 1` (`kubelet_pods.go:2415-2435`), moved to
                // `lastState` by a pending restart (`:2777-2800`); any other
                // unknown state collapses to `waiting` (never a completed
                // init container).
                ContainerRunState::Unknown => {
                    apply_unknown_container_state(&mut st, v, regular_init, prev);
                }
            }
        }
    }
    st
}

fn names(vs: &[&ContainerView]) -> String {
    let n: Vec<&str> = vs.iter().map(|v| v.name.as_str()).collect();
    format!("[{}]", n.join(" "))
}

/// Advance `observedGeneration` on graceful deletion from the latest local
/// observation without waiting for the kill path's runtime listing.
///
/// Upstream `SyncTerminatingPod` (`pkg/kubelet/kubelet.go:2362-2366`) never
/// forces `Ready` / `ContainersReady` / `containerStatuses[].ready` to `false`
/// on `deletionTimestamp` — running containers keep their serving readiness
/// (whether probed or unprobed) so the `EndpointSlice` controller emits
/// `{ready: false, serving: true, terminating: true}` for KEP-1669 fallback
/// routing until a probe fails or the container actually stops.
#[cfg(test)]
pub(crate) fn graceful_deletion_status(pod: &v1::Pod) -> Option<v1::PodStatus> {
    graceful_deletion_status_for(pod.metadata.generation, &pod.status)
}

pub(crate) fn graceful_deletion_status_for(
    generation: i64,
    prev_status: &v1::PodStatus,
) -> Option<v1::PodStatus> {
    if prev_status.phase.is_empty()
        || is_terminal_phase(&prev_status.phase)
        || generation == 0
        || prev_status.observed_generation == generation
    {
        return None;
    }
    let mut status = prev_status.clone();
    status.observed_generation = generation;
    for c in &mut status.conditions {
        if kubelet_owned_condition(&c.type_) || c.type_ == "PodScheduled" {
            c.observed_generation = generation;
        }
    }
    Some(status)
}

fn condition(ty: &str, ok: bool, reason: &str, message: &str) -> v1::PodCondition {
    v1::PodCondition {
        type_: ty.to_owned(),
        status: if ok { "True" } else { "False" }.to_owned(),
        reason: if ok { String::new() } else { reason.to_owned() },
        message: if ok {
            String::new()
        } else {
            message.to_owned()
        },
        ..v1::PodCondition::default()
    }
}

/// Upstream QoS class (delegates to the API's shared `compute_pod_qos`).
#[must_use]
pub fn qos_class(pod: &v1::Pod) -> &'static str {
    rk_api_core::validation::compute_pod_qos(&pod.spec)
}

/// Gate lists up to this length are checked by scanning the previous
/// conditions per gate (`<= 4 x conditions`, no allocation).
const LINEAR_READINESS_GATES: usize = 4;

/// A condition type the kubelet computes itself (everything else is foreign:
/// scheduler, readiness gates, controllers): the upstream ones, resize, and
/// F-340's [`HISTORY_CONDITION`].
pub(crate) fn kubelet_owned_condition(ty: &str) -> bool {
    KUBELET_CONDITIONS.contains(&ty)
        || RESIZE_CONDITIONS.contains(&ty)
        || ty == HISTORY_CONDITION
        || ty == ALL_CONTAINERS_RESTARTING_CONDITION
}

/// `ContainersReady` and `Ready` of a non-terminal pod from the container
/// readiness in `status` (upstream `GenerateContainersReadyCondition` /
/// `GeneratePodReadyCondition`, `status/generate.go:124-160`), in the same
/// shape [`pod_conditions`] generates them; `lastTransitionTime` is left
/// to the caller. Readiness gates are read from `foreign` only (the
/// authoritative foreign conditions): a missing gate is unsatisfied.
fn readiness_conditions(
    pod: &v1::Pod,
    status: &v1::PodStatus,
    foreign: &[v1::PodCondition],
) -> [v1::PodCondition; 2] {
    let ready =
        |name: &str, list: &[v1::ContainerStatus]| list.iter().any(|s| s.name == name && s.ready);
    let unready: Vec<&str> = pod
        .spec
        .containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|c| !ready(&c.name, &status.container_statuses))
        .chain(
            pod.spec
                .init_containers
                .iter()
                .filter(|c| is_sidecar(c) && !ready(&c.name, &status.init_container_statuses)),
        )
        .map(|c| c.name.as_str())
        .collect();
    let initialized = status
        .conditions
        .iter()
        .any(|c| c.type_ == "Initialized" && c.status == "True");
    let containers_ready = unready.is_empty() && initialized;
    let msg = format!("containers with unready status: [{}]", unready.join(" "));
    let gate_true = |ty: &str| foreign.iter().any(|c| c.type_ == ty && c.status == "True");
    let gates_ok = pod
        .spec
        .readiness_gates
        .iter()
        .all(|g| gate_true(&g.condition_type));
    let generation = pod.metadata.generation;
    let mut cr = condition(
        "ContainersReady",
        containers_ready,
        "ContainersNotReady",
        &msg,
    );
    let mut r = if containers_ready && !gates_ok {
        condition(
            "Ready",
            false,
            "ReadinessGatesNotReady",
            "the status of pod readiness gate is not \"True\"",
        )
    } else {
        condition("Ready", containers_ready, "ContainersNotReady", &msg)
    };
    cr.observed_generation = generation;
    r.observed_generation = generation;
    [cr, r]
}

/// `Ready` of a merged status whose containers are ready, re-evaluated
/// against the readiness gates in its (merged) conditions: `True` when
/// every gate is `True`, else `ReadinessGatesNotReady` (upstream
/// `GeneratePodReadyCondition`). A pod whose containers are not ready, or
/// without gates, is left as computed.
fn reevaluate_ready_gates(gates: &[v1::PodReadinessGate], status: &mut v1::PodStatus, now: Time) {
    if gates.is_empty() || is_terminal_phase(&status.phase) {
        return;
    }
    let is_true = |ty: &str| {
        status
            .conditions
            .iter()
            .any(|c| c.type_ == ty && c.status == "True")
    };
    if !is_true("ContainersReady") {
        return;
    }
    let gates_ok = gates.iter().all(|g| is_true(&g.condition_type));
    let want = if gates_ok {
        condition("Ready", true, "", "")
    } else {
        condition(
            "Ready",
            false,
            "ReadinessGatesNotReady",
            "the status of pod readiness gate is not \"True\"",
        )
    };
    let Some(ready) = status.conditions.iter_mut().find(|c| c.type_ == "Ready") else {
        return;
    };
    if ready.status != want.status || ready.reason != want.reason {
        let generation = ready.observed_generation;
        let changed = ready.status != want.status;
        let since = ready.last_transition_time;
        *ready = want;
        ready.observed_generation = generation;
        ready.last_transition_time = if changed { now } else { since };
    }
}

/// Upstream readiness gates: every `spec.readinessGates[].conditionType` has
/// a `True` condition of that type in `pod.status` (an empty list passes).
/// O(gates + conditions): longer gate lists probe a set of the `True`
/// condition types built in one pass instead of rescanning per gate.
fn readiness_gates_ok(pod: &v1::Pod, prev_status: &v1::PodStatus) -> bool {
    let gates = &pod.spec.readiness_gates;
    let prev = &prev_status.conditions;
    if gates.len() <= LINEAR_READINESS_GATES {
        return gates.iter().all(|g| {
            prev.iter().any(|c| {
                cond_scan_step();
                c.type_ == g.condition_type && c.status == "True"
            })
        });
    }
    let true_types: HashSet<&str> = prev
        .iter()
        .filter(|c| {
            cond_scan_step();
            c.status == "True"
        })
        .map(|c| c.type_.as_str())
        .collect();
    gates.iter().all(|g| {
        cond_scan_step();
        true_types.contains(g.condition_type.as_str())
    })
}

/// Kubelet-owned conditions (stable `lastTransitionTime`) plus foreign ones.
/// Sets `clock_read` when `now` was used for any `lastTransitionTime`.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn pod_conditions(
    pod: &v1::Pod,
    prev_status: &v1::PodStatus,
    input: &PodStatusInput,
    (init_statuses, app_statuses): (&[v1::ContainerStatus], &[v1::ContainerStatus]),
    terminal: bool,
    init_done: bool,
    now: SystemTime,
    clock_read: &mut bool,
) -> Vec<v1::PodCondition> {
    // Upstream `GeneratePodInitializedCondition`: once any regular container
    // started (`HasAnyRegularContainerStarted` over the generated statuses),
    // a restarting sidecar never flips `Initialized` back. F-330: a regular
    // init container is complete by its generated status (also one the
    // runtime collected), never only by the runtime view.
    let regular_started = any_regular_container_started(input)
        || app_statuses
            .iter()
            .any(|s| s.state.running.is_some() || s.state.terminated.is_some());
    let incomplete: Vec<&ContainerView> = input
        .init
        .iter()
        .zip(init_statuses)
        .filter(|(v, st)| {
            if regular_started {
                false
            } else if v.sidecar {
                !v.started
            } else {
                !init_succeeded(st)
            }
        })
        .map(|(v, _)| v)
        .collect();
    let unready: Vec<&ContainerView> = input
        .app
        .iter()
        .chain(input.init.iter().filter(|v| v.sidecar))
        .filter(|v| !v.ready)
        .collect();

    let mut conds = vec![condition(
        "PodReadyToStartContainers",
        input.sandbox_ready && !terminal,
        "",
        "",
    )];
    let init_msg = format!("containers with incomplete status: {}", names(&incomplete));
    if terminal {
        // Upstream `GeneratePodInitializedCondition`: a Failed pod whose init
        // containers never finished reports `ContainersNotInitialized`, never
        // `PodCompleted`.
        conds.push(condition(
            "Initialized",
            incomplete.is_empty(),
            "ContainersNotInitialized",
            &init_msg,
        ));
        let pod_succeeded = init_done
            && input.failed.is_none()
            && !app_statuses.is_empty()
            && app_statuses.iter().all(init_succeeded);
        if pod_succeeded {
            conds.push(condition("ContainersReady", false, "PodCompleted", ""));
            conds.push(condition("Ready", false, "PodCompleted", ""));
        } else {
            let msg = format!("containers with unready status: {}", names(&unready));
            let reason = if unready.is_empty() {
                "PodFailed"
            } else {
                "ContainersNotReady"
            };
            conds.push(condition("ContainersReady", false, reason, &msg));
            conds.push(condition("Ready", false, reason, &msg));
        }
    } else {
        conds.push(condition(
            "Initialized",
            incomplete.is_empty(),
            "ContainersNotInitialized",
            &init_msg,
        ));
        let msg = format!("containers with unready status: {}", names(&unready));
        let containers_ready = unready.is_empty() && init_done;
        conds.push(condition(
            "ContainersReady",
            containers_ready,
            "ContainersNotReady",
            &msg,
        ));
        // `readiness_gates_ok` is pure: evaluating it only when it decides
        // the outcome yields the same condition.
        if containers_ready && !readiness_gates_ok(pod, prev_status) {
            conds.push(condition(
                "Ready",
                false,
                "ReadinessGatesNotReady",
                "the status of pod readiness gate is not \"True\"",
            ));
        } else {
            conds.push(condition(
                "Ready",
                containers_ready,
                "ContainersNotReady",
                &msg,
            ));
        }
    }
    let t = to_time(now);
    let generation = pod.metadata.generation;
    // `now` reaches the result only through the three `t` fallbacks below,
    // each of which records `clock_read` (see [`PodStatusMemo`]).
    let mut now_used = || {
        *clock_read = true;
        t
    };
    // Exactly the 4 kubelet conditions so far: 4 scans of the previous
    // conditions (constant factor, so O(conditions)).
    for c in &mut conds {
        c.observed_generation = generation;
        c.last_transition_time = prev_status
            .conditions
            .iter()
            .find(|o| {
                cond_scan_step();
                o.type_ == c.type_ && o.status == c.status
            })
            .map_or_else(&mut now_used, |o| o.last_transition_time);
    }
    // Keep conditions owned by others (scheduler, readiness gates, disruption).
    // `owned_conditions` holds at most the kubelet's own resize, history and
    // `DisruptionTarget` conditions (at most four), so the scans
    // over it below and its lookups are O(conditions) as well.
    for c in &prev_status.conditions {
        cond_scan_step();
        let ty = c.type_.as_str();
        if !kubelet_owned_condition(ty) && !input.owned_conditions.iter().any(|o| o.type_ == ty) {
            conds.push(c.clone());
        }
    }
    for o in &input.owned_conditions {
        let mut c = o.clone();
        if c.last_transition_time.is_zero() {
            c.last_transition_time = prev_status
                .conditions
                .iter()
                .find(|p| {
                    cond_scan_step();
                    p.type_ == c.type_ && p.status == c.status
                })
                .map_or_else(&mut now_used, |p| p.last_transition_time);
        }
        conds.push(c);
    }
    if !conds.iter().any(|c| c.type_ == "PodScheduled") {
        let mut c = condition("PodScheduled", true, "", "");
        c.observed_generation = generation;
        c.last_transition_time = input.start_time.unwrap_or_else(&mut now_used);
        conds.push(c);
    }
    // Upstream `PodObservedGenerationTracking`: every condition the kubelet
    // itself computes reflects the generation it was computed from. Foreign
    // `DisruptionTarget` conditions copied from `pod.status.conditions` keep
    // their own `observedGeneration`.
    let owns_disruption = input
        .owned_conditions
        .iter()
        .any(|o| o.type_ == "DisruptionTarget");
    for c in &mut conds {
        let ty = c.type_.as_str();
        if KUBELET_CONDITIONS.contains(&ty)
            || ty == "PodScheduled"
            || ty == ALL_CONTAINERS_RESTARTING_CONDITION
            || (owns_disruption && ty == "DisruptionTarget")
        {
            c.observed_generation = pod.metadata.generation;
        }
    }
    conds
}

/// Builds the `PodStatus` written when kubelet admission rejects a pod.
///
/// Mirrors upstream `pkg/kubelet/kubelet.go:2640-2648` (`Kubelet.rejectPod`)
/// and `pkg/kubelet/status/status_manager.go:979-985` (`updateStatusInternal`
/// `StartTime` defaulting): sets `phase: "Failed"`, `reason`,
/// `message: "Pod was rejected: <message>"`, `qosClass`, and preserves or
/// initializes `startTime`, leaving container statuses and host/pod IPs empty.
/// Non-kubelet conditions (such as `PodScheduled`) are preserved by
/// [`StatusManager::sync`].
#[must_use]
pub fn rejected_pod_status(
    pod: &v1::Pod,
    reason: &str,
    message: &str,
    now: SystemTime,
) -> v1::PodStatus {
    let start_time = pod
        .status
        .start_time
        .filter(|t| !t.is_zero())
        .unwrap_or_else(|| to_time(now));
    v1::PodStatus {
        observed_generation: pod.metadata.generation,
        qos_class: qos_class(pod).to_owned(),
        phase: "Failed".to_owned(),
        reason: reason.to_owned(),
        message: format!("Pod was rejected: {message}"),
        start_time: Some(start_time),
        ..v1::PodStatus::default()
    }
}

/// Computes the full `PodStatus` (pure). `pod.status` supplies previous
/// condition transition times and scheduler-owned conditions.
#[must_use]
pub fn compute_pod_status(pod: &v1::Pod, input: &PodStatusInput, now: SystemTime) -> v1::PodStatus {
    compute_pod_status_tracked(pod, &pod.status, input, now).0
}

/// [`compute_pod_status`], plus whether `now` was read (`false` = the
/// result is the same for every `now`).
fn compute_pod_status_tracked(
    pod: &v1::Pod,
    prev_status: &v1::PodStatus,
    input: &PodStatusInput,
    now: SystemTime,
) -> (v1::PodStatus, bool) {
    let phase = compute_phase_with_status(pod, prev_status, input);
    let terminal = is_terminal_phase(phase);
    let Reconciled {
        init: init_statuses,
        app: app_statuses,
        init_done,
    } = reconcile(pod, prev_status, input, terminal);

    let ephemeral_statuses: Vec<v1::ContainerStatus> = input
        .ephemeral
        .iter()
        .map(|v| {
            container_status(
                v,
                "PodInitializing",
                Previous::ephemeral(pod, prev_status, v),
            )
        })
        .collect();

    let mut clock_read = false;
    let reconciled = (init_statuses.as_slice(), app_statuses.as_slice());
    let conds = pod_conditions(
        pod,
        prev_status,
        input,
        reconciled,
        terminal,
        init_done,
        now,
        &mut clock_read,
    );

    let (reason, message) = input
        .failed
        .clone()
        .or_else(|| input.message.clone())
        .unwrap_or_default();
    let mut status = v1::PodStatus {
        observed_generation: pod.metadata.generation,
        phase: phase.to_owned(),
        conditions: conds,
        message,
        reason,
        host_ip: input.host_ip.clone(),
        host_ips: if input.host_ip.is_empty() {
            Vec::new()
        } else {
            std::iter::once(&input.host_ip)
                .chain(&input.secondary_host_ip)
                .map(|ip| v1::HostIP { ip: ip.clone() })
                .collect()
        },
        pod_ip: input.pod_ips.first().cloned().unwrap_or_default(),
        pod_ips: input
            .pod_ips
            .iter()
            .map(|ip| v1::PodIP { ip: ip.clone() })
            .collect(),
        start_time: input.start_time,
        init_container_statuses: init_statuses,
        container_statuses: app_statuses,
        ephemeral_container_statuses: ephemeral_statuses,
        qos_class: qos_class(pod).to_owned(),
        nominated_node_name: prev_status.nominated_node_name.clone(),
        resource_claim_statuses: prev_status.resource_claim_statuses.clone(),
        extended_resource_claim_status: prev_status.extended_resource_claim_status.clone(),
        extra_node_allocatable_resources: prev_status.extra_node_allocatable_resources.clone(),
        allocated_resources: input.allocated_resources.clone(),
        resources: input.resources.clone(),
        ..v1::PodStatus::default()
    };
    crate::termination::truncate_messages(pod, &mut status);
    (status, clock_read)
}

/// Per-worker memo of [`compute_pod_status`]: an unchanged pod with an
/// unchanged [`PodStatusInput`] gets the previous result back without
/// recomputing it (only a clone of the cached status is made).
///
/// The result is reused only when **everything** `compute_pod_status` reads
/// is unchanged:
/// * the pod: the same `Arc<PodObj>` allocation. The memo holds a strong
///   reference, so the object can be neither freed (address reuse) nor
///   mutated in place (`Arc::get_mut` / `make_mut` see a shared `Arc`), and
///   `PodObj` has no interior mutability: pointer identity implies every pod
///   field read (`metadata.generation`, `spec.restartPolicy`,
///   `spec.readinessGates`, container counts, `status.conditions`, ...) is
///   identical;
/// * the input: every field of [`PodStatusInput`] and of each
///   [`ContainerView`] compared exactly (exhaustive destructuring, so a new
///   field fails to build until it is compared). Quantities (`allocated`,
///   `resources`), which are copied into the status, are compared
///   byte-for-byte (text, format, cached-input flag, exactness and value),
///   not merely by numeric value;
/// * the clock: `now` only enters the result as the `lastTransitionTime` of
///   a condition without a recorded transition (or `PodScheduled` without a
///   `start_time`). A result that read it is reused only for a `now` within
///   the same whole second ([`to_time`] truncates to seconds); one that did
///   not read it is valid for every `now`.
///
/// No other state is read: `compute_pod_status` is a pure function of
/// `(pod, input, now)`.
#[derive(Debug, Default)]
pub struct PodStatusMemo {
    last: Option<MemoEntry>,
    hits: u64,
}

#[derive(Debug)]
struct MemoEntry {
    pod: Arc<PodObj>,
    prev_status: Option<Arc<v1::PodStatus>>,
    input: PodStatusInput,
    /// `Some(to_time(now))` when the computation read the clock.
    clock: Option<Time>,
    status: Arc<v1::PodStatus>,
}

impl PodStatusMemo {
    /// Empty memo.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Exactly `compute_pod_status(pod, &input, now)`, reusing the previous
    /// `Arc<v1::PodStatus>` with zero allocations when no input it reads
    /// changed (see the type docs).
    #[must_use]
    pub fn compute(
        &mut self,
        pod: &Arc<PodObj>,
        input: PodStatusInput,
        now: SystemTime,
    ) -> Arc<v1::PodStatus> {
        self.compute_with_status(pod, None, input, now)
    }

    /// Like [`Self::compute`], overlaying `prev_status` in place of
    /// `pod.status` without cloning `PodObj`.
    #[must_use]
    pub(crate) fn compute_with_status(
        &mut self,
        pod: &Arc<PodObj>,
        prev_status: Option<&Arc<v1::PodStatus>>,
        input: PodStatusInput,
        now: SystemTime,
    ) -> Arc<v1::PodStatus> {
        let same_prev =
            |a: &Option<Arc<v1::PodStatus>>, b: Option<&Arc<v1::PodStatus>>| match (a, b) {
                (None, None) => true,
                (Some(x), Some(y)) => Arc::ptr_eq(x, y),
                _ => false,
            };
        let hit = self.last.as_ref().filter(|e| {
            Arc::ptr_eq(&e.pod, pod)
                && same_prev(&e.prev_status, prev_status)
                && e.clock.is_none_or(|t| t == to_time(now))
                && same_input(&e.input, &input)
        });
        if let Some(e) = hit {
            self.hits = self.hits.saturating_add(1);
            return Arc::clone(&e.status);
        }
        let effective_prev = prev_status.map_or(&pod.status, Arc::as_ref);
        let (status, clock_read) = compute_pod_status_tracked(pod, effective_prev, &input, now);
        let status = Arc::new(status);
        self.last = Some(MemoEntry {
            pod: Arc::clone(pod),
            prev_status: prev_status.map(Arc::clone),
            input,
            clock: clock_read.then(|| to_time(now)),
            status: Arc::clone(&status),
        });
        status
    }

    /// Results served from the memo so far.
    #[must_use]
    pub fn hits(&self) -> u64 {
        self.hits
    }
}

/// Exact equality of every [`PodStatusInput`] field.
fn same_input(a: &PodStatusInput, b: &PodStatusInput) -> bool {
    let PodStatusInput {
        init,
        app,
        sandbox_ready,
        host_ip,
        secondary_host_ip,
        pod_ips,
        start_time,
        terminating,
        failed,
        message,
        ephemeral,
        owned_conditions,
        allocated_resources,
        resources,
    } = a;
    *sandbox_ready == b.sandbox_ready
        && *terminating == b.terminating
        && *start_time == b.start_time
        && *host_ip == b.host_ip
        && *secondary_host_ip == b.secondary_host_ip
        && *pod_ips == b.pod_ips
        && *failed == b.failed
        && *message == b.message
        // `PodCondition` holds only strings, integers and `Time`s: exact.
        && *owned_conditions == b.owned_conditions
        && same_quantities(allocated_resources.as_ref(), b.allocated_resources.as_ref())
        && match (resources.as_deref(), b.resources.as_deref()) {
            (None, None) => true,
            (Some(x), Some(y)) => same_resources(x, y),
            _ => false,
        }
        && same_views(init, &b.init)
        && same_views(app, &b.app)
        && same_views(ephemeral, &b.ephemeral)
}

fn same_views(a: &[ContainerView], b: &[ContainerView]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_view(x, y))
}

/// Exact equality of every [`ContainerView`] field.
fn same_view(a: &ContainerView, b: &ContainerView) -> bool {
    let ContainerView {
        name,
        image,
        sidecar,
        current,
        previous,
        waiting,
        started,
        ready,
        image_id,
        started_image,
        restart_pending,
        resources,
        allocated,
        current_message,
        previous_message,
        current_carried,
        last_state_carried,
        supports_recursive_read_only,
        volume_mounts,
        decided_failed,
        user,
        resource_health,
    } = a;
    *sidecar == b.sidecar
        && *supports_recursive_read_only == b.supports_recursive_read_only
        && *volume_mounts == b.volume_mounts
        && *decided_failed == b.decided_failed
        && *user == b.user
        && *resource_health == b.resource_health
        && *started == b.started
        && *ready == b.ready
        && *restart_pending == b.restart_pending
        && *name == b.name
        && *image == b.image
        && *current == b.current
        && *previous == b.previous
        && *waiting == b.waiting
        && *image_id == b.image_id
        && *started_image == b.started_image
        && *current_message == b.current_message
        && *previous_message == b.previous_message
        && *current_carried == b.current_carried
        && *last_state_carried == b.last_state_carried
        && match (resources, &b.resources) {
            (None, None) => true,
            (Some(x), Some(y)) => same_resources(x, y),
            _ => false,
        }
        && same_quantities(allocated.as_ref(), b.allocated.as_ref())
}

fn same_resources(a: &v1::ResourceRequirements, b: &v1::ResourceRequirements) -> bool {
    let v1::ResourceRequirements {
        limits,
        requests,
        claims,
    } = a;
    same_quantities(limits.as_ref(), b.limits.as_ref())
        && same_quantities(requests.as_ref(), b.requests.as_ref())
        && *claims == b.claims
}

fn same_quantities(
    a: Option<&BTreeMap<String, rk_api_meta::Quantity>>,
    b: Option<&BTreeMap<String, rk_api_meta::Quantity>>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|((ka, qa), (kb, qb))| ka == kb && same_quantity(qa, qb))
        }
        _ => false,
    }
}

/// Byte-level identity of two quantities (`Quantity`'s `==` is numeric:
/// `"1"` equals `"1000m"`): same text and format. The text encodes the exact
/// value.
fn same_quantity(a: &rk_api_meta::Quantity, b: &rk_api_meta::Quantity) -> bool {
    a.as_str() == b.as_str() && a.format() == b.format()
}

/// `true` if `a` and `b` differ beyond `lastProbeTime` (allocation-free: the
/// status is never cloned just to zero the probe times).
#[must_use]
pub fn status_differs(a: &v1::PodStatus, b: &v1::PodStatus) -> bool {
    status_differs_where(a, b, |_| true)
}

/// [`status_differs`] over the conditions `keep` selects only.
fn status_differs_where(
    a: &v1::PodStatus,
    b: &v1::PodStatus,
    keep: impl Fn(&v1::PodCondition) -> bool,
) -> bool {
    // A new `PodStatus` field must be added to the comparison below: the
    // generated field count changing fails this build on purpose, and
    // `tests::status_differs_covers_every_generated_field` perturbs every
    // generated field through the apigen visitor (ignore lists by JSON name).
    const _: () = assert!(<v1::PodStatus as rk_api_meta::schema::Message>::FIELD_COUNT == 22);
    // Same lock for `PodCondition`: 7 fields, all compared below except `last_probe_time`.
    const _: () = assert!(<v1::PodCondition as rk_api_meta::schema::Message>::FIELD_COUNT == 7);
    a.observed_generation != b.observed_generation
        || a.phase != b.phase
        || a.message != b.message
        || a.reason != b.reason
        || a.nominated_node_name != b.nominated_node_name
        || a.host_ip != b.host_ip
        || a.host_ips != b.host_ips
        || a.pod_ip != b.pod_ip
        || a.pod_ips != b.pod_ips
        || a.start_time != b.start_time
        || a.init_container_statuses != b.init_container_statuses
        || a.container_statuses != b.container_statuses
        || a.qos_class != b.qos_class
        || a.ephemeral_container_statuses != b.ephemeral_container_statuses
        || a.resize != b.resize
        || a.resource_claim_statuses != b.resource_claim_statuses
        || a.extended_resource_claim_status != b.extended_resource_claim_status
        || a.allocated_resources != b.allocated_resources
        || a.resources != b.resources
        || a.extra_node_allocatable_resources != b.extra_node_allocatable_resources
        || a.volume_statuses != b.volume_statuses
        || {
            let mut xs = a.conditions.iter().filter(|c| keep(c));
            let mut ys = b.conditions.iter().filter(|c| keep(c));
            loop {
                match (xs.next(), ys.next()) {
                    (None, None) => break false,
                    (Some(x), Some(y))
                        if x.type_ == y.type_
                            && x.observed_generation == y.observed_generation
                            && x.status == y.status
                            && x.last_transition_time == y.last_transition_time
                            && x.reason == y.reason
                            && x.message == y.message => {}
                    _ => break true,
                }
            }
        }
}

/// What [`StatusManager::sync`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusWrite {
    /// `pods/status` written.
    Updated,
    /// Identical to the last write: suppressed.
    Unchanged,
    /// The pod (this UID) no longer exists in the API: nothing written.
    Gone,
}

/// Max attempts per status write.
pub const MAX_STATUS_RETRIES: usize = 5;

pub use crate::pod_lookup::KubeletPodLookup;

#[derive(Clone, Debug)]
struct StatusBase {
    rv: String,
    status: v1::PodStatus,
    gates: Vec<v1::PodReadinessGate>,
}
#[derive(Clone, Debug)]
struct LastWritten {
    rv: String,
    status: Arc<v1::PodStatus>,
}

/// Upstream `AllContainersCouldRestart` (`pkg/api/v1/pod/util.go:494-513`).
pub(crate) fn all_containers_could_restart(spec: &v1::PodSpec) -> bool {
    spec.init_containers
        .iter()
        .chain(spec.containers.as_deref().unwrap_or_default())
        .any(|c| {
            c.restart_policy_rules
                .iter()
                .any(|r| r.action == "RestartAllContainers")
        })
}

/// F-330 r4 (R3-6): upstream `checkContainerStateTransition`
/// (`status/status_manager.go:850-927`, applied by `updateStatusInternal`
/// `:933-956`): no container may leave `terminated` for a non-terminated
/// state unless it may restart — `restartPolicy: Always`, a pod whose
/// containers may all restart in place, a failed container under
/// `OnFailure`, a container its own restart policy or rules restart, or a
/// restartable init container (sidecar). `Err` names the offending
/// container; the whole update is then refused, like upstream.
fn check_container_state_transition(
    old: &v1::PodStatus,
    new: &v1::PodStatus,
    spec: &v1::PodSpec,
) -> std::result::Result<(), String> {
    if matches!(spec.restart_policy.as_str(), "" | "Always") || all_containers_could_restart(spec) {
        return Ok(());
    }
    let on_failure = spec.restart_policy == "OnFailure";
    let exempt = |os: &v1::ContainerStatus, list: &[v1::Container]| {
        let Some(t) = os.state.terminated.as_deref() else {
            return true;
        };
        (t.exit_code != 0 && on_failure)
            || list.iter().any(|c| {
                c.name == os.name
                    && crate::lifecycle::container_should_restart(c, spec, t.exit_code)
            })
    };
    let apps = spec.containers.as_deref().unwrap_or_default();
    for os in &old.container_statuses {
        if exempt(os, apps) {
            continue;
        }
        if new
            .container_statuses
            .iter()
            .any(|ns| ns.name == os.name && ns.state.terminated.is_none())
        {
            return Err(format!(
                "terminated container {} attempted illegal transition to non-terminated state",
                os.name
            ));
        }
    }
    for (i, os) in old.init_container_statuses.iter().enumerate() {
        // Upstream `GetContainerByIndex` (`kubelet/util/util.go:54-62`).
        let Some(ic) = spec.init_containers.get(i).filter(|c| c.name == os.name) else {
            return Err(format!(
                "found mismatch between pod spec and status, container: {}",
                os.name
            ));
        };
        if is_sidecar(ic) || exempt(os, &spec.init_containers) {
            continue;
        }
        if new
            .init_container_statuses
            .iter()
            .any(|ns| ns.name == os.name && ns.state.terminated.is_none())
        {
            return Err(format!(
                "terminated init container {} attempted illegal transition to non-terminated state",
                os.name
            ));
        }
    }
    Ok(())
}

/// The binding writer owns the condition's contents. The kubelet also
/// reports which generation it has observed, including on a local replay.
fn scheduled_generation(status: &v1::PodStatus) -> i64 {
    status
        .conditions
        .iter()
        .find(|c| c.type_ == "PodScheduled")
        .map_or(0, |c| c.observed_generation)
}

/// F-330 r4 (R3-1): upstream `isPodStatusByKubeletEqual`
/// (`status/status_manager.go:236-271`): `api` and `local` agree on every
/// field the kubelet writes — the kubelet-owned conditions by type, status,
/// reason, message and observed generation (plus `DisruptionTarget` when the kubelet claims it),
/// everything else but the foreign conditions and the claim statuses
/// (owned by other writers) exactly ([`status_differs`]).
fn status_by_kubelet_equal(api: &v1::PodStatus, local: &v1::PodStatus, owns_dt: bool) -> bool {
    fn key(s: &v1::PodStatus, owns_dt: bool) -> Vec<(&str, &str, &str, &str, i64)> {
        let mut v: Vec<(&str, &str, &str, &str, i64)> = s
            .conditions
            .iter()
            .filter(|c| {
                kubelet_owned_condition(&c.type_) || (owns_dt && c.type_ == "DisruptionTarget")
            })
            .map(|c| {
                (
                    c.type_.as_str(),
                    c.status.as_str(),
                    c.reason.as_str(),
                    c.message.as_str(),
                    c.observed_generation,
                )
            })
            .collect();
        v.sort_unstable();
        v
    }
    if scheduled_generation(api) != scheduled_generation(local)
        || key(api, owns_dt) != key(local, owns_dt)
    {
        return false;
    }
    let mut a = api.clone();
    a.conditions.clone_from(&local.conditions);
    a.nominated_node_name.clone_from(&local.nominated_node_name);
    a.resource_claim_statuses
        .clone_from(&local.resource_claim_statuses);
    a.extended_resource_claim_status
        .clone_from(&local.extended_resource_claim_status);
    a.extra_node_allocatable_resources
        .clone_from(&local.extra_node_allocatable_resources);
    !status_differs(&a, local)
}

/// Upstream `PodCouldHaveRunningContainers` (`status_manager.go:1452-1510`):
/// `true` when any regular, init, or restartable-init container in `status`
/// is still reported as `running`.
#[must_use]
pub(crate) fn pod_has_running_containers(status: &v1::PodStatus) -> bool {
    status
        .container_statuses
        .iter()
        .chain(&status.init_container_statuses)
        .any(|s| s.state.running.is_some())
}

/// Upstream `status_manager.go:1452-1510` (`mergePodStatus` /
/// `PodCouldHaveRunningContainers`): when transitioning from a non-terminal
/// phase to a terminal phase (`Succeeded` / `Failed`) while any regular,
/// init, or restartable-init container is still running or terminating (not
/// yet confirmed terminated), retain the prior non-terminal `phase`,
/// `reason`, and `message` while still publishing updated container statuses.
/// Already-terminal API or local phases are never regressed.
fn defer_terminal_phase(
    old: &v1::PodStatus,
    api: &v1::PodStatus,
    working: &mut v1::PodStatus,
    could_have_running: bool,
) {
    if !could_have_running
        || !is_terminal_phase(&working.phase)
        || is_terminal_phase(&old.phase)
        || is_terminal_phase(&api.phase)
    {
        return;
    }
    if old.phase.is_empty() {
        "Pending".clone_into(&mut working.phase);
    } else {
        working.phase.clone_from(&old.phase);
    }
    working.reason.clone_from(&old.reason);
    working.message.clone_from(&old.message);
}

/// F-330 r4 (R3-4, R4-3): upstream `generateAPIPodStatus`
/// (`kubelet_pods.go:1938-1950`) and `mergePodStatus`
/// (`status/status_manager.go:1512-1523`): an authoritative terminal phase
/// recorded in the API for the same UID supersedes a non-terminal `status` —
/// phase, reason and message — with `ContainersReady` / `Ready` turned
/// `False` (`PodCompleted` / `PodFailed`). `true` when `status` changed.
fn supersede_with_terminal(status: &mut v1::PodStatus, api: &v1::PodStatus, now: Time) -> bool {
    if !is_terminal_phase(&api.phase) || is_terminal_phase(&status.phase) {
        return false;
    }
    status.phase.clone_from(&api.phase);
    status.reason.clone_from(&api.reason);
    status.message.clone_from(&api.message);
    let why = if api.phase == "Succeeded" {
        "PodCompleted"
    } else {
        "PodFailed"
    };
    for c in &mut status.conditions {
        if (c.type_ == "Ready" || c.type_ == "ContainersReady") && c.status == "True" {
            "False".clone_into(&mut c.status);
            why.clone_into(&mut c.reason);
            c.message.clear();
            c.last_transition_time = now;
        }
    }
    true
}

/// `true` when resource version `a` is known to be older than `b` (both
/// decimal; an opaque one is never ordered).
fn rv_older(a: &str, b: &str) -> bool {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(a), Ok(b)) => a < b,
        _ => false,
    }
}

/// `true` when incoming `rv` is older than an already-recorded `known` RV
/// (including an unversioned snapshot against a versioned one).
fn rv_stale(rv: &str, known: &str) -> bool {
    if known.is_empty() {
        return false;
    }
    if rv.is_empty() {
        return true;
    }
    rv_older(rv, known)
}

fn is_owned_condition(ty: &str, owns_disruption_target: bool) -> bool {
    kubelet_owned_condition(ty) || (owns_disruption_target && ty == "DisruptionTarget")
}

fn foreign_conditions(status: &v1::PodStatus) -> Vec<v1::PodCondition> {
    status
        .conditions
        .iter()
        .filter(|c| !kubelet_owned_condition(&c.type_))
        .cloned()
        .collect()
}

/// Replaces the foreign conditions in `status` with `foreign` (preserving
/// kubelet-owned conditions, kubelet-owned `DisruptionTarget` when `owns_dt`,
/// and any kubelet-synthesized `PodScheduled` not overridden by `foreign` or
/// readiness gates), then re-evaluates `Ready` against readiness gates.
fn merge_foreign_conditions(
    spec: &v1::PodSpec,
    status: &mut v1::PodStatus,
    foreign: &[v1::PodCondition],
    owns_dt: bool,
    now: Time,
) {
    let generation = scheduled_generation(status);
    let keep_scheduled = !foreign.iter().any(|c| c.type_ == "PodScheduled")
        && !spec
            .readiness_gates
            .iter()
            .any(|g| g.condition_type == "PodScheduled");
    let scheduled = if keep_scheduled {
        status
            .conditions
            .iter()
            .find(|c| c.type_ == "PodScheduled")
            .cloned()
    } else {
        None
    };
    status
        .conditions
        .retain(|c| is_owned_condition(&c.type_, owns_dt));
    let deferred = scheduler_evaluation::resize_deferred(status);
    for c in foreign {
        if !is_owned_condition(&c.type_, owns_dt)
            && (deferred || !scheduler_evaluation::is_evaluation(c))
        {
            let mut next = c.clone();
            if next.type_ == "PodScheduled" {
                next.observed_generation = next.observed_generation.max(generation);
            }
            status.conditions.push(next);
        }
    }
    if let Some(c) = scheduled {
        status.conditions.push(c);
    }
    reevaluate_ready_gates(&spec.readiness_gates, status, now);
}

#[derive(Clone, Debug)]
struct ForeignSnapshot {
    rv: String,
    conditions: Vec<v1::PodCondition>,
}

/// F-330 r3: the kubelet-local status of one pod (upstream
/// `versionedPodStatus`, `status_manager.go:1067-1073`): what every
/// reconciliation decision reads, delivered to the API separately
/// ([`StatusManager::run_publisher`]).
#[derive(Debug)]
struct LocalStatus {
    /// The pod the status was generated for (namespace, name and UID of
    /// the delivery; never its status).
    pod: Arc<PodObj>,
    status: Arc<v1::PodStatus>,
    /// Bumped on every accepted kubelet-owned change (triggers API delivery).
    version: u64,
    /// Bumped on every change to `status` (including foreign-only updates),
    /// so `status_pod` cache invalidates even when `version` did not bump.
    revision: u64,
    /// The highest version known to be in the API.
    synced: u64,
    owns_disruption_target: bool,
    /// The API no longer has this UID: nothing is delivered any more.
    gone: bool,
    /// Consecutive failed deliveries and when the next one is due.
    failures: u32,
    retry_at: Option<tokio::time::Instant>,
    /// F-330 r4 (R3-1): the API status drifted from the local one at an
    /// acknowledged version: deliver again (live GET and merge), bypassing
    /// both unchanged shortcuts.
    reconcile: bool,
    /// The next delivery removes the scheduler's result about a deferred
    /// resize ([`StatusManager::clear_scheduler_evaluation`]).
    drop_evaluation: bool,
    /// `resourceVersion` of the last API pod checked for drift, and of the
    /// object the last delivery wrote (its echo is no drift).
    checked_rv: String,
    written_rv: String,
    /// `resourceVersion` of the newest observed API pod that differs from
    /// `status`, until a delivery wrote or read a newer one. The watch
    /// reports it once, possibly ahead of the reply to a write it undid.
    drift_rv: String,
}

/// Wall clock of [`StatusManager::set_container_readiness`] transitions.
struct StatusClock(crate::clock::SharedClock);

impl std::fmt::Debug for StatusClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StatusClock")
    }
}

/// First retry delay of a failed status delivery (doubled per failure).
const PUBLISH_RETRY_INITIAL: std::time::Duration = std::time::Duration::from_millis(500);
/// Cap of the status delivery retry delay (upstream batch resync: 10 s).
const PUBLISH_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// The kubelet status manager: a local, versioned per-UID status cache
/// ([`Self::set_pod_status`], upstream `SetPodStatus`) and the `pods/status`
/// writer that delivers it ([`Self::publish`], [`Self::run_publisher`],
/// upstream `syncPod` / `syncBatch`).
#[derive(Debug)]
pub struct StatusManager<C> {
    client: Arc<C>,
    ctx: RequestContext,
    lister: Option<rk_informer::Lister<PodObj>>,
    /// No entry permits the normal lister path. A present `None` requires
    /// a live read until a delivery succeeds, including after a failed GET.
    last: Mutex<HashMap<String, Option<LastWritten>>>,
    observed: Arc<Mutex<HashMap<String, Arc<v1::PodStatus>>>>,
    writes: std::sync::atomic::AtomicU64,
    local: Mutex<HashMap<String, LocalStatus>>,
    publish_wake: tokio::sync::Notify,
    /// Serializes deliveries (upstream: one status-manager goroutine
    /// syncs), so an older version can never land after a newer one.
    deliver: tokio::sync::Mutex<()>,
    clock: StatusClock,
    /// F-330 r4 (R3-7, R4-1): the foreign conditions (readiness gates,
    /// scheduler, controllers) of the latest authoritative API observation
    /// per UID (ordered by `resourceVersion`, removals included) — kept apart
    /// from the write shortcut `last`.
    ///
    /// Lock order: `local` -> `foreign` -> `observed`; `last` is always locked
    /// independently so no lock inversion or deadlock is possible.
    foreign: Mutex<HashMap<String, ForeignSnapshot>>,
    /// Trusted `static_uid <-> mirror_uid` registry so static pod statuses
    /// project onto their current mirror pod UID with UID CAS guards intact.
    mirrors: Arc<crate::mirror_pod::MirrorUidMap>,
}

impl<C: RkClient> StatusManager<C> {
    /// New manager.
    #[must_use]
    pub fn new(client: Arc<C>, ctx: RequestContext) -> Self {
        Self {
            client,
            ctx,
            lister: None,
            last: Mutex::new(HashMap::new()),
            observed: Arc::new(Mutex::new(HashMap::new())),
            writes: std::sync::atomic::AtomicU64::new(0),
            local: Mutex::new(HashMap::new()),
            publish_wake: tokio::sync::Notify::new(),
            deliver: tokio::sync::Mutex::new(()),
            clock: StatusClock(Arc::new(crate::clock::SystemClock)),
            foreign: Mutex::new(HashMap::new()),
            mirrors: Arc::new(crate::mirror_pod::MirrorUidMap::new()),
        }
    }

    /// Attaches the kubelet's trusted `static_uid <-> mirror_uid` registry.
    #[must_use]
    pub fn with_mirrors(mut self, mirrors: Arc<crate::mirror_pod::MirrorUidMap>) -> Self {
        self.mirrors = mirrors;
        self
    }

    /// Clears cached delivery state for `static_uid` after its mirror pod was
    /// created or recreated, triggering immediate status re-delivery onto the
    /// new mirror UID.
    pub(crate) fn rebind_static_mirror(&self, static_uid: &str) {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(static_uid);
        let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = local.get_mut(static_uid) {
            e.gone = false;
            e.reconcile = true;
            e.failures = 0;
            e.retry_at = None;
            e.checked_rv.clear();
            e.written_rv.clear();
        }
        drop(local);
        self.publish_wake.notify_one();
    }

    /// Uses `clock` for the condition transitions this manager sets itself
    /// ([`Self::set_container_readiness`]).
    #[must_use]
    pub fn with_clock(mut self, clock: crate::clock::SharedClock) -> Self {
        self.clock = StatusClock(clock);
        self
    }

    fn write_observed(&self, uid: &str, status: &Arc<v1::PodStatus>) {
        self.cache_observation(uid, status, Some(status));
    }

    /// Both the local worker and direct sync use this transition point.
    /// Callers hold the local status lock so an older delivery cannot
    /// replace the worker's newer observation and recount the same exit.
    fn cache_observation(
        &self,
        uid: &str,
        status: &v1::PodStatus,
        shared: Option<&Arc<v1::PodStatus>>,
    ) -> Arc<v1::PodStatus> {
        let mut observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
        let next = || shared.map_or_else(|| Arc::new(status.clone()), Arc::clone);
        match observed.get_mut(uid) {
            Some(prev) if shared.is_some_and(|s| Arc::ptr_eq(prev, s)) || **prev == *status => {
                Arc::clone(shared.unwrap_or(prev))
            }
            Some(prev) => {
                record_container_terminations(Some(prev), status);
                *prev = next();
                Arc::clone(prev)
            }
            None => {
                record_container_terminations(None, status);
                let entry = next();
                observed.insert(uid.to_owned(), Arc::clone(&entry));
                entry
            }
        }
    }

    /// Upstream `SetPodStatus` (`status_manager.go:485-509`,
    /// `updateStatusInternal` `:933-1092`): records `status` as the local
    /// status of `pod` — what later reconciliation reads
    /// ([`Self::local_status`]) — and queues its delivery to the API. Never
    /// talks to the API itself, so a `pods/status` outage never blocks the
    /// caller. Guards: the cache is keyed by UID; a cached terminal phase is
    /// never replaced by a non-terminal one, and a terminal phase the API
    /// recorded for this UID supersedes a non-terminal `status`
    /// ([`supersede_with_terminal`], R3-4); no container leaves `terminated`
    /// illegally, checked against the cached status or else the API's
    /// ([`check_container_state_transition`], R3-6: the update is refused);
    /// authoritative foreign conditions are merged before comparing so a stale
    /// worker snapshot never regresses foreign conditions or `Ready` (R4-1);
    /// an identical kubelet-owned status is not a new version.
    /// `true` when a new version was recorded.
    pub fn set_pod_status(
        &self,
        pod: &Arc<PodObj>,
        status: &v1::PodStatus,
        owns_disruption_target: bool,
    ) -> bool {
        self.set_pod_status_gated(pod, status, owns_disruption_target, false)
    }

    /// Like [`Self::set_pod_status`], with an explicit `containers_unterminated`
    /// hint from the pod worker (upstream `PodCouldHaveRunningContainers`,
    /// `status_manager.go:1452-1510`) so a non-terminal → terminal phase
    /// transition is held at the prior non-terminal `phase`/`reason`/`message`
    /// while any regular, init, or restartable-init container is still running
    /// or terminating (not yet confirmed terminated).
    pub(crate) fn set_pod_status_gated(
        &self,
        pod: &Arc<PodObj>,
        status: &v1::PodStatus,
        owns_disruption_target: bool,
        containers_unterminated: bool,
    ) -> bool {
        let uid = pod.metadata.uid.as_str();
        let now = to_time(self.clock.0.now());
        let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        let mut working = status.clone();
        if is_terminal_phase(&pod.status.phase) && !is_terminal_phase(&working.phase) {
            supersede_with_terminal(&mut working, &pod.status, now);
        }
        let old = local.get(uid).map_or(&pod.status, |e| e.status.as_ref());
        let could_have_running = containers_unterminated || pod_has_running_containers(&working);
        defer_terminal_phase(old, &pod.status, &mut working, could_have_running);
        let foreign_snap = self
            .foreign
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .cloned();
        if let Some(snap) = &foreign_snap {
            merge_foreign_conditions(
                &pod.spec,
                &mut working,
                &snap.conditions,
                owns_disruption_target,
                now,
            );
        }
        if let Some(prev) = local.get(uid) {
            if let (Some(pr), Some(wr)) = (
                prev.status.conditions.iter().find(|c| c.type_ == "Ready"),
                working.conditions.iter_mut().find(|c| c.type_ == "Ready"),
            ) {
                if pr.status == wr.status {
                    wr.last_transition_time = pr.last_transition_time;
                }
            }
        }
        let old = local.get(uid).map_or(&pod.status, |e| e.status.as_ref());
        if check_container_state_transition(old, &working, &pod.spec).is_err() {
            return false;
        }
        match local.get_mut(uid) {
            Some(e) => {
                if !Arc::ptr_eq(&e.pod, pod)
                    && !rv_stale(
                        &pod.metadata.resource_version,
                        &e.pod.metadata.resource_version,
                    )
                {
                    e.pod = Arc::clone(pod);
                }
                let regress =
                    is_terminal_phase(&e.status.phase) && !is_terminal_phase(&working.phase);
                // Upstream `updateStatusInternal` (`:1047-1051`): the same
                // status by `isPodStatusByKubeletEqual` is no new version
                // (foreign conditions come from the API, [`Self::adopt_foreign`]).
                let same = e.owns_disruption_target == owns_disruption_target
                    && scheduled_generation(&e.status) == scheduled_generation(&working)
                    && !status_differs_where(&e.status, &working, |c| {
                        is_owned_condition(&c.type_, owns_disruption_target)
                    });
                if e.gone || regress || same {
                    return false;
                }
                e.status = Arc::new(working);
                e.owns_disruption_target = owns_disruption_target;
                e.version = e.version.saturating_add(1);
                e.revision = e.revision.saturating_add(1);
                e.failures = 0;
                e.retry_at = None;
                self.write_observed(uid, &e.status);
            }
            None => {
                let status = Arc::new(working);
                self.write_observed(uid, &status);
                local.insert(
                    uid.to_owned(),
                    LocalStatus {
                        pod: Arc::clone(pod),
                        status,
                        version: 1,
                        revision: 1,
                        synced: 0,
                        owns_disruption_target,
                        gone: false,
                        failures: 0,
                        retry_at: None,
                        reconcile: false,
                        drop_evaluation: false,
                        checked_rv: String::new(),
                        written_rv: String::new(),
                        drift_rv: String::new(),
                    },
                );
            }
        }
        drop(local);
        self.publish_wake.notify_one();
        true
    }

    /// Returns the authoritative `(revision, PodStatus)` for status
    /// generation of `pod` (R4-1): keeps the status manager's authoritative
    /// foreign conditions when they are at least as recent as `pod`, only
    /// folding in `pod`'s foreign conditions if `pod` carries a strictly
    /// newer RV than the latest observed foreign snapshot.
    #[must_use]
    pub(crate) fn status_for_generation(&self, pod: &v1::Pod) -> Option<(u64, Arc<v1::PodStatus>)> {
        let uid = pod.metadata.uid.as_str();
        let rv = pod.metadata.resource_version.as_str();
        let now = to_time(self.clock.0.now());
        let local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        let foreign = self.foreign.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = local.get(uid) {
            let pod_newer = foreign.get(uid).is_none_or(|snap| {
                !rv.is_empty() && (snap.rv.is_empty() || rv_older(&snap.rv, rv))
            });
            if !pod_newer {
                return Some((e.revision, Arc::clone(&e.status)));
            }
            let pod_foreign = foreign_conditions(&pod.status);
            let merge_is_noop = pod_foreign.is_empty()
                && (pod.spec.readiness_gates.is_empty() || is_terminal_phase(&e.status.phase))
                && e.status.conditions.iter().all(|c| {
                    is_owned_condition(&c.type_, e.owns_disruption_target)
                        || c.type_ == "PodScheduled"
                });
            if merge_is_noop {
                return Some((e.revision, Arc::clone(&e.status)));
            }
            let mut st = (*e.status).clone();
            merge_foreign_conditions(
                &pod.spec,
                &mut st,
                &pod_foreign,
                e.owns_disruption_target,
                now,
            );
            return Some((e.revision, Arc::new(st)));
        }
        if let Some(snap) = foreign.get(uid) {
            if rv_stale(rv, &snap.rv) {
                let mut st = pod.status.clone();
                merge_foreign_conditions(&pod.spec, &mut st, &snap.conditions, false, now);
                return Some((0, Arc::new(st)));
            }
        }
        None
    }

    /// The local status of `uid` and its version (upstream
    /// `GetPodStatus`), `None` before the first [`Self::set_pod_status`].
    #[must_use]
    pub fn local_status(&self, uid: &str) -> Option<(u64, v1::PodStatus)> {
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .map(|e| (e.version, (*e.status).clone()))
    }

    /// Shared `Arc` view of the local status of `uid` and its version without
    /// deep-cloning `v1::PodStatus`.
    #[must_use]
    pub(crate) fn local_status_arc(&self, uid: &str) -> Option<(u64, Arc<v1::PodStatus>)> {
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .map(|e| (e.version, Arc::clone(&e.status)))
    }

    /// Version of the local status of `uid` (`0` = none), without cloning
    /// it.
    #[must_use]
    pub fn local_version(&self, uid: &str) -> u64 {
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .map_or(0, |e| e.version)
    }

    /// `true` once a delivery found that the API no longer has `uid`.
    #[must_use]
    pub fn is_gone(&self, uid: &str) -> bool {
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .is_some_and(|e| e.gone)
    }

    /// `true` when the latest local status of `uid` is in the API — or there
    /// is nothing to deliver (no local status, or the API no longer has the
    /// UID). What a deleting pod's final cleanup waits for (upstream
    /// `canBeDeleted` / `PodResourcesAreReclaimed`: the status manager only
    /// deletes a pod whose terminal status it synced), without ever awaiting
    /// the delivery itself.
    #[must_use]
    pub fn delivered(&self, uid: &str) -> bool {
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .is_none_or(|e| e.gone || (e.synced >= e.version && !e.reconcile))
    }

    /// F-330 r4: an API pod the kubelet observed (informer event) — upstream
    /// `syncBatch` → `needsReconcile` (`status/status_manager.go:1212-1228,
    /// 1353-1392`), checked whatever the local version:
    ///
    /// * R4-1: foreign conditions (readiness gates, removals included) are
    ///   reconciled on every non-stale observation — even while a delivery is
    ///   pending or kubelet-owned fields are equal — re-evaluating local
    ///   `Ready` and refreshing the shared `observed` cache; `version` only
    ///   bumps when a kubelet-owned field changes.
    /// * R3-4 / R4-3: a terminal phase the API recorded for the same UID
    ///   supersedes a non-terminal local status ([`supersede_with_terminal`];
    ///   a new version, refreshing `observed`, so cleanup is acknowledged on
    ///   its delivery).
    /// * R3-1: at an acknowledged version, kubelet-owned fields that differ
    ///   from both the local status and the last written one
    ///   ([`status_by_kubelet_equal`]) are drift: the next delivery bypasses
    ///   both unchanged shortcuts, reads the live object by UID and merges.
    ///   Echo suppression: the echo of this kubelet's own write (its
    ///   `resourceVersion`), a strictly older object, or one already checked
    ///   is never drift.
    pub fn observe_api(&self, pod: &v1::Pod) {
        use scheduler_evaluation::api_equal;
        let uid_cow = self.mirrors.runtime_uid_for_api(&pod.metadata.uid);
        let uid = uid_cow.as_ref();
        let rv = pod.metadata.resource_version.as_str();
        let now = to_time(self.clock.0.now());
        let last = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .and_then(Option::as_ref)
            .cloned();
        let mut wake = false;
        {
            let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            wake |= self.adopt_foreign_locked(&mut local, uid, &pod.status, rv, false, now);
            let Some(e) = local.get_mut(uid) else {
                return;
            };
            if e.gone {
                return;
            }
            if !is_terminal_phase(&e.status.phase) && is_terminal_phase(&pod.status.phase) {
                let mut next = (*e.status).clone();
                if supersede_with_terminal(&mut next, &pod.status, now) {
                    e.status = Arc::new(next);
                    e.version = e.version.saturating_add(1);
                    e.revision = e.revision.saturating_add(1);
                    e.failures = 0;
                    e.retry_at = None;
                    self.write_observed(uid, &e.status);
                    wake = true;
                }
            } else if !rv.is_empty() && rv != e.written_rv && !rv_older(rv, &e.written_rv) {
                let owns = e.owns_disruption_target;
                if e.synced < e.version || e.reconcile {
                    // Pending delivery, maybe one whose write this object
                    // already replaced: [`Self::publish`] decides.
                    if !api_equal(&pod.status, &e.status, owns) {
                        rv.clone_into(&mut e.drift_rv);
                    }
                } else if rv != e.checked_rv {
                    rv.clone_into(&mut e.checked_rv);
                    if !api_equal(&pod.status, &e.status, owns)
                        && !last
                            .as_ref()
                            .is_some_and(|l| api_equal(&pod.status, l.status.as_ref(), owns))
                    {
                        rv.clone_into(&mut e.drift_rv);
                        e.reconcile = true;
                        e.failures = 0;
                        e.retry_at = None;
                        wake = true;
                    }
                }
            }
        }
        if wake {
            self.publish_wake.notify_one();
        }
    }

    /// R3-4 / R4-3: the live object of `uid` is terminal: the local status
    /// takes its authoritative phase, reason and message (a new version)
    /// unless it is terminal already, and refreshes `observed`.
    fn supersede_local(&self, uid: &str, api: &v1::PodStatus) {
        let now = to_time(self.clock.0.now());
        let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = local.get_mut(uid) {
            if !is_terminal_phase(&e.status.phase) && is_terminal_phase(&api.phase) {
                let mut next = (*e.status).clone();
                if supersede_with_terminal(&mut next, api, now) {
                    e.status = Arc::new(next);
                    e.version = e.version.saturating_add(1);
                    e.revision = e.revision.saturating_add(1);
                    e.failures = 0;
                    e.retry_at = None;
                    self.write_observed(uid, &e.status);
                }
            }
        }
    }

    /// Adopts foreign conditions at `rv` when `rv` is not older than the
    /// latest adopted foreign snapshot for `uid`, merges them into `local`,
    /// re-evaluates `Ready` against readiness gates, and refreshes `observed`.
    /// Returns `true` when a kubelet-owned field changed (and thus delivery
    /// should wake). Caller must hold `self.local`.
    fn adopt_foreign_locked(
        &self,
        local: &mut HashMap<String, LocalStatus>,
        uid: &str,
        api: &v1::PodStatus,
        rv: &str,
        record_written: bool,
        now: Time,
    ) -> bool {
        let foreign = foreign_conditions(api);
        {
            let mut fmap = self.foreign.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(prev) = fmap.get(uid) {
                if rv_stale(rv, &prev.rv) {
                    return false;
                }
            }
            fmap.insert(
                uid.to_owned(),
                ForeignSnapshot {
                    rv: rv.to_owned(),
                    conditions: foreign.clone(),
                },
            );
        }
        let Some(e) = local.get_mut(uid) else {
            return false;
        };
        if e.gone {
            return false;
        }
        if record_written && !rv.is_empty() && !rv_stale(rv, &e.written_rv) {
            rv.clone_into(&mut e.written_rv);
            if !rv_stale(rv, &e.checked_rv) {
                rv.clone_into(&mut e.checked_rv);
            }
        }
        let mut next = (*e.status).clone();
        merge_foreign_conditions(
            &e.pod.spec,
            &mut next,
            &foreign,
            e.owns_disruption_target,
            now,
        );
        let owned_changed = !status_by_kubelet_equal(&next, &e.status, e.owns_disruption_target);
        if owned_changed || next.conditions != e.status.conditions {
            e.status = Arc::new(next);
            e.revision = e.revision.saturating_add(1);
            if owned_changed {
                e.version = e.version.saturating_add(1);
                e.failures = 0;
                e.retry_at = None;
            }
            self.write_observed(uid, &e.status);
        }
        owned_changed
    }

    fn adopt_foreign_with_write(
        &self,
        uid: &str,
        api: &v1::PodStatus,
        rv: &str,
        record_written: bool,
    ) {
        let now = to_time(self.clock.0.now());
        let wake = {
            let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            self.adopt_foreign_locked(&mut local, uid, api, rv, record_written, now)
        };
        if wake {
            self.publish_wake.notify_one();
        }
    }

    /// R3-7 / R4-1: records the foreign conditions of an authoritative read
    /// of `uid` (live GET or write response) and reconciles the local status
    /// with them (subject to RV ordering): its foreign conditions are
    /// replaced (removals included), `Ready` is re-evaluated against the
    /// readiness gates ([`reevaluate_ready_gates`]), and `observed` is
    /// refreshed — never rolling a newer container state back. A changed
    /// kubelet-owned condition is a new version.
    fn adopt_foreign(&self, uid: &str, api: &v1::PodStatus, rv: &str) {
        self.adopt_foreign_with_write(uid, api, rv, true);
    }

    /// Upstream `SetContainerReadiness` (`status_manager.go:520-577`,
    /// conditions `status/generate.go:124-160`): marks the container
    /// `container_id` (runtime ID, with or without the `<runtime>://`
    /// scheme) of pod `pod_uid` ready or not in the LOCAL status, recomputes
    /// `ContainersReady` and `Ready` from it — readiness gates read from the
    /// foreign conditions of the latest authoritative API read, removals
    /// included (a missing gate is unsatisfied, `status/generate.go:135-160`;
    /// R3-7), else from the local status's foreign conditions — and queues
    /// delivery. Never talks to the API, so a
    /// probe result is never held back by a `pods/status` outage. `false`
    /// when nothing changed (no local status, unknown container, already in
    /// that state, terminal or gone pod).
    pub fn set_container_readiness(&self, pod_uid: &str, container_id: &str, ready: bool) -> bool {
        let now = to_time(self.clock.0.now());
        let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(e) = local.get_mut(pod_uid) else {
            return false;
        };
        let snapshot = self
            .foreign
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(pod_uid)
            .map(|s| s.conditions.clone());
        let foreign: Vec<v1::PodCondition> = snapshot.unwrap_or_else(|| {
            e.status
                .conditions
                .iter()
                .filter(|c| !is_owned_condition(&c.type_, e.owns_disruption_target))
                .cloned()
                .collect()
        });
        if e.gone || is_terminal_phase(&e.status.phase) {
            return false;
        }
        let is_it = |s: &v1::ContainerStatus| {
            !s.container_id.is_empty()
                && (s.container_id == container_id
                    || s.container_id
                        .split_once("://")
                        .is_some_and(|(_, id)| id == container_id))
        };
        let Some(cs) = e
            .status
            .container_statuses
            .iter()
            .chain(e.status.init_container_statuses.iter())
            .find(|s| is_it(s))
        else {
            return false;
        };
        // Never ready while not started (upstream `UpdatePodStatus`:
        // `ready = started && readiness`).
        let ready = ready && cs.started == Some(true);
        if cs.ready == ready {
            return false;
        }
        let mut next = (*e.status).clone();
        if let Some(cs) = next
            .container_statuses
            .iter_mut()
            .chain(next.init_container_statuses.iter_mut())
            .find(|s| is_it(s))
        {
            cs.ready = ready;
        }
        for mut c in readiness_conditions(&e.pod, &next, &foreign) {
            match next.conditions.iter_mut().find(|o| o.type_ == c.type_) {
                Some(o) => {
                    c.last_transition_time = if o.status == c.status {
                        o.last_transition_time
                    } else {
                        now
                    };
                    *o = c;
                }
                None => {
                    c.last_transition_time = now;
                    next.conditions.push(c);
                }
            }
        }
        e.status = Arc::new(next);
        e.version = e.version.saturating_add(1);
        e.revision = e.revision.saturating_add(1);
        e.failures = 0;
        e.retry_at = None;
        self.write_observed(pod_uid, &e.status);
        drop(local);
        self.publish_wake.notify_one();
        true
    }

    /// Delivers the latest local status of `uid` to the API now (no-op when
    /// that version is already there). Used by the background publisher and
    /// by callers that must not proceed before delivery (a terminating pod's
    /// final status, before its logs or the pod itself are removed).
    ///
    /// # Errors
    /// The delivery failed; it stays queued and is retried with back-off.
    pub async fn publish(&self, uid: &str) -> Result<StatusWrite> {
        // Held across the read of the latest version and its write: a
        // concurrent delivery finishes first, then this one sends what is
        // latest by then.
        let _serial = self.deliver.lock().await;
        let (pod, status, version, owns, drifted) = {
            let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(e) = local.get_mut(uid) else {
                return Ok(StatusWrite::Unchanged);
            };
            if e.gone {
                return Ok(StatusWrite::Gone);
            }
            if e.synced >= e.version && !e.reconcile {
                return Ok(StatusWrite::Unchanged);
            }
            (
                Arc::clone(&e.pod),
                Arc::clone(&e.status),
                e.version,
                e.owns_disruption_target,
                !std::mem::take(&mut e.drift_rv).is_empty(),
            )
        };
        if drifted {
            // Neither unchanged shortcut may be trusted: read the live pod.
            self.distrust_last(uid);
        }
        let out = Box::pin(self.sync_with_disruption_target(&pod, &status, owns)).await;
        let last = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .and_then(Option::as_ref)
            .cloned();
        let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = local.get_mut(uid) {
            match &out {
                Ok(StatusWrite::Gone) if self.mirrors.is_static_uid(uid) => {
                    e.retry_at = Some(tokio::time::Instant::now() + PUBLISH_RETRY_INITIAL);
                }
                Ok(StatusWrite::Gone) => e.gone = true,
                Ok(_) => {
                    let converged = last.as_ref().is_some_and(|l| {
                        status_by_kubelet_equal(
                            l.status.as_ref(),
                            &e.status,
                            e.owns_disruption_target,
                        )
                    });
                    e.synced = e.synced.max(if converged { e.version } else { version });
                    e.failures = 0;
                    e.retry_at = None;
                    // Drift observed during this delivery and newer than
                    // what it wrote or read is still in the API.
                    if last.as_ref().is_some_and(|l| rv_older(&l.rv, &e.drift_rv)) {
                        e.reconcile = true;
                    } else {
                        e.drift_rv.clear();
                        e.reconcile &= e.synced < e.version;
                    }
                }
                Err(_) => {
                    let delay = PUBLISH_RETRY_INITIAL
                        .saturating_mul(1u32 << e.failures.min(5))
                        .min(PUBLISH_RETRY_MAX);
                    e.failures = e.failures.saturating_add(1);
                    e.retry_at = Some(tokio::time::Instant::now() + delay);
                }
            }
        }
        out
    }

    /// The asynchronous status publisher (upstream `statusManager.Start`
    /// loop, `syncBatch` / `syncPod`, `status_manager.go:1168-1182`):
    /// delivers every local status whose latest version is not in the API
    /// yet, retrying failed deliveries with back-off. Runs until the task is
    /// aborted (kubelet shutdown).
    pub async fn run_publisher(&self) {
        loop {
            let wake = self.publish_wake.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            let now = tokio::time::Instant::now();
            let (due, next): (Vec<String>, Option<tokio::time::Instant>) = {
                let local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
                let pending = local
                    .iter()
                    .filter(|(_, e)| !e.gone && (e.synced < e.version || e.reconcile));
                let mut next = None::<tokio::time::Instant>;
                let mut due = Vec::new();
                for (uid, e) in pending {
                    match e.retry_at {
                        Some(at) if at > now => next = Some(next.map_or(at, |n| n.min(at))),
                        _ => due.push(uid.clone()),
                    }
                }
                (due, next)
            };
            for uid in &due {
                let _delivered = self.publish(uid).await.is_ok();
            }
            if !due.is_empty() {
                // Re-scan: new versions or retries may be due already.
                continue;
            }
            match next {
                Some(at) => {
                    tokio::select! {
                        () = wake => {}
                        () = tokio::time::sleep_until(at) => {}
                    }
                }
                None => wake.await,
            }
        }
    }

    /// Attaches the kubelet's local pod informer lister so status writes verify
    /// UID and merge foreign conditions / DRA claim statuses locally before
    /// sending a compact `PATCH /pods/<name>/status` (falling back to `GET` on
    /// `409 Conflict` or cache miss).
    #[must_use]
    pub fn with_lister(mut self, lister: rk_informer::Lister<PodObj>) -> Self {
        self.lister = Some(lister);
        self
    }

    /// Shared read handle to the latest observed `PodStatus` per pod UID.
    #[must_use]
    pub fn observed_cache(&self) -> Arc<Mutex<HashMap<String, Arc<v1::PodStatus>>>> {
        Arc::clone(&self.observed)
    }

    /// Total successful writes.
    #[must_use]
    pub fn writes(&self) -> u64 {
        self.writes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Last status written for `uid`.
    #[must_use]
    pub fn last(&self, uid: &str) -> Option<v1::PodStatus> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .and_then(Option::as_ref)
            .map(|lw| (*lw.status).clone())
    }

    /// `observedGeneration` of the status last written for `uid`, without
    /// cloning that status.
    #[must_use]
    pub fn last_observed_generation(&self, uid: &str) -> Option<i64> {
        // F-330 r3: the local status is what this kubelet last set (its
        // delivery follows asynchronously).
        let local = self
            .local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .map(|e| e.status.observed_generation);
        local.or_else(|| {
            self.last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(uid)
                .and_then(Option::as_ref)
                .map(|lw| lw.status.observed_generation)
        })
    }

    /// Forgets `uid` (worker removed).
    pub fn forget(&self, uid: &str) {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(uid);
        let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        local.remove(uid);
        self.foreign
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(uid);
        self.observed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(uid);
    }

    async fn get_pod(&self, ns: &str, name: &str) -> Result<Option<v1::Pod>> {
        match self
            .client
            .get_typed::<PodObj>(
                &self.ctx,
                NamespaceScope::namespaced(ns),
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(p) => Ok(Some(p.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(Error::api("get pod", e)),
        }
    }

    /// Looks up the latest known `(resourceVersion, status)` for `pod` from
    /// the local informer lister (preferring a strictly newer write from
    /// `self.last` if the watch has not delivered our own previous write yet).
    /// Returns `Ok(None)` on cache miss; `Err(())` when the lister already
    /// holds a different UID (this pod UID is gone).
    fn cached_base(
        &self,
        pod: &v1::Pod,
        api_uid: &str,
    ) -> std::result::Result<Option<StatusBase>, ()> {
        let Some(cached) = self
            .lister
            .as_ref()
            .and_then(|l| l.get(&pod.metadata.namespace, &pod.metadata.name))
        else {
            return Ok(None);
        };
        if cached.0.metadata.uid != api_uid {
            return Err(());
        }
        let newer_last = {
            let g = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = g.get(&pod.metadata.uid);
            if matches!(entry, Some(None)) {
                return Ok(None);
            }
            entry.and_then(Option::as_ref).and_then(|lw| {
                let lw_rv = lw.rv.parse::<u64>().ok()?;
                let cached_rv = cached.0.metadata.resource_version.parse::<u64>().ok()?;
                (lw_rv > cached_rv).then(|| (lw.rv.clone(), (*lw.status).clone()))
            })
        };
        let (rv, status) = newer_last.unwrap_or_else(|| {
            (
                cached.0.metadata.resource_version.clone(),
                cached.0.status.clone(),
            )
        });
        Ok(Some(StatusBase {
            rv,
            status,
            gates: cached.0.spec.readiness_gates.clone(),
        }))
    }

    /// Writes `status` for `pod` unless unchanged (see module docs).
    ///
    /// Does not claim ownership of `DisruptionTarget`: any live condition
    /// written by another controller (e.g. scheduler preemption) is preserved
    /// verbatim across retries. Call [`Self::sync_with_disruption_target`]
    /// with `owns_disruption_target = true` when the kubelet itself is
    /// evicting the pod.
    ///
    /// # Errors
    /// API failures after [`MAX_STATUS_RETRIES`] attempts.
    pub async fn sync(&self, pod: &v1::Pod, status: &v1::PodStatus) -> Result<StatusWrite> {
        self.sync_with_disruption_target(pod, status, false).await
    }

    /// Writes `status` for `pod`, taking ownership of `DisruptionTarget` only
    /// when `owns_disruption_target` is `true` (a local kubelet eviction
    /// decision). Otherwise the live object's `DisruptionTarget` (including
    /// updates or removals by another writer) is preserved.
    ///
    /// Uses the local pod informer lister when attached to avoid a pre-write
    /// `GET`, sending a compact MergePatch carrying only changed kubelet-owned
    /// `status` fields (plus `metadata.uid` / `resourceVersion` CAS checks) and
    /// falling back to `GET` on `409 Conflict` or cache miss.
    ///
    /// # Errors
    /// API failures after [`MAX_STATUS_RETRIES`] attempts.
    pub async fn sync_with_disruption_target(
        &self,
        pod: &v1::Pod,
        status: &v1::PodStatus,
        owns_disruption_target: bool,
    ) -> Result<StatusWrite> {
        self.sync_inner(pod, status, None, owns_disruption_target)
            .await
    }

    /// Like [`Self::sync_with_disruption_target`], sharing `status` across
    /// the caller's [`PodStatusMemo`], `observed`, and `last` caches instead
    /// of keeping three separate deep clones of `v1::PodStatus`.
    ///
    /// # Errors
    /// API failures after [`MAX_STATUS_RETRIES`] attempts.
    pub async fn sync_arc(
        &self,
        pod: &v1::Pod,
        status: &Arc<v1::PodStatus>,
        owns_disruption_target: bool,
    ) -> Result<StatusWrite> {
        self.sync_inner(pod, status, Some(status), owns_disruption_target)
            .await
    }

    async fn delivery_base(
        &self,
        pod: &v1::Pod,
        api_uid: &str,
        use_lister: bool,
    ) -> Result<Option<StatusBase>> {
        if use_lister {
            match self.cached_base(pod, api_uid) {
                Ok(Some(base)) => return Ok(Some(base)),
                Err(()) => return Ok(None),
                Ok(None) => {}
            }
        }
        let Some(fresh) = self
            .get_pod(&pod.metadata.namespace, &pod.metadata.name)
            .await?
        else {
            return Ok(None);
        };
        if fresh.metadata.uid != api_uid {
            return Ok(None);
        }
        Ok(Some(StatusBase {
            rv: fresh.metadata.resource_version,
            status: fresh.status,
            gates: fresh.spec.readiness_gates,
        }))
    }

    fn observe_shared(
        &self,
        uid: &str,
        status: &v1::PodStatus,
        shared: Option<&Arc<v1::PodStatus>>,
    ) -> Option<Arc<v1::PodStatus>> {
        let local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        if local.contains_key(uid) {
            // The worker already updated the observed view under this lock.
            shared.map(Arc::clone)
        } else {
            Some(self.cache_observation(uid, status, shared))
        }
    }

    async fn sync_inner(
        &self,
        pod: &v1::Pod,
        status: &v1::PodStatus,
        shared: Option<&Arc<v1::PodStatus>>,
        owns_disruption_target: bool,
    ) -> Result<StatusWrite> {
        let uid = pod.metadata.uid.as_str();
        let (Some(api_uid), _) = self.mirrors.resolve_status_target(uid) else {
            return Ok(StatusWrite::Gone);
        };
        let shared_arc = self.observe_shared(uid, status, shared);
        // Compare in place: never clone the last written status just to read it.
        if self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .and_then(Option::as_ref)
            .is_some_and(|prev| {
                shared_arc
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(&prev.status, s))
                    || !status_differs(&prev.status, status)
            })
        {
            return Ok(StatusWrite::Unchanged);
        }
        let mut use_lister = self.lister.is_some();
        for _ in 0..MAX_STATUS_RETRIES {
            let Some(StatusBase {
                rv: base_rv,
                status: base_status,
                gates,
            }) = Box::pin(self.delivery_base(pod, &api_uid, use_lister)).await?
            else {
                return Ok(StatusWrite::Gone);
            };
            // R3-7 / R4-1: the authoritative foreign conditions, removals
            // included (ordered by RV; does not mark `written_rv` until write).
            self.adopt_foreign_with_write(uid, &base_status, &base_rv, false);
            let mut next = merge_pod_status(&base_status, status, owns_disruption_target);
            let now = to_time(self.clock.0.now());
            // R3-4 (`kubelet_pods.go:1938-1950`): a terminal phase recorded
            // for this UID by another writer supersedes a non-terminal
            // delivery (the API refuses terminal -> non-terminal); also an
            // older publication racing it re-reads here after its conflict.
            if supersede_with_terminal(&mut next, &base_status, now) {
                self.supersede_local(uid, &base_status);
            }
            // A readiness gate the live merge (or a conflict retry) brought
            // in decides `Ready` of what is written now, not only at the
            // next pod sync.
            reevaluate_ready_gates(&gates, &mut next, now);
            let dropping = self.drop_evaluation(uid, &mut next);
            if !status_differs(&base_status, &next) {
                if dropping {
                    self.evaluation_dropped(uid);
                }
                self.adopt_foreign(uid, &base_status, &base_rv);
                let stored = match &shared_arc {
                    Some(s) if **s == next => Arc::clone(s),
                    _ => Arc::new(next),
                };
                self.store(uid, base_rv, stored);
                return Ok(StatusWrite::Unchanged);
            }
            let patch = build_pod_status_patch(&api_uid, &base_rv, &base_status, &next)?;
            match Box::pin(self.client.patch_status::<PodObj>(
                &self.ctx,
                NamespaceScope::namespaced(&pod.metadata.namespace),
                &pod.metadata.name,
                patch,
                &PatchOptions::default(),
            ))
            .await
            {
                Ok(written) => {
                    self.writes
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if dropping {
                        self.evaluation_dropped(uid);
                    }
                    self.adopt_foreign(
                        uid,
                        &written.0.status,
                        &written.0.metadata.resource_version,
                    );
                    let stored = match &shared_arc {
                        Some(s) if **s == written.0.status => Arc::clone(s),
                        _ => Arc::new(written.0.status),
                    };
                    self.store(uid, written.0.metadata.resource_version, stored);
                    return Ok(StatusWrite::Updated);
                }
                Err(e) if e.is_conflict() => {
                    use_lister = false;
                }
                Err(e) if e.is_not_found() => return Ok(StatusWrite::Gone),
                Err(e) => {
                    // Ambiguous (timeout, lost response): the write may or
                    // may not have been applied, so the "last written"
                    // shortcut is no longer trusted — the next delivery
                    // always reads the live object (UID checked) and
                    // reconciles (upstream `status_manager.go:1212-1228,
                    // 1276-1300`), even when its status equals the last one
                    // known to be written.
                    self.distrust_last(uid);
                    return Err(Error::api("update pod status", e));
                }
            }
        }
        Err(err(
            ErrorKind::Api,
            "pod status: conflict retries exhausted",
        ))
    }

    /// The next delivery of `uid` reads the live pod: what was last written
    /// may no longer be what the API holds.
    fn distrust_last(&self, uid: &str) {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(uid.to_owned(), None);
    }

    fn store(&self, uid: &str, rv: String, s: Arc<v1::PodStatus>) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        match last.get_mut(uid) {
            Some(slot) => {
                *slot = Some(LastWritten { rv, status: s });
            }
            None => {
                last.insert(uid.to_owned(), Some(LastWritten { rv, status: s }));
            }
        }
    }

    /// Final deletion of a terminated pod (`gracePeriodSeconds=0`, UID
    /// precondition so a recreated same-name pod is never deleted).
    ///
    /// # Errors
    /// API failures other than `404` / precondition conflicts.
    pub async fn delete_pod(&self, pod: &v1::Pod) -> Result<bool> {
        let opts = DeleteOptions {
            grace_period_seconds: Some(0),
            preconditions: Some(Box::new(Preconditions {
                uid: Some(pod.metadata.uid.clone()),
                resource_version: None,
            })),
            ..DeleteOptions::default()
        };
        match self
            .client
            .delete_typed::<PodObj>(
                &self.ctx,
                NamespaceScope::namespaced(pod.metadata.namespace.as_str()),
                &pod.metadata.name,
                &opts,
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if e.is_not_found() || e.is_conflict() => Ok(false),
            Err(e) => Err(Error::api("delete pod", e)),
        }
    }
}

/// Upstream `updateStatusInternal` `checkAndRecordTerminations`: increments
/// `kubelet_terminated_containers_total{container_type, exit_code, reason}`
/// for every container that newly transitioned to `Terminated` (once per
/// container per pod).
fn record_container_terminations(prev: Option<&v1::PodStatus>, new: &v1::PodStatus) {
    fn record(prev: &[v1::ContainerStatus], new: &[v1::ContainerStatus], kind: &str) {
        for new_status in new {
            let Some(terminated) = new_status.state.terminated.as_deref() else {
                continue;
            };
            let was_terminated = prev
                .iter()
                .find(|s| s.name == new_status.name)
                .is_some_and(|s| s.state.terminated.is_some());
            if !was_terminated {
                let exit = terminated.exit_code.to_string();
                rk_metrics::global().kubelet().inc_terminated_container(
                    kind,
                    &exit,
                    &terminated.reason,
                );
            }
        }
    }
    let empty = v1::PodStatus::default();
    let prev = prev.unwrap_or(&empty);
    record(
        &prev.init_container_statuses,
        &new.init_container_statuses,
        "init_container",
    );
    record(
        &prev.container_statuses,
        &new.container_statuses,
        "container",
    );
    record(
        &prev.ephemeral_container_statuses,
        &new.ephemeral_container_statuses,
        "ephemeral_container",
    );
}

/// Merges kubelet-computed `status` onto the live/cached `base` status,
/// keeping foreign conditions, `nominatedNodeName`, and `NodeRestriction`-protected
/// DRA claim statuses verbatim.
fn merge_pod_status(
    base: &v1::PodStatus,
    status: &v1::PodStatus,
    owns_disruption_target: bool,
) -> v1::PodStatus {
    let mut next = status.clone();
    let owned = |ty: &str| {
        kubelet_owned_condition(ty) || (owns_disruption_target && ty == "DisruptionTarget")
    };
    next.conditions.retain(|c| owned(c.type_.as_str()));
    for c in &base.conditions {
        if !owned(c.type_.as_str()) {
            next.conditions.push(c.clone());
        }
    }
    // A newer binding may have changed details or readiness while this
    // delivery was queued. Advance only the generation on a live copy.
    if let Some(c) = status.conditions.iter().find(|c| c.type_ == "PodScheduled") {
        if let Some(slot) = next
            .conditions
            .iter_mut()
            .find(|x| x.type_ == "PodScheduled")
        {
            slot.observed_generation = slot.observed_generation.max(c.observed_generation);
        } else {
            next.conditions.push(c.clone());
        }
    }
    next.nominated_node_name
        .clone_from(&base.nominated_node_name);
    next.resource_claim_statuses
        .clone_from(&base.resource_claim_statuses);
    next.extended_resource_claim_status
        .clone_from(&base.extended_resource_claim_status);
    next.extra_node_allocatable_resources
        .clone_from(&base.extra_node_allocatable_resources);
    next.volume_statuses.clone_from(&base.volume_statuses);
    next
}

fn diff_str(
    prev: &str,
    next: &str,
    dst: &mut String,
    key: &'static str,
    cleared: &mut Vec<(&'static str, &'static [u8])>,
) {
    if next != prev {
        next.clone_into(dst);
        if next.is_empty() {
            cleared.push((key, b"null"));
        }
    }
}

fn diff_vec<T: Clone + PartialEq>(
    prev: &[T],
    next: &[T],
    dst: &mut Vec<T>,
    key: &'static str,
    cleared: &mut Vec<(&'static str, &'static [u8])>,
) {
    if next != prev {
        dst.extend_from_slice(next);
        if next.is_empty() {
            cleared.push((key, b"null"));
        }
    }
}

fn diff_opt<T: Clone + PartialEq>(
    prev: &Option<T>,
    next: &Option<T>,
    dst: &mut Option<T>,
    key: &'static str,
    cleared: &mut Vec<(&'static str, &'static [u8])>,
) {
    if next != prev {
        dst.clone_from(next);
        if next.is_none() {
            cleared.push((key, b"null"));
        }
    }
}

fn diff_pod_status_scalars(
    prev: &v1::PodStatus,
    next: &v1::PodStatus,
    diff: &mut v1::PodStatus,
    cleared: &mut Vec<(&'static str, &'static [u8])>,
) {
    if next.observed_generation != prev.observed_generation {
        diff.observed_generation = next.observed_generation;
        if next.observed_generation == 0 {
            cleared.push(("observedGeneration", b"0"));
        }
    }
    diff_str(&prev.phase, &next.phase, &mut diff.phase, "phase", cleared);
    diff_str(
        &prev.message,
        &next.message,
        &mut diff.message,
        "message",
        cleared,
    );
    diff_str(
        &prev.reason,
        &next.reason,
        &mut diff.reason,
        "reason",
        cleared,
    );
    diff_str(
        &prev.host_ip,
        &next.host_ip,
        &mut diff.host_ip,
        "hostIP",
        cleared,
    );
    diff_str(
        &prev.pod_ip,
        &next.pod_ip,
        &mut diff.pod_ip,
        "podIP",
        cleared,
    );
    diff_str(
        &prev.qos_class,
        &next.qos_class,
        &mut diff.qos_class,
        "qosClass",
        cleared,
    );
    diff_str(
        &prev.resize,
        &next.resize,
        &mut diff.resize,
        "resize",
        cleared,
    );
    diff_opt(
        &prev.start_time,
        &next.start_time,
        &mut diff.start_time,
        "startTime",
        cleared,
    );
}

fn diff_pod_status_collections(
    prev: &v1::PodStatus,
    next: &v1::PodStatus,
    diff: &mut v1::PodStatus,
    cleared: &mut Vec<(&'static str, &'static [u8])>,
) {
    diff_vec(
        &prev.conditions,
        &next.conditions,
        &mut diff.conditions,
        "conditions",
        cleared,
    );
    diff_vec(
        &prev.host_ips,
        &next.host_ips,
        &mut diff.host_ips,
        "hostIPs",
        cleared,
    );
    diff_vec(
        &prev.pod_ips,
        &next.pod_ips,
        &mut diff.pod_ips,
        "podIPs",
        cleared,
    );
    diff_vec(
        &prev.init_container_statuses,
        &next.init_container_statuses,
        &mut diff.init_container_statuses,
        "initContainerStatuses",
        cleared,
    );
    diff_vec(
        &prev.container_statuses,
        &next.container_statuses,
        &mut diff.container_statuses,
        "containerStatuses",
        cleared,
    );
    diff_vec(
        &prev.ephemeral_container_statuses,
        &next.ephemeral_container_statuses,
        &mut diff.ephemeral_container_statuses,
        "ephemeralContainerStatuses",
        cleared,
    );
    diff_opt(
        &prev.allocated_resources,
        &next.allocated_resources,
        &mut diff.allocated_resources,
        "allocatedResources",
        cleared,
    );
    diff_opt(
        &prev.resources,
        &next.resources,
        &mut diff.resources,
        "resources",
        cleared,
    );
}

/// Builds a compact RFC 7396 MergePatch carrying only the changed kubelet-owned
/// fields of `Pod.status` plus `metadata.uid` and `metadata.resourceVersion`
/// preconditions. Never emits `spec`, `annotations`, `labels`, `managedFields`,
/// `nominatedNodeName`, or DRA resource-claim statuses.
fn build_pod_status_patch(
    uid: &str,
    rv: &str,
    prev: &v1::PodStatus,
    next: &v1::PodStatus,
) -> Result<PatchBody> {
    const _: () = assert!(<v1::PodStatus as rk_api_meta::schema::Message>::FIELD_COUNT == 22);
    let mut diff = v1::PodStatus::default();
    let mut cleared: Vec<(&'static str, &'static [u8])> = Vec::new();
    diff_pod_status_scalars(prev, next, &mut diff, &mut cleared);
    diff_pod_status_collections(prev, next, &mut diff, &mut cleared);

    let mut status_json = crate::api::encode_json_bytes(&diff)
        .map_err(|e| Error::api("encode pod status patch", e))?;
    for (field, raw) in cleared {
        crate::api::append_json_field(&mut status_json, field, raw);
    }
    let mut body = Vec::with_capacity(status_json.len() + uid.len() + rv.len() + 64);
    body.extend_from_slice(b"{\"metadata\":{");
    let mut sep = false;
    if !uid.is_empty() {
        body.extend_from_slice(b"\"uid\":");
        crate::api::write_json_str(uid, &mut body);
        sep = true;
    }
    if !rv.is_empty() {
        if sep {
            body.push(b',');
        }
        body.extend_from_slice(b"\"resourceVersion\":");
        crate::api::write_json_str(rv, &mut body);
    }
    body.extend_from_slice(b"},\"status\":");
    body.extend_from_slice(&status_json);
    body.push(b'}');
    Ok(PatchBody::merge_patch(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::ContainerExit;
    use rk_client_api::UpdateOptions;

    #[test]
    fn dual_stack_status_preserves_primary_and_both_address_lists() {
        let ips = vec!["192.0.2.1".to_owned(), "fd77:1::1".to_owned()];
        let input = PodStatusInput {
            host_ip: "192.0.2.1".into(),
            secondary_host_ip: Some("fd77:1::1".into()),
            pod_ips: ips.clone(),
            ..Default::default()
        };
        let status = compute_pod_status(&v1::Pod::default(), &input, SystemTime::UNIX_EPOCH);
        assert_eq!(status.host_ip, "192.0.2.1");
        assert_eq!(status.pod_ip, status.host_ip);
        assert_eq!(
            status
                .host_ips
                .into_iter()
                .map(|i| i.ip)
                .collect::<Vec<_>>(),
            ips
        );
        assert_eq!(
            status.pod_ips.into_iter().map(|i| i.ip).collect::<Vec<_>>(),
            ips
        );
    }

    fn ctr(name: &str) -> v1::Container {
        v1::Container {
            name: name.to_owned(),
            image: "busybox".to_owned(),
            ..v1::Container::default()
        }
    }

    fn info(state: ContainerRunState, code: Option<i32>) -> ContainerInfo {
        ContainerInfo {
            id: "k1-0".to_owned(),
            pod_uid: "u".to_owned(),
            name: "c".to_owned(),
            attempt: 0,
            state,
            created_ns: 1,
            started_ns: 2_000_000_000,
            exit: code.map(|c| ContainerExit {
                code: c,
                signal: 0,
                reason: if c == 0 { "Completed" } else { "Error" }.to_owned(),
                finished_ns: 3_000_000_000,
            }),
            logs_drained: Some(state == ContainerRunState::Exited),
        }
    }

    /// Previous (clone-based) implementation, kept as the oracle.
    fn reference_status_differs(a: &v1::PodStatus, b: &v1::PodStatus) -> bool {
        let strip = |s: &v1::PodStatus| {
            let mut s = s.clone();
            for c in &mut s.conditions {
                c.last_probe_time = Time::ZERO;
            }
            s
        };
        strip(a) != strip(b)
    }

    fn status_variants() -> Vec<v1::PodStatus> {
        let base = v1::PodStatus {
            observed_generation: 3,
            phase: "Running".to_owned(),
            conditions: vec![v1::PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                last_probe_time: Time::from_unix(10, 0),
                last_transition_time: Time::from_unix(5, 0),
                reason: "ContainersReady".to_owned(),
                message: "ok".to_owned(),
                observed_generation: 2,
            }],
            message: "m".to_owned(),
            reason: "r".to_owned(),
            nominated_node_name: "n1".to_owned(),
            host_ip: "10.0.0.1".to_owned(),
            host_ips: vec![v1::HostIP {
                ip: "10.0.0.1".to_owned(),
            }],
            pod_ip: "10.1.0.2".to_owned(),
            pod_ips: vec![v1::PodIP {
                ip: "10.1.0.2".to_owned(),
            }],
            start_time: Some(Time::from_unix(1, 0)),
            container_statuses: vec![v1::ContainerStatus {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                ..v1::ContainerStatus::default()
            }],
            qos_class: "Burstable".to_owned(),
            resize: "InProgress".to_owned(),
            ..v1::PodStatus::default()
        };
        let mut out = vec![base.clone()];
        let mut push = |f: fn(&mut v1::PodStatus)| {
            let mut s = base.clone();
            f(&mut s);
            out.push(s);
        };
        push(|s| s.observed_generation += 1);
        push(|s| s.phase = "Pending".to_owned());
        push(|s| s.conditions[0].status = "False".to_owned());
        push(|s| s.conditions[0].type_ = "Initialized".to_owned());
        push(|s| s.conditions[0].reason = "other".to_owned());
        push(|s| s.conditions[0].message = "other".to_owned());
        push(|s| s.conditions[0].last_transition_time = Time::from_unix(6, 0));
        push(|s| s.conditions[0].observed_generation += 1);
        push(|s| s.conditions.push(v1::PodCondition::default()));
        push(|s| s.message = "m2".to_owned());
        push(|s| s.reason = "r2".to_owned());
        push(|s| s.nominated_node_name = "n2".to_owned());
        push(|s| s.host_ip = "10.0.0.2".to_owned());
        push(|s| s.host_ips.clear());
        push(|s| s.pod_ip = "10.1.0.3".to_owned());
        push(|s| s.pod_ips.clear());
        push(|s| s.start_time = None);
        push(|s| s.container_statuses[0].image = "other".to_owned());
        push(|s| s.qos_class = "BestEffort".to_owned());
        push(|s| s.resize = "Infeasible".to_owned());
        out
    }

    #[test]
    fn status_differs_matches_clone_reference_and_ignores_probe_time() {
        let variants = status_variants();
        for (i, a) in variants.iter().enumerate() {
            for (j, b) in variants.iter().enumerate() {
                assert_eq!(
                    status_differs(a, b),
                    reference_status_differs(a, b),
                    "variant {i} vs {j}"
                );
            }
        }
        let mut probed = variants[0].clone();
        probed.conditions[0].last_probe_time = Time::from_unix(99, 0);
        assert!(!status_differs(&variants[0], &probed));
    }

    /// Pod with 32 previous conditions: the 4 kubelet ones, `PodScheduled`
    /// and 27 readiness-gate conditions (all `True`), plus two kubelet-owned
    /// resize conditions, every container started and ready.
    fn pod_with_32_conditions() -> (v1::Pod, PodStatusInput) {
        let mut pod = v1::Pod::default();
        let cond = |ty: &str| v1::PodCondition {
            type_: ty.to_owned(),
            status: "True".to_owned(),
            last_transition_time: Time::from_unix(7, 0),
            ..v1::PodCondition::default()
        };
        for ty in KUBELET_CONDITIONS {
            pod.status.conditions.push(cond(ty));
        }
        pod.status.conditions.push(cond("PodScheduled"));
        for i in 0..27 {
            let ty = format!("example.com/gate-{i:02}");
            pod.spec.readiness_gates.push(v1::PodReadinessGate {
                condition_type: ty.clone(),
            });
            pod.status.conditions.push(cond(&ty));
        }
        assert_eq!(pod.status.conditions.len(), 32);
        let input = PodStatusInput {
            app: vec![ContainerView {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            owned_conditions: vec![
                v1::PodCondition {
                    type_: "PodResizePending".to_owned(),
                    status: "True".to_owned(),
                    ..v1::PodCondition::default()
                },
                v1::PodCondition {
                    type_: "PodResizeInProgress".to_owned(),
                    status: "True".to_owned(),
                    ..v1::PodCondition::default()
                },
            ],
            ..PodStatusInput::default()
        };
        (pod, input)
    }

    /// Probe: previous-condition scan steps of one `pod_conditions` call
    /// over 32 previous conditions (27 readiness gates).
    #[test]
    fn pod_conditions_scan_steps_for_32_conditions() {
        let (pod, input) = pod_with_32_conditions();
        let statuses = reconcile(&pod, &pod.status, &input, false);
        COND_SCAN_STEPS.with(|c| c.set(0));
        let mut clock_read = false;
        let conds = pod_conditions(
            &pod,
            &pod.status,
            &input,
            (statuses.init.as_slice(), statuses.app.as_slice()),
            false,
            true,
            SystemTime::UNIX_EPOCH,
            &mut clock_read,
        );
        let n = COND_SCAN_STEPS.with(std::cell::Cell::get);
        assert_eq!(
            conds
                .iter()
                .find(|c| c.type_ == "Ready")
                .map(|c| c.status.as_str()),
            Some("True"),
            "all readiness gates are True"
        );
        assert_eq!(conds.len(), 32 + 2);
        const POD_CONDITIONS_SCAN_BUDGET: usize = 165;
        assert!(
            n <= POD_CONDITIONS_SCAN_BUDGET,
            "POD_CONDITIONS_SCAN measured {n}"
        );
    }

    /// Deterministic xorshift64* stream for the randomized tests.
    struct Rng(u64);

    impl Rng {
        fn step(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: u64) -> usize {
            usize::try_from(self.step() % n).unwrap()
        }

        fn flip(&mut self) -> bool {
            self.step() & 1 == 1
        }
    }

    fn quantity(s: &str) -> rk_api_meta::Quantity {
        s.parse().unwrap()
    }

    /// The pre-optimization readiness-gate check (scan per gate), kept as
    /// the oracle.
    fn reference_readiness_gates_ok(pod: &v1::Pod) -> bool {
        pod.spec.readiness_gates.iter().all(|g| {
            pod.status
                .conditions
                .iter()
                .any(|c| c.type_ == g.condition_type && c.status == "True")
        })
    }

    #[test]
    fn readiness_gates_ok_matches_per_gate_scan() {
        let mut rng = Rng(0x5EED_0001);
        for _ in 0..2000 {
            let mut pod = v1::Pod::default();
            for _ in 0..rng.below(10) {
                pod.spec.readiness_gates.push(v1::PodReadinessGate {
                    condition_type: format!("g{}", rng.below(8)),
                });
            }
            for _ in 0..rng.below(12) {
                pod.status.conditions.push(v1::PodCondition {
                    type_: format!("g{}", rng.below(8)),
                    status: if rng.flip() { "True" } else { "False" }.to_owned(),
                    ..v1::PodCondition::default()
                });
            }
            assert_eq!(
                readiness_gates_ok(&pod, &pod.status),
                reference_readiness_gates_ok(&pod),
                "{pod:?}"
            );
        }
    }

    /// Generated `PodStatus` fields (JSON names) that [`status_differs`]
    /// deliberately ignores. Empty: every field is compared.
    const POD_STATUS_IGNORED: &[&str] = &[];
    /// Generated `PodCondition` fields that [`status_differs`] deliberately
    /// ignores.
    const POD_CONDITION_IGNORED: &[&str] = &["lastProbeTime"];

    /// Changes one generated field through the apigen `Message` visitor so it
    /// no longer compares equal (`PartialEq`) to its previous value.
    #[derive(Default)]
    struct Perturb {
        done: bool,
    }

    impl rk_api_meta::schema::FieldVisitorMut for Perturb {
        fn field<T: rk_api_meta::schema::Value + Default>(&mut self, _idx: u8, value: &mut T) {
            value.accept_mut(self);
        }
    }

    impl rk_api_meta::schema::ValueVisitorMut for Perturb {
        fn bool(&mut self, v: &mut bool) {
            *v = !*v;
            self.done = true;
        }
        fn i32(&mut self, v: &mut i32) {
            *v = v.wrapping_add(1);
            self.done = true;
        }
        fn i64(&mut self, v: &mut i64) {
            *v = v.wrapping_add(1);
            self.done = true;
        }
        fn u32(&mut self, v: &mut u32) {
            *v = v.wrapping_add(1);
            self.done = true;
        }
        fn u64(&mut self, v: &mut u64) {
            *v = v.wrapping_add(1);
            self.done = true;
        }
        fn f64(&mut self, v: &mut f64) {
            *v += 1.0;
            self.done = true;
        }
        fn string(&mut self, v: &mut String) {
            v.push('x');
            self.done = true;
        }
        fn bytes(&mut self, v: &mut Vec<u8>) {
            v.push(1);
            self.done = true;
        }
        fn well_known<W: rk_api_meta::schema::WellKnown>(&mut self, v: &mut W) {
            match rk_api_meta::WellKnownMut::of(v) {
                Some(rk_api_meta::WellKnownMut::Time(t)) => {
                    *t = Time::from_unix(t.unix_seconds().wrapping_add(1), 0);
                    self.done = true;
                }
                Some(rk_api_meta::WellKnownMut::Quantity(q)) => {
                    let one = rk_api_meta::Quantity::parse("1").unwrap();
                    let two = rk_api_meta::Quantity::parse("2").unwrap();
                    *q = if *q == one { two } else { one };
                    self.done = true;
                }
                Some(rk_api_meta::WellKnownMut::IntOrString(x)) => {
                    *x = rk_api_meta::IntOrString::from_int(x.int_val().wrapping_add(1));
                    self.done = true;
                }
                // Not reachable from the fields below today; `done` stays
                // false so the test names the field to teach `Perturb`.
                _ => {}
            }
        }
        fn message<M: Message>(&mut self, v: &mut M) {
            // Changing any one field changes the message.
            v.visit_field_mut(0, self);
        }
        fn option<T: rk_api_meta::schema::Value + Default>(&mut self, v: &mut Option<T>) {
            match v {
                None => {
                    *v = Some(T::default());
                    self.done = true;
                }
                Some(inner) => inner.accept_mut(self),
            }
        }
        fn list<T: rk_api_meta::schema::Value + Default>(&mut self, v: &mut Vec<T>) {
            v.push(T::default());
            self.done = true;
        }
        fn map<T: rk_api_meta::schema::Value + Default>(
            &mut self,
            v: &mut std::collections::BTreeMap<String, T>,
        ) {
            v.insert("perturbed".to_owned(), T::default());
            self.done = true;
        }
    }

    use rk_api_meta::schema::Message;

    /// JSON names of `M`'s generated fields in `FIELDS` (visitor index) order.
    fn generated_field_names<M: Message>() -> Vec<&'static str> {
        let schema = M::schema().expect("generated schema");
        (0..usize::from(M::FIELD_COUNT))
            .map(|i| schema.json_name(i).expect("field name"))
            .collect()
    }

    /// G1: drift guard driven by the apigen field visitor. Every generated
    /// `PodStatus` field and every generated `PodCondition` field (of
    /// `conditions[0]`) is changed in turn; [`status_differs`] must report a
    /// difference exactly for the fields not on the explicit ignore lists, and
    /// agree with the clone-based reference. Strictly stronger than the
    /// `FIELD_COUNT` const asserts: a field that is added, renamed or dropped
    /// from the comparison fails here by name.
    #[test]
    fn status_differs_covers_every_generated_field() {
        let base = status_variants().remove(0);
        assert_eq!(base.conditions.len(), 1);

        let status_fields = generated_field_names::<v1::PodStatus>();
        for skip in POD_STATUS_IGNORED {
            assert!(status_fields.contains(skip), "stale PodStatus skip {skip}");
        }
        for (idx, name) in status_fields.iter().enumerate() {
            let mut s = base.clone();
            let mut p = Perturb::default();
            assert!(s.visit_field_mut(u8::try_from(idx).unwrap(), &mut p));
            assert!(p.done, "PodStatus.{name}: teach Perturb this field type");
            assert_ne!(s, base, "PodStatus.{name}: perturbation was a no-op");
            let want = !POD_STATUS_IGNORED.contains(name);
            assert_eq!(status_differs(&base, &s), want, "PodStatus.{name}");
            assert_eq!(
                status_differs(&s, &base),
                want,
                "PodStatus.{name} (swapped)"
            );
            assert_eq!(
                reference_status_differs(&base, &s),
                want,
                "PodStatus.{name} (ref)"
            );
        }

        let condition_fields = generated_field_names::<v1::PodCondition>();
        for skip in POD_CONDITION_IGNORED {
            assert!(
                condition_fields.contains(skip),
                "stale PodCondition skip {skip}"
            );
        }
        for (idx, name) in condition_fields.iter().enumerate() {
            let mut s = base.clone();
            let mut p = Perturb::default();
            assert!(s.conditions[0].visit_field_mut(u8::try_from(idx).unwrap(), &mut p));
            assert!(p.done, "PodCondition.{name}: teach Perturb this field type");
            assert_ne!(s, base, "PodCondition.{name}: perturbation was a no-op");
            let want = !POD_CONDITION_IGNORED.contains(name);
            assert_eq!(status_differs(&base, &s), want, "PodCondition.{name}");
            assert_eq!(
                status_differs(&s, &base),
                want,
                "PodCondition.{name} (swapped)"
            );
            assert_eq!(
                reference_status_differs(&base, &s),
                want,
                "PodCondition.{name} (ref)"
            );
        }
    }

    fn random_current(rng: &mut Rng) -> Option<ContainerInfo> {
        match rng.below(6) {
            0 => None,
            1 => Some(info(ContainerRunState::Running, None)),
            2 => Some(info(ContainerRunState::Exited, Some(0))),
            3 => Some(info(ContainerRunState::Exited, Some(1))),
            4 => Some(info(ContainerRunState::Created, None)),
            _ => Some(info(ContainerRunState::Unknown, None)),
        }
    }

    /// One random change to a container view (numerically equal but
    /// textually different quantities included).
    fn mutate_view(rng: &mut Rng, v: &mut ContainerView) {
        match rng.below(9) {
            0 => v.ready = !v.ready,
            1 => v.started = !v.started,
            2 => v.current = random_current(rng),
            3 => v.previous = random_current(rng),
            4 => {
                v.waiting = match v.waiting {
                    Some(_) => None,
                    None => Some(("CrashLoopBackOff".to_owned(), "back-off".to_owned())),
                };
            }
            5 => {
                let q = ["1", "1000m", "2"][rng.below(3)];
                v.allocated = Some(BTreeMap::from([("cpu".to_owned(), quantity(q))]));
            }
            6 => {
                let q = ["1Gi", "1024Mi", "2Gi"][rng.below(3)];
                v.resources = Some(v1::ResourceRequirements {
                    limits: Some(BTreeMap::from([("memory".to_owned(), quantity(q))])),
                    ..v1::ResourceRequirements::default()
                });
            }
            7 => v.decided_failed = !v.decided_failed,
            _ => v.restart_pending = !v.restart_pending,
        }
    }

    /// One random change to the status input (or none).
    fn mutate_input(rng: &mut Rng, input: &mut PodStatusInput) {
        match rng.below(10) {
            0..=2 => {
                let i = rng.below(2);
                mutate_view(rng, &mut input.app[i]);
            }
            3 => mutate_view(rng, &mut input.init[0]),
            4 => {
                input.start_time = match input.start_time {
                    Some(_) => None,
                    None => Some(Time::from_unix(1, 0)),
                };
            }
            5 => input.terminating = !input.terminating,
            6 => {
                input.failed = match input.failed {
                    Some(_) => None,
                    None => Some(("DeadlineExceeded".to_owned(), "too long".to_owned())),
                };
            }
            7 => {
                if input.owned_conditions.is_empty() {
                    input.owned_conditions.push(v1::PodCondition {
                        type_: "PodResizePending".to_owned(),
                        status: "True".to_owned(),
                        ..v1::PodCondition::default()
                    });
                } else {
                    input.owned_conditions.clear();
                }
            }
            8 => input.sandbox_ready = !input.sandbox_ready,
            _ => {}
        }
    }

    /// One random change to the pod: a new `Arc` (identical or modified)
    /// or, most often, the same object.
    fn mutate_pod(rng: &mut Rng, pod: &mut Arc<PodObj>, last: &v1::PodStatus) {
        let mut next = pod.0.clone();
        match rng.below(10) {
            0 => {}
            1 | 2 => next.status = last.clone(),
            3 => next.metadata.generation += 1,
            4 => {
                let gate = format!("example.com/g{}", rng.below(6));
                next.spec.readiness_gates.push(v1::PodReadinessGate {
                    condition_type: gate.clone(),
                });
                next.status.conditions.push(v1::PodCondition {
                    type_: gate,
                    status: if rng.flip() { "True" } else { "False" }.to_owned(),
                    last_transition_time: Time::from_unix(3, 0),
                    ..v1::PodCondition::default()
                });
            }
            5 => {
                next.spec.restart_policy =
                    ["", "Always", "OnFailure", "Never"][rng.below(4)].to_owned();
            }
            _ => return,
        }
        *pod = Arc::new(crate::api::Typed(next));
    }

    /// The memo (skip path) and the full computation agree byte-for-byte
    /// (`Debug` shows quantity text) over a randomized sequence of pod,
    /// input and clock changes.
    #[test]
    fn status_memo_matches_full_compute_over_random_changes() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut pod = Arc::new(crate::api::Typed(v1::Pod::default()));
        let mut input = PodStatusInput {
            init: vec![ContainerView {
                name: "init".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Exited, Some(0))),
                ..ContainerView::default()
            }],
            app: vec![
                ContainerView {
                    name: "a".to_owned(),
                    image: "busybox".to_owned(),
                    ..ContainerView::default()
                },
                ContainerView {
                    name: "b".to_owned(),
                    image: "busybox".to_owned(),
                    ..ContainerView::default()
                },
            ],
            sandbox_ready: true,
            host_ip: "10.0.0.1".to_owned(),
            pod_ips: vec!["10.1.0.2".to_owned()],
            ..PodStatusInput::default()
        };
        let mut memo = PodStatusMemo::new();
        let mut now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let mut last = v1::PodStatus::default();
        const STEPS: u64 = 4000;
        for step in 0..STEPS {
            mutate_pod(&mut rng, &mut pod, &last);
            mutate_input(&mut rng, &mut input);
            now += std::time::Duration::from_millis([0, 300, 1000, 5000][rng.below(4)]);
            let memoized = memo.compute(&pod, input.clone(), now);
            let full = compute_pod_status(&pod, &input, now);
            assert_eq!(format!("{memoized:?}"), format!("{full:?}"), "step {step}");
            assert!(!status_differs(&memoized, &full), "step {step}");
            last = full;
        }
        assert!(memo.hits() > 0, "the skip path was exercised");
        assert!(memo.hits() < STEPS, "the full path was exercised");
    }

    /// A result that read the clock is reused only within the same whole
    /// second; a numerically equal but textually different quantity is a
    /// change.
    #[test]
    fn status_memo_respects_clock_and_quantity_text() {
        let pod = Arc::new(crate::api::Typed(v1::Pod::default()));
        let mut input = PodStatusInput {
            app: vec![ContainerView {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                allocated: Some(BTreeMap::from([("memory".to_owned(), quantity("1024"))])),
                ..ContainerView::default()
            }],
            ..PodStatusInput::default()
        };
        let t0 = SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(100_200);
        let mut memo = PodStatusMemo::new();
        let s0 = memo.compute(&pod, input.clone(), t0);
        let same_second = t0 + std::time::Duration::from_millis(700);
        let s0_hit = memo.compute(&pod, input.clone(), same_second);
        assert!(Arc::ptr_eq(&s0, &s0_hit), "memo hit shares the same Arc");
        assert_eq!(s0_hit, s0);
        assert_eq!(memo.hits(), 1);
        let next_second = t0 + std::time::Duration::from_millis(800);
        let s1 = memo.compute(&pod, input.clone(), next_second);
        assert_eq!(memo.hits(), 1, "a clock-dependent result is not reused");
        assert_eq!(*s1, compute_pod_status(&pod, &input, next_second));
        assert_ne!(
            s0.conditions[0].last_transition_time,
            s1.conditions[0].last_transition_time
        );

        // Numerically equal, different text: `"1024"` (DecimalSI) vs `"1Ki"`
        // (BinarySI). (`"1000m"` would not do: it parses to the canonical `"1"`.)
        input.app[0].allocated = Some(BTreeMap::from([("memory".to_owned(), quantity("1Ki"))]));
        assert_eq!(quantity("1024"), quantity("1Ki"));
        let s2 = memo.compute(&pod, input.clone(), next_second);
        assert_eq!(memo.hits(), 1, "\"1024\" -> \"1Ki\" recomputes");
        assert_eq!(*s2, compute_pod_status(&pod, &input, next_second));
        let text = |s: &v1::PodStatus| {
            s.container_statuses[0]
                .allocated_resources
                .as_ref()
                .and_then(|m| m.get("memory"))
                .map(|q| q.as_str().to_owned())
        };
        assert_eq!(text(&s1).as_deref(), Some("1024"));
        assert_eq!(text(&s2).as_deref(), Some("1Ki"));
    }

    #[test]
    fn f340_r6_6_only_pending_restarts_overlay_an_exit() {
        let mut v = ContainerView {
            name: "a".to_owned(),
            image: "busybox".to_owned(),
            current: Some(info(ContainerRunState::Exited, Some(0))),
            waiting: Some(("ErrImagePull".to_owned(), String::new())),
            ..ContainerView::default()
        };
        for (pending, deleting, terminating) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            v.restart_pending = pending;
            let s = container_status(
                &v,
                "ContainerCreating",
                Previous {
                    old: None,
                    deleting,
                    terminating,
                },
            );
            let overlay = pending && !deleting && !terminating;
            assert_eq!(s.state.waiting.is_some(), overlay);
            assert_eq!(s.state.terminated.is_some(), !overlay);
            assert_eq!(s.last_state.terminated.is_some(), overlay);
        }
    }

    #[test]
    fn phase_matrix() {
        let mut pod = v1::Pod::default();
        let view = |s, code| ContainerView {
            name: "c".to_owned(),
            image: "busybox".to_owned(),
            current: Some(info(s, code)),
            ..ContainerView::default()
        };
        let mut input = PodStatusInput {
            app: vec![view(ContainerRunState::Running, None)],
            ..PodStatusInput::default()
        };
        assert_eq!(compute_phase(&pod, &input), "Running");
        input.app = vec![view(ContainerRunState::Exited, Some(0))];
        assert_eq!(compute_phase(&pod, &input), "Running", "Always restarts");
        pod.spec.restart_policy = "Never".to_owned();
        assert_eq!(compute_phase(&pod, &input), "Succeeded");
        input.app = vec![view(ContainerRunState::Exited, Some(1))];
        assert_eq!(compute_phase(&pod, &input), "Failed");
        pod.spec.restart_policy = "OnFailure".to_owned();
        assert_eq!(compute_phase(&pod, &input), "Running");
        // A kubelet-initiated restart (spec change / probe kill) in flight is
        // never a final exit, even under `Never` / a clean exit 0.
        for (policy, code) in [("Never", 137), ("Never", 0), ("OnFailure", 0)] {
            pod.spec.restart_policy = policy.to_owned();
            input.app = vec![ContainerView {
                restart_pending: true,
                ..view(ContainerRunState::Exited, Some(code))
            }];
            assert_eq!(compute_phase(&pod, &input), "Running", "{policy} {code}");
        }
        input.app = vec![ContainerView {
            name: "c".to_owned(),
            image: "busybox".to_owned(),
            ..ContainerView::default()
        }];
        assert_eq!(compute_phase(&pod, &input), "Pending");
    }

    #[test]
    fn multi_container_phase_matches_upstream_get_phase() {
        let mut pod = v1::Pod::default();
        pod.spec.restart_policy = "Always".to_owned();
        let running = ContainerView {
            name: "a".to_owned(),
            image: "busybox".to_owned(),
            current: Some(info(ContainerRunState::Running, None)),
            started: true,
            ..ContainerView::default()
        };
        // First pull of the second image failed: Waiting without a previous
        // run ⇒ the pod is still Pending (not a false Running).
        let pulling = ContainerView {
            name: "b".to_owned(),
            image: "busybox".to_owned(),
            waiting: Some(("ErrImagePull".to_owned(), "x".to_owned())),
            ..ContainerView::default()
        };
        let input = PodStatusInput {
            app: vec![running.clone(), pulling],
            ..PodStatusInput::default()
        };
        assert_eq!(compute_phase(&pod, &input), "Pending");
        // A crash-looping container (Waiting + lastState) next to a running one ⇒ Running.
        let mut crashed = info(ContainerRunState::Exited, Some(1));
        crashed.name = "b".to_owned();
        let backoff = ContainerView {
            name: "b".to_owned(),
            image: "busybox".to_owned(),
            current: Some(crashed),
            waiting: Some(("CrashLoopBackOff".to_owned(), String::new())),
            ..ContainerView::default()
        };
        let input = PodStatusInput {
            app: vec![running.clone(), backoff],
            ..PodStatusInput::default()
        };
        assert_eq!(compute_phase(&pod, &input), "Running");
        // Terminated pod with a never-started container ⇒ Failed (TerminatePod).
        let input = PodStatusInput {
            app: vec![ContainerView {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                ..ContainerView::default()
            }],
            terminating: true,
            ..PodStatusInput::default()
        };
        assert_eq!(compute_phase(&pod, &input), "Failed");
        // A recorded terminal phase is sticky.
        pod.status.phase = "Succeeded".to_owned();
        let input = PodStatusInput {
            app: vec![running],
            ..PodStatusInput::default()
        };
        assert_eq!(compute_phase(&pod, &input), "Succeeded");
    }

    #[test]
    fn restarting_sidecar_never_flips_initialized_back() {
        let pod = v1::Pod::default();
        let mut sidecar_exit = info(ContainerRunState::Exited, Some(1));
        sidecar_exit.name = "side".to_owned();
        let input = PodStatusInput {
            init: vec![ContainerView {
                name: "side".to_owned(),
                image: "busybox".to_owned(),
                sidecar: true,
                current: Some(sidecar_exit),
                waiting: Some(("CrashLoopBackOff".to_owned(), String::new())),
                ..ContainerView::default()
            }],
            app: vec![ContainerView {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let st = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
        assert_eq!(st.phase, "Running");
        let init = st
            .conditions
            .iter()
            .find(|c| c.type_ == "Initialized")
            .unwrap();
        assert_eq!(init.status, "True");
    }

    #[test]
    fn conditions_and_transition_times_are_stable() {
        let pod = v1::Pod::default();
        let input = PodStatusInput {
            app: vec![ContainerView {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let t0 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let s0 = compute_pod_status(&pod, &input, t0);
        let ready = s0.conditions.iter().find(|c| c.type_ == "Ready").unwrap();
        assert_eq!(ready.status, "True");
        let mut pod2 = pod.clone();
        pod2.status = s0.clone();
        let s1 = compute_pod_status(&pod2, &input, t0 + std::time::Duration::from_secs(50));
        assert!(!status_differs(&s0, &s1), "same inputs ⇒ identical status");
        assert_eq!(s0.container_statuses[0].container_id, "rustkube://k1-0");
        assert_eq!(qos_class(&pod), "BestEffort");
    }

    /// A status write never drops the DRA claim statuses of the live pod
    /// (upstream `NodeRestriction` forbids a node to modify them).
    #[tokio::test]
    async fn status_writes_keep_fields_node_restriction_forbids_a_node_to_change() {
        let clock: crate::clock::SharedClock = Arc::new(crate::clock::ManualClock::new(
            SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        ));
        let api = crate::fake::FakeApiServer::new(clock);
        let mut pod = v1::Pod::default();
        pod.metadata.name = "claims".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.spec.node_name = "n1".to_owned();
        pod.spec.containers = Some(vec![ctr("app")]);
        pod.status.resource_claim_statuses = vec![v1::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: Some("claims-gpu-x7".to_owned()),
        }];
        let created = api.create(&pod).expect("create");
        assert_eq!(created.status.resource_claim_statuses.len(), 1);
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("identity"));
        let sm = StatusManager::new(Arc::new(api.clone()), ctx);
        let computed = v1::PodStatus {
            phase: "Pending".to_owned(),
            ..v1::PodStatus::default()
        };
        assert_eq!(
            Box::pin(sm.sync(&created, &computed)).await.expect("sync"),
            StatusWrite::Updated
        );
        let stored = api.get::<v1::Pod>("default", "claims").expect("pod");
        assert_eq!(stored.status.phase, "Pending");
        assert_eq!(
            stored.status.resource_claim_statuses,
            created.status.resource_claim_statuses
        );
    }

    #[test]
    fn pod_status_tracks_metadata_generation_and_triggers_diff() {
        let mut pod = v1::Pod::default();
        pod.metadata.generation = 1;
        let input = PodStatusInput {
            app: vec![ContainerView {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let t0 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let s1 = compute_pod_status(&pod, &input, t0);
        assert_eq!(s1.observed_generation, 1);
        for c in &s1.conditions {
            assert_eq!(
                c.observed_generation, 1,
                "condition {} should carry observedGeneration=1",
                c.type_
            );
        }

        // Spec update bumps generation -> observedGeneration tracks it and status_differs triggers.
        let mut pod2 = pod;
        pod2.metadata.generation = 2;
        pod2.status = s1.clone();
        let s2 = compute_pod_status(&pod2, &input, t0 + std::time::Duration::from_secs(10));
        assert_eq!(s2.observed_generation, 2);
        assert!(
            status_differs(&s1, &s2),
            "generation bump must trigger pods/status write"
        );
    }

    #[test]
    fn merge_pod_status_updates_podscheduled_observed_generation() {
        let mut base = v1::PodStatus::default();
        base.conditions.push(v1::PodCondition {
            type_: "PodScheduled".to_owned(),
            status: "True".to_owned(),
            ..v1::PodCondition::default()
        });
        let mut computed = v1::PodStatus::default();
        computed.conditions.push(v1::PodCondition {
            type_: "PodScheduled".to_owned(),
            status: "True".to_owned(),
            observed_generation: 3,
            ..v1::PodCondition::default()
        });
        let merged = merge_pod_status(&base, &computed, false);
        let c = merged
            .conditions
            .iter()
            .find(|c| c.type_ == "PodScheduled")
            .expect("PodScheduled");
        assert_eq!(c.observed_generation, 3);
    }

    #[tokio::test]
    async fn sync_preserves_control_plane_dra_claim_statuses() {
        let api = Arc::new(crate::fake::FakeApiServer::new(Arc::new(
            crate::clock::SystemClock,
        )));
        let ctx = RequestContext::default();
        let mut created_pod = v1::Pod::default();
        created_pod.metadata.name = "dra-pod".to_owned();
        created_pod.metadata.namespace = "default".to_owned();
        created_pod.spec.node_name = "node-1".to_owned();
        created_pod.spec.containers = Some(vec![ctr("c")]);

        let created = api
            .create_typed(
                &ctx,
                &crate::api::Typed(created_pod),
                &rk_client_api::CreateOptions::default(),
            )
            .await
            .expect("create pod")
            .0;

        let claim_statuses = vec![v1::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: Some("dra-pod-gpu-abcde".to_owned()),
        }];
        let ext_status = Some(Box::new(v1::PodExtendedResourceClaimStatus {
            request_mappings: Some(vec![v1::ContainerExtendedResourceRequest {
                container_name: "c".to_owned(),
                resource_name: "example.com/gpu".to_owned(),
                request_name: "container-0-request-0".to_owned(),
            }]),
            resource_claim_name: "dra-pod-extended-resources-xyz".to_owned(),
        }));
        let node_alloc_statuses = vec![v1::ExtraNodeAllocatableResource {
            container_name: "c".to_owned(),
            ..v1::ExtraNodeAllocatableResource::default()
        }];

        // Simulate control plane (ResourceClaimController / scheduler) writing
        // DRA claim statuses and nomination to pods/status.
        let mut live_pod = created.clone();
        live_pod.status.resource_claim_statuses = claim_statuses.clone();
        live_pod.status.extended_resource_claim_status = ext_status.clone();
        live_pod.status.extra_node_allocatable_resources = node_alloc_statuses.clone();
        live_pod.status.nominated_node_name = "node-1".to_owned();
        api.update_status(
            &ctx,
            &crate::api::Typed(live_pod),
            &UpdateOptions::default(),
        )
        .await
        .expect("control-plane pods/status update");

        // Stale pod copy lacking control-plane-written DRA claim statuses.
        let input = PodStatusInput {
            app: vec![ContainerView {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let t0 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let computed = compute_pod_status(&created, &input, t0);
        assert!(computed.resource_claim_statuses.is_empty());
        assert!(computed.extended_resource_claim_status.is_none());

        let mgr = StatusManager::new(Arc::clone(&api), ctx.clone());
        let write = Box::pin(mgr.sync(&created, &computed))
            .await
            .expect("status sync must succeed");
        assert_eq!(write, StatusWrite::Updated);
        assert_eq!(mgr.writes(), 1);

        let stored = api
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                "dra-pod",
                &GetOptions::default(),
            )
            .await
            .expect("get stored pod")
            .0;
        assert_eq!(stored.status.phase, "Running");
        assert_eq!(stored.status.resource_claim_statuses, claim_statuses);
        assert_eq!(stored.status.extended_resource_claim_status, ext_status);
        assert_eq!(
            stored.status.extra_node_allocatable_resources,
            node_alloc_statuses
        );
        assert_eq!(stored.status.nominated_node_name, "node-1");

        // Once the pod informer catches up, compute_pod_status carries the
        // control-plane fields forward and StatusManager suppresses no-op writes.
        let computed2 = compute_pod_status(&stored, &input, t0 + std::time::Duration::from_secs(5));
        assert_eq!(computed2.resource_claim_statuses, claim_statuses);
        assert_eq!(computed2.extended_resource_claim_status, ext_status);
        let write2 = Box::pin(mgr.sync(&stored, &computed2))
            .await
            .expect("no-op status sync must succeed");
        assert_eq!(write2, StatusWrite::Unchanged);
        assert_eq!(mgr.writes(), 1);
    }

    #[test]
    fn finding_15_qos_class_matches_api_for_pod_level_and_storage_only() {
        let mut pod_level_g = v1::Pod::default();
        pod_level_g.spec.containers = Some(vec![ctr("c")]);
        pod_level_g.spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: Some(std::collections::BTreeMap::from([
                (
                    "cpu".to_owned(),
                    rk_api_meta::Quantity::parse("100m").unwrap(),
                ),
                (
                    "memory".to_owned(),
                    rk_api_meta::Quantity::parse("128Mi").unwrap(),
                ),
            ])),
            limits: Some(std::collections::BTreeMap::from([
                (
                    "cpu".to_owned(),
                    rk_api_meta::Quantity::parse("100m").unwrap(),
                ),
                (
                    "memory".to_owned(),
                    rk_api_meta::Quantity::parse("128Mi").unwrap(),
                ),
            ])),
            ..v1::ResourceRequirements::default()
        }));
        assert_eq!(qos_class(&pod_level_g), "Guaranteed");

        let mut storage_only = v1::Pod::default();
        let mut c = ctr("c");
        c.resources.requests = Some(std::collections::BTreeMap::from([(
            "ephemeral-storage".to_owned(),
            rk_api_meta::Quantity::parse("1Gi").unwrap(),
        )]));
        storage_only.spec.containers = Some(vec![c]);
        assert_eq!(qos_class(&storage_only), "BestEffort");
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "exercises update, conflict retry, removal and kubelet ownership in one flow"
    )]
    async fn finding_19_foreign_disruption_target_preserved_on_status_sync() {
        let api = Arc::new(crate::fake::FakeApiServer::new(Arc::new(
            crate::clock::SystemClock,
        )));
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").unwrap());
        let mut pod = v1::Pod::default();
        pod.metadata.name = "p".to_owned();
        pod.metadata.namespace = "ns".to_owned();
        pod.metadata.generation = 2;
        pod.spec.node_name = "n1".to_owned();
        pod.spec.containers = Some(vec![ctr("c")]);
        let mut created = crate::fake::FakeApiServer::create(&api, &pod).unwrap();
        created.status.conditions.push(v1::PodCondition {
            type_: "DisruptionTarget".to_owned(),
            status: "True".to_owned(),
            reason: "PreemptionByScheduler".to_owned(),
            message: "preempted-v1".to_owned(),
            observed_generation: 1,
            ..v1::PodCondition::default()
        });
        let mut stale_snapshot = api
            .update_status(&ctx, &crate::api::Typed(created), &UpdateOptions::default())
            .await
            .unwrap()
            .0;
        stale_snapshot.metadata.generation = 2;

        // Kubelet computes status from stale_snapshot WITHOUT owning DisruptionTarget.
        let input = PodStatusInput {
            app: vec![ContainerView {
                name: "c".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let computed = compute_pod_status(&stale_snapshot, &input, SystemTime::UNIX_EPOCH);
        let dt_computed = computed
            .conditions
            .iter()
            .find(|c| c.type_ == "DisruptionTarget")
            .unwrap();
        assert_eq!(dt_computed.observed_generation, 1);

        // Scheduler updates DisruptionTarget on live object; 409 Conflict retry preserves it.
        let mut live = crate::fake::FakeApiServer::get::<v1::Pod>(&api, "ns", "p").unwrap();
        live.status.conditions[0].message = "preempted-v2".to_owned();
        live.status.conditions[0].observed_generation = 2;
        api.update_status(&ctx, &crate::api::Typed(live), &UpdateOptions::default())
            .await
            .unwrap();
        let sm = StatusManager::new(Arc::clone(&api), ctx.clone());
        api.inject_fault(
            crate::fake::FakeVerb::PatchStatus,
            "pods",
            rk_client_api::ClientError::from_status(rk_api_meta::Status::conflict(
                rk_api_meta::GroupResource {
                    group: "",
                    resource: "pods",
                },
                "p",
                "conflict",
            )),
        );
        Box::pin(sm.sync(&stale_snapshot, &computed)).await.unwrap();
        let after = crate::fake::FakeApiServer::get::<v1::Pod>(&api, "ns", "p").unwrap();
        let dt_live = after
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == "DisruptionTarget")
            .unwrap();
        assert_eq!(
            (dt_live.message.as_str(), dt_live.observed_generation),
            ("preempted-v2", 2)
        );

        // Scheduler removes DisruptionTarget; stale snapshot must NOT resurrect it.
        let mut cleared = after;
        cleared
            .status
            .conditions
            .retain(|c| c.type_ != "DisruptionTarget");
        api.update_status(&ctx, &crate::api::Typed(cleared), &UpdateOptions::default())
            .await
            .unwrap();
        let mut computed2 = computed;
        computed2.host_ip = "10.0.0.2".to_owned();
        Box::pin(sm.sync(&stale_snapshot, &computed2))
            .await
            .unwrap();
        let after_clear = crate::fake::FakeApiServer::get::<v1::Pod>(&api, "ns", "p").unwrap();
        assert!(
            after_clear
                .status
                .conditions
                .iter()
                .all(|c| c.type_ != "DisruptionTarget")
        );

        // Explicit kubelet eviction ownership DOES write DisruptionTarget.
        let ev_input = PodStatusInput {
            terminating: true,
            failed: Some(("Evicted".to_owned(), "low memory".to_owned())),
            owned_conditions: vec![v1::PodCondition {
                type_: "DisruptionTarget".to_owned(),
                status: "True".to_owned(),
                reason: "TerminationByKubelet".to_owned(),
                message: "low memory".to_owned(),
                ..v1::PodCondition::default()
            }],
            ..input
        };
        let ev_status = compute_pod_status(&stale_snapshot, &ev_input, SystemTime::UNIX_EPOCH);
        assert_eq!(
            ev_status
                .conditions
                .iter()
                .find(|c| c.type_ == "DisruptionTarget")
                .unwrap()
                .observed_generation,
            2
        );
        Box::pin(sm.sync_with_disruption_target(&stale_snapshot, &ev_status, true))
            .await
            .unwrap();
        let final_pod = crate::fake::FakeApiServer::get::<v1::Pod>(&api, "ns", "p").unwrap();
        let dt_final = final_pod
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == "DisruptionTarget")
            .unwrap();
        assert_eq!(
            (dt_final.reason.as_str(), dt_final.message.as_str()),
            ("TerminationByKubelet", "low memory")
        );
    }

    #[test]
    fn init_container_status_transitions_and_conditions() {
        let mut pod = v1::Pod::default();
        pod.spec.restart_policy = "Always".to_owned();

        // 1. Waiting regular init container: ready=false, started=false, Initialized=False (ContainersNotInitialized).
        let waiting_input = PodStatusInput {
            init: vec![ContainerView {
                name: "init1".to_owned(),
                image: "busybox".to_owned(),
                image_id: "img://init".to_owned(),
                ..ContainerView::default()
            }],
            app: vec![ContainerView {
                name: "app".to_owned(),
                image: "busybox".to_owned(),
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let st = compute_pod_status(&pod, &waiting_input, SystemTime::UNIX_EPOCH);
        assert_eq!(st.phase, "Pending");
        assert_eq!(st.init_container_statuses.len(), 1);
        let init0 = st.init_container_statuses.first().expect("init0");
        assert!(!init0.ready);
        assert_eq!(init0.started, Some(false));
        assert_eq!(
            init0.state.waiting.as_ref().map(|w| w.reason.as_str()),
            Some("PodInitializing")
        );
        let init_cond = st
            .conditions
            .iter()
            .find(|c| c.type_ == "Initialized")
            .unwrap();
        assert_eq!(init_cond.status, "False");
        assert_eq!(init_cond.reason, "ContainersNotInitialized");

        // 2. Running regular init container: ready=false, started=true, state=Running
        //    (upstream `isContainerStarted`; the node e2e "regular container has its
        //    image updated during initialization" spec waits for `started`).
        let running_input = PodStatusInput {
            init: vec![ContainerView {
                name: "init1".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                image_id: "img://init".to_owned(),
                ..ContainerView::default()
            }],
            app: vec![ContainerView {
                name: "app".to_owned(),
                image: "busybox".to_owned(),
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let st = compute_pod_status(&pod, &running_input, SystemTime::UNIX_EPOCH);
        let init0 = st.init_container_statuses.first().expect("init0");
        assert!(!init0.ready);
        assert_eq!(init0.started, Some(true));
        assert!(init0.state.running.is_some());

        // 3. Completed regular init container (exitCode 0): ready=true, started=false, state=Terminated.
        let mut init_done_info = info(ContainerRunState::Exited, Some(0));
        init_done_info.attempt = 2;
        let done_input = PodStatusInput {
            init: vec![ContainerView {
                name: "init1".to_owned(),
                image: "busybox".to_owned(),
                current: Some(init_done_info),
                image_id: "img://init".to_owned(),
                ..ContainerView::default()
            }],
            app: vec![ContainerView {
                name: "app".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let st = compute_pod_status(&pod, &done_input, SystemTime::UNIX_EPOCH);
        assert_eq!(st.phase, "Running");
        let is = st.init_container_statuses.first().expect("init0");
        assert!(is.ready, "completed init container must be Ready");
        assert_eq!(is.started, Some(false));
        assert_eq!(is.restart_count, 2);
        assert_eq!(is.image_id, "img://init");
        assert_eq!(is.container_id, "rustkube://k1-0");
        let term = is.state.terminated.as_ref().expect("terminated");
        assert_eq!(term.exit_code, 0);
        assert_eq!(term.reason, "Completed");
        let init_cond = st
            .conditions
            .iter()
            .find(|c| c.type_ == "Initialized")
            .unwrap();
        assert_eq!(init_cond.status, "True");
    }

    #[test]
    fn failed_init_and_native_sidecar_status() {
        let mut pod = v1::Pod::default();
        pod.spec.restart_policy = "Always".to_owned();

        // 4. Failed regular init container on RestartNever pod: phase=Failed,
        //    init.ready=false, Initialized=False with reason ContainersNotInitialized (NOT PodCompleted!).
        let mut never_pod = v1::Pod::default();
        never_pod.spec.restart_policy = "Never".to_owned();
        let failed_input = PodStatusInput {
            init: vec![ContainerView {
                name: "init1".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Exited, Some(1))),
                ..ContainerView::default()
            }],
            app: vec![ContainerView {
                name: "app".to_owned(),
                image: "busybox".to_owned(),
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let st = compute_pod_status(&never_pod, &failed_input, SystemTime::UNIX_EPOCH);
        assert_eq!(st.phase, "Failed");
        assert!(!st.init_container_statuses.first().expect("init0").ready);
        let init_cond = st
            .conditions
            .iter()
            .find(|c| c.type_ == "Initialized")
            .unwrap();
        assert_eq!(init_cond.status, "False");
        assert_eq!(init_cond.reason, "ContainersNotInitialized");
        assert!(init_cond.message.contains("init1"));

        // 5. Native sidecar init container (restartPolicy: Always): reports started=Some(true) and ready=true while running.
        let sidecar_input = PodStatusInput {
            init: vec![ContainerView {
                name: "sidecar".to_owned(),
                image: "busybox".to_owned(),
                sidecar: true,
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                image_id: "img://sidecar".to_owned(),
                ..ContainerView::default()
            }],
            app: vec![ContainerView {
                name: "app".to_owned(),
                image: "busybox".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: true,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            ..PodStatusInput::default()
        };
        let st = compute_pod_status(&pod, &sidecar_input, SystemTime::UNIX_EPOCH);
        assert_eq!(st.phase, "Running");
        let sidecar0 = st.init_container_statuses.first().expect("sidecar0");
        assert!(sidecar0.ready);
        assert_eq!(sidecar0.started, Some(true));
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies lister fast-path, PATCH byte savings, 409 fallback, and UID mismatch"
    )]
    async fn status_manager_with_lister_skips_get_and_patches_compactly() {
        use crate::fake::FakeVerb;
        use rk_client_api::{ContentFormat, ResourceObject};
        use rk_informer::{InformerConfig, SharedIndexInformer, ShutdownController};

        let api = Arc::new(crate::fake::FakeApiServer::new(Arc::new(
            crate::clock::SystemClock,
        )));
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("id"));

        // Realistic pod with a large PodSpec (annotations, env vars, volumes)
        // plus control-plane DRA claim statuses, nominatedNodeName, and foreign DisruptionTarget.
        let mut big_ctr = ctr("app");
        big_ctr.env = (0..40)
            .map(|i| v1::EnvVar {
                name: format!("CONFIG_VAR_{i}"),
                value: format!("value-{}", "x".repeat(64)),
                ..v1::EnvVar::default()
            })
            .collect();
        let mut pod = v1::Pod::default();
        pod.metadata.name = "big-pod".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.metadata.annotations = Some(
            (0..10)
                .map(|i| (format!("example.com/anno-{i}"), "y".repeat(128)))
                .collect(),
        );
        pod.spec.node_name = "n1".to_owned();
        pod.spec.containers = Some(vec![big_ctr]);
        let mut created = crate::fake::FakeApiServer::create(&api, &pod).expect("create");
        let claims = vec![v1::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: Some("big-pod-gpu-1".to_owned()),
        }];
        created.status.resource_claim_statuses.clone_from(&claims);
        created.status.nominated_node_name = "n1".to_owned();
        created.status.conditions.push(v1::PodCondition {
            type_: "DisruptionTarget".to_owned(),
            status: "True".to_owned(),
            reason: "PreemptionByScheduler".to_owned(),
            message: "v1".to_owned(),
            ..v1::PodCondition::default()
        });
        let live = api
            .force_update_status(&created)
            .expect("seed control-plane status");
        let full_put_bytes = crate::api::Typed(live.clone())
            .encode(ContentFormat::Json)
            .expect("encode full pod")
            .as_slice()
            .len();

        let mut icfg = InformerConfig::new().with_field_selector("spec.nodeName=n1");
        icfg.request_context = ctx.clone();
        let informer = SharedIndexInformer::<PodObj>::new(icfg).expect("informer");
        let stop = ShutdownController::new();
        let inf_clone = informer.clone();
        let api_clone = Arc::clone(&api);
        let sig = stop.signal();
        let inf_task = tokio::spawn(async move {
            let _res = Box::pin(inf_clone.run(&*api_clone, sig)).await;
        });
        informer.wait_for_sync().await.expect("informer sync");

        let sm = StatusManager::new(Arc::clone(&api), ctx.clone()).with_lister(informer.lister());
        let t0 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let mut input = PodStatusInput {
            app: vec![ContainerView {
                name: "app".to_owned(),
                image: "busybox:latest".to_owned(),
                current: Some(info(ContainerRunState::Running, None)),
                started: true,
                ready: false,
                ..ContainerView::default()
            }],
            sandbox_ready: true,
            host_ip: "10.0.0.1".to_owned(),
            pod_ips: vec!["10.1.0.2".to_owned()],
            ..PodStatusInput::default()
        };
        let st1 = compute_pod_status(&live, &input, t0);
        assert_eq!(
            Box::pin(sm.sync(&live, &st1)).await.expect("sync 1"),
            StatusWrite::Updated
        );
        // Second transition immediately (even before informer catches up): 0 GETs, compact PATCH!
        input.app[0].ready = true;
        let st2 = compute_pod_status(&live, &input, t0 + std::time::Duration::from_secs(2));
        assert_eq!(
            Box::pin(sm.sync(&live, &st2)).await.expect("sync 2"),
            StatusWrite::Updated
        );
        assert_eq!(
            api.count(FakeVerb::Get, "pods"),
            0,
            "lister-backed StatusManager must skip pre-write GET"
        );
        assert_eq!(api.count(FakeVerb::UpdateStatus, "pods"), 0);
        assert_eq!(api.count(FakeVerb::PatchStatus, "pods"), 2);
        let patch_bytes = api
            .last_request_bytes(FakeVerb::PatchStatus, "pods")
            .expect("pod patch bytes");
        assert!(
            patch_bytes * 4 < full_put_bytes,
            "expected >75% reduction: patch={patch_bytes}B vs full_put={full_put_bytes}B"
        );

        let stored =
            crate::fake::FakeApiServer::get::<v1::Pod>(&api, "default", "big-pod").expect("stored");
        assert_eq!(stored.status.phase, "Running");
        assert_eq!(stored.status.resource_claim_statuses, claims);
        assert_eq!(stored.status.nominated_node_name, "n1");
        assert_eq!(
            stored
                .status
                .conditions
                .iter()
                .find(|c| c.type_ == "DisruptionTarget")
                .map(|c| c.message.as_str()),
            Some("v1")
        );

        // Concurrent out-of-band update -> stale RV -> 409 -> GET fallback -> preserves v2!
        let mut racing = stored;
        for c in &mut racing.status.conditions {
            if c.type_ == "DisruptionTarget" {
                c.message = "v2".to_owned();
            }
        }
        api.force_update_status(&racing).expect("scheduler update");
        let mut st3 = st2;
        st3.host_ip = "10.0.0.9".to_owned();
        assert_eq!(
            Box::pin(sm.sync(&live, &st3)).await.expect("sync 3"),
            StatusWrite::Updated
        );
        let after_race = crate::fake::FakeApiServer::get::<v1::Pod>(&api, "default", "big-pod")
            .expect("after race");
        assert_eq!(after_race.status.host_ip, "10.0.0.9");
        assert_eq!(
            after_race
                .status
                .conditions
                .iter()
                .find(|c| c.type_ == "DisruptionTarget")
                .map(|c| c.message.as_str()),
            Some("v2")
        );

        // Delete & recreate with new UID: old worker gets Gone without touching new pod!
        crate::fake::FakeApiServer::delete::<v1::Pod>(&api, "default", "big-pod", Some(0))
            .expect("delete");
        let recreated = crate::fake::FakeApiServer::create(&api, &pod).expect("recreate");
        assert_ne!(recreated.metadata.uid, live.metadata.uid);
        let mut st4 = st3;
        st4.phase = "Failed".to_owned();
        assert_eq!(
            Box::pin(sm.sync(&live, &st4)).await.expect("gone"),
            StatusWrite::Gone
        );
        assert_ne!(
            crate::fake::FakeApiServer::get::<v1::Pod>(&api, "default", "big-pod")
                .expect("recreated")
                .status
                .phase,
            "Failed"
        );

        stop.shutdown();
        let _joined = inf_task.await;
    }

    // A committed write can lose its response before the watch has advanced.
    // Even a reversal to the exact cached value then requires a fresh read.
    #[tokio::test]
    async fn lost_patch_reversal_rereads_live_despite_a_stale_lister() {
        use crate::fake::{FakeApiServer, FakeVerb};
        use rk_informer::{InformerConfig, SharedIndexInformer, ShutdownController};
        let api = Arc::new(FakeApiServer::new(Arc::new(crate::clock::SystemClock)));
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("identity"));
        let mut pod = v1::Pod::default();
        pod.metadata.namespace = "default".to_owned();
        pod.metadata.name = "reversal".to_owned();
        pod.spec.node_name = "n1".to_owned();
        let mut created = FakeApiServer::create(&api, &pod).expect("create");
        created.status.phase = "Pending".to_owned();
        let live = api.force_update_status(&created).expect("Pending");
        let mut cfg = InformerConfig::new().with_field_selector("spec.nodeName=n1");
        cfg.request_context = ctx.clone();
        let informer = SharedIndexInformer::<PodObj>::new(cfg).expect("informer");
        let stop = ShutdownController::new();
        let sig = stop.signal();
        let inf = informer.clone();
        let client = Arc::clone(&api);
        let task = tokio::spawn(async move {
            let _res = Box::pin(inf.run(&*client, sig)).await;
        });
        informer.wait_for_sync().await.expect("sync");
        stop.shutdown();
        task.await.expect("watch stopped");
        let sm = StatusManager::new(Arc::clone(&api), ctx).with_lister(informer.lister());
        let lost =
            || rk_client_api::ClientError::from_status(rk_api_meta::Status::internal_error("lost"));
        api.lose_next_response(FakeVerb::PatchStatus, "pods", lost());
        api.fault_after_lost_response(FakeVerb::Get, "pods", lost());
        let mut running = live.status.clone();
        running.phase = "Running".to_owned();
        assert!(Box::pin(sm.sync(&live, &running)).await.is_err());
        assert_eq!(api.count(FakeVerb::Get, "pods"), 0);
        let phase = || {
            FakeApiServer::get::<v1::Pod>(&api, "default", "reversal")
                .expect("pod")
                .status
                .phase
        };
        assert_eq!(phase(), "Running");
        assert_eq!(
            informer
                .lister()
                .get("default", "reversal")
                .expect("stale")
                .0
                .status
                .phase,
            "Pending"
        );
        assert!(
            Box::pin(sm.sync(&live, &live.status)).await.is_err(),
            "the live retry failed"
        );
        assert_eq!(api.faults_taken(FakeVerb::Get, "pods"), 1);
        assert_eq!(phase(), "Running");
        assert_eq!(
            Box::pin(sm.sync(&live, &live.status))
                .await
                .expect("reconcile"),
            StatusWrite::Updated
        );
        assert_eq!(api.count(FakeVerb::Get, "pods"), 2);
        assert_eq!(phase(), "Pending");
    }

    fn cond<'a>(s: &'a v1::PodStatus, ty: &str) -> Option<&'a v1::PodCondition> {
        s.conditions.iter().find(|c| c.type_ == ty)
    }

    fn set_live_gate(api: &crate::fake::FakeApiServer, status: &str) {
        let mut live = api.get::<v1::Pod>("default", "gated").expect("pod");
        live.status
            .conditions
            .retain(|c| c.type_ != "example.com/gate");
        live.status.conditions.push(v1::PodCondition {
            type_: "example.com/gate".to_owned(),
            status: status.to_owned(),
            ..v1::PodCondition::default()
        });
        api.force_update_status(&live)
            .expect("controller writes the gate");
    }

    /// F-330 r3 / F-334 contract (1): `set_container_readiness` (upstream
    /// `SetContainerReadiness`) flips the cached container readiness and
    /// recomputes `ContainersReady` / `Ready` without any API call, with the
    /// readiness gate read from the latest live merge; delivery follows.
    #[tokio::test]
    async fn set_container_readiness_recomputes_ready_with_live_readiness_gates() {
        let clock: crate::clock::SharedClock = Arc::new(crate::clock::ManualClock::new(
            SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        ));
        let api = crate::fake::FakeApiServer::new(Arc::clone(&clock));
        let mut pod = v1::Pod::default();
        pod.metadata.name = "gated".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.spec.node_name = "n1".to_owned();
        pod.spec.containers = Some(vec![ctr("app")]);
        pod.spec.readiness_gates = vec![v1::PodReadinessGate {
            condition_type: "example.com/gate".to_owned(),
        }];
        let created = api.create(&pod).expect("create");
        let uid = created.metadata.uid.clone();
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("identity"));
        let sm = StatusManager::new(Arc::new(api.clone()), ctx).with_clock(clock);
        let status = v1::PodStatus {
            phase: "Running".to_owned(),
            conditions: vec![
                condition("Initialized", true, "", ""),
                condition("ContainersReady", false, "ContainersNotReady", "x"),
                condition("Ready", false, "ContainersNotReady", "x"),
            ],
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: "rustkube://k1-0".to_owned(),
                started: Some(true),
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        let obj = Arc::new(crate::api::Typed(created));
        assert!(sm.set_pod_status(&obj, &status, false));
        assert!(!sm.delivered(&uid));
        set_live_gate(&api, "True");
        Box::pin(sm.publish(&uid)).await.expect("publish");
        assert!(sm.delivered(&uid));

        assert!(sm.set_container_readiness(&uid, "k1-0", true));
        let (_, local) = sm.local_status(&uid).expect("local");
        assert_eq!(
            cond(&local, "ContainersReady").map(|c| c.status.as_str()),
            Some("True")
        );
        assert_eq!(
            cond(&local, "Ready").map(|c| c.status.as_str()),
            Some("True")
        );
        assert!(!sm.delivered(&uid), "queued, not written");
        assert!(
            !sm.set_container_readiness(&uid, "rustkube://k1-0", true),
            "unchanged"
        );
        assert!(
            !sm.set_container_readiness(&uid, "other", false),
            "unknown container"
        );
        Box::pin(sm.publish(&uid)).await.expect("publish");
        let live = api.get::<v1::Pod>("default", "gated").expect("pod");
        assert_eq!(
            cond(&live.status, "Ready").map(|c| c.status.as_str()),
            Some("True")
        );
        assert_eq!(
            cond(&live.status, "example.com/gate").map(|c| c.status.as_str()),
            Some("True"),
            "the foreign gate is kept"
        );

        // The gate turns False live: the next merge carries it, and Ready
        // follows the gate once the containers are ready again.
        set_live_gate(&api, "False");
        assert!(sm.set_container_readiness(&uid, "k1-0", false));
        Box::pin(sm.publish(&uid)).await.expect("publish");
        assert!(sm.set_container_readiness(&uid, "k1-0", true));
        let (_, local) = sm.local_status(&uid).expect("local");
        assert_eq!(
            cond(&local, "ContainersReady").map(|c| c.status.as_str()),
            Some("True")
        );
        let ready = cond(&local, "Ready").expect("Ready");
        assert_eq!(
            (ready.status.as_str(), ready.reason.as_str()),
            ("False", "ReadinessGatesNotReady")
        );
        // The gate turns True before that version is delivered: the live
        // merge re-evaluates `Ready` of what is written.
        set_live_gate(&api, "True");
        Box::pin(sm.publish(&uid)).await.expect("publish");
        let live = api.get::<v1::Pod>("default", "gated").expect("pod");
        assert_eq!(
            cond(&live.status, "Ready").map(|c| c.status.as_str()),
            Some("True")
        );
    }

    /// F-330 r4 (R3-7): a readiness gate seeded `True` in the local
    /// conditions but absent from the live object (a controller removed
    /// it) is unsatisfied: the live merge's foreign snapshot, removals
    /// included, decides local `Ready` (`status/generate.go:135-160`).
    #[tokio::test]
    async fn removed_readiness_gate_never_satisfies_local_ready() {
        let clock: crate::clock::SharedClock = Arc::new(crate::clock::ManualClock::new(
            SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        ));
        let api = crate::fake::FakeApiServer::new(Arc::clone(&clock));
        let mut pod = v1::Pod::default();
        pod.metadata.name = "gated".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.spec.node_name = "n1".to_owned();
        pod.spec.containers = Some(vec![ctr("app")]);
        pod.spec.readiness_gates = vec![v1::PodReadinessGate {
            condition_type: "example.com/gate".to_owned(),
        }];
        let created = api.create(&pod).expect("create");
        let uid = created.metadata.uid.clone();
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("identity"));
        let sm = StatusManager::new(Arc::new(api.clone()), ctx).with_clock(clock);
        let status = v1::PodStatus {
            phase: "Running".to_owned(),
            conditions: vec![
                condition("Initialized", true, "", ""),
                condition("ContainersReady", false, "ContainersNotReady", "x"),
                condition("Ready", false, "ContainersNotReady", "x"),
                v1::PodCondition {
                    type_: "example.com/gate".to_owned(),
                    status: "True".to_owned(),
                    ..v1::PodCondition::default()
                },
            ],
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: "rustkube://k1-0".to_owned(),
                started: Some(true),
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        let obj = Arc::new(crate::api::Typed(created));
        assert!(sm.set_pod_status(&obj, &status, false));
        Box::pin(sm.publish(&uid)).await.expect("publish");
        assert!(sm.set_container_readiness(&uid, "k1-0", true));
        let (_, local) = sm.local_status(&uid).expect("local");
        assert_eq!(
            cond(&local, "ContainersReady").map(|c| c.status.as_str()),
            Some("True")
        );
        let ready = cond(&local, "Ready").expect("Ready");
        assert_eq!(
            (ready.status.as_str(), ready.reason.as_str()),
            ("False", "ReadinessGatesNotReady"),
            "{local:?}"
        );
        assert!(
            cond(&local, "example.com/gate").is_none(),
            "the removal is the local view too: {local:?}"
        );
    }

    const GATE: &str = "example.com/gate";
    type TestManager = StatusManager<crate::fake::FakeApiServer>;

    async fn gated_status() -> (TestManager, crate::fake::FakeApiServer, Arc<PodObj>) {
        let clock: crate::clock::SharedClock = Arc::new(crate::clock::ManualClock::new(
            SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        ));
        let api = crate::fake::FakeApiServer::new(Arc::clone(&clock));
        let mut p = v1::Pod::default();
        p.metadata.name = "gated".to_owned();
        p.metadata.namespace = "default".to_owned();
        p.spec.node_name = "n1".to_owned();
        p.spec.containers = Some(vec![ctr("app")]);
        p.spec.readiness_gates = vec![v1::PodReadinessGate {
            condition_type: GATE.to_owned(),
        }];
        p.status.conditions.push(condition(GATE, true, "", ""));
        let obj = Arc::new(crate::api::Typed(api.create(&p).expect("create")));
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("node"));
        let sm = StatusManager::new(Arc::new(api.clone()), ctx).with_clock(clock);
        let mut status = obj.status.clone();
        status.phase = "Running".to_owned();
        status.conditions.extend([
            condition("Initialized", true, "", ""),
            condition("ContainersReady", false, "ContainersNotReady", "x"),
            condition("Ready", false, "ContainersNotReady", "x"),
        ]);
        status.container_statuses.push(v1::ContainerStatus {
            name: "app".to_owned(),
            container_id: "rustkube://k1-0".to_owned(),
            started: Some(true),
            ..v1::ContainerStatus::default()
        });
        let uid = &obj.metadata.uid;
        assert!(sm.set_pod_status(&obj, &status, false));
        sm.publish(uid).await.expect("converged");
        assert!(sm.delivered(uid));
        (sm, api, obj)
    }

    #[tokio::test]
    async fn local_status_counts_terminations_once_across_delivery_and_replay() {
        fn terminated(name: &str) -> v1::ContainerStatus {
            v1::ContainerStatus {
                name: name.into(),
                state: v1::ContainerState {
                    terminated: Some(Box::new(v1::ContainerStateTerminated {
                        exit_code: 37,
                        reason: "LocalDeliveryTest".into(),
                        ..v1::ContainerStateTerminated::default()
                    })),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }
        }
        let counts = || {
            ["init_container", "container", "ephemeral_container"].map(|kind| {
                rk_metrics::global()
                    .kubelet()
                    .terminated_containers_total
                    .get_by_labels([kind, "37", "LocalDeliveryTest"])
                    .map_or(0, rk_metrics::Counter::get)
            })
        };
        let (sm, api, pod) = gated_status().await;
        let uid = &pod.metadata.uid;
        let expected = counts().map(|n| n + 1);
        let mut status = check_observed(&sm, uid);
        status.init_container_statuses = vec![terminated("init")];
        status.container_statuses = vec![terminated("app")];
        status.ephemeral_container_statuses = vec![terminated("debug")];
        assert!(sm.set_pod_status(&pod, &status, false));
        assert_eq!(
            counts(),
            expected,
            "count accepted local transitions before delivery"
        );
        Box::pin(sm.publish(uid)).await.unwrap();
        let live = api.get::<v1::Pod>("default", "gated").unwrap();
        sm.observe_api(&live);
        assert!(!sm.set_pod_status(&pod, &status, false));
        status.message = "another observation of the same exits".into();
        assert!(sm.set_pod_status(&pod, &status, false));
        Box::pin(sm.publish(uid)).await.unwrap();
        assert_eq!(
            counts(),
            expected,
            "retries and unrelated updates do not recount exits"
        );
    }

    #[tokio::test]
    async fn local_status_preserves_scheduled_generation_through_foreign_updates() {
        let api = crate::fake::FakeApiServer::new(Arc::new(crate::clock::SystemClock));
        let mut p = v1::Pod::default();
        p.metadata.name = "scheduled".into();
        p.metadata.namespace = "default".into();
        p.metadata.generation = 7;
        p.spec.node_name = "n1".into();
        p.spec.containers = Some(vec![ctr("app")]);
        let mut live = api.create(&p).unwrap();
        let mut scheduled = condition("PodScheduled", true, "Bound", "scheduler detail");
        scheduled.observed_generation = 1;
        live.status.conditions = vec![scheduled.clone()];
        live.status.phase = "Running".into();
        live.status.observed_generation = 7;
        let pod = Arc::new(crate::api::Typed(api.force_update_status(&live).unwrap()));
        let uid = &pod.metadata.uid;
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").unwrap());
        let sm = StatusManager::new(Arc::new(api.clone()), ctx);
        sm.observe_api(&pod);
        assert!(sm.set_pod_status(&pod, &pod.status, false));
        Box::pin(sm.publish(uid)).await.unwrap();
        let mut computed = pod.status.clone();
        scheduled.observed_generation = 7;
        computed.conditions = vec![scheduled.clone()];
        assert!(
            sm.set_pod_status(&pod, &computed, false),
            "condition-only generation change was lost"
        );
        assert_eq!(
            cond(&check_observed(&sm, uid), "PodScheduled"),
            Some(&scheduled)
        );
        Box::pin(sm.publish(uid)).await.unwrap();
        let mut fresh = api.get::<v1::Pod>("default", "scheduled").unwrap();
        assert_eq!(cond(&fresh.status, "PodScheduled"), Some(&scheduled));

        // An independent writer refreshes the binding text but copies an
        // older observed generation. Only that field needs reconciliation.
        scheduled.message = "updated detail".into();
        let mut changed = scheduled.clone();
        changed.observed_generation = 2;
        fresh.status.conditions = vec![changed];
        let drift = api.force_update_status(&fresh).unwrap();
        sm.observe_api(&drift);
        assert_eq!(
            cond(&check_observed(&sm, uid), "PodScheduled"),
            Some(&scheduled)
        );
        assert!(!sm.delivered(uid));
        Box::pin(sm.publish(uid)).await.unwrap();
        let fixed = api.get::<v1::Pod>("default", "scheduled").unwrap();
        assert_eq!(cond(&fixed.status, "PodScheduled"), Some(&scheduled));
        sm.observe_api(&fixed);
        assert!(sm.delivered(uid));
    }

    fn check_observed(sm: &TestManager, uid: &str) -> v1::PodStatus {
        let (_, local) = sm.local_status(uid).expect("local status");
        let cache = sm.observed_cache();
        let observed = cache.lock().expect("observed");
        assert_eq!(
            observed.get(uid).map(|s| &**s),
            Some(&local),
            "lookup diverged from local"
        );
        local
    }

    fn remove_gate(api: &crate::fake::FakeApiServer) -> v1::Pod {
        let mut p = api.get::<v1::Pod>("default", "gated").expect("pod");
        p.status.conditions.retain(|c| c.type_ != GATE);
        api.force_update_status(&p).expect("remove gate")
    }

    #[tokio::test]
    async fn r4_gate_removal_after_convergence_precedes_readiness() {
        let (sm, api, pod) = gated_status().await;
        let uid = &pod.metadata.uid;
        let version = sm.local_version(uid);
        let removed = remove_gate(&api);
        sm.observe_api(&removed);
        assert_eq!(sm.local_version(uid), version, "foreign-only change");
        assert!(sm.delivered(uid));
        assert!(sm.set_container_readiness(uid, "k1-0", true));
        let local = check_observed(&sm, uid);
        assert_eq!(
            cond(&local, "ContainersReady").expect("containers").status,
            "True"
        );
        assert_eq!(
            cond(&local, "Ready").expect("ready").reason,
            "ReadinessGatesNotReady"
        );
        assert!(cond(&local, GATE).is_none());
        sm.publish(uid).await.expect("publish");
        assert!(sm.delivered(uid));
    }

    #[tokio::test]
    async fn r4_gate_changes_coalesce_while_delivery_pending() {
        let (sm, api, pod) = gated_status().await;
        let uid = &pod.metadata.uid;
        assert!(sm.set_container_readiness(uid, "k1-0", true));
        let (version, stale) = sm.local_status(uid).expect("pending");
        let removed = remove_gate(&api);
        sm.observe_api(&removed);
        assert_eq!(sm.local_version(uid), version + 1, "Ready changed");
        assert!(cond(&check_observed(&sm, uid), GATE).is_none());
        set_live_gate(&api, "False");
        let no = api.get::<v1::Pod>("default", "gated").expect("false");
        sm.observe_api(&no);
        sm.observe_api(&removed);
        sm.adopt_foreign(uid, &removed.status, &removed.metadata.resource_version);
        assert_eq!(sm.local_version(uid), version + 1, "Ready unchanged");
        assert!(!sm.set_pod_status(&pod, &stale, false), "stale generation");
        let local = check_observed(&sm, uid);
        assert_eq!(cond(&local, GATE).expect("newer gate").status, "False");
        assert_eq!(cond(&local, "Ready").expect("ready").status, "False");
        set_live_gate(&api, "True");
        let yes = api.get::<v1::Pod>("default", "gated").expect("true");
        sm.observe_api(&yes);
        sm.observe_api(&yes);
        sm.observe_api(&no);
        assert_eq!(sm.local_version(uid), version + 2);
        assert_eq!(
            cond(&check_observed(&sm, uid), "Ready")
                .expect("ready")
                .status,
            "True"
        );
        let writes = sm.writes();
        sm.publish(uid).await.expect("publish latest");
        assert!(sm.delivered(uid));
        assert_eq!(sm.writes(), writes + 1);
        let live = api.get::<v1::Pod>("default", "gated").expect("pod");
        assert_eq!(cond(&live.status, "Ready").expect("ready").status, "True");
    }

    #[tokio::test]
    async fn r4_live_gate_merge_updates_lookup_and_rejects_stale_echo() {
        let (sm, api, pod) = gated_status().await;
        let uid = &pod.metadata.uid;
        let old = api.get::<v1::Pod>("default", "gated").expect("pod");
        assert!(sm.set_container_readiness(uid, "k1-0", true));
        remove_gate(&api);
        sm.publish(uid).await.expect("merge live removal");
        sm.observe_api(&old);
        let local = check_observed(&sm, uid);
        assert!(cond(&local, GATE).is_none());
        assert_eq!(cond(&local, "Ready").expect("ready").status, "False");
        // A publisher with the obsolete snapshot must not overwrite lookup.
        Box::pin(sm.sync(&old, &old.status))
            .await
            .expect("older delivery");
        check_observed(&sm, uid);
    }

    #[tokio::test]
    async fn r4_terminal_reason_and_message_follow_authoritative_phase() {
        for via_informer in [true, false] {
            let (sm, api, pod) = gated_status().await;
            let uid = &pod.metadata.uid;
            let (_, mut local) = sm.local_status(uid).expect("local");
            local.reason = "Starting".to_owned();
            local.message = "old message".to_owned();
            assert!(sm.set_pod_status(&pod, &local, false));
            let mut terminal = api.get::<v1::Pod>("default", "gated").expect("pod");
            terminal.status.phase = "Failed".to_owned();
            terminal.status.reason = "Evicted".to_owned();
            terminal.status.message = "external eviction".to_owned();
            let terminal = api.force_update_status(&terminal).expect("evicted");
            if via_informer {
                sm.observe_api(&terminal);
            } else {
                sm.publish(uid).await.expect("live merge");
            }
            let (_, s) = sm.local_status(uid).expect("superseded");
            assert_eq!(
                (&s.phase, &s.reason, &s.message),
                (
                    &terminal.status.phase,
                    &terminal.status.reason,
                    &terminal.status.message
                )
            );
            check_observed(&sm, uid);
        }
    }

    fn never_spec(apps: &[&str], inits: &[&str]) -> v1::PodSpec {
        v1::PodSpec {
            restart_policy: "Never".to_owned(),
            containers: Some(apps.iter().map(|n| ctr(n)).collect()),
            init_containers: inits.iter().map(|n| ctr(n)).collect(),
            ..v1::PodSpec::default()
        }
    }

    fn cs(name: &str, state: &str, code: i32) -> v1::ContainerStatus {
        let mut s = v1::ContainerStatus {
            name: name.to_owned(),
            ..v1::ContainerStatus::default()
        };
        match state {
            "terminated" => {
                s.state.terminated = Some(Box::new(v1::ContainerStateTerminated {
                    exit_code: code,
                    ..v1::ContainerStateTerminated::default()
                }));
            }
            "running" => s.state.running = Some(Box::default()),
            _ => s.state.waiting = Some(Box::default()),
        }
        s
    }

    /// F-330 r4 (R3-6): the port of upstream `checkContainerStateTransition`
    /// (`status/status_manager.go:850-927`) and its restart exceptions.
    #[test]
    fn container_state_transition_matches_upstream() {
        let st = |apps: Vec<v1::ContainerStatus>, inits: Vec<v1::ContainerStatus>| v1::PodStatus {
            container_statuses: apps,
            init_container_statuses: inits,
            ..v1::PodStatus::default()
        };
        let spec = never_spec(&["a", "b"], &[]);
        let old = st(
            vec![cs("a", "terminated", 0), cs("b", "running", 0)],
            vec![],
        );
        for next in ["waiting", "running"] {
            let new = st(vec![cs("a", next, 0), cs("b", "running", 0)], vec![]);
            assert!(
                check_container_state_transition(&old, &new, &spec).is_err(),
                "{next}"
            );
        }
        let fine = st(
            vec![cs("a", "terminated", 0), cs("b", "terminated", 1)],
            vec![],
        );
        assert!(check_container_state_transition(&old, &fine, &spec).is_ok());
        // Exceptions: Always (also the defaulted ""), OnFailure after a
        // failure, a container-level policy or rule that restarts.
        for policy in ["Always", ""] {
            let mut sp = spec.clone();
            policy.clone_into(&mut sp.restart_policy);
            let new = st(vec![cs("a", "running", 0)], vec![]);
            assert!(check_container_state_transition(&old, &new, &sp).is_ok());
        }
        let mut on_failure = spec.clone();
        "OnFailure".clone_into(&mut on_failure.restart_policy);
        let failed = st(vec![cs("a", "terminated", 2)], vec![]);
        let again = st(vec![cs("a", "running", 0)], vec![]);
        assert!(check_container_state_transition(&failed, &again, &on_failure).is_ok());
        assert!(check_container_state_transition(&old, &again, &on_failure).is_err());
        let mut own = spec;
        if let Some(c) = own.containers.as_mut().and_then(|c| c.first_mut()) {
            c.restart_policy = Some("Never".to_owned());
            c.restart_policy_rules = vec![v1::ContainerRestartRule {
                action: "Restart".to_owned(),
                exit_codes: Some(Box::new(v1::ContainerRestartRuleOnExitCodes {
                    operator: "In".to_owned(),
                    values: vec![0],
                })),
            }];
        }
        assert!(check_container_state_transition(&old, &again, &own).is_ok());
        // Init containers: a regular one may not run again; a sidecar may;
        // a status out of spec order is refused.
        let mut sidecar = never_spec(&["a"], &["i", "s"]);
        if let Some(s) = sidecar.init_containers.get_mut(1) {
            s.restart_policy = Some("Always".to_owned());
        }
        let old = st(
            vec![],
            vec![cs("i", "terminated", 0), cs("s", "terminated", 0)],
        );
        let side = st(
            vec![],
            vec![cs("i", "terminated", 0), cs("s", "running", 0)],
        );
        assert!(check_container_state_transition(&old, &side, &sidecar).is_ok());
        let init = st(vec![], vec![cs("i", "running", 0), cs("s", "running", 0)]);
        assert!(check_container_state_transition(&old, &init, &sidecar).is_err());
        let swapped = st(
            vec![],
            vec![cs("s", "terminated", 0), cs("i", "terminated", 0)],
        );
        assert!(check_container_state_transition(&swapped, &swapped, &sidecar).is_err());
    }
}

#[cfg(test)]
#[path = "status_terminal_gate_tests.rs"]
mod terminal_gate_tests;
