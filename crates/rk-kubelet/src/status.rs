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
//!   `nodeAllocatableResourceClaimStatuses`) always come from the live object.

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
    /// The kubelet killed this (now exited) container itself — spec change,
    /// or a liveness / startup probe failure the policy restarts — and its
    /// replacement has not been created yet: it is restarting, never a
    /// final exit, whatever `restartPolicy` says (no premature
    /// `Succeeded` / `Failed`).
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
    /// The pod's runtime handler binds read-only mounts recursively
    /// ([`crate::runtime::PodRuntime::supports_recursive_read_only_for_handler`]):
    /// resolves `volumeMounts[].recursiveReadOnly` of the status
    /// ([`volume_mount_statuses`]).
    pub supports_recursive_read_only: bool,
    /// Precomputed `containerStatuses[].volumeMounts` for this container
    /// ([`volume_mount_statuses`]), avoiding cloning the full `v1::Container`.
    pub volume_mounts: Vec<v1::VolumeMountStatus>,
}

impl ContainerView {
    fn succeeded(&self) -> bool {
        self.current.as_ref().is_some_and(ContainerInfo::succeeded)
    }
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
    /// `status.podIPs`.
    pub pod_ips: Vec<String>,
    /// `status.startTime` (first time the kubelet acknowledged the pod).
    pub start_time: Option<Time>,
    /// The pod is being terminated (deletion or terminal phase reached):
    /// containers will not be restarted.
    pub terminating: bool,
    /// The pod is in graceful deletion: phase stays non-terminal while the
    /// pod is still running, but readiness conditions/containers report
    /// not-ready so Services drop it unless `publishNotReadyAddresses` is set.
    pub deleting: bool,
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
}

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
    if input.failed.is_some() {
        return "Failed";
    }
    match pod.status.phase.as_str() {
        "Succeeded" => return "Succeeded",
        "Failed" => return "Failed",
        _ => {}
    }
    let init_done = input
        .init
        .iter()
        .all(|v| if v.sidecar { v.started } else { v.succeeded() })
        || any_regular_container_started(input);
    let app_default = if init_done {
        "ContainerCreating"
    } else {
        "PodInitializing"
    };
    // A kubelet-initiated restart in progress counts as running.
    let restarting = |v: &ContainerView, mut st: v1::ContainerStatus| {
        if v.restart_pending && !input.terminating {
            st.state = v1::ContainerState {
                running: Some(Box::default()),
                ..v1::ContainerState::default()
            };
        }
        st
    };
    let init: Vec<(bool, v1::ContainerStatus)> = input
        .init
        .iter()
        .map(|v| {
            (
                v.sidecar,
                restarting(v, init_container_status(v, "PodInitializing")),
            )
        })
        .collect();
    let app: Vec<v1::ContainerStatus> = input
        .app
        .iter()
        .map(|v| restarting(v, container_status(v, app_default)))
        .collect();
    let phase = get_phase(
        pod,
        &init,
        &app,
        input.terminating,
        any_regular_container_started(input),
    );
    if input.terminating && !is_terminal_phase(phase) {
        // Upstream `statusManager.TerminatePod`.
        return "Failed";
    }
    phase
}

/// Literal port of upstream `getPhase` over API container statuses.
#[allow(clippy::cognitive_complexity)]
fn get_phase(
    pod: &v1::Pod,
    init: &[(bool, v1::ContainerStatus)],
    app: &[v1::ContainerStatus],
    pod_is_terminal: bool,
    regular_started: bool,
) -> &'static str {
    let mut pending_initialization = 0u32;
    let mut failed_initialization_not_restartable = 0u32;
    for (_, s) in init.iter().filter(|(sidecar, _)| !*sidecar) {
        if s.state.running.is_some() {
            pending_initialization += 1;
        } else if let Some(t) = &s.state.terminated {
            if t.exit_code != 0
                && !crate::lifecycle::pod_container_should_restart(pod, &s.name, t.exit_code)
            {
                failed_initialization_not_restartable += 1;
            }
        } else if s.state.waiting.is_some() {
            match &s.last_state.terminated {
                Some(t) if t.exit_code != 0 => {
                    if !crate::lifecycle::pod_container_should_restart(pod, &s.name, t.exit_code) {
                        failed_initialization_not_restartable += 1;
                    }
                }
                Some(_) => {}
                None => pending_initialization += 1,
            }
        } else {
            pending_initialization += 1;
        }
    }
    let (mut unknown, mut running, mut waiting, mut stopped, mut succeeded) =
        (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut stopped_not_restartable = 0u32;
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
    for s in app {
        if s.state.running.is_some() {
            running += 1;
        } else if let Some(t) = &s.state.terminated {
            stopped += 1;
            if t.exit_code == 0 {
                succeeded += 1;
            }
            if !crate::lifecycle::pod_container_should_restart(pod, &s.name, t.exit_code) {
                stopped_not_restartable += 1;
            }
        } else if s.state.waiting.is_some() {
            if let Some(t) = &s.last_state.terminated {
                stopped += 1;
                if !crate::lifecycle::pod_container_should_restart(pod, &s.name, t.exit_code) {
                    stopped_not_restartable += 1;
                }
            } else {
                waiting += 1;
            }
        } else {
            unknown += 1;
        }
    }
    if failed_initialization_not_restartable > 0 {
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
        if stopped == succeeded {
            return "Succeeded";
        }
        return "Failed";
    }
    "Pending"
}

/// Upstream `computePodActions` (`keepCount == 0`): every regular container
/// has terminated and none will be restarted under the pod's restart
/// policy, so the pod is killed — including still-running sidecars, which
/// must never keep a finished Job pod alive.
#[must_use]
pub fn regular_containers_done(pod: &v1::Pod, status: &v1::PodStatus) -> bool {
    let spec_len = pod.spec.containers.as_ref().map_or(0, Vec::len);
    spec_len > 0
        && status.container_statuses.len() == spec_len
        && status.container_statuses.iter().all(|s| {
            s.state.terminated.as_ref().is_some_and(|t| {
                !crate::lifecycle::pod_container_should_restart(pod, &s.name, t.exit_code)
            })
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

fn init_container_status(v: &ContainerView, default_waiting: &str) -> v1::ContainerStatus {
    container_status_inner(v, default_waiting, true)
}

fn container_status(v: &ContainerView, default_waiting: &str) -> v1::ContainerStatus {
    container_status_inner(v, default_waiting, false)
}

fn container_status_inner(
    v: &ContainerView,
    default_waiting: &str,
    is_init: bool,
) -> v1::ContainerStatus {
    let regular_init = is_init && !v.sidecar;
    let mut st = v1::ContainerStatus {
        allocated_resources: v.allocated.clone(),
        name: v.name.clone(),
        image: v.started_image.clone().unwrap_or_else(|| v.image.clone()),
        image_id: v.image_id.clone(),
        volume_mounts: v.volume_mounts.clone(),
        ..v1::ContainerStatus::default()
    };
    if let Some(prev) = &v.previous {
        if prev.state == ContainerRunState::Exited {
            st.last_state = v1::ContainerState {
                terminated: Some(Box::new(terminated(prev, &v.previous_message))),
                ..v1::ContainerState::default()
            };
        }
    }
    match &v.current {
        None => {
            let (r, m) = v
                .waiting
                .clone()
                .unwrap_or_else(|| (default_waiting.to_owned(), String::new()));
            st.state = waiting_state(&r, &m);
            st.started = Some(false);
        }
        Some(c) => {
            st.restart_count = i32::try_from(c.attempt).unwrap_or(i32::MAX);
            st.container_id = format!("{CONTAINER_ID_PREFIX}{}", c.id);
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
                    if let Some((r, m)) = &v.waiting {
                        // Restart pending (back-off): Waiting + lastState = this exit.
                        st.state = waiting_state(r, m);
                        st.last_state = v1::ContainerState {
                            terminated: Some(Box::new(terminated(c, &v.current_message))),
                            ..v1::ContainerState::default()
                        };
                        st.ready = false;
                    } else {
                        st.state = v1::ContainerState {
                            terminated: Some(Box::new(terminated(c, &v.current_message))),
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
                // Upstream `convertContainerStatus` collapses an unknown
                // runtime state to `waiting` (never `terminated`, so it is
                // never a completed init container).
                ContainerRunState::Unknown => {
                    let (r, m) = v.waiting.clone().unwrap_or_default();
                    st.state = waiting_state(&r, &m);
                    st.started = Some(false);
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

/// Upstream readiness gates: every `spec.readinessGates[].conditionType` has
/// a `True` condition of that type in `pod.status` (an empty list passes).
/// O(gates + conditions): longer gate lists probe a set of the `True`
/// condition types built in one pass instead of rescanning per gate.
fn readiness_gates_ok(pod: &v1::Pod) -> bool {
    let gates = &pod.spec.readiness_gates;
    let prev = &pod.status.conditions;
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
#[allow(clippy::too_many_lines)]
fn pod_conditions(
    pod: &v1::Pod,
    input: &PodStatusInput,
    terminal: bool,
    init_done: bool,
    now: SystemTime,
    clock_read: &mut bool,
) -> Vec<v1::PodCondition> {
    // Upstream `GeneratePodInitializedCondition`: once any regular container
    // started, a restarting sidecar never flips `Initialized` back.
    let regular_started = any_regular_container_started(input);
    let incomplete: Vec<&ContainerView> = input
        .init
        .iter()
        .filter(|v| {
            if regular_started {
                false
            } else if v.sidecar {
                !v.started
            } else {
                !v.succeeded()
            }
        })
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
            && !input.app.is_empty()
            && input.app.iter().all(ContainerView::succeeded);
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
        let containers_ready = unready.is_empty() && init_done && !input.deleting;
        let reason = if input.deleting {
            "PodTerminating"
        } else {
            "ContainersNotReady"
        };
        conds.push(condition(
            "ContainersReady",
            containers_ready,
            reason,
            if input.deleting {
                "Pod is terminating"
            } else {
                &msg
            },
        ));
        // `readiness_gates_ok` is pure: evaluating it only when it decides
        // the outcome yields the same condition.
        if containers_ready && !readiness_gates_ok(pod) {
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
                reason,
                if input.deleting {
                    "Pod is terminating"
                } else {
                    &msg
                },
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
        c.last_transition_time = pod
            .status
            .conditions
            .iter()
            .find(|o| {
                cond_scan_step();
                o.type_ == c.type_ && o.status == c.status
            })
            .map_or_else(&mut now_used, |o| o.last_transition_time);
    }
    // Keep conditions owned by others (scheduler, readiness gates, disruption).
    // `owned_conditions` holds at most the kubelet's own resize /
    // `DisruptionTarget` conditions (<= 3 in `write_status`), so the scans
    // over it below and its lookups are O(conditions) as well.
    for c in &pod.status.conditions {
        cond_scan_step();
        let ty = c.type_.as_str();
        if !KUBELET_CONDITIONS.contains(&ty)
            && !RESIZE_CONDITIONS.contains(&ty)
            && !input.owned_conditions.iter().any(|o| o.type_ == ty)
        {
            conds.push(c.clone());
        }
    }
    for o in &input.owned_conditions {
        let mut c = o.clone();
        if c.last_transition_time.is_zero() {
            c.last_transition_time = pod
                .status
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
    compute_pod_status_tracked(pod, input, now).0
}

/// [`compute_pod_status`], plus whether `now` was read (`false` = the
/// result is the same for every `now`).
fn compute_pod_status_tracked(
    pod: &v1::Pod,
    input: &PodStatusInput,
    now: SystemTime,
) -> (v1::PodStatus, bool) {
    let phase = compute_phase(pod, input);
    let terminal = is_terminal_phase(phase);
    let mut init_statuses: Vec<v1::ContainerStatus> = input
        .init
        .iter()
        .map(|v| init_container_status(v, "PodInitializing"))
        .collect();
    let init_done = any_regular_container_started(input)
        || input.init.iter().all(|v| {
            if v.sidecar {
                v.started || terminal
            } else {
                v.succeeded()
            }
        });
    let app_default = if init_done {
        "ContainerCreating"
    } else {
        "PodInitializing"
    };
    let mut app_statuses: Vec<v1::ContainerStatus> = input
        .app
        .iter()
        .map(|v| container_status(v, app_default))
        .collect();

    let mut ephemeral_statuses: Vec<v1::ContainerStatus> = input
        .ephemeral
        .iter()
        .map(|v| container_status(v, "PodInitializing"))
        .collect();
    if input.deleting {
        for s in init_statuses
            .iter_mut()
            .chain(&mut app_statuses)
            .chain(&mut ephemeral_statuses)
        {
            s.ready = false;
        }
    }

    let mut clock_read = false;
    let conds = pod_conditions(pod, input, terminal, init_done, now, &mut clock_read);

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
            vec![v1::HostIP {
                ip: input.host_ip.clone(),
            }]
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
        nominated_node_name: pod.status.nominated_node_name.clone(),
        resource_claim_statuses: pod.status.resource_claim_statuses.clone(),
        extended_resource_claim_status: pod.status.extended_resource_claim_status.clone(),
        node_allocatable_resource_claim_statuses: pod
            .status
            .node_allocatable_resource_claim_statuses
            .clone(),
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
        let hit = self.last.as_ref().filter(|e| {
            Arc::ptr_eq(&e.pod, pod)
                && e.clock.is_none_or(|t| t == to_time(now))
                && same_input(&e.input, &input)
        });
        if let Some(e) = hit {
            self.hits = self.hits.saturating_add(1);
            return Arc::clone(&e.status);
        }
        let (status, clock_read) = compute_pod_status_tracked(pod, &input, now);
        let status = Arc::new(status);
        self.last = Some(MemoEntry {
            pod: Arc::clone(pod),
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
        pod_ips,
        start_time,
        terminating,
        deleting,
        failed,
        message,
        ephemeral,
        owned_conditions,
    } = a;
    *sandbox_ready == b.sandbox_ready
        && *terminating == b.terminating
        && *deleting == b.deleting
        && *start_time == b.start_time
        && *host_ip == b.host_ip
        && *pod_ips == b.pod_ips
        && *failed == b.failed
        && *message == b.message
        // `PodCondition` holds only strings, integers and `Time`s: exact.
        && *owned_conditions == b.owned_conditions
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
        supports_recursive_read_only,
        volume_mounts,
    } = a;
    *sidecar == b.sidecar
        && *supports_recursive_read_only == b.supports_recursive_read_only
        && *volume_mounts == b.volume_mounts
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
/// `"1"` equals `"1000m"`): same text, format, cached-input flag, exactness
/// and numeric value.
fn same_quantity(a: &rk_api_meta::Quantity, b: &rk_api_meta::Quantity) -> bool {
    a.as_str() == b.as_str()
        && a.format() == b.format()
        && a.is_cached_input() == b.is_cached_input()
        && a.display_is_exact() == b.display_is_exact()
        && a == b
}

/// `true` if `a` and `b` differ beyond `lastProbeTime` (allocation-free: the
/// status is never cloned just to zero the probe times).
#[must_use]
pub fn status_differs(a: &v1::PodStatus, b: &v1::PodStatus) -> bool {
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
        || a.node_allocatable_resource_claim_statuses != b.node_allocatable_resource_claim_statuses
        || a.volume_health != b.volume_health
        || a.conditions.len() != b.conditions.len()
        || a.conditions.iter().zip(&b.conditions).any(|(x, y)| {
            x.type_ != y.type_
                || x.observed_generation != y.observed_generation
                || x.status != y.status
                || x.last_transition_time != y.last_transition_time
                || x.reason != y.reason
                || x.message != y.message
        })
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

type StaticPodMap = HashMap<(String, String), Arc<PodObj>>;

#[derive(Clone, Debug)]
enum PodLookupSource {
    Informer(rk_informer::Lister<PodObj>),
    Static(Arc<Mutex<StaticPodMap>>),
}

type FrozenPodMap = HashMap<(String, String), (Arc<PodObj>, v1::PodStatus)>;

/// Read-only view of the kubelet's current Pod objects and cached `PodStatus`es
/// (matching upstream `kl.GetPodByName` + `kl.statusManager.GetPodStatus`).
#[derive(Clone, Debug)]
pub struct KubeletPodLookup {
    source: PodLookupSource,
    observed: Arc<Mutex<HashMap<String, Arc<v1::PodStatus>>>>,
    frozen: Arc<Mutex<FrozenPodMap>>,
}

impl KubeletPodLookup {
    /// Creates a lookup handle from a pod informer lister and a shared status cache.
    #[must_use]
    pub fn new(
        lister: rk_informer::Lister<PodObj>,
        observed: Arc<Mutex<HashMap<String, Arc<v1::PodStatus>>>>,
    ) -> Self {
        Self {
            source: PodLookupSource::Informer(lister),
            observed,
            frozen: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Creates an in-memory lookup handle seeded with `pods` (for tests).
    #[must_use]
    pub fn from_pods(pods: Vec<v1::Pod>) -> Self {
        let mut by_name = HashMap::with_capacity(pods.len());
        let mut observed = HashMap::with_capacity(pods.len());
        for pod in pods {
            let key = (pod.metadata.namespace.clone(), pod.metadata.name.clone());
            observed.insert(pod.metadata.uid.clone(), Arc::new(pod.status.clone()));
            by_name.insert(key, Arc::new(crate::api::Typed(pod)));
        }
        Self {
            source: PodLookupSource::Static(Arc::new(Mutex::new(by_name))),
            observed: Arc::new(Mutex::new(observed)),
            frozen: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Pins the currently observed `(Pod, PodStatus)` for `(namespace, name)` so later
    /// [`Self::pod_and_status`] lookups continue seeing that stale revision even after
    /// the informer advances (deterministic stale-informer test seam).
    #[must_use]
    pub fn freeze_pod(&self, namespace: &str, name: &str) -> bool {
        let Some(current) = self.pod_and_status(namespace, name) else {
            return false;
        };
        self.frozen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((namespace.to_owned(), name.to_owned()), current);
        true
    }

    /// Releases all pinned stale pod views installed by [`Self::freeze_pod`].
    pub fn clear_frozen(&self) {
        self.frozen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Returns the kubelet's current Pod for `(namespace, name)` and its latest cached
    /// `PodStatus` (falling back to `pod.status` when not yet cached, matching upstream
    /// `pkg/kubelet/kubelet_pods.go:1633-1659`).
    #[must_use]
    pub fn pod_and_status(
        &self,
        namespace: &str,
        name: &str,
    ) -> Option<(Arc<PodObj>, v1::PodStatus)> {
        if let Some(pinned) = self
            .frozen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(namespace.to_owned(), name.to_owned()))
            .cloned()
        {
            return Some(pinned);
        }
        let pod = match &self.source {
            PodLookupSource::Informer(lister) => lister.get(namespace, name)?,
            PodLookupSource::Static(map) => map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(namespace.to_owned(), name.to_owned()))
                .cloned()?,
        };
        let status = self
            .observed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&pod.metadata.uid)
            .map_or_else(|| pod.0.status.clone(), |s| (**s).clone());
        Some((pod, status))
    }

    /// Every Pod the kubelet currently sees as shared `Arc`s paired with its
    /// latest cached `Arc<v1::PodStatus>` (if observed), avoiding deep clones
    /// of the full `v1::Pod` spec.
    #[must_use]
    pub fn pods_with_status(&self) -> Vec<(Arc<PodObj>, Option<Arc<v1::PodStatus>>)> {
        let objs: Vec<Arc<PodObj>> = match &self.source {
            PodLookupSource::Informer(lister) => lister.list_all(),
            PodLookupSource::Static(map) => map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .cloned()
                .collect(),
        };
        let observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
        objs.into_iter()
            .map(|obj| {
                let st = observed.get(&obj.metadata.uid).cloned();
                (obj, st)
            })
            .collect()
    }

    /// Every Pod the kubelet currently sees, each carrying its latest cached
    /// `PodStatus` (falling back to `pod.status`, like [`Self::pod_and_status`];
    /// pinned stale revisions are a log-resolution seam and are ignored here).
    /// Backs the kubelet endpoint's `/metrics/resource` pod inventory.
    #[must_use]
    pub fn pods(&self) -> Vec<v1::Pod> {
        let objs: Vec<Arc<PodObj>> = match &self.source {
            PodLookupSource::Informer(lister) => lister.list_all(),
            PodLookupSource::Static(map) => map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .cloned()
                .collect(),
        };
        let observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
        objs.into_iter()
            .map(|obj| {
                let mut pod = obj.0.clone();
                if let Some(status) = observed.get(&pod.metadata.uid) {
                    pod.status = (**status).clone();
                }
                pod
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
struct LastWritten {
    rv: String,
    status: Arc<v1::PodStatus>,
}

/// `pods/status` writer.
#[derive(Debug)]
pub struct StatusManager<C> {
    client: Arc<C>,
    ctx: RequestContext,
    lister: Option<rk_informer::Lister<PodObj>>,
    last: Mutex<HashMap<String, LastWritten>>,
    observed: Arc<Mutex<HashMap<String, Arc<v1::PodStatus>>>>,
    writes: std::sync::atomic::AtomicU64,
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
            .map(|lw| (*lw.status).clone())
    }

    /// `observedGeneration` of the status last written for `uid`, without
    /// cloning that status.
    #[must_use]
    pub fn last_observed_generation(&self, uid: &str) -> Option<i64> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .map(|lw| lw.status.observed_generation)
    }

    /// Forgets `uid` (worker removed).
    pub fn forget(&self, uid: &str) {
        self.last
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
    ) -> std::result::Result<Option<(String, v1::PodStatus)>, ()> {
        let Some(cached) = self
            .lister
            .as_ref()
            .and_then(|l| l.get(&pod.metadata.namespace, &pod.metadata.name))
        else {
            return Ok(None);
        };
        if cached.0.metadata.uid != pod.metadata.uid {
            return Err(());
        }
        let newer_last = {
            let g = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            g.get(&pod.metadata.uid).and_then(|lw| {
                let lw_rv = lw.rv.parse::<u64>().ok()?;
                let cached_rv = cached.0.metadata.resource_version.parse::<u64>().ok()?;
                (lw_rv > cached_rv).then(|| (lw.rv.clone(), (*lw.status).clone()))
            })
        };
        Ok(Some(newer_last.unwrap_or_else(|| {
            (
                cached.0.metadata.resource_version.clone(),
                cached.0.status.clone(),
            )
        })))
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

    async fn sync_inner(
        &self,
        pod: &v1::Pod,
        status: &v1::PodStatus,
        shared: Option<&Arc<v1::PodStatus>>,
        owns_disruption_target: bool,
    ) -> Result<StatusWrite> {
        let uid = pod.metadata.uid.as_str();
        // Publish the exact status (probe times included) without re-allocating
        // its key or deep-copying it when the cache already holds it.
        let mut shared_arc: Option<Arc<v1::PodStatus>> = shared.map(Arc::clone);
        {
            let mut observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
            match observed.get_mut(uid) {
                Some(prev) if shared.is_some_and(|s| Arc::ptr_eq(prev, s)) || **prev == *status => {
                    if shared_arc.is_none() {
                        shared_arc = Some(Arc::clone(prev));
                    }
                }
                Some(prev) => {
                    record_container_terminations(Some(prev), status);
                    let next = shared_arc
                        .get_or_insert_with(|| Arc::new(status.clone()))
                        .clone();
                    *prev = next;
                }
                None => {
                    record_container_terminations(None, status);
                    let next = shared_arc
                        .get_or_insert_with(|| Arc::new(status.clone()))
                        .clone();
                    observed.insert(uid.to_owned(), next);
                }
            }
        }
        // Compare in place: never clone the last written status just to read it.
        if self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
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
            let (base_rv, base_status) = if use_lister {
                match self.cached_base(pod) {
                    Ok(Some(pair)) => pair,
                    Err(()) => return Ok(StatusWrite::Gone),
                    Ok(None) => {
                        let Some(fresh) = self
                            .get_pod(&pod.metadata.namespace, &pod.metadata.name)
                            .await?
                        else {
                            return Ok(StatusWrite::Gone);
                        };
                        if fresh.metadata.uid != uid {
                            return Ok(StatusWrite::Gone);
                        }
                        (fresh.metadata.resource_version, fresh.status)
                    }
                }
            } else {
                let Some(fresh) = self
                    .get_pod(&pod.metadata.namespace, &pod.metadata.name)
                    .await?
                else {
                    return Ok(StatusWrite::Gone);
                };
                if fresh.metadata.uid != uid {
                    return Ok(StatusWrite::Gone);
                }
                (fresh.metadata.resource_version, fresh.status)
            };
            let next = merge_pod_status(&base_status, status, owns_disruption_target);
            if !status_differs(&base_status, &next) {
                let stored = match &shared_arc {
                    Some(s) if **s == next => Arc::clone(s),
                    _ => Arc::new(next),
                };
                self.store(uid, base_rv, stored);
                return Ok(StatusWrite::Unchanged);
            }
            let patch = build_pod_status_patch(uid, &base_rv, &base_status, &next)?;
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
                Err(e) => return Err(Error::api("update pod status", e)),
            }
        }
        Err(err(
            ErrorKind::Api,
            "pod status: conflict retries exhausted",
        ))
    }

    fn store(&self, uid: &str, rv: String, s: Arc<v1::PodStatus>) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        match last.get_mut(uid) {
            Some(slot) => {
                slot.rv = rv;
                slot.status = s;
            }
            None => {
                last.insert(uid.to_owned(), LastWritten { rv, status: s });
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
        KUBELET_CONDITIONS.contains(&ty)
            || RESIZE_CONDITIONS.contains(&ty)
            || (owns_disruption_target && ty == "DisruptionTarget")
    };
    next.conditions.retain(|c| owned(c.type_.as_str()));
    for c in &base.conditions {
        if !owned(c.type_.as_str()) {
            next.conditions.push(c.clone());
        }
    }
    // The kubelet's generated `PodScheduled` condition (always `True` for a
    // bound pod) carries the pod's `observedGeneration`; replace the
    // scheduler/binding copy in place instead of preserving its stale value.
    if let Some(c) = status.conditions.iter().find(|c| c.type_ == "PodScheduled") {
        if let Some(slot) = next
            .conditions
            .iter_mut()
            .find(|x| x.type_ == "PodScheduled")
        {
            *slot = c.clone();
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
    next.node_allocatable_resource_claim_statuses
        .clone_from(&base.node_allocatable_resource_claim_statuses);
    next.volume_health.clone_from(&base.volume_health);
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
        COND_SCAN_STEPS.with(|c| c.set(0));
        let mut clock_read = false;
        let conds = pod_conditions(
            &pod,
            &input,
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
                readiness_gates_ok(&pod),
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
        match rng.below(8) {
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
            _ => v.restart_pending = !v.restart_pending,
        }
    }

    /// One random change to the status input (or none).
    fn mutate_input(rng: &mut Rng, input: &mut PodStatusInput) {
        match rng.below(11) {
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
            9 => input.deleting = !input.deleting,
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
        let mut pod2 = pod.clone();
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
        let node_alloc_statuses = vec![v1::NodeAllocatableResourceClaimStatus {
            resource_claim_name: "dra-pod-alloc-1".to_owned(),
            containers: vec!["c".to_owned()],
            ..v1::NodeAllocatableResourceClaimStatus::default()
        }];

        // Simulate control plane (ResourceClaimController / scheduler) writing
        // DRA claim statuses and nomination to pods/status.
        let mut live_pod = created.clone();
        live_pod.status.resource_claim_statuses = claim_statuses.clone();
        live_pod.status.extended_resource_claim_status = ext_status.clone();
        live_pod.status.node_allocatable_resource_claim_statuses = node_alloc_statuses.clone();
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
            stored.status.node_allocatable_resource_claim_statuses,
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
}
