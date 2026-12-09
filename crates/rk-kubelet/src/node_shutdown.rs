//! Graceful node shutdown ("graceful leave"): a port of upstream
//! `pkg/kubelet/nodeshutdown` minus the systemd-logind inhibitor (the
//! caller decides WHEN the node is leaving — e.g. `rustkube agent` on
//! `SIGTERM` with `--shutdown-grace-period`).
//!
//! [`crate::Kubelet::graceful_shutdown`] runs it:
//!
//! 1. The node reports `Ready=False` (`KubeletNotReady`, "node is shutting
//!    down") at once, so the node-lifecycle controller taints it
//!    `not-ready:NoSchedule` and the scheduler stops placing pods there.
//! 2. New pods are rejected at kubelet admission ([`admit`]): `Failed`,
//!    `reason: NodeShutdown`.
//! 3. Running pods are killed in two priority groups ([`plan_groups`]):
//!    regular pods first with `total - critical`, then pods with priority
//!    `>= system-cluster-critical` with `critical`. Each pod's grace is
//!    `min(terminationGracePeriodSeconds, group period)`.
//! 4. Every killed pod reports `phase: Failed`, `reason: Terminated`,
//!    [`NODE_SHUTDOWN_MESSAGE`] and `DisruptionTarget=True`
//!    (`TerminationByKubelet`). A `Failed` pod is no longer active, so its
//!    ReplicaSet / Job / DaemonSet controller replaces it on another node
//!    right away — the control plane does not wait for the Lease to expire
//!    plus the `unreachable` toleration (50 s + 300 s by default).
//!
//! The kill goes through the pod's own worker exactly like a node-pressure
//! eviction ([`crate::eviction::EvictionRequest`] with
//! [`crate::eviction::TerminationCause::NodeShutdown`]): the decision is
//! checkpointed before any teardown, so a node that loses power or network
//! mid-leave never restarts those pods when it comes back — it finishes the
//! termination and publishes the terminal status on rejoin.
//!
//! # Drain ("leave but stay connected")
//!
//! [`crate::Kubelet::drain`] runs the same kill pass in [`LeaveMode::Drain`]
//! for a node that is about to go away for a while (lid close / suspend, or
//! being carried off) but keeps its agent: instead of reporting
//! `Ready=False`, the node **cordons itself** (`spec.unschedulable`, see
//! [`apply_cordon`]) and stays `Ready`, its Lease keeps renewing, and new
//! pods are rejected (`NodeShutdown`, "the node is draining."). Pods end
//! `Failed` / `Terminated` with [`NODE_DRAIN_MESSAGE`].
//! [`crate::Kubelet::rejoin`] reverses it: admission reopens, pending kills
//! that no worker picked up yet are dropped, and the cordon is lifted — but
//! only one this node set itself ([`DRAINED_ANNOTATION`]); an operator's
//! `kubectl cordon` is never undone. The cordon write is retried by the
//! node-status loop until it lands, so a drain / rejoin issued offline (or
//! right after resume, before Wi-Fi is back) still converges.
//!
//! State invariants:
//!
//! * [`LeaveMode::Shutdown`] only goes on for the lifetime of a
//!   [`crate::Kubelet`] (no rejoin out of it); a restarted kubelet (the node
//!   rejoining) starts `Ready` again; [`LeaveMode::Drain`] is cleared by
//!   [`crate::Kubelet::rejoin`], and its cordon outlives a kubelet restart
//!   (it lives on the Node object) until that rejoin;
//! * the whole run is bounded by [`ShutdownGracePeriods::total`] (each group
//!   waits at most its own period); a pod whose cleanup did not finish in
//!   time (e.g. the API is already unreachable, so its terminal status can
//!   not be written) is reported in [`NodeShutdownReport::timed_out`] — its
//!   containers were still sent the kill.

use std::time::Duration;

use rk_api_core::core_v1 as v1;

use crate::allocation::Rejection;
use crate::eviction::SYSTEM_CRITICAL_PRIORITY;

/// Upstream `nodeShutdownReason`: `status.reason` of a pod terminated for a
/// node shutdown.
pub const NODE_SHUTDOWN_REASON: &str = "Terminated";
/// Upstream `nodeShutdownMessage`: `status.message` and `DisruptionTarget`
/// message of such a pod.
pub const NODE_SHUTDOWN_MESSAGE: &str = "Pod was terminated in response to imminent node shutdown.";
/// Upstream `nodeShutdownNotAdmittedReason`.
pub const NODE_SHUTDOWN_NOT_ADMITTED_REASON: &str = "NodeShutdown";
/// Upstream `nodeShutdownNotAdmittedMessage` (minus the kubelet's
/// "Pod was rejected: " prefix, which the worker adds).
pub const NODE_SHUTDOWN_NOT_ADMITTED_MESSAGE: &str = "the node is shutting down.";
/// `Ready` condition message while shutting down (upstream
/// `ShutdownStatus()` error text).
pub const NODE_SHUTTING_DOWN_READY_MESSAGE: &str = "node is shutting down";

/// `status.message` and `DisruptionTarget` message of a pod terminated by a
/// [`LeaveMode::Drain`].
pub const NODE_DRAIN_MESSAGE: &str = "Pod was terminated because the node is draining.";
/// Admission rejection message while draining (after "Pod was rejected: ").
pub const NODE_DRAIN_NOT_ADMITTED_MESSAGE: &str = "the node is draining.";
/// Node annotation marking a cordon this node's agent set by draining (and
/// so may lift on rejoin). Absent on an operator's `kubectl cordon`.
pub const DRAINED_ANNOTATION: &str = "rustkube.io/agent-drained";

/// Why the node terminates its pods.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum LeaveMode {
    /// The node (or its agent) is going down: `Ready=False`, no way back
    /// for this kubelet process.
    Shutdown,
    /// The node stays connected but cordoned until
    /// [`crate::Kubelet::rejoin`].
    Drain,
}

impl LeaveMode {
    /// Terminated pods' `status.message`.
    #[must_use]
    pub const fn pod_message(self) -> &'static str {
        match self {
            Self::Shutdown => NODE_SHUTDOWN_MESSAGE,
            Self::Drain => NODE_DRAIN_MESSAGE,
        }
    }

    /// Admission rejection message.
    #[must_use]
    pub const fn not_admitted_message(self) -> &'static str {
        match self {
            Self::Shutdown => NODE_SHUTDOWN_NOT_ADMITTED_MESSAGE,
            Self::Drain => NODE_DRAIN_NOT_ADMITTED_MESSAGE,
        }
    }

    /// Lowercase name (`shutdown` / `drain`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Drain => "drain",
        }
    }

    pub(crate) const fn to_u8(mode: Option<Self>) -> u8 {
        match mode {
            None => 0,
            Some(Self::Shutdown) => 1,
            Some(Self::Drain) => 2,
        }
    }

    pub(crate) const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Shutdown),
            2 => Some(Self::Drain),
            _ => None,
        }
    }
}

/// What [`apply_cordon`] did to a Node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CordonChange {
    /// The node object was changed (needs writing).
    Changed,
    /// Already in the wanted state.
    Unchanged,
    /// Cordoned by someone else (no [`DRAINED_ANNOTATION`]): left alone —
    /// a drain does not claim it, a rejoin does not lift it.
    Foreign,
}

/// Where the cordon of a drain / rejoin stands.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CordonState {
    /// Written (or already so) on the Node.
    Done,
    /// The node was cordoned by someone else; left as it is.
    Foreign,
    /// Not written yet (API unreachable or slow): the node-status loop keeps
    /// retrying it.
    #[default]
    Pending,
}

/// Sets (`drained`) or lifts the node's own drain cordon on `node`.
///
/// * drain: an uncordoned node gets `spec.unschedulable` and
///   [`DRAINED_ANNOTATION`]; a node cordoned without the annotation is
///   [`CordonChange::Foreign`] (not claimed);
/// * rejoin: only a cordon carrying [`DRAINED_ANNOTATION`] is lifted (and
///   the annotation removed); a foreign cordon is left alone.
pub fn apply_cordon(node: &mut v1::Node, drained: bool) -> CordonChange {
    let ours = node
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(DRAINED_ANNOTATION));
    if drained {
        if ours && node.spec.unschedulable {
            return CordonChange::Unchanged;
        }
        if node.spec.unschedulable {
            return CordonChange::Foreign;
        }
        node.spec.unschedulable = true;
        node.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(DRAINED_ANNOTATION.to_owned(), "true".to_owned());
        return CordonChange::Changed;
    }
    if !ours {
        return if node.spec.unschedulable {
            CordonChange::Foreign
        } else {
            CordonChange::Unchanged
        };
    }
    node.spec.unschedulable = false;
    if let Some(a) = node.metadata.annotations.as_mut() {
        a.remove(DRAINED_ANNOTATION);
        if a.is_empty() {
            node.metadata.annotations = None;
        }
    }
    CordonChange::Changed
}

/// Outcome of [`crate::Kubelet::rejoin`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RejoinReport {
    /// Whether the node was draining (or drained) before.
    pub was_draining: bool,
    /// Queued kills dropped before any worker picked them up.
    pub cancelled: usize,
    /// The uncordon.
    pub cordon: CordonState,
}

/// Upstream `shutdownGracePeriod` / `shutdownGracePeriodCriticalPods`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ShutdownGracePeriods {
    /// Total time the node delays its shutdown for pod termination.
    pub total: Duration,
    /// Part of [`Self::total`] reserved for critical pods (terminated last).
    pub critical: Duration,
}

impl ShutdownGracePeriods {
    /// Validated periods (`critical <= total`, `total > 0`).
    ///
    /// # Errors
    /// `total` is zero or `critical` exceeds it (upstream refuses both).
    pub fn new(total: Duration, critical: Duration) -> Result<Self, String> {
        if total.is_zero() {
            return Err("shutdown grace period must be > 0".to_owned());
        }
        if critical > total {
            return Err(format!(
                "shutdown grace period for critical pods ({critical:?}) exceeds the total ({total:?})"
            ));
        }
        Ok(Self { total, critical })
    }

    /// Period of the regular (non-critical) group.
    #[must_use]
    pub fn regular(&self) -> Duration {
        self.total.saturating_sub(self.critical)
    }
}

/// One pod to kill in a [`ShutdownGroup`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShutdownKill {
    /// Pod UID.
    pub uid: String,
    /// Grace override: `min(terminationGracePeriodSeconds, group period)`.
    pub grace: Duration,
}

/// Pods killed together, then waited for up to [`Self::period`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ShutdownGroup {
    /// Upper bound on the wait for this group.
    pub period: Duration,
    /// The pods.
    pub kills: Vec<ShutdownKill>,
}

/// Outcome of [`crate::Kubelet::graceful_shutdown`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NodeShutdownReport {
    /// Pods whose termination was requested.
    pub requested: usize,
    /// Pods whose worker finished cleanup within their group's period.
    pub terminated: usize,
    /// UIDs still cleaning up when their group's period elapsed.
    pub timed_out: Vec<String>,
    /// The cordon ([`LeaveMode::Drain`] only; `None` for a shutdown).
    pub cordon: Option<CordonState>,
}

/// Whether `pod` belongs to the critical group (upstream groups by
/// `spec.priority >= SystemCriticalPriority`).
#[must_use]
pub fn is_critical(pod: &v1::Pod) -> bool {
    pod.spec.priority.unwrap_or(0) >= SYSTEM_CRITICAL_PRIORITY
}

/// Upstream `killPods` grace: the group's period, lowered to the pod's own
/// `terminationGracePeriodSeconds` when that is shorter.
#[must_use]
pub fn kill_grace(pod: &v1::Pod, period: Duration) -> Duration {
    pod.spec
        .termination_grace_period_seconds
        .and_then(|s| u64::try_from(s).ok())
        .map_or(period, |s| Duration::from_secs(s).min(period))
}

/// Upstream `groupByPriority` for the two-group (`shutdownGracePeriod` +
/// `shutdownGracePeriodCriticalPods`) configuration: `[regular, critical]`,
/// in kill order. Pods without a UID are skipped.
#[must_use]
pub fn plan_groups<'a>(
    pods: impl IntoIterator<Item = &'a v1::Pod>,
    periods: ShutdownGracePeriods,
) -> [ShutdownGroup; 2] {
    let mut regular = ShutdownGroup {
        period: periods.regular(),
        kills: Vec::new(),
    };
    let mut critical = ShutdownGroup {
        period: periods.critical,
        kills: Vec::new(),
    };
    for pod in pods {
        if pod.metadata.uid.is_empty() {
            continue;
        }
        let group = if is_critical(pod) {
            &mut critical
        } else {
            &mut regular
        };
        group.kills.push(ShutdownKill {
            uid: pod.metadata.uid.clone(),
            grace: kill_grace(pod, group.period),
        });
    }
    [regular, critical]
}

/// Upstream nodeshutdown `Admit`: every new pod is rejected while the node
/// is shutting down or draining.
///
/// # Errors
/// The rejection (`reason: NodeShutdown`) while `mode` is set.
pub fn admit(mode: Option<LeaveMode>) -> Result<(), Rejection> {
    match mode {
        None => Ok(()),
        Some(m) => Err(Rejection {
            reason: NODE_SHUTDOWN_NOT_ADMITTED_REASON.to_owned(),
            message: m.not_admitted_message().to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(uid: &str, priority: Option<i32>, grace: Option<i64>) -> v1::Pod {
        let mut p = v1::Pod::default();
        p.metadata.uid = uid.to_owned();
        p.spec.priority = priority;
        p.spec.termination_grace_period_seconds = grace;
        p
    }

    const fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn periods_validate_like_upstream() {
        assert!(ShutdownGracePeriods::new(Duration::ZERO, Duration::ZERO).is_err());
        assert!(ShutdownGracePeriods::new(secs(10), secs(11)).is_err());
        let p = ShutdownGracePeriods::new(secs(30), secs(10)).unwrap();
        assert_eq!(p.regular(), secs(20));
        assert_eq!(
            ShutdownGracePeriods::new(secs(5), secs(5))
                .unwrap()
                .regular(),
            Duration::ZERO
        );
    }

    /// Upstream `TestManager` "kill pods by priority" shape: regular pods
    /// go first with `total - critical`, critical pods last with `critical`,
    /// each capped by its own `terminationGracePeriodSeconds`.
    #[test]
    fn groups_split_by_priority_and_cap_grace() {
        let pods = [
            pod("regular-default", None, None),
            pod("regular-short", Some(1000), Some(3)),
            pod("critical", Some(SYSTEM_CRITICAL_PRIORITY), Some(60)),
            pod(
                "node-critical",
                Some(SYSTEM_CRITICAL_PRIORITY + 1000),
                Some(2),
            ),
            pod("", None, None),
        ];
        let periods = ShutdownGracePeriods::new(secs(30), secs(10)).unwrap();
        let [regular, critical] = plan_groups(&pods, periods);
        assert_eq!(regular.period, secs(20));
        assert_eq!(
            regular.kills,
            [
                ShutdownKill {
                    uid: "regular-default".to_owned(),
                    grace: secs(20),
                },
                ShutdownKill {
                    uid: "regular-short".to_owned(),
                    grace: secs(3),
                },
            ]
        );
        assert_eq!(critical.period, secs(10));
        assert_eq!(
            critical.kills,
            [
                ShutdownKill {
                    uid: "critical".to_owned(),
                    grace: secs(10),
                },
                ShutdownKill {
                    uid: "node-critical".to_owned(),
                    grace: secs(2),
                },
            ]
        );
    }

    #[test]
    fn admission_rejects_only_while_leaving() {
        assert!(admit(None).is_ok());
        let r = admit(Some(LeaveMode::Shutdown)).unwrap_err();
        assert_eq!(r.reason, "NodeShutdown");
        assert_eq!(r.message, "the node is shutting down.");
        let r = admit(Some(LeaveMode::Drain)).unwrap_err();
        assert_eq!(r.reason, "NodeShutdown");
        assert_eq!(r.message, "the node is draining.");
        for m in [None, Some(LeaveMode::Shutdown), Some(LeaveMode::Drain)] {
            assert_eq!(LeaveMode::from_u8(LeaveMode::to_u8(m)), m);
        }
    }

    fn annotated(node: &v1::Node) -> bool {
        node.metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.get(DRAINED_ANNOTATION).map(String::as_str) == Some("true"))
    }

    /// The drain cordon is owned through the annotation: set and lifted by
    /// the node itself, idempotent, and an operator's cordon is neither
    /// claimed by a drain nor lifted by a rejoin.
    #[test]
    fn cordon_is_only_lifted_when_the_drain_set_it() {
        let mut n = v1::Node::default();
        assert_eq!(apply_cordon(&mut n, false), CordonChange::Unchanged);
        assert_eq!(apply_cordon(&mut n, true), CordonChange::Changed);
        assert!(n.spec.unschedulable && annotated(&n));
        assert_eq!(apply_cordon(&mut n, true), CordonChange::Unchanged);
        assert_eq!(apply_cordon(&mut n, false), CordonChange::Changed);
        assert!(!n.spec.unschedulable && n.metadata.annotations.is_none());

        // `kubectl cordon` by an operator.
        let mut op = v1::Node::default();
        op.spec.unschedulable = true;
        op.metadata.annotations = Some([("team".to_owned(), "x".to_owned())].into());
        assert_eq!(apply_cordon(&mut op, true), CordonChange::Foreign);
        assert!(!annotated(&op));
        assert_eq!(apply_cordon(&mut op, false), CordonChange::Foreign);
        assert!(op.spec.unschedulable, "operator cordon kept");

        // The operator uncordoned a drained node meanwhile: rejoin only
        // drops the stale annotation.
        let mut n = v1::Node::default();
        assert_eq!(apply_cordon(&mut n, true), CordonChange::Changed);
        n.spec.unschedulable = false;
        assert_eq!(apply_cordon(&mut n, false), CordonChange::Changed);
        assert!(!n.spec.unschedulable && n.metadata.annotations.is_none());
    }
}
