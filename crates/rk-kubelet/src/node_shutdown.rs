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
//! State invariants:
//!
//! * the shutdown flag only goes `false → true` for the lifetime of a
//!   [`crate::Kubelet`]; a restarted kubelet (the node rejoining) starts
//!   `Ready` again;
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
/// is shutting down.
///
/// # Errors
/// The rejection (`reason: NodeShutdown`) when `shutting_down`.
pub fn admit(shutting_down: bool) -> Result<(), Rejection> {
    if shutting_down {
        return Err(Rejection {
            reason: NODE_SHUTDOWN_NOT_ADMITTED_REASON.to_owned(),
            message: NODE_SHUTDOWN_NOT_ADMITTED_MESSAGE.to_owned(),
        });
    }
    Ok(())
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
    fn admission_rejects_only_while_shutting_down() {
        assert!(admit(false).is_ok());
        let r = admit(true).unwrap_err();
        assert_eq!(r.reason, "NodeShutdown");
        assert_eq!(r.message, "the node is shutting down.");
    }
}
