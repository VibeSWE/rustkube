//! In-place whole-pod container reset for `RestartAllContainersOnContainerExits`
//! (upstream Kubernetes v1.37.3 `ShouldAllContainersRestart`, `getContainersToReset`,
//! and `GenerateAllContainersRestartingCondition`).
//!
//! When an init or regular container exits with a real exit code matching a
//! `restartPolicyRules` entry whose action is `RestartAllContainers`, every
//! init and regular container is killed (grace 0) and removed from the runtime
//! — targets first, triggering sources last — without recreating the sandbox or
//! touching ephemeral containers. Prior attempts stay recorded in the durable
//! container journal (`forced = true`) so every removed container restarts with
//! `restartCount = attempt + 1` and its previous termination in `lastState`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;

use super::{Incarnations, Kill, Stop, UNKNOWN_STATE_RESYNC, Worker, find_spec, kill_container};
use crate::KubeletEnv;
use crate::container_journal::{Entry, Kind};
use crate::error::Result;
use crate::lifecycle::find_matching_container_restart_rule;
use crate::runtime::{ContainerInfo, ContainerRunState, PodRuntime};
use crate::status::{
    ALL_CONTAINERS_RESTARTING_CONDITION, REASON_RESTARTING_ALL, REASON_STATUS_UNKNOWN,
};

/// Upstream `AllContainersRestarting` reason while the reset is in progress.
const REASON_STARTED: &str = "RestartAllContainersStarted";

/// Action string of a `ContainerRestartRule` requesting an in-place reset.
const ACTION_RESTART_ALL: &str = "RestartAllContainers";

/// `true` when `info` exited with a real exit code matching `RestartAllContainers`.
pub(super) fn matches_trigger(spec: &v1::Container, info: &ContainerInfo) -> bool {
    if info.state != ContainerRunState::Exited {
        return false;
    }
    let Some(exit) = info.exit.as_ref() else {
        return false;
    };
    if exit.reason == REASON_STATUS_UNKNOWN {
        return false;
    }
    find_matching_container_restart_rule(spec, exit.code)
        .is_some_and(|rule| rule.action == ACTION_RESTART_ALL)
}

/// `true` when any live runtime init or regular container currently exited
/// with a code matching a `RestartAllContainers` rule (and was not already
/// given a final decision by the kubelet).
pub(super) fn has_trigger(
    pod: &v1::Pod,
    groups: &HashMap<String, Incarnations>,
    decided: impl Fn(&str) -> bool,
) -> bool {
    pod.spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.as_deref().unwrap_or_default())
        .any(|c| {
            !decided(&c.name)
                && groups
                    .get(&c.name)
                    .and_then(|g| g.current.as_ref())
                    .is_some_and(|info| matches_trigger(c, info))
        })
}

/// `true` when `status` carries `AllContainersRestarting=True`.
pub(super) fn condition_active(status: &v1::PodStatus) -> bool {
    status
        .conditions
        .iter()
        .any(|c| c.type_ == ALL_CONTAINERS_RESTARTING_CONDITION && c.status == "True")
}

/// Partitions runtime containers belonging to `pod`'s init and regular specs
/// into `(targets, sources)` ordered like upstream `computePodActions`:
/// target apps, target inits, source apps, source inits. Ephemeral containers
/// are excluded.
pub(super) fn partition(
    pod: &v1::Pod,
    list: Vec<ContainerInfo>,
) -> (Vec<ContainerInfo>, Vec<ContainerInfo>) {
    let mut target_apps = Vec::new();
    let mut target_inits = Vec::new();
    let mut source_apps = Vec::new();
    let mut source_inits = Vec::new();

    for info in list {
        let Some((spec, is_init)) = find_spec(pod, &info.name) else {
            continue;
        };
        let is_source = matches_trigger(spec, &info);
        match (is_source, is_init) {
            (false, false) => target_apps.push(info),
            (false, true) => target_inits.push(info),
            (true, false) => source_apps.push(info),
            (true, true) => source_inits.push(info),
        }
    }

    target_apps.extend(target_inits);
    source_apps.extend(source_inits);
    (target_apps, source_apps)
}

/// Marks every non-ephemeral journal entry for a forced replacement so each
/// removed container restarts regardless of its restart policy.
fn mark_journal_for_reset(journal: &mut BTreeMap<String, Entry>) -> bool {
    let mut changed = false;
    for entry in journal.values_mut() {
        if entry.kind != Kind::Ephemeral {
            changed |= entry.mark_forced_restart();
        }
    }
    changed
}

/// Builds the upstream `AllContainersRestarting` pod condition.
#[must_use]
pub(super) fn condition(phase: &str, active: bool) -> v1::PodCondition {
    let (status, reason, message) = match phase {
        "Succeeded" => ("False", "PodCompleted", ""),
        "Failed" => ("False", "PodFailed", ""),
        _ if active => (
            "True",
            REASON_STARTED,
            "container exited with restart policy rule",
        ),
        _ => ("False", "", ""),
    };
    v1::PodCondition {
        type_: ALL_CONTAINERS_RESTARTING_CONDITION.to_owned(),
        status: status.to_owned(),
        reason: reason.to_owned(),
        message: message.to_owned(),
        ..v1::PodCondition::default()
    }
}

/// Clears `container_retry` gates for any container whose spec image changed.
pub(super) fn clear_retry_on_image_change<T>(
    old_pod: &v1::Pod,
    new_pod: &v1::Pod,
    container_retry: &mut HashMap<String, T>,
) {
    let new_iter = new_pod
        .spec
        .init_containers
        .iter()
        .chain(new_pod.spec.containers.as_deref().unwrap_or_default());
    for c in new_iter {
        if find_spec(old_pod, &c.name).is_some_and(|(o, _)| o.image != c.image) {
            container_retry.remove(&c.name);
        }
    }
}

impl<E: KubeletEnv> Worker<E> {
    /// Executes an in-place `RestartAllContainers` reset when triggered or
    /// already in progress. Returns `Ok(true)` if the sync handled the reset
    /// (caller should publish status and return `Outcome::Continue`).
    pub(super) async fn maybe_restart_all(
        &mut self,
        groups: &HashMap<String, Incarnations>,
    ) -> Result<bool> {
        if self.is_deleting() || self.st.terminal || self.st.starts_blocked {
            return Ok(false);
        }
        let eff_status = self.effective_status();
        let active = self.st.restarting_all
            || condition_active(eff_status.as_deref().unwrap_or(&self.pod.status))
            || has_trigger(&self.pod, groups, |name| {
                self.st.journal.get(name).is_some_and(|e| e.decided)
            });
        if !active {
            return Ok(false);
        }
        self.run_restart_all().await?;
        Ok(true)
    }

    async fn run_restart_all(&mut self) -> Result<()> {
        self.st.restarting_all = true;
        self.st.containers_mutated = true;
        if mark_journal_for_reset(&mut self.st.journal) {
            self.persist_journal().await?;
        }
        let pod = Arc::clone(&self.pod);
        let list = self.observe_list().await?;
        let (targets, sources) = partition(&pod, list);

        let host = self.probe_host();
        let mut killed_any = false;
        for c in targets.iter().chain(&sources) {
            if matches!(
                c.state,
                ContainerRunState::Exited | ContainerRunState::Created
            ) {
                continue;
            }
            let msg = format!("Stopping container {} for {REASON_RESTARTING_ALL}", c.name);
            let ok = kill_container(
                &self.sh,
                &pod,
                c,
                &msg,
                &host,
                Kill {
                    stop: Stop::Forced,
                    ordering: None,
                    // A forced stop runs no hook.
                    marks: None,
                    mark_unready: true,
                },
            )
            .await;
            if !ok {
                self.set_wake(UNKNOWN_STATE_RESYNC);
                return Ok(());
            }
            killed_any = true;
        }

        // Re-observe before removing so every killed container's real exit is
        // recorded in the durable journal and becomes `lastState` on restart.
        let (targets, sources) = if killed_any {
            let after = self.observe_list().await?;
            if mark_journal_for_reset(&mut self.st.journal) {
                self.persist_journal().await?;
            }
            partition(&pod, after)
        } else {
            (targets, sources)
        };

        if targets.iter().chain(&sources).any(|c| {
            !matches!(
                c.state,
                ContainerRunState::Exited | ContainerRunState::Created
            )
        }) {
            self.set_wake(UNKNOWN_STATE_RESYNC);
            return Ok(());
        }

        let rt = Arc::clone(&self.sh.deps.runtime);
        let mut removed_ids = HashSet::new();
        for c in targets.into_iter().chain(sources) {
            self.sh.probes.stop(&c.id);
            if rt.remove_container(&c.id).await.is_err() {
                self.forget_removed_containers(&removed_ids);
                self.set_wake(UNKNOWN_STATE_RESYNC);
                return Ok(());
            }
            removed_ids.insert(c.id);
        }
        self.forget_removed_containers(&removed_ids);
        self.st.initialized = false;
        self.st.init_progress = 0;
        self.st.restarting_all = false;
        for c in pod
            .spec
            .init_containers
            .iter()
            .chain(pod.spec.containers.as_deref().unwrap_or_default())
        {
            self.st.waiting.remove(&c.name);
            self.st.container_retry.remove(&c.name);
        }
        self.set_wake(Duration::ZERO);
        Ok(())
    }

    fn forget_removed_containers(&mut self, ids: &HashSet<String>) {
        if ids.is_empty() {
            return;
        }
        self.st.started_image.retain(|id, _| !ids.contains(id));
        self.st.post_started.retain(|id| !ids.contains(id));
        self.st.probe_killed.retain(|id| !ids.contains(id));
        self.st.reported_backoff.retain(|id| !ids.contains(id));
    }
}
