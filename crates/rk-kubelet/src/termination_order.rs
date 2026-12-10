//! Pod termination ordering for KEP-753 native sidecars: a port of upstream
//! `pkg/kubelet/kuberuntime/kuberuntime_termination_order.go`.
//!
//! Every running container of a terminating pod is killed **concurrently**;
//! each one records its `Killing` event and runs its `preStop` hook at once.
//! Only the final stop (`SIGTERM`) is ordered: a sidecar (an init container
//! with `restartPolicy: Always`) waits until
//!
//! * every main container of the pod has terminated, and
//! * every sidecar declared **after** it has terminated,
//!
//! or until the pod's termination grace period expired, whichever comes
//! first. Main, regular init and ephemeral containers never wait.
//!
//! Invariant: a container's `terminated` signal is only raised after the
//! runtime **confirmed** the stop, so a sidecar is never signalled while a
//! container it serves may still be running — unless the grace period ran
//! out, exactly as upstream.

use std::collections::HashMap;

use rk_api_core::core_v1 as v1;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::status::is_sidecar;

/// See the module documentation.
#[derive(Debug)]
pub(crate) struct TerminationOrdering {
    /// Container name → "terminated" signal (`true` once terminated).
    terminated: HashMap<String, watch::Sender<bool>>,
    /// Container name → signals it must wait on before it may be stopped.
    prereqs: HashMap<String, Vec<watch::Receiver<bool>>>,
}

impl TerminationOrdering {
    /// Upstream `newTerminationOrdering`: built from the pod spec and the
    /// names of the containers that are running right now. A container that
    /// is not running is pre-signalled so nothing waits on it.
    pub(crate) fn new(pod: &v1::Pod, running: &[&str]) -> Self {
        let mut terminated = HashMap::new();
        let mut prereqs: HashMap<String, Vec<watch::Receiver<bool>>> = HashMap::new();
        let mut main = Vec::new();
        for c in pod.spec.containers.as_deref().unwrap_or(&[]) {
            let (tx, rx) = watch::channel(!running.contains(&c.name.as_str()));
            terminated.insert(c.name.clone(), tx);
            main.push(rx);
        }
        let mut later_sidecar: Option<watch::Receiver<bool>> = None;
        for ic in pod.spec.init_containers.iter().rev() {
            let (tx, rx) = watch::channel(!running.contains(&ic.name.as_str()));
            terminated.insert(ic.name.clone(), tx);
            if is_sidecar(ic) {
                let p = prereqs.entry(ic.name.clone()).or_default();
                p.extend(main.iter().cloned());
                p.extend(later_sidecar.take());
                later_sidecar = Some(rx);
            }
        }
        Self {
            terminated,
            prereqs,
        }
    }

    /// Upstream `waitForTurn`: waits until container `name` may be stopped,
    /// at most until `deadline` (the end of the grace period). Returns
    /// immediately for a container without prerequisites or when the grace
    /// period is already over.
    pub(crate) async fn wait_for_turn(&self, name: &str, deadline: Instant) {
        if deadline <= Instant::now() {
            return;
        }
        let Some(prereqs) = self.prereqs.get(name) else {
            return;
        };
        for rx in prereqs {
            let mut rx = rx.clone();
            let done = tokio::select! {
                // A dropped sender is a terminated container.
                _ = rx.wait_for(|t| *t) => true,
                () = tokio::time::sleep_until(deadline) => false,
            };
            if !done {
                return;
            }
        }
    }

    /// Upstream `containerTerminated`: container `name` was stopped.
    pub(crate) fn container_terminated(&self, name: &str) {
        if let Some(tx) = self.terminated.get(name) {
            tx.send_replace(true);
        }
    }
}

#[cfg(test)]
mod tests {
    //! Ports of upstream `kuberuntime_termination_order_test.go` (same test
    //! names; `synctest` virtual time is tokio's paused clock).
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    fn pod(sidecars: &[&str], main: &[&str]) -> v1::Pod {
        let mut p = v1::Pod::default();
        p.spec.init_containers = sidecars
            .iter()
            .map(|n| v1::Container {
                name: (*n).to_owned(),
                restart_policy: Some("Always".to_owned()),
                ..v1::Container::default()
            })
            .collect();
        p.spec.containers = Some(
            main.iter()
                .map(|n| v1::Container {
                    name: (*n).to_owned(),
                    ..v1::Container::default()
                })
                .collect(),
        );
        p
    }

    /// Waits for `name`'s turn within `grace`, "runs" for `exit`, then
    /// reports termination. Returns the whole seconds waited (upstream
    /// truncates the same way).
    fn wait_and_exit(
        to: &Arc<TerminationOrdering>,
        name: &'static str,
        grace: Duration,
        exit: Duration,
    ) -> tokio::task::JoinHandle<u64> {
        let to = Arc::clone(to);
        tokio::spawn(async move {
            let start = Instant::now();
            to.wait_for_turn(name, start + grace).await;
            let waited = start.elapsed().as_secs();
            tokio::time::sleep(exit).await;
            to.container_terminated(name);
            waited
        })
    }

    #[tokio::test(start_paused = true)]
    async fn termination_ordering_sidecar_stop_after_main() {
        let p = pod(&["init"], &["main"]);
        let to = Arc::new(TerminationOrdering::new(&p, &["init", "main"]));
        let sidecar = wait_and_exit(&to, "init", Duration::from_secs(30), Duration::ZERO);
        let main = wait_and_exit(&to, "main", Duration::ZERO, Duration::from_secs(1));
        assert_eq!(
            sidecar.await.unwrap(),
            1,
            "sidecar waits for the main container to exit"
        );
        assert_eq!(main.await.unwrap(), 0, "main container never waits");
    }

    #[tokio::test(start_paused = true)]
    async fn termination_ordering_sidecars_in_reverse_order() {
        let p = pod(&["sc1", "sc2", "sc3"], &["main"]);
        let to = Arc::new(TerminationOrdering::new(&p, &["sc1", "sc2", "sc3", "main"]));
        let run = |n| wait_and_exit(&to, n, Duration::from_secs(30), Duration::from_millis(1250));
        let (sc1, sc2, sc3, main) = (run("sc1"), run("sc2"), run("sc3"), run("main"));
        // sc1 = 3 (main + sc3 + sc2), sc2 = 2 (main + sc3), sc3 = 1 (main).
        assert_eq!(sc1.await.unwrap(), 3);
        assert_eq!(sc2.await.unwrap(), 2);
        assert_eq!(sc3.await.unwrap(), 1);
        assert_eq!(main.await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn termination_ordering_obeys_grace() {
        let p = pod(&["sc1", "sc2", "sc3"], &["main"]);
        let to = Arc::new(TerminationOrdering::new(&p, &["sc1", "sc2", "sc3", "main"]));
        // Upstream values: 2 s of grace, every container takes 1 s to exit.
        let run = |n| wait_and_exit(&to, n, Duration::from_secs(2), Duration::from_secs(1));
        let (sc1, sc2, sc3, main) = (run("sc1"), run("sc2"), run("sc3"), run("main"));
        // sc1 and sc2 give up waiting when the grace period expires; sc3
        // only waits for main.
        assert_eq!(sc1.await.unwrap(), 2);
        assert_eq!(sc2.await.unwrap(), 2);
        assert_eq!(sc3.await.unwrap(), 1);
        assert_eq!(main.await.unwrap(), 0);
    }

    /// A container that is not running is pre-signalled (upstream closes its
    /// channel in `newTerminationOrdering`): nothing waits on it.
    #[tokio::test(start_paused = true)]
    async fn not_running_containers_are_never_waited_on() {
        let p = pod(&["sc1", "sc2"], &["main"]);
        let to = Arc::new(TerminationOrdering::new(&p, &["sc1"]));
        let sc1 = wait_and_exit(&to, "sc1", Duration::from_secs(30), Duration::ZERO);
        assert_eq!(sc1.await.unwrap(), 0);
    }
}
