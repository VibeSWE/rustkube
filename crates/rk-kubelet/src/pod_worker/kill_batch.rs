//! Stopping containers of a pod that goes on running.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;

use super::{Kill, Stop, Worker, kill_container};
use crate::api::PodObj;
use crate::context::KubeletEnv;
use crate::runtime::ContainerInfo;

/// One running container to stop while its pod goes on.
pub(super) struct SingleKill {
    pub(super) info: ContainerInfo,
    /// The `Killing` event.
    pub(super) message: String,
    pub(super) grace: Duration,
    /// Whether its `preStop` hook runs.
    pub(super) hooks: bool,
    /// As [`Kill::mark_unready`].
    pub(super) mark_unready: bool,
}

impl<E: KubeletEnv> Worker<E> {
    /// Stops all of `kills` at the same time, each within its own grace, and
    /// returns the ids of the ones whose stop is confirmed. A container that
    /// is slow to stop delays no other one's stop (upstream v1.38
    /// `killContainers`, kubernetes#142842). Sidecars are not ordered: that
    /// is for a pod that terminates.
    pub(super) async fn kill_together(
        &self,
        pod: &Arc<PodObj>,
        kills: Vec<SingleKill>,
    ) -> HashSet<String> {
        let host = self.probe_host();
        let mut set = JoinSet::new();
        for kill in kills {
            let sh = Arc::clone(&self.sh);
            let pod = Arc::clone(pod);
            let marks = Arc::clone(&self.st.kill_marks);
            let host = host.clone();
            // PERF-ALLOW(spawn-in-loop): bounded 1 task per container of the pod.
            set.spawn(async move {
                let how = Kill {
                    stop: Stop::graceful(kill.grace, kill.hooks),
                    ordering: None,
                    marks: Some(&marks),
                    mark_unready: kill.mark_unready,
                };
                kill_container(&sh, &pod, &kill.info, &kill.message, &host, how)
                    .await
                    .then_some(kill.info.id)
            });
        }
        let mut stopped = HashSet::new();
        while let Some(done) = set.join_next().await {
            stopped.extend(done.ok().flatten());
        }
        stopped
    }
}
