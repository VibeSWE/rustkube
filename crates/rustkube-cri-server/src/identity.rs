//! Joins the runtime's container listing with its sandbox listing.
//!
//! The runtime records a container's pod UID only; the pod's name and namespace
//! live on its sandbox. CRI clients select containers by the
//! `io.kubernetes.pod.name` / `io.kubernetes.pod.namespace` labels (`crictl ps
//! --label`, upstream `waitForAllContainerRemoval`), so both listings are
//! needed, and pods come and go between the two reads.
//!
//! Contract: a selector on the pod labels never reports a container as absent
//! because its pod could not be resolved. The join re-reads up to
//! [`MAX_JOIN_ATTEMPTS`] times, and a selector that still cannot be decided
//! fails with the retryable `Unavailable` instead of returning a short list.

use std::collections::BTreeMap;
use std::future::Future;

use rk_csi_node::{Code, Status};
use rk_kubelet::runtime::{ContainerInfo, PodRuntime, SandboxInfo};

pub(crate) const LABEL_POD_NAME: &str = "io.kubernetes.pod.name";
pub(crate) const LABEL_POD_NAMESPACE: &str = "io.kubernetes.pod.namespace";
pub(crate) const LABEL_POD_UID: &str = "io.kubernetes.pod.uid";
pub(crate) const LABEL_CONTAINER_NAME: &str = "io.kubernetes.container.name";

/// Bound on container + sandbox read rounds of one join.
pub(crate) const MAX_JOIN_ATTEMPTS: usize = 3;

/// The two runtime reads the join needs (a seam for the simulation tests).
pub(crate) trait RuntimeLister: Sync {
    fn containers(
        &self,
        pod_uid: Option<&str>,
    ) -> impl Future<Output = rk_kubelet::Result<Vec<ContainerInfo>>> + Send;
    fn sandboxes(&self) -> impl Future<Output = rk_kubelet::Result<Vec<SandboxInfo>>> + Send;
}

impl<R: PodRuntime> RuntimeLister for R {
    fn containers(
        &self,
        pod_uid: Option<&str>,
    ) -> impl Future<Output = rk_kubelet::Result<Vec<ContainerInfo>>> + Send {
        self.list_containers(pod_uid)
    }
    fn sandboxes(&self) -> impl Future<Output = rk_kubelet::Result<Vec<SandboxInfo>>> + Send {
        self.list_sandboxes()
    }
}

/// A listed container with its CRI labels.
#[derive(Clone, Debug)]
pub(crate) struct LabelledContainer {
    pub(crate) info: ContainerInfo,
    pub(crate) labels: BTreeMap<String, String>,
}

/// Whether a label selector selects a container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Selection {
    Selected,
    NotSelected,
    /// The selector asks for a pod label this container's join did not resolve.
    Undecided,
}

impl LabelledContainer {
    fn new(info: ContainerInfo, pod: Option<&(String, String)>) -> Self {
        let mut labels = BTreeMap::from([
            (LABEL_CONTAINER_NAME.to_owned(), info.name.clone()),
            (LABEL_POD_UID.to_owned(), info.pod_uid.clone()),
        ]);
        if let Some((name, namespace)) = pod {
            labels.insert(LABEL_POD_NAME.to_owned(), name.clone());
            labels.insert(LABEL_POD_NAMESPACE.to_owned(), namespace.clone());
        }
        Self { info, labels }
    }

    /// `NotSelected` needs a known label that differs; an unresolved pod label
    /// alone is only ever `Undecided`.
    pub(crate) fn select(&self, selector: &BTreeMap<String, String>) -> Selection {
        let mut out = Selection::Selected;
        for (key, want) in selector {
            match self.labels.get(key) {
                Some(got) if got == want => {}
                None if key == LABEL_POD_NAME || key == LABEL_POD_NAMESPACE => {
                    out = Selection::Undecided;
                }
                _ => return Selection::NotSelected,
            }
        }
        out
    }
}

/// Lists containers with labels. Containers are read before sandboxes, so a
/// container whose pod is missing was removed in between (or is being created):
/// the next round sees the settled state.
pub(crate) async fn list_labelled<L: RuntimeLister>(
    rt: &L,
    pod_uid: Option<&str>,
) -> Result<Vec<LabelledContainer>, Status> {
    let mut attempt = 1;
    loop {
        let containers = rt
            .containers(pod_uid)
            .await
            .map_err(|e| crate::handler::map_rt_err("list_containers", &e))?;
        if containers.is_empty() {
            return Ok(Vec::new());
        }
        let pods: BTreeMap<String, (String, String)> = rt
            .sandboxes()
            .await
            .map_err(|e| crate::handler::map_rt_err("list_sandboxes", &e))?
            .into_iter()
            // A record without its pod identity resolves nothing.
            .filter(|sb| !sb.name.is_empty() && !sb.namespace.is_empty())
            .map(|sb| (sb.pod_uid, (sb.name, sb.namespace)))
            .collect();
        if attempt >= MAX_JOIN_ATTEMPTS || containers.iter().all(|c| pods.contains_key(&c.pod_uid))
        {
            return Ok(containers
                .into_iter()
                .map(|c| {
                    let pod = pods.get(&c.pod_uid);
                    LabelledContainer::new(c, pod)
                })
                .collect());
        }
        attempt += 1;
    }
}

/// Keeps the containers `selector` selects, or fails if any cannot be decided.
pub(crate) fn apply_selector(
    containers: Vec<LabelledContainer>,
    selector: &BTreeMap<String, String>,
) -> Result<Vec<LabelledContainer>, Status> {
    let mut out = Vec::with_capacity(containers.len());
    for c in containers {
        match c.select(selector) {
            Selection::Selected => out.push(c),
            Selection::NotSelected => {}
            Selection::Undecided => {
                return Err(Status::new(
                    Code::Unavailable,
                    format!(
                        "container {:?}: pod {:?} has no sandbox record yet; retry",
                        c.info.id, c.info.pod_uid
                    ),
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "identity_dst.rs"]
mod dst;
