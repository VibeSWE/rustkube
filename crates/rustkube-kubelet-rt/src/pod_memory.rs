//! What a pod and its containers use now (`memory.current`), read before the
//! kubelet lowers one of their memory limits.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use rk_kubelet::runtime::PodMemoryUsage;
use rustkube_rt::ids::PodUid;

use super::{Inner, cid, open_dir_at, open_pod_cgroup_at, read_at};

impl Inner {
    /// `None` without a cgroup of pod `uid` that can be read.
    pub(super) fn pod_memory_usage(&self, uid: &PodUid, ids: &[String]) -> Option<PodMemoryUsage> {
        usage_below(self.open_pod_cgroup(uid)?.as_fd(), ids)
    }

    fn open_pod_cgroup(&self, uid: &PodUid) -> Option<OwnedFd> {
        if let Some(root) = &self.cfg.pod_cgroup_root {
            return open_pod_cgroup_at(root.fd(), uid).ok()?;
        }
        let parent = self.cfg.pod_cgroup_parent.as_deref()?;
        let path = rustkube_rt::ids::resolve_pod_cgroup(parent, uid).ok()?;
        open_dir_at(rustix::fs::CWD, path.to_str()?).ok()?
    }
}

/// Usage of the pod cgroup `pod` and of the leaves of its containers `ids`;
/// one without a leaf (exited, not started yet) is left out.
fn usage_below(pod: BorrowedFd<'_>, ids: &[String]) -> Option<PodMemoryUsage> {
    let of = |id: &String| {
        // Validated: a container ID is one path component.
        let id_name = cid(id).ok()?;
        let leaf = format!("ctr-{}", id_name.as_str());
        // Named by the bare ID in the `kubepods` layout (`ids::KUBEPODS`).
        let dir = match open_dir_at(pod, &leaf).ok()? {
            Some(dir) => dir,
            None => open_dir_at(pod, id_name.as_str()).ok()??,
        };
        Some((id.clone(), current(dir.as_fd())?))
    };
    Some(PodMemoryUsage {
        pod: current(pod)?,
        containers: ids.iter().filter_map(of).collect(),
    })
}

fn current(dir: BorrowedFd<'_>) -> Option<u64> {
    read_at(dir, "memory.current")?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_kubelet::runtime::container_id;

    #[test]
    fn usage_is_all_of_memory_current_by_container_id() {
        let uid = "0a1b2c3d-0000-4000-8000-000000000001";
        let name = format!("rk-pod-memory-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).expect("mkdir");
        let running = container_id(uid, "app", 1);
        let leaf = dir.join(format!("ctr-{running}"));
        std::fs::create_dir(&leaf).expect("mkdir leaf");
        let open = || open_dir_at(rustix::fs::CWD, dir.to_str().expect("utf-8"));
        let open = || open().expect("open").expect("pod");
        assert_eq!(usage_below(open().as_fd(), &[]), None, "unreadable");

        std::fs::write(dir.join("memory.current"), "5000\n").expect("write");
        std::fs::write(leaf.join("memory.current"), "3000\n").expect("write");
        std::fs::write(leaf.join("memory.stat"), "inactive_file 500\n").expect("write");
        let ids = [
            running.clone(),
            container_id(uid, "app", 2),
            "../ctr".to_owned(),
        ];
        let usage = usage_below(open().as_fd(), &ids);
        std::fs::remove_dir_all(&dir).expect("clean up");
        let containers = vec![(running, 3000)];
        assert_eq!(
            usage,
            Some(PodMemoryUsage {
                pod: 5000,
                containers
            })
        );
    }
}
