//! Identifier validation and the strict path-joining rules that keep every
//! kubelet-supplied identifier a single, non-traversing path component.

use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};

pub use rustkube_anchor::wire::ContainerId;

/// Max pod UID length.
pub const MAX_POD_UID: usize = 63;

/// Pod UID: `[A-Za-z0-9][A-Za-z0-9_-]{0,62}` (a Kubernetes UUID fits). Used as a path
/// component under `<run_dir>/sandboxes/` and in `<cgroup_parent>/pod-<uid>`, so it can
/// never be empty, contain `.`, `/`, NUL, or start with `-`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PodUid(Box<str>);

impl PodUid {
    /// Validates `s`.
    #[must_use]
    pub fn new(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let (&first, _) = b.split_first()?;
        if b.len() > MAX_POD_UID
            || !first.is_ascii_alphanumeric()
            || !b
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return None;
        }
        Some(Self(s.into()))
    }

    /// The UID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PodUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for PodUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `true` if `p` is absolute and contains only normal components (no `.`/`..`).
#[must_use]
pub fn is_normalized_absolute(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    // Raw segments: `Path::components` silently drops interior `.` (`/a/./b`).
    let raw_ok = p
        .as_os_str()
        .as_bytes()
        .split(|&b| b == b'/')
        .all(|seg| seg != b"." && seg != b"..");
    raw_ok
        && p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// `<parent>/<name>`, verified to be exactly one normal child component of an
/// absolute, normalized `parent` (never `parent` itself, never an ancestor).
///
/// # Errors
/// `parent` relative / not normalized, or `name` not a single normal component.
pub fn child_path(parent: &Path, name: &str) -> Result<PathBuf, &'static str> {
    if !is_normalized_absolute(parent) {
        return Err("parent must be absolute and normalized");
    }
    let child = parent.join(name);
    let single = child.parent() == Some(parent)
        && child.file_name() == Some(OsStr::new(name))
        && child.components().count() == parent.components().count() + 1
        && matches!(child.components().next_back(), Some(Component::Normal(_)));
    if single {
        Ok(child)
    } else {
        Err("path escapes its parent")
    }
}

/// `true` if `path` is absolute, normalized, and strictly below `root`.
#[must_use]
pub fn is_strictly_below(path: &Path, root: &Path) -> bool {
    is_normalized_absolute(path)
        && is_normalized_absolute(root)
        && path != root
        && path.starts_with(root)
}

/// Prefix of every container leaf directory name.
///
/// Container ids may contain `.` (`cgroup.procs`, `memory.max` and `cgroup.kill` are
/// all *valid ids*), so a bare `<pod>/<id>` could collide with — and `mkdir`/`rmdir`
/// or write into — the pod cgroup's own control files. No cgroupfs control file starts
/// with `ctr-`, so `ctr-<id>` can never alias one.
pub const LEAF_PREFIX: &str = "ctr-";

/// Last component of a `--cgroup-parent` that opts into the names the upstream
/// kubelet's `cgroupfs` driver gives a Guaranteed pod: `kubepods/pod<uid>/<id>`
/// instead of `pod-<uid>/ctr-<id>`. The parent itself selects the layout, so every
/// process given the same parent agrees on it. Pods of the other `QoS` classes get
/// the same names; the upstream `burstable` / `besteffort` level is not created.
pub const KUBEPODS: &str = "kubepods";

fn is_kubepods(cgroup_parent: &Path) -> bool {
    cgroup_parent.file_name() == Some(OsStr::new(KUBEPODS))
}

/// Prefix of the pod cgroup names directly under `cgroup_parent`.
#[must_use]
pub fn pod_prefix(cgroup_parent: &Path) -> &'static str {
    if is_kubepods(cgroup_parent) {
        "pod"
    } else {
        "pod-"
    }
}

/// cgroup v2 leaf for a container: `<cgroup_parent>/pod-<uid>/ctr-<id>`, or
/// `kubepods/pod<uid>/<id>` ([`KUBEPODS`]; ids with a `.` are refused there, they
/// could name a control file).
///
/// # Errors
/// See [`child_path`].
pub fn container_leaf(
    cgroup_parent: &Path,
    pod: &PodUid,
    id: &ContainerId,
) -> Result<PathBuf, &'static str> {
    let pod_dir = pod_cgroup(cgroup_parent, pod)?;
    if is_kubepods(cgroup_parent) {
        if id.as_str().contains('.') {
            return Err("container id with a dot in a kubepods cgroup");
        }
        return child_path(&pod_dir, id.as_str());
    }
    let mut name = String::with_capacity(LEAF_PREFIX.len() + id.as_str().len());
    name.push_str(LEAF_PREFIX);
    name.push_str(id.as_str());
    child_path(&pod_dir, &name)
}

/// Pre-R2 leaf `<cgroup_parent>/pod-<uid>/<id>` (no [`LEAF_PREFIX`]), if `id` can be
/// resolved that way unambiguously: an id that itself starts with [`LEAF_PREFIX`]
/// could name another container's current leaf, so it never falls back. The
/// [`KUBEPODS`] layout has no older one.
#[must_use]
pub fn legacy_container_leaf(
    cgroup_parent: &Path,
    pod: &PodUid,
    id: &ContainerId,
) -> Option<PathBuf> {
    if id.as_str().starts_with(LEAF_PREFIX) || is_kubepods(cgroup_parent) {
        return None;
    }
    child_path(&pod_cgroup(cgroup_parent, pod).ok()?, id.as_str()).ok()
}

/// The leaf of an *existing* (adopted / recovered) container: `ctr-<id>` if that
/// directory exists, else a pre-R2 `<id>` leaf if that one is a real directory (never
/// a symlink, never a cgroupfs control file such as `cgroup.procs`), else `ctr-<id>`.
///
/// # Errors
/// See [`child_path`].
pub fn resolve_existing_leaf(
    cgroup_parent: &Path,
    pod: &PodUid,
    id: &ContainerId,
) -> Result<PathBuf, &'static str> {
    let cur = container_leaf(cgroup_parent, pod, id)?;
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir());
    if is_dir(&cur) {
        return Ok(cur);
    }
    Ok(legacy_container_leaf(cgroup_parent, pod, id)
        .filter(|p| is_dir(p))
        .unwrap_or(cur))
}

/// cgroup v2 pod directory: `<cgroup_parent>/pod-<uid>` (`pod<uid>` under
/// [`KUBEPODS`]).
///
/// # Errors
/// See [`child_path`].
pub fn pod_cgroup(cgroup_parent: &Path, pod: &PodUid) -> Result<PathBuf, &'static str> {
    let mut name = String::with_capacity(4 + pod.as_str().len());
    name.push_str(pod_prefix(cgroup_parent));
    name.push_str(pod.as_str());
    child_path(cgroup_parent, &name)
}

/// Name of the pod cgroup leaf holding a `shareProcessNamespace` sandbox's
/// PID-namespace reaper (`rustkube-launch pidns-init`). `@` is outside the
/// [`ContainerId`] alphabet and no cgroupfs control file contains it, so it
/// can never alias a container leaf (`ctr-<id>`), a pre-R2 bare `<id>`
/// leaf, or a pod cgroup control file.
pub const PIDNS_INIT_LEAF: &str = "@pidns-init";

/// cgroup v2 leaf of a shared-PID sandbox's reaper:
/// `<cgroup_parent>/pod-<uid>/@pidns-init` ([`PIDNS_INIT_LEAF`]).
///
/// # Errors
/// See [`child_path`].
pub fn pidns_init_leaf(cgroup_parent: &Path, pod: &PodUid) -> Result<PathBuf, &'static str> {
    child_path(&pod_cgroup(cgroup_parent, pod)?, PIDNS_INIT_LEAF)
}

/// Sandbox directory: `<run_dir>/sandboxes/<uid>`.
///
/// # Errors
/// See [`child_path`].
pub fn sandbox_dir(run_dir: &Path, pod: &PodUid) -> Result<PathBuf, &'static str> {
    child_path(&child_path(run_dir, "sandboxes")?, pod.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_kubepods_parent_gets_the_upstream_names() {
        let pod = PodUid::new("0a1b-22").unwrap();
        let id = ContainerId::new("k6eb60138-0").unwrap();
        let cg = Path::new("/sys/fs/cgroup/kubepods");
        let leaf = container_leaf(cg, &pod, &id).unwrap();
        assert_eq!(leaf, cg.join("pod0a1b-22/k6eb60138-0"));
        assert_eq!(resolve_existing_leaf(cg, &pod, &id).unwrap(), leaf);
        assert!(legacy_container_leaf(cg, &pod, &id).is_none());
        for control in ["cgroup.procs", "memory.max", "cgroup.kill"] {
            let id = ContainerId::new(control).unwrap();
            assert!(container_leaf(cg, &pod, &id).is_err(), "{control}");
        }
        // Only the last component counts.
        let below = Path::new("/sys/fs/cgroup/kubepods/x");
        assert_eq!(pod_cgroup(below, &pod).unwrap(), below.join("pod-0a1b-22"));
    }

    /// The reaper leaf never aliases a container leaf, a legacy bare-id
    /// leaf, or a cgroupfs control file.
    #[test]
    fn pidns_init_leaf_never_aliases_a_container_leaf() {
        let pod = PodUid::new("pod-1").unwrap();
        let parent = Path::new("/sys/fs/cgroup/rk");
        let leaf = pidns_init_leaf(parent, &pod).unwrap();
        assert_eq!(leaf, Path::new("/sys/fs/cgroup/rk/pod-pod-1/@pidns-init"));
        assert!(ContainerId::new(PIDNS_INIT_LEAF).is_none());
        assert!(ContainerId::new("pidns-init").is_some_and(|id| {
            container_leaf(parent, &pod, &id).unwrap() != leaf
                && legacy_container_leaf(parent, &pod, &id).is_none_or(|l| l != leaf)
        }));
        assert!(!PIDNS_INIT_LEAF.starts_with(LEAF_PREFIX));
        assert!(!PIDNS_INIT_LEAF.contains('.') && !PIDNS_INIT_LEAF.contains('/'));
    }

    #[test]
    fn pod_uid_validation() {
        assert!(PodUid::new("0b8c3f6e-9d2a-4c1e-8f7b-5a6d4e3c2b1a").is_some());
        assert!(PodUid::new("pod_1").is_some());
        for bad in [
            "",
            ".",
            "..",
            "-x",
            "_x",
            "a/b",
            "a.b",
            "a\0",
            "é",
            &"x".repeat(64),
        ] {
            assert!(PodUid::new(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn leaf_and_sandbox_paths() {
        let pod = PodUid::new("p1").unwrap();
        let id = ContainerId::new("c1").unwrap();
        let cg = Path::new("/sys/fs/cgroup/rk");
        assert_eq!(
            container_leaf(cg, &pod, &id).unwrap(),
            Path::new("/sys/fs/cgroup/rk/pod-p1/ctr-c1")
        );
        // Ids that name cgroupfs control files are valid, but never alias them.
        for evil in [
            "cgroup.procs",
            "memory.max",
            "cgroup.kill",
            "cgroup.subtree_control",
        ] {
            let id = ContainerId::new(evil).unwrap();
            let leaf = container_leaf(cg, &pod, &id).unwrap();
            assert_eq!(
                leaf.file_name().unwrap().to_str().unwrap(),
                format!("ctr-{evil}")
            );
        }
        // Pre-R2 fallback: only an existing *directory* `<pod>/<id>`.
        let tmp = std::env::temp_dir().join(format!("rk-ids-legacy-{}", std::process::id()));
        let pod_dir = pod_cgroup(&tmp, &pod).unwrap();
        std::fs::create_dir_all(&pod_dir).unwrap();
        let cur = container_leaf(&tmp, &pod, &id).unwrap();
        assert_eq!(
            resolve_existing_leaf(&tmp, &pod, &id).unwrap(),
            cur,
            "nothing exists"
        );
        std::fs::create_dir(pod_dir.join("c1")).unwrap();
        assert_eq!(
            resolve_existing_leaf(&tmp, &pod, &id).unwrap(),
            pod_dir.join("c1"),
            "pre-R2 leaf adopted"
        );
        std::fs::create_dir(&cur).unwrap();
        assert_eq!(
            resolve_existing_leaf(&tmp, &pod, &id).unwrap(),
            cur,
            "ctr- wins"
        );
        let file_id = ContainerId::new("cgroup.procs").unwrap();
        std::fs::write(pod_dir.join("cgroup.procs"), "").unwrap();
        assert_eq!(
            resolve_existing_leaf(&tmp, &pod, &file_id).unwrap(),
            container_leaf(&tmp, &pod, &file_id).unwrap(),
            "a control file is never a leaf"
        );
        let amb = ContainerId::new("ctr-c1").unwrap();
        assert!(legacy_container_leaf(&tmp, &pod, &amb).is_none());
        assert_eq!(
            resolve_existing_leaf(&tmp, &pod, &amb).unwrap(),
            pod_dir.join("ctr-ctr-c1"),
            "never another container's current leaf"
        );
        drop(std::fs::remove_dir_all(&tmp));
        assert_eq!(
            sandbox_dir(Path::new("/run/rk"), &pod).unwrap(),
            Path::new("/run/rk/sandboxes/p1")
        );
        for bad in ["rel", "/a/../b", "/a/./b", ""] {
            assert!(pod_cgroup(Path::new(bad), &pod).is_err(), "{bad:?}");
        }
        for bad in ["..", ".", "a/b", "", "/x"] {
            assert!(child_path(cg, bad).is_err(), "{bad:?}");
        }
        assert!(is_strictly_below(
            Path::new("/var/log/pods/a/0.log"),
            Path::new("/var/log/pods")
        ));
        assert!(!is_strictly_below(
            Path::new("/var/log/pods"),
            Path::new("/var/log/pods")
        ));
        assert!(!is_strictly_below(
            Path::new("/var/log/pods/../x"),
            Path::new("/var/log/pods")
        ));
        assert!(!is_strictly_below(
            Path::new("/var/log/podsx/a"),
            Path::new("/var/log/pods")
        ));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Accepted pod UIDs and container ids always yield paths exactly one/two levels
        /// below their parents, whatever the input.
        #[test]
        fn validated_ids_never_traverse(pod in "\\PC{0,70}", ctr in "\\PC{0,70}") {
            let parent = Path::new("/sys/fs/cgroup/rk");
            if let (Some(p), Some(c)) = (PodUid::new(&pod), ContainerId::new(&ctr)) {
                let leaf = container_leaf(parent, &p, &c).unwrap();
                prop_assert_eq!(leaf.components().count(), parent.components().count() + 2);
                let name = leaf.file_name().and_then(|n| n.to_str()).unwrap_or("");
                prop_assert!(name.starts_with(LEAF_PREFIX) && !name.starts_with("cgroup."));
                prop_assert!(is_strictly_below(&leaf, parent));
                let sb = sandbox_dir(Path::new("/run/rk"), &p).unwrap();
                prop_assert!(is_strictly_below(&sb, Path::new("/run/rk/sandboxes")));
            }
            if let Some(p) = PodUid::new(&pod) {
                prop_assert!(!p.as_str().contains(['.', '/', '\0']));
            }
        }

        /// `child_path` accepts a name iff it is a single normal component.
        #[test]
        fn child_path_is_single_component(name in "[a./_-]{0,5}") {
            let parent = Path::new("/p");
            let ok = child_path(parent, &name).is_ok();
            let expect = !name.is_empty() && name != "." && name != ".." && !name.contains('/');
            prop_assert_eq!(ok, expect, "{:?}", name);
        }
    }
}
