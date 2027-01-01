//! Pod teardown without the runtime: a pod whose rt is down is killed and released
//! through its cgroups.

use super::*;

impl Inner {
    /// Pod UIDs with a sandbox directory (pinned namespaces) under
    /// `<run_dir>/sandboxes`, read WITHOUT the runtime.
    pub(super) fn offline_sandbox_uids(&self) -> Result<Vec<String>> {
        let dir = self.cfg.run_dir.join("sandboxes");
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(rt_err("list sandbox dirs", &e)),
        };
        let mut out = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| rt_err("list sandbox dirs", &e))?;
            if let Ok(name) = entry.file_name().into_string() {
                if PodUid::new(&name).is_some() {
                    out.push(name);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Every cgroup the pod can have below `<pod_cgroup_parent>`, if the parent
    /// is configured ([`rustkube_rt::ids::pod_cgroup_candidates`]).
    pub(super) fn offline_pod_cgroups(&self, uid: &PodUid) -> Result<Vec<PathBuf>> {
        let Some(parent) = &self.cfg.pod_cgroup_parent else {
            return Err(err(
                ErrorKind::Unsupported,
                "offline pod kill",
                "the runtime's cgroup parent is unknown",
            ));
        };
        rustkube_rt::ids::pod_cgroup_candidates(parent, uid)
            .map_err(|e| err(ErrorKind::Invalid, "pod cgroup", e))
    }

    /// `cgroup.kill` of the pod cgroup, then waits (bounded by
    /// [`OFFLINE_KILL_WAIT`]) for `cgroup.events: populated 0`.
    pub(super) fn kill_pod_offline(&self, uid: &PodUid) -> Result<()> {
        if let Some(root) = &self.cfg.pod_cgroup_root {
            return rustkube_rt::ids::pod_cgroup_names(uid)
                .iter()
                .map(|name| self.kill_cgroup_offline_pinned(root, name))
                .fold(Ok(()), Result::and);
        }
        self.offline_pod_cgroups(uid)?
            .iter()
            .map(|cg| Self::kill_cgroup_offline(cg))
            .fold(Ok(()), Result::and)
    }

    pub(super) fn kill_cgroup_offline(cg: &Path) -> Result<()> {
        match std::fs::symlink_metadata(cg) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(rt_err("stat pod cgroup", &e)),
            Ok(m) if !m.is_dir() => {
                return Err(err(
                    ErrorKind::Runtime,
                    "offline pod kill",
                    &format!("{} is not a directory", cg.display()),
                ));
            }
            Ok(_) => {}
        }
        if cg.join("cgroup.kill").exists() {
            match rustkube_rt::cgroup::kill_all(cg) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(rt_err("cgroup.kill pod cgroup", &e)),
            }
        }
        let deadline = Instant::now() + OFFLINE_KILL_WAIT;
        loop {
            match rustkube_rt::cgroup::read_cgroup_events(cg) {
                Ok(ev) if !ev.populated => return Ok(()),
                Ok(_) => {}
                // Gone, or not a cgroupfs directory (no interface files).
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(rt_err("read pod cgroup.events", &e)),
            }
            if Instant::now() >= deadline {
                return Err(err(
                    ErrorKind::Runtime,
                    "offline pod kill",
                    &format!(
                        "{} still populated after {}ms",
                        cg.display(),
                        OFFLINE_KILL_WAIT.as_millis()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// [`Self::kill_pod_offline`] through the pinned cgroup root:
    /// `name` is opened with `openat(root_fd, O_DIRECTORY | O_NOFOLLOW |
    /// O_CLOEXEC)`, its `cgroup.kill` with `openat(pod_fd, O_WRONLY |
    /// O_NOFOLLOW | O_CLOEXEC)` and `cgroup.events` relative to the same
    /// `pod_fd` — no pathname is ever resolved.
    pub(super) fn kill_cgroup_offline_pinned(&self, root: &PinnedDir, name: &str) -> Result<()> {
        use rustix::fs::{Mode, OFlags};
        let shown = self.cfg.pod_cgroup_parent.as_ref().map_or_else(
            || format!("<pinned cgroup root>/{name}"),
            |p| p.join(name).display().to_string(),
        );
        let pod = match open_dir_at(root.fd(), name) {
            Ok(Some(fd)) => fd,
            Ok(None) => return Ok(()),
            Err(e) => return Err(rt_err(&format!("open pod cgroup {shown}"), &e)),
        };
        match rustix::fs::openat(
            &pod,
            "cgroup.kill",
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(kill) => match std::fs::File::from(kill).write_all(b"1") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(rt_err(&format!("cgroup.kill {shown}"), &e)),
            },
            // Not a cgroupfs directory (or already removed).
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => {
                return Err(rt_err(&format!("open {shown}/cgroup.kill"), &e.into()));
            }
        }
        let deadline = Instant::now() + OFFLINE_KILL_WAIT;
        loop {
            let events = match rustix::fs::openat(
                &pod,
                "cgroup.events",
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(f) => f,
                // Gone, or not a cgroupfs directory (no interface files).
                Err(rustix::io::Errno::NOENT) => return Ok(()),
                Err(e) => {
                    return Err(rt_err(&format!("open {shown}/cgroup.events"), &e.into()));
                }
            };
            let mut raw = String::new();
            match std::fs::File::from(events)
                .take(4096)
                .read_to_string(&mut raw)
            {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(rt_err(&format!("read {shown}/cgroup.events"), &e)),
            }
            match rustkube_rt::cgroup::parse_cgroup_events(&raw) {
                Some(ev) if !ev.populated => return Ok(()),
                Some(_) => {}
                None => {
                    return Err(err(
                        ErrorKind::Runtime,
                        "offline pod kill",
                        &format!("{shown}/cgroup.events is malformed"),
                    ));
                }
            }
            if Instant::now() >= deadline {
                return Err(err(
                    ErrorKind::Runtime,
                    "offline pod kill",
                    &format!(
                        "{shown} still populated after {}ms",
                        OFFLINE_KILL_WAIT.as_millis()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Unpins the sandbox namespaces, releases every rootfs of the pod and
    /// removes its (killed, empty) pod cgroup — all without the runtime.
    /// Every step is attempted; the first error wins.
    pub(super) fn release_pod_offline(&self, uid: &PodUid) -> Result<()> {
        let mut first: Option<Error> = None;
        match rustkube_rt::ids::sandbox_dir(&self.cfg.run_dir, uid) {
            Ok(dir) => {
                rustkube_rt::launch::unpin_sandbox(&dir);
                match std::fs::remove_dir(&dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        first.get_or_insert(rt_err("remove sandbox dir (netns pin)", &e));
                    }
                }
            }
            Err(e) => {
                first.get_or_insert(err(ErrorKind::Invalid, "sandbox dir", e));
            }
        }
        if let Err(e) = self.release_pod_rootfs(uid, &[]) {
            first.get_or_insert(e);
        }
        if let Some(root) = &self.cfg.pod_cgroup_root {
            // Relative to the PINNED root fd only: never the pathname.
            for name in rustkube_rt::ids::pod_cgroup_names(uid) {
                if let Err(e) = release_pod_cgroup_at(root.fd(), &name, &mut |_| {}) {
                    first.get_or_insert(rt_err("remove pod cgroup", &e));
                }
            }
        } else if self.cfg.pod_cgroup_parent.is_some() {
            match self.offline_pod_cgroups(uid) {
                Ok(all) => {
                    for cg in all {
                        if let Err(e) = remove_cgroup_tree(&cg) {
                            first.get_or_insert(rt_err("remove pod cgroup", &e));
                        }
                    }
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        if let Some(e) = first {
            return Err(e);
        }
        // Last, and only once everything else is released: a retried offline
        // teardown still finds the host-network marker (Astra R1 BLOCKER #2:
        // never a CNI `DEL` on the retry).
        self.remove_sandbox_handler(uid);
        Ok(())
    }
}
