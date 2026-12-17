//! [`FakeBtrfs`]: an in-process `btrfs` CLI for hosts without btrfs (CI).
//!
//! It records every argv exactly, simulates the observable effects of the
//! subcommands the driver uses (subvolumes as directories, read-only
//! snapshots, qgroup limits / referenced bytes, `quota enable`) and can be
//! scripted to fail with real `btrfs-progs` stderr; it also stands in for
//! the kernel's `BTRFS_IOC_GET_SUBVOL_INFO` (the only place the fd-pinned
//! ioctl is ever simulated), so the driver's
//! command layer, error classification and state machine are exercised on
//! every Linux host. Real-kernel coverage lives in the btrfs-gated tests.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::btrfs::{CmdOutput, CommandRunner, SubvolumeInfo};
use crate::storage::{clone_tree, remove_tree, tree_usage};

/// Simulated subvolumes are keyed by the `(st_dev, st_ino)` of their
/// directory, so they keep their identity across renames like real ones.
type Key = (u64, u64);

/// The real path behind `p`: the driver hands the CLI pinned
/// `/proc/<pid>/fd/<n>[/<name>]` paths, which the fake resolves the way the
/// kernel would (the final component may not exist yet: `create` /
/// `snapshot` destinations).
fn resolve(p: &Path) -> PathBuf {
    if !p.starts_with("/proc") {
        return p.to_path_buf();
    }
    // PERF-ALLOW(unpinned-fs-confinement): in-process fake CLI resolves kernel-pinned /proc/<pid>/fd paths, not a path-confinement check.
    std::fs::canonicalize(p).unwrap_or_else(|_| {
        match (p.parent().map(std::fs::canonicalize), p.file_name()) {
            (Some(Ok(parent)), Some(name)) => parent.join(name),
            _ => p.to_path_buf(),
        }
    })
}

fn key(p: &Path) -> Option<Key> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(resolve(p))
        .ok()
        .filter(std::fs::Metadata::is_dir)
        .map(|m| (m.dev(), m.ino()))
}

/// The deterministic UUID the fake reports for subvolume `id`.
#[must_use]
pub fn fake_uuid(id: u64) -> String {
    format!("00000000-0000-0000-0000-{id:012x}")
}

#[derive(Debug, Default)]
struct FakeState {
    calls: Vec<Vec<String>>,
    quota_enabled: bool,
    subvolumes: BTreeMap<Key, u64>,
    readonly: BTreeSet<Key>,
    limits: BTreeMap<Key, u64>,
    destroyed: Vec<u64>,
    next_id: u64,
    /// An `O_PATH` fd per subvolume: a removed directory keeps
    /// `st_nlink == 0`, so a subvolume deleted by `rmdir(2)` (as the
    /// kernel allows for an empty one) is noticed and pruned.
    pins: BTreeMap<Key, std::fs::File>,
    /// Subvolume id a snapshot was cut from (its `Parent UUID`).
    parents: BTreeMap<Key, u64>,
    /// The next snapshot reports this bogus parent id instead.
    forged_parent: Option<u64>,
    /// `(argv prefix, scripted output)` consumed in order.
    failures: VecDeque<(Vec<String>, CmdOutput)>,
    /// Real paths of every simulated `BTRFS_IOC_GET_SUBVOL_INFO`, in order.
    ioctls: Vec<PathBuf>,
    /// Errnos the next `BTRFS_IOC_GET_SUBVOL_INFO` calls fail with (`0`:
    /// that call succeeds).
    ioctl_failures: VecDeque<i32>,
    quota_enable_error: Option<String>,
}

/// Simulated `btrfs` CLI. Cheap to clone; clones share state.
#[derive(Clone, Debug, Default)]
pub struct FakeBtrfs {
    state: Arc<Mutex<FakeState>>,
}

impl FakeBtrfs {
    /// A fake with quotas enable-able.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, FakeState> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Self::prune(&mut st);
        st
    }

    /// Makes `quota enable` fail with `stderr` (unprivileged driver).
    pub fn deny_quota(&self, stderr: &str) {
        self.lock().quota_enable_error = Some(stderr.to_owned());
    }

    /// The next invocation whose argv starts with `prefix` fails with
    /// `status` / `stderr`.
    pub fn fail_next(&self, prefix: &[&str], status: i32, stderr: &str) {
        self.lock().failures.push_back((
            prefix.iter().map(|s| (*s).to_owned()).collect(),
            CmdOutput::fail(status, stderr),
        ));
    }

    /// Every argv seen, in order (without the program name).
    #[must_use]
    pub fn calls(&self) -> Vec<Vec<String>> {
        self.lock().calls.clone()
    }

    /// Clears the call log (argv and simulated ioctls).
    pub fn clear_calls(&self) {
        let mut st = self.lock();
        st.calls.clear();
        st.ioctls.clear();
    }

    /// The next `subvolume snapshot` reports a `Parent UUID` that is not
    /// its source's (as if the source had been swapped mid-snapshot).
    pub fn forge_next_snapshot_parent(&self) {
        self.lock().forged_parent = Some(0xdead);
    }

    /// The next `BTRFS_IOC_GET_SUBVOL_INFO` fails with `errno` (e.g. `1`,
    /// `EPERM`).
    pub fn fail_next_subvol_info(&self, errno: i32) {
        self.lock().ioctl_failures.push_back(errno);
    }

    /// The next `skip` `BTRFS_IOC_GET_SUBVOL_INFO` calls succeed, the one
    /// after fails with `errno` (targets a later read of one operation).
    pub fn fail_subvol_info_after(&self, skip: usize, errno: i32) {
        let mut st = self.lock();
        st.ioctl_failures.extend(std::iter::repeat_n(0, skip));
        st.ioctl_failures.push_back(errno);
    }

    /// Real paths `BTRFS_IOC_GET_SUBVOL_INFO` was issued on (through the
    /// held fds), in order.
    #[must_use]
    pub fn subvol_info_calls(&self) -> Vec<PathBuf> {
        self.lock().ioctls.clone()
    }

    /// Simulates the subvolume at `path` being deleted and recreated in
    /// place with the *same* `(st_dev, st_ino)` (every subvolume root is
    /// inode 256; anonymous `st_dev` numbers are reused): it gets a new
    /// subvolume id, hence a new UUID.
    pub fn replace_subvolume_in_place(&self, path: &Path) {
        let mut st = self.lock();
        if let Some(k) = key(path) {
            if st.subvolumes.contains_key(&k) {
                st.next_id += 1;
                let id = 256 + st.next_id;
                st.subvolumes.insert(k, id);
                st.parents.remove(&k);
            }
        }
    }

    /// The `max_rfer` recorded for the subvolume at `path`.
    #[must_use]
    pub fn limit(&self, path: &Path) -> Option<u64> {
        let k = key(path)?;
        self.lock().limits.get(&k).copied()
    }

    /// Whether `path` is a (simulated) subvolume.
    #[must_use]
    pub fn is_subvolume(&self, path: &Path) -> bool {
        key(path).is_some_and(|k| self.lock().subvolumes.contains_key(&k))
    }

    /// Whether `path` is a (simulated) read-only subvolume.
    #[must_use]
    pub fn is_readonly(&self, path: &Path) -> bool {
        key(path).is_some_and(|k| self.lock().readonly.contains(&k))
    }

    /// Subvolume ids whose qgroup was destroyed.
    #[must_use]
    pub fn destroyed_qgroups(&self) -> Vec<u64> {
        self.lock().destroyed.clone()
    }

    /// Whether quotas are enabled.
    #[must_use]
    pub fn quota_enabled(&self) -> bool {
        self.lock().quota_enabled
    }

    fn new_subvolume(st: &mut FakeState, p: &Path) {
        st.next_id += 1;
        let id = 256 + st.next_id;
        if let Some(k) = key(p) {
            st.subvolumes.insert(k, id);
            if let Ok(f) = std::fs::File::open(resolve(p)) {
                st.pins.insert(k, f);
            }
        }
    }

    /// Forgets subvolumes whose directory was removed.
    fn prune(st: &mut FakeState) {
        use std::os::unix::fs::MetadataExt;
        let dead: Vec<Key> = st
            .pins
            .iter()
            .filter(|(_, f)| f.metadata().map_or(true, |m| m.nlink() == 0))
            .map(|(k, _)| *k)
            .collect();
        for k in dead {
            st.pins.remove(&k);
            st.subvolumes.remove(&k);
            st.readonly.remove(&k);
            st.limits.remove(&k);
            st.parents.remove(&k);
        }
    }

    fn subvol(st: &FakeState, p: &Path) -> Option<(Key, u64)> {
        let k = key(p)?;
        st.subvolumes.get(&k).map(|id| (k, *id))
    }

    fn subvol_info(&self, fd: BorrowedFd<'_>) -> io::Result<SubvolumeInfo> {
        let real = std::fs::read_link(crate::confine::fd_path(fd))?;
        let st = rk_mount::rustix::fs::fstat(fd)?;
        #[allow(clippy::useless_conversion)]
        let k = (u64::from(st.st_dev), u64::from(st.st_ino));
        let mut s = self.lock();
        s.ioctls.push(real);
        if let Some(errno) = s.ioctl_failures.pop_front().filter(|e| *e != 0) {
            return Err(io::Error::from_raw_os_error(errno));
        }
        let Some(id) = s.subvolumes.get(&k).copied() else {
            // Not a (simulated) subvolume root.
            return Err(io::Error::from_raw_os_error(22));
        };
        Ok(SubvolumeInfo {
            uuid: fake_uuid(id),
            parent_uuid: s.parents.get(&k).map(|p| fake_uuid(*p)),
        })
    }

    fn snapshot(st: &mut FakeState, rest: &[&str]) -> CmdOutput {
        let (ro, rest) = match rest {
            ["-r", r @ ..] => (true, r),
            r => (false, r),
        };
        let [src, dst] = rest else {
            return CmdOutput::fail(1, "btrfs subvolume snapshot: invalid arguments");
        };
        let (src, dst) = (Path::new(src), Path::new(dst));
        let Some((_, src_id)) = Self::subvol(st, src) else {
            return CmdOutput::fail(
                1,
                format!("ERROR: Not a Btrfs subvolume: {}", src.display()),
            );
        };
        let (src_real, dst_real) = (resolve(src), resolve(dst));
        if let Err(e) = std::fs::create_dir(&dst_real) {
            return CmdOutput::fail(1, format!("ERROR: cannot snapshot: {e}"));
        }
        if let Err(e) = clone_tree(&src_real, &dst_real, true) {
            return CmdOutput::fail(1, format!("ERROR: cannot snapshot: {e}"));
        }
        Self::new_subvolume(st, dst);
        if let Some(k) = key(dst) {
            let parent = st.forged_parent.take().unwrap_or(src_id);
            st.parents.insert(k, parent);
            if ro {
                st.readonly.insert(k);
            }
        }
        CmdOutput::ok(format!(
            "Create a{} snapshot of '{}' in '{}'\n",
            if ro { " readonly" } else { "" },
            src.display(),
            dst.display()
        ))
    }

    fn qgroup(st: &mut FakeState, rest: &[&str]) -> CmdOutput {
        match rest {
            ["limit", n, p] => {
                if !st.quota_enabled {
                    return CmdOutput::fail(
                        1,
                        "ERROR: unable to limit requested quota group: quota not enabled",
                    );
                }
                let p = PathBuf::from(p);
                let Some((k, _)) = Self::subvol(st, &p) else {
                    return CmdOutput::fail(
                        1,
                        format!("ERROR: Not a Btrfs subvolume: {}", p.display()),
                    );
                };
                if *n == "none" {
                    st.limits.remove(&k);
                } else {
                    match n.parse() {
                        Ok(b) => {
                            st.limits.insert(k, b);
                        }
                        Err(_e) => {
                            return CmdOutput::fail(
                                1,
                                format!("ERROR: invalid size argument: {n}"),
                            );
                        }
                    }
                }
                CmdOutput::ok("")
            }
            ["show", "-re", "-f", "--raw", p] => {
                if !st.quota_enabled {
                    return CmdOutput::fail(1, "ERROR: can't list qgroups: quota not enabled");
                }
                let p = PathBuf::from(p);
                let Some((k, id)) = Self::subvol(st, &p) else {
                    return CmdOutput::fail(
                        1,
                        format!("ERROR: Not a Btrfs subvolume: {}", p.display()),
                    );
                };
                let rfer = tree_usage(&resolve(&p)).map_or(0, |(b, _)| b) + 16384;
                let max = st
                    .limits
                    .get(&k)
                    .map_or_else(|| "none".to_owned(), u64::to_string);
                CmdOutput::ok(format!(
                    "qgroupid         rfer         excl     max_rfer     max_excl \n\
                     --------         ----         ----     --------     -------- \n\
                     0/{id} {rfer} {rfer} {max} none \n"
                ))
            }
            ["destroy", q, _path] => {
                if !st.quota_enabled {
                    return CmdOutput::fail(1, "ERROR: quota not enabled");
                }
                match q.strip_prefix("0/").and_then(|id| id.parse::<u64>().ok()) {
                    Some(id) if !st.subvolumes.values().any(|v| *v == id) => {
                        st.destroyed.push(id);
                        CmdOutput::ok("")
                    }
                    Some(_) => CmdOutput::fail(
                        1,
                        "ERROR: unable to destroy quota group: Device or resource busy",
                    ),
                    None => CmdOutput::fail(1, format!("ERROR: invalid qgroupid {q}")),
                }
            }
            _ => CmdOutput::fail(
                1,
                format!("btrfs qgroup: unknown command {}", rest.join(" ")),
            ),
        }
    }

    fn exec(&self, args: &[String]) -> CmdOutput {
        let mut st = self.lock();
        st.calls.push(args.to_vec());
        if let Some(pos) = st
            .failures
            .iter()
            .position(|(prefix, _)| args.starts_with(prefix))
        {
            if let Some((_, out)) = st.failures.remove(pos) {
                return out;
            }
        }
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match a.as_slice() {
            ["--version"] => CmdOutput::ok("btrfs-progs v6.6.3 (fake)\n"),
            ["quota", "enable", _] => match &st.quota_enable_error {
                Some(e) => CmdOutput::fail(1, e.clone()),
                None => {
                    st.quota_enabled = true;
                    CmdOutput::ok("")
                }
            },
            ["subvolume", "create", p] => {
                let p = Path::new(p);
                match std::fs::create_dir(resolve(p)) {
                    Ok(()) => {
                        Self::new_subvolume(&mut st, p);
                        CmdOutput::ok(format!("Create subvolume '{}'\n", p.display()))
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => CmdOutput::fail(
                        1,
                        format!("ERROR: target path already exists: {}", p.display()),
                    ),
                    Err(e) => CmdOutput::fail(1, format!("ERROR: cannot create subvolume: {e}")),
                }
            }
            ["subvolume", "delete", p] => {
                let p = Path::new(p);
                let Some((k, _)) = Self::subvol(&st, p) else {
                    return CmdOutput::fail(
                        1,
                        format!("ERROR: Not a Btrfs subvolume: {}", p.display()),
                    );
                };
                match remove_tree(&resolve(p)) {
                    Ok(()) => {
                        st.subvolumes.remove(&k);
                        st.readonly.remove(&k);
                        st.limits.remove(&k);
                        CmdOutput::ok(format!("Delete subvolume (no-commit): '{}'\n", p.display()))
                    }
                    Err(e) => CmdOutput::fail(1, format!("ERROR: {e}")),
                }
            }
            ["subvolume", "snapshot", rest @ ..] => Self::snapshot(&mut st, rest),
            ["property", "set", "-ts", p, "ro", v] => {
                let Some((k, _)) = Self::subvol(&st, Path::new(p)) else {
                    return CmdOutput::fail(1, format!("ERROR: Not a Btrfs subvolume: {p}"));
                };
                if *v == "true" {
                    st.readonly.insert(k);
                } else {
                    st.readonly.remove(&k);
                }
                CmdOutput::ok("")
            }
            ["qgroup", rest @ ..] => Self::qgroup(&mut st, rest),
            _ => CmdOutput::fail(1, format!("btrfs: unknown command {}", args.join(" "))),
        }
    }
}

impl CommandRunner for FakeBtrfs {
    fn run(&self, program: &str, args: &[String]) -> io::Result<CmdOutput> {
        if program.contains("missing") {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        Ok(self.exec(args))
    }

    fn subvolume_info(&self, fd: BorrowedFd<'_>) -> io::Result<SubvolumeInfo> {
        self.subvol_info(fd)
    }
}
