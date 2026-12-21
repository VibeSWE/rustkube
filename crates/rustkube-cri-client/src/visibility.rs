//! Mount-namespace visibility of kubelet-staged mounts to the CRI runtime.
//!
//! A staged volume ([`rk_kubelet::runtime::Mount::stage_host_path`]) is a
//! bind mount the kubelet attaches in **its own** mount namespace. The CRI
//! runtime resolves the staged path in **its** mount namespace; when that is
//! another namespace that does not receive mount propagation from the
//! staging root, it sees the empty mount-point directory (or file) instead
//! and would bind that into the container while every kubelet-side check
//! passes. So a staged mount is only handed over when
//! [`staging_visibility`] proves the runtime sees it:
//!
//! * the runtime (the `SO_PEERCRED` peer of its socket) shares the
//!   kubelet's mount namespace (equal `/proc/<pid>/ns/mnt` identity), or
//! * the mount containing the staging root is `shared:<group>` in the
//!   kubelet's namespace **and** the mount containing the same absolute
//!   staging-root pathname in the runtime's namespace is a peer
//!   (`shared:<group>`) or slave (`master:<group>`) of that group on the
//!   same filesystem (`mountinfo` field 3) that resolves the pathname to
//!   the same directory of it: filesystem root (field 4) joined with the
//!   path below the mount point is equal on both sides. A peer that
//!   bind-mounts another subdirectory of the shared filesystem at that
//!   mount point therefore fails, however equal the mount point and group.
//!
//! Anything else (no peer PID, unreadable `/proc`, a private staging mount,
//! no receiving mount) is [`StagingVisibility::Unproven`] and the backend
//! refuses the mount (fail closed). After staging, [`verify_staged_entry`]
//! additionally resolves each staged entry in the runtime's own filesystem
//! view and requires the pinned `(st_dev, st_ino)` in **both** visible
//! outcomes: a peer sharing the mount namespace may still have another root
//! (`chroot`), and the `mountinfo` proof covers only the staging root, not
//! nested mounts beneath it. The production lookup ([`stat_in_root_dir`])
//! opens the peer's root (`/proc/<pid>/root`) as a directory descriptor and
//! resolves the entry beneath it with
//! `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`, so **every**
//! intermediate symlink (an absolute one included) is resolved inside the
//! peer's root exactly as the runtime resolves it, never restarted at the
//! kubelet's root (Astra R6 P1). A lookup that fails for any reason
//! (`PermissionDenied`, `Unsupported`, `ELOOP`, ...) fails closed.
//! The `/proc` reads go through the injectable [`MountNamespaceProbe`] seam.

use std::io;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// Identity of a mount namespace: `(st_dev, st_ino)` of `/proc/<pid>/ns/mnt`.
pub type MountNsId = (u64, u64);

/// Whether mounts staged beneath a staging root reach the CRI runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StagingVisibility {
    /// The runtime shares the kubelet's mount namespace (its root may still
    /// differ: [`verify_staged_entry`] re-checks each staged entry).
    SameNamespace {
        /// The runtime process whose view [`verify_staged_entry`] checks.
        pid: u32,
    },
    /// Another namespace that receives the staging root's mount events
    /// (shared peer group `group`).
    Propagated {
        /// The `shared:` peer group of the staging root's mount.
        group: u64,
        /// The runtime process whose view was checked
        /// ([`verify_staged_entry`] re-checks each staged entry in it).
        pid: u32,
    },
    /// Visibility cannot be proven (the reason): staging is refused.
    Unproven(String),
}

impl StagingVisibility {
    /// `true` when the staging root is proven visible to the runtime (each
    /// staged entry still needs [`verify_staged_entry`]).
    #[must_use]
    pub fn is_visible(&self) -> bool {
        !matches!(self, Self::Unproven(_))
    }

    /// The runtime process whose filesystem view each staged entry is
    /// verified in (`None` when [`Self::Unproven`]).
    #[must_use]
    pub fn peer_pid(&self) -> Option<u32> {
        match self {
            Self::SameNamespace { pid } | Self::Propagated { pid, .. } => Some(*pid),
            Self::Unproven(_) => None,
        }
    }
}

/// Source of mount-namespace facts about processes (the test seam).
pub trait MountNamespaceProbe: Send + Sync + core::fmt::Debug {
    /// Identity of the mount namespace of `pid` (`None` = this process).
    ///
    /// # Errors
    /// The `/proc` read failing (e.g. no permission to inspect `pid`).
    fn mount_ns(&self, pid: Option<u32>) -> io::Result<MountNsId>;

    /// `/proc/<pid>/mountinfo` of `pid` (`None` = this process).
    ///
    /// # Errors
    /// The `/proc` read failing.
    fn mountinfo(&self, pid: Option<u32>) -> io::Result<String>;

    /// `(st_dev, st_ino)` of the absolute `path` as process `pid` resolves
    /// it in its own mount namespace and root (every component confined to
    /// `/proc/<pid>/root`, the last one not followed:
    /// [`stat_in_root_dir`]). The default cannot inspect
    /// another process (`Unsupported`), so [`verify_staged_entry`] refuses
    /// every staged entry through it.
    ///
    /// # Errors
    /// The lookup failing (any failure fails the staging gate closed).
    fn stat_in_root(&self, pid: u32, path: &Path) -> io::Result<(u64, u64)> {
        let _unused = (pid, path);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// [`MountNamespaceProbe`] over the real `/proc`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcMountNamespaceProbe;

#[cfg(unix)]
fn proc_path(pid: Option<u32>, leaf: &str) -> PathBuf {
    match pid {
        Some(p) => PathBuf::from(format!("/proc/{p}/{leaf}")),
        None => PathBuf::from(format!("/proc/self/{leaf}")),
    }
}

impl MountNamespaceProbe for ProcMountNamespaceProbe {
    fn mount_ns(&self, pid: Option<u32>) -> io::Result<MountNsId> {
        #[cfg(unix)]
        {
            let m = std::fs::metadata(proc_path(pid, "ns/mnt"))?;
            Ok((m.dev(), m.ino()))
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mount namespaces require Linux /proc",
            ))
        }
    }

    fn mountinfo(&self, pid: Option<u32>) -> io::Result<String> {
        #[cfg(unix)]
        {
            std::fs::read_to_string(proc_path(pid, "mountinfo"))
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mountinfo requires Linux /proc",
            ))
        }
    }

    fn stat_in_root(&self, pid: u32, path: &Path) -> io::Result<(u64, u64)> {
        #[cfg(unix)]
        {
            stat_in_root_dir(&proc_path(Some(pid), "root"), path)
        }
        #[cfg(not(unix))]
        {
            let _ = (pid, path);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "confined resolution requires Linux openat2(2)",
            ))
        }
    }
}

/// `openat2` reports `EAGAIN` for a `RESOLVE_IN_ROOT` walk that raced with a
/// rename or mount anywhere on the system; retrying is safe, giving up
/// fails closed.
#[cfg(target_os = "linux")]
const MAX_OPENAT2_RETRIES: u32 = 64;

/// `(st_dev, st_ino)` of the absolute `path` resolved with the directory
/// `root` as the root of the walk — `lstat` semantics inside a `chroot` to
/// `root`. `root` itself is opened as a directory descriptor (following it,
/// so `/proc/<pid>/root` yields that process's root directory); `path` is
/// then resolved beneath that descriptor with
/// `openat2(O_PATH | O_NOFOLLOW, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`:
/// `..` and every intermediate symlink, absolute ones included, stay inside
/// `root` (an absolute target restarts at `root`, never at this process's
/// root), magic links are refused and the last component is not followed.
/// The identity is read with `fstat` from the resolved descriptor.
///
/// # Errors
/// `InvalidInput` for a relative `path`; the `open` / `openat2` / `fstat`
/// failure otherwise (`Unsupported` where `openat2(2)` is unavailable).
pub fn stat_in_root_dir(root: &Path, path: &Path) -> io::Result<(u64, u64)> {
    let rel = path
        .strip_prefix("/")
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    resolve_in_root(root, rel)
}

#[cfg(target_os = "linux")]
fn resolve_in_root(root: &Path, rel: &Path) -> io::Result<(u64, u64)> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let dir = rustix::fs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    // `openat2("")` is `ENOENT`: the root itself is `.`.
    let rel = if rel.as_os_str().is_empty() {
        Path::new(".")
    } else {
        rel
    };
    let mut attempts = 0;
    let fd = loop {
        match rustix::fs::openat2(
            &dir,
            rel,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
        ) {
            Err(rustix::io::Errno::AGAIN) if attempts < MAX_OPENAT2_RETRIES => attempts += 1,
            Err(rustix::io::Errno::NOSYS) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "openat2(2) is unavailable (Linux >= 5.6 required)",
                ));
            }
            other => break other?,
        }
    };
    let st = rustix::fs::fstat(&fd)?;
    Ok((st.st_dev, st.st_ino))
}

#[cfg(not(target_os = "linux"))]
fn resolve_in_root(_root: &Path, _rel: &Path) -> io::Result<(u64, u64)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "confined resolution in another process's root needs Linux openat2(2)",
    ))
}

/// One `mountinfo` line (the fields this module needs).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MountInfo {
    /// `major:minor` of the mounted filesystem (field 3).
    pub dev: String,
    /// Directory of that filesystem mounted here (field 4, octal escapes
    /// decoded): `/` for a whole filesystem, a subdirectory for a bind.
    pub root: PathBuf,
    /// Mount point (octal escapes decoded).
    pub mount_point: PathBuf,
    /// `shared:<group>`: this mount propagates to its peer group.
    pub shared: Option<u64>,
    /// `master:<group>`: this mount receives propagation from that group.
    pub master: Option<u64>,
}

/// Decodes `mountinfo`'s octal escapes (`\040` = space, ...).
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let oct = bytes
            .get(i + 1..i + 4)
            .filter(|d| b == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)))
            .and_then(|d| u8::from_str_radix(core::str::from_utf8(d).ok()?, 8).ok());
        if let Some(v) = oct {
            out.push(v);
            i += 4;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `/proc/<pid>/mountinfo` (malformed lines are skipped).
#[must_use]
pub fn parse_mountinfo(text: &str) -> Vec<MountInfo> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let dev = fields.nth(2)?;
            let root = fields.next()?;
            let mount_point = fields.next()?;
            let _options = fields.next()?;
            let mut info = MountInfo {
                dev: dev.to_owned(),
                root: PathBuf::from(unescape(root)),
                mount_point: PathBuf::from(unescape(mount_point)),
                ..MountInfo::default()
            };
            for tag in fields.take_while(|f| *f != "-") {
                if let Some(g) = tag.strip_prefix("shared:") {
                    info.shared = g.parse().ok();
                } else if let Some(g) = tag.strip_prefix("master:") {
                    info.master = g.parse().ok();
                }
            }
            Some(info)
        })
        .collect()
}

/// The mount `path` lives on: the deepest mount point that is a path
/// prefix of `path` (the last listed one among equals: it covers the rest).
#[must_use]
pub fn containing_mount<'a>(mounts: &'a [MountInfo], path: &Path) -> Option<&'a MountInfo> {
    mounts
        .iter()
        .enumerate()
        .filter(|(_, m)| path.starts_with(&m.mount_point))
        .max_by_key(|(i, m)| (m.mount_point.components().count(), *i))
        .map(|(_, m)| m)
}

/// Where `path` (beneath `m`'s mount point) lives on `m`'s filesystem:
/// `(major:minor, root joined with the path below the mount point)`.
/// `None` when `path` is not beneath the mount point.
fn fs_location<'a>(m: &'a MountInfo, path: &Path) -> Option<(&'a str, PathBuf)> {
    let below = path.strip_prefix(&m.mount_point).ok()?;
    Some((m.dev.as_str(), m.root.join(below)))
}

/// Whether mounts staged beneath `staging_root` by this process are
/// visible to the CRI runtime process `peer_pid` (see the module docs).
#[must_use]
pub fn staging_visibility(
    probe: &dyn MountNamespaceProbe,
    peer_pid: Option<u32>,
    staging_root: &Path,
) -> StagingVisibility {
    let unproven = StagingVisibility::Unproven;
    let Some(pid) = peer_pid else {
        return unproven("the CRI runtime's PID (SO_PEERCRED) is unknown".to_owned());
    };
    let (own, peer) = match (probe.mount_ns(None), probe.mount_ns(Some(pid))) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            return unproven(format!(
                "cannot compare the mount namespaces of the kubelet and the CRI runtime (pid {pid}): {e}"
            ));
        }
    };
    if own == peer {
        return StagingVisibility::SameNamespace { pid };
    }
    let read = |p: Option<u32>| probe.mountinfo(p).map(|t| parse_mountinfo(&t));
    let (ours, theirs) = match (read(None), read(Some(pid))) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            return unproven(format!("cannot read mountinfo: {e}"));
        }
    };
    let Some(mine) = containing_mount(&ours, staging_root) else {
        return unproven(format!("no mount contains {}", staging_root.display()));
    };
    let Some(group) = mine.shared else {
        return unproven(format!(
            "the CRI runtime (pid {pid}) runs in another mount namespace and the mount {} holding {} is not shared",
            mine.mount_point.display(),
            staging_root.display()
        ));
    };
    // The same absolute pathname must name the same directory of the same
    // filesystem on both sides (Astra R4 P1: a peer of the group may
    // bind-mount another subdirectory of it at the same mount point).
    let ours_at = fs_location(mine, staging_root);
    let receives = containing_mount(&theirs, staging_root).is_some_and(|m| {
        (m.shared == Some(group) || m.master == Some(group))
            && ours_at.is_some()
            && fs_location(m, staging_root) == ours_at
    });
    if receives {
        StagingVisibility::Propagated { group, pid }
    } else {
        unproven(format!(
            "the CRI runtime (pid {pid}) runs in another mount namespace that does not receive propagation from {} (shared:{group}) at the same filesystem location {}",
            mine.mount_point.display(),
            staging_root.display()
        ))
    }
}

/// Proves that the staged entry `staged` (an absolute path) resolves, in
/// the filesystem view of the CRI runtime process `pid`
/// ([`MountNamespaceProbe::stat_in_root`]), to the pinned inode `pinned`
/// (`(st_dev, st_ino)`). Required for every staged entry whatever
/// [`staging_visibility`] proved (Astra R5 P1): the same mount namespace
/// does not imply the same root, and `mountinfo` cannot show which inode
/// the runtime sees beneath a nested mount. Only an affirmative match
/// passes: another inode or **any** lookup failure (including
/// `PermissionDenied` / `Unsupported`) fails closed.
///
/// # Errors
/// Why the runtime is not proven to see the pinned inode at `staged`.
pub fn verify_staged_entry(
    probe: &dyn MountNamespaceProbe,
    pid: u32,
    staged: &Path,
    pinned: (u64, u64),
) -> Result<(), String> {
    match probe.stat_in_root(pid, staged) {
        Ok(id) if id == pinned => Ok(()),
        Ok((dev, ino)) => Err(format!(
            "the CRI runtime (pid {pid}) resolves {} to another inode (st_dev {dev}, st_ino {ino}) than the pinned volume root (st_dev {}, st_ino {})",
            staged.display(),
            pinned.0,
            pinned.1
        )),
        Err(e) => Err(format!(
            "the CRI runtime (pid {pid}) is not proven to resolve {} to the pinned volume root: {e}",
            staged.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Fake {
        own: MountNsId,
        peer: MountNsId,
        own_info: &'static str,
        peer_info: &'static str,
    }

    impl MountNamespaceProbe for Fake {
        fn mount_ns(&self, pid: Option<u32>) -> io::Result<MountNsId> {
            Ok(if pid.is_some() { self.peer } else { self.own })
        }

        fn mountinfo(&self, pid: Option<u32>) -> io::Result<String> {
            Ok(if pid.is_some() {
                self.peer_info
            } else {
                self.own_info
            }
            .to_owned())
        }
    }

    const OWN: &str = "22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
                       30 22 0:25 / /run rw,nosuid shared:12 - tmpfs tmpfs rw\n\
                       31 22 0:26 / /mnt/with\\040space rw - tmpfs tmpfs rw\n";

    #[test]
    fn parses_mountinfo_and_finds_the_containing_mount() {
        let m = parse_mountinfo(OWN);
        assert_eq!(m.len(), 3);
        assert_eq!(
            m.get(2).map(|i| i.mount_point.clone()),
            Some(PathBuf::from("/mnt/with space"))
        );
        let run = containing_mount(&m, Path::new("/run/rustkube/cri-staging")).expect("run");
        assert_eq!(
            (run.mount_point.as_path(), run.shared),
            (Path::new("/run"), Some(12))
        );
        let root = containing_mount(&m, Path::new("/var/lib")).expect("root");
        assert_eq!(root.mount_point, Path::new("/"));
        // `/running` is not beneath `/run`.
        assert_eq!(
            containing_mount(&m, Path::new("/running")).map(|i| i.mount_point.clone()),
            Some(PathBuf::from("/"))
        );
    }

    /// Astra R3 P1-9: same namespace and proven propagation are visible;
    /// another namespace without a receiving mount (or a private staging
    /// mount, or no peer PID) fails closed.
    #[test]
    fn staged_mounts_need_a_shared_namespace_or_proven_propagation() {
        let root = Path::new("/run/rustkube/cri-staging");
        let same = Fake {
            own: (4, 1),
            peer: (4, 1),
            own_info: OWN,
            peer_info: "",
        };
        assert_eq!(
            staging_visibility(&same, Some(42), root),
            StagingVisibility::SameNamespace { pid: 42 }
        );
        assert_eq!(
            staging_visibility(&same, Some(42), root).peer_pid(),
            Some(42)
        );
        assert!(!staging_visibility(&same, None, root).is_visible());

        let slave = Fake {
            own: (4, 1),
            peer: (4, 2),
            own_info: OWN,
            peer_info: "40 39 0:21 / / rw master:1 - ext4 /dev/sda1 rw\n\
                        41 40 0:25 / /run rw master:12 - tmpfs tmpfs rw\n",
        };
        assert_eq!(
            staging_visibility(&slave, Some(42), root),
            StagingVisibility::Propagated { group: 12, pid: 42 }
        );

        let unpropagated = Fake {
            peer_info: "40 39 0:21 / / rw - ext4 /dev/sda1 rw\n\
                         41 40 0:25 / /run rw - tmpfs tmpfs rw\n",
            ..slave
        };
        let v = staging_visibility(&unpropagated, Some(42), root);
        assert!(!v.is_visible(), "{v:?}");

        // Over-mounted in the runtime's namespace: not the staging mount.
        let shadowed = Fake {
            peer_info: "40 39 0:21 / / rw - ext4 /dev/sda1 rw\n\
                         41 40 0:25 / /run rw master:12 - tmpfs tmpfs rw\n\
                         42 41 0:30 / /run/rustkube rw - tmpfs tmpfs rw\n",
            ..unpropagated
        };
        assert!(!staging_visibility(&shadowed, Some(42), root).is_visible());

        let private = Fake {
            own_info: "22 1 0:21 / / rw - ext4 /dev/sda1 rw\n\
                       30 22 0:25 / /run rw - tmpfs tmpfs rw\n",
            peer_info: "41 40 0:25 / /run rw master:12 - tmpfs tmpfs rw\n",
            ..shadowed
        };
        let v = staging_visibility(&private, Some(42), root);
        assert!(
            matches!(&v, StagingVisibility::Unproven(why) if why.contains("not shared")),
            "{v:?}"
        );
    }

    #[test]
    fn parses_the_filesystem_and_its_mounted_root() {
        let m = parse_mountinfo("41 40 0:25 /sub\\040dir /run rw master:12 - tmpfs tmpfs rw\n");
        let run = m.first().expect("one mount");
        assert_eq!(run.dev, "0:25");
        assert_eq!(run.root, Path::new("/sub dir"));
        assert_eq!(run.mount_point, Path::new("/run"));
        assert_eq!((run.shared, run.master), (None, Some(12)));
    }

    /// Astra R4 P1: a runtime namespace holding, at the same mount point
    /// and in the same peer group, a bind of **another** directory of the
    /// shared filesystem (or another filesystem) resolves the identical
    /// pathname elsewhere: not visible. The same directory reached through
    /// a differently-rooted bind is.
    #[test]
    fn a_peer_mount_of_another_directory_is_not_visible() {
        let root = Path::new("/run/rustkube/cri-staging");
        let base = Fake {
            own: (4, 1),
            peer: (4, 2),
            own_info: OWN,
            peer_info: "",
        };
        let not_visible = |peer_info: &'static str| {
            let v = staging_visibility(&Fake { peer_info, ..base }, Some(42), root);
            assert!(
                matches!(&v, StagingVisibility::Unproven(why) if why.contains("same filesystem location")),
                "{peer_info}: {v:?}"
            );
        };
        // Subdirectory bind of the shared tmpfs at `/run`, as a slave and
        // as a peer of the same group.
        not_visible(
            "40 39 0:21 / / rw - ext4 /dev/sda1 rw\n41 40 0:25 /other /run rw master:12 - tmpfs tmpfs rw\n",
        );
        not_visible(
            "40 39 0:21 / / rw - ext4 /dev/sda1 rw\n41 40 0:25 /other /run rw shared:12 - tmpfs tmpfs rw\n",
        );
        // Same root, another filesystem.
        not_visible(
            "40 39 0:21 / / rw - ext4 /dev/sda1 rw\n41 40 0:99 / /run rw master:12 - tmpfs tmpfs rw\n",
        );
        // A bind of `/rustkube` mounted at `/run`: `/run/rustkube/...`
        // resolves to `/rustkube/rustkube/...` of the filesystem.
        not_visible("41 40 0:25 /rustkube /run rw master:12 - tmpfs tmpfs rw\n");

        // The kubelet sees the filesystem's `/rustkube` at `/run/rustkube`
        // and the runtime the whole filesystem at `/run`: the same
        // directory under the same pathname.
        let translated = Fake {
            own_info: "22 1 0:21 / / rw shared:1 - ext4 /dev/sda1 rw\n\
                       30 22 0:25 /rustkube /run/rustkube rw shared:12 - tmpfs tmpfs rw\n",
            peer_info: "41 40 0:25 / /run rw master:12 - tmpfs tmpfs rw\n",
            ..base
        };
        assert_eq!(
            staging_visibility(&translated, Some(42), root),
            StagingVisibility::Propagated { group: 12, pid: 42 }
        );
    }

    #[derive(Debug)]
    struct StatFake(Result<(u64, u64), io::ErrorKind>);

    impl MountNamespaceProbe for StatFake {
        fn mount_ns(&self, _: Option<u32>) -> io::Result<MountNsId> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn mountinfo(&self, _: Option<u32>) -> io::Result<String> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn stat_in_root(&self, pid: u32, path: &Path) -> io::Result<(u64, u64)> {
            assert_eq!((pid, path), (42, Path::new("/run/s/0")));
            self.0.map_err(io::Error::from)
        }
    }

    /// Astra R4/R5 P1: the staged entry must affirmatively resolve to the
    /// pinned inode in the runtime's own filesystem view; another inode or
    /// any lookup failure (an uninspectable view included) fails closed.
    #[test]
    fn staged_entry_must_be_the_pinned_inode_in_the_runtime_view() {
        let staged = Path::new("/run/s/0");
        let check = |r| verify_staged_entry(&StatFake(r), 42, staged, (7, 9));
        assert_eq!(check(Ok((7, 9))), Ok(()));
        let other = check(Ok((7, 10))).expect_err("another inode");
        assert!(other.contains("another inode"), "{other}");
        for kind in [
            io::ErrorKind::NotFound,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Unsupported,
        ] {
            let why = check(Err(kind)).expect_err("unproven");
            assert!(why.contains("not proven"), "{kind:?}: {why}");
        }
        // The default probe cannot inspect a peer: refused.
        let default = Fake {
            own: (1, 1),
            peer: (1, 1),
            own_info: "",
            peer_info: "",
        };
        assert!(verify_staged_entry(&default, 42, staged, (7, 9)).is_err());
    }

    /// Astra R5 P1: a peer in the **same** mount namespace (e.g. under a
    /// `chroot`) is proven only at the namespace level; its staged entries
    /// still need the inode match, and a missing or other entry fails.
    #[test]
    fn a_same_namespace_peer_still_needs_the_staged_inode() {
        #[derive(Debug)]
        struct Chrooted(Result<(u64, u64), io::ErrorKind>);
        impl MountNamespaceProbe for Chrooted {
            fn mount_ns(&self, _: Option<u32>) -> io::Result<MountNsId> {
                Ok((4, 1))
            }
            fn mountinfo(&self, _: Option<u32>) -> io::Result<String> {
                Ok(OWN.to_owned())
            }
            fn stat_in_root(&self, pid: u32, _: &Path) -> io::Result<(u64, u64)> {
                assert_eq!(pid, 42);
                self.0.map_err(io::Error::from)
            }
        }
        let root = Path::new("/run/rustkube/cri-staging");
        let staged = root.join("o/p/c/0");
        let gate = |probe: &Chrooted| {
            let v = staging_visibility(probe, Some(42), root);
            assert_eq!(v, StagingVisibility::SameNamespace { pid: 42 });
            verify_staged_entry(probe, v.peer_pid().expect("pid"), &staged, (7, 9))
        };
        assert_eq!(gate(&Chrooted(Ok((7, 9)))), Ok(()));
        assert!(gate(&Chrooted(Err(io::ErrorKind::NotFound))).is_err());
        assert!(gate(&Chrooted(Ok((7, 10)))).is_err());
    }

    /// A scratch directory acting as a fake peer root (removed on drop).
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let base = std::fs::canonicalize(std::env::temp_dir()).expect("temp dir");
            let dir = base.join(format!("rkcri-vis-{tag}-{}", std::process::id()));
            let _fresh = std::fs::remove_dir_all(&dir).is_err();
            std::fs::create_dir_all(&dir).expect("mkdir");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _cleanup = std::fs::remove_dir_all(&self.0).is_err();
        }
    }

    fn id_of(p: &Path) -> (u64, u64) {
        let m = std::fs::symlink_metadata(p).expect("stat");
        (m.dev(), m.ino())
    }

    /// Astra R6 P1: an absolute symlink in the peer's tree must resolve
    /// inside the peer's root (as the chrooted runtime resolves it), never
    /// restart at the kubelet's root and reach the pinned host inode.
    #[test]
    fn absolute_symlinks_in_the_peer_root_never_escape_to_the_host() {
        use std::os::unix::fs::symlink;
        let host = Scratch::new("host");
        let peer = Scratch::new("peer");
        // The kubelet's staged entry, by absolute host pathname.
        let staged = host.0.join("staging").join("0");
        std::fs::create_dir_all(&staged).expect("staged");
        let pinned = id_of(&staged);

        // Every component of the pathname, inside the peer's root, is an
        // absolute symlink back to the same pathname: a walk restarting at
        // the kubelet's root reaches the pinned host inode.
        let top = staged.components().nth(1).expect("first component");
        let escape = peer.0.join(top);
        symlink(Path::new("/").join(top), &escape).expect("escape symlink");
        // A second escape: the peer's `/escape` -> the host staging dir.
        symlink(host.0.join("staging"), peer.0.join("escape")).expect("escape 2");

        // The unconfined lookup (R6) follows them to the host inode.
        let unconfined = peer.0.join(staged.strip_prefix("/").expect("absolute"));
        assert_eq!(id_of(&unconfined), pinned);
        assert_eq!(id_of(&peer.0.join("escape").join("0")), pinned);

        // `RESOLVE_IN_ROOT`: `/<top>` -> `/<top>` loops inside the peer root
        // (`ELOOP`), `/escape` names a pathname absent beneath it: never the
        // pinned host inode, and the staging gate refuses both.
        for (path, what) in [
            (staged.clone(), "self-referencing absolute symlink"),
            (PathBuf::from("/escape/0"), "absolute symlink to the host"),
        ] {
            let got = stat_in_root_dir(&peer.0, &path);
            assert!(
                got.as_ref().is_err() || got.as_ref().ok() != Some(&pinned),
                "{what}: escaped to the host inode: {got:?}"
            );
            assert!(got.is_err(), "{what}: {got:?}");
        }

        // Confined resolution still follows symlinks *inside* the root: the
        // peer's own copy of the pathname (another inode) is what it sees.
        std::fs::remove_file(&escape).expect("drop escape");
        let inside = peer.0.join(staged.strip_prefix("/").expect("abs"));
        std::fs::create_dir_all(&inside).expect("peer copy");
        let peer_copy = id_of(&inside);
        assert_ne!(peer_copy, pinned);
        assert_eq!(
            stat_in_root_dir(&peer.0, &staged).expect("inside"),
            peer_copy
        );
        symlink("/escape-target", peer.0.join("escape-abs")).expect("abs link");
        std::fs::create_dir_all(peer.0.join("escape-target")).expect("target");
        assert_eq!(
            stat_in_root_dir(&peer.0, Path::new("/escape-abs")).expect("lstat"),
            id_of(&peer.0.join("escape-abs")),
            "the final component is not followed (lstat semantics)"
        );
        assert_eq!(
            stat_in_root_dir(&peer.0, Path::new("/")).expect("root"),
            id_of(&peer.0)
        );
        assert!(stat_in_root_dir(&peer.0, Path::new("relative")).is_err());

        // The staging gate over a probe resolving in the fake peer root
        // refuses the mismatched entry.
        #[derive(Debug)]
        struct InRoot(PathBuf);
        impl MountNamespaceProbe for InRoot {
            fn mount_ns(&self, _: Option<u32>) -> io::Result<MountNsId> {
                Ok((4, 1))
            }
            fn mountinfo(&self, _: Option<u32>) -> io::Result<String> {
                Ok(String::new())
            }
            fn stat_in_root(&self, _: u32, path: &Path) -> io::Result<(u64, u64)> {
                stat_in_root_dir(&self.0, path)
            }
        }
        let why = verify_staged_entry(&InRoot(peer.0.clone()), 42, &staged, pinned)
            .expect_err("the peer resolves another inode");
        assert!(why.contains("another inode"), "{why}");
        // The kubelet's own root resolves the pinned inode.
        assert_eq!(
            verify_staged_entry(&InRoot(PathBuf::from("/")), 42, &staged, pinned),
            Ok(())
        );
    }

    #[test]
    fn proc_probe_stats_through_the_process_root() {
        let dir = std::env::temp_dir();
        let want = std::fs::symlink_metadata(&dir).expect("temp dir");
        let got = ProcMountNamespaceProbe
            .stat_in_root(std::process::id(), &dir)
            .expect("own root");
        assert_eq!(got, (want.dev(), want.ino()));
        assert!(
            ProcMountNamespaceProbe
                .stat_in_root(std::process::id(), Path::new("relative"))
                .is_err()
        );
    }
}
