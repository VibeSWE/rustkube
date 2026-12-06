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
//!   kubelet's namespace **and** the runtime's namespace holds, at the same
//!   mount point, the mount containing the staging root as a peer
//!   (`shared:<group>`) or slave (`master:<group>`) of that group.
//!
//! Anything else (no peer PID, unreadable `/proc`, a private staging mount,
//! no receiving mount) is [`StagingVisibility::Unproven`] and the backend
//! refuses the mount (fail closed). The `/proc` reads go through the
//! injectable [`MountNamespaceProbe`] seam.

use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// Identity of a mount namespace: `(st_dev, st_ino)` of `/proc/<pid>/ns/mnt`.
pub type MountNsId = (u64, u64);

/// Whether mounts staged beneath a staging root reach the CRI runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StagingVisibility {
    /// The runtime shares the kubelet's mount namespace.
    SameNamespace,
    /// Another namespace that receives the staging root's mount events
    /// (shared peer group `group`).
    Propagated {
        /// The `shared:` peer group of the staging root's mount.
        group: u64,
    },
    /// Visibility cannot be proven (the reason): staging is refused.
    Unproven(String),
}

impl StagingVisibility {
    /// `true` when a staged mount is proven visible to the runtime.
    #[must_use]
    pub fn is_visible(&self) -> bool {
        !matches!(self, Self::Unproven(_))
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
}

/// [`MountNamespaceProbe`] over the real `/proc`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcMountNamespaceProbe;

fn proc_path(pid: Option<u32>, leaf: &str) -> PathBuf {
    match pid {
        Some(p) => PathBuf::from(format!("/proc/{p}/{leaf}")),
        None => PathBuf::from(format!("/proc/self/{leaf}")),
    }
}

impl MountNamespaceProbe for ProcMountNamespaceProbe {
    fn mount_ns(&self, pid: Option<u32>) -> io::Result<MountNsId> {
        let m = std::fs::metadata(proc_path(pid, "ns/mnt"))?;
        Ok((m.dev(), m.ino()))
    }

    fn mountinfo(&self, pid: Option<u32>) -> io::Result<String> {
        std::fs::read_to_string(proc_path(pid, "mountinfo"))
    }
}

/// One `mountinfo` line (the fields this module needs).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MountInfo {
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
            let mount_point = fields.nth(4)?;
            let _options = fields.next()?;
            let mut info = MountInfo {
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
        return StagingVisibility::SameNamespace;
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
    let receives = containing_mount(&theirs, staging_root).is_some_and(|m| {
        m.mount_point == mine.mount_point && (m.shared == Some(group) || m.master == Some(group))
    });
    if receives {
        StagingVisibility::Propagated { group }
    } else {
        unproven(format!(
            "the CRI runtime (pid {pid}) runs in another mount namespace that does not receive propagation from {} (shared:{group})",
            mine.mount_point.display()
        ))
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
            StagingVisibility::SameNamespace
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
            StagingVisibility::Propagated { group: 12 }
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
}
