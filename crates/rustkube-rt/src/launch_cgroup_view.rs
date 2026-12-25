//! Which volumes may land on a container's `/sys` and its read-only `cgroup2`
//! view at `/sys/fs/cgroup`.

use std::io;
use std::path::Path;

use crate::launch::{CGROUP2_SUPER_MAGIC, SYSFS_MAGIC, bad};

/// Rejects `sysfs` when `harden_kernel_fs` is true, and `cgroup2` except for a
/// privileged container's volume at `/sys/fs/cgroup` itself
/// ([`refuses_cgroup_view_mount`]).
pub(crate) fn check_bind_target_fs_for_mode(
    f_type: i64,
    dst: &Path,
    harden_kernel_fs: bool,
) -> io::Result<()> {
    let (fs, hint) = match f_type {
        CGROUP2_SUPER_MAGIC if !harden_kernel_fs && dst == Path::new("/sys/fs/cgroup") => {
            return Ok(());
        }
        CGROUP2_SUPER_MAGIC => ("cgroup2 (/sys/fs/cgroup)", ""),
        SYSFS_MAGIC if harden_kernel_fs => (
            "sysfs (/sys)",
            " (RustKube already mounts /sys read-only; remove redundant identical read-only \
             /sys hostPath mounts such as /sys/class/drm)",
        ),
        _ => return Ok(()),
    };
    let d = dst.display();
    Err(bad(&format!(
        "mount destination {d} lies on the container's {fs}: volumes never cover kernel interfaces{hint}"
    )))
}

/// Rejects `sysfs` and `cgroup2` bind targets (`harden_kernel_fs = true`).
/// # Errors
/// The target lies on sysfs or cgroup2.
pub fn check_bind_target_fs(f_type: i64, dst: &Path) -> io::Result<()> {
    check_bind_target_fs_for_mode(f_type, dst, true)
}

/// `true` if the container destination with normal components `comps` is
/// `/sys`, `/sys/fs`, or `/sys/fs/cgroup` / below it: a volume there would
/// cover (or land inside) the container's read-only `cgroup2` view, so it is
/// refused lexically ([`is_cgroup_view_path`]) **and** after in-root
/// resolution (an image symlink such as `/data -> /sys/fs` is caught too).
#[must_use]
pub fn is_cgroup_view_destination<S: AsRef<str>>(comps: &[S]) -> bool {
    let c: Vec<&str> = comps.iter().map(AsRef::as_ref).collect();
    matches!(
        c.as_slice(),
        ["sys"] | ["sys", "fs"] | ["sys", "fs", "cgroup", ..]
    )
}

fn normal_components(dst: &Path) -> Vec<String> {
    dst.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

/// [`is_cgroup_view_destination`] for a normalized absolute container path.
#[must_use]
pub fn is_cgroup_view_path(dst: &Path) -> bool {
    is_cgroup_view_destination(&normal_components(dst))
}

/// `true` if a container may not have a volume at `comps` because of its
/// `cgroup2` view.
///
/// A privileged container may replace the view as a whole (`/sys`, `/sys/fs`
/// or `/sys/fs/cgroup`), as upstream allows: node agents mount the host's
/// `/sys` there (upstream's `AppArmor` profile loader, `cAdvisor`, `CNI`
/// plugins). The view confines nothing for it: with every capability it can
/// remount or cover it by itself. Below `/sys/fs/cgroup` nobody may.
#[must_use]
pub fn refuses_cgroup_view_mount<S: AsRef<str>>(comps: &[S], privileged: bool) -> bool {
    is_cgroup_view_destination(comps) && !(privileged && comps.len() <= 3)
}

/// [`refuses_cgroup_view_mount`] for a normalized absolute container path.
#[must_use]
pub fn refuses_cgroup_view_path(dst: &Path, privileged: bool) -> bool {
    refuses_cgroup_view_mount(&normal_components(dst), privileged)
}
