//! `cpuset.cpus` of a container leaf.

use super::*;

/// Pins the cgroup to `cpus`. Fails closed: a container promised exclusive
/// CPUs never runs unpinned.
pub(super) fn write_cpuset(dir: &std::fs::File, cpus: &str) -> io::Result<()> {
    if !crate::api::cpuset_list_ok(cpus) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid cpuset list",
        ));
    }
    write_at(dir, "cpuset.cpus", cpus).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => io::Error::new(
            io::ErrorKind::Unsupported,
            "cpuset requested but the cpuset controller is not delegated to this cgroup",
        ),
        _ => e,
    })
}

/// Rewrites `cpuset.cpus` of the live container `leaf`
/// (`Request::SetContainerCpuset`), touching nothing else.
///
/// # Errors
/// The cgroup is gone, the list is invalid or refused by the kernel, or the
/// `cpuset` controller is not delegated.
pub fn update_cpuset(leaf: &Path, cpus: &str) -> io::Result<()> {
    write_cpuset(&open_cgroup_dir(leaf)?, cpus)
}
