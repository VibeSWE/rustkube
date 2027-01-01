//! The device nodes handed to a container.

use super::*;

/// Directory inside `<state_dir>/containers/<id>/` of the device nodes made
/// for the container ([`open_device_nodes`]).
pub(super) const MADE_DEVICES_DIR: &str = "devices";

/// F-300: the rt device mappings of `cfg.devices`, in order, each with no
/// node named: rt resolves the kind and numbers from the `O_PATH` fd of its
/// `host_path` ([`open_device_nodes`]), passed after the mount source fds.
/// At most [`rustkube_rt::api::MAX_DEVICES`], each with a non-empty `rwm`
/// subset (rt checks the paths and duplicates again).
///
/// # Errors
/// [`ErrorKind::Invalid`] for too many devices, a relative container path or
/// bad permissions.
pub fn device_specs(cfg: &ContainerConfig) -> Result<Vec<rustkube_rt::api::DeviceSpec>> {
    if cfg.devices.len() > rustkube_rt::api::MAX_DEVICES {
        return Err(err(
            ErrorKind::Invalid,
            "devices",
            &format!(
                "{} device nodes, at most {}",
                cfg.devices.len(),
                rustkube_rt::api::MAX_DEVICES
            ),
        ));
    }
    cfg.devices
        .iter()
        .map(|d| {
            let access = rustkube_rt::api::device_access_of(&d.permissions).ok_or_else(|| {
                err(
                    ErrorKind::Invalid,
                    "devices",
                    &format!("{}: permissions {:?}", d.container_path, d.permissions),
                )
            })?;
            if !d.container_path.starts_with('/') {
                return Err(err(
                    ErrorKind::Invalid,
                    "devices",
                    &format!("container path {:?} is not absolute", d.container_path),
                ));
            }
            Ok(rustkube_rt::api::DeviceSpec {
                container_path: d.container_path.clone(),
                access,
                ..rustkube_rt::api::DeviceSpec::default()
            })
        })
        .collect()
}

/// F-300: an `O_PATH` fd of each device's `host_path`, opened at create and
/// passed at once (nothing holds them afterwards; rt keeps its own until
/// start). rt refuses a fd that is not a device node.
///
/// A device given by its numbers ([`DeviceMapping::node`]) is made in `made`,
/// the container's own directory: the kernel does not mount an unlinked node,
/// and a shared one would carry one container's `chmod` to the next.
///
/// # Errors
/// [`ErrorKind::Runtime`] when a node cannot be opened or made.
pub(super) fn open_device_nodes(devices: &[DeviceMapping], made: &Path) -> Result<Vec<OwnedFd>> {
    devices
        .iter()
        .enumerate()
        .map(|(i, d)| {
            if let Some(node) = d.node {
                return open_numbered_node(node, made, i).map_err(|e| {
                    err(
                        ErrorKind::Runtime,
                        "make device node",
                        &format!("{}: {e}", d.container_path),
                    )
                });
            }
            rustix::fs::open(
                d.host_path.as_str(),
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|e| {
                err(
                    ErrorKind::Runtime,
                    "open device node",
                    &format!("{}: {e}", d.host_path),
                )
            })
        })
        .collect()
}

/// An `O_PATH` fd of node `index` in `dir`, made with `node`'s numbers. The
/// directory is root's alone; the mode is the one runc gives a device without
/// a `fileMode`.
pub(super) fn open_numbered_node(
    node: rk_kubelet::runtime::DeviceNode,
    dir: &Path,
    index: usize,
) -> io::Result<OwnedFd> {
    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
    use std::os::unix::fs::DirBuilderExt as _;

    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let path = dir.join(index.to_string());
    match rustix::fs::unlinkat(CWD, &path, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    let kind = if node.block {
        FileType::BlockDevice
    } else {
        FileType::CharacterDevice
    };
    let mode = Mode::from_raw_mode(0o666);
    let dev = rustix::fs::makedev(node.major, node.minor);
    rustix::fs::mknodat(CWD, &path, kind, mode, dev)?;
    // Without the umask.
    rustix::fs::chmodat(CWD, &path, mode, AtFlags::empty())?;
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::open(&path, flags, Mode::empty())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CDI device without a host file (upstream's sample plugin): a node of
    /// its own, never the `host_path`. `mknod` needs root.
    #[test]
    fn numbered_devices_are_made_for_the_container() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let dir = std::env::temp_dir().join(format!("rk-rt-made-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("mkdir");
        let made = dir.join(MADE_DEVICES_DIR);
        let device = DeviceMapping {
            container_path: "/tmp/CDI-Dev-1".to_owned(),
            host_path: "/tmp/CDI-Dev-1-has-no-host-file".to_owned(),
            permissions: "rw".to_owned(),
            node: Some(rk_kubelet::runtime::DeviceNode {
                block: true,
                major: 1,
                minor: 0,
            }),
        };
        // A retry replaces the node of the attempt before.
        for _ in 0..2 {
            match open_device_nodes(core::slice::from_ref(&device), &made) {
                Ok(fds) => {
                    let st = rustix::fs::fstat(&fds[0]).expect("fstat");
                    assert_eq!(st.st_rdev, rustix::fs::makedev(1, 0));
                    let on_disk = std::fs::metadata(made.join("0")).expect("node");
                    assert!(on_disk.file_type().is_block_device());
                    assert_eq!(on_disk.ino(), st.st_ino);
                    assert_eq!(on_disk.mode() & 0o777, 0o666);
                }
                Err(e) => {
                    assert!(!rustix::process::geteuid().is_root(), "{e}");
                    assert!(e.to_string().contains("/tmp/CDI-Dev-1"), "{e}");
                }
            }
        }
        assert_eq!(std::fs::metadata(&made).expect("dir").mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&dir).ok();
    }
}
