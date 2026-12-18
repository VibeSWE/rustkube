//! Raw block (`volumeMode: Block`) CSI publication helpers.
//!
//! A raw block publication target is a non-directory block device node (not
//! a directory or mount point). These helpers keep the manager's block
//! dispatch small: target presence, identity capture, reconstruction root
//! capture and post-`NodeUnpublishVolume` cleanup of the file/device node.

use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use rk_mount::rustix::fs::{self as rfs, AtFlags, CWD, Mode, OFlags, unlinkat};
use rk_mount::rustix::io::Errno;

use crate::error::{Error, ErrorKind, Result};
use crate::mountinfo::MountTable;
use crate::observe::{self, Root};

/// Whether the target path is a block device node (`S_ISBLK`, never
/// following a symlink).
pub(crate) fn node_present(path: &Path) -> bool {
    observe::is_block_path(path)
}

/// What occupies a raw block (`volumeMode: Block`) CSI `staging_target_path`
/// (`O_PATH | O_NOFOLLOW`, never following a symlink).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageEntry {
    /// No entry exists (`ENOENT`).
    Absent,
    /// A block device node (`S_ISBLK`).
    Block,
    /// A directory (per CSI spec, the CO creates `staging_target_path` as a
    /// directory before `NodeStageVolume`; drivers such as `csi-hostpath`
    /// leave it untouched or stage files beneath it without mounting over it
    /// or replacing it with a block device node).
    Directory,
    /// Any other inode (regular file, symlink, FIFO, socket, char device).
    Other,
}

/// Classifies `path` without following a final symlink (`O_PATH | O_NOFOLLOW`
/// succeeds for every existing inode without opening it for I/O).
pub(crate) fn stage_entry(path: &Path) -> io::Result<StageEntry> {
    let fd = match rfs::open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(StageEntry::Absent),
        Err(e) => return Err(io::Error::from(e)),
    };
    let st = rfs::fstat(&fd).map_err(io::Error::from)?;
    Ok(match rfs::FileType::from_raw_mode(st.st_mode) {
        rfs::FileType::BlockDevice => StageEntry::Block,
        rfs::FileType::Directory => StageEntry::Directory,
        _ => StageEntry::Other,
    })
}

/// Captures the verified root of a raw block publication right after
/// `NodePublishVolume`, returning the non-directory `O_PATH` descriptor.
pub(crate) fn capture_publication(path: &Path) -> std::result::Result<(Root, OwnedFd), String> {
    observe::capture_publication_block(path)
}

/// Captures a root, dispatching on whether the volume is raw block.
pub(crate) fn capture_stage(path: &Path, block: bool) -> io::Result<Root> {
    if block {
        observe::capture_block(path)
    } else {
        observe::capture(path)
    }
}

/// Captures a root by inspecting the path (reconstruction: a block node is
/// a raw block root, anything else the regular directory/mount/symlink root).
pub(crate) fn capture_any(path: &Path) -> io::Result<Root> {
    if observe::is_block_path(path) {
        observe::capture_block(path)
    } else {
        observe::capture(path)
    }
}

/// Removes a raw block publication target left behind after
/// `NodeUnpublishVolume` (a regular file or block device node). A still
/// mounted target is refused so teardown retries instead of unlinking over a
/// live mount; directories are left to the normal cleanup path.
///
/// # Errors
/// [`ErrorKind::StillMounted`] or an unlink failure.
pub(crate) fn remove_published_target(target: &Path, mounts: &MountTable) -> Result<()> {
    if mounts.is_mount_point(target) {
        return Err(Error::new(
            ErrorKind::StillMounted,
            format!(
                "refusing to remove raw block target {}: still a mount point",
                target.display()
            ),
        ));
    }
    match std::fs::symlink_metadata(target) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => unlinkat(CWD, target, AtFlags::empty()).map_err(|e| {
            Error::new(
                ErrorKind::Io,
                format!("remove raw block target {}: {e}", target.display()),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::new(
            ErrorKind::Io,
            format!("stat raw block target {}: {e}", target.display()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_block_target_cleanup_removes_nodes_and_refuses_live_mounts() {
        let tmp = tempfile::tempdir().expect("tmp");
        let target = tmp.path().join("mount");
        std::fs::write(&target, b"").expect("target");
        let mounts = MountTable::default().with_mount_points([target.clone()]);
        let err = remove_published_target(&target, &mounts).expect_err("mounted target");
        assert_eq!(err.kind(), ErrorKind::StillMounted);
        assert!(target.exists());
        let mounts = MountTable::default();
        remove_published_target(&target, &mounts).expect("remove target");
        assert!(!target.exists());
        remove_published_target(&target, &mounts).expect("idempotent");
        let dir = tmp.path().join("dir");
        std::fs::create_dir(&dir).expect("dir");
        remove_published_target(&dir, &mounts).expect("directories left to cleanup");
        assert!(dir.exists());
    }

    #[test]
    fn stage_entry_distinguishes_absent_dir_other_and_block() {
        let tmp = tempfile::tempdir().expect("tmp");
        assert_eq!(
            stage_entry(&tmp.path().join("missing")).expect("missing"),
            StageEntry::Absent
        );
        let dir = tmp.path().join("globalmount");
        std::fs::create_dir(&dir).expect("dir");
        assert_eq!(stage_entry(&dir).expect("dir"), StageEntry::Directory);
        let file = tmp.path().join("file");
        std::fs::write(&file, b"").expect("file");
        assert_eq!(stage_entry(&file).expect("file"), StageEntry::Other);
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).expect("symlink");
        assert_eq!(
            stage_entry(&link).expect("symlink"),
            StageEntry::Other,
            "symlinks must not be followed"
        );
        if let Some(dev) = [
            "/dev/zram0",
            "/dev/dm-0",
            "/dev/nvme0n1",
            "/dev/sda",
            "/dev/vda",
        ]
        .into_iter()
        .find(|p| observe::is_block_path(Path::new(p)))
        {
            assert_eq!(
                stage_entry(Path::new(dev)).expect("block"),
                StageEntry::Block
            );
        }
    }

    #[derive(Clone)]
    struct BlockStageBackend {
        replace_with_file: bool,
        published:
            std::sync::Arc<std::sync::Mutex<Vec<rk_csi_node::csi::NodePublishVolumeRequest>>>,
    }

    struct EmptyMounts;

    impl crate::MountInfoSource for EmptyMounts {
        fn snapshot(&self) -> io::Result<MountTable> {
            Ok(MountTable::default())
        }
    }

    impl crate::VolumeBackend for BlockStageBackend {
        async fn node_capabilities(
            &self,
            _: &str,
        ) -> std::result::Result<rk_csi_node::NodeCapabilities, rk_csi_node::Status> {
            Ok(rk_csi_node::NodeCapabilities::STAGE_UNSTAGE_VOLUME)
        }
        async fn node_stage_volume(
            &self,
            _: &str,
            req: rk_csi_node::csi::NodeStageVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            assert!(
                req.volume_capability
                    .as_ref()
                    .is_some_and(|c| c.as_mount().is_none()),
                "block stage must request block capability"
            );
            assert!(
                Path::new(&req.staging_target_path).is_dir(),
                "staging_target_path must be a directory before NodeStageVolume"
            );
            if self.replace_with_file {
                std::fs::remove_dir(&req.staging_target_path).unwrap();
                std::fs::write(&req.staging_target_path, b"not-a-block").unwrap();
            }
            Ok(())
        }
        async fn node_unstage_volume(
            &self,
            _: &str,
            _: rk_csi_node::csi::NodeUnstageVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            Ok(())
        }
        async fn node_publish_volume(
            &self,
            _: &str,
            req: rk_csi_node::csi::NodePublishVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            self.published.lock().unwrap().push(req);
            Err(rk_csi_node::Status::new(
                rk_csi_node::Code::Aborted,
                "stop after observing publish dispatch",
            ))
        }
        async fn node_unpublish_volume(
            &self,
            _: &str,
            _: rk_csi_node::csi::NodeUnpublishVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn raw_block_stage_allows_unmounted_staging_directory_and_holds_regular_file() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let block_pod = |handle: &str| {
            let spec = crate::CsiVolumeSpec {
                driver: "csi-hostpath.test".into(),
                volume_handle: handle.into(),
                pv_name: Some(format!("pv-{handle}")),
                pv_uid: Some(format!("uid-{handle}")),
                block: true,
                ..crate::CsiVolumeSpec::default()
            };
            let mut pv = crate::PodVolumes::new(
                crate::PodUid::new("pod-blk").unwrap(),
                "default",
                "pod-blk",
            );
            pv.volumes.push(crate::PodVolume::new(
                "data",
                crate::VolumeSpec::Csi(Box::new(spec)),
            ));
            pv
        };

        // 1. Driver leaves `globalmount` as an unmounted directory (e.g. csi-hostpath):
        //    stage completes as mountless and advances to `NodePublishVolume`.
        let tmp = tempfile::tempdir().unwrap();
        let published = Arc::new(Mutex::new(Vec::new()));
        let mgr = crate::VolumeManager::new(
            crate::VolumeManagerConfig::new(tmp.path(), "node"),
            BlockStageBackend {
                replace_with_file: false,
                published: Arc::clone(&published),
            },
            Arc::new(EmptyMounts),
        )
        .unwrap();
        mgr.add_pod(&block_pod("ok")).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !published.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("NodePublishVolume must be dispatched after mountless block stage");
        let gdir = mgr.paths().csi_global_dir("csi-hostpath.test", "ok");
        let rec = crate::VolData::load(&gdir).unwrap().expect("stage record");
        assert_eq!(rec.state, crate::JournalState::Complete);
        assert!(rec.block);
        assert!(!rec.stage_mounted);
        mgr.shutdown();

        // 2. Driver replaces `globalmount` with a regular file: stage fails closed.
        let tmp2 = tempfile::tempdir().unwrap();
        let published2 = Arc::new(Mutex::new(Vec::new()));
        let mgr2 = crate::VolumeManager::new(
            crate::VolumeManagerConfig::new(tmp2.path(), "node"),
            BlockStageBackend {
                replace_with_file: true,
                published: Arc::clone(&published2),
            },
            Arc::new(EmptyMounts),
        )
        .unwrap();
        let pod = block_pod("bad");
        mgr2.add_pod(&pod).unwrap();
        let err_msg = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let res = mgr2
                    .wait_for_pod_volumes_mounted(&pod.uid, Duration::from_millis(25))
                    .await;
                if let Err(e) = res {
                    let s = e.to_string();
                    if s.contains("not a block device node") {
                        break s;
                    }
                }
            }
        })
        .await
        .expect("stage error recorded for regular file");
        assert!(err_msg.contains("not a block device node"), "{err_msg}");
        assert!(published2.lock().unwrap().is_empty());
        mgr2.shutdown();
    }
}
