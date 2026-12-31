//! Opt-in project quotas for a dedicated XFS volume pool. Mount the pool
//! with prjquota,inode32 and set RK_LOCAL_CSI_XFS_MOUNT to the mount point.
//! Reserve the filesystem's project IDs for this driver. The volume root's
//! inode is unique for its lifetime, so concurrent volumes cannot share a
//! project. No user-supplied path or identifier enters the xfs_quota command.
use crate::{CommandRunner, SystemRunner};
use rk_csi_node::{Code, Status};
use rk_mount::rustix::fs;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::{confine::proc_fd_path, error};

#[derive(Debug)]
pub(crate) struct Pool {
    mount: PathBuf,
    device: u64,
}

fn invalid(why: &str) -> Status {
    error::status(Code::FailedPrecondition, why)
}

impl Pool {
    pub(crate) fn configured(root: &Path) -> Result<Option<Self>, Status> {
        let Some(path) = std::env::var_os("RK_LOCAL_CSI_XFS_MOUNT") else {
            return Ok(None);
        };
        let mount = PathBuf::from(path);
        if !mount.is_absolute() || !root.starts_with(&mount) {
            return Err(invalid(
                "local CSI storage must be beneath RK_LOCAL_CSI_XFS_MOUNT",
            ));
        }
        let meta = mount
            .metadata()
            .map_err(|e| error::io("stat XFS pool", &e))?;
        let pool = Self {
            mount,
            device: meta.dev(),
        };
        let state = pool.command("state -p")?;
        if !state.contains("Enforcement: ON") || !state.contains("Accounting: ON") {
            return Err(invalid(
                "XFS project quota accounting and enforcement must be enabled",
            ));
        }
        Ok(Some(pool))
    }

    fn command(&self, command: &str) -> Result<String, Status> {
        let mount = self
            .mount
            .to_str()
            .ok_or_else(|| invalid("non-UTF8 XFS mount"))?;
        let output = SystemRunner
            .run(
                "/usr/sbin/xfs_quota",
                &["-x".into(), "-c".into(), command.into(), mount.into()],
            )
            .map_err(|e| error::io("run xfs_quota", &e))?;
        // xfs_quota can exit successfully after reporting command errors.
        if output.status != 0 || !output.stderr.is_empty() {
            return Err(error::internal("xfs_quota", output.stderr));
        }
        Ok(output.stdout)
    }

    pub(crate) fn limit(
        &self,
        fd: BorrowedFd<'_>,
        bytes: u64,
        initialize: bool,
    ) -> Result<bool, Status> {
        let path = proc_fd_path(fd);
        let meta = path
            .metadata()
            .map_err(|e| error::io("stat XFS volume", &e))?;
        if meta.dev() != self.device || !meta.is_dir() {
            return Err(invalid("volume is outside the dedicated XFS pool"));
        }
        let id = u32::try_from(meta.ino())
            .map_err(|_overflow| invalid("XFS project IDs require inode32"))?;
        if id == 0 || bytes == 0 {
            return Err(invalid("zero XFS project or limit"));
        }
        if initialize {
            // Charge restored/cloned files before the new directory is
            // published. Never traverse a live tree on resize or recovery.
            self.command(&format!("project -s -p {}/. {id}", path.display()))?;
        }
        let kib = bytes.div_ceil(1024);
        self.command(&format!("limit -p bhard={kib}k {id}"))?;
        let stat =
            fs::fstatvfs(fd).map_err(|e| error::io("verify XFS volume capacity", &e.into()))?;
        let size = stat.f_blocks.saturating_mul(stat.f_frsize);
        if size < bytes || size - bytes >= stat.f_frsize {
            return Err(invalid(
                "XFS project limit is not reflected by the volume filesystem",
            ));
        }
        Ok(true)
    }
}
