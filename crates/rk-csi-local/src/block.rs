//! Opt-in Linux raw block backend. Requires a private volume pool, loop
//! devices, util-linux and permission to create device nodes. A single
//! writable or read-only target is reserved durably before attaching.
use crate::{confine::proc_fd_path, driver::Inner, error, publish::Target, state::VolumeRecord};
use rk_csi_node::{Code, Status};
use rk_mount::rustix::fs::{self, AtFlags, FileType, Mode};
use std::{
    fs::OpenOptions,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

/// Whether the node operator opted into loop-backed raw block provisioning.
pub fn enabled() -> bool {
    std::env::var_os("RK_LOCAL_CSI_BLOCK").is_some_and(|v| v == "1")
}

fn failed(msg: &str) -> Status {
    error::status(Code::FailedPrecondition, msg)
}

pub(crate) fn idle(rec: &VolumeRecord) -> Result<(), Status> {
    if rec.block_target.is_some() {
        return Err(failed("block volume still published"));
    }
    Ok(())
}

fn image(dir: BorrowedFd<'_>) -> PathBuf {
    proc_fd_path(dir).join("disk.raw")
}

pub(crate) fn size_image(dir: BorrowedFd<'_>, bytes: u64, fresh: bool) -> Result<(), Status> {
    if bytes == 0 || !bytes.is_multiple_of(512) {
        return Err(error::invalid(
            "block capacity must be a positive multiple of 512",
        ));
    }
    let file = OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(fresh)
        .custom_flags(fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(image(dir))
        .map_err(|e| error::io("open block image", &e))?;
    let meta = file
        .metadata()
        .map_err(|e| error::io("stat block image", &e))?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > bytes {
        return Err(failed("unexpected block image"));
    }
    file.set_len(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| error::io("size block image", &e))
}

fn loopctl(args: &[&str], file: &Path) -> Result<String, Status> {
    use crate::{CommandRunner, SystemRunner};
    let mut argv: Vec<_> = args.iter().map(|s| (*s).to_owned()).collect();
    argv.push(
        file.to_str()
            .ok_or_else(|| failed("non-UTF8 loop path"))?
            .to_owned(),
    );
    let out = SystemRunner
        .run("/usr/sbin/losetup", &argv)
        .map_err(|e| error::io("losetup", &e))?;
    if out.status != 0 {
        return Err(error::internal("losetup", out.stderr));
    }
    Ok(out.stdout.trim().to_owned())
}

fn attached(dir: BorrowedFd<'_>) -> Result<Option<PathBuf>, Status> {
    let name = loopctl(&["--noheadings", "--output", "NAME", "-j"], &image(dir))?;
    if name.is_empty() {
        return Ok(None);
    }
    if !name
        .strip_prefix("/dev/loop")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(failed("ambiguous loop attachment"));
    }
    Ok(Some(PathBuf::from(name)))
}

pub(crate) fn grow(dir: BorrowedFd<'_>, bytes: u64) -> Result<(), Status> {
    size_image(dir, bytes, false)?;
    if let Some(dev) = attached(dir)? {
        loopctl(&["--set-capacity"], &dev)?;
    }
    Ok(())
}

fn target_device(t: &Target) -> Result<Option<u64>, Status> {
    match proc_fd_path(t.parent.as_fd())
        .join(&t.name)
        .symlink_metadata()
    {
        Ok(m) if m.file_type().is_block_device() => Ok(Some(m.rdev())),
        Ok(_) => Err(failed("foreign block target")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error::io("stat block target", &e)),
    }
}

fn device_number(path: &Path) -> Result<u64, Status> {
    let m = path
        .symlink_metadata()
        .map_err(|e| error::io("stat loop device", &e))?;
    if !m.file_type().is_block_device() {
        return Err(failed("invalid loop device"));
    }
    Ok(m.rdev())
}

impl Inner {
    pub(crate) fn verify_block(&self, rec: &VolumeRecord, t: &Target) -> Result<(), Status> {
        if rec.block_target.as_deref() != Some(t.path()) {
            return Err(error::not_found("unrecorded block target"));
        }
        let fd = self.open_volume_for_use(rec)?;
        let dev = attached(fd.as_fd())?.ok_or_else(|| failed("loop device unavailable"))?;
        if target_device(t)? != Some(device_number(&dev)?) {
            return Err(failed("block target device mismatch"));
        }
        Ok(())
    }

    pub(crate) fn publish_block(
        &self,
        mut rec: VolumeRecord,
        t: &Target,
        readonly: bool,
    ) -> Result<(), Status> {
        let fd = self.open_volume_for_use(&rec)?;
        let existing = target_device(t)?;
        if let Some(path) = &rec.block_target {
            if path != t.path() {
                return Err(failed("block device already published at another path"));
            }
        } else {
            if existing.is_some() || attached(fd.as_fd())?.is_some() {
                return Err(failed("unexpected existing block attachment"));
            }
            rec.block_target = Some(t.path().to_owned());
            self.persist_volume(&rec)?;
        }
        if attached(fd.as_fd())?.is_none() {
            if existing.is_some() {
                return Err(failed("stale block target"));
            }
            let mut args = vec!["--find", "--show", "--nooverlap"];
            if readonly {
                args.push("--read-only");
            }
            loopctl(&args, &image(fd.as_fd()))?;
        }
        let dev = attached(fd.as_fd())?.ok_or_else(|| failed("loop device unavailable"))?;
        let rdev = device_number(&dev)?;
        if loopctl(&["--noheadings", "--output", "RO"], &dev)? != if readonly { "1" } else { "0" } {
            return Err(failed("loop access mode mismatch"));
        }
        match existing {
            Some(n) if n == rdev => Ok(()),
            Some(_) => Err(failed("block target device mismatch")),
            None => fs::mknodat(
                &t.parent,
                t.name.as_str(),
                FileType::BlockDevice,
                Mode::from_raw_mode(0o600),
                rdev,
            )
            .map_err(|e| error::io("create block target", &e.into())),
        }
    }

    pub(crate) fn unpublish_block(&self, mut rec: VolumeRecord, t: &Target) -> Result<(), Status> {
        if rec.block_target.as_deref() != Some(t.path()) {
            return if target_device(t)?.is_none() {
                Ok(())
            } else {
                Err(failed("unowned block target"))
            };
        }
        let fd = self.open_volume_for_use(&rec)?;
        let dev = attached(fd.as_fd())?;
        if let Some(n) = target_device(t)? {
            if dev.as_deref().map(device_number).transpose()? != Some(n) {
                return Err(failed("foreign block device"));
            }
            fs::unlinkat(&t.parent, t.name.as_str(), AtFlags::empty())
                .map_err(|e| error::io("remove block target", &e.into()))?;
        }
        if let Some(path) = dev {
            loopctl(&["--detach"], &path)?;
            if attached(fd.as_fd())?.is_some() {
                return Err(failed("loop device still busy"));
            }
        }
        rec.block_target = None;
        self.persist_volume(&rec)
    }
}
