//! The btrfs command layer: subvolumes, read-only / writable snapshots and
//! qgroup (`max_rfer`) quotas through `btrfs-progs`, plus fd-pinned
//! subvolume identity through `BTRFS_IOC_GET_SUBVOL_INFO`.
//!
//! Management ioctls (`BTRFS_IOC_SUBVOL_CREATE`, `BTRFS_IOC_SNAP_CREATE_V2`,
//! `BTRFS_IOC_QGROUP_LIMIT`) are reached through the `btrfs` CLI behind the
//! [`CommandRunner`] seam. Every invocation is an exact, documented argv
//! (asserted by the fake-runner tests on every Linux host), stderr is
//! classified into CSI codes by [`classify_failure`], and `LC_ALL=C` keeps
//! messages parseable. Subvolume `uuid` / `parent_uuid` are *never* read
//! through the CLI (`btrfs subvolume show` needs `CAP_SYS_ADMIN` and
//! `realpath()`s its argument): [`CommandRunner::subvolume_info`] issues
//! the unprivileged `BTRFS_IOC_GET_SUBVOL_INFO` directly on the held fd
//! ([`crate::btrfs_ioctl`]). Reflinks (`FICLONE`) need no CLI: `rustix`
//! exposes a safe `ioctl_ficlone`.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
use std::sync::Arc;

use rk_mount::rustix::fs::{self as rfs, Mode, OFlags};

use rk_csi_node::{Code, Status};

use crate::error;

/// `statfs(2)` `f_type` of btrfs.
pub const BTRFS_SUPER_MAGIC: i64 = 0x9123_683E;

/// Inode number of every btrfs subvolume root (`BTRFS_FIRST_FREE_OBJECTID`).
pub const BTRFS_SUBVOL_ROOT_INO: u64 = 256;

/// Captured output of one command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CmdOutput {
    /// Exit code (`-1` when killed by a signal).
    pub status: i32,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

impl CmdOutput {
    /// A successful run printing `stdout`.
    #[must_use]
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// A failed run.
    #[must_use]
    pub fn fail(status: i32, stderr: impl Into<String>) -> Self {
        Self {
            status,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Runs external commands (the `btrfs` CLI). Production uses
/// [`SystemRunner`]; tests plug in [`crate::testing::FakeBtrfs`].
pub trait CommandRunner: Send + Sync + fmt::Debug + 'static {
    /// Runs `program args...` to completion.
    ///
    /// # Errors
    /// Spawn failures (e.g. `ENOENT` when `program` is not installed).
    fn run(&self, program: &str, args: &[String]) -> io::Result<CmdOutput>;

    /// `uuid` / `parent_uuid` of the btrfs subvolume whose **root** the
    /// directory fd pins. Production (the default) issues the unprivileged
    /// `BTRFS_IOC_GET_SUBVOL_INFO` on that very inode
    /// ([`subvolume_info_of_fd`]); only [`crate::testing::FakeBtrfs`]
    /// overrides it to simulate the kernel on non-btrfs hosts.
    ///
    /// # Errors
    /// The kernel's errno (`EPERM` / `EACCES` included — never mapped to
    /// success); `EINVAL` when the fd is not a subvolume root.
    fn subvolume_info(&self, fd: BorrowedFd<'_>) -> io::Result<SubvolumeInfo> {
        subvolume_info_of_fd(fd)
    }
}

/// [`CommandRunner::subvolume_info`] against the real kernel: reopens the
/// pinned directory (`O_PATH` fds cannot carry ioctls) relative to itself
/// (`openat(fd, ".")`: no name is resolved), requires a subvolume root
/// (`st_ino == 256`: the ioctl would otherwise describe the *containing*
/// subvolume) and reads `uuid` / `parent_uuid` with
/// `BTRFS_IOC_GET_SUBVOL_INFO`.
///
/// # Errors
/// As [`CommandRunner::subvolume_info`].
pub fn subvolume_info_of_fd(fd: BorrowedFd<'_>) -> io::Result<SubvolumeInfo> {
    let dir = rfs::openat(
        fd,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let st = rfs::fstat(&dir)?;
    #[allow(clippy::useless_conversion)]
    let ino = u64::from(st.st_ino);
    if ino != BTRFS_SUBVOL_ROOT_INO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("inode {ino} is not a btrfs subvolume root"),
        ));
    }
    let raw = crate::btrfs_ioctl::get_subvol_info(dir.as_fd())?;
    Ok(SubvolumeInfo::from_raw(&raw.uuid, &raw.parent_uuid))
}

/// Classifies a `BTRFS_IOC_GET_SUBVOL_INFO` failure: `PERMISSION_DENIED`
/// (`EPERM` / `EACCES`), `FAILED_PRECONDITION` (not btrfs / not a
/// subvolume root), `INTERNAL` otherwise — never success.
#[cold]
#[inline(never)]
pub(crate) fn subvol_info_error(e: &io::Error) -> Status {
    let code = match e.raw_os_error() {
        Some(1 | 13) => Code::PermissionDenied,
        // ENOTTY, EINVAL, ENOTDIR, EXDEV
        Some(25 | 22 | 20 | 18) => Code::FailedPrecondition,
        _ if e.kind() == io::ErrorKind::InvalidInput => Code::FailedPrecondition,
        _ => Code::Internal,
    };
    error::status(code, format!("BTRFS_IOC_GET_SUBVOL_INFO: {e}"))
}

/// Default upper bound on `btrfs` CLI execution so a wedged subvolume or quota
/// command cannot pin blocking workers indefinitely.
pub const DEFAULT_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// [`CommandRunner`] over `std::process::Command` with `LC_ALL=C` and a
/// bounded execution timeout ([`DEFAULT_COMMAND_TIMEOUT`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRunner;

impl SystemRunner {
    /// Runs `program` with `args` and `LC_ALL=C`, killing and reaping it if it
    /// does not exit within `timeout`.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::TimedOut`] if `timeout` elapses before exit, or
    /// any underlying spawn/wait I/O error.
    pub fn run_with_timeout(
        program: &str,
        args: &[String],
        timeout: std::time::Duration,
    ) -> io::Result<CmdOutput> {
        use std::io::Read as _;
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        let mut child = std::process::Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_reader = match std::thread::Builder::new()
            .name("btrfs-stdout".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut buf = Vec::new();
                if let Some(mut r) = stdout_pipe {
                    drop(r.read_to_end(&mut buf));
                }
                buf
            }) {
            Ok(h) => h,
            Err(e) => {
                drop(child.kill());
                drop(child.wait());
                return Err(e);
            }
        };
        let stderr_reader = match std::thread::Builder::new()
            .name("btrfs-stderr".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut buf = Vec::new();
                if let Some(mut r) = stderr_pipe {
                    drop(r.read_to_end(&mut buf));
                }
                buf
            }) {
            Ok(h) => h,
            Err(e) => {
                drop(child.kill());
                drop(child.wait());
                drop(stdout_reader.join());
                return Err(e);
            }
        };

        let deadline = Instant::now() + timeout;
        let mut poll_delay = Duration::from_millis(1);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        drop(child.kill());
                        drop(child.wait());
                        // Do not block on pipe reader joins: a grandchild may still hold
                        // inherited stdout/stderr descriptors open past the timeout.
                        drop(stdout_reader);
                        drop(stderr_reader);
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("{program} timed out after {}ms", timeout.as_millis()),
                        ));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(poll_delay.min(remaining));
                    poll_delay = (poll_delay * 2).min(Duration::from_millis(25));
                }
                Err(e) => {
                    drop(child.kill());
                    drop(child.wait());
                    drop(stdout_reader.join());
                    drop(stderr_reader.join());
                    return Err(e);
                }
            }
        };

        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        Ok(CmdOutput {
            status: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String]) -> io::Result<CmdOutput> {
        Self::run_with_timeout(program, args, DEFAULT_COMMAND_TIMEOUT)
    }
}

/// Maps a failed `btrfs` invocation onto a CSI status code from its
/// (`LC_ALL=C`) stderr.
#[must_use]
pub fn classify_failure(stderr: &str) -> Code {
    let s = stderr.to_ascii_lowercase();
    if s.contains("disk quota exceeded") || s.contains("no space left") {
        Code::ResourceExhausted
    } else if s.contains("operation not permitted") || s.contains("permission denied") {
        Code::PermissionDenied
    } else if s.contains("quota not enabled")
        || s.contains("quotas not enabled")
        || s.contains("not a btrfs")
        || s.contains("not a subvolume")
        || s.contains("not a btrfs subvolume")
        || s.contains("read-only file system")
    {
        Code::FailedPrecondition
    } else if s.contains("no such file") || s.contains("cannot access") {
        Code::NotFound
    } else if s.contains("file exists") || s.contains("already exists") {
        Code::AlreadyExists
    } else if s.contains("invalid argument") {
        Code::InvalidArgument
    } else {
        Code::Internal
    }
}

/// One `btrfs qgroup show` row for a subvolume's level-0 qgroup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QgroupUsage {
    /// Subvolume id (`0/<id>`).
    pub subvol_id: u64,
    /// Referenced bytes (`rfer`).
    pub referenced: u64,
    /// Exclusive bytes (`excl`).
    pub exclusive: u64,
    /// `max_rfer` (`None` = unlimited).
    pub max_referenced: Option<u64>,
}

/// `BTRFS_IOC_GET_SUBVOL_INFO` facts: a subvolume's persistent identity and
/// the proof of where a snapshot came from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubvolumeInfo {
    /// The subvolume's UUID (canonical `8-4-4-4-12` form).
    pub uuid: String,
    /// The UUID of the subvolume it was snapshotted from (`None`: not a
    /// snapshot).
    pub parent_uuid: Option<String>,
}

impl SubvolumeInfo {
    /// From the ioctl's raw UUIDs (an all-zero `parent_uuid` is `None`).
    #[must_use]
    pub fn from_raw(
        uuid: &[u8; crate::btrfs_ioctl::UUID_SIZE],
        parent_uuid: &[u8; crate::btrfs_ioctl::UUID_SIZE],
    ) -> Self {
        Self {
            uuid: crate::btrfs_ioctl::format_uuid(uuid),
            parent_uuid: parent_uuid
                .iter()
                .any(|b| *b != 0)
                .then(|| crate::btrfs_ioctl::format_uuid(parent_uuid)),
        }
    }
}

fn parse_limit(tok: &str) -> Option<Option<u64>> {
    if tok == "none" || tok == "-" {
        Some(None)
    } else {
        tok.parse().ok().map(Some)
    }
}

/// Parses `btrfs qgroup show -re -f --raw <path>` output (btrfs-progs 5.x and
/// 6.x layouts, with or without the trailing `path` column): the first
/// level-0 (`0/<id>`) row wins.
#[must_use]
pub fn parse_qgroup_show(stdout: &str) -> Option<QgroupUsage> {
    stdout.lines().find_map(|line| {
        let mut toks = line.split_whitespace();
        let id = toks.next()?;
        let subvol = id.strip_prefix("0/")?.parse().ok()?;
        let referenced = toks.next()?.parse().ok()?;
        let exclusive = toks.next()?.parse().ok()?;
        let max_referenced = parse_limit(toks.next()?)?;
        Some(QgroupUsage {
            subvol_id: subvol,
            referenced,
            exclusive,
            max_referenced,
        })
    })
}

/// Typed `btrfs` CLI.
#[derive(Clone, Debug)]
pub struct Btrfs {
    runner: Arc<dyn CommandRunner>,
    program: String,
}

fn path_arg(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

impl Btrfs {
    /// `program` (normally `btrfs`) run by `runner`.
    #[must_use]
    pub fn new(runner: Arc<dyn CommandRunner>, program: &str) -> Self {
        Self {
            runner,
            program: program.to_owned(),
        }
    }

    /// Runs one subcommand, mapping failures to a classified [`Status`]
    /// that names the exact argv and stderr.
    ///
    /// # Errors
    /// Spawn failures (`UNAVAILABLE`) and non-zero exits.
    pub fn exec(&self, args: &[String]) -> Result<String, Status> {
        let out = self.runner.run(&self.program, args).map_err(|e| {
            error::status(
                Code::Unavailable,
                format!("{} {}: {e}", self.program, args.join(" ")),
            )
        })?;
        if out.status == 0 {
            Ok(out.stdout)
        } else {
            Err(failed(&self.program, args, &out))
        }
    }

    /// `btrfs --version`.
    ///
    /// # Errors
    /// As [`Self::exec`].
    pub fn version(&self) -> Result<String, Status> {
        self.exec(&["--version".to_owned()])
            .map(|s| s.trim().to_owned())
    }

    /// `btrfs subvolume create <path>`.
    ///
    /// # Errors
    /// As [`Self::exec`].
    pub fn subvolume_create(&self, path: &Path) -> Result<(), Status> {
        self.exec(&["subvolume".into(), "create".into(), path_arg(path)])
            .map(drop)
    }

    /// `btrfs subvolume delete <path>`.
    ///
    /// # Errors
    /// As [`Self::exec`].
    pub fn subvolume_delete(&self, path: &Path) -> Result<(), Status> {
        self.exec(&["subvolume".into(), "delete".into(), path_arg(path)])
            .map(drop)
    }

    /// `btrfs subvolume snapshot [-r] <src> <dst>`.
    ///
    /// # Errors
    /// As [`Self::exec`].
    pub fn subvolume_snapshot(&self, src: &Path, dst: &Path, readonly: bool) -> Result<(), Status> {
        let mut args = vec!["subvolume".to_owned(), "snapshot".to_owned()];
        if readonly {
            args.push("-r".to_owned());
        }
        args.push(path_arg(src));
        args.push(path_arg(dst));
        self.exec(&args).map(drop)
    }

    /// Subvolume `uuid` / `parent_uuid` of the subvolume root pinned by
    /// `fd`, read through the fd itself
    /// ([`CommandRunner::subvolume_info`]).
    ///
    /// # Errors
    /// `PERMISSION_DENIED` (`EPERM` / `EACCES`), `FAILED_PRECONDITION` (not
    /// btrfs / not a subvolume root), `INTERNAL` otherwise — never success.
    pub fn subvolume_info(&self, fd: BorrowedFd<'_>) -> Result<SubvolumeInfo, Status> {
        self.runner
            .subvolume_info(fd)
            .map_err(|e| subvol_info_error(&e))
    }

    /// `btrfs property set -ts <path> ro <true|false>` (owner-permitted, so
    /// an unprivileged driver can make its own read-only snapshot deletable).
    ///
    /// # Errors
    /// As [`Self::exec`].
    pub fn set_readonly(&self, path: &Path, readonly: bool) -> Result<(), Status> {
        self.exec(&[
            "property".into(),
            "set".into(),
            "-ts".into(),
            path_arg(path),
            "ro".into(),
            if readonly { "true" } else { "false" }.into(),
        ])
        .map(drop)
    }

    /// `btrfs quota enable <path>` (idempotent).
    ///
    /// # Errors
    /// As [`Self::exec`].
    pub fn quota_enable(&self, path: &Path) -> Result<(), Status> {
        self.exec(&["quota".into(), "enable".into(), path_arg(path)])
            .map(drop)
    }

    /// `btrfs qgroup limit <bytes|none> <path>`: sets `max_rfer` of the
    /// subvolume's level-0 qgroup.
    ///
    /// # Errors
    /// As [`Self::exec`].
    pub fn qgroup_limit(&self, bytes: Option<u64>, path: &Path) -> Result<(), Status> {
        let limit = bytes.map_or_else(|| "none".to_owned(), |b| b.to_string());
        self.exec(&["qgroup".into(), "limit".into(), limit, path_arg(path)])
            .map(drop)
    }

    /// `btrfs qgroup destroy 0/<subvol_id> <path>`: drops the level-0
    /// qgroup of a deleted subvolume (`path`: anywhere on the filesystem).
    ///
    /// # Errors
    /// As [`Self::exec`].
    pub fn qgroup_destroy(&self, subvol_id: u64, path: &Path) -> Result<(), Status> {
        self.exec(&[
            "qgroup".into(),
            "destroy".into(),
            format!("0/{subvol_id}"),
            path_arg(path),
        ])
        .map(drop)
    }

    /// `btrfs qgroup show -re -f --raw <path>`.
    ///
    /// # Errors
    /// As [`Self::exec`]; `INTERNAL` for unparseable output.
    pub fn qgroup_show(&self, path: &Path) -> Result<QgroupUsage, Status> {
        let out = self.exec(&[
            "qgroup".into(),
            "show".into(),
            "-re".into(),
            "-f".into(),
            "--raw".into(),
            path_arg(path),
        ])?;
        parse_qgroup_show(&out).ok_or_else(|| {
            error::internal(
                "btrfs qgroup show",
                format!("no level-0 qgroup row in output {out:?}"),
            )
        })
    }
}

#[cold]
#[inline(never)]
fn failed(program: &str, args: &[String], out: &CmdOutput) -> Status {
    let stderr = out.stderr.trim();
    Status::new(
        classify_failure(stderr),
        format!(
            "`{program} {}` exited with {}: {stderr}",
            args.join(" "),
            out.status
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_progs_5_and_6_layouts() {
        let v5 = "qgroupid         rfer         excl     max_rfer     max_excl \n\
                  --------         ----         ----     --------     -------- \n\
                  0/258           16384        16384      1048576         none \n";
        assert_eq!(
            parse_qgroup_show(v5),
            Some(QgroupUsage {
                subvol_id: 258,
                referenced: 16384,
                exclusive: 16384,
                max_referenced: Some(1_048_576),
            })
        );
        let v6 = "Qgroupid    Referenced    Exclusive   Max referenced   Max exclusive   Path \n\
                  --------    ----------    ---------   --------------   -------------   ---- \n\
                  0/261            32768        32768             none            none   volumes/pvc-1\n\
                  1/100            32768        32768             none            none   <0 member qgroups>\n";
        assert_eq!(
            parse_qgroup_show(v6).map(|u| (u.subvol_id, u.referenced, u.max_referenced)),
            Some((261, 32768, None))
        );
        assert_eq!(parse_qgroup_show("garbage\n"), None);
    }

    #[test]
    fn subvolume_info_from_raw() {
        let mut u = [0u8; 16];
        u[15] = 2;
        let i = SubvolumeInfo::from_raw(&u, &[0; 16]);
        assert_eq!(i.uuid, "00000000-0000-0000-0000-000000000002");
        assert_eq!(i.parent_uuid, None);
        let i = SubvolumeInfo::from_raw(&[0; 16], &u);
        assert_eq!(
            i.parent_uuid.as_deref(),
            Some("00000000-0000-0000-0000-000000000002")
        );
    }

    #[test]
    fn subvolume_info_requires_a_subvolume_root() {
        // A plain directory (any filesystem) is never reported as one.
        let tmp = tempfile::tempdir().unwrap();
        let fd = std::fs::File::open(tmp.path()).unwrap();
        assert!(subvolume_info_of_fd(fd.as_fd()).is_err());
    }

    #[test]
    fn stderr_classification() {
        assert_eq!(
            classify_failure("ERROR: quota not enabled"),
            Code::FailedPrecondition
        );
        assert_eq!(
            classify_failure("ERROR: cannot create subvolume: Operation not permitted"),
            Code::PermissionDenied
        );
        assert_eq!(
            classify_failure("ERROR: target path already exists: /x"),
            Code::AlreadyExists
        );
        assert_eq!(
            classify_failure("ERROR: Could not statfs: No such file or directory"),
            Code::NotFound
        );
        assert_eq!(
            classify_failure("Disk quota exceeded"),
            Code::ResourceExhausted
        );
        assert_eq!(classify_failure("boom"), Code::Internal);
    }

    #[cfg(unix)]
    #[test]
    fn system_runner_timeout_kills_hung_subprocess() {
        let start = std::time::Instant::now();
        let err = SystemRunner::run_with_timeout(
            "/bin/sh",
            &["-c".to_owned(), "sleep 10".to_owned()],
            std::time::Duration::from_millis(100),
        )
        .expect_err("hung btrfs subprocess must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "timeout must kill hung child promptly, took {:?}",
            start.elapsed()
        );
    }
}
