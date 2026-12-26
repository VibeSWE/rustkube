//! In-tree `local` PV online node filesystem expansion (upstream
//! `pkg/volume/local/local.go` `NodeExpand` + `GenericResizeFS`,
//! `k8s.io/mount-utils` `ResizeFs`).
//!
//! A filesystem-mode `local` PV's `spec.local.path` is either a directory or
//! a block device node:
//!
//! * a plain directory (not a block-device-backed mount point) is an
//!   upstream no-op;
//! * a directory that is a mount point whose `/proc/self/mountinfo` source
//!   is a block device (`/dev/...`) is resized via the backing filesystem:
//!   ext2/ext3/ext4 → `resize2fs <device>`, xfs → `xfs_growfs -d <mount>`,
//!   btrfs → `btrfs filesystem resize max <mount>`;
//! * a block device node itself is resolved from its mountinfo entry when
//!   mounted, or probed with `blkid -p -s TYPE -o value <device>` when not,
//!   then resized with the same per-filesystem command.
//!
//! Every blocking operation lives in synchronous functions in this module;
//! the pod worker invokes [`expand_local_path`] on its blocking pool.

use std::process::Command;

/// Kind of the host path backing a `local` PV.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalPathKind {
    /// Existing directory.
    Directory,
    /// Existing block device node.
    BlockDevice,
    /// Any other existing host path.
    Other,
}

/// Filesystem resize command selected for a `local` PV path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalResizeCommand {
    /// `resize2fs <device>` (ext2/ext3/ext4).
    Resize2fs {
        /// Backing block device path.
        device: String,
    },
    /// `xfs_growfs -d <mount-point>`.
    XfsGrowfs {
        /// Mounted filesystem path.
        mount_point: String,
    },
    /// `btrfs filesystem resize max <mount-point>`.
    BtrfsResize {
        /// Mounted filesystem path.
        mount_point: String,
    },
}

impl LocalResizeCommand {
    /// Program name executed for this command.
    #[must_use]
    pub const fn program(&self) -> &'static str {
        match self {
            Self::Resize2fs { .. } => "resize2fs",
            Self::XfsGrowfs { .. } => "xfs_growfs",
            Self::BtrfsResize { .. } => "btrfs",
        }
    }

    /// Arguments passed to [`Self::program`].
    #[must_use]
    pub fn args(&self) -> Vec<String> {
        match self {
            Self::Resize2fs { device } => vec![device.clone()],
            Self::XfsGrowfs { mount_point } => vec!["-d".to_owned(), mount_point.clone()],
            Self::BtrfsResize { mount_point } => vec![
                "filesystem".to_owned(),
                "resize".to_owned(),
                "--".to_owned(),
                "max".to_owned(),
                mount_point.clone(),
            ],
        }
    }
}

/// Result of one local volume node-expansion attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalResizeOutcome {
    /// Plain directory (or unformatted device): nothing to resize.
    Noop,
    /// The filesystem resize command succeeded.
    Resized {
        /// Command that was executed.
        command: LocalResizeCommand,
    },
}

/// Host operations used by local volume expansion (injectable for tests).
pub trait LocalResizeRunner: Send + Sync {
    /// Classifies `path`.
    ///
    /// # Errors
    /// `stat` failures or an unsupported path kind.
    fn path_kind(&self, path: &str) -> Result<LocalPathKind, String>;
    /// Resolves symlinks in `path`.
    ///
    /// # Errors
    /// Any filesystem error.
    fn canonical_path(&self, path: &str) -> Result<String, String>;
    /// Reads `/proc/self/mountinfo`.
    ///
    /// # Errors
    /// Any I/O error.
    fn read_mountinfo(&self) -> Result<String, String>;
    /// Runs `program` with `args`, returning stdout on success.
    ///
    /// # Errors
    /// Spawn failure or a nonzero exit status.
    fn run_command(&self, program: &str, args: &[String]) -> Result<String, String>;
}

/// Production runner using the host filesystem and `std::process::Command`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResizeRunner;

fn metadata_kind(path: &str) -> Result<LocalPathKind, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("stat {path:?}: {e}"))?;
    if meta.is_dir() {
        Ok(LocalPathKind::Directory)
    } else if is_block_device(meta.file_type()) {
        Ok(LocalPathKind::BlockDevice)
    } else {
        Ok(LocalPathKind::Other)
    }
}

#[cfg(unix)]
fn is_block_device(ft: std::fs::FileType) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    ft.is_block_device()
}

#[cfg(not(unix))]
fn is_block_device(_ft: std::fs::FileType) -> bool {
    false
}

/// Default upper bound on filesystem resize/probe subprocess execution
/// (`resize2fs`, `xfs_growfs`, `blkid`).
pub const DEFAULT_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

impl SystemResizeRunner {
    /// Runs `program` with `args`, killing and reaping it if it does not exit
    /// within `timeout`.
    ///
    /// # Errors
    /// Returns an error if spawning, waiting, or running `program` fails, or if
    /// `timeout` elapses before the subprocess exits.
    pub fn run_command_with_timeout(
        program: &str,
        args: &[String],
        timeout: std::time::Duration,
    ) -> Result<String, String> {
        use std::io::Read as _;
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("run {program}: {e}"))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let drain = |name: &str, pipe: Option<Box<dyn std::io::Read + Send>>| {
            std::thread::Builder::new()
                .name(name.to_owned())
                .stack_size(256 * 1024)
                .spawn(move || {
                    let mut buf = Vec::new();
                    if let Some(mut r) = pipe {
                        drop(r.read_to_end(&mut buf));
                    }
                    buf
                })
        };
        let stdout_reader = match drain(
            "resize-stdout",
            stdout_pipe.map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        ) {
            Ok(h) => h,
            Err(e) => {
                drop(child.kill());
                drop(child.wait());
                return Err(format!("spawn stdout reader for {program}: {e}"));
            }
        };
        let stderr_reader = match drain(
            "resize-stderr",
            stderr_pipe.map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        ) {
            Ok(h) => h,
            Err(e) => {
                drop(child.kill());
                drop(child.wait());
                drop(stdout_reader.join());
                return Err(format!("spawn stderr reader for {program}: {e}"));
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
                        return Err(format!(
                            "{program} timed out after {}ms",
                            timeout.as_millis()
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
                    return Err(format!("wait {program}: {e}"));
                }
            }
        };

        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        if status.success() {
            Ok(String::from_utf8_lossy(&stdout).into_owned())
        } else {
            Err(format!(
                "{program} failed ({status}): {}",
                String::from_utf8_lossy(&stderr).trim()
            ))
        }
    }
}

impl LocalResizeRunner for SystemResizeRunner {
    fn path_kind(&self, path: &str) -> Result<LocalPathKind, String> {
        metadata_kind(path)
    }

    fn canonical_path(&self, path: &str) -> Result<String, String> {
        std::fs::canonicalize(path)
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| format!("canonicalize {path:?}: {e}"))
    }

    fn read_mountinfo(&self) -> Result<String, String> {
        std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("read /proc/self/mountinfo: {e}"))
    }

    fn run_command(&self, program: &str, args: &[String]) -> Result<String, String> {
        Self::run_command_with_timeout(program, args, DEFAULT_COMMAND_TIMEOUT)
    }
}

/// One parsed `/proc/self/mountinfo` row (the fields node expansion needs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountEntry {
    /// Mount point (field 5).
    pub mount_point: String,
    /// Filesystem type after the `-` separator.
    pub fs_type: String,
    /// Mount source after the `-` separator.
    pub source: String,
}

pub(crate) fn unescape_mount_field(field: &str) -> String {
    const OCTAL: u8 = 8;
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'\\' {
            let digits = (
                bytes.get(i + 1).copied(),
                bytes.get(i + 2).copied(),
                bytes.get(i + 3).copied(),
            );
            if let (Some(a), Some(b), Some(c)) = digits {
                let octal = |d: u8| d.checked_sub(b'0').filter(|v| *v < OCTAL);
                if let (Some(a), Some(b), Some(c)) = (octal(a), octal(b), octal(c)) {
                    let value = u32::from(a) * 64 + u32::from(b) * 8 + u32::from(c);
                    if let Ok(decoded) = u8::try_from(value) {
                        out.push(decoded);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        out.push(byte);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `mountinfo` lines, skipping malformed rows.
#[must_use]
pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mount_point = left.split_whitespace().nth(4);
        let mut right_fields = right.split_whitespace();
        let (Some(mount_point), Some(fs_type), Some(source)) =
            (mount_point, right_fields.next(), right_fields.next())
        else {
            continue;
        };
        entries.push(MountEntry {
            mount_point: unescape_mount_field(mount_point),
            fs_type: unescape_mount_field(fs_type),
            source: unescape_mount_field(source),
        });
    }
    entries
}

fn normalize_path(path: &str) -> &str {
    if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    }
}

fn find_mountpoint<'a>(entries: &'a [MountEntry], path: &str) -> Option<&'a MountEntry> {
    let want = normalize_path(path);
    entries
        .iter()
        .find(|e| normalize_path(&e.mount_point) == want)
}

fn find_device<'a>(entries: &'a [MountEntry], device: &str) -> Option<&'a MountEntry> {
    let want = normalize_path(device);
    entries.iter().find(|e| normalize_path(&e.source) == want)
}

fn command_for_fs(
    fs_type: &str,
    device: &str,
    mount_point: Option<&str>,
) -> Result<LocalResizeCommand, String> {
    match fs_type {
        "ext2" | "ext3" | "ext4" => Ok(LocalResizeCommand::Resize2fs {
            device: device.to_owned(),
        }),
        "xfs" => {
            let Some(mount_point) = mount_point else {
                return Err(format!(
                    "xfs resize of block device {device} requires a mounted filesystem"
                ));
            };
            Ok(LocalResizeCommand::XfsGrowfs {
                mount_point: mount_point.to_owned(),
            })
        }
        "btrfs" => {
            let Some(mount_point) = mount_point else {
                return Err(format!(
                    "btrfs resize of block device {device} requires a mounted filesystem"
                ));
            };
            Ok(LocalResizeCommand::BtrfsResize {
                mount_point: mount_point.to_owned(),
            })
        }
        other => Err(format!(
            "resize of format {other} is not supported for device {device}"
        )),
    }
}

fn command_for_mounted(entry: &MountEntry) -> Result<Option<LocalResizeCommand>, String> {
    if !entry.source.starts_with("/dev/") {
        // tmpfs, overlay, nfs, ...: not a block-device-backed mount.
        return Ok(None);
    }
    command_for_fs(&entry.fs_type, &entry.source, Some(&entry.mount_point)).map(Some)
}

fn execute(
    command: LocalResizeCommand,
    runner: &dyn LocalResizeRunner,
) -> Result<LocalResizeOutcome, String> {
    let program = command.program();
    let args = command.args();
    runner.run_command(program, &args)?;
    Ok(LocalResizeOutcome::Resized { command })
}

fn resolve_canonical_path(path: &str, runner: &dyn LocalResizeRunner) -> Result<String, String> {
    let canonical = runner.canonical_path(path)?;
    if !canonical.starts_with('/') || canonical.contains('\0') {
        return Err(format!(
            "local volume canonical path {canonical:?} must be an absolute path starting with '/'"
        ));
    }
    Ok(canonical)
}

fn expand_directory(
    path: &str,
    runner: &dyn LocalResizeRunner,
) -> Result<LocalResizeOutcome, String> {
    let canonical = resolve_canonical_path(path, runner)?;
    let entries = parse_mountinfo(&runner.read_mountinfo()?);
    let Some(entry) =
        find_mountpoint(&entries, &canonical).or_else(|| find_mountpoint(&entries, path))
    else {
        // Upstream: directory-based local volumes are a no-op.
        return Ok(LocalResizeOutcome::Noop);
    };
    if !entry.mount_point.starts_with('/') || entry.mount_point.contains('\0') {
        return Err(format!(
            "local volume mount point {:?} must start with '/'",
            entry.mount_point
        ));
    }
    let Some(command) = command_for_mounted(entry)? else {
        return Ok(LocalResizeOutcome::Noop);
    };
    execute(command, runner)
}

fn expand_block_device(
    path: &str,
    runner: &dyn LocalResizeRunner,
) -> Result<LocalResizeOutcome, String> {
    let canonical = resolve_canonical_path(path, runner)?;
    let entries = parse_mountinfo(&runner.read_mountinfo()?);
    if let Some(entry) = find_device(&entries, &canonical).or_else(|| find_device(&entries, path)) {
        if !entry.mount_point.starts_with('/') || entry.mount_point.contains('\0') {
            return Err(format!(
                "local volume mount point {:?} must start with '/'",
                entry.mount_point
            ));
        }
        let command = command_for_fs(&entry.fs_type, &canonical, Some(&entry.mount_point))?;
        return execute(command, runner);
    }
    let args = vec![
        "-p".to_owned(),
        "-s".to_owned(),
        "TYPE".to_owned(),
        "-o".to_owned(),
        "value".to_owned(),
        "--".to_owned(),
        canonical.clone(),
    ];
    let output = runner.run_command("blkid", &args)?;
    let fs_type = output.trim();
    if fs_type.is_empty() {
        // Unformatted device: mkfs will use the whole device.
        return Ok(LocalResizeOutcome::Noop);
    }
    let command = command_for_fs(fs_type, &canonical, None)?;
    execute(command, runner)
}

/// Whether a running pod must poll the live PVC/PV for online expansion of
/// this `local` PV path: only a block device node or a block-device-backed
/// mount point can grow online; a plain host directory is an upstream no-op.
#[must_use]
pub fn local_path_has_online_resize(path: &str) -> bool {
    let runner = SystemResizeRunner;
    match runner.path_kind(path) {
        Ok(LocalPathKind::BlockDevice) => resolve_canonical_path(path, &runner).is_ok(),
        Ok(LocalPathKind::Directory) => {
            let Ok(canonical) = resolve_canonical_path(path, &runner) else {
                return false;
            };
            runner.read_mountinfo().ok().is_some_and(|text| {
                let entries = parse_mountinfo(&text);
                find_mountpoint(&entries, &canonical)
                    .or_else(|| find_mountpoint(&entries, path))
                    .is_some_and(|entry| entry.source.starts_with("/dev/"))
            })
        }
        Ok(LocalPathKind::Other) | Err(_) => false,
    }
}

/// Resolves and runs the node filesystem expansion for the in-tree `local`
/// PV path `path` (upstream `localVolumePlugin.NodeExpand` +
/// `GenericResizeFS`).
///
/// # Errors
/// `stat` / mountinfo failures, an unsupported path kind or filesystem, or
/// the resize command failing.
pub fn expand_local_path(path: &str) -> Result<LocalResizeOutcome, String> {
    expand_local_path_with(path, &SystemResizeRunner)
}

/// [`expand_local_path`] with an injected [`LocalResizeRunner`].
///
/// # Errors
/// Same as [`expand_local_path`].
pub fn expand_local_path_with(
    path: &str,
    runner: &dyn LocalResizeRunner,
) -> Result<LocalResizeOutcome, String> {
    match runner.path_kind(path)? {
        LocalPathKind::Directory => expand_directory(path, runner),
        LocalPathKind::BlockDevice => expand_block_device(path, runner),
        LocalPathKind::Other => Err(format!(
            "local volume path {path:?}: only directory and block device are supported"
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Call {
        program: String,
        args: Vec<String>,
    }

    struct FakeRunner {
        kind: LocalPathKind,
        canonical: String,
        mountinfo: String,
        blkid: String,
        calls: Mutex<Vec<Call>>,
        fail: Option<String>,
    }

    impl FakeRunner {
        fn new(kind: LocalPathKind, mountinfo: &str) -> Self {
            Self {
                kind,
                canonical: "/data/vol".to_owned(),
                mountinfo: mountinfo.to_owned(),
                blkid: String::new(),
                calls: Mutex::new(Vec::new()),
                fail: None,
            }
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().expect("calls").clone()
        }
    }

    impl LocalResizeRunner for FakeRunner {
        fn path_kind(&self, _path: &str) -> Result<LocalPathKind, String> {
            Ok(self.kind)
        }

        fn canonical_path(&self, _path: &str) -> Result<String, String> {
            Ok(self.canonical.clone())
        }

        fn read_mountinfo(&self) -> Result<String, String> {
            Ok(self.mountinfo.clone())
        }

        fn run_command(&self, program: &str, args: &[String]) -> Result<String, String> {
            self.calls.lock().expect("calls").push(Call {
                program: program.to_owned(),
                args: args.to_vec(),
            });
            if program == "blkid" {
                return Ok(self.blkid.clone());
            }
            match &self.fail {
                Some(e) => Err(e.clone()),
                None => Ok(String::new()),
            }
        }
    }

    fn mount_line(mount_point: &str, fs_type: &str, source: &str) -> String {
        format!("36 35 98:0 / {mount_point} rw,relatime - {fs_type} {source} rw")
    }

    #[test]
    fn parses_mountinfo_and_unescapes_octal_fields() {
        let text = "36 35 98:0 / /data\\040vol rw - ext4 /dev/loop0 rw\nmalformed\n\
                    37 35 0:1 / /mnt/tmp rw - tmpfs tmpfs rw\n";
        let entries = parse_mountinfo(text);
        assert_eq!(entries.len(), 2);
        let first = entries.first().expect("first");
        assert_eq!(first.mount_point, "/data vol");
        assert_eq!(first.fs_type, "ext4");
        assert_eq!(first.source, "/dev/loop0");
        assert_eq!(entries.get(1).map(|e| e.source.as_str()), Some("tmpfs"));
    }

    #[test]
    fn mounted_directory_selects_command_by_filesystem() {
        for (fs_type, want_program, want_args) in [
            ("ext4", "resize2fs", vec!["/dev/loop0"]),
            ("ext3", "resize2fs", vec!["/dev/loop0"]),
            ("ext2", "resize2fs", vec!["/dev/loop0"]),
            ("xfs", "xfs_growfs", vec!["-d", "/data/vol"]),
            (
                "btrfs",
                "btrfs",
                vec!["filesystem", "resize", "--", "max", "/data/vol"],
            ),
        ] {
            let runner = FakeRunner::new(
                LocalPathKind::Directory,
                &mount_line("/data/vol", fs_type, "/dev/loop0"),
            );
            let outcome = expand_local_path_with("/data/vol", &runner).expect("resize");
            let LocalResizeOutcome::Resized { command } = outcome else {
                panic!("expected resize for {fs_type}");
            };
            assert_eq!(command.program(), want_program, "{fs_type}");
            assert_eq!(
                runner.calls(),
                vec![Call {
                    program: want_program.to_owned(),
                    args: want_args.into_iter().map(str::to_owned).collect(),
                }],
                "{fs_type}"
            );
        }
    }

    #[test]
    fn plain_and_non_block_directories_are_noops() {
        let runner = FakeRunner::new(LocalPathKind::Directory, "");
        assert_eq!(
            expand_local_path_with("/data/vol", &runner).expect("noop"),
            LocalResizeOutcome::Noop
        );
        assert!(runner.calls().is_empty());

        let tmpfs = FakeRunner::new(
            LocalPathKind::Directory,
            &mount_line("/data/vol", "tmpfs", "tmpfs"),
        );
        assert_eq!(
            expand_local_path_with("/data/vol", &tmpfs).expect("noop"),
            LocalResizeOutcome::Noop
        );
        assert!(tmpfs.calls().is_empty());

        let overlay = FakeRunner::new(
            LocalPathKind::Directory,
            &mount_line("/data/vol", "overlay", "overlay"),
        );
        assert_eq!(
            expand_local_path_with("/data/vol", &overlay).expect("noop"),
            LocalResizeOutcome::Noop
        );
        assert!(overlay.calls().is_empty());
    }

    #[test]
    fn directory_resize_failures_and_unsupported_paths_error() {
        let mut runner = FakeRunner::new(
            LocalPathKind::Directory,
            &mount_line("/data/vol", "ext4", "/dev/loop0"),
        );
        runner.fail = Some("resize2fs failed".to_owned());
        let err = expand_local_path_with("/data/vol", &runner).expect_err("failure");
        assert!(err.contains("resize2fs failed"), "{err}");

        let vfat = FakeRunner::new(
            LocalPathKind::Directory,
            &mount_line("/data/vol", "vfat", "/dev/loop0"),
        );
        let err = expand_local_path_with("/data/vol", &vfat).expect_err("unsupported fs");
        assert!(err.contains("vfat"), "{err}");

        let other = FakeRunner::new(LocalPathKind::Other, "");
        let err = expand_local_path_with("/data/vol", &other).expect_err("other kind");
        assert!(err.contains("only directory and block device"), "{err}");
    }

    #[test]
    fn block_device_path_is_resolved_from_mountinfo_or_blkid() {
        let mounted = FakeRunner::new(
            LocalPathKind::BlockDevice,
            &mount_line("/mnt/disk", "ext4", "/data/vol"),
        );
        let outcome = expand_local_path_with("/data/vol", &mounted).expect("mounted");
        assert_eq!(
            outcome,
            LocalResizeOutcome::Resized {
                command: LocalResizeCommand::Resize2fs {
                    device: "/data/vol".to_owned()
                }
            }
        );

        let mut unmounted = FakeRunner::new(LocalPathKind::BlockDevice, "");
        unmounted.blkid = "ext4\n".to_owned();
        let outcome = expand_local_path_with("/data/vol", &unmounted).expect("blkid ext4");
        assert_eq!(
            outcome,
            LocalResizeOutcome::Resized {
                command: LocalResizeCommand::Resize2fs {
                    device: "/data/vol".to_owned()
                }
            }
        );
        let calls = unmounted.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls.first().map(|c| c.program.as_str()), Some("blkid"));
        assert_eq!(calls.get(1).map(|c| c.program.as_str()), Some("resize2fs"));

        let mut unformatted = FakeRunner::new(LocalPathKind::BlockDevice, "");
        unformatted.blkid = String::new();
        assert_eq!(
            expand_local_path_with("/data/vol", &unformatted).expect("unformatted"),
            LocalResizeOutcome::Noop
        );
        assert_eq!(unformatted.calls().len(), 1, "probe only");

        let mut xfs_unmounted = FakeRunner::new(LocalPathKind::BlockDevice, "");
        xfs_unmounted.blkid = "xfs\n".to_owned();
        let err = expand_local_path_with("/data/vol", &xfs_unmounted).expect_err("xfs mount");
        assert!(err.contains("requires a mounted"), "{err}");
    }

    #[test]
    fn system_runner_classifies_real_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_string_lossy().into_owned();
        assert_eq!(
            SystemResizeRunner.path_kind(&path).expect("kind"),
            LocalPathKind::Directory
        );
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").expect("write");
        assert_eq!(
            SystemResizeRunner
                .path_kind(&file.to_string_lossy())
                .expect("kind"),
            LocalPathKind::Other
        );
        let err = SystemResizeRunner
            .path_kind("/definitely/missing/local-path")
            .expect_err("missing");
        assert!(err.contains("stat"), "{err}");
        assert!(
            !local_path_has_online_resize(&path),
            "a plain host directory needs no online polling"
        );
        assert!(!local_path_has_online_resize(
            "/definitely/missing/local-path"
        ));
    }

    #[test]
    fn exploit_local_resize_fails_closed_on_canonicalize_failure_and_uses_end_of_options() {
        struct BadCanonRunner;
        impl LocalResizeRunner for BadCanonRunner {
            fn path_kind(&self, _path: &str) -> Result<LocalPathKind, String> {
                Ok(LocalPathKind::BlockDevice)
            }
            fn canonical_path(&self, _path: &str) -> Result<String, String> {
                Err("ENOENT".to_owned())
            }
            fn read_mountinfo(&self) -> Result<String, String> {
                Ok(String::new())
            }
            fn run_command(&self, _program: &str, _args: &[String]) -> Result<String, String> {
                Ok("ext4\n".to_owned())
            }
        }
        assert!(
            expand_local_path_with("-f", &BadCanonRunner).is_err(),
            "canonicalize failure must fail closed instead of falling back to raw path"
        );
        let mut rel_runner = FakeRunner::new(LocalPathKind::BlockDevice, "");
        rel_runner.canonical = "-o-evil".to_owned();
        rel_runner.blkid = "ext4\n".to_owned();
        assert!(
            expand_local_path_with("-o-evil", &rel_runner).is_err(),
            "canonical path not starting with '/' must fail closed"
        );
        // Verify blkid uses `--` end-of-options separator before the device path.
        let mut ok_runner = FakeRunner::new(LocalPathKind::BlockDevice, "");
        ok_runner.canonical = "/dev/loop0".to_owned();
        ok_runner.blkid = "ext4\n".to_owned();
        let _ = expand_local_path_with("/dev/loop0", &ok_runner).expect("blkid ext4");
        let calls = ok_runner.calls();
        assert_eq!(
            calls.first().map(|c| c.args.as_slice()),
            Some(
                &[
                    "-p".to_owned(),
                    "-s".to_owned(),
                    "TYPE".to_owned(),
                    "-o".to_owned(),
                    "value".to_owned(),
                    "--".to_owned(),
                    "/dev/loop0".to_owned(),
                ][..]
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_command_with_timeout_kills_hung_subprocess() {
        let start = std::time::Instant::now();
        let err = SystemResizeRunner::run_command_with_timeout(
            "/bin/sh",
            &["-c".to_owned(), "sleep 10".to_owned()],
            std::time::Duration::from_millis(100),
        )
        .expect_err("hung resize subprocess must time out");
        assert!(err.contains("timed out"), "{err}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "timeout must kill hung child promptly, took {:?}",
            start.elapsed()
        );
    }
}
