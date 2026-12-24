//! CNI plugin binary discovery, mtime-cached `VERSION` negotiation, and bounded
//! subprocess execution with deadline enforcement, process-group isolation, and
//! structured error decoding.

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::OFlags;
use rustix::process::{Pid, PidfdFlags};

use crate::config::validate_plugin_type;
use crate::error::{CniError, CniErrorKind, CniPluginError, ERR_IO_FAILURE};
use crate::types::{CniCommand, VersionInfo};

/// The failure of a plugin that predates `VERSION` (upstream `skel`), read as
/// "supports 0.1.0 only" like upstream `invoke.GetVersionInfo` (F-280).
pub(crate) const UNKNOWN_VERSION_COMMAND: &str = "unknown CNI_COMMAND: VERSION";

/// Default CNI plugin binary search directory.
pub(crate) const DEFAULT_BIN_DIR: &str = "/opt/cni/bin";
/// Default per-plugin invocation timeout (30 seconds).
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cap on captured stdout/stderr bytes per plugin invocation (4 MiB).
pub(crate) const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Environment parameters passed to a CNI plugin subprocess.
#[derive(Clone, Debug)]
pub(crate) struct ExecEnv<'a> {
    pub(crate) command: CniCommand,
    pub(crate) container_id: Option<&'a str>,
    pub(crate) netns: Option<&'a str>,
    pub(crate) ifname: Option<&'a str>,
    pub(crate) cni_args: Option<&'a str>,
}

impl ExecEnv<'_> {
    pub(crate) const fn for_command(command: CniCommand) -> Self {
        Self {
            command,
            container_id: None,
            netns: None,
            ifname: None,
            cni_args: None,
        }
    }
}

/// Output captured from a successful CNI plugin execution.
#[derive(Clone, Debug)]
pub(crate) struct ExecOutput {
    pub(crate) stdout: Vec<u8>,
}

/// Executes CNI plugin binaries with deadlines, process-group cleanup, output bounds,
/// and mtime-keyed `VERSION` cache.
#[derive(Debug)]
pub(crate) struct PluginExecutor {
    bin_dirs: Vec<PathBuf>,
    timeout: Duration,
    max_output_bytes: usize,
    builtin_plugins: bool,
    version_cache: Mutex<HashMap<PathBuf, (SystemTime, VersionInfo)>>,
}

impl PluginExecutor {
    /// Construct a new executor searching `bin_dirs` in order.
    pub(crate) fn new(bin_dirs: Vec<PathBuf>, timeout: Duration) -> Self {
        Self {
            bin_dirs,
            timeout,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            builtin_plugins: false,
            version_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Enable or disable pure-Rust in-process built-in plugin fallback.
    pub(crate) const fn with_builtin_plugins(mut self, enabled: bool) -> Self {
        self.builtin_plugins = enabled;
        self
    }

    /// Resolve a CNI plugin binary dynamically at invocation time so late-installed
    /// plugins from DaemonSets (Cilium, Calico, Flannel) are discovered without restart.
    ///
    /// Requires all configured `bin_dirs` to be absolute paths without interior NUL bytes.
    pub(crate) fn find_plugin(&self, plugin_type: &str) -> Result<PathBuf, CniError> {
        validate_plugin_type(plugin_type)?;
        for dir in &self.bin_dirs {
            if !dir.is_absolute() {
                return Err(CniError::invalid_config(format!(
                    "CNI bin_dir must be an absolute path: '{}'",
                    dir.display()
                )));
            }
            if dir.as_os_str().as_bytes().contains(&0) {
                return Err(CniError::invalid_config(format!(
                    "CNI bin_dir contains interior NUL byte: '{}'",
                    dir.display()
                )));
            }
        }
        for dir in &self.bin_dirs {
            let candidate = dir.join(plugin_type);
            if let Ok(meta) = fs::metadata(&candidate) {
                if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                    return Ok(candidate);
                }
            }
        }
        Err(CniError::new(CniErrorKind::PluginNotFound {
            plugin: plugin_type.to_string(),
            searched: self.bin_dirs.clone(),
        }))
    }

    /// Query (and mtime-cache) a plugin's supported CNI specification versions via `VERSION`.
    ///
    /// # Errors
    /// The plugin is missing, failed (other than [`UNKNOWN_VERSION_COMMAND`])
    /// or printed no valid `VERSION` object.
    pub(crate) fn query_version(&self, plugin_type: &str) -> Result<VersionInfo, CniError> {
        let bin_path = match self.find_plugin(plugin_type) {
            Ok(p) => p,
            Err(err)
                if self.builtin_plugins
                    && matches!(err.kind(), CniErrorKind::PluginNotFound { .. })
                    && crate::builtin::supports_builtin(plugin_type) =>
            {
                return Ok(crate::builtin::builtin_version_info());
            }
            Err(err) => return Err(err),
        };
        let mtime = fs::metadata(&bin_path)
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);

        if let Ok(cache) = self.version_cache.lock() {
            if let Some((cached_mtime, info)) = cache.get(&bin_path) {
                if *cached_mtime == mtime {
                    return Ok(info.clone());
                }
            }
        }

        let env = ExecEnv::for_command(CniCommand::Version);
        // Send `{}` on VERSION stdin so plugins that JSON-decode stdin work cleanly,
        // while plugins that exit immediately without reading stdin ignore it (BrokenPipe).
        let info = match self.exec_path(plugin_type, &bin_path, &env, b"{}") {
            Ok(output) => serde_json::from_slice(&output.stdout).map_err(|e| {
                CniError::json(format!("decode CNI VERSION output from '{plugin_type}'"), e)
            })?,
            // F-280: a plugin older than the `VERSION` command speaks only
            // 0.1.0 (upstream `invoke.GetVersionInfo`).
            Err(e)
                if e.plugin_error()
                    .is_some_and(|p| p.msg.trim() == UNKNOWN_VERSION_COMMAND) =>
            {
                VersionInfo {
                    cni_version: "0.1.0".to_owned(),
                    supported_versions: vec!["0.1.0".to_owned()],
                }
            }
            Err(e) => return Err(e),
        };

        if let Ok(mut cache) = self.version_cache.lock() {
            cache.insert(bin_path, (mtime, info.clone()));
        }

        Ok(info)
    }

    /// Execute `plugin_type` with the given environment and stdin payload.
    pub(crate) fn exec(
        &self,
        plugin_type: &str,
        env: &ExecEnv<'_>,
        stdin_bytes: &[u8],
    ) -> Result<ExecOutput, CniError> {
        validate_exec_env(env)?;
        match self.find_plugin(plugin_type) {
            Ok(bin_path) => self.exec_path(plugin_type, &bin_path, env, stdin_bytes),
            Err(err)
                if self.builtin_plugins
                    && matches!(err.kind(), CniErrorKind::PluginNotFound { .. })
                    && crate::builtin::supports_builtin(plugin_type) =>
            {
                crate::builtin::exec_builtin(plugin_type, env, stdin_bytes, &self.bin_dirs)
            }
            Err(err) => Err(err),
        }
    }

    fn exec_path(
        &self,
        plugin_type: &str,
        bin_path: &PathBuf,
        env: &ExecEnv<'_>,
        stdin_bytes: &[u8],
    ) -> Result<ExecOutput, CniError> {
        validate_exec_env(env)?;
        let mut cmd = self.build_plugin_command(bin_path, env)?;

        // Start the execution deadline BEFORE spawning and writing stdin so a
        // stalled plugin receiving a >64 KiB config payload can never hang.
        let deadline = Instant::now() + self.timeout;
        let mut child = cmd.spawn().map_err(|e| {
            CniError::io(
                format!(
                    "spawn CNI plugin '{}' ({})",
                    plugin_type,
                    bin_path.display()
                ),
                e,
            )
        })?;
        let child_pid = child.id();

        let (status, stdout, stderr_bytes, stdin_err) = self.drive_plugin_io(
            &mut child,
            child_pid,
            plugin_type,
            env.command,
            stdin_bytes,
            deadline,
        )?;
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

        if !status.success() {
            return Err(decode_plugin_failure(
                plugin_type,
                env.command,
                status,
                &stdout,
                stderr,
            ));
        }

        if let Some(err) = stdin_err {
            return Err(CniError::io(
                format!("write stdin to CNI plugin '{plugin_type}'"),
                err,
            ));
        }

        Ok(ExecOutput { stdout })
    }

    fn timeout_error(&self, plugin_type: &str, command: CniCommand) -> CniError {
        CniError::new(CniErrorKind::PluginTimeout {
            plugin: plugin_type.to_string(),
            command: command.as_str().to_string(),
            timeout_ms: u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX),
        })
    }

    fn build_plugin_command(
        &self,
        bin_path: &PathBuf,
        env: &ExecEnv<'_>,
    ) -> Result<Command, CniError> {
        let cni_path = self
            .bin_dirs
            .iter()
            .map(|p| p.to_string_lossy())
            .collect::<Vec<_>>()
            .join(":");
        if cni_path.contains('\0') {
            return Err(CniError::invalid_config(
                "CNI_PATH must not contain interior NUL bytes",
            ));
        }

        let mut cmd = Command::new(bin_path);
        // Isolate the plugin in its own process group so timeout kills the entire
        // subprocess tree (including delegated IPAM / helper processes).
        cmd.process_group(0);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.env("CNI_COMMAND", env.command.as_str());
        cmd.env("CNI_PATH", &cni_path);

        for (key, val) in [
            ("CNI_CONTAINERID", env.container_id),
            ("CNI_NETNS", env.netns),
            ("CNI_IFNAME", env.ifname),
        ] {
            match val {
                Some(v) => {
                    cmd.env(key, v);
                }
                None => {
                    cmd.env_remove(key);
                }
            }
        }
        match env.cni_args {
            Some(v) if !v.is_empty() => {
                cmd.env("CNI_ARGS", v);
            }
            _ => {
                cmd.env_remove("CNI_ARGS");
            }
        }
        Ok(cmd)
    }

    /// Multiplexes plugin stdin/stdout/stderr pipes and child exit notification on
    /// the calling thread with a single non-blocking `rustix::event::poll()` loop
    /// (zero helper OS threads), enforcing `deadline` and output byte caps.
    #[allow(clippy::too_many_lines)]
    fn drive_plugin_io(
        &self,
        child: &mut Child,
        child_pid: u32,
        plugin_type: &str,
        command: CniCommand,
        stdin_bytes: &[u8],
        deadline: Instant,
    ) -> Result<PluginIoResult, CniError> {
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let mut stdin_pipe = if stdin_bytes.is_empty() {
            drop(child.stdin.take());
            None
        } else {
            child.stdin.take()
        };

        let nonblock_res = (|| -> std::io::Result<()> {
            if let Some(ref p) = stdout_pipe {
                set_nonblocking(p.as_fd())?;
            }
            if let Some(ref p) = stderr_pipe {
                set_nonblocking(p.as_fd())?;
            }
            if let Some(ref p) = stdin_pipe {
                set_nonblocking(p.as_fd())?;
            }
            Ok(())
        })();
        if let Err(err) = nonblock_res {
            kill_child_process_group(child, child_pid);
            return Err(CniError::io(
                format!("configure non-blocking pipes for CNI plugin '{plugin_type}'"),
                err,
            ));
        }

        let pidfd = rustix::process::pidfd_open(Pid::from_child(child), PidfdFlags::empty()).ok();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut stdin_off = 0usize;
        let mut stdin_err: Option<std::io::Error> = None;
        let mut child_exited = false;
        let mut exit_status: Option<std::process::ExitStatus> = None;
        let mut scratch = [0u8; 4096];

        loop {
            if stdin_pipe.is_some() && stdin_off >= stdin_bytes.len() {
                stdin_pipe = None;
            }
            if (child_exited || exit_status.is_some())
                && stdout_pipe.is_none()
                && stderr_pipe.is_none()
            {
                drop(stdin_pipe);
                break;
            }

            let now = Instant::now();
            if now >= deadline {
                if exit_status.is_none() {
                    kill_child_process_group(child, child_pid);
                } else {
                    kill_process_group_raw(child_pid);
                }
                return Err(self.timeout_error(plugin_type, command));
            }

            let mut wait = deadline.saturating_duration_since(now);
            if !child_exited && exit_status.is_none() && pidfd.is_none() {
                wait = wait.min(Duration::from_millis(5));
            }
            let ts = duration_to_timespec(wait);

            let (stdout_revents, stderr_revents, stdin_revents, pidfd_revents) = {
                let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(4);
                let stdout_idx = stdout_pipe.as_ref().map(|p| {
                    let i = fds.len();
                    fds.push(PollFd::new(p, PollFlags::IN));
                    i
                });
                let stderr_idx = stderr_pipe.as_ref().map(|p| {
                    let i = fds.len();
                    fds.push(PollFd::new(p, PollFlags::IN));
                    i
                });
                let stdin_idx = stdin_pipe.as_ref().map(|p| {
                    let i = fds.len();
                    fds.push(PollFd::new(p, PollFlags::OUT));
                    i
                });
                let pidfd_idx = if !child_exited && exit_status.is_none() {
                    pidfd.as_ref().map(|fd| {
                        let i = fds.len();
                        fds.push(PollFd::new(fd, PollFlags::IN));
                        i
                    })
                } else {
                    None
                };

                match rustix::event::poll(&mut fds, Some(&ts)) {
                    Ok(_) => (
                        stdout_idx
                            .and_then(|i| fds.get(i))
                            .map_or(PollFlags::empty(), PollFd::revents),
                        stderr_idx
                            .and_then(|i| fds.get(i))
                            .map_or(PollFlags::empty(), PollFd::revents),
                        stdin_idx
                            .and_then(|i| fds.get(i))
                            .map_or(PollFlags::empty(), PollFd::revents),
                        pidfd_idx
                            .and_then(|i| fds.get(i))
                            .map_or(PollFlags::empty(), PollFd::revents),
                    ),
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(err) => {
                        if exit_status.is_none() {
                            kill_child_process_group(child, child_pid);
                        } else {
                            kill_process_group_raw(child_pid);
                        }
                        return Err(CniError::io(
                            format!("poll I/O for CNI plugin '{plugin_type}'"),
                            std::io::Error::from(err),
                        ));
                    }
                }
            };

            let read_ready = PollFlags::IN | PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL;
            if stdout_revents.intersects(read_ready) {
                drain_nonblocking_bounded(
                    &mut stdout_pipe,
                    &mut stdout,
                    self.max_output_bytes,
                    &mut scratch,
                );
            }
            if stderr_revents.intersects(read_ready) {
                drain_nonblocking_bounded(
                    &mut stderr_pipe,
                    &mut stderr,
                    self.max_output_bytes,
                    &mut scratch,
                );
            }

            let write_ready = PollFlags::OUT | PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL;
            if stdin_revents.intersects(write_ready) {
                write_nonblocking_stdin(
                    &mut stdin_pipe,
                    stdin_bytes,
                    &mut stdin_off,
                    &mut stdin_err,
                );
            }

            if pidfd_revents.intersects(read_ready) {
                child_exited = true;
                // In Linux `do_exit`, `exit_files` runs before `exit_notify` wakes pidfd,
                // so any pipe not held by a leaked descendant is already at EOF now.
                drain_nonblocking_bounded(
                    &mut stdout_pipe,
                    &mut stdout,
                    self.max_output_bytes,
                    &mut scratch,
                );
                drain_nonblocking_bounded(
                    &mut stderr_pipe,
                    &mut stderr,
                    self.max_output_bytes,
                    &mut scratch,
                );
            } else if pidfd.is_none() && exit_status.is_none() {
                match child.try_wait() {
                    Ok(Some(st)) => {
                        exit_status = Some(st);
                        drain_nonblocking_bounded(
                            &mut stdout_pipe,
                            &mut stdout,
                            self.max_output_bytes,
                            &mut scratch,
                        );
                        drain_nonblocking_bounded(
                            &mut stderr_pipe,
                            &mut stderr,
                            self.max_output_bytes,
                            &mut scratch,
                        );
                    }
                    Ok(None) => {}
                    Err(err) => {
                        kill_child_process_group(child, child_pid);
                        return Err(CniError::io(
                            format!("wait for CNI plugin '{plugin_type}'"),
                            err,
                        ));
                    }
                }
            }
        }

        let status = match exit_status {
            Some(st) => st,
            None => match child.wait() {
                Ok(st) => st,
                Err(err) => {
                    kill_child_process_group(child, child_pid);
                    return Err(CniError::io(
                        format!("wait for CNI plugin '{plugin_type}'"),
                        err,
                    ));
                }
            },
        };

        Ok((status, stdout, stderr, stdin_err))
    }
}

type PluginIoResult = (
    std::process::ExitStatus,
    Vec<u8>,
    Vec<u8>,
    Option<std::io::Error>,
);

fn set_nonblocking(fd: BorrowedFd<'_>) -> std::io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(fd).map_err(std::io::Error::from)?;
    rustix::fs::fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(std::io::Error::from)?;
    Ok(())
}

fn duration_to_timespec(d: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(d.subsec_nanos()),
    }
}

fn drain_nonblocking_bounded<R: Read>(
    pipe: &mut Option<R>,
    out: &mut Vec<u8>,
    max_bytes: usize,
    scratch: &mut [u8; 4096],
) {
    let Some(reader) = pipe.as_mut() else {
        return;
    };
    loop {
        match reader.read(scratch) {
            Ok(0) => {
                *pipe = None;
                break;
            }
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    if let Some(slice) = scratch.get(..n.min(remaining)) {
                        out.extend_from_slice(slice);
                    }
                }
                // Continue draining even past `max_bytes` so the child never blocks on write.
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => {
                *pipe = None;
                break;
            }
        }
    }
}

fn write_nonblocking_stdin<W: Write>(
    pipe: &mut Option<W>,
    payload: &[u8],
    offset: &mut usize,
    stdin_err: &mut Option<std::io::Error>,
) {
    let Some(writer) = pipe.as_mut() else {
        return;
    };
    while *offset < payload.len() {
        let Some(rest) = payload.get(*offset..) else {
            *pipe = None;
            return;
        };
        match writer.write(rest) {
            Ok(0) => {
                *pipe = None;
                return;
            }
            Ok(n) => {
                *offset = offset.saturating_add(n);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return,
            Err(e) if e.kind() == ErrorKind::BrokenPipe => {
                *pipe = None;
                return;
            }
            Err(e) => {
                if stdin_err.is_none() {
                    *stdin_err = Some(e);
                }
                *pipe = None;
                return;
            }
        }
    }
    *pipe = None;
}

fn decode_plugin_failure(
    plugin_type: &str,
    command: CniCommand,
    status: std::process::ExitStatus,
    stdout: &[u8],
    stderr: String,
) -> CniError {
    let mut plugin_err = match serde_json::from_slice::<CniPluginError>(stdout) {
        Ok(parsed) => parsed,
        Err(_) => {
            let stdout_str = String::from_utf8_lossy(stdout).trim().to_string();
            let msg = if !stdout_str.is_empty() {
                stdout_str
            } else if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                format!("plugin exited with status {status}")
            };
            CniPluginError {
                cni_version: None,
                code: ERR_IO_FAILURE,
                msg,
                details: String::new(),
                plugin: String::new(),
                command: String::new(),
                exit_code: None,
                stderr: String::new(),
            }
        }
    };
    plugin_err.plugin = plugin_type.to_string();
    plugin_err.command = command.as_str().to_string();
    plugin_err.exit_code = status.code();
    plugin_err.stderr = stderr;
    CniError::new(CniErrorKind::PluginFailed(plugin_err))
}

fn validate_exec_env(env: &ExecEnv<'_>) -> Result<(), CniError> {
    if let Some(v) = env.container_id {
        if v.contains('\0') {
            return Err(CniError::invalid_config(
                "CNI_CONTAINERID must not contain interior NUL bytes",
            ));
        }
    }
    if let Some(v) = env.netns {
        if v.contains('\0') {
            return Err(CniError::invalid_config(
                "CNI_NETNS must not contain interior NUL bytes",
            ));
        }
    }
    if let Some(v) = env.ifname {
        if v.contains('\0') {
            return Err(CniError::invalid_config(
                "CNI_IFNAME must not contain interior NUL bytes",
            ));
        }
    }
    if let Some(v) = env.cni_args {
        if v.contains('\0') {
            return Err(CniError::invalid_config(
                "CNI_ARGS must not contain interior NUL bytes",
            ));
        }
    }
    Ok(())
}

fn kill_process_group_raw(pgid_u32: u32) {
    if let Ok(raw) = i32::try_from(pgid_u32) {
        if let Some(pid) = rustix::process::Pid::from_raw(raw) {
            // Best-effort SIGKILL to process group (ESRCH expected if already exited).
            #[allow(clippy::let_underscore_must_use)]
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

fn kill_child_process_group(child: &mut Child, child_pid: u32) {
    // Kill the entire process group BEFORE reaping `child` so `child_pid` cannot be recycled.
    kill_process_group_raw(child_pid);
    // Best-effort kill and reap (child may already have exited via pgroup SIGKILL).
    drop(child.kill());
    drop(child.wait());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::UNIX_EPOCH;

    fn temp_bin_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rk-cni-exec-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    fn rejects_relative_bin_dir_and_interior_nuls() {
        let exec = PluginExecutor::new(vec![PathBuf::from("relative/bin")], Duration::from_secs(5));
        let err = exec.find_plugin("bridge").unwrap_err();
        assert!(matches!(err.kind(), CniErrorKind::InvalidConfig { .. }));

        let dir = temp_bin_dir("nul");
        let exec_abs = PluginExecutor::new(vec![dir.clone()], Duration::from_secs(5));
        let env = ExecEnv {
            command: CniCommand::Add,
            container_id: Some("abc\0def"),
            netns: Some("/run/netns/x"),
            ifname: Some("eth0"),
            cni_args: None,
        };
        let err = exec_abs.exec("bridge", &env, b"{}").unwrap_err();
        assert!(matches!(err.kind(), CniErrorKind::InvalidConfig { .. }));

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn stalled_plugin_with_large_stdin_and_background_child_times_out_cleanly() {
        let dir = temp_bin_dir("timeout");
        // Plugin sleeps without reading stdin and spawns a background child inheriting pipes.
        write_script(
            &dir.join("stall-plugin"),
            "#!/usr/bin/env bash\nsleep 30 &\nsleep 30\n",
        );

        let exec = PluginExecutor::new(vec![dir.clone()], Duration::from_millis(200));
        let env = ExecEnv::for_command(CniCommand::Add);
        // >128 KiB payload exceeds standard 64 KiB Linux pipe buffer.
        let large_stdin = vec![b' '; 131_072];

        let start = Instant::now();
        let err = exec.exec("stall-plugin", &env, &large_stdin).unwrap_err();
        let elapsed = start.elapsed();

        assert!(
            matches!(err.kind(), CniErrorKind::PluginTimeout { .. }),
            "expected PluginTimeout, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout must not hang on >64KiB stdin or inherited pipes (took {elapsed:?})"
        );

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn leaked_descendant_holding_stderr_open_after_exit_returns_timeout_and_kills_pgroup() {
        let dir = temp_bin_dir("stderr-timeout");
        let pid_file = dir.join("descendant.pid");
        // Plugin writes valid JSON to stdout and exits 0 immediately, while spawning
        // a background descendant that closes stdin/stdout but keeps stderr open.
        write_script(
            &dir.join("leak-stderr-plugin"),
            &format!(
                "#!/usr/bin/env bash\n\
                 printf '{{\"cniVersion\":\"1.1.0\"}}'\n\
                 sleep 30 </dev/null >/dev/null &\n\
                 printf '%s' \"$!\" > \"{}\"\n\
                 exit 0\n",
                pid_file.display()
            ),
        );

        let exec = PluginExecutor::new(vec![dir.clone()], Duration::from_millis(200));
        let env = ExecEnv::for_command(CniCommand::Add);

        let start = Instant::now();
        let err = exec.exec("leak-stderr-plugin", &env, b"{}").unwrap_err();
        let elapsed = start.elapsed();

        assert!(
            matches!(err.kind(), CniErrorKind::PluginTimeout { .. }),
            "expected PluginTimeout when leaked descendant holds stderr open, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "stderr drain timeout must not hang (took {elapsed:?})"
        );

        // Verify the leaked descendant process group was killed.
        if let Ok(pid_str) = fs::read_to_string(&pid_file) {
            if let Ok(raw_pid) = pid_str.trim().parse::<i32>() {
                if let Some(pid) = rustix::process::Pid::from_raw(raw_pid) {
                    // Wait briefly for kernel process teardown after SIGKILL.
                    let mut alive = true;
                    for _ in 0..20 {
                        if rustix::process::test_kill_process(pid).is_err() {
                            alive = false;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    assert!(
                        !alive,
                        "leaked descendant pid {raw_pid} holding stderr must be killed on timeout"
                    );
                }
            }
        }

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn early_exit_epipe_and_large_output_truncation_do_not_deadlock() {
        let dir = temp_bin_dir("epipe-trunc");
        // Exits immediately without reading stdin (triggers EPIPE on large stdin).
        write_script(
            &dir.join("early-exit"),
            "#!/usr/bin/env bash\nprintf '{\"ok\":true}'\nexit 0\n",
        );
        // Writes 64 KiB to stdout (> small max_output_bytes cap) without blocking.
        write_script(
            &dir.join("loud-plugin"),
            "#!/usr/bin/env bash\nhead -c 65536 /dev/zero | tr '\\0' 'x'\nexit 0\n",
        );

        let mut exec = PluginExecutor::new(vec![dir.clone()], Duration::from_secs(5));
        let env = ExecEnv::for_command(CniCommand::Version);
        let large_stdin = vec![b' '; 131_072];
        let out = exec
            .exec("early-exit", &env, &large_stdin)
            .expect("EPIPE on early exit must be ignored");
        assert_eq!(out.stdout, br#"{"ok":true}"#);

        exec.max_output_bytes = 1024;
        let out = exec
            .exec("loud-plugin", &env, b"{}")
            .expect("oversized stdout must drain and truncate cleanly");
        assert_eq!(out.stdout.len(), 1024);
        assert!(out.stdout.iter().all(|&b| b == b'x'));

        drop(fs::remove_dir_all(&dir));
    }
}
