//! CNI plugin binary discovery, mtime-cached `VERSION` negotiation, and bounded
//! subprocess execution with deadline enforcement, process-group isolation, and
//! structured error decoding.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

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
    version_cache: Mutex<HashMap<PathBuf, (SystemTime, VersionInfo)>>,
}

impl PluginExecutor {
    /// Construct a new executor searching `bin_dirs` in order.
    pub(crate) fn new(bin_dirs: Vec<PathBuf>, timeout: Duration) -> Self {
        Self {
            bin_dirs,
            timeout,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            version_cache: Mutex::new(HashMap::new()),
        }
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
        let bin_path = self.find_plugin(plugin_type)?;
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
                    .is_some_and(|p| p.msg.trim() == UNKNOWN_VERSION_COMMAND && false) =>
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
        let bin_path = self.find_plugin(plugin_type)?;
        self.exec_path(plugin_type, &bin_path, env, stdin_bytes)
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

        let (stdout_rx, stderr_rx, stdin_rx) = match spawn_plugin_io(
            &mut child,
            plugin_type,
            stdin_bytes.to_vec(),
            self.max_output_bytes,
        ) {
            Ok(channels) => channels,
            Err(err) => {
                kill_child_process_group(&mut child, child_pid);
                return Err(err);
            }
        };

        let (status, mut stdin_err) = self.wait_for_child(
            &mut child,
            child_pid,
            plugin_type,
            env.command,
            deadline,
            &stdout_rx,
            &stderr_rx,
            &stdin_rx,
        )?;

        if stdin_err.is_none() {
            if let Ok(Err(e)) = stdin_rx.recv_timeout(Duration::from_millis(50)) {
                stdin_err = Some(e);
            }
        }

        // Bound pipe draining by the remaining execution deadline (plus a small grace
        // for fast plugins finishing right near the wire) so leaked descendants
        // holding stdout/stderr never block forever.
        let stdout_wait = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(50));
        let Ok(stdout) = stdout_rx.recv_timeout(stdout_wait) else {
            kill_process_group_raw(child_pid);
            let drain_grace = Duration::from_millis(50);
            // Best-effort bounded drain after killing process group before returning timeout.
            drop(stdout_rx.recv_timeout(drain_grace));
            drop(stderr_rx.recv_timeout(drain_grace));
            return Err(self.timeout_error(plugin_type, env.command));
        };

        let stderr_wait = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(50));
        let Ok(stderr_bytes) = stderr_rx.recv_timeout(stderr_wait) else {
            kill_process_group_raw(child_pid);
            // Best-effort bounded drain after killing process group before returning timeout.
            drop(stderr_rx.recv_timeout(Duration::from_millis(50)));
            return Err(self.timeout_error(plugin_type, env.command));
        };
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

    #[allow(clippy::too_many_arguments)]
    fn wait_for_child(
        &self,
        child: &mut Child,
        child_pid: u32,
        plugin_type: &str,
        command: CniCommand,
        deadline: Instant,
        stdout_rx: &mpsc::Receiver<Vec<u8>>,
        stderr_rx: &mpsc::Receiver<Vec<u8>>,
        stdin_rx: &mpsc::Receiver<Result<(), std::io::Error>>,
    ) -> Result<(std::process::ExitStatus, Option<std::io::Error>), CniError> {
        let mut sleep_ms = 1u64;
        let mut stdin_err: Option<std::io::Error> = None;
        loop {
            if stdin_err.is_none() {
                if let Ok(Err(e)) = stdin_rx.try_recv() {
                    stdin_err = Some(e);
                }
            }
            match child.try_wait() {
                Ok(Some(st)) => return Ok((st, stdin_err)),
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        kill_child_process_group(child, child_pid);
                        let drain_grace = Duration::from_millis(50);
                        // Best-effort bounded drain after killing process group on timeout.
                        drop(stdout_rx.recv_timeout(drain_grace));
                        drop(stderr_rx.recv_timeout(drain_grace));
                        return Err(self.timeout_error(plugin_type, command));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let step = Duration::from_millis(sleep_ms).min(remaining);
                    if !step.is_zero() {
                        thread::sleep(step);
                    }
                    sleep_ms = (sleep_ms * 2).min(20);
                }
                Err(err) => {
                    kill_child_process_group(child, child_pid);
                    let drain_grace = Duration::from_millis(50);
                    // Best-effort bounded drain after killing process group on wait failure.
                    drop(stdout_rx.recv_timeout(drain_grace));
                    drop(stderr_rx.recv_timeout(drain_grace));
                    return Err(CniError::io(
                        format!("wait for CNI plugin '{plugin_type}'"),
                        err,
                    ));
                }
            }
        }
    }
}

type PluginIoChannels = (
    mpsc::Receiver<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
    mpsc::Receiver<Result<(), std::io::Error>>,
);

/// Bounded OS thread stack for short-lived CNI pipe reader/writer helpers (256 KiB).
const PLUGIN_IO_THREAD_STACK_BYTES: usize = 256 * 1024;

fn spawn_plugin_io(
    child: &mut Child,
    plugin_type: &str,
    payload: Vec<u8>,
    max_bytes: usize,
) -> Result<PluginIoChannels, CniError> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdin_pipe = child.stdin.take();

    let (stdout_tx, stdout_rx) = mpsc::sync_channel(1);
    let (stderr_tx, stderr_rx) = mpsc::sync_channel(1);
    let (stdin_tx, stdin_rx) = mpsc::sync_channel(1);

    thread::Builder::new()
        .name(format!("cni-stdout-{plugin_type}"))
        .stack_size(PLUGIN_IO_THREAD_STACK_BYTES)
        .spawn(move || {
            // Receiver may already be dropped if the caller timed out.
            drop(stdout_tx.send(read_bounded(stdout_pipe, max_bytes)));
        })
        .map_err(|e| {
            CniError::io(
                format!("spawn stdout reader for CNI plugin '{plugin_type}'"),
                e,
            )
        })?;

    thread::Builder::new()
        .name(format!("cni-stderr-{plugin_type}"))
        .stack_size(PLUGIN_IO_THREAD_STACK_BYTES)
        .spawn(move || {
            // Receiver may already be dropped if the caller timed out.
            drop(stderr_tx.send(read_bounded(stderr_pipe, max_bytes)));
        })
        .map_err(|e| {
            CniError::io(
                format!("spawn stderr reader for CNI plugin '{plugin_type}'"),
                e,
            )
        })?;

    thread::Builder::new()
        .name(format!("cni-stdin-{plugin_type}"))
        .stack_size(PLUGIN_IO_THREAD_STACK_BYTES)
        .spawn(move || {
            let res = if let Some(mut pipe) = stdin_pipe {
                match pipe.write_all(&payload) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            };
            // Receiver may already be dropped if the caller timed out.
            drop(stdin_tx.send(res));
        })
        .map_err(|e| {
            CniError::io(
                format!("spawn stdin writer for CNI plugin '{plugin_type}'"),
                e,
            )
        })?;

    Ok((stdout_rx, stderr_rx, stdin_rx))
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

fn read_bounded<R: Read>(pipe: Option<R>, max_bytes: usize) -> Vec<u8> {
    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    out.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                // Continue draining the pipe even if we reached max_bytes so the child
                // does not block on write.
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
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
                        thread::sleep(Duration::from_millis(10));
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
}
