//! CNI plugin binary discovery, mtime-cached `VERSION` negotiation, and bounded
//! subprocess execution with deadline enforcement and structured error decoding.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::config::validate_plugin_type;
use crate::error::{CniError, CniErrorKind, CniPluginError, ERR_IO_FAILURE};
use crate::types::{CniCommand, VersionInfo};

/// Default CNI plugin binary search directory.
pub const DEFAULT_BIN_DIR: &str = "/opt/cni/bin";
/// Default per-plugin invocation timeout (30 seconds).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cap on captured stdout/stderr bytes per plugin invocation (4 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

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
        Self { command, container_id: None, netns: None, ifname: None, cni_args: None }
    }
}

/// Output captured from a successful CNI plugin execution.
#[derive(Clone, Debug)]
pub(crate) struct ExecOutput {
    pub(crate) stdout: Vec<u8>,
}

/// Executes CNI plugin binaries with timeouts, output bounds, and mtime-keyed `VERSION` cache.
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
    pub(crate) fn find_plugin(&self, plugin_type: &str) -> Result<PathBuf, CniError> {
        validate_plugin_type(plugin_type)?;
        for dir in &self.bin_dirs {
            let candidate = dir.join(plugin_type);
            if let Ok(meta) = fs::metadata(&candidate)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111 != 0)
            {
                return Ok(candidate);
            }
        }
        Err(CniError::new(CniErrorKind::PluginNotFound {
            plugin: plugin_type.to_string(),
            searched: self.bin_dirs.clone(),
        }))
    }

    /// Query (and mtime-cache) a plugin's supported CNI specification versions via `VERSION`.
    pub(crate) fn query_version(&self, plugin_type: &str) -> Result<VersionInfo, CniError> {
        let bin_path = self.find_plugin(plugin_type)?;
        let mtime = fs::metadata(&bin_path)
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);

        if let Ok(cache) = self.version_cache.lock()
            && let Some((cached_mtime, info)) = cache.get(&bin_path)
            && *cached_mtime == mtime
        {
            return Ok(info.clone());
        }

        let env = ExecEnv::for_command(CniCommand::Version);
        let output = self.exec_path(plugin_type, &bin_path, &env, b"")?;
        let info: VersionInfo = serde_json::from_slice(&output.stdout).map_err(|e| {
            CniError::json(format!("decode CNI VERSION output from '{plugin_type}'"), e)
        })?;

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
        let cni_path = self
            .bin_dirs
            .iter()
            .map(|p| p.to_string_lossy())
            .collect::<Vec<_>>()
            .join(":");

        let mut cmd = Command::new(bin_path);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.env("CNI_COMMAND", env.command.as_str());
        cmd.env("CNI_PATH", &cni_path);

        match env.container_id {
            Some(v) => {
                cmd.env("CNI_CONTAINERID", v);
            }
            None => {
                cmd.env_remove("CNI_CONTAINERID");
            }
        }
        match env.netns {
            Some(v) => {
                cmd.env("CNI_NETNS", v);
            }
            None => {
                cmd.env_remove("CNI_NETNS");
            }
        }
        match env.ifname {
            Some(v) => {
                cmd.env("CNI_IFNAME", v);
            }
            None => {
                cmd.env_remove("CNI_IFNAME");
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

        let mut child = cmd.spawn().map_err(|e| {
            CniError::io(
                format!("spawn CNI plugin '{}' ({})", plugin_type, bin_path.display()),
                e,
            )
        })?;

        let max_bytes = self.max_output_bytes;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        // Drain stdout and stderr concurrently so a verbose plugin never deadlocks on full pipes.
        let stdout_reader = thread::spawn(move || read_bounded(stdout_pipe, max_bytes));
        let stderr_reader = thread::spawn(move || read_bounded(stderr_pipe, max_bytes));

        if let Some(mut stdin_pipe) = child.stdin.take() {
            // Ignore BrokenPipe: plugins like `VERSION` may exit before reading stdin.
            if let Err(err) = stdin_pipe.write_all(stdin_bytes)
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(CniError::io(format!("write stdin to CNI plugin '{plugin_type}'"), err));
            }
            drop(stdin_pipe);
        }

        // Wait with deadline enforcement.
        let deadline = Instant::now() + self.timeout;
        let mut sleep_ms = 1u64;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_reader.join();
                        let _ = stderr_reader.join();
                        return Err(CniError::new(CniErrorKind::PluginTimeout {
                            plugin: plugin_type.to_string(),
                            command: env.command.as_str().to_string(),
                            timeout_ms: self.timeout.as_millis() as u64,
                        }));
                    }
                    thread::sleep(Duration::from_millis(sleep_ms));
                    sleep_ms = (sleep_ms * 2).min(20);
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(CniError::io(format!("wait for CNI plugin '{plugin_type}'"), err));
                }
            }
        };

        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr_bytes = stderr_reader.join().unwrap_or_default();
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

        if !status.success() {
            let mut plugin_err = match serde_json::from_slice::<CniPluginError>(&stdout) {
                Ok(parsed) => parsed,
                Err(_) => {
                    let stdout_str = String::from_utf8_lossy(&stdout).trim().to_string();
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
            plugin_err.command = env.command.as_str().to_string();
            plugin_err.exit_code = status.code();
            plugin_err.stderr = stderr;
            return Err(CniError::new(CniErrorKind::PluginFailed(plugin_err)));
        }

        Ok(ExecOutput { stdout })
    }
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
