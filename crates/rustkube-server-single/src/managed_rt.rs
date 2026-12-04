//! `--spawn-runtime`: the server supervises its own `rustkube-anchor` →
//! `rustkube-rt` pair (ADR-007 zero-shim runtime) so a single command brings
//! up a complete node with **no** external container runtime.
//!
//! Lifecycle (driven by the binary around [`crate::SingleNodeServer`]):
//!
//! 1. [`ManagedRuntime::spawn`] starts `rustkube-anchor --socket <abstract
//!    name> -- rustkube-rt --anchor <name> --run-dir <socket dir> --launch
//!    <bin>/rustkube-launch --log-root <data-dir>/logs --cgroup-parent <dir>`
//!    in its **own process group** (a terminal `^C` reaches only the server,
//!    which then shuts down in order), with stdout/stderr appended to
//!    `<data-dir>/rustkube-rt.log`.
//! 2. [`ManagedRuntime::wait_ready`] waits until `rt.sock` accepts a
//!    connection (failing fast if the anchor dies).
//! 3. After the kubelet has drained, [`ManagedRuntime::shutdown`] sends
//!    `SIGTERM` to the anchor (rt exits on anchor EOF by contract), escalates
//!    to `SIGKILL` after [`STOP_GRACE`], then writes `cgroup.kill` on the rt
//!    cgroup parent so **no** container process outlives the server, and
//!    removes the now-empty pod/container leaves.

use std::fs::OpenOptions;
use std::io;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::{ManagedRuntime as ManagedRuntimeConfig, RuntimeMode, ServerConfig};
use crate::error::{ServerError, err_config, err_server};

/// `SIGTERM` → `SIGKILL` escalation delay for the anchor.
pub const STOP_GRACE: Duration = Duration::from_secs(10);
/// Default wait for `rt.sock` to accept connections.
pub const READY_TIMEOUT: Duration = Duration::from_secs(15);
/// Supervisor log file under the data dir.
pub const RT_LOG_FILE: &str = "rustkube-rt.log";

/// Binaries the managed runtime needs next to each other.
pub const RUNTIME_BINARIES: [&str; 3] = ["rustkube-anchor", "rustkube-rt", "rustkube-launch"];

/// A running, server-owned `rustkube-anchor` (+ its `rustkube-rt`).
#[derive(Debug)]
pub struct ManagedRuntime {
    anchor: Child,
    socket: PathBuf,
    cgroup_parent: PathBuf,
}

fn resolve_bin_dir(cfg: &ManagedRuntimeConfig) -> Result<PathBuf, ServerError> {
    if let Some(dir) = &cfg.bin_dir {
        return Ok(dir.clone());
    }
    let exe = std::env::current_exe()
        .map_err(|e| err_config(format!("--spawn-runtime: resolve current executable: {e}")))?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| err_config("--spawn-runtime: executable has no parent directory"))
}

/// The `rustkube-anchor` argv (excluding argv\[0\]) for `cfg`; exposed for tests.
///
/// # Errors
/// [`ServerError`] if the runtime mode is not [`RuntimeMode::Rt`] or the
/// socket path has no parent directory.
pub fn anchor_argv(
    config: &ServerConfig,
    managed: &ManagedRuntimeConfig,
    bin_dir: &Path,
    anchor_name: &str,
) -> Result<Vec<String>, ServerError> {
    let RuntimeMode::Rt { socket } = &config.runtime else {
        return Err(err_config(
            "--spawn-runtime requires the rustkube-rt runtime",
        ));
    };
    let run_dir = socket
        .parent()
        .ok_or_else(|| err_config("--runtime-socket has no parent directory"))?;
    if socket.file_name().and_then(|n| n.to_str()) != Some("rt.sock") {
        return Err(err_config(
            "--spawn-runtime: rustkube-rt always serves <run-dir>/rt.sock; --runtime-socket must end in /rt.sock",
        ));
    }
    let disp = |p: &Path| p.to_string_lossy().into_owned();
    Ok(vec![
        "--socket".into(),
        anchor_name.into(),
        "--".into(),
        disp(&bin_dir.join("rustkube-rt")),
        "--anchor".into(),
        anchor_name.into(),
        "--run-dir".into(),
        disp(run_dir),
        "--launch".into(),
        disp(&bin_dir.join("rustkube-launch")),
        "--log-root".into(),
        disp(&config.data_dir.join("logs")),
        "--cgroup-parent".into(),
        disp(&managed.cgroup_parent),
    ])
}

impl ManagedRuntime {
    /// Spawns the anchor (which spawns `rustkube-rt`).
    ///
    /// # Errors
    /// [`ServerError`] when a runtime binary is missing or the spawn fails.
    pub fn spawn(
        config: &ServerConfig,
        managed: &ManagedRuntimeConfig,
    ) -> Result<Self, ServerError> {
        let bin_dir = resolve_bin_dir(managed)?;
        for b in RUNTIME_BINARIES {
            let p = bin_dir.join(b);
            if !p.is_file() {
                return Err(err_config(format!(
                    "--spawn-runtime: {} not found (build it next to rustkube-server-single or pass --runtime-bin-dir)",
                    p.display()
                )));
            }
        }
        let RuntimeMode::Rt { socket } = &config.runtime else {
            return Err(err_config(
                "--spawn-runtime requires the rustkube-rt runtime",
            ));
        };
        let anchor_name = format!("rustkube-anchor-{}", std::process::id());
        let argv = anchor_argv(config, managed, &bin_dir, &anchor_name)?;
        if let Some(run_dir) = socket.parent() {
            crate::pki::ensure_private_dir(run_dir)?;
        }
        crate::pki::ensure_private_dir(&config.data_dir)?;
        let log_path = config.data_dir.join(RT_LOG_FILE);
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| err_server(format!("open {}: {e}", log_path.display())))?;
        let log_err = log
            .try_clone()
            .map_err(|e| err_server(format!("dup {}: {e}", log_path.display())))?;
        let anchor = Command::new(bin_dir.join("rustkube-anchor"))
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(log_err)
            .process_group(0)
            .spawn()
            .map_err(|e| err_server(format!("spawn rustkube-anchor: {e}")))?;
        Ok(Self {
            anchor,
            socket: socket.clone(),
            cgroup_parent: managed.cgroup_parent.clone(),
        })
    }

    /// The anchor's pid.
    #[must_use]
    pub fn anchor_pid(&self) -> u32 {
        self.anchor.id()
    }

    /// Waits until `rt.sock` accepts a connection.
    ///
    /// # Errors
    /// [`ServerError`] when the anchor exits or `timeout` elapses.
    pub async fn wait_ready(&mut self, timeout: Duration) -> Result<(), ServerError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(Some(status)) = self.anchor.try_wait() {
                return Err(err_server(format!(
                    "rustkube-anchor exited during startup ({status}); see <data-dir>/{RT_LOG_FILE}"
                )));
            }
            let probe = probe_rt_socket(&self.socket);
            if probe.is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(err_server(format!(
                    "timed out after {}ms waiting for rustkube-rt at {} (last connect: {})",
                    timeout.as_millis(),
                    self.socket.display(),
                    probe.err().map_or_else(String::new, |e| e.to_string()),
                )));
            }
            // PERF-ALLOW(fast-polling-timer): bounded startup readiness wait
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Stops the anchor (and therefore rt), then kills and removes whatever
    /// is left under the rt cgroup parent. Returns the anchor's exit status
    /// description.
    pub async fn shutdown(self) -> String {
        tokio::task::spawn_blocking(move || self.shutdown_blocking())
            .await
            .unwrap_or_else(|e| format!("shutdown task failed: {e}"))
    }

    fn shutdown_blocking(mut self) -> String {
        let status = if let Ok(Some(s)) = self.anchor.try_wait() {
            format!("already exited ({s})")
        } else {
            if let Some(pid) = i32::try_from(self.anchor.id())
                .ok()
                .and_then(rustix::process::Pid::from_raw)
            {
                let _sent = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            }
            let deadline = Instant::now() + STOP_GRACE;
            loop {
                match self.anchor.try_wait() {
                    Ok(Some(s)) => break format!("{s}"),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => {
                        let _killed = self.anchor.kill();
                        break self
                            .anchor
                            .wait()
                            .map_or_else(|e| format!("wait: {e}"), |s| format!("{s} (SIGKILL)"));
                    }
                }
            }
        };
        reap_cgroup_tree(&self.cgroup_parent);
        status
    }
}

/// One `connect(2)` to rt's `SOCK_SEQPACKET` API socket (closed right away).
fn probe_rt_socket(path: &Path) -> io::Result<()> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(())
}

/// `cgroup.kill` + bottom-up `rmdir` of every leaf below `parent` (the
/// parent itself is kept: it may be shared or pre-delegated).
fn reap_cgroup_tree(parent: &Path) {
    if !parent.join("cgroup.procs").exists() {
        return;
    }
    let _killed = std::fs::write(parent.join("cgroup.kill"), "1");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut dirs = Vec::new();
        collect_dirs(parent, &mut dirs);
        // Deepest first.
        dirs.sort_by_key(|d| core::cmp::Reverse(d.components().count()));
        let mut left = 0usize;
        for d in &dirs {
            if std::fs::remove_dir(d).is_err() {
                left += 1;
            }
        }
        if left == 0 || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn collect_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            let p = e.path();
            collect_dirs(&p, out);
            out.push(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_argv_wires_rt_flags() {
        let mut cfg = ServerConfig::new("/var/lib/rk");
        cfg.runtime = RuntimeMode::Rt {
            socket: PathBuf::from("/run/rk/rt.sock"),
        };
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(PathBuf::from("/opt/rk/bin")),
            cgroup_parent: PathBuf::from("/sys/fs/cgroup/rk"),
        };
        let argv = anchor_argv(&cfg, &managed, Path::new("/opt/rk/bin"), "a1").unwrap();
        assert_eq!(
            argv,
            [
                "--socket",
                "a1",
                "--",
                "/opt/rk/bin/rustkube-rt",
                "--anchor",
                "a1",
                "--run-dir",
                "/run/rk",
                "--launch",
                "/opt/rk/bin/rustkube-launch",
                "--log-root",
                "/var/lib/rk/logs",
                "--cgroup-parent",
                "/sys/fs/cgroup/rk",
            ]
        );
        cfg.runtime = RuntimeMode::Rt {
            socket: PathBuf::from("/run/rk/other.sock"),
        };
        assert!(anchor_argv(&cfg, &managed, Path::new("/b"), "a1").is_err());
        cfg.runtime = RuntimeMode::Fake;
        assert!(anchor_argv(&cfg, &managed, Path::new("/b"), "a1").is_err());
    }

    #[test]
    fn probe_rt_socket_requires_a_seqpacket_listener() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rt.sock");
        assert!(probe_rt_socket(&path).is_err());
        // A stream listener (wrong socket type) is not rt.
        let stream = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(probe_rt_socket(&path).is_err());
        drop(stream);
        std::fs::remove_file(&path).unwrap();
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let l = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&l, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        rustix::net::listen(&l, 4).unwrap();
        probe_rt_socket(&path).unwrap();
    }

    #[test]
    fn reap_cgroup_tree_ignores_non_cgroup_dirs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        reap_cgroup_tree(dir.path());
        // No `cgroup.procs`: nothing touched.
        assert!(dir.path().join("a/b").is_dir());
    }
}
