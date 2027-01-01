//! `rustkube agent cri-service`: the opt-in CRI v1 socket in a process of its
//! own, so it keeps answering while the agent (the kubelet) is stopped.
//!
//! It serves the `rustkube-rt` and the image store of the agent with the same
//! `--data-dir`, under the socket policy of [`super::cri_server`]: off unless
//! started, `0600` and root-only by default, read-only unless
//! `--cri-socket-rw`. It owns none of the agent's state: no data-dir lock, no
//! pull records, no pod networking.

use std::path::PathBuf;
use std::sync::Arc;

use rustkube_kubelet_rt::RtPodRuntime;
use rustkube_server_single::node_metrics::UsageMode;
use rustkube_server_single::{NodeImageService, NodePodRuntime};

use super::cri_server::{self, CriSocketGuard, ExposeCriSocketConfig};
use super::{AgentConfig, DEFAULT_AGENT_DATA_DIR, OciImageService, RegistryConfig};

const USAGE: &str = "\
usage: rustkube agent cri-service --cri-socket <PATH> [OPTIONS]

Serves a CRI v1 socket over rustkube-rt and the agent's image store, independent
of a running agent (needs a build with --features cri-server).

options:
  --cri-socket <PATH>             absolute Unix socket path to serve (required)
  --cri-socket-mode <MODE>        0600 (default) or, read-only, 0660
  --cri-socket-allowed-uid <UID>  another UID that may connect (repeatable)
  --cri-socket-rw                 also serve the lifecycle and PullImage calls: whoever
                                  can connect can stop and remove every pod
  --cri-socket-allow-exec         also serve ExecSync (needs --cri-socket-rw)
  --data-dir <PATH>               the agent's --data-dir (default: /var/lib/rustkube-agent)
  --runtime-socket <PATH>         rustkube-rt API socket (default: /run/rustkube/rt.sock)
  --cgroup-parent <PATH>          that rustkube-rt's --cgroup-parent
                                  (default: /sys/fs/cgroup/rustkube)
  --insecure-registry <HOST:PORT> use HTTP for this loopback registry only (repeatable)
  -h, --help                      show this help
";

#[derive(Debug, Eq, PartialEq)]
struct Options {
    socket: ExposeCriSocketConfig,
    data_dir: PathBuf,
    runtime_socket: PathBuf,
    cgroup_parent: PathBuf,
    insecure_registries: Vec<String>,
}

/// `Ok(None)`: help was asked for.
fn parse(args: &[String]) -> Result<Option<Options>, String> {
    let mut o = Options {
        socket: ExposeCriSocketConfig::default(),
        data_dir: PathBuf::from(DEFAULT_AGENT_DATA_DIR),
        runtime_socket: PathBuf::from("/run/rustkube/rt.sock"),
        cgroup_parent: PathBuf::from("/sys/fs/cgroup/rustkube"),
        insecure_registries: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v.to_owned())),
            None => (arg.as_str(), None),
        };
        match (flag, &inline) {
            ("-h" | "--help", None) => return Ok(None),
            ("--cri-socket-rw", None) => {
                o.socket.read_write = true;
                continue;
            }
            ("--cri-socket-allow-exec", None) => {
                o.socket.allow_exec = true;
                continue;
            }
            _ => {}
        }
        let mut value = || {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag {
            "--cri-socket" => o.socket.socket_path = Some(PathBuf::from(value()?)),
            "--cri-socket-mode" => {
                o.socket.socket_mode = Some(cri_server::parse_socket_mode(&value()?)?);
            }
            "--cri-socket-allowed-uid" => o
                .socket
                .allowed_uids
                .push(cri_server::parse_allowed_uid(&value()?)?),
            "--data-dir" => o.data_dir = PathBuf::from(value()?),
            "--runtime-socket" => o.runtime_socket = PathBuf::from(value()?),
            "--cgroup-parent" => o.cgroup_parent = PathBuf::from(value()?),
            "--insecure-registry" => o.insecure_registries.push(value()?),
            other => return Err(format!("unrecognized flag {other:?}")),
        }
    }
    if o.socket.socket_path.is_none() {
        return Err("--cri-socket is required".to_owned());
    }
    for (flag, path) in [
        ("--data-dir", &o.data_dir),
        ("--runtime-socket", &o.runtime_socket),
        ("--cgroup-parent", &o.cgroup_parent),
    ] {
        if !path.is_absolute() {
            return Err(format!("{flag} must be an absolute path"));
        }
    }
    cri_server::validate_config(&o.socket)?;
    Ok(Some(o))
}

/// Runs until `SIGINT` / `SIGTERM`.
pub(super) fn run(
    args: &[String],
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    let options = match parse(args) {
        Ok(Some(o)) => o,
        Ok(None) => return crate::help(out, USAGE),
        Err(msg) => return crate::usage(err, &msg, USAGE),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            drop(writeln!(err, "rustkube agent cri-service: {e}"));
            return 1;
        }
    };
    match rt.block_on(serve(&options)) {
        Ok(()) => 0,
        Err(e) => {
            drop(writeln!(err, "rustkube agent cri-service: {e}"));
            1
        }
    }
}

async fn serve(o: &Options) -> Result<(), String> {
    let registry = RegistryConfig::for_loopback_http(&o.insecure_registries)
        .map(RegistryConfig::with_loopback_http_by_default)
        .map_err(|e| e.to_string())?;
    let images = OciImageService::new(o.data_dir.join("images"), registry)
        .map_err(|e| format!("open the image store: {e}"))?
        .sharing_store();
    let runtime = RtPodRuntime::new(super::rt_runtime_config(
        &o.data_dir,
        &AgentConfig::kubelet_root_of(&o.data_dir),
        &o.runtime_socket,
        Some(o.cgroup_parent.clone()),
    ));
    let guard = CriSocketGuard::start(
        &o.socket,
        &o.data_dir,
        &UsageMode::cgroup(&o.cgroup_parent, &o.runtime_socket),
        Arc::new(NodePodRuntime::Rt(Arc::new(runtime))),
        Arc::new(NodeImageService::Oci(Arc::new(images))),
        None,
    )
    .map_err(|e| e.to_string())?;
    super::wait_for_signal().await;
    guard.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_socket_is_required_and_writes_are_opt_in() {
        assert!(parse(&args(&[])).is_err(), "nothing is served by default");
        assert_eq!(parse(&args(&["--help"])), Ok(None));
        let enabled = cfg!(feature = "cri-server");
        let read_only = parse(&args(&["--cri-socket=/run/rustkube/cri.sock"]));
        assert_eq!(read_only.is_ok(), enabled, "{read_only:?}");
        if let Ok(Some(o)) = read_only {
            assert!(!o.socket.read_write && !o.socket.allow_exec);
            assert_eq!(o.socket.socket_mode, None, "0600 by default");
        }
        for bad in [
            &[
                "--cri-socket",
                "/run/c.sock",
                "--cri-socket-rw",
                "--cri-socket-mode",
                "0660",
            ][..],
            &["--cri-socket", "/run/c.sock", "--cri-socket-allow-exec"],
            &["--cri-socket", "/run/c.sock", "--data-dir", "relative"],
            &["--cri-socket", "/run/c.sock", "--unknown", "x"],
            &["--cri-socket"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }
}
