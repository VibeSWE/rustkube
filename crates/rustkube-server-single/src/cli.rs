//! Zero-dependency CLI parser for `rustkube-server-single server --single-node`
//! (and multicall `rustkube server --single-node`).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use crate::config::{
    DEFAULT_DATA_DIR, DEFAULT_RUNTIME_SOCKET, Ipv4Cidr, RuntimeMode, ServerConfig, StorageMode,
    WalSync,
};
use crate::error::{ServerError, err_config};

/// Parsed CLI command.
#[derive(Clone, Debug)]
pub enum Command {
    /// Run `server --single-node`.
    RunSingleNode(Box<ServerConfig>),
    /// Print usage text and exit 0.
    Help,
    /// Print version string and exit 0.
    Version,
}

/// Usage summary printed for `--help`.
pub const USAGE: &str = "\
Usage: rustkube-server-single server --single-node [OPTIONS]

Options:
  --single-node                Run single-node control plane + kubelet (required)
  --data-dir <PATH>            Data root (default: /var/lib/rustkube)
  --bind-addr <ADDR:PORT>      HTTPS API listen address (default: 127.0.0.1:6443)
  --advertise-host <HOST>      Host written into admin.kubeconfig server URL
  --metrics-bind-addr <ADDR>   Dedicated HTTPS metrics address (default: 127.0.0.1:10260)
  --no-metrics                 Disable dedicated metrics listener
  --node-name <NAME>           Kubernetes Node name (default: rustkube-node)
  --node-ip <IP>               Node InternalIP (default: 127.0.0.1)
  --service-cidr <CIDR>        Service ClusterIP range (default: 10.96.0.0/12)
  --pod-cidr <CIDR>            Pod network CIDR (default: 10.244.0.0/16)
  --kubeconfig <PATH>          Admin kubeconfig output path (default: <data-dir>/admin.kubeconfig)
  --ephemeral                  Use volatile in-memory storage instead of durable RaftStore
  --runtime-socket <PATH>      rustkube-rt API socket (default: /run/rustkube-rt/rt.sock)
  --fake-runtime               Use in-memory fake kubelet runtime (tests/sandboxes)
  --audit-log <PATH>           Append JSON-lines audit log to PATH
  --audit-capacity <N>         In-memory audit ring capacity (default: 16384)
  --wal-segment-mib <N>        WAL segment size in MiB (default: 64)
  --wal-slots <N>              Number of WAL ring slots (default: 4)
  --wal-fdatasync              Use buffered fdatasync instead of WAL startup probe
  --allow-volatile-wal         Allow WAL on tmpfs/ramfs (tests only)
  -h, --help                   Show this help message
  -V, --version                Show version
";

struct ParseState {
    cfg: ServerConfig,
    single_node: bool,
    fake_runtime: bool,
    runtime_socket: PathBuf,
}

fn apply_flag(state: &mut ParseState, flag: &str, value: String) -> Result<(), ServerError> {
    match flag {
        "--data-dir" => state.cfg.data_dir = PathBuf::from(value),
        "--bind-addr" => {
            state.cfg.bind_addr = value
                .parse::<SocketAddr>()
                .map_err(|e| err_config(format!("invalid --bind-addr {value:?}: {e}")))?;
        }
        "--advertise-host" => state.cfg.advertise_host = Some(value),
        "--metrics-bind-addr" => {
            let addr = value
                .parse::<SocketAddr>()
                .map_err(|e| err_config(format!("invalid --metrics-bind-addr {value:?}: {e}")))?;
            state.cfg.metrics_bind_addr = Some(addr);
        }
        "--node-name" => state.cfg.node_name = value,
        "--node-ip" => {
            state.cfg.node_ip = value
                .parse::<IpAddr>()
                .map_err(|e| err_config(format!("invalid --node-ip {value:?}: {e}")))?;
        }
        "--service-cidr" => state.cfg.service_cidr = value.parse::<Ipv4Cidr>()?,
        "--pod-cidr" => state.cfg.pod_cidr = value.parse::<Ipv4Cidr>()?,
        "--kubeconfig" => state.cfg.kubeconfig_out = Some(PathBuf::from(value)),
        "--runtime-socket" => state.runtime_socket = PathBuf::from(value),
        "--audit-log" => state.cfg.audit_log_path = Some(PathBuf::from(value)),
        "--audit-capacity" => {
            state.cfg.audit_capacity = value
                .parse::<usize>()
                .map_err(|e| err_config(format!("invalid --audit-capacity {value:?}: {e}")))?;
        }
        "--wal-segment-mib" => {
            let mib: u64 = value
                .parse()
                .map_err(|e| err_config(format!("invalid --wal-segment-mib {value:?}: {e}")))?;
            state.cfg.wal.segment_bytes = mib
                .checked_shl(20)
                .ok_or_else(|| err_config("--wal-segment-mib overflow"))?;
        }
        "--wal-slots" => {
            state.cfg.wal.slots = value
                .parse::<u32>()
                .map_err(|e| err_config(format!("invalid --wal-slots {value:?}: {e}")))?;
        }
        other => return Err(err_config(format!("unrecognized flag {other:?}"))),
    }
    Ok(())
}

/// Parses command-line arguments (excluding argv[0]).
///
/// # Errors
/// [`ServerError`] on unrecognized flags or invalid values.
pub fn parse_args<I, S>(args: I) -> Result<Command, ServerError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let first = items.first().map_or("", String::as_str);
    if items.is_empty() || matches!(first, "-h" | "--help" | "help") {
        return Ok(Command::Help);
    }
    if matches!(first, "-V" | "--version" | "version") {
        return Ok(Command::Version);
    }
    if first != "server" {
        return Err(err_config(format!(
            "unknown subcommand {first:?} (expected `server --single-node`)"
        )));
    }

    let mut state = ParseState {
        cfg: ServerConfig::new(DEFAULT_DATA_DIR),
        single_node: false,
        fake_runtime: false,
        runtime_socket: PathBuf::from(DEFAULT_RUNTIME_SOCKET),
    };
    let mut i = 1usize;

    while let Some(arg) = items.get(i) {
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--single-node" => state.single_node = true,
            "--ephemeral" => state.cfg.storage = StorageMode::Ephemeral,
            "--no-metrics" => state.cfg.metrics_bind_addr = None,
            "--fake-runtime" => state.fake_runtime = true,
            "--wal-fdatasync" => state.cfg.wal.sync = WalSync::Fdatasync,
            "--allow-volatile-wal" => state.cfg.wal.allow_volatile = true,
            _ => {
                let value = match inline_val {
                    Some(v) => v.to_owned(),
                    None => {
                        i += 1;
                        items
                            .get(i)
                            .cloned()
                            .ok_or_else(|| err_config(format!("missing value for {flag}")))?
                    }
                };
                apply_flag(&mut state, flag, value)?;
            }
        }
        i += 1;
    }

    if !state.single_node {
        return Err(err_config(
            "`server` requires `--single-node` in `rustkube-server-single`",
        ));
    }
    state.cfg.runtime = if state.fake_runtime {
        RuntimeMode::Fake
    } else {
        RuntimeMode::Rt {
            socket: state.runtime_socket,
        }
    };
    state.cfg.validate()?;
    Ok(Command::RunSingleNode(Box::new(state.cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_node_flags() {
        let cmd = parse_args([
            "server",
            "--single-node",
            "--data-dir",
            "/tmp/rk",
            "--bind-addr=127.0.0.1:0",
            "--node-name",
            "node-a",
            "--ephemeral",
            "--fake-runtime",
            "--no-metrics",
        ])
        .unwrap();
        let Command::RunSingleNode(cfg) = cmd else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.data_dir, PathBuf::from("/tmp/rk"));
        assert_eq!(cfg.bind_addr.port(), 0);
        assert_eq!(cfg.node_name, "node-a");
        assert_eq!(cfg.storage, StorageMode::Ephemeral);
        assert_eq!(cfg.runtime, RuntimeMode::Fake);
        assert!(cfg.metrics_bind_addr.is_none());
    }

    #[test]
    fn rejects_missing_single_node_flag() {
        let err = parse_args(["server", "--data-dir", "/tmp/rk"]).unwrap_err();
        assert!(err.message().contains("--single-node"));
    }
}
