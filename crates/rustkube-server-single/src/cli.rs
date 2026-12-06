//! Zero-dependency CLI parser for `rustkube-server-single server --single-node`
//! (and multicall `rustkube server --single-node`).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use crate::config::{
    AgentJoin, DEFAULT_DATA_DIR, DEFAULT_RUNTIME_SOCKET, Ipv4Cidr, ManagedRuntime, RuntimeMode,
    ServerConfig, StorageMode, WalSync, WalTuning,
};
use crate::error::{ServerError, err_config};
use crate::store_repair::StoreDeleteKeyConfig;

/// Parsed CLI command.
#[derive(Clone, Debug)]
pub enum Command {
    /// Run `server --single-node`.
    RunSingleNode(Box<ServerConfig>),
    /// Run offline `store delete-key --data-dir <PATH> [--dry-run] <KEY>`.
    StoreDeleteKey(Box<StoreDeleteKeyConfig>),
    /// Print usage text and exit 0.
    Help,
    /// Print version string and exit 0.
    Version,
}

/// Usage summary printed for `--help`.
pub const USAGE: &str = "\
Usage:
  rustkube-server-single server --single-node [OPTIONS]
  rustkube-server-single store delete-key --data-dir <PATH> [--dry-run] <KEY>

Offline Store Maintenance:
  store delete-key --data-dir <PATH> [--dry-run] [--wal-segment-mib <N>] [--wal-slots <N>] [--wal-fdatasync] [--allow-volatile-wal] [--] <KEY>
                               Inspect (--dry-run, read-only) or durably delete one raw KV key
                               while the server is stopped (refuses while locked or if any
                               expected WAL segment is missing/mismatched)

Server Options:
  --single-node                Run single-node control plane + kubelet (required)
  --data-dir <PATH>            Data root (default: /var/lib/rustkube)
  --bind-addr <ADDR:PORT>      HTTPS API listen address (default: 127.0.0.1:6443)
  --advertise-host <HOST>      Host written into admin.kubeconfig server URL
  --metrics-bind-addr <ADDR>   Dedicated HTTPS metrics address (default: 127.0.0.1:10260)
  --no-metrics                 Disable dedicated metrics listener
  --node-name <NAME>           Kubernetes Node name (default: rustkube-node)
  --node-ip <IP>               Node InternalIP (default: 127.0.0.1)
  --kubelet-port <PORT>        Kubelet HTTPS endpoint port on the node IP, serving
                               container logs to the API server (default: 0 = ephemeral;
                               upstream uses 10250)
  --service-cidr <CIDR>        Service ClusterIP range (default: 10.96.0.0/12)
  --pod-cidr <CIDR>            Pod network CIDR (default: 10.244.0.0/16)
  --cluster-dns <IP>           Cluster DNS IP for pod /etc/resolv.conf (default: 10.96.0.10)
  --cluster-domain <DOMAIN>    Cluster DNS domain suffix (default: cluster.local)
  --resolv-conf <PATH>         Host resolv.conf for dnsPolicy=Default (default: /etc/resolv.conf)
  --no-controllers             Disable in-process rk-controller-manager core controllers
  --no-proxy                   Disable in-process rk-proxy nftables service proxy
  --kubeconfig <PATH>          Admin kubeconfig output path (default: <data-dir>/admin.kubeconfig)
  --ephemeral                  Use volatile in-memory storage instead of durable RaftStore
  --runtime-socket <PATH>      rustkube-rt API socket (default: /run/rustkube/rt.sock); with
                               --spawn-runtime its directory must be a dedicated 0700 dir
  --fake-runtime               Use in-memory fake kubelet runtime (tests/sandboxes)
  --spawn-runtime              Start and own rustkube-anchor + rustkube-rt (stopped, with
                               every container, on shutdown)
  --runtime-bin-dir <PATH>     Dir of rustkube-anchor/-rt/-launch (default: this binary's dir)
  --rt-cgroup-parent <PATH>    cgroup v2 parent (default: /sys/fs/cgroup/rustkube); the server
                               creates and owns <PATH>/rk-managed-<pid>-<nonce> for its pods
  --cni-conf-dir <PATH>        CNI network config dir (default: /etc/cni/net.d)
  --cni-bin-dir <PATH>         CNI plugin dir, repeatable (default: /opt/cni/bin)
  --insecure-registry <HOST>   Pull from HOST[:PORT] over plain HTTP, repeatable
  --no-local-csi               Do not serve the built-in local.csi.rustkube.io CSI driver
  --audit-log <PATH>           Append JSON-lines audit log to PATH
  --audit-capacity <N>         In-memory audit ring capacity (default: 16384)
  --wal-segment-mib <N>        WAL segment size in MiB (default: 64)
  --wal-slots <N>              Number of WAL ring slots (default: 4)
  --wal-fdatasync              Use buffered fdatasync instead of WAL startup probe
  --enable-agent-join          Multi-node mode with zero bootstrap tokens: joined agents
                               keep renewing their certs, but no new node can enroll
  --bootstrap-token <ID.SECRET>
                               Admit remote `rustkube agent` workers that TLS-bootstrap
                               with this token (repeatable; enables multi-node join;
                               visible on argv: prefer --bootstrap-token-file)
  --bootstrap-token-file <PATH>
                               Read bootstrap tokens (one per line, `#` comments) from a
                               regular file without group/other access (repeatable)
  --kubelet-cert-ttl-secs <N>  Max lifetime of kubelet certs issued to agents (default: 86400)
  --allow-volatile-wal         Allow WAL on tmpfs/ramfs (tests only)
  --anonymous-auth[=BOOL]      Allow anonymous requests as system:anonymous (default: true)
  -h, --help                   Show this help message
  -V, --version                Show version
";

struct ParseState {
    cfg: ServerConfig,
    single_node: bool,
    fake_runtime: bool,
    runtime_socket: PathBuf,
    cni_bin_dirs: Vec<PathBuf>,
    kubelet_cert_ttl: Option<std::time::Duration>,
}

fn managed(state: &mut ParseState) -> &mut ManagedRuntime {
    state
        .cfg
        .managed_runtime
        .get_or_insert_with(ManagedRuntime::default)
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
        "--kubelet-port" => {
            state.cfg.kubelet_port = value
                .parse::<u16>()
                .map_err(|e| err_config(format!("invalid --kubelet-port {value:?}: {e}")))?;
        }
        "--service-cidr" => state.cfg.service_cidr = value.parse::<Ipv4Cidr>()?,
        "--pod-cidr" => state.cfg.pod_cidr = value.parse::<Ipv4Cidr>()?,
        "--cluster-dns" => {
            let ip = value
                .parse::<IpAddr>()
                .map_err(|e| err_config(format!("invalid --cluster-dns {value:?}: {e}")))?;
            state.cfg.cluster_dns = Some(ip);
        }
        "--cluster-domain" => state.cfg.cluster_domain = value,
        "--resolv-conf" => state.cfg.resolv_conf = PathBuf::from(value),
        "--kubeconfig" => state.cfg.kubeconfig_out = Some(PathBuf::from(value)),
        "--runtime-socket" => state.runtime_socket = PathBuf::from(value),
        "--runtime-bin-dir" => managed(state).bin_dir = Some(PathBuf::from(value)),
        "--rt-cgroup-parent" => managed(state).cgroup_parent = PathBuf::from(value),
        "--cni-conf-dir" => state.cfg.cni.conf_dir = PathBuf::from(value),
        "--cni-bin-dir" => state.cni_bin_dirs.push(PathBuf::from(value)),
        "--insecure-registry" => state.cfg.insecure_registries.push(value),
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
                .checked_mul(1u64 << 20)
                .ok_or_else(|| err_config("--wal-segment-mib overflow"))?;
        }
        "--bootstrap-token" => {
            rk_authn::BootstrapToken::parse(&value)
                .map_err(|e| err_config(format!("invalid --bootstrap-token: {e}")))?;
            state
                .cfg
                .agent_join
                .get_or_insert_with(AgentJoin::default)
                .bootstrap_tokens
                .push(value);
        }
        "--bootstrap-token-file" => {
            let tokens = read_bootstrap_token_file(std::path::Path::new(&value))?;
            state
                .cfg
                .agent_join
                .get_or_insert_with(AgentJoin::default)
                .bootstrap_tokens
                .extend(tokens);
        }
        "--kubelet-cert-ttl-secs" => {
            let secs: u64 = value.parse().map_err(|e| {
                err_config(format!("invalid --kubelet-cert-ttl-secs {value:?}: {e}"))
            })?;
            state.kubelet_cert_ttl = Some(std::time::Duration::from_secs(secs));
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

/// A boolean switch: bare `--flag` (or `--flag=true`) enables it and
/// `--flag=false` disables it; any other inline value is rejected (so
/// `--spawn-runtime=false` can never silently enable managed mode).
fn bool_switch(flag: &str, inline_val: Option<&str>) -> Result<bool, ServerError> {
    match inline_val {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(v) => Err(err_config(format!(
            "invalid value {v:?} for {flag} (expected `{flag}`, `{flag}=true` or `{flag}=false`)"
        ))),
    }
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
    if first == "store" {
        return parse_store_args(items.get(1..).unwrap_or(&[]));
    }
    if first != "server" {
        return Err(err_config(format!(
            "unknown subcommand {first:?} (expected `server --single-node` or `store delete-key`)"
        )));
    }

    let mut state = ParseState {
        cfg: ServerConfig::new(DEFAULT_DATA_DIR),
        single_node: false,
        fake_runtime: false,
        runtime_socket: PathBuf::from(DEFAULT_RUNTIME_SOCKET),
        cni_bin_dirs: Vec::new(),
        kubelet_cert_ttl: None,
    };
    let mut spawn_runtime = false;
    let mut no_metrics = false;
    let mut i = 1usize;

    while let Some(arg) = items.get(i) {
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };
        let switch = || bool_switch(flag, inline_val);
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--single-node" => state.single_node = switch()?,
            // Every boolean switch is last-wins: a later `--flag=false`
            // restores the default instead of being ignored.
            "--ephemeral" => {
                state.cfg.storage = if switch()? {
                    StorageMode::Ephemeral
                } else {
                    ServerConfig::new(DEFAULT_DATA_DIR).storage
                };
            }
            "--no-metrics" => no_metrics = switch()?,
            "--no-controllers" => state.cfg.enable_controllers = !switch()?,
            "--no-proxy" => state.cfg.enable_proxy = !switch()?,
            "--fake-runtime" => state.fake_runtime = switch()?,
            "--spawn-runtime" => spawn_runtime = switch()?,
            "--wal-fdatasync" => {
                state.cfg.wal.sync = if switch()? {
                    WalSync::Fdatasync
                } else {
                    ServerConfig::new(DEFAULT_DATA_DIR).wal.sync
                };
            }
            "--allow-volatile-wal" => state.cfg.wal.allow_volatile = switch()?,
            "--anonymous-auth" => state.cfg.anonymous_auth = switch()?,
            "--no-local-csi" => state.cfg.local_csi = !switch()?,
            "--enable-agent-join" => {
                if switch()? {
                    let _join = state.cfg.agent_join.get_or_insert_with(AgentJoin::default);
                } else {
                    state.cfg.agent_join = None;
                }
            }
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

    if no_metrics {
        state.cfg.metrics_bind_addr = None;
    }
    if !state.single_node {
        return Err(err_config(
            "`server` requires `--single-node` in `rustkube-server-single`",
        ));
    }
    if !state.cni_bin_dirs.is_empty() {
        state.cfg.cni.bin_dirs = core::mem::take(&mut state.cni_bin_dirs);
    }
    if state.cfg.managed_runtime.is_some() && !spawn_runtime {
        return Err(err_config(
            "--runtime-bin-dir / --rt-cgroup-parent require --spawn-runtime",
        ));
    }
    if spawn_runtime {
        let _managed = managed(&mut state);
    }
    if let Some(ttl) = state.kubelet_cert_ttl {
        let Some(join) = state.cfg.agent_join.as_mut() else {
            return Err(err_config(
                "--kubelet-cert-ttl-secs requires --bootstrap-token[-file] or --enable-agent-join",
            ));
        };
        join.kubelet_cert_ttl = ttl;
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

fn parse_store_args(items: &[String]) -> Result<Command, ServerError> {
    let sub = items.first().map_or("", String::as_str);
    if items.is_empty() || matches!(sub, "-h" | "--help" | "help") {
        return Ok(Command::Help);
    }
    if sub != "delete-key" {
        return Err(err_config(format!(
            "unknown `store` subcommand {sub:?} (expected `delete-key`)"
        )));
    }

    let mut data_dir: Option<PathBuf> = None;
    let mut key: Option<String> = None;
    let mut dry_run = false;
    let mut wal = WalTuning::default();
    let mut wal_slots_explicit = false;
    let mut wal_segment_mib_explicit = false;
    let mut end_of_flags = false;
    let mut i = 1usize;

    while let Some(arg) = items.get(i) {
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && arg.starts_with('-') {
            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                _ => (arg.as_str(), None),
            };
            match flag {
                "-h" | "--help" => return Ok(Command::Help),
                "-V" | "--version" => return Ok(Command::Version),
                "--dry-run" => dry_run = bool_switch(flag, inline_val)?,
                "--wal-fdatasync" => {
                    wal.sync = if bool_switch(flag, inline_val)? {
                        WalSync::Fdatasync
                    } else {
                        WalSync::Probe
                    };
                }
                "--allow-volatile-wal" => wal.allow_volatile = bool_switch(flag, inline_val)?,
                "--data-dir" | "--wal-segment-mib" | "--wal-slots" => {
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
                    if flag == "--data-dir" {
                        data_dir = Some(PathBuf::from(value));
                    } else if flag == "--wal-segment-mib" {
                        let mib: u64 = value.parse().map_err(|e| {
                            err_config(format!("invalid --wal-segment-mib {value:?}: {e}"))
                        })?;
                        wal.segment_bytes = mib
                            .checked_mul(1u64 << 20)
                            .ok_or_else(|| err_config("--wal-segment-mib overflow"))?;
                        wal_segment_mib_explicit = true;
                    } else {
                        wal.slots = value.parse::<u32>().map_err(|e| {
                            err_config(format!("invalid --wal-slots {value:?}: {e}"))
                        })?;
                        wal_slots_explicit = true;
                    }
                }
                other => return Err(err_config(format!("unrecognized flag {other:?}"))),
            }
        } else if key.is_none() {
            key = Some(arg.clone());
        } else {
            return Err(err_config(format!(
                "unexpected extra positional argument {arg:?} (`store delete-key` deletes exactly one key)"
            )));
        }
        i += 1;
    }

    let Some(data_dir) = data_dir else {
        return Err(err_config(
            "`store delete-key` requires `--data-dir <PATH>`",
        ));
    };
    let Some(key) = key else {
        return Err(err_config("`store delete-key` requires exactly one <KEY>"));
    };
    let cfg = StoreDeleteKeyConfig {
        data_dir,
        key,
        dry_run,
        wal,
        wal_slots_explicit,
        wal_segment_mib_explicit,
    };
    cfg.validate()?;
    Ok(Command::StoreDeleteKey(Box::new(cfg)))
}

/// Upper bound of a `--bootstrap-token-file`.
const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;

/// Reads `--bootstrap-token-file`: a regular (never symlinked) file of at
/// most 64 KiB without group/other permission bits, one `<id>.<secret>` per
/// non-empty, non-`#` line.
fn read_bootstrap_token_file(path: &std::path::Path) -> Result<Vec<String>, ServerError> {
    use std::io::Read as _;
    let shown = path.display();
    #[cfg(unix)]
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|e| err_config(format!("--bootstrap-token-file {shown}: {e}")))?;
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .map_err(|e| err_config(format!("--bootstrap-token-file {shown}: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| err_config(format!("--bootstrap-token-file {shown}: {e}")))?;
    if !meta.is_file() || meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(err_config(format!(
            "--bootstrap-token-file {shown} must be a regular file of at most 64 KiB"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(err_config(format!(
                "--bootstrap-token-file {shown} must not be accessible by group/other (chmod 600)"
            )));
        }
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    file.take(MAX_TOKEN_FILE_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| err_config(format!("--bootstrap-token-file {shown}: {e}")))?;
    let mut tokens = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        rk_authn::BootstrapToken::parse(line).map_err(|e| {
            err_config(format!(
                "--bootstrap-token-file {shown}: invalid token: {e}"
            ))
        })?;
        tokens.push(line.to_owned());
    }
    if tokens.is_empty() {
        return Err(err_config(format!(
            "--bootstrap-token-file {shown} contains no token"
        )));
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enable_agent_join_and_token_file() {
        let base = ["server", "--single-node", "--fake-runtime", "--ephemeral"];
        let Command::RunSingleNode(cfg) =
            parse_args(base.into_iter().chain(["--enable-agent-join"])).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        let join = cfg.agent_join.as_ref().unwrap();
        assert!(join.bootstrap_tokens.is_empty(), "enrollment closed");
        cfg.validate().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens");
        std::fs::write(&path, "# comment\n\nabcdef.0123456789abcdef\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let p = path.to_str().unwrap();
            assert!(
                parse_args(base.into_iter().chain(["--bootstrap-token-file", p])).is_err(),
                "group/other-readable token file must be refused"
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(
                parse_args(
                    base.into_iter()
                        .chain(["--bootstrap-token-file", link.to_str().unwrap()])
                )
                .is_err(),
                "symlinked token file must be refused"
            );
        }
        let p = path.to_str().unwrap();
        let Command::RunSingleNode(cfg) =
            parse_args(base.into_iter().chain(["--bootstrap-token-file", p])).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.agent_join.as_ref().unwrap().bootstrap_tokens,
            vec!["abcdef.0123456789abcdef".to_owned()]
        );
        std::fs::write(&path, "not-a-token\n").unwrap();
        assert!(parse_args(base.into_iter().chain(["--bootstrap-token-file", p])).is_err());
    }

    #[test]
    fn parses_agent_join_flags() {
        let base = ["server", "--single-node", "--fake-runtime", "--ephemeral"];
        let cmd = parse_args(base.into_iter().chain([
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--bootstrap-token=ghijkl.0123456789abcdef",
            "--kubelet-cert-ttl-secs",
            "7200",
        ]))
        .unwrap();
        let Command::RunSingleNode(cfg) = cmd else {
            panic!("expected RunSingleNode");
        };
        let join = cfg.agent_join.as_ref().unwrap();
        assert_eq!(join.bootstrap_tokens.len(), 2);
        assert_eq!(join.kubelet_cert_ttl, std::time::Duration::from_secs(7200));
        assert!(!format!("{cfg:?}").contains("0123456789abcdef"));
        // Default: single-node only (no join).
        let Command::RunSingleNode(plain) = parse_args(base).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(plain.agent_join.is_none());
        for bad in [
            &["--bootstrap-token", "not-a-token"][..],
            &["--kubelet-cert-ttl-secs", "7200"],
            &[
                "--bootstrap-token",
                "abcdef.0123456789abcdef",
                "--kubelet-cert-ttl-secs",
                "60",
            ],
        ] {
            assert!(
                parse_args(base.iter().copied().chain(bad.iter().copied())).is_err(),
                "{bad:?}"
            );
        }
    }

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

    /// R2 P2: boolean switches are last-wins — a later `=false` restores
    /// the default instead of being ignored.
    #[test]
    fn boolean_switches_honor_a_later_false() {
        let parse = |extra: &[&str]| {
            let mut a = vec!["server", "--single-node"];
            a.extend_from_slice(extra);
            match parse_args(a).unwrap() {
                Command::RunSingleNode(cfg) => cfg,
                _ => panic!("expected RunSingleNode"),
            }
        };
        let def = parse(&[]);
        let cfg = parse(&["--ephemeral", "--no-metrics", "--wal-fdatasync"]);
        assert_eq!(cfg.storage, StorageMode::Ephemeral);
        assert!(cfg.metrics_bind_addr.is_none());
        assert_eq!(cfg.wal.sync, WalSync::Fdatasync);
        let cfg = parse(&[
            "--ephemeral",
            "--no-metrics",
            "--wal-fdatasync",
            "--ephemeral=false",
            "--no-metrics=false",
            "--wal-fdatasync=false",
        ]);
        assert_eq!(cfg.storage, def.storage);
        assert_eq!(cfg.metrics_bind_addr, def.metrics_bind_addr);
        assert!(cfg.metrics_bind_addr.is_some());
        assert_eq!(cfg.wal.sync, def.wal.sync);
        assert_ne!(cfg.wal.sync, WalSync::Fdatasync);
    }

    #[test]
    fn parses_real_runtime_cni_and_registry_flags() {
        let cmd = parse_args([
            "server",
            "--single-node",
            "--spawn-runtime",
            "--runtime-socket=/run/rk/rt.sock",
            "--runtime-bin-dir",
            "/opt/rk/bin",
            "--rt-cgroup-parent",
            "/sys/fs/cgroup/rk",
            "--cni-conf-dir",
            "/etc/rk/cni",
            "--cni-bin-dir",
            "/opt/cni/bin",
            "--cni-bin-dir=/usr/lib/cni",
            "--insecure-registry",
            "127.0.0.1:5000",
        ])
        .unwrap();
        let Command::RunSingleNode(cfg) = cmd else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.runtime,
            RuntimeMode::Rt {
                socket: PathBuf::from("/run/rk/rt.sock")
            }
        );
        assert_eq!(
            cfg.managed_runtime,
            Some(ManagedRuntime {
                bin_dir: Some(PathBuf::from("/opt/rk/bin")),
                cgroup_parent: PathBuf::from("/sys/fs/cgroup/rk"),
            })
        );
        assert_eq!(cfg.cni.conf_dir, PathBuf::from("/etc/rk/cni"));
        assert_eq!(
            cfg.cni.bin_dirs,
            [PathBuf::from("/opt/cni/bin"), PathBuf::from("/usr/lib/cni")]
        );
        assert_eq!(cfg.insecure_registries, ["127.0.0.1:5000"]);

        // Defaults: external runtime, stock CNI dirs.
        let Command::RunSingleNode(cfg) = parse_args(["server", "--single-node"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_none());
        assert_eq!(cfg.cni.bin_dirs, [PathBuf::from("/opt/cni/bin")]);

        // Managed-runtime knobs without --spawn-runtime, and with the fake runtime.
        assert!(parse_args(["server", "--single-node", "--runtime-bin-dir", "/x"]).is_err());
        assert!(
            parse_args([
                "server",
                "--single-node",
                "--spawn-runtime",
                "--fake-runtime"
            ])
            .is_err()
        );
        assert!(
            parse_args(["server", "--single-node", "--insecure-registry", "http://x"]).is_err()
        );
    }

    #[test]
    fn boolean_switches_parse_inline_true_false_and_reject_other_values() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunSingleNode(cfg) = parse(&["--spawn-runtime=false"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(
            cfg.managed_runtime.is_none(),
            "=false must NOT enable managed mode"
        );
        let Command::RunSingleNode(cfg) = parse(&["--spawn-runtime=true"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_some());
        let Command::RunSingleNode(cfg) = parse(&["--spawn-runtime"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_some());
        for bad in [
            "--spawn-runtime=no",
            "--spawn-runtime=",
            "--spawn-runtime=0",
            "--fake-runtime=yes",
        ] {
            let err = parse(&[bad]).unwrap_err();
            assert!(err.message().contains("invalid value"), "{bad}: {err}");
        }
        // `=false` on a later flag overrides an earlier enable.
        let Command::RunSingleNode(cfg) =
            parse(&["--spawn-runtime", "--spawn-runtime=false"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_none());
        assert!(parse_args(["server", "--single-node=false"]).is_err());
        let Command::RunSingleNode(cfg) =
            parse(&["--ephemeral=false", "--fake-runtime=true"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.storage, ServerConfig::new("/x").storage);
        assert_eq!(cfg.runtime, RuntimeMode::Fake);
    }

    #[test]
    fn rejects_missing_single_node_flag() {
        let err = parse_args(["server", "--data-dir", "/tmp/rk"]).unwrap_err();
        assert!(err.message().contains("--single-node"));
    }

    #[test]
    fn anonymous_auth_flag_defaults_true_and_toggles() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunSingleNode(default_cfg) = parse(&[]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(
            default_cfg.anonymous_auth,
            "--anonymous-auth must default to true (matching upstream kube-apiserver)"
        );

        let Command::RunSingleNode(off_cfg) = parse(&["--anonymous-auth=false"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(!off_cfg.anonymous_auth);

        let Command::RunSingleNode(on_cfg) =
            parse(&["--anonymous-auth=false", "--anonymous-auth=true"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(on_cfg.anonymous_auth);

        let Command::RunSingleNode(bare_cfg) =
            parse(&["--anonymous-auth=false", "--anonymous-auth"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(bare_cfg.anonymous_auth);

        assert!(parse(&["--anonymous-auth=maybe"]).is_err());
    }

    #[test]
    fn parses_store_delete_key_flags_and_rejects_bad_invocations() {
        let Command::StoreDeleteKey(cfg) = parse_args([
            "store",
            "delete-key",
            "--data-dir",
            "/var/lib/rk",
            "--dry-run",
            "--wal-segment-mib",
            "4",
            "--wal-slots=6",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "/registry/clusterroles/bad",
        ])
        .unwrap() else {
            panic!("expected StoreDeleteKey");
        };
        assert_eq!(cfg.data_dir, PathBuf::from("/var/lib/rk"));
        assert_eq!(cfg.key, "/registry/clusterroles/bad");
        assert!(cfg.dry_run);
        assert_eq!(cfg.wal.segment_bytes, 4 << 20);
        assert_eq!(cfg.wal.slots, 6);
        assert_eq!(cfg.wal.sync, WalSync::Fdatasync);
        assert!(cfg.wal.allow_volatile);

        // Defaults match ServerConfig / WalTuning::default() (4 slots x 64 MiB).
        let Command::StoreDeleteKey(def) = parse_args([
            "store",
            "delete-key",
            "--data-dir=/tmp/rk",
            "--dry-run",
            "--dry-run=false",
            "--",
            "-weird-key",
        ])
        .unwrap() else {
            panic!("expected StoreDeleteKey");
        };
        assert_eq!(def.key, "-weird-key");
        assert!(!def.dry_run);
        assert_eq!(def.wal, WalTuning::default());

        // Help variants.
        assert!(matches!(parse_args(["store"]).unwrap(), Command::Help));
        assert!(matches!(
            parse_args(["store", "delete-key", "--help"]).unwrap(),
            Command::Help
        ));

        // Reject missing --data-dir, missing key, extra keys, empty key, invalid WAL geometry, unknown subcommand.
        for bad in [
            &["store", "nope"][..],
            &["store", "delete-key", "/registry/clusterroles/a"],
            &["store", "delete-key", "--data-dir", "/tmp/rk"],
            &["store", "delete-key", "--data-dir", "/tmp/rk", ""],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "--wal-slots",
                "1",
                "/registry/a",
            ],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "--wal-segment-mib",
                "0",
                "/registry/a",
            ],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "--wal-segment-mib",
                "17592186044416",
                "/registry/a",
            ],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "/registry/a",
                "/registry/b",
            ],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "--bogus",
                "/registry/a",
            ],
        ] {
            assert!(parse_args(bad.iter().copied()).is_err(), "{bad:?}");
        }
    }
}
