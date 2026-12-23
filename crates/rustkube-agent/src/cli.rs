//! Strict, fail-closed CLI parser for the thin portable `rustkube-agent` binary.
//!
//! Enforces the invariants formally proved in `RustKube.N1PortableCore`:
//! - Requires explicit control-plane authentication (`--kubeconfig`, or
//!   `--server` paired with `--token`, `--token-file`, or
//!   `--client-cert` + `--client-key`).
//! - Requires an explicit `--node-name`.
//! - Requires an explicit runtime mode (`--cri-endpoint` when compiled with
//!   `--features cri`, or explicit `--fake-runtime`); mutually exclusive and
//!   never silently falls back to `--fake-runtime`.

use std::path::PathBuf;
use std::time::Duration;

use rk_kubelet::node_shutdown::{NodeShutdownConfig, parse_grace};

use crate::control::{Request, drain_budget};

/// Default data directory when `--data-dir` is omitted.
pub(crate) const DEFAULT_DATA_DIR: &str = "rustkube-agent-data";

/// Top-level CLI dispatch: either run the node agent or send a local control
/// command (`drain` / `rejoin` / `status`) to an already-running agent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Command {
    /// Run the worker node agent.
    Run(Box<AgentArgs>),
    /// Send a local control request over `<data-dir>/agent.sock`.
    Control(ControlArgs),
}

/// Parsed arguments for `rustkube-agent drain|rejoin|status`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ControlArgs {
    /// Request to send to the running agent.
    pub(crate) request: Request,
    /// Agent data directory holding `agent.sock`.
    pub(crate) data_dir: PathBuf,
    /// Exit 0 quietly when no agent is running.
    pub(crate) if_running: bool,
}

/// Validated runtime mode selected by CLI flags.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeMode {
    /// External CRI v1 runtime endpoint (requires `--features cri`).
    Cri {
        /// CRI endpoint string (Unix socket path, `unix:///...`,
        /// `npipe:////./pipe/<name>`, or `\\.\pipe\<name>`).
        endpoint: String,
        /// Optional private staging root for projected/emptyDir mounts.
        staging_root: Option<PathBuf>,
        /// Opt-in flag allowing Windows `HostProcess` workloads (default OFF).
        allow_windows_host_process: bool,
        /// Optional macOS VM VirtioFS / 9p shared root (`<HOST_PATH>:<VM_PATH>`).
        vm_shared_dir: Option<String>,
        /// Opt-in macOS VM-backed Linux CRI mode (advertises `kubernetes.io/os=linux`
        /// with `rustkube.io/host-os=darwin` + `rustkube.io/runtime-isolation=vm`).
        vm_linux_cri: bool,
    },
    /// Opt-in native macOS non-OCI Seatbelt process runner (`--features macos-native-runner`).
    NativeMacOs {
        /// Canonical allowlisted executable directories (`--native-exec-allowlist`).
        allowlist: Vec<PathBuf>,
        /// Whether Seatbelt profiles permit outbound/inbound network access (default OFF).
        allow_network: bool,
    },
    /// Explicit opt-in deterministic fake runtime for bring-up / testing.
    Fake,
}

/// Validated control-plane authentication configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AuthConfig {
    /// Load API endpoint, CA, and credentials from a kubeconfig file.
    Kubeconfig(PathBuf),
    /// Direct server URL + explicit bearer token or mTLS client cert/key.
    Direct {
        /// API server URL (`https://...`).
        server: String,
        /// Optional CA bundle path.
        ca_cert: Option<PathBuf>,
        /// Optional literal bearer token.
        token: Option<String>,
        /// Optional bearer token file path.
        token_file: Option<PathBuf>,
        /// Optional mTLS client certificate + key pair.
        client_cert: Option<(PathBuf, PathBuf)>,
    },
}

/// Parsed, validated `rustkube-agent` startup arguments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AgentArgs {
    /// Kubernetes `Node` name.
    pub(crate) node_name: String,
    /// Control-plane connection and credentials.
    pub(crate) auth: AuthConfig,
    /// Node `InternalIP` addresses to advertise.
    pub(crate) node_ips: Vec<String>,
    /// Cluster DNS resolver IP addresses (`--cluster-dns`).
    pub(crate) cluster_dns: Vec<String>,
    /// Cluster DNS domain (`--cluster-domain`, default `"cluster.local"`).
    pub(crate) cluster_domain: Option<String>,
    /// Optional explicit CPU capacity override in millicores (`--node-cpu`).
    pub(crate) node_cpu_millis: Option<i64>,
    /// Optional explicit memory capacity override in MiB (`--node-memory`).
    pub(crate) node_memory_mib: Option<u64>,
    /// Local kubelet data directory.
    pub(crate) data_dir: PathBuf,
    /// Extra `key=value` node labels.
    pub(crate) labels: Vec<(String, String)>,
    /// Extra `key=value:Effect` node taints.
    pub(crate) taints: Vec<(String, String, String)>,
    /// Selected container runtime mode.
    pub(crate) runtime: RuntimeMode,
    /// Register Node + renew initial Lease once, then exit cleanly.
    pub(crate) oneshot_register: bool,
    /// Graceful node shutdown / sleep drain budget (`0` disables sleep/shutdown auto-drain).
    pub(crate) node_shutdown: NodeShutdownConfig,
    /// Automatically drain on host sleep / lid close and rejoin on wake (default ON).
    pub(crate) drain_on_sleep: bool,
    /// Drain pods (self-cordon + terminate while staying Ready) on SIGINT / SIGTERM before exit.
    pub(crate) drain_on_exit: bool,
}

/// Usage text printed for `--help`.
pub(crate) const USAGE: &str = "\
rustkube-agent — thin portable RustKube worker node agent (Linux / macOS / Windows)

USAGE:
  rustkube-agent --node-name <NAME> (--kubeconfig <PATH> | --server <URL> <AUTH>) <RUNTIME> [OPTIONS]
  rustkube-agent drain  [--grace <DUR>] [--critical <DUR>] [--data-dir <PATH>] [--if-running]
  rustkube-agent rejoin [--data-dir <PATH>] [--if-running]
  rustkube-agent status [--data-dir <PATH>] [--if-running]

AUTH (with --server):
  --ca-cert <PATH>           PEM CA bundle for verifying the API server
  --token <TOKEN>            Bearer token
  --token-file <PATH>        Path to bearer token file
  --client-cert <PATH>       PEM client certificate (requires --client-key)
  --client-key <PATH>        PEM client private key (requires --client-cert)

RUNTIME (required, mutually exclusive):
  --cri-endpoint <PATH>      Connect to a CRI v1 runtime (requires `--features cri`)
  --cri-staging-root <PATH>  Private mount staging root (only valid with --cri-endpoint)
  --allow-windows-host-process  Allow Windows HostProcess pods (default OFF; requires --cri-endpoint)
  --vm-shared-dir <HOST:VM>  Translate host volume/log paths into a Linux VM CRI runtime (macOS/Lima/Colima)
  --vm-linux-cri             Advertise VM-backed macOS CRI worker as kubernetes.io/os=linux (requires --vm-shared-dir)
  --enable-native-macos-runner  Opt-in native macOS Seatbelt non-OCI process runner (requires --features macos-native-runner & --native-exec-allowlist)
  --native-exec-allowlist <DIR> Allowlisted executable directory for native macOS runner (repeatable)
  --native-allow-network     Allow network access inside native macOS Seatbelt profiles (default OFF)
  --fake-runtime             Run with in-memory fake runtime (explicit opt-in for bring-up)

OPTIONS:
  --node-ip <IP>             Advertise node InternalIP (repeatable)
  --cluster-dns <IP>         Cluster DNS server IP for pods (repeatable)
  --cluster-domain <DOMAIN>  Cluster DNS domain (default: cluster.local)
  --node-cpu <MILLICORES>    Override advertised CPU capacity in millicores (1000..=4096000)
  --node-memory <MIB>        Override advertised memory capacity in MiB (128..=16777216)
  --data-dir <PATH>          Kubelet state root directory (default: ./rustkube-agent-data)
  --label <K=V>              Extra node label (repeatable)
  --taint <K=V:EFFECT>       Node taint (NoSchedule | PreferNoSchedule | NoExecute)
  --shutdown-grace-period <DUR>  Drain budget on host sleep/shutdown or --drain-on-exit (default: 20s on macOS, 30s elsewhere; 0 = off)
  --shutdown-grace-period-critical-pods <DUR>  Critical-pod share of --shutdown-grace-period (default: 1/3)
  --no-drain-on-sleep        Keep pods running across host sleep / lid close (default: drain on sleep, rejoin on wake)
  --drain-on-exit            Drain the node (self-cordon + terminate pods while staying Ready) on Ctrl-C / SIGTERM before exiting
  --oneshot-register         Register Node and initial Lease once, then exit
  -h, --help                 Show this help message

CONTROL COMMANDS (talk to running agent over <data-dir>/agent.sock):
  drain [--grace <DUR>] [--critical <DUR>]  Leave cluster quickly while staying connected (cordon + terminate pods; stays Ready)
  rejoin                     End a drain, reopen admission, and lift this agent's cordon
  status                     Show current leave mode and live Node cordon status
";

#[derive(Default)]
struct RawArgs {
    node_name: Option<String>,
    kubeconfig: Option<PathBuf>,
    server: Option<String>,
    ca_cert: Option<PathBuf>,
    token: Option<String>,
    token_file: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    node_ips: Vec<String>,
    cluster_dns: Vec<String>,
    cluster_domain: Option<String>,
    node_cpu_millis: Option<i64>,
    node_memory_mib: Option<u64>,
    data_dir: Option<PathBuf>,
    labels: Vec<(String, String)>,
    taints: Vec<(String, String, String)>,
    cri_endpoint: Option<String>,
    cri_staging_root: Option<PathBuf>,
    allow_windows_host_process: bool,
    vm_shared_dir: Option<String>,
    vm_linux_cri: bool,
    enable_native_macos_runner: bool,
    native_exec_allowlist: Vec<PathBuf>,
    native_allow_network: bool,
    fake_runtime: bool,
    oneshot_register: bool,
    shutdown_grace_period: Option<Duration>,
    shutdown_grace_period_critical: Option<Duration>,
    no_drain_on_sleep: bool,
    drain_on_exit: bool,
}

/// Parses CLI arguments into either a run command or a local control command.
/// Returns `Ok(None)` when `-h` / `--help` is requested.
///
/// # Errors
/// Returns a human-readable validation error (always failing closed).
pub(crate) fn parse_command<I, S>(iter: I) -> Result<Option<Command>, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut it = iter.into_iter().map(Into::into).peekable();
    match it.peek().map(String::as_str) {
        Some("drain" | "rejoin" | "status") => {
            let sub = it.next().unwrap_or_default();
            parse_control_args(&sub, it).map(|opt| opt.map(Command::Control))
        }
        _ => parse_args(it).map(|opt| opt.map(|a| Command::Run(Box::new(a)))),
    }
}

fn parse_control_args(
    sub: &str,
    mut it: impl Iterator<Item = String>,
) -> Result<Option<ControlArgs>, String> {
    let mut grace: Option<Duration> = None;
    let mut critical: Option<Duration> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut if_running = false;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--data-dir" => data_dir = Some(PathBuf::from(next_val(&mut it, "--data-dir")?)),
            "--if-running" => if_running = true,
            "--grace" if sub == "drain" => {
                let raw = next_val(&mut it, "--grace")?;
                grace = Some(parse_grace(&raw).map_err(|e| format!("--grace {raw:?}: {e}"))?);
            }
            "--critical" if sub == "drain" => {
                let raw = next_val(&mut it, "--critical")?;
                critical = Some(parse_grace(&raw).map_err(|e| format!("--critical {raw:?}: {e}"))?);
            }
            other => {
                return Err(format!(
                    "unknown argument {other:?} for `{sub}` (try --help)"
                ));
            }
        }
    }
    let request = match sub {
        "drain" => match (grace, critical) {
            (None, None) => Request::Drain(None),
            (None, Some(_)) => return Err("--critical requires --grace".to_owned()),
            (Some(total), crit) => {
                let crit = crit.unwrap_or_else(|| Duration::from_secs(total.as_secs() / 3));
                Request::Drain(Some(drain_budget(total, crit)?))
            }
        },
        "rejoin" => Request::Rejoin,
        "status" => Request::Status,
        other => return Err(format!("unknown subcommand {other:?}")),
    };
    Ok(Some(ControlArgs {
        request,
        data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
        if_running,
    }))
}

/// Parses and validates CLI arguments. Returns `Ok(None)` when `--help` is requested.
///
/// # Errors
/// Returns a human-readable validation error (always failing closed).
pub(crate) fn parse_args<I, S>(iter: I) -> Result<Option<AgentArgs>, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    parse_args_with_features_and_os(
        iter,
        cfg!(feature = "cri"),
        cfg!(feature = "macos-native-runner"),
        std::env::consts::OS,
    )
}

#[cfg(test)]
fn parse_args_with_cri_feature<I, S>(
    iter: I,
    cri_feature_compiled: bool,
) -> Result<Option<AgentArgs>, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    parse_args_with_features_and_os(iter, cri_feature_compiled, false, std::env::consts::OS)
}

#[cfg(test)]
fn parse_args_with_env<I, S>(
    iter: I,
    cri_feature_compiled: bool,
    target_os: &str,
) -> Result<Option<AgentArgs>, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    parse_args_with_features_and_os(iter, cri_feature_compiled, false, target_os)
}

fn parse_args_with_features_and_os<I, S>(
    iter: I,
    cri_feature_compiled: bool,
    native_macos_feature_compiled: bool,
    target_os: &str,
) -> Result<Option<AgentArgs>, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut raw = RawArgs::default();
    let mut it = iter.into_iter().map(Into::into);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--node-name" => raw.node_name = Some(next_val(&mut it, "--node-name")?),
            "--kubeconfig" => {
                raw.kubeconfig = Some(PathBuf::from(next_val(&mut it, "--kubeconfig")?));
            }
            "--server" => raw.server = Some(next_val(&mut it, "--server")?),
            "--ca-cert" => raw.ca_cert = Some(PathBuf::from(next_val(&mut it, "--ca-cert")?)),
            "--token" => raw.token = Some(next_val(&mut it, "--token")?),
            "--token-file" => {
                raw.token_file = Some(PathBuf::from(next_val(&mut it, "--token-file")?));
            }
            "--client-cert" => {
                raw.client_cert = Some(PathBuf::from(next_val(&mut it, "--client-cert")?));
            }
            "--client-key" => {
                raw.client_key = Some(PathBuf::from(next_val(&mut it, "--client-key")?));
            }
            "--node-ip" => {
                let raw_ip = next_val(&mut it, "--node-ip")?;
                let parsed: std::net::IpAddr = raw_ip
                    .parse()
                    .map_err(|e| format!("--node-ip {raw_ip:?} is not a valid IP address: {e}"))?;
                raw.node_ips.push(parsed.to_canonical().to_string());
            }
            "--cluster-dns" => {
                let ip = next_val(&mut it, "--cluster-dns")?;
                if ip.parse::<std::net::IpAddr>().is_err() {
                    return Err(format!("--cluster-dns {ip:?} is not a valid IP address"));
                }
                raw.cluster_dns.push(ip);
            }
            "--cluster-domain" => {
                let dom = next_val(&mut it, "--cluster-domain")?;
                let normalized = rk_kubelet::dns::normalize_cluster_domain(&dom)
                    .ok_or_else(|| format!("--cluster-domain {dom:?} is not a valid DNS domain"))?;
                raw.cluster_domain = Some(normalized);
            }
            "--node-cpu" => {
                let raw_cpu = next_val(&mut it, "--node-cpu")?;
                let millis = raw_cpu
                    .parse::<i64>()
                    .map_err(|e| format!("--node-cpu {raw_cpu:?}: {e}"))?;
                if !(rk_kubelet::host_probe::MIN_CPU_MILLIS
                    ..=rk_kubelet::host_probe::MAX_CPU_MILLIS)
                    .contains(&millis)
                {
                    return Err(format!(
                        "--node-cpu {millis} out of range ({}..={})",
                        rk_kubelet::host_probe::MIN_CPU_MILLIS,
                        rk_kubelet::host_probe::MAX_CPU_MILLIS
                    ));
                }
                raw.node_cpu_millis = Some(millis);
            }
            "--node-memory" => {
                let raw_mem = next_val(&mut it, "--node-memory")?;
                let mib = raw_mem
                    .parse::<u64>()
                    .map_err(|e| format!("--node-memory {raw_mem:?}: {e}"))?;
                if !(128..=16_777_216).contains(&mib) {
                    return Err(format!(
                        "--node-memory {mib} MiB out of range (128..=16777216)"
                    ));
                }
                raw.node_memory_mib = Some(mib);
            }
            "--data-dir" => raw.data_dir = Some(PathBuf::from(next_val(&mut it, "--data-dir")?)),
            "--label" => {
                let kv = next_val(&mut it, "--label")?;
                let Some((k, v)) = kv.split_once('=') else {
                    return Err(format!("--label {kv:?} must be formatted as key=value"));
                };
                if k.is_empty() {
                    return Err("--label key must not be empty".to_owned());
                }
                raw.labels.push((k.to_owned(), v.to_owned()));
            }
            "--taint" => {
                let spec = next_val(&mut it, "--taint")?;
                raw.taints.push(parse_taint(&spec)?);
            }
            "--cri-endpoint" => {
                raw.cri_endpoint = Some(next_val(&mut it, "--cri-endpoint")?);
            }
            "--cri-staging-root" => {
                raw.cri_staging_root =
                    Some(PathBuf::from(next_val(&mut it, "--cri-staging-root")?));
            }
            "--allow-windows-host-process" => raw.allow_windows_host_process = true,
            "--vm-shared-dir" => {
                raw.vm_shared_dir = Some(next_val(&mut it, "--vm-shared-dir")?);
            }
            "--vm-linux-cri" => raw.vm_linux_cri = true,
            "--enable-native-macos-runner" => raw.enable_native_macos_runner = true,
            "--native-exec-allowlist" => {
                raw.native_exec_allowlist
                    .push(PathBuf::from(next_val(&mut it, "--native-exec-allowlist")?));
            }
            "--native-allow-network" => raw.native_allow_network = true,
            "--fake-runtime" => raw.fake_runtime = true,
            "--oneshot-register" => raw.oneshot_register = true,
            other => parse_leave_flag(other, &mut it, &mut raw)?,
        }
    }
    validate_raw(
        raw,
        cri_feature_compiled,
        native_macos_feature_compiled,
        target_os,
    )
    .map(Some)
}

fn parse_leave_flag(
    flag: &str,
    it: &mut impl Iterator<Item = String>,
    raw: &mut RawArgs,
) -> Result<(), String> {
    match flag {
        "--shutdown-grace-period" => {
            let val = next_val(it, "--shutdown-grace-period")?;
            raw.shutdown_grace_period = Some(
                parse_grace(&val).map_err(|e| format!("--shutdown-grace-period {val:?}: {e}"))?,
            );
            Ok(())
        }
        "--shutdown-grace-period-critical-pods" => {
            let val = next_val(it, "--shutdown-grace-period-critical-pods")?;
            raw.shutdown_grace_period_critical = Some(
                parse_grace(&val)
                    .map_err(|e| format!("--shutdown-grace-period-critical-pods {val:?}: {e}"))?,
            );
            Ok(())
        }
        "--no-drain-on-sleep" => {
            raw.no_drain_on_sleep = true;
            Ok(())
        }
        "--drain-on-exit" => {
            raw.drain_on_exit = true;
            Ok(())
        }
        other => Err(format!("unknown argument {other:?} (try --help)")),
    }
}

fn next_val(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    let Some(val) = it.next() else {
        return Err(format!("missing value for {flag}"));
    };
    if val.is_empty() {
        return Err(format!("{flag} value must not be empty"));
    }
    Ok(val)
}

fn validate_server_url(server: &str) -> Result<(), String> {
    if server
        .chars()
        .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err("--server URL must not contain whitespace or control characters".to_owned());
    }
    if server.contains('?') || server.contains('#') {
        return Err(
            "--server URL must not contain query (?) or fragment (#) components".to_owned(),
        );
    }
    let (is_https, rest) = if let Some(rest) = server.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = server.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(
            "--server URL must use https:// (or loopback http:// for local testing)".to_owned(),
        );
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return Err(
            "--server URL must not embed userinfo/credentials (use --token or --client-cert)"
                .to_owned(),
        );
    }
    if authority.is_empty() {
        return Err("--server URL is missing a host".to_owned());
    }
    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            return Err("--server URL has an unclosed IPv6 bracket".to_owned());
        };
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err("--server URL has invalid trailing characters after ']'".to_owned());
        };
        (h, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err("--server URL has an empty host".to_owned());
    }
    if let Some(p) = port_str {
        let parsed_port = p
            .parse::<u16>()
            .map_err(|_parse_err| "--server URL has an invalid TCP port".to_owned())?;
        if parsed_port == 0 {
            return Err("--server URL port must be in 1..=65535".to_owned());
        }
    }
    if is_https {
        return Ok(());
    }
    let is_loopback =
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    if is_loopback {
        return Ok(());
    }
    Err("--server uses cleartext http:// for a non-loopback host (https:// is required)".to_owned())
}

fn validate_node_ips(raw_ips: &[String], allow_loopback: bool) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(raw_ips.len());
    let mut seen_v4 = false;
    let mut seen_v6 = false;
    for raw in raw_ips {
        let ip = raw
            .parse::<std::net::IpAddr>()
            .map_err(|e| format!("--node-ip {raw:?} is not a valid IP address: {e}"))?
            .to_canonical();
        let is_link_local = match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local(),
            std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        };
        let is_broadcast = matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
        if ip.is_unspecified() || ip.is_multicast() || is_link_local || is_broadcast {
            return Err(format!(
                "--node-ip {ip} must not be unspecified, multicast, link-local, or broadcast"
            ));
        }
        if ip.is_loopback() && !allow_loopback {
            return Err(format!(
                "--node-ip {ip} is loopback (permitted only with --fake-runtime)"
            ));
        }
        let s = ip.to_string();
        if out.contains(&s) {
            continue;
        }
        match ip {
            std::net::IpAddr::V4(_) => {
                if seen_v4 {
                    return Err("at most one IPv4 --node-ip is permitted".to_owned());
                }
                seen_v4 = true;
            }
            std::net::IpAddr::V6(_) => {
                if seen_v6 {
                    return Err("at most one IPv6 --node-ip is permitted".to_owned());
                }
                seen_v6 = true;
            }
        }
        out.push(s);
    }
    Ok(out)
}

fn parse_taint(spec: &str) -> Result<(String, String, String), String> {
    let Some((kv, effect)) = spec.rsplit_once(':') else {
        return Err(format!(
            "--taint {spec:?} must be formatted as key=value:Effect"
        ));
    };
    if !matches!(effect, "NoSchedule" | "PreferNoSchedule" | "NoExecute") {
        return Err(format!(
            "--taint {spec:?}: invalid effect {effect:?} (expected NoSchedule, PreferNoSchedule, or NoExecute)"
        ));
    }
    let (key, val) = kv.split_once('=').unwrap_or((kv, ""));
    if key.is_empty() {
        return Err(format!("--taint {spec:?}: key must not be empty"));
    }
    Ok((key.to_owned(), val.to_owned(), effect.to_owned()))
}

fn validate_auth(raw: &mut RawArgs) -> Result<AuthConfig, String> {
    match (raw.kubeconfig.take(), raw.server.take()) {
        (Some(_), Some(_)) => Err("--kubeconfig and --server are mutually exclusive".to_owned()),
        (Some(kc), None) => Ok(AuthConfig::Kubeconfig(kc)),
        (None, Some(server)) => {
            validate_server_url(&server)?;
            let client_cert = match (raw.client_cert.take(), raw.client_key.take()) {
                (Some(c), Some(k)) => Some((c, k)),
                (Some(_), None) | (None, Some(_)) => {
                    return Err("--client-cert and --client-key must be set together".to_owned());
                }
                (None, None) => None,
            };
            if raw.token.is_none() && raw.token_file.is_none() && client_cert.is_none() {
                return Err(
                    "--server requires explicit authentication (--token, --token-file, or --client-cert + --client-key)"
                        .to_owned(),
                );
            }
            Ok(AuthConfig::Direct {
                server,
                ca_cert: raw.ca_cert.take(),
                token: raw.token.take(),
                token_file: raw.token_file.take(),
                client_cert,
            })
        }
        (None, None) => Err("either --kubeconfig or --server is required".to_owned()),
    }
}

fn validate_runtime(
    raw: &mut RawArgs,
    cri_feature_compiled: bool,
    native_macos_feature_compiled: bool,
    target_os: &str,
) -> Result<RuntimeMode, String> {
    if raw.cri_staging_root.is_some() && raw.cri_endpoint.is_none() {
        return Err("--cri-staging-root requires --cri-endpoint".to_owned());
    }
    if raw.allow_windows_host_process && raw.cri_endpoint.is_none() {
        return Err("--allow-windows-host-process requires --cri-endpoint".to_owned());
    }
    if (raw.vm_shared_dir.is_some() || raw.vm_linux_cri) && target_os != "macos" {
        return Err(format!(
            "--vm-shared-dir and --vm-linux-cri are only supported on macOS hosts (current host OS: {target_os})"
        ));
    }
    if raw.vm_shared_dir.is_some() && raw.cri_endpoint.is_none() {
        return Err("--vm-shared-dir requires --cri-endpoint".to_owned());
    }
    if raw.vm_linux_cri && (raw.cri_endpoint.is_none() || raw.vm_shared_dir.is_none()) {
        return Err("--vm-linux-cri requires both --cri-endpoint and --vm-shared-dir".to_owned());
    }
    if (!raw.native_exec_allowlist.is_empty() || raw.native_allow_network)
        && !raw.enable_native_macos_runner
    {
        return Err(
            "--native-exec-allowlist and --native-allow-network require --enable-native-macos-runner"
                .to_owned(),
        );
    }

    match (
        raw.cri_endpoint.take(),
        raw.enable_native_macos_runner,
        raw.fake_runtime,
    ) {
        (Some(_), true, _) | (Some(_), _, true) | (_, true, true) => Err(
            "--cri-endpoint, --enable-native-macos-runner, and --fake-runtime are mutually exclusive"
                .to_owned(),
        ),
        (Some(endpoint), false, false) => {
            if !cri_feature_compiled {
                return Err(
                    "--cri-endpoint requires building rustkube-agent with `--features cri` on a supported CRI target"
                        .to_owned(),
                );
            }
            if endpoint.is_empty() {
                return Err("--cri-endpoint must not be empty".to_owned());
            }
            Ok(RuntimeMode::Cri {
                endpoint,
                staging_root: raw.cri_staging_root.take(),
                allow_windows_host_process: raw.allow_windows_host_process,
                vm_shared_dir: raw.vm_shared_dir.take(),
                vm_linux_cri: raw.vm_linux_cri,
            })
        }
        (None, true, false) => {
            if !native_macos_feature_compiled {
                return Err(
                    "--enable-native-macos-runner requires building rustkube-agent with `--features macos-native-runner`"
                        .to_owned(),
                );
            }
            if target_os != "macos" {
                return Err(format!(
                    "--enable-native-macos-runner is only supported on macOS hosts (current host OS: {target_os})"
                ));
            }
            if raw.native_exec_allowlist.is_empty() {
                return Err(
                    "--enable-native-macos-runner requires at least one --native-exec-allowlist <DIR>"
                        .to_owned(),
                );
            }
            if raw.taints.iter().any(|(k, v, e)| {
                k == "rustkube.io/native-macos" && (v != "true" || e != "NoSchedule")
            }) {
                return Err(
                    "--taint cannot override mandatory rustkube.io/native-macos=true:NoSchedule taint"
                        .to_owned(),
                );
            }
            Ok(RuntimeMode::NativeMacOs {
                allowlist: std::mem::take(&mut raw.native_exec_allowlist),
                allow_network: raw.native_allow_network,
            })
        }
        (None, false, true) => Ok(RuntimeMode::Fake),
        (None, false, false) => Err(
            "an explicit runtime mode is required (--cri-endpoint, --enable-native-macos-runner, or --fake-runtime)"
                .to_owned(),
        ),
    }
}

fn validate_raw(
    mut raw: RawArgs,
    cri_feature_compiled: bool,
    native_macos_feature_compiled: bool,
    target_os: &str,
) -> Result<AgentArgs, String> {
    let Some(node_name) = raw.node_name.take().filter(|s| !s.is_empty()) else {
        return Err("--node-name is required".to_owned());
    };
    let auth = validate_auth(&mut raw)?;
    let runtime = validate_runtime(
        &mut raw,
        cri_feature_compiled,
        native_macos_feature_compiled,
        target_os,
    )?;
    if matches!(runtime, RuntimeMode::NativeMacOs { .. })
        && matches!(auth, AuthConfig::Direct { token: Some(_), .. })
    {
        return Err(
            "literal --token on the command line is forbidden with --enable-native-macos-runner (use --token-file, --client-cert + --client-key, or --kubeconfig)"
                .to_owned(),
        );
    }
    let node_ips = validate_node_ips(&raw.node_ips, raw.fake_runtime)?;
    // On macOS, IOKit forces sleep after 30 s; default to 20 s total so drain
    // + cordon write finish well inside the IOKit ceiling.
    let default_period = if target_os == "macos" {
        Some(Duration::from_secs(20))
    } else {
        None
    };
    let period = raw.shutdown_grace_period.or(default_period);
    let node_shutdown =
        NodeShutdownConfig::from_flags(period, raw.shutdown_grace_period_critical, None)
            .map_err(|e| format!("invalid --shutdown-grace-period* flags: {e}"))?;

    Ok(AgentArgs {
        node_name,
        auth,
        node_ips,
        cluster_dns: raw.cluster_dns,
        cluster_domain: raw.cluster_domain,
        node_cpu_millis: raw.node_cpu_millis,
        node_memory_mib: raw.node_memory_mib,
        data_dir: raw
            .data_dir
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
        labels: raw.labels,
        taints: raw.taints,
        runtime,
        oneshot_register: raw.oneshot_register,
        node_shutdown,
        drain_on_sleep: !raw.no_drain_on_sleep,
        drain_on_exit: raw.drain_on_exit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_silently_uses_fake_runtime() {
        let err = parse_args_with_cri_feature(
            [
                "--node-name",
                "win-1",
                "--server",
                "https://10.0.0.1:6443",
                "--token",
                "t",
            ],
            false,
        )
        .unwrap_err();
        assert!(err.contains("explicit runtime mode"), "{err}");
    }

    #[test]
    fn cri_requires_compiled_feature() {
        let err = parse_args_with_cri_feature(
            [
                "--node-name",
                "lin-1",
                "--server",
                "https://10.0.0.1:6443",
                "--token",
                "t",
                "--cri-endpoint",
                "/run/containerd/containerd.sock",
            ],
            false,
        )
        .unwrap_err();
        assert!(err.contains("--features cri"), "{err}");

        let ok = parse_args_with_cri_feature(
            [
                "--node-name",
                "lin-1",
                "--server",
                "https://10.0.0.1:6443",
                "--token",
                "t",
                "--cri-endpoint",
                "/run/containerd/containerd.sock",
            ],
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            ok.runtime,
            RuntimeMode::Cri {
                endpoint: "/run/containerd/containerd.sock".to_owned(),
                staging_root: None,
                allow_windows_host_process: false,
                vm_shared_dir: None,
                vm_linux_cri: false,
            }
        );

        let win_ok = parse_args_with_cri_feature(
            [
                "--node-name",
                "win-1",
                "--server",
                "https://10.0.0.1:6443",
                "--token",
                "t",
                "--cri-endpoint",
                "npipe:////./pipe/containerd-containerd",
                "--allow-windows-host-process",
            ],
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            win_ok.runtime,
            RuntimeMode::Cri {
                endpoint: "npipe:////./pipe/containerd-containerd".to_owned(),
                staging_root: None,
                allow_windows_host_process: true,
                vm_shared_dir: None,
                vm_linux_cri: false,
            }
        );
    }

    #[test]
    fn macos_vm_cli_flags_enforce_shared_dir_and_macos_host() {
        let mac_vm_ok = parse_args_with_env(
            [
                "--node-name",
                "mac-1",
                "--server",
                "https://10.0.0.1:6443",
                "--token",
                "t",
                "--cri-endpoint",
                "/Users/alice/.lima/rk/sock/containerd.sock",
                "--vm-shared-dir",
                "/Users/alice/.rk-vm:/mnt/rk-vm",
                "--vm-linux-cri",
            ],
            true,
            "macos",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            mac_vm_ok.runtime,
            RuntimeMode::Cri {
                endpoint: "/Users/alice/.lima/rk/sock/containerd.sock".to_owned(),
                staging_root: None,
                allow_windows_host_process: false,
                vm_shared_dir: Some("/Users/alice/.rk-vm:/mnt/rk-vm".to_owned()),
                vm_linux_cri: true,
            }
        );

        // Both VM flags must be refused on Linux and Windows hosts.
        for non_mac in ["linux", "windows"] {
            assert!(
                parse_args_with_env(
                    [
                        "--node-name",
                        "non-mac-1",
                        "--server",
                        "https://10.0.0.1:6443",
                        "--token",
                        "t",
                        "--cri-endpoint",
                        "/run/containerd/containerd.sock",
                        "--vm-shared-dir",
                        "/var/lib/rk:/mnt/rk",
                    ],
                    true,
                    non_mac,
                )
                .is_err()
            );
        }

        assert!(
            parse_args_with_env(
                [
                    "--node-name",
                    "mac-1",
                    "--server",
                    "https://10.0.0.1:6443",
                    "--token",
                    "t",
                    "--cri-endpoint",
                    "/Users/alice/.lima/rk/sock/containerd.sock",
                    "--vm-linux-cri",
                ],
                true,
                "macos",
            )
            .is_err()
        );

        assert!(
            parse_args_with_cri_feature(
                [
                    "--node-name",
                    "win-1",
                    "--server",
                    "https://10.0.0.1:6443",
                    "--token",
                    "t",
                    "--fake-runtime",
                    "--allow-windows-host-process",
                ],
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn transport_and_node_ip_hardening_reject_cleartext_remote_and_bad_ips() {
        // Remote cleartext HTTP, userinfo, query/fragment, bad port, and bracket tricks fail closed.
        for bad_server in [
            "http://100.64.0.1:6443",
            "http://localhost:x@evil.com",
            "http://127.0.0.1:80@evil.com",
            "http://[::1]@evil.com",
            "http://[::1].evil.com:6443",
            "http://localhost:99999",
            "http://localhost:abc",
            "http://127.0.0.2:6443",
            "https://user:SUPERSECRET@100.64.0.1:6443",
            "https://100.64.0.1:6443?tok=1",
            "https://:6443",
        ] {
            let err = parse_args_with_cri_feature(
                [
                    "--node-name",
                    "mac-1",
                    "--server",
                    bad_server,
                    "--token",
                    "t",
                    "--fake-runtime",
                ],
                false,
            )
            .unwrap_err();
            assert!(
                !err.contains("SUPERSECRET"),
                "error must never echo embedded credentials: {err}"
            );
        }
        assert!(
            parse_args_with_cri_feature(
                [
                    "--node-name",
                    "mac-1",
                    "--server",
                    "http://127.0.0.1:6443",
                    "--token",
                    "t",
                    "--fake-runtime",
                ],
                false,
            )
            .is_ok()
        );
        // Unspecified, multicast, link-local, broadcast, IPv4-mapped bad IPs, and malformed IPs fail.
        for bad_ip in [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
            "224.0.0.1",
            "ff02::1",
            "169.254.169.254",
            "fe80::1",
            "255.255.255.255",
            "not-an-ip",
        ] {
            assert!(
                parse_args_with_cri_feature(
                    [
                        "--node-name",
                        "mac-1",
                        "--server",
                        "https://100.64.0.1:6443",
                        "--token",
                        "t",
                        "--node-ip",
                        bad_ip,
                        "--fake-runtime",
                    ],
                    false,
                )
                .is_err(),
                "expected bad --node-ip {bad_ip} to fail"
            );
        }
        // Loopback --node-ip is rejected under CRI mode (allowed only with --fake-runtime).
        assert!(
            parse_args_with_cri_feature(
                [
                    "--node-name",
                    "lin-1",
                    "--server",
                    "https://100.64.0.1:6443",
                    "--token",
                    "t",
                    "--node-ip",
                    "127.0.0.1",
                    "--cri-endpoint",
                    "/run/containerd/containerd.sock",
                ],
                true,
            )
            .is_err()
        );
        // Canonicalized IPv4-mapped IPv6 + dual-stack IPv6 + duplicate dedup succeed.
        let ok = parse_args_with_cri_feature(
            [
                "--node-name",
                "mac-1",
                "--server",
                "https://100.64.0.1:6443",
                "--token",
                "t",
                "--node-ip",
                "::ffff:100.64.0.42",
                "--node-ip",
                "100.64.0.42",
                "--node-ip",
                "fd7a:115c:a1e0::1",
                "--fake-runtime",
            ],
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            ok.node_ips,
            vec!["100.64.0.42".to_owned(), "fd7a:115c:a1e0::1".to_owned()]
        );
    }

    #[test]
    fn native_macos_runner_enforces_triple_opt_in_and_allowlist() {
        // Requires feature compiled.
        assert!(
            parse_args_with_features_and_os(
                [
                    "--node-name",
                    "mac-native-1",
                    "--server",
                    "https://10.0.0.1:6443",
                    "--token",
                    "t",
                    "--enable-native-macos-runner",
                    "--native-exec-allowlist",
                    "/opt/rk-runners",
                ],
                false,
                false,
                "macos",
            )
            .is_err()
        );
        // Requires macOS host.
        for non_mac in ["linux", "windows"] {
            assert!(
                parse_args_with_features_and_os(
                    [
                        "--node-name",
                        "non-mac",
                        "--server",
                        "https://10.0.0.1:6443",
                        "--token",
                        "t",
                        "--enable-native-macos-runner",
                        "--native-exec-allowlist",
                        "/opt/rk-runners",
                    ],
                    false,
                    true,
                    non_mac,
                )
                .is_err()
            );
        }
        // Requires non-empty --native-exec-allowlist.
        assert!(
            parse_args_with_features_and_os(
                [
                    "--node-name",
                    "mac-native-1",
                    "--server",
                    "https://10.0.0.1:6443",
                    "--token",
                    "t",
                    "--enable-native-macos-runner",
                ],
                false,
                true,
                "macos",
            )
            .is_err()
        );
        // Succeeds on macOS with feature compiled, token-file, and allowlist; network defaults OFF.
        let ok = parse_args_with_features_and_os(
            [
                "--node-name",
                "mac-native-1",
                "--server",
                "https://10.0.0.1:6443",
                "--token-file",
                "/etc/rk/token",
                "--enable-native-macos-runner",
                "--native-exec-allowlist",
                "/opt/rk-runners",
            ],
            false,
            true,
            "macos",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            ok.runtime,
            RuntimeMode::NativeMacOs {
                allowlist: vec![PathBuf::from("/opt/rk-runners")],
                allow_network: false,
            }
        );
    }

    #[test]
    fn native_macos_runner_rejects_literal_token_and_conflicting_taint() {
        // Rejects literal --token on argv under native macOS runner.
        assert!(
            parse_args_with_features_and_os(
                [
                    "--node-name",
                    "mac-native-1",
                    "--server",
                    "https://10.0.0.1:6443",
                    "--token",
                    "secret-in-argv",
                    "--enable-native-macos-runner",
                    "--native-exec-allowlist",
                    "/opt/rk-runners",
                ],
                false,
                true,
                "macos",
            )
            .is_err()
        );
        // Rejects conflicting --taint on rustkube.io/native-macos.
        assert!(
            parse_args_with_features_and_os(
                [
                    "--node-name",
                    "mac-native-1",
                    "--server",
                    "https://10.0.0.1:6443",
                    "--token-file",
                    "/etc/rk/token",
                    "--taint",
                    "rustkube.io/native-macos=false:NoSchedule",
                    "--enable-native-macos-runner",
                    "--native-exec-allowlist",
                    "/opt/rk-runners",
                ],
                false,
                true,
                "macos",
            )
            .is_err()
        );
    }

    #[test]
    fn runtime_flags_are_mutually_exclusive() {
        let err = parse_args_with_cri_feature(
            [
                "--node-name",
                "n1",
                "--kubeconfig",
                "/tmp/kc",
                "--cri-endpoint",
                "/run/cri.sock",
                "--fake-runtime",
            ],
            true,
        )
        .unwrap_err();
        assert!(err.contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn requires_explicit_auth_and_node_name() {
        let err = parse_args_with_cri_feature(
            [
                "--node-name",
                "n1",
                "--server",
                "https://10.0.0.1:6443",
                "--fake-runtime",
            ],
            false,
        )
        .unwrap_err();
        assert!(err.contains("explicit authentication"), "{err}");

        let err2 =
            parse_args_with_cri_feature(["--kubeconfig", "/tmp/kc", "--fake-runtime"], false)
                .unwrap_err();
        assert!(err2.contains("--node-name"), "{err2}");
    }

    #[test]
    fn parses_leave_and_sleep_drain_flags_with_macos_default_grace() {
        let mac = parse_args_with_features_and_os(
            [
                "--node-name",
                "mbp-1",
                "--kubeconfig",
                "/tmp/kc",
                "--fake-runtime",
            ],
            false,
            false,
            "macos",
        )
        .unwrap()
        .unwrap();
        assert_eq!(mac.node_shutdown.grace_period, Duration::from_secs(20));
        assert_eq!(
            mac.node_shutdown.grace_period_critical_pods,
            Duration::from_secs(6)
        );
        assert!(mac.drain_on_sleep);
        assert!(!mac.drain_on_exit);

        let custom = parse_args_with_features_and_os(
            [
                "--node-name",
                "mbp-1",
                "--kubeconfig",
                "/tmp/kc",
                "--fake-runtime",
                "--shutdown-grace-period",
                "12s",
                "--shutdown-grace-period-critical-pods",
                "4s",
                "--no-drain-on-sleep",
                "--drain-on-exit",
            ],
            false,
            false,
            "macos",
        )
        .unwrap()
        .unwrap();
        assert_eq!(custom.node_shutdown.grace_period, Duration::from_secs(12));
        assert_eq!(
            custom.node_shutdown.grace_period_critical_pods,
            Duration::from_secs(4)
        );
        assert!(!custom.drain_on_sleep);
        assert!(custom.drain_on_exit);

        // Critical > total fails closed.
        assert!(
            parse_args_with_features_and_os(
                [
                    "--node-name",
                    "mbp-1",
                    "--kubeconfig",
                    "/tmp/kc",
                    "--fake-runtime",
                    "--shutdown-grace-period",
                    "5s",
                    "--shutdown-grace-period-critical-pods",
                    "10s",
                ],
                false,
                false,
                "macos",
            )
            .is_err()
        );
    }

    #[test]
    fn parses_control_subcommands_drain_rejoin_status() {
        let d = parse_command([
            "drain",
            "--grace",
            "15s",
            "--data-dir",
            "/tmp/rk",
            "--if-running",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            d,
            Command::Control(ControlArgs {
                request: Request::Drain(Some(NodeShutdownConfig::new(
                    Duration::from_secs(15),
                    Duration::from_secs(5),
                ))),
                data_dir: PathBuf::from("/tmp/rk"),
                if_running: true,
            })
        );

        let r = parse_command(["rejoin"]).unwrap().unwrap();
        assert_eq!(
            r,
            Command::Control(ControlArgs {
                request: Request::Rejoin,
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                if_running: false,
            })
        );

        let s = parse_command(["status", "--if-running"]).unwrap().unwrap();
        assert_eq!(
            s,
            Command::Control(ControlArgs {
                request: Request::Status,
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                if_running: true,
            })
        );

        assert!(parse_command(["drain", "--critical", "5s"]).is_err());
        assert!(parse_command(["drain", "--grace", "0s"]).is_err());
        assert!(parse_command(["rejoin", "--grace", "5s"]).is_err());
        assert_eq!(parse_command(["drain", "--help"]).unwrap(), None);
    }
}
