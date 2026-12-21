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
}

/// Usage text printed for `--help`.
pub(crate) const USAGE: &str = "\
rustkube-agent — thin portable RustKube worker node agent (Linux / macOS / Windows)

USAGE:
  rustkube-agent --node-name <NAME> (--kubeconfig <PATH> | --server <URL> <AUTH>) <RUNTIME> [OPTIONS]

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
  --oneshot-register         Register Node and initial Lease once, then exit
  -h, --help                 Show this help message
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
    fake_runtime: bool,
    oneshot_register: bool,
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
    parse_args_with_env(iter, cfg!(feature = "cri"), std::env::consts::OS)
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
    parse_args_with_env(iter, cri_feature_compiled, std::env::consts::OS)
}

fn parse_args_with_env<I, S>(
    iter: I,
    cri_feature_compiled: bool,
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
            "--node-ip" => raw.node_ips.push(next_val(&mut it, "--node-ip")?),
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
            "--fake-runtime" => raw.fake_runtime = true,
            "--oneshot-register" => raw.oneshot_register = true,
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    validate_raw(raw, cri_feature_compiled, target_os).map(Some)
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

fn validate_raw(
    raw: RawArgs,
    cri_feature_compiled: bool,
    target_os: &str,
) -> Result<AgentArgs, String> {
    let Some(node_name) = raw.node_name.filter(|s| !s.is_empty()) else {
        return Err("--node-name is required".to_owned());
    };

    let auth = match (raw.kubeconfig, raw.server) {
        (Some(_), Some(_)) => {
            return Err("--kubeconfig and --server are mutually exclusive".to_owned());
        }
        (Some(kc), None) => AuthConfig::Kubeconfig(kc),
        (None, Some(server)) => {
            let client_cert = match (raw.client_cert, raw.client_key) {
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
            AuthConfig::Direct {
                server,
                ca_cert: raw.ca_cert,
                token: raw.token,
                token_file: raw.token_file,
                client_cert,
            }
        }
        (None, None) => {
            return Err("either --kubeconfig or --server is required".to_owned());
        }
    };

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

    let runtime = match (raw.cri_endpoint, raw.fake_runtime) {
        (Some(_), true) => {
            return Err("--cri-endpoint and --fake-runtime are mutually exclusive".to_owned());
        }
        (Some(endpoint), false) => {
            if !cri_feature_compiled {
                return Err(
                    "--cri-endpoint requires building rustkube-agent with `--features cri` on a supported CRI target"
                        .to_owned(),
                );
            }
            if endpoint.is_empty() {
                return Err("--cri-endpoint must not be empty".to_owned());
            }
            RuntimeMode::Cri {
                endpoint,
                staging_root: raw.cri_staging_root,
                allow_windows_host_process: raw.allow_windows_host_process,
                vm_shared_dir: raw.vm_shared_dir,
                vm_linux_cri: raw.vm_linux_cri,
            }
        }
        (None, true) => RuntimeMode::Fake,
        (None, false) => {
            return Err(
                "an explicit runtime mode is required (--cri-endpoint or --fake-runtime)"
                    .to_owned(),
            );
        }
    };

    Ok(AgentArgs {
        node_name,
        auth,
        node_ips: raw.node_ips,
        cluster_dns: raw.cluster_dns,
        cluster_domain: raw.cluster_domain,
        node_cpu_millis: raw.node_cpu_millis,
        node_memory_mib: raw.node_memory_mib,
        data_dir: raw
            .data_dir
            .unwrap_or_else(|| PathBuf::from("rustkube-agent-data")),
        labels: raw.labels,
        taints: raw.taints,
        runtime,
        oneshot_register: raw.oneshot_register,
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
}
