//! `rustkube-agent` — thin, cross-platform RustKube worker node agent.
//!
//! Compiles natively for Linux, macOS (Apple Silicon / Darwin), and Windows
//! without linking Linux-only control-plane, storage, CNI, or OCI crates.
//! With opt-in `--features cri`, connects to an external CRI v1 runtime over
//! a local Unix socket (Linux/macOS) or local Windows named pipe
//! (`npipe:////./pipe/containerd-containerd` with anti-impersonation SQOS).
//!
//! Supports quick cluster leave/rejoin via `<data-dir>/agent.sock`
//! (`rustkube-agent drain|rejoin|status`), `--drain-on-exit` (drain on
//! `Ctrl-C` / `SIGTERM`), and automatic drain-on-sleep / rejoin-on-wake via
//! macOS IOKit (`IORegisterForSystemPower`) on Darwin or `systemd-logind` on
//! Linux.

#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

mod cli;
mod control;
mod macos_power;
#[cfg(feature = "macos-native-runner")]
mod native_macos;

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use rk_client_api::{GetOptions, NamespaceScope, RkClient};
use rk_client_api::{Identity, RequestContext, USER_AGENT_KUBELET};
use rk_client_remote::{
    DEFAULT_CERT_RELOAD_INTERVAL, DEFAULT_TOKEN_RELOAD_INTERVAL, RemoteClient, RemoteClientConfig,
};
use rk_kubelet::clock::SystemClock;
use rk_kubelet::config::TaintSpec;
use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::lease::LeaseController;
#[cfg(any(feature = "cri", feature = "macos-native-runner"))]
use rk_kubelet::node::NODE_OS;
use rk_kubelet::node::{NodeHealth, register_node};
#[cfg(unix)]
use rk_kubelet::node_drain::{CordonState, DRAINED_ANNOTATION, DrainReport, RejoinReport};
#[cfg(unix)]
use rk_kubelet::node_shutdown::LeaveMode;
use rk_kubelet::node_shutdown::{NodeShutdownConfig, NodeShutdownHandle, NodeShutdownPhase};
use rk_kubelet::{Deps, Kubelet, KubeletConfig, KubeletEnv};

use crate::cli::{AgentArgs, AuthConfig, Command, ControlArgs, RuntimeMode, USAGE, parse_command};
#[cfg(unix)]
use crate::control::{BoxFuture, LeaveOps};
use crate::control::{
    ClientError, DEFAULT_DRAIN_GRACE, Response, SOCKET_FILE, drain_budget, drain_summary,
};

struct FakeAgentEnv;

impl KubeletEnv for FakeAgentEnv {
    type Client = RemoteClient;
    type Runtime = FakeRuntime;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

#[cfg(feature = "cri")]
struct CriAgentEnv;

#[cfg(feature = "cri")]
impl KubeletEnv for CriAgentEnv {
    type Client = RemoteClient;
    type Runtime = rustkube_cri_client::CriPodRuntime;
    type Images = rustkube_cri_client::CriImageService;
    #[cfg(target_os = "linux")]
    type Volumes = rk_kubelet::volumes::HostVolumeManager;
    #[cfg(not(target_os = "linux"))]
    type Volumes = rk_kubelet::portable_volumes::PortableVolumeManager;
    type Network = rustkube_cri_client::CriPodNetwork;
}

#[cfg(feature = "macos-native-runner")]
struct NativeMacOsAgentEnv;

#[cfg(feature = "macos-native-runner")]
impl KubeletEnv for NativeMacOsAgentEnv {
    type Client = RemoteClient;
    type Runtime = native_macos::NativeMacOsRuntime;
    type Images = native_macos::NativeMacOsImageService;
    type Volumes = rk_kubelet::portable_volumes::PortableVolumeManager;
    type Network = native_macos::NativeMacOsNetwork;
}

/// Bound on the live Node read performed by `rustkube-agent status`.
#[cfg(unix)]
const STATUS_NODE_READ_TIMEOUT: Duration = Duration::from_secs(3);

#[cfg(unix)]
struct AgentLeaveOps<E: KubeletEnv<Client = RemoteClient>> {
    kubelet: Arc<Kubelet<E>>,
    client: Arc<RemoteClient>,
    node_name: String,
}

#[cfg(unix)]
impl<E: KubeletEnv<Client = RemoteClient>> LeaveOps for AgentLeaveOps<E> {
    fn drain(&self, budget: NodeShutdownConfig) -> BoxFuture<'_, Result<DrainReport, String>> {
        Box::pin(async move { self.kubelet.drain(&budget).await.map_err(|e| e.to_string()) })
    }

    fn rejoin(&self) -> BoxFuture<'_, Result<RejoinReport, String>> {
        Box::pin(async move { self.kubelet.rejoin().await.map_err(|e| e.to_string()) })
    }

    fn status(&self) -> BoxFuture<'_, String> {
        Box::pin(async move {
            let mode = match self.kubelet.leave_mode() {
                None => "none",
                Some(LeaveMode::Drain) => "drain",
                Some(LeaveMode::Shutdown) => "shutdown",
            };
            let intent = match self.kubelet.cordon_state() {
                None => "none".to_owned(),
                Some((drained, state)) => format!(
                    "{} {}",
                    if drained { "cordon" } else { "uncordon" },
                    match state {
                        CordonState::Done => "done",
                        CordonState::Foreign => "left alone (foreign cordon)",
                        CordonState::Pending => "pending",
                    }
                ),
            };
            let ctx = match Identity::node(&self.node_name) {
                Ok(id) => RequestContext::new(id).with_user_agent(USER_AGENT_KUBELET),
                Err(e) => return format!("node {}: mode={mode} {intent}; {e}", self.node_name),
            };
            let opts = GetOptions::default();
            let read = self.client.get_typed::<rk_kubelet::api::NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                &self.node_name,
                &opts,
            );
            let live = match tokio::time::timeout(STATUS_NODE_READ_TIMEOUT, read).await {
                Ok(Ok(n)) => {
                    let ours =
                        n.0.metadata
                            .annotations
                            .as_ref()
                            .is_some_and(|a| a.contains_key(DRAINED_ANNOTATION));
                    match (n.0.spec.unschedulable, ours) {
                        (false, _) => "schedulable".to_owned(),
                        (true, true) => "cordoned by an agent drain".to_owned(),
                        (true, false) => "cordoned (not by this agent)".to_owned(),
                    }
                }
                Ok(Err(e)) => format!("unknown ({e})"),
                Err(_) => "unknown (API unreachable)".to_owned(),
            };
            format!(
                "node {}: mode={mode}; last cordon intent: {intent}; node is {live}",
                self.node_name
            )
        })
    }
}

fn log_stderr(msg: &str) {
    let mut err = std::io::stderr().lock();
    let _ignored = writeln!(err, "{msg}").is_ok();
}

fn write_stdout(msg: &str) {
    let mut out = std::io::stdout().lock();
    let _ignored = write!(out, "{msg}").is_ok();
}

fn ensure_private_data_dir(path: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| format!("create --data-dir {}: {e}", path.display()))
}

fn build_remote_client(auth: &AuthConfig) -> Result<RemoteClient, String> {
    let mut cfg = match auth {
        AuthConfig::Kubeconfig(path) => RemoteClientConfig::from_kubeconfig_file(path)
            .map_err(|e| format!("load kubeconfig {}: {e}", path.display()))?,
        AuthConfig::Direct {
            server,
            ca_cert,
            token,
            token_file,
            client_cert,
        } => {
            let mut c = RemoteClientConfig::new(server.clone())
                .map_err(|e| format!("invalid --server URL: {e}"))?;
            if let Some(ca) = ca_cert {
                c = c.with_ca_file(ca.clone());
            }
            if let Some(tok) = token {
                c = c.with_bearer_token(tok.clone());
            } else if let Some(tok_file) = token_file {
                c = c.with_bearer_token_file(tok_file.clone(), DEFAULT_TOKEN_RELOAD_INTERVAL);
            } else if let Some((cert, key)) = client_cert {
                c = c.with_private_client_cert_files(
                    cert.clone(),
                    key.clone(),
                    DEFAULT_CERT_RELOAD_INTERVAL,
                );
            }
            c
        }
    };
    cfg = cfg.with_user_agent(USER_AGENT_KUBELET);
    RemoteClient::from_config(cfg).map_err(|e| format!("create API client: {e}"))
}

fn build_kubelet_config(args: &AgentArgs) -> Result<KubeletConfig, String> {
    let data_dir = std::path::absolute(&args.data_dir)
        .map_err(|e| format!("resolve --data-dir {}: {e}", args.data_dir.display()))?;
    let mut cfg = KubeletConfig::new(&args.node_name);
    cfg.resources = rk_kubelet::host_probe::detect_host_resources();
    if let Some(cpu_millis) = args.node_cpu_millis {
        cfg.resources.cpu_millis = cpu_millis;
    }
    if let Some(mem_mib) = args.node_memory_mib {
        cfg.resources.memory_bytes =
            rk_kubelet::host_probe::clamp_host_memory_bytes(mem_mib.saturating_mul(1 << 20));
    }
    cfg.internal_ips.clone_from(&args.node_ips);
    if !args.cluster_dns.is_empty() {
        cfg.cluster_dns.clone_from(&args.cluster_dns);
    }
    if let Some(domain) = &args.cluster_domain {
        cfg.cluster_domain.clone_from(domain);
    }
    cfg.root_dir = data_dir.join("kubelet");
    cfg.log_root = data_dir.join("logs");
    cfg.node_shutdown.clone_from(&args.node_shutdown);
    for (k, v) in &args.labels {
        cfg.labels.insert(k.clone(), v.clone());
    }
    for (key, value, effect) in &args.taints {
        cfg.taints.push(TaintSpec {
            key: key.clone(),
            value: value.clone(),
            effect: effect.clone(),
        });
    }
    Ok(cfg)
}

fn default_drain_budget(cfg: &NodeShutdownConfig) -> NodeShutdownConfig {
    if cfg.enabled() {
        cfg.clone()
    } else {
        drain_budget(DEFAULT_DRAIN_GRACE, DEFAULT_DRAIN_GRACE / 3)
            .unwrap_or_else(|_| NodeShutdownConfig::rustkube_default())
    }
}

async fn log_node_shutdown(mut handle: NodeShutdownHandle) {
    let mut last = None;
    loop {
        let phase = handle.phase();
        if last.as_ref() != Some(&phase) {
            match &phase {
                NodeShutdownPhase::Starting => {}
                NodeShutdownPhase::Armed(detail) => {
                    log_stderr(&format!(
                        "rustkube-agent: host sleep/shutdown drain armed ({detail})"
                    ));
                }
                NodeShutdownPhase::Unavailable(why) => {
                    log_stderr(&format!(
                        "rustkube-agent: host sleep/shutdown drain unavailable ({why})"
                    ));
                }
                NodeShutdownPhase::ShuttingDown => {
                    log_stderr("rustkube-agent: host shutdown announced, draining pods...");
                }
                NodeShutdownPhase::Drained => {
                    log_stderr("rustkube-agent: host shutdown drain complete");
                }
            }
            last = Some(phase);
        }
        if handle.changed().await.is_none() {
            break;
        }
    }
}

fn arm_host_power_source<E: KubeletEnv>(
    kubelet: &Kubelet<E>,
    args: &AgentArgs,
) -> Option<NodeShutdownHandle> {
    if !args.node_shutdown.enabled() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        if !args.drain_on_sleep {
            return None;
        }
        let source = Box::new(macos_power::MacOsPowerSource::new());
        kubelet.start_node_shutdown(source, true)
    }
    #[cfg(target_os = "linux")]
    {
        let mut opts = rk_kubelet::logind::LogindOptions::for_budget(args.node_shutdown.total());
        if args.drain_on_sleep {
            opts.sleep = true;
            "Terminating pods before the node shuts down or sleeps".clone_into(&mut opts.why);
        }
        let source = Box::new(rk_kubelet::logind::LogindShutdownSource::new(opts));
        kubelet.start_node_shutdown(source, true)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = kubelet;
        None
    }
}

async fn run_kubelet_lifecycle<E: KubeletEnv<Client = RemoteClient>>(
    args: &AgentArgs,
    client: Arc<RemoteClient>,
    deps: Deps<E>,
    kubelet_cfg: KubeletConfig,
    runtime_label: &str,
) -> Result<(), String> {
    let data_dir = std::path::absolute(&args.data_dir)
        .map_err(|e| format!("resolve --data-dir {}: {e}", args.data_dir.display()))?;
    ensure_private_data_dir(&data_dir)?;

    #[cfg(unix)]
    let (ctl_lock, ctl_server) = {
        let sock_path = data_dir.join(SOCKET_FILE);
        let lock = Arc::new(control::ControlServer::acquire_lock(&sock_path)?);
        let srv = control::ControlServer::bind_with_lock(Arc::clone(&lock), &sock_path)?;
        (lock, srv)
    };

    let effective_os = kubelet_cfg.effective_node_os();
    let drain_default = default_drain_budget(&args.node_shutdown);
    let kubelet =
        Arc::new(Kubelet::new(deps, kubelet_cfg).map_err(|e| format!("init kubelet: {e}"))?);
    Box::pin(kubelet.start())
        .await
        .map_err(|e| format!("start kubelet: {e}"))?;

    let power_log_task =
        arm_host_power_source(&kubelet, args).map(|handle| tokio::spawn(log_node_shutdown(handle)));

    #[cfg(unix)]
    let (ctl_path_display, ctl_task) = {
        let sock_display = ctl_server.path().display().to_string();
        let ops = Arc::new(AgentLeaveOps {
            kubelet: Arc::clone(&kubelet),
            client: Arc::clone(&client),
            node_name: args.node_name.clone(),
        });
        let task = tokio::spawn(ctl_server.serve(ops, drain_default.clone()));
        (sock_display, task)
    };
    #[cfg(not(unix))]
    let _ = &client;

    #[cfg(unix)]
    log_stderr(&format!(
        "rustkube-agent: node {} ready (os={effective_os}, arch={}, runtime={runtime_label}, control={ctl_path_display}, drain_on_sleep={}, drain_on_exit={}, grace={}s)",
        args.node_name,
        rk_kubelet::config::host_arch(),
        args.drain_on_sleep && args.node_shutdown.enabled(),
        args.drain_on_exit,
        drain_default.total().as_secs(),
    ));
    #[cfg(not(unix))]
    log_stderr(&format!(
        "rustkube-agent: node {} ready (os={effective_os}, arch={}, runtime={runtime_label}, drain_on_exit={}, grace={}s)",
        args.node_name,
        rk_kubelet::config::host_arch(),
        args.drain_on_exit,
        drain_default.total().as_secs(),
    ));

    wait_shutdown_signal().await;

    if args.drain_on_exit {
        log_stderr(&format!(
            "rustkube-agent: shutdown signal received; draining node {} (budget {}s)...",
            args.node_name,
            drain_default.total().as_secs(),
        ));
        match Box::pin(kubelet.drain(&drain_default)).await {
            Ok(report) => {
                log_stderr(&format!(
                    "rustkube-agent: exit drain complete: {}",
                    drain_summary(&report)
                ));
            }
            Err(e) => {
                log_stderr(&format!("rustkube-agent: exit drain failed: {e}"));
            }
        }
    }

    #[cfg(unix)]
    {
        ctl_task.abort();
        drop(ctl_task.await);
    }
    if let Some(task) = power_log_task {
        task.abort();
        drop(task.await);
    }

    Box::pin(kubelet.shutdown()).await;

    #[cfg(unix)]
    drop(ctl_lock);

    Ok(())
}

async fn run_oneshot_register(
    client: &RemoteClient,
    kubelet_cfg: &KubeletConfig,
    clock: &rk_kubelet::SharedClock,
    runtime_label: &str,
    runtime_ready: bool,
    network_ready: bool,
) -> Result<(), String> {
    let id = Identity::node(&kubelet_cfg.node_name)
        .map_err(|e| format!("invalid node identity {:?}: {e}", kubelet_cfg.node_name))?;
    let ctx = RequestContext::new(id).with_user_agent(USER_AGENT_KUBELET);
    let health = NodeHealth::default();
    health.set_runtime_ready(runtime_ready);
    health.set_network_ready(network_ready);
    let node = Box::pin(register_node(
        client,
        &ctx,
        kubelet_cfg,
        health.snapshot(),
        clock.now(),
    ))
    .await
    .map_err(|e| format!("register node: {e}"))?;
    let lease = LeaseController::new(
        &kubelet_cfg.node_name,
        kubelet_cfg.node_lease_duration_seconds,
        Arc::clone(clock),
    );
    lease.set_node_uid(&node.metadata.uid);
    let _outcome = Box::pin(lease.renew(client, &ctx))
        .await
        .map_err(|e| format!("renew node lease: {e}"))?;
    log_stderr(&format!(
        "rustkube-agent: registered node {} (os={}, arch={}, runtime={runtime_label}) and renewed lease",
        kubelet_cfg.node_name,
        kubelet_cfg.effective_node_os(),
        rk_kubelet::config::host_arch()
    ));
    Ok(())
}

#[cfg(feature = "cri")]
fn format_vm_cri_connect_err(endpoint: &str, vm_linux_cri: bool, err: &str) -> String {
    if !vm_linux_cri {
        return format!("connect CRI {endpoint:?}: {err}");
    }
    let hint = std::env::var_os("HOME").map_or_else(String::new, |home| {
        let candidates =
            rustkube_cri_client::vm_bridge::known_macos_vm_cri_sockets(Path::new(&home))
                .into_iter()
                .map(|(name, p)| format!("{name}={}", p.display()))
                .collect::<Vec<_>>()
                .join(", ");
        format!(" (common macOS VM CRI sockets: {candidates})")
    });
    format!("connect VM CRI {endpoint:?}: {err}{hint}")
}

#[cfg(feature = "cri")]
fn prepare_vm_mount_translator(
    spec: &str,
    data_dir: &Path,
    kubelet_cfg: &mut KubeletConfig,
) -> Result<rustkube_cri_client::VmMountTranslator, String> {
    let parsed_tr = rustkube_cri_client::VmMountTranslator::parse(spec)
        .map_err(|e| format!("invalid --vm-shared-dir: {e}"))?;
    ensure_private_data_dir(data_dir)?;
    let canonical_host_root = std::fs::canonicalize(parsed_tr.host_root()).map_err(|e| {
        format!(
            "canonicalize --vm-shared-dir host root {}: {e}",
            parsed_tr.host_root().display()
        )
    })?;
    let canonical_data_dir = std::fs::canonicalize(data_dir)
        .map_err(|e| format!("canonicalize --data-dir {}: {e}", data_dir.display()))?;
    let canonical_host_str = canonical_host_root.to_str().ok_or_else(|| {
        format!(
            "canonical --vm-shared-dir host root {} is not valid UTF-8",
            canonical_host_root.display()
        )
    })?;
    let guest_str = parsed_tr.guest_root().to_str().ok_or_else(|| {
        format!(
            "--vm-shared-dir guest root {} is not valid UTF-8",
            parsed_tr.guest_root().display()
        )
    })?;
    let tr = rustkube_cri_client::VmMountTranslator::new(canonical_host_str, guest_str)
        .map_err(|e| format!("canonical --vm-shared-dir validation: {e}"))?;
    rustkube_cri_client::vm_bridge::verify_vm_host_root_permissions(&canonical_host_root)
        .map_err(|e| format!("--vm-shared-dir host root ownership/mode check: {e}"))?;
    tr.check_contains_or_eq(&canonical_data_dir)
        .map_err(|e| format!("VM shared directory check: {e}"))?;
    kubelet_cfg.root_dir = canonical_data_dir.join("kubelet");
    kubelet_cfg.log_root = canonical_data_dir.join("logs");
    Ok(tr)
}

#[cfg(feature = "cri")]
#[allow(clippy::too_many_arguments)]
async fn run_cri_agent(
    args: &AgentArgs,
    client: Arc<RemoteClient>,
    mut kubelet_cfg: KubeletConfig,
    clock: rk_kubelet::SharedClock,
    endpoint: &str,
    staging_root: Option<&Path>,
    allow_windows_host_process: bool,
    vm_shared_dir: Option<&str>,
    vm_linux_cri: bool,
) -> Result<(), String> {
    let parsed_ep = rustkube_cri_client::CriEndpoint::parse_cli(endpoint)
        .map_err(|e| format!("invalid --cri-endpoint {endpoint:?}: {e}"))?;
    let vm_mount_translator = vm_shared_dir
        .map(|spec| prepare_vm_mount_translator(spec, &args.data_dir, &mut kubelet_cfg))
        .transpose()?;
    if vm_linux_cri {
        kubelet_cfg.vm_linux_os = true;
        kubelet_cfg
            .labels
            .insert("rustkube.io/host-os".to_owned(), NODE_OS.to_owned());
        kubelet_cfg
            .labels
            .insert("rustkube.io/runtime-isolation".to_owned(), "vm".to_owned());
    }
    let staging = staging_root
        .map(std::path::absolute)
        .transpose()
        .map_err(|e| format!("resolve --cri-staging-root: {e}"))?
        .unwrap_or_else(|| kubelet_cfg.root_dir.join("cri-staging"));
    let cri_client = if vm_mount_translator.is_some() {
        rustkube_cri_client::CriClient::connect_with_vm_hardening(
            parsed_ep,
            rustkube_cri_client::CriTimeouts::default(),
        )
        .map_err(|e| format_vm_cri_connect_err(endpoint, vm_linux_cri, &e))?
    } else {
        rustkube_cri_client::CriClient::connect(
            parsed_ep,
            rustkube_cri_client::CriTimeouts::default(),
        )
        .map_err(|e| format!("connect CRI {endpoint:?}: {e}"))?
    };
    let ver = Box::pin(cri_client.version())
        .await
        .map_err(|e| format!("CRI Version handshake on {endpoint:?}: {e}"))?;
    let runtime_label = format!("cri:{}/{}", ver.runtime_name, ver.runtime_version);
    kubelet_cfg.node_info.container_runtime_version =
        format!("{}://{}", ver.runtime_name, ver.runtime_version);
    let network = Arc::new(rustkube_cri_client::CriPodNetwork::new(cri_client.clone()));
    if args.oneshot_register {
        let status_resp = tokio::time::timeout(
            rustkube_cri_client::network::CRI_HEALTH_TIMEOUT,
            cri_client.status(false),
        )
        .await
        .ok()
        .and_then(core::result::Result::ok);
        let rt_ready = status_resp
            .as_ref()
            .is_some_and(rustkube_cri_client::network::cri_status_runtime_ready);
        let net_ready = status_resp
            .as_ref()
            .is_some_and(rustkube_cri_client::network::cri_status_network_ready);
        return Box::pin(run_oneshot_register(
            &client,
            &kubelet_cfg,
            &clock,
            &runtime_label,
            rt_ready,
            net_ready,
        ))
        .await;
    }
    let rt_cfg = rustkube_cri_client::CriRuntimeConfig {
        log_root: kubelet_cfg.log_root.clone(),
        private_root: kubelet_cfg.root_dir.clone(),
        staging_root: staging,
        allow_windows_host_process,
        vm_mount_translator,
        ..rustkube_cri_client::CriRuntimeConfig::default()
    };
    let images = Arc::new(rustkube_cri_client::CriImageService::new(
        cri_client.clone(),
    ));
    let runtime = Arc::new(rustkube_cri_client::CriPodRuntime::new(cri_client, rt_cfg));
    #[cfg(target_os = "linux")]
    let volumes = Arc::new(rk_kubelet::volumes::HostVolumeManager::new(
        &kubelet_cfg.root_dir,
        false,
    ));
    #[cfg(not(target_os = "linux"))]
    let volumes = Arc::new(rk_kubelet::portable_volumes::PortableVolumeManager::new(
        kubelet_cfg.root_dir.clone(),
    ));
    kubelet_cfg.checkpoints = Some(Arc::new(
        rk_kubelet::checkpoint::CheckpointDir::open(&kubelet_cfg.root_dir.join("checkpoints"))
            .map_err(|e| format!("open checkpoints: {e}"))?,
    ));
    let deps = Deps::<CriAgentEnv> {
        client: Arc::clone(&client),
        runtime,
        images,
        volumes,
        network,
        clock,
    };
    Box::pin(run_kubelet_lifecycle(
        args,
        client,
        deps,
        kubelet_cfg,
        &runtime_label,
    ))
    .await
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _sig = tokio::signal::ctrl_c().await.is_ok();
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _sig = tokio::signal::ctrl_c().await.is_ok();
    }
}

#[cfg(feature = "macos-native-runner")]
fn prepare_native_macos_dirs(
    raw_allowlist: &[std::path::PathBuf],
    data_dir: &Path,
    kubelet_cfg: &mut KubeletConfig,
) -> Result<Vec<std::path::PathBuf>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
        let euid = rustix::process::geteuid().as_raw();
        if euid == 0 {
            return Err(
                "--enable-native-macos-runner refuses to run as root (euid 0); use a dedicated unprivileged user"
                    .to_owned(),
            );
        }
        let mut db = std::fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(data_dir)
            .map_err(|e| format!("create --data-dir {}: {e}", data_dir.display()))?;
        let dmeta = std::fs::symlink_metadata(data_dir)
            .map_err(|e| format!("stat --data-dir {}: {e}", data_dir.display()))?;
        if dmeta.uid() != euid || dmeta.mode() & 0o022 != 0 {
            return Err(format!(
                "--data-dir {} must be owned by euid {euid} and not group/world-writable (mode {:#o})",
                data_dir.display(),
                dmeta.mode() & 0o7777
            ));
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create --data-dir {}: {e}", data_dir.display()))?;

    let canonical_data = std::fs::canonicalize(data_dir)
        .map_err(|e| format!("canonicalize --data-dir {}: {e}", data_dir.display()))?;
    kubelet_cfg.root_dir = canonical_data.join("kubelet");
    kubelet_cfg.log_root = canonical_data.join("logs");

    let mut out = Vec::with_capacity(raw_allowlist.len());
    for dir in raw_allowlist {
        let _ = native_macos::validate_allowlist_dir_lexical(dir)
            .map_err(|e| format!("invalid --native-exec-allowlist {}: {e}", dir.display()))?;
        let canon = std::fs::canonicalize(dir).map_err(|e| {
            format!(
                "canonicalize --native-exec-allowlist {}: {e}",
                dir.display()
            )
        })?;
        let validated = native_macos::validate_allowlist_dir_lexical(&canon)
            .map_err(|e| format!("canonical --native-exec-allowlist {}: {e}", canon.display()))?;
        if !canon.is_dir() {
            return Err(format!(
                "--native-exec-allowlist {} is not a directory",
                canon.display()
            ));
        }
        // PERF-ALLOW(unpinned-fs-confinement): startup CLI overlap check on macOS (openat2 is Linux-only); runtime confinement is enforced by Seatbelt.
        if canon.strip_prefix(&canonical_data).is_ok()
            || canonical_data.strip_prefix(&canon).is_ok()
        {
            return Err(format!(
                "--native-exec-allowlist {} must not overlap --data-dir {}",
                canon.display(),
                canonical_data.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let euid = rustix::process::geteuid().as_raw();
            let meta = std::fs::symlink_metadata(&canon)
                .map_err(|e| format!("stat --native-exec-allowlist {}: {e}", canon.display()))?;
            if (meta.uid() != 0 && meta.uid() != euid) || meta.mode() & 0o022 != 0 {
                return Err(format!(
                    "--native-exec-allowlist {} must be owned by root or euid {euid} and not group/world-writable (mode {:#o})",
                    canon.display(),
                    meta.mode() & 0o7777
                ));
            }
        }
        out.push(validated);
    }
    Ok(out)
}

#[cfg(feature = "macos-native-runner")]
async fn run_native_macos_agent(
    args: &AgentArgs,
    client: Arc<RemoteClient>,
    mut kubelet_cfg: KubeletConfig,
    clock: rk_kubelet::SharedClock,
    raw_allowlist: &[std::path::PathBuf],
    allow_network: bool,
) -> Result<(), String> {
    let allowlist = prepare_native_macos_dirs(raw_allowlist, &args.data_dir, &mut kubelet_cfg)?;
    kubelet_cfg.vm_linux_os = false;
    native_macos::ensure_mandatory_native_taint(&mut kubelet_cfg);
    kubelet_cfg
        .labels
        .insert("rustkube.io/host-os".to_owned(), NODE_OS.to_owned());
    kubelet_cfg.labels.insert(
        "rustkube.io/runtime-isolation".to_owned(),
        "seatbelt-native".to_owned(),
    );
    "seatbelt-native://0.1.0".clone_into(&mut kubelet_cfg.node_info.container_runtime_version);

    if args.oneshot_register {
        return Box::pin(run_oneshot_register(
            &client,
            &kubelet_cfg,
            &clock,
            "seatbelt-native",
            true,
            true,
        ))
        .await;
    }

    let runtime = Arc::new(native_macos::NativeMacOsRuntime::new(
        native_macos::NativeMacOsConfig {
            kubelet_root: kubelet_cfg.root_dir.clone(),
            allowlist: allowlist.clone(),
            allow_network,
            node_ip: kubelet_cfg.internal_ips.first().cloned(),
        },
    ));
    let images = Arc::new(native_macos::NativeMacOsImageService::new(allowlist));
    let volumes = Arc::new(rk_kubelet::portable_volumes::PortableVolumeManager::new(
        kubelet_cfg.root_dir.clone(),
    ));
    let network = Arc::new(native_macos::NativeMacOsNetwork);
    kubelet_cfg.checkpoints = Some(Arc::new(
        rk_kubelet::checkpoint::CheckpointDir::open(&kubelet_cfg.root_dir.join("checkpoints"))
            .map_err(|e| format!("open checkpoints: {e}"))?,
    ));
    let deps = Deps::<NativeMacOsAgentEnv> {
        client: Arc::clone(&client),
        runtime,
        images,
        volumes,
        network,
        clock,
    };
    Box::pin(run_kubelet_lifecycle(
        args,
        client,
        deps,
        kubelet_cfg,
        "seatbelt-native",
    ))
    .await
}

async fn run_agent(args: AgentArgs) -> Result<(), String> {
    let client = Arc::new(build_remote_client(&args.auth)?);
    let kubelet_cfg = build_kubelet_config(&args)?;
    let clock: rk_kubelet::SharedClock = Arc::new(SystemClock);

    match &args.runtime {
        RuntimeMode::NativeMacOs {
            allowlist,
            allow_network,
        } => {
            #[cfg(feature = "macos-native-runner")]
            {
                Box::pin(run_native_macos_agent(
                    &args,
                    client,
                    kubelet_cfg,
                    clock,
                    allowlist,
                    *allow_network,
                ))
                .await
            }
            #[cfg(not(feature = "macos-native-runner"))]
            {
                let _ = (allowlist, allow_network);
                Err(
                    "--enable-native-macos-runner requires building rustkube-agent with `--features macos-native-runner`"
                        .to_owned(),
                )
            }
        }
        RuntimeMode::Fake => {
            if args.oneshot_register {
                return Box::pin(run_oneshot_register(
                    &client,
                    &kubelet_cfg,
                    &clock,
                    "fake",
                    true,
                    true,
                ))
                .await;
            }
            let deps = Deps::<FakeAgentEnv> {
                client: Arc::clone(&client),
                runtime: Arc::new(FakeRuntime::default()),
                images: Arc::new(FakeImages::default()),
                volumes: Arc::new(FakeVolumes::default()),
                network: Arc::new(FakeNetwork::default()),
                clock,
            };
            Box::pin(run_kubelet_lifecycle(
                &args,
                client,
                deps,
                kubelet_cfg,
                "fake",
            ))
            .await
        }
        RuntimeMode::Cri {
            endpoint,
            staging_root,
            allow_windows_host_process,
            vm_shared_dir,
            vm_linux_cri,
        } => {
            #[cfg(feature = "cri")]
            {
                Box::pin(run_cri_agent(
                    &args,
                    client,
                    kubelet_cfg,
                    clock,
                    endpoint,
                    staging_root.as_deref(),
                    *allow_windows_host_process,
                    vm_shared_dir.as_deref(),
                    *vm_linux_cri,
                ))
                .await
            }
            #[cfg(not(feature = "cri"))]
            {
                let _ = (
                    endpoint,
                    staging_root,
                    allow_windows_host_process,
                    vm_shared_dir,
                    vm_linux_cri,
                );
                Err("CRI runtime requires building rustkube-agent with `--features cri`".to_owned())
            }
        }
    }
}

fn run_control(args: &ControlArgs) -> ExitCode {
    let data_dir = match std::path::absolute(&args.data_dir) {
        Ok(p) => p,
        Err(e) => {
            log_stderr(&format!(
                "error: resolve --data-dir {}: {e}",
                args.data_dir.display()
            ));
            return ExitCode::FAILURE;
        }
    };
    let sock = data_dir.join(SOCKET_FILE);
    match control::request(&sock, &args.request) {
        Ok(Response::Ok(text)) => {
            write_stdout(&format!("{text}\n"));
            ExitCode::SUCCESS
        }
        Ok(Response::Err(text)) => {
            log_stderr(&format!("error: {text}"));
            ExitCode::FAILURE
        }
        Err(ClientError::NotRunning) if args.if_running => ExitCode::SUCCESS,
        Err(ClientError::NotRunning) => {
            log_stderr(&format!(
                "error: no running rustkube-agent at {}",
                sock.display()
            ));
            ExitCode::FAILURE
        }
        Err(ClientError::Io(msg)) => {
            log_stderr(&format!("error: {msg}"));
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cmd = match parse_command(std::env::args().skip(1)) {
        Ok(Some(c)) => c,
        Ok(None) => {
            write_stdout(USAGE);
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            log_stderr(&format!("error: {msg}"));
            return ExitCode::from(2);
        }
    };
    match cmd {
        Command::Control(c) => run_control(&c),
        Command::Run(args) => {
            if let Err(msg) = Box::pin(run_agent(*args)).await {
                log_stderr(&format!("error: {msg}"));
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}
