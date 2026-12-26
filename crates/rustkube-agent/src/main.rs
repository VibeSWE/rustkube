//! `rustkube-agent` — thin, cross-platform RustKube worker node agent.
//!
//! Compiles natively for Linux, macOS (Apple Silicon / Darwin), and Windows
//! without linking Linux-only control-plane, storage, CNI, or OCI crates.
//! With opt-in `--features cri`, connects to an external CRI v1 runtime over
//! a local Unix socket (Linux/macOS) or local Windows named pipe
//! (`npipe:////./pipe/containerd-containerd` with anti-impersonation SQOS).

#![forbid(unsafe_code)]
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
#[cfg(feature = "macos-native-runner")]
mod native_macos;

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;

use rk_client_api::{Identity, RequestContext, USER_AGENT_KUBELET};
use rk_client_remote::{
    DEFAULT_CERT_RELOAD_INTERVAL, DEFAULT_TOKEN_RELOAD_INTERVAL, RemoteClient, RemoteClientConfig,
};
use rk_kubelet::clock::SystemClock;
use rk_kubelet::config::TaintSpec;
use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::lease::LeaseController;
use rk_kubelet::node::{NODE_OS, NodeHealth, register_node};
use rk_kubelet::{Deps, Kubelet, KubeletConfig, KubeletEnv};

use crate::cli::{AgentArgs, AuthConfig, RuntimeMode, USAGE, parse_args};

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

fn log_stderr(msg: &str) {
    let mut err = std::io::stderr().lock();
    let _ignored = writeln!(err, "{msg}").is_ok();
}

fn write_stdout(msg: &str) {
    let mut out = std::io::stdout().lock();
    let _ignored = write!(out, "{msg}").is_ok();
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
fn ensure_private_data_dir(path: &std::path::Path) -> Result<(), String> {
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

#[cfg(feature = "cri")]
fn format_vm_cri_connect_err(endpoint: &str, vm_linux_cri: bool, err: &str) -> String {
    if !vm_linux_cri {
        return format!("connect CRI {endpoint:?}: {err}");
    }
    let hint = std::env::var_os("HOME").map_or_else(String::new, |home| {
        let candidates =
            rustkube_cri_client::vm_bridge::known_macos_vm_cri_sockets(std::path::Path::new(&home))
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
    data_dir: &std::path::Path,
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
    staging_root: Option<&std::path::Path>,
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
    let volumes = Arc::new(
        rk_kubelet::volumes::HostVolumeManager::new(&kubelet_cfg.root_dir, false)
            .with_volume_plugin_dir(&kubelet_cfg.volume_plugin_dir),
    );
    #[cfg(not(target_os = "linux"))]
    let volumes = Arc::new(rk_kubelet::portable_volumes::PortableVolumeManager::new(
        kubelet_cfg.root_dir.clone(),
    ));
    kubelet_cfg.checkpoints = Some(Arc::new(
        rk_kubelet::checkpoint::CheckpointDir::open(&kubelet_cfg.root_dir.join("checkpoints"))
            .map_err(|e| format!("open checkpoints: {e}"))?,
    ));
    let deps = Deps::<CriAgentEnv> {
        client,
        runtime,
        images,
        volumes,
        network,
        clock,
    };
    let effective_os = kubelet_cfg.effective_node_os();
    let kubelet = Kubelet::new(deps, kubelet_cfg).map_err(|e| format!("init CRI kubelet: {e}"))?;
    Box::pin(kubelet.start())
        .await
        .map_err(|e| format!("start CRI kubelet: {e}"))?;
    log_stderr(&format!(
        "rustkube-agent: node {} ready (os={effective_os}, arch={}, runtime={runtime_label})",
        args.node_name,
        rk_kubelet::config::host_arch()
    ));
    wait_shutdown_signal().await;
    Box::pin(kubelet.shutdown()).await;
    Ok(())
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
    data_dir: &std::path::Path,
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
    let effective_os = kubelet_cfg.effective_node_os();
    let deps = Deps::<NativeMacOsAgentEnv> {
        client,
        runtime,
        images,
        volumes,
        network,
        clock,
    };
    let kubelet =
        Kubelet::new(deps, kubelet_cfg).map_err(|e| format!("init native macOS kubelet: {e}"))?;
    Box::pin(kubelet.start())
        .await
        .map_err(|e| format!("start native macOS kubelet: {e}"))?;
    log_stderr(&format!(
        "rustkube-agent: node {} ready (os={effective_os}, arch={}, runtime=seatbelt-native)",
        args.node_name,
        rk_kubelet::config::host_arch()
    ));
    wait_shutdown_signal().await;
    Box::pin(kubelet.shutdown()).await;
    Ok(())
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
                client,
                runtime: Arc::new(FakeRuntime::default()),
                images: Arc::new(FakeImages::default()),
                volumes: Arc::new(FakeVolumes::default()),
                network: Arc::new(FakeNetwork::default()),
                clock,
            };
            let kubelet =
                Kubelet::new(deps, kubelet_cfg).map_err(|e| format!("init kubelet: {e}"))?;
            Box::pin(kubelet.start())
                .await
                .map_err(|e| format!("start kubelet: {e}"))?;
            log_stderr(&format!(
                "rustkube-agent: node {} ready (os={NODE_OS}, arch={}, runtime=fake)",
                args.node_name,
                rk_kubelet::config::host_arch()
            ));
            wait_shutdown_signal().await;
            Box::pin(kubelet.shutdown()).await;
            Ok(())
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
                    kubelet_cfg,
                );
                Err("CRI runtime requires building rustkube-agent with `--features cri`".to_owned())
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(Some(a)) => a,
        Ok(None) => {
            write_stdout(USAGE);
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            log_stderr(&format!("error: {msg}"));
            return ExitCode::from(2);
        }
    };
    if let Err(msg) = Box::pin(run_agent(args)).await {
        log_stderr(&format!("error: {msg}"));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
