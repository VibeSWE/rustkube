//! Windows CRI v1 pod execution, security context admission, sandbox
//! annotation persistence, and HCS resource mapping (N5).
//!
//! 1-to-1 Rust enforcement of the invariants proved in
//! `RustKube.N5WindowsCriSecurity`:
//! - `windowsOptions.hostProcess: true` is **disabled by default** and requires
//!   explicit `--allow-windows-host-process` and `hostNetwork: true` (plus
//!   non-empty valid `runAsUserName` per container, and agreement between
//!   container and sandbox `hostProcess`).
//! - `hostNetwork: true` without `hostProcess: true` is refused on Windows.
//! - Mixed or contradictory pod/container `hostProcess` flags are refused.
//! - Windows CRI endpoints (`is_windows_pipe == true`) fail closed on Linux-only
//!   isolation fields (`privileged`, `hostPID`, `hostIPC`,
//!   `shareProcessNamespace`, `userNamespace`, `sysctls`, non-default Linux
//!   seccomp/AppArmor, `unmaskedProcMount`, `readonlyRootfs`, `noNewPrivs`,
//!   `pidTarget`, and Linux `devices`).
//! - Linux/Unix CRI endpoints (`is_windows_pipe == false`) fail closed on any
//!   `windowsOptions` instead of silently ignoring them.
//! - Windows HCS `cpu_maximum` scales by host CPU count into `[0, 10000]` and
//!   sends `cpu_shares: 0` (mutually exclusive in HCS/containerd).

use std::collections::BTreeMap;
use std::num::NonZeroUsize;

use rk_kubelet::error::{Error, ErrorKind, Result};
use rk_kubelet::runtime::{
    AppArmorProfile, ContainerConfig, PodNamespaceModes, ResourceLimits, SandboxConfig,
    SandboxInfo, SeccompProfile, WindowsSecurityOptions,
};

use crate::proto::{
    DnsConfig, NamespaceOption, PodSandbox, WindowsContainerConfig, WindowsContainerResources,
    WindowsContainerSecurityContext, WindowsPodSandboxConfig, WindowsSandboxSecurityContext,
};

/// Maximum permitted `runAsUserName` domain length (matches `rk-api-core`).
pub const MAX_WINDOWS_DOMAIN_LEN: usize = 256;

/// Maximum permitted `runAsUserName` user length (matches `rk-api-core`).
pub const MAX_WINDOWS_USER_LEN: usize = 104;

/// Maximum permitted `gmsaCredentialSpec` length (64 KiB).
pub const MAX_GMSA_CREDENTIAL_SPEC_BYTES: usize = 64 * 1024;

/// Maximum Windows HCS CPU maximum value (`10000`).
pub const MAX_WINDOWS_CPU_BOUND: u64 = 10_000;

/// Sandbox annotation persisting `windowsOptions.hostProcess` across restarts.
pub const ANNOTATION_WINDOWS_HOST_PROCESS: &str = "rustkube.io/windows-host-process";
/// Sandbox annotation persisting `windowsOptions.runAsUserName`.
pub const ANNOTATION_WINDOWS_RUN_AS_USER: &str = "rustkube.io/windows-run-as-username";
/// Sandbox annotation persisting `windowsOptions.gmsaCredentialSpec`.
pub const ANNOTATION_WINDOWS_CREDENTIAL_SPEC: &str = "rustkube.io/windows-credential-spec";

#[cold]
#[inline(never)]
fn cfg_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Config, msg)
}

fn is_valid_netbios_domain(domain: &str) -> bool {
    let mut chars = domain.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let forbidden = |c: char| matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
    if first == '.' || forbidden(first) {
        return false;
    }
    let mut count = 1usize;
    for c in chars {
        count += 1;
        if count > 15 || forbidden(c) {
            return false;
        }
    }
    true
}

fn is_valid_windows_domain_dns(domain: &str) -> bool {
    !domain.is_empty()
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
                return false;
            };
            bytes.len() <= 63
                && first.is_ascii_alphanumeric()
                && last.is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

/// Validates a Windows `runAsUserName` with 1:1 `rk-api-core` parity
/// (`validate_windows_run_as_user_name`).
///
/// # Errors
/// [`ErrorKind::Config`] on invalid domain, user, length, or forbidden chars.
pub fn validate_windows_run_as_user_name(who: &str, run_as: &str) -> Result<()> {
    if run_as.is_empty() {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.runAsUserName cannot be empty"
        )));
    }
    if run_as.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.runAsUserName {run_as:?} contains control characters"
        )));
    }
    if run_as.matches('\\').count() > 1 {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.runAsUserName {run_as:?} cannot contain more than one backslash"
        )));
    }
    let (has_domain, domain, user) = match run_as.split_once('\\') {
        Some((d, u)) => (true, d, u),
        None => (false, "", run_as),
    };
    if domain.len() >= MAX_WINDOWS_DOMAIN_LEN {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.runAsUserName domain length must be under {MAX_WINDOWS_DOMAIN_LEN}"
        )));
    }
    if has_domain && !(is_valid_netbios_domain(domain) || is_valid_windows_domain_dns(domain)) {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.runAsUserName domain {domain:?} is neither NetBIOS nor DNS"
        )));
    }
    if user.is_empty() || user.len() > MAX_WINDOWS_USER_LEN {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.runAsUserName user length must be 1..={MAX_WINDOWS_USER_LEN}"
        )));
    }
    if user.bytes().all(|b| b == b'.' || b == b' ') {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.runAsUserName user {user:?} cannot contain only periods or spaces"
        )));
    }
    if user.bytes().any(|b| {
        matches!(
            b,
            b'"' | b'/'
                | b'\\'
                | b':'
                | b';'
                | b'|'
                | b'='
                | b','
                | b'+'
                | b'*'
                | b'?'
                | b'<'
                | b'>'
                | b'@'
                | b'['
                | b']'
        )
    }) {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.runAsUserName user {user:?} contains forbidden characters"
        )));
    }
    Ok(())
}

/// Normalizes a container mount path for a Windows CRI runtime (`containerd` +
/// HCS): converts POSIX-style `/x/y` paths to `C:\x\y` and replaces `/` with `\`.
#[must_use]
pub fn normalize_windows_container_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix('/') {
        format!(r"C:\{}", rest.replace('/', r"\"))
    } else {
        path.replace('/', r"\")
    }
}

/// Returns the CRI container mount path (`C:\...` on Windows pipe endpoints,
/// verbatim on Unix).
#[must_use]
pub fn container_mount_path(is_windows_pipe: bool, path: &str) -> String {
    if is_windows_pipe {
        normalize_windows_container_path(path)
    } else {
        path.to_owned()
    }
}

/// Converts [`rk_kubelet::dns::PodDnsConfig`] into CRI [`DnsConfig`] (tag 4).
#[must_use]
pub fn build_cri_dns_config(dns: Option<&rk_kubelet::dns::PodDnsConfig>) -> Option<DnsConfig> {
    dns.map(|d| DnsConfig {
        servers: d.servers.clone(),
        searches: d.searches.clone(),
        options: d.options.clone(),
    })
}

fn validate_username_and_cred(who: &str, w: &WindowsSecurityOptions) -> Result<()> {
    if let Some(user) = &w.run_as_username {
        validate_windows_run_as_user_name(who, user)?;
    }
    if let Some(spec) = &w.credential_spec {
        if spec.is_empty() || spec.len() > MAX_GMSA_CREDENTIAL_SPEC_BYTES || spec.contains('\0') {
            return Err(cfg_err(format!(
                "{who}: invalid windowsOptions.gmsaCredentialSpec (must be 1..={MAX_GMSA_CREDENTIAL_SPEC_BYTES} bytes, no NUL)"
            )));
        }
    }
    Ok(())
}

/// Persists Windows sandbox options onto CRI sandbox annotations so
/// `sandbox_config_of` and `pod_sandbox_impl` restore them accurately after
/// creation and across agent restarts.
pub fn insert_windows_sandbox_annotations(
    annotations: &mut BTreeMap<String, String>,
    opts: Option<&WindowsSecurityOptions>,
) {
    let Some(w) = opts else {
        return;
    };
    if w.host_process {
        annotations.insert(
            ANNOTATION_WINDOWS_HOST_PROCESS.to_owned(),
            "true".to_owned(),
        );
    }
    if let Some(u) = &w.run_as_username {
        annotations.insert(ANNOTATION_WINDOWS_RUN_AS_USER.to_owned(), u.clone());
    }
    if let Some(c) = &w.credential_spec {
        annotations.insert(ANNOTATION_WINDOWS_CREDENTIAL_SPEC.to_owned(), c.clone());
    }
}

/// Restores [`WindowsSecurityOptions`] from CRI sandbox annotations.
#[must_use]
pub fn decode_windows_sandbox_annotations(
    annotations: &BTreeMap<String, String>,
) -> Option<WindowsSecurityOptions> {
    let host_process = annotations
        .get(ANNOTATION_WINDOWS_HOST_PROCESS)
        .map(String::as_str)
        == Some("true");
    let run_as_username = annotations
        .get(ANNOTATION_WINDOWS_RUN_AS_USER)
        .cloned()
        .filter(|s| !s.is_empty());
    let credential_spec = annotations
        .get(ANNOTATION_WINDOWS_CREDENTIAL_SPEC)
        .cloned()
        .filter(|s| !s.is_empty());
    if !host_process && run_as_username.is_none() && credential_spec.is_none() {
        return None;
    }
    Some(WindowsSecurityOptions {
        run_as_username,
        credential_spec,
        host_process,
        host_process_conflict: false,
    })
}

/// Populates observed namespace modes on a Windows CRI [`SandboxInfo`] (where
/// `PodSandboxStatus.linux` is absent). Only HostProcess sandboxes share the
/// host network; `host_pid`, `host_ipc`, and `share_pid` are always `false`.
pub fn apply_windows_sandbox_modes(sb: &PodSandbox, info: &mut SandboxInfo) {
    let hp = sb
        .annotations
        .get(ANNOTATION_WINDOWS_HOST_PROCESS)
        .map(String::as_str)
        == Some("true");
    info.host_pid = Some(false);
    info.host_ipc = Some(false);
    info.share_pid = Some(false);
    info.host_network = Some(hp);
}

/// Validates a pod sandbox request against the endpoint OS (`is_windows_pipe`).
///
/// # Errors
/// [`ErrorKind::Config`] on cross-OS or disallowed security options.
pub fn validate_sandbox_for_endpoint(
    is_windows_pipe: bool,
    cfg: &SandboxConfig,
    allow_host_process: bool,
) -> Result<()> {
    if !is_windows_pipe {
        if cfg.windows.is_some() {
            return Err(cfg_err(format!(
                "pod {}: windowsOptions cannot be run on a Linux/Unix CRI endpoint",
                cfg.pod_uid
            )));
        }
        return Ok(());
    }
    if cfg.privileged {
        return Err(cfg_err(format!(
            "pod {}: Linux privileged mode is not supported on Windows CRI endpoints",
            cfg.pod_uid
        )));
    }
    if cfg.host_pid || cfg.host_ipc || cfg.share_pid {
        return Err(cfg_err(format!(
            "pod {}: hostPID / hostIPC / shareProcessNamespace are Linux-only and forbidden on Windows CRI endpoints",
            cfg.pod_uid
        )));
    }
    if cfg.user_namespace_required || cfg.user_namespace.is_some() || cfg.user_ns.is_some() {
        return Err(cfg_err(format!(
            "pod {}: Linux user namespaces (hostUsers: false) are not supported on Windows CRI endpoints",
            cfg.pod_uid
        )));
    }
    if !cfg.sysctls.is_empty() {
        return Err(cfg_err(format!(
            "pod {}: Linux sysctls are not supported on Windows CRI endpoints",
            cfg.pod_uid
        )));
    }
    let who = format!("pod {}", cfg.pod_uid);
    let hp = cfg.windows.as_ref().is_some_and(|w| w.host_process);
    if let Some(w) = &cfg.windows {
        if w.host_process_conflict {
            return Err(cfg_err(format!(
                "{who}: mixed or contradictory windowsOptions.hostProcess values are forbidden"
            )));
        }
        validate_username_and_cred(&who, w)?;
    }
    if hp {
        if !allow_host_process {
            return Err(cfg_err(format!(
                "{who}: windowsOptions.hostProcess is disabled by default (enable with --allow-windows-host-process)"
            )));
        }
        if !cfg.host_network {
            return Err(cfg_err(format!(
                "{who}: windowsOptions.hostProcess requires spec.hostNetwork: true"
            )));
        }
    } else if cfg.host_network {
        return Err(cfg_err(format!(
            "{who}: spec.hostNetwork: true on Windows requires windowsOptions.hostProcess: true"
        )));
    }
    Ok(())
}

/// Validates a container request against the endpoint OS (`is_windows_pipe`)
/// and its owning sandbox's `host_network` / `host_process` state.
///
/// # Errors
/// [`ErrorKind::Config`] on cross-OS, mismatched `hostProcess`, or disallowed
/// security options.
pub fn validate_container_for_endpoint(
    is_windows_pipe: bool,
    cfg: &ContainerConfig,
    sandbox_host_network: bool,
    sandbox_host_process: bool,
    allow_host_process: bool,
) -> Result<()> {
    if !is_windows_pipe {
        if cfg.security.windows.is_some() {
            return Err(cfg_err(format!(
                "container {:?}: windowsOptions cannot be run on a Linux/Unix CRI endpoint",
                cfg.name
            )));
        }
        return Ok(());
    }
    if cfg.security.privileged {
        return Err(cfg_err(format!(
            "container {:?}: Linux privileged mode is not supported on Windows CRI endpoints",
            cfg.name
        )));
    }
    if !matches!(cfg.security.seccomp_profile, SeccompProfile::Unconfined) {
        return Err(cfg_err(format!(
            "container {:?}: Linux seccomp profiles are not supported on Windows CRI endpoints",
            cfg.name
        )));
    }
    if !matches!(
        cfg.security.apparmor_profile,
        AppArmorProfile::Unset | AppArmorProfile::Unconfined
    ) {
        return Err(cfg_err(format!(
            "container {:?}: Linux AppArmor profiles are not supported on Windows CRI endpoints",
            cfg.name
        )));
    }
    if cfg.security.unmasked_proc_mount {
        return Err(cfg_err(format!(
            "container {:?}: Linux procMount: Unmasked is not supported on Windows CRI endpoints",
            cfg.name
        )));
    }
    if cfg.security.readonly_rootfs {
        return Err(cfg_err(format!(
            "container {:?}: Linux readOnlyRootFilesystem is not supported on Windows CRI endpoints",
            cfg.name
        )));
    }
    if cfg.security.no_new_privs {
        return Err(cfg_err(format!(
            "container {:?}: Linux allowPrivilegeEscalation: false is not supported on Windows CRI endpoints",
            cfg.name
        )));
    }
    if cfg.pid_target.is_some() {
        return Err(cfg_err(format!(
            "container {:?}: Linux targetContainerName PID sharing is not supported on Windows CRI endpoints",
            cfg.name
        )));
    }
    if !cfg.devices.is_empty() {
        return Err(cfg_err(format!(
            "container {:?}: Linux host device nodes are not supported on Windows CRI endpoints",
            cfg.name
        )));
    }
    let who = format!("container {:?}", cfg.name);
    let container_hp = cfg
        .security
        .windows
        .as_ref()
        .is_some_and(|w| w.host_process);
    if container_hp != sandbox_host_process {
        return Err(cfg_err(format!(
            "{who}: windowsOptions.hostProcess ({container_hp}) does not match sandbox ({sandbox_host_process})"
        )));
    }
    if let Some(w) = &cfg.security.windows {
        validate_username_and_cred(&who, w)?;
    }
    if container_hp {
        if !allow_host_process {
            return Err(cfg_err(format!(
                "{who}: windowsOptions.hostProcess is disabled by default (enable with --allow-windows-host-process)"
            )));
        }
        if !sandbox_host_network {
            return Err(cfg_err(format!(
                "{who}: windowsOptions.hostProcess requires spec.hostNetwork: true"
            )));
        }
        let has_user = cfg
            .security
            .windows
            .as_ref()
            .and_then(|w| w.run_as_username.as_deref())
            .is_some_and(|u| !u.is_empty());
        if !has_user {
            return Err(cfg_err(format!(
                "{who}: windowsOptions.hostProcess requires an explicit windowsOptions.runAsUserName"
            )));
        }
    }
    Ok(())
}

/// Verifies pod namespace modes on a Windows CRI endpoint (where
/// `PodSandboxStatus.linux` is absent).
///
/// # Errors
/// [`ErrorKind::Runtime`] if modes are missing, Linux-only, or mismatch the sandbox.
pub fn verify_windows_namespace_modes(
    requested: Option<PodNamespaceModes>,
    sandbox_cfg: &SandboxConfig,
) -> Result<NamespaceOption> {
    let Some(req) = requested else {
        return Err(Error::new(
            ErrorKind::Runtime,
            "container does not carry its Pod's requested namespace modes; refusing to create it",
        ));
    };
    if req.host_pid || req.host_ipc || req.share_pid {
        return Err(cfg_err(
            "hostPID / hostIPC / shareProcessNamespace are forbidden on Windows CRI endpoints",
        ));
    }
    if req.host_network != sandbox_cfg.host_network {
        return Err(Error::new(
            ErrorKind::Runtime,
            format!(
                "Windows sandbox hostNetwork={} does not match Pod request hostNetwork={}",
                sandbox_cfg.host_network, req.host_network
            ),
        ));
    }
    Ok(NamespaceOption::default())
}

/// Maps Kubernetes CPU quota/period (microseconds) divided by `host_cpus` into
/// Windows HCS `cpu_maximum` (`0..=10000`, percentage of whole host * 100),
/// matching upstream `calculateWindowsResources` and
/// `RustKube.N5WindowsCriSecurity::windows_cpu_maximum_bounded`.
#[must_use]
pub fn map_windows_cpu_maximum(quota_us: u64, period_us: u64, host_cpus: u64) -> i64 {
    if quota_us == 0 || period_us == 0 {
        return 0;
    }
    let cpus = host_cpus.max(1);
    let denom = u128::from(period_us).saturating_mul(u128::from(cpus));
    let pct100 = u128::from(quota_us).saturating_mul(u128::from(MAX_WINDOWS_CPU_BOUND)) / denom;
    let clamped = u64::try_from(pct100)
        .unwrap_or(MAX_WINDOWS_CPU_BOUND)
        .clamp(1, MAX_WINDOWS_CPU_BOUND);
    i64::try_from(clamped).unwrap_or(10_000)
}

/// Builds `PodSandboxConfig.windows` for a Windows CRI endpoint.
#[must_use]
pub fn build_windows_sandbox_config(cfg: &SandboxConfig) -> WindowsPodSandboxConfig {
    let sc = cfg.windows.as_ref().map(|w| WindowsSandboxSecurityContext {
        run_as_username: w.run_as_username.clone().unwrap_or_default(),
        credential_spec: w.credential_spec.clone().unwrap_or_default(),
        host_process: w.host_process,
    });
    WindowsPodSandboxConfig {
        security_context: sc,
    }
}

/// Builds `ContainerConfig.windows` for a Windows CRI endpoint.
#[must_use]
pub fn build_windows_container_config(cfg: &ContainerConfig) -> WindowsContainerConfig {
    let host_cpus = std::thread::available_parallelism().map_or(1, NonZeroUsize::get) as u64;
    let res = map_windows_resources(&cfg.resources, host_cpus);
    let sc = cfg
        .security
        .windows
        .as_ref()
        .map(|w| WindowsContainerSecurityContext {
            run_as_username: w.run_as_username.clone().unwrap_or_default(),
            credential_spec: w.credential_spec.clone().unwrap_or_default(),
            host_process: w.host_process,
        });
    WindowsContainerConfig {
        resources: Some(res),
        security_context: sc,
    }
}

fn map_windows_resources(r: &ResourceLimits, host_cpus: u64) -> WindowsContainerResources {
    let period = if r.cpu_period_us == 0 {
        100_000
    } else {
        u64::from(r.cpu_period_us)
    };
    WindowsContainerResources {
        // Upstream Windows kubelet sends cpu_shares=0 (mutually exclusive with
        // cpu_maximum in HCS/containerd).
        cpu_shares: 0,
        cpu_count: 0,
        cpu_maximum: map_windows_cpu_maximum(u64::from(r.cpu_quota_us), period, host_cpus),
        memory_limit_in_bytes: i64::try_from(r.memory_max).unwrap_or(i64::MAX),
        rootfs_size_in_bytes: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_kubelet::runtime::DeviceMapping;

    #[test]
    fn host_process_and_host_network_gates_enforce_all_invariants() {
        let mut sb = SandboxConfig {
            pod_uid: "win-pod-1".to_owned(),
            host_network: true,
            windows: Some(WindowsSecurityOptions {
                // Valid HostProcess pod can omit pod-level username when containers set it.
                run_as_username: None,
                credential_spec: None,
                host_process: true,
                host_process_conflict: false,
            }),
            ..SandboxConfig::default()
        };
        assert!(validate_sandbox_for_endpoint(true, &sb, false).is_err());
        assert!(validate_sandbox_for_endpoint(true, &sb, true).is_ok());

        // hostNetwork without hostProcess must be rejected on Windows.
        let non_hp_net = SandboxConfig {
            pod_uid: "win-net".to_owned(),
            host_network: true,
            windows: None,
            ..SandboxConfig::default()
        };
        assert!(validate_sandbox_for_endpoint(true, &non_hp_net, true).is_err());

        // Missing hostNetwork on HostProcess sandbox must fail.
        sb.host_network = false;
        assert!(validate_sandbox_for_endpoint(true, &sb, true).is_err());

        // Mixed/conflicting hostProcess must fail.
        sb.host_network = true;
        sb.windows.as_mut().expect("win").host_process_conflict = true;
        assert!(validate_sandbox_for_endpoint(true, &sb, true).is_err());
    }

    #[test]
    fn container_host_process_must_match_sandbox_and_require_username() {
        let mut ctr = ContainerConfig {
            name: "app".to_owned(),
            ..ContainerConfig::default()
        };
        ctr.security.windows = Some(WindowsSecurityOptions {
            run_as_username: Some(r"NT AUTHORITY\SYSTEM".to_owned()),
            host_process: true,
            ..WindowsSecurityOptions::default()
        });
        // Matches HostProcess sandbox + opt-in + username -> Ok.
        assert!(validate_container_for_endpoint(true, &ctr, true, true, true).is_ok());
        // Mismatched non-HostProcess sandbox -> Err.
        assert!(validate_container_for_endpoint(true, &ctr, true, false, true).is_err());
        // Non-HostProcess container in HostProcess sandbox -> Err.
        let regular = ContainerConfig::default();
        assert!(validate_container_for_endpoint(true, &regular, true, true, true).is_err());
        // HostProcess container missing username -> Err.
        ctr.security.windows.as_mut().expect("w").run_as_username = None;
        assert!(validate_container_for_endpoint(true, &ctr, true, true, true).is_err());
    }

    #[test]
    fn windows_annotations_roundtrip_and_sandbox_modes_enable_adoption() {
        let opts = WindowsSecurityOptions {
            run_as_username: Some(r"NT AUTHORITY\Network service".to_owned()),
            credential_spec: Some("{\"CmsPlugins\":[]}".to_owned()),
            host_process: true,
            host_process_conflict: false,
        };
        let mut ann = BTreeMap::new();
        insert_windows_sandbox_annotations(&mut ann, Some(&opts));
        assert_eq!(decode_windows_sandbox_annotations(&ann), Some(opts));

        let sb = PodSandbox {
            id: "sb-1".to_owned(),
            annotations: ann,
            ..PodSandbox::default()
        };
        let mut info = SandboxInfo {
            pod_uid: "uid-1".to_owned(),
            name: "win-hp".to_owned(),
            namespace: "default".to_owned(),
            ready: true,
            created_ns: 0,
            runtime_handler: Some(String::new()),
            user_namespace: None,
            user_ns: None,
            host_pid: None,
            host_ipc: None,
            share_pid: None,
            host_network: None,
        };
        apply_windows_sandbox_modes(&sb, &mut info);
        assert_eq!(info.host_pid, Some(false));
        assert_eq!(info.host_ipc, Some(false));
        assert_eq!(info.share_pid, Some(false));
        assert_eq!(info.host_network, Some(true));
    }

    #[test]
    fn windows_endpoint_rejects_linux_isolation_and_linux_rejects_windows_options() {
        let win_sb = SandboxConfig {
            pod_uid: "p1".to_owned(),
            windows: Some(WindowsSecurityOptions {
                run_as_username: Some("ContainerUser".to_owned()),
                ..WindowsSecurityOptions::default()
            }),
            ..SandboxConfig::default()
        };
        assert!(validate_sandbox_for_endpoint(false, &win_sb, true).is_err());
        assert!(validate_sandbox_for_endpoint(true, &win_sb, false).is_ok());

        for bad in [
            SandboxConfig {
                privileged: true,
                ..SandboxConfig::default()
            },
            SandboxConfig {
                host_pid: true,
                ..SandboxConfig::default()
            },
            SandboxConfig {
                host_ipc: true,
                ..SandboxConfig::default()
            },
            SandboxConfig {
                share_pid: true,
                ..SandboxConfig::default()
            },
            SandboxConfig {
                user_namespace_required: true,
                ..SandboxConfig::default()
            },
            SandboxConfig {
                sysctls: vec![("net.ipv4.ip_forward".to_owned(), "1".to_owned())],
                ..SandboxConfig::default()
            },
        ] {
            assert!(validate_sandbox_for_endpoint(true, &bad, true).is_err());
        }

        let mut ro_c = ContainerConfig::default();
        ro_c.security.readonly_rootfs = true;
        assert!(validate_container_for_endpoint(true, &ro_c, false, false, true).is_err());

        let mut nnp_c = ContainerConfig::default();
        nnp_c.security.no_new_privs = true;
        assert!(validate_container_for_endpoint(true, &nnp_c, false, false, true).is_err());

        let mut dev_c = ContainerConfig::default();
        dev_c.devices.push(DeviceMapping {
            host_path: "/dev/null".to_owned(),
            container_path: "/dev/null".to_owned(),
            permissions: "rw".to_owned(),
            node: None,
        });
        assert!(validate_container_for_endpoint(true, &dev_c, false, false, true).is_err());
    }

    #[test]
    fn windows_hcs_cpu_maximum_divides_by_host_cpus_and_cpu_shares_is_zero() {
        // 1 CPU limit (100ms / 100ms) on 16 cores => 10000 / 16 = 625 (6.25% of host).
        assert_eq!(map_windows_cpu_maximum(100_000, 100_000, 16), 625);
        // 0.5 CPU on 1 core => 5000 (50% of host).
        assert_eq!(map_windows_cpu_maximum(50_000, 100_000, 1), 5_000);
        // Limit >= host cores clamps to 10000.
        assert_eq!(map_windows_cpu_maximum(3_200_000, 100_000, 16), 10_000);
        assert_eq!(map_windows_cpu_maximum(0, 100_000, 16), 0);

        let res = map_windows_resources(
            &ResourceLimits {
                cpu_shares: 1024,
                cpu_quota_us: 100_000,
                cpu_period_us: 100_000,
                memory_max: 512 * 1024 * 1024,
                pids_max: 0,
            },
            16,
        );
        assert_eq!(res.cpu_shares, 0);
        assert_eq!(res.cpu_maximum, 625);
        assert_eq!(res.memory_limit_in_bytes, 512 * 1024 * 1024);
    }

    #[test]
    fn windows_run_as_username_matches_api_server_rules() {
        assert!(validate_windows_run_as_user_name("c", "ContainerUser").is_ok());
        assert!(validate_windows_run_as_user_name("c", r"NT AUTHORITY\SYSTEM").is_ok());
        assert!(validate_windows_run_as_user_name("c", r"corp.example.com\svc_app").is_ok());
        for bad in [
            "",
            r"a\b\c",
            r"bad/domain\user",
            r"DOMAIN\",
            "...",
            "user@bad",
            "user:bad",
            "user\x00",
        ] {
            assert!(
                validate_windows_run_as_user_name("c", bad).is_err(),
                "{bad:?} must fail"
            );
        }
    }
}
