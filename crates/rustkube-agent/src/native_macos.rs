//! Opt-in native macOS non-OCI Seatbelt (`sandbox-exec`) process runner (N10).
//!
//! Compiled ONLY under `--features macos-native-runner` and activated ONLY by
//! explicit `--enable-native-macos-runner` + `--native-exec-allowlist <DIR>` on
//! macOS (`darwin`), refusing root execution (`euid == 0`) and literal `--token`.
//!
//! Hardened security invariants (modeled in `RustKube.N10NativeMacOsRunner`):
//! - Mandatory node taint `rustkube.io/native-macos=true:NoSchedule` is attached
//!   to BOTH `taints` and `required_taints` so `adopt_node` reconciles it even
//!   on pre-existing Node objects.
//! - Rejects all OCI image references; only explicit `native://<abs-path>`
//!   references resolving to a real file strictly beneath an operator-configured
//!   allowlist directory are admitted, with `entrypoint: [exec]` and `argv[0]`
//!   enforcement.
//! - Rejects `privileged`, `hostNetwork`, `hostPID`, `hostIPC`, `sharePID`,
//!   `hostUsers: false`, `hostPath`, `subPath`, `devices`, `portMappings`,
//!   `sysctls`, `tty`, `stdin`, `workingDir`, `uid`/`gid`, `readonly_rootfs`,
//!   and custom runtime handlers.
//! - Passes the Seatbelt profile inline via `/usr/bin/sandbox-exec -p <profile>`
//!   (no profile file in any writable directory).
//! - Never grants write access to `pods/<uid>` or `pods/<uid>/volumes/`; grants
//!   only a per-container scratch directory (with `file-write-unlink` /
//!   `file-write-create` denied on the scratch root literal) and that container's
//!   own explicitly mounted paths, with `(deny file-write* (subpath <ro>))`
//!   emitted LAST for every read-only mount.
//! - Denies `process-fork` completely, allows only an explicit safe `sysctl-name`
//!   list (no `kern.procargs2`), denies network by default, and restricts opt-in
//!   `--native-allow-network` to IP + `mDNSResponder` while denying Unix sockets.
//! - Clears inherited environment and strips `DYLD_*`, `MALLOC*`, `LD_*`, and
//!   interpreter-injection variables before launch.

use core::fmt::Write as _;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_kubelet::error::{Error, ErrorKind, Result};
use rk_kubelet::runtime::{
    ContainerConfig, ContainerExit, ContainerInfo, ContainerRunState, ExecResult, ImageAccess,
    ImageRef, ImageService, NetworkAttachment, PodIps, PodNetwork, PodRuntime, RuntimeEvent,
    SandboxConfig, SandboxInfo, SandboxNetworkMode, fnv1a64,
};
use tokio::sync::mpsc;

/// Mandatory taint key attached to native macOS runner nodes.
pub(crate) const NATIVE_MACOS_TAINT_KEY: &str = "rustkube.io/native-macos";
/// Mandatory taint value attached to native macOS runner nodes.
pub(crate) const NATIVE_MACOS_TAINT_VALUE: &str = "true";
/// Mandatory taint effect attached to native macOS runner nodes.
pub(crate) const NATIVE_MACOS_TAINT_EFFECT: &str = "NoSchedule";
/// Required image reference prefix for native macOS non-OCI workloads.
pub(crate) const NATIVE_IMAGE_PREFIX: &str = "native://";

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

#[cold]
#[inline(never)]
fn cfg_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Config, msg)
}

#[cold]
#[inline(never)]
fn rt_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Runtime, msg)
}

#[cold]
#[inline(never)]
fn img_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Image, msg)
}

fn is_clean_unix_segment(seg: &str) -> bool {
    !seg.is_empty() && seg != "." && seg != ".." && seg.bytes().all(|b| (32..127).contains(&b))
}

fn is_forbidden_allowlist_segment(seg: &str) -> bool {
    matches!(
        seg.to_ascii_lowercase().as_str(),
        ".ssh"
            | ".gnupg"
            | ".aws"
            | ".azure"
            | ".kube"
            | ".docker"
            | ".password-store"
            | "keychains"
    )
}

/// Validates a canonical/lexical absolute non-root Unix path for allowlist use.
///
/// # Errors
/// [`ErrorKind::Config`] if relative, `"/"`, non-ASCII, contains traversal or
/// Seatbelt metacharacters, or points inside a sensitive credential directory.
pub(crate) fn validate_allowlist_dir_lexical(path: &Path) -> Result<PathBuf> {
    let Some(raw) = path.to_str() else {
        return Err(cfg_err(format!(
            "allowlist path {} is not valid UTF-8",
            path.display()
        )));
    };
    if !is_safe_seatbelt_path(raw) {
        return Err(cfg_err(format!(
            "allowlist path {raw:?} contains characters forbidden in Seatbelt profiles"
        )));
    }
    if raw == "/" || raw.ends_with('/') {
        return Err(cfg_err(format!(
            "allowlist path {raw:?} must be a non-root directory without trailing '/'"
        )));
    }
    let segs: Vec<&str> = raw.split('/').skip(1).collect();
    if segs.is_empty() || !segs.iter().all(|s| is_clean_unix_segment(s)) {
        return Err(cfg_err(format!(
            "allowlist path {raw:?} is not a clean canonical Unix path"
        )));
    }
    if let Some(bad) = segs.iter().find(|s| is_forbidden_allowlist_segment(s)) {
        return Err(cfg_err(format!(
            "allowlist path {raw:?} must not reference sensitive directory {bad:?}"
        )));
    }
    Ok(PathBuf::from(raw))
}

/// Ensures every character in `path` is safe to embed verbatim inside a
/// double-quoted Seatbelt `(literal "...")` or `(subpath "...")` expression.
/// Matches `RustKube.N10NativeMacOsRunner::isSafeSeatbeltPath`.
#[must_use]
pub(crate) fn is_safe_seatbelt_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && path
            .bytes()
            .all(|b| (32..127).contains(&b) && !matches!(b, b'"' | b'\\' | b'(' | b')' | b';'))
}

/// Returns `true` for environment variable names that can hijack dynamic
/// linking, allocator hooks (`Malloc*`), interpreter startup, or `KEY=VAL` parsing.
/// Matches `RustKube.N10NativeMacOsRunner::isForbiddenEnvKey`.
#[must_use]
pub(crate) fn is_forbidden_env_key(key: &str) -> bool {
    if key.is_empty() || key.contains('=') || key.contains('\0') {
        return true;
    }
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("MALLOC")
        || matches!(
            upper.as_str(),
            "LD_PRELOAD"
                | "LD_LIBRARY_PATH"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "NODE_OPTIONS"
                | "PERL5OPT"
                | "RUBYOPT"
                | "JAVA_TOOL_OPTIONS"
                | "_JAVA_OPTIONS"
        )
}

/// Parses a `native://<abs-path>` image reference; refuses all OCI images.
///
/// # Errors
/// [`ErrorKind::Image`] if `image` does not start with `native://` or is not a
/// clean absolute non-root Unix path.
pub(crate) fn parse_native_image_ref(image: &str) -> Result<PathBuf> {
    let Some(rest) = image.strip_prefix(NATIVE_IMAGE_PREFIX) else {
        return Err(img_err(format!(
            "native macOS runner refuses OCI image {image:?} (must start with {NATIVE_IMAGE_PREFIX:?})"
        )));
    };
    if !is_safe_seatbelt_path(rest) || rest == "/" || rest.ends_with('/') {
        return Err(img_err(format!(
            "native macOS image path {rest:?} must be a clean absolute executable path"
        )));
    }
    if !rest.split('/').skip(1).all(is_clean_unix_segment) {
        return Err(img_err(format!(
            "native macOS image path {rest:?} contains invalid path segments"
        )));
    }
    Ok(PathBuf::from(rest))
}

/// Checks that `candidate` lies strictly beneath at least one canonical
/// allowlist directory (and not equal to the directory itself).
///
/// # Errors
/// [`ErrorKind::Config`] if `candidate` lies outside all allowlisted directories.
pub(crate) fn check_exec_strictly_under_allowlist(
    allowlist: &[PathBuf],
    candidate: &Path,
) -> Result<()> {
    let Some(raw) = candidate.to_str() else {
        return Err(cfg_err(format!(
            "executable {} is not valid UTF-8",
            candidate.display()
        )));
    };
    if !is_safe_seatbelt_path(raw)
        || raw == "/"
        || raw.ends_with('/')
        || !raw.split('/').skip(1).all(is_clean_unix_segment)
    {
        return Err(cfg_err(format!(
            "executable path {raw:?} is not a clean Seatbelt-safe path"
        )));
    }
    for root in allowlist {
        if let Ok(rel) = candidate.strip_prefix(root) {
            if !rel.as_os_str().is_empty() {
                return Ok(());
            }
        }
    }
    Err(cfg_err(format!(
        "executable {} is outside all configured --native-exec-allowlist directories",
        candidate.display()
    )))
}

/// Validates that container `argv[0]` (when supplied) does not override the
/// `native://` executable path.
///
/// # Errors
/// [`ErrorKind::Config`] if `argv[0]` differs from the declared native binary.
pub(crate) fn validate_argv_matches_native_exec(native_exec: &Path, argv: &[String]) -> Result<()> {
    if let Some(first) = argv.first() {
        if Path::new(first) != native_exec {
            return Err(cfg_err(format!(
                "container command {first:?} must match native image executable {} (arbitrary command override is forbidden)",
                native_exec.display()
            )));
        }
    }
    Ok(())
}

/// Generates a strict deny-default macOS Seatbelt (`sandbox-exec -p`) profile.
///
/// Security invariants (last-match-wins SBPL, modeled in `RustKube.N10NativeMacOsRunner`):
/// - `(deny default)` with NO `process-fork`.
/// - Explicit minimal `sysctl-name` allowlist (forbids `kern.procargs2`).
/// - Per-container `scratch_dir` ONLY (NEVER `pods/<uid>` or `pods/<uid>/volumes`),
///   with `file-write-unlink` and `file-write-create` denied on `(literal scratch_dir)`.
/// - Explicit container mounts only, with `(deny file-write* (subpath <ro>))`
///   emitted LAST for every read-only mount.
/// - Default `(deny network*)`; opt-in `allow_network` allows IP + `mDNSResponder`
///   only and explicitly denies Unix sockets (blocking Docker/Lima/Colima/ssh-agent).
///
/// # Errors
/// [`ErrorKind::Config`] if any path fails Seatbelt safety checks.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn generate_seatbelt_profile(
    exec_path: &Path,
    scratch_dir: &Path,
    mounts: &[(PathBuf, bool)],
    allow_network: bool,
) -> Result<String> {
    let exec_str = exec_path
        .to_str()
        .filter(|s| is_safe_seatbelt_path(s))
        .ok_or_else(|| cfg_err("unsafe executable path for Seatbelt profile"))?;
    let scratch_str = scratch_dir
        .to_str()
        .filter(|s| is_safe_seatbelt_path(s))
        .ok_or_else(|| cfg_err("unsafe container scratch dir for Seatbelt profile"))?;

    let mut out = String::from(
        "(version 1)\n\
         (deny default)\n\
         (allow signal (target same-sandbox))\n\
         (allow sysctl-read\n\
           (sysctl-name \"hw.activecpu\")\n\
           (sysctl-name \"hw.logicalcpu\")\n\
           (sysctl-name \"hw.physicalcpu\")\n\
           (sysctl-name \"hw.ncpu\")\n\
           (sysctl-name \"hw.memsize\")\n\
           (sysctl-name \"hw.pagesize\")\n\
           (sysctl-name \"hw.machine\")\n\
           (sysctl-name \"hw.cputype\")\n\
           (sysctl-name \"hw.cpusubtype\")\n\
           (sysctl-name \"kern.ostype\")\n\
           (sysctl-name \"kern.osrelease\")\n\
           (sysctl-name \"kern.osversion\")\n\
           (sysctl-name \"kern.version\")\n\
           (sysctl-name \"kern.hostname\"))\n\
         (allow mach-lookup (global-name \"com.apple.system.logger\"))\n\
         (allow file-read-metadata (literal \"/\"))\n\
         (allow file-read-data (literal \"/\"))\n\
         (allow file-read-metadata (subpath \"/System\"))\n\
         (allow file-read-metadata (subpath \"/usr\"))\n\
         (allow file-read* (subpath \"/usr/lib\"))\n\
         (allow file-read* (subpath \"/System/Library/Frameworks\"))\n\
         (allow file-read* (subpath \"/System/Library/PrivateFrameworks\"))\n\
         (allow file-read* (subpath \"/System/Library/dyld\"))\n\
         (allow file-read* (subpath \"/System/Volumes/Preboot/Cryptexes\"))\n\
         (allow file-read* file-write* (literal \"/dev/null\"))\n\
         (allow file-read* (literal \"/dev/urandom\"))\n",
    );
    let _ok = writeln!(out, "(allow process-exec (literal \"{exec_str}\"))").is_ok();
    let _ok = writeln!(out, "(allow file-read* (literal \"{exec_str}\"))").is_ok();
    let _ok = writeln!(
        out,
        "(allow file-read* file-write* (subpath \"{scratch_str}\"))"
    )
    .is_ok();
    // Prevent rmdir/unlink/recreate symlink swap on the scratch root itself.
    let _ok = writeln!(
        out,
        "(deny file-write-unlink file-write-create (literal \"{scratch_str}\"))"
    )
    .is_ok();

    let mut ro_paths = Vec::new();
    for (host_path, read_only) in mounts {
        let m_str = host_path
            .to_str()
            .filter(|s| is_safe_seatbelt_path(s))
            .ok_or_else(|| cfg_err("unsafe mount host path for Seatbelt profile"))?;
        if *read_only {
            let _ok = writeln!(out, "(allow file-read* (subpath \"{m_str}\"))").is_ok();
            ro_paths.push(m_str);
        } else {
            let _ok = writeln!(out, "(allow file-read* file-write* (subpath \"{m_str}\"))").is_ok();
            let _ok = writeln!(
                out,
                "(deny file-write-unlink file-write-create (literal \"{m_str}\"))"
            )
            .is_ok();
        }
    }
    // Emit RO write denies LAST (last-match-wins in SBPL).
    for ro in ro_paths {
        let _ok = writeln!(out, "(deny file-write* (subpath \"{ro}\"))").is_ok();
    }

    if allow_network {
        // IP + mDNSResponder only: deny all Unix sockets first, then allow mDNSResponder
        // LAST (last-match-wins in SBPL) so DNS works while Docker/Lima/ssh-agent stay blocked.
        out.push_str(
            "(allow network-outbound (remote ip))\n\
             (allow network-inbound (local ip))\n\
             (allow network-bind (local ip))\n\
             (deny network* (remote unix-socket))\n\
             (deny network* (local unix-socket))\n\
             (allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n",
        );
    } else {
        out.push_str("(deny network*)\n");
    }
    Ok(out)
}

/// Validates pod sandbox security requirements for the native macOS runner.
///
/// # Errors
/// [`ErrorKind::Config`] if any host-escape or unsupported option is requested.
pub(crate) fn validate_native_sandbox_config(cfg: &SandboxConfig) -> Result<()> {
    if cfg.privileged {
        return Err(cfg_err("native macOS runner forbids privileged pods"));
    }
    if cfg.host_network || cfg.host_pid || cfg.host_ipc || cfg.share_pid {
        return Err(cfg_err(
            "native macOS runner forbids hostNetwork, hostPID, hostIPC, and shareProcessNamespace",
        ));
    }
    if cfg.user_namespace_required || cfg.user_namespace.is_some() {
        return Err(cfg_err(
            "native macOS runner does not support Linux user namespaces (hostUsers: false)",
        ));
    }
    if !cfg.runtime_handler.is_empty() {
        return Err(cfg_err(format!(
            "native macOS runner does not support custom runtimeClass handler {:?}",
            cfg.runtime_handler
        )));
    }
    if cfg.windows.is_some() {
        return Err(cfg_err(
            "native macOS runner refuses Windows-specific pod security options",
        ));
    }
    if !cfg.port_mappings.is_empty() {
        return Err(cfg_err(
            "native macOS runner does not support hostPort mappings",
        ));
    }
    if !cfg.sysctls.is_empty() {
        return Err(cfg_err(
            "native macOS runner does not support Linux pod sysctls",
        ));
    }
    Ok(())
}

/// Returns `true` ONLY for the two kubelet-generated `/etc/hosts` and
/// `/etc/resolv.conf` pod mounts (`pods/<uid>/etc-hosts`, which kubelet mounts
/// read-write per Kubernetes semantics, and read-only `pods/<uid>/etc-resolv.conf`),
/// which cannot be bind-mounted without a mount namespace and are skipped rather
/// than widening the allowed volume root.
pub(crate) fn is_kubelet_etc_mount(m: &rk_kubelet::runtime::Mount, pod_dir: &Path) -> bool {
    if !m.kubelet_managed || m.is_host_path || !m.sub_path.is_empty() {
        return false;
    }
    (m.container_path == "/etc/hosts" && m.host_path == pod_dir.join("etc-hosts"))
        || (m.read_only
            && m.container_path == "/etc/resolv.conf"
            && m.host_path == pod_dir.join("etc-resolv.conf"))
}

/// Validates container security & mount requirements for the native macOS runner.
///
/// # Errors
/// [`ErrorKind::Config`] or [`ErrorKind::Image`] on any policy violation.
pub(crate) fn validate_native_container_config(
    cfg: &ContainerConfig,
    kubelet_root: &Path,
    allowlist: &[PathBuf],
) -> Result<PathBuf> {
    if cfg.security.privileged {
        return Err(cfg_err("native macOS runner forbids privileged containers"));
    }
    if cfg.security.uid != 0 || cfg.security.gid != 0 {
        return Err(cfg_err(
            "native macOS runner cannot switch UID/GID (omit runAsUser/runAsGroup)",
        ));
    }
    if cfg.security.readonly_rootfs {
        return Err(cfg_err(
            "native macOS runner does not have a container rootfs (omit readOnlyRootFilesystem)",
        ));
    }
    if cfg.tty || cfg.stdin {
        return Err(cfg_err(
            "native macOS runner does not support interactive tty/stdin",
        ));
    }
    if !cfg.working_dir.is_empty() {
        return Err(cfg_err(
            "native macOS runner binds working directory to the per-container scratch dir (omit workingDir)",
        ));
    }
    if !cfg.devices.is_empty() {
        return Err(cfg_err("native macOS runner forbids host device mappings"));
    }
    let pod_dir = kubelet_root.join("pods").join(&cfg.pod_uid);
    let pod_volumes_root = pod_dir.join("volumes");
    for m in &cfg.mounts {
        if is_kubelet_etc_mount(m, &pod_dir) {
            continue;
        }
        if m.is_host_path || !m.kubelet_managed {
            return Err(cfg_err(format!(
                "native macOS runner forbids hostPath/non-kubelet mounts ({})",
                m.container_path
            )));
        }
        if !m.sub_path.is_empty() {
            return Err(cfg_err(format!(
                "native macOS runner forbids subPath volume mounts ({})",
                m.sub_path
            )));
        }
        let Some(raw_host) = m.host_path.to_str() else {
            return Err(cfg_err("native macOS mount path is not valid UTF-8"));
        };
        if !is_safe_seatbelt_path(raw_host)
            || !raw_host.split('/').skip(1).all(is_clean_unix_segment)
        {
            return Err(cfg_err(format!(
                "native macOS mount path {raw_host:?} is not clean/Seatbelt-safe"
            )));
        }
        let rel = m
            .host_path
            .strip_prefix(&pod_volumes_root)
            .map_err(|_outside| {
                cfg_err(format!(
                    "native macOS runner mount {} lies outside pod volumes root {}",
                    m.host_path.display(),
                    pod_volumes_root.display()
                ))
            })?;
        if rel.as_os_str().is_empty() {
            return Err(cfg_err(
                "native macOS runner refuses mounting the entire pod volumes root",
            ));
        }
    }
    let exec = parse_native_image_ref(&cfg.image.image)?;
    check_exec_strictly_under_allowlist(allowlist, &exec)?;
    validate_argv_matches_native_exec(&exec, &cfg.argv)?;
    Ok(exec)
}

/// Ensures the mandatory `rustkube.io/native-macos=true:NoSchedule` taint is
/// present in BOTH `taints` (initial creation) and `required_taints` (adoption
/// reconciliation).
pub(crate) fn ensure_mandatory_native_taint(cfg: &mut rk_kubelet::KubeletConfig) {
    for list in [&mut cfg.taints, &mut cfg.required_taints] {
        let exists = list.iter().any(|t| {
            t.key == NATIVE_MACOS_TAINT_KEY
                && t.value == NATIVE_MACOS_TAINT_VALUE
                && t.effect == NATIVE_MACOS_TAINT_EFFECT
        });
        if !exists {
            list.push(rk_kubelet::config::TaintSpec {
                key: NATIVE_MACOS_TAINT_KEY.to_owned(),
                value: NATIVE_MACOS_TAINT_VALUE.to_owned(),
                effect: NATIVE_MACOS_TAINT_EFFECT.to_owned(),
            });
        }
    }
}

/// Configuration for [`NativeMacOsRuntime`].
#[derive(Clone, Debug)]
pub(crate) struct NativeMacOsConfig {
    /// Canonical kubelet state root (`<canonical_data_dir>/kubelet`).
    pub(crate) kubelet_root: PathBuf,
    /// Canonical allowlisted executable directories.
    pub(crate) allowlist: Vec<PathBuf>,
    /// Whether generated Seatbelt profiles allow IP network access (default OFF).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) allow_network: bool,
    /// Advertised node IP for native pod status reporting.
    pub(crate) node_ip: Option<String>,
}

struct SandboxRecord {
    info: SandboxInfo,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct ContainerRecord {
    pod_uid: String,
    name: String,
    attempt: u32,
    exec_path: PathBuf,
    args: Vec<String>,
    env: Vec<(String, String)>,
    mounts: Vec<(PathBuf, String, bool)>,
    log_path: PathBuf,
    state: ContainerRunState,
    created_ns: u64,
    started_ns: u64,
    exit: Option<ContainerExit>,
    #[cfg(target_os = "macos")]
    child: Option<tokio::process::Child>,
}

#[derive(Default)]
struct RuntimeState {
    sandboxes: HashMap<String, SandboxRecord>,
    containers: HashMap<String, ContainerRecord>,
}

/// Opt-in native macOS Seatbelt process runtime implementing [`PodRuntime`].
pub(crate) struct NativeMacOsRuntime {
    cfg: NativeMacOsConfig,
    state: Arc<Mutex<RuntimeState>>,
}

impl NativeMacOsRuntime {
    /// Creates a new native macOS process runtime from validated canonical config.
    #[must_use]
    pub(crate) fn new(cfg: NativeMacOsConfig) -> Self {
        Self {
            cfg,
            state: Arc::new(Mutex::new(RuntimeState::default())),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, RuntimeState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn container_scratch_dir(&self, pod_uid: &str, id: &str) -> PathBuf {
        let safe_id: String = id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        self.cfg
            .kubelet_root
            .join("native-scratch")
            .join(pod_uid)
            .join(safe_id)
    }

    #[cfg(target_os = "macos")]
    fn exit_from_status(status: std::process::ExitStatus) -> ContainerExit {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(sig) = status.signal() {
            ContainerExit {
                code: 128 + sig,
                signal: sig,
                reason: "Error".to_owned(),
                finished_ns: now_ns(),
            }
        } else {
            ContainerExit {
                code: status.code().unwrap_or(1),
                signal: 0,
                reason: if status.success() {
                    "Completed".to_owned()
                } else {
                    "Error".to_owned()
                },
                finished_ns: now_ns(),
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn verify_real_non_symlink_dir(path: &Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| rt_err(format!("stat dir {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(cfg_err(format!(
                "path {} must be a real directory (symlinks forbidden)",
                path.display()
            )));
        }
        let canon = std::fs::canonicalize(path)
            .map_err(|e| rt_err(format!("canonicalize dir {}: {e}", path.display())))?;
        if canon != path {
            return Err(cfg_err(format!(
                "path {} resolved to unexpected target {} (possible symlink swap)",
                path.display(),
                canon.display()
            )));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn prepare_seatbelt_launch(
        exec: &Path,
        allowlist: &[PathBuf],
        scratch_dir: &Path,
        mounts: &[(PathBuf, String, bool)],
        log_path: &Path,
        allow_network: bool,
    ) -> Result<(PathBuf, String, std::process::Stdio, std::process::Stdio)> {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        use std::process::Stdio;

        let canonical_exec = std::fs::canonicalize(exec)
            .map_err(|e| rt_err(format!("canonicalize executable {}: {e}", exec.display())))?;
        check_exec_strictly_under_allowlist(allowlist, &canonical_exec)?;
        let meta = std::fs::metadata(&canonical_exec)
            .map_err(|e| rt_err(format!("stat executable {}: {e}", canonical_exec.display())))?;
        if !meta.is_file() {
            return Err(cfg_err(format!(
                "executable {} is not a regular file",
                canonical_exec.display()
            )));
        }
        let mut db = std::fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(scratch_dir)
            .map_err(|e| rt_err(format!("create scratch dir {}: {e}", scratch_dir.display())))?;
        Self::verify_real_non_symlink_dir(scratch_dir)?;

        let mut sb_mounts = Vec::with_capacity(mounts.len());
        for (host_path, _cpath, read_only) in mounts {
            let mmeta = std::fs::symlink_metadata(host_path)
                .map_err(|e| rt_err(format!("stat mount {}: {e}", host_path.display())))?;
            if mmeta.file_type().is_symlink() {
                return Err(cfg_err(format!(
                    "mount {} must not be a symlink",
                    host_path.display()
                )));
            }
            let canon = std::fs::canonicalize(host_path)
                .map_err(|e| rt_err(format!("canonicalize mount {}: {e}", host_path.display())))?;
            if canon != *host_path {
                return Err(cfg_err(format!(
                    "mount {} canonicalized to {} (refusing symlinked ancestor)",
                    host_path.display(),
                    canon.display()
                )));
            }
            sb_mounts.push((canon, *read_only));
        }

        let profile =
            generate_seatbelt_profile(&canonical_exec, scratch_dir, &sb_mounts, allow_network)?;

        let (out_io, err_io) = if !log_path.as_os_str().is_empty() {
            if let Some(parent) = log_path.parent() {
                let _created = std::fs::create_dir_all(parent).is_ok();
            }
            let lf = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(log_path)
                .map_err(|e| rt_err(format!("open container log {}: {e}", log_path.display())))?;
            let lf2 = lf
                .try_clone()
                .map_err(|e| rt_err(format!("clone log fd {}: {e}", log_path.display())))?;
            (Stdio::from(lf), Stdio::from(lf2))
        } else {
            (Stdio::null(), Stdio::null())
        };
        Ok((canonical_exec, profile, out_io, err_io))
    }

    #[cfg(target_os = "macos")]
    async fn start_container_macos(&self, id: &str) -> Result<()> {
        let (pod_uid, exec_path, args, mut env, mounts, log_path) = {
            let st = self.lock_state();
            let Some(rec) = st.containers.get(id) else {
                return Err(rt_err(format!("container {id} not found")));
            };
            if rec.state != ContainerRunState::Created {
                return Err(rt_err(format!(
                    "container {id} is not in Created state ({:?})",
                    rec.state
                )));
            }
            (
                rec.pod_uid.clone(),
                rec.exec_path.clone(),
                rec.args.clone(),
                rec.env.clone(),
                rec.mounts.clone(),
                rec.log_path.clone(),
            )
        };
        let scratch_dir = self.container_scratch_dir(&pod_uid, id);
        let (canonical_exec, profile, stdout_file, stderr_file) = tokio::task::spawn_blocking({
            let allowlist = self.cfg.allowlist.clone();
            let scratch_dir = scratch_dir.clone();
            let mounts = mounts.clone();
            let allow_network = self.cfg.allow_network;
            move || {
                Self::prepare_seatbelt_launch(
                    &exec_path,
                    &allowlist,
                    &scratch_dir,
                    &mounts,
                    &log_path,
                    allow_network,
                )
            }
        })
        .await
        .map_err(|e| rt_err(format!("prepare Seatbelt launch task failed: {e}")))??;

        // Expose scratch dir and real mount paths via documented env vars (no macOS mount ns).
        env.push((
            "RUSTKUBE_WORK_DIR".to_owned(),
            scratch_dir.to_string_lossy().into_owned(),
        ));
        for (idx, (host_path, container_path, _ro)) in mounts.iter().enumerate() {
            env.push((
                format!("RUSTKUBE_MOUNT_{idx}"),
                format!("{container_path}:{}", host_path.display()),
            ));
        }

        // Pass Seatbelt profile inline via `-p` (never writes an editable `.sb` file in pods/).
        let mut cmd = tokio::process::Command::new("/usr/bin/sandbox-exec");
        cmd.arg("-p")
            .arg(&profile)
            .arg("--")
            .arg(&canonical_exec)
            .args(&args)
            .current_dir(&scratch_dir)
            .env_clear()
            .envs(env)
            .stdin(std::process::Stdio::null())
            .stdout(stdout_file)
            .stderr(stderr_file)
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| rt_err(format!("spawn sandbox-exec for {id}: {e}")))?;

        let should_abort = {
            let mut st = self.lock_state();
            if let Some(rec) = st.containers.get_mut(id) {
                if rec.state == ContainerRunState::Created {
                    rec.state = ContainerRunState::Running;
                    rec.started_ns = now_ns();
                    rec.child = Some(child);
                    return Ok(());
                }
                true
            } else {
                true
            }
        };
        if should_abort {
            let _killed = child.kill().await.is_ok();
            let _waited = child.wait().await.is_ok();
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn poll_children_locked(st: &mut RuntimeState) {
        for rec in st.containers.values_mut() {
            if let Some(child) = rec.child.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    rec.state = ContainerRunState::Exited;
                    rec.exit = Some(Self::exit_from_status(status));
                    rec.child = None;
                }
            }
        }
    }
}

impl PodRuntime for NativeMacOsRuntime {
    async fn create_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        validate_native_sandbox_config(cfg)?;
        let mut st = self.lock_state();
        st.sandboxes
            .entry(cfg.pod_uid.clone())
            .or_insert_with(|| SandboxRecord {
                info: SandboxInfo {
                    pod_uid: cfg.pod_uid.clone(),
                    name: cfg.name.clone(),
                    namespace: cfg.namespace.clone(),
                    ready: true,
                    created_ns: now_ns(),
                    runtime_handler: Some(String::new()),
                    user_namespace: None,
                    user_ns: None,
                    host_pid: Some(false),
                    host_ipc: Some(false),
                    share_pid: Some(false),
                    host_network: Some(false),
                },
            });
        Ok(())
    }

    fn check_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        validate_native_sandbox_config(cfg)
    }

    async fn stop_sandbox(&self, pod_uid: &str, grace: Duration) -> Result<()> {
        let ids: Vec<String> = {
            let st = self.lock_state();
            st.containers
                .iter()
                .filter(|(_, c)| c.pod_uid == pod_uid)
                .map(|(id, _)| id.clone())
                .collect()
        };
        for id in ids {
            self.stop_container(&id, grace).await?;
        }
        let mut st = self.lock_state();
        if let Some(sb) = st.sandboxes.get_mut(pod_uid) {
            sb.info.ready = false;
        }
        Ok(())
    }

    async fn remove_sandbox(&self, pod_uid: &str) -> Result<()> {
        self.stop_sandbox(pod_uid, Duration::from_secs(1)).await?;
        {
            let mut st = self.lock_state();
            st.containers.retain(|_, c| c.pod_uid != pod_uid);
            st.sandboxes.remove(pod_uid);
        }
        let scratch_pod = self.cfg.kubelet_root.join("native-scratch").join(pod_uid);
        let _removed = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(scratch_pod))
            .await
            .is_ok();
        Ok(())
    }

    async fn list_sandboxes(&self) -> Result<Vec<SandboxInfo>> {
        let st = self.lock_state();
        Ok(st.sandboxes.values().map(|s| s.info.clone()).collect())
    }

    async fn create_container(&self, cfg: &ContainerConfig) -> Result<()> {
        let exec_path =
            validate_native_container_config(cfg, &self.cfg.kubelet_root, &self.cfg.allowlist)?;
        let args = if cfg.argv.len() > 1 {
            cfg.argv.get(1..).unwrap_or_default().to_vec()
        } else {
            Vec::new()
        };
        let env: Vec<(String, String)> = cfg
            .env
            .iter()
            .filter(|(k, _)| !is_forbidden_env_key(k))
            .cloned()
            .collect();
        let pod_dir = self.cfg.kubelet_root.join("pods").join(&cfg.pod_uid);
        let mounts: Vec<(PathBuf, String, bool)> = cfg
            .mounts
            .iter()
            .filter(|m| !is_kubelet_etc_mount(m, &pod_dir))
            .map(|m| (m.host_path.clone(), m.container_path.clone(), m.read_only))
            .collect();
        let mut st = self.lock_state();
        if !st.sandboxes.contains_key(&cfg.pod_uid) {
            return Err(rt_err(format!(
                "sandbox for pod {} does not exist",
                cfg.pod_uid
            )));
        }
        st.containers.insert(
            cfg.id.clone(),
            ContainerRecord {
                pod_uid: cfg.pod_uid.clone(),
                name: cfg.name.clone(),
                attempt: cfg.attempt,
                exec_path,
                args,
                env,
                mounts,
                log_path: PathBuf::from(&cfg.log_path),
                state: ContainerRunState::Created,
                created_ns: now_ns(),
                started_ns: 0,
                exit: None,
                #[cfg(target_os = "macos")]
                child: None,
            },
        );
        Ok(())
    }

    async fn start_container(&self, id: &str) -> Result<()> {
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (id, self.container_scratch_dir("", ""));
            Err(Error::new(
                ErrorKind::Unsupported,
                "native macOS Seatbelt process execution is only supported on macOS (darwin) hosts",
            ))
        }
        #[cfg(target_os = "macos")]
        {
            self.start_container_macos(id).await
        }
    }

    async fn stop_container(&self, id: &str, _grace: Duration) -> Result<()> {
        #[cfg(target_os = "macos")]
        let child = {
            let mut st = self.lock_state();
            st.containers.get_mut(id).and_then(|rec| rec.child.take())
        };
        #[cfg(target_os = "macos")]
        let observed_exit = if let Some(mut c) = child {
            match c.try_wait() {
                Ok(Some(status)) => Some(Self::exit_from_status(status)),
                _ => {
                    let _killed = c.kill().await.is_ok();
                    c.wait().await.ok().map(Self::exit_from_status)
                }
            }
        } else {
            None
        };
        let mut st = self.lock_state();
        if let Some(rec) = st.containers.get_mut(id) {
            rec.state = ContainerRunState::Exited;
            #[cfg(target_os = "macos")]
            if let Some(ex) = observed_exit {
                rec.exit = Some(ex);
            }
            if rec.exit.is_none() {
                rec.exit = Some(ContainerExit {
                    code: 137,
                    signal: 9,
                    reason: "Stopped".to_owned(),
                    finished_ns: now_ns(),
                });
            }
        }
        Ok(())
    }

    async fn remove_container(&self, id: &str) -> Result<()> {
        self.stop_container(id, Duration::from_secs(1)).await?;
        let mut st = self.lock_state();
        st.containers.remove(id);
        Ok(())
    }

    async fn list_containers(&self, pod_uid: Option<&str>) -> Result<Vec<ContainerInfo>> {
        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut st = self.lock_state();
        #[cfg(target_os = "macos")]
        Self::poll_children_locked(&mut st);
        let mut out = Vec::new();
        for (id, rec) in &st.containers {
            if pod_uid.is_some_and(|u| u != rec.pod_uid) {
                continue;
            }
            out.push(ContainerInfo {
                id: id.clone(),
                pod_uid: rec.pod_uid.clone(),
                name: rec.name.clone(),
                attempt: rec.attempt,
                state: rec.state,
                created_ns: rec.created_ns,
                started_ns: rec.started_ns,
                exit: rec.exit.clone(),
                logs_drained: Some(rec.state == ContainerRunState::Exited),
            });
        }
        Ok(out)
    }

    async fn exec_sync(
        &self,
        _id: &str,
        _cmd: &[String],
        _timeout: Duration,
    ) -> Result<ExecResult> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "exec_sync is disabled on the native macOS Seatbelt process runner",
        ))
    }

    async fn sandbox_ips(&self, _pod_uid: &str) -> Result<Option<Vec<String>>> {
        let ips = self
            .cfg
            .node_ip
            .clone()
            .map_or_else(|| vec!["127.0.0.1".to_owned()], |ip| vec![ip]);
        Ok(Some(ips))
    }

    async fn sandbox_network_mode(&self, _pod_uid: &str) -> Result<SandboxNetworkMode> {
        Ok(SandboxNetworkMode::Host)
    }

    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>> {
        None
    }
}

/// Non-OCI [`ImageService`] for the native macOS runner: resolves only
/// `native://<abs-path>` executables inside the operator allowlist, verifying
/// canonical existence and populating `entrypoint` + content-digested `image_id`.
pub(crate) struct NativeMacOsImageService {
    allowlist: Vec<PathBuf>,
}

impl NativeMacOsImageService {
    /// Creates an image service bound to canonical allowlisted directories.
    #[must_use]
    pub(crate) fn new(allowlist: Vec<PathBuf>) -> Self {
        Self { allowlist }
    }

    fn resolve_image_sync(allowlist: &[PathBuf], image: &str) -> Result<ImageRef> {
        let exec = parse_native_image_ref(image)?;
        let canon = std::fs::canonicalize(&exec).map_err(|e| {
            img_err(format!(
                "native executable {} not found: {e}",
                exec.display()
            ))
        })?;
        check_exec_strictly_under_allowlist(allowlist, &canon)?;
        let meta = std::fs::metadata(&canon)
            .map_err(|e| img_err(format!("stat native executable {}: {e}", canon.display())))?;
        if !meta.is_file() {
            return Err(img_err(format!(
                "native executable {} is not a regular file",
                canon.display()
            )));
        }
        let bytes = std::fs::read(&canon)
            .map_err(|e| img_err(format!("read native executable {}: {e}", canon.display())))?;
        let digest = fnv1a64(&[&bytes]);
        let canon_str = canon.to_string_lossy().into_owned();
        Ok(ImageRef {
            image: image.to_owned(),
            image_id: format!("native-fnv64:{digest:016x}:{canon_str}"),
            entrypoint: vec![canon_str],
            access: ImageAccess::Public,
            ..ImageRef::default()
        })
    }
}

impl ImageService for NativeMacOsImageService {
    async fn image_status(&self, image: &str) -> Result<Option<ImageRef>> {
        let allowlist = self.allowlist.clone();
        let img = image.to_owned();
        let res = tokio::task::spawn_blocking(move || Self::resolve_image_sync(&allowlist, &img))
            .await
            .map_err(|e| img_err(format!("image_status task failed: {e}")))?;
        Ok(res.ok())
    }

    async fn pull_image(&self, image: &str, _pull_secrets: &[Vec<u8>]) -> Result<ImageRef> {
        let allowlist = self.allowlist.clone();
        let img = image.to_owned();
        tokio::task::spawn_blocking(move || Self::resolve_image_sync(&allowlist, &img))
            .await
            .map_err(|e| img_err(format!("pull_image task failed: {e}")))?
    }

    fn credential_ids(&self, _image: &str, _pull_secrets: &[Vec<u8>]) -> Vec<String> {
        Vec::new()
    }
}

/// Host-local [`PodNetwork`] adapter for the native macOS Seatbelt runner.
/// Native macOS processes do not use Linux CNI namespaces; pod network access
/// is governed strictly by the Seatbelt profile (`--native-allow-network`).
pub(crate) struct NativeMacOsNetwork;

impl PodNetwork for NativeMacOsNetwork {
    async fn setup(&self, _att: &NetworkAttachment) -> Result<PodIps> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "native macOS runner does not invoke CNI setup directly",
        ))
    }

    async fn teardown(&self, _att: &NetworkAttachment) -> Result<()> {
        Ok(())
    }

    async fn status(&self, _pod_uid: &str) -> Result<Option<PodIps>> {
        Ok(None)
    }

    async fn ready(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_kubelet::runtime::Mount;

    #[test]
    fn rejects_oci_images_and_enforces_exec_allowlist() {
        assert!(parse_native_image_ref("nginx:latest").is_err());
        assert!(parse_native_image_ref("docker.io/library/busybox:1.36").is_err());
        assert!(parse_native_image_ref("native://relative/bin").is_err());
        assert!(parse_native_image_ref("native:///opt/bin/../etc/passwd").is_err());

        let allow =
            vec![validate_allowlist_dir_lexical(Path::new("/opt/rk-runners")).expect("allow")];
        let ok = parse_native_image_ref("native:///opt/rk-runners/xcode-job").expect("ok");
        assert!(check_exec_strictly_under_allowlist(&allow, &ok).is_ok());
        assert!(
            validate_argv_matches_native_exec(&ok, &["/opt/rk-runners/xcode-job".to_owned()])
                .is_ok()
        );
        assert!(validate_argv_matches_native_exec(&ok, &["/bin/sh".to_owned()]).is_err());

        assert!(check_exec_strictly_under_allowlist(&allow, Path::new("/bin/sh")).is_err());
        assert!(check_exec_strictly_under_allowlist(&allow, Path::new("/opt/rk-runners")).is_err());
        assert!(validate_allowlist_dir_lexical(Path::new("/")).is_err());
        assert!(validate_allowlist_dir_lexical(Path::new("/Users/alice/.ssh")).is_err());
    }

    #[test]
    fn seatbelt_profile_enforces_no_fork_no_unix_sock_ro_deny_last_and_no_injection() {
        let scratch = Path::new("/Users/alice/.rk/kubelet/native-scratch/uid-1/c0");
        let ro_vol = Path::new("/Users/alice/.rk/kubelet/pods/uid-1/volumes/secret/s1");
        let p_default = generate_seatbelt_profile(
            Path::new("/opt/rk-runners/build"),
            scratch,
            &[(ro_vol.to_path_buf(), true)],
            false,
        )
        .expect("profile");
        assert!(p_default.contains("(deny default)"));
        assert!(!p_default.contains("process-fork"));
        assert!(!p_default.contains("(allow sysctl-read)\n"));
        assert!(!p_default.contains("kern.procargs2"));
        assert!(p_default.contains("/System/Library/dyld"));
        assert!(p_default.contains("(deny network*)"));
        assert!(!p_default.contains("(allow network*)"));
        assert!(p_default.contains(
            "(deny file-write-unlink file-write-create (literal \"/Users/alice/.rk/kubelet/native-scratch/uid-1/c0\"))"
        ));
        let allow_ro_idx = p_default
            .find("(allow file-read* (subpath \"/Users/alice/.rk/kubelet/pods/uid-1/volumes/secret/s1\"))")
            .expect("allow ro");
        let deny_ro_idx = p_default
            .find("(deny file-write* (subpath \"/Users/alice/.rk/kubelet/pods/uid-1/volumes/secret/s1\"))")
            .expect("deny ro");
        assert!(deny_ro_idx > allow_ro_idx, "RO write deny must come last");

        let p_net =
            generate_seatbelt_profile(Path::new("/opt/rk-runners/build"), scratch, &[], true)
                .expect("profile net");
        assert!(p_net.contains("(allow network-outbound (remote ip))"));
        let deny_unix_idx = p_net
            .find("(deny network* (remote unix-socket))")
            .expect("deny unix");
        let allow_mdns_idx = p_net
            .find("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))")
            .expect("allow mdns");
        assert!(
            allow_mdns_idx > deny_unix_idx,
            "mDNSResponder allow must follow unix-socket deny under last-match-wins"
        );
        assert!(!p_net.contains("(allow network*)"));

        // S-expression injection attempts fail closed.
        for evil in [
            "/opt/rk/\" (allow default) \"",
            "/opt/rk/a)b",
            "/opt/rk/a(b",
            "/opt/rk/a;b",
            "/opt/rk/a\\b",
            "/opt/rk/a\nb",
        ] {
            assert!(
                generate_seatbelt_profile(Path::new(evil), scratch, &[], false).is_err(),
                "expected Seatbelt injection path {evil:?} to be rejected"
            );
        }
    }

    #[test]
    fn strips_dangerous_env_vars_and_rejects_unhonoured_container_fields() {
        for bad_env in [
            "",
            "A=B",
            "DYLD_INSERT_LIBRARIES",
            "dyld_framework_path",
            "MallocLogFile",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "BASH_ENV",
            "PYTHONPATH",
            "NODE_OPTIONS",
            "PERL5OPT",
            "JAVA_TOOL_OPTIONS",
        ] {
            assert!(
                is_forbidden_env_key(bad_env),
                "expected {bad_env:?} forbidden"
            );
        }
        assert!(!is_forbidden_env_key("PATH"));
        assert!(!is_forbidden_env_key("HOME"));

        let mut sb = SandboxConfig::default();
        assert!(validate_native_sandbox_config(&sb).is_ok());
        sb.privileged = true;
        assert!(validate_native_sandbox_config(&sb).is_err());
        sb.privileged = false;
        sb.host_network = true;
        assert!(validate_native_sandbox_config(&sb).is_err());
        sb.host_network = false;
        sb.user_namespace_required = true;
        assert!(validate_native_sandbox_config(&sb).is_err());

        let allow = vec![PathBuf::from("/opt/rk-runners")];
        let root = Path::new("/Users/alice/.rk/kubelet");
        let mut c = ContainerConfig {
            pod_uid: "u1".to_owned(),
            ..ContainerConfig::default()
        };
        c.image.image = "native:///opt/rk-runners/job".to_owned();
        // Mount in another pod's volumes dir or hostPath is rejected.
        c.mounts.push(Mount {
            host_path: root.join("pods/other/volumes/v1"),
            root: None,
            sub_path: String::new(),
            container_path: "/work".to_owned(),
            read_only: true,
            non_recursive_read_only: false,
            kubelet_managed: true,
            atomic_writer: false,
            create_missing_sub_path: false,
            is_host_path: false,
            propagation: rk_kubelet::runtime::MountPropagation::None,
        });
        assert!(validate_native_container_config(&c, root, &allow).is_err());

        // Mount strictly inside this pod's volumes dir succeeds.
        if let Some(m) = c.mounts.first_mut() {
            m.host_path = root.join("pods/u1/volumes/v1");
        }
        assert!(validate_native_container_config(&c, root, &allow).is_ok());

        // Unhonoured security fields (runAsUser, readonly_rootfs, tty) fail closed.
        c.security.uid = 1000;
        assert!(validate_native_container_config(&c, root, &allow).is_err());
        c.security.uid = 0;
        c.security.readonly_rootfs = true;
        assert!(validate_native_container_config(&c, root, &allow).is_err());
    }

    #[test]
    fn mandatory_native_macos_taint_populates_both_creation_and_adoption_lists() {
        let mut cfg = rk_kubelet::KubeletConfig::new("mac-native-1");
        ensure_mandatory_native_taint(&mut cfg);
        ensure_mandatory_native_taint(&mut cfg);
        assert_eq!(cfg.taints.len(), 1);
        assert_eq!(cfg.required_taints.len(), 1);
        assert_eq!(cfg.required_taints[0].key, NATIVE_MACOS_TAINT_KEY);
        assert_eq!(cfg.required_taints[0].value, NATIVE_MACOS_TAINT_VALUE);
        assert_eq!(cfg.required_taints[0].effect, NATIVE_MACOS_TAINT_EFFECT);
    }

    #[tokio::test]
    async fn end_to_end_pod_lifecycle_skips_kubelet_etc_mounts_and_admits_real_volumes() {
        use rk_kubelet::portable_volumes::PortableVolumeManager;
        use rk_kubelet::runtime::PodRuntime as _;
        use rk_kubelet::volumes::{VolumeKind, VolumeManager as _, VolumePlan};

        let base =
            std::env::temp_dir().join(format!("rk-native-e2e-{}-{}", std::process::id(), now_ns()));
        let data_dir = base.join("data");
        let allow_dir = base.join("allow");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        std::fs::create_dir_all(&allow_dir).expect("mkdir allow");
        let job_bin = allow_dir.join("xcode-job");
        std::fs::write(&job_bin, b"#!/bin/sh\necho ok\n").expect("write bin");

        let canon_data = std::fs::canonicalize(&data_dir).expect("canon data");
        let canon_allow = std::fs::canonicalize(&allow_dir).expect("canon allow");
        let canon_bin = std::fs::canonicalize(&job_bin).expect("canon bin");
        let kubelet_root = canon_data.join("kubelet");

        let img_svc = NativeMacOsImageService::new(vec![canon_allow.clone()]);
        let img_ref = format!("native://{}", canon_bin.display());
        let pulled = img_svc.pull_image(&img_ref, &[]).await.expect("pull");
        assert_eq!(
            pulled.entrypoint,
            vec![canon_bin.to_string_lossy().into_owned()]
        );

        let vols = PortableVolumeManager::new(kubelet_root.clone());
        let pod_vols = vols
            .setup(
                "pod-uid-e2e",
                &[VolumePlan {
                    name: "sa-token".to_owned(),
                    kind: VolumeKind::EmptyDir {
                        memory: false,
                        size_limit: None,
                        fs_group: None,
                    },
                }],
            )
            .expect("setup vol");
        let sa_host_path = pod_vols
            .paths
            .get("sa-token")
            .cloned()
            .expect("sa-token path");

        let rt = NativeMacOsRuntime::new(NativeMacOsConfig {
            kubelet_root: kubelet_root.clone(),
            allowlist: vec![canon_allow],
            allow_network: false,
            node_ip: Some("10.0.0.9".to_owned()),
        });
        let sb = SandboxConfig {
            pod_uid: "pod-uid-e2e".to_owned(),
            name: "build-job".to_owned(),
            namespace: "default".to_owned(),
            ..SandboxConfig::default()
        };
        rt.create_sandbox(&sb).await.expect("create sandbox");

        let pod_dir = kubelet_root.join("pods").join("pod-uid-e2e");
        let c = ContainerConfig {
            id: "pod-uid-e2e:job:0".to_owned(),
            pod_uid: "pod-uid-e2e".to_owned(),
            pod_name: "build-job".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "job".to_owned(),
            attempt: 0,
            image: pulled,
            argv: vec![
                canon_bin.to_string_lossy().into_owned(),
                "--version".to_owned(),
            ],
            mounts: vec![
                Mount {
                    host_path: pod_dir.join("etc-hosts"),
                    root: None,
                    sub_path: String::new(),
                    container_path: "/etc/hosts".to_owned(),
                    read_only: false,
                    non_recursive_read_only: false,
                    kubelet_managed: true,
                    atomic_writer: false,
                    create_missing_sub_path: false,
                    is_host_path: false,
                    propagation: rk_kubelet::runtime::MountPropagation::None,
                },
                Mount {
                    host_path: pod_dir.join("etc-resolv.conf"),
                    root: None,
                    sub_path: String::new(),
                    container_path: "/etc/resolv.conf".to_owned(),
                    read_only: true,
                    non_recursive_read_only: false,
                    kubelet_managed: true,
                    atomic_writer: false,
                    create_missing_sub_path: false,
                    is_host_path: false,
                    propagation: rk_kubelet::runtime::MountPropagation::None,
                },
                Mount {
                    host_path: sa_host_path,
                    root: None,
                    sub_path: String::new(),
                    container_path: "/var/run/secrets/sa".to_owned(),
                    read_only: true,
                    non_recursive_read_only: false,
                    kubelet_managed: true,
                    atomic_writer: false,
                    create_missing_sub_path: false,
                    is_host_path: false,
                    propagation: rk_kubelet::runtime::MountPropagation::None,
                },
            ],
            ..ContainerConfig::default()
        };
        rt.create_container(&c)
            .await
            .expect("create container admits pod with etc-hosts and real secret vol");
        #[cfg(not(target_os = "macos"))]
        assert!(rt.start_container(&c.id).await.is_err());

        rt.remove_sandbox("pod-uid-e2e")
            .await
            .expect("remove sandbox");
        vols.teardown("pod-uid-e2e").expect("teardown vols");
        let _rm = std::fs::remove_dir_all(&base).is_ok();
    }
}
