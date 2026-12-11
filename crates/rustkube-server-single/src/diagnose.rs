//! Actionable startup diagnostics for humans and agents.
//!
//! Every startup failure the server reports goes through [`diagnose`], which
//! turns a [`ServerError`] into a [`Diagnosis`]: a stable dotted `code`
//! (never renamed once shipped), the original message, and, where we know
//! it, a `cause`, a one-line `fix` and machine-usable `fix_args`.
//! [`preflight`] runs the cheap host checks before anything starts and
//! reports **every** problem at once instead of the first one.
//!
//! Output ([`OutputOptions`]): human text on stderr by default, keeping the
//! historical `error: <action>: <message>` first line so existing log greps
//! still match, followed by indented `code:` / `cause:` / `fix:` lines. With
//! `--error-format json` (or `RUSTKUBE_ERROR_FORMAT=json`) each report is
//! exactly one JSON line on stderr, using the same envelope as `rustkube ctl
//! -o json`: `{"ok":false,"command":…,"error":{"kind","code","exit_code",
//! "message","cause","fix","fix_args"},"errors":[…]}`.
//!
//! Exit codes (stable): `0` success, `1` failure without a more specific
//! code, `2` usage error, [`EXIT_ENVIRONMENT`] a host prerequisite is
//! missing, [`EXIT_CONFLICT`] something else holds a port or the data dir,
//! [`EXIT_NOT_READY`] a component never became ready.

use std::fmt::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};

use crate::config::{RuntimeMode, ServerConfig, StorageMode};
use crate::error::{ErrorKind, ServerError};
use crate::redact::redact_text;

/// Exit code: generic failure.
pub const EXIT_FAILURE: u8 = 1;
/// Exit code: invalid command line.
pub const EXIT_USAGE: u8 = 2;
/// Exit code: a host prerequisite (privilege, cgroup v2, writable data dir) is missing.
pub const EXIT_ENVIRONMENT: u8 = 10;
/// Exit code: another process holds a port or the data dir.
pub const EXIT_CONFLICT: u8 = 11;
/// Exit code: a component (runtime, pod network, node, proxy) never became ready.
pub const EXIT_NOT_READY: u8 = 12;

pub use crate::error::ErrorCode;

/// Whether a [`Diagnosis`] stops startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    /// Startup cannot succeed.
    Fatal,
    /// Startup continues, but something will likely fail later.
    Warning,
}

/// One actionable report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnosis {
    /// Stable dotted code ([`ErrorCode::id`], or the error kind when unclassified).
    pub code: &'static str,
    /// Fatal or warning.
    pub severity: Severity,
    /// Error category (`config`, `io`, `server`, …).
    pub kind: &'static str,
    /// What happened (the original error text).
    pub message: String,
    /// Why it most likely happened.
    pub cause: Option<String>,
    /// What to do about it, in one line.
    pub fix: Option<String>,
    /// Flags that apply the fix when added to the same command (may be empty).
    pub fix_args: Vec<String>,
    /// Process exit code for this failure.
    pub exit_code: u8,
}

/// Facts about the host, probed once ([`HostFacts::probe`]) so diagnoses
/// are deterministic and testable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostFacts {
    /// Effective uid is 0.
    pub root: bool,
    /// `CAP_NET_ADMIN` is in the effective capability set.
    pub cap_net_admin: bool,
    /// `/sys/fs/cgroup` is the unified cgroup v2 hierarchy.
    pub cgroup_v2: bool,
    /// Host FORWARD chain check ([`HostFacts::with_forward_probe`]; not
    /// part of [`HostFacts::probe`], which also runs on error paths).
    pub forward: crate::forward_accept::ForwardProbe,
}

impl HostFacts {
    /// Probes the running process and host.
    #[must_use]
    pub fn probe() -> Self {
        #[cfg(unix)]
        let root = rustix::process::geteuid().is_root();
        #[cfg(not(unix))]
        let root = false;
        let cap_eff = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_cap_eff(&s));
        Self {
            root,
            cap_net_admin: cap_eff.map_or(root, |c| c & (1 << CAP_NET_ADMIN_BIT) != 0),
            cgroup_v2: Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
            forward: crate::forward_accept::ForwardProbe::NotProbed,
        }
    }

    /// Adds the FORWARD chain check for `cfg`'s pod range (runs `iptables -S`
    /// and an nftables chain dump) when the node runs pods over the default
    /// pod network and the process can read the ruleset.
    #[must_use]
    pub fn with_forward_probe(mut self, cfg: &ServerConfig) -> Self {
        let default_net = matches!(
            crate::default_cni::plan(cfg),
            crate::default_cni::Plan::Write(_)
        );
        if self.cap_net_admin && default_net {
            self.forward = crate::forward_accept::probe(&[cfg.pod_cidr]);
        }
        self
    }
}

const CAP_NET_ADMIN_BIT: u32 = 12;

/// The `CapEff:` mask of a `/proc/<pid>/status` text.
fn parse_cap_eff(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
}

/// Report format and preflight switch, scanned from the raw arguments and
/// environment before full parsing so usage errors honour them too.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutputOptions {
    /// One JSON line per report instead of text.
    pub json: bool,
    /// `--no-preflight`: skip [`preflight`].
    pub skip_preflight: bool,
}

impl OutputOptions {
    /// Scans `args` (`--error-format json|text`, `--error-format=…`,
    /// `--no-preflight[=BOOL]`; last one wins) on top of
    /// `RUSTKUBE_ERROR_FORMAT` (`env_format`).
    #[must_use]
    pub fn scan(args: &[String], env_format: Option<&str>) -> Self {
        let mut o = Self {
            json: env_format.is_some_and(|f| f.eq_ignore_ascii_case("json")),
            skip_preflight: false,
        };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.split_once('=') {
                Some(("--error-format", v)) => o.json = v == "json",
                Some(("--no-preflight", v)) => o.skip_preflight = v == "true",
                _ if a == "--error-format" => {
                    o.json = it.next().is_some_and(|v| v == "json");
                }
                _ if a == "--no-preflight" => o.skip_preflight = true,
                _ => {}
            }
        }
        o
    }
}

/// Where a failure happened and what the server was configured with.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// Short action label printed before the message (`start server`, …).
    pub action: &'a str,
    /// The parsed configuration, when parsing got that far.
    pub cfg: Option<&'a ServerConfig>,
    /// Probed host facts.
    pub facts: HostFacts,
}

/// Turns `err` into an actionable [`Diagnosis`].
#[must_use]
pub fn diagnose(err: &ServerError, ctx: &Context<'_>) -> Diagnosis {
    let code = match err.code() {
        ErrorCode::Unclassified => classify(err.kind(), err.message()),
        c => c,
    };
    let mut d = explain(code, ctx);
    d.kind = kind_id(err.kind());
    d.message = err.to_string();
    if code == ErrorCode::Unclassified {
        d.code = d.kind;
        d.exit_code = if err.kind() == ErrorKind::Config {
            EXIT_USAGE
        } else {
            EXIT_FAILURE
        };
    }
    d
}

/// Message heuristics for errors raised without an explicit code (OS error
/// texts are stable across glibc/musl because Rust formats them itself).
fn classify(kind: ErrorKind, msg: &str) -> ErrorCode {
    let m = msg.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| m.contains(n));
    if has(&["address already in use", "(os error 98)"]) {
        ErrorCode::PortInUse
    } else if has(&["locked by another", "is locked by a running"]) {
        ErrorCode::DataDirLocked
    } else if has(&["no space left", "(os error 28)"]) {
        ErrorCode::DiskFull
    } else if has(&["nftables sync"]) {
        ErrorCode::ProxyNotSynced
    } else if has(&[
        "permission denied",
        "operation not permitted",
        "(os error 13)",
        "(os error 1)",
    ]) {
        ErrorCode::PermissionDenied
    } else if kind == ErrorKind::Config && m.starts_with("unrecognized flag") {
        ErrorCode::UnknownFlag
    } else {
        ErrorCode::Unclassified
    }
}

fn kind_id(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Config => "config",
        ErrorKind::Io => "io",
        ErrorKind::Pki => "pki",
        ErrorKind::Storage => "storage",
        ErrorKind::Auth => "auth",
        ErrorKind::Bootstrap => "bootstrap",
        ErrorKind::Kubelet => "kubelet",
        ErrorKind::Scheduler => "scheduler",
        ErrorKind::Server => "server",
        ErrorKind::Cancelled => "cancelled",
    }
}

const SUDO_FIX: &str = "run as root (e.g. `sudo rustkube server …`)";

/// Cause / fix / exit code for `code` (message and kind are filled in by the caller).
#[allow(clippy::too_many_lines)]
fn explain(code: ErrorCode, ctx: &Context<'_>) -> Diagnosis {
    let cfg = ctx.cfg;
    let data_dir = cfg.map_or_else(
        || "--data-dir".to_owned(),
        |c| c.data_dir.display().to_string(),
    );
    let (cause, fix, fix_args, exit_code): (String, String, &[&str], u8) = match code {
        ErrorCode::Unclassified => return bare(code, Severity::Fatal, EXIT_FAILURE),
        ErrorCode::UnknownFlag => (
            "the flag is not one this command accepts".into(),
            "check the spelling (a suggestion is shown above when one is close), or run `--help` for the full list".into(),
            &[],
            EXIT_USAGE,
        ),
        ErrorCode::MissingFlagValue => (
            "this flag takes a value but none followed it".into(),
            "pass it as `--flag VALUE` or `--flag=VALUE`".into(),
            &[],
            EXIT_USAGE,
        ),
        ErrorCode::MissingMode => (
            "`server` needs to know what kind of node to run".into(),
            "one machine running everything: plain `server` (drop `--single-node=false`); control plane only: `server --no-agent`".into(),
            &["--no-agent"],
            EXIT_USAGE,
        ),
        ErrorCode::NeedsNetAdmin => (
            "the in-process Service proxy programs nftables, which needs root or CAP_NET_ADMIN".into(),
            format!(
                "{SUDO_FIX}; with root but no CAP_NET_ADMIN (a container), start without the \
                 Service proxy: --no-proxy; without root, run the control plane only: --no-agent \
                 (or drop the node flags)"
            ),
            &["--no-proxy", "--no-agent"],
            EXIT_ENVIRONMENT,
        ),
        ErrorCode::CgroupV2Missing => (
            "--spawn-runtime places pods under a cgroup v2 subtree, but /sys/fs/cgroup is not the unified cgroup v2 hierarchy".into(),
            "boot with cgroup v2 (kernel arg `systemd.unified_cgroup_hierarchy=1`), or run `rustkube-rt` yourself and drop --spawn-runtime".into(),
            &[],
            EXIT_ENVIRONMENT,
        ),
        ErrorCode::CgroupCpuUnavailable => {
            let parent = cfg
                .and_then(|c| {
                    c.managed_runtime
                        .as_ref()
                        .map(|m| &m.cgroup_parent)
                        .or(c.external_rt_cgroup_parent.as_ref())
                })
                .map_or_else(|| "--rt-cgroup-parent".to_owned(), |p| p.display().to_string());
            (
                format!("pods with a CPU request or limit need the cgroup v2 `cpu` controller under {parent}, but its parent cgroup does not hand `cpu` down and RustKube cannot enable it there (systemd enables `cpu` in a cgroup it manages only while some unit needs it)"),
                "run the server from a systemd unit with `Delegate=yes` or `CPUWeight=` set (e.g. `systemd-run -p CPUWeight=100 …`), or point --rt-cgroup-parent at a delegated slice that has `cpu` in cgroup.subtree_control".into(),
                &[],
                EXIT_ENVIRONMENT,
            )
        }
        ErrorCode::DataDirNotWritable => (
            format!("this user cannot create or write the data directory {data_dir}"),
            format!("{SUDO_FIX}, or choose a directory you own: --data-dir <PATH>"),
            &[],
            EXIT_ENVIRONMENT,
        ),
        ErrorCode::RuntimeSocketMissing => {
            let socket = match cfg.map(|c| &c.runtime) {
                Some(RuntimeMode::Rt { socket }) => socket.display().to_string(),
                _ => "the runtime socket".to_owned(),
            };
            (
                format!("no container runtime is listening on {socket}, so the node will never become Ready"),
                "let the server start and own its runtime with --spawn-runtime, or start `rustkube-rt` first".into(),
                &["--spawn-runtime"],
                EXIT_ENVIRONMENT,
            )
        }
        ErrorCode::CniConfigMissing => {
            let dir = cfg.map_or_else(|| "--cni-conf-dir".to_owned(), |c| c.cni.conf_dir.display().to_string());
            (
                format!("no CNI network config (*.conflist / *.conf / *.json) in {dir}, and the default config RustKube writes needs the `ptp`, `host-local` and `portmap` plugins, so pods get no network and the node stays NotReady"),
                format!("install the CNI plugins ({}) and restart, or point --cni-conf-dir / --cni-bin-dir at your own config and plugins", crate::default_cni::PLUGIN_PACKAGES),
                &[],
                EXIT_ENVIRONMENT,
            )
        }
        ErrorCode::PermissionDenied => (
            "the operating system refused access to a file, socket or kernel facility".into(),
            if ctx.facts.root {
                "check the ownership and mode of the path in the message, and any SELinux/AppArmor denials (`journalctl -k`)".into()
            } else {
                format!("{SUDO_FIX}, or use paths this user owns (--data-dir, --kubeconfig)")
            },
            &[],
            EXIT_ENVIRONMENT,
        ),
        ErrorCode::DiskFull => (
            format!("the filesystem holding {data_dir} is full"),
            "free space there (`df -h`), or choose a larger filesystem with --data-dir".into(),
            &[],
            EXIT_ENVIRONMENT,
        ),
        ErrorCode::CniDefaultConfigUnwritable => (
            format!("the server could not write its default CNI config under {data_dir}/cni/net.d"),
            "check free space and ownership of --data-dir, or use your own config: --cni-conf-dir <PATH> (or --no-default-cni)".into(),
            &[],
            EXIT_ENVIRONMENT,
        ),
        ErrorCode::ForwardPolicyDrop => {
            let cidr = cfg.map_or_else(|| "--pod-cidr".to_owned(), |c| c.pod_cidr.to_string());
            (
                "pods on this node reach each other (and CoreDNS) through the kernel's forward hook, and a drop there is final: Docker, ufw and firewalld set the FORWARD policy to DROP, so pod DNS and pod-to-pod traffic fail while the node looks Ready".into(),
                format!("iptables FORWARD: nothing to do, the server adds `-j {}` (accepting {cidr} both ways) to FORWARD at startup, after the host's own filters (DOCKER-USER, ufw, firewalld), so they still apply to pods; another nftables forward chain: append `ip saddr {cidr} accept` and `ip daddr {cidr} accept` to it (the server logs the exact `nft add rule` commands)", crate::forward_accept::CHILD_CHAIN),
                &[],
                EXIT_ENVIRONMENT,
            )
        }
        ErrorCode::PortInUse => {
            let ports = cfg.map_or_else(String::new, |c| match c.metrics_bind_addr {
                Some(m) => format!(" (API {}, metrics {m})", c.bind_addr),
                None => format!(" (API {})", c.bind_addr),
            });
            (
                format!("another process is already listening on an address RustKube needs{ports}"),
                "find it with `ss -ltnp`, stop it, or move RustKube with --bind-addr <ADDR:PORT> / --metrics-bind-addr <ADDR:PORT> (or --no-metrics)".into(),
                &[],
                EXIT_CONFLICT,
            )
        }
        ErrorCode::DataDirLocked => (
            format!("another RustKube process is already using {data_dir}"),
            "stop the other server (`pgrep -a rustkube`), or give this one its own --data-dir".into(),
            &[],
            EXIT_CONFLICT,
        ),
        ErrorCode::ProxyNotSynced if !ctx.facts.cap_net_admin => {
            return explain(ErrorCode::NeedsNetAdmin, ctx);
        }
        ErrorCode::ProxyNotSynced => (
            "rk-proxy stopped before programming its first nftables ruleset (its log lines above give the reason)".into(),
            "check that nf_tables works on this kernel (`nft list tables`), or start without the Service proxy: --no-proxy".into(),
            &["--no-proxy"],
            EXIT_NOT_READY,
        ),
        ErrorCode::RuntimeNotReady => (
            "the kubelet could not reach a working container runtime".into(),
            format!("add --spawn-runtime to let the server run its own, or check rustkube-rt's log under {data_dir}/logs"),
            &[],
            EXIT_NOT_READY,
        ),
        ErrorCode::NetworkNotReady => (
            "the pod network (CNI) never reported ready".into(),
            "check the CNI config in --cni-conf-dir and that its plugins exist in --cni-bin-dir".into(),
            &[],
            EXIT_NOT_READY,
        ),
        ErrorCode::NodeNotReady => (
            "the local node never reported Ready=True".into(),
            "see the kubelet log lines above; the node's conditions are in the message".into(),
            &[],
            EXIT_NOT_READY,
        ),
        ErrorCode::CorednsAddonFailed => {
            let ip = cfg.map_or_else(|| "--cluster-dns".to_owned(), |c| c.cluster_dns_ip().to_string());
            (
                format!("the built-in CoreDNS add-on (kube-system/coredns, Service kube-dns at {ip}) could not be created"),
                "keep --cluster-dns inside --service-cidr and free of other Services, or deploy your own DNS and start with --no-coredns".into(),
                &["--no-coredns"],
                EXIT_FAILURE,
            )
        }
        ErrorCode::AnchorExited => (
            "the server-owned runtime supervisor (rustkube-anchor) died".into(),
            format!("check rustkube-rt's log under {data_dir}/logs and `journalctl -k` for OOM kills, then restart the server"),
            &[],
            EXIT_FAILURE,
        ),
    };
    Diagnosis {
        code: code.id(),
        severity: Severity::Fatal,
        kind: "",
        message: String::new(),
        cause: Some(cause),
        fix: Some(fix),
        fix_args: fix_args.iter().map(|&a| a.to_owned()).collect(),
        exit_code,
    }
}

fn bare(code: ErrorCode, severity: Severity, exit_code: u8) -> Diagnosis {
    Diagnosis {
        code: code.id(),
        severity,
        kind: "",
        message: String::new(),
        cause: None,
        fix: None,
        fix_args: Vec::new(),
        exit_code,
    }
}

/// A preflight finding for `code` with `message`.
fn finding(code: ErrorCode, severity: Severity, message: String, ctx: &Context<'_>) -> Diagnosis {
    let mut d = explain(code, ctx);
    d.severity = severity;
    d.kind = "preflight";
    d.message = message;
    d
}

/// Cheap host checks run before startup; returns every finding (fatal
/// first). Only checks for failures that are certain under `cfg`, so a
/// clean host never sees a false fatal.
#[must_use]
pub fn preflight(cfg: &ServerConfig, facts: HostFacts) -> Vec<Diagnosis> {
    preflight_with(cfg, facts, &rustkube_rt::cgroup::CgroupFs)
}

/// [`preflight`] reading cgroup files through `cgroups` (tests model them).
fn preflight_with(
    cfg: &ServerConfig,
    facts: HostFacts,
    cgroups: &impl rustkube_rt::cgroup::ControlFiles,
) -> Vec<Diagnosis> {
    let ctx = Context {
        action: "preflight",
        cfg: Some(cfg),
        facts,
    };
    let mut out = Vec::new();
    let agent = !cfg.disable_agent;
    if agent && cfg.enable_proxy && cfg.runtime != RuntimeMode::Fake && !facts.cap_net_admin {
        out.push(finding(
            ErrorCode::NeedsNetAdmin,
            Severity::Fatal,
            "the Service proxy cannot program nftables without root or CAP_NET_ADMIN".into(),
            &ctx,
        ));
    }
    if agent && cfg.managed_runtime.is_some() && !facts.cgroup_v2 {
        out.push(finding(
            ErrorCode::CgroupV2Missing,
            Severity::Fatal,
            "/sys/fs/cgroup is not a cgroup v2 hierarchy".into(),
            &ctx,
        ));
    }
    if agent && cfg.runtime != RuntimeMode::Fake && facts.cgroup_v2 {
        if let Some(message) = cpu_controller_problem(cfg, cgroups) {
            out.push(finding(
                ErrorCode::CgroupCpuUnavailable,
                Severity::Fatal,
                message,
                &ctx,
            ));
        }
    }
    if cfg.storage != StorageMode::Ephemeral {
        if let Some(blocked) = unwritable_ancestor(&cfg.data_dir) {
            out.push(finding(
                ErrorCode::DataDirNotWritable,
                Severity::Fatal,
                format!("{} is not writable by this user", blocked.display()),
                &ctx,
            ));
        }
    }
    for addr in [Some(cfg.bind_addr), cfg.metrics_bind_addr]
        .into_iter()
        .flatten()
    {
        if addr.port() != 0 && port_in_use(addr) {
            out.push(finding(
                ErrorCode::PortInUse,
                Severity::Fatal,
                format!("{addr} is already in use"),
                &ctx,
            ));
        }
    }
    if let (true, RuntimeMode::Rt { socket }) = (agent, &cfg.runtime) {
        if cfg.managed_runtime.is_none() && !socket.exists() {
            out.push(finding(
                ErrorCode::RuntimeSocketMissing,
                Severity::Warning,
                format!("no container runtime socket at {}", socket.display()),
                &ctx,
            ));
        }
        let dir = cfg.cni.conf_dir.display();
        let missing = match crate::default_cni::plan(cfg) {
            // The default config will be written: nothing to warn about.
            crate::default_cni::Plan::Write(_) => None,
            crate::default_cni::Plan::MissingPlugins(m) => Some(format!(
                "no CNI network config in {dir}, and the default config's plugins are missing: {}",
                m.join(", ")
            )),
            crate::default_cni::Plan::Keep => (!has_cni_config(&cfg.cni.conf_dir))
                .then(|| format!("no CNI network config in {dir}")),
        };
        if let Some(message) = missing {
            out.push(finding(
                ErrorCode::CniConfigMissing,
                Severity::Warning,
                message,
                &ctx,
            ));
        }
        let forward = match facts.forward {
            crate::forward_accept::ForwardProbe::IptablesDrop => Some(format!(
                "the iptables FORWARD chain drops forwarded traffic (policy DROP, e.g. Docker); the server will add {} accepting {} at startup, after DOCKER-USER / ufw / firewalld rules",
                crate::forward_accept::CHILD_CHAIN,
                cfg.pod_cidr
            )),
            crate::forward_accept::ForwardProbe::NftDrop => Some(format!(
                "an nftables forward chain that iptables does not manage drops forwarded traffic by policy: pod-to-pod traffic in {} will be dropped until it accepts the pod range",
                cfg.pod_cidr
            )),
            crate::forward_accept::ForwardProbe::NotProbed
            | crate::forward_accept::ForwardProbe::Clear => None,
        };
        if let Some(message) = forward {
            out.push(finding(
                ErrorCode::ForwardPolicyDrop,
                Severity::Warning,
                message,
                &ctx,
            ));
        }
    }
    out.sort_by_key(|d| d.severity != Severity::Fatal);
    out
}

/// Why pods with a CPU request or limit are certain to fail under `cfg`:
/// the managed runtime's `--rt-cgroup-parent` cannot get `cpu` from its
/// parent (the server enables it there at startup when it can, see
/// [`rustkube_rt::cgroup::delegate_cpu`]), or an external runtime's
/// `--rt-cgroup-parent` is not offered `cpu`. `None` when fine or when
/// nothing can be checked.
fn cpu_controller_problem(
    cfg: &ServerConfig,
    fs: &impl rustkube_rt::cgroup::ControlFiles,
) -> Option<String> {
    use rustkube_rt::cgroup::{cpu_offered_blocker, delegate_cpu_blocker};
    let blocker = match (&cfg.managed_runtime, &cfg.external_rt_cgroup_parent) {
        (Some(m), _) => delegate_cpu_blocker(fs, &m.cgroup_parent),
        (None, Some(external)) => cpu_offered_blocker(fs, external),
        (None, None) => None,
    }?;
    Some(format!(
        "the cgroup v2 cpu controller is unavailable to the runtime: {blocker}"
    ))
}

/// The path that blocks creating/writing `dir`: `dir` itself when it exists
/// and is not writable, else its nearest existing ancestor when that is not
/// writable; `None` when writable (or when nothing can be checked).
fn unwritable_ancestor(dir: &Path) -> Option<PathBuf> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(dir)
    };
    let existing = abs.ancestors().find(|p| p.exists())?;
    if writable(existing) {
        None
    } else {
        Some(existing.to_path_buf())
    }
}

#[cfg(unix)]
fn writable(p: &Path) -> bool {
    rustix::fs::access(p, rustix::fs::Access::WRITE_OK).is_ok()
}

#[cfg(not(unix))]
fn writable(_p: &Path) -> bool {
    true
}

fn port_in_use(addr: SocketAddr) -> bool {
    matches!(TcpListener::bind(addr), Err(e) if e.kind() == std::io::ErrorKind::AddrInUse)
}

/// `true` when `dir` holds a `*.conflist` / `*.conf` / `*.json` file.
pub(crate) fn has_cni_config(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten().any(|e| {
            let p = e.path();
            matches!(
                p.extension().and_then(|x| x.to_str()),
                Some("conflist" | "conf" | "json")
            )
        })
    })
}

/// Renders `d` as text (first line `error: <action>: <message>` or
/// `warning: …`, then indented details), newline-terminated.
#[must_use]
pub fn render_text(d: &Diagnosis, action: &str) -> String {
    let level = match d.severity {
        Severity::Fatal => "error",
        Severity::Warning => "warning",
    };
    let mut s = String::with_capacity(256);
    let sep = if action.is_empty() { "" } else { ": " };
    // Writing to a `String` never fails.
    let _infallible = writeln!(s, "{level}: {action}{sep}{}", redact_text(&d.message));
    let _infallible = writeln!(s, "  code:  {}", d.code);
    if let Some(c) = &d.cause {
        let _infallible = writeln!(s, "  cause: {}", redact_text(c));
    }
    if let Some(f) = &d.fix {
        let _infallible = writeln!(s, "  fix:   {}", redact_text(f));
    }
    s
}

/// One diagnosis as JSON; every free-text field goes through
/// [`redact_text`] (F-108: no credential from a private config is echoed).
fn diag_json(d: &Diagnosis) -> serde_json::Value {
    let fix_args: Vec<std::borrow::Cow<'_, str>> =
        d.fix_args.iter().map(|a| redact_text(a)).collect();
    serde_json::json!({
        "kind": d.kind,
        "code": d.code,
        "severity": match d.severity { Severity::Fatal => "error", Severity::Warning => "warning" },
        "exit_code": d.exit_code,
        "message": redact_text(&d.message),
        "cause": d.cause.as_deref().map(redact_text),
        "fix": d.fix.as_deref().map(redact_text),
        "fix_args": fix_args,
    })
}

/// Renders `ds` (fatal first) as ONE JSON line: `ok` is `false` when any is
/// fatal; `error` is the first fatal one, `errors` all of them, and
/// `warnings` the rest.
#[must_use]
pub fn render_json(ds: &[Diagnosis], command: &str) -> String {
    let (fatal, warn): (Vec<&Diagnosis>, Vec<&Diagnosis>) =
        ds.iter().partition(|d| d.severity == Severity::Fatal);
    let mut v = serde_json::json!({
        "ok": fatal.is_empty(),
        "command": command,
    });
    if let Some(obj) = v.as_object_mut() {
        if let Some(first) = fatal.first() {
            obj.insert("error".into(), diag_json(first));
            obj.insert(
                "errors".into(),
                fatal.iter().map(|d| diag_json(d)).collect(),
            );
        }
        if !warn.is_empty() {
            obj.insert(
                "warnings".into(),
                warn.iter().map(|d| diag_json(d)).collect(),
            );
        }
    }
    format!("{v}\n")
}

/// Renders `ds` in the format `opts` asks for (one line for JSON).
#[must_use]
pub fn render(ds: &[Diagnosis], action: &str, command: &str, opts: OutputOptions) -> String {
    if opts.json {
        render_json(ds, command)
    } else {
        ds.iter().fold(String::new(), |mut acc, d| {
            acc.push_str(&render_text(d, action));
            acc
        })
    }
}

/// Exit code for a set of findings: the first fatal one's, else `0`.
#[must_use]
pub fn exit_code_of(ds: &[Diagnosis]) -> u8 {
    ds.iter()
        .find(|d| d.severity == Severity::Fatal)
        .map_or(0, |d| d.exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{err_config, err_io, err_server};

    const ALL: [ErrorCode; 22] = [
        ErrorCode::Unclassified,
        ErrorCode::UnknownFlag,
        ErrorCode::MissingFlagValue,
        ErrorCode::MissingMode,
        ErrorCode::NeedsNetAdmin,
        ErrorCode::CgroupV2Missing,
        ErrorCode::DataDirNotWritable,
        ErrorCode::RuntimeSocketMissing,
        ErrorCode::CniConfigMissing,
        ErrorCode::PermissionDenied,
        ErrorCode::DiskFull,
        ErrorCode::PortInUse,
        ErrorCode::DataDirLocked,
        ErrorCode::ProxyNotSynced,
        ErrorCode::RuntimeNotReady,
        ErrorCode::NetworkNotReady,
        ErrorCode::NodeNotReady,
        ErrorCode::AnchorExited,
        ErrorCode::CniDefaultConfigUnwritable,
        ErrorCode::CorednsAddonFailed,
        ErrorCode::CgroupCpuUnavailable,
        ErrorCode::ForwardPolicyDrop,
    ];

    fn facts(root: bool) -> HostFacts {
        HostFacts {
            root,
            cap_net_admin: root,
            cgroup_v2: true,
            forward: crate::forward_accept::ForwardProbe::NotProbed,
        }
    }

    fn ctx(cfg: Option<&ServerConfig>, root: bool) -> Context<'_> {
        Context {
            action: "start server",
            cfg,
            facts: facts(root),
        }
    }

    #[test]
    fn every_classified_code_has_cause_fix_and_unique_id() {
        let cfg = ServerConfig::new("/var/lib/rustkube");
        let mut ids = std::collections::BTreeSet::new();
        for code in ALL.into_iter().filter(|c| *c != ErrorCode::Unclassified) {
            assert!(ids.insert(code.id()), "duplicate id {}", code.id());
            let d = explain(code, &ctx(Some(&cfg), false));
            assert!(
                d.cause.as_deref().is_some_and(|c| !c.is_empty()),
                "{code:?}"
            );
            assert!(d.fix.as_deref().is_some_and(|f| !f.is_empty()), "{code:?}");
            assert_ne!(d.exit_code, 0, "{code:?}");
        }
    }

    #[test]
    fn classifies_common_os_errors() {
        let cases = [
            (
                "bind 127.0.0.1:6443: Address already in use (os error 98)",
                ErrorCode::PortInUse,
            ),
            (
                "open wal: WAL directory is locked by another writer",
                ErrorCode::DataDirLocked,
            ),
            (
                "write: No space left on device (os error 28)",
                ErrorCode::DiskFull,
            ),
            (
                "create /var/lib/rustkube: Permission denied (os error 13)",
                ErrorCode::PermissionDenied,
            ),
            (
                "mount: Operation not permitted (os error 1)",
                ErrorCode::PermissionDenied,
            ),
            ("mount: something (os error 12)", ErrorCode::Unclassified),
        ];
        for (msg, want) in cases {
            assert_eq!(classify(ErrorKind::Io, msg), want, "{msg}");
        }
    }

    #[test]
    fn proxy_failure_without_net_admin_says_run_as_root_or_no_proxy() {
        let e = err_server("rk-proxy exited before initial nftables sync");
        let d = diagnose(&e, &ctx(None, false));
        assert_eq!(d.code, "env.needs-net-admin");
        assert_eq!(d.exit_code, EXIT_ENVIRONMENT);
        assert_eq!(d.fix_args, ["--no-proxy", "--no-agent"]);
        assert!(d.message.contains("rk-proxy exited"), "{}", d.message);
        let d = diagnose(&e, &ctx(None, true));
        assert_eq!(d.code, "startup.proxy-not-synced");
    }

    #[test]
    fn unclassified_errors_keep_kind_as_code_and_usage_exit_for_config() {
        let d = diagnose(&err_config("bad --pod-cidr"), &ctx(None, true));
        assert_eq!((d.code, d.exit_code), ("config", EXIT_USAGE));
        let d = diagnose(&err_io("odd failure"), &ctx(None, true));
        assert_eq!(
            (d.code, d.exit_code, d.fix.is_none()),
            ("io", EXIT_FAILURE, true)
        );
    }

    #[test]
    fn text_keeps_historical_first_line() {
        let e = err_io("bind: Address already in use (os error 98)");
        let cfg = ServerConfig::new("/var/lib/rustkube");
        let t = render_text(&diagnose(&e, &ctx(Some(&cfg), true)), "start server");
        let mut lines = t.lines();
        assert_eq!(
            lines.next(),
            Some(format!("error: start server: {e}").as_str())
        );
        assert_eq!(lines.next(), Some("  code:  conflict.port-in-use"));
        assert!(t.contains("API 127.0.0.1:6443"), "{t}");
    }

    #[test]
    fn json_is_one_line_with_stable_envelope() {
        let e = err_server("rk-proxy exited before initial nftables sync");
        let d = diagnose(&e, &ctx(None, false));
        let line = render_json(std::slice::from_ref(&d), "server");
        assert_eq!(line.matches('\n').count(), 1);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
        assert_eq!(v["ok"], false);
        assert_eq!(v["command"], "server");
        assert_eq!(v["error"]["code"], "env.needs-net-admin");
        assert_eq!(v["error"]["exit_code"], u64::from(EXIT_ENVIRONMENT));
        assert_eq!(v["error"]["fix_args"][0], "--no-proxy");
        assert_eq!(v["errors"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn output_options_scan_last_wins_and_env_default() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(OutputOptions::scan(&a(&["server", "--error-format", "json"]), None).json);
        assert!(OutputOptions::scan(&a(&["--error-format=json"]), None).json);
        assert!(!OutputOptions::scan(&a(&["--error-format=text"]), Some("json")).json);
        assert!(OutputOptions::scan(&[], Some("JSON")).json);
        assert!(OutputOptions::scan(&a(&["--no-preflight"]), None).skip_preflight);
        assert!(!OutputOptions::scan(&a(&["--no-preflight=false"]), None).skip_preflight);
    }

    #[test]
    fn parses_cap_eff() {
        let s = "Name:\tx\nCapPrm:\t0\nCapEff:\t0000000000001000\n";
        assert_eq!(parse_cap_eff(s), Some(1 << CAP_NET_ADMIN_BIT));
        assert_eq!(parse_cap_eff("Name:\tx\n"), None);
    }

    #[test]
    fn preflight_reports_all_problems_fatal_first() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let held = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let mut cfg = ServerConfig::new(tmp.path().join("data"));
        cfg.bind_addr = held.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));
        cfg.metrics_bind_addr = None;
        cfg.runtime = RuntimeMode::Rt {
            socket: tmp.path().join("missing/rt.sock"),
        };
        cfg.cni.conf_dir = tmp.path().join("no-cni");
        cfg.cni.bin_dirs = vec![tmp.path().join("no-plugins")];
        let ds = preflight(&cfg, facts(false));
        let codes: Vec<_> = ds.iter().map(|d| (d.code, d.severity)).collect();
        assert_eq!(
            codes,
            [
                ("env.needs-net-admin", Severity::Fatal),
                ("conflict.port-in-use", Severity::Fatal),
                ("env.runtime-socket-missing", Severity::Warning),
                ("env.cni-config-missing", Severity::Warning),
            ]
        );
        assert_eq!(exit_code_of(&ds), EXIT_ENVIRONMENT);
        let cni = ds.iter().find(|d| d.code == "env.cni-config-missing");
        let cni = cni.unwrap_or_else(|| panic!("no cni finding"));
        assert!(cni.message.contains("host-local"), "{}", cni.message);
        let fix = cni.fix.as_deref().unwrap_or_default();
        assert!(
            fix.contains("containernetworking-plugins") && fix.contains("cni-plugins"),
            "{fix}"
        );
    }

    #[test]
    fn preflight_does_not_warn_when_the_default_cni_config_will_be_written() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap_or_else(|e| panic!("mkdir: {e}"));
        for p in crate::default_cni::REQUIRED_PLUGINS {
            std::fs::write(bin.join(p), b"").unwrap_or_else(|e| panic!("write: {e}"));
        }
        let mut cfg = ServerConfig::new(tmp.path().join("data"));
        cfg.bind_addr = "127.0.0.1:0".parse().unwrap_or_else(|e| panic!("{e}"));
        cfg.metrics_bind_addr = None;
        cfg.runtime = RuntimeMode::Rt {
            socket: tmp.path().join("rt.sock"),
        };
        cfg.managed_runtime = Some(crate::config::ManagedRuntime {
            bin_dir: None,
            cgroup_parent: tmp.path().join("cg"),
            stop_on_exit: false,
        });
        cfg.cni.conf_dir = tmp.path().join("empty");
        cfg.cni.bin_dirs = vec![bin];
        let codes: Vec<_> = preflight(&cfg, facts(true))
            .iter()
            .map(|d| d.code)
            .collect();
        assert!(codes.is_empty(), "{codes:?}");
        cfg.cni.default_config = false; // --cni-conf-dir / --no-default-cni
        let codes: Vec<_> = preflight(&cfg, facts(true))
            .iter()
            .map(|d| d.code)
            .collect();
        assert_eq!(codes, ["env.cni-config-missing"]);
    }

    #[test]
    fn preflight_warns_about_a_forward_drop_only_when_probed() {
        use crate::forward_accept::ForwardProbe;
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mut cfg = ServerConfig::new(tmp.path().join("data"));
        cfg.bind_addr = "127.0.0.1:0".parse().unwrap_or_else(|e| panic!("{e}"));
        cfg.metrics_bind_addr = None;
        cfg.runtime = RuntimeMode::Rt {
            socket: tmp.path().join("rt.sock"),
        };
        cfg.managed_runtime = None;
        std::fs::write(tmp.path().join("rt.sock"), b"").unwrap_or_else(|e| panic!("{e}"));
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap_or_else(|e| panic!("{e}"));
        for p in crate::default_cni::REQUIRED_PLUGINS {
            std::fs::write(bin.join(p), b"").unwrap_or_else(|e| panic!("{e}"));
        }
        cfg.cni.conf_dir = tmp.path().join("empty");
        cfg.cni.bin_dirs = vec![bin];
        let codes = |forward| {
            let mut f = facts(true);
            f.forward = forward;
            preflight(&cfg, f)
        };
        for quiet in [ForwardProbe::NotProbed, ForwardProbe::Clear] {
            assert!(
                !codes(quiet)
                    .iter()
                    .any(|d| d.code == "env.forward-policy-drop"),
                "{quiet:?}"
            );
        }
        for (probe, needle) in [
            (
                ForwardProbe::IptablesDrop,
                crate::forward_accept::CHILD_CHAIN,
            ),
            (ForwardProbe::NftDrop, "nftables forward chain"),
        ] {
            let ds = codes(probe);
            let d = ds
                .iter()
                .find(|d| d.code == "env.forward-policy-drop")
                .unwrap_or_else(|| panic!("{probe:?}: {ds:?}"));
            assert_eq!(d.severity, Severity::Warning);
            assert!(d.message.contains(needle), "{}", d.message);
            assert!(
                d.message.contains("10.244.0.0/16")
                    || d.message.contains(&cfg.pod_cidr.to_string())
            );
            assert!(d.fix.as_deref().is_some_and(|f| f.contains("ip daddr")));
            assert_eq!(exit_code_of(&ds), 0, "a warning never stops startup");
        }
    }

    #[test]
    fn coredns_failure_points_at_no_coredns() {
        let cfg = ServerConfig::new("/var/lib/rustkube");
        let e = crate::error::err_bootstrap("create Service/kube-system/kube-dns: invalid")
            .with_code(ErrorCode::CorednsAddonFailed);
        let d = diagnose(&e, &ctx(Some(&cfg), true));
        assert_eq!(d.code, "startup.coredns-addon-failed");
        assert_eq!(d.fix_args, ["--no-coredns"]);
        assert!(
            d.cause
                .as_deref()
                .unwrap_or_default()
                .contains("10.96.0.10")
        );
    }

    #[test]
    fn preflight_is_silent_for_fake_runtime_sandboxes() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mut cfg = ServerConfig::new(tmp.path().join("data"));
        cfg.bind_addr = "127.0.0.1:0".parse().unwrap_or_else(|e| panic!("{e}"));
        cfg.metrics_bind_addr = None;
        cfg.runtime = RuntimeMode::Fake;
        assert!(preflight(&cfg, facts(false)).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn preflight_flags_unwritable_data_dir_for_non_root() {
        use std::os::unix::fs::PermissionsExt as _;
        if HostFacts::probe().root {
            return; // root bypasses mode bits
        }
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let ro = tmp.path().join("ro");
        std::fs::create_dir(&ro).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555))
            .unwrap_or_else(|e| panic!("chmod: {e}"));
        assert_eq!(unwritable_ancestor(&ro.join("a/b")), Some(ro.clone()));
        assert_eq!(unwritable_ancestor(&tmp.path().join("x/y")), None);
    }

    /// cgroup v2 interface files as a map (`(dir, file)` → content).
    #[derive(Default)]
    struct FakeCgroups {
        files: std::collections::BTreeMap<(PathBuf, &'static str), String>,
        read_only: Vec<PathBuf>,
        /// Errno for `+cpu` writes.
        fail_cpu: Option<rustix::io::Errno>,
    }

    impl FakeCgroups {
        /// `/cg` (the root) enabling `root_enabled`; `/cg/rk` exists when `rk` is set.
        fn new(root_enabled: &str, rk: Option<&str>) -> Self {
            let mut f = Self::default();
            f.set("/cg", "cpuset cpu io memory pids", root_enabled);
            if let Some(en) = rk {
                f.set("/cg/rk", root_enabled, en);
            }
            f
        }

        fn set(&mut self, dir: &str, offered: &str, enabled: &str) {
            let dir = PathBuf::from(dir);
            self.files.insert(
                (dir.clone(), rustkube_rt::cgroup::CONTROLLERS),
                offered.into(),
            );
            self.files
                .insert((dir, rustkube_rt::cgroup::SUBTREE_CONTROL), enabled.into());
        }
    }

    impl rustkube_rt::cgroup::ControlFiles for FakeCgroups {
        fn read(&self, dir: &Path, name: &str) -> std::io::Result<String> {
            self.files
                .iter()
                .find(|((d, n), _)| d == dir && *n == name)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        }

        fn write(&self, _dir: &Path, _name: &str, _value: &str) -> std::io::Result<()> {
            Err(self.fail_cpu.unwrap_or(rustix::io::Errno::NOENT).into())
        }

        fn writable(&self, dir: &Path, _name: &str) -> bool {
            !self.read_only.iter().any(|p| p == dir)
        }
    }

    fn managed_cfg(tmp: &Path, cgroup_parent: &str) -> ServerConfig {
        let mut cfg = ServerConfig::new(tmp.join("data"));
        cfg.bind_addr = "127.0.0.1:0".parse().unwrap_or_else(|e| panic!("{e}"));
        cfg.metrics_bind_addr = None;
        // An existing socket: no runtime-socket warning for external runtimes.
        let socket = tmp.join("rt.sock");
        if tmp.exists() {
            std::fs::write(&socket, b"").unwrap_or_else(|e| panic!("write: {e}"));
        }
        cfg.runtime = RuntimeMode::Rt { socket };
        cfg.managed_runtime = Some(crate::config::ManagedRuntime {
            bin_dir: None,
            cgroup_parent: PathBuf::from(cgroup_parent),
            stop_on_exit: false,
        });
        cfg.cni.default_config = false;
        cfg.cni.conf_dir = tmp.join("cni");
        if tmp.exists() {
            std::fs::create_dir_all(&cfg.cni.conf_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
            std::fs::write(cfg.cni.conf_dir.join("10-x.conflist"), b"{}")
                .unwrap_or_else(|e| panic!("write: {e}"));
        }
        cfg
    }

    fn cpu_codes(cfg: &ServerConfig, fs: &FakeCgroups) -> Vec<(&'static str, Severity, u8)> {
        preflight_with(cfg, facts(true), fs)
            .iter()
            .map(|d| (d.code, d.severity, d.exit_code))
            .collect()
    }

    const CPU_FATAL: (&str, Severity, u8) = (
        "env.cgroup-cpu-unavailable",
        Severity::Fatal,
        EXIT_ENVIRONMENT,
    );

    #[test]
    fn preflight_cpu_present_is_silent() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let cfg = managed_cfg(tmp.path(), "/cg/rk");
        // Already handed down to the runtime cgroup's children.
        let fs = FakeCgroups::new("cpu memory pids", Some("cpu memory pids"));
        assert_eq!(cpu_codes(&cfg, &fs), []);
        // Offered by the (writable) root but not enabled yet: the server
        // enables it at startup, so nothing to report.
        let fs = FakeCgroups::new("memory pids", None);
        assert_eq!(cpu_codes(&cfg, &fs), []);
    }

    #[test]
    fn preflight_cpu_absent_is_fatal_with_cause_and_fix() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        // --rt-cgroup-parent below a non-root cgroup that is not offered cpu.
        let cfg = managed_cfg(tmp.path(), "/cg/rk/p");
        let fs = FakeCgroups::new("memory pids", Some("memory pids"));
        assert_eq!(cpu_codes(&cfg, &fs), [CPU_FATAL]);
        let ds = preflight_with(&cfg, facts(true), &fs);
        let d = ds.first().unwrap_or_else(|| panic!("no finding"));
        assert!(
            d.message.contains("/cg/rk/cgroup.controllers"),
            "{}",
            d.message
        );
        let cause = d.cause.as_deref().unwrap_or_default();
        assert!(cause.contains("/cg/rk/p"), "{cause}");
        let fix = d.fix.as_deref().unwrap_or_default();
        assert!(
            fix.contains("Delegate=yes")
                && fix.contains("CPUWeight=")
                && fix.contains("--rt-cgroup-parent"),
            "{fix}"
        );
        assert_eq!(exit_code_of(&ds), EXIT_ENVIRONMENT);
        let text = render(&ds, "preflight", "server", OutputOptions::default());
        assert!(text.contains("code:  env.cgroup-cpu-unavailable"), "{text}");
        // An external runtime's --rt-cgroup-parent must itself be offered cpu.
        let mut ext = managed_cfg(tmp.path(), "/cg/rk");
        ext.managed_runtime = None;
        ext.external_rt_cgroup_parent = Some(PathBuf::from("/cg/rk"));
        assert_eq!(cpu_codes(&ext, &fs), [CPU_FATAL]);
        let ok = FakeCgroups::new("cpu memory pids", Some(""));
        assert_eq!(cpu_codes(&ext, &ok), []);
    }

    #[test]
    fn preflight_cpu_not_enableable_is_fatal() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let cfg = managed_cfg(tmp.path(), "/cg/rk");
        let mut fs = FakeCgroups::new("memory pids", None);
        fs.read_only = vec![PathBuf::from("/cg")];
        assert_eq!(cpu_codes(&cfg, &fs), [CPU_FATAL]);
        let ds = preflight_with(&cfg, facts(true), &fs);
        let msg = ds.first().map_or_else(String::new, |d| d.message.clone());
        assert!(msg.contains("may not enable it"), "{msg}");
    }

    #[test]
    fn startup_cpu_enable_failure_is_environment_exit_10() {
        // The runtime-start path (after preflight): the write itself fails.
        let mut fs = FakeCgroups::new("cpu memory pids", Some("memory pids"));
        fs.fail_cpu = Some(rustix::io::Errno::BUSY);
        let e = crate::managed_rt::delegate_cpu_controller_with(&fs, Path::new("/cg/rk"))
            .err()
            .unwrap_or_else(|| panic!("enable should fail"));
        assert_eq!(e.code(), ErrorCode::CgroupCpuUnavailable);
        assert!(e.message().contains("write +cpu"), "{}", e.message());
        let cfg = managed_cfg(Path::new("/nonexistent"), "/cg/rk");
        let d = diagnose(&e, &ctx(Some(&cfg), true));
        assert_eq!(d.code, "env.cgroup-cpu-unavailable");
        assert_eq!(d.exit_code, EXIT_ENVIRONMENT);
        // Outside cgroupfs (tests, no cgroup.subtree_control): nothing to do.
        let none = FakeCgroups::default();
        assert!(crate::managed_rt::delegate_cpu_controller_with(&none, Path::new("/x/rk")).is_ok());
    }

    #[test]
    fn adopted_runtime_without_cpu_is_a_warning_only() {
        let fs = FakeCgroups::new("cpu memory pids", Some("memory pids"));
        let e = crate::managed_rt::adopted_cpu_warning(&fs, Path::new("/cg/rk"))
            .unwrap_or_else(|| panic!("expected a warning"));
        assert_eq!(e.code(), ErrorCode::CgroupCpuUnavailable);
        assert!(
            e.message().contains("--stop-runtime-on-exit"),
            "{}",
            e.message()
        );
        let ok = FakeCgroups::new("cpu memory pids", Some("cpu memory pids"));
        assert!(crate::managed_rt::adopted_cpu_warning(&ok, Path::new("/cg/rk")).is_none());
        let none = FakeCgroups::default();
        assert!(crate::managed_rt::adopted_cpu_warning(&none, Path::new("/x")).is_none());
    }

    #[test]
    fn preflight_cpu_check_skips_no_agent_and_fake_runtime() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let fs = FakeCgroups::new("memory pids", Some("memory pids"));
        let mut cfg = managed_cfg(tmp.path(), "/cg/rk/p");
        cfg.disable_agent = true; // --no-agent
        assert_eq!(cpu_codes(&cfg, &fs), []);
        let mut cfg = managed_cfg(tmp.path(), "/cg/rk/p");
        cfg.runtime = RuntimeMode::Fake; // --fake-runtime
        assert_eq!(cpu_codes(&cfg, &fs), []);
        let mut cfg = managed_cfg(tmp.path(), "/cg/rk/p");
        cfg.managed_runtime = None; // no runtime cgroup to check
        assert_eq!(cpu_codes(&cfg, &fs), []);
    }
}
