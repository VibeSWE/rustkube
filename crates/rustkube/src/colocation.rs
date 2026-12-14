//! F-324 r6 (rc17 scope): a voter and a worker share ONE host only in the
//! fixed default layout, and only on the host-gw pod network. Nothing on
//! such a host is derived from configuration: every path is a constant.
//!
//! * the voter: data [`VOTER_DATA_DIR`] with its PKI and Raft TLS dir
//!   ([`VOTER_PKI_DIR`]) and store ([`VOTER_STORE_DIR`]), run dir
//!   [`VOTER_RUN_DIR`], runtime socket [`VOTER_RUNTIME_SOCKET`], config
//!   [`CONFIG_FILE`];
//! * the agent: data [`AGENT_DATA_DIR`] with `kubelet/pods`,
//!   [`AGENT_ETC_DIR`], [`AGENT_RUN_DIR`], runtime socket
//!   [`AGENT_RUNTIME_SOCKET`], cgroup parent [`AGENT_CGROUP_PARENT`];
//! * (D1) no explicit override of any path-like setting on either role
//!   ([`SERVER_PATH_FLAGS`], [`AGENT_PATH_FLAGS`], and a `--config` or
//!   `RUSTKUBE_CONFIG` naming another file than [`CONFIG_FILE`]), read from each role's FINAL
//!   expanded command line, unit environment included, every occurrence
//!   (the last one wins in the parsers); no other path setting of one role
//!   inside the other's trees;
//! * both roles' units only in `/etc/systemd/system`: no `rustkube*.service`
//!   in another unit directory (a `/run` copy would shadow it), no
//!   `rustkube*.service.d` drop-in anywhere, and no generic (`service.d`)
//!   drop-in that changes the command or the environment;
//! * (D2, S4) every path either role renders or uses ([`RENDERED_PATHS`],
//!   plus the binary): each one at or below a role root that exists is
//!   real (no symlink at or above it, a directory or a file as listed, not
//!   a mount point); each one outside the roles' trees (CNI dirs, the
//!   binary) neither is, holds nor lies in a role's tree, also through an
//!   alias (`lstat` plus `/proc/self/mountinfo`,
//!   [`rendered_path_problems`]);
//! * an explicit `pod-network-backend: host-gw` in the voter's
//!   configuration AND `--pod-network-backend host-gw` in the agent's
//!   `RUSTKUBE_AGENT_ARGS`: an explicit agent backend is kept over the
//!   control plane's published or cached one
//!   ([`crate::agent::cluster_settings::apply_overlay`]);
//! * no node runtime on the voter's paths ([`no_node_on_voter_paths`]): a
//!   voter beside a worker runs no node.
//!
//! S3: nothing here compares against a running process. install-service
//! checks both roles' files and then (re)starts BOTH roles, so what runs is
//! what was checked. Anything else on a dual-role host is refused, in both
//! install orders, before anything is written; `rustkube uninstall` on such
//! a host removes both roles (`--role all`, S1) and only the fixed trees
//! (S2), skipping and reporting any that fails these checks. Single-role
//! hosts are not affected. The checks read the host through [`Probe`]
//! ([`Host`] in production).

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use rustkube_server_single::cli::Command;
use rustkube_server_single::pod_overlay::PodNetworkBackend;

use crate::hostroles::{UnitSettings, UnitState};
use crate::service::{
    AGENT_CA_FILE, AGENT_CGROUP_PARENT, AGENT_DATA_DIR, AGENT_ENV_FILE, AGENT_ETC_DIR,
    AGENT_RUN_DIR, BOOTSTRAP_KUBECONFIG, CONFIG_FILE, DEFAULT_UNIT_DIR, ENV_FILE, ETC_DIR,
    JOIN_TOKEN_FILE,
};

/// The voter's data root.
pub const VOTER_DATA_DIR: &str = rustkube_server_single::config::DEFAULT_DATA_DIR;
/// The voter's PKI (and Raft TLS) directory.
pub const VOTER_PKI_DIR: &str = "/var/lib/rustkube/pki";
/// The voter's store.
pub const VOTER_STORE_DIR: &str = "/var/lib/rustkube/store";
/// The voter's runtime socket (it runs no runtime: only the default).
pub const VOTER_RUNTIME_SOCKET: &str = rustkube_server_single::config::DEFAULT_RUNTIME_SOCKET;
/// The voter's run dir.
pub const VOTER_RUN_DIR: &str = "/run/rustkube";
/// The agent's runtime socket.
pub const AGENT_RUNTIME_SOCKET: &str = "/run/rustkube-agent/rt.sock";
/// The agent's kubelet dir.
pub const AGENT_KUBELET_DIR: &str = "/var/lib/rustkube-agent/kubelet";
/// The agent runtime's volume root.
pub const AGENT_PODS_DIR: &str = "/var/lib/rustkube-agent/kubelet/pods";
/// The agent runtime's log root.
pub const AGENT_LOGS_DIR: &str = "/var/lib/rustkube-agent/logs";
/// The voter's socket-LB pin root (its default: D1 refuses another).
pub const VOTER_PIN_ROOT: &str = rk_proxy::rk_proxy_ebpf::desired::DEFAULT_PIN_ROOT;
/// The voter's managed runtime cgroup parent (a node of its own runs
/// there).
pub const VOTER_CGROUP_PARENT: &str = rustkube_server_single::config::DEFAULT_RT_CGROUP_PARENT;

/// How a path of [`RENDERED_PATHS`] is checked (D2, S4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathKind {
    /// A directory at or below a role root: real, not a mount point.
    Dir,
    /// A file or socket at or below a role root: real, not a directory, not
    /// a mount point.
    File,
    /// A path a unit uses outside the roles' trees: it neither is, holds
    /// nor lies in one of [`REMOVED_ROOTS`], also through an alias.
    Outside,
}

/// S4: every path either role's units render or use on a dual-role host
/// (the binary, which is also the runtime's `--launch`, is added by the
/// caller): the voter's data root, PKI and Raft TLS dir, store, run dir,
/// runtime socket, pin root, `/etc/rustkube` with its config and env file;
/// the agent's data root, kubelet dir, volume and log roots, `/etc` dir
/// with its env file, bootstrap kubeconfig, CA and join token, run dir and
/// runtime socket; the agent's CNI configuration and plugin dirs (its
/// defaults, D1). install-service and uninstall check them
/// ([`rendered_path_problems`]).
pub const RENDERED_PATHS: [(&str, PathKind); 22] = [
    (VOTER_DATA_DIR, PathKind::Dir),
    (VOTER_PKI_DIR, PathKind::Dir),
    (VOTER_STORE_DIR, PathKind::Dir),
    (VOTER_RUN_DIR, PathKind::Dir),
    (VOTER_RUNTIME_SOCKET, PathKind::File),
    (VOTER_PIN_ROOT, PathKind::Dir),
    (ETC_DIR, PathKind::Dir),
    (CONFIG_FILE, PathKind::File),
    (ENV_FILE, PathKind::File),
    (AGENT_DATA_DIR, PathKind::Dir),
    (AGENT_KUBELET_DIR, PathKind::Dir),
    (AGENT_PODS_DIR, PathKind::Dir),
    (AGENT_LOGS_DIR, PathKind::Dir),
    (AGENT_ETC_DIR, PathKind::Dir),
    (AGENT_ENV_FILE, PathKind::File),
    (BOOTSTRAP_KUBECONFIG, PathKind::File),
    (AGENT_CA_FILE, PathKind::File),
    (JOIN_TOKEN_FILE, PathKind::File),
    (AGENT_RUN_DIR, PathKind::Dir),
    (AGENT_RUNTIME_SOCKET, PathKind::File),
    ("/etc/cni/net.d", PathKind::Outside),
    ("/opt/cni/bin", PathKind::Outside),
];
/// The trees `rustkube uninstall --role all` removes recursively on a
/// dual-role host (S2: always these, never paths from configuration).
pub const REMOVED_ROOTS: [&str; 6] = [
    VOTER_PIN_ROOT,
    VOTER_RUN_DIR,
    AGENT_RUN_DIR,
    VOTER_DATA_DIR,
    AGENT_DATA_DIR,
    ETC_DIR,
];
/// The voter's trees (`/etc/rustkube` minus [`AGENT_ETC_DIR`]): no agent
/// path setting may name anything inside them.
const VOTER_TREES: [&str; 4] = [VOTER_DATA_DIR, VOTER_RUN_DIR, ETC_DIR, VOTER_CGROUP_PARENT];
/// The agent's trees: no voter path setting may name anything inside them.
const AGENT_TREES: [&str; 4] = [
    AGENT_DATA_DIR,
    AGENT_RUN_DIR,
    AGENT_ETC_DIR,
    AGENT_CGROUP_PARENT,
];
/// D1: the voter's path-like flags, each with the one value it may have
/// on a dual-role host (`None`: none, any use is refused). Configuration
/// file keys arrive as these flags (`--key=value`).
pub const SERVER_PATH_FLAGS: [(&str, Option<&str>); 12] = [
    ("--data-dir", Some(VOTER_DATA_DIR)),
    ("--pki-dir", Some(VOTER_PKI_DIR)),
    ("--raft-tls-dir", Some(VOTER_PKI_DIR)),
    ("--runtime-socket", Some(VOTER_RUNTIME_SOCKET)),
    (
        "--proxy-bpf-pin-root",
        Some(rk_proxy::rk_proxy_ebpf::desired::DEFAULT_PIN_ROOT),
    ),
    (
        "--rt-cgroup-parent",
        Some(rustkube_server_single::config::DEFAULT_RT_CGROUP_PARENT),
    ),
    ("--cni-conf-dir", None),
    ("--cni-bin-dir", None),
    ("--cri-staging-root", None),
    ("--runtime-bin-dir", None),
    ("--device-plugin-dir", None),
    ("--kubeconfig", None),
];
/// D1: the agent's path-like flags, as [`SERVER_PATH_FLAGS`].
pub const AGENT_PATH_FLAGS: [(&str, Option<&str>); 9] = [
    ("--data-dir", Some(AGENT_DATA_DIR)),
    ("--runtime-socket", Some(AGENT_RUNTIME_SOCKET)),
    ("--cgroup-parent", Some(AGENT_CGROUP_PARENT)),
    ("--bootstrap-kubeconfig", Some(BOOTSTRAP_KUBECONFIG)),
    ("--client-ca-file", Some(AGENT_CA_FILE)),
    ("--cni-conf-dir", None),
    ("--cni-bin-dir", None),
    ("--device-plugin-dir", None),
    ("--kubeconfig", None),
];
/// systemd's unit search path (system manager), highest priority first.
pub const UNIT_SEARCH_DIRS: [&str; 13] = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    DEFAULT_UNIT_DIR,
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
];

/// What [`Probe::meta`] reports (`lstat`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Meta {
    /// A symlink.
    pub symlink: bool,
    /// A directory.
    pub dir: bool,
    /// `st_dev`.
    pub dev: u64,
}

/// The host as these checks read it.
pub trait Probe {
    /// `lstat(p)`; `None` when it does not exist (or cannot be read).
    fn meta(&self, p: &Path) -> Option<Meta>;
    /// The entry names of directory `dir` (none when it does not exist).
    fn list(&self, dir: &Path) -> Vec<String>;
    /// A file's text.
    ///
    /// # Errors
    /// I/O.
    fn read(&self, p: &Path) -> std::io::Result<String>;
    /// Process `pid`'s argv.
    fn cmdline(&self, pid: u32) -> Option<Vec<String>>;
}

/// This host.
#[derive(Clone, Copy, Debug, Default)]
pub struct Host;

impl Probe for Host {
    fn meta(&self, p: &Path) -> Option<Meta> {
        let m = std::fs::symlink_metadata(p).ok()?;
        Some(Meta {
            symlink: m.file_type().is_symlink(),
            dir: m.file_type().is_dir(),
            dev: m.dev(),
        })
    }

    fn list(&self, dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn read(&self, p: &Path) -> std::io::Result<String> {
        std::fs::read_to_string(p)
    }

    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        Some(
            raw.split(|b| *b == 0)
                .filter(|w| !w.is_empty())
                .map(|w| String::from_utf8_lossy(w).into_owned())
                .collect(),
        )
    }
}

/// The voter's layout, from its parsed command and effective argv.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerLayout {
    /// `--data-dir`.
    pub data_dir: PathBuf,
    /// `--pki-dir`.
    pub pki_dir: Option<PathBuf>,
    /// `--raft-tls-dir`.
    pub raft_tls_dir: Option<PathBuf>,
    /// `--runtime-socket`.
    pub runtime_socket: Option<PathBuf>,
    /// It runs a managed runtime.
    pub managed_runtime: bool,
    /// Its effective argv (configuration file flags first).
    pub argv: Vec<String>,
    /// Every configuration file the unit names: each `--config` of its own
    /// words, then `RUSTKUBE_CONFIG` of its environment (D1).
    pub config_files: Vec<String>,
}

impl ServerLayout {
    /// From the server command `cmd` and its effective `argv`.
    ///
    /// # Errors
    /// `cmd` runs no server.
    pub fn of(cmd: &Command, argv: Vec<String>) -> Result<Self, String> {
        match cmd {
            Command::RunSingleNode(cfg) | Command::ResealEncryptionMarker(cfg) => Ok(Self {
                data_dir: cfg.data_dir.clone(),
                pki_dir: cfg.pki_dir.clone(),
                raft_tls_dir: cfg.ha.as_ref().and_then(|h| h.raft_tls_dir.clone()),
                runtime_socket: match &cfg.runtime {
                    rustkube_server_single::RuntimeMode::Rt { socket } => Some(socket.clone()),
                    _ => None,
                },
                managed_runtime: cfg.managed_runtime.is_some(),
                argv,
                config_files: Vec::new(),
            }),
            Command::RunHaVoter(v) => Ok(Self {
                data_dir: v.data_dir.clone(),
                raft_tls_dir: v.tls_dir.clone(),
                argv,
                ..Self::default()
            }),
            _ => Err("its ExecStart= does not run a server".to_owned()),
        }
    }

    /// The layout a server unit with `settings` and environment `env` runs
    /// with. `stand_in` (install-service `--check-config`) is the default
    /// configuration file as it will be: a `RUSTKUBE_CONFIG` naming it
    /// counts as the default.
    ///
    /// # Errors
    /// As [`crate::hostroles::server_command`].
    pub fn of_unit(
        settings: &UnitSettings,
        env: &BTreeMap<String, String>,
        stand_in: Option<&Path>,
    ) -> Result<Self, String> {
        let cmd = crate::hostroles::server_command(settings, env)?;
        let mut s = Self::of(&cmd, crate::hostroles::server_argv(settings, env)?)?;
        let exec = settings.exec_start.as_deref().unwrap_or_default();
        let words = crate::hostroles::exec_args(exec, "server", env)?;
        s.config_files = flag_values(&words, "--config");
        if let Some(c) = env.get("RUSTKUBE_CONFIG").filter(|c| !c.is_empty()) {
            if stand_in.is_none_or(|f| Path::new(c) != f) {
                s.config_files.push(c.clone());
            }
        }
        Ok(s)
    }
}

/// The agent's layout, from its parsed configuration and argv.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AgentLayout {
    /// `--data-dir`.
    pub data_dir: PathBuf,
    /// `--runtime-socket`.
    pub runtime_socket: Option<PathBuf>,
    /// `--cgroup-parent`.
    pub cgroup_parent: Option<PathBuf>,
    /// An explicit `--pod-network-backend`.
    pub backend: Option<PodNetworkBackend>,
    /// Its argv after `agent`.
    pub argv: Vec<String>,
}

impl AgentLayout {
    /// From the agent configuration `cfg` and its `argv`.
    #[must_use]
    pub fn of(cfg: &crate::agent::AgentConfig, argv: Vec<String>) -> Self {
        let (runtime_socket, cgroup_parent) = match &cfg.runtime {
            crate::agent::AgentRuntime::Rt {
                socket,
                cgroup_parent,
                ..
            } => (Some(socket.clone()), Some(cgroup_parent.clone())),
            crate::agent::AgentRuntime::Fake => (None, None),
        };
        Self {
            data_dir: cfg.data_dir.clone(),
            runtime_socket,
            cgroup_parent,
            backend: cfg
                .pod_overlay_given
                .backend
                .then_some(cfg.pod_overlay.backend),
            argv,
        }
    }
}

/// Every value of `flag` in `argv` (`--flag value` or `--flag=value`), in
/// order.
#[must_use]
pub fn flag_values(argv: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = argv.iter();
    while let Some(w) = it.next() {
        if let Some(v) = w.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
            out.push(v.to_owned());
        } else if w == flag {
            out.extend(it.next().cloned());
        }
    }
    out
}

/// D1: no flag of `flags` in `argv` has another value than its fixed one.
///
/// # Errors
/// The first override, with where to remove it (`fix`).
fn no_path_overrides(
    argv: &[String],
    flags: &[(&str, Option<&str>)],
    role: &str,
    fix: &str,
) -> Result<(), String> {
    for &(flag, fixed) in flags {
        if let Some(v) = flag_values(argv, flag)
            .into_iter()
            .find(|v| fixed.is_none_or(|f| Path::new(v) != Path::new(f)))
        {
            return Err(format!(
                "{SCOPE}: the {role} sets {flag} {v}; on a host with both roles every path is \
                 fixed ({}): {fix}, or keep the roles on separate hosts",
                fixed.map_or_else(
                    || format!("{flag} is not allowed"),
                    |f| format!("{flag} is {f}")
                )
            ));
        }
    }
    Ok(())
}

const SCOPE: &str = "a voter and a worker share one host only in the default layout";

/// The last `--pod-network-backend` of `argv` (`--flag value` or
/// `--flag=value`).
#[must_use]
pub fn explicit_backend(argv: &[String]) -> Option<String> {
    let mut found = None;
    let mut it = argv.iter();
    while let Some(w) = it.next() {
        if let Some(v) = w.strip_prefix("--pod-network-backend=") {
            found = Some(v.to_owned());
        } else if w == "--pod-network-backend" {
            found = it.next().cloned();
        }
    }
    found
}

/// The absolute paths among `argv`'s words and `--flag=value` values.
fn argv_paths(argv: &[String]) -> impl Iterator<Item = &Path> {
    argv.iter()
        .map(|w| w.split_once('=').map_or(w.as_str(), |(_, v)| v))
        .filter(|v| v.starts_with('/'))
        .map(Path::new)
}

/// The voter's layout is the fixed one (D1) (and, `with_backend`, it names
/// host-gw explicitly).
///
/// # Errors
/// The first difference, with what to do.
pub fn check_server(s: &ServerLayout, with_backend: bool) -> Result<(), String> {
    let fix = "remove it from the server's configuration, unit and env file";
    if let Some(c) = s
        .config_files
        .iter()
        .find(|c| Path::new(c.as_str()) != Path::new(CONFIG_FILE))
    {
        return Err(format!(
            "{SCOPE}: the server reads its configuration from {c} (--config or RUSTKUBE_CONFIG), \
             not {CONFIG_FILE}; on a host with both roles it is fixed: move it to {CONFIG_FILE} \
             and drop the override, or keep the roles on separate hosts"
        ));
    }
    no_path_overrides(&s.argv, &SERVER_PATH_FLAGS, "server", fix)?;
    let wrong = |what: &str, got: &Path, want: &str| {
        Err(format!(
            "{SCOPE}: the server's {what} is {}, not {want}: {fix}, or keep the roles on \
             separate hosts",
            got.display()
        ))
    };
    if s.data_dir != Path::new(VOTER_DATA_DIR) {
        return wrong("data-dir", &s.data_dir, VOTER_DATA_DIR);
    }
    for (what, got, want) in [
        ("pki-dir", s.pki_dir.as_deref(), VOTER_PKI_DIR),
        ("raft-tls-dir", s.raft_tls_dir.as_deref(), VOTER_PKI_DIR),
        (
            "runtime-socket",
            s.runtime_socket.as_deref(),
            VOTER_RUNTIME_SOCKET,
        ),
    ] {
        if let Some(got) = got.filter(|g| *g != Path::new(want)) {
            return wrong(what, got, want);
        }
    }
    if s.managed_runtime {
        return Err(format!(
            "{SCOPE}: the server runs a managed runtime (a node of its own)"
        ));
    }
    if let Some(p) = argv_paths(&s.argv).find(|p| AGENT_TREES.iter().any(|t| p.starts_with(t))) {
        return Err(format!(
            "{SCOPE}: a server setting names {}, inside the agent's trees ({}): uninstalling the \
             agent would remove it. Move it out",
            p.display(),
            AGENT_TREES.join(", ")
        ));
    }
    if with_backend && explicit_backend(&s.argv).as_deref() != Some("host-gw") {
        return Err(backend_refusal(
            "the server's configuration lacks an explicit `pod-network-backend: host-gw`",
        ));
    }
    Ok(())
}

/// The agent's layout is the fixed one (D1) (and, `with_backend`, it names
/// host-gw explicitly).
///
/// # Errors
/// The first difference, with what to do.
pub fn check_agent(a: &AgentLayout, with_backend: bool) -> Result<(), String> {
    let fix = format!(
        "install it without --data-dir and keep RUSTKUBE_AGENT_ARGS ({AGENT_ENV_FILE}) free of \
         path flags"
    );
    no_path_overrides(&a.argv, &AGENT_PATH_FLAGS, "agent", &fix)?;
    let wrong = |what: &str, got: &Path, want: &str| {
        Err(format!(
            "{SCOPE}: the agent's {what} is {}, not {want}: {fix}, or keep the roles on separate \
             hosts",
            got.display()
        ))
    };
    if a.data_dir != Path::new(AGENT_DATA_DIR) {
        return wrong("data-dir", &a.data_dir, AGENT_DATA_DIR);
    }
    for (what, got, want) in [
        (
            "runtime-socket",
            a.runtime_socket.as_deref(),
            AGENT_RUNTIME_SOCKET,
        ),
        (
            "cgroup-parent",
            a.cgroup_parent.as_deref(),
            AGENT_CGROUP_PARENT,
        ),
    ] {
        if let Some(got) = got.filter(|g| *g != Path::new(want)) {
            return wrong(what, got, want);
        }
    }
    if let Some(p) = argv_paths(&a.argv)
        .find(|p| !p.starts_with(AGENT_ETC_DIR) && VOTER_TREES.iter().any(|t| p.starts_with(t)))
    {
        return Err(format!(
            "{SCOPE}: an agent setting names {}, inside the server's trees ({}): uninstalling the \
             server would remove it. Move it out",
            p.display(),
            VOTER_TREES.join(", ")
        ));
    }
    if with_backend && a.backend != Some(PodNetworkBackend::HostGw) {
        return Err(backend_refusal(&format!(
            "the agent has no explicit --pod-network-backend host-gw (an agent without one \
             takes the control plane's published or cached backend, possibly vxlan); add \
             RUSTKUBE_AGENT_ARGS=\"--pod-network-backend host-gw\" to {AGENT_ENV_FILE}"
        )));
    }
    Ok(())
}

fn backend_refusal(why: &str) -> String {
    format!(
        "a voter and a worker share a host only on the host-gw pod network, named explicitly by \
         both: {why}. Set `pod-network-backend: host-gw` in the server's configuration and \
         RUSTKUBE_AGENT_ARGS=\"--pod-network-backend host-gw\" in {AGENT_ENV_FILE}; host-gw needs \
         every node on one L2 segment (directly reachable, no router between)"
    )
}

/// `true` for a RustKube unit file name (`rustkube*.service`).
fn rustkube_unit(name: &str) -> bool {
    name.starts_with("rustkube") && name.ends_with(".service")
}

/// `true` when the drop-in text changes the command or environment.
fn changes_command(text: &str) -> bool {
    let s = crate::hostroles::unit_settings(&[text.to_owned()]);
    s.exec_start.is_some()
        || !s.env_files.is_empty()
        || !s.environment.is_empty()
        || text
            .lines()
            .any(|l| l.trim_start().starts_with("ExecStart="))
}

/// Every present RustKube unit is a plain `/etc/systemd/system` fragment,
/// and nothing else in the unit search path ([`UNIT_SEARCH_DIRS`]) could
/// replace or amend one.
///
/// # Errors
/// The first unit file or drop-in that is not allowed.
pub fn check_units(units: &[UnitState], probe: &dyn Probe) -> Result<(), String> {
    for u in units.iter().filter(|u| u.present()) {
        let want = Path::new(DEFAULT_UNIT_DIR).join(&u.name);
        if u.fragment.as_deref() != Some(want.as_path()) {
            return Err(format!(
                "{SCOPE}: {} is loaded from {}, not {}: remove that copy",
                u.name,
                u.fragment
                    .as_deref()
                    .map_or_else(|| "nowhere".to_owned(), |p| p.display().to_string()),
                want.display()
            ));
        }
        if let Some(d) = u.dropins.first() {
            return Err(format!(
                "{SCOPE}: {} has the drop-in {}: remove it (put settings in the role's \
                 configuration or env file)",
                u.name,
                d.display()
            ));
        }
    }
    for dir in UNIT_SEARCH_DIRS.map(Path::new) {
        for name in probe.list(dir) {
            let path = dir.join(&name);
            let dropin = name.starts_with("rustkube") && name.ends_with(".service.d");
            let shadow = rustkube_unit(&name) && dir != Path::new(DEFAULT_UNIT_DIR);
            if dropin || shadow {
                return Err(format!(
                    "{SCOPE}: {} {}: remove it",
                    path.display(),
                    if dropin {
                        "is a drop-in directory for a RustKube unit"
                    } else {
                        "is a RustKube unit outside /etc/systemd/system"
                    }
                ));
            }
            if name == "service.d" {
                for conf in probe.list(&path) {
                    let f = path.join(&conf);
                    let text = probe.read(&f).unwrap_or_default();
                    if changes_command(&text) {
                        return Err(format!(
                            "{SCOPE}: the drop-in {} changes every service's command or \
                             environment, RustKube's included: remove it",
                            f.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// D2 / S4: what is wrong with the paths of [`RENDERED_PATHS`] plus the
/// binary `bin` (an [`PathKind::Outside`] path), as `(path, why)`: `path`
/// is the listed path, or for an outside path the tree of
/// [`REMOVED_ROOTS`] it aliases (what a removal must not reach). A path
/// at or below a role root that exists must be real: no symlink at or
/// above it, a directory (or a file, for [`PathKind::File`]), and not a
/// mount point; the table holds every component at or below a role root,
/// so none of them is a mount point, while above the roots (`/var`,
/// `/run`, ...) only symlinks are refused. A path outside the roles' trees
/// must not be, hold or lie in one of [`REMOVED_ROOTS`], by path through
/// symlinks, by `(st_dev, ino)` and by mount-table location ([`aliased`]).
///
/// # Errors
/// The mount table cannot be read.
pub fn rendered_path_problems(
    probe: &dyn Probe,
    bin: Option<&Path>,
) -> Result<Vec<(PathBuf, String)>, String> {
    let mounts = match probe.read(Path::new(MOUNTINFO)) {
        Ok(text) => mount_table(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{SCOPE}: cannot read {MOUNTINFO}: {e}")),
    };
    let listed = RENDERED_PATHS.iter().map(|(p, k)| (Path::new(*p), *k));
    let bin = bin.map(|b| (b, PathKind::Outside));
    Ok(listed
        .chain(bin)
        .filter_map(|(p, kind)| path_problem(p, kind, probe, &mounts))
        .collect())
}

/// [`rendered_path_problems`] as a check: the first problem.
///
/// # Errors
/// The first problem, or an unreadable mount table.
pub fn check_rendered_paths(probe: &dyn Probe, bin: Option<&Path>) -> Result<(), String> {
    match rendered_path_problems(probe, bin)?.into_iter().next() {
        Some((_, why)) => Err(format!("{SCOPE}: {why}")),
        None => Ok(()),
    }
}

/// What is wrong with the rendered path `path` of `kind`, if anything, as
/// [`rendered_path_problems`] reports it.
fn path_problem(
    path: &Path,
    kind: PathKind,
    probe: &dyn Probe,
    mounts: &[Mount],
) -> Option<(PathBuf, String)> {
    if kind == PathKind::Outside {
        let root = REMOVED_ROOTS
            .iter()
            .find(|r| aliased(path, Path::new(r), mounts))?;
        return Some((
            PathBuf::from(root),
            format!(
                "{} is, holds or lies in {root} (also through a symlink or bind mount): \
                 uninstall removes that tree; keep it outside the roles' trees",
                path.display()
            ),
        ));
    }
    inside_problem(path, kind == PathKind::Dir, probe, mounts).map(|w| (path.to_path_buf(), w))
}

/// What is wrong with `path` at or below a role root (a directory when
/// `want_dir`, else a file), if anything.
fn inside_problem(
    path: &Path,
    want_dir: bool,
    probe: &dyn Probe,
    mounts: &[Mount],
) -> Option<String> {
    if let Some(a) = path
        .ancestors()
        .find(|a| probe.meta(a).is_some_and(|m| m.symlink))
    {
        return Some(format!(
            "{} is a symlink (on the way to {}): a dual-role host uses real directories, and \
             uninstall removes the fixed paths; replace it with the real directory",
            a.display(),
            path.display()
        ));
    }
    let m = probe.meta(path)?;
    if m.dir != want_dir {
        return Some(format!(
            "{} is {}",
            path.display(),
            if want_dir {
                "not a directory"
            } else {
                "a directory, not a file"
            }
        ));
    }
    let other_dev = path
        .parent()
        .and_then(|parent| probe.meta(parent))
        .is_some_and(|pm| pm.dev != m.dev);
    (other_dev || mounts.iter().any(|mp| mp.point == path)).then(|| {
        format!(
            "{} is a mount point (a bind mount or another filesystem): uninstall could reach \
             the mounted tree's other names; unmount it and use a plain directory",
            path.display()
        )
    })
}

/// The mount table [`rendered_path_problems`] and [`Mount::host`] read.
pub const MOUNTINFO: &str = "/proc/self/mountinfo";

/// One `mountinfo` entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mount {
    /// The filesystem (`major:minor`).
    pub dev: String,
    /// The directory of that filesystem mounted here (`/` unless a bind
    /// mount of a subdirectory, or a subvolume).
    pub root: PathBuf,
    /// Where it is mounted.
    pub point: PathBuf,
}

impl Mount {
    /// This host's mount table.
    ///
    /// # Errors
    /// It cannot be read.
    pub fn host() -> Result<Vec<Self>, String> {
        std::fs::read_to_string(MOUNTINFO)
            .map(|t| mount_table(&t))
            .map_err(|e| format!("cannot read {MOUNTINFO}: {e}"))
    }
}

/// A `mountinfo` path field, `\NNN` octal escapes decoded.
fn unescape(field: &str) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let b = field.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let oct = b
            .get(i + 1..i + 4)
            .filter(|_| c == b'\\')
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        if let Some(v) = oct {
            out.push(v);
            i += 4;
        } else {
            out.push(c);
            i += 1;
        }
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// The entries of a `mountinfo` table (fields 3, 4 and 5), in order.
#[must_use]
pub fn mount_table(mountinfo: &str) -> Vec<Mount> {
    mountinfo
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ').skip(2);
            Some(Mount {
                dev: f.next()?.to_owned(),
                root: unescape(f.next()?),
                point: unescape(f.next()?),
            })
        })
        .collect()
}

/// The mount points (field 5) of a `mountinfo` table.
#[must_use]
pub fn mount_points(mountinfo: &str) -> Vec<PathBuf> {
    mount_table(mountinfo)
        .into_iter()
        .map(|m| m.point)
        .collect()
}

/// Where `p` really is: the filesystem of the topmost, deepest mount
/// holding it (symlinks resolved) and its path inside that filesystem. A
/// bind alias of a directory has the directory's location.
#[must_use]
pub fn location(p: &Path, mounts: &[Mount]) -> Option<(String, PathBuf)> {
    let real = crate::hostroles::resolve(p);
    let m = mounts
        .iter()
        .filter(|m| real.starts_with(&m.point))
        .max_by_key(|m| m.point.components().count())?;
    let rest = real.strip_prefix(&m.point).ok()?;
    Some((m.dev.clone(), m.root.join(rest)))
}

/// `a` and `b` are the same directory or one holds the other: by path
/// through symlinks, by `(st_dev, ino)` on every ancestor
/// ([`crate::hostroles::roots_overlap`]), or by mount-table location
/// ([`location`]: a bind mount of a subdirectory is caught too).
#[must_use]
pub fn aliased(a: &Path, b: &Path, mounts: &[Mount]) -> bool {
    if crate::hostroles::roots_overlap(a, b) {
        return true;
    }
    match (location(a, mounts), location(b, mounts)) {
        (Some((da, la)), Some((db, lb))) => {
            da == db && (la.starts_with(&lb) || lb.starts_with(&la))
        }
        _ => false,
    }
}

/// No node runtime on the voter's paths: no runtime socket at
/// [`VOTER_RUNTIME_SOCKET`] and no process under [`VOTER_CGROUP_PARENT`]
/// (a voter beside a worker runs no node). From files only (S3): when the
/// active agent runtime `rt`'s unit file uses those paths (the rc16
/// layout), the refusal names it and how to stop it; otherwise it names
/// the sequence that clears them (`server`: the voter's unit, for the
/// message).
///
/// # Errors
/// Evidence of a node, with what to do.
pub fn no_node_on_voter_paths(
    server: Option<&UnitState>,
    rt: Option<&UnitState>,
    probe: &dyn Probe,
) -> Result<(), String> {
    let events = Path::new(VOTER_CGROUP_PARENT).join("cgroup.events");
    let populated = probe
        .read(&events)
        .is_ok_and(|t| t.lines().any(|l| l.trim() == "populated 1"));
    if probe.meta(Path::new(VOTER_RUNTIME_SOCKET)).is_none() && !populated {
        return Ok(());
    }
    if let Some(rt) = rt.filter(|r| r.active && rt_file_on_voter_paths(r, probe)) {
        let unit = rt.name.trim_end_matches(".service");
        return Err(format!(
            "{SCOPE}: an rc16-layout runtime ({unit}) is running on the voter's paths \
             ({VOTER_RUN_DIR}, {VOTER_CGROUP_PARENT}); stop it with `systemctl stop {unit}` \
             (this node's pods stop) and re-run"
        ));
    }
    let from = server
        .filter(|s| s.active)
        .map_or_else(String::new, |s| format!(", {} is running", s.name));
    Err(format!(
        "{SCOPE}: a node runtime is running, or was left, on the voter's paths \
         ({VOTER_RUNTIME_SOCKET} or processes under {VOTER_CGROUP_PARENT}{from}); a voter beside \
         a worker runs no node. Run `rustkube uninstall --role all --keep-data` (the cluster \
         state stays), reboot, then install both roles again"
    ))
}

/// Whether the agent runtime `rt`'s unit file uses the voter's run dir or
/// cgroup parent: the rc16 layout.
fn rt_file_on_voter_paths(rt: &UnitState, probe: &dyn Probe) -> bool {
    let words = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    rt.fragment
        .as_deref()
        .and_then(|f| probe.read(f).ok())
        .and_then(|text| {
            let exec = text.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
            rt_args_of(&words(exec))
        })
        .and_then(|a| {
            rustkube_rt::rt::RtConfig::parse(a.into_iter().map(Into::into).collect(), 1).ok()
        })
        .is_some_and(|c| {
            c.run_dir == Path::new(VOTER_RUN_DIR)
                || c.cgroup_parent == Path::new(VOTER_CGROUP_PARENT)
        })
}

/// The `rustkube __rt` arguments of a running runtime's argv (`None`: none).
#[must_use]
pub fn rt_args_of(argv: &[String]) -> Option<Vec<String>> {
    let i = argv.iter().position(|w| w == "__rt")?;
    Some(argv.get(i + 1..).unwrap_or_default().to_vec())
}

/// The running agent runtime's settings match the proposed agent's
/// (`proposed`: its `__rt` arguments): same anchor, run dir (socket),
/// cgroup parent, log root and volume root (R3-6).
///
/// # Errors
/// A difference, or arguments that do not parse: with the coordinated
/// restart to do.
pub fn rt_compatible(running: &[String], proposed: &[String]) -> Result<(), String> {
    let parse = |a: &[String]| {
        rustkube_rt::rt::RtConfig::parse(a.iter().map(std::ffi::OsString::from).collect(), 1)
    };
    let fix = "stop the agent and its runtime first (`systemctl stop rustkube-agent \
               rustkube-agent-rt`: this node's pods stop and restart), then install again";
    let old = parse(running).map_err(|e| {
        format!("the running rustkube-agent-rt has arguments this agent cannot follow ({e}): {fix}")
    })?;
    let new = parse(proposed).map_err(|e| format!("the new runtime arguments: {e}"))?;
    let diffs: Vec<String> = [
        ("anchor", old.anchor.clone(), new.anchor.clone()),
        (
            "run dir (socket)",
            old.run_dir.display().to_string(),
            new.run_dir.display().to_string(),
        ),
        (
            "cgroup parent",
            old.cgroup_parent.display().to_string(),
            new.cgroup_parent.display().to_string(),
        ),
        (
            "log root",
            old.log_root.display().to_string(),
            new.log_root.display().to_string(),
        ),
        (
            "volume root",
            format!("{:?}", old.volume_root),
            format!("{:?}", new.volume_root),
        ),
    ]
    .into_iter()
    .filter(|(_, a, b)| a != b)
    .map(|(what, a, b)| format!("{what} {a} -> {b}"))
    .collect();
    if diffs.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the running rustkube-agent-rt does not match the new agent ({}): the agent would \
         reach a runtime that is not there or not its own; {fix}",
        diffs.join(", ")
    ))
}

// ---- r5 API: removed by the last r6 slice once no caller is left ----

/// The voter's fixed directories (D2).
pub const VOTER_DIRS: [&str; 5] = [
    VOTER_DATA_DIR,
    VOTER_PKI_DIR,
    VOTER_STORE_DIR,
    VOTER_RUN_DIR,
    ETC_DIR,
];
/// The agent's fixed directories (D2).
pub const AGENT_DIRS: [&str; 5] = [
    AGENT_DATA_DIR,
    AGENT_KUBELET_DIR,
    AGENT_PODS_DIR,
    AGENT_ETC_DIR,
    AGENT_RUN_DIR,
];
/// The fixed files the roles read at start (D2): real files.
pub const FIXED_FILES: [&str; 3] = [CONFIG_FILE, ENV_FILE, AGENT_ENV_FILE];
/// What of the voter survives `uninstall --role agent` (D3): nothing
/// removed may equal, hold or lie in one of these.
pub const VOTER_KEEPS: [&str; 4] = [VOTER_DATA_DIR, VOTER_RUN_DIR, CONFIG_FILE, ENV_FILE];
/// What of the agent survives `uninstall --role server` (D3).
pub const AGENT_KEEPS: [&str; 3] = [AGENT_DATA_DIR, AGENT_RUN_DIR, AGENT_ETC_DIR];

/// D2: every component of every fixed path ([`VOTER_DIRS`], [`AGENT_DIRS`],
/// [`FIXED_FILES`]) that exists is real: no symlink at or above it, a
/// directory (a file for [`FIXED_FILES`]), and not a mount point. The
/// lists hold every component at or below a role root, so none of them is
/// a mount point; above the roots (`/var`, `/run`, …) only symlinks are
/// refused. Run by install-service and by uninstall before any step.
///
/// # Errors
/// The first such path, or an unreadable mount table.
pub fn check_fixed_paths(probe: &dyn Probe) -> Result<(), String> {
    let mounts = match probe.read(Path::new(MOUNTINFO)) {
        Ok(text) => mount_points(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{SCOPE}: cannot read {MOUNTINFO}: {e}")),
    };
    let dirs = VOTER_DIRS.iter().chain(&AGENT_DIRS).map(|p| (*p, true));
    for (fixed, want_dir) in dirs.chain(FIXED_FILES.iter().map(|p| (*p, false))) {
        let fixed = Path::new(fixed);
        for p in fixed.ancestors() {
            if probe.meta(p).is_some_and(|m| m.symlink) {
                return Err(format!(
                    "{SCOPE}: {} is a symlink (on the way to {}): uninstall removes one role's \
                     fixed paths; use real directories",
                    p.display(),
                    fixed.display()
                ));
            }
        }
        let Some(m) = probe.meta(fixed) else {
            continue;
        };
        if m.dir != want_dir {
            return Err(format!(
                "{SCOPE}: {} is not a {}",
                fixed.display(),
                if want_dir {
                    "directory"
                } else {
                    "regular file"
                }
            ));
        }
        let other_dev = fixed
            .parent()
            .and_then(|parent| probe.meta(parent))
            .is_some_and(|pm| pm.dev != m.dev);
        if other_dev || mounts.iter().any(|mp| mp == fixed) {
            return Err(format!(
                "{SCOPE}: {} is a mount point (a bind mount or another filesystem): uninstall \
                 could reach the mounted tree's other names; unmount it and use a plain \
                 directory",
                fixed.display()
            ));
        }
    }
    Ok(())
}

/// Where a voter records the effective argv it started with: `<pid>
/// <sha256>` ([`record_server_argv`]); `/run`, so a reboot clears it.
pub const SERVER_ARGV_RECORD: &str = "/run/rustkube/server.argv-sha256";

/// The SHA-256 (hex) of `argv`, words NUL-separated: a digest, never the
/// words (a configuration may hold a cluster token).
#[must_use]
pub fn argv_digest(argv: &[String]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, argv.join("\0").as_bytes());
    d.as_ref()
        .iter()
        .flat_map(|b| [b >> 4, b & 0xf])
        .map(|n| char::from_digit(u32::from(n), 16).unwrap_or('0'))
        .collect()
}

/// R4-4: a voter (a server with `disable-agent`, or an HA voter) started
/// as root records its effective argv (`args`: `server …`, configuration
/// file flags expanded as the server expands them) in
/// [`SERVER_ARGV_RECORD`], so install-service can tell what the RUNNING
/// voter runs with ([`live_server_matches`]). Best effort: a voter that
/// cannot write it is simply refused as "restart it first" later.
pub fn record_server_argv(args: &[String]) {
    use rustkube_server_single::cli::parse_args_with_config_env;
    use rustkube_server_single::config_file::{DEFAULT_CONFIG_PATH, with_config_args};
    if !rustix::process::geteuid().is_root() || args.first().map(String::as_str) != Some("server") {
        return;
    }
    let env = std::env::var("RUSTKUBE_CONFIG").ok();
    let voter = match parse_args_with_config_env(args, env.as_deref()) {
        Ok(Command::RunSingleNode(cfg)) => cfg.disable_agent,
        Ok(Command::RunHaVoter(_)) => true,
        _ => false,
    };
    let rest = args.get(1..).unwrap_or_default().to_vec();
    let Ok(argv) = with_config_args(rest, env.as_deref(), Path::new(DEFAULT_CONFIG_PATH)) else {
        return;
    };
    let dir = Path::new(VOTER_RUN_DIR);
    if !voter || std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let tmp = dir.join(".server.argv-sha256.tmp");
    let line = format!("{} {}\n", std::process::id(), argv_digest(&argv));
    if std::fs::write(&tmp, line).is_ok() {
        drop(std::fs::rename(&tmp, SERVER_ARGV_RECORD));
    }
}

/// R4-4: the running voter `unit` runs `argv` (its effective argv from its
/// files now): its record ([`record_server_argv`]) names its main process
/// and `argv`'s digest. Never file times.
///
/// # Errors
/// It runs something else, or that cannot be established: restart it.
pub fn live_server_matches(
    unit: &UnitState,
    argv: &[String],
    probe: &dyn Probe,
) -> Result<(), String> {
    if !unit.active {
        return Ok(());
    }
    let n = &unit.name;
    let restart = format!("restart {n} first (`systemctl restart {n}`), then run this again");
    let record = probe.read(Path::new(SERVER_ARGV_RECORD)).ok();
    let Some((pid, digest)) = record.as_deref().and_then(|t| t.trim().split_once(' ')) else {
        return Err(format!(
            "{n} is running, but what it runs with cannot be established (no \
             {SERVER_ARGV_RECORD} from its start): {restart}"
        ));
    };
    if unit.main_pid.map(|p| p.to_string()).as_deref() != Some(pid) || digest != argv_digest(argv) {
        return Err(format!(
            "{n} is running with other settings than its unit, env file and configuration now \
             give (they changed since it started): {restart}"
        ));
    }
    Ok(())
}

/// R4-4: the running agent `unit` runs `args` (its argv after `agent` from
/// its files now), from its live `/proc/<pid>/cmdline`.
///
/// # Errors
/// It runs other arguments, or they cannot be read: restart it.
pub fn live_agent_matches(
    unit: &UnitState,
    args: &[String],
    probe: &dyn Probe,
) -> Result<(), String> {
    if !unit.active {
        return Ok(());
    }
    let n = &unit.name;
    let restart = format!("restart {n} first (`systemctl restart {n}`), then run this again");
    let live = unit
        .main_pid
        .and_then(|p| probe.cmdline(p))
        .ok_or_else(|| format!("{n} is running but its command line cannot be read: {restart}"))?;
    let running = live
        .iter()
        .position(|w| w == "agent")
        .and_then(|i| live.get(i + 1..));
    if running != Some(args) {
        return Err(format!(
            "{n} is running with other arguments than its unit and {AGENT_ENV_FILE} now give \
             (they changed since it started): {restart}"
        ));
    }
    Ok(())
}

/// A running voter shows no node of its own: no runtime socket at
/// [`VOTER_RUNTIME_SOCKET`] and no process under its managed runtime
/// cgroup parent. When the running agent runtime `rt` is the one there (an
/// rc16-layout `rustkube-agent-rt` on [`VOTER_RUN_DIR`] or the voter's
/// cgroup parent), the refusal names it and how to stop it instead.
///
/// # Errors
/// Evidence of a node.
pub fn voter_runs_no_node(
    server: &UnitState,
    rt: Option<&UnitState>,
    probe: &dyn Probe,
) -> Result<(), String> {
    if !server.active {
        return Ok(());
    }
    let events = Path::new(VOTER_CGROUP_PARENT).join("cgroup.events");
    let populated = probe
        .read(&events)
        .is_ok_and(|t| t.lines().any(|l| l.trim() == "populated 1"));
    if probe.meta(Path::new(VOTER_RUNTIME_SOCKET)).is_some() || populated {
        if let Some(rt) = rt.filter(|r| legacy_rt_on_voter_paths(r, probe)) {
            let unit = rt.name.trim_end_matches(".service");
            return Err(format!(
                "{SCOPE}: an rc16-layout runtime ({unit}) is running on the voter's paths \
                 ({VOTER_RUN_DIR}, {VOTER_CGROUP_PARENT}); stop it with `systemctl stop \
                 {unit}` (this node's pods stop) and re-run"
            ));
        }
        return Err(format!(
            "{SCOPE}: the running {} runs (or left running) a node of its own ({} or processes \
             under /sys/fs/cgroup/rustkube): restart it with `disable-agent: true` first",
            server.name, VOTER_RUNTIME_SOCKET
        ));
    }
    Ok(())
}

/// Whether the running agent runtime `rt` (its live arguments, else its
/// unit file's) uses the voter's run dir or cgroup parent: the rc16 layout.
fn legacy_rt_on_voter_paths(rt: &UnitState, probe: &dyn Probe) -> bool {
    let words = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    let args = rt
        .main_pid
        .and_then(|p| probe.cmdline(p))
        .and_then(|w| rt_args_of(&w))
        .or_else(|| {
            let text = probe.read(rt.fragment.as_deref()?).ok()?;
            let exec = text.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
            rt_args_of(&words(exec))
        });
    rt.active
        && args
            .and_then(|a| {
                rustkube_rt::rt::RtConfig::parse(a.into_iter().map(Into::into).collect(), 1).ok()
            })
            .is_some_and(|c| {
                c.run_dir == Path::new(VOTER_RUN_DIR)
                    || c.cgroup_parent == Path::new(VOTER_CGROUP_PARENT)
            })
}

#[cfg(test)]
mod tests;
