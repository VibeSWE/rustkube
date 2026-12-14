//! F-324 r4 (rc17 scope): a voter and a worker share ONE host only in the
//! fixed default layout, and only on the host-gw pod network.
//!
//! * the voter: data `/var/lib/rustkube` with its default PKI
//!   (`/var/lib/rustkube/pki`), Raft TLS dir and runtime socket
//!   (`/run/rustkube/rt.sock`), and no other path setting inside the
//!   agent's trees;
//! * the agent: data `/var/lib/rustkube-agent`, `/etc/rustkube/agent`,
//!   `/run/rustkube-agent`, runtime socket `/run/rustkube-agent/rt.sock`
//!   and cgroup parent `/sys/fs/cgroup/rustkube-agent`, and no other path
//!   setting inside the voter's trees;
//! * both roles' units only in `/etc/systemd/system`: no `rustkube*.service`
//!   in another unit directory (a `/run` copy would shadow it), no
//!   `rustkube*.service.d` drop-in anywhere, and no generic (`service.d`)
//!   drop-in that changes the command or the environment;
//! * none of the roots ([`ROOTS`]) nor any directory above them is a
//!   symlink, and no root is a mount point (its `st_dev` differs from its
//!   parent's): uninstall removes one role's trees by path, so every path
//!   must name what it seems to;
//! * an explicit `pod-network-backend: host-gw` in the voter's
//!   configuration AND `--pod-network-backend host-gw` in the agent's
//!   `RUSTKUBE_AGENT_ARGS`: an explicit agent backend is kept over the
//!   control plane's published or cached one
//!   ([`crate::agent::cluster_settings::apply_overlay`]);
//! * a running role runs what its files say: no unit, env or config file
//!   of it changed after its process started ([`not_drifted`]), and a
//!   running voter shows no node of its own ([`voter_runs_no_node`]).
//!
//! Anything else on a dual-role host is refused, in both install orders,
//! before anything is written; single-role hosts are not affected. The
//! checks read the host through [`Probe`] ([`Host`] in production).

use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use rustkube_server_single::cli::Command;
use rustkube_server_single::pod_overlay::PodNetworkBackend;

use crate::hostroles::UnitState;
use crate::service::{
    AGENT_CGROUP_PARENT, AGENT_DATA_DIR, AGENT_ENV_FILE, AGENT_ETC_DIR, AGENT_RUN_DIR,
    DEFAULT_UNIT_DIR, ETC_DIR,
};

/// The voter's data root.
pub const VOTER_DATA_DIR: &str = rustkube_server_single::config::DEFAULT_DATA_DIR;
/// The voter's PKI (and Raft TLS) directory.
pub const VOTER_PKI_DIR: &str = "/var/lib/rustkube/pki";
/// The voter's runtime socket (it runs no runtime: only the default).
pub const VOTER_RUNTIME_SOCKET: &str = rustkube_server_single::config::DEFAULT_RUNTIME_SOCKET;
/// The voter's run dir.
pub const VOTER_RUN_DIR: &str = "/run/rustkube";
/// The agent's runtime socket.
pub const AGENT_RUNTIME_SOCKET: &str = "/run/rustkube-agent/rt.sock";
/// Every root of the two roles: no symlink at or above them, no mount
/// point at them.
pub const ROOTS: [&str; 6] = [
    VOTER_DATA_DIR,
    AGENT_DATA_DIR,
    ETC_DIR,
    AGENT_ETC_DIR,
    VOTER_RUN_DIR,
    AGENT_RUN_DIR,
];
/// The voter's trees (`/etc/rustkube` minus [`AGENT_ETC_DIR`]): no agent
/// path setting may name anything inside them.
const VOTER_TREES: [&str; 4] = [
    VOTER_DATA_DIR,
    VOTER_RUN_DIR,
    ETC_DIR,
    "/sys/fs/cgroup/rustkube",
];
/// The agent's trees: no voter path setting may name anything inside them.
const AGENT_TREES: [&str; 4] = [
    AGENT_DATA_DIR,
    AGENT_RUN_DIR,
    AGENT_ETC_DIR,
    AGENT_CGROUP_PARENT,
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
/// `/proc` reports process start times in these clock ticks (`USER_HZ`).
const USER_HZ: u64 = 100;

/// What [`Probe::meta`] reports (`lstat`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Meta {
    /// A symlink.
    pub symlink: bool,
    /// `st_dev`.
    pub dev: u64,
    /// `st_mtime` (seconds).
    pub mtime: i64,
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
    /// When process `pid` started (Unix seconds).
    fn started(&self, pid: u32) -> Option<i64>;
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
            dev: m.dev(),
            mtime: m.mtime(),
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

    fn started(&self, pid: u32) -> Option<i64> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let boot = std::fs::read_to_string("/proc/stat").ok()?;
        process_start(&stat, &boot)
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

/// A process's start (Unix seconds) from its `/proc/PID/stat` and
/// `/proc/stat` (`btime`).
#[must_use]
pub fn process_start(stat: &str, proc_stat: &str) -> Option<i64> {
    // Field 22 (`starttime`); the fields after `comm`'s `)` start at 3.
    let after = stat.get(stat.rfind(')')? + 1..)?;
    let ticks: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    let btime: u64 = proc_stat
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    i64::try_from(btime + ticks / USER_HZ).ok()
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

/// The voter's layout is the default one (and, `with_backend`, it names
/// host-gw explicitly).
///
/// # Errors
/// The first difference, with what to do.
pub fn check_server(s: &ServerLayout, with_backend: bool) -> Result<(), String> {
    let wrong = |what: &str, got: &Path, want: &str| {
        Err(format!(
            "{SCOPE}: the server's {what} is {}, not {want}. Use the default (remove it from \
             the server's configuration), or keep the roles on separate hosts",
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

/// The agent's layout is the default one (and, `with_backend`, it names
/// host-gw explicitly).
///
/// # Errors
/// The first difference, with what to do.
pub fn check_agent(a: &AgentLayout, with_backend: bool) -> Result<(), String> {
    let wrong = |what: &str, got: &Path, want: &str| {
        Err(format!(
            "{SCOPE}: the agent's {what} is {}, not {want}. Install it without --data-dir and \
             keep RUSTKUBE_AGENT_ARGS ({AGENT_ENV_FILE}) free of path flags, or keep the roles \
             on separate hosts",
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

/// No root ([`ROOTS`]) nor any directory above it is a symlink, and no
/// root is a mount point.
///
/// # Errors
/// The first such path.
pub fn check_roots(probe: &dyn Probe) -> Result<(), String> {
    roots_are_plain(&ROOTS.map(Path::new), probe)
}

/// [`check_roots`] for `roots`. A mount point is a root on another device
/// than its parent, or (a bind mount from the same filesystem keeps the
/// device) one listed in `/proc/self/mountinfo`.
///
/// # Errors
/// The first symlink or mount point, or an unreadable mount table.
pub fn roots_are_plain(roots: &[&Path], probe: &dyn Probe) -> Result<(), String> {
    let mounts = match probe.read(Path::new(MOUNTINFO)) {
        Ok(text) => mount_points(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{SCOPE}: cannot read {MOUNTINFO}: {e}")),
    };
    for &root in roots {
        for p in root.ancestors() {
            if probe.meta(p).is_some_and(|m| m.symlink) {
                return Err(format!(
                    "{SCOPE}: {} is a symlink (on the way to {}): uninstall removes one role's \
                     trees by path; use real directories",
                    p.display(),
                    root.display()
                ));
            }
        }
        let Some(m) = probe.meta(root) else {
            continue;
        };
        let other_dev = root
            .parent()
            .and_then(|parent| probe.meta(parent))
            .is_some_and(|pm| pm.dev != m.dev);
        if other_dev || mounts.iter().any(|mp| mp == root) {
            return Err(format!(
                "{SCOPE}: {} is a mount point (a bind mount or another filesystem): uninstall \
                 could reach the mounted tree's other names; unmount it and use a plain \
                 directory",
                root.display()
            ));
        }
    }
    Ok(())
}

/// The mount table [`roots_are_plain`] reads.
pub const MOUNTINFO: &str = "/proc/self/mountinfo";

/// The mount points (field 5) of a `mountinfo` table, `\NNN` octal escapes
/// decoded.
#[must_use]
pub fn mount_points(mountinfo: &str) -> Vec<PathBuf> {
    mountinfo
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(|field| {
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
        })
        .collect()
}

/// The running `unit` runs what `files` say: none changed after its main
/// process started.
///
/// # Errors
/// A file changed since, or a running unit whose start cannot be told.
pub fn not_drifted(unit: &UnitState, files: &[PathBuf], probe: &dyn Probe) -> Result<(), String> {
    if !unit.active {
        return Ok(());
    }
    let started = unit
        .main_pid
        .and_then(|pid| probe.started(pid))
        .ok_or_else(|| {
            format!(
                "{} is running but its main process' start time cannot be read: restart or stop it \
             first",
                unit.name
            )
        })?;
    if let Some(f) = files
        .iter()
        .find(|f| probe.meta(f).is_some_and(|m| m.mtime > started))
    {
        return Err(format!(
            "{} changed after {} started, so the running {} may not run what its files say: \
             restart it (`systemctl restart {}`) or revert the change first",
            f.display(),
            unit.name,
            unit.name,
            unit.name
        ));
    }
    Ok(())
}

/// A running voter shows no node of its own: no runtime socket at
/// [`VOTER_RUNTIME_SOCKET`] and no process under its managed runtime
/// cgroup parent.
///
/// # Errors
/// Evidence of a node.
pub fn voter_runs_no_node(server: &UnitState, probe: &dyn Probe) -> Result<(), String> {
    if !server.active {
        return Ok(());
    }
    let events = Path::new("/sys/fs/cgroup/rustkube/cgroup.events");
    let populated = probe
        .read(events)
        .is_ok_and(|t| t.lines().any(|l| l.trim() == "populated 1"));
    if probe.meta(Path::new(VOTER_RUNTIME_SOCKET)).is_some() || populated {
        return Err(format!(
            "{SCOPE}: the running {} runs (or left running) a node of its own ({} or processes \
             under /sys/fs/cgroup/rustkube): restart it with `disable-agent: true` first",
            server.name, VOTER_RUNTIME_SOCKET
        ));
    }
    Ok(())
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

#[cfg(test)]
mod tests;
