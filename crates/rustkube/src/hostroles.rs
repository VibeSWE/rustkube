//! What the RustKube units on this host actually run: the roles
//! `install-service` and `uninstall` act on are read from systemd and the
//! units' own environment, never guessed from one directory or from the
//! caller's environment.
//!
//! * [`query_units`] / [`discover`] (A2-6): the loaded units from systemd
//!   (`LoadState`, `ActiveState`, `FragmentPath`, `DropInPaths`,
//!   `ControlGroup`), in whatever search directory they live. A unit that is
//!   active (or loaded) while its unit file cannot be read is an error:
//!   callers fail closed instead of treating that role as absent.
//! * [`unit_settings`] + [`unit_env`] (A2-5): the `[Service]` `ExecStart=`,
//!   `Environment=` and `EnvironmentFile=` of the unit file and its drop-ins,
//!   and the environment they give the service (an unreadable required env
//!   file is an error).
//! * [`server_facts`] (A2-5): the server configuration that unit runs with
//!   (its argv plus `RUSTKUBE_CONFIG` from ITS environment, through
//!   [`rustkube_server_single::cli::parse_args_with_config_env`]); a config
//!   that does not parse is an error, never "assume the default".
//! * [`agent_facts`] (A2-12): the agent's data root, env files and pod
//!   network backend from the agent unit's literal argv plus its expanded
//!   `$RUSTKUBE_AGENT_ARGS`, through the real [`crate::agent::parse_args`].
//!   `rustkube uninstall` (and F-322's CNI cleanup) take the agent's env and
//!   data root from here.
//! * [`check_disjoint`] (A2-2): the two roles' state roots must neither be
//!   equal nor nested, also through symlinks or bind mounts (compared by
//!   device and inode).
//!
//! Plain words only: unit lines and `$VAR` values are split on whitespace,
//! and systemd's quoting and escapes are NOT modelled. `install-service`
//! writes nothing else (every path it is given must be one plain word), and
//! a hand-edited unit or env file whose `ExecStart=` words (literal or
//! expanded) carry a quote, a backslash or `$` is refused ([`exec_args`]):
//! callers fail closed rather than guess how systemd would split them.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use rustkube_server_single::pod_overlay::PodNetworkBackend;

use crate::service::{AGENT_RT_UNIT, AGENT_UNIT, ALL_UNITS, SERVER_UNIT};

/// One RustKube unit as systemd (or, without systemd, the unit directory)
/// knows it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UnitState {
    /// `rustkube.service`, …
    pub name: String,
    /// `LoadState=loaded`.
    pub loaded: bool,
    /// The raw `LoadState` (`loaded`, `not-found`, `bad-setting`, `error`,
    /// `masked`, …; empty when unknown).
    pub load_state: String,
    /// Processes may run: `ActiveState` is anything but `inactive` or
    /// `failed` (`active`, `activating`, `reloading`, `deactivating`,
    /// `refreshing`, `maintenance` …), or `MainPID` is not 0 (F-324 R8-1:
    /// a main process is evidence whatever the load state).
    pub active: bool,
    /// F-324 R7-3 (U2): the raw `ActiveState`.
    pub active_state: String,
    /// F-324 R7-3 (U2): the raw `SubState`.
    pub sub_state: String,
    /// `FragmentPath` (`None`: empty).
    pub fragment: Option<PathBuf>,
    /// `DropInPaths`, in order.
    pub dropins: Vec<PathBuf>,
    /// `ControlGroup` as a `/sys/fs/cgroup/…` path (`None`: empty).
    pub cgroup: Option<PathBuf>,
    /// `MainPID` (`None`: 0, no main process).
    pub main_pid: Option<u32>,
}

impl UnitState {
    /// `true` when the unit is part of this host's configuration (loaded
    /// from a file) or has processes.
    #[must_use]
    pub fn present(&self) -> bool {
        self.active || (self.loaded && self.fragment.is_some())
    }

    /// F-324 R6-1: any sign that this unit is installed or was installed
    /// here, whatever its state: it has processes, a unit file, or a load
    /// state other than `not-found` (`bad-setting`, `error`, `masked` …).
    #[must_use]
    pub fn evidenced(&self) -> bool {
        self.active
            || self.fragment.is_some()
            || !matches!(self.load_state.as_str(), "" | "not-found")
    }
}

/// F-324 R6-1 / R7-1 (U1): every sign of an installed role, read before
/// any configuration, for install and uninstall alike: a unit in any load
/// or active state ([`UnitState::evidenced`]) or its unit file in the fixed
/// unit dir; and each role's fixed data root. Uninstall counts both kinds
/// ([`RoleEvidence::server`], [`RoleEvidence::agent`]); install counts the
/// units only, so a reinstall after a deliberate removal that kept the data
/// still works.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RoleEvidence {
    /// [`SERVER_UNIT`] is evidenced.
    pub server_unit: bool,
    /// [`AGENT_UNIT`] is evidenced.
    pub agent_unit: bool,
    /// [`AGENT_RT_UNIT`] is evidenced.
    pub rt_unit: bool,
    /// The voter's fixed data root exists.
    pub server_data: bool,
    /// The agent's fixed data root exists.
    pub agent_data: bool,
}

impl RoleEvidence {
    /// The evidence of unit `name` (`false` for a unit of no role).
    #[must_use]
    pub fn unit(&self, name: &str) -> bool {
        match name {
            SERVER_UNIT => self.server_unit,
            AGENT_UNIT => self.agent_unit,
            AGENT_RT_UNIT => self.rt_unit,
            _ => false,
        }
    }

    /// Any sign of the server role.
    #[must_use]
    pub fn server(&self) -> bool {
        self.server_unit || self.server_data
    }

    /// Any sign of the agent role.
    #[must_use]
    pub fn agent(&self) -> bool {
        self.agent_unit || self.rt_unit || self.agent_data
    }
}

/// [`RoleEvidence`] from `units` (systemd's raw states, `None` when the
/// query failed) and `probe`'s view of the fixed paths.
#[must_use]
pub fn role_evidence(
    units: Option<&[UnitState]>,
    probe: &dyn crate::colocation::Probe,
) -> RoleEvidence {
    let unit = |name: &str| {
        units.is_some_and(|us| us.iter().any(|u| u.name == name && u.evidenced()))
            || probe
                .meta(&Path::new(crate::service::DEFAULT_UNIT_DIR).join(name))
                .is_some()
    };
    let root = |dir: &str| probe.meta(Path::new(dir)).is_some();
    RoleEvidence {
        server_unit: unit(SERVER_UNIT),
        agent_unit: unit(AGENT_UNIT),
        rt_unit: unit(AGENT_RT_UNIT),
        server_data: root(crate::colocation::VOTER_DATA_DIR),
        agent_data: root(crate::service::AGENT_DATA_DIR),
    }
}

/// A runtime mask can outlive an interrupted uninstall. Never infer
/// which invocation owns a pre-existing mask or remove it on retry.
///
/// # Errors
/// Any role was masked before this install or uninstall began.
pub fn reject_masks(units: &[UnitState]) -> Result<(), String> {
    if let Some(u) = units.iter().find(|u| u.load_state == "masked") {
        return Err(format!(
            "{} is masked: nothing was changed. Inspect {} and the unit's FragmentPath. \
             After resolving any pending removal, a reboot clears runtime masks. \
             Preserve masks set by others and consult their owner before retrying",
            u.name,
            crate::quiesce::MASK_DIR
        ));
    }
    Ok(())
}

/// The `systemctl show` properties [`parse_show`] reads.
pub const SHOW_PROPERTIES: &str =
    "Id,LoadState,ActiveState,SubState,FragmentPath,DropInPaths,ControlGroup,MainPID";

/// Parses `systemctl show -p` [`SHOW_PROPERTIES`] output for `names` (one
/// block per unit, blank-line separated, in the order asked).
#[must_use]
pub fn parse_show(text: &str, names: &[&str]) -> Vec<UnitState> {
    let mut out = Vec::new();
    for (block, name) in text.split("\n\n").zip(names) {
        let mut u = UnitState {
            name: (*name).to_owned(),
            ..UnitState::default()
        };
        for line in block.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim();
            match k {
                "Id" if !v.is_empty() => u.name = v.to_owned(),
                "LoadState" => {
                    u.loaded = v == "loaded";
                    v.clone_into(&mut u.load_state);
                }
                "ActiveState" => v.clone_into(&mut u.active_state),
                "SubState" => v.clone_into(&mut u.sub_state),
                "FragmentPath" if !v.is_empty() => u.fragment = Some(PathBuf::from(v)),
                "DropInPaths" => u.dropins = v.split_whitespace().map(PathBuf::from).collect(),
                "ControlGroup" if v.starts_with('/') => {
                    u.cgroup = Some(PathBuf::from(format!("/sys/fs/cgroup{v}")));
                }
                "MainPID" => u.main_pid = v.parse().ok().filter(|p| *p != 0),
                _ => {}
            }
        }
        u.active =
            !matches!(u.active_state.as_str(), "" | "inactive" | "failed") || u.main_pid.is_some();
        out.push(u);
    }
    out
}

/// The properties every unit's block must carry for [`check_show`].
const SHOW_REQUIRED: [&str; 5] = ["Id", "LoadState", "ActiveState", "SubState", "MainPID"];

/// F-324 R8-1: [`parse_show`] for `names` after checking the raw response
/// for EVERY requested unit, before anything filters it: one block per
/// name, in order, each with the unit's own `Id` and a value for each of
/// `Id`, `LoadState`, `ActiveState`, `SubState` and a numeric `MainPID`.
/// A main process or a transitional state then counts as evidence even
/// without a loaded unit file ([`UnitState::active`]).
///
/// # Errors
/// An incomplete or inconsistent response (what is missing, for which
/// unit): a unit that cannot be read is never taken for absent.
pub fn check_show(text: &str, names: &[&str]) -> Result<Vec<UnitState>, String> {
    let blocks: Vec<&str> = text
        .split("\n\n")
        .filter(|b| !b.trim().is_empty())
        .collect();
    let incomplete = |why: String| {
        format!(
            "systemctl show gave an incomplete answer ({why}): the units' state is unknown, so \
             nothing was changed; rerun once systemd answers (`systemctl show -p \
             {SHOW_PROPERTIES} {}`)",
            names.join(" ")
        )
    };
    if blocks.len() != names.len() {
        return Err(incomplete(format!(
            "{} blocks for {} units",
            blocks.len(),
            names.len()
        )));
    }
    for (block, name) in blocks.iter().zip(names) {
        let get = |k: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                .map(str::trim)
        };
        for k in SHOW_REQUIRED {
            if get(k).is_none_or(str::is_empty) {
                return Err(incomplete(format!("{name}: no {k}")));
            }
        }
        if get("Id") != Some(*name) {
            return Err(incomplete(format!(
                "Id={} where {name} was asked",
                get("Id").unwrap_or_default()
            )));
        }
        if get("MainPID").and_then(|p| p.parse::<u32>().ok()).is_none() {
            return Err(incomplete(format!("{name}: MainPID is not a number")));
        }
    }
    Ok(parse_show(&blocks.join("\n\n"), names))
}

/// Every RustKube unit from systemd ([`check_show`]: every unit's answer
/// complete).
///
/// # Errors
/// `systemctl` failed, or its answer is incomplete.
pub fn query_units() -> Result<Vec<UnitState>, String> {
    query_named(&ALL_UNITS)
}

/// F-324 R9-2: the checked manager answer ([`check_show`]) for `names`
/// (an uninstall's quiescence proof asks for the units it removes).
///
/// # Errors
/// `systemctl` failed, or its answer is incomplete.
pub fn query_named(names: &[&str]) -> Result<Vec<UnitState>, String> {
    let o = Command::new("systemctl")
        .args(["show", "--no-pager", "-p", SHOW_PROPERTIES])
        .args(names)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("systemctl show: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "systemctl show {}: {}",
            names.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    check_show(&String::from_utf8_lossy(&o.stdout), names)
}

/// The RustKube units of `unit_dir` (no systemd: files only, never active).
#[must_use]
pub fn file_units(unit_dir: &Path) -> Vec<UnitState> {
    ALL_UNITS
        .iter()
        .map(|n| {
            let f = unit_dir.join(n);
            let exists = f.symlink_metadata().is_ok();
            UnitState {
                name: (*n).to_owned(),
                loaded: exists,
                load_state: if exists { "loaded" } else { "not-found" }.to_owned(),
                fragment: exists.then_some(f),
                ..UnitState::default()
            }
        })
        .collect()
}

/// The installed roles: their units and settings.
#[derive(Clone, Debug, Default)]
pub struct Roles {
    /// Every RustKube unit (present or not).
    pub units: Vec<UnitState>,
    /// The server unit's settings, when it is present.
    pub server: Option<UnitSettings>,
    /// The agent unit's settings, when it is present.
    pub agent: Option<UnitSettings>,
    /// The agent runtime unit is present.
    pub agent_rt: bool,
    /// Effective runtime settings from the same fragment and drop-ins.
    pub runtime: Option<UnitSettings>,
    /// F-324 R9-9: each present unit's unit file text as [`discover`]
    /// read it (through its checked `read`), by unit name: reused, never
    /// read again.
    pub fragments: BTreeMap<String, String>,
}

impl Roles {
    /// The unit `name`, if present.
    #[must_use]
    pub fn unit(&self, name: &str) -> Option<&UnitState> {
        self.units.iter().find(|u| u.name == name && u.present())
    }

    /// `true` when any agent unit is present.
    #[must_use]
    pub fn has_agent(&self) -> bool {
        self.agent.is_some() || self.agent_rt
    }
}

/// [`Roles`] from `units` ([`query_units`] or [`file_units`]); `read` reads
/// a unit file.
///
/// # Errors
/// A present unit whose unit file is unknown or unreadable (A2-6: an
/// active role that cannot be resolved is never treated as absent).
pub fn discover(
    units: Vec<UnitState>,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
) -> Result<Roles, String> {
    let mut roles = Roles::default();
    for u in units.iter().filter(|u| u.present()) {
        let Some(fragment) = &u.fragment else {
            return Err(format!(
                "{} is {} but systemd knows no unit file for it: stop it (`systemctl stop {}`) \
                 or restore its unit file first",
                u.name,
                if u.active {
                    "running (or has a main process)"
                } else {
                    "loaded"
                },
                u.name
            ));
        };
        let mut texts = Vec::new();
        for f in core::iter::once(fragment).chain(&u.dropins) {
            texts.push(read(f).map_err(|e| {
                format!("{}: cannot read its unit file {}: {e}", u.name, f.display())
            })?);
        }
        let settings = unit_settings(&texts);
        if let Some(t) = texts.first() {
            roles.fragments.insert(u.name.clone(), t.clone());
        }
        match u.name.as_str() {
            SERVER_UNIT => roles.server = Some(settings),
            AGENT_UNIT => roles.agent = Some(settings),
            AGENT_RT_UNIT => {
                roles.agent_rt = true;
                roles.runtime = Some(settings);
            }
            _ => {}
        }
    }
    roles.units = units;
    Ok(roles)
}

/// The `[Service]` settings of a unit file plus drop-ins, in order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UnitSettings {
    /// The last `ExecStart=` (an empty assignment resets it).
    pub exec_start: Option<String>,
    /// `EnvironmentFile=` paths, with `true` for the optional `-` form.
    pub env_files: Vec<(PathBuf, bool)>,
    /// `Environment=` assignments, in order.
    pub environment: Vec<(String, String)>,
}

/// Parses `texts` (unit file, then drop-ins).
#[must_use]
pub fn unit_settings(texts: &[String]) -> UnitSettings {
    let mut s = UnitSettings::default();
    for text in texts {
        let mut service = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                service = line == "[Service]";
                continue;
            }
            if !service || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim();
            match k.trim() {
                "ExecStart" => s.exec_start = (!v.is_empty()).then(|| v.to_owned()),
                "EnvironmentFile" if v.is_empty() => s.env_files.clear(),
                "EnvironmentFile" => match v.strip_prefix('-') {
                    Some(p) => s.env_files.push((PathBuf::from(p), true)),
                    None => s.env_files.push((PathBuf::from(v), false)),
                },
                "Environment" if v.is_empty() => s.environment.clear(),
                "Environment" => {
                    for w in v.split_whitespace() {
                        if let Some((k, v)) = unquote(w).split_once('=') {
                            s.environment.push((k.to_owned(), v.to_owned()));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    s
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
        .unwrap_or(s)
}

/// The environment `settings` give the service: `Environment=` first,
/// then every `EnvironmentFile=` in order (systemd: files override).
///
/// # Errors
/// A required env file that does not exist, or any env file that exists
/// but cannot be read (A2-5: never "assume it is empty").
pub fn unit_env(
    settings: &UnitSettings,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut env: BTreeMap<String, String> = settings.environment.iter().cloned().collect();
    for (path, optional) in &settings.env_files {
        let text = match read(path) {
            Ok(t) => t,
            Err(e) if *optional && e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("environment file {}: {e}", path.display())),
        };
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                env.insert(k.trim().to_owned(), unquote(v.trim()).to_owned());
            }
        }
    }
    Ok(env)
}

/// The words of an `ExecStart=` after the binary and `subcommand`, with
/// `$VAR` words expanded from `env` (split on whitespace, as systemd does
/// for an unbraced `$VAR` word).
///
/// # Errors
/// Not `<bin> <subcommand> …`, or a word systemd would expand in a way not
/// modelled here (`${…}`, `%` specifiers, `$` inside a word, quoting), also
/// inside an expanded `$VAR` (quotes, backslashes, `$`).
pub fn exec_args(
    exec: &str,
    subcommand: &str,
    env: &BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    let exec = exec.trim_start_matches(['-', '@', ':', '+', '!']);
    let mut words = exec.split_whitespace();
    let _bin = words.next();
    if words.next() != Some(subcommand) {
        return Err(format!(
            "its ExecStart= does not run `rustkube {subcommand}`: {exec:?}"
        ));
    }
    let mut out = Vec::new();
    for w in words {
        if let Some(var) = w.strip_prefix('$') {
            if var.is_empty() || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(format!(
                    "its ExecStart= has an expansion {w:?} uninstall cannot follow"
                ));
            }
            for word in env.get(var).into_iter().flat_map(|v| v.split_whitespace()) {
                if word.contains(['$', '"', '\'', '\\']) {
                    return Err(format!(
                        "${var} has a word {word:?} with quoting, an escape or an expansion: \
                         RustKube reads unit words split on whitespace only; write plain words \
                         (no quotes, backslashes or `$`)"
                    ));
                }
                out.push(word.to_owned());
            }
        } else if w.contains(['$', '%', '"', '\'', '\\']) {
            return Err(format!(
                "its ExecStart= has a word {w:?} uninstall cannot follow"
            ));
        } else {
            out.push(w.to_owned());
        }
    }
    Ok(out)
}

/// What the installed (or about to be installed) server runs with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerFacts {
    /// `--data-dir`.
    pub data_dir: PathBuf,
    /// Every root holding server state (`--data-dir`, a separate
    /// `--pki-dir`).
    pub state_roots: Vec<PathBuf>,
    /// The server runs its own node (no `disable-agent`).
    pub runs_node: bool,
    /// A `disable-agent` voter that routes worker pod CIDRs on this host
    /// ([`rustkube_server_single::node_network::route_only_peer`]).
    pub route_only: bool,
    /// Its pod network backend.
    pub backend: PodNetworkBackend,
}

/// F-324 R8-3: what a server unit runs with, read ONCE: its argv (after
/// `server`) and its configuration file's path and text, read through
/// [`read_config`]. Both parsers ([`Self::command`], [`Self::argv`]) take
/// these checked bytes; nothing reopens the file by name.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerInput {
    /// The unit's words after `server` (its `--config` flags included).
    pub args: Vec<String>,
    /// The configuration file and its text (`None`: no file).
    pub config: Option<(PathBuf, String)>,
}

impl ServerInput {
    fn file(&self) -> Option<(&Path, &str)> {
        self.config.as_ref().map(|(p, t)| (p.as_path(), t.as_str()))
    }

    fn origin(&self) -> String {
        self.config.as_ref().map_or_else(
            || "no configuration file".to_owned(),
            |(p, _)| p.display().to_string(),
        )
    }

    /// The parsed server command.
    ///
    /// # Errors
    /// The configuration does not parse (A2-5: refused, never defaulted).
    pub fn command(&self) -> Result<rustkube_server_single::cli::Command, String> {
        rustkube_server_single::cli::parse_args_with_config_text(
            core::iter::once("server".to_owned()).chain(self.args.iter().cloned()),
            self.file(),
        )
        .map_err(|e| {
            format!(
                "{SERVER_UNIT}: its configuration ({}) does not parse: {e}",
                self.origin()
            )
        })
    }

    /// The effective argv (after `server`): the configuration's flags
    /// first, then the unit's own words.
    ///
    /// # Errors
    /// As [`Self::command`].
    pub fn argv(&self) -> Result<Vec<String>, String> {
        rustkube_server_single::config_file::with_config_text(self.args.clone(), self.file())
            .map_err(|e| {
                format!(
                    "{SERVER_UNIT}: its configuration ({}) does not parse: {e}",
                    self.origin()
                )
            })
    }
}

/// F-324 R8-3: the configuration file a server with argv `args` (after
/// `server`) and `RUSTKUBE_CONFIG` `env_config` reads, and its text, read
/// once through [`open_input`] (bounded, nonblocking, no symlink, FIFO or
/// mount): the last `--config`, else `RUSTKUBE_CONFIG`, else the default
/// path. `None`: no file named and the default is absent (a missing
/// optional default is not a refused input).
///
/// # Errors
/// A named file that is absent, or any file that is unsafe or unreadable.
pub fn read_config(
    args: &[String],
    env_config: Option<&str>,
) -> Result<Option<(PathBuf, String)>, String> {
    read_config_with(args, env_config, &read_file)
}

/// [`read_config`] with the reader given (`read`: [`read_file`] on a host).
///
/// # Errors
/// As [`read_config`].
pub fn read_config_with(
    args: &[String],
    env_config: Option<&str>,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
) -> Result<Option<(PathBuf, String)>, String> {
    let mut flag = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(v) = a.strip_prefix("--config=") {
            flag = Some(PathBuf::from(v));
        } else if a == "--config" {
            flag = Some(PathBuf::from(it.next().ok_or("--config has no value")?));
        }
    }
    let named = flag.or_else(|| env_config.filter(|v| !v.is_empty()).map(PathBuf::from));
    let path = named
        .clone()
        .unwrap_or_else(|| PathBuf::from(rustkube_server_single::config_file::DEFAULT_CONFIG_PATH));
    match read(&path) {
        Ok(text) => Ok(Some((path, text))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && named.is_none() => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("{}: does not exist", path.display()))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// [`ServerInput`] of a server unit with `settings` and environment `env`
/// (its argv plus `RUSTKUBE_CONFIG` from `env`).
///
/// # Errors
/// The unit's argv cannot be followed, or its configuration file is
/// absent (when named), unsafe or unreadable.
pub fn server_input(
    settings: &UnitSettings,
    env: &BTreeMap<String, String>,
) -> Result<ServerInput, String> {
    server_input_with(settings, env, &read_file)
}

/// Same checked configuration reader as the rest of role discovery.
/// Synthetic fixtures can supply their complete filesystem here.
pub(crate) fn server_input_with(
    settings: &UnitSettings,
    env: &BTreeMap<String, String>,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
) -> Result<ServerInput, String> {
    let exec = settings
        .exec_start
        .as_deref()
        .ok_or_else(|| format!("{SERVER_UNIT} has no ExecStart="))?;
    let args = exec_args(exec, "server", env).map_err(|e| format!("{SERVER_UNIT}: {e}"))?;
    let config = read_config_with(&args, env.get("RUSTKUBE_CONFIG").map(String::as_str), read)
        .map_err(|e| format!("{SERVER_UNIT}: its configuration {e}"))?;
    Ok(ServerInput { args, config })
}

/// The server command a server unit with `settings` and environment `env`
/// runs ([`server_input`], then [`ServerInput::command`]).
///
/// # Errors
/// As [`server_input`] and [`ServerInput::command`].
pub fn server_command(
    settings: &UnitSettings,
    env: &BTreeMap<String, String>,
) -> Result<rustkube_server_single::cli::Command, String> {
    server_input(settings, env)?.command()
}

/// The effective argv (after `server`) of a server unit with `settings`
/// and environment `env` ([`server_input`], then [`ServerInput::argv`]).
///
/// # Errors
/// As [`server_command`].
pub fn server_argv(
    settings: &UnitSettings,
    env: &BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    server_input(settings, env)?.argv()
}

/// F-324 R8-3: the server command with no unit (a lone `rustkube server`
/// with `RUSTKUBE_CONFIG` `env_config`): its configuration read once with
/// `read` ([`read_config_with`]).
///
/// # Errors
/// As [`read_config`] and [`ServerInput::command`].
pub fn default_server_command(
    env_config: Option<&str>,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
) -> Result<rustkube_server_single::cli::Command, String> {
    let config =
        read_config_with(&[], env_config, read).map_err(|e| format!("server configuration {e}"))?;
    ServerInput {
        args: Vec::new(),
        config,
    }
    .command()
}

/// [`ServerFacts`] of a parsed server command.
///
/// # Errors
/// `cmd` runs no server.
pub fn facts_of(cmd: &rustkube_server_single::cli::Command) -> Result<ServerFacts, String> {
    use rustkube_server_single::cli::Command as Cli;
    match cmd {
        Cli::RunSingleNode(cfg) | Cli::ResealEncryptionMarker(cfg) => {
            let mut state_roots = vec![cfg.data_dir.clone()];
            state_roots.extend(cfg.pki_dir.clone());
            Ok(ServerFacts {
                data_dir: cfg.data_dir.clone(),
                state_roots,
                runs_node: !cfg.disable_agent,
                route_only: rustkube_server_single::node_network::route_only_peer(cfg),
                backend: cfg.pod_overlay.backend,
            })
        }
        Cli::RunHaVoter(v) => {
            let mut state_roots = vec![v.data_dir.clone()];
            state_roots.extend(v.tls_dir.clone());
            Ok(ServerFacts {
                data_dir: v.data_dir.clone(),
                state_roots,
                runs_node: false,
                route_only: false,
                backend: PodNetworkBackend::HostGw,
            })
        }
        _ => Err(format!(
            "{SERVER_UNIT}: its ExecStart= does not run a server"
        )),
    }
}

/// [`ServerFacts`] of a server unit with `settings` and environment `env`
/// ([`server_command`] then [`facts_of`]).
///
/// # Errors
/// As [`server_command`].
pub fn server_facts(
    settings: &UnitSettings,
    env: &BTreeMap<String, String>,
) -> Result<ServerFacts, String> {
    facts_of(&server_command(settings, env)?)
}

/// What the installed agent runs with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentFacts {
    /// Its `--data-dir` (the state root uninstall removes).
    pub data_dir: PathBuf,
    /// Its env files (`EnvironmentFile=`), in order.
    pub env_files: Vec<PathBuf>,
    /// Its full argv after `agent` (literal words, `$RUSTKUBE_AGENT_ARGS`
    /// expanded in place).
    pub args: Vec<String>,
    /// A `--pod-network-backend` it was given (`None`: the control
    /// plane's, else host-gw).
    pub backend: Option<PodNetworkBackend>,
}

/// [`AgentFacts`] of an agent unit with `settings` and environment `env`.
///
/// # Errors
/// The argv cannot be followed or the real agent parser refuses it.
pub fn agent_facts(
    settings: &UnitSettings,
    env: &BTreeMap<String, String>,
) -> Result<AgentFacts, String> {
    let (cfg, args) = agent_config(settings, env)?;
    Ok(AgentFacts {
        data_dir: cfg.data_dir.clone(),
        env_files: settings.env_files.iter().map(|(p, _)| p.clone()).collect(),
        backend: cfg
            .pod_overlay_given
            .backend
            .then_some(cfg.pod_overlay.backend),
        args,
    })
}

/// The agent configuration (and argv after `agent`) an agent unit with
/// `settings` and environment `env` runs, from the real agent parser.
///
/// # Errors
/// As [`agent_facts`].
pub fn agent_config(
    settings: &UnitSettings,
    env: &BTreeMap<String, String>,
) -> Result<(crate::agent::AgentConfig, Vec<String>), String> {
    let exec = settings
        .exec_start
        .as_deref()
        .ok_or_else(|| format!("{AGENT_UNIT} has no ExecStart="))?;
    let args = exec_args(exec, "agent", env).map_err(|e| format!("{AGENT_UNIT}: {e}"))?;
    let cfg = match crate::agent::parse_args(&args) {
        Ok(crate::agent::AgentCommand::Run(cfg)) => cfg,
        Ok(_) => {
            return Err(format!(
                "{AGENT_UNIT}: its ExecStart= does not run an agent"
            ));
        }
        Err(e) => {
            return Err(format!(
                "{AGENT_UNIT}: `rustkube agent` refuses its argv: {e}"
            ));
        }
    };
    Ok((*cfg, args))
}

/// `p` with every existing prefix resolved through symlinks (the rest
/// appended lexically; `p` must be in normal form).
#[must_use]
pub fn resolve(p: &Path) -> PathBuf {
    let mut existing = p.to_path_buf();
    let mut rest = Vec::new();
    loop {
        if let Ok(c) = existing.canonicalize() {
            let mut out = c;
            out.extend(rest.iter().rev());
            return out;
        }
        match (
            existing.file_name().map(ToOwned::to_owned),
            existing.parent(),
        ) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                existing = parent.to_path_buf();
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// `(st_dev, st_ino)` of the deepest existing directory at or above `p`
/// and of each of its ancestors.
fn identities(p: &Path) -> Vec<(u64, u64)> {
    let mut ids = Vec::new();
    let mut cur = Some(p);
    while let Some(c) = cur {
        if let Ok(m) = std::fs::metadata(c) {
            ids.push((m.dev(), m.ino()));
        }
        cur = c.parent();
    }
    ids
}

/// `true` when the roots `a` and `b` are equal or one holds the other:
/// lexically after [`resolve`], or by device and inode (a bind mount or
/// another alias of the same directory).
#[must_use]
pub fn roots_overlap(a: &Path, b: &Path) -> bool {
    let (ra, rb) = (resolve(a), resolve(b));
    let normal = |p: &Path| {
        p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    };
    if normal(&ra) && normal(&rb) && (ra.starts_with(&rb) || rb.starts_with(&ra)) {
        return true;
    }
    let exists = |p: &Path| std::fs::metadata(p).is_ok();
    let (ia, ib) = (identities(a), identities(b));
    (exists(a) && ia.first().is_some_and(|x| ib.contains(x)))
        || (exists(b) && ib.first().is_some_and(|x| ia.contains(x)))
}

/// Checks that no root of `agent` overlaps one of `server` (A2-2).
///
/// # Errors
/// The first overlap, with what to do.
pub fn check_disjoint(agent: &[PathBuf], server: &[PathBuf]) -> Result<(), String> {
    for a in agent {
        for s in server {
            if roots_overlap(a, s) {
                return Err(format!(
                    "the agent's state root {} and the server's {} are the same directory or \
                     one holds the other: give each role its own, separate root \
                     (install-service --agent --data-dir DIR, the server's data-dir:)",
                    a.display(),
                    s.display()
                ));
            }
        }
    }
    Ok(())
}

/// Reads a file (the default `read` of [`discover`] / [`unit_env`]).
///
/// # Errors
/// As [`std::fs::read_to_string`].
pub fn read_file(p: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut s = String::new();
    open_input(p)?.take(INPUT_CAP).read_to_string(&mut s)?;
    Ok(s)
}

/// The largest unit, environment or configuration file read (U6).
pub const INPUT_CAP: u64 = 1 << 20;

/// F-324 R7-7 (U6): opens the input file `p` (a unit, environment or
/// configuration file) before anything reads it: its parent resolved from
/// `/` without symlinks (`openat2` `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`),
/// the file as one component with `RESOLVE_NO_XDEV` too (a bind-mounted
/// file is refused), `O_NOFOLLOW | O_NONBLOCK` (a FIFO never blocks), and
/// `fstat` must show a regular file of at most [`INPUT_CAP`] bytes.
///
/// # Errors
/// `NotFound` when absent; otherwise why it is not read (a symlink, a
/// mount, not a regular file, too large, or a kernel without `openat2`).
pub fn open_input(p: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, openat2};
    let not = |why: &str| std::io::Error::other(format!("{}: {why} (not read)", p.display()));
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else {
        return Err(not("not a file path"));
    };
    let Ok(rel) = parent.strip_prefix("/") else {
        return Err(not("not an absolute path"));
    };
    let rel = if rel.as_os_str().is_empty() {
        Path::new(".")
    } else {
        rel
    };
    let errno = |e: rustix::io::Errno| match e {
        rustix::io::Errno::NOENT => std::io::Error::from(std::io::ErrorKind::NotFound),
        rustix::io::Errno::LOOP => not("a symlink at or above it"),
        rustix::io::Errno::XDEV => not("a mount point"),
        e => not(&e.to_string()),
    };
    let slash = openat2(
        rustix::fs::CWD,
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::empty(),
    )
    .map_err(errno)?;
    let dir = openat2(
        &slash,
        rel,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .map_err(errno)?;
    let fd = openat2(
        &dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(errno)?;
    let st = rustix::fs::fstat(&fd).map_err(errno)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(not("not a regular file"));
    }
    if u64::try_from(st.st_size).unwrap_or(u64::MAX) > INPUT_CAP {
        return Err(not(&format!("larger than {INPUT_CAP} bytes")));
    }
    Ok(std::fs::File::from(fd))
}

#[cfg(test)]
mod tests;
