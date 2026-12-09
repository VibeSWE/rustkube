//! `rustkube uninstall [--dry-run] [--keep-data] [--bin PATH] [-o json]`:
//! removes everything a RustKube install put on this Linux host.
//!
//! The same command on every platform (the thin `rustkube-uninstall.sh`
//! only calls it). It works in three phases:
//!
//! 1. **scan** ([`scan::scan`], impure, read-only): unit files, mounts,
//!    cgroups, CNI attachments recorded in RustKube's own CNI journals,
//!    `rustkube_*` nf_tables tables, host-gw pod network routes (`proto
//!    82`), stray processes of the installed
//!    binary, and which install paths exist;
//! 2. **plan** ([`plan`], a pure function of [`Layout`], [`Scan`] and
//!    [`Options`]): the ordered [`Step`]s — `--dry-run` prints exactly this
//!    and stops;
//! 3. **execute** ([`exec::execute`]), best effort step by step, then a
//!    rescan: whatever a fresh plan would still remove is reported as left
//!    behind and the exit code is `1`.
//!
//! Order: stop + disable the units → stop every process still running the
//! binary (a detach-adopt server's unit stop leaves its anchor / rt and pods
//! running: this is uninstall's `--stop-runtime-on-exit`-equivalent full
//! stop) →
//! `cgroup.kill` the runtime cgroups (every pod and container) → CNI `DEL`
//! of every attachment RustKube's journals record (veth, IPAM lease,
//! iptables masquerade / hostport rules, by the plugins themselves) → sweep
//! the `portmap` hostport rules / `CNI-DN-*` chains still tagged
//! `dnat name: "rustkube"` (pods killed without a `DEL`; every iptables
//! backend) → unmount
//! everything below the data / run dirs **deepest first** (netns pins,
//! erofs / overlay / tmpfs, volume binds) → remove the cgroups deepest first
//! → delete leftover host interfaces the journals name → delete the
//! host-gw pod network routes (main table, `proto 82` only) → delete the
//! `rustkube_*` nf_tables tables (proxy, `inet rustkube_netpol`,
//! `ip rustkube_podnet` pod egress masquerade) → remove
//! the socket-LB bpffs pins → remove the run dir, data dirs and
//! `/etc/rustkube` → remove the unit files, `daemon-reload` → remove the
//! binary's aliases and the binary itself.
//!
//! **Never touched**, even if present (users migrating from K3s have both):
//! `/var/lib/rancher`, `/etc/rancher`, `/run/k3s`, `/var/lib/kubelet`,
//! `/var/lib/cni`, `/etc/cni`, `/opt/cni`, any unit other than RustKube's
//! own three, any interface the RustKube CNI journals do not name, any
//! route without RustKube's `proto 82`, any iptables rule not tagged with
//! RustKube's CNI network name (K3s / flannel's `cbr0` ones included), any
//! nf_tables table not named `rustkube_*`, and any cgroup outside a
//! `rustkube*`-named runtime cgroup parent (only its `rk-managed-*` children
//! otherwise). A directory is removed without crossing into another
//! filesystem, and never while anything is still mounted below it.
//!
//! **`--keep-data`** keeps the data dirs and `/etc/rustkube` (config, join
//! token), so a reinstall resumes the same cluster; mounts below the data
//! dirs are still unmounted and pods still stopped.

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::json;
use crate::service;

pub mod exec;
pub mod scan;

pub use scan::Scan;

/// Usage of `rustkube uninstall`.
pub const USAGE: &str = "\
usage: rustkube uninstall [--dry-run] [--keep-data] [--bin PATH] [-o json]

Stops and removes RustKube from this host (run as root): the systemd units,
every pod and container (cgroups, mounts, CNI interfaces and IPAM leases),
the rustkube_* nftables tables, socket-LB pins, /etc/rustkube, the data dirs
and the binary with its aliases. K3s files, units and interfaces are never
touched.

options:
  --dry-run       print what would be removed, change nothing
  --keep-data     keep the data dirs and /etc/rustkube (reinstall resumes the cluster)
  --bin PATH      the installed binary (default: /usr/local/bin/rustkube)
  -o json         one JSON object on stdout

exit codes: 0 removed (or dry run), 1 something was left behind, 2 usage,
4 refused (not root).
";

/// Exit code: refused (not root).
pub const EXIT_REFUSED: u8 = 4;

/// Names (other than `rustkube`) the binary may be linked under in its dir.
pub const BIN_ALIASES: [&str; 5] = [
    "rustkube-server-single",
    "rustkube-anchor",
    "rustkube-rt",
    "rustkube-launch",
    "rustkube-ctl",
];

/// The uninstall wrapper script `install.sh` puts next to the binary.
pub const UNINSTALL_SCRIPT: &str = "rustkube-uninstall.sh";
/// Line that marks [`UNINSTALL_SCRIPT`] as ours (only then is it removed).
pub const UNINSTALL_SCRIPT_MARKER: &str = "# rustkube-uninstall.sh: installed by RustKube";

/// nf_tables tables RustKube creates are all named with this prefix
/// (`inet rustkube_proxy`, `inet rustkube_netpol`, `ip rustkube_podnet`).
pub const NFT_TABLE_PREFIX: &str = "rustkube_";
/// RustKube's tables as `(family, name)`, used when no `nft` CLI exists:
/// the `inet` ones are probed over netlink, the others (which RustKube's
/// netlink client cannot list) are deleted unconditionally (idempotent).
pub const KNOWN_NFT_TABLES: [(&str, &str); 3] = [
    ("inet", "rustkube_proxy"),
    ("inet", "rustkube_netpol"),
    ("ip", "rustkube_podnet"),
];
/// `rtm_protocol` of the host-gw pod network routes (`ip route … proto
/// 82`): only routes carrying it are ever deleted.
pub const OWNED_ROUTE_PROTOCOL: u8 = rustkube_server_single::node_network::RTPROT_RUSTKUBE;

/// Name of RustKube's default CNI network (the conflist's `name`): the CNI
/// `portmap` plugin tags its hostport rules with `dnat name: "<network>"`.
pub const CNI_NETWORK: &str = "rustkube";
/// Per-mapping chains `portmap` creates (`CNI-DN-<hash>`, older `CNI-SN-`).
pub const HOSTPORT_CHAIN_PREFIXES: [&str; 2] = ["CNI-DN-", "CNI-SN-"];

/// Leftover CNI `portmap` hostport rules of [`CNI_NETWORK`] in the `nat`
/// table of one iptables backend (a pod killed without a CNI `DEL`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostportRules {
    /// `iptables`, `ip6tables`, `iptables-nft`, `iptables-legacy`, …: the
    /// `<tool>-save` / `<tool>-restore` pair of that backend.
    pub tool: String,
    /// `-A <chain> …` lines (as `<tool>-save` prints them) tagged with our
    /// network, outside [`Self::chains`].
    pub rules: Vec<String>,
    /// Per-mapping chains (flushed, then deleted) that our rules jump to
    /// or that hold our rules.
    pub chains: Vec<String>,
}

impl HostportRules {
    /// The `<tool>-restore --noflush` input that deletes exactly these.
    #[must_use]
    pub fn restore_script(&self) -> String {
        let mut s = String::from("*nat\n");
        for r in &self.rules {
            if let Some(rest) = r.strip_prefix("-A ") {
                s.push_str("-D ");
                s.push_str(rest);
                s.push('\n');
            }
        }
        for flag in ["-F", "-X"] {
            for c in &self.chains {
                s.push_str(flag);
                s.push(' ');
                s.push_str(c);
                s.push('\n');
            }
        }
        s.push_str("COMMIT\n");
        s
    }

    /// Nothing to delete.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.chains.is_empty()
    }
}

/// The hostport rules of CNI network `network` in a `<tool>-save` dump
/// (`nat` table only). A rule is ours only when its comment carries
/// `name: "<network>"` (the closing quote included, so `rustkube-x` never
/// matches); K3s / flannel (`cbr0`) and every other network are ignored.
#[must_use]
pub fn parse_hostport(tool: &str, save: &str, network: &str) -> HostportRules {
    let tags = [
        format!("name: \\\"{network}\\\""),
        format!("name: \"{network}\""),
    ];
    let is_chain = |c: &str| HOSTPORT_CHAIN_PREFIXES.iter().any(|p| c.starts_with(p));
    let mut ours: Vec<(&str, &str)> = Vec::new();
    let mut in_nat = false;
    for line in save.lines() {
        if let Some(table) = line.strip_prefix('*') {
            in_nat = table.trim() == "nat";
            continue;
        }
        let Some(rest) = line.strip_prefix("-A ") else {
            continue;
        };
        if !in_nat || !tags.iter().any(|t| line.contains(t.as_str())) {
            continue;
        }
        if let Some(chain) = rest.split_whitespace().next() {
            ours.push((chain, line));
        }
    }
    let mut chains: Vec<String> = Vec::new();
    for (chain, line) in &ours {
        let target = line
            .split_whitespace()
            .skip_while(|w| *w != "-j" && *w != "-g")
            .nth(1);
        for c in [Some(*chain), target].into_iter().flatten() {
            if is_chain(c) && !chains.iter().any(|x| x.as_str() == c) {
                chains.push(c.to_owned());
            }
        }
    }
    let rules = ours
        .iter()
        .filter(|(chain, _)| !chains.iter().any(|c| c.as_str() == *chain))
        .map(|(_, line)| (*line).to_owned())
        .collect();
    HostportRules {
        tool: tool.to_owned(),
        rules,
        chains,
    }
}

/// The cgroup v2 mount.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Name prefix of a server-owned runtime cgroup subtree.
pub const OWNED_CGROUP_PREFIX: &str = "rk-managed-";

/// Paths no plan ever removes, unmounts or writes below (K3s and shared
/// system state). A path equal to one of these, or below one, is protected.
pub const PROTECTED_TREES: [&str; 9] = [
    "/var/lib/rancher",
    "/etc/rancher",
    "/run/k3s",
    "/run/flannel",
    "/var/lib/kubelet",
    "/var/lib/cni",
    "/etc/cni",
    "/opt/cni",
    "/var/lib/rook",
];

/// System directories that are never removed themselves (their RustKube
/// children may be).
pub const SYSTEM_DIRS: [&str; 22] = [
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/sys/fs/bpf",
    "/sys/fs/cgroup",
    "/tmp",
    "/usr",
    "/usr/local",
    "/usr/local/bin",
    "/var",
    "/var/lib",
];

/// What to uninstall from, as installed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Layout {
    /// The installed `rustkube` binary.
    pub bin: PathBuf,
    /// systemd system unit directory.
    pub unit_dir: PathBuf,
    /// `/etc/rustkube` (config.yaml, join token, env file).
    pub etc_dir: PathBuf,
    /// Server and agent data dirs.
    pub data_dirs: Vec<PathBuf>,
    /// Runtime run dirs (`rt.sock`'s directory).
    pub run_dirs: Vec<PathBuf>,
    /// Runtime cgroup parents (`--rt-cgroup-parent`, agent `--cgroup-parent`).
    pub cgroup_parents: Vec<PathBuf>,
    /// Socket-LB bpffs pin roots (`--proxy-bpf-pin-root`).
    pub bpf_pin_roots: Vec<PathBuf>,
}

impl Layout {
    /// The default install: `/usr/local/bin/rustkube`, `/etc/rustkube`,
    /// `/var/lib/rustkube` + `/var/lib/rustkube-agent`, `/run/rustkube`,
    /// `/sys/fs/cgroup/rustkube`, `/sys/fs/bpf/rustkube-proxy`.
    #[must_use]
    pub fn defaults() -> Self {
        Self {
            bin: PathBuf::from(service::DEFAULT_BIN),
            unit_dir: PathBuf::from(service::DEFAULT_UNIT_DIR),
            etc_dir: PathBuf::from(service::ETC_DIR),
            data_dirs: vec![
                PathBuf::from(rustkube_server_single::config::DEFAULT_DATA_DIR),
                PathBuf::from(service::AGENT_DATA_DIR),
            ],
            run_dirs: vec![PathBuf::from(service::RUN_DIR)],
            cgroup_parents: vec![PathBuf::from(
                rustkube_server_single::config::DEFAULT_RT_CGROUP_PARENT,
            )],
            bpf_pin_roots: vec![PathBuf::from(
                rk_proxy::rk_proxy_ebpf::desired::DEFAULT_PIN_ROOT,
            )],
        }
    }

    /// Adds the paths of the server configuration this host would run with
    /// (`/etc/rustkube/config.yaml` / `RUSTKUBE_CONFIG`), if it parses.
    ///
    /// # Errors
    /// The parse error text (the defaults still apply).
    pub fn add_server_config(&mut self) -> Result<(), String> {
        use rustkube_server_single::cli::{Command, parse_args};
        let cfg = match parse_args(["server"]) {
            Ok(Command::RunSingleNode(cfg) | Command::ResealEncryptionMarker(cfg)) => cfg,
            Ok(_) => return Ok(()),
            Err(e) => return Err(e.message().to_owned()),
        };
        push_unique(&mut self.data_dirs, cfg.data_dir.clone());
        if let rustkube_server_single::RuntimeMode::Rt { socket } = &cfg.runtime {
            if let Some(dir) = socket.parent().filter(|d| d.is_absolute()) {
                push_unique(&mut self.run_dirs, dir.to_path_buf());
            }
        }
        if let Some(m) = &cfg.managed_runtime {
            push_unique(&mut self.cgroup_parents, m.cgroup_parent.clone());
        }
        if let Some(p) = &cfg.external_rt_cgroup_parent {
            push_unique(&mut self.cgroup_parents, p.clone());
        }
        push_unique(&mut self.bpf_pin_roots, cfg.proxy_bpf_pin_root.clone());
        Ok(())
    }

    /// The directory of [`Self::bin`].
    #[must_use]
    pub fn bin_dir(&self) -> &Path {
        self.bin.parent().unwrap_or_else(|| Path::new("/"))
    }
}

fn push_unique(v: &mut Vec<PathBuf>, p: PathBuf) {
    if !v.contains(&p) {
        v.push(p);
    }
}

/// `uninstall` options.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Options {
    /// Keep the data dirs and `/etc/rustkube`.
    pub keep_data: bool,
}

/// One CNI attachment RustKube's journals record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CniAttachment {
    /// The journal (`<data-dir>/cni/results`).
    pub state_dir: PathBuf,
    /// CNI network name.
    pub network: String,
    /// `CNI_CONTAINERID`.
    pub container_id: String,
    /// Sandbox interface name.
    pub ifname: String,
    /// Host-side interfaces of its cached result (e.g. the ptp veth).
    pub host_ifaces: Vec<String>,
}

/// One uninstall action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Step {
    /// `systemctl stop UNIT`.
    StopUnit(String),
    /// `systemctl disable UNIT`.
    DisableUnit(String),
    /// `SIGTERM` (then `SIGKILL`) every process running this executable.
    StopProcesses {
        /// The executable.
        exe: PathBuf,
        /// PIDs seen by the scan (the executor looks again).
        pids: Vec<u32>,
    },
    /// Write `1` to `cgroup.kill` (whole subtree) and wait until empty.
    KillCgroup(PathBuf),
    /// CNI `DEL` replaying the journaled config and result.
    CniDel(CniAttachment),
    /// Delete leftover `portmap` hostport rules / chains of [`CNI_NETWORK`]
    /// (re-read right before, so a CNI `DEL` that already removed them is
    /// not an error).
    DeleteHostportRules(HostportRules),
    /// Lazy (`MNT_DETACH`) unmount of one mount point.
    Unmount(PathBuf),
    /// `rmdir` of one cgroup (children first).
    RemoveCgroup(PathBuf),
    /// Delete a host network interface.
    DeleteLink(String),
    /// Delete a main-table IPv4 route tagged [`OWNED_ROUTE_PROTOCOL`].
    DeleteRoute {
        /// Destination network.
        dst: std::net::Ipv4Addr,
        /// Destination prefix length.
        prefix: u8,
    },
    /// Delete an nf_tables table.
    DeleteNftTable {
        /// Family (`inet`, `ip`, `ip6`, …).
        family: String,
        /// Table name.
        name: String,
    },
    /// Remove a directory tree (same filesystem only, nothing mounted below).
    RemoveTree(PathBuf),
    /// Remove one file or symlink.
    RemoveFile(PathBuf),
    /// `systemctl daemon-reload`.
    DaemonReload,
}

impl Step {
    /// Short action name (`-o json` `action`).
    #[must_use]
    pub const fn action(&self) -> &'static str {
        match self {
            Self::StopUnit(_) => "stop-unit",
            Self::DisableUnit(_) => "disable-unit",
            Self::StopProcesses { .. } => "stop-processes",
            Self::KillCgroup(_) => "kill-cgroup",
            Self::CniDel(_) => "cni-del",
            Self::DeleteHostportRules(_) => "delete-hostport-rules",
            Self::Unmount(_) => "unmount",
            Self::RemoveCgroup(_) => "remove-cgroup",
            Self::DeleteLink(_) => "delete-link",
            Self::DeleteRoute { .. } => "delete-route",
            Self::DeleteNftTable { .. } => "delete-nft-table",
            Self::RemoveTree(_) => "remove-tree",
            Self::RemoveFile(_) => "remove-file",
            Self::DaemonReload => "daemon-reload",
        }
    }

    /// What it acts on (`-o json` `target`).
    #[must_use]
    pub fn target(&self) -> String {
        match self {
            Self::StopUnit(u) | Self::DisableUnit(u) | Self::DeleteLink(u) => u.clone(),
            Self::StopProcesses { exe, pids } if pids.is_empty() => {
                format!("{} (any left after the unit stop)", exe.display())
            }
            Self::StopProcesses { exe, pids } => {
                let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
                format!("{} (pids {})", exe.display(), pids.join(","))
            }
            Self::KillCgroup(p)
            | Self::Unmount(p)
            | Self::RemoveCgroup(p)
            | Self::RemoveTree(p)
            | Self::RemoveFile(p) => p.display().to_string(),
            Self::DeleteHostportRules(h) => format!(
                "{} nat: {} rule(s), chains [{}]",
                h.tool,
                h.rules.len(),
                h.chains.join(",")
            ),
            Self::CniDel(a) => format!(
                "{}/{}/{} ({})",
                a.network,
                a.container_id,
                a.ifname,
                a.state_dir.display()
            ),
            Self::DeleteRoute { dst, prefix } => {
                format!("{dst}/{prefix} proto {OWNED_ROUTE_PROTOCOL}")
            }
            Self::DeleteNftTable { family, name } => format!("{family} {name}"),
            Self::DaemonReload => "systemd".to_owned(),
        }
    }

    /// `true` for steps that only matter when something else is removed
    /// (not "left behind" on their own).
    #[must_use]
    pub const fn is_housekeeping(&self) -> bool {
        matches!(self, Self::DaemonReload)
    }
}

/// Something deliberately not removed, and why.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Kept {
    /// The path / object.
    pub what: String,
    /// Why it stays.
    pub why: String,
}

/// The ordered uninstall plan.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    /// Steps in execution order.
    pub steps: Vec<Step>,
    /// Things left on purpose.
    pub kept: Vec<Kept>,
}

/// `true` when `p` is absolute and has no `.` / `..` components.
#[must_use]
pub fn is_normalized_absolute(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// Why `p` must never be removed or unmounted, if it must not.
#[must_use]
pub fn protected(p: &Path) -> Option<&'static str> {
    if !is_normalized_absolute(p) {
        return Some("not a normalized absolute path");
    }
    if PROTECTED_TREES.iter().any(|t| p.starts_with(t)) {
        return Some("K3s / shared Kubernetes state: never touched by rustkube uninstall");
    }
    if SYSTEM_DIRS.iter().any(|d| p == Path::new(d)) {
        return Some("system directory");
    }
    None
}

/// The cgroups under `parent` that are RustKube's to kill and remove:
/// `parent` itself when its name starts with `rustkube`, else only its
/// direct [`OWNED_CGROUP_PREFIX`] children (a shared parent is never
/// killed). `existing` lists every cgroup dir the scan found.
fn owned_cgroup_roots<'a>(parent: &Path, existing: &'a [PathBuf]) -> Vec<&'a PathBuf> {
    let parent_owned = parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("rustkube"));
    existing
        .iter()
        .filter(|c| {
            if parent_owned {
                c.as_path() == parent
            } else {
                c.parent() == Some(parent)
                    && c.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(OWNED_CGROUP_PREFIX))
            }
        })
        .collect()
}

/// Number of path components (depth) for deepest-first ordering.
fn depth(p: &Path) -> usize {
    p.components().count()
}

/// Builds the ordered uninstall plan (pure; see the module docs for the
/// order and the safety rules).
#[must_use]
pub fn plan(layout: &Layout, scan: &Scan, opts: Options) -> Plan {
    let mut p = Plan::default();
    plan_units_and_processes(layout, scan, &mut p);
    plan_runtime(layout, scan, &mut p);
    plan_files(layout, scan, opts, &mut p);
    p
}

fn plan_units_and_processes(layout: &Layout, scan: &Scan, p: &mut Plan) {
    // Agent before its runtime; the server alone.
    for unit in service::ALL_UNITS {
        let installed = scan.unit_files.iter().any(|u| u == unit);
        let active = scan.active_units.iter().any(|u| u == unit);
        if active || installed {
            p.steps.push(Step::StopUnit(unit.to_owned()));
        }
        if installed {
            p.steps.push(Step::DisableUnit(unit.to_owned()));
        }
    }
    // The full stop (`--stop-runtime-on-exit` semantics): a unit stop of a
    // detach-adopt binary (`KillMode=process`) leaves the anchor / rt (and
    // with them every pod) running, so whatever still runs this executable
    // after the unit stops is stopped here, then the cgroup kill below takes
    // every pod. With `KillMode=control-group` this finds nothing.
    let stops_a_unit = p.steps.iter().any(|s| matches!(s, Step::StopUnit(_)));
    if stops_a_unit || !scan.stray_pids.is_empty() {
        p.steps.push(Step::StopProcesses {
            exe: layout.bin.clone(),
            pids: scan.stray_pids.clone(),
        });
    }
}

fn plan_runtime(layout: &Layout, scan: &Scan, p: &mut Plan) {
    // Every pod / container: kill the owned cgroup subtrees.
    let mut owned_roots: Vec<&PathBuf> = Vec::new();
    for parent in &layout.cgroup_parents {
        let refused = if !parent.starts_with(CGROUP_ROOT) {
            Some("not below /sys/fs/cgroup")
        } else if parent == Path::new(CGROUP_ROOT) {
            Some("the cgroup root is never killed")
        } else {
            protected(parent)
        };
        if let Some(why) = refused {
            p.kept.push(Kept {
                what: parent.display().to_string(),
                why: why.to_owned(),
            });
            continue;
        }
        for root in owned_cgroup_roots(parent, &scan.cgroups) {
            if !owned_roots.contains(&root) {
                owned_roots.push(root);
                p.steps.push(Step::KillCgroup(root.clone()));
            }
        }
    }
    // CNI teardown by the plugins themselves, while netns pins still exist.
    for a in &scan.cni {
        p.steps.push(Step::CniDel(a.clone()));
    }
    // Hostport rules a pod killed without a `DEL` left behind (portmap only
    // removes them on `DEL`), tagged with our network's name.
    for h in &scan.hostport {
        if !h.is_empty() {
            p.steps.push(Step::DeleteHostportRules(h.clone()));
        }
    }
    // Mounts strictly below the data / run dirs, deepest first; stacked
    // mounts on one path are unmounted once per layer (last mounted first).
    let roots: Vec<&PathBuf> = layout.data_dirs.iter().chain(&layout.run_dirs).collect();
    let mut mounts: Vec<(usize, &PathBuf)> =
        scan.mounts
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                roots.iter().any(|r| {
                    m.starts_with(r) && m.as_path() != r.as_path() && protected(r).is_none()
                }) && protected(m).is_none()
            })
            .collect();
    mounts.sort_by(|(ia, a), (ib, b)| depth(b).cmp(&depth(a)).then(ib.cmp(ia)));
    for (_, m) in mounts {
        p.steps.push(Step::Unmount(m.clone()));
    }
    // Cgroup dirs of the owned subtrees, children first.
    let mut cgs: Vec<&PathBuf> = scan
        .cgroups
        .iter()
        .filter(|c| owned_roots.iter().any(|r| c.starts_with(r)))
        .collect();
    cgs.sort_by_key(|c| std::cmp::Reverse(depth(c)));
    for c in cgs {
        p.steps.push(Step::RemoveCgroup(c.clone()));
    }
    // Host interfaces our journals name and that still exist.
    let mut links: Vec<&String> = scan
        .cni
        .iter()
        .flat_map(|a| &a.host_ifaces)
        .filter(|l| scan.links.contains(l))
        .collect();
    links.sort();
    links.dedup();
    for l in links {
        p.steps.push(Step::DeleteLink(l.clone()));
    }
    // Host-gw pod network routes (the scan keeps only our protocol's).
    let mut routes = scan.owned_routes.clone();
    routes.sort_unstable();
    routes.dedup();
    for (dst, prefix) in routes {
        p.steps.push(Step::DeleteRoute { dst, prefix });
    }
    let mut tables: Vec<&(String, String)> = Vec::new();
    for t in scan.nft_tables.iter().chain(&scan.nft_unprobed) {
        if t.1.starts_with(NFT_TABLE_PREFIX) && !tables.contains(&t) {
            tables.push(t);
        }
    }
    for (family, name) in tables {
        p.steps.push(Step::DeleteNftTable {
            family: family.clone(),
            name: name.clone(),
        });
    }
}

fn plan_files(layout: &Layout, scan: &Scan, opts: Options, p: &mut Plan) {
    let exists = |q: &Path| scan.existing.iter().any(|e| e == q);
    let mut trees: Vec<&PathBuf> = layout
        .bpf_pin_roots
        .iter()
        .chain(&layout.run_dirs)
        .collect();
    if opts.keep_data {
        for d in layout.data_dirs.iter().chain([&layout.etc_dir]) {
            if exists(d) {
                p.kept.push(Kept {
                    what: d.display().to_string(),
                    why: "--keep-data".to_owned(),
                });
            }
        }
    } else {
        let defaults = Layout::defaults().data_dirs;
        for d in &layout.data_dirs {
            // A configured (non-default) data dir is removed only when it
            // holds RustKube state: a typo'd `data-dir: /home/me` never is.
            if defaults.contains(d) || scan.data_dirs_with_state.contains(d) {
                trees.push(d);
            } else if exists(d) {
                p.kept.push(Kept {
                    what: d.display().to_string(),
                    why: "configured data dir without RustKube state (no pki/ or store/)"
                        .to_owned(),
                });
            }
        }
        trees.push(&layout.etc_dir);
    }
    for t in trees {
        if !exists(t) {
            continue;
        }
        match protected(t) {
            Some(why) => p.kept.push(Kept {
                what: t.display().to_string(),
                why: why.to_owned(),
            }),
            None => p.steps.push(Step::RemoveTree(t.clone())),
        }
    }
    let mut units_removed = false;
    for unit in service::ALL_UNITS {
        if scan.unit_files.iter().any(|u| u == unit) {
            p.steps.push(Step::RemoveFile(layout.unit_dir.join(unit)));
            units_removed = true;
        }
    }
    if units_removed {
        p.steps.push(Step::DaemonReload);
    }
    for a in &scan.aliases {
        p.steps.push(Step::RemoveFile(a.clone()));
    }
    if exists(&layout.bin) {
        match protected(&layout.bin) {
            Some(why) => p.kept.push(Kept {
                what: layout.bin.display().to_string(),
                why: why.to_owned(),
            }),
            None => p.steps.push(Step::RemoveFile(layout.bin.clone())),
        }
    }
}

/// Human-readable plan (the `--dry-run` text).
#[must_use]
pub fn render_plan(plan: &Plan) -> String {
    use core::fmt::Write as _;
    let mut s = String::new();
    if plan.steps.is_empty() {
        s.push_str("nothing to remove: RustKube is not installed here\n");
    }
    for st in &plan.steps {
        let _infallible = writeln!(s, "  {:<16} {}", st.action(), st.target());
    }
    for k in &plan.kept {
        let _infallible = writeln!(s, "  {:<16} {} ({})", "keep", k.what, k.why);
    }
    s
}

/// The JSON array of `steps` with a per-step `status` (and `error`).
fn steps_json(steps: &[Step], results: Option<&[Result<(), String>]>) -> String {
    json::array(steps.iter().enumerate().map(|(i, st)| {
        let mut o = json::Obj::new()
            .str("action", st.action())
            .str("target", &st.target());
        match results.and_then(|r| r.get(i)) {
            None => o = o.str("status", "planned"),
            Some(Ok(())) => o = o.str("status", "done"),
            Some(Err(e)) => o = o.str("status", "failed").str("error", e),
        }
        o.finish()
    }))
}

fn kept_json(kept: &[Kept]) -> String {
    json::array(kept.iter().map(|k| {
        json::Obj::new()
            .str("what", &k.what)
            .str("why", &k.why)
            .finish()
    }))
}

#[derive(Default)]
struct Args {
    dry_run: bool,
    keep_data: bool,
    bin: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Option<Args>, String> {
    let mut a = Args::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--dry-run" => a.dry_run = true,
            "--keep-data" => a.keep_data = true,
            "--bin" => {
                let v = it
                    .next()
                    .filter(|v| !v.starts_with('-'))
                    .ok_or("--bin needs a path")?;
                a.bin = Some(PathBuf::from(v));
            }
            "-o" | "--output" => {
                if it.next().is_none_or(|v| v != "json" && v != "text") {
                    return Err("-o takes json or text".to_owned());
                }
            }
            "-o=json" | "--output=json" | "-o=text" | "--output=text" => {}
            other => match other.strip_prefix("--bin=") {
                Some(v) => a.bin = Some(PathBuf::from(v)),
                None => return Err(format!("unexpected argument {other:?}")),
            },
        }
    }
    if let Some(b) = &a.bin {
        if !is_normalized_absolute(b) {
            return Err("--bin must be a normalized absolute path".to_owned());
        }
    }
    Ok(Some(a))
}

/// Runs `rustkube uninstall <args>`.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = crate::wants_json(args);
    let a = match parse(args) {
        Ok(Some(a)) => a,
        Ok(None) => return crate::help(out, USAGE),
        Err(msg) => return crate::usage_or_json(out, err, as_json, "uninstall", &msg, USAGE),
    };
    if !rustix::process::geteuid().is_root() {
        return refuse(
            out,
            err,
            as_json,
            "rustkube uninstall must run as root: `sudo rustkube uninstall` \
             (add --dry-run to only list what would be removed)",
        );
    }
    let mut layout = Layout::defaults();
    if let Some(b) = a.bin {
        layout.bin = b;
    }
    let mut warnings: Vec<String> = Vec::new();
    if let Err(e) = layout.add_server_config() {
        warnings.push(format!(
            "server config not readable ({e}); using the default paths"
        ));
    }
    let opts = Options {
        keep_data: a.keep_data,
    };
    let (sc, scan_warnings) = scan::scan(&layout);
    warnings.extend(scan_warnings);
    let pl = plan(&layout, &sc, opts);
    if a.dry_run {
        return report(out, err, as_json, true, &pl, None, &[], &warnings);
    }
    let results = exec::execute(&layout, &pl.steps, err, as_json);
    let (mut after, _) = scan::scan(&layout);
    // Tables nothing can list were deleted unconditionally above; a failed
    // delete is already a failed step, so they are never "left behind".
    after.nft_unprobed.clear();
    let left: Vec<Step> = plan(&layout, &after, opts)
        .steps
        .into_iter()
        .filter(|s| !s.is_housekeeping())
        .collect();
    report(
        out,
        err,
        as_json,
        false,
        &pl,
        Some(&results),
        &left,
        &warnings,
    )
}

#[allow(clippy::too_many_arguments)]
fn report(
    out: &mut dyn Write,
    err: &mut dyn Write,
    as_json: bool,
    dry_run: bool,
    pl: &Plan,
    results: Option<&[Result<(), String>]>,
    left: &[Step],
    warnings: &[String],
) -> u8 {
    let failed = results.is_some_and(|r| r.iter().any(Result::is_err));
    let ok = left.is_empty() && !failed;
    if as_json {
        let o = json::Obj::new()
            .bool("ok", ok)
            .str("command", "uninstall")
            .bool("dry_run", dry_run)
            .raw("steps", &steps_json(&pl.steps, results))
            .raw("kept", &kept_json(&pl.kept))
            .raw("left", &steps_json(left, None))
            .raw(
                "warnings",
                &json::array(warnings.iter().map(String::as_str).map(json::string)),
            )
            .finish();
        drop(writeln!(out, "{o}"));
    } else {
        for w in warnings {
            drop(writeln!(err, "warning: {w}"));
        }
        if dry_run {
            drop(writeln!(out, "rustkube uninstall --dry-run would:"));
            drop(out.write_all(render_plan(pl).as_bytes()));
        } else {
            if let Some(r) = results {
                for (st, res) in pl.steps.iter().zip(r) {
                    if let Err(e) = res {
                        drop(writeln!(
                            err,
                            "failed: {} {}: {e}",
                            st.action(),
                            st.target()
                        ));
                    }
                }
            }
            for st in left {
                drop(writeln!(
                    err,
                    "left behind: {} {}",
                    st.action(),
                    st.target()
                ));
            }
            if ok {
                drop(writeln!(out, "RustKube removed from this host."));
            }
            for k in &pl.kept {
                drop(writeln!(out, "kept: {} ({})", k.what, k.why));
            }
        }
    }
    u8::from(!ok)
}

fn refuse(out: &mut dyn Write, err: &mut dyn Write, as_json: bool, msg: &str) -> u8 {
    if as_json {
        let body = json::Obj::new()
            .str("kind", "refused")
            .num("exit_code", u64::from(EXIT_REFUSED))
            .str("message", msg)
            .finish();
        let o = json::Obj::new()
            .bool("ok", false)
            .str("command", "uninstall")
            .raw("error", &body)
            .finish();
        drop(writeln!(out, "{o}"));
    } else {
        drop(writeln!(err, "rustkube: {msg}"));
    }
    EXIT_REFUSED
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pb(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    /// A host with a full default server install, pods running, and K3s
    /// installed side by side.
    fn busy_host() -> (Layout, Scan) {
        let layout = Layout::defaults();
        let scan = Scan {
            unit_files: vec![service::SERVER_UNIT.to_owned(), "k3s.service".to_owned()],
            active_units: vec![service::SERVER_UNIT.to_owned(), "k3s.service".to_owned()],
            stray_pids: vec![],
            mounts: vec![
                pb("/"),
                pb("/var/lib/rustkube"),
                pb("/var/lib/rustkube/cni/netns/cni-1"),
                pb("/var/lib/rustkube/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"),
                pb("/var/lib/rustkube/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"),
                pb("/run/rustkube/netns/sb1"),
                pb("/var/lib/rancher/k3s/agent/containerd/x/rootfs"),
                pb("/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/y/shm"),
                pb("/var/lib/kubelet/pods/z/volumes/kubernetes.io~projected/kube-api-access"),
                pb("/var/lib/rustkube-other/m"),
            ],
            cgroups: vec![
                pb("/sys/fs/cgroup/rustkube"),
                pb("/sys/fs/cgroup/rustkube/rk-managed-10-ab"),
                pb("/sys/fs/cgroup/rustkube/rk-managed-10-ab/pod-u1"),
                pb("/sys/fs/cgroup/rustkube/rk-managed-10-ab/pod-u1/c1"),
            ],
            cni: vec![CniAttachment {
                state_dir: pb("/var/lib/rustkube/cni/results"),
                network: "rustkube".to_owned(),
                container_id: "ab".repeat(32),
                ifname: "eth0".to_owned(),
                host_ifaces: vec!["veth1234abcd".to_owned()],
            }],
            links: vec![
                "lo".to_owned(),
                "cni0".to_owned(),
                "flannel.1".to_owned(),
                "veth1234abcd".to_owned(),
                "vethk3s0001".to_owned(),
            ],
            nft_tables: vec![
                ("inet".to_owned(), "rustkube_proxy".to_owned()),
                ("inet".to_owned(), "rustkube_netpol".to_owned()),
                ("ip".to_owned(), "nat".to_owned()),
                ("inet".to_owned(), "kube-proxy".to_owned()),
                ("ip".to_owned(), "cni_plugins_masquerade".to_owned()),
            ],
            nft_unprobed: vec![],
            owned_routes: vec![],
            hostport: vec![],
            existing: vec![
                pb("/usr/local/bin/rustkube"),
                pb("/etc/rustkube"),
                pb("/var/lib/rustkube"),
                pb("/run/rustkube"),
                pb("/sys/fs/bpf/rustkube-proxy"),
                pb("/var/lib/rancher"),
            ],
            aliases: vec![pb("/usr/local/bin/rustkube-uninstall.sh")],
            data_dirs_with_state: vec![pb("/var/lib/rustkube")],
        };
        (layout, scan)
    }

    fn rendered(p: &Plan) -> Vec<String> {
        p.steps
            .iter()
            .map(|s| format!("{} {}", s.action(), s.target()))
            .collect()
    }

    #[test]
    fn full_plan_is_ordered_and_never_touches_k3s() {
        let (layout, scan) = busy_host();
        let p = plan(&layout, &scan, Options::default());
        let cid = "ab".repeat(32);
        assert_eq!(
            rendered(&p),
            [
                "stop-unit rustkube.service".to_owned(),
                "disable-unit rustkube.service".to_owned(),
                "stop-processes /usr/local/bin/rustkube (any left after the unit stop)".to_owned(),
                "kill-cgroup /sys/fs/cgroup/rustkube".to_owned(),
                format!("cni-del rustkube/{cid}/eth0 (/var/lib/rustkube/cni/results)"),
                // Deepest first; the stacked layer twice; the data dir's own
                // mount (a user's filesystem) stays.
                "unmount /var/lib/rustkube/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"
                    .to_owned(),
                "unmount /var/lib/rustkube/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"
                    .to_owned(),
                "unmount /var/lib/rustkube/cni/netns/cni-1".to_owned(),
                "unmount /run/rustkube/netns/sb1".to_owned(),
                "remove-cgroup /sys/fs/cgroup/rustkube/rk-managed-10-ab/pod-u1/c1".to_owned(),
                "remove-cgroup /sys/fs/cgroup/rustkube/rk-managed-10-ab/pod-u1".to_owned(),
                "remove-cgroup /sys/fs/cgroup/rustkube/rk-managed-10-ab".to_owned(),
                "remove-cgroup /sys/fs/cgroup/rustkube".to_owned(),
                "delete-link veth1234abcd".to_owned(),
                "delete-nft-table inet rustkube_proxy".to_owned(),
                "delete-nft-table inet rustkube_netpol".to_owned(),
                "remove-tree /sys/fs/bpf/rustkube-proxy".to_owned(),
                "remove-tree /run/rustkube".to_owned(),
                "remove-tree /var/lib/rustkube".to_owned(),
                "remove-tree /etc/rustkube".to_owned(),
                "remove-file /etc/systemd/system/rustkube.service".to_owned(),
                "daemon-reload systemd".to_owned(),
                "remove-file /usr/local/bin/rustkube-uninstall.sh".to_owned(),
                "remove-file /usr/local/bin/rustkube".to_owned(),
            ]
        );
        let all = rendered(&p).join("\n");
        for k3s in [
            "k3s",
            "rancher",
            "/var/lib/kubelet",
            "cni0",
            "flannel",
            "vethk3s",
            " nat",
            "inet kube-proxy",
            "cni_plugins",
        ] {
            assert!(!all.contains(k3s), "plan touches {k3s}:\n{all}");
        }
        assert!(render_plan(&p).contains("kill-cgroup"));
    }

    #[test]
    fn keep_data_keeps_data_and_config_but_still_stops_and_unmounts() {
        let (layout, scan) = busy_host();
        let p = plan(&layout, &scan, Options { keep_data: true });
        let r = rendered(&p).join("\n");
        assert!(!r.contains("remove-tree /var/lib/rustkube"), "{r}");
        assert!(!r.contains("remove-tree /etc/rustkube"), "{r}");
        assert!(
            r.contains("unmount /var/lib/rustkube/cni/netns/cni-1"),
            "{r}"
        );
        assert!(r.contains("kill-cgroup /sys/fs/cgroup/rustkube"), "{r}");
        assert!(r.contains("remove-tree /run/rustkube"), "{r}");
        assert!(r.contains("remove-file /usr/local/bin/rustkube"), "{r}");
        let kept: Vec<&str> = p.kept.iter().map(|k| k.what.as_str()).collect();
        assert_eq!(kept, ["/var/lib/rustkube", "/etc/rustkube"]);
    }

    #[test]
    fn configured_paths_into_k3s_or_system_dirs_are_kept_not_removed() {
        let (mut layout, mut scan) = busy_host();
        // A config.yaml pointing the data dir at K3s' tree or at /var/lib,
        // and the runtime cgroup parent at the cgroup root.
        layout.data_dirs = vec![pb("/var/lib/rancher/k3s/rk"), pb("/var/lib")];
        layout.cgroup_parents = vec![pb("/sys/fs/cgroup")];
        scan.existing
            .extend([pb("/var/lib/rancher/k3s/rk"), pb("/var/lib")]);
        scan.mounts.push(pb("/var/lib/rancher/k3s/rk/m"));
        let p = plan(&layout, &scan, Options::default());
        let r = rendered(&p).join("\n");
        assert!(!r.contains("rancher"), "{r}");
        assert!(!r.contains("remove-tree /var/lib\n"), "{r}");
        assert!(!r.contains("kill-cgroup"), "{r}");
        assert!(!r.contains("remove-cgroup"), "{r}");
        let kept: Vec<&str> = p.kept.iter().map(|k| k.what.as_str()).collect();
        assert!(kept.contains(&"/var/lib/rancher/k3s/rk"), "{kept:?}");
        assert!(kept.contains(&"/var/lib"), "{kept:?}");
        assert!(kept.contains(&"/sys/fs/cgroup"), "{kept:?}");
        // Mounts below /var/lib other than K3s' / kubelet's are ours only
        // because /var/lib was (mis)configured: still never K3s'.
        assert!(!r.contains("/var/lib/kubelet"), "{r}");
    }

    #[test]
    fn configured_data_dir_is_removed_only_with_rustkube_state() {
        let (mut layout, mut scan) = busy_host();
        layout.data_dirs.push(pb("/home/me"));
        layout.data_dirs.push(pb("/srv/rk"));
        scan.existing.extend([pb("/home/me"), pb("/srv/rk")]);
        scan.data_dirs_with_state = vec![pb("/srv/rk")];
        let p = plan(&layout, &scan, Options::default());
        let r = rendered(&p).join("\n");
        assert!(r.contains("remove-tree /srv/rk"), "{r}");
        assert!(!r.contains("/home/me"), "{r}");
        assert!(p.kept.iter().any(|k| k.what == "/home/me"), "{:?}", p.kept);
        // The default data dir needs no marker.
        assert!(r.contains("remove-tree /var/lib/rustkube"), "{r}");
    }

    #[test]
    fn shared_cgroup_parent_only_loses_its_rk_managed_children() {
        let (mut layout, mut scan) = busy_host();
        layout.cgroup_parents = vec![pb("/sys/fs/cgroup/kubepods.slice")];
        scan.cgroups = vec![
            pb("/sys/fs/cgroup/kubepods.slice"),
            pb("/sys/fs/cgroup/kubepods.slice/burstable"),
            pb("/sys/fs/cgroup/kubepods.slice/rk-managed-7-01"),
            pb("/sys/fs/cgroup/kubepods.slice/rk-managed-7-01/p"),
        ];
        let p = plan(&layout, &scan, Options::default());
        let r = rendered(&p);
        let cg: Vec<&String> = r.iter().filter(|s| s.contains("cgroup")).collect();
        assert_eq!(
            cg,
            [
                "kill-cgroup /sys/fs/cgroup/kubepods.slice/rk-managed-7-01",
                "remove-cgroup /sys/fs/cgroup/kubepods.slice/rk-managed-7-01/p",
                "remove-cgroup /sys/fs/cgroup/kubepods.slice/rk-managed-7-01",
            ]
        );
    }

    #[test]
    fn agent_install_stops_agent_before_its_runtime_and_stray_processes() {
        let layout = Layout::defaults();
        let scan = Scan {
            unit_files: vec![
                service::AGENT_RT_UNIT.to_owned(),
                service::AGENT_UNIT.to_owned(),
            ],
            stray_pids: vec![4242],
            existing: vec![pb("/var/lib/rustkube-agent"), pb("/usr/local/bin/rustkube")],
            ..Scan::default()
        };
        let p = plan(&layout, &scan, Options::default());
        assert_eq!(
            rendered(&p),
            [
                "stop-unit rustkube-agent.service",
                "disable-unit rustkube-agent.service",
                "stop-unit rustkube-agent-rt.service",
                "disable-unit rustkube-agent-rt.service",
                "stop-processes /usr/local/bin/rustkube (pids 4242)",
                "remove-tree /var/lib/rustkube-agent",
                "remove-file /etc/systemd/system/rustkube-agent.service",
                "remove-file /etc/systemd/system/rustkube-agent-rt.service",
                "daemon-reload systemd",
                "remove-file /usr/local/bin/rustkube",
            ]
        );
    }

    #[test]
    fn pod_network_routes_and_podnet_table_are_removed() {
        let mut scan = Scan {
            nft_tables: vec![
                ("ip".to_owned(), "nat".to_owned()),
                ("ip".to_owned(), "rustkube_podnet".to_owned()),
            ],
            owned_routes: vec![
                ("10.42.2.0".parse().unwrap(), 24),
                ("10.42.1.0".parse().unwrap(), 24),
            ],
            ..Scan::default()
        };
        let p = plan(&Layout::defaults(), &scan, Options::default());
        assert_eq!(
            rendered(&p),
            [
                "delete-route 10.42.1.0/24 proto 82",
                "delete-route 10.42.2.0/24 proto 82",
                "delete-nft-table ip rustkube_podnet",
            ]
        );
        // No `nft` CLI: the unlistable table is deleted unconditionally,
        // once even when it was also listed.
        scan.owned_routes.clear();
        scan.nft_unprobed = vec![
            ("ip".to_owned(), "rustkube_podnet".to_owned()),
            ("ip".to_owned(), "nat".to_owned()),
        ];
        let p = plan(&Layout::defaults(), &scan, Options::default());
        assert_eq!(rendered(&p), ["delete-nft-table ip rustkube_podnet"]);
    }

    /// `iptables-save` of a host running RustKube (two leaked mappings, one
    /// with an orphaned chain) next to K3s (flannel's `cbr0`) and another
    /// CNI network whose name merely starts with ours.
    const SAVE: &str = r#"# Generated by iptables-save v1.8.10 (nf_tables)
*filter
:INPUT ACCEPT [0:0]
-A INPUT -m comment --comment "dnat name: \"rustkube\" id: \"filter-table\"" -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:CNI-HOSTPORT-DNAT - [0:0]
:CNI-DN-aaaa - [0:0]
:CNI-DN-bbbb - [0:0]
:CNI-DN-k3s0 - [0:0]
:CNI-DN-cccc - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j CNI-HOSTPORT-DNAT
-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"rustkube\" id: \"c1\"" -m multiport --dports 18080 -j CNI-DN-aaaa
-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"cbr0\" id: \"k1\"" -m multiport --dports 8080 -j CNI-DN-k3s0
-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"rustkube-other\" id: \"o1\"" -m multiport --dports 9090 -j CNI-DN-cccc
-A CNI-DN-aaaa -s 10.42.0.5/32 -p tcp -m tcp --dport 18080 -j CNI-HOSTPORT-SETMARK
-A CNI-DN-aaaa -p tcp -m tcp --dport 18080 -j DNAT --to-destination 10.42.0.5:8080
-A CNI-DN-bbbb -p tcp -m comment --comment "dnat name: \"rustkube\" id: \"c2\"" -m tcp --dport 18081 -j DNAT --to-destination 10.42.0.6:8080
-A CNI-DN-k3s0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.43.0.9:8080
-A CNI-HOSTPORT-MASQ -m mark --mark 0x2000/0x2000 -j MASQUERADE
COMMIT
"#;

    #[test]
    fn hostport_sweep_takes_only_our_network_in_the_nat_table() {
        let h = parse_hostport("iptables-nft", SAVE, CNI_NETWORK);
        assert_eq!(h.tool, "iptables-nft");
        assert_eq!(
            h.rules,
            [
                r#"-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"rustkube\" id: \"c1\"" -m multiport --dports 18080 -j CNI-DN-aaaa"#
            ]
        );
        // The jump target and the orphaned chain holding our rule; never
        // K3s's chain, the other network's, or the shared MASQ / SETMARK.
        assert_eq!(h.chains, ["CNI-DN-aaaa", "CNI-DN-bbbb"]);
        assert_eq!(
            h.restore_script(),
            "*nat\n\
             -D CNI-HOSTPORT-DNAT -p tcp -m comment --comment \"dnat name: \\\"rustkube\\\" id: \\\"c1\\\"\" -m multiport --dports 18080 -j CNI-DN-aaaa\n\
             -F CNI-DN-aaaa\n-F CNI-DN-bbbb\n-X CNI-DN-aaaa\n-X CNI-DN-bbbb\nCOMMIT\n"
        );
        assert!(parse_hostport("iptables", "*nat\nCOMMIT\n", CNI_NETWORK).is_empty());
        // A plain-quoted comment (another iptables front end) matches too.
        let plain = "*nat\n-A CNI-HOSTPORT-DNAT -m comment --comment 'dnat name: \"rustkube\" id: \"x\"' -j CNI-DN-dddd\n";
        assert_eq!(
            parse_hostport("iptables", plain, CNI_NETWORK).chains,
            ["CNI-DN-dddd"]
        );
    }

    #[test]
    fn hostport_leftovers_are_planned_after_the_cni_del() {
        let h = parse_hostport("iptables", SAVE, CNI_NETWORK);
        let scan = Scan {
            hostport: vec![h, HostportRules::default()],
            ..Scan::default()
        };
        let p = plan(&Layout::defaults(), &scan, Options::default());
        assert_eq!(
            rendered(&p),
            ["delete-hostport-rules iptables nat: 1 rule(s), chains [CNI-DN-aaaa,CNI-DN-bbbb]"]
        );
    }

    #[test]
    fn cni_network_is_the_default_conflist_name() {
        let conf = rustkube_server_single::default_cni::render(
            Path::new("/var/lib/rustkube"),
            "10.42.0.0/24",
        );
        let v: serde_json::Value = serde_json::from_str(&conf).unwrap();
        assert_eq!(
            v.get("name").and_then(serde_json::Value::as_str),
            Some(CNI_NETWORK)
        );
        let plugins: Vec<&str> = v
            .get("plugins")
            .and_then(serde_json::Value::as_array)
            .unwrap()
            .iter()
            .filter_map(|p| p.get("type").and_then(serde_json::Value::as_str))
            .collect();
        assert!(plugins.contains(&"portmap"), "{plugins:?}");
    }

    #[test]
    fn cni_journals_are_scanned_where_the_runtime_writes_them() {
        assert_eq!(
            scan::cni_journal_dirs(Path::new("/var/lib/rustkube")),
            [
                pb("/var/lib/rustkube/cni"),
                pb("/var/lib/rustkube/cni/results")
            ]
        );
    }

    #[test]
    fn known_tables_and_route_protocol_match_their_owners() {
        let known: Vec<(&str, &str)> = KNOWN_NFT_TABLES.to_vec();
        assert!(known.contains(&("inet", rk_proxy::rk_proxy_nft::RUSTKUBE_TABLE)));
        assert!(known.contains(&("ip", rustkube_server_single::pod_masq::TABLE)));
        assert!(known.iter().all(|(_, n)| n.starts_with(NFT_TABLE_PREFIX)));
        assert_eq!(
            OWNED_ROUTE_PROTOCOL,
            rustkube_server_single::node_network::RTPROT_RUSTKUBE
        );
    }

    #[test]
    fn clean_host_has_an_empty_plan() {
        let p = plan(&Layout::defaults(), &Scan::default(), Options::default());
        assert!(p.steps.is_empty());
        assert!(render_plan(&p).contains("not installed"));
        // No unit and no process: no stop-processes step either.
        assert!(!rendered(&p).iter().any(|s| s.starts_with("stop-processes")));
        // Housekeeping alone is never "left behind".
        assert!(Step::DaemonReload.is_housekeeping());
        assert!(!Step::RemoveFile(pb("/x")).is_housekeeping());
    }

    /// The installer's `cleanup` EXIT trap runs under `set -eu`: a false
    /// test as its last command once made every `--binary` install (no
    /// download temp file) exit 1 after a successful install.
    #[test]
    fn install_sh_exit_trap_keeps_a_successful_exit_status() {
        let installer = include_str!("../../../install/install.sh");
        let cleanup = installer
            .lines()
            .find(|l| l.starts_with("cleanup()"))
            .expect("install.sh defines cleanup()");
        for shell in ["sh", "bash"] {
            if std::process::Command::new(shell)
                .args(["-c", "true"])
                .status()
                .is_err()
            {
                continue;
            }
            for with_tmp in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let tmp = dir.path().join("download");
                let pki = dir.path().join("pki");
                std::fs::write(&tmp, b"x").unwrap();
                std::fs::create_dir(&pki).unwrap();
                let (t, k) = if with_tmp {
                    (tmp.display().to_string(), pki.display().to_string())
                } else {
                    (String::new(), String::new())
                };
                let script =
                    format!("set -eu\nTMP='{t}'\nPKI='{k}'\n{cleanup}\ntrap cleanup EXIT\ntrue\n");
                let st = std::process::Command::new(shell)
                    .args(["-c", &script])
                    .status()
                    .unwrap();
                assert!(st.success(), "{shell} (temp files: {with_tmp}): {st}");
                assert_eq!(tmp.exists(), !with_tmp, "{shell}");
                assert_eq!(pki.exists(), !with_tmp, "{shell}");
            }
        }
    }

    #[test]
    fn install_sh_embeds_the_marked_uninstall_wrapper_verbatim() {
        let wrapper = include_str!("../../../install/rustkube-uninstall.sh");
        let installer = include_str!("../../../install/install.sh");
        assert!(
            installer.contains(wrapper),
            "install.sh drifted from rustkube-uninstall.sh"
        );
        assert_eq!(wrapper.lines().nth(1), Some(UNINSTALL_SCRIPT_MARKER));
        assert!(wrapper.contains("exec \"$BIN\" uninstall --bin \"$BIN\" \"$@\""));
        // The installer drives the binary's own unit generator.
        assert!(installer.contains("set -- install-service --bin \"$BIN\""));
        assert!(installer.contains("--url needs --sha256"));
    }

    #[test]
    fn protection_rules() {
        for p in [
            "/",
            "/etc",
            "/var/lib",
            "/usr/local/bin",
            "/sys/fs/cgroup",
            "/var/lib/rancher",
            "/var/lib/rancher/k3s",
            "/etc/rancher/k3s/k3s.yaml",
            "/var/lib/kubelet/pods",
            "/etc/cni/net.d",
            "/opt/cni/bin",
            "/run/k3s",
            "relative/x",
            "/var/lib/../etc",
        ] {
            assert!(protected(Path::new(p)).is_some(), "{p}");
        }
        for p in [
            "/var/lib/rustkube",
            "/etc/rustkube",
            "/run/rustkube",
            "/usr/local/bin/rustkube",
            "/sys/fs/bpf/rustkube-proxy",
            "/srv/rk-data",
        ] {
            assert!(protected(Path::new(p)).is_none(), "{p}");
        }
    }

    #[test]
    fn args_and_json_shapes() {
        assert!(parse(&["--bin".to_owned(), "rel".to_owned()]).is_err());
        assert!(parse(&["--bin".to_owned()]).is_err());
        assert!(parse(&["--frobnicate".to_owned()]).is_err());
        let a = parse(&[
            "--dry-run".to_owned(),
            "--keep-data".to_owned(),
            "--bin=/opt/rk/rustkube".to_owned(),
        ])
        .unwrap()
        .unwrap();
        assert!(a.dry_run && a.keep_data);
        assert_eq!(a.bin, Some(pb("/opt/rk/rustkube")));
        assert!(parse(&["-h".to_owned()]).unwrap().is_none());
        let (layout, scan) = busy_host();
        let p = plan(&layout, &scan, Options::default());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = report(&mut out, &mut err, true, true, &p, None, &[], &[]);
        assert_eq!(code, 0);
        let s = String::from_utf8(out).unwrap();
        assert!(
            s.starts_with("{\"ok\":true,\"command\":\"uninstall\",\"dry_run\":true"),
            "{s}"
        );
        assert!(s.contains("{\"action\":\"kill-cgroup\",\"target\":\"/sys/fs/cgroup/rustkube\",\"status\":\"planned\"}"), "{s}");
        // A failed step or anything left behind is exit 1.
        let results: Vec<Result<(), String>> =
            p.steps.iter().map(|_| Err("x".to_owned())).collect();
        let mut out = Vec::new();
        assert_eq!(
            report(
                &mut out,
                &mut err,
                true,
                false,
                &p,
                Some(&results),
                &[],
                &[]
            ),
            1
        );
        let mut out = Vec::new();
        assert_eq!(
            report(
                &mut out,
                &mut err,
                false,
                false,
                &p,
                None,
                &[Step::RemoveFile(pb("/x"))],
                &[]
            ),
            1
        );
    }
}
