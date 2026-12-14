//! The pure half of `rustkube uninstall`: what is RustKube's on a host
//! ([`Layout`], the protection rules), the host [`Scan`] it is planned from,
//! and [`plan`], which turns them into ordered [`Step`]s.

use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf};

use rk_cni::overlay::{KernelNeigh, KernelRule, LinkDetails, MacAddr, SrcRule};
use rustkube_server_single::node_cni_settings;
use rustkube_server_single::node_network::HostRoute;
use rustkube_server_single::pod_overlay::{self, REPLY_TABLE};

use crate::service;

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

/// The server's host FORWARD accept chain
/// ([`rustkube_server_single::forward_accept::CHILD_CHAIN`]).
pub const FORWARD_ACCEPT_CHAIN: &str = rustkube_server_single::forward_accept::CHILD_CHAIN;

/// `true` when a `<tool>-save` dump's `filter` table holds
/// [`FORWARD_ACCEPT_CHAIN`] or a jump to it (a server on a FORWARD-DROP
/// host, e.g. Docker's, added it). Nothing else in `filter` is ours.
#[must_use]
pub fn has_forward_accept(save: &str) -> bool {
    let declared = format!(":{FORWARD_ACCEPT_CHAIN} ");
    let mut in_filter = false;
    for line in save.lines() {
        if let Some(table) = line.strip_prefix('*') {
            in_filter = table.trim() == "filter";
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let jumps = words
            .windows(2)
            .any(|w| matches!(w, ["-j" | "-g", c] if *c == FORWARD_ACCEPT_CHAIN));
        if in_filter && (line.starts_with(&declared) || jumps) {
            return true;
        }
    }
    false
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
    /// Overlay device names (`--vxlan-device`): only a device of one of
    /// these names that passes [`pod_overlay::is_owned_device`] is removed.
    pub vxlan_devices: Vec<String>,
    /// The RustKube units to stop, disable and remove (default: all of
    /// [`service::ALL_UNITS`]; one role's after [`Layout::scope`]).
    pub units: Vec<String>,
    /// Processes running in these cgroups (the role that stays: its
    /// units' and runtime's) are never stopped.
    pub keep_cgroups: Vec<PathBuf>,
    /// Keep the node network (CNI attachments, hostport / FORWARD rules,
    /// pod routes, overlay, `rustkube_*` tables, socket-LB pins): it
    /// belongs to the role that stays.
    pub keep_node_network: bool,
    /// Keep the binary and its aliases: the role that stays runs them.
    pub keep_bin: bool,
    /// Remove [`Self::etc_dir`]'s entries except this one (the staying
    /// agent's `agent/`) instead of the whole directory.
    pub etc_keep: Option<String>,
    /// The installed agent's `--data-dir`, resolved from its unit and env
    /// ([`Layout::add_agent`]).
    pub agent_data_dir: Option<PathBuf>,
    /// The server's `--data-dir` ([`Layout::add_server`]).
    pub server_data_dir: Option<PathBuf>,
    /// R3-11: everything resolved about the installed agent (its data root,
    /// env files and effective argv, [`Layout::add_agent`]), for the steps
    /// that need its own settings (F-322's CNI cleanup).
    pub agent: Option<crate::hostroles::AgentFacts>,
    /// Unit files outside [`Self::unit_dir`] (systemd's `FragmentPath`, e.g.
    /// `/run/systemd/system/…`), by unit name.
    pub unit_files: Vec<(String, PathBuf)>,
    /// Keep the `proto 82` main-table pod routes: a staying route-only
    /// voter reaches webhook / aggregated-API pods through them (A2-4).
    pub keep_pod_routes: bool,
    /// Keep the overlay device(s) too (that voter's overlay).
    pub keep_overlay_device: bool,
    /// The staying role's state roots: no data / run dir of this plan may
    /// overlap one ([`Layout::overlapping_roots`], A2-2).
    pub protect_roots: Vec<PathBuf>,
    /// F-324 r6 S2: a host with both roles: the trees are the fixed
    /// defaults (nothing from configuration), and an unsafe one is skipped
    /// ([`crate::uninstall::skip_unsafe_targets`]).
    pub fixed_layout: bool,
    /// R6-3 / R6-4: paths found unsafe before the scan (a symlink, mount or
    /// alias; with why): the scan reads no CNI journal and walks no cgroup
    /// at, above or below one, and no step acts on one
    /// ([`crate::uninstall::skip_unsafe_targets`]).
    pub unsafe_paths: Vec<(PathBuf, String)>,
    /// The CNI plugin search path of each node, keyed by its data dir
    /// (whose `cni` journals that node's `ADD`s wrote): the CNI `DEL`
    /// searches these ([`Self::cni_search_path`], F-322).
    pub cni_paths: Vec<CniSearchPath>,
    /// The kubelet's logind `InhibitDelayMaxSec` drop-in
    /// ([`rk_kubelet::logind::DROPIN_NAME`]): removed when it is RustKube's
    /// own and no role that stays arms graceful node shutdown (F-342).
    /// Empty: not looked at.
    pub logind_dropin: PathBuf,
    /// A role that stays installed arms graceful node shutdown: the drop-in
    /// stays ([`super::resolve_roles`]).
    pub keep_logind_dropin: bool,
}

/// What the scan found at [`Layout::logind_dropin`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum LogindDropin {
    /// No such file (or not looked at).
    #[default]
    Absent,
    /// Exactly what the kubelet writes ([`rk_kubelet::logind::is_own_dropin`]).
    Ours,
    /// Another file of that name: never touched.
    Foreign,
    /// It could not be read: kept.
    Unreadable(String),
}

/// Where a [`CniSearchPath`]'s dirs come from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CniPathSource {
    /// The node's own record, written at startup ([`node_cni_settings`]).
    Persisted,
    /// Its unit's configuration (a node started by a binary that persisted
    /// nothing, or a rollback to one).
    Configured,
}

/// One node's CNI plugin search path.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CniSearchPath {
    /// The node's data dir.
    pub data_dir: PathBuf,
    /// Its persisted search path, in order.
    pub persisted: Option<Vec<PathBuf>>,
    /// Its unit's configured `--cni-bin-dir`s, in order.
    pub configured: Option<Vec<PathBuf>>,
}

/// The role that stays installed when `--role` removes the other one, as
/// read from its unit ([`crate::hostroles`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Staying {
    /// Its units' cgroups (`ControlGroup`) and runtime cgroup parents:
    /// their processes are never stopped.
    pub cgroups: Vec<PathBuf>,
    /// Its state roots (data / PKI dirs): nothing removed or unmounted may
    /// overlap them.
    pub state_roots: Vec<PathBuf>,
    /// What of the node network it needs.
    pub network: StayingNetwork,
}

/// The node network a [`Staying`] role needs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StayingNetwork {
    /// None of it (a voter that routes no worker pods).
    #[default]
    None,
    /// A route-only voter: the `proto 82` main-table pod routes, and with
    /// an overlay backend its device; the worker-only CNI, proxy, policy
    /// tables and reply path still go.
    Routes {
        /// Its backend uses the overlay device.
        overlay_device: bool,
    },
    /// All of it (the staying role runs the node).
    Node,
}

/// Which installed role(s) `rustkube uninstall` removes (`--role`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Everything RustKube put on the host (the default with one role).
    All,
    /// The server (`rustkube.service`, its config, data and run dirs).
    Server,
    /// The agent (`rustkube-agent*.service`, `/etc/rustkube/agent`, its
    /// data and run dirs, its runtime cgroup).
    Agent,
}

impl Role {
    /// Parses `server`, `agent` or `all`.
    ///
    /// # Errors
    /// Anything else.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "all" => Ok(Self::All),
            "server" => Ok(Self::Server),
            "agent" => Ok(Self::Agent),
            other => Err(format!("--role {other:?}: expected server, agent or all")),
        }
    }
}

/// The default systemd unit cgroup of `unit` (its processes), when systemd
/// reports none.
#[must_use]
pub fn unit_cgroup(unit: &str) -> PathBuf {
    Path::new(CGROUP_ROOT).join("system.slice").join(unit)
}

impl Layout {
    /// The default install: `/usr/local/bin/rustkube`, `/etc/rustkube`,
    /// `/var/lib/rustkube` + `/var/lib/rustkube-agent`, `/run/rustkube` +
    /// `/run/rustkube-agent`, `/sys/fs/cgroup/rustkube` +
    /// `/sys/fs/cgroup/rustkube-agent`, `/sys/fs/bpf/rustkube-proxy`.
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
            run_dirs: vec![
                PathBuf::from(service::RUN_DIR),
                PathBuf::from(service::AGENT_RUN_DIR),
            ],
            cgroup_parents: vec![
                PathBuf::from(rustkube_server_single::config::DEFAULT_RT_CGROUP_PARENT),
                PathBuf::from(service::AGENT_CGROUP_PARENT),
            ],
            bpf_pin_roots: vec![PathBuf::from(
                rk_proxy::rk_proxy_ebpf::desired::DEFAULT_PIN_ROOT,
            )],
            vxlan_devices: vec![pod_overlay::DEFAULT_DEVICE.to_owned()],
            units: service::ALL_UNITS.iter().map(|u| (*u).to_owned()).collect(),
            keep_cgroups: Vec::new(),
            keep_node_network: false,
            keep_bin: false,
            etc_keep: None,
            agent_data_dir: None,
            agent: None,
            server_data_dir: None,
            unit_files: Vec::new(),
            keep_pod_routes: false,
            keep_overlay_device: false,
            protect_roots: Vec::new(),
            fixed_layout: false,
            unsafe_paths: Vec::new(),
            cni_paths: Vec::new(),
            logind_dropin: Path::new(rk_kubelet::logind::DROPIN_DIR)
                .join(rk_kubelet::logind::DROPIN_NAME),
            keep_logind_dropin: false,
        }
    }

    /// The unit file of `unit`: systemd's, else [`Self::unit_dir`]'s.
    #[must_use]
    pub fn unit_file(&self, unit: &str) -> PathBuf {
        self.unit_files
            .iter()
            .find(|(n, _)| n == unit)
            .map_or_else(|| self.unit_dir.join(unit), |(_, p)| p.clone())
    }

    /// The data / run dirs of this plan that overlap a staying role's
    /// state root (equal, nested or aliased), as `(ours, theirs)`: a role
    /// uninstall refuses before touching anything when there is one.
    #[must_use]
    pub fn overlapping_roots(&self) -> Vec<(PathBuf, PathBuf)> {
        let mut out = Vec::new();
        for ours in self.data_dirs.iter().chain(&self.run_dirs) {
            for theirs in &self.protect_roots {
                if crate::hostroles::roots_overlap(ours, theirs) {
                    out.push((ours.clone(), theirs.clone()));
                }
            }
        }
        out
    }

    /// Cgroups whose processes the "stop every process still running the
    /// binary" step never signals: the runtime cgroups (the cgroup kill
    /// takes those) and [`Self::keep_cgroups`] (the role that stays).
    #[must_use]
    pub fn spared_cgroups(&self) -> Vec<PathBuf> {
        self.cgroup_parents
            .iter()
            .chain(&self.keep_cgroups)
            .cloned()
            .collect()
    }

    /// Narrows this full layout ([`Self::add_server`] and
    /// [`Self::add_agent`] applied) to `role`. With `staying` (the other
    /// role stays installed), nothing of that role is touched: its units'
    /// and runtime's processes, its state roots (checked by
    /// [`Self::overlapping_roots`]), its `/etc` files, the shared binary,
    /// and the node network it needs ([`StayingNetwork`]). The agent's data
    /// dir is the one its unit runs with (never the default when it has its
    /// own).
    pub fn scope(&mut self, role: Role, staying: Option<&Staying>) {
        let agent_dir = self
            .agent_data_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(service::AGENT_DATA_DIR));
        let agent_run = PathBuf::from(service::AGENT_RUN_DIR);
        let agent_cg = PathBuf::from(service::AGENT_CGROUP_PARENT);
        match role {
            Role::All => return,
            Role::Agent => {
                self.units = vec![
                    service::AGENT_UNIT.to_owned(),
                    service::AGENT_RT_UNIT.to_owned(),
                ];
                self.data_dirs = vec![agent_dir];
                self.run_dirs = vec![agent_run];
                self.cgroup_parents = vec![agent_cg];
                self.etc_dir = PathBuf::from(service::AGENT_ETC_DIR);
            }
            Role::Server => {
                self.units = vec![service::SERVER_UNIT.to_owned()];
                // The server's own data dir stays in its plan even when it is
                // (wrongly) the agent's too: the overlap check then refuses.
                let default_agent = PathBuf::from(service::AGENT_DATA_DIR);
                let server_dir = self.server_data_dir.clone();
                self.data_dirs.retain(|d| {
                    server_dir.as_ref() == Some(d) || (*d != agent_dir && *d != default_agent)
                });
                self.run_dirs.retain(|d| *d != agent_run);
                self.cgroup_parents.retain(|c| *c != agent_cg);
            }
        }
        let Some(st) = staying else {
            return;
        };
        self.keep_bin = true;
        self.keep_cgroups.clone_from(&st.cgroups);
        self.protect_roots.clone_from(&st.state_roots);
        match st.network {
            StayingNetwork::None => {}
            StayingNetwork::Routes { overlay_device } => {
                self.keep_pod_routes = true;
                self.keep_overlay_device = overlay_device;
            }
            StayingNetwork::Node => self.keep_node_network = true,
        }
        if role == Role::Server {
            self.etc_keep = Path::new(service::AGENT_ETC_DIR)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_owned);
        }
    }

    /// Adds the installed agent's data root, as its unit runs it
    /// ([`crate::hostroles::agent_facts`]: literal argv plus
    /// `$RUSTKUBE_AGENT_ARGS`).
    ///
    /// Its configured `--cni-bin-dir` (the agent parser's, default
    /// `/opt/cni/bin`) becomes its data dir's configured CNI search path.
    pub fn add_agent(&mut self, agent: &crate::hostroles::AgentFacts) {
        // NEGATIVE CONTROL A2-2: the worker's own data dir is never scanned.
        self.agent_data_dir = Some(agent.data_dir.clone());
        self.agent = Some(agent.clone());
        self.add_agent_cni(agent);
    }

    /// Registers the configured `--cni-bin-dir` of `agent` for its data
    /// dir's journals (also on a dual-role host, whose paths are fixed).
    pub fn add_agent_cni(&mut self, agent: &crate::hostroles::AgentFacts) {
        if let Ok(crate::agent::AgentCommand::Run(cfg)) = crate::agent::parse_args(&agent.args) {
            if let crate::agent::AgentRuntime::Rt { cni_bin_dir, .. } = &cfg.runtime {
                self.set_cni_path(
                    &agent.data_dir,
                    vec![cni_bin_dir.clone()],
                    CniPathSource::Configured,
                );
            }
        }
    }

    /// Adds the paths of the server configuration `cfg` (the one its unit
    /// runs with, [`crate::hostroles::server_command`]).
    pub fn add_server(&mut self, cfg: &rustkube_server_single::ServerConfig) {
        push_unique(&mut self.data_dirs, cfg.data_dir.clone());
        self.server_data_dir = Some(cfg.data_dir.clone());
        self.set_cni_path(
            &cfg.data_dir,
            cfg.cni.bin_dirs.clone(),
            CniPathSource::Configured,
        );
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
        let device = &cfg.pod_overlay.vxlan.device;
        if !self.vxlan_devices.contains(device) {
            self.vxlan_devices.push(device.clone());
        }
    }

    /// Every tree [`plan`] may remove recursively for this layout without
    /// `--keep-data` (a superset: [`plan`] removes only those that exist,
    /// and a configured data dir only with RustKube state): the socket-LB
    /// pin roots, run dirs, data dirs and [`Self::etc_dir`].
    #[must_use]
    pub fn recursive_roots(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for t in self
            .bpf_pin_roots
            .iter()
            .chain(&self.run_dirs)
            .chain(&self.data_dirs)
            .chain([&self.etc_dir])
        {
            push_unique(&mut out, t.clone());
        }
        out
    }

    /// Applies every data dir's persisted [`node_cni_settings`] (searched
    /// before the configuration), each opened without following a symlink
    /// at or above it or crossing a mount at it
    /// ([`crate::hostroles::open_input`], U6); a record that cannot be read
    /// is a warning and the configured dirs alone apply.
    pub fn add_persisted_cni(&mut self, warnings: &mut Vec<String>) {
        use std::io::Read as _;
        for d in self.data_dirs.clone() {
            let p = node_cni_settings::path(&d);
            let mut text = String::new();
            let read = crate::hostroles::open_input(&p).and_then(|f| {
                f.take(node_cni_settings::MAX_BYTES + 1)
                    .read_to_string(&mut text)
            });
            let found = match read {
                Ok(_) => node_cni_settings::decode(&text, &p).map(Some),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(format!("{}: {e}", p.display())),
            };
            match found {
                Ok(Some(s)) => self.set_cni_path(&d, s.search_path(), CniPathSource::Persisted),
                Ok(None) => {}
                Err(e) => warnings.push(format!(
                    "persisted CNI settings not readable ({e}); its CNI DEL uses the configured \
                     plugin dirs"
                )),
            }
        }
    }

    /// Sets the `source` dirs of the CNI search path of the node with
    /// `data_dir`.
    pub fn set_cni_path(&mut self, data_dir: &Path, bin_dirs: Vec<PathBuf>, source: CniPathSource) {
        if !self.cni_paths.iter().any(|p| p.data_dir == data_dir) {
            self.cni_paths.push(CniSearchPath {
                data_dir: data_dir.to_path_buf(),
                ..CniSearchPath::default()
            });
        }
        if let Some(p) = self.cni_paths.iter_mut().find(|p| p.data_dir == data_dir) {
            match source {
                CniPathSource::Persisted => p.persisted = Some(bin_dirs),
                CniPathSource::Configured => p.configured = Some(bin_dirs),
            }
        }
    }

    /// The plugin search path for the CNI `DEL` of an attachment journaled
    /// in `state_dir` (`<data-dir>/cni` or `<data-dir>/cni/results`): the
    /// node's persisted search path first (what its `ADD`s searched,
    /// earlier paths after), then its unit's configured `--cni-bin-dir`s in
    /// order (what a binary that persists nothing, e.g. after a rollback,
    /// `ADD`ed with). The default `/opt/cni/bin` alone (or nothing known
    /// at all) also searches the distro dirs, as the default pod network's
    /// `ADD` did ([`default_cni::plan_dirs`]). Upstream libcni's `DEL` uses
    /// the runtime's plugin path too, not a cached one. Never filtered: a
    /// missing dir fails the `DEL` naming it.
    ///
    /// [`default_cni::plan_dirs`]: rustkube_server_single::default_cni::plan_dirs
    #[must_use]
    pub fn cni_search_path(&self, state_dir: &Path) -> Vec<PathBuf> {
        use rustkube_server_single::config::DEFAULT_CNI_BIN_DIR;
        use rustkube_server_single::default_cni::DISTRO_BIN_DIRS;
        let data_dir = cni_data_dir(state_dir);
        let found = self.cni_paths.iter().find(|p| p.data_dir == data_dir);
        let mut out: Vec<PathBuf> = found.and_then(|p| p.persisted.clone()).unwrap_or_default();
        let configured = found
            .and_then(|p| p.configured.as_ref())
            .filter(|c| !c.is_empty());
        let tail: Vec<PathBuf> = match configured {
            Some(c) if *c != [PathBuf::from(DEFAULT_CNI_BIN_DIR)] => c.clone(),
            None if !out.is_empty() => Vec::new(),
            _ => core::iter::once(DEFAULT_CNI_BIN_DIR)
                .chain(DISTRO_BIN_DIRS)
                .map(PathBuf::from)
                .collect(),
        };
        for d in tail {
            if !out.contains(&d) {
                out.push(d);
            }
        }
        out
    }

    /// The directory of [`Self::bin`].
    #[must_use]
    pub fn bin_dir(&self) -> &Path {
        self.bin.parent().unwrap_or_else(|| Path::new("/"))
    }
}

/// The data dir of CNI journal dir `state_dir` (`<data>/cni` or
/// `<data>/cni/results`).
#[must_use]
pub fn cni_data_dir(state_dir: &Path) -> &Path {
    let cni = if state_dir.ends_with("results") {
        state_dir.parent().unwrap_or(state_dir)
    } else {
        state_dir
    };
    cni.parent().unwrap_or(cni)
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
    /// Remove every `-j` [`FORWARD_ACCEPT_CHAIN`] jump from the `filter`
    /// FORWARD chain, then flush and delete the chain, through this
    /// iptables tool (backend).
    DeleteForwardAccept(String),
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
    /// Delete RustKube's overlay reply-path source rule (tagged
    /// [`OWNED_ROUTE_PROTOCOL`] where the kernel records it).
    DeleteOverlayRule(SrcRule),
    /// Delete an overlay reply-path route in [`REPLY_TABLE`] tagged
    /// [`OWNED_ROUTE_PROTOCOL`].
    DeleteReplyRoute {
        /// Destination network.
        dst: Ipv4Addr,
        /// Destination prefix length.
        prefix: u8,
    },
    /// Delete RustKube's VXLAN device (ownership re-verified right before);
    /// its FDB entries, neighbours and onlink routes go with it.
    DeleteOverlayDevice {
        /// Device name.
        name: String,
        /// Its permanent FDB entries `(vtep MAC, peer IP)` (listed only).
        fdb: Vec<(MacAddr, Ipv4Addr)>,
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
    /// Remove RustKube's logind drop-in (ownership re-verified right
    /// before), then make logind reload its configuration (F-342).
    RemoveLogindDropin(PathBuf),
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
            Self::DeleteForwardAccept(_) => "delete-forward-accept",
            Self::Unmount(_) => "unmount",
            Self::RemoveCgroup(_) => "remove-cgroup",
            Self::DeleteLink(_) => "delete-link",
            Self::DeleteRoute { .. } | Self::DeleteReplyRoute { .. } => "delete-route",
            Self::DeleteOverlayRule(_) => "delete-rule",
            Self::DeleteOverlayDevice { .. } => "delete-vxlan",
            Self::DeleteNftTable { .. } => "delete-nft-table",
            Self::RemoveTree(_) => "remove-tree",
            Self::RemoveFile(_) => "remove-file",
            Self::RemoveLogindDropin(_) => "remove-logind-dropin",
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
            | Self::RemoveFile(p)
            | Self::RemoveLogindDropin(p) => p.display().to_string(),
            Self::DeleteForwardAccept(tool) => {
                format!("{tool} filter: FORWARD jumps + {FORWARD_ACCEPT_CHAIN}")
            }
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
            Self::DeleteOverlayRule(r) => format!(
                "from {}/{} lookup {} pref {}",
                r.src, r.src_len, r.table, r.priority
            ),
            Self::DeleteReplyRoute { dst, prefix } => {
                format!("{dst}/{prefix} table {REPLY_TABLE} proto {OWNED_ROUTE_PROTOCOL}")
            }
            Self::DeleteOverlayDevice { name, fdb } if fdb.is_empty() => format!("{name} (vxlan)"),
            Self::DeleteOverlayDevice { name, fdb } => {
                let entries: Vec<String> = fdb
                    .iter()
                    .map(|(mac, ip)| format!("{} dst {ip}", pod_overlay::format_mac(*mac)))
                    .collect();
                format!("{name} (vxlan; fdb {})", entries.join(", "))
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

    /// F-324 U5: a step of the stop phase (units, processes): run before
    /// the roots are opened and the rest is planned.
    #[must_use]
    pub const fn is_stop(&self) -> bool {
        matches!(
            self,
            Self::StopUnit(_) | Self::DisableUnit(_) | Self::StopProcesses { .. }
        )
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
    /// RC16FC-07-R5-4: why the host must be rebooted before K3s or an older
    /// release starts ([`proxy_reboot_reason`]); a failed proxy table step
    /// adds one at report time ([`REBOOT_PROXY_CLEANUP_FAILED`]).
    pub reboot: Option<&'static str>,
}

/// The Service proxy table `(family, name)`.
pub const PROXY_TABLE: (&str, &str) = ("inet", rk_proxy::rk_proxy_nft::RUSTKUBE_TABLE);
/// [`Plan::reboot`]: the proxy table could not be probed.
pub const REBOOT_PROXY_UNPROBED: &str = "the Service proxy table could not be probed";
/// [`Plan::reboot`]: no proxy table to retire.
pub const REBOOT_PROXY_NOT_FOUND: &str = "no Service proxy table was found: a proxy retired \
     earlier (a restart with the proxy disabled) may have left UDP translations live";
/// [`Plan::reboot`]: the proxy table step failed.
pub const REBOOT_PROXY_CLEANUP_FAILED: &str = "the Service proxy table cleanup failed";
/// [`Plan::reboot`]: the proxy table is retired (every successful run that
/// had one): UDP clients that keep sending across the uninstall get
/// untranslated conntrack entries that an older proxy never deletes.
pub const REBOOT_PROXY_RETIRED: &str = "the Service proxy table was deleted: without a reboot,      existing UDP flows to Service addresses can stay unanswered under an older proxy";

/// RC16FC-07-R5-4: retiring the kept Service proxy table also flushes the UDP
/// conntrack entries it translated, which only its inventory (the table
/// itself) names. Without it nothing can find them: when the table could not
/// be probed, or is absent on an installed host (a proxy retired earlier, for
/// instance by a restart with the proxy disabled, deletes the table but not
/// the translations), only a host reboot (clearing all conntrack and
/// nf_tables state) makes it safe to start K3s or an older release.
/// Rerunning uninstall cannot recover a lost inventory. A table found and
/// retired needs the reboot too ([`REBOOT_PROXY_RETIRED`]): a UDP client that
/// keeps sending across the uninstall gets a NULL-NAT conntrack entry from
/// its next packet, which an older proxy never deletes.
#[must_use]
pub fn proxy_reboot_reason(scan: &Scan, p: &Plan) -> Option<&'static str> {
    let is_proxy = |t: &(String, String)| t.0 == PROXY_TABLE.0 && t.1 == PROXY_TABLE.1;
    if scan.nft_unprobed.iter().any(is_proxy) {
        return Some(REBOOT_PROXY_UNPROBED);
    }
    if scan.nft_tables.iter().any(is_proxy) {
        return Some(REBOOT_PROXY_RETIRED);
    }
    if p.steps.is_empty() {
        return None;
    }
    Some(REBOOT_PROXY_NOT_FOUND)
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
    if layout.keep_node_network {
        // The node network is the staying role's: plan as if none existed.
        let mut l = layout.clone();
        l.bpf_pin_roots.clear();
        l.vxlan_devices.clear();
        let mut s = scan.clone();
        s.cni.clear();
        s.hostport.clear();
        s.forward_accept.clear();
        s.owned_routes.clear();
        s.vxlan_links.clear();
        s.vxlan_fdb.clear();
        s.overlay_rules.clear();
        s.reply_table_routes.clear();
        s.nft_tables.clear();
        s.nft_unprobed.clear();
        p.kept.push(Kept {
            what: "node network (CNI, pod routes, overlay, rustkube_* tables, socket-LB pins)"
                .to_owned(),
            why: "owned by the role that stays installed".to_owned(),
        });
        plan_units_and_processes(&l, &s, &mut p);
        plan_runtime(&l, &s, &mut p);
        plan_files(&l, &s, opts, &mut p);
        return p;
    }
    if layout.keep_pod_routes {
        // A2-4: the staying route-only voter's pod routes (and overlay
        // device) stay; the worker's CNI, tables and reply path go.
        let mut l = layout.clone();
        let mut s = scan.clone();
        s.owned_routes.clear();
        p.kept.push(Kept {
            what: "pod routes (proto 82, main table)".to_owned(),
            why: "the staying voter reaches worker pods (webhooks, aggregated APIs) through them"
                .to_owned(),
        });
        if layout.keep_overlay_device {
            for d in &l.vxlan_devices {
                p.kept.push(Kept {
                    what: format!("vxlan device {d}"),
                    why: "the staying voter's overlay".to_owned(),
                });
            }
            l.vxlan_devices.clear();
        }
        plan_units_and_processes(&l, &s, &mut p);
        plan_runtime(&l, &s, &mut p);
        plan_files(&l, &s, opts, &mut p);
        // RC16FC-07-R5-4: the worker's tables go, the proxy table too.
        p.reboot = proxy_reboot_reason(&s, &p);
        return p;
    }
    plan_units_and_processes(layout, scan, &mut p);
    plan_runtime(layout, scan, &mut p);
    plan_files(layout, scan, opts, &mut p);
    p.reboot = proxy_reboot_reason(scan, &p);
    p
}

fn plan_units_and_processes(layout: &Layout, scan: &Scan, p: &mut Plan) {
    // Agent before its runtime; the server alone.
    for unit in service::ALL_UNITS
        .iter()
        .filter(|u| layout.units.iter().any(|l| l == *u))
    {
        let installed = scan.unit_files.iter().any(|u| u == unit);
        let active = scan.active_units.iter().any(|u| u == unit);
        if active || installed {
            p.steps.push(Step::StopUnit((*unit).to_owned()));
        }
        if installed {
            p.steps.push(Step::DisableUnit((*unit).to_owned()));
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
    // The pod-range FORWARD accepts a server adds on a FORWARD-DROP host.
    for tool in &scan.forward_accept {
        p.steps.push(Step::DeleteForwardAccept(tool.clone()));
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
    // The VXLAN overlay's reply path and device (F-214).
    super::overlay::plan_overlay(layout, scan, p);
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
            let unverified = scan
                .unverified_journals
                .iter()
                .find(|(j, _)| j.starts_with(d));
            if let Some((_, why)) = unverified {
                p.kept.push(Kept {
                    what: d.display().to_string(),
                    why: format!(
                        "holds CNI journal records that were not verified ({why}): fix that, \
                         then rerun the uninstall"
                    ),
                });
            // A configured (non-default) data dir is removed only when it
            // holds RustKube state: a typo'd `data-dir: /home/me` never is.
            } else if defaults.contains(d) || scan.data_dirs_with_state.contains(d) {
                trees.push(d);
            } else if exists(d) {
                p.kept.push(Kept {
                    what: d.display().to_string(),
                    why: "configured data dir without RustKube state (no pki/ or store/)"
                        .to_owned(),
                });
            }
        }
        if layout.etc_keep.is_none() {
            trees.push(&layout.etc_dir);
        }
    }
    // The staying role's `/etc/rustkube/<keep>` survives: remove the other
    // entries one by one.
    if let (Some(keep), false) = (&layout.etc_keep, opts.keep_data) {
        for c in &scan.etc_children {
            if c.file_name().and_then(|n| n.to_str()) != Some(keep.as_str()) {
                match protected(c) {
                    Some(why) => p.kept.push(Kept {
                        what: c.display().to_string(),
                        why: why.to_owned(),
                    }),
                    None => p.steps.push(Step::RemoveTree(c.clone())),
                }
            }
        }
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
    for unit in service::ALL_UNITS
        .iter()
        .filter(|u| layout.units.iter().any(|l| l == *u))
    {
        if scan.unit_files.iter().any(|u| u == unit) {
            p.steps.push(Step::RemoveFile(layout.unit_file(unit)));
            units_removed = true;
        }
    }
    if units_removed {
        p.steps.push(Step::DaemonReload);
    }
    plan_logind_dropin(layout, scan, p);
    if layout.keep_bin {
        if exists(&layout.bin) {
            p.kept.push(Kept {
                what: layout.bin.display().to_string(),
                why: "the role that stays installed runs it".to_owned(),
            });
        }
        return;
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

/// F-342: the logind drop-in goes when it is ours and no staying role arms
/// graceful node shutdown; a foreign or unreadable file of that name stays.
fn plan_logind_dropin(layout: &Layout, scan: &Scan, p: &mut Plan) {
    let what = layout.logind_dropin.display().to_string();
    let why = match &scan.logind_dropin {
        LogindDropin::Absent => return,
        LogindDropin::Ours if layout.keep_logind_dropin => {
            "the role that stays installed arms graceful node shutdown with it".to_owned()
        }
        LogindDropin::Ours => {
            p.steps
                .push(Step::RemoveLogindDropin(layout.logind_dropin.clone()));
            return;
        }
        LogindDropin::Foreign => "not written by RustKube (its content differs)".to_owned(),
        LogindDropin::Unreadable(e) => format!("cannot be read ({e}): verify it"),
    };
    p.kept.push(Kept { what, why });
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

/// What the scan found (input of the pure [`super::plan`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Scan {
    /// RustKube unit names whose unit file ([`Layout::unit_file`]) exists.
    pub unit_files: Vec<String>,
    /// [`Layout::logind_dropin`]'s state (F-342).
    pub logind_dropin: LogindDropin,
    /// RustKube unit names systemd reports active / activating.
    pub active_units: Vec<String>,
    /// Processes running the installed binary outside RustKube's units.
    pub stray_pids: Vec<u32>,
    /// Every mount point, in `/proc/self/mountinfo` order.
    pub mounts: Vec<PathBuf>,
    /// Every cgroup dir in the subtrees of the layout's cgroup parents
    /// (parents included), parents before children.
    pub cgroups: Vec<PathBuf>,
    /// Attachments in RustKube's CNI journals.
    pub cni: Vec<CniAttachment>,
    /// Existing network interface names.
    pub links: Vec<String>,
    /// nf_tables tables as `(family, name)`.
    pub nft_tables: Vec<(String, String)>,
    /// RustKube tables that could not be listed (no `nft` CLI and a family
    /// the netlink probe cannot dump): deleted unconditionally.
    pub nft_unprobed: Vec<(String, String)>,
    /// Main-table IPv4 routes tagged [`OWNED_ROUTE_PROTOCOL`] as
    /// `(dst, prefix)`.
    pub owned_routes: Vec<(Ipv4Addr, u8)>,
    /// Leftover `portmap` hostport rules of [`CNI_NETWORK`], per backend.
    pub hostport: Vec<HostportRules>,
    /// IPv4 iptables tools (backends) whose `filter` table holds
    /// [`FORWARD_ACCEPT_CHAIN`] or a jump to it.
    pub forward_accept: Vec<String>,
    /// `vxlan` links (any name, ours or not).
    pub vxlan_links: Vec<LinkDetails>,
    /// Bridge FDB entries on those links.
    pub vxlan_fdb: Vec<KernelNeigh>,
    /// IPv4 policy rules at the overlay reply-path priority or looking up
    /// [`REPLY_TABLE`] (ours or not).
    pub overlay_rules: Vec<KernelRule>,
    /// IPv4 routes in [`REPLY_TABLE`] (any protocol).
    pub reply_table_routes: Vec<HostRoute>,
    /// Layout paths that exist.
    pub existing: Vec<PathBuf>,
    /// The binary's aliases in its directory that are verifiably ours.
    pub aliases: Vec<PathBuf>,
    /// Data dirs that hold RustKube state (a `pki/` or `store/` subdir).
    pub data_dirs_with_state: Vec<PathBuf>,
    /// The entries of [`Layout::etc_dir`] (scanned only with
    /// [`Layout::etc_keep`]).
    pub etc_children: Vec<PathBuf>,
    /// CNI journal dirs / records that could not be read or decoded, as
    /// `(path, why)`: the data dir holding one is kept and the uninstall
    /// fails (its attachments are unknown, F-322 R3-5).
    pub unverified_journals: Vec<(PathBuf, String)>,
}
