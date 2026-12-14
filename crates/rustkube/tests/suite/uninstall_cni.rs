//! F-322: `rustkube uninstall`'s CNI `DEL` finds the plugins where each
//! node's `ADD` did, through the uninstall's own resolution
//! ([`resolve_roles`]: units → each role's own unit environment → layout →
//! scope → persisted settings), journal scan, [`plan`] and
//! [`exec::execute`], on a temp host:
//!
//! * new unit layout (server: `rustkube.env` → `RUSTKUBE_CONFIG`; agent:
//!   `agent/agent.env` + its literal argv), non-default data and plugin
//!   dirs, nothing persisted (nodes started by an older binary);
//! * a voter and a joined agent on one host: `--role all` deletes each
//!   node's attachments with its own plugins (custom roots: the colocation
//!   check only warns); `--role agent`, allowed only in the fixed default
//!   layout, scopes the plan to the agent's root and plugin dir;
//! * the legacy agent unit (`rustkube.env`, `--join`): never followed;
//! * persisted settings first, earlier dirs and the configuration after;
//! * R3-1: a standalone worker with its own data root whose `DEL`s fail,
//!   then two fresh, independently resolved full uninstalls (with and
//!   without persisted settings and `--keep-data`): the first keeps the
//!   unit, env files, binary and journals, the second finds the same root
//!   and deletes everything, a third is a no-op;
//! * R3-5: committed records garbled between scan and `DEL`, which rk-cni's
//!   own `DEL` tolerates: uninstall's read-error check alone keeps the root;
//! * the rc16 `--join` unit is no second role for the colocation check;
//! * R3-3: quoted / escaped agent settings in either env file layout, and
//!   an agent unit `rustkube agent` refuses, refuse every `--role` before a
//!   plan exists.
//!
//! Every attachment is deleted by the fake plugins of its own node's dir
//! (traced per dir), its leases are gone and nothing stays journaled. A
//! search path without the plugins fails every `DEL`, keeps every record,
//! and keeps the data dir holding them although the plan removes it.
//!
//! Safety: the layout starts empty (no default `/var/lib/rustkube*`
//! roots), unit and `/etc/rustkube` files are served from memory, and
//! before anything executes every data dir, journal dir, container id and
//! plan step is asserted to belong to the fixture.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use rk_cni::{Attachment, CniResult, JournalEntry, NetworkConfigList, ResultJournal};
use rustkube::colocation::{Meta, Probe};
use rustkube::hostroles::{UnitState, file_units, read_file};
use rustkube::service;
use rustkube::uninstall::{
    CNI_NETWORK, CniPathSource, Layout, Options, Role, Scan, Step, exec, plan, rerun_command,
    resolve_roles, scan,
};

const PODS: u32 = 3;
const PLUGINS: [&str; 2] = ["ptp", "portmap"];

/// A plugin (of plugin dir `tag`) that records each `DEL` and removes its
/// per-attachment lease.
fn fake_plugin(name: &str, root: &Path, tag: &str) -> String {
    format!(
        r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "{tag}:{name}:$CNI_COMMAND:$CNI_CONTAINERID" >> "{root}/trace.log"
if [ "$CNI_COMMAND" = "DEL" ]; then rm -f "{root}/lease-{name}-$CNI_CONTAINERID"; fi
exit 0
"#,
        root = root.display()
    )
}

/// A host with nothing on it beyond what a test names (the colocation
/// check's view: no roots, mounts, unit copies or processes).
struct NoHost;

impl Probe for NoHost {
    fn meta(&self, _: &Path) -> Option<Meta> {
        None
    }
    fn list(&self, _: &Path) -> Vec<String> {
        Vec::new()
    }
    fn read(&self, _: &Path) -> std::io::Result<String> {
        Err(std::io::ErrorKind::NotFound.into())
    }
    fn cmdline(&self, _: u32) -> Option<Vec<String>> {
        None
    }
}

/// The network config list the fixture's `ADD`s journal (ptp + portmap).
fn net_config() -> NetworkConfigList {
    NetworkConfigList::from_json_str(
        &format!(
            r#"{{"cniVersion":"1.1.0","name":"{CNI_NETWORK}","plugins":[
                {{"type":"ptp","ipam":{{"type":"host-local"}}}},
                {{"type":"portmap","capabilities":{{"portMappings":true}}}}]}}"#
        ),
        true,
    )
    .unwrap()
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    /// Unit and `/etc/rustkube` files, served by [`Fixture::read`].
    files: BTreeMap<PathBuf, String>,
    units: Vec<UnitState>,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        Self {
            _tmp: tmp,
            root,
            files: BTreeMap::new(),
            units: Vec::new(),
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// The fake plugins in `<root>/<rel>`, tagged `rel`.
    fn plugin_dir(&self, rel: &str) -> PathBuf {
        let bin = self.path(rel);
        fs::create_dir_all(&bin).unwrap();
        for p in PLUGINS {
            let path = bin.join(p);
            fs::write(&path, fake_plugin(p, &self.root, rel)).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        bin
    }

    /// `PODS` committed attachments in `<data>/cni`, as a node's `ADD`s
    /// leave them, each with one lease file per plugin; `pki/` marks the
    /// data dir as holding RustKube state.
    fn journal_pods(&self, data: &Path, tag: &str) -> Vec<String> {
        fs::create_dir_all(data.join("pki")).unwrap();
        let cfg = net_config();
        let journal = ResultJournal::new(data.join("cni"));
        (0..PODS)
            .map(|i| {
                let cid = rk_cni::derive_sandbox_container_id(&format!("f322-{tag}-{i}"), 0);
                let att = Attachment::new(&cid, self.root.join("netns-gone").join(&cid));
                let entry = JournalEntry::new_pending(&cfg, &att);
                journal.write_pending(&entry).unwrap();
                let result = CniResult {
                    cni_version: "1.1.0".to_owned(),
                    ..CniResult::default()
                };
                journal.commit(&entry, result).unwrap();
                for p in PLUGINS {
                    fs::write(self.root.join(format!("lease-{p}-{cid}")), b"").unwrap();
                }
                cid
            })
            .collect()
    }

    /// A unit systemd reports loaded, with its file served from memory.
    fn unit(&mut self, name: &str, text: String) {
        let fragment = PathBuf::from("/etc/systemd/system").join(name);
        self.files.insert(fragment.clone(), text);
        self.units.push(UnitState {
            name: name.to_owned(),
            loaded: true,
            active: true,
            fragment: Some(fragment),
            dropins: Vec::new(),
            cgroup: None,
            main_pid: None,
        });
    }

    /// `service::render`'s units for `mode`.
    fn render(&mut self, mode: &service::Mode) {
        for (name, text) in service::render(mode, Path::new(service::DEFAULT_BIN), false).unwrap() {
            self.unit(name, text);
        }
    }

    /// The new-layout server, its `rustkube.env` selecting `yaml`.
    fn server(&mut self, yaml: &str) {
        let config = self.path("node.yaml");
        fs::write(&config, yaml).unwrap();
        self.render(&service::Mode::Server);
        self.files.insert(
            PathBuf::from(service::ENV_FILE),
            format!(
                "HTTPS_PROXY=http://proxy:3128\nRUSTKUBE_CONFIG={}\n",
                config.display()
            ),
        );
    }

    /// The new-layout agent with data dir `data`, its `agent.env` holding
    /// `agent_env`.
    /// The voter of a dual-role host on its fixed paths (argv words only,
    /// no config file of its own: F-324 r5 D1).
    fn voter(&mut self) {
        self.unit(
            service::SERVER_UNIT,
            format!(
                "[Service]\nExecStart={} server --data-dir /var/lib/rustkube --disable-agent\n",
                service::DEFAULT_BIN
            ),
        );
    }

    fn agent(&mut self, data: &Path, agent_env: &str) {
        self.render(&service::Mode::Agent(service::AgentJoin {
            server: "https://10.0.0.5:6443".to_owned(),
            ca_cert: PathBuf::from("/root/ca.crt"),
            token_file: None,
            node_name: "w1".to_owned(),
            data_dir: data.to_path_buf(),
        }));
        self.files
            .insert(PathBuf::from(service::AGENT_ENV_FILE), agent_env.to_owned());
    }

    /// [`Self::layout`], or why it is refused (host roots probed as
    /// [`NoHost`]).
    fn try_layout(&self, role: Role) -> Result<(Layout, Vec<String>), String> {
        self.resolve(role, false)
    }

    /// [`Self::try_layout`] for `--keep-data` (`keep_data`).
    fn resolve(&self, role: Role, keep_data: bool) -> Result<(Layout, Vec<String>), String> {
        let read = |p: &Path| {
            self.files
                .get(p)
                .cloned()
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        };
        let mut layout = Layout::default();
        let mut warnings = Vec::new();
        resolve_roles(
            &mut layout,
            role,
            keep_data,
            Ok(self.units.clone()),
            &read,
            &NoHost,
            &mut warnings,
        )?;
        Ok((layout, warnings))
    }

    /// `rustkube uninstall --role role`'s layout for this host: an empty
    /// layout (no default roots) resolved from the units.
    fn layout(&self, role: Role) -> (Layout, Vec<String>) {
        let (layout, warnings) = self.try_layout(role).unwrap();
        for d in &layout.data_dirs {
            assert!(
                d.starts_with(&self.root),
                "not a fixture root: {}",
                d.display()
            );
        }
        (layout, warnings)
    }

    /// The plan for `layout`'s journals (it removes the existing data dirs,
    /// which hold state), every step checked to be the fixture's and every
    /// DEL one of `cids`.
    fn plan(&self, layout: &Layout, cids: &[String]) -> Vec<Step> {
        let mut unverified = Vec::new();
        let cni = scan::cni_attachments(layout, &mut unverified);
        assert!(unverified.is_empty(), "{unverified:?}");
        let existing: Vec<PathBuf> = layout
            .data_dirs
            .iter()
            .filter(|d| d.join("pki").is_dir())
            .cloned()
            .collect();
        let sc = Scan {
            cni,
            existing: existing.clone(),
            data_dirs_with_state: existing,
            ..Scan::default()
        };
        let steps = plan(layout, &sc, Options::default()).steps;
        for st in &steps {
            match st {
                Step::CniDel(a) => {
                    assert!(a.state_dir.starts_with(&self.root), "{st:?}");
                    assert!(cids.contains(&a.container_id), "{st:?}");
                }
                Step::RemoveTree(t) => assert!(t.starts_with(&self.root), "{st:?}"),
                other => panic!("not a fixture step: {other:?}"),
            }
        }
        steps
    }

    fn trace(&self) -> String {
        fs::read_to_string(self.path("trace.log")).unwrap_or_default()
    }

    /// Every attachment of `cids` was deleted by the plugins of dir `tag`
    /// only, in reverse chain order, and its leases are gone.
    fn assert_deleted_by(&self, cids: &[String], tag: &str) {
        let trace = self.trace();
        for cid in cids {
            let lines: Vec<&str> = trace
                .lines()
                .filter(|l| l.ends_with(cid.as_str()))
                .collect();
            assert_eq!(
                lines,
                [
                    format!("{tag}:portmap:DEL:{cid}"),
                    format!("{tag}:ptp:DEL:{cid}")
                ],
                "{trace}"
            );
            for p in PLUGINS {
                assert!(
                    !self.root.join(format!("lease-{p}-{cid}")).exists(),
                    "{p} {cid}"
                );
            }
        }
    }
}

fn run(layout: &Layout, steps: &[Step]) -> Vec<Result<(), String>> {
    let mut err = Vec::new();
    exec::execute(layout, steps, &mut err, true)
}

fn run_ok(layout: &Layout, steps: &[Step]) {
    let failed: Vec<String> = run(layout, steps)
        .into_iter()
        .filter_map(Result::err)
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
}

/// With `data` (alone) and its journals pointed at a dir without plugins: every DEL
/// fails naming where it looked, every record stays, and the data dir
/// holding them is kept.
fn assert_fails_closed(fx: &Fixture, layout: &Layout, data: &Path, cids: &[String]) {
    let empty = fx.path("no-plugins");
    fs::create_dir_all(&empty).unwrap();
    let mut wrong = layout.clone();
    wrong.data_dirs = vec![data.to_path_buf()];
    wrong.set_cni_path(data, vec![empty.clone()], CniPathSource::Persisted);
    wrong.set_cni_path(data, vec![empty.clone()], CniPathSource::Configured);
    let steps = fx.plan(&wrong, cids);
    let dels = steps
        .iter()
        .filter(|s| matches!(s, Step::CniDel(_)))
        .count();
    assert_eq!(dels, cids.len(), "{steps:?}");
    for (st, r) in steps.iter().zip(run(&wrong, &steps)) {
        let e = r.unwrap_err();
        match st {
            Step::CniDel(_) => {
                assert!(e.contains("portmap") && e.contains("not found in"), "{e}");
                assert!(e.contains(empty.to_str().unwrap()), "{e}");
            }
            _ => assert!(e.contains("whose DEL failed"), "{st:?}: {e}"),
        }
    }
    assert!(data.join("cni").is_dir(), "the journal dir was removed");
    let mut unverified = Vec::new();
    assert_eq!(
        scan::cni_attachments(&wrong, &mut unverified).len(),
        cids.len()
    );
    assert!(fx.trace().is_empty());
}

#[test]
fn f322_new_units_without_persistence_use_each_roles_own_unit_config() {
    let mut fx = Fixture::new();
    let server = fx.path("server data");
    let agent = fx.path("agent");
    let server_bin = fx.plugin_dir("server-cni");
    let agent_bin = fx.plugin_dir("agent-cni");
    let server_cids = fx.journal_pods(&server, "server");
    let agent_cids = fx.journal_pods(&agent, "agent");
    fx.server(&format!(
        "single-node: true\ndata-dir: {}\ncni-bin-dir: {}\n",
        server.display(),
        server_bin.display()
    ));
    fx.agent(
        &agent,
        &format!(
            "RUSTKUBE_AGENT_ARGS=--cni-bin-dir {}\n",
            agent_bin.display()
        ),
    );
    // Both roles on custom roots: `--role all` only warns (colocation).
    let (layout, warnings) = fx.layout(Role::All);
    assert!(
        warnings.iter().all(|w| w.contains("nothing was changed")),
        "{warnings:?}"
    );
    assert_eq!(layout.data_dirs, [server.clone(), agent.clone()]);
    assert_eq!(layout.cni_search_path(&server.join("cni")), [server_bin]);
    assert_eq!(layout.cni_search_path(&agent.join("cni")), [agent_bin]);

    assert_fails_closed(&fx, &layout, &agent, &agent_cids);

    let all: Vec<String> = server_cids.iter().chain(&agent_cids).cloned().collect();
    run_ok(&layout, &fx.plan(&layout, &all));
    fx.assert_deleted_by(&server_cids, "server-cni");
    fx.assert_deleted_by(&agent_cids, "agent-cni");
    let mut unverified = Vec::new();
    assert!(scan::cni_attachments(&layout, &mut unverified).is_empty());
    assert!(
        !server.exists() && !agent.exists(),
        "data dirs go once their DELs succeeded"
    );
}

#[test]
fn f322_voter_and_agent_on_one_host_each_node_deletes_with_its_own_plugins() {
    let mut fx = Fixture::new();
    let voter = fx.path("voter");
    let agent = fx.path("agent");
    let voter_bin = fx.plugin_dir("voter-cni");
    let agent_bin = fx.plugin_dir("agent-cni");
    let voter_cids = fx.journal_pods(&voter, "voter");
    let agent_cids = fx.journal_pods(&agent, "agent");
    rustkube_server_single::node_cni_settings::record(
        &voter,
        Path::new("/etc/cni/net.d"),
        core::slice::from_ref(&voter_bin),
    )
    .unwrap();
    fx.server(&format!(
        "disable-agent: true\nenable-agent-join: true\ndata-dir: {}\n",
        voter.display()
    ));
    fx.agent(
        &agent,
        &format!(
            "RUSTKUBE_AGENT_ARGS=--cni-bin-dir {}\n",
            agent_bin.display()
        ),
    );
    // Custom roots: a role uninstall refuses (fixed default layout only),
    // and so does `--role all --keep-data` (D4); plain `--role all` warns
    // and removes both, from their configured paths.
    assert!(fx.try_layout(Role::Agent).is_err());
    assert!(fx.resolve(Role::All, true).is_err());
    let (layout, warnings) = fx.layout(Role::All);
    assert!(
        warnings.iter().any(|w| w.contains("nothing was changed")),
        "{warnings:?}"
    );
    assert_eq!(layout.data_dirs, [voter.clone(), agent.clone()]);
    assert_eq!(layout.cni_search_path(&agent.join("cni")), [agent_bin]);
    assert_eq!(
        layout.cni_search_path(&voter.join("cni")).first(),
        Some(&voter_bin)
    );
    let all: Vec<String> = voter_cids.iter().chain(&agent_cids).cloned().collect();
    run_ok(&layout, &fx.plan(&layout, &all));
    fx.assert_deleted_by(&voter_cids, "voter-cni");
    fx.assert_deleted_by(&agent_cids, "agent-cni");
}

/// `--role agent` on the fixed default dual-role layout: the plan holds the
/// agent's root alone, searched with the agent's own plugin dir; the
/// voter's root is protected (resolution only: these are host paths).
#[test]
fn f322_role_agent_on_the_default_colocated_layout_is_the_agents_alone() {
    let mut fx = Fixture::new();
    fx.voter();
    fx.agent(
        Path::new(service::AGENT_DATA_DIR),
        "RUSTKUBE_AGENT_ARGS=--cni-bin-dir /opt/agent-cni\n",
    );
    let (layout, _) = fx.try_layout(Role::Agent).unwrap();
    let agent = PathBuf::from(service::AGENT_DATA_DIR);
    // F-324 r5 D3: the removed role's fixed paths, its own plugin dirs.
    assert_eq!(layout.data_dirs, core::slice::from_ref(&agent));
    assert_eq!(layout.run_dirs, [PathBuf::from(service::AGENT_RUN_DIR)]);
    assert_eq!(layout.etc_dir, PathBuf::from(service::AGENT_ETC_DIR));
    assert_eq!(
        layout.cni_search_path(&agent.join("cni")).first(),
        Some(&PathBuf::from("/opt/agent-cni"))
    );
    assert!(
        layout
            .protect_roots
            .contains(&PathBuf::from("/var/lib/rustkube")),
        "{:?}",
        layout.protect_roots
    );
}

#[test]
fn f322_legacy_agent_unit_is_never_followed() {
    let mut fx = Fixture::new();
    let server = fx.path("server");
    let server_bin = fx.plugin_dir("server-cni");
    let server_cids = fx.journal_pods(&server, "server");
    fx.server(&format!(
        "single-node: true\ndata-dir: {}\ncni-bin-dir: {}\n",
        server.display(),
        server_bin.display()
    ));
    // The rc16 agent unit: rustkube.env and `--join`, which `rustkube agent`
    // refuses: reported, and its default data dir is not added.
    fx.unit(
        service::AGENT_UNIT,
        format!(
            "[Service]\nEnvironmentFile=-{}\nExecStart={} agent --join https://10.0.0.5:6443 \
             --token-file /etc/rustkube/join-token --data-dir {} $RUSTKUBE_AGENT_ARGS\n",
            service::ENV_FILE,
            service::DEFAULT_BIN,
            service::AGENT_DATA_DIR
        ),
    );
    let (layout, warnings) = fx.layout(Role::All);
    assert!(
        warnings.iter().any(|w| w.contains(service::AGENT_UNIT)),
        "{warnings:?}"
    );
    assert_eq!(layout.data_dirs, core::slice::from_ref(&server));
    run_ok(&layout, &fx.plan(&layout, &server_cids));
    fx.assert_deleted_by(&server_cids, "server-cni");
}

#[test]
fn f322_persisted_search_path_wins_and_keeps_earlier_dirs() {
    let mut fx = Fixture::new();
    let data = fx.path("data");
    let old = fx.plugin_dir("old-cni");
    let new = fx.path("new-cni");
    fs::create_dir_all(&new).unwrap();
    let cids = fx.journal_pods(&data, "persisted");
    // Added with `old`, restarted with `new` (no plugins there yet); the
    // config names neither.
    let record = rustkube_server_single::node_cni_settings::record;
    record(
        &data,
        Path::new("/etc/cni/net.d"),
        core::slice::from_ref(&old),
    )
    .unwrap();
    record(
        &data,
        Path::new("/etc/cni/net.d"),
        core::slice::from_ref(&new),
    )
    .unwrap();
    fx.server(&format!(
        "single-node: true\ndata-dir: {}\ncni-bin-dir: /nonexistent/cni\n",
        data.display()
    ));
    let (layout, warnings) = fx.layout(Role::All);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        layout.cni_search_path(&data.join("cni")),
        [new, old, PathBuf::from("/nonexistent/cni")]
    );
    run_ok(&layout, &fx.plan(&layout, &cids));
    fx.assert_deleted_by(&cids, "old-cni");
}

/// R3-1: a standalone worker installed on disk under the fixture root (its
/// units in `<root>/systemd`, `/etc/rustkube` at `<root>/etc`, the binary at
/// `<root>/bin/rustkube`), resolved like a host without systemd.
struct DiskWorker {
    fx: Fixture,
    data: PathBuf,
    plugins: PathBuf,
    cids: Vec<String>,
}

impl DiskWorker {
    /// Installs it: `persist` records its plugin dir in its data root (its
    /// `agent.env` then names an empty dir), else its `agent.env` names it.
    fn new(persist: bool) -> Self {
        let fx = Fixture::new();
        let data = fx.path("worker-root");
        let plugins = fx.plugin_dir("worker-cni");
        let cids = fx.journal_pods(&data, "worker");
        let etc = fx.path("etc");
        let bin = fx.path("bin/rustkube");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let units = fx.path("systemd");
        fs::create_dir_all(&units).unwrap();
        let mode = service::Mode::Agent(service::AgentJoin {
            server: "https://10.0.0.5:6443".to_owned(),
            ca_cert: PathBuf::from("/root/ca.crt"),
            token_file: None,
            node_name: "w1".to_owned(),
            data_dir: PathBuf::from("/srv/placeholder-root"),
        });
        for (name, text) in service::render(&mode, &bin, false).unwrap() {
            // Every host path of the unit moved below the fixture root.
            let text = text
                .replace(service::ETC_DIR, etc.to_str().unwrap())
                .replace("/srv/placeholder-root", data.to_str().unwrap());
            fs::write(units.join(name), text).unwrap();
        }
        let configured = if persist {
            rustkube_server_single::node_cni_settings::record(
                &data,
                Path::new("/etc/cni/net.d"),
                core::slice::from_ref(&plugins),
            )
            .unwrap();
            let empty = fx.path("configured-cni");
            fs::create_dir_all(&empty).unwrap();
            empty
        } else {
            plugins.clone()
        };
        fs::create_dir_all(etc.join("agent")).unwrap();
        fs::write(
            etc.join("agent/agent.env"),
            format!(
                "RUSTKUBE_AGENT_ARGS=--cni-bin-dir {}\n",
                configured.display()
            ),
        )
        .unwrap();
        Self {
            fx,
            data,
            plugins,
            cids,
        }
    }

    /// A fresh `rustkube uninstall`'s layout: the fixture's binary, unit
    /// dir and `/etc/rustkube`, everything else resolved from the unit
    /// files on disk. The server's default data dir (no server unit) is a
    /// host path and dropped.
    fn resolve(&self, keep_data: bool) -> Layout {
        let mut layout = Layout {
            bin: self.fx.path("bin/rustkube"),
            unit_dir: self.fx.path("systemd"),
            etc_dir: self.fx.path("etc"),
            units: service::ALL_UNITS.iter().map(|u| (*u).to_owned()).collect(),
            ..Layout::default()
        };
        let mut warnings = Vec::new();
        let units = file_units(&layout.unit_dir);
        resolve_roles(
            &mut layout,
            Role::All,
            keep_data,
            Ok(units),
            &read_file,
            &NoHost,
            &mut warnings,
        )
        .unwrap();
        layout.data_dirs.retain(|d| d.starts_with(&self.fx.root));
        layout
    }

    /// The full plan for `layout` (units, data, `/etc/rustkube`, binary),
    /// every path step checked to be the fixture's.
    fn plan(&self, layout: &Layout, opts: Options) -> Vec<Step> {
        let mut unverified = Vec::new();
        let cni = scan::cni_attachments(layout, &mut unverified);
        assert!(unverified.is_empty(), "{unverified:?}");
        let existing: Vec<PathBuf> = layout
            .data_dirs
            .iter()
            .chain([&layout.etc_dir, &layout.bin])
            .filter(|p| p.exists())
            .cloned()
            .collect();
        let sc = Scan {
            unit_files: service::ALL_UNITS
                .iter()
                .filter(|u| layout.unit_file(u).exists())
                .map(|u| (*u).to_owned())
                .collect(),
            cni,
            data_dirs_with_state: existing.clone(),
            existing,
            ..Scan::default()
        };
        let steps = plan(layout, &sc, opts).steps;
        for st in &steps {
            match st {
                Step::CniDel(a) => assert!(a.state_dir.starts_with(&self.fx.root), "{st:?}"),
                Step::RemoveTree(p) | Step::RemoveFile(p) => {
                    assert!(p.starts_with(&self.fx.root), "{st:?}");
                }
                Step::StopUnit(_)
                | Step::DisableUnit(_)
                | Step::DaemonReload
                | Step::StopProcesses { .. } => {}
                other => panic!("not a fixture step: {other:?}"),
            }
        }
        steps
    }

    /// Executes `steps`: the path steps for real, systemd and process steps
    /// stood in for (they are the host's).
    fn run(&self, layout: &Layout, steps: &[Step]) -> Vec<Result<(), String>> {
        let mut err = Vec::new();
        exec::execute_with(layout, steps, &mut err, true, &|l, st| match st {
            Step::CniDel(_) | Step::RemoveTree(_) | Step::RemoveFile(_) => exec::run_step(l, st),
            _ => Ok(()),
        })
    }

    fn unit_files(&self) -> Vec<PathBuf> {
        [service::AGENT_UNIT, service::AGENT_RT_UNIT]
            .iter()
            .map(|u| self.fx.path("systemd").join(u))
            .collect()
    }
}

/// R3-1: the first uninstall's `DEL`s fail (portmap missing): it fails and
/// keeps the journals, the units, `agent.env` and the binary; a second,
/// independently resolved one (plugin restored) finds the same root and the
/// same plugin dir and removes everything; a third has nothing to do.
fn two_fresh_uninstalls(persist: bool, keep_data: bool) {
    let w = DiskWorker::new(persist);
    let opts = Options { keep_data };
    let portmap = w.plugins.join("portmap");
    let saved = fs::read(&portmap).unwrap();
    fs::remove_file(&portmap).unwrap();

    let layout = w.resolve(keep_data);
    assert_eq!(layout.data_dirs, core::slice::from_ref(&w.data));
    assert_eq!(
        layout.cni_search_path(&w.data.join("cni")).first(),
        Some(&w.plugins)
    );
    let steps = w.plan(&layout, opts);
    let results = w.run(&layout, &steps);
    let mut dels = 0;
    for (st, r) in steps.iter().zip(&results) {
        match st {
            Step::CniDel(_) => {
                dels += 1;
                let e = r.as_ref().unwrap_err();
                assert!(e.contains("portmap") && e.contains("not found"), "{e}");
            }
            Step::RemoveFile(_) => {
                let e = r.as_ref().unwrap_err();
                assert!(e.contains("a CNI DEL failed"), "{st:?}: {e}");
            }
            Step::RemoveTree(t) => {
                let e = r.as_ref().unwrap_err();
                assert!(e.starts_with("kept:"), "{t:?}: {e}");
            }
            _ => assert!(r.is_ok(), "{st:?}: {r:?}"),
        }
    }
    assert_eq!(dels, w.cids.len());
    for f in w.unit_files() {
        assert!(f.exists(), "{}", f.display());
    }
    assert!(w.fx.path("etc/agent/agent.env").exists());
    assert!(w.fx.path("bin/rustkube").exists());
    assert_eq!(
        rerun_command(&layout, Role::All, keep_data),
        format!(
            "sudo {} uninstall --role all{} --bin {}",
            layout.bin.display(),
            if keep_data { " --keep-data" } else { "" },
            layout.bin.display()
        )
    );

    fs::write(&portmap, saved).unwrap();
    fs::set_permissions(&portmap, fs::Permissions::from_mode(0o755)).unwrap();
    let layout = w.resolve(keep_data);
    assert_eq!(layout.data_dirs, core::slice::from_ref(&w.data));
    let steps = w.plan(&layout, opts);
    let failed: Vec<String> = w
        .run(&layout, &steps)
        .into_iter()
        .filter_map(Result::err)
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
    w.fx.assert_deleted_by(&w.cids, "worker-cni");
    for f in w.unit_files() {
        assert!(!f.exists(), "{}", f.display());
    }
    assert!(!w.fx.path("bin/rustkube").exists());
    assert_eq!(w.data.exists(), keep_data);
    assert_eq!(w.fx.path("etc").exists(), keep_data);
    let mut unverified = Vec::new();
    assert!(scan::cni_attachments(&layout, &mut unverified).is_empty());

    let layout = w.resolve(keep_data);
    assert!(layout.data_dirs.is_empty(), "{:?}", layout.data_dirs);
    assert_eq!(w.plan(&layout, opts), []);
}

#[test]
fn f322_r3_1_failed_del_then_fresh_uninstall_without_persistence() {
    two_fresh_uninstalls(false, false);
}

#[test]
fn f322_r3_1_failed_del_then_fresh_uninstall_with_persistence() {
    two_fresh_uninstalls(true, false);
}

#[test]
fn f322_r3_1_failed_del_then_fresh_uninstall_keep_data() {
    two_fresh_uninstalls(false, true);
    two_fresh_uninstalls(true, true);
}

/// R3-3: a quoted or escaped worker setting in the new `agent.env` or the
/// legacy unit's `rustkube.env`, with or without persisted settings, and a
/// (non-legacy) agent unit `rustkube agent` refuses: every `--role` refuses
/// before a plan exists.
#[test]
fn f322_r3_3_unresolvable_worker_settings_refuse_every_role() {
    let quoted = [
        "RUSTKUBE_AGENT_ARGS=--data-dir '/srv/worker' --cni-bin-dir /opt/rk-cni\n",
        "RUSTKUBE_AGENT_ARGS=\"--data-dir /srv/my worker\"\n",
        "RUSTKUBE_AGENT_ARGS=--cni-bin-dir /opt/rk\\ cni\n",
        "RUSTKUBE_AGENT_ARGS=--cni-bin-dir /opt/a \\\n --data-dir /srv/w\n",
        "# a comment \\\nRUSTKUBE_AGENT_ARGS=--data-dir /srv/w\n",
        "RUSTKUBE_AGENT_ARGS=--cni-bin-dir $CNI\n",
    ];
    for persist in [false, true] {
        for env in quoted {
            let mut fx = Fixture::new();
            let data = fx.path("agent");
            if persist {
                rustkube_server_single::node_cni_settings::record(
                    &data,
                    Path::new("/etc/cni/net.d"),
                    &[PathBuf::from("/opt/rk-cni")],
                )
                .unwrap();
            }
            fx.agent(&data, env);
            for role in [Role::All, Role::Agent] {
                let e = fx.try_layout(role).unwrap_err();
                assert!(e.contains(service::AGENT_ENV_FILE), "{env:?} {role:?}: {e}");
            }
        }
    }
    // The legacy layout: a runnable agent unit reading rustkube.env.
    let mut fx = Fixture::new();
    fx.unit(
        service::AGENT_UNIT,
        format!(
            "[Service]\nEnvironmentFile=-{}\nExecStart={} agent --bootstrap-kubeconfig \
             /etc/rustkube/agent/bootstrap-kubeconfig --node-name w1 $RUSTKUBE_AGENT_ARGS\n",
            service::ENV_FILE,
            service::DEFAULT_BIN
        ),
    );
    fx.files.insert(
        PathBuf::from(service::ENV_FILE),
        "RUSTKUBE_AGENT_ARGS=--data-dir '/srv/worker'\n".to_owned(),
    );
    for role in [Role::All, Role::Agent] {
        let e = fx.try_layout(role).unwrap_err();
        assert!(e.contains(service::ENV_FILE), "{role:?}: {e}");
    }
    // A generated unit whose argv `rustkube agent` refuses: never softened
    // to a warning (only the rc16 `--join` unit is).
    let mut fx = Fixture::new();
    let data = fx.path("agent");
    fx.agent(&data, "RUSTKUBE_AGENT_ARGS=--no-such-flag\n");
    for role in [Role::All, Role::Agent] {
        let e = fx.try_layout(role).unwrap_err();
        assert!(e.contains(service::AGENT_UNIT), "{role:?}: {e}");
    }
}

/// R3-5: committed records garbled between the scan and the `DEL`. rk-cni's
/// own `DEL` tolerates a corrupt committed record (shown on one pod: it
/// runs the chain and succeeds), but uninstall has no config list of its
/// own to replay, so its read-error check fails those `DEL`s and is the
/// only thing keeping the data root: treated as "already gone" (no record
/// confirmed), the root would be removed with the records.
#[test]
fn f322_r3_5_unreadable_record_rk_cni_tolerates_keeps_the_root() {
    let fx = Fixture::new();
    let data = fx.path("data");
    let plugins = fx.plugin_dir("data-cni");
    let cids = fx.journal_pods(&data, "garbled");
    let mut layout = Layout::default();
    layout.data_dirs.push(data.clone());
    layout.set_cni_path(&data, vec![plugins.clone()], CniPathSource::Persisted);
    let steps = fx.plan(&layout, &cids);
    let journal = ResultJournal::new(data.join("cni"));
    for st in &steps {
        if let Step::CniDel(a) = st {
            let p = journal.committed_path(&a.network, &a.container_id, &a.ifname);
            assert!(p.is_file(), "{}", p.display());
            fs::write(&p, b"{garbled").unwrap();
        }
    }
    // rk-cni's DEL accepts the first pod's garbled record.
    let Some(Step::CniDel(first)) = steps.first() else {
        panic!("{steps:?}");
    };
    let rt = rk_cni::CniRuntime::new(rk_cni::CniRuntimeConfig {
        conf_dir: data.join("cni/net.d"),
        bin_dirs: vec![plugins],
        state_dir: data.join("cni"),
        netns_dir: data.join("cni/netns"),
        ..rk_cni::CniRuntimeConfig::default()
    });
    let att = Attachment::new(
        &first.container_id,
        fx.root.join("netns-gone").join(&first.container_id),
    );
    rt.del(&net_config(), &att).unwrap();
    assert!(
        fx.trace()
            .contains(&format!("data-cni:portmap:DEL:{}", first.container_id))
    );

    // The uninstall: the first pod is confirmed gone; the others' records
    // cannot be read, their DELs fail and the root holding them stays.
    let results = run(&layout, &steps);
    assert!(
        data.join("cni").is_dir(),
        "the root with the unreadable records was removed"
    );
    for (st, r) in steps.iter().zip(&results) {
        match st {
            Step::CniDel(a) if a.container_id == first.container_id => {
                assert!(r.is_ok(), "{r:?}");
            }
            Step::CniDel(_) => {
                let e = r.as_ref().unwrap_err();
                assert!(e.contains("not readable"), "{e}");
            }
            Step::RemoveTree(t) => {
                assert_eq!(t, &data);
                let e = r.as_ref().unwrap_err();
                assert!(e.contains("whose DEL failed"), "{e}");
            }
            other => panic!("{other:?}"),
        }
    }
    let mut unverified = Vec::new();
    scan::cni_attachments(&layout, &mut unverified);
    assert_eq!(unverified.len(), cids.len() - 1, "{unverified:?}");
}

/// The rc16 `--join` unit (a joining server's argv, which `rustkube agent`
/// refuses) is no second role for the colocation check: beside a server on
/// custom roots, `--keep-data` (where a colocation deviation refuses) still
/// resolves, with the legacy warning only; a runnable agent unit there is a
/// second role and refuses.
#[test]
fn f322_rc16_join_unit_is_the_server_role_everywhere() {
    let mut fx = Fixture::new();
    let server = fx.path("server");
    fx.server(&format!(
        "single-node: true\ndata-dir: {}\n",
        server.display()
    ));
    fx.unit(
        service::AGENT_UNIT,
        format!(
            "[Service]\nEnvironmentFile=-{}\nExecStart={} agent --join https://10.0.0.5:6443 \
             --token-file /etc/rustkube/join-token --data-dir {} $RUSTKUBE_AGENT_ARGS\n",
            service::ENV_FILE,
            service::DEFAULT_BIN,
            service::AGENT_DATA_DIR
        ),
    );
    let (layout, warnings) = fx.resolve(Role::All, true).unwrap();
    assert!(warnings.iter().any(|w| w.contains("rc16")), "{warnings:?}");
    assert!(
        !warnings.iter().any(|w| w.contains("nothing was changed")),
        "{warnings:?}"
    );
    assert_eq!(layout.data_dirs, core::slice::from_ref(&server));
    // It is the server role: `--role server` targets it beside the server unit.
    let (layout, _) = fx.resolve(Role::Server, false).unwrap();
    for unit in [service::SERVER_UNIT, service::AGENT_UNIT] {
        assert!(layout.units.iter().any(|u| u == unit), "{:?}", layout.units);
    }
    assert_eq!(layout.data_dirs, core::slice::from_ref(&server));
    // No agent role is installed: `--role agent` refuses, naming the remedy.
    let e = fx.resolve(Role::Agent, false).unwrap_err();
    assert!(
        e.contains("nothing to uninstall for the agent role")
            && e.contains("Nothing was changed")
            && e.contains("--role server"),
        "{e}"
    );
    // A runnable agent unit on custom roots beside it: refused.
    let mut fx = Fixture::new();
    fx.server(&format!(
        "single-node: true\ndata-dir: {}\n",
        fx.path("server").display()
    ));
    let agent = fx.path("agent");
    fx.agent(&agent, "");
    let e = fx.resolve(Role::All, true).unwrap_err();
    assert!(e.contains("nothing was changed"), "{e}");
}

#[test]
fn f342_the_logind_dropin_follows_the_staying_role() {
    let host = |agent_env: &str| {
        let mut fx = Fixture::new();
        fx.voter();
        fx.agent(Path::new(service::AGENT_DATA_DIR), agent_env);
        fx
    };
    let kept = |fx: &Fixture, role| fx.resolve(role, false).unwrap().0.keep_logind_dropin;
    let fx = host("");
    // The agent stays and arms graceful node shutdown (the default): kept.
    assert!(kept(&fx, Role::Server));
    // The staying voter runs no node, so nothing arms it: removed.
    assert!(!kept(&fx, Role::Agent));
    assert!(!kept(&fx, Role::All));
    // A staying agent with graceful node shutdown off: removed.
    let fx = host("RUSTKUBE_AGENT_ARGS=--shutdown-grace-period 0\n");
    assert!(!kept(&fx, Role::Server));
    // A server alone: no role stays.
    let mut fx = Fixture::new();
    fx.server("data-dir: /var/lib/rustkube\n");
    assert!(!kept(&fx, Role::Server));
}
