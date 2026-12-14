//! F-322: `rustkube uninstall`'s CNI `DEL` finds the plugins where each
//! node's `ADD` did, through the uninstall's own resolution
//! ([`resolve_units`]: units → each role's own unit environment → layout →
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
use rustkube::hostroles::UnitState;
use rustkube::service;
use rustkube::uninstall::{
    CNI_NETWORK, CniPathSource, Layout, Options, Role, Scan, Step, exec, plan, resolve_units, scan,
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
    fn started(&self, _: u32) -> Option<i64> {
        None
    }
    fn cmdline(&self, _: u32) -> Option<Vec<String>> {
        None
    }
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
        let cfg = NetworkConfigList::from_json_str(
            &format!(
                r#"{{"cniVersion":"1.1.0","name":"{CNI_NETWORK}","plugins":[
                    {{"type":"ptp","ipam":{{"type":"host-local"}}}},
                    {{"type":"portmap","capabilities":{{"portMappings":true}}}}]}}"#
            ),
            true,
        )
        .unwrap();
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
        let read = |p: &Path| {
            self.files
                .get(p)
                .cloned()
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        };
        let mut layout = Layout::default();
        let mut warnings = Vec::new();
        resolve_units(
            &mut layout,
            role,
            false,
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

    /// Nothing of `cids` was touched: no plugin ran for them, every lease
    /// and committed record is still there.
    fn assert_untouched(&self, data: &Path, cids: &[String]) {
        let trace = self.trace();
        let journal = ResultJournal::new(data.join("cni"));
        let committed: Vec<String> = journal
            .list_committed()
            .unwrap()
            .into_iter()
            .map(|e| e.container_id)
            .collect();
        for cid in cids {
            assert!(!trace.contains(cid.as_str()), "{trace}");
            assert!(committed.contains(cid), "{committed:?}");
            for p in PLUGINS {
                assert!(
                    self.root.join(format!("lease-{p}-{cid}")).exists(),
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
    // `--role all` warns and removes both.
    assert!(fx.try_layout(Role::Agent).is_err());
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
    fx.server("data-dir: /var/lib/rustkube\ndisable-agent: true\n");
    fx.agent(
        Path::new(service::AGENT_DATA_DIR),
        "RUSTKUBE_AGENT_ARGS=--cni-bin-dir /opt/agent-cni\n",
    );
    let (layout, _) = fx.try_layout(Role::Agent).unwrap();
    let agent = PathBuf::from(service::AGENT_DATA_DIR);
    assert_eq!(layout.data_dirs, core::slice::from_ref(&agent));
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
