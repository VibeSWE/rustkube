//! F-322: `rustkube uninstall`'s CNI `DEL` finds the plugins where each
//! node's `ADD` did, through the uninstall's own resolution
//! ([`resolve_roles`]: units → each role's own unit environment → layout →
//! scope → persisted settings), journal scan, [`plan`] and
//! [`exec::execute`], on a temp host:
//!
//! * new unit layout (server: `rustkube.env` → `RUSTKUBE_CONFIG`; agent:
//!   `agent/agent.env` + its literal argv), non-default data and plugin
//!   dirs, nothing persisted (nodes started by an older binary);
//! * a voter and a joined agent on one host (dual-role): a role scope
//!   refuses; `--role all` plans only the fixed trees and deletes each
//!   node's attachments with its own plugins;
//! * persisted settings first, earlier dirs and the configuration after;
//! * R3-1: a standalone worker with its own data root whose `DEL`s fail,
//!   then two fresh, independently resolved full uninstalls (with and
//!   without persisted settings and `--keep-data`): the first keeps the
//!   unit, env files, binary and journals, the second finds the same root
//!   and deletes everything, a third is a no-op;
//! * R3-5: committed records garbled between scan and `DEL`, which rk-cni's
//!   own `DEL` tolerates: uninstall's read-error check alone keeps the root;
//! * the rc16 `--join` unit: beside a server a dual-role host (any unit is
//!   evidence), alone the server role's (never followed as an agent);
//! * R3-3: quoted / escaped agent settings in either env file layout, and
//!   an agent unit `rustkube agent` refuses, refuse every `--role` before a
//!   plan exists.
//! * the plugins run only through handles on the plugin dirs, which
//!   `CNI_PATH` names too (a delegated IPAM plugin is found through them).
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
use rustkube::colocation::{Host, Meta, Probe};
use rustkube::hostroles::{UnitState, file_units, read_file};
use rustkube::service;
use rustkube::uninstall::DUAL_ROLE_SCOPE;
use rustkube::uninstall::handles::{self, Handles};
use rustkube::uninstall::{
    CNI_NETWORK, CniAttachment, CniPathSource, Layout, Options, Role, Scan, Step, exec, plan,
    rerun_command, resolve_roles, scan,
};

/// `layout`'s fixed roots ([`handles::roots`], the fixture's: unset ones
/// left out) opened as uninstall opens them.
fn open_handles(layout: &Layout) -> Handles {
    let mut roots = handles::roots(layout);
    roots.retain(|r| !r.as_os_str().is_empty());
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
    Handles::open(&roots, &mountinfo).unwrap()
}

/// The journal scan of `scan` ([`scan::cni_sources`]) over `layout`'s data
/// dirs through `h`, on an empty mount table: no fixture source is unsafe
/// (asserted). Unreadable dirs and records go to `unverified`.
fn scan_with(
    h: &Handles,
    layout: &Layout,
    unverified: &mut Vec<(PathBuf, String)>,
) -> Vec<CniAttachment> {
    let (mut out, mut warnings) = (Vec::new(), Vec::new());
    let (dirs, unsafe_paths) = (&layout.data_dirs, &layout.unsafe_paths);
    scan::cni_sources(
        dirs,
        unsafe_paths,
        &Host,
        Some(&[]),
        h,
        &mut out,
        unverified,
        &mut warnings,
    );
    assert!(warnings.is_empty(), "{warnings:?}");
    out
}

/// [`scan_with`] through fresh handles.
fn journal_scan(layout: &Layout, unverified: &mut Vec<(PathBuf, String)>) -> Vec<CniAttachment> {
    scan_with(&open_handles(layout), layout, unverified)
}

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
            load_state: "loaded".to_owned(),
            active: true,
            active_state: "active".to_owned(),
            sub_state: "running".to_owned(),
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
        let cni = journal_scan(layout, &mut unverified);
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

/// The act phase as uninstall runs it after the stops: fresh handles, the
/// journal scan through them, then `steps`, pinned and run.
fn run(layout: &Layout, steps: &[Step]) -> Vec<Result<(), String>> {
    let h = open_handles(layout);
    scan_with(&h, layout, &mut Vec::new());
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let pins = h.pin_plan(layout, steps, &mountinfo);
    let mut err = Vec::new();
    exec::execute(&h, &pins, layout, steps, &mut err, true)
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
    assert_eq!(journal_scan(&wrong, &mut unverified).len(), cids.len());
    assert!(fx.trace().is_empty());
}

/// A server host and a worker host (one role each; both roles on one host
/// are a dual-role host, [`f322_dual_role_host_is_removed_whole_with_each_nodes_plugins`]):
/// without a persisted record each node's DEL searches its own unit's
/// configured plugin dirs, and its data dir goes once they succeeded.
#[test]
fn f322_new_units_without_persistence_use_each_roles_own_unit_config() {
    for (name, agent_role) in [("server", false), ("agent", true)] {
        let mut fx = Fixture::new();
        let data = fx.path(&format!("{name}-data"));
        let bin = fx.plugin_dir(&format!("{name}-cni"));
        let cids = fx.journal_pods(&data, name);
        if agent_role {
            let env = format!("RUSTKUBE_AGENT_ARGS=--cni-bin-dir {}\n", bin.display());
            fx.agent(&data, &env);
        } else {
            fx.server(&format!(
                "single-node: true\ndata-dir: {}\ncni-bin-dir: {}\n",
                data.display(),
                bin.display()
            ));
        }
        // A worker host: the (absent) server's defaults are not fixture roots.
        let (mut layout, _) = fx.try_layout(Role::All).unwrap();
        assert!(!layout.fixed_layout, "{name}");
        layout.data_dirs.retain(|d| d.starts_with(&fx.root));
        assert_eq!(layout.data_dirs, core::slice::from_ref(&data), "{name}");
        assert_eq!(layout.cni_search_path(&data.join("cni")), [bin], "{name}");
        if agent_role {
            assert_fails_closed(&fx, &layout, &data, &cids);
        }
        run_ok(&layout, &fx.plan(&layout, &cids));
        fx.assert_deleted_by(&cids, &format!("{name}-cni"));
        let mut unverified = Vec::new();
        assert!(journal_scan(&layout, &mut unverified).is_empty());
        assert!(
            !data.exists(),
            "{name}: the data dir goes once its DELs succeeded"
        );
    }
}

/// F-324 r6 on a host with both roles: a role scope is refused before any
/// step (S1); `--role all` plans the fixed trees only (S2: custom roots are
/// a warning and never removed), and the DEL of the agent's journals still
/// searches the agent's own configured plugin dir (a search path, never a
/// removal target).
#[test]
fn f322_dual_role_host_is_removed_whole_with_each_nodes_plugins() {
    let mut fx = Fixture::new();
    fx.voter();
    fx.agent(
        Path::new(service::AGENT_DATA_DIR),
        "RUSTKUBE_AGENT_ARGS=--cni-bin-dir /opt/agent-cni\n",
    );
    for role in [Role::Agent, Role::Server] {
        assert_eq!(
            fx.try_layout(role).unwrap_err(),
            DUAL_ROLE_SCOPE,
            "{role:?}"
        );
    }
    let (layout, warnings) = fx.try_layout(Role::All).unwrap();
    assert!(layout.fixed_layout && layout.agent.is_some());
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("only the fixed default paths")),
        "{warnings:?}"
    );
    let agent = PathBuf::from(service::AGENT_DATA_DIR);
    assert_eq!(
        layout.cni_search_path(&agent.join("cni")).first(),
        Some(&PathBuf::from("/opt/agent-cni"))
    );
    // Custom roots: still both roles, still `--role all` only, and the
    // configured roots are never planned.
    let mut fx = Fixture::new();
    let voter = fx.path("voter");
    let worker = fx.path("worker");
    fx.server(&format!(
        "disable-agent: true\nenable-agent-join: true\ndata-dir: {}\n",
        voter.display()
    ));
    fx.agent(&worker, "");
    assert_eq!(fx.try_layout(Role::Agent).unwrap_err(), DUAL_ROLE_SCOPE);
    let (layout, _) = fx.try_layout(Role::All).unwrap();
    assert!(layout.fixed_layout);
    assert!(
        !layout.data_dirs.contains(&voter) && !layout.data_dirs.contains(&worker),
        "{:?}",
        layout.data_dirs
    );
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
        let cni = journal_scan(layout, &mut unverified);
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
        let h = open_handles(layout);
        scan_with(&h, layout, &mut Vec::new());
        let mut err = Vec::new();
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
        let pins = h.pin_plan(layout, steps, &mountinfo);
        exec::execute_by(
            &pins,
            layout,
            steps,
            &mut err,
            true,
            &mut |st, pin| match st {
                Step::CniDel(_) | Step::RemoveTree(_) | Step::RemoveFile(_) => {
                    exec::run_pinned(&h, layout, st, pin, &mut exec::HostNftCleanup)
                }
                _ => Ok(()),
            },
        )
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
    assert!(journal_scan(&layout, &mut unverified).is_empty());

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
    // Every case is checked; all that are not refused (naming the env file)
    // are reported together.
    let mut accepted = Vec::new();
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
                match fx.try_layout(role) {
                    Err(e) if e.contains(service::AGENT_ENV_FILE) => {}
                    Err(e) => accepted.push(format!("{env:?} {role:?}: other refusal: {e}")),
                    Ok(_) => accepted.push(format!("{env:?} {role:?}: resolved, not refused")),
                }
            }
        }
    }
    // A dual-role host: an agent unit whose settings do not resolve refuses
    // plain `--role all` too (its plugin dirs are unknown), naming the
    // sequence that removes the worker's units; the default dual layout,
    // whose settings resolve, does not (the unattended rollback).
    let mut fx = Fixture::new();
    fx.voter();
    let env = "RUSTKUBE_AGENT_ARGS=--no-such-flag\n";
    fx.agent(Path::new(service::AGENT_DATA_DIR), env);
    for keep in [false, true] {
        match fx.resolve(Role::All, keep) {
            Err(e) if e.contains("its settings cannot be read") => {
                assert!(
                    e.contains("systemctl disable --now") && e.contains("nothing was changed"),
                    "{e}"
                );
            }
            other => accepted.push(format!("dual host {env:?} keep {keep}: {other:?}")),
        }
    }
    assert!(
        accepted.is_empty(),
        "unresolvable worker settings not refused:\n{}",
        accepted.join("\n")
    );
    let mut fx = Fixture::new();
    fx.voter();
    fx.agent(Path::new(service::AGENT_DATA_DIR), "");
    assert!(fx.resolve(Role::All, true).unwrap().0.fixed_layout);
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
/// only thing keeping the data root: taken for "already gone" (a `DEL`
/// with nothing to do), the root would be removed with the records.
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
    let Some(Step::CniDel(first)) = steps.first().cloned() else {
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

    // The uninstall, planned again: the first pod is gone (no step); the
    // others' records cannot be read, their DELs fail and the root holding
    // them stays.
    let steps: Vec<Step> = steps
        .into_iter()
        .filter(|st| !matches!(st, Step::CniDel(a) if a.container_id == first.container_id))
        .collect();
    let results = run(&layout, &steps);
    assert!(
        data.join("cni").is_dir(),
        "the root with the unreadable records was removed"
    );
    for (st, r) in steps.iter().zip(&results) {
        match st {
            Step::CniDel(_) => {
                let e = r.as_ref().unwrap_err();
                assert!(e.contains("no CNI DEL"), "{e}");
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
    journal_scan(&layout, &mut unverified);
    assert_eq!(unverified.len(), cids.len() - 1, "{unverified:?}");
}

/// The rc16 `--join` unit (a joining server's argv, which `rustkube agent`
/// refuses). Beside a server it is agent evidence (r7 R6-1: any unit is):
/// a dual-role host, so a role scope refuses (S1) and `--role all
/// --keep-data` plans the fixed trees, its settings only a warning. Alone
/// it is the server role's: `--role server` removes it, `--role agent`
/// refuses naming the remedy, and `--role all --keep-data` warns only.
#[test]
fn f322_rc16_join_unit_is_the_server_role_everywhere() {
    let rc16 = |fx: &mut Fixture| {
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
    };
    let refused = |w: &[String]| w.iter().any(|w| w.contains("nothing was changed"));
    // Beside a server on custom roots: dual.
    let mut fx = Fixture::new();
    let server = fx.path("server");
    fx.server(&format!(
        "single-node: true\ndata-dir: {}\n",
        server.display()
    ));
    rc16(&mut fx);
    for role in [Role::Server, Role::Agent] {
        assert_eq!(fx.resolve(role, false).unwrap_err(), DUAL_ROLE_SCOPE);
    }
    let (layout, warnings) = fx.resolve(Role::All, true).unwrap();
    assert!(layout.fixed_layout, "{layout:?}");
    assert!(
        !layout.data_dirs.contains(&server),
        "{:?}",
        layout.data_dirs
    );
    assert!(warnings.iter().any(|w| w.contains("rc16")), "{warnings:?}");
    assert!(!refused(&warnings), "{warnings:?}");
    // Alone: the server role's.
    let mut fx = Fixture::new();
    rc16(&mut fx);
    let (layout, warnings) = fx.resolve(Role::All, true).unwrap();
    assert!(!layout.fixed_layout, "{layout:?}");
    // never followed: its default data dir is not added (as an agent).
    let agent_dir = PathBuf::from(service::AGENT_DATA_DIR);
    assert!(
        !layout.data_dirs.contains(&agent_dir),
        "{:?}",
        layout.data_dirs
    );
    assert!(warnings.iter().any(|w| w.contains("rc16")), "{warnings:?}");
    assert!(!refused(&warnings), "{warnings:?}");
    let (layout, _) = fx.resolve(Role::Server, false).unwrap();
    assert!(
        layout.units.iter().any(|u| u == service::AGENT_UNIT),
        "{:?}",
        layout.units
    );
    let e = fx.resolve(Role::Agent, false).unwrap_err();
    assert!(
        e.contains("nothing to uninstall for the agent role")
            && e.contains("Nothing was changed")
            && e.contains("--role server"),
        "{e}"
    );
}

/// F-342: the logind drop-in goes when no role stays: on a dual-role host
/// only `--role all` runs (S1), and a single-role host keeps nothing, except
/// `--role agent` beside a server that runs its own node (graceful node
/// shutdown on by default): that server stays and keeps it.
#[test]
fn f342_the_logind_dropin_goes_when_no_role_stays() {
    let kept = |fx: &Fixture, role, keep| fx.resolve(role, keep).map(|(l, _)| l.keep_logind_dropin);
    let mut fx = Fixture::new();
    fx.voter();
    fx.agent(Path::new(service::AGENT_DATA_DIR), "");
    for keep in [false, true] {
        assert_eq!(kept(&fx, Role::All, keep), Ok(false));
        for role in [Role::Server, Role::Agent] {
            assert_eq!(kept(&fx, role, keep), Err(DUAL_ROLE_SCOPE.to_owned()));
        }
    }
    let mut fx = Fixture::new();
    fx.server("single-node: true\ndata-dir: /var/lib/rustkube\n");
    assert_eq!(kept(&fx, Role::Server, false), Ok(false));
    assert_eq!(
        kept(&fx, Role::Agent, false),
        Ok(true),
        "a staying node server"
    );
    let mut fx = Fixture::new();
    fx.voter();
    assert_eq!(
        kept(&fx, Role::Agent, false),
        Ok(false),
        "a voter runs no node"
    );
    let mut fx = Fixture::new();
    let data = fx.path("agent");
    fx.agent(&data, "");
    assert_eq!(kept(&fx, Role::Agent, false), Ok(false));
}

/// F-322 (U5/U6): the `DEL` runs plugins only through handles on the plugin
/// dirs, and `CNI_PATH` names the same handles: a plugin's delegated IPAM
/// plugin is found through them in the plugin's own process (the handles
/// are inherited for the `DEL`), and every attachment is deleted.
#[test]
fn f322_del_runs_plugins_through_the_plugin_dir_handles() {
    let fx = Fixture::new();
    let data = fx.path("data");
    let plugins = fx.plugin_dir("pinned-cni");
    // ptp delegates its IPAM by `CNI_PATH`, as the reference plugins do.
    fs::write(
        plugins.join("ptp"),
        format!(
            r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "ptp:$CNI_COMMAND:$CNI_PATH" >> "{root}/trace.log"
for d in $(echo "$CNI_PATH" | tr ':' ' '); do
  if [ -x "$d/host-local" ]; then echo '{{}}' | "$d/host-local"; exit $?; fi
done
exit 1
"#,
            root = fx.root.display()
        ),
    )
    .unwrap();
    let ipam = plugins.join("host-local");
    fs::write(
        &ipam,
        format!(
            "#!/bin/sh\ncat >/dev/null\necho \"host-local:$CNI_COMMAND:$CNI_CONTAINERID\" >> \
             \"{}/trace.log\"\nexit 0\n",
            fx.root.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&ipam, fs::Permissions::from_mode(0o755)).unwrap();
    let cids = fx.journal_pods(&data, "pinned");
    let mut layout = Layout::default();
    layout.data_dirs.push(data.clone());
    layout.set_cni_path(&data, vec![plugins], CniPathSource::Persisted);
    let steps = fx.plan(&layout, &cids);
    run_ok(&layout, &steps);
    let trace = fx.trace();
    let ptp: Vec<&str> = trace
        .lines()
        .filter_map(|l| l.strip_prefix("ptp:DEL:"))
        .collect();
    assert_eq!(ptp.len(), cids.len(), "{trace}");
    assert!(
        ptp.iter().all(|p| p.starts_with("/proc/self/fd/")),
        "the plugins did not run through the plugin dir handles: {trace}"
    );
    for cid in &cids {
        assert!(
            trace.lines().any(|l| l == format!("host-local:DEL:{cid}")),
            "{cid}: the delegated IPAM plugin was not found through CNI_PATH: {trace}"
        );
    }
    assert!(!data.exists(), "every DEL succeeded, the data dir goes");
}
