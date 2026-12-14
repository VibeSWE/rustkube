//! F-322: `rustkube uninstall`'s CNI `DEL` finds the plugins where the
//! node's `ADD` did, through the uninstall's own discovery
//! ([`Layout::add_installed`] → journal scan → [`plan`] → [`exec::execute`])
//! on a temp host:
//!
//! * a node started by an older binary (no persisted settings): the server
//!   config the unit environment file's `RUSTKUBE_CONFIG` selects, and a
//!   worker whose `RUSTKUBE_AGENT_ARGS` names a custom data dir and a
//!   quoted plugin dir with a space;
//! * a node that persisted its search path, which wins over its config.
//!
//! Every attachment is deleted by the fake plugins of that dir (each
//! plugin's lease gone, every journal record removed, the rescan empty). A
//! search path without the plugins fails every `DEL`, keeps every record,
//! and keeps the data dir holding them although the plan removes it.
//!
//! Safety: the layout starts empty (no default `/var/lib/rustkube*`
//! roots), and before anything executes every data dir, journal dir,
//! container id and plan step is asserted to belong to the fixture.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use rk_cni::{Attachment, CniResult, JournalEntry, NetworkConfigList, ResultJournal};
use rustkube::uninstall::{
    CNI_NETWORK, InstalledSources, Layout, Options, Scan, Step, exec, plan, scan,
};

const PODS: u32 = 5;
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

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        Self { _tmp: tmp, root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// The fake plugins in `<root>/<rel>`.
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
    /// leave them, each with one lease file per plugin; a `pki/` dir marks
    /// `data` as holding RustKube state.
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

    /// `rustkube uninstall`'s layout for this host: an empty layout (no
    /// default roots) plus what the installed units run with.
    fn layout(&self, server_yaml: &str, env: Option<&str>) -> Layout {
        let default_config = self.path("config.yaml");
        fs::write(&default_config, server_yaml).unwrap();
        let mut layout = Layout::default();
        let warnings = layout.add_installed(&InstalledSources {
            env_file: env.map(str::to_owned),
            process_config: None,
            default_config,
        });
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!layout.data_dirs.is_empty());
        for d in &layout.data_dirs {
            assert!(
                d.starts_with(&self.root),
                "not a fixture root: {}",
                d.display()
            );
        }
        layout
    }

    /// The plan for `layout`'s journals (it removes the existing data
    /// dirs, which hold state), every step checked to be the fixture's.
    fn plan(&self, layout: &Layout, cids: &[String]) -> Vec<Step> {
        let mut warnings = Vec::new();
        let cni = scan::cni_attachments(layout, &mut warnings);
        assert!(warnings.is_empty(), "{warnings:?}");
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

    /// Every attachment was deleted by the plugins of dir `tag` (only) in
    /// reverse chain order, its leases are gone, and nothing is journaled
    /// any more.
    fn assert_all_deleted(&self, layout: &Layout, data: &Path, cids: &[String], tag: &str) {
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
        let mut warnings = Vec::new();
        let left = scan::cni_attachments(layout, &mut warnings);
        assert!(
            left.iter().all(|a| !cids.contains(&a.container_id)),
            "{left:?}"
        );
        if !data.join("cni").is_dir() {
            return; // removed with its data dir
        }
        let journal = ResultJournal::new(data.join("cni"));
        assert!(journal.list_committed().unwrap().is_empty());
        assert!(journal.list_pending().unwrap().is_empty());
        assert!(journal.list_deleting().unwrap().is_empty());
    }
}

fn run(layout: &Layout, steps: &[Step]) -> Vec<Result<(), String>> {
    let mut err = Vec::new();
    exec::execute(layout, steps, &mut err, true)
}

/// Fails closed with `layout`'s journals of `data` pointed at a dir
/// without plugins: every DEL fails naming where it looked, every record
/// stays, and the data dir holding them is kept.
fn assert_fails_closed(fx: &Fixture, layout: &Layout, data: &Path, cids: &[String]) {
    let empty = fx.path("no-plugins");
    fs::create_dir_all(&empty).unwrap();
    let mut wrong = layout.clone();
    wrong.set_cni_path(
        data,
        vec![empty.clone()],
        rustkube::uninstall::CniPathSource::Persisted,
    );
    let steps = fx.plan(&wrong, cids);
    let dels = steps
        .iter()
        .filter(|s| matches!(s, Step::CniDel(_)))
        .count();
    assert_eq!(dels, cids.len(), "{steps:?}");
    let results = run(&wrong, &steps);
    for (st, r) in steps.iter().zip(&results) {
        let e = r.as_ref().unwrap_err();
        match st {
            Step::CniDel(_) => {
                assert!(e.contains("portmap") && e.contains("not found in"), "{e}");
                assert!(e.contains(empty.to_str().unwrap()), "{e}");
            }
            _ => assert!(e.contains("whose DEL failed"), "{st:?}: {e}"),
        }
    }
    assert!(data.join("cni").is_dir(), "the journal dir was removed");
    let mut warnings = Vec::new();
    assert_eq!(
        scan::cni_attachments(layout, &mut warnings).len(),
        cids.len()
    );
    assert!(fx.trace().is_empty());
}

#[test]
fn f322_rc16_server_config_selected_by_the_unit_env_file() {
    let fx = Fixture::new();
    let data = fx.path("node data");
    let bin = fx.plugin_dir("rk cni bin");
    let cids = fx.journal_pods(&data, "server");
    // config.yaml names other dirs; the env file selects node.yaml.
    let node = fx.path("node.yaml");
    fs::write(
        &node,
        format!(
            "single-node: true\ndata-dir: {}\ncni-bin-dir: {}\n",
            data.display(),
            bin.display()
        ),
    )
    .unwrap();
    let default_yaml = format!(
        "single-node: true\ndata-dir: {}\ncni-bin-dir: /nonexistent/cni\n",
        fx.path("other").display()
    );
    let env = format!(
        "HTTPS_PROXY=http://proxy:3128\nRUSTKUBE_CONFIG='{}'\n",
        node.display()
    );
    let layout = fx.layout(&default_yaml, Some(&env));
    assert_eq!(layout.data_dirs, core::slice::from_ref(&data));
    assert_eq!(layout.cni_search_path(&data.join("cni")), [bin]);

    assert_fails_closed(&fx, &layout, &data, &cids);

    let steps = fx.plan(&layout, &cids);
    let failed: Vec<String> = run(&layout, &steps)
        .into_iter()
        .filter_map(Result::err)
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
    fx.assert_all_deleted(&layout, &data, &cids, "rk cni bin");
    assert!(
        !data.exists(),
        "the data dir is removed once its DELs succeeded"
    );
}

#[test]
fn f322_rc16_worker_custom_data_dir_and_quoted_bin_dir() {
    let fx = Fixture::new();
    let server = fx.path("server");
    let agent = fx.path("agent data");
    let bin = fx.plugin_dir("opt/rk cni");
    let cids = fx.journal_pods(&agent, "worker");
    let server_yaml = format!("single-node: true\ndata-dir: {}\n", server.display());
    let env = format!(
        "RUSTKUBE_AGENT_ARGS=\"--node-name w1 --cni-bin-dir=/nonexistent/cni \\\n --data-dir '{}' --cni-bin-dir '{}'\"\n",
        agent.display(),
        bin.display()
    );
    let layout = fx.layout(&server_yaml, Some(&env));
    assert_eq!(layout.data_dirs, [server.clone(), agent.clone()]);
    assert_eq!(layout.cni_search_path(&agent.join("cni")), [bin]);

    assert_fails_closed(&fx, &layout, &agent, &cids);

    let steps = fx.plan(&layout, &cids);
    let failed: Vec<String> = run(&layout, &steps)
        .into_iter()
        .filter_map(Result::err)
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
    fx.assert_all_deleted(&layout, &agent, &cids, "opt/rk cni");
    // Without --cni-bin-dir the custom data dir is still discovered (its
    // DEL then searches the default dirs: not executed here).
    let other = fx.path("w2");
    let cids2 = fx.journal_pods(&other, "w2");
    let env = format!("RUSTKUBE_AGENT_ARGS=--data-dir={}\n", other.display());
    let layout = fx.layout(&server_yaml, Some(&env));
    let dels = fx
        .plan(&layout, &cids2)
        .into_iter()
        .filter(|s| matches!(s, Step::CniDel(_)))
        .count();
    assert_eq!(dels, cids2.len());
}

#[test]
fn f322_persisted_search_path_wins_and_keeps_earlier_dirs() {
    let fx = Fixture::new();
    let data = fx.path("data");
    let old = fx.plugin_dir("old-cni");
    let new = fx.path("new-cni");
    fs::create_dir_all(&new).unwrap();
    let cids = fx.journal_pods(&data, "persisted");
    // Added with `old`, restarted with `new` (no plugins there yet); the
    // config names neither.
    let settings = rustkube_server_single::node_cni_settings::record;
    settings(
        &data,
        Path::new("/etc/cni/net.d"),
        core::slice::from_ref(&old),
    )
    .unwrap();
    settings(
        &data,
        Path::new("/etc/cni/net.d"),
        core::slice::from_ref(&new),
    )
    .unwrap();
    let yaml = format!(
        "single-node: true\ndata-dir: {}\ncni-bin-dir: /nonexistent/cni\n",
        data.display()
    );
    let layout = fx.layout(&yaml, None);
    assert_eq!(layout.cni_search_path(&data.join("cni")), [new, old]);

    let steps = fx.plan(&layout, &cids);
    let failed: Vec<String> = run(&layout, &steps)
        .into_iter()
        .filter_map(Result::err)
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
    fx.assert_all_deleted(&layout, &data, &cids, "old-cni");
}

#[test]
fn f322_voter_and_joined_agent_on_one_host_each_use_their_own_plugins() {
    let fx = Fixture::new();
    let server = fx.path("server");
    let agent = fx.path("agent");
    // The server (persisted at startup) and the agent (started by an older
    // binary: configured only) use different plugin dirs; the server's
    // config names yet another one, which must lose to its record.
    let server_bin = fx.plugin_dir("server-cni");
    let agent_bin = fx.plugin_dir("agent-cni");
    let server_cids = fx.journal_pods(&server, "voter");
    let agent_cids = fx.journal_pods(&agent, "agent");
    rustkube_server_single::node_cni_settings::record(
        &server,
        Path::new("/etc/cni/net.d"),
        core::slice::from_ref(&server_bin),
    )
    .unwrap();
    let yaml = format!(
        "single-node: true\ndata-dir: {}\ncni-bin-dir: /nonexistent/cni\n",
        server.display()
    );
    let env = format!(
        "RUSTKUBE_AGENT_ARGS=\"--data-dir {} --cni-bin-dir {}\"\n",
        agent.display(),
        agent_bin.display()
    );
    let layout = fx.layout(&yaml, Some(&env));
    assert_eq!(layout.data_dirs, [server.clone(), agent.clone()]);
    assert_eq!(layout.cni_search_path(&server.join("cni")), [server_bin]);
    assert_eq!(layout.cni_search_path(&agent.join("cni")), [agent_bin]);

    let all: Vec<String> = server_cids.iter().chain(&agent_cids).cloned().collect();
    let steps = fx.plan(&layout, &all);
    let dels = steps
        .iter()
        .filter(|s| matches!(s, Step::CniDel(_)))
        .count();
    assert_eq!(dels, all.len(), "{steps:?}");
    let failed: Vec<String> = run(&layout, &steps)
        .into_iter()
        .filter_map(Result::err)
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
    fx.assert_all_deleted(&layout, &server, &server_cids, "server-cni");
    fx.assert_all_deleted(&layout, &agent, &agent_cids, "agent-cni");
}
