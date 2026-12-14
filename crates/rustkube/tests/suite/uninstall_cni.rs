//! DO-NOT-LAND negative control for F-322 on the base.
//! F-322: `rustkube uninstall`'s CNI `DEL` finds the plugins where the
//! node's `ADD` did: a server whose `config.yaml` names a non-default
//! `cni-bin-dir` gets every journaled attachment deleted through the
//! plugins in that dir (each plugin's lease gone, every journal record
//! removed), and a search path without the plugins fails every step and
//! keeps every record, so the attachments stay reported.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use rk_cni::{Attachment, CniResult, JournalEntry, NetworkConfigList, ResultJournal};
use rustkube::uninstall::{CNI_NETWORK, CniAttachment, Layout, Step, exec};

const PODS: u32 = 5;
const PLUGINS: [&str; 2] = ["ptp", "portmap"];

/// A plugin that records each `DEL` and removes its per-attachment lease.
fn fake_plugin(name: &str, root: &Path) -> String {
    format!(
        r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "{name}:$CNI_COMMAND:$CNI_CONTAINERID" >> "{root}/trace.log"
if [ "$CNI_COMMAND" = "DEL" ]; then rm -f "{root}/lease-{name}-$CNI_CONTAINERID"; fi
exit 0
"#,
        root = root.display()
    )
}

/// `PODS` committed attachments in `<data>/cni`, as the server's `ADD`s
/// leave them, each with one lease file per plugin.
fn journal_pods(root: &Path, data: &Path) -> Vec<String> {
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
            let cid = rk_cni::derive_sandbox_container_id(&format!("f322-pod-{i}"), 0);
            let att = Attachment::new(&cid, root.join("netns-gone").join(&cid));
            let entry = JournalEntry::new_pending(&cfg, &att);
            journal.write_pending(&entry).unwrap();
            let result = CniResult {
                cni_version: "1.1.0".to_owned(),
                ..CniResult::default()
            };
            journal.commit(&entry, result).unwrap();
            for p in PLUGINS {
                fs::write(root.join(format!("lease-{p}-{cid}")), b"").unwrap();
            }
            cid
        })
        .collect()
}

fn cni_del_all(
    layout: &Layout,
    data: &Path,
    cids: &[String],
) -> (Vec<CniAttachment>, Vec<Result<(), String>>) {
    let atts: Vec<CniAttachment> = cids
        .iter()
        .map(|c| CniAttachment {
            state_dir: data.join("cni"),
            network: CNI_NETWORK.to_owned(),
            container_id: c.clone(),
            ifname: "eth0".to_owned(),
            host_ifaces: Vec::new(),
        })
        .collect();
    let steps: Vec<Step> = atts.iter().cloned().map(Step::CniDel).collect();
    let mut err = Vec::new();
    let results = exec::execute(layout, &steps, &mut err, true);
    (atts, results)
}

#[test]
fn f322_uninstall_cni_del_uses_the_configured_cni_bin_dir() {
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path();
    let data = root.join("data");
    let bin = root.join("rk-rehearsal-cni");
    let empty = root.join("no-plugins");
    for d in [&data, &bin, &empty] {
        fs::create_dir_all(d).unwrap();
    }
    for p in PLUGINS {
        let path = bin.join(p);
        fs::write(&path, fake_plugin(p, root)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cids = journal_pods(root, &data);
    let config = root.join("config.yaml");
    fs::write(
        &config,
        format!(
            "single-node: true\ndata-dir: {}\ncni-bin-dir: {}\n",
            data.display(),
            bin.display()
        ),
    )
    .unwrap();
    // NEGATIVE CONTROL (base API): the layout `uninstall` builds from that
    // config.yaml (data dir added; the base reads no cni-bin-dir).
    let _ = config;
    let mut layout = Layout::defaults();
    layout.data_dirs.push(data.clone());
    let _ = (&empty, &bin);

    // The configured dir: every attachment is deleted by its own plugins,
    // in reverse chain order, and nothing is left journaled.
    let (atts, results) = cni_del_all(&layout, &data, &cids);
    assert_eq!(atts.len(), cids.len(), "{atts:?}");
    let failed: Vec<&String> = results.iter().filter_map(|r| r.as_ref().err()).collect();
    assert!(failed.is_empty(), "{failed:?}");
    let trace = fs::read_to_string(root.join("trace.log")).unwrap();
    for cid in &cids {
        let lines: Vec<&str> = trace
            .lines()
            .filter(|l| l.ends_with(cid.as_str()))
            .collect();
        assert_eq!(
            lines,
            [format!("portmap:DEL:{cid}"), format!("ptp:DEL:{cid}")],
            "{trace}"
        );
        for p in PLUGINS {
            assert!(!root.join(format!("lease-{p}-{cid}")).exists(), "{p} {cid}");
        }
    }
    let journal = ResultJournal::new(data.join("cni"));
    assert!(journal.list_committed().unwrap().is_empty());
    assert!(journal.list_pending().unwrap().is_empty());
    assert!(journal.list_deleting().unwrap().is_empty());
}
