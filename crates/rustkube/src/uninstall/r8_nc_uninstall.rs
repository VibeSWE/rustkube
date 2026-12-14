//! DO NOT LAND: F-324 r8 negative controls for uninstall on r7b
//! (5395a020a), each expected to FAIL with its "R7-<n> DEFECT" message.

use super::*;

#[cfg(test)]
fn as_root(test: &str) -> bool {
    if rustix::process::geteuid().is_root() {
        return true;
    }
    assert!(
        std::env::var_os("RK_REQUIRE_PRIVILEGED").is_none(),
        "{test}: RK_REQUIRE_PRIVILEGED is set but this is not root"
    );
    eprintln!("{test}: skipped (set RK_REQUIRE_PRIVILEGED=1 and run as root)");
    false
}

fn touch(p: &Path) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, b"x").unwrap();
}

fn act(steps: &[Step]) -> Vec<Result<(), String>> {
    let mut sink = Vec::<u8>::new();
    exec::execute(&Layout::defaults(), steps, &mut sink, true)
}

/// R7-5: the data root replaced after the plan (renamed away, a new
/// directory in its place): the act removes the new tree by name.
#[test]
fn nc_r7_5_a_root_replaced_after_the_plan_is_removed_by_name() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    touch(&root.join("planned"));
    let steps = [Step::RemoveTree(root.clone())];
    std::fs::rename(&root, tmp.path().join("data.old")).unwrap();
    touch(&root.join("marker"));
    let r = act(&steps);
    assert!(
        root.join("marker").exists(),
        "R7-5 DEFECT: the directory that replaced {} after the plan was removed ({r:?})",
        root.display()
    );
}

/// R7-5, root-gated: a same-device bind of a marker directory placed ON a
/// planned data root before the act: the act empties it.
#[test]
fn nc_r7_5_root_a_mount_at_a_root_is_emptied() {
    if !as_root("nc_r7_5_root_a_mount_at_a_root_is_emptied") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    std::fs::create_dir(&root).unwrap();
    let marker = tmp.path().join("marker");
    touch(&marker.join("keep"));
    let steps = [Step::RemoveTree(root.clone())];
    rustix::mount::mount_bind(&marker, &root).unwrap();
    let r = act(&steps);
    let kept = marker.join("keep").exists();
    drop(rustix::mount::unmount(
        &root,
        rustix::mount::UnmountFlags::DETACH,
    ));
    assert!(
        kept,
        "R7-5 DEFECT: {} (a bind mount placed on the planned root) was emptied: {r:?}",
        marker.join("keep").display()
    );
}

/// A committed CNI record for `id` naming host interface `iface`.
fn commit_record(dir: &Path, id: &str, iface: &str) {
    let journal = rk_cni::ResultJournal::new(dir);
    let cfg = rk_cni::NetworkConfigList::from_json_str(
        r#"{"cniVersion":"1.1.0","name":"rustkube","plugins":[{"type":"loopback"}]}"#,
        true,
    )
    .unwrap();
    let att = rk_cni::Attachment::new(id, "/run/netns/sb1");
    let pending = rk_cni::JournalEntry::new_pending(&cfg, &att);
    journal.write_pending(&pending).unwrap();
    let result = rk_cni::CniResult {
        cni_version: "1.1.0".to_owned(),
        interfaces: vec![rk_cni::Interface {
            name: iface.to_owned(),
            ..Default::default()
        }],
        ..Default::default()
    };
    journal.commit(&pending, result).unwrap();
}

/// R7-5: the CNI journal dir swapped for another after the plan: the act
/// still deletes the link only the scanned journal named.
#[test]
fn nc_r7_5_a_swapped_journal_still_drives_its_link_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().canonicalize().unwrap().join("data");
    let cni = data.join("cni");
    commit_record(&cni, "0123456789abcdef", "rk-nc-veth0");
    let (mut found, mut warnings) = (Vec::new(), Vec::new());
    scan::cni_sources(
        core::slice::from_ref(&data),
        &[],
        &crate::colocation::Host,
        Some(&[][..]),
        &mut found,
        &mut warnings,
    );
    assert_eq!(found.len(), 1, "{warnings:?}");
    let steps: Vec<Step> = found
        .iter()
        .cloned()
        .map(Step::CniDel)
        .chain([Step::DeleteLink("rk-nc-veth0".to_owned())])
        .collect();
    std::fs::rename(&cni, cni.with_extension("old")).unwrap();
    commit_record(&cni, "fedcba9876543210", "rk-nc-veth0");
    let r = act(&steps);
    assert!(
        r.get(1).is_some_and(Result::is_err),
        "R7-5 DEFECT: after the journal dir was swapped the act still ran the DEL ({:?}) and \
         the link deletion only the scanned journal justified ({:?})",
        r.first(),
        r.get(1)
    );
}

/// A dual host whose agent environment file is a symlink.
struct EnvLink;

impl crate::colocation::Probe for EnvLink {
    fn meta(&self, p: &Path) -> Option<crate::colocation::Meta> {
        (p == Path::new(service::AGENT_ENV_FILE)).then_some(crate::colocation::Meta {
            symlink: true,
            dir: false,
            dev: 1,
        })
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

/// R7-7 (uninstall): plain `--role all` on the dual fixture reads the
/// symlinked agent env before any check.
#[test]
fn nc_r7_7_a_fixed_uninstall_reads_a_symlinked_env() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let files = units.1.clone();
    let reads = std::cell::RefCell::new(Vec::new());
    let read = |p: &Path| {
        reads.borrow_mut().push(p.to_path_buf());
        files
            .get(p)
            .cloned()
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    };
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    let r = resolve_roles(
        &mut layout,
        Role::All,
        false,
        Ok(units.0),
        &read,
        &EnvLink,
        &mut warnings,
    );
    let env = pb(service::AGENT_ENV_FILE);
    assert!(
        !reads.borrow().contains(&env),
        "R7-7 DEFECT: uninstall read {} (a symlink) before any check: {r:?}",
        env.display()
    );
}
