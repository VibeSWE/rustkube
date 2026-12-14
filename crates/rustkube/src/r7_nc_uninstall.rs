//! DO NOT LAND: uninstall r7 negative controls, run on the r6 head
//! ed62f7b6e. Each test fails there with its "R6-<n> DEFECT" message.

use super::*;

/// R6-1: a voter inactive with its fragment on disk (LoadState
/// bad-setting) beside a worker: a role scope is refused.
#[test]
fn nc_r6_1_an_inactive_voter_with_a_fragment_is_dual() {
    let mut units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    for u in &mut units.0 {
        if u.name == service::SERVER_UNIT {
            u.loaded = false;
            u.active = false;
        }
    }
    let (r, _) = resolved(Role::Agent, false, Ok(units));
    assert_eq!(
        r.err().as_deref(),
        Some(DUAL_ROLE_SCOPE),
        "R6-1 DEFECT: `uninstall --role agent` beside an inactive voter with a fragment is not \
         refused as a dual host"
    );
}

/// R6-1: a voter running with no fragment beside a worker: plain all uses
/// the fixed plan, nothing read from configuration.
#[test]
fn nc_r6_1_a_running_voter_without_a_fragment_is_dual() {
    let mut units = dual_units(&format!("{VOTER_WORDS} --proxy-bpf-pin-root /srv/shared"));
    for u in &mut units.0 {
        if u.name == service::SERVER_UNIT {
            u.loaded = false;
            u.active = true;
            u.fragment = None;
        }
    }
    let (l, _) = resolved(Role::All, false, Ok(units));
    assert!(
        l.is_ok_and(|l| l.fixed_layout),
        "R6-1 DEFECT: plain uninstall beside a running voter without a unit file is not on the \
         fixed plan (its configuration is read)"
    );
}

/// A worker CNI journal dir that is a symlink and a worker cgroup parent
/// that is a same-device bind mount.
struct NcAliased;

impl crate::colocation::Probe for NcAliased {
    fn meta(&self, p: &Path) -> Option<crate::colocation::Meta> {
        let dir = crate::colocation::Meta {
            symlink: false,
            dir: true,
            dev: 1,
        };
        if p == Path::new("/var/lib/rustkube-agent/cni") {
            return Some(crate::colocation::Meta {
                symlink: true,
                ..dir
            });
        }
        [
            "/sys/fs/cgroup",
            service::AGENT_CGROUP_PARENT,
            service::AGENT_DATA_DIR,
        ]
        .iter()
        .any(|d| p == Path::new(d))
        .then_some(dir)
    }
    fn list(&self, _: &Path) -> Vec<String> {
        Vec::new()
    }
    fn read(&self, p: &Path) -> std::io::Result<String> {
        if p == Path::new(crate::colocation::MOUNTINFO) {
            return Ok(format!(
                "30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
                 31 30 0:26 /system.slice/other {} rw - cgroup2 cgroup2 rw\n",
                service::AGENT_CGROUP_PARENT
            ));
        }
        Err(std::io::ErrorKind::NotFound.into())
    }
    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        panic!("process {pid} read")
    }
}

fn nc_dual_plan_with(cni: &Path, cg: &Path) -> Plan {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let (l, _) = resolved(Role::All, false, Ok(units));
    let l = l.unwrap();
    let sc = Scan {
        cgroups: vec![cg.to_path_buf()],
        cni: vec![CniAttachment {
            state_dir: cni.to_path_buf(),
            network: CNI_NETWORK.to_owned(),
            container_id: "0123456789abcdef".to_owned(),
            ifname: "eth0".to_owned(),
            host_ifaces: vec!["vethext".to_owned()],
        }],
        links: vec!["vethext".to_owned()],
        ..Scan::default()
    };
    plan(&l, &sc, Options { keep_data: true })
}

/// R6-3: a symlinked worker CNI journal dir is found by the checks, and
/// its CNI DEL and link deletion are dropped (here with --keep-data).
#[test]
fn nc_r6_3_an_aliased_journal_drives_no_cni_del() {
    let cni = pb("/var/lib/rustkube-agent/cni");
    let problems = crate::colocation::rendered_path_problems(&NcAliased, None).unwrap();
    assert!(
        problems.iter().any(|(p, _)| *p == cni),
        "R6-3 DEFECT: a symlinked {} is not a problem of the path checks",
        cni.display()
    );
    let mut pl = nc_dual_plan_with(&cni, Path::new("/sys/fs/cgroup/unused"));
    skip_unsafe_targets(&mut pl, &[(cni.clone(), "it is a symlink".to_owned())]);
    assert!(
        !pl.steps
            .iter()
            .any(|s| matches!(s, Step::CniDel(a) if a.state_dir == cni))
            && !pl.steps.contains(&Step::DeleteLink("vethext".to_owned())),
        "R6-3 DEFECT: the CNI DEL of a journal found unsafe (and its link) stays planned"
    );
}

/// R6-4: a bind-mounted worker cgroup parent is found by the checks, and
/// its kill and removal are dropped (here with --keep-data).
#[test]
fn nc_r6_4_an_aliased_cgroup_parent_is_never_killed() {
    let cg = pb(service::AGENT_CGROUP_PARENT);
    let problems = crate::colocation::rendered_path_problems(&NcAliased, None).unwrap();
    assert!(
        problems.iter().any(|(p, _)| *p == cg),
        "R6-4 DEFECT: a bind-mounted {} is not a problem of the path checks",
        cg.display()
    );
    let mut pl = nc_dual_plan_with(Path::new("/var/lib/rustkube/cni"), &cg);
    skip_unsafe_targets(&mut pl, &[(cg.clone(), "a mount point".to_owned())]);
    assert!(
        !pl.steps.iter().any(
            |s| matches!(s, Step::KillCgroup(t) | Step::RemoveCgroup(t) if t.starts_with(&cg))
        ),
        "R6-4 DEFECT: the kill and removal of a cgroup parent found unsafe stay planned"
    );
}
