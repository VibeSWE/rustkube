//! DO NOT LAND: r6 negative controls, run on the r5 head 8b707ef61. Each
//! test fails there with its own "<id> DEFECT" message and passes on r6.

use super::*;

/// The rc16 worker's unit files (`agent --join …`, its runtime on
/// /run/rustkube).
fn rc16_units(with_agent: bool) -> Units {
    let b = service::DEFAULT_BIN;
    let agent = format!(
        "[Service]\nEnvironmentFile=-/etc/rustkube/rustkube.env\nExecStart={b} agent --join \
         https://10.0.0.5:6443 --token-file /etc/rustkube/join-token --data-dir \
         /var/lib/rustkube-agent $RUSTKUBE_AGENT_ARGS\n"
    );
    let rt = format!(
        "[Service]\nExecStart={b} __anchor --socket rustkube-agent-rt -- {b} __rt --anchor \
         rustkube-agent-rt --run-dir /run/rustkube --launch {b} --log-root \
         /var/lib/rustkube-agent/logs --volume-root /var/lib/rustkube-agent/kubelet/pods \
         --cgroup-parent /sys/fs/cgroup/rustkube-agent\n"
    );
    let mut out = (Vec::new(), std::collections::BTreeMap::new());
    let mut list = vec![(service::AGENT_RT_UNIT, rt)];
    if with_agent {
        list.push((service::AGENT_UNIT, agent));
    }
    for (name, text) in list {
        let f = Path::new(service::DEFAULT_UNIT_DIR).join(name);
        out.1.insert(f.clone(), text);
        out.0.push(crate::hostroles::UnitState {
            name: name.to_owned(),
            loaded: true,
            fragment: Some(f),
            ..crate::hostroles::UnitState::default()
        });
    }
    out
}

/// S1: a role scope on a dual-role host is refused before any step,
/// both roles, with and without --keep-data.
#[test]
fn nc_s1_1_a_role_scope_on_a_dual_host_is_refused() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    for role in [Role::Agent, Role::Server] {
        for keep in [false, true] {
            let (r, _) = resolved(role, keep, Ok(units.clone()));
            match r {
                Ok(_) => panic!(
                    "S1 DEFECT: `uninstall --role {role:?}{}` resolves on a dual-role host",
                    if keep { " --keep-data" } else { "" }
                ),
                Err(e) => assert!(
                    e.contains("dual-role host: run `rustkube uninstall --role all --keep-data`"),
                    "S1 DEFECT: refused without the S1 guidance: {e}"
                ),
            }
        }
    }
}

/// R5-1 / S2: plain `--role all` on a dual host whose voter names an
/// unrelated, populated pin root never removes it.
#[test]
fn nc_r5_1_plain_all_removes_only_the_fixed_trees() {
    let words = format!("{VOTER_WORDS} --proxy-bpf-pin-root /srv/shared");
    let (l, _) = resolved(Role::All, false, Ok(dual_units(&words)));
    let l = l.expect("plain --role all resolves");
    let mut existing = l.recursive_roots();
    existing.push(pb("/srv/shared"));
    let sc = Scan {
        existing,
        ..Scan::default()
    };
    let pl = plan(&l, &sc, Options { keep_data: false });
    assert!(
        !pl.steps.contains(&Step::RemoveTree(pb("/srv/shared"))),
        "R5-1 DEFECT: plain uninstall on a dual-role host removes /srv/shared, a pin root read \
         from the voter's configuration"
    );
}

/// A host whose worker log root is a symlink (nothing else exists).
struct LogsLink;

impl crate::colocation::Probe for LogsLink {
    fn meta(&self, p: &Path) -> Option<crate::colocation::Meta> {
        (p == Path::new("/var/lib/rustkube-agent/logs")).then_some(crate::colocation::Meta {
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

/// R5-4 / S4: the worker's log root is a rendered path: a symlink (e.g.
/// into the voter's tree) fails the dual-role checks.
#[test]
fn nc_r5_4_the_log_root_is_checked() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let (roles_units, files) = units;
    let read = move |p: &Path| match files.get(p) {
        Some(t) => Ok(t.clone()),
        None => crate::hostroles::read_file(p),
    };
    let roles = crate::hostroles::discover(roles_units, &read).unwrap();
    assert!(
        colocated_layout(&roles, &read, &LogsLink).is_err(),
        "R5-4 DEFECT: a symlinked /var/lib/rustkube-agent/logs passes the dual-role checks"
    );
}

/// S6 / R5-9: a `--keep-data` uninstall of the rc16 worker, and of a
/// runtime-only host, refuses with a sequence that keeps the data and
/// works under the strict rules.
#[test]
fn nc_s6_1_refusals_name_a_working_sequence() {
    for (name, units) in [
        ("rc16 worker", rc16_units(true)),
        ("runtime only", rc16_units(false)),
    ] {
        let (r, _) = resolved(Role::All, true, Ok(units));
        let e = r
            .err()
            .unwrap_or_else(|| panic!("{name}: --keep-data was not refused"));
        assert!(
            e.contains("`systemctl disable --now")
                && e.contains("`rm -f ")
                && e.contains("/etc/systemd/system/rustkube-agent-rt.service")
                && e.contains("keep its data"),
            "S6 DEFECT: {name}: the refusal names no sequence that keeps the data: {e}"
        );
    }
}
