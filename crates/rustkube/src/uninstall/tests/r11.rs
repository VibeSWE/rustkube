//! Regressions exercising only private fixtures and pure plans.

use super::*;

fn partial_worker() -> Units {
    let mut units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    for u in &mut units.0 {
        if u.name == service::SERVER_UNIT {
            u.active = true;
            u.fragment = None;
        } else {
            let f = u.fragment.as_ref().unwrap();
            let text = units.1.get_mut(f).unwrap();
            *text = text.replace(service::DEFAULT_BIN, "/opt/worker/rustkube");
        }
    }
    units
}

#[test]
fn r10_2_missing_voter_does_not_hide_an_unsafe_worker_env() {
    let (units, files) = partial_worker();
    let env = Path::new(service::AGENT_ENV_FILE);
    let read = |p: &Path| {
        assert_ne!(p, env);
        files
            .get(p)
            .cloned()
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    };
    let r = resolve_roles(
        &mut Layout::defaults(),
        Role::All,
        false,
        Ok(units),
        &read,
        &EnvLink,
        &mut Vec::new(),
    );
    assert!(
        r.as_ref()
            .is_err_and(|e| e.contains("agent.env") && e.contains("nothing was changed")),
        "R10-2 DEFECT: unsafe worker environment not refused before plan: {r:?}"
    );
}

#[test]
fn r10_2_missing_voter_keeps_worker_facts_and_executable() {
    let (mut units, mut files) = partial_worker();
    files.insert(
        pb(service::AGENT_ENV_FILE),
        "RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw\n".to_owned(),
    );
    for _ in 0..2 {
        let (l, warnings) = resolved(Role::All, false, Ok((units.clone(), files.clone())));
        let l = l.unwrap();
        assert!(l.fixed_layout && !warnings.is_empty());
        assert!(
            l.agent
                .as_ref()
                .is_some_and(|a| a.data_dir == Path::new(service::AGENT_DATA_DIR)
                    && a.args.iter().any(|w| w == "host-gw"))
                && l.all_exes().contains(&pb("/opt/worker/rustkube")),
            "R10-2 DEFECT: worker facts or executable lost: {:?}, {:?}",
            l.agent,
            l.all_exes()
        );
        units.reverse();
    }
}

#[test]
fn r10_2_unreadable_worker_or_unknown_manager_refuses_plain_all() {
    let mut units = partial_worker();
    units
        .1
        .remove(&Path::new(service::DEFAULT_UNIT_DIR).join(service::AGENT_UNIT));
    for state in [Ok(units), Err("manager unavailable".to_owned())] {
        assert!(
            resolved(Role::All, false, state).0.is_err(),
            "R10-2 DEFECT: plain all without worker discovery was accepted"
        );
    }
}
