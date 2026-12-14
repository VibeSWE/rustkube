//! DO NOT LAND: uninstall r5 negative controls against r4 (5acd7d3c2);
//! each must FAIL on it with "R4-<n> DEFECT".

use super::*;

/// R4-1 / D1 / D3: a voter whose pin root is its PKI is refused on a
/// dual-role host, and a worker removal never targets the voter's PKI.
#[test]
fn nc_r4_1_a_worker_removal_never_reaches_the_voters_pki() {
    let join = service::AgentJoin {
        server: "https://10.0.0.5:6443".to_owned(),
        ca_cert: pb("/root/ca.crt"),
        token_file: None,
        node_name: "worker-1".to_owned(),
        data_dir: pb(service::AGENT_DATA_DIR),
    };
    let agent = service::render(
        &service::Mode::Agent(join),
        Path::new(service::DEFAULT_BIN),
        true,
    )
    .unwrap();
    let roles = crate::hostroles::Roles {
        server: Some(crate::hostroles::unit_settings(&[format!(
            "[Service]\nExecStart={} server --data-dir /var/lib/rustkube --disable-agent \
             --proxy-bpf-pin-root /var/lib/rustkube/pki\n",
            service::DEFAULT_BIN
        )])),
        agent: Some(crate::hostroles::unit_settings(&[agent[1].1.clone()])),
        agent_rt: true,
        ..crate::hostroles::Roles::default()
    };
    let admitted = colocated_layout(
        &roles,
        &crate::hostroles::read_file,
        &crate::colocation::Host,
    );
    let cmd = rustkube_server_single::cli::parse_args_with_config_env(
        [
            "server",
            "--data-dir",
            "/var/lib/rustkube",
            "--disable-agent",
            "--proxy-bpf-pin-root",
            "/var/lib/rustkube/pki",
        ],
        None,
    )
    .unwrap();
    let rustkube_server_single::cli::Command::RunSingleNode(cfg) = cmd else {
        panic!("not a server");
    };
    let mut layout = Layout::defaults();
    layout.add_server(&cfg);
    layout.scope(
        Role::Agent,
        Some(&Staying {
            state_roots: vec![pb("/var/lib/rustkube")],
            ..Staying::default()
        }),
    );
    let pki = pb("/var/lib/rustkube/pki");
    let sc = Scan {
        existing: vec![pki.clone(), pb(service::AGENT_DATA_DIR)],
        ..Scan::default()
    };
    let pl = plan(&layout, &sc, Options { keep_data: true });
    let targets_pki = pl.steps.contains(&Step::RemoveTree(pki));
    assert!(
        admitted.is_err() && !targets_pki,
        "R4-1 DEFECT: the dual-role layout with proxy-bpf-pin-root /var/lib/rustkube/pki is \
         admitted ({admitted:?}) and `uninstall --role agent --keep-data` removes the \
         voter's PKI: {targets_pki}"
    );
}

/// R4-3 / D4: with --keep-data, a runtime-only worker (its agent unit
/// gone) refuses before any step. The workflow installs a real
/// `rustkube-agent-rt.service` unit and sets `RK_NC_RT_ONLY`.
#[test]
fn nc_r4_3_keep_data_refuses_unresolved_roles() {
    if std::env::var("RK_NC_RT_ONLY").is_err() {
        panic!("this control needs RK_NC_RT_ONLY (the workflow's rt-only unit)");
    }
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    let r = resolve_host(&mut layout, Role::All, true, &mut warnings);
    assert!(
        r.is_err(),
        "R4-3 DEFECT: `uninstall --role all --keep-data` on a host with only \
         rustkube-agent-rt.service resolves (warnings: {warnings:?})"
    );
}
