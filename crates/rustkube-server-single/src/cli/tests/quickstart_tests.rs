//! What a bare `server` starts, with and without root.

use super::*;

#[test]
fn no_mode_flag_means_single_node_with_quickstart_defaults() {
    let Command::RunSingleNode(cfg) = parse_args(["server", "--data-dir", "/tmp/rk"]).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert!(!cfg.disable_agent);
    assert!(cfg.managed_runtime.is_some());
    // Pods must reach the API through the `kubernetes` Service.
    assert_eq!(cfg.bind_addr, QUICKSTART_BIND_ADDR);
    assert_eq!(cfg.healthz_port, 0);
    // Sandboxes keep the historical node identity and loopback listener.
    let Command::RunSingleNode(cfg) = parse_args(["server", "--fake-runtime"]).unwrap() else {
        panic!("expected RunSingleNode");
    };
    assert!(cfg.managed_runtime.is_none());
    assert_eq!(cfg.bind_addr, crate::config::DEFAULT_BIND_ADDR);
    assert_eq!(cfg.node_name, crate::config::DEFAULT_NODE_NAME);
    assert_eq!(cfg.node_ip, IpAddr::from([127, 0, 0, 1]));
    assert_eq!(cfg.healthz_port, 0);
    // Explicit flags always win over the defaults.
    let Command::RunSingleNode(cfg) = parse_args([
        "server",
        "--node-name",
        "n1",
        "--node-ip",
        "10.0.0.9",
        "--healthz-port",
        "10248",
    ])
    .unwrap() else {
        panic!("expected RunSingleNode");
    };
    assert_eq!(cfg.node_name, "n1");
    assert_eq!(cfg.node_ip, IpAddr::from([10, 0, 0, 9]));
    assert_eq!(cfg.healthz_port, crate::config::DEFAULT_HEALTHZ_PORT);
    let Command::RunSingleNode(cfg) =
        parse_args(["server", "--fake-runtime", "--healthz-port=10248"]).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert_eq!(cfg.healthz_port, 10248);
    let Command::RunSingleNode(cfg) = parse_args(["server", "--healthz-port=0"]).unwrap() else {
        panic!("expected RunSingleNode");
    };
    assert_eq!(cfg.healthz_port, 0);
    assert!(parse_args(["server", "--healthz-port", "not-a-port"]).is_err());
    let Command::RunSingleNode(cfg) =
        parse_args(["server", "--bind-addr", "127.0.0.1:7443"]).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert_eq!(cfg.bind_addr, "127.0.0.1:7443".parse().unwrap());
    // Reseal never starts a runtime, so no default --spawn-runtime.
    assert!(
        parse_args([
            "server",
            "--reseal-encryption-marker",
            "--kms-key-file",
            "/k"
        ])
        .is_ok_and(|c| matches!(c, Command::ResealEncryptionMarker(_)))
    );
}

/// Runs `f` with the parser's non-root defaults.
fn as_user<T>(f: impl FnOnce() -> T) -> T {
    TEST_AS_ROOT.with(|c| c.set(false));
    let out = f();
    TEST_AS_ROOT.with(|c| c.set(true));
    out
}

#[test]
fn non_root_bare_server_runs_the_control_plane_only() {
    let Command::RunSingleNode(cfg) =
        as_user(|| parse_args(["server", "--data-dir", "/tmp/rk"])).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert!(cfg.disable_agent, "no node without root");
    assert!(cfg.unprivileged_control_plane, "the start-up note is shown");
    assert!(cfg.managed_runtime.is_none(), "no runtime is spawned");
    assert_eq!(
        cfg.bind_addr,
        crate::config::DEFAULT_BIND_ADDR,
        "loopback API"
    );
    // Flags that are not about the node keep the default.
    let Command::RunSingleNode(cfg) = as_user(|| {
        parse_args([
            "server",
            "--data-dir",
            "/tmp/rk",
            "--no-metrics",
            "--event-ttl",
            "2h",
        ])
    })
    .unwrap() else {
        panic!("expected RunSingleNode");
    };
    assert!(cfg.disable_agent && cfg.unprivileged_control_plane);
}

#[test]
fn non_root_with_an_explicit_node_choice_keeps_the_node() {
    for args in [
        &["server", "--single-node"][..],
        &["server", "--fake-runtime"],
        &["server", "--spawn-runtime"],
        &["server", "--runtime-socket", "/run/ext/rt.sock"],
        // `--cri-endpoint` counts as a node choice too; parsing it needs the
        // opt-in `cri` feature, so it is not exercised here.
    ] {
        let Command::RunSingleNode(cfg) = as_user(|| parse_args(args.iter().copied())).unwrap()
        else {
            panic!("expected RunSingleNode for {args:?}");
        };
        assert!(!cfg.disable_agent, "{args:?} asks for a node");
        assert!(!cfg.unprivileged_control_plane, "{args:?}");
    }
    // Explicit control plane only: same mode, no note.
    let Command::RunSingleNode(cfg) = as_user(|| parse_args(["server", "--no-agent"])).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert!(cfg.disable_agent && !cfg.unprivileged_control_plane);
    // `--single-node=false` is still a usage error, not a silent mode switch.
    let err = as_user(|| parse_args(["server", "--single-node=false"])).unwrap_err();
    assert!(err.to_string().contains("without a mode"), "{err}");
}

#[test]
fn root_bare_server_still_runs_a_full_node() {
    let Command::RunSingleNode(cfg) = parse_args(["server", "--data-dir", "/tmp/rk"]).unwrap()
    else {
        panic!("expected RunSingleNode");
    };
    assert!(!cfg.disable_agent && !cfg.unprivileged_control_plane);
    assert!(cfg.managed_runtime.is_some());
}

#[test]
fn quickstart_names_the_non_root_default() {
    assert!(QUICKSTART.contains("sudo rustkube server "), "{QUICKSTART}");
    assert!(
        QUICKSTART.contains("without root: control plane only"),
        "{QUICKSTART}"
    );
}
