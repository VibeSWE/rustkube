use super::*;

/// `--no-drain-on-sleep` (default: drain on sleep), device-plugin flags, and
/// the control commands' flags.
#[test]
#[allow(clippy::unreachable)]
fn parses_drain_on_sleep_and_control_flags() {
    let base = ["--bootstrap-kubeconfig", "k", "--node-name", "w"];
    let parse_run = |extra: &[&str]| {
        let mut a = base.to_vec();
        a.extend_from_slice(extra);
        parse_args(&args(&a)).map(|c| match c {
            AgentCommand::Run(cfg) => cfg,
            other => unreachable!("unexpected parse result: {other:?}"),
        })
    };
    assert_eq!(parse_run(&[]).map(|c| c.drain_on_sleep), Ok(true));
    assert_eq!(
        parse_run(&["--no-drain-on-sleep"]).map(|c| c.drain_on_sleep),
        Ok(false)
    );
    assert!(USAGE.contains("--no-drain-on-sleep"));
    let dir = |p: &str| Ok(Some(PathBuf::from(p)));
    assert_eq!(
        parse_run(&[]).map(|c| c.device_plugin_dir),
        dir("/var/lib/kubelet/device-plugins")
    );
    assert_eq!(
        parse_run(&["--device-plugin-dir", "/run/dp"]).map(|c| c.device_plugin_dir),
        dir("/run/dp")
    );
    assert_eq!(
        parse_run(&["--device-plugin-dir="]).map(|c| c.device_plugin_dir),
        Ok(None)
    );
    assert!(USAGE.contains("--device-plugin-dir <PATH>"));
    assert_eq!(
        parse_run(&[]).map(|c| c.clear_device_plugin_sockets),
        Ok(false)
    );
    assert_eq!(
        parse_run(&["--clear-device-plugin-sockets"]).map(|c| c.clear_device_plugin_sockets),
        Ok(true)
    );
    assert_eq!(
        parse_run(&["--clear-device-plugin-sockets=false"]).map(|c| c.clear_device_plugin_sockets),
        Ok(false)
    );
    assert!(USAGE.contains("--clear-device-plugin-sockets"));
    for (flags, on) in [
        (&[][..], false),
        (&["--enable-system-log-query"][..], true),
        (&["--enable-system-log-query=false"][..], false),
    ] {
        assert_eq!(parse_run(flags).map(|c| c.enable_system_log_query), Ok(on));
    }

    let drain = ["--data-dir", "--grace", "--critical", "--if-running"];
    let a = parse_control_args(
        &args(&[
            "--grace=1m",
            "--critical",
            "15s",
            "--data-dir",
            "/d",
            "--if-running",
        ]),
        &drain,
    )
    .expect("drain flags");
    assert_eq!(
        (a.grace, a.critical, a.data_dir.as_deref(), a.if_running),
        (
            Some(Duration::from_secs(60)),
            Some(Duration::from_secs(15)),
            Some(Path::new("/d")),
            true
        )
    );
    let rejoin = ["--data-dir", "--if-running"];
    assert!(parse_control_args(&args(&["--grace", "5s"]), &rejoin).is_err());
    assert!(parse_control_args(&args(&["--grace"]), &drain).is_err());
    assert!(parse_control_args(&args(&["--grace", "5x"]), &drain).is_err());

    let mut out = Vec::new();
    let mut err = Vec::new();
    let missing = std::env::temp_dir().join("rk-no-agent-here");
    let dir = missing.to_string_lossy().into_owned();
    assert_eq!(
        run(&args(&["status", "--data-dir", &dir]), &mut out, &mut err),
        3,
        "no agent running"
    );
    assert_eq!(
        run(
            &args(&["rejoin", "--if-running", "--data-dir", &dir]),
            &mut out,
            &mut err
        ),
        0
    );
    assert_eq!(
        run(&args(&["drain", "--critical", "5s"]), &mut out, &mut err),
        2,
        "usage error"
    );
}
