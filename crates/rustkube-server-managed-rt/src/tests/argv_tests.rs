use std::path::{Path, PathBuf};

use super::{RuntimeMode, anchor_argv, rt_cfg, rt_paths_match};

#[test]
fn anchor_argv_wires_rt_flags_with_the_owned_subtree() {
    let mut cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
    let owned = Path::new("/sys/fs/cgroup/rk/rk-managed-1-00");
    let argv = anchor_argv(&cfg, owned, Path::new("/opt/rk/bin"), "a1").unwrap();
    assert_eq!(
        argv,
        [
            "--socket",
            "a1",
            "--",
            "/opt/rk/bin/rustkube-rt",
            "--anchor",
            "a1",
            "--run-dir",
            "/run/rk",
            "--launch",
            "/opt/rk/bin/rustkube-launch",
            "--log-root",
            "/var/lib/rk/logs",
            "--volume-root",
            "/var/lib/rk/kubelet/pods",
            "--cgroup-parent",
            "/sys/fs/cgroup/rk/rk-managed-1-00",
        ]
    );
    cfg.runtime = RuntimeMode::Rt {
        socket: PathBuf::from("/run/rk/other.sock"),
    };
    assert!(anchor_argv(&cfg, owned, Path::new("/b"), "a1").is_err());
    cfg.runtime = RuntimeMode::Rt {
        socket: PathBuf::from("rt.sock"),
    };
    assert!(anchor_argv(&cfg, owned, Path::new("/b"), "a1").is_err());
    cfg.runtime = RuntimeMode::Fake;
    assert!(anchor_argv(&cfg, owned, Path::new("/b"), "a1").is_err());
}

#[test]
fn anchor_argv_and_adoption_propagate_custom_log_root() {
    let mut cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
    cfg.log_root = Some(PathBuf::from("/var/log/pods"));
    let owned = Path::new("/sys/fs/cgroup/rk/rk-managed-1-00");
    let argv = anchor_argv(&cfg, owned, Path::new("/opt/rk/bin"), "a1").unwrap();
    let expected_rt = &argv[3..];
    let log_root_pos = expected_rt
        .iter()
        .position(|a| a == "--log-root")
        .expect("--log-root flag present");
    assert_eq!(
        expected_rt.get(log_root_pos + 1).map(String::as_str),
        Some("/var/log/pods")
    );
    assert!(
        rt_paths_match(expected_rt, expected_rt),
        "identical custom --log-root adopts cleanly"
    );
    let mut default_cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
    default_cfg.log_root = None;
    let default_argv = anchor_argv(&default_cfg, owned, Path::new("/opt/rk/bin"), "a1").unwrap();
    assert!(
        !rt_paths_match(&default_argv[3..], expected_rt),
        "adoption must detect --log-root mismatch between /var/lib/rk/logs and /var/log/pods"
    );
}

#[test]
fn anchor_argv_forwards_low_memory_profile_journal_limits() {
    let mut cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
    cfg.low_memory = true;
    let owned = Path::new("/sys/fs/cgroup/rk/rk-managed-1-00");
    let argv = anchor_argv(&cfg, owned, Path::new("/opt/rk/bin"), "a1").unwrap();
    assert!(argv.windows(2).any(|w| w == ["--ring-events", "1024"]));
    assert!(argv.windows(2).any(|w| w == ["--ring-bytes", "524288"]));
    assert!(
        argv.windows(2)
            .any(|w| w == ["--journal-max-bytes", "4194304"])
    );
    // Path-matching adoption still succeeds against default-profile paths.
    let def = rt_cfg(Path::new("/run/rk/rt.sock"));
    let def_argv = anchor_argv(&def, owned, Path::new("/opt/rk/bin"), "a1").unwrap();
    assert!(rt_paths_match(&argv[3..], &def_argv[3..]));
}
