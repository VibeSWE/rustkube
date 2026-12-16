//! Unprivileged CLI contract checks (always run; no namespaces, no cgroups).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

/// `--count > --max-slots` is refused up front: the anchor never starts rt, so it can
/// never report `ready` with silently dropped descriptors.
#[test]
fn anchor_refuses_count_over_max_slots() {
    let out = Command::new(env!("CARGO_BIN_EXE_rk-spike-anchor"))
        .args(["--socket", "rk-cli-test-unused", "--max-slots", "2", "--"])
        .arg(env!("CARGO_BIN_EXE_rk-spike-rt"))
        .args([
            "--anchor",
            "x",
            "--launch",
            "/bin/false",
            "--log-dir",
            "/nonexistent",
        ])
        .args(["--count", "3"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("exceeds anchor --max-slots 2"), "{err}");
    assert!(out.stdout.is_empty(), "nothing may start: {:?}", out.stdout);
}

/// `rustkube-launch` refuses ids that would escape their cgroup/log directory.
#[test]
fn launch_rejects_path_traversal_ids() {
    for id in [".", "..", "-bad", "../escape", "a/b"] {
        let out = Command::new(env!("CARGO_BIN_EXE_rk-spike-launch"))
            .args([
                "--id",
                id,
                "--cgroup-parent",
                "/sys/fs/cgroup/rk-test",
                "--",
                "/bin/true",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{id:?} accepted");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("missing/invalid --id"), "{id:?}: {err}");
    }
}
