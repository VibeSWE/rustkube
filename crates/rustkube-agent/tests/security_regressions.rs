//! N11 cross-platform CLI binary security regression suite for `rustkube-agent`.
//!
//! Invokes the compiled `rustkube-agent` binary directly to prove end-to-end
//! default-OFF gates, credential redaction, transport enforcement, IP
//! canonicalization, and host-OS restrictions hold in the real entrypoint.

#![allow(clippy::expect_used)]

use std::process::Command;

fn run_agent(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rustkube-agent"))
        .args(args)
        .output()
        .expect("spawn rustkube-agent binary")
}

#[test]
fn help_exits_zero_and_lists_opt_in_flags() {
    let out = run_agent(&["--help"]);
    assert!(out.status.success(), "expected --help exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--cri-endpoint"));
    assert!(stdout.contains("--allow-windows-host-process"));
    assert!(stdout.contains("--vm-linux-cri"));
    assert!(stdout.contains("--enable-native-macos-runner"));
}

#[test]
fn binary_fails_closed_without_explicit_runtime_mode() {
    let out = run_agent(&[
        "--node-name",
        "sec-node",
        "--server",
        "https://10.0.0.1:6443",
        "--token",
        "tok",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("explicit runtime mode"),
        "expected explicit runtime mode error, got: {stderr}"
    );
}

#[test]
fn binary_rejects_remote_cleartext_and_redacts_embedded_url_credentials() {
    let out = run_agent(&[
        "--node-name",
        "sec-node",
        "--server",
        "http://100.64.0.1:6443",
        "--token",
        "tok",
        "--fake-runtime",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cleartext http://"), "{stderr}");

    let out_cred = run_agent(&[
        "--node-name",
        "sec-node",
        "--server",
        "https://admin:NEVER_LEAK_THIS_SECRET@100.64.0.1:6443",
        "--token",
        "tok",
        "--fake-runtime",
    ]);
    assert!(!out_cred.status.success());
    let stderr_cred = String::from_utf8_lossy(&out_cred.stderr);
    assert!(
        !stderr_cred.contains("NEVER_LEAK_THIS_SECRET"),
        "stderr leaked URL password: {stderr_cred}"
    );
}

#[test]
fn binary_rejects_bad_node_ips_and_platform_restricted_flags() {
    for bad_ip in [
        "0.0.0.0",
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
        "169.254.169.254",
        "fe80::1",
        "255.255.255.255",
    ] {
        let out = run_agent(&[
            "--node-name",
            "sec-node",
            "--server",
            "https://10.0.0.1:6443",
            "--token",
            "tok",
            "--node-ip",
            bad_ip,
            "--fake-runtime",
        ]);
        assert!(!out.status.success(), "expected {bad_ip} to be rejected");
    }

    // --allow-windows-host-process without --cri-endpoint is rejected.
    let out_hp = run_agent(&[
        "--node-name",
        "sec-node",
        "--server",
        "https://10.0.0.1:6443",
        "--token",
        "tok",
        "--fake-runtime",
        "--allow-windows-host-process",
    ]);
    assert!(!out_hp.status.success());

    // On non-macOS hosts, both VM CRI flags and native macOS runner fail closed.
    #[cfg(not(target_os = "macos"))]
    {
        let out_vm = run_agent(&[
            "--node-name",
            "sec-node",
            "--server",
            "https://10.0.0.1:6443",
            "--token",
            "tok",
            "--cri-endpoint",
            "/run/containerd/containerd.sock",
            "--vm-shared-dir",
            "/tmp/rk-vm:/mnt/rk-vm",
            "--vm-linux-cri",
        ]);
        assert!(!out_vm.status.success());

        let out_native = run_agent(&[
            "--node-name",
            "sec-node",
            "--server",
            "https://10.0.0.1:6443",
            "--token-file",
            "/etc/rk/token",
            "--enable-native-macos-runner",
            "--native-exec-allowlist",
            "/opt/rk-runners",
        ]);
        assert!(!out_native.status.success());
    }
}

#[cfg(not(feature = "cri"))]
#[test]
fn default_build_refuses_cri_endpoint() {
    let out = run_agent(&[
        "--node-name",
        "sec-node",
        "--server",
        "https://10.0.0.1:6443",
        "--token",
        "tok",
        "--cri-endpoint",
        "/run/containerd/containerd.sock",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--features cri"), "{stderr}");
}

#[cfg(not(feature = "macos-native-runner"))]
#[test]
fn default_build_refuses_native_macos_runner() {
    let out = run_agent(&[
        "--node-name",
        "sec-node",
        "--server",
        "https://10.0.0.1:6443",
        "--token-file",
        "/etc/rk/token",
        "--enable-native-macos-runner",
        "--native-exec-allowlist",
        "/opt/rk-runners",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--features macos-native-runner"),
        "{stderr}"
    );
}

#[test]
fn help_lists_leave_subcommands_and_control_if_running_exits_zero() {
    let help = run_agent(&["--help"]);
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("rustkube-agent drain"), "{stdout}");
    assert!(stdout.contains("rustkube-agent rejoin"), "{stdout}");
    assert!(stdout.contains("rustkube-agent status"), "{stdout}");
    assert!(stdout.contains("--drain-on-exit"), "{stdout}");
    assert!(stdout.contains("--no-drain-on-sleep"), "{stdout}");

    let missing_dir =
        std::env::temp_dir().join(format!("rk-agent-no-such-dir-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&missing_dir));
    let missing_str = missing_dir.to_string_lossy().into_owned();

    // Without --if-running, status against a non-running dir fails.
    let fail = run_agent(&["status", "--data-dir", &missing_str]);
    assert!(!fail.status.success());

    // With --if-running, drain/rejoin/status exit 0 cleanly when no agent is up.
    for sub in ["drain", "rejoin", "status"] {
        let ok = run_agent(&[sub, "--data-dir", &missing_str, "--if-running"]);
        assert!(
            ok.status.success(),
            "expected `{sub} --if-running` exit 0, stderr={}",
            String::from_utf8_lossy(&ok.stderr)
        );
    }

    // Zero drain grace fails closed.
    let zero = run_agent(&["drain", "--grace", "0s"]);
    assert!(!zero.status.success());
}
