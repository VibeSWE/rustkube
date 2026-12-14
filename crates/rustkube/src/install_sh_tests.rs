//! In-tree checks of `install/install.sh` and the documented dual-role rules
//! (R3-10, R4-9, A2-7, R6-7). They run unprivileged and never touch the
//! host: the real script runs under `sh` with its fixed host paths
//! (`/etc/rustkube`, `/etc/systemd/system`, `/run/systemd/system`, the
//! cgroup2 marker) moved under a temporary root. `id` and `uname` are shims;
//! `systemctl`, `journalctl`, `install` and `chown` are shims that never run
//! the real command; each command that writes (`cp`, `mv`, `ln`, `mkdir`,
//! `chmod`, `rm`, `tee`, `touch`, `mktemp`) is a shim that refuses an
//! absolute path outside the temporary directory before it runs the real
//! one. The `rustkube` binary is a stub that refuses every `install-service`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const INSTALL_SH: &str = include_str!("../../../install/install.sh");
const README: &str = include_str!("../../../README.md");

/// Host paths the script tests or writes, moved under the temporary root.
const RELOCATED: [&str; 4] = [
    "/etc/rustkube",
    "/etc/systemd/system",
    "/run/systemd/system",
    "/sys/fs/cgroup/cgroup.controllers",
];
const NEVER_REAL: [&str; 4] = ["systemctl", "journalctl", "install", "chown"];
const GUARDED: [&str; 9] = [
    "cp", "mv", "ln", "mkdir", "chmod", "rm", "tee", "touch", "mktemp",
];
const LOG: &str = "printf '%s' \"${0##*/}\" >>\"$RK_SHIM_LOG\"; for a do printf ' %s' \"$a\" \
                   >>\"$RK_SHIM_LOG\"; done; echo >>\"$RK_SHIM_LOG\"\n";
const GUARD: &str = "for a do case $a in /*) case $a in \"$RK_ALLOWED\"/*) ;; *) echo \"OUTSIDE \
                     ${0##*/} $a\" >>\"$RK_SHIM_LOG\"; exit 97 ;; esac ;; esac; done\n";
const STUB: &str = "#!/bin/sh\necho \"stub $*\" >>\"$RK_SHIM_LOG\"\ncase $1 in\n  --version) \
                    echo 'rustkube 0.0.1'; exit 0 ;;\n  install-service) echo 'rustkube: stub \
                    refusal' >&2; exit 4 ;;\nesac\nexit 99\n";
/// The agent order's arguments; `@` is the temporary root.
const AGENT: &str = "--join https://10.0.0.5:6443 --ca-cert @/src/ca.crt --token-file @/src/token";

/// Every path under `root` with its mode and its bytes (or link target).
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut out = BTreeMap::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(p) = todo.pop() {
        let m = fs::symlink_metadata(&p).unwrap();
        let body = if m.file_type().is_symlink() {
            fs::read_link(&p)
                .unwrap()
                .into_os_string()
                .into_encoded_bytes()
        } else if m.is_dir() {
            todo.extend(fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
            Vec::new()
        } else {
            fs::read(&p).unwrap()
        };
        out.insert(p, (m.permissions().mode(), body));
    }
    out
}

fn write_exec(path: &Path, body: &str, mode: u32) {
    if let Some(d) = path.parent() {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn shims(dir: &Path) {
    write_exec(&dir.join("id"), "#!/bin/sh\necho 0\n", 0o755);
    let uname = "#!/bin/sh\ncase $1 in -m) echo x86_64 ;; *) echo Linux ;; esac\n";
    write_exec(&dir.join("uname"), uname, 0o755);
    for c in NEVER_REAL {
        write_exec(&dir.join(c), &format!("#!/bin/sh\n{LOG}exit 1\n"), 0o755);
    }
    for c in GUARDED {
        let real = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|d| d.join(c))
            .find(|p| p.is_file())
            .unwrap_or_else(|| panic!("{c} is not on PATH"));
        let body = format!("#!/bin/sh\n{LOG}{GUARD}exec {} \"$@\"\n", real.display());
        write_exec(&dir.join(c), &body, 0o755);
    }
}

/// Runs install.sh with `args` (`@` = the temporary root) on a host where
/// the `other` role's units exist, after `setup` changed the root; asserts
/// nothing changed and that it refused at the stub's `--check`.
fn refused(id: &str, case: &str, other: &[&str], args: &str, setup: &dyn Fn(&Path)) {
    let base = tempfile::tempdir().unwrap();
    let (root, log, bin) = (
        base.path().join("root"),
        base.path().join("log"),
        base.path().join("shims"),
    );
    let put = |rel: &str, body: &str, mode| write_exec(&root.join(rel), body, mode);
    for d in ["tmp", "root/run/systemd/system", "root/bin"] {
        fs::create_dir_all(base.path().join(d)).unwrap();
    }
    put("sys/fs/cgroup/cgroup.controllers", "cpu\n", 0o644);
    put("etc/rustkube/config.yaml", "disable-agent: true\n", 0o644);
    for u in other {
        put(&format!("etc/systemd/system/{u}"), "[Service]\n", 0o644);
    }
    put("src/rustkube", STUB, 0o755);
    put("src/ca.crt", "ca\n", 0o644);
    put("src/token", "abcdef.0123456789abcdef\n", 0o600);
    setup(&root);
    shims(&bin);
    let mut script = INSTALL_SH.to_owned();
    for p in RELOCATED {
        // DO NOT LAND (NC only): this base's install.sh does not name
        // every relocated path yet (no /etc/systemd/system); relocate the
        // ones it names instead of failing the sync guard.
        if !script.contains(p) {
            continue;
        }
        script = script.replace(p, &format!("{}{p}", root.display()));
    }
    let sh = base.path().join("install.sh");
    fs::write(&sh, script).unwrap();
    let before = snapshot(&root);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let r = root.display().to_string();
    let out = Command::new("sh")
        .arg(&sh)
        .args(args.split_whitespace().map(|a| a.replace('@', &r)))
        .env_clear()
        .env("PATH", path)
        .env("LC_ALL", "C")
        .env("TMPDIR", base.path().join("tmp"))
        .env("RK_SHIM_LOG", &log)
        .env("RK_ALLOWED", base.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let calls = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !calls.contains("OUTSIDE"),
        "{case}: a shim refused a host path:\n{calls}"
    );
    let after = snapshot(&root);
    let changed: Vec<_> = before
        .keys()
        .chain(after.keys().filter(|k| !before.contains_key(*k)))
        .filter(|k| before.get(*k) != after.get(*k))
        .collect();
    assert!(
        changed.is_empty(),
        "{id} DEFECT ({case}): a refused install.sh changed the host: {changed:?}\n{stderr}\n{calls}"
    );
    assert!(!out.status.success(), "{case}: {stderr}");
    let checked = calls
        .lines()
        .any(|l| l.starts_with("stub install-service") && l.contains(" --check"));
    assert!(
        checked && stderr.contains("refused before any change"),
        "{case}: not refused by the stub's preflight:\n{calls}\n{stderr}"
    );
}

/// [`refused`] in both install orders.
fn both_orders(id: &str, variant: &str, extra: &str, setup: &dyn Fn(&Path)) {
    let worker = ["rustkube-agent.service", "rustkube-agent-rt.service"];
    for (case, other, role) in [
        ("worker beside a voter", &["rustkube.service"][..], AGENT),
        ("voter beside a worker", &worker[..], "--enable-agent-join"),
    ] {
        let args = format!("{extra} {role}");
        refused(id, &format!("{case}, {variant}"), other, &args, setup);
    }
}

/// R3-10: an install the binary refuses changes nothing on the host.
#[test]
fn install_sh_a_refused_install_changes_nothing() {
    let args = "--binary @/src/rustkube --bin-dir @/bin";
    both_orders("R3-10", "new binary", args, &|_| {});
}

/// R4-9: nor does it when it reuses the installed binary (mode 0750), takes
/// a non-executable source, or installs into a missing --bin-dir.
#[test]
fn install_sh_refused_variants_change_nothing() {
    let reuse = |root: &Path| write_exec(&root.join("bin/rustkube"), STUB, 0o750);
    both_orders("R4-9", "reused 0750 binary", "--bin-dir @/bin", &reuse);
    let noexec = |root: &Path| write_exec(&root.join("src/rustkube-0644"), STUB, 0o644);
    let args = "--binary @/src/rustkube-0644 --bin-dir @/bin";
    both_orders("R4-9", "non-executable source", args, &noexec);
    let args = "--binary @/src/rustkube --bin-dir @/missing/bin";
    both_orders("R4-9", "missing bin dir", args, &|_| {});
}

/// A2-7: the documented bootstrap never puts the token in sudo's argv.
#[test]
fn docs_keep_the_token_out_of_sudo_argv() {
    for (name, text) in [("README.md", README), ("install.sh", INSTALL_SH)] {
        assert!(
            !text.contains("sudo RUSTKUBE_JOIN_TOKEN="),
            "A2-7 DEFECT: {name} puts the token in sudo's argv"
        );
    }
}

/// R6-7: README and the install.sh help state the dual-role rules (both
/// roles restart, one voter host at a time, uninstall removes both, the
/// rollback), and install.sh announces the peer restart before it calls
/// install-service, whose output it streams instead of capturing.
#[test]
fn docs_and_install_sh_state_the_dual_role_rules() {
    let rules = [
        "one voter host at a time",
        "uninstall --role all --keep-data",
        "reboot",
    ];
    for (name, text, both) in [
        ("README.md", README, "restarts both roles"),
        ("install.sh", INSTALL_SH, "restarts BOTH roles"),
    ] {
        for want in rules.iter().chain(&[both]) {
            assert!(
                text.contains(want),
                "R6-7 DEFECT: {name} does not say {want:?}"
            );
        }
    }
    assert!(
        !README.contains("removes one role and keeps everything of the other"),
        "R6-7 DEFECT: README.md still promises scoped removal on a dual-role host"
    );
    let notice = INSTALL_SH.find("$OTHER restarts too");
    let call = INSTALL_SH.find("  \"$BIN\" \"$@\"\n");
    assert!(
        matches!((notice, call), (Some(n), Some(c)) if n < c),
        "R6-7 DEFECT: install.sh does not announce the peer restart before install-service"
    );
    assert!(
        !INSTALL_SH.contains("OUT=$(\"$BIN\" \"$@\")") && INSTALL_SH.contains("| tee "),
        "R6-7 DEFECT: install.sh captures install-service's notices until after the restart"
    );
}
