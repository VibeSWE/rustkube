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
const STUB: &str = "#!/bin/sh\necho \"stub $*\" >>\"$RK_STUB_LOG\"\ncase $1 in\n  --version) \
                    echo 'rustkube 0.0.1'; exit 0 ;;\n  install-service) echo 'rustkube: stub \
                    refusal' >&2; exit 4 ;;\nesac\nexit 99\n";
/// A binary whose every `install-service` (the `--check` included) passes.
const STUB_OK: &str = "#!/bin/sh\necho \"stub $*\" >>\"$RK_STUB_LOG\"\ncase $1 in\n  --version) \
                       echo 'rustkube 0.0.1'; exit 0 ;;\n  install-service) exit 0 ;;\nesac\nexit \
                       99\n";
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
        } else if m.is_file() {
            // A file this unprivileged test made unreadable (R9-7): its
            // mode is still compared.
            fs::read(&p).unwrap_or_default()
        } else {
            // A FIFO or other special file: never opened.
            Vec::new()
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

/// What one install.sh run did.
struct ShRun {
    stderr: String,
    calls: String,
    changed: Vec<PathBuf>,
    success: bool,
    /// Killed after [`SH_DEADLINE`]: it blocked.
    blocked: bool,
}

/// How long one install.sh run may take (one that blocks is killed).
const SH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// Runs install.sh with `args` (`@` = the temporary root) and the binary
/// `stub` on a host where the `other` role's units exist, after `setup`
/// changed the root.
fn run_sh(other: &[&str], args: &str, stub: &str, setup: &dyn Fn(&Path)) -> ShRun {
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
    put("src/rustkube", stub, 0o755);
    put("src/ca.crt", "ca\n", 0o644);
    put("src/token", "abcdef.0123456789abcdef\n", 0o600);
    setup(&root);
    shims(&bin);
    let mut script = INSTALL_SH.to_owned();
    for p in RELOCATED {
        assert!(
            script.contains(p),
            "install.sh no longer names {p}: update this test"
        );
        script = script.replace(p, &format!("{}{p}", root.display()));
    }
    let sh = base.path().join("install.sh");
    fs::write(&sh, script).unwrap();
    let before = snapshot(&root);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let r = root.display().to_string();
    let err_file = base.path().join("stderr");
    // The staged binary runs in a pipeline with tee. Its stub can write
    // while the tee shim is still appending arguments to its own line.
    let stub_log = base.path().join("stub.log");
    fs::write(&log, []).unwrap();
    fs::write(&stub_log, []).unwrap();
    let mut child = Command::new("sh")
        .arg(&sh)
        .args(args.split_whitespace().map(|a| a.replace('@', &r)))
        .env_clear()
        .env("PATH", path)
        .env("LC_ALL", "C")
        .env("TMPDIR", base.path().join("tmp"))
        .env("RK_SHIM_LOG", &log)
        .env("RK_STUB_LOG", &stub_log)
        .env("RK_ALLOWED", base.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(fs::File::create(&err_file).unwrap())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + SH_DEADLINE;
    let (status, blocked) = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break (Some(st), false);
        }
        if std::time::Instant::now() >= deadline {
            drop(child.kill());
            drop(child.wait());
            break (None, true);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let stderr = fs::read_to_string(&err_file).unwrap_or_default();
    let mut calls = fs::read_to_string(&log).unwrap();
    calls.push('\n');
    calls.push_str(&fs::read_to_string(&stub_log).unwrap());
    assert!(
        !calls.contains("OUTSIDE"),
        "a shim refused a host path:\n{calls}"
    );
    let after = snapshot(&root);
    let changed = before
        .keys()
        .chain(after.keys().filter(|k| !before.contains_key(*k)))
        .filter(|k| before.get(*k) != after.get(*k))
        .cloned()
        .collect();
    ShRun {
        stderr,
        calls,
        changed,
        success: status.is_some_and(|s| s.success()),
        blocked,
    }
}

/// [`run_sh`] with the refusing [`STUB`]: asserts nothing changed and that
/// it refused at the staged command.
fn refused(id: &str, case: &str, other: &[&str], args: &str, setup: &dyn Fn(&Path)) {
    let r = run_sh(other, args, STUB, setup);
    let (stderr, calls) = (&r.stderr, &r.calls);
    assert!(
        r.changed.is_empty(),
        "{id} DEFECT ({case}): a refused install.sh changed the host: {:?}\n{stderr}\n{calls}",
        r.changed
    );
    assert!(!r.success && !r.blocked, "{case}: {stderr}");
    let checked = calls
        .lines()
        .any(|l| l.starts_with("stub install-service") && l.ends_with(" --install-staged"));
    assert!(
        checked && stderr.contains("stub refusal"),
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
    let call = INSTALL_SH.find("  \"$STAGED\" \"$@\" --install-staged\n");
    assert!(
        matches!((notice, call), (Some(n), Some(c)) if n < c),
        "R6-7 DEFECT: install.sh does not announce the peer restart before install-service"
    );
    assert!(
        !INSTALL_SH.contains("OUT=$(\"$BIN\" \"$@\")") && INSTALL_SH.contains("| tee "),
        "R6-7 DEFECT: install.sh captures install-service's notices until after the restart"
    );
}

/// F-324 R8-3: an existing config.yaml that is a FIFO without a writer, or
/// a symlink, is refused at once, before anything is staged or written,
/// even when the staged binary's checks would pass.
#[test]
fn install_sh_refuses_a_special_config_before_any_change() {
    let config = |root: &Path| {
        let c = root.join("etc/rustkube/config.yaml");
        fs::remove_file(&c).unwrap();
        c
    };
    let fifo = |root: &Path| {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            config(root),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
    };
    let link = |root: &Path| {
        write_exec(&root.join("src/other.yaml"), "disable-agent: true\n", 0o644);
        std::os::unix::fs::symlink(root.join("src/other.yaml"), config(root)).unwrap();
    };
    let args = "--binary @/src/rustkube --bin-dir @/bin --no-start";
    for (case, setup) in [("a FIFO", &fifo as &dyn Fn(&Path)), ("a symlink", &link)] {
        let r = run_sh(&[], args, STUB_OK, setup);
        assert!(
            !r.blocked && r.changed.is_empty() && !r.success,
            "R8-3 DEFECT (config.yaml is {case}): install.sh did not refuse before any change \
             (blocked: {}, changed: {:?})\n{}\n{}",
            r.blocked,
            r.changed,
            r.stderr,
            r.calls
        );
        assert!(
            r.stderr.contains("is not a regular file") && !r.calls.contains("stub install-service"),
            "{case}: {}\n{}",
            r.stderr,
            r.calls
        );
    }
}

/// F-324 R9-7: install.sh never opens the server configuration: it passes
/// its path (and `--enable-agent-join`) to one staged install command
/// which reads, edits, checks and writes it. A
/// configuration this shell cannot read (mode 0000, unprivileged test)
/// installs, unchanged by the shell.
#[test]
fn r9_7_install_sh_never_reads_or_writes_the_config() {
    let unreadable = |root: &Path| {
        let c = root.join("etc/rustkube/config.yaml");
        fs::set_permissions(&c, fs::Permissions::from_mode(0o000)).unwrap();
    };
    let args = "--binary @/src/rustkube --bin-dir @/bin --no-start --enable-agent-join";
    let r = run_sh(&[], args, STUB_OK, &unreadable);
    let mut installs = r
        .calls
        .lines()
        .filter(|l| l.starts_with("stub install-service"));
    let passed = installs.next().is_some_and(|l| {
        l.contains("/etc/rustkube/config.yaml --enable-agent-join")
            && l.ends_with(" --install-staged")
    }) && installs.next().is_none();
    let config_changed = r.changed.iter().any(|p| p.ends_with("config.yaml"));
    assert!(
        r.success && !r.blocked && passed && !config_changed,
        "R9-7 DEFECT: install.sh read or edited the configuration itself instead of passing \
         --config to the staged install (success: {}, config changed: \
         {config_changed})\n{}\n{}",
        r.success,
        r.stderr,
        r.calls
    );
    for gone in [
        "default_config",
        "enable_join",
        "cat \"$CONFIG\"",
        ">\"$CONFIG\"",
    ] {
        assert!(!INSTALL_SH.contains(gone), "install.sh still has {gone}");
    }
}

/// Model a successful old --check followed by a busy host lock. A single
/// staged command sees the busy lock before it can place anything.
#[test]
fn r10_3_a_contended_install_leaves_binary_and_wrapper_intact() {
    let stub = r#"#!/bin/sh
case $1 in
  --version) echo 'rustkube 0.0.2'; exit 0 ;;
  install-service)
    case " $* " in *" --check "*) echo "preflight passed" >&2; exit 0 ;; esac
    echo "host lock held" >&2
    exit 4 ;;
esac
exit 99
"#;
    let r = run_sh(
        &[],
        "--binary @/src/rustkube --bin-dir @/bin --no-start",
        stub,
        &|root| {
            write_exec(&root.join("bin/rustkube"), STUB_OK, 0o755);
            write_exec(
                &root.join("bin/rustkube-uninstall.sh"),
                "#!/bin/sh\nexit 1\n",
                0o755,
            );
        },
    );
    assert!(
        !r.success && !r.blocked && r.stderr.contains("host lock held"),
        "{}",
        r.stderr
    );
    assert!(
        r.changed.is_empty(),
        "R10-3 DEFECT: destinations changed before lock refusal: {:?}",
        r.changed
    );
}
