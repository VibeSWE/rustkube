//! `AppArmor` profiles for containers (F-286): host detection, the
//! loaded-profile check at create, and the fail-closed `aa_change_onexec`
//! the launcher performs right before the payload's `execve`.
//!
//! The runtime applies a named profile
//! ([`crate::api::ContainerSpec::apparmor_profile`], upstream's
//! `localhost/<name>` / `type: Localhost`). F-289: its default profile
//! [`DEFAULT_PROFILE`] (containerd's `cri-containerd.apparmor.d`, generated
//! from the template of K3s v1.37.2+k3s1's containerd, [`generate`]) is carried the same way,
//! as that name: the kubelet sends it for `RuntimeDefault` and for an unset
//! profile of a non-privileged container when [`host_supports`] holds
//! (containerd's `generateApparmorSpecOpts`), and create loads it on first
//! use ([`load_default_profile`], containerd's `LoadDefaultProfile`).
//!
//! Rollback: the default rides the existing `apparmor` wire / journal tag as
//! a plain profile name, so a runtime from before F-289 replays it like any
//! `Localhost` profile; the profile stays loaded in the kernel until reboot,
//! so such a runtime keeps a recovered container confined (and still fails
//! closed, `ENOENT`, if it is gone).
//!
//! * [`host_enabled`] mirrors upstream's `apparmor.IsEnabled` (the
//!   `securityfs` directory exists and the module parameter reads `Y`);
//!   [`host_supports`] is containerd's stricter `apparmor.hostSupports`
//!   (also `apparmor_parser` present and no `container` environment).
//! * [`check_profile`] mirrors containerd's CRI checks at container create
//!   (`apparmor is not supported` without `AppArmor`; `apparmor profile not
//!   found <name>` when the profile is not in the kernel's loaded list).
//! * [`set_onexec`] writes `exec <name>` to this thread's
//!   `/proc/thread-self/attr/apparmor/exec` (Linux 5.8+), opened on a
//!   verified procfs and never through the shared `attr/exec`, which the
//!   major LSM of a stacked host (SELinux) would interpret instead. The
//!   kernel refuses an unknown profile (`ENOENT`), so the launch fails
//!   instead of starting the payload unconfined. The transition happens at
//!   the next `execve` (the payload's), is inherited across `fork`, and is
//!   allowed under `PR_SET_NO_NEW_PRIVS` from an unconfined launcher.

use std::ffi::CString;
use std::io;
use std::path::Path;

use rustix::fd::AsFd as _;
use rustix::fs::{Mode, OFlags};

/// `AppArmor`'s `securityfs` directory (upstream `IsEnabled`).
pub const SECURITYFS_DIR: &str = "/sys/kernel/security/apparmor";
/// The `AppArmor` module's `enabled` parameter (upstream `IsEnabled`).
pub const ENABLED_PARAM: &str = "/sys/module/apparmor/parameters/enabled";
/// The kernel's list of loaded profiles, one `<name> (<mode>)` per line
/// (what containerd's `appArmorProfileExists` reads).
pub const PROFILES_LIST: &str = "/sys/kernel/security/apparmor/profiles";
/// This thread's `AppArmor` on-exec attribute (Linux 5.8+).
pub const ONEXEC_ATTR: &std::ffi::CStr = c"/proc/thread-self/attr/apparmor/exec";
/// The runtime's default profile (containerd's `cri-containerd.apparmor.d`).
pub const DEFAULT_PROFILE: &str = "rustkube-default";
/// The parser containerd's `hostSupports` requires (and that loads
/// [`DEFAULT_PROFILE`]).
pub const PARSER: &str = "/sbin/apparmor_parser";
/// Where `#include`d abstractions live (containerd's `macroExists`).
pub const APPARMOR_D: &str = "/etc/apparmor.d";

/// `true` when this host runs `AppArmor` (upstream `apparmor.IsEnabled`).
#[must_use]
pub fn host_enabled() -> bool {
    host_enabled_at(Path::new(SECURITYFS_DIR), Path::new(ENABLED_PARAM))
}

/// [`host_enabled`] against explicit paths (tests).
#[must_use]
pub fn host_enabled_at(securityfs: &Path, enabled_param: &Path) -> bool {
    securityfs.exists()
        && std::fs::read(enabled_param).is_ok_and(|b| b.len() > 1 && b.first() == Some(&b'Y'))
}

/// containerd's `apparmor.hostSupports` (evaluated once per process, like its
/// `sync.Once`): [`host_enabled`], not inside a container (`container`
/// environment variable unset or empty) and [`PARSER`] present. Only then do
/// unset / `RuntimeDefault` containers get [`DEFAULT_PROFILE`].
#[must_use]
pub fn host_supports() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| {
        host_supports_with(
            host_enabled(),
            std::env::var_os("container").as_deref(),
            Path::new(PARSER),
        )
    })
}

/// [`host_supports`] with explicit inputs (tests).
#[must_use]
pub fn host_supports_with(
    enabled: bool,
    container_env: Option<&std::ffi::OsStr>,
    parser: &Path,
) -> bool {
    enabled && container_env.is_none_or(std::ffi::OsStr::is_empty) && parser.exists()
}

/// containerd's `cleanProfileName` exactly: the label up to its first space
/// (`"name (enforce)\n"` → `"name"`), `unconfined` when empty. Like
/// containerd it keeps the newline of an unconfined `attr/current`
/// (`"unconfined\n"`), which the template then renders as
/// `peer=unconfined\n,` — the same rule to `apparmor_parser`.
#[must_use]
pub fn clean_profile_name(label: &str) -> &str {
    let name = label.split(' ').next().unwrap_or_default();
    if name.is_empty() { "unconfined" } else { name }
}

/// The inputs of [`generate`] (containerd's template `data`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileData {
    /// `abi/3.0` when `<apparmor.d>/abi/3.0` exists.
    pub abi: Option<String>,
    /// Profile name.
    pub name: String,
    /// `#include <tunables/global>` when present, else `@{PROC}=/proc/`.
    pub imports: Vec<String>,
    /// `#include <abstractions/base>` when present.
    pub inner_imports: Vec<String>,
    /// The runtime's own profile, allowed to signal containers.
    pub daemon_profile: String,
    /// `rootlesskit` on `PATH`, allowed to signal containers.
    pub rootlesskit: Option<String>,
}

/// containerd's `loadData` for `name` against the abstractions under
/// `apparmor_d` (its `macroExists`), this process's own profile and
/// `rootlesskit` on `PATH`.
#[must_use]
pub fn load_data(name: &str, apparmor_d: &Path) -> ProfileData {
    let abi = apparmor_d
        .join("abi/3.0")
        .exists()
        .then(|| "abi/3.0".to_owned());
    let imports = if apparmor_d.join("tunables/global").exists() {
        vec!["#include <tunables/global>".to_owned()]
    } else {
        vec!["@{PROC}=/proc/".to_owned()]
    };
    let inner_imports = if apparmor_d.join("abstractions/base").exists() {
        vec!["#include <abstractions/base>".to_owned()]
    } else {
        Vec::new()
    };
    // containerd reads `attr/current` (unreadable: unconfined).
    let label = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
    let rootlesskit = std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join("rootlesskit"))
            .find(|f| f.is_file())
            .map(|f| f.display().to_string())
    });
    ProfileData {
        abi,
        name: name.to_owned(),
        imports,
        inner_imports,
        daemon_profile: clean_profile_name(&label).to_owned(),
        rootlesskit,
    }
}

/// containerd's `contrib/apparmor/template.go` `defaultTemplate` as shipped
/// by K3s v1.37.2+k3s1 (its containerd, `k3s-io/containerd`
/// v2.3.7-k3s1; Apache-2.0, itself from moby's `profiles/apparmor`),
/// rendered byte for byte like its `text/template`. The F-289 proof renders
/// that Go template on the same host and compares.
#[must_use]
pub fn generate(p: &ProfileData) -> String {
    use std::fmt::Write as _;
    let name = &p.name;
    let mut o = String::with_capacity(2048);
    o.push('\n');
    if let Some(abi) = &p.abi {
        writeln!(o, "abi <{abi}>,").ok();
    }
    o.push('\n');
    for i in &p.imports {
        write!(o, "\n{i}\n").ok();
    }
    write!(
        o,
        "\n\nprofile {name} flags=(attach_disconnected,mediate_deleted) {{\n"
    )
    .ok();
    for i in &p.inner_imports {
        write!(o, "\n  {i}\n").ok();
    }
    let daemon = &p.daemon_profile;
    write!(
        o,
        "\n\n  network,\n  capability,\n  file,\n  umount,\n\
         \x20 # Host (privileged) processes may send signals to container processes.\n\
         \x20 signal (receive) peer=unconfined,\n\
         \x20 # runc may send signals to container processes.\n\
         \x20 signal (receive) peer=runc,\n\
         \x20 # crun may send signals to container processes.\n\
         \x20 signal (receive) peer=crun,\n\
         \x20 # Manager may send signals to container processes.\n\
         \x20 signal (receive) peer={daemon},\n\
         \x20 # Container processes may send signals amongst themselves.\n\
         \x20 signal (send,receive) peer={name},\n"
    )
    .ok();
    if let Some(r) = &p.rootlesskit {
        write!(
            o,
            "\n  # https://github.com/containerd/nerdctl/issues/2730\n  signal (receive) peer={r},\n"
        )
        .ok();
    }
    write!(
        o,
        "{DEFAULT_PROFILE_BODY}  ptrace (trace,tracedby,read,readby) peer={name},\n}}\n"
    )
    .ok();
    o
}

/// The fixed rules of containerd's template after the signal rules.
const DEFAULT_PROFILE_BODY: &str = "

  deny @{PROC}/* w,   # deny write for all files directly in /proc (not in a subdir)
  # deny write to files not in /proc/<number>/** or /proc/sys/**
  deny @{PROC}/{[^1-9/],[^1-9/][^0-9/],[^1-9s/][^0-9y/][^0-9s/],[^1-9/][^0-9/][^0-9/][^0-9/]*}/** w,
  deny @{PROC}/sys/[^k]** w,  # deny /proc/sys except /proc/sys/k* (effectively /proc/sys/kernel)
  deny @{PROC}/sys/kernel/{?,??,[^s][^h][^m]**} w,  # deny everything except shm* in /proc/sys/kernel/
  deny @{PROC}/sysrq-trigger rwklx,
  deny @{PROC}/kcore rwklx,

  deny mount,

  deny /sys/[^f]*/** wklx,
  deny /sys/f[^s]*/** wklx,
  deny /sys/fs/[^c]*/** wklx,
  deny /sys/fs/c[^g]*/** wklx,
  deny /sys/fs/cg[^r]*/** wklx,
  deny /sys/firmware/** rwklx,
  deny /sys/devices/virtual/powercap/** rwklx,
  deny /sys/kernel/security/** rwklx,

  # allow processes within the container to trace each other,
  # provided all other LSM and yama setting allow it.
";

/// containerd's `WithDefaultProfile` at container create: when `name` is
/// [`DEFAULT_PROFILE`] on a host that [`host_supports`], it is generated and
/// loaded on first use ([`load_default_profile`]); any other name is left to
/// [`check_profile`].
///
/// # Errors
/// containerd's `failed to generate apparmor spec opts: load apparmor
/// profile …` when the default profile cannot be loaded (the container is
/// refused).
pub fn ensure_default_loaded(name: &str) -> Result<(), String> {
    if name != DEFAULT_PROFILE || !host_supports() {
        return Ok(());
    }
    load_default_profile(name).map_err(|m| format!("failed to generate apparmor spec opts: {m}"))
}

/// Serializes [`load_default_profile`] (one parser run per missing profile).
static LOAD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// containerd's `LoadDefaultProfile`: nothing to do when `name` is already
/// loaded (a profile loaded before keeps its rules until reboot, exactly like
/// containerd); otherwise generates it ([`load_data`] + [`generate`]) and
/// loads it with `apparmor_parser -Kr` (replace, no cache), the profile text
/// on stdin instead of containerd's temp file.
///
/// # Errors
/// `load apparmor profile <name>: …` (containerd's text): the profile list
/// is unreadable, the parser cannot run, or it fails (`parser error(<out>)`).
pub fn load_default_profile(name: &str) -> Result<(), String> {
    let _serial = LOAD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    load_default_profile_with(
        || std::fs::read_to_string(PROFILES_LIST),
        |text| run_parser(Path::new(PARSER), text),
        name,
    )
}

/// [`load_default_profile`] with an explicit profile list and parser (tests).
///
/// # Errors
/// As [`load_default_profile`].
pub fn load_default_profile_with(
    list: impl FnOnce() -> io::Result<String>,
    parse: impl FnOnce(&str) -> Result<(), String>,
    name: &str,
) -> Result<(), String> {
    let wrap = |e: String| format!("load apparmor profile {name}: {e}");
    match list() {
        Ok(l) if profile_listed(&l, name) => return Ok(()),
        Ok(_) => {}
        Err(e) => return Err(wrap(e.to_string())),
    }
    parse(&generate(&load_data(name, Path::new(APPARMOR_D)))).map_err(wrap)
}

/// Upper bound on `apparmor_parser -Kr` execution so a hung parser cannot pin
/// runtime workers indefinitely.
const PARSER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// `apparmor_parser -Kr` with `text` on stdin; containerd's `parser
/// error(%q)` on failure.
fn run_parser(parser: &Path, text: &str) -> Result<(), String> {
    run_parser_with_timeout(parser, text, PARSER_TIMEOUT)
}

fn run_parser_with_timeout(
    parser: &Path,
    text: &str,
    timeout: std::time::Duration,
) -> Result<(), String> {
    use std::io::{Read as _, Write as _};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new(parser)
        .arg("-Kr")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("run {}: {e}", parser.display()))?;

    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let payload = text.as_bytes().to_vec();

    let stdin_writer = match std::thread::Builder::new()
        .name("apparmor-stdin".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || stdin_pipe.map(|mut i| i.write_all(&payload)))
    {
        Ok(h) => h,
        Err(e) => {
            drop(child.kill());
            drop(child.wait());
            return Err(format!("spawn stdin writer for {}: {e}", parser.display()));
        }
    };
    let stdout_reader = match std::thread::Builder::new()
        .name("apparmor-stdout".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stdout_pipe {
                drop(r.read_to_end(&mut buf));
            }
            buf
        }) {
        Ok(h) => h,
        Err(e) => {
            drop(child.kill());
            drop(child.wait());
            drop(stdin_writer.join());
            return Err(format!("spawn stdout reader for {}: {e}", parser.display()));
        }
    };
    let stderr_reader = match std::thread::Builder::new()
        .name("apparmor-stderr".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr_pipe {
                drop(r.read_to_end(&mut buf));
            }
            buf
        }) {
        Ok(h) => h,
        Err(e) => {
            drop(child.kill());
            drop(child.wait());
            drop(stdin_writer.join());
            drop(stdout_reader.join());
            return Err(format!("spawn stderr reader for {}: {e}", parser.display()));
        }
    };

    let deadline = Instant::now() + timeout;
    let mut poll_delay = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Do not block on pipe helper joins: a grandchild may still hold
                    // inherited stdio descriptors open past the timeout.
                    drop(stdin_writer);
                    drop(stdout_reader);
                    drop(stderr_reader);
                    return Err(format!(
                        "parser timeout after {}ms running {}",
                        timeout.as_millis(),
                        parser.display()
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(poll_delay.min(remaining));
                poll_delay = (poll_delay * 2).min(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(stdin_writer.join());
                drop(stdout_reader.join());
                drop(stderr_reader.join());
                return Err(format!("wait {}: {e}", parser.display()));
            }
        }
    };

    let wrote = stdin_writer.join().ok().flatten();
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    let mut msg = String::from_utf8_lossy(&stdout).into_owned();
    msg.push_str(&String::from_utf8_lossy(&stderr));
    if status.success() && !matches!(wrote, Some(Err(_))) {
        return Ok(());
    }
    Err(format!("parser error({:?}): {status}", msg.trim()))
}

/// `true` when `list` (the [`PROFILES_LIST`] text) names a loaded profile
/// `name`: a newline-terminated line that starts with `"<name> ("`, exactly
/// like containerd's `appArmorProfileExists`.
#[must_use]
pub fn profile_listed(list: &str, name: &str) -> bool {
    let mut lines = list.split_inclusive('\n');
    lines.any(|l| {
        l.ends_with('\n')
            && l.strip_prefix(name)
                .is_some_and(|rest| rest.starts_with(" ("))
    })
}

/// Create-time check of a container's profile `name` (containerd's
/// `generateApparmorSpecOpts`): the host must run `AppArmor` and the profile
/// must be loaded. The error text is upstream's, so the kubelet surfaces it
/// as `CreateContainerError` with the same message.
///
/// # Errors
/// The upstream message.
pub fn check_profile(name: &str) -> Result<(), String> {
    check_profile_with(
        host_enabled(),
        || std::fs::read_to_string(PROFILES_LIST),
        name,
    )
}

/// [`check_profile`] with an explicit host state and profile list (tests).
///
/// # Errors
/// As [`check_profile`].
pub fn check_profile_with(
    enabled: bool,
    list: impl FnOnce() -> io::Result<String>,
    name: &str,
) -> Result<(), String> {
    if !enabled {
        return Err("failed to generate apparmor spec opts: apparmor is not supported".to_owned());
    }
    match list() {
        Ok(l) if profile_listed(&l, name) => Ok(()),
        Ok(_) => Err(format!(
            "failed to generate apparmor spec opts: apparmor profile not found {name}"
        )),
        Err(e) => Err(format!(
            "failed to generate apparmor spec opts: failed to check if apparmor profile {name} exists: {e}"
        )),
    }
}

/// The `exec <name>` command [`set_onexec`] writes, built before any `fork`.
///
/// # Errors
/// `InvalidInput` for a name [`crate::api::apparmor_profile_name_ok`]
/// refuses.
pub fn onexec_command(name: &str) -> io::Result<CString> {
    if !crate::api::apparmor_profile_name_ok(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid apparmor profile name",
        ));
    }
    CString::new(format!("exec {name}")).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Makes this thread's next `execve` enter the profile named by `cmd`
/// ([`onexec_command`]). Raw syscalls only: heap-free and
/// async-signal-safe, so the forked exec child may call it.
///
/// # Errors
/// `open` / `fstatfs` / `write` errno; `XDEV` when [`ONEXEC_ATTR`] is not on
/// procfs; `IO` on a short write. The kernel returns `ENOENT` for a profile
/// that is not loaded.
pub fn set_onexec(cmd: &std::ffi::CStr) -> rustix::io::Result<()> {
    let fd = rustix::fs::open(
        ONEXEC_ATTR,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    if !crate::userns::fd_is_procfs(fd.as_fd())? {
        return Err(rustix::io::Errno::XDEV);
    }
    let bytes = cmd.to_bytes();
    if rustix::io::write(&fd, bytes)? != bytes.len() {
        return Err(rustix::io::Errno::IO);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_list_matches_containerd() {
        let list = "e2e-node-apparmor-test-deny-write (enforce)\n\
                    docker-default (enforce)\n\
                    /usr/bin/man (enforce)\n\
                    e2e-node-apparmor-test-audit-write (complain)\n\
                    tail-without-newline (enforce)";
        for (name, want) in [
            ("e2e-node-apparmor-test-deny-write", true),
            ("docker-default", true),
            ("/usr/bin/man", true),
            ("e2e-node-apparmor-test-audit-write", true),
            ("e2e-node-apparmor-test", false),
            ("docker", false),
            ("enforce", false),
            ("tail-without-newline", false),
            ("missing", false),
        ] {
            assert_eq!(profile_listed(list, name), want, "{name}");
        }
    }

    #[test]
    fn check_profile_messages_match_upstream() {
        let list = || Ok("p (enforce)\n".to_owned());
        assert_eq!(check_profile_with(true, list, "p"), Ok(()));
        let e = check_profile_with(true, list, "q").unwrap_err();
        assert_eq!(
            e,
            "failed to generate apparmor spec opts: apparmor profile not found q"
        );
        let e = check_profile_with(false, list, "p").unwrap_err();
        assert_eq!(
            e,
            "failed to generate apparmor spec opts: apparmor is not supported"
        );
        let e = check_profile_with(
            true,
            || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            "p",
        )
        .unwrap_err();
        assert!(e.contains("apparmor profile p exists"), "{e}");
    }

    #[test]
    fn host_enabled_reads_the_module_parameter() {
        let dir = std::env::temp_dir().join(format!("rk-aa-{}", std::process::id()));
        let fs = dir.join("securityfs");
        let param = dir.join("enabled");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!host_enabled_at(&fs, &param), "no securityfs");
        std::fs::create_dir_all(&fs).unwrap();
        assert!(!host_enabled_at(&fs, &param), "no parameter");
        for (v, want) in [("Y\n", true), ("N\n", false), ("Y", false), ("", false)] {
            std::fs::write(&param, v).unwrap();
            assert_eq!(host_enabled_at(&fs, &param), want, "{v:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn host_supports_mirrors_containerd() {
        let dir = std::env::temp_dir().join(format!("rk-aa-sup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let parser = dir.join("apparmor_parser");
        let none: Option<&std::ffi::OsStr> = None;
        assert!(!host_supports_with(true, none, &parser), "no parser");
        std::fs::write(&parser, b"").unwrap();
        assert!(host_supports_with(true, none, &parser));
        assert!(
            host_supports_with(true, Some("".as_ref()), &parser),
            "empty env"
        );
        assert!(!host_supports_with(true, Some("docker".as_ref()), &parser));
        assert!(!host_supports_with(
            true,
            Some("systemd-nspawn".as_ref()),
            &parser
        ));
        assert!(!host_supports_with(false, none, &parser), "AppArmor off");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clean_profile_name_matches_containerd() {
        for (label, want) in [
            ("unconfined\n", "unconfined\n"),
            ("rk-daemon (enforce)\n", "rk-daemon"),
            ("/usr/bin/x (complain)", "/usr/bin/x"),
            ("", "unconfined"),
        ] {
            assert_eq!(clean_profile_name(label), want, "{label:?}");
        }
    }

    fn data(includes: bool) -> ProfileData {
        ProfileData {
            abi: includes.then(|| "abi/3.0".to_owned()),
            name: DEFAULT_PROFILE.to_owned(),
            imports: vec![
                if includes {
                    "#include <tunables/global>"
                } else {
                    "@{PROC}=/proc/"
                }
                .to_owned(),
            ],
            inner_imports: if includes {
                vec!["#include <abstractions/base>".to_owned()]
            } else {
                Vec::new()
            },
            daemon_profile: "unconfined".to_owned(),
            rootlesskit: None,
        }
    }

    /// F-289: the generated default profile carries every rule of
    /// containerd v2.3.7-k3s1's template (K3s v1.37.2+k3s1's containerd;
    /// failing before: no default profile).
    #[test]
    fn default_profile_is_containerds_template() {
        // F-289 proof hook: the profile this host would load, for a byte
        // comparison with containerd's own `text/template` rendering.
        if let Some(out) = std::env::var_os("RK_DUMP_DEFAULT_PROFILE") {
            let text = generate(&load_data(DEFAULT_PROFILE, Path::new(APPARMOR_D)));
            std::fs::write(out, text).unwrap();
        }
        let p = generate(&data(true));
        let lines: Vec<&str> = p.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        let want = [
            "abi <abi/3.0>,",
            "#include <tunables/global>",
            "profile rustkube-default flags=(attach_disconnected,mediate_deleted) {",
            "#include <abstractions/base>",
            "network,",
            "capability,",
            "file,",
            "umount,",
            "# Host (privileged) processes may send signals to container processes.",
            "signal (receive) peer=unconfined,",
            "# runc may send signals to container processes.",
            "signal (receive) peer=runc,",
            "# crun may send signals to container processes.",
            "signal (receive) peer=crun,",
            "# Manager may send signals to container processes.",
            "signal (receive) peer=unconfined,",
            "# Container processes may send signals amongst themselves.",
            "signal (send,receive) peer=rustkube-default,",
            "deny @{PROC}/* w,   # deny write for all files directly in /proc (not in a subdir)",
            "# deny write to files not in /proc/<number>/** or /proc/sys/**",
            "deny @{PROC}/{[^1-9/],[^1-9/][^0-9/],[^1-9s/][^0-9y/][^0-9s/],[^1-9/][^0-9/][^0-9/][^0-9/]*}/** w,",
            "deny @{PROC}/sys/[^k]** w,  # deny /proc/sys except /proc/sys/k* (effectively /proc/sys/kernel)",
            "deny @{PROC}/sys/kernel/{?,??,[^s][^h][^m]**} w,  # deny everything except shm* in /proc/sys/kernel/",
            "deny @{PROC}/sysrq-trigger rwklx,",
            "deny @{PROC}/kcore rwklx,",
            "deny mount,",
            "deny /sys/[^f]*/** wklx,",
            "deny /sys/f[^s]*/** wklx,",
            "deny /sys/fs/[^c]*/** wklx,",
            "deny /sys/fs/c[^g]*/** wklx,",
            "deny /sys/fs/cg[^r]*/** wklx,",
            "deny /sys/firmware/** rwklx,",
            "deny /sys/devices/virtual/powercap/** rwklx,",
            "deny /sys/kernel/security/** rwklx,",
            "# allow processes within the container to trace each other,",
            "# provided all other LSM and yama setting allow it.",
            "ptrace (trace,tracedby,read,readby) peer=rustkube-default,",
            "}",
        ];
        assert_eq!(lines, want);
        let bare = generate(&ProfileData {
            daemon_profile: "rk-daemon".to_owned(),
            rootlesskit: Some("/usr/bin/rootlesskit".to_owned()),
            ..data(false)
        });
        assert!(bare.starts_with("\n\n\n@{PROC}=/proc/\n"), "{bare:?}");
        assert!(!bare.contains("abi <"), "{bare}");
        assert!(!bare.contains("#include"), "{bare}");
        assert!(
            bare.contains("  signal (receive) peer=rk-daemon,\n"),
            "{bare}"
        );
        assert!(
            bare.contains("  signal (receive) peer=/usr/bin/rootlesskit,\n"),
            "{bare}"
        );
    }

    #[test]
    fn default_profile_loads_only_when_missing() {
        let loaded = || Ok("rustkube-default (enforce)\nother (enforce)\n".to_owned());
        let never = |_: &str| -> Result<(), String> { Err("parser ran".to_owned()) };
        assert_eq!(
            load_default_profile_with(loaded, never, DEFAULT_PROFILE),
            Ok(())
        );

        let mut text = String::new();
        let missing = || Ok("rustkube-default-x (enforce)\n".to_owned());
        assert_eq!(
            load_default_profile_with(
                missing,
                |t| {
                    text = t.to_owned();
                    Ok(())
                },
                DEFAULT_PROFILE
            ),
            Ok(())
        );
        assert!(
            text.contains("profile rustkube-default flags=(attach_disconnected,mediate_deleted) {")
        );

        let e = load_default_profile_with(
            missing,
            |_| Err("parser error(\"boom\"): exit status: 1".to_owned()),
            DEFAULT_PROFILE,
        )
        .unwrap_err();
        assert_eq!(
            e,
            "load apparmor profile rustkube-default: parser error(\"boom\"): exit status: 1"
        );
        let e = load_default_profile_with(
            || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            never,
            DEFAULT_PROFILE,
        )
        .unwrap_err();
        assert!(
            e.starts_with("load apparmor profile rustkube-default: "),
            "{e}"
        );
    }

    #[test]
    fn default_profile_name_is_a_valid_profile_name() {
        assert!(crate::api::apparmor_profile_name_ok(DEFAULT_PROFILE));
    }

    #[test]
    fn onexec_command_is_exec_name() {
        assert_eq!(
            onexec_command("deny-write").unwrap().as_bytes(),
            b"exec deny-write"
        );
        for bad in ["", " p", "a\nb"] {
            assert!(onexec_command(bad).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_parser_with_timeout_kills_hung_parser() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "rk-rt-apparmor-timeout-{}",
            std::process::id()
        ));
        drop(std::fs::create_dir_all(&dir));
        let script = dir.join("hung-parser.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 10\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let start = std::time::Instant::now();
        let err = run_parser_with_timeout(
            &script,
            "profile test {}\n",
            std::time::Duration::from_millis(100),
        )
        .expect_err("hung apparmor_parser must time out");
        drop(std::fs::remove_dir_all(&dir));

        assert!(err.contains("parser timeout"), "{err}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "timeout must kill hung parser promptly, took {:?}",
            start.elapsed()
        );
    }
}
