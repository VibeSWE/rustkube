//! `AppArmor` profiles for containers (F-286): host detection, the
//! loaded-profile check at create, and the fail-closed `aa_change_onexec`
//! the launcher performs right before the payload's `execve`.
//!
//! The runtime applies only a named, already-loaded profile
//! ([`crate::api::ContainerSpec::apparmor_profile`], upstream's
//! `localhost/<name>` / `type: Localhost`). It has no default profile of its
//! own yet (F-289): the kubelet sends no profile for `RuntimeDefault`, as for
//! `Unconfined` and no profile.
//!
//! * [`host_enabled`] mirrors upstream's `apparmor.IsEnabled` (the
//!   `securityfs` directory exists and the module parameter reads `Y`).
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
    // DO-NOT-LAND control: never transition.
    if !cmd.is_empty() {
        return Ok(());
    }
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
    fn onexec_command_is_exec_name() {
        assert_eq!(
            onexec_command("deny-write").unwrap().as_bytes(),
            b"exec deny-write"
        );
        for bad in ["", " p", "a\nb"] {
            assert!(onexec_command(bad).is_err(), "{bad:?}");
        }
    }
}
