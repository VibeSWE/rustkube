//! Containerd/`runc`-compatible default `HOME` environment resolution.
//!
//! When a container's environment does not already define `HOME` (including an
//! explicit empty `HOME=`), the runtime inspects `etc/passwd` strictly beneath
//! the container's own rootfs and selects the home directory of the first
//! matching numeric UID, falling back to [`DEFAULT_HOME`] (`"/"`). The host's
//! `/etc/passwd` is never consulted.

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags, Stat};

/// `HOME` used when the spec's environment has none and the container rootfs
/// has no readable matching `/etc/passwd` entry (matches `runc`'s
/// `defaultExecUser.Home`).
pub const DEFAULT_HOME: &str = "/";

/// Maximum bytes read from a container rootfs's `/etc/passwd` when resolving a
/// default `HOME` (guards against oversized `/etc/passwd` DoS).
const MAX_PASSWD_BYTES: u64 = 1024 * 1024;

/// Maximum byte length of a resolved `HOME` directory (`PATH_MAX`), well below
/// [`crate::codec::MAX_STR`].
const MAX_HOME_LEN: usize = 4096;

const PIN_DIR: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);

/// Returns `true` if any `KEY=VALUE` entry in `env` defines `HOME`, including
/// an explicit empty `HOME=` (matching `runc`'s `os.LookupEnv("HOME")`).
#[must_use]
pub fn has_home_env<S: AsRef<OsStr>>(env: &[S]) -> bool {
    env.iter()
        .any(|e| e.as_ref().as_encoded_bytes().starts_with(b"HOME="))
}

/// Checks POSIX DAC read (`0o4`) or execute/traverse (`0o1`) permission for
/// `(uid, gid, groups)` so a privileged runtime never inspects a container's
/// `/etc/passwd` (or traverses a private `/etc`) on behalf of a non-root user
/// that could not open it itself.
fn can_access_mode(st: &Stat, uid: u32, gid: u32, groups: &[u32], need: u32) -> bool {
    if uid == 0 {
        return true;
    }
    #[allow(clippy::unnecessary_cast)]
    let mode = st.st_mode as u32;
    if st.st_uid == uid {
        (mode & (need << 6)) != 0
    } else if st.st_gid == gid || groups.contains(&st.st_gid) {
        (mode & (need << 3)) != 0
    } else {
        (mode & need) != 0
    }
}

/// Parses the home directory (field 6, 1-indexed) of the first valid
/// `/etc/passwd` entry matching `uid`.
///
/// Matches POSIX `getpwuid` and `moby/sys/user`: first matching UID wins; an
/// empty, non-absolute, oversized, or non-UTF-8/NUL-containing home returns
/// `None` so the caller falls back to [`DEFAULT_HOME`].
fn parse_passwd_home(bytes: &[u8], uid: u32) -> Option<String> {
    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let trimmed = line.trim_ascii_start();
        if trimmed.is_empty() || trimmed.starts_with(b"#") {
            continue;
        }
        let mut fields = line.split(|&b| b == b':');
        let Some(name_bytes) = fields.next() else {
            continue;
        };
        let Some(_passwd) = fields.next() else {
            continue;
        };
        let Some(uid_bytes) = fields.next() else {
            continue;
        };
        let Some(gid_bytes) = fields.next() else {
            continue;
        };
        let Some(_gecos) = fields.next() else {
            continue;
        };
        let Some(home_bytes) = fields.next() else {
            continue;
        };
        if name_bytes.trim_ascii().is_empty() {
            continue;
        }
        let Ok(uid_str) = core::str::from_utf8(uid_bytes.trim_ascii()) else {
            continue;
        };
        let Ok(entry_uid) = uid_str.parse::<u32>() else {
            continue;
        };
        let Ok(gid_str) = core::str::from_utf8(gid_bytes.trim_ascii()) else {
            continue;
        };
        if gid_str.parse::<u32>().is_err() {
            continue;
        }
        if entry_uid != uid {
            continue;
        }
        let Ok(home) = core::str::from_utf8(home_bytes) else {
            return None;
        };
        if home.is_empty()
            || home.len() > MAX_HOME_LEN
            || !home.starts_with('/')
            || home.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
        {
            return None;
        }
        return Some(home.to_owned());
    }
    None
}

fn read_passwd_home_beneath(
    root: BorrowedFd<'_>,
    uid: u32,
    gid: u32,
    groups: &[u32],
) -> Option<String> {
    let etc = rk_mount::open_beneath_no_symlinks(root, "etc", PIN_DIR).ok()?;
    let etc_st = rustix::fs::fstat(&etc).ok()?;
    if FileType::from_raw_mode(etc_st.st_mode) != FileType::Directory
        || !can_access_mode(&etc_st, uid, gid, groups, 0o1)
    {
        return None;
    }
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let fd = rk_mount::open_beneath_no_symlinks(&etc, "passwd", flags).ok()?;
    let st = rustix::fs::fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || !can_access_mode(&st, uid, gid, groups, 0o4)
    {
        return None;
    }
    let size = u64::try_from(st.st_size).ok()?;
    if size > MAX_PASSWD_BYTES {
        return None;
    }
    let file = std::fs::File::from(fd);
    let cap = usize::try_from(size.min(64 * 1024)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_PASSWD_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).ok()? > MAX_PASSWD_BYTES {
        return None;
    }
    parse_passwd_home(&buf, uid)
}

/// Resolves the default `HOME` for `(uid, gid, groups)` from `etc/passwd`
/// strictly beneath `root`, falling back to [`DEFAULT_HOME`] (`"/"`).
///
/// Uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
/// via `rk_mount`, refuses non-regular files (FIFOs are opened `O_NONBLOCK`
/// without blocking), enforces POSIX DAC accessibility for non-root callers,
/// and bounds reads to `1 MiB`. Never falls back to the host's `/etc/passwd`.
#[must_use]
pub fn default_home_beneath(root: BorrowedFd<'_>, uid: u32, gid: u32, groups: &[u32]) -> String {
    read_passwd_home_beneath(root, uid, gid, groups).unwrap_or_else(|| DEFAULT_HOME.to_owned())
}

/// Opens `rootfs` as a directory without following a trailing symlink and
/// delegates to [`default_home_beneath`], returning [`DEFAULT_HOME`] on error.
#[must_use]
pub fn default_home_for_rootfs(rootfs: &Path, uid: u32, gid: u32, groups: &[u32]) -> String {
    let Ok(fd) = rustix::fs::open(rootfs, PIN_DIR | OFlags::NOFOLLOW, Mode::empty()) else {
        return DEFAULT_HOME.to_owned();
    };
    default_home_beneath(fd.as_fd(), uid, gid, groups)
}

/// Resolves the default `HOME` for an `init` process when `spec.env` has none.
///
/// Only reads `/etc/passwd` when `spec` runs with full isolation and a
/// dedicated rootfs (after `pivot_root`); host-binary and unisolated runs
/// return `None` so callers fall back to [`DEFAULT_HOME`] without consulting
/// the host.
pub(crate) fn init_default_home(spec: &crate::launch::LaunchSpec) -> Option<String> {
    if spec.iso() != crate::launch::Isolation::Full
        || spec.rootfs.is_none()
        || has_home_env(&spec.env)
    {
        return None;
    }
    rustix::fs::open("/", PIN_DIR, Mode::empty())
        .ok()
        .map(|slash| {
            default_home_beneath(
                slash.as_fd(),
                spec.uid.unwrap_or(0),
                spec.gid.unwrap_or(0),
                &spec.groups,
            )
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::cognitive_complexity)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;
    use crate::launch::{LaunchSpec, payload_command_with_home};

    fn os(xs: &[&str]) -> Vec<OsString> {
        xs.iter().map(OsString::from).collect()
    }

    #[test]
    fn payload_env_defaults_and_preserves_home() {
        let home_of = |env: &[&str], default: &str| -> Vec<Option<OsString>> {
            let spec = LaunchSpec {
                env: os(env),
                argv: os(&["/bin/true"]),
                ..LaunchSpec::default()
            };
            payload_command_with_home(&spec, default)
                .unwrap()
                .get_envs()
                .filter(|(k, _)| *k == OsStr::new("HOME"))
                .map(|(_, v)| v.map(OsStr::to_owned))
                .collect()
        };
        assert_eq!(home_of(&[], "/root"), vec![Some(OsString::from("/root"))]);
        assert_eq!(
            home_of(&["HOMEPAGE=https://example.invalid", "MY_HOME=/x"], "/app"),
            vec![Some(OsString::from("/app"))]
        );
        assert_eq!(
            home_of(&["XDG_CONFIG_HOME=/xdg"], "/home/u"),
            vec![Some(OsString::from("/home/u"))]
        );
        // Explicit overrides (including empty `HOME=` and values with `=`) win.
        assert_eq!(
            home_of(&["HOME=/custom"], "/root"),
            vec![Some(OsString::from("/custom"))]
        );
        assert_eq!(home_of(&["HOME="], "/root"), vec![Some(OsString::from(""))]);
        assert_eq!(
            home_of(&["HOME=/a=b"], "/root"),
            vec![Some(OsString::from("/a=b"))]
        );
        // Host-binary / unisolated init never inspects host `/etc/passwd`.
        assert_eq!(init_default_home(&LaunchSpec::default()), None);
        assert_eq!(
            init_default_home(&LaunchSpec {
                isolation: Some(crate::launch::Isolation::Full),
                ..LaunchSpec::default()
            }),
            None
        );
        assert_eq!(
            init_default_home(&LaunchSpec {
                isolation: Some(crate::launch::Isolation::None),
                rootfs: Some(PathBuf::from("/nonexistent")),
                ..LaunchSpec::default()
            }),
            None
        );
        assert_eq!(
            init_default_home(&LaunchSpec {
                env: os(&["HOME=/x"]),
                isolation: Some(crate::launch::Isolation::Full),
                rootfs: Some(PathBuf::from("/nonexistent")),
                ..LaunchSpec::default()
            }),
            None
        );
    }

    #[test]
    fn parse_passwd_home_conformance() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"\n   \n# root:x:0:0::/comment:/bin/sh\n");
        raw.extend_from_slice(b"malformed:only:three\n");
        raw.extend_from_slice(b":x:0:0:empty-name:/bad:/bin/sh\n");
        raw.extend_from_slice(b"baduid:x:abc:0::/bad:/bin/sh\n");
        raw.extend_from_slice(b"badgid:x:0:xyz::/bad:/bin/sh\n");
        raw.extend_from_slice(b"root:x:0:0:root:/root:/bin/ash\r\n");
        raw.extend_from_slice(b"toor:x:0:0:alias:/toor:/bin/sh\n");
        raw.extend_from_slice(b"nginx:x:101:101:nginx:/var/cache/nginx:/sbin/nologin\n");
        raw.extend_from_slice(b"app:x:1000:1000:App \xff GECOS:/home/app:/bin/sh\n");
        raw.extend_from_slice(b"sixfield:x:1001:1001::/home/six\n");
        raw.extend_from_slice(b"nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n");
        raw.extend_from_slice(b"nobody:x:65534:65534:nobody::/sbin/nologin\n");
        raw.extend_from_slice(b"nobody2:x:65534:65534:nobody:/should-not-win:/sbin/nologin\n");
        raw.extend_from_slice(b"rel:x:2001:2001::home/rel:/bin/sh\n");
        raw.extend_from_slice(b"nul:x:2002:2002::/home/\0bad:/bin/sh\n");
        raw.extend_from_slice(b"badutf8:x:2003:2003::/home/\xff:/bin/sh\n");
        let exact_max = format!("/{}", "a".repeat(MAX_HOME_LEN - 1));
        raw.extend_from_slice(format!("maxok:x:2004:2004::{exact_max}:/bin/sh\n").as_bytes());
        let too_long = format!("/{}", "b".repeat(MAX_HOME_LEN));
        raw.extend_from_slice(format!("maxbad:x:2005:2005::{too_long}:/bin/sh\n").as_bytes());

        assert_eq!(parse_passwd_home(&raw, 0).as_deref(), Some("/root"));
        assert_eq!(
            parse_passwd_home(&raw, 101).as_deref(),
            Some("/var/cache/nginx")
        );
        assert_eq!(parse_passwd_home(&raw, 1000).as_deref(), Some("/home/app"));
        assert_eq!(parse_passwd_home(&raw, 1001).as_deref(), Some("/home/six"));
        assert_eq!(
            parse_passwd_home(&raw, 65532).as_deref(),
            Some("/home/nonroot")
        );
        assert_eq!(parse_passwd_home(&raw, 65534), None);
        assert_eq!(parse_passwd_home(&raw, 42424), None);
        assert_eq!(parse_passwd_home(&raw, 2001), None);
        assert_eq!(parse_passwd_home(&raw, 2002), None);
        assert_eq!(parse_passwd_home(&raw, 2003), None);
        assert_eq!(
            parse_passwd_home(&raw, 2004).as_deref(),
            Some(exact_max.as_str())
        );
        assert_eq!(parse_passwd_home(&raw, 2005), None);
    }

    #[test]
    fn default_home_for_rootfs_safe_resolution_and_dac() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        let base = std::env::temp_dir().join(format!(
            "rk-home-test-{}-{}",
            std::process::id(),
            crate::util::now_ns()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let _guard = Cleanup(base.clone());

        let set_mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };

        // Missing rootfs / scratch image (no /etc/passwd) -> "/" (never host /etc/passwd).
        assert_eq!(
            default_home_for_rootfs(&base.join("missing"), 0, 0, &[]),
            "/"
        );
        let scratch = base.join("scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        assert_eq!(default_home_for_rootfs(&scratch, 0, 0, &[]), "/");

        // Normal synthetic rootfs.
        let root = base.join("root");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        set_mode(&root.join("etc"), 0o755);
        let me = rustix::process::getuid().as_raw();
        let my_gid = rustix::process::getgid().as_raw();
        let other = if me == 1000 { 1001 } else { 1000 };
        let other_gid = if my_gid == 1000 { 1001 } else { 1000 };
        let passwd_body = format!(
            "root:x:0:0:root:/root:/bin/sh\n\
             me:x:{me}:{my_gid}:me:/home/me:/bin/sh\n\
             other:x:{other}:{other_gid}:other:/home/other:/bin/sh\n\
             nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n"
        );
        std::fs::write(root.join("etc/passwd"), &passwd_body).unwrap();
        set_mode(&root.join("etc/passwd"), 0o644);
        assert_eq!(default_home_for_rootfs(&root, 0, 0, &[]), "/root");
        assert_eq!(
            default_home_for_rootfs(&root, other, other_gid, &[]),
            "/home/other"
        );
        assert_eq!(
            default_home_for_rootfs(&root, 65534, 65534, &[]),
            "/nonexistent"
        );
        assert_eq!(default_home_for_rootfs(&root, 99999, 99999, &[]), "/");

        // Trailing symlink on rootfs itself is refused.
        let root_link = base.join("root-link");
        symlink(&root, &root_link).unwrap();
        assert_eq!(default_home_for_rootfs(&root_link, 0, 0, &[]), "/");

        // Symlink etc/passwd (both outside and inside rootfs) is refused.
        let outside = base.join("outside-passwd");
        std::fs::write(&outside, &passwd_body).unwrap();
        set_mode(&outside, 0o644);
        let sym_out = base.join("sym-out");
        std::fs::create_dir_all(sym_out.join("etc")).unwrap();
        symlink(&outside, sym_out.join("etc/passwd")).unwrap();
        assert_eq!(default_home_for_rootfs(&sym_out, 0, 0, &[]), "/");

        let sym_in = base.join("sym-in");
        std::fs::create_dir_all(sym_in.join("etc")).unwrap();
        std::fs::write(sym_in.join("etc/passwd.real"), &passwd_body).unwrap();
        symlink("passwd.real", sym_in.join("etc/passwd")).unwrap();
        assert_eq!(default_home_for_rootfs(&sym_in, 0, 0, &[]), "/");

        // Symlink etc directory is refused.
        let sym_etc = base.join("sym-etc");
        std::fs::create_dir_all(&sym_etc).unwrap();
        symlink(root.join("etc"), sym_etc.join("etc")).unwrap();
        assert_eq!(default_home_for_rootfs(&sym_etc, 0, 0, &[]), "/");

        // Directory at etc/passwd is refused.
        let dir_pw = base.join("dir-pw");
        std::fs::create_dir_all(dir_pw.join("etc/passwd")).unwrap();
        assert_eq!(default_home_for_rootfs(&dir_pw, 0, 0, &[]), "/");

        // FIFO at etc/passwd returns "/" without blocking.
        let fifo_pw = base.join("fifo-pw");
        std::fs::create_dir_all(fifo_pw.join("etc")).unwrap();
        let status = Command::new("mkfifo")
            .arg(fifo_pw.join("etc/passwd"))
            .status();
        if status.is_ok_and(|s| s.success()) {
            assert_eq!(default_home_for_rootfs(&fifo_pw, 0, 0, &[]), "/");
        }

        // Oversized etc/passwd (> 1 MiB) is refused (bounded read).
        let big_pw = base.join("big-pw");
        std::fs::create_dir_all(big_pw.join("etc")).unwrap();
        let mut big = b"root:x:0:0:root:/root:/bin/sh\n".to_vec();
        big.resize(usize::try_from(MAX_PASSWD_BYTES).unwrap() + 1, b'\n');
        std::fs::write(big_pw.join("etc/passwd"), &big).unwrap();
        assert_eq!(default_home_for_rootfs(&big_pw, 0, 0, &[]), "/");

        // POSIX DAC: 0o600 /etc/passwd is not readable by a different non-root UID.
        set_mode(&root.join("etc/passwd"), 0o600);
        assert_eq!(default_home_for_rootfs(&root, 0, 0, &[]), "/root");
        assert_eq!(default_home_for_rootfs(&root, other, other_gid, &[]), "/");
        if me != 0 {
            assert_eq!(default_home_for_rootfs(&root, me, my_gid, &[]), "/home/me");
        }

        // POSIX DAC: 0o640 /etc/passwd grants access only via primary or supplemental GID.
        set_mode(&root.join("etc/passwd"), 0o640);
        assert_eq!(default_home_for_rootfs(&root, other, other_gid, &[]), "/");
        assert_eq!(
            default_home_for_rootfs(&root, other, my_gid, &[]),
            "/home/other"
        );
        assert_eq!(
            default_home_for_rootfs(&root, other, other_gid, &[my_gid]),
            "/home/other"
        );

        // POSIX DAC: 0o044 owned by non-root `me` denies `me` (owner bits apply first)
        // while allowing `other` (verified via `can_access_mode` on an `O_PATH` fd,
        // since an unprivileged test process owned by `me` gets `EACCES` on `O_RDONLY`).
        if me != 0 {
            set_mode(&root.join("etc/passwd"), 0o044);
            let pfd = rustix::fs::open(
                root.join("etc/passwd"),
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let pst = rustix::fs::fstat(&pfd).unwrap();
            assert!(!can_access_mode(&pst, me, my_gid, &[], 0o4));
            assert!(can_access_mode(&pst, other, other_gid, &[], 0o4));
            assert!(can_access_mode(&pst, 0, 0, &[], 0o4));
        }

        // POSIX DAC: 0o700 /etc blocks traversal for a different non-root UID.
        set_mode(&root.join("etc/passwd"), 0o644);
        set_mode(&root.join("etc"), 0o700);
        assert_eq!(default_home_for_rootfs(&root, other, other_gid, &[]), "/");
        set_mode(&root.join("etc"), 0o755);
    }
}
