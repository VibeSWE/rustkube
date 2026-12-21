//! macOS Apple Silicon VM-backed Linux CRI bridge (`VmMountTranslator` and
//! VM socket permission hardening, N8).
//!
//! Enforces every invariant formally proved in `RustKube.N8MacOsVmCri`:
//! - Neither `host_root` nor `guest_root` may be `"/"` (never expose the entire
//!   macOS host filesystem into the Linux VM).
//! - Both roots must be clean canonical absolute Unix paths (no `.`, `..`,
//!   empty segments, trailing `/`, NUL, or control chars).
//! - Every translated volume/log path must lie strictly beneath `host_root`
//!   (fail-closed: prevents escaping the kubelet data directory into `~/.ssh`
//!   or macOS Keychain).
//! - VM CRI Unix sockets must have zero world permissions (`mode & 0o007 == 0`),
//!   zero group permissions when owned by the agent's user (blocking macOS
//!   `staff` group sharing), no broad shared group (`staff`/`everyone`/`users`)
//!   when owned by root, safe parent directory ownership/writability, and a
//!   verified `SO_PEERCRED` peer UID of root (`0`) or the agent's effective UID.
//!
//! # Trust Boundary
//! Startup canonicalization of both `host_root` and `data_dir` eliminates
//! macOS path-alias mismatches (`/tmp` vs `/private/tmp`, `/var` vs
//! `/private/var`) and host-side symlink escapes at startup. Within the
//! shared VirtioFS / 9p directory, guest root is trusted (same boundary as
//! `containerd` running inside the VM), and the operator is responsible for
//! ensuring the hypervisor mounts `host_root` at `guest_root` (CRI v1 exposes
//! no host-path inspection RPC without spawning a container).

use std::path::{Path, PathBuf};

use rk_kubelet::error::{Error, ErrorKind, Result};

#[cold]
#[inline(never)]
fn cfg_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Config, msg)
}

fn validate_non_root_unix_path(label: &str, raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(cfg_err(format!(
            "{label} {raw:?} must be an absolute Unix path"
        )));
    }
    if raw == "/" {
        return Err(cfg_err(format!(
            "{label} cannot be \"/\" (sharing the root filesystem with a VM is forbidden)"
        )));
    }
    if raw.ends_with('/') {
        return Err(cfg_err(format!(
            "{label} {raw:?} must not have a trailing '/'"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(cfg_err(format!(
            "{label} {raw:?} must not contain control characters"
        )));
    }
    for seg in raw.split('/').skip(1) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(cfg_err(format!(
                "{label} {raw:?} is not canonical (invalid segment {seg:?})"
            )));
        }
    }
    Ok(PathBuf::from(raw))
}

fn is_sensitive_vm_segment(seg: &str) -> bool {
    matches!(
        seg.to_ascii_lowercase().as_str(),
        ".ssh"
            | ".gnupg"
            | ".aws"
            | ".azure"
            | ".kube"
            | ".config"
            | ".docker"
            | ".password-store"
            | ".lima"
            | ".colima"
            | ".orbstack"
            | "library"
            | "keychains"
    )
}

fn matches_allowed_host_root_prefix(low_segs: &[String]) -> bool {
    match low_segs {
        [a, user, _, ..] if a == "users" => user != "shared",
        [a, _, _, ..] if a == "home" => true,
        [a, _, ..] if a == "tmp" => true,
        [a, b, _, ..] if a == "private" && b == "tmp" => true,
        [a, b, _, _, t, _, ..] if a == "var" && b == "folders" && t == "t" => true,
        [a, b, c, _, _, t, _, ..] if a == "private" && b == "var" && c == "folders" && t == "t" => {
            true
        }
        _ => false,
    }
}

/// Enforces the strict host-root allowlist and any-depth sensitive-segment ban
/// modeled in `RustKube.N9MacOsVmHardening::isAllowedVmHostRoot`:
/// - ASCII-only segments (eliminates Unicode homoglyph lookalikes such as `.ſſh`).
/// - Allowed prefixes ONLY: `/Users/<user>/<sub...>` (`<user> != Shared`),
///   `/home/<user>/<sub...>`, `/tmp/<sub...>`, `/private/tmp/<sub...>`, and
///   `/(private/)?var/folders/<a>/<b>/T/<sub...>`.
/// - Sensitive credential/keychain/VM-control directory names are rejected at
///   any depth.
fn validate_vm_host_root_allowed(clean: &str) -> Result<()> {
    if !clean.is_ascii() {
        return Err(cfg_err(format!(
            "vm host_root {clean:?} must contain only printable ASCII characters"
        )));
    }
    let low_segs: Vec<String> = clean
        .split('/')
        .skip(1)
        .map(str::to_ascii_lowercase)
        .collect();
    if !matches_allowed_host_root_prefix(&low_segs) {
        return Err(cfg_err(format!(
            "vm host_root {clean:?} is outside allowed dedicated VM share roots (/Users/<user>/<sub...>, /home/<user>/<sub...>, /tmp/<sub...>, /private/tmp/<sub...>, /private/var/folders/<a>/<b>/T/<sub...>)"
        )));
    }
    if let Some(bad) = low_segs.iter().find(|s| is_sensitive_vm_segment(s)) {
        return Err(cfg_err(format!(
            "vm host_root {clean:?} contains forbidden sensitive directory segment {bad:?}"
        )));
    }
    Ok(())
}

/// Strictly confined host-to-guest VirtioFS / 9p mount translator for running
/// `rustkube-agent` on macOS (Apple Silicon) against a Linux VM CRI socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmMountTranslator {
    host_root: PathBuf,
    guest_root: PathBuf,
}

impl VmMountTranslator {
    /// Creates a validated translator mapping paths strictly beneath
    /// `host_root` onto `guest_root`.
    ///
    /// # Errors
    /// [`ErrorKind::Config`] if either path is relative, `"/"`, non-canonical,
    /// or outside the strict dedicated host-root allowlist.
    pub fn new(host_root: &str, guest_root: &str) -> Result<Self> {
        let host = validate_non_root_unix_path("vm host_root", host_root)?;
        validate_vm_host_root_allowed(host_root)?;
        let guest = validate_non_root_unix_path("vm guest_root", guest_root)?;
        Ok(Self {
            host_root: host,
            guest_root: guest,
        })
    }

    /// Parses `<HOST_ROOT>:<GUEST_ROOT>` (from `--vm-shared-dir`).
    ///
    /// # Errors
    /// [`ErrorKind::Config`] if malformed or either root fails validation.
    pub fn parse(spec: &str) -> Result<Self> {
        let Some((host, guest)) = spec.split_once(':') else {
            return Err(cfg_err(format!(
                "--vm-shared-dir {spec:?} must be formatted as <HOST_PATH>:<VM_PATH>"
            )));
        };
        if guest.contains(':') {
            return Err(cfg_err(format!(
                "--vm-shared-dir {spec:?} must contain exactly one ':' separator"
            )));
        }
        Self::new(host, guest)
    }

    /// Host-side shared directory root (e.g. `/Users/alice/.rustkube-vm`).
    #[must_use]
    pub fn host_root(&self) -> &Path {
        &self.host_root
    }

    /// Guest-side shared directory root inside the Linux VM (e.g. `/mnt/rustkube`).
    #[must_use]
    pub fn guest_root(&self) -> &Path {
        &self.guest_root
    }

    /// Translates `host_path` (which must be canonical and strictly beneath
    /// [`Self::host_root`]) to its guest path beneath [`Self::guest_root`].
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if `host_path` escapes or equals `host_root`, or
    /// contains traversal/non-UTF-8/control characters.
    pub fn translate(&self, host_path: &Path) -> Result<PathBuf> {
        let Some(raw) = host_path.to_str() else {
            return Err(Error::new(
                ErrorKind::Volume,
                format!("VM path {} is not valid UTF-8", host_path.display()),
            ));
        };
        let clean = validate_non_root_unix_path("vm mount path", raw)
            .map_err(|e| Error::new(ErrorKind::Volume, e.detail().to_owned()))?;
        let rel = clean.strip_prefix(&self.host_root).map_err(|_outside| {
            Error::new(
                ErrorKind::Volume,
                format!(
                    "path {} lies outside VM shared host_root {} (fail-closed)",
                    clean.display(),
                    self.host_root.display()
                ),
            )
        })?;
        if rel.as_os_str().is_empty() {
            return Err(Error::new(
                ErrorKind::Volume,
                format!(
                    "path {} must lie strictly beneath VM shared host_root {}",
                    clean.display(),
                    self.host_root.display()
                ),
            ));
        }
        Ok(self.guest_root.join(rel))
    }

    /// Verifies that `dir` is equal to or strictly beneath `host_root`.
    ///
    /// # Errors
    /// [`ErrorKind::Config`] if `dir` lies outside `host_root`.
    pub fn check_contains_or_eq(&self, dir: &Path) -> Result<()> {
        let Some(raw) = dir.to_str() else {
            return Err(cfg_err(format!(
                "path {} is not valid UTF-8",
                dir.display()
            )));
        };
        let clean = validate_non_root_unix_path("vm data_dir", raw)?;
        if clean != self.host_root && clean.strip_prefix(&self.host_root).is_err() {
            return Err(cfg_err(format!(
                "--data-dir {} must be inside --vm-shared-dir host root {}",
                clean.display(),
                self.host_root.display()
            )));
        }
        Ok(())
    }
}

/// Translates `host_path` when `translator` is present, otherwise returns it verbatim.
///
/// # Errors
/// [`ErrorKind::Volume`] if translation fails closed.
pub fn translate_optional_host_path(
    translator: Option<&VmMountTranslator>,
    host_path: &Path,
) -> Result<String> {
    match translator {
        Some(tr) => Ok(tr.translate(host_path)?.to_string_lossy().into_owned()),
        None => Ok(host_path.to_string_lossy().into_owned()),
    }
}

/// Builds a [`crate::proto::Mount`] applying optional Windows container-path
/// normalization and optional macOS VM host-path translation.
///
/// # Errors
/// [`ErrorKind::Volume`] if VM host-path translation fails closed.
pub fn build_cri_mount(
    is_windows_pipe: bool,
    translator: Option<&VmMountTranslator>,
    resolved: &rk_kubelet::runtime::Mount,
    pinned_host_path: &Path,
    propagation: i32,
) -> Result<crate::proto::Mount> {
    Ok(crate::proto::Mount {
        container_path: crate::windows::container_mount_path(
            is_windows_pipe,
            &resolved.container_path,
        ),
        host_path: translate_optional_host_path(translator, pinned_host_path)?,
        readonly: resolved.read_only,
        selinux_relabel: false,
        propagation,
    })
}

/// Broad shared group IDs that must never hold group permissions on a
/// root-owned VM CRI socket: macOS `everyone` (12), macOS `staff` (20),
/// Linux `users` (100), and `nogroup`/`nobody` (65534).
#[must_use]
pub const fn is_broad_shared_gid(gid: u32) -> bool {
    matches!(gid, 12 | 20 | 100 | 65_534)
}

/// Pure policy check matching `RustKube.N8MacOsVmCri::admitVmSocket`.
///
/// - World permissions (`mode & 0o007`) are always refused.
/// - User-owned sockets (`owner_uid == agent_euid != 0`) must also forbid all
///   group bits (`mode & 0o077 == 0`), preventing macOS `staff` group leaks.
/// - Root-owned sockets (`owner_uid == 0`) may carry group bits only for a
///   dedicated non-broad group (`!is_broad_shared_gid(owner_gid)`).
///
/// # Errors
/// [`ErrorKind::Config`] on permission or ownership violation.
pub fn check_vm_socket_mode_and_owner(
    agent_euid: u32,
    owner_uid: u32,
    owner_gid: u32,
    mode: u32,
) -> Result<()> {
    if mode & 0o007 != 0 {
        return Err(cfg_err(format!(
            "VM CRI socket permissions {:#o} allow world access (mode & 0o007 must be 0)",
            mode & 0o7777
        )));
    }
    if owner_uid == 0 {
        if mode & 0o070 != 0 && is_broad_shared_gid(owner_gid) {
            return Err(cfg_err(format!(
                "root-owned VM CRI socket permissions {:#o} grant group access to broad shared gid {owner_gid}",
                mode & 0o7777
            )));
        }
        return Ok(());
    }
    if owner_uid != agent_euid {
        return Err(cfg_err(format!(
            "VM CRI socket is owned by uid {owner_uid} (expected root or agent euid {agent_euid})"
        )));
    }
    if mode & 0o070 != 0 {
        return Err(cfg_err(format!(
            "user-owned VM CRI socket permissions {:#o} allow group access (must be 0600 or stricter to block macOS staff sharing)",
            mode & 0o7777
        )));
    }
    Ok(())
}

/// Pure policy check for parent/ancestor directories of a VM CRI Unix socket.
///
/// Every ancestor must be owned by root (`0`) or `agent_euid`. The immediate
/// parent must not be group- or world-writable (`mode & 0o022 == 0`); higher
/// ancestors may only be writable when owned by root with the sticky bit set
/// (`0o1000`, e.g. `/private/tmp`).
///
/// # Errors
/// [`ErrorKind::Config`] if the directory allows untrusted socket replacement.
pub fn check_vm_socket_parent_dir(
    agent_euid: u32,
    owner_uid: u32,
    mode: u32,
    is_immediate_parent: bool,
) -> Result<()> {
    if owner_uid != 0 && owner_uid != agent_euid {
        return Err(cfg_err(format!(
            "VM CRI socket parent directory is owned by uid {owner_uid} (expected root or agent euid {agent_euid})"
        )));
    }
    let writable_by_others = (mode & 0o022) != 0;
    let sticky_root = owner_uid == 0 && (mode & 0o1000) != 0;
    if writable_by_others && (is_immediate_parent || !sticky_root) {
        return Err(cfg_err(format!(
            "VM CRI socket parent directory mode {:#o} is writable by group/other (risk of socket swap)",
            mode & 0o7777
        )));
    }
    Ok(())
}

/// Verifies `SO_PEERCRED` peer UID of a connected VM CRI Unix socket stream.
///
/// # Errors
/// [`ErrorKind::Config`] if the peer UID is neither root (`0`) nor `agent_euid`.
pub fn verify_vm_peer_uid(agent_euid: u32, peer_uid: u32) -> Result<()> {
    if peer_uid != 0 && peer_uid != agent_euid {
        return Err(cfg_err(format!(
            "VM CRI socket peer uid {peer_uid} is untrusted (expected root or agent euid {agent_euid})"
        )));
    }
    Ok(())
}

/// Verifies that a canonical VM shared host root directory is owned by root
/// (`0`) or the current effective UID and is not writable by group or others.
///
/// # Errors
/// [`ErrorKind::Config`] on ownership/permission violation or non-Unix host.
pub fn verify_vm_host_root_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| cfg_err(format!("stat VM shared host root {}: {e}", path.display())))?;
        if !meta.file_type().is_dir() {
            return Err(cfg_err(format!(
                "VM shared host root {} must be a directory",
                path.display()
            )));
        }
        let euid = rustix::process::geteuid().as_raw();
        check_vm_socket_parent_dir(euid, meta.uid(), meta.mode(), true)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(cfg_err(
            "VM shared host root verification is only supported on Unix hosts",
        ))
    }
}

/// Verifies a forwarded VM CRI Unix socket and its canonical ancestor
/// directories satisfy ownership and permission hardening invariants.
///
/// # Errors
/// [`ErrorKind::Config`] on permission/ownership failure or non-Unix host.
pub fn verify_vm_socket_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| cfg_err(format!("stat VM CRI socket {}: {e}", path.display())))?;
        if !meta.file_type().is_socket() {
            return Err(cfg_err(format!(
                "VM CRI socket {} is not a Unix domain socket",
                path.display()
            )));
        }
        let euid = rustix::process::geteuid().as_raw();
        check_vm_socket_mode_and_owner(euid, meta.uid(), meta.gid(), meta.mode())?;

        let parent = path.parent().ok_or_else(|| {
            cfg_err(format!(
                "VM CRI socket {} has no parent directory",
                path.display()
            ))
        })?;
        let canonical_parent = std::fs::canonicalize(parent).map_err(|e| {
            cfg_err(format!(
                "canonicalize VM CRI socket parent {}: {e}",
                parent.display()
            ))
        })?;
        for (idx, ancestor) in canonical_parent.ancestors().enumerate() {
            let ameta = std::fs::symlink_metadata(ancestor).map_err(|e| {
                cfg_err(format!(
                    "stat VM CRI socket ancestor {}: {e}",
                    ancestor.display()
                ))
            })?;
            check_vm_socket_parent_dir(euid, ameta.uid(), ameta.mode(), idx == 0)?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(cfg_err(
            "VM CRI Unix socket verification is only supported on Unix hosts",
        ))
    }
}

/// Well-known Apple Silicon Linux VM CRI socket candidates for diagnostics
/// (never auto-connected; operator must always pass `--cri-endpoint`).
#[must_use]
pub fn known_macos_vm_cri_sockets(home: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("lima", home.join(".lima/rustkube/sock/containerd.sock")),
        ("colima", home.join(".colima/default/containerd.sock")),
        ("orbstack", home.join(".orbstack/run/containerd.sock")),
        (
            "apple-container",
            home.join(".local/share/container/containerd.sock"),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_mount_translator_enforces_non_root_and_strict_confinement() {
        assert!(VmMountTranslator::new("/", "/mnt/vm").is_err());
        assert!(VmMountTranslator::new("/Users/alice/vm", "/").is_err());
        assert!(VmMountTranslator::parse("/Users/alice/vm").is_err());
        assert!(VmMountTranslator::parse("/Users/../etc:/mnt/vm").is_err());

        let tr = VmMountTranslator::parse("/Users/alice/.rk-vm:/mnt/rk-vm").expect("parse");
        let translated = tr
            .translate(Path::new("/Users/alice/.rk-vm/kubelet/pods/p1/volumes/cfg"))
            .expect("translate");
        assert_eq!(
            translated,
            Path::new("/mnt/rk-vm/kubelet/pods/p1/volumes/cfg")
        );

        // Paths outside host_root (e.g. ~/.ssh) or equal to host_root fail closed.
        assert!(
            tr.translate(Path::new("/Users/alice/.ssh/id_ed25519"))
                .is_err()
        );
        assert!(tr.translate(Path::new("/Users/alice/.rk-vm")).is_err());
        assert!(
            tr.translate(Path::new("/Users/alice/.rk-vm-other/x"))
                .is_err()
        );
        assert!(
            tr.translate(Path::new("/Users/alice/.rk-vm/../.ssh"))
                .is_err()
        );

        assert!(
            tr.check_contains_or_eq(Path::new("/Users/alice/.rk-vm"))
                .is_ok()
        );
        assert!(
            tr.check_contains_or_eq(Path::new("/Users/alice/.rk-vm/data"))
                .is_ok()
        );
        assert!(tr.check_contains_or_eq(Path::new("/tmp/other")).is_err());

        // N9: strict host-root allowlist rejects sensitive, broad, nested-credential,
        // VM-control, system, and Unicode-lookalike paths.
        for bad_host in [
            "/Users",
            "/Users/alice",
            "/users/alice",
            "/Users/Shared/rk-vm",
            "/Users/alice/.ssh",
            "/Users/alice/backup/.ssh",
            "/Users/alice/.lima",
            "/Users/alice/.colima/default",
            "/Users/alice/.azure",
            "/Users/alice/.password-store",
            "/Users/alice/Library/Keychains",
            "/Users/alice/.kube",
            "/Users/alice/.\u{017f}\u{017f}h",
            "/home/bob",
            "/home/bob/.aws",
            "/System",
            "/System/Library",
            "/Library",
            "/etc",
            "/private/etc",
            "/private/var/root",
            "/private/var/root/.ssh",
            "/private/var/db",
            "/private/var/tmp",
            "/private/var/folders",
            "/private/var/run",
            "/Volumes/ExtDisk",
            "/opt/homebrew",
            "/cores/dump",
            "/.nofollow/Users/alice/.ssh",
            "/tmp",
            "/private/tmp",
            "/var",
            "/private/var",
            "/dev",
        ] {
            assert!(
                VmMountTranslator::new(bad_host, "/mnt/rk").is_err(),
                "expected sensitive host root {bad_host} to be rejected"
            );
        }
        assert!(VmMountTranslator::new("/private/tmp/rk-vm-node", "/mnt/rk").is_ok());
        assert!(VmMountTranslator::new("/tmp/rk-vm-node", "/mnt/rk").is_ok());
        assert!(VmMountTranslator::new("/private/var/folders/aa/bb/T/rk-vm", "/mnt/rk").is_ok());
        assert!(VmMountTranslator::new("/var/folders/aa/bb/T/rk-vm", "/mnt/rk").is_ok());
    }

    #[test]
    fn vm_socket_owner_group_parent_and_peer_checks() {
        // User-owned socket: 0600 OK; 0660 rejected (blocks macOS staff group).
        assert!(check_vm_socket_mode_and_owner(501, 501, 20, 0o600).is_ok());
        assert!(check_vm_socket_mode_and_owner(501, 501, 20, 0o660).is_err());
        assert!(check_vm_socket_mode_and_owner(501, 501, 501, 0o640).is_err());
        assert!(check_vm_socket_mode_and_owner(501, 501, 20, 0o644).is_err());
        assert!(check_vm_socket_mode_and_owner(501, 502, 20, 0o600).is_err());

        // Root-owned socket: 0600 OK; 0660 OK only for dedicated non-broad gid.
        assert!(check_vm_socket_mode_and_owner(501, 0, 20, 0o600).is_ok());
        assert!(check_vm_socket_mode_and_owner(501, 0, 0, 0o660).is_ok());
        assert!(check_vm_socket_mode_and_owner(501, 0, 500, 0o660).is_ok());
        assert!(check_vm_socket_mode_and_owner(501, 0, 20, 0o660).is_err()); // staff
        assert!(check_vm_socket_mode_and_owner(501, 0, 12, 0o660).is_err()); // everyone
        assert!(check_vm_socket_mode_and_owner(501, 0, 100, 0o660).is_err()); // users
        assert!(check_vm_socket_mode_and_owner(501, 0, 0, 0o666).is_err());

        // Parent dir checks: immediate parent cannot be group/world writable even if sticky.
        assert!(check_vm_socket_parent_dir(501, 501, 0o700, true).is_ok());
        assert!(check_vm_socket_parent_dir(501, 501, 0o755, true).is_ok());
        assert!(check_vm_socket_parent_dir(501, 501, 0o775, true).is_err());
        assert!(check_vm_socket_parent_dir(501, 0, 0o1777, true).is_err());
        assert!(check_vm_socket_parent_dir(501, 0, 0o1777, false).is_ok()); // /private/tmp ancestor
        assert!(check_vm_socket_parent_dir(501, 502, 0o700, true).is_err());

        // Peer UID verification.
        assert!(verify_vm_peer_uid(501, 0).is_ok());
        assert!(verify_vm_peer_uid(501, 501).is_ok());
        assert!(verify_vm_peer_uid(501, 502).is_err());
    }
}
