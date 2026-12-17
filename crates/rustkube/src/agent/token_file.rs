//! Private (`0600`) bootstrap-token file loading for `rustkube agent`.

use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use zeroize::Zeroizing;

use super::{AgentError, MAX_CERT_FILE_BYTES, agent_err};

/// Reads `<pki>/<name>` (`None` when absent). It must be a regular,
/// non-symlink (`O_NOFOLLOW`) file of at most [`MAX_CERT_FILE_BYTES`]
/// without group/other permissions; anything else is refused rather than
/// trusted. Returns the content and the file's mtime.
pub(super) fn read_private_file(
    dir: &rustix::fd::OwnedFd,
    pki_dir: &Path,
    name: &str,
) -> Result<Option<(Zeroizing<String>, i64)>, AgentError> {
    let fd = match rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(agent_err(format!(
                "open {}/{name} (must not be a symlink): {e}",
                pki_dir.display()
            )));
        }
    };
    let file = std::fs::File::from(fd);
    let st = file
        .metadata()
        .map_err(|e| agent_err(format!("stat {}/{name}: {e}", pki_dir.display())))?;
    if !st.file_type().is_file() || st.len() > MAX_CERT_FILE_BYTES || st.mode() & 0o077 != 0 {
        return Err(agent_err(format!(
            "refusing {}/{name}: must be a regular file of at most {MAX_CERT_FILE_BYTES} bytes \
             with mode 0600 (got mode {:o}, {} bytes)",
            pki_dir.display(),
            st.mode() & 0o7777,
            st.len(),
        )));
    }
    let mut text = Zeroizing::new(String::new());
    file.take(MAX_CERT_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| agent_err(format!("read {}/{name}: {e}", pki_dir.display())))?;
    Ok(Some((text, st.mtime())))
}

const MAX_BOOTSTRAP_TOKEN_FILE_BYTES: u64 = 4096;

/// Reads a bootstrap token from `path`. Must be a regular, non-symlink
/// (`O_NOFOLLOW`) file of at most [`MAX_BOOTSTRAP_TOKEN_FILE_BYTES`] without
/// group/other permission bits, containing a single non-empty token with no
/// embedded whitespace or NUL bytes. Never includes the token in errors.
pub(super) fn read_bootstrap_token_file(path: &Path) -> Result<Zeroizing<String>, AgentError> {
    let fd = rustix::fs::openat(
        rustix::fs::CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        agent_err(format!(
            "open --bootstrap-token-file {} (must not be a symlink): {e}",
            path.display()
        ))
    })?;
    let file = std::fs::File::from(fd);
    let st = file.metadata().map_err(|e| {
        agent_err(format!(
            "stat --bootstrap-token-file {}: {e}",
            path.display()
        ))
    })?;
    if !st.file_type().is_file()
        || st.len() > MAX_BOOTSTRAP_TOKEN_FILE_BYTES
        || st.mode() & 0o077 != 0
    {
        return Err(agent_err(format!(
            "refusing --bootstrap-token-file {}: must be a regular file of at most \
             {MAX_BOOTSTRAP_TOKEN_FILE_BYTES} bytes with mode 0600 (got mode {:o}, {} bytes)",
            path.display(),
            st.mode() & 0o7777,
            st.len(),
        )));
    }
    let mut raw = Zeroizing::new(String::new());
    file.take(MAX_BOOTSTRAP_TOKEN_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| {
            agent_err(format!(
                "read --bootstrap-token-file {}: {e}",
                path.display()
            ))
        })?;
    if raw.len() as u64 > MAX_BOOTSTRAP_TOKEN_FILE_BYTES {
        return Err(agent_err(format!(
            "refusing --bootstrap-token-file {}: exceeds {MAX_BOOTSTRAP_TOKEN_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(agent_err(format!(
            "refusing --bootstrap-token-file {}: must contain a single non-empty token",
            path.display()
        )));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;
    use crate::agent::{AgentCommand, BootstrapSource, parse_args};

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn bootstrap_token_file_parsing_and_private_read() {
        let ok = parse_args(&args(&[
            "--server",
            "https://192.0.2.1:6443",
            "--ca-cert",
            "/etc/rustkube/ca.crt",
            "--bootstrap-token-file",
            "/etc/rustkube/join-token",
            "--node-name",
            "worker-1",
        ]))
        .unwrap();
        let AgentCommand::Run(cfg) = ok else {
            panic!("expected Run");
        };
        assert!(matches!(cfg.bootstrap, BootstrapSource::TokenFile { .. }));
        let dbg = format!("{:?}", cfg.bootstrap);
        assert!(dbg.contains("TokenFile"), "{dbg}");
        assert!(!cfg.allow_absolute_oci_tar_paths);

        for bad in [
            &[
                "--server",
                "https://192.0.2.1:6443",
                "--bootstrap-token-file",
                "/t",
                "--node-name",
                "w",
            ][..],
            &[
                "--server",
                "https://192.0.2.1:6443",
                "--ca-cert",
                "/c",
                "--bootstrap-token",
                "abcdef.0123456789abcdef",
                "--bootstrap-token-file",
                "/t",
                "--node-name",
                "w",
            ][..],
            &[
                "--bootstrap-kubeconfig",
                "/k",
                "--bootstrap-token-file",
                "/t",
                "--node-name",
                "w",
            ][..],
            &[
                "--kubeconfig",
                "/k",
                "--bootstrap-token-file",
                "/t",
                "--node-name",
                "w",
            ][..],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }

        let tmp = tempfile::tempdir().unwrap();
        let good = tmp.path().join("tok");
        std::fs::write(&good, "abcdef.0123456789abcdef\n").unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_bootstrap_token_file(&good).unwrap().as_str(),
            "abcdef.0123456789abcdef"
        );

        let loose = tmp.path().join("loose");
        std::fs::write(&loose, "abcdef.secretvalue\n").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_bootstrap_token_file(&loose).unwrap_err().to_string();
        assert!(
            err.contains("mode 0600") && !err.contains("secretvalue"),
            "{err}"
        );

        let link = tmp.path().join("link");
        symlink(&good, &link).unwrap();
        assert!(read_bootstrap_token_file(&link).is_err());

        let empty = tmp.path().join("empty");
        std::fs::write(&empty, "  \n").unwrap();
        std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_bootstrap_token_file(&empty).is_err());

        let multi = tmp.path().join("multi");
        std::fs::write(&multi, "abc def\n").unwrap();
        std::fs::set_permissions(&multi, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_bootstrap_token_file(&multi).is_err());
    }
}
