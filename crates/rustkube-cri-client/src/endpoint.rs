//! `cri:<unix-socket>` runtime handler specs and strict socket validation.
//!
//! Accepted node-config forms ([`HandlerSpec::parse`]):
//!
//! * `cri:<socket>` — the handler name is the spec itself (for API servers
//!   that accept it verbatim as `RuntimeClass.handler`);
//! * `<name>=cri:<socket>` — `<name>` is a DNS-1123 label, which is what a
//!   conformant API server requires `RuntimeClass.handler` to be.
//!
//! Either may end in `#<remote-handler>` to select a runtime handler *inside*
//! the CRI runtime (e.g. containerd's `runc` / `nvidia`); without it the
//! remote runtime's default handler is used.
//!
//! The socket path must be **canonical**: absolute, no empty / `.` / `..`
//! components, no trailing `/`, no NUL or control characters, at most
//! [`MAX_SOCKET_PATH`] bytes (`sun_path`), and — checked against the file
//! system by [`CriEndpoint::verify`] — free of symlinks
//! (`canonicalize(path) == path`) and naming an existing Unix socket. The
//! file-system check is repeated on every (re)connect.

use core::fmt;
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};

/// Handler prefix selecting the CRI backend.
pub const HANDLER_PREFIX: &str = "cri:";

/// Longest socket path a `sockaddr_un` holds (108 bytes incl. the NUL).
pub const MAX_SOCKET_PATH: usize = 107;

/// Why a handler spec or socket path was rejected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointError(Box<str>);

const _: () = assert!(core::mem::size_of::<EndpointError>() <= 24);

impl EndpointError {
    #[cold]
    #[inline(never)]
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into().into_boxed_str())
    }

    /// Human-readable reason.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EndpointError {}

/// A lexically validated CRI endpoint: the Unix socket and the handler to
/// request inside the remote runtime.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CriEndpoint {
    socket: PathBuf,
    remote_handler: String,
}

/// `true` for a DNS-1123 label (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, ≤ 63).
#[must_use]
pub fn is_dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 63
        && b.first().is_some_and(alnum)
        && b.last().is_some_and(alnum)
        && b.iter().all(|c| alnum(c) || *c == b'-')
}

/// Lexical canonical-absolute-path check (no file-system access).
///
/// # Errors
/// [`EndpointError`] naming the first violated rule.
pub fn check_socket_path(path: &str) -> Result<(), EndpointError> {
    if path.is_empty() {
        return Err(EndpointError::new("CRI socket path is empty"));
    }
    if !path.starts_with('/') {
        return Err(EndpointError::new(format!(
            "CRI socket path {path:?} is not absolute"
        )));
    }
    if path.len() > MAX_SOCKET_PATH {
        return Err(EndpointError::new(format!(
            "CRI socket path {path:?} exceeds {MAX_SOCKET_PATH} bytes (sun_path)"
        )));
    }
    if path.chars().any(char::is_control) {
        return Err(EndpointError::new(format!(
            "CRI socket path {path:?} contains a control character"
        )));
    }
    if path.len() > 1 && path.ends_with('/') {
        return Err(EndpointError::new(format!(
            "CRI socket path {path:?} has a trailing '/'"
        )));
    }
    for comp in path.split('/').skip(1) {
        match comp {
            "" => {
                return Err(EndpointError::new(format!(
                    "CRI socket path {path:?} is not canonical (empty component)"
                )));
            }
            "." | ".." => {
                return Err(EndpointError::new(format!(
                    "CRI socket path {path:?} is not canonical ({comp:?} component)"
                )));
            }
            _ => {}
        }
    }
    if path == "/" {
        return Err(EndpointError::new("CRI socket path \"/\" is a directory"));
    }
    Ok(())
}

impl CriEndpoint {
    /// Parses `cri:<socket>[#<remote-handler>]` (lexical checks only).
    ///
    /// # Errors
    /// [`EndpointError`] for a missing prefix, a non-canonical socket path or
    /// an invalid remote handler.
    pub fn parse(spec: &str) -> Result<Self, EndpointError> {
        let Some(rest) = spec.strip_prefix(HANDLER_PREFIX) else {
            return Err(EndpointError::new(format!(
                "runtime handler {spec:?} is not of the form {HANDLER_PREFIX}<unix-socket-path>"
            )));
        };
        let (path, remote) = match rest.split_once('#') {
            Some((p, h)) => {
                if !is_dns_label(h) {
                    return Err(EndpointError::new(format!(
                        "remote runtime handler {h:?} is not a DNS-1123 label"
                    )));
                }
                (p, h)
            }
            None => (rest, ""),
        };
        check_socket_path(path)?;
        Ok(Self {
            socket: PathBuf::from(path),
            remote_handler: remote.to_owned(),
        })
    }

    /// The socket path.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The handler requested inside the remote runtime (`""` = its default).
    #[must_use]
    pub fn remote_handler(&self) -> &str {
        &self.remote_handler
    }

    /// File-system checks: the path resolves to itself (no symlink in any
    /// component) and names a Unix socket.
    ///
    /// # Errors
    /// [`EndpointError`] if the socket is missing, reached through a
    /// symlink, or not a socket.
    pub fn verify(&self) -> Result<(), EndpointError> {
        let shown = self.socket.display();
        let canonical = std::fs::canonicalize(&self.socket)
            .map_err(|e| EndpointError::new(format!("CRI socket {shown}: {e}")))?;
        if canonical != self.socket {
            return Err(EndpointError::new(format!(
                "CRI socket {shown} is reached through a symlink (resolves to {})",
                canonical.display()
            )));
        }
        let meta = std::fs::symlink_metadata(&self.socket)
            .map_err(|e| EndpointError::new(format!("CRI socket {shown}: {e}")))?;
        if !meta.file_type().is_socket() {
            return Err(EndpointError::new(format!(
                "CRI socket {shown} is not a Unix domain socket"
            )));
        }
        Ok(())
    }
}

impl fmt::Display for CriEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{HANDLER_PREFIX}{}", self.socket.display())?;
        if !self.remote_handler.is_empty() {
            write!(f, "#{}", self.remote_handler)?;
        }
        Ok(())
    }
}

/// One node-config entry: the `RuntimeClass` handler name it serves and the
/// CRI endpoint behind it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct HandlerSpec {
    /// `RuntimeClass.handler` routed to this endpoint.
    pub handler: String,
    /// The CRI endpoint.
    pub endpoint: CriEndpoint,
}

impl HandlerSpec {
    /// Parses `cri:<socket>[#h]` or `<dns-label>=cri:<socket>[#h]` (lexical).
    ///
    /// # Errors
    /// [`EndpointError`] for an invalid name or endpoint.
    pub fn parse(entry: &str) -> Result<Self, EndpointError> {
        if entry.starts_with(HANDLER_PREFIX) {
            return Ok(Self {
                handler: entry.to_owned(),
                endpoint: CriEndpoint::parse(entry)?,
            });
        }
        let Some((name, spec)) = entry.split_once('=') else {
            return Err(EndpointError::new(format!(
                "runtime handler entry {entry:?} is neither {HANDLER_PREFIX}<socket> nor <name>={HANDLER_PREFIX}<socket>"
            )));
        };
        if !is_dns_label(name) {
            return Err(EndpointError::new(format!(
                "runtime handler name {name:?} is not a DNS-1123 label"
            )));
        }
        Ok(Self {
            handler: name.to_owned(),
            endpoint: CriEndpoint::parse(spec)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_rules() {
        let ok = CriEndpoint::parse("cri:/run/containerd/containerd.sock").expect("ok");
        assert_eq!(ok.socket(), Path::new("/run/containerd/containerd.sock"));
        assert_eq!(ok.remote_handler(), "");
        assert_eq!(ok.to_string(), "cri:/run/containerd/containerd.sock");
        let h = CriEndpoint::parse("cri:/run/c.sock#nvidia").expect("remote handler");
        assert_eq!(h.remote_handler(), "nvidia");
        assert_eq!(h.to_string(), "cri:/run/c.sock#nvidia");
        for bad in [
            "/run/c.sock",
            "cri:",
            "cri:run/c.sock",
            "cri:/run/../etc/c.sock",
            "cri:/run/./c.sock",
            "cri:/run//c.sock",
            "cri:/run/c.sock/",
            "cri:/",
            "cri:/run/c\0.sock",
            "cri:/run/c\n.sock",
            "cri:/run/c.sock#Bad_Handler",
            "cri:/run/c.sock#",
        ] {
            assert!(CriEndpoint::parse(bad).is_err(), "{bad:?} must be rejected");
        }
        let long = format!("cri:/{}", "a".repeat(MAX_SOCKET_PATH));
        assert!(CriEndpoint::parse(&long).is_err());
    }

    #[test]
    fn handler_entries() {
        let a = HandlerSpec::parse("cri:/run/k3s/containerd/containerd.sock").expect("bare");
        assert_eq!(a.handler, "cri:/run/k3s/containerd/containerd.sock");
        let b =
            HandlerSpec::parse("k3s=cri:/run/k3s/containerd/containerd.sock#runc").expect("named");
        assert_eq!(b.handler, "k3s");
        assert_eq!(b.endpoint.remote_handler(), "runc");
        assert!(HandlerSpec::parse("K3S=cri:/run/c.sock").is_err());
        assert!(HandlerSpec::parse("k3s=/run/c.sock").is_err());
        assert!(HandlerSpec::parse("k3s").is_err());
        assert!(is_dns_label("a-1") && !is_dns_label("-a") && !is_dns_label("a-"));
    }
}
