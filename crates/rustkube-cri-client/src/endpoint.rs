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
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};

/// Handler prefix selecting the CRI backend.
pub const HANDLER_PREFIX: &str = "cri:";

/// Canonical URI prefix for local Windows CRI named pipes (`npipe:////./pipe/<name>`).
pub const NPIPE_URI_PREFIX: &str = "npipe:////./pipe/";

/// Canonical Win32 device prefix for local Windows CRI named pipes (`\\.\pipe\<name>`).
pub const NPIPE_LOCAL_PREFIX: &str = r"\\.\pipe\";

/// Longest socket path a `sockaddr_un` holds (108 bytes incl. the NUL).
pub const MAX_SOCKET_PATH: usize = 107;

/// Longest local Windows named pipe `<name>` (Win32 max 256 incl. `\\.\pipe\`).
pub const MAX_WINDOWS_PIPE_NAME: usize = 240;

/// Win32 `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` flags passed to
/// `tokio::net::windows::named_pipe::ClientOptions::security_qos_flags`.
///
/// Formally proved in `RustKube.N4WindowsNamedPipe::client_sqos_forbids_impersonation`:
/// prevents a rogue local pipe server from impersonating `NT AUTHORITY\SYSTEM`
/// via `ImpersonateNamedPipeClient`.
pub const WINDOWS_PIPE_SECURITY_IDENTIFICATION_FLAGS: u32 = 0x0010_0000 | 0x0001_0000;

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

/// Underlying local transport for a [`CriEndpoint`].
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum CriTransport {
    /// Local Unix domain socket (Linux / macOS).
    UnixSocket(PathBuf),
    /// Local Windows named pipe normalized to `\\.\pipe\<name>` (Windows only).
    WindowsNamedPipe(String),
}

/// A lexically validated CRI endpoint: the local transport (Unix socket or
/// local Windows named pipe) and the handler to request inside the remote
/// runtime.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CriEndpoint {
    transport: CriTransport,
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

/// Lexical local-host-only Windows named pipe check (no I/O).
///
/// Enforces the invariants proved in `RustKube.N4WindowsNamedPipe`:
/// - Accepts ONLY local pipes (`\\.\pipe\<name>` or `npipe:////./pipe/<name>`).
/// - Rejects remote SMB hosts (`\\server\pipe\...`, `npipe://host/...`),
///   device namespaces (`\\?\...`), empty/overlong names (`> 240`), `.`/`..`,
///   and any path separator, NUL, or non-`[A-Za-z0-9._-]` character.
/// - Returns the canonical Win32 path `\\.\pipe\<name>`.
///
/// # Errors
/// [`EndpointError`] naming the first violated rule.
pub fn check_windows_pipe_path(raw: &str) -> Result<String, EndpointError> {
    let pipe_name = if let Some(name) = raw.strip_prefix(NPIPE_LOCAL_PREFIX) {
        name
    } else if let Some(name) = raw.strip_prefix(NPIPE_URI_PREFIX) {
        name
    } else {
        return Err(EndpointError::new(format!(
            "Windows CRI named pipe {raw:?} must be local ({NPIPE_LOCAL_PREFIX}<name> or {NPIPE_URI_PREFIX}<name>); remote SMB pipes are forbidden"
        )));
    };
    if pipe_name.is_empty() || pipe_name.len() > MAX_WINDOWS_PIPE_NAME {
        return Err(EndpointError::new(format!(
            "Windows CRI pipe name {pipe_name:?} length must be within 1..={MAX_WINDOWS_PIPE_NAME}"
        )));
    }
    if pipe_name == "." || pipe_name == ".." {
        return Err(EndpointError::new(format!(
            "Windows CRI pipe name {pipe_name:?} is not allowed"
        )));
    }
    if !pipe_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(EndpointError::new(format!(
            "Windows CRI pipe name {pipe_name:?} contains forbidden characters (permitted: [A-Za-z0-9._-])"
        )));
    }
    Ok(format!("{NPIPE_LOCAL_PREFIX}{pipe_name}"))
}

impl CriEndpoint {
    /// Parses `cri:<socket-or-local-npipe>[#<remote-handler>]` (lexical checks only).
    ///
    /// # Errors
    /// [`EndpointError`] for a missing prefix, a non-canonical socket path,
    /// a remote/invalid Windows named pipe, or an invalid remote handler.
    pub fn parse(spec: &str) -> Result<Self, EndpointError> {
        let Some(rest) = spec.strip_prefix(HANDLER_PREFIX) else {
            return Err(EndpointError::new(format!(
                "runtime handler {spec:?} is not of the form {HANDLER_PREFIX}<endpoint>"
            )));
        };
        let (addr, remote) = match rest.split_once('#') {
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
        let transport = if addr.starts_with("npipe:") || addr.starts_with(r"\\") {
            CriTransport::WindowsNamedPipe(check_windows_pipe_path(addr)?)
        } else {
            check_socket_path(addr)?;
            CriTransport::UnixSocket(PathBuf::from(addr))
        };
        Ok(Self {
            transport,
            remote_handler: remote.to_owned(),
        })
    }

    /// Parses a CLI `--cri-endpoint` value (`cri:...`, `unix:///...`, `/...`,
    /// `npipe:////./pipe/...`, or `\\.\pipe\...`).
    ///
    /// # Errors
    /// [`EndpointError`] if the endpoint fails lexical validation.
    pub fn parse_cli(raw: &str) -> Result<Self, EndpointError> {
        if raw.starts_with(HANDLER_PREFIX) {
            Self::parse(raw)
        } else if let Some(unix_path) = raw.strip_prefix("unix://") {
            Self::parse(&format!("{HANDLER_PREFIX}{unix_path}"))
        } else {
            Self::parse(&format!("{HANDLER_PREFIX}{raw}"))
        }
    }

    /// The underlying local transport.
    #[must_use]
    pub fn transport(&self) -> &CriTransport {
        &self.transport
    }

    /// The endpoint path (Unix socket path, or canonical `\\.\pipe\<name>`).
    #[must_use]
    pub fn socket(&self) -> &Path {
        match &self.transport {
            CriTransport::UnixSocket(p) => p.as_path(),
            CriTransport::WindowsNamedPipe(pipe) => Path::new(pipe),
        }
    }

    /// Canonical Windows named pipe path (`\\.\pipe\<name>`) if this is a
    /// Windows named pipe endpoint.
    #[must_use]
    pub fn windows_pipe(&self) -> Option<&str> {
        match &self.transport {
            CriTransport::WindowsNamedPipe(pipe) => Some(pipe.as_str()),
            CriTransport::UnixSocket(_) => None,
        }
    }

    /// `true` when this endpoint targets a Windows named pipe.
    #[must_use]
    pub fn is_windows_pipe(&self) -> bool {
        matches!(self.transport, CriTransport::WindowsNamedPipe(_))
    }

    /// The handler requested inside the remote runtime (`""` = its default).
    #[must_use]
    pub fn remote_handler(&self) -> &str {
        &self.remote_handler
    }

    /// Platform & file-system checks (re-verified on every dial):
    /// - Unix sockets are permitted only on `cfg(unix)` and must resolve to
    ///   themselves (no symlink in any component) and name a Unix socket.
    /// - Windows named pipes are permitted only on `cfg(windows)` and must
    ///   pass [`check_windows_pipe_path`].
    ///
    /// # Errors
    /// [`EndpointError`] if the endpoint is unsupported on the host OS,
    /// missing, reached through a symlink, or not a valid local socket/pipe.
    pub fn verify(&self) -> Result<(), EndpointError> {
        match &self.transport {
            CriTransport::UnixSocket(socket) => {
                #[cfg(unix)]
                {
                    let shown = socket.display();
                    let canonical = std::fs::canonicalize(socket)
                        .map_err(|e| EndpointError::new(format!("CRI socket {shown}: {e}")))?;
                    if canonical != *socket {
                        return Err(EndpointError::new(format!(
                            "CRI socket {shown} is reached through a symlink (resolves to {})",
                            canonical.display()
                        )));
                    }
                    let meta = std::fs::symlink_metadata(socket)
                        .map_err(|e| EndpointError::new(format!("CRI socket {shown}: {e}")))?;
                    if !meta.file_type().is_socket() {
                        return Err(EndpointError::new(format!(
                            "CRI socket {shown} is not a Unix domain socket"
                        )));
                    }
                    Ok(())
                }
                #[cfg(not(unix))]
                {
                    Err(EndpointError::new(format!(
                        "CRI Unix domain socket {} is not supported on this operating system (use npipe:////./pipe/<name> on Windows)",
                        socket.display()
                    )))
                }
            }
            CriTransport::WindowsNamedPipe(pipe) => {
                #[cfg(windows)]
                {
                    let canonical = check_windows_pipe_path(pipe)?;
                    if canonical != *pipe {
                        return Err(EndpointError::new(format!(
                            "Windows CRI pipe {pipe:?} is not canonical (expected {canonical:?})"
                        )));
                    }
                    Ok(())
                }
                #[cfg(not(windows))]
                {
                    Err(EndpointError::new(format!(
                        "CRI Windows named pipe {pipe:?} is only supported on Windows"
                    )))
                }
            }
        }
    }
}

impl fmt::Display for CriEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.transport {
            CriTransport::UnixSocket(p) => write!(f, "{HANDLER_PREFIX}{}", p.display())?,
            CriTransport::WindowsNamedPipe(pipe) => write!(f, "{HANDLER_PREFIX}{pipe}")?,
        }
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

    #[test]
    fn windows_named_pipe_local_only_and_sqos_invariants() {
        // Canonical local pipe forms (Win32 backslash & CRI URI) normalize to `\\.\pipe\<name>`.
        let from_uri =
            CriEndpoint::parse("cri:npipe:////./pipe/containerd-containerd").expect("uri");
        assert!(from_uri.is_windows_pipe());
        assert_eq!(
            from_uri.windows_pipe(),
            Some(r"\\.\pipe\containerd-containerd")
        );
        assert_eq!(from_uri.remote_handler(), "");

        let from_win =
            CriEndpoint::parse(r"cri:\\.\pipe\containerd-containerd#runhcs-wcow-process")
                .expect("win");
        assert_eq!(
            from_win.windows_pipe(),
            Some(r"\\.\pipe\containerd-containerd")
        );
        assert_eq!(from_win.remote_handler(), "runhcs-wcow-process");

        let from_cli_uri =
            CriEndpoint::parse_cli("npipe:////./pipe/containerd-containerd").expect("cli uri");
        let from_cli_win =
            CriEndpoint::parse_cli(r"\\.\pipe\containerd-containerd").expect("cli win");
        assert_eq!(from_cli_uri, from_cli_win);

        // Remote SMB hosts, device namespaces, traversal, separators, NUL, and overlong names
        // are strictly rejected (`RustKube.N4WindowsNamedPipe`).
        for bad in [
            r"cri:\\10.0.0.1\pipe\containerd-containerd",
            r"cri:\\evil-host\pipe\containerd-containerd",
            r"cri:\\localhost\pipe\containerd-containerd",
            r"cri:\\?\pipe\containerd-containerd",
            "cri:npipe://evil-host/pipe/containerd-containerd",
            "cri:npipe:////10.0.0.1/pipe/containerd-containerd",
            "cri:npipe:////./pipe/",
            r"cri:\\.\pipe\",
            r"cri:\\.\pipe\..",
            r"cri:\\.\pipe\.",
            r"cri:\\.\pipe\sub\pipe",
            "cri:npipe:////./pipe/sub/pipe",
            "cri:npipe:////./pipe/bad pipe",
            "cri:npipe:////./pipe/bad\0pipe",
            "cri:npipe:////./pipe/bad:pipe",
        ] {
            assert!(CriEndpoint::parse(bad).is_err(), "{bad:?} must be rejected");
        }
        let too_long = format!(
            "cri:npipe:////./pipe/{}",
            "a".repeat(MAX_WINDOWS_PIPE_NAME + 1)
        );
        assert!(CriEndpoint::parse(&too_long).is_err());

        // Cross-OS transport isolation: Unix host must refuse verifying a Windows named pipe.
        #[cfg(unix)]
        assert!(from_uri.verify().is_err());

        // Anti-impersonation SQOS bitmask matches `RustKube.N4WindowsNamedPipe`:
        // SECURITY_SQOS_PRESENT (0x0010_0000) set; SECURITY_IMPERSONATION (0x0002_0000) clear.
        assert_eq!(
            WINDOWS_PIPE_SECURITY_IDENTIFICATION_FLAGS & 0x0010_0000,
            0x0010_0000
        );
        assert_eq!(WINDOWS_PIPE_SECURITY_IDENTIFICATION_FLAGS & 0x0002_0000, 0);
    }
}
