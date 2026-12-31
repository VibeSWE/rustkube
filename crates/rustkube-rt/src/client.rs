//! Typed blocking client for the rt API (what the kubelet's CRI shim links).
//!
//! One connection, strictly request/response, with pushed events buffered in order
//! while a response is awaited. `Error` responses become `io::Error`s whose kind
//! mirrors the [`ErrorCode`] (`NotFound`, `AlreadyExists`, …) and whose message
//! starts with the code name.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::api::{
    self, ContainerSpec, ContainerStatus, ErrorCode, Event, Frame, Request, Response, SandboxSpec,
    SandboxStatus,
};
use crate::exitinfo::{self, IoctlOutcome, WaitStatus};
use crate::ids::{ContainerId, PodUid};
use crate::transport;
use crate::util::wait_readable;

/// `Version` answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionInfo {
    /// API version.
    pub api: u8,
    /// Anchor protocol version.
    pub anchor_proto: u8,
    /// rt generation.
    pub generation: u32,
    /// rt pid.
    pub pid: i32,
    /// Exit-info support token.
    pub exit_info: String,
    /// Whether this runtime supports in-place resource updates (`--isolation full`).
    pub resource_update: bool,
}

/// An `Attach` answer: the container's streams from now on.
#[derive(Debug)]
pub struct AttachStreams {
    /// Write end of the container's stdin (`Some` iff the client may write
    /// it: a non-tty container created with `stdin: true` whose stdin is
    /// still open and was requested, or a `tty` container with `stdin: true`
    /// — then a dup of [`Self::tty_master`]).
    pub stdin: Option<OwnedFd>,
    /// Read end of the stdout pipe (both streams, merged, from an rt predating
    /// the split: then [`Self::stderr`] is `None`; the terminal output of a
    /// `tty` container).
    pub stdout: OwnedFd,
    /// Read end of the stderr pipe (`None` when talking to an older rt that
    /// answers only the legacy 1-FD merged `Attach`; at EOF for a `tty`
    /// container, whose stderr is the terminal).
    pub stderr: Option<OwnedFd>,
    /// R3 P1-5: the pty master of a `tty: true` container (`TIOCSWINSZ`
    /// resize; `None` for a container without a terminal).
    pub tty_master: Option<OwnedFd>,
}

/// A running exec session.
#[derive(Debug)]
pub struct ExecSession {
    /// Process pid (host pid namespace).
    pub pid: i32,
    /// pidfd of the exec'd process.
    pub pidfd: OwnedFd,
    /// `[stdin_w, stdout_r, stderr_r]` or `[pty_master]`.
    pub stdio: Vec<OwnedFd>,
    /// Read end of the session's exit-status socket
    /// ([`Request::ExecWithStatus`]): `Some` exactly when rt has no trusted
    /// `PIDFD_INFO_EXIT` (`< 6.15`, or `--exit-info fallback`) and the
    /// session's parent launcher relays its `waitpid` status here. `None` on
    /// a 6.15+ rt (and against an rt or launcher that predates the relay):
    /// the status then comes from `PIDFD_INFO_EXIT` exactly as before.
    pub exit_relay: Option<OwnedFd>,
    /// The relayed status once read (`Some(None)`: the relay ended without one).
    relayed: std::sync::OnceLock<Option<i32>>,
}

/// How long a reader waits for the relayed status after the session's pidfd
/// turned readable (the relay's `waitpid` returns at that same exit; this
/// only covers scheduling). Same bound as the `PIDFD_INFO_EXIT` retry loop.
pub const EXIT_RELAY_GRACE: Duration = Duration::from_secs(2);

impl ExecSession {
    fn new(pid: i32, pidfd: OwnedFd, stdio: Vec<OwnedFd>, exit_relay: Option<OwnedFd>) -> Self {
        Self {
            pid,
            pidfd,
            stdio,
            exit_relay,
            relayed: std::sync::OnceLock::new(),
        }
    }

    /// Waits up to `timeout` for exit; Kubernetes exit code via `PIDFD_INFO_EXIT`,
    /// or — with an [`Self::exit_relay`] — the launcher's relayed `waitpid`
    /// status (`None` on timeout, or when no status is available: `< 6.15`
    /// without a relay, or a relay that died first).
    #[must_use]
    pub fn wait(&self, timeout: Duration) -> Option<i32> {
        if !wait_readable(&self.pidfd, timeout) {
            return None;
        }
        if let Some(relay) = &self.exit_relay {
            return self.read_relay(relay, EXIT_RELAY_GRACE);
        }
        for _ in 0..200 {
            if let IoctlOutcome::Exit(raw) = exitinfo::query_exit(&self.pidfd) {
                return Some(WaitStatus::from_raw(raw).k8s_exit_code());
            }
            crate::util::pause(Duration::from_millis(10));
        }
        None
    }
    /// Never blocks: the Kubernetes exit code once it is known (published by
    /// `PIDFD_INFO_EXIT`, or relayed), else `None` (still running, not
    /// published yet, or unavailable).
    #[must_use]
    pub fn try_exit_code(&self) -> Option<i32> {
        match &self.exit_relay {
            Some(relay) => self.read_relay(relay, Duration::ZERO),
            None => match exitinfo::query_exit(&self.pidfd) {
                IoctlOutcome::Exit(raw) => Some(WaitStatus::from_raw(raw).k8s_exit_code()),
                _ => None,
            },
        }
    }

    /// Reads the relayed status (waiting up to `timeout` for it). The answer
    /// is final once a record or EOF was read: the relay writes exactly one
    /// record and exits.
    fn read_relay(&self, relay: &OwnedFd, timeout: Duration) -> Option<i32> {
        if let Some(done) = self.relayed.get() {
            return *done;
        }
        if !wait_readable(relay, timeout) {
            return None;
        }
        let got = match crate::wire::recv(relay) {
            Ok(Some((m, _))) if m.op == crate::launch::EXEC_STATUS_RECORD && m.pid == self.pid => m
                .status
                .map(|raw| WaitStatus::from_raw(raw).k8s_exit_code()),
            // EOF without a record (the relay died: it lives outside the
            // container cgroup since F-271, so a container `cgroup.kill` no
            // longer reaches it), or a malformed / foreign record: no status,
            // for good.
            Ok(_) | Err(_) => None,
        };
        *self.relayed.get_or_init(|| got)
    }
}

/// Map a runtime error reply to the same error as the blocking client.
/// Clients that pipeline requests match the response ID before calling this.
#[cold]
#[inline(never)]
pub fn api_error(code: ErrorCode, message: &str) -> io::Error {
    let kind = match code {
        ErrorCode::NotFound => io::ErrorKind::NotFound,
        ErrorCode::AlreadyExists => io::ErrorKind::AlreadyExists,
        ErrorCode::InvalidArgument => io::ErrorKind::InvalidInput,
        ErrorCode::Unsupported => io::ErrorKind::Unsupported,
        ErrorCode::Unavailable => io::ErrorKind::ResourceBusy,
        ErrorCode::FailedPrecondition | ErrorCode::ResourceExhausted | ErrorCode::Internal => {
            io::ErrorKind::Other
        }
    };
    io::Error::new(kind, ApiError(format!("{code}: {message}")))
}

/// F-303: the container spec of the `AppArmor` capability probe
/// ([`Client::apparmor_localhost_support`]). It names no container and no
/// pod, so every rt refuses it (`id and pod_uid are required`, or earlier)
/// before any side effect; only its `AppArmor` tag tells an rt that decodes
/// it from one that does not.
#[must_use]
pub fn apparmor_probe_spec() -> ContainerSpec {
    ContainerSpec {
        id: None,
        pod_uid: None,
        apparmor_profile: Some("rk-capability-probe".to_owned()),
        ..ContainerSpec::default()
    }
}

/// `true` for an rt `Error` *answer* ([`api_error`]): a definitive outcome,
/// unlike a transport failure.
fn is_api_error(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<ApiError>())
        .is_some()
}

/// Marker payload of every [`api_error`].
#[derive(Debug)]
struct ApiError(String);

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ApiError {}

#[cold]
#[inline(never)]
fn unexpected(r: &Response) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unexpected response {r:?}"),
    )
}

fn is_peer_drop(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

/// [`is_peer_drop`] or an aborted connection: the peer went away.
/// F-295 follow-up: an rt reporting API v3+ refused a v2 sandbox request it
/// must serve; falling back to v1 would drop every sandbox's `user_ns`.
#[cold]
#[inline(never)]
fn v3_refused_v2_sandboxes() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "rt reports API v3+ but refused a v2 sandbox request; not falling back to v1 (no user_ns)",
    )
}

fn is_drop(e: &io::Error) -> bool {
    is_peer_drop(e) || e.kind() == io::ErrorKind::ConnectionAborted
}

/// What a side-effect-free capability probe resent after a peer drop got
/// ([`Client::resend_after_drop`]).
enum Resent<T> {
    /// The rt's answer to the resent probe (on a fresh connection).
    Answer(io::Result<T>),
    /// The same rt dropped the probe twice: it predates the request.
    Predates,
}

/// R3 P1-1: the transport failed after an exec request was sent, so the
/// command may already be running: an explicit indeterminate error, never a
/// retry (a resend could run a mutating command twice). rt itself kills an
/// `ExecOwned` process whose reply was never acknowledged.
#[cold]
#[inline(never)]
fn exec_outcome_unknown(e: &io::Error) -> io::Error {
    io::Error::new(
        e.kind(),
        format!(
            "exec outcome unknown: the transport failed after the request was sent \
             (the command may have started; not retried): {e}"
        ),
    )
}

/// API client.
#[derive(Debug)]
pub struct Client {
    fd: OwnedFd,
    path: Option<PathBuf>,
    connect_timeout: Duration,
    recv_timeout: Option<Duration>,
    sandbox_v2: Option<bool>,
    sandbox_status_supported: Option<bool>,
    next_id: u32,
    buf: Vec<u8>,
    scratch: Vec<u8>,
    events: VecDeque<Event>,
    /// Negotiated wire protocol version ([`api::API_VERSION_V1`]..=[`api::API_VERSION_V3`]).
    proto: u8,
    /// Whether [`Self::version`] has been exchanged with the peer on this connection.
    negotiated: bool,
    subscribed: bool,
    legacy_attach: bool,
    legacy_exec: bool,
    /// This connection's rt predates [`Request::ExecOwnedTty`]
    /// ([`Self::probe_exec_owned_tty`]).
    legacy_sized_exec: bool,
    /// This connection's rt supports [`Request::ExecOwnedTty`].
    sized_exec_confirmed: bool,
    /// This connection's rt predates [`Request::ExecWithStatus`].
    legacy_status_exec: bool,
    /// This connection's rt supports [`Request::ExecWithStatus`].
    status_exec_confirmed: bool,
    exec_owned_confirmed: bool,
    /// `ResyncRequired{oldest, head}` pushed on the event stream.
    pub resync: Option<(u64, u64)>,
}

fn is_v2_fallback_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Unsupported
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

/// The [`AttachStreams`] of a [`Response::Attach`] and its fds.
fn attach_from_fds(has_stdin: bool, tty: bool, fds: Vec<OwnedFd>) -> io::Result<AttachStreams> {
    let mut it = fds.into_iter();
    let stdout = it
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no stdout fd"))?;
    let stderr = it
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no stderr fd"))?;
    let fd2 = if has_stdin || tty {
        Some(
            it.next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no stdin/tty fd"))?,
        )
    } else {
        None
    };
    let (stdin_fd, tty_master) = match (fd2, tty) {
        (Some(master), true) => {
            let stdin = if has_stdin {
                Some(master.try_clone()?)
            } else {
                None
            };
            (stdin, Some(master))
        }
        (fd, _) => (fd, None),
    };
    Ok(AttachStreams {
        stdin: stdin_fd,
        stdout,
        stderr: Some(stderr),
        tty_master,
    })
}

/// Capacity threshold above which idle pooled client frame/scratch buffers are
/// released back to the allocator ([`Client::release_idle_buffers`]).
const IDLE_BUF_CAP: usize = 8 * 1024;

impl Client {
    /// Connects to `<run_dir>/rt.sock` within [`transport::CONNECT_TIMEOUT`]
    /// (10 s default receive timeout, 10 s send timeout).
    ///
    /// # Errors
    /// `connect` failure (`TimedOut` for a stalled listener).
    pub fn connect(path: &Path) -> io::Result<Self> {
        Self::connect_timeout(path, transport::CONNECT_TIMEOUT)
    }

    /// Connects to `<run_dir>/rt.sock`, NEVER blocking past `timeout` — a
    /// stalled `rt` whose listen backlog is full fails with `TimedOut`
    /// instead of hanging the caller (see [`transport::connect_timeout`]).
    ///
    /// # Errors
    /// `connect` failure (`TimedOut` past `timeout`).
    pub fn connect_timeout(path: &Path, timeout: Duration) -> io::Result<Self> {
        let fd = transport::connect_timeout(path, timeout)?;
        rustix::net::sockopt::set_socket_timeout(
            &fd,
            rustix::net::sockopt::Timeout::Send,
            Some(Duration::from_secs(10)),
        )?;
        let mut c = Self {
            fd,
            path: Some(path.to_path_buf()),
            connect_timeout: timeout,
            recv_timeout: None,
            sandbox_v2: None,
            sandbox_status_supported: None,
            next_id: 1,
            buf: Vec::new(),
            scratch: Vec::new(),
            events: VecDeque::new(),
            proto: api::API_VERSION_V1,
            negotiated: false,
            subscribed: false,
            legacy_attach: false,
            legacy_exec: false,
            legacy_sized_exec: false,
            sized_exec_confirmed: false,
            legacy_status_exec: false,
            status_exec_confirmed: false,
            exec_owned_confirmed: false,
            resync: None,
        };
        c.set_timeout(Some(Duration::from_secs(10)))?;
        Ok(c)
    }

    /// Negotiated wire protocol version on this connection.
    #[must_use]
    pub const fn proto_version(&self) -> u8 {
        self.proto
    }

    /// Drops oversized receive/scratch buffers before parking this connection
    /// in an idle pool so idle UDS connections do not pin 128 KiB+ of zero-filled
    /// `MAX_FRAME` pages in resident RSS.
    pub fn release_idle_buffers(&mut self) {
        release_idle_buf_pair(&mut self.buf, &mut self.scratch);
    }

    /// Whether this connection, idle between two requests, can take another.
    /// rt sends nothing unasked, so anything to read is its end of file: the
    /// runtime was stopped or restarted meanwhile.
    #[must_use]
    pub fn is_idle_and_open(&self) -> bool {
        use rustix::net::RecvFlags;
        let look = RecvFlags::PEEK | RecvFlags::DONTWAIT;
        matches!(
            rustix::net::recv(&self.fd, &mut [0u8; 1], look),
            Err(rustix::io::Errno::AGAIN)
        )
    }
}

/// Clears `buf` and `scratch`, releasing their backing allocations whenever
/// capacity exceeds `8 KiB` so parked UDS connections do not retain 128 KiB+
/// frame buffers while idle.
pub fn release_idle_buf_pair(buf: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    buf.clear();
    if buf.capacity() > IDLE_BUF_CAP {
        *buf = Vec::new();
    }
    scratch.clear();
    if scratch.capacity() > IDLE_BUF_CAP {
        *scratch = Vec::new();
    }
}

impl Client {
    fn reconnect(&mut self) -> io::Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "cannot reconnect without socket path",
            ));
        };
        let fd = transport::connect_timeout(path, self.connect_timeout)?;
        rustix::net::sockopt::set_socket_timeout(
            &fd,
            rustix::net::sockopt::Timeout::Send,
            Some(Duration::from_secs(10)),
        )?;
        rustix::net::sockopt::set_socket_timeout(
            &fd,
            rustix::net::sockopt::Timeout::Recv,
            self.recv_timeout,
        )?;
        self.fd = fd;
        self.buf.clear();
        self.events.clear();
        // A new connection (possibly to another rt generation) must be probed
        // again before an `ExecOwned` or protocol-v2 frame goes out on it.
        self.proto = api::API_VERSION_V1;
        self.negotiated = false;
        self.sandbox_status_supported = None;
        self.exec_owned_confirmed = false;
        self.legacy_sized_exec = false;
        self.sized_exec_confirmed = false;
        self.legacy_status_exec = false;
        self.status_exec_confirmed = false;
        Ok(())
    }

    /// Receive timeout (`None` = block forever).
    ///
    /// # Errors
    /// `setsockopt` failure.
    pub fn set_timeout(&mut self, t: Option<Duration>) -> io::Result<()> {
        rustix::net::sockopt::set_socket_timeout(&self.fd, rustix::net::sockopt::Timeout::Recv, t)?;
        self.recv_timeout = t;
        Ok(())
    }

    fn send(&mut self, req: Request) -> io::Result<u32> {
        self.send_with_fds(req, &[])
    }

    fn send_with_fds(&mut self, req: Request, fds: &[BorrowedFd<'_>]) -> io::Result<u32> {
        // Always send `Request::Version` at protocol v1 so v1..=v3 servers accept
        // the capability probe without dropping the connection.
        let version = if matches!(req, Request::Version) {
            api::API_VERSION_V1
        } else {
            self.proto
        };
        let req_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        if !api::encode_frame_version(&mut self.scratch, version, &Frame::Request { req_id, req }) {
            // Never send a clamped (silently altered) or oversized request.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request exceeds MAX_FRAME",
            ));
        }
        transport::send_frame(&self.fd, &self.scratch, fds)?;
        Ok(req_id)
    }

    fn ensure_negotiated(&mut self) -> io::Result<()> {
        if !self.negotiated {
            let _ = self.version()?;
        }
        Ok(())
    }

    fn recv(&mut self) -> io::Result<(Frame, Vec<OwnedFd>)> {
        let (n, fds) = transport::recv_frame(&self.fd, &mut self.buf)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "rt closed the connection")
        })?;
        let (_, frame) = api::decode_frame_version(self.buf.get(..n).unwrap_or_default())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok((frame, fds))
    }

    /// Next response for `req_id`, buffering pushed events.
    fn response(&mut self, req_id: u32) -> io::Result<(Response, Vec<OwnedFd>)> {
        loop {
            match self.recv()? {
                (Frame::Event(e), _) => self.events.push_back(e),
                (
                    Frame::Response {
                        req_id: 0,
                        resp:
                            Response::ResyncRequired {
                                oldest_seq,
                                head_seq,
                            },
                    },
                    _,
                ) => {
                    self.resync = Some((oldest_seq, head_seq));
                }
                (Frame::Response { req_id: r, resp }, fds) if r == req_id => {
                    return match resp {
                        Response::Error { code, message } => Err(api_error(code, &message)),
                        other => Ok((other, fds)),
                    };
                }
                _ => {}
            }
        }
    }

    /// Sends `req`, returns its (first) response.
    ///
    /// # Errors
    /// Transport error or an API `Error` response.
    pub fn call(&mut self, req: Request) -> io::Result<Response> {
        let id = self.send(req)?;
        self.response(id).map(|(r, _)| r)
    }

    fn call_ok(&mut self, req: Request) -> io::Result<()> {
        match self.call(req)? {
            Response::Ok => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    /// `Version` (also negotiates the highest mutually supported wire protocol version).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn version(&mut self) -> io::Result<VersionInfo> {
        match self.call(Request::Version)? {
            Response::Version {
                api,
                anchor_proto,
                generation,
                pid,
                exit_info,
                resource_update,
            } => {
                self.proto = api.clamp(api::API_VERSION_V1, api::API_VERSION);
                self.negotiated = true;
                Ok(VersionInfo {
                    api,
                    anchor_proto,
                    generation,
                    pid,
                    exit_info,
                    resource_update,
                })
            }
            other => Err(unexpected(&other)),
        }
    }

    /// `CreateSandbox`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn create_sandbox(&mut self, spec: SandboxSpec) -> io::Result<()> {
        self.call_ok(Request::CreateSandbox(Box::new(spec)))
    }

    /// `StopSandbox` (returns once every container of the pod exited).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn stop_sandbox(&mut self, pod_uid: &PodUid, grace_ms: u32) -> io::Result<()> {
        self.call_ok(Request::StopSandbox {
            pod_uid: pod_uid.clone(),
            grace_ms,
        })
    }

    /// `RemoveSandbox`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn remove_sandbox(&mut self, pod_uid: &PodUid) -> io::Result<()> {
        self.call_ok(Request::RemoveSandbox(pod_uid.clone()))
    }

    /// `CreateContainer` with no attached mount source fds.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn create_container(&mut self, spec: ContainerSpec) -> io::Result<()> {
        self.call_ok(Request::CreateContainer(Box::new(spec)))
    }

    /// `CreateContainer` carrying pinned mount source fds over `SCM_RIGHTS`
    /// (in order of `spec.mounts` entries with `source_fd == true`).
    ///
    /// Negotiates protocol version [`api::API_VERSION_V3`] when any fd is
    /// passed or any mount requests `source_fd`: an older v1/v2 `rustkube-rt`
    /// is rejected with [`io::ErrorKind::Unsupported`] before sending.
    ///
    /// # Errors
    /// [`io::ErrorKind::Unsupported`] against a pre-v3 runtime, or as [`Self::call`].
    pub fn create_container_with_fds(
        &mut self,
        spec: ContainerSpec,
        fds: &[BorrowedFd<'_>],
    ) -> io::Result<()> {
        let needs_v3 = !fds.is_empty() || spec.mounts.iter().any(|m| m.source_fd);
        if needs_v3 {
            self.ensure_negotiated()?;
            if self.proto < api::API_VERSION_V3 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "rustkube-rt does not support fd-passed mounts (requires API v3)",
                ));
            }
        }
        let id = self.send_with_fds(Request::CreateContainer(Box::new(spec)), fds)?;
        match self.response(id)?.0 {
            Response::Ok => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    /// `StartContainer`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn start_container(&mut self, id: ContainerId) -> io::Result<()> {
        self.call_ok(Request::StartContainer(id))
    }

    /// `StopContainer` (returns once the exit is journaled).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn stop_container(&mut self, id: ContainerId, grace_ms: u32) -> io::Result<()> {
        self.call_ok(Request::StopContainer { id, grace_ms })
    }

    /// `RemoveContainer`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn remove_container(&mut self, id: ContainerId) -> io::Result<()> {
        self.call_ok(Request::RemoveContainer(id))
    }

    /// `UpdateContainerResources` (in-place resize of a running container;
    /// `0` = unlimited / unset).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn update_container_resources(
        &mut self,
        id: ContainerId,
        memory_max: u64,
        cpu_quota_us: u32,
        cpu_period_us: u32,
        cpu_shares: u64,
    ) -> io::Result<()> {
        self.call_ok(Request::UpdateContainerResources {
            id,
            memory_max,
            cpu_quota_us,
            cpu_period_us,
            cpu_shares,
        })
    }

    /// `SetContainerCpuset`: pins a running container to `cpus` (kernel list
    /// format). Send only to an rt with [`crate::api::CAP_CPUSET`].
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn set_container_cpuset(&mut self, id: ContainerId, cpus: &str) -> io::Result<()> {
        self.call_ok(Request::SetContainerCpuset {
            id,
            cpus: cpus.to_owned(),
        })
    }

    /// `UpdatePodResources` (in-place resize of a pod sandbox's parent cgroup;
    /// `0` = unlimited / unset).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn update_pod_resources(
        &mut self,
        pod_uid: &PodUid,
        memory_max: u64,
        cpu_quota_us: u32,
        cpu_period_us: u32,
        cpu_shares: u64,
    ) -> io::Result<()> {
        self.call_ok(Request::UpdatePodResources {
            pod_uid: pod_uid.clone(),
            memory_max,
            cpu_quota_us,
            cpu_period_us,
            cpu_shares,
        })
    }

    /// `ContainerStatus`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn container_status(&mut self, id: ContainerId) -> io::Result<ContainerStatus> {
        self.ensure_negotiated()?;
        match self.call(Request::ContainerStatus(id))? {
            Response::Status(s) => Ok(*s),
            other => Err(unexpected(&other)),
        }
    }

    /// `ListContainers` (all chunks).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn list_containers(&mut self, pod: Option<PodUid>) -> io::Result<Vec<ContainerStatus>> {
        self.ensure_negotiated()?;
        let id = self.send(Request::ListContainers(pod))?;
        let mut all = Vec::new();
        loop {
            match self.response(id)?.0 {
                Response::Containers { list, more } => {
                    all.extend(list);
                    if !more {
                        return Ok(all);
                    }
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// Queries a single sandbox by `pod_uid` using [`Request::SandboxStatus`],
    /// with a scoped inventory fallback for runtimes without the lookup.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn sandbox_status(&mut self, pod_uid: &PodUid) -> io::Result<Option<SandboxStatus>> {
        if self.sandbox_status_supported != Some(false) {
            match self.sandbox_status_inner(pod_uid) {
                Ok(found) => {
                    self.sandbox_status_supported = Some(true);
                    return Ok(found);
                }
                Err(e) if self.sandbox_status_supported.is_none() && is_v2_fallback_err(&e) => {
                    if e.kind() != io::ErrorKind::Unsupported {
                        self.reconnect()?;
                    }
                    self.sandbox_status_supported = Some(false);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(self
            .list_sandboxes_scoped()?
            .into_iter()
            .find(|s| &s.spec.pod_uid == pod_uid))
    }

    fn sandbox_status_inner(&mut self, pod_uid: &PodUid) -> io::Result<Option<SandboxStatus>> {
        let id = self.send(Request::SandboxStatus(pod_uid.clone()))?;
        let mut found = None;
        loop {
            match self.response(id)?.0 {
                Response::SandboxesV2 { list, more } | Response::Sandboxes { list, more } => {
                    if found.is_none() {
                        found = list.into_iter().find(|s| &s.spec.pod_uid == pod_uid);
                    }
                    if !more {
                        return Ok(found);
                    }
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// F-295: decides whether the failure `first` of a v2 sandbox request
    /// ([`Request::ListSandboxesV2`] / [`Request::SnapshotV2`]) proves the
    /// peer predates it — the only case in which this client may fall back
    /// to the v1 requests for good (they carry no `user_ns`, so every
    /// `hostUsers: false` sandbox would then look unisolated and be killed):
    /// an API `Unsupported` answer, or the same rt dropping the request twice
    /// ([`Self::resend_after_drop`]); then `Ok(None)` (on a usable
    /// connection). The retried request's answer is `Ok(Some(_))`.
    ///
    /// An rt whose `Version` reports [`api::API_VERSION_V3`] or later never
    /// predates the v2 sandbox requests (v3 came after them), so its refusal
    /// is never a reason to fall back: the client stays undecided and the
    /// caller gets an error (F-295 follow-up).
    ///
    /// # Errors
    /// `first` when the rt changed between the attempts (nothing is decided:
    /// the next call probes again), the retry's own failure, or a refusal by
    /// an rt that reports API v3 or later.
    fn retry_sandbox_v2<T>(
        &mut self,
        first: io::Error,
        v2: fn(&mut Self) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        if first.kind() != io::ErrorKind::Unsupported {
            match self.resend_after_drop(first, v2)? {
                Resent::Answer(Ok(out)) => return Ok(Some(out)),
                Resent::Answer(Err(e)) if e.kind() != io::ErrorKind::Unsupported => return Err(e),
                Resent::Answer(Err(_)) | Resent::Predates => {}
            }
        }
        self.ensure_negotiated()?;
        if self.proto >= api::API_VERSION_V3 {
            return Err(v3_refused_v2_sandboxes());
        }
        Ok(None)
    }

    /// F-295: a dropped connection is not proof that the rt predates a
    /// request — an rt killed or restarted under the connection drops it
    /// too. Reconnects, learns the rt's identity (`Version` generation and
    /// pid), resends the side-effect-free `probe` once and returns what it
    /// got ([`Resent::Answer`]); only when the SAME rt (identity unchanged
    /// across the second drop) drops it again does the rt predate it
    /// ([`Resent::Predates`], on a fresh negotiated connection).
    ///
    /// # Errors
    /// `first` when the rt changed between the attempts (nothing is decided:
    /// the next call probes again), or a reconnect / `Version` failure.
    fn resend_after_drop<T>(
        &mut self,
        first: io::Error,
        probe: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<Resent<T>> {
        self.reconnect()?;
        let before = self.version()?;
        match probe(self) {
            Err(e) if is_drop(&e) => {}
            answer => return Ok(Resent::Answer(answer)),
        }
        self.reconnect()?;
        let after = self.version()?;
        if (after.generation, after.pid) == (before.generation, before.pid) {
            Ok(Resent::Predates)
        } else {
            Err(first)
        }
    }

    /// Re-establishes [`Request::ExecOwned`] support on a connection a
    /// capability probe reconnected (R3 P1-1: decided before any command).
    fn reprobe_exec_owned(&mut self) -> io::Result<()> {
        if self.legacy_exec || self.exec_owned_confirmed {
            return Ok(());
        }
        self.probe_exec_owned()
    }
    /// `ListSandboxes` (all chunks): negotiates [`Request::ListSandboxesV2`]
    /// (carrying `user_ns` metadata) with automatic v1 [`Request::ListSandboxes`]
    /// fallback against older runtimes.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn list_sandboxes(&mut self) -> io::Result<Vec<SandboxStatus>> {
        if self.sandbox_v2 != Some(false) {
            match self.list_sandboxes_v2_inner() {
                Ok(all) => {
                    self.sandbox_v2 = Some(true);
                    return Ok(all);
                }
                Err(e) if self.sandbox_v2.is_none() && is_v2_fallback_err(&e) => {
                    if let Some(all) = self.retry_sandbox_v2(e, Self::list_sandboxes_v2_inner)? {
                        self.sandbox_v2 = Some(true);
                        return Ok(all);
                    }
                    self.sandbox_v2 = Some(false);
                }
                Err(e) => return Err(e),
            }
        }
        self.list_sandboxes_v1()
    }

    /// F-340: the sandbox list with a per-sandbox [`api::SandboxState::Unknown`]
    /// ([`Request::ListSandboxesV3`]) from an rt advertising
    /// [`api::CAP_SANDBOX_UNKNOWN`]; from any other rt
    /// [`Self::list_sandboxes`] (one sandbox whose state could not be
    /// established fails the whole list there).
    ///
    /// # Errors
    /// See [`Self::call`]; an undecided capability probe.
    pub fn list_sandboxes_scoped(&mut self) -> io::Result<Vec<SandboxStatus>> {
        if !self.supports_capability(api::CAP_SANDBOX_UNKNOWN)? {
            return self.list_sandboxes();
        }
        let id = self.send(Request::ListSandboxesV3)?;
        let mut all = Vec::new();
        loop {
            match self.response(id)?.0 {
                Response::SandboxesV2 { list, more } => {
                    all.extend(list);
                    if !more {
                        return Ok(all);
                    }
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    fn list_sandboxes_v2_inner(&mut self) -> io::Result<Vec<SandboxStatus>> {
        let id = self.send(Request::ListSandboxesV2)?;
        let mut all = Vec::new();
        loop {
            match self.response(id)?.0 {
                Response::SandboxesV2 { list, more } | Response::Sandboxes { list, more } => {
                    all.extend(list);
                    if !more {
                        return Ok(all);
                    }
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    fn list_sandboxes_v1(&mut self) -> io::Result<Vec<SandboxStatus>> {
        let id = self.send(Request::ListSandboxes)?;
        let mut all = Vec::new();
        loop {
            match self.response(id)?.0 {
                Response::Sandboxes { list, more } => {
                    all.extend(list);
                    if !more {
                        return Ok(all);
                    }
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// `Snapshot`: `(sandboxes, containers, head_seq)`. Negotiates
    /// [`Request::SnapshotV2`] (carrying `user_ns` metadata) with automatic v1
    /// [`Request::Snapshot`] fallback against older runtimes.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn snapshot(&mut self) -> io::Result<(Vec<SandboxStatus>, Vec<ContainerStatus>, u64)> {
        self.ensure_negotiated()?;
        if self.sandbox_v2 != Some(false) {
            match self.snapshot_v2_inner() {
                Ok(out) => {
                    self.sandbox_v2 = Some(true);
                    return Ok(out);
                }
                Err(e) if self.sandbox_v2.is_none() && is_v2_fallback_err(&e) => {
                    if let Some(out) = self.retry_sandbox_v2(e, Self::snapshot_v2_inner)? {
                        self.sandbox_v2 = Some(true);
                        return Ok(out);
                    }
                    self.sandbox_v2 = Some(false);
                }
                Err(e) => return Err(e),
            }
        }
        self.snapshot_v1()
    }

    fn snapshot_v2_inner(&mut self) -> io::Result<(Vec<SandboxStatus>, Vec<ContainerStatus>, u64)> {
        let id = self.send(Request::SnapshotV2)?;
        let (mut sb, mut cs) = (Vec::new(), Vec::new());
        loop {
            match self.response(id)?.0 {
                Response::SnapshotChunkV2 {
                    sandboxes,
                    containers,
                }
                | Response::SnapshotChunk {
                    sandboxes,
                    containers,
                } => {
                    sb.extend(sandboxes);
                    cs.extend(containers);
                }
                Response::SnapshotEnd { head_seq } => return Ok((sb, cs, head_seq)),
                other => return Err(unexpected(&other)),
            }
        }
    }

    fn snapshot_v1(&mut self) -> io::Result<(Vec<SandboxStatus>, Vec<ContainerStatus>, u64)> {
        let id = self.send(Request::Snapshot)?;
        let (mut sb, mut cs) = (Vec::new(), Vec::new());
        loop {
            match self.response(id)?.0 {
                Response::SnapshotChunk {
                    sandboxes,
                    containers,
                } => {
                    sb.extend(sandboxes);
                    cs.extend(containers);
                }
                Response::SnapshotEnd { head_seq } => return Ok((sb, cs, head_seq)),
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// `SubscribeEvents{from_seq}` → `head_seq`. `Err(InvalidData)` with
    /// [`Self::resync`] set when `from_seq` fell out of the replay window.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn subscribe(&mut self, from_seq: u64) -> io::Result<u64> {
        match self.call(Request::SubscribeEvents { from_seq })? {
            Response::Subscribed { head_seq, .. } => {
                self.subscribed = true;
                Ok(head_seq)
            }
            Response::ResyncRequired {
                oldest_seq,
                head_seq,
            } => {
                self.resync = Some((oldest_seq, head_seq));
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "resync required",
                ))
            }
            other => Err(unexpected(&other)),
        }
    }

    /// Next pushed event (waits up to the receive timeout; `Ok(None)` on timeout).
    ///
    /// # Errors
    /// Transport failure.
    pub fn next_event(&mut self) -> io::Result<Option<Event>> {
        if let Some(e) = self.events.pop_front() {
            return Ok(Some(e));
        }
        self.recv_event()
    }

    /// Removes and returns the first event (buffered or arriving within `timeout`)
    /// that satisfies `pred`. Every other event stays buffered, in order, for later
    /// [`Self::next_event`] / `take_event` calls — waiting for one container's exit
    /// never discards another container's events.
    ///
    /// # Errors
    /// Transport failure.
    pub fn take_event(
        &mut self,
        timeout: Duration,
        mut pred: impl FnMut(&Event) -> bool,
    ) -> io::Result<Option<Event>> {
        if let Some(k) = self.events.iter().position(&mut pred) {
            return Ok(self.events.remove(k));
        }
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            match self.recv_event()? {
                Some(e) if pred(&e) => return Ok(Some(e)),
                Some(e) => self.events.push_back(e),
                None => {}
            }
        }
        Ok(None)
    }

    /// Next event from the socket (not the buffer); `Ok(None)` on timeout / resync.
    fn recv_event(&mut self) -> io::Result<Option<Event>> {
        loop {
            match self.recv() {
                Ok((Frame::Event(e), _)) => return Ok(Some(e)),
                Ok((
                    Frame::Response {
                        resp:
                            Response::ResyncRequired {
                                oldest_seq,
                                head_seq,
                            },
                        ..
                    },
                    _,
                )) => {
                    self.resync = Some((oldest_seq, head_seq));
                    return Ok(None);
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// `Exec` (negotiates [`Request::ExecOwned`] + [`Request::ExecAck`] so rt
    /// kills any process whose reply was lost; falls back to legacy
    /// [`Request::Exec`] only against an rt that is known not to support it).
    ///
    /// R3 P1-1: support is established **before** any command is sent, by a
    /// side-effect-free probe ([`Self::probe_exec_owned`]); once an exec
    /// request is on the wire it is never resent — EOF, reset or a timeout
    /// after sending is an explicit "outcome unknown" error. Only an explicit
    /// `Unsupported` *answer* (the command did not run) still falls back.
    ///
    /// R3 P1-3: an `ExecAck` that rt refuses (`NotFound`: the ack deadline
    /// passed and rt already killed the process) is returned as an error
    /// (after killing our pidfd copy too), never reported as a handoff.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn exec(
        &mut self,
        id: ContainerId,
        argv: Vec<String>,
        tty: bool,
    ) -> io::Result<ExecSession> {
        self.exec_sized(id, argv, tty, None)
    }

    /// [`Self::exec`] whose pty (`tty` only) starts at `tty_size` `(rows,
    /// cols)`, set by rt BEFORE the session is forked
    /// ([`Request::ExecOwnedTty`]). Support is established before the
    /// command is sent ([`Self::probe_exec_owned_tty`]); against an rt that
    /// predates it the size is dropped and the plain [`Request::ExecOwned`]
    /// is sent instead (the pty is then sized by the first resize only).
    ///
    /// # Errors
    /// See [`Self::exec`].
    pub fn exec_sized(
        &mut self,
        id: ContainerId,
        argv: Vec<String>,
        tty: bool,
        tty_size: Option<(u16, u16)>,
    ) -> io::Result<ExecSession> {
        if !self.legacy_exec && !self.exec_owned_confirmed {
            self.probe_exec_owned()?;
        }
        let mut sized = tty_size.filter(|&(r, c)| tty && r > 0 && c > 0);
        if !self.legacy_exec && !self.legacy_status_exec && !self.status_exec_confirmed {
            self.probe_exec_with_status(id)?;
        }
        if !self.legacy_exec && self.status_exec_confirmed {
            let (rows, cols) = sized.unwrap_or((0, 0));
            let req_id = self.send(Request::ExecWithStatus {
                id,
                argv,
                tty,
                rows,
                cols,
            })?;
            return match self.response(req_id) {
                Ok((
                    Response::ExecWithStatus {
                        pid, exit_relay, ..
                    },
                    fds,
                )) => self.ack_owned_exec(req_id, pid, fds, exit_relay),
                Ok((other, _)) => Err(unexpected(&other)),
                Err(e) if is_api_error(&e) => Err(e),
                Err(e) => Err(exec_outcome_unknown(&e)),
            };
        }
        if sized.is_some() && !self.legacy_exec && !self.sized_exec_confirmed {
            self.probe_exec_owned_tty(id)?;
        }
        if self.legacy_sized_exec {
            sized = None;
        }
        while !self.legacy_exec {
            let req = match sized {
                Some((rows, cols)) => Request::ExecOwnedTty {
                    id,
                    argv: argv.clone(),
                    rows,
                    cols,
                },
                None => Request::ExecOwned {
                    id,
                    argv: argv.clone(),
                    tty,
                },
            };
            let req_id = self.send(req)?;
            match self.response(req_id) {
                Ok((Response::Exec { pid, .. }, fds)) => {
                    return self.ack_owned_exec(req_id, pid, fds, false);
                }
                Ok((other, _)) => return Err(unexpected(&other)),
                // An explicit answer: rt did not run the command. A sized
                // request first falls back to the plain `ExecOwned`.
                Err(e)
                    if is_api_error(&e)
                        && e.kind() == io::ErrorKind::Unsupported
                        && sized.is_some() =>
                {
                    self.legacy_sized_exec = true;
                    sized = None;
                }
                Err(e) if is_api_error(&e) && e.kind() == io::ErrorKind::Unsupported => {
                    self.legacy_exec = true;
                }
                Err(e) if is_api_error(&e) => return Err(e),
                Err(e) => return Err(exec_outcome_unknown(&e)),
            }
        }
        let req_id = self.send(Request::Exec { id, argv, tty })?;
        match self.response(req_id) {
            Ok((Response::Exec { pid, .. }, fds)) => {
                let mut it = fds.into_iter();
                let pidfd = it
                    .next()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no pidfd"))?;
                Ok(ExecSession::new(pid, pidfd, it.collect(), None))
            }
            Ok((other, _)) => Err(unexpected(&other)),
            Err(e) if is_api_error(&e) => Err(e),
            Err(e) => Err(exec_outcome_unknown(&e)),
        }
    }

    /// Takes over an owned exec reply (`[pidfd, stdio...]`, plus the
    /// exit-status socket last when `exit_relay`) and acknowledges it
    /// ([`Request::ExecAck`]); a refused ack kills the process.
    fn ack_owned_exec(
        &mut self,
        req_id: u32,
        pid: i32,
        mut fds: Vec<OwnedFd>,
        exit_relay: bool,
    ) -> io::Result<ExecSession> {
        let relay = if exit_relay { fds.pop() } else { None };
        let mut it = fds.into_iter();
        let pidfd = it
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no pidfd"))?;
        if let Err(e) = self.call_ok(Request::ExecAck {
            exec_req_id: req_id,
        }) {
            let _ignored =
                rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL);
            return Err(io::Error::new(
                e.kind(),
                format!("exec handoff not acknowledged (process killed): {e}"),
            ));
        }
        Ok(ExecSession::new(pid, pidfd, it.collect(), relay))
    }

    /// F-303: whether this rt applies `Localhost` `AppArmor` profiles (to
    /// a container's init and every exec, F-286). An rt from rc13 on says so
    /// ([`Request::Capabilities`]); one that predates that op drops the
    /// connection, and is then asked with [`apparmor_probe_spec`] — an
    /// `AppArmor`-tagged create that can never create anything (no id): an
    /// rt that decodes the tag refuses it with an API error (rc12: applies
    /// `Localhost`), one that does not (rc11) drops the connection.
    ///
    /// A drop is decided by [`Self::resend_after_drop`]: only the SAME rt
    /// (pid + generation) dropping the resent probe means "predates"; an
    /// rt that restarted in between is an error (undecided, probe again).
    ///
    /// # Errors
    /// Undecided: transport errors, an rt restart mid-probe, or an answer
    /// that is neither a refusal nor a drop. Callers treat that as unknown
    /// (fail closed for exec), never as "applies" or "predates".
    pub fn apparmor_localhost_support(&mut self) -> io::Result<bool> {
        let explicit = match self.capabilities_once() {
            Err(e) if !self.subscribed && is_peer_drop(&e) => {
                match self.resend_after_drop(e, Self::capabilities_once)? {
                    Resent::Answer(r) => r?,
                    Resent::Predates => None,
                }
            }
            r => r?,
        };
        if let Some(bits) = explicit {
            return Ok(bits & api::CAP_APPARMOR_LOCALHOST != 0);
        }
        match self.apparmor_create_probe() {
            Err(e) if !self.subscribed && is_peer_drop(&e) => {
                match self.resend_after_drop(e, Self::apparmor_create_probe)? {
                    Resent::Answer(r) => r.map(|()| true),
                    Resent::Predates => Ok(false),
                }
            }
            r => r.map(|()| true),
        }
    }

    /// F-301: whether this rt attaches the default-deny device cgroup
    /// program to non-privileged containers right now
    /// ([`api::CAP_DEVICE_CGROUP`]; it can change while the rt runs, so it
    /// is never cached). An rt that predates [`Request::Capabilities`] (it
    /// drops the connection, or answers `Unsupported`) predates F-301 too:
    /// `false`.
    ///
    /// # Errors
    /// Undecided: transport errors, or an rt restart mid-probe
    /// ([`Self::resend_after_drop`]).
    pub fn device_cgroup_support(&mut self) -> io::Result<bool> {
        self.supports_capability(api::CAP_DEVICE_CGROUP)
    }

    /// F-300: whether this rt creates device-plugin devices
    /// ([`api::CAP_DEVICE_MAPPINGS`]). An rt that answers
    /// [`Request::Capabilities`] without the bit, answers it `Unsupported`,
    /// or predates it (the SAME rt drops the resent request,
    /// [`Self::resend_after_drop`]) does not.
    ///
    /// # Errors
    /// Undecided: transport errors or an rt restart mid-probe. Callers
    /// treat that as unknown, never as "creates devices".
    pub fn device_mappings_support(&mut self) -> io::Result<bool> {
        self.supports_capability(api::CAP_DEVICE_MAPPINGS)
    }

    /// Whether the rt pins containers to CPUs right now
    /// ([`api::CAP_CPUSET`]); decided like [`Self::device_mappings_support`].
    ///
    /// # Errors
    /// Undecided, as [`Self::device_mappings_support`].
    pub fn cpuset_support(&mut self) -> io::Result<bool> {
        self.supports_capability(api::CAP_CPUSET)
    }

    fn supports_capability(&mut self, mask: u64) -> io::Result<bool> {
        let bits = match self.capabilities_once() {
            Err(e) if !self.subscribed && is_peer_drop(&e) => {
                match self.resend_after_drop(e, Self::capabilities_once)? {
                    Resent::Answer(r) => r?,
                    Resent::Predates => None,
                }
            }
            r => r?,
        };
        Ok(bits.is_some_and(|b| b & mask != 0))
    }

    /// [`Request::Capabilities`]: `Some(bits)`, or `None` when the rt
    /// answers `Unsupported`.
    fn capabilities_once(&mut self) -> io::Result<Option<u64>> {
        let req_id = self.send(Request::Capabilities)?;
        match self.response(req_id) {
            Ok((Response::Capabilities { bits }, _)) => Ok(Some(bits)),
            Ok((other, _)) => Err(unexpected(&other)),
            Err(e) if is_api_error(&e) && e.kind() == io::ErrorKind::Unsupported => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Sends [`apparmor_probe_spec`]; `Ok` = the rt decoded its `AppArmor`
    /// tag and refused the id-less spec with an API error.
    fn apparmor_create_probe(&mut self) -> io::Result<()> {
        let req_id = self.send(Request::CreateContainer(Box::new(apparmor_probe_spec())))?;
        match self.response(req_id) {
            Err(e) if is_api_error(&e) => Ok(()),
            Ok((other, _)) => Err(io::Error::other(format!(
                "AppArmor capability probe was answered {other:?} instead of being refused"
            ))),
            Err(e) => Err(e),
        }
    }

    /// Side-effect-free probe for [`Request::ExecWithStatus`] (same contract
    /// as [`Self::probe_exec_owned_tty`]: an empty `argv` is refused with
    /// `InvalidArgument` by an rt that knows it; an rt that predates it drops
    /// the connection or answers `Unsupported`, and this client then keeps to
    /// `ExecOwned` / `ExecOwnedTty` there — whose exit status comes from
    /// `PIDFD_INFO_EXIT` only, exactly as before).
    ///
    /// # Errors
    /// Transport errors (also a peer drop on a subscribed connection).
    fn probe_exec_with_status(&mut self, id: ContainerId) -> io::Result<()> {
        let probe = move |c: &mut Self| {
            let req_id = c.send(Request::ExecWithStatus {
                id,
                argv: Vec::new(),
                tty: false,
                rows: 0,
                cols: 0,
            })?;
            c.response(req_id)
        };
        let answer = match probe(self) {
            // F-295: only the same rt dropping the probe twice predates it.
            Err(e) if !self.subscribed && is_peer_drop(&e) => {
                match self.resend_after_drop(e, probe)? {
                    Resent::Answer(a) => a,
                    Resent::Predates => {
                        self.legacy_status_exec = true;
                        return self.reprobe_exec_owned();
                    }
                }
            }
            a => a,
        };
        match answer {
            Err(e) if is_api_error(&e) && e.kind() == io::ErrorKind::InvalidInput => {
                self.status_exec_confirmed = true;
            }
            Err(e) if is_api_error(&e) && e.kind() == io::ErrorKind::Unsupported => {
                self.legacy_status_exec = true;
            }
            Ok((other, _)) => return Err(unexpected(&other)),
            Err(e) => return Err(e),
        }
        self.reprobe_exec_owned()
    }
    /// R3 P1-1: decides `ExecOwned` support **before** any command is sent,
    /// with `ExecAck{exec_req_id: 0}` — a no-op on every rt (`0` is never a
    /// request id): an rt that has `ExecOwned` answers `NotFound` (or `Ok`,
    /// the R2 rt), one that predates it answers `Unsupported` or drops the
    /// connection on the unknown op. A drop is resent once on a fresh
    /// connection, and only the same rt dropping it again means it predates
    /// `ExecOwned` (F-295, [`Self::resend_after_drop`]: an rt restarting
    /// mid-probe never downgrades us). Nothing here can run a command, so a
    /// reconnect is always safe.
    ///
    /// # Errors
    /// Transport errors other than a peer drop, or a reconnect failure.
    pub fn probe_exec_owned(&mut self) -> io::Result<()> {
        let answer = match self.exec_ack_probe() {
            Err(e) if !self.subscribed && is_peer_drop(&e) => {
                match self.resend_after_drop(e, Self::exec_ack_probe)? {
                    Resent::Answer(a) => a,
                    Resent::Predates => {
                        self.legacy_exec = true;
                        return Ok(());
                    }
                }
            }
            a => a,
        };
        match answer {
            Ok((Response::Ok, _)) => {
                self.exec_owned_confirmed = true;
                Ok(())
            }
            Ok((other, _)) => Err(unexpected(&other)),
            Err(e) if is_api_error(&e) && e.kind() == io::ErrorKind::NotFound => {
                self.exec_owned_confirmed = true;
                Ok(())
            }
            Err(e) if is_api_error(&e) && e.kind() == io::ErrorKind::Unsupported => {
                self.legacy_exec = true;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// The [`Self::probe_exec_owned`] request: `ExecAck{exec_req_id: 0}`.
    fn exec_ack_probe(&mut self) -> io::Result<(Response, Vec<OwnedFd>)> {
        let req_id = self.send(Request::ExecAck { exec_req_id: 0 })?;
        self.response(req_id)
    }

    /// Side-effect-free probe for [`Request::ExecOwnedTty`]: an empty `argv`
    /// is refused with `InvalidArgument` (nothing runs) by an rt that knows
    /// the request, while an rt that predates it drops the connection on the
    /// unknown request tag (or answers `Unsupported`) — then this client
    /// reconnects and sends only the plain [`Request::ExecOwned`] there.
    ///
    /// # Errors
    /// Transport errors (also a peer drop on a subscribed connection, which
    /// cannot be reconnected).
    fn probe_exec_owned_tty(&mut self, id: ContainerId) -> io::Result<()> {
        let probe = move |c: &mut Self| {
            let req_id = c.send(Request::ExecOwnedTty {
                id,
                argv: Vec::new(),
                rows: 1,
                cols: 1,
            })?;
            c.response(req_id)
        };
        let answer = match probe(self) {
            // F-295: only the same rt dropping the probe twice predates it.
            Err(e) if !self.subscribed && is_peer_drop(&e) => {
                match self.resend_after_drop(e, probe)? {
                    Resent::Answer(a) => a,
                    Resent::Predates => {
                        self.legacy_sized_exec = true;
                        return self.reprobe_exec_owned();
                    }
                }
            }
            a => a,
        };
        match answer {
            Err(e) if is_api_error(&e) && e.kind() == io::ErrorKind::InvalidInput => {
                self.sized_exec_confirmed = true;
            }
            Err(e) if is_api_error(&e) && e.kind() == io::ErrorKind::Unsupported => {
                self.legacy_sized_exec = true;
            }
            Ok((other, _)) => return Err(unexpected(&other)),
            Err(e) => return Err(e),
        }
        self.reprobe_exec_owned()
    }

    /// `Attach` (output-only convenience wrapper around [`Self::attach_streams`]).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn attach(&mut self, id: ContainerId) -> io::Result<AttachStreams> {
        self.attach_streams(id, false)
    }

    /// Split-stream `Attach` (with optional container stdin when `stdin` is
    /// `true`), falling back cleanly to legacy single-FD merged [`Request::Attach`]
    /// when talking to an older rt.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn attach_streams(&mut self, id: ContainerId, stdin: bool) -> io::Result<AttachStreams> {
        if !self.legacy_attach {
            let probe = move |c: &mut Self| {
                let req_id = c.send(Request::AttachStreams { id, stdin })?;
                c.response(req_id)
            };
            let answer = match probe(self) {
                // F-295: only the same rt dropping the request twice predates
                // it (the dropped first attempt attached nothing: its rt is gone).
                Err(e) if !self.subscribed && is_peer_drop(&e) => {
                    match self.resend_after_drop(e, probe)? {
                        Resent::Answer(a) => a,
                        Resent::Predates => Err(io::Error::from(io::ErrorKind::Unsupported)),
                    }
                }
                a => a,
            };
            match answer {
                Ok((Response::Attach { has_stdin, tty }, fds)) => {
                    return attach_from_fds(has_stdin, tty, fds);
                }
                Ok((other, _)) => return Err(unexpected(&other)),
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                    self.legacy_attach = true;
                }
                Err(e) => return Err(e),
            }
        }
        self.attach_legacy_streams(id)
    }

    /// Legacy single-FD merged `Attach` (`Request::Attach(id)`): receives one
    /// pipe read end carrying both stdout and stderr (an rt that answers
    /// legacy `Attach` with split `[stdout_r, stderr_r]` is served by
    /// [`Self::attach_legacy_streams`] instead; this returns its stdout).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn attach_legacy(&mut self, id: ContainerId) -> io::Result<OwnedFd> {
        self.attach_legacy_streams(id).map(|s| s.stdout)
    }

    /// Legacy `Request::Attach(id)` keeping **every** fd the peer returns:
    /// one merged pipe (the wave-5 base rt; this rt for old clients) becomes
    /// `stdout` with `stderr: None`, while `[stdout_r, stderr_r]` (the R1 rt,
    /// which already split legacy `Attach`) keeps stderr — falling back from
    /// `AttachStreams` never silently drops it.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn attach_legacy_streams(&mut self, id: ContainerId) -> io::Result<AttachStreams> {
        let req_id = self.send(Request::Attach(id))?;
        match self.response(req_id)? {
            (Response::Ok, fds) => {
                let mut it = fds.into_iter();
                let stdout = it
                    .next()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no fd"))?;
                Ok(AttachStreams {
                    stdin: None,
                    stdout,
                    stderr: it.next(),
                    tty_master: None,
                })
            }
            (other, _) => Err(unexpected(&other)),
        }
    }

    /// `Reexec` (zero-downtime rt upgrade).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn reexec(&mut self) -> io::Result<()> {
        self.call_ok(Request::Reexec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{
        API_VERSION_V1, API_VERSION_V2, ContainerState, ExitInfo, ExitReason, ExitVia, SandboxState,
    };
    use crate::server::Conn;
    use rustix::net::{
        AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, socketpair,
    };
    use std::os::fd::AsFd;

    mod idle;

    fn sample_exited_draining() -> ContainerStatus {
        ContainerStatus {
            id: ContainerId::new("c-1").unwrap(),
            pod_uid: PodUid::new("p-1").unwrap(),
            name: "app".into(),
            state: ContainerState::Exited,
            pid: 99,
            created_ns: 10,
            started_ns: 20,
            exit: Some(ExitInfo {
                code: 0,
                signal: 0,
                reason: ExitReason::Completed,
                via: ExitVia::AnchorWaitid,
                oom_kills: 0,
                finished_ns: 30,
            }),
            log_path: "/var/log/pods/p-1/0.log".into(),
            log_incomplete: false,
            logs_drained: Some(false),
        }
    }

    fn client_from_fd(fd: OwnedFd) -> Client {
        Client {
            fd,
            path: None,
            connect_timeout: transport::CONNECT_TIMEOUT,
            recv_timeout: None,
            sandbox_v2: None,
            sandbox_status_supported: None,
            next_id: 1,
            buf: Vec::new(),
            scratch: Vec::new(),
            events: VecDeque::new(),
            proto: API_VERSION_V1,
            negotiated: false,
            subscribed: false,
            legacy_attach: false,
            legacy_exec: false,
            legacy_sized_exec: false,
            sized_exec_confirmed: false,
            legacy_status_exec: false,
            status_exec_confirmed: false,
            exec_owned_confirmed: false,
            resync: None,
        }
    }

    fn spawn_mock_peer(
        peer_fd: OwnedFd,
        advertised_version: u8,
        st: ContainerStatus,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut out = Vec::new();
            let sb = SandboxStatus {
                spec: SandboxSpec {
                    pod_uid: PodUid::new("p-1").unwrap(),
                    name: "web".into(),
                    namespace: "default".into(),
                    hostname: "web".into(),
                    share_pid: false,
                    host_network: false,
                    host_pid: false,
                    host_ipc: false,
                    user_ns: None,
                },
                state: SandboxState::Ready,
                created_ns: 5,
            };
            while let Ok(Some((n, _))) = transport::recv_frame(&peer_fd, &mut buf) {
                let (ver, frame) = api::decode_frame_version(&buf[..n]).unwrap();
                assert!(
                    ver <= advertised_version,
                    "client sent v{ver} frame to v{advertised_version} server"
                );
                let Frame::Request { req_id, req } = frame else {
                    panic!("expected request");
                };
                match req {
                    Request::Version => {
                        assert_eq!(ver, API_VERSION_V1, "Version probe must always use v1");
                        let resp = Response::Version {
                            api: advertised_version,
                            anchor_proto: 1,
                            generation: 1,
                            pid: 1,
                            exit_info: "test".into(),
                            resource_update: false,
                        };
                        assert!(api::encode_frame_version(
                            &mut out,
                            ver,
                            &Frame::Response { req_id, resp }
                        ));
                        transport::send_frame(&peer_fd, &out, &[]).unwrap();
                    }
                    Request::ContainerStatus(_) => {
                        let resp = Response::Status(Box::new(st.clone()));
                        assert!(api::encode_frame_version(
                            &mut out,
                            ver,
                            &Frame::Response { req_id, resp }
                        ));
                        transport::send_frame(&peer_fd, &out, &[]).unwrap();
                    }
                    Request::ListContainers(_) => {
                        let resp = Response::Containers {
                            list: vec![st.clone()],
                            more: false,
                        };
                        assert!(api::encode_frame_version(
                            &mut out,
                            ver,
                            &Frame::Response { req_id, resp }
                        ));
                        transport::send_frame(&peer_fd, &out, &[]).unwrap();
                    }
                    Request::SnapshotV2 if advertised_version < API_VERSION_V2 => {
                        let resp = Response::Error {
                            code: ErrorCode::Unsupported,
                            message: "v1 server".into(),
                        };
                        assert!(api::encode_frame_version(
                            &mut out,
                            ver,
                            &Frame::Response { req_id, resp }
                        ));
                        transport::send_frame(&peer_fd, &out, &[]).unwrap();
                    }
                    Request::SnapshotV2 => {
                        let c1 = Response::SnapshotChunkV2 {
                            sandboxes: vec![sb.clone()],
                            containers: vec![st.clone()],
                        };
                        assert!(api::encode_frame_version(
                            &mut out,
                            ver,
                            &Frame::Response { req_id, resp: c1 }
                        ));
                        transport::send_frame(&peer_fd, &out, &[]).unwrap();
                        let end = Response::SnapshotEnd { head_seq: 42 };
                        assert!(api::encode_frame_version(
                            &mut out,
                            ver,
                            &Frame::Response { req_id, resp: end }
                        ));
                        transport::send_frame(&peer_fd, &out, &[]).unwrap();
                    }
                    Request::Snapshot => {
                        let c1 = Response::SnapshotChunk {
                            sandboxes: vec![sb.clone()],
                            containers: vec![st.clone()],
                        };
                        assert!(api::encode_frame_version(
                            &mut out,
                            ver,
                            &Frame::Response { req_id, resp: c1 }
                        ));
                        transport::send_frame(&peer_fd, &out, &[]).unwrap();
                        let end = Response::SnapshotEnd { head_seq: 42 };
                        assert!(api::encode_frame_version(
                            &mut out,
                            ver,
                            &Frame::Response { req_id, resp: end }
                        ));
                        transport::send_frame(&peer_fd, &out, &[]).unwrap();
                    }
                    other => panic!("unexpected req: {other:?}"),
                }
            }
        })
    }

    #[test]
    fn mixed_version_v2_client_against_v1_and_v2_servers() {
        let st = sample_exited_draining();

        // 1. v2 client <-> v1 server: negotiates down to v1, decodes Status/List/Snapshot cleanly.
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let srv = spawn_mock_peer(b, API_VERSION_V1, st.clone());
        let mut client = client_from_fd(a);
        let got_st = client.container_status(st.id).unwrap();
        assert_eq!(client.proto_version(), API_VERSION_V1);
        assert_eq!(
            got_st.logs_drained, None,
            "v1 peer must decode unknown drain state (None), never Some(true)"
        );
        let got_list = client.list_containers(None).unwrap();
        assert_eq!(got_list.len(), 1);
        assert_eq!(got_list[0].logs_drained, None);
        let (sbs, ctrs, seq) = client.snapshot().unwrap();
        assert_eq!((sbs.len(), ctrs.len(), seq), (1, 1, 42));
        assert_eq!(ctrs[0].logs_drained, None);
        drop(client);
        srv.join().unwrap();

        // 2. v2 client <-> v2 server: upgrades to v2, preserves `logs_drained = Some(false)` on Exited!
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let srv = spawn_mock_peer(b, API_VERSION_V2, st.clone());
        let mut client = client_from_fd(a);
        let got_st = client.container_status(st.id).unwrap();
        assert_eq!(client.proto_version(), API_VERSION_V2);
        assert_eq!(
            got_st.logs_drained,
            Some(false),
            "v2 must preserve logs_drained=Some(false) on Exited container"
        );
        let got_list = client.list_containers(None).unwrap();
        assert_eq!(got_list[0].logs_drained, Some(false));
        let (_, ctrs, _) = client.snapshot().unwrap();
        assert_eq!(ctrs[0].logs_drained, Some(false));
        drop(client);
        srv.join().unwrap();

        // 3. v1 client <-> v2 server Conn: Conn defaults/sticks to v1 and emits exact v1 Status bytes.
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let mut conn = Conn::new(b, (0, 0));
        conn.proto = API_VERSION_V1;
        let mut scratch = Vec::new();
        conn.send(
            &Frame::Response {
                req_id: 9,
                resp: Response::Status(Box::new(st.clone())),
            },
            Vec::new(),
            &mut scratch,
        );
        let mut rbuf = Vec::new();
        let (n, _) = transport::recv_frame(&a, &mut rbuf).unwrap().unwrap();
        assert_eq!(rbuf[3], API_VERSION_V1);
        let (ver, frame) = api::decode_frame_version(&rbuf[..n]).unwrap();
        assert_eq!(ver, API_VERSION_V1);
        let Frame::Response {
            resp: Response::Status(dec),
            ..
        } = frame
        else {
            panic!("expected Status");
        };
        assert_eq!(dec.id, st.id);
        assert_eq!(dec.logs_drained, None);
    }

    #[test]
    fn v1_client_send_exec_emits_v1_wire_header_with_fds() {
        use crate::api::API_VERSION_V1;
        use crate::server::Conn;
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let mut conn = Conn::new(b, (0, 0));
        conn.proto = API_VERSION_V1;
        let mut scratch = Vec::new();
        let mut rbuf = Vec::new();

        // Both Exec (UntilSent) and ExecOwned (UntilAck) must emit v1 wire
        // headers while delivering file descriptors to a v1 client.
        for (req_id, owned) in [(10_u32, false), (11_u32, true)] {
            let (fd1, fd2) = socketpair(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            let (g_fd, _g_peer) = socketpair(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            let guard = crate::server::ExecGuard::new(g_fd);
            let handoff = if owned {
                crate::server::ExecHandoff::UntilAck {
                    req_id,
                    guard,
                    timeout: Duration::from_secs(5),
                }
            } else {
                crate::server::ExecHandoff::UntilSent(guard)
            };
            let flow = conn.send_exec(
                &Frame::Response {
                    req_id,
                    resp: Response::Exec {
                        pid: 4242,
                        tty: true,
                    },
                },
                vec![fd1, fd2],
                handoff,
                &mut scratch,
            );
            assert_eq!(flow, crate::server::Flow::Drained);
            let (n, rx_fds) = transport::recv_frame(&a, &mut rbuf).unwrap().unwrap();
            assert_eq!(
                rbuf[3], API_VERSION_V1,
                "send_exec must use connection proto v1 (owned={owned})"
            );
            assert_eq!(rx_fds.len(), 2);
            let (ver, frame) = api::decode_frame_version(&rbuf[..n]).unwrap();
            assert_eq!(ver, API_VERSION_V1);
            assert_eq!(
                frame,
                Frame::Response {
                    req_id,
                    resp: Response::Exec {
                        pid: 4242,
                        tty: true,
                    },
                }
            );
            if owned {
                assert!(conn.ack_exec(req_id));
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mixed_version_client_falls_back_to_v1_list_sandboxes_and_snapshot() {
        let dir =
            std::env::temp_dir().join(format!("rk-rt-client-v1-compat-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("rt.sock");
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).unwrap()).unwrap();
        rustix::net::listen(&listener, 8).unwrap();

        let expected_sb = SandboxStatus {
            spec: SandboxSpec {
                pod_uid: PodUid::new("pod-legacy").unwrap(),
                name: "app".into(),
                namespace: "default".into(),
                hostname: "app-host".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            },
            state: SandboxState::Ready,
            created_ns: 777,
        };
        let sb_for_srv = expected_sb.clone();

        // Simulate an OLD pre-userns runtime: closes the connection on any
        // unknown request op (ListSandboxesV2 / SnapshotV2), and replies with
        // pure v1 frames for Request::Version / Request::ListSandboxes / Request::Snapshot.
        let server = std::thread::spawn(move || {
            let mut served_list = false;
            let mut served_snap = false;
            while !(served_list && served_snap) {
                let conn = rustix::net::accept(&listener).unwrap();
                let mut buf = [0u8; 4096];
                while let Ok((n, _)) = rustix::net::recv(&conn, &mut buf, RecvFlags::empty()) {
                    if n == 0 {
                        break;
                    }
                    match api::decode_frame(buf.get(..n).unwrap_or(&[])) {
                        Ok(Frame::Request {
                            req_id,
                            req: Request::Version,
                        }) => {
                            let mut out = Vec::new();
                            assert!(api::encode_frame(
                                &mut out,
                                &Frame::Response {
                                    req_id,
                                    resp: Response::Version {
                                        api: API_VERSION_V1,
                                        anchor_proto: 1,
                                        generation: 1,
                                        pid: 1,
                                        exit_info: "v1".into(),
                                        resource_update: false,
                                    },
                                }
                            ));
                            rustix::net::send(&conn, &out, SendFlags::empty()).unwrap();
                        }
                        Ok(Frame::Request {
                            req_id,
                            req: Request::ListSandboxes,
                        }) => {
                            let mut out = Vec::new();
                            assert!(api::encode_frame(
                                &mut out,
                                &Frame::Response {
                                    req_id,
                                    resp: Response::Sandboxes {
                                        list: vec![sb_for_srv.clone()],
                                        more: false,
                                    },
                                }
                            ));
                            rustix::net::send(&conn, &out, SendFlags::empty()).unwrap();
                            served_list = true;
                        }
                        Ok(Frame::Request {
                            req_id,
                            req: Request::Snapshot,
                        }) => {
                            let mut chunk = Vec::new();
                            assert!(api::encode_frame(
                                &mut chunk,
                                &Frame::Response {
                                    req_id,
                                    resp: Response::SnapshotChunk {
                                        sandboxes: vec![sb_for_srv.clone()],
                                        containers: Vec::new(),
                                    },
                                }
                            ));
                            rustix::net::send(&conn, &chunk, SendFlags::empty()).unwrap();
                            let mut end = Vec::new();
                            assert!(api::encode_frame(
                                &mut end,
                                &Frame::Response {
                                    req_id,
                                    resp: Response::SnapshotEnd { head_seq: 9 },
                                }
                            ));
                            rustix::net::send(&conn, &end, SendFlags::empty()).unwrap();
                            served_snap = true;
                        }
                        // Old server drops connection on unknown v2 ops.
                        _ => break,
                    }
                }
            }
        });

        let mut client = Client::connect(&sock).unwrap();
        let listed = client.list_sandboxes().unwrap();
        assert_eq!(listed, vec![expected_sb.clone()]);
        assert_eq!(client.sandbox_v2, Some(false));
        let (snap_sb, snap_cs, head) = client.snapshot().unwrap();
        assert_eq!(snap_sb, vec![expected_sb]);
        assert!(snap_cs.is_empty());
        assert_eq!(head, 9);

        drop(client);
        server.join().unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Answers each request with the next scripted `(response, fd count)` and
    /// returns every request it received (`Version` probes are answered as a
    /// v1 peer and not recorded).
    fn spawn_scripted_peer(
        peer_fd: OwnedFd,
        script: Vec<(Response, usize)>,
    ) -> std::thread::JoinHandle<Vec<Request>> {
        std::thread::spawn(move || {
            let (mut buf, mut out, mut seen) = (Vec::new(), Vec::new(), Vec::new());
            let mut script = script.into_iter();
            while let Ok(Some((n, _))) = transport::recv_frame(&peer_fd, &mut buf) {
                let (ver, frame) = api::decode_frame_version(&buf[..n]).unwrap();
                let Frame::Request { req_id, req } = frame else {
                    panic!("expected request");
                };
                let (resp, nfds) = if matches!(req, Request::Version) {
                    let resp = Response::Version {
                        api: API_VERSION_V1,
                        anchor_proto: 1,
                        generation: 1,
                        pid: 1,
                        exit_info: "test".into(),
                        resource_update: false,
                    };
                    (resp, 0)
                } else {
                    seen.push(req);
                    script.next().expect("unscripted request")
                };
                let fds: Vec<OwnedFd> = (0..nfds)
                    .map(|_| OwnedFd::from(std::fs::File::open("/dev/null").unwrap()))
                    .collect();
                let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
                assert!(api::encode_frame_version(
                    &mut out,
                    ver,
                    &Frame::Response { req_id, resp }
                ));
                transport::send_frame(&peer_fd, &out, &borrowed).unwrap();
            }
            seen
        })
    }

    fn api_err_resp(code: ErrorCode) -> (Response, usize) {
        let message = "scripted".to_owned();
        (Response::Error { code, message }, 0)
    }

    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    /// Bug 2 regression (`kubectl exec -it -- stty size` saw `0 0`): a sized
    /// TTY exec probes `ExecOwnedTty` support once (empty argv: nothing
    /// runs), then carries the client's size so rt sizes the pty before fork.
    #[test]
    fn sized_tty_exec_probes_once_then_sends_exec_owned_tty() {
        let (a, b) = pair();
        let exec = (
            Response::Exec {
                pid: 4242,
                tty: true,
            },
            2,
        );
        let srv = spawn_scripted_peer(
            b,
            vec![
                api_err_resp(ErrorCode::NotFound), // ExecAck{0} probe: ExecOwned ok
                api_err_resp(ErrorCode::Unsupported), // ExecWithStatus probe: predates it
                api_err_resp(ErrorCode::InvalidArgument), // ExecOwnedTty probe
                exec.clone(),
                (Response::Ok, 0),
                exec,
                (Response::Ok, 0),
            ],
        );
        let mut client = client_from_fd(a);
        let id = ContainerId::new("c-1").unwrap();
        let argv = vec!["stty".to_owned(), "size".to_owned()];
        for _ in 0..2 {
            let session = client
                .exec_sized(id, argv.clone(), true, Some((43, 132)))
                .unwrap();
            assert_eq!((session.pid, session.stdio.len()), (4242, 1));
        }
        drop(client);
        let seen = srv.join().unwrap();
        assert_eq!(seen.len(), 7, "{seen:?}");
        assert!(matches!(seen[1], Request::ExecWithStatus { .. }));
        assert_eq!(
            seen[2],
            Request::ExecOwnedTty {
                id,
                argv: Vec::new(),
                rows: 1,
                cols: 1
            }
        );
        let sized = Request::ExecOwnedTty {
            id,
            argv,
            rows: 43,
            cols: 132,
        };
        assert_eq!((&seen[3], &seen[5]), (&sized, &sized));
        assert!(matches!(seen[4], Request::ExecAck { .. }));
    }

    /// An rt that knows [`Request::ExecWithStatus`] gets it (probed once with
    /// an empty argv, nothing runs), carrying the tty size itself (no
    /// `ExecOwnedTty` probe); a reply with `exit_relay` hands the LAST fd over
    /// as the exit-status socket, the rest stay the classic stdio.
    #[test]
    fn exec_with_status_probes_once_and_splits_the_relay_fd() {
        let (a, b) = pair();
        let srv = spawn_scripted_peer(
            b,
            vec![
                api_err_resp(ErrorCode::NotFound), // ExecAck{0}: ExecOwned ok
                api_err_resp(ErrorCode::InvalidArgument), // ExecWithStatus probe
                (
                    Response::ExecWithStatus {
                        pid: 11,
                        tty: false,
                        exit_relay: true,
                    },
                    5,
                ),
                (Response::Ok, 0),
                (
                    Response::ExecWithStatus {
                        pid: 12,
                        tty: true,
                        exit_relay: false,
                    },
                    2,
                ),
                (Response::Ok, 0),
            ],
        );
        let mut client = client_from_fd(a);
        let id = ContainerId::new("c-1").unwrap();
        let argv = vec!["true".to_owned()];
        let piped = client.exec(id, argv.clone(), false).unwrap();
        assert_eq!((piped.pid, piped.stdio.len()), (11, 3));
        assert!(piped.exit_relay.is_some());
        let tty = client
            .exec_sized(id, argv.clone(), true, Some((24, 80)))
            .unwrap();
        assert_eq!((tty.pid, tty.stdio.len()), (12, 1));
        assert!(tty.exit_relay.is_none());
        drop(client);
        let seen = srv.join().unwrap();
        assert_eq!(seen.len(), 6, "{seen:?}");
        assert_eq!(
            seen[1],
            Request::ExecWithStatus {
                id,
                argv: Vec::new(),
                tty: false,
                rows: 0,
                cols: 0
            }
        );
        assert_eq!(
            seen[2],
            Request::ExecWithStatus {
                id,
                argv: argv.clone(),
                tty: false,
                rows: 0,
                cols: 0
            }
        );
        assert!(matches!(seen[3], Request::ExecAck { exec_req_id } if exec_req_id > 0));
        assert_eq!(
            seen[4],
            Request::ExecWithStatus {
                id,
                argv,
                tty: true,
                rows: 24,
                cols: 80
            }
        );
    }

    fn relay_session(relay: OwnedFd, pid: i32) -> ExecSession {
        let me = rustix::process::getpid();
        let pidfd = rustix::process::pidfd_open(me, rustix::process::PidfdFlags::empty()).unwrap();
        ExecSession::new(pid, pidfd, Vec::new(), Some(relay))
    }

    /// The relayed status: one record → the Kubernetes code (signal →
    /// `128 + n`), read once and cached; no record yet → `None` without
    /// blocking; EOF or a record for another pid → `None` for good.
    #[test]
    fn exit_relay_record_is_read_once_and_eof_means_unavailable() {
        let id = ContainerId::new("c-1").unwrap();
        let (r, w) = pair();
        let s = relay_session(r, 77);
        assert_eq!(s.try_exit_code(), None, "nothing relayed yet");
        assert!(crate::launch::relay_exit_status(w.as_fd(), id, 77, 9));
        assert_eq!(s.try_exit_code(), Some(137));
        drop(w);
        assert_eq!(s.try_exit_code(), Some(137), "cached after EOF");

        let (r, w) = pair();
        let s = relay_session(r, 78);
        assert!(crate::launch::relay_exit_status(w.as_fd(), id, 78, 3 << 8));
        assert_eq!(s.try_exit_code(), Some(3));

        let (r, w) = pair();
        let s = relay_session(r, 79);
        drop(w); // the relay died without a status
        assert_eq!(s.try_exit_code(), None);

        let (r, w) = pair();
        let s = relay_session(r, 80);
        assert!(crate::launch::relay_exit_status(w.as_fd(), id, 81, 0));
        assert_eq!(s.try_exit_code(), None, "a foreign pid is never taken");
    }

    /// An rt that refuses the sized request keeps working through the plain
    /// `ExecOwned` (no size), and an unsized / non-TTY exec never probes.
    #[test]
    fn sized_tty_exec_falls_back_to_exec_owned_and_unsized_never_probes() {
        let (a, b) = pair();
        let srv = spawn_scripted_peer(
            b,
            vec![
                api_err_resp(ErrorCode::NotFound),
                api_err_resp(ErrorCode::Unsupported), // ExecWithStatus probe
                api_err_resp(ErrorCode::Unsupported),
                (Response::Exec { pid: 7, tty: true }, 2),
                (Response::Ok, 0),
            ],
        );
        let mut client = client_from_fd(a);
        let id = ContainerId::new("c-1").unwrap();
        let argv = vec!["sh".to_owned()];
        client
            .exec_sized(id, argv.clone(), true, Some((24, 80)))
            .unwrap();
        drop(client);
        let seen = srv.join().unwrap();
        assert_eq!(seen.len(), 5, "{seen:?}");
        assert!(matches!(seen[1], Request::ExecWithStatus { .. }));
        assert!(matches!(seen[2], Request::ExecOwnedTty { .. }));
        assert_eq!(
            seen[3],
            Request::ExecOwned {
                id,
                argv: argv.clone(),
                tty: true
            }
        );

        let (a, b) = pair();
        let srv = spawn_scripted_peer(
            b,
            vec![
                api_err_resp(ErrorCode::NotFound),
                api_err_resp(ErrorCode::Unsupported), // ExecWithStatus probe
                (Response::Exec { pid: 8, tty: true }, 2),
                (Response::Ok, 0),
            ],
        );
        let mut client = client_from_fd(a);
        client
            .exec_sized(id, argv.clone(), true, Some((0, 80)))
            .unwrap();
        drop(client);
        let seen = srv.join().unwrap();
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert_eq!(
            seen[2],
            Request::ExecOwned {
                id,
                argv,
                tty: true
            }
        );
    }

    #[test]
    fn create_container_with_fds_requires_v3_and_passes_scm_rights() {
        use crate::api::{API_VERSION_V3, MountSpec};
        use std::os::fd::AsFd as _;

        let pair = || {
            socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap()
        };
        let (r_fd, _w_fd) = rustix::pipe::pipe().unwrap();
        let make_spec = || ContainerSpec {
            id: Some(ContainerId::new("c-fd").unwrap()),
            pod_uid: Some(PodUid::new("p-fd").unwrap()),
            argv: vec!["/bin/true".into()],
            rootfs: "/r".into(),
            mounts: vec![MountSpec {
                source_root: "/tmp/host".into(),
                container_path: "/mnt".into(),
                root_identity: Some((1, 2)),
                host_path: true,
                source_fd: true,
                ..MountSpec::default()
            }],
            ..ContainerSpec::default()
        };

        // Against a v2 server, client negotiates v2 and refuses fd-passed mounts before sending.
        let (a, b) = pair();
        let srv_v2 = spawn_mock_peer(b, API_VERSION_V2, sample_exited_draining());
        let mut client = client_from_fd(a);
        let err = client
            .create_container_with_fds(make_spec(), &[r_fd.as_fd()])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{err}");
        assert_eq!(client.proto_version(), API_VERSION_V2);
        drop(client);
        srv_v2.join().unwrap();

        // Against a v3 server, client negotiates v3 and attaches the fds via SCM_RIGHTS.
        let (a, b) = pair();
        let srv_v3 = std::thread::spawn(move || {
            let mut rbuf = Vec::new();
            let mut wbuf = Vec::new();
            let mut got_fds = 0usize;
            while let Ok(Some((n, rx_fds))) = transport::recv_frame(&b, &mut rbuf) {
                let (ver, Frame::Request { req_id, req }) =
                    api::decode_frame_version(&rbuf[..n]).unwrap()
                else {
                    panic!("expected request");
                };
                let (reply_ver, resp) = match req {
                    Request::Version => (
                        API_VERSION_V1,
                        Response::Version {
                            api: API_VERSION_V3,
                            anchor_proto: 1,
                            generation: 1,
                            pid: 1,
                            exit_info: String::new(),
                            resource_update: false,
                        },
                    ),
                    Request::CreateContainer(_) => {
                        assert_eq!(ver, API_VERSION_V3);
                        got_fds = rx_fds.len();
                        (API_VERSION_V3, Response::Ok)
                    }
                    other => panic!("unexpected req: {other:?}"),
                };
                assert!(api::encode_frame_version(
                    &mut wbuf,
                    reply_ver,
                    &Frame::Response { req_id, resp }
                ));
                transport::send_frame(&b, &wbuf, &[]).unwrap();
            }
            got_fds
        });
        let mut client = client_from_fd(a);
        client
            .create_container_with_fds(make_spec(), &[r_fd.as_fd()])
            .unwrap();
        assert_eq!(client.proto_version(), API_VERSION_V3);
        drop(client);
        assert_eq!(srv_v3.join().unwrap(), 1);
    }

    /// F-295: a scripted rt on a unix socket: the `n`-th accepted
    /// connection is served as the rt `rts[n]` (`(generation, pid)` in its
    /// `Version` answer); every other request gets `answer(n, req)`, where
    /// `None` drops the connection (an rt killed mid-request, or one that
    /// predates the request). Returns the socket path and the server thread.
    fn scripted_rt(
        tag: &str,
        rts: Vec<(u32, i32)>,
        answer: impl Fn(usize, &Request) -> Option<Response> + Send + 'static,
    ) -> (PathBuf, std::thread::JoinHandle<()>) {
        scripted_rt_api(tag, API_VERSION_V1, rts, answer)
    }

    /// [`scripted_rt`] whose `Version` reports API `api`.
    fn scripted_rt_api(
        tag: &str,
        api: u8,
        rts: Vec<(u32, i32)>,
        answer: impl Fn(usize, &Request) -> Option<Response> + Send + 'static,
    ) -> (PathBuf, std::thread::JoinHandle<()>) {
        let dir = std::env::temp_dir().join(format!("rk-rt-f295-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("rt.sock");
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).unwrap()).unwrap();
        rustix::net::listen(&listener, 8).unwrap();
        let srv = std::thread::spawn(move || {
            for (n, (generation, pid)) in rts.into_iter().enumerate() {
                let conn = rustix::net::accept(&listener).unwrap();
                let mut buf = [0u8; 4096];
                while let Ok((len, _)) = rustix::net::recv(&conn, &mut buf, RecvFlags::empty()) {
                    let Ok(Frame::Request { req_id, req }) =
                        api::decode_frame(buf.get(..len).unwrap_or(&[]))
                    else {
                        break;
                    };
                    let resp = if matches!(req, Request::Version) {
                        Response::Version {
                            api,
                            anchor_proto: 1,
                            generation,
                            pid,
                            exit_info: "f295".into(),
                            resource_update: false,
                        }
                    } else if let Some(r) = answer(n, &req) {
                        r
                    } else {
                        break;
                    };
                    let mut out = Vec::new();
                    assert!(api::encode_frame(
                        &mut out,
                        &Frame::Response { req_id, resp }
                    ));
                    rustix::net::send(&conn, &out, SendFlags::empty()).unwrap();
                }
            }
        });
        (sock, srv)
    }

    fn userns_sandbox() -> SandboxStatus {
        SandboxStatus {
            spec: SandboxSpec {
                pod_uid: PodUid::new("pod-userns").unwrap(),
                name: "app".into(),
                namespace: "default".into(),
                hostname: "app".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: Some(crate::api::UserNsMapping {
                    host_start: 65_536,
                    length: 65_536,
                }),
            },
            state: SandboxState::Ready,
            created_ns: 1,
        }
    }

    /// The scripted answer of an rt that serves both sandbox lists.
    fn serve_lists(req: &Request) -> Option<Response> {
        let list = vec![userns_sandbox()];
        match req {
            Request::ListSandboxesV2 => Some(Response::SandboxesV2 { list, more: false }),
            Request::ListSandboxes => Some(Response::Sandboxes { list, more: false }),
            _ => None,
        }
    }

    /// F-295 (failing before: the drop downgraded the client to the v1 list
    /// for good, which carries no `user_ns`): the rt is killed under the
    /// first `ListSandboxesV2` of a fresh client and its successor (another
    /// generation) serves the retried request.
    #[test]
    fn rt_killed_under_the_first_v2_list_never_downgrades() {
        let (sock, srv) = scripted_rt("killed", vec![(1, 100), (2, 200)], |n, req| {
            if n == 0 { None } else { serve_lists(req) }
        });
        let mut client = Client::connect(&sock).unwrap();
        let listed = client.list_sandboxes().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].spec.user_ns,
            userns_sandbox().spec.user_ns,
            "the hostUsers: false sandbox keeps its user namespace"
        );
        assert_eq!(client.sandbox_v2, Some(true));
        drop(client);
        srv.join().unwrap();
    }

    /// F-295: when the rt changes between the drop and the retried request's
    /// drop (two restarts), nothing is decided: the call fails, the client
    /// stays undecided and the next call gets the v2 list.
    #[test]
    fn rt_restarting_twice_leaves_v2_undecided() {
        let (sock, srv) = scripted_rt("twice", vec![(1, 100), (2, 200), (3, 300)], |n, req| {
            if n < 2 { None } else { serve_lists(req) }
        });
        let mut client = Client::connect(&sock).unwrap();
        assert!(
            client.list_sandboxes().is_err(),
            "undecided: the call fails"
        );
        assert_eq!(client.sandbox_v2, None, "never downgraded on a changed rt");
        let listed = client.list_sandboxes().unwrap();
        assert_eq!(listed[0].spec.user_ns, userns_sandbox().spec.user_ns);
        assert_eq!(client.sandbox_v2, Some(true));
        drop(client);
        srv.join().unwrap();
    }

    /// F-295: an explicit `Unsupported` answer is proof on its own.
    #[test]
    fn unsupported_v2_list_answer_downgrades() {
        let (sock, srv) = scripted_rt("unsupported", vec![(1, 100)], |_, req| match req {
            Request::ListSandboxesV2 => Some(Response::Error {
                code: ErrorCode::Unsupported,
                message: "unknown".into(),
            }),
            other => serve_lists(other),
        });
        let mut client = Client::connect(&sock).unwrap();
        let listed = client.list_sandboxes().unwrap();
        assert_eq!(listed[0].spec.user_ns, None, "v1 carries no user_ns");
        assert_eq!(client.sandbox_v2, Some(false));
        drop(client);
        srv.join().unwrap();
    }

    /// F-295 follow-up (failing before: a v3 rt dropping `ListSandboxesV2`
    /// twice, or answering `Unsupported`, downgraded the client to v1): an
    /// rt that reports API v3 or later never predates the v2 sandbox
    /// requests, so the client stays undecided and reports an error.
    #[test]
    fn v3_rt_refusing_v2_lists_never_downgrades() {
        let (sock, srv) = scripted_rt_api(
            "v3-drops",
            api::API_VERSION_V3,
            vec![(1, 100), (1, 100), (1, 100)],
            |_, req| match req {
                Request::ListSandboxesV2 => None,
                other => serve_lists(other),
            },
        );
        let mut client = Client::connect(&sock).unwrap();
        let e = client.list_sandboxes().unwrap_err();
        assert!(e.to_string().contains("API v3+"), "{e}");
        assert_eq!(client.sandbox_v2, None, "a v3 rt is never downgraded to v1");
        drop(client);
        srv.join().unwrap();

        let (sock, srv) = scripted_rt_api(
            "v3-unsupported",
            api::API_VERSION_V3,
            vec![(1, 100)],
            |_, req| match req {
                Request::ListSandboxesV2 => Some(Response::Error {
                    code: ErrorCode::Unsupported,
                    message: "unknown".into(),
                }),
                other => serve_lists(other),
            },
        );
        let mut client = Client::connect(&sock).unwrap();
        assert!(client.list_sandboxes().is_err());
        assert_eq!(client.sandbox_v2, None, "a v3 rt is never downgraded to v1");
        drop(client);
        srv.join().unwrap();
    }

    /// F-295: the `ExecOwned` probe follows the same rule (failing before:
    /// two drops by DIFFERENT rts set `legacy_exec`).
    #[test]
    fn exec_owned_probe_downgrades_only_for_the_same_rt() {
        let not_found = || {
            Some(Response::Error {
                code: ErrorCode::NotFound,
                message: "no such exec".into(),
            })
        };
        // Killed once: the successor answers.
        let (sock, srv) = scripted_rt("exec-killed", vec![(1, 100), (2, 200)], move |n, _| {
            if n == 0 { None } else { not_found() }
        });
        let mut client = Client::connect(&sock).unwrap();
        client.probe_exec_owned().unwrap();
        assert!(client.exec_owned_confirmed && !client.legacy_exec);
        drop(client);
        srv.join().unwrap();
        // Two drops by different rts: undecided, never legacy.
        let (sock, srv) = scripted_rt("exec-twice", vec![(1, 100), (2, 200), (3, 300)], |_, _| {
            None
        });
        let mut client = Client::connect(&sock).unwrap();
        assert!(client.probe_exec_owned().is_err());
        assert!(!client.legacy_exec, "never downgraded on a changed rt");
        drop(client);
        srv.join().unwrap();
        // Two drops by the same rt: it predates `ExecOwned`.
        let (sock, srv) = scripted_rt("exec-old", vec![(1, 100), (1, 100), (1, 100)], |_, _| None);
        let mut client = Client::connect(&sock).unwrap();
        client.probe_exec_owned().unwrap();
        assert!(client.legacy_exec);
        drop(client);
        srv.join().unwrap();
    }

    #[test]
    fn release_idle_buffers_drops_oversized_frame_buffers() {
        // The receive buffer grows to fit the datagram, so send a list larger
        // than the idle limit instead of relying on a MAX_FRAME allocation.
        const SANDBOXES: usize = 256;
        let (sock, srv) = scripted_rt("idle-bufs", vec![(1, 100)], |_, req| match req {
            Request::ListSandboxesV2 => Some(Response::SandboxesV2 {
                list: vec![userns_sandbox(); SANDBOXES],
                more: false,
            }),
            _ => None,
        });
        let mut client = Client::connect(&sock).unwrap();
        assert_eq!(client.list_sandboxes().unwrap().len(), SANDBOXES);
        assert!(client.buf.len() > IDLE_BUF_CAP);
        client.scratch.resize(64 * 1024, 0);
        assert!(client.scratch.capacity() > IDLE_BUF_CAP);

        client.release_idle_buffers();
        assert_eq!(client.buf.capacity(), 0);
        assert_eq!(client.scratch.capacity(), 0);

        // Small reusable buffers (<= IDLE_BUF_CAP) are cleared without dropping.
        client.buf.reserve(1024);
        client.buf.extend_from_slice(&[1, 2, 3]);
        client.release_idle_buffers();
        assert!(client.buf.is_empty());
        assert!(client.buf.capacity() >= 1024);

        drop(client);
        srv.join().unwrap();
    }
}
