//! Typed blocking client for the rt API (what the kubelet's CRI shim links).
//!
//! One connection, strictly request/response, with pushed events buffered in order
//! while a response is awaited. `Error` responses become `io::Error`s whose kind
//! mirrors the [`ErrorCode`] (`NotFound`, `AlreadyExists`, …) and whose message
//! starts with the code name.

use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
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
}

/// An `Attach` answer: the container's streams from now on.
#[derive(Debug)]
pub struct AttachStreams {
    /// Write end of the container's stdin pipe (`Some` iff stdin was requested
    /// and the container was created with `stdin: true` and its stdin is still
    /// open).
    pub stdin: Option<OwnedFd>,
    /// Read end of the stdout pipe (both streams, merged, from an rt predating
    /// the split: then [`Self::stderr`] is `None`).
    pub stdout: OwnedFd,
    /// Read end of the stderr pipe (`None` when talking to an older rt that
    /// supports only the legacy 1-FD merged `Attach`).
    pub stderr: Option<OwnedFd>,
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
}

impl ExecSession {
    /// Waits up to `timeout` for exit; Kubernetes exit code via `PIDFD_INFO_EXIT`
    /// (`None` on timeout, or on `< 6.15` kernels where no status is published).
    #[must_use]
    pub fn wait(&self, timeout: Duration) -> Option<i32> {
        if !wait_readable(&self.pidfd, timeout) {
            return None;
        }
        for _ in 0..200 {
            if let IoctlOutcome::Exit(raw) = exitinfo::query_exit(&self.pidfd) {
                return Some(WaitStatus::from_raw(raw).k8s_exit_code());
            }
            crate::util::pause(Duration::from_millis(10));
        }
        None
    }
}

#[cold]
#[inline(never)]
fn api_error(code: ErrorCode, message: &str) -> io::Error {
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
    io::Error::new(kind, format!("{code}: {message}"))
}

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

/// API client.
#[derive(Debug)]
pub struct Client {
    fd: OwnedFd,
    path: Option<PathBuf>,
    connect_timeout: Duration,
    recv_timeout: Option<Duration>,
    next_id: u32,
    buf: Vec<u8>,
    scratch: Vec<u8>,
    events: VecDeque<Event>,
    subscribed: bool,
    legacy_attach: bool,
    legacy_exec: bool,
    exec_owned_confirmed: bool,
    /// `ResyncRequired{oldest, head}` pushed on the event stream.
    pub resync: Option<(u64, u64)>,
}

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
            next_id: 1,
            buf: Vec::new(),
            scratch: Vec::new(),
            events: VecDeque::new(),
            subscribed: false,
            legacy_attach: false,
            legacy_exec: false,
            exec_owned_confirmed: false,
            resync: None,
        };
        c.set_timeout(Some(Duration::from_secs(10)))?;
        Ok(c)
    }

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
        let req_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        if !api::encode_frame(&mut self.scratch, &Frame::Request { req_id, req }) {
            // Never send a clamped (silently altered) or oversized request.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request exceeds MAX_FRAME",
            ));
        }
        transport::send_frame(&self.fd, &self.scratch, &[])?;
        Ok(req_id)
    }

    fn recv(&mut self) -> io::Result<(Frame, Vec<OwnedFd>)> {
        let (n, fds) = transport::recv_frame(&self.fd, &mut self.buf)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "rt closed the connection")
        })?;
        let frame = api::decode_frame(self.buf.get(..n).unwrap_or_default())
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

    /// `Version`.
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
            } => Ok(VersionInfo {
                api,
                anchor_proto,
                generation,
                pid,
                exit_info,
            }),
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

    /// `CreateContainer`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn create_container(&mut self, spec: ContainerSpec) -> io::Result<()> {
        self.call_ok(Request::CreateContainer(Box::new(spec)))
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

    /// `ContainerStatus`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn container_status(&mut self, id: ContainerId) -> io::Result<ContainerStatus> {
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

    /// `ListSandboxes` (all chunks).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn list_sandboxes(&mut self) -> io::Result<Vec<SandboxStatus>> {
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

    /// `Snapshot`: `(sandboxes, containers, head_seq)`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn snapshot(&mut self) -> io::Result<(Vec<SandboxStatus>, Vec<ContainerStatus>, u64)> {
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
    /// kills any process whose reply was lost; falls back transparently to
    /// legacy [`Request::Exec`] against an older rt).
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn exec(
        &mut self,
        id: ContainerId,
        argv: Vec<String>,
        tty: bool,
    ) -> io::Result<ExecSession> {
        if !self.legacy_exec {
            let req_id = self.send(Request::ExecOwned {
                id,
                argv: argv.clone(),
                tty,
            })?;
            match self.response(req_id) {
                Ok((Response::Exec { pid, .. }, fds)) => {
                    self.exec_owned_confirmed = true;
                    let mut it = fds.into_iter();
                    let pidfd = it
                        .next()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no pidfd"))?;
                    if let Err(e) = self.call_ok(Request::ExecAck {
                        exec_req_id: req_id,
                    }) {
                        let _ = rustix::process::pidfd_send_signal(
                            &pidfd,
                            rustix::process::Signal::KILL,
                        );
                        return Err(e);
                    }
                    return Ok(ExecSession {
                        pid,
                        pidfd,
                        stdio: it.collect(),
                    });
                }
                Ok((other, _)) => return Err(unexpected(&other)),
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                    self.legacy_exec = true;
                }
                Err(e)
                    if !self.exec_owned_confirmed
                        && !self.subscribed
                        && is_peer_drop(&e)
                        && self.reconnect().is_ok() =>
                {
                    self.legacy_exec = true;
                }
                Err(e) => return Err(e),
            }
        }
        let req_id = self.send(Request::Exec { id, argv, tty })?;
        match self.response(req_id)? {
            (Response::Exec { pid, .. }, fds) => {
                let mut it = fds.into_iter();
                let pidfd = it
                    .next()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no pidfd"))?;
                Ok(ExecSession {
                    pid,
                    pidfd,
                    stdio: it.collect(),
                })
            }
            (other, _) => Err(unexpected(&other)),
        }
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
            let req_id = self.send(Request::AttachStreams { id, stdin })?;
            match self.response(req_id) {
                Ok((Response::Attach { has_stdin }, fds)) => {
                    let mut it = fds.into_iter();
                    let stdout = it.next().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "no stdout fd")
                    })?;
                    let stderr = it.next().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "no stderr fd")
                    })?;
                    let stdin_fd = if has_stdin {
                        Some(it.next().ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "no stdin fd")
                        })?)
                    } else {
                        None
                    };
                    return Ok(AttachStreams {
                        stdin: stdin_fd,
                        stdout,
                        stderr: Some(stderr),
                    });
                }
                Ok((other, _)) => return Err(unexpected(&other)),
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                    self.legacy_attach = true;
                }
                Err(e) if !self.subscribed && is_peer_drop(&e) && self.reconnect().is_ok() => {
                    self.legacy_attach = true;
                }
                Err(e) => return Err(e),
            }
        }
        let merged = self.attach_legacy(id)?;
        Ok(AttachStreams {
            stdin: None,
            stdout: merged,
            stderr: None,
        })
    }

    /// Legacy single-FD merged `Attach` (`Request::Attach(id)`): receives one
    /// pipe read end carrying both stdout and stderr.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn attach_legacy(&mut self, id: ContainerId) -> io::Result<OwnedFd> {
        let req_id = self.send(Request::Attach(id))?;
        match self.response(req_id)? {
            (Response::Ok, fds) => fds
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no fd")),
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
