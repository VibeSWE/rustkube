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
use std::sync::atomic::{AtomicU64, Ordering};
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

/// API client.
#[derive(Debug)]
pub struct Client {
    fd: OwnedFd,
    path: PathBuf,
    recv_timeout_ms: AtomicU64,
    sandbox_v2: Option<bool>,
    next_id: u32,
    buf: Vec<u8>,
    scratch: Vec<u8>,
    events: VecDeque<Event>,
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
        let c = Self {
            fd,
            path: path.to_path_buf(),
            recv_timeout_ms: AtomicU64::new(10_000),
            sandbox_v2: None,
            next_id: 1,
            buf: Vec::new(),
            scratch: Vec::new(),
            events: VecDeque::new(),
            resync: None,
        };
        c.set_timeout(Some(Duration::from_secs(10)))?;
        Ok(c)
    }

    /// Receive timeout (`None` = block forever).
    ///
    /// # Errors
    /// `setsockopt` failure.
    pub fn set_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        let encoded = t.map_or(u64::MAX, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX - 1)
        });
        self.recv_timeout_ms.store(encoded, Ordering::Relaxed);
        rustix::net::sockopt::set_socket_timeout(&self.fd, rustix::net::sockopt::Timeout::Recv, t)?;
        Ok(())
    }

    fn reconnect(&mut self) -> io::Result<()> {
        let fd = transport::connect_timeout(&self.path, transport::CONNECT_TIMEOUT)?;
        rustix::net::sockopt::set_socket_timeout(
            &fd,
            rustix::net::sockopt::Timeout::Send,
            Some(Duration::from_secs(10)),
        )?;
        let recv_t = match self.recv_timeout_ms.load(Ordering::Relaxed) {
            u64::MAX => None,
            ms => Some(Duration::from_millis(ms)),
        };
        rustix::net::sockopt::set_socket_timeout(&fd, rustix::net::sockopt::Timeout::Recv, recv_t)?;
        self.fd = fd;
        self.events.clear();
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
                resource_update,
            } => Ok(VersionInfo {
                api,
                anchor_proto,
                generation,
                pid,
                exit_info,
                resource_update,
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
                    if e.kind() != io::ErrorKind::Unsupported {
                        self.reconnect()?;
                    }
                    self.sandbox_v2 = Some(false);
                }
                Err(e) => return Err(e),
            }
        }
        self.list_sandboxes_v1()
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
        if self.sandbox_v2 != Some(false) {
            match self.snapshot_v2_inner() {
                Ok(out) => {
                    self.sandbox_v2 = Some(true);
                    return Ok(out);
                }
                Err(e) if self.sandbox_v2.is_none() && is_v2_fallback_err(&e) => {
                    if e.kind() != io::ErrorKind::Unsupported {
                        self.reconnect()?;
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
            Response::Subscribed { head_seq, .. } => Ok(head_seq),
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

    /// `Exec`.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn exec(
        &mut self,
        id: ContainerId,
        argv: Vec<String>,
        tty: bool,
    ) -> io::Result<ExecSession> {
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

    /// `Attach`: read end of a pipe carrying the container's raw output.
    ///
    /// # Errors
    /// See [`Self::call`].
    pub fn attach(&mut self, id: ContainerId) -> io::Result<OwnedFd> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::SandboxState;
    use rustix::net::{
        AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
    };

    #[test]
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
                user_ns: None,
            },
            state: SandboxState::Ready,
            created_ns: 777,
        };
        let sb_for_srv = expected_sb.clone();

        // Simulate an OLD pre-userns runtime: closes the connection on any
        // unknown request op (ListSandboxesV2 / SnapshotV2), and replies with
        // pure v1 frames for Request::ListSandboxes (5) and Request::Snapshot (14).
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
                        // Old server drops connection on unknown v2 ops (19, 20).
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
}
