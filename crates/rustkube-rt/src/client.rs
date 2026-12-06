//! Typed blocking client for the rt API (what the kubelet's CRI shim links).
//!
//! One connection, strictly request/response, with pushed events buffered in order
//! while a response is awaited. `Error` responses become `io::Error`s whose kind
//! mirrors the [`ErrorCode`] (`NotFound`, `AlreadyExists`, …) and whose message
//! starts with the code name.

use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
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
    next_id: u32,
    buf: Vec<u8>,
    scratch: Vec<u8>,
    events: VecDeque<Event>,
    /// Negotiated wire protocol version ([`api::API_VERSION_V1`] or [`api::API_VERSION_V2`]).
    proto: u8,
    /// Whether [`Self::version`] has been exchanged with the peer on this connection.
    negotiated: bool,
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
        let c = Self {
            fd,
            next_id: 1,
            buf: Vec::new(),
            scratch: Vec::new(),
            events: VecDeque::new(),
            proto: api::API_VERSION_V1,
            negotiated: false,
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

    /// Receive timeout (`None` = block forever).
    ///
    /// # Errors
    /// `setsockopt` failure.
    pub fn set_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        rustix::net::sockopt::set_socket_timeout(&self.fd, rustix::net::sockopt::Timeout::Recv, t)?;
        Ok(())
    }

    fn send(&mut self, req: Request) -> io::Result<u32> {
        // Always send `Request::Version` at protocol v1 so both v1 and v2 servers accept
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
        transport::send_frame(&self.fd, &self.scratch, &[])?;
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
            } => {
                self.proto = api.clamp(api::API_VERSION_V1, api::API_VERSION);
                self.negotiated = true;
                Ok(VersionInfo {
                    api,
                    anchor_proto,
                    generation,
                    pid,
                    exit_info,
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
        self.ensure_negotiated()?;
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
    use crate::api::{
        API_VERSION_V1, API_VERSION_V2, ContainerState, ExitInfo, ExitReason, ExitVia, SandboxState,
    };
    use crate::server::Conn;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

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
            next_id: 1,
            buf: Vec::new(),
            scratch: Vec::new(),
            events: VecDeque::new(),
            proto: API_VERSION_V1,
            negotiated: false,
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
}
