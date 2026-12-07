//! Kubelet ↔ `rustkube-rt` control API: types and the versioned binary frame codec.
//!
//! Transport: `AF_UNIX` `SOCK_SEQPACKET` at `<run_dir>/rt.sock` (directory `0700`,
//! peers authenticated by `SO_PEERCRED` uid). One frame per datagram, at most
//! [`MAX_FRAME`] bytes, fds (exec stdio / pidfd) attached with `SCM_RIGHTS`.
//!
//! Frame: `[0..3] b"RKR"`, `[3]` [`API_VERSION`], `[4]` kind (1 request, 2 response,
//! 3 event), `[5..9]` `req_id` (LE; 0 for events), then the body. Responses echo the
//! request's `req_id`; list-style answers may span several response frames
//! (`more = true` until the last). Events are pushed only on connections that sent
//! [`Request::SubscribeEvents`], strictly in `seq` order.
//!
//! Decoding is total: arbitrary bytes yield `Err`, never a panic or an unbounded
//! allocation (proptest-covered in this module).

use std::fmt;

use crate::codec::{DecodeError, Reader, Writer};
use crate::ids::{ContainerId, PodUid};

/// Frame magic.
pub const FRAME_MAGIC: [u8; 3] = *b"RKR";
/// Wire protocol version 1 (original status layout, without `logs_drained`).
pub const API_VERSION_V1: u8 = 1;
/// Wire protocol version 2 (appends `logs_drained` to `ContainerStatus` in
/// `Status`, `Containers`, and `SnapshotChunk` responses).
pub const API_VERSION_V2: u8 = 2;
/// Highest API version supported by this build.
pub const API_VERSION: u8 = API_VERSION_V2;
/// Max frame size (header + body).
pub const MAX_FRAME: usize = 128 * 1024;
/// Header size.
pub const HEADER_LEN: usize = 9;
/// Max fds attached to one API frame (`Exec`: pidfd, stdin, stdout, stderr).
pub const MAX_API_FDS: usize = 4;

const _: () = assert!(core::mem::size_of::<Event>() <= 128);
const _: () = assert!(core::mem::size_of::<Request>() <= 128);
const _: () = assert!(core::mem::size_of::<Response>() <= 128);

/// Frame kind byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FrameKind {
    /// client → rt.
    Request = 1,
    /// rt → client.
    Response = 2,
    /// rt → subscribed client.
    Event = 3,
}

/// API error code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ErrorCode {
    /// Malformed or invalid request field.
    InvalidArgument = 1,
    /// Unknown sandbox/container.
    NotFound = 2,
    /// Id already in use.
    AlreadyExists = 3,
    /// Wrong lifecycle state for this operation.
    FailedPrecondition = 4,
    /// Anchor table / fd limits exhausted.
    ResourceExhausted = 5,
    /// Not supported by this runtime build.
    Unsupported = 6,
    /// Internal failure (launch, I/O).
    Internal = 7,
    /// Transiently unavailable; retry later (e.g. the previous incarnation's pod
    /// cgroup is still being cleaned up).
    Unavailable = 8,
}

impl ErrorCode {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::InvalidArgument,
            2 => Self::NotFound,
            3 => Self::AlreadyExists,
            4 => Self::FailedPrecondition,
            5 => Self::ResourceExhausted,
            6 => Self::Unsupported,
            7 => Self::Internal,
            8 => Self::Unavailable,
            _ => return None,
        })
    }
}

/// Pod sandbox spec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxSpec {
    /// Pod UID (sandbox key).
    pub pod_uid: PodUid,
    /// Pod name (informational).
    pub name: String,
    /// Pod namespace (informational).
    pub namespace: String,
    /// UTS hostname of the pod.
    pub hostname: String,
    /// `spec.shareProcessNamespace`: needs a resident pid-namespace reaper (pause);
    /// rejected with [`ErrorCode::Unsupported`] by this build.
    pub share_pid: bool,
    /// `spec.hostNetwork`: the sandbox creates **no** network namespace —
    /// its containers stay in the host network namespace (no `net` pin is
    /// created, joined or unpinned). IPC / UTS stay private to the sandbox
    /// (the UTS hostname is the node's, like upstream), and every container
    /// still gets its own pid / mount / cgroup namespaces.
    ///
    /// Wire: bit 1 of the flags byte that used to be the bare `share_pid`
    /// bool ([`SANDBOX_FLAG_HOST_NETWORK`]), so an older `rustkube-rt`
    /// rejects a host-network request as malformed (fail closed) instead of
    /// silently creating a pod network namespace, and every pre-existing
    /// journal record decodes unchanged (`host_network: false`).
    pub host_network: bool,
}

/// [`SandboxSpec`] flags byte: `spec.shareProcessNamespace`.
pub const SANDBOX_FLAG_SHARE_PID: u8 = 1 << 0;
/// [`SandboxSpec`] flags byte: `spec.hostNetwork`.
pub const SANDBOX_FLAG_HOST_NETWORK: u8 = 1 << 1;
const SANDBOX_FLAG_MASK: u8 = SANDBOX_FLAG_SHARE_PID | SANDBOX_FLAG_HOST_NETWORK;

/// Bind mount applied inside a container's mount namespace before `pivot_root`.
///
/// This is a **confinement contract**, never a bare host path: the launcher
/// re-opens the source strictly descriptor-relative at launch time (also for
/// launches pending across an rt restart):
///
/// 1. `source_root` must lie strictly below rt's `--volume-root` (the
///    kubelet's pod-volumes directory); it is opened from a pinned
///    `--volume-root` fd with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
///    RESOLVE_NO_MAGICLINKS)`, so no component may be a symlink.
/// 2. If `root_identity` is set, the opened root must be exactly that
///    `(st_dev, st_ino)` (the inode the kubelet pinned at volume setup).
/// 3. `sub_path` (strictly relative, no `..`) is opened beneath the root fd
///    with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` — or, only when
///    `subpath_symlinks_beneath` is set (kubelet-owned atomic-writer volumes
///    such as ConfigMap/Secret whose `..data` symlinks no container can
///    write), `RESOLVE_BENEATH` alone, which still fails any escape with
///    `EXDEV`.
/// 4. The resulting `O_PATH` fd stays open and is cloned with
///    `open_tree(OPEN_TREE_CLONE)` + `move_mount` onto a destination fd
///    resolved with `RESOLVE_IN_ROOT` under the container rootfs fd.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MountSpec {
    /// Absolute volume root on the host, strictly below rt's `--volume-root`.
    pub source_root: String,
    /// Relative path beneath `source_root` (empty = the root itself).
    pub sub_path: String,
    /// Absolute destination path inside the container rootfs (never `/`).
    pub container_path: String,
    /// Remount the bind target read-only (`MS_BIND | MS_REMOUNT | MS_RDONLY`,
    /// inherited `nosuid`/`nodev`/`noexec` preserved), always enforced on
    /// the pinned mount itself (also under `/dev` and `/proc`).
    pub read_only: bool,
    /// `sub_path` may traverse symlinks that stay beneath `source_root`
    /// (kubelet-owned atomic-writer volumes only).
    pub subpath_symlinks_beneath: bool,
    /// Expected `(st_dev, st_ino)` of `source_root`. **Required** for every
    /// launch: `None` only survives decoding of `127db85` journal/snapshot
    /// records ([`dec_mounts_legacy`]) and is refused at create and start.
    pub root_identity: Option<(u64, u64)>,
}

impl MountSpec {
    /// `true` for a path-only grant decoded from a pre-confinement (`127db85`)
    /// record: it carries no pinned `root_identity` and must be freshly
    /// authorized by the kubelet (recreate the container) before any launch.
    #[must_use]
    pub fn is_legacy_unpinned(&self) -> bool {
        self.root_identity.is_none()
    }
}

/// Container spec (OCI-process subset the launcher applies).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ContainerSpec {
    /// Container id (kubelet-chosen, validated path component).
    pub id: Option<ContainerId>,
    /// Owning pod.
    pub pod_uid: Option<PodUid>,
    /// Container name.
    pub name: String,
    /// `argv` (non-empty).
    pub argv: Vec<String>,
    /// Environment as `KEY=VALUE` (the container sees exactly these + default `PATH`).
    pub env: Vec<String>,
    /// Working directory inside the container (`""` = `/`).
    pub working_dir: String,
    /// Absolute rootfs path (`""` = host-binary mode: host filesystem, private mounts).
    pub rootfs: String,
    /// Remount the root read-only.
    pub readonly_rootfs: bool,
    /// Process uid.
    pub uid: u32,
    /// Process gid.
    pub gid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
    /// `PR_SET_NO_NEW_PRIVS`.
    pub no_new_privs: bool,
    /// Capability bitmask (bit n = `CAP_n`) kept in bounding/permitted/effective (and
    /// ambient for non-root); every other capability is dropped from the bounding set.
    pub capabilities: u64,
    /// cgroup `memory.max` in bytes (0 = unlimited).
    pub memory_max: u64,
    /// cgroup `pids.max` (0 = unlimited).
    pub pids_max: u32,
    /// cgroup `cpu.max` quota µs (0 = unlimited).
    pub cpu_quota_us: u32,
    /// cgroup `cpu.max` period µs (0 = kernel default 100000).
    pub cpu_period_us: u32,
    /// Absolute CRI log path, strictly below rt's `--log-root`.
    pub log_path: String,
    /// Host-to-container bind mounts (applied only in `--isolation full` with a rootfs).
    pub mounts: Vec<MountSpec>,
    /// Keep container stdin open via a pipe (otherwise `/dev/null`).
    pub stdin: bool,
    /// Close container stdin after the first attach session disconnects (effective with `stdin`).
    pub stdin_once: bool,
    /// Run the payload on a pseudo-terminal: its stdin/stdout/stderr are the
    /// pty slave, its controlling terminal is set, rt reads (and logs) the
    /// master as `stdout`, and attach hands out a master dup for input and
    /// `TIOCSWINSZ` resize (upstream `tty: true`).
    pub tty: bool,
}

/// Container lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ContainerState {
    /// Created, not started.
    Created = 1,
    /// Running (pid valid).
    Running = 2,
    /// Exited ([`ExitInfo`] valid).
    Exited = 3,
}

/// Kubernetes termination reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ExitReason {
    /// Exit code 0.
    Completed = 1,
    /// Non-zero exit or signal.
    Error = 2,
    /// The kernel OOM killer fired in the container's cgroup leaf
    /// (`memory.events.local` `oom_kill > 0`).
    OomKilled = 3,
    /// Status unrecoverable (`ContainerStatusUnknown`, exit 137).
    Unknown = 4,
}

impl ExitReason {
    /// Kubernetes `reason` string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "Completed",
            Self::Error => "Error",
            Self::OomKilled => "OOMKilled",
            Self::Unknown => "ContainerStatusUnknown",
        }
    }
}

/// Where an exit status came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ExitVia {
    /// `PIDFD_GET_INFO` + `PIDFD_INFO_EXIT` (Linux 6.15+).
    PidfdInfoExit = 1,
    /// Status recorded by the anchor's `waitpid` (`< 6.15` fallback).
    AnchorWaitid = 2,
    /// Unrecoverable.
    Unknown = 3,
    /// Synthesized by rt (stopped before start, or lost with the anchor).
    Synthesized = 4,
}

impl ExitVia {
    /// Stable token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PidfdInfoExit => "PIDFD_INFO_EXIT",
            Self::AnchorWaitid => "anchor-waitid",
            Self::Unknown => "unknown",
            Self::Synthesized => "synthesized",
        }
    }
}

/// Terminal status of a container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExitInfo {
    /// Kubernetes `exitCode` (`code`, or `128 + signal`).
    pub code: i32,
    /// Terminating signal (0 if the process exited normally).
    pub signal: i32,
    /// Termination reason.
    pub reason: ExitReason,
    /// Provenance of the status.
    pub via: ExitVia,
    /// `memory.events.local` `oom_kill` counter of the leaf at exit.
    pub oom_kills: u64,
    /// Wall-clock exit observation time (ns since epoch).
    pub finished_ns: u64,
}

/// Container status as reported to the kubelet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerStatus {
    /// Container id.
    pub id: ContainerId,
    /// Owning pod.
    pub pod_uid: PodUid,
    /// Container name.
    pub name: String,
    /// State.
    pub state: ContainerState,
    /// pid in rt's pid namespace (0 unless started).
    pub pid: i32,
    /// Creation time (ns since epoch).
    pub created_ns: u64,
    /// Start time (0 unless started).
    pub started_ns: u64,
    /// Exit info once exited.
    pub exit: Option<ExitInfo>,
    /// CRI log path.
    pub log_path: String,
    /// A CRI log append failed (in this or a previous rt generation).
    pub log_incomplete: bool,
    /// Log-drain state of the container:
    /// - `Some(true)`: the container has exited **and** both stdout/stderr pipes have
    ///   reached EOF and been flushed to the CRI log file.
    /// - `Some(false)`: still running, or exited with output pipes still draining.
    /// - `None`: decoded from a protocol v1 peer (which does not transmit drain state),
    ///   so callers MUST NOT assume pipes have finished draining.
    pub logs_drained: Option<bool>,
}

/// Sandbox state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SandboxState {
    /// Namespaces pinned, containers may be created.
    Ready = 1,
    /// Stopped (all containers exited).
    NotReady = 2,
}

/// Sandbox status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxStatus {
    /// Spec.
    pub spec: SandboxSpec,
    /// State.
    pub state: SandboxState,
    /// Creation time (ns since epoch).
    pub created_ns: u64,
}

/// Lifecycle event payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventKind {
    /// Sandbox namespaces pinned.
    SandboxCreated(Box<SandboxSpec>),
    /// All containers of the sandbox stopped.
    SandboxStopped(PodUid),
    /// Sandbox namespaces and directories torn down.
    SandboxRemoved(PodUid),
    /// Container created (carries the full spec: the journal is event-sourced).
    ContainerCreated(Box<ContainerSpec>),
    /// Container process committed to the anchor.
    ContainerStarted {
        /// Id.
        id: ContainerId,
        /// pid.
        pid: i32,
    },
    /// Container exited.
    ContainerExited {
        /// Id.
        id: ContainerId,
        /// Exit info.
        exit: ExitInfo,
    },
    /// Container removed.
    ContainerRemoved(ContainerId),
    /// The container's CRI log lost data (a failed append). Durable: a finalized
    /// container never reverts to `log_incomplete = false` after an rt restart.
    ContainerLogIncomplete(ContainerId),
}

/// One sequence-numbered lifecycle event (`seq` is gap-free and monotonic across rt
/// restarts: it is recovered from the durable journal).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    /// Sequence number (first event = 1).
    pub seq: u64,
    /// Wall-clock time (ns since epoch).
    pub ts_ns: u64,
    /// Payload.
    pub kind: EventKind,
}

/// Client request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    /// Runtime version/feature probe.
    Version,
    /// Create + pin a pod sandbox.
    CreateSandbox(Box<SandboxSpec>),
    /// Stop every container of a pod (TERM → grace → `cgroup.kill`); answered once all
    /// exited.
    StopSandbox {
        /// Pod.
        pod_uid: PodUid,
        /// Grace period (ms).
        grace_ms: u32,
    },
    /// Remove a stopped sandbox (and its non-running containers).
    RemoveSandbox(PodUid),
    /// List sandboxes.
    ListSandboxes,
    /// Create a container record (does not start it).
    CreateContainer(Box<ContainerSpec>),
    /// Start a created container.
    StartContainer(ContainerId),
    /// Stop a container (TERM → grace → `cgroup.kill`); answered once it exited.
    StopContainer {
        /// Id.
        id: ContainerId,
        /// Grace period (ms).
        grace_ms: u32,
    },
    /// Remove a non-running container.
    RemoveContainer(ContainerId),
    /// List containers (optionally of one pod).
    ListContainers(Option<PodUid>),
    /// One container's status.
    ContainerStatus(ContainerId),
    /// Run a process inside a running container (`setns`); the reply carries
    /// `SCM_RIGHTS[pidfd, stdin_w, stdout_r, stderr_r]` (or `[pidfd, pty_master]`).
    Exec {
        /// Target container.
        id: ContainerId,
        /// argv.
        argv: Vec<String>,
        /// Allocate a pty.
        tty: bool,
    },
    /// Subscribe to events with `seq > from_seq` (replay + live).
    SubscribeEvents {
        /// Last seq the client has seen (0 = from the beginning of the journal).
        from_seq: u64,
    },
    /// Full state snapshot + current head seq (reconnect resync).
    Snapshot,
    /// Re-`execve` rt in place (zero-downtime upgrade; containers untouched).
    Reexec,
    /// Legacy attach to a running container's output: answered with `Ok` +
    /// `SCM_RIGHTS[merged_r]` (1 pipe carrying both stdout and stderr). Preserved
    /// so older single-FD clients never lose stderr when talking to an upgraded rt.
    Attach(ContainerId),
    /// Split-stream attach to a running container: answered with
    /// [`Response::Attach`] + `SCM_RIGHTS[stdout_r, stderr_r]` (or
    /// `[stdout_r, stderr_r, stdin_w]` when `stdin` was requested and the
    /// container has an open stdin pipe).
    AttachStreams {
        /// Target container.
        id: ContainerId,
        /// Request the container's stdin write end (`stdin: true` containers).
        stdin: bool,
    },
    /// Run a process inside a running container (`setns`) with explicit handoff
    /// ownership: rt retains a `SIGKILL` guard on the exec'd `pidfd` until the
    /// client acknowledges receipt via [`Request::ExecAck`], killing the process
    /// immediately if the reply fails, the connection drops, or the ack times out.
    ExecOwned {
        /// Target container.
        id: ContainerId,
        /// argv.
        argv: Vec<String>,
        /// Allocate a pty.
        tty: bool,
    },
    /// Client acknowledgement that it received the fds for an earlier
    /// [`Request::ExecOwned`] (`exec_req_id`) and took over kill ownership;
    /// answered with `Response::Ok`, or `Error{NotFound}` when no such
    /// exec is still awaiting its ack (unknown token, or the ack deadline
    /// already passed and rt killed the process) — never a false `Ok` for
    /// a process rt already killed. `exec_req_id: 0` (never a request id)
    /// is the client's side-effect-free capability probe.
    ExecAck {
        /// Request id of the acknowledged [`Request::ExecOwned`].
        exec_req_id: u32,
    },
}

/// rt response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    /// Success without payload.
    Ok,
    /// Failure.
    Error {
        /// Code.
        code: ErrorCode,
        /// Message.
        message: String,
    },
    /// [`Request::Version`] answer.
    Version {
        /// API version.
        api: u8,
        /// Anchor protocol version.
        anchor_proto: u8,
        /// rt generation.
        generation: u32,
        /// rt pid.
        pid: i32,
        /// Effective exit-info support token.
        exit_info: String,
    },
    /// Sandbox list chunk.
    Sandboxes {
        /// Items.
        list: Vec<SandboxStatus>,
        /// More chunks follow.
        more: bool,
    },
    /// Container list chunk.
    Containers {
        /// Items.
        list: Vec<ContainerStatus>,
        /// More chunks follow.
        more: bool,
    },
    /// One container's status.
    Status(Box<ContainerStatus>),
    /// Exec started (fds attached).
    Exec {
        /// pid of the exec'd process.
        pid: i32,
        /// pty mode (`[pidfd, master]`) vs pipes (`[pidfd, stdin, stdout, stderr]`).
        tty: bool,
    },
    /// Subscription active; replay of `(from_seq, head_seq]` follows, then live events.
    Subscribed {
        /// Echo of the request.
        from_seq: u64,
        /// Current head.
        head_seq: u64,
    },
    /// `from_seq` predates the journal's replay window (or the client fell too far
    /// behind): take a [`Request::Snapshot`] and resubscribe from its `head_seq`.
    ResyncRequired {
        /// Oldest replayable seq.
        oldest_seq: u64,
        /// Current head.
        head_seq: u64,
    },
    /// Snapshot chunk.
    SnapshotChunk {
        /// Sandboxes in this chunk.
        sandboxes: Vec<SandboxStatus>,
        /// Containers in this chunk.
        containers: Vec<ContainerStatus>,
    },
    /// Snapshot complete; subscribe with `from_seq = head_seq`.
    SnapshotEnd {
        /// Head seq at snapshot time.
        head_seq: u64,
    },
    /// Split-stream [`Request::AttachStreams`] answer: carries
    /// `SCM_RIGHTS[stdout_r, stderr_r]` (plus `stdin_w` as FD 2 iff `has_stdin`).
    /// For a `tty: true` container FD 2 is always a dup of the pty master
    /// (resize via `TIOCSWINSZ`; input only when `has_stdin`), and `stderr_r`
    /// is at EOF (the payload's stderr is the terminal).
    ///
    /// Wire: one flags byte (`bit0` = `has_stdin`, `bit1` = `tty`), so the
    /// non-tty answers stay byte-identical to the original `bool`.
    Attach {
        /// Whether the client may write the container's stdin (FD 2: the
        /// stdin pipe write end, or for `tty` the pty master).
        has_stdin: bool,
        /// The container runs on a pty; FD 2 is its master.
        tty: bool,
    },
}

/// A decoded frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame {
    /// Request.
    Request {
        /// Request id.
        req_id: u32,
        /// Body.
        req: Request,
    },
    /// Response.
    Response {
        /// Request id echoed.
        req_id: u32,
        /// Body.
        resp: Response,
    },
    /// Event.
    Event(Event),
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Encodes a frame into `out` (cleared first) at the highest protocol version
/// ([`API_VERSION`]). Returns `true` iff the encoding is exact (no string/list was
/// clamped) **and** fits [`MAX_FRAME`], i.e. the peer decodes precisely `frame`.
pub fn encode_frame(out: &mut Vec<u8>, frame: &Frame) -> bool {
    encode_frame_version(out, API_VERSION, frame)
}

/// Encodes a frame into `out` (cleared first) using wire protocol `version`
/// ([`API_VERSION_V1`] or [`API_VERSION_V2`]). Returns `false` if `version` is
/// unsupported, any field was clamped, or the encoded frame exceeds [`MAX_FRAME`].
pub fn encode_frame_version(out: &mut Vec<u8>, version: u8, frame: &Frame) -> bool {
    out.clear();
    if version != API_VERSION_V1 && version != API_VERSION_V2 {
        return false;
    }
    let (kind, req_id) = match frame {
        Frame::Request { req_id, .. } => (FrameKind::Request, *req_id),
        Frame::Response { req_id, .. } => (FrameKind::Response, *req_id),
        Frame::Event(_) => (FrameKind::Event, 0),
    };
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(version);
    out.push(kind as u8);
    out.extend_from_slice(&req_id.to_le_bytes());
    let mut w = Writer::new(out);
    match frame {
        Frame::Request { req, .. } => enc_request(&mut w, req),
        Frame::Response { resp, .. } => enc_response(&mut w, resp, version),
        Frame::Event(ev) => enc_event(&mut w, ev),
    }
    let exact = !w.overflowed();
    exact && out.len() <= MAX_FRAME
}

fn enc_id(w: &mut Writer<'_>, id: &ContainerId) {
    w.str(id.as_str());
}

fn enc_pod(w: &mut Writer<'_>, p: &PodUid) {
    w.str(p.as_str());
}

fn enc_strs(w: &mut Writer<'_>, v: &[String]) {
    let n = w.len(v.len());
    for s in v.iter().take(n) {
        w.str(s);
    }
}

fn enc_sandbox_spec(w: &mut Writer<'_>, s: &SandboxSpec) {
    enc_pod(w, &s.pod_uid);
    w.str(&s.name);
    w.str(&s.namespace);
    w.str(&s.hostname);
    let mut flags = 0u8;
    if s.share_pid {
        flags |= SANDBOX_FLAG_SHARE_PID;
    }
    if s.host_network {
        flags |= SANDBOX_FLAG_HOST_NETWORK;
    }
    w.u8(flags);
}

/// Encodes a container spec (also used by the journal): the base fields,
/// then the trailing extension in its most compact released layout
/// ([`enc_mounts_tail`] unless [`needs_spec_tail_v2`], else [`enc_spec_tail_v2`]).
pub fn enc_container_spec(w: &mut Writer<'_>, s: &ContainerSpec) {
    enc_container_spec_fields(w, s);
    if needs_spec_tail_v2(s) {
        enc_spec_tail_v2(w, s);
    } else {
        enc_mounts_tail(w, &s.mounts);
    }
}

/// P1-5: `true` for a **non-empty** mount table made only of path-only
/// grants exactly as `127db85` encoded them (no `sub_path`, no
/// `subpath_symlinks_beneath`, no `root_identity`) — i.e. what
/// [`dec_mounts_legacy`] produces. Such a table is re-encoded in that same
/// compact layout ([`enc_mounts_legacy`]), never grown into the tagged one.
#[must_use]
pub fn is_legacy_mount_table(mounts: &[MountSpec]) -> bool {
    !mounts.is_empty()
        && mounts.iter().all(|m| {
            m.root_identity.is_none() && m.sub_path.is_empty() && !m.subpath_symlinks_beneath
        })
}

/// Encodes the exact `127db85` mount table (inverse of
/// [`dec_mounts_legacy`]): an untagged `u32` count, then `(host_path,
/// container_path, read_only)` per entry.
pub fn enc_mounts_legacy(w: &mut Writer<'_>, mounts: &[MountSpec]) {
    let nm = w.len(mounts.len());
    for m in mounts.iter().take(nm) {
        w.str(&m.source_root);
        w.str(&m.container_path);
        w.bool(m.read_only);
    }
}

/// P1-5: the trailing mount table of a spec in the most compact layout a
/// released rt ever wrote for it, so re-encoding a **recovered** record
/// (replay ring, compaction) never makes it larger than it was on disk
/// and can never push it over [`MAX_FRAME`] / the journal record limit:
///
/// * no mounts — nothing at all (the `722d2ae` layout; never larger than
///   the `127db85` untagged `0` count or the tagged empty table);
/// * a path-only `127db85` table ([`is_legacy_mount_table`]) — the exact
///   legacy bytes (a tagged re-encode would add `1 + 6 N` bytes);
/// * anything else — the tagged [`MOUNTS_WIRE_V1`] table.
///
/// [`dec_mounts_tail`] decodes all three exactly.
pub fn enc_mounts_tail(w: &mut Writer<'_>, mounts: &[MountSpec]) {
    if is_legacy_mount_table(mounts) {
        enc_mounts_legacy(w, mounts);
    } else if !mounts.is_empty() {
        enc_mounts(w, mounts);
    }
}

/// Version tag of the trailing mount table (see [`dec_container_spec`]).
pub const MOUNTS_WIRE_V1: u8 = 1;
/// Version tag of the v2 container-spec tail carrying stdin flags + mounts.
pub const SPEC_TAIL_WIRE_V2: u8 = 2;
/// [`SPEC_TAIL_WIRE_V2`] flag bit: container has `stdin: true`.
const SPEC_FLAG_STDIN: u8 = 1 << 0;
/// [`SPEC_TAIL_WIRE_V2`] flag bit: container has `stdinOnce: true`.
const SPEC_FLAG_STDIN_ONCE: u8 = 1 << 1;
/// [`SPEC_TAIL_WIRE_V2`] flag bit: container has `tty: true`.
const SPEC_FLAG_TTY: u8 = 1 << 2;
const SPEC_FLAG_MASK: u8 = SPEC_FLAG_STDIN | SPEC_FLAG_STDIN_ONCE | SPEC_FLAG_TTY;

/// Whether `s` needs the [`SPEC_TAIL_WIRE_V2`] tail (any stdio flag set);
/// otherwise the most compact released mount-table layout is kept.
#[must_use]
pub fn needs_spec_tail_v2(s: &ContainerSpec) -> bool {
    s.stdin || s.stdin_once || s.tty
}

/// Decoded container-spec tail fields (mounts + optional stdin flags).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpecTail {
    /// Bind mounts.
    pub mounts: Vec<MountSpec>,
    /// Container `stdin`.
    pub stdin: bool,
    /// Container `stdinOnce`.
    pub stdin_once: bool,
    /// Container `tty`.
    pub tty: bool,
}

/// Container spec fields up to `log_path` (the pre-mount wire format, still
/// what base-format journals and requests carry).
pub fn enc_container_spec_base(w: &mut Writer<'_>, s: &ContainerSpec) {
    enc_container_spec_fields(w, s);
}

fn enc_container_spec_fields(w: &mut Writer<'_>, s: &ContainerSpec) {
    w.opt(s.id.as_ref(), enc_id);
    w.opt(s.pod_uid.as_ref(), enc_pod);
    w.str(&s.name);
    enc_strs(w, &s.argv);
    enc_strs(w, &s.env);
    w.str(&s.working_dir);
    w.str(&s.rootfs);
    w.bool(s.readonly_rootfs);
    w.u32(s.uid);
    w.u32(s.gid);
    let n = w.len(s.groups.len());
    for g in s.groups.iter().take(n) {
        w.u32(*g);
    }
    w.bool(s.no_new_privs);
    w.u64(s.capabilities);
    w.u64(s.memory_max);
    w.u32(s.pids_max);
    w.u32(s.cpu_quota_us);
    w.u32(s.cpu_period_us);
    w.str(&s.log_path);
}

/// Encodes the versioned mount table (`MOUNTS_WIRE_V1`, count, entries).
pub fn enc_mounts(w: &mut Writer<'_>, mounts: &[MountSpec]) {
    w.u8(MOUNTS_WIRE_V1);
    enc_mount_entries(w, mounts);
}

/// Encodes the v2 container-spec tail (`SPEC_TAIL_WIRE_V2`, stdin flags, mounts).
pub fn enc_spec_tail_v2(w: &mut Writer<'_>, s: &ContainerSpec) {
    let mut flags = 0u8;
    if s.stdin {
        flags |= SPEC_FLAG_STDIN;
    }
    if s.stdin_once {
        flags |= SPEC_FLAG_STDIN_ONCE;
    }
    if s.tty {
        flags |= SPEC_FLAG_TTY;
    }
    w.u8(SPEC_TAIL_WIRE_V2);
    w.u8(flags);
    enc_mount_entries(w, &s.mounts);
}

fn enc_mount_entries(w: &mut Writer<'_>, mounts: &[MountSpec]) {
    let nm = w.len(mounts.len());
    for m in mounts.iter().take(nm) {
        w.str(&m.source_root);
        w.str(&m.sub_path);
        w.str(&m.container_path);
        w.bool(m.read_only);
        w.bool(m.subpath_symlinks_beneath);
        w.opt(m.root_identity.as_ref(), |w, (dev, ino)| {
            w.u64(*dev);
            w.u64(*ino);
        });
    }
}

/// Encodes exit info (also used by the journal).
pub fn enc_exit(w: &mut Writer<'_>, e: &ExitInfo) {
    w.i32(e.code);
    w.i32(e.signal);
    w.u8(e.reason as u8);
    w.u8(e.via as u8);
    w.u64(e.oom_kills);
    w.u64(e.finished_ns);
}

/// Encodes a container status in the exact protocol v1 layout (no `logs_drained`).
pub fn enc_status(w: &mut Writer<'_>, s: &ContainerStatus) {
    enc_id(w, &s.id);
    enc_pod(w, &s.pod_uid);
    w.str(&s.name);
    w.u8(s.state as u8);
    w.i32(s.pid);
    w.u64(s.created_ns);
    w.u64(s.started_ns);
    w.opt(s.exit.as_ref(), enc_exit);
    w.str(&s.log_path);
    w.bool(s.log_incomplete);
}

/// Encodes a container status in the protocol v2 layout (appends `logs_drained`).
pub fn enc_status_v2(w: &mut Writer<'_>, s: &ContainerStatus) {
    enc_status(w, s);
    w.bool(s.logs_drained.unwrap_or(false));
}

fn enc_status_version(w: &mut Writer<'_>, s: &ContainerStatus, version: u8) {
    if version >= API_VERSION_V2 {
        enc_status_v2(w, s);
    } else {
        enc_status(w, s);
    }
}

fn enc_sandbox_status(w: &mut Writer<'_>, s: &SandboxStatus) {
    enc_sandbox_spec(w, &s.spec);
    w.u8(s.state as u8);
    w.u64(s.created_ns);
}

/// Encodes an event body (also used by the journal).
pub fn enc_event(w: &mut Writer<'_>, ev: &Event) {
    w.u64(ev.seq);
    w.u64(ev.ts_ns);
    match &ev.kind {
        EventKind::SandboxCreated(s) => {
            w.u8(1);
            enc_sandbox_spec(w, s);
        }
        EventKind::SandboxStopped(p) => {
            w.u8(2);
            enc_pod(w, p);
        }
        EventKind::SandboxRemoved(p) => {
            w.u8(3);
            enc_pod(w, p);
        }
        EventKind::ContainerCreated(s) => {
            w.u8(4);
            enc_container_spec(w, s);
        }
        EventKind::ContainerStarted { id, pid } => {
            w.u8(5);
            enc_id(w, id);
            w.i32(*pid);
        }
        EventKind::ContainerExited { id, exit } => {
            w.u8(6);
            enc_id(w, id);
            enc_exit(w, exit);
        }
        EventKind::ContainerRemoved(id) => {
            w.u8(7);
            enc_id(w, id);
        }
        EventKind::ContainerLogIncomplete(id) => {
            w.u8(8);
            enc_id(w, id);
        }
    }
}

fn enc_request(w: &mut Writer<'_>, r: &Request) {
    match r {
        Request::Version => w.u8(1),
        Request::CreateSandbox(s) => {
            w.u8(2);
            enc_sandbox_spec(w, s);
        }
        Request::StopSandbox { pod_uid, grace_ms } => {
            w.u8(3);
            enc_pod(w, pod_uid);
            w.u32(*grace_ms);
        }
        Request::RemoveSandbox(p) => {
            w.u8(4);
            enc_pod(w, p);
        }
        Request::ListSandboxes => w.u8(5),
        Request::CreateContainer(s) => {
            w.u8(6);
            enc_container_spec(w, s);
        }
        Request::StartContainer(id) => {
            w.u8(7);
            enc_id(w, id);
        }
        Request::StopContainer { id, grace_ms } => {
            w.u8(8);
            enc_id(w, id);
            w.u32(*grace_ms);
        }
        Request::RemoveContainer(id) => {
            w.u8(9);
            enc_id(w, id);
        }
        Request::ListContainers(p) => {
            w.u8(10);
            w.opt(p.as_ref(), enc_pod);
        }
        Request::ContainerStatus(id) => {
            w.u8(11);
            enc_id(w, id);
        }
        Request::Exec { id, argv, tty } => {
            w.u8(12);
            enc_id(w, id);
            enc_strs(w, argv);
            w.bool(*tty);
        }
        Request::SubscribeEvents { from_seq } => {
            w.u8(13);
            w.u64(*from_seq);
        }
        Request::Snapshot => w.u8(14),
        Request::Reexec => w.u8(15),
        Request::Attach(id) => {
            w.u8(16);
            enc_id(w, id);
        }
        Request::AttachStreams { id, stdin } => {
            w.u8(17);
            enc_id(w, id);
            w.bool(*stdin);
        }
        Request::ExecOwned { id, argv, tty } => {
            w.u8(18);
            enc_id(w, id);
            enc_strs(w, argv);
            w.bool(*tty);
        }
        Request::ExecAck { exec_req_id } => {
            w.u8(19);
            w.u32(*exec_req_id);
        }
    }
}

fn enc_response(w: &mut Writer<'_>, r: &Response, version: u8) {
    match r {
        Response::Ok => w.u8(1),
        Response::Error { code, message } => {
            w.u8(2);
            w.u8(*code as u8);
            w.str(message);
        }
        Response::Version {
            api,
            anchor_proto,
            generation,
            pid,
            exit_info,
        } => {
            w.u8(3);
            w.u8(*api);
            w.u8(*anchor_proto);
            w.u32(*generation);
            w.i32(*pid);
            w.str(exit_info);
        }
        Response::Sandboxes { list, more } => {
            w.u8(4);
            let n = w.len(list.len());
            for s in list.iter().take(n) {
                enc_sandbox_status(w, s);
            }
            w.bool(*more);
        }
        Response::Containers { list, more } => {
            w.u8(5);
            let n = w.len(list.len());
            for s in list.iter().take(n) {
                enc_status_version(w, s, version);
            }
            w.bool(*more);
        }
        Response::Status(s) => {
            w.u8(6);
            enc_status_version(w, s, version);
        }
        Response::Exec { pid, tty } => {
            w.u8(7);
            w.i32(*pid);
            w.bool(*tty);
        }
        Response::Subscribed { from_seq, head_seq } => {
            w.u8(8);
            w.u64(*from_seq);
            w.u64(*head_seq);
        }
        Response::ResyncRequired {
            oldest_seq,
            head_seq,
        } => {
            w.u8(9);
            w.u64(*oldest_seq);
            w.u64(*head_seq);
        }
        Response::SnapshotChunk {
            sandboxes,
            containers,
        } => {
            w.u8(10);
            let n = w.len(sandboxes.len());
            for s in sandboxes.iter().take(n) {
                enc_sandbox_status(w, s);
            }
            let n = w.len(containers.len());
            for s in containers.iter().take(n) {
                enc_status_version(w, s, version);
            }
        }
        Response::SnapshotEnd { head_seq } => {
            w.u8(11);
            w.u64(*head_seq);
        }
        Response::Attach { has_stdin, tty } => {
            w.u8(12);
            w.u8(u8::from(*has_stdin) | (u8::from(*tty) << 1));
        }
    }
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Decodes one frame (accepting both [`API_VERSION_V1`] and [`API_VERSION_V2`]).
///
/// # Errors
/// Bad magic/version/kind, truncated or malformed body, trailing bytes, oversize.
pub fn decode_frame(buf: &[u8]) -> Result<Frame, DecodeError> {
    decode_frame_version(buf).map(|(_, f)| f)
}

/// Decodes one frame and returns `(wire_version, frame)`.
///
/// # Errors
/// Bad magic/version/kind, truncated or malformed body, trailing bytes, oversize.
pub fn decode_frame_version(buf: &[u8]) -> Result<(u8, Frame), DecodeError> {
    if buf.len() > MAX_FRAME {
        return Err(DecodeError("frame too large"));
    }
    let (head, body) = buf
        .split_at_checked(HEADER_LEN)
        .ok_or(DecodeError("short frame"))?;
    let &[m0, m1, m2, ver, kind, r0, r1, r2, r3] = head else {
        return Err(DecodeError("short frame"));
    };
    if [m0, m1, m2] != FRAME_MAGIC {
        return Err(DecodeError("magic"));
    }
    if ver != API_VERSION_V1 && ver != API_VERSION_V2 {
        return Err(DecodeError("api version"));
    }
    let req_id = u32::from_le_bytes([r0, r1, r2, r3]);
    let mut r = Reader::new(body);
    let frame = match kind {
        1 => Frame::Request {
            req_id,
            req: dec_request(&mut r)?,
        },
        2 => Frame::Response {
            req_id,
            resp: dec_response(&mut r, ver)?,
        },
        3 if req_id == 0 => Frame::Event(dec_event(&mut r)?),
        _ => return Err(DecodeError("frame kind")),
    };
    r.finish()?;
    Ok((ver, frame))
}

fn dec_id(r: &mut Reader<'_>) -> Result<ContainerId, DecodeError> {
    ContainerId::new(r.str()?).ok_or(DecodeError("container id"))
}

fn dec_pod(r: &mut Reader<'_>) -> Result<PodUid, DecodeError> {
    PodUid::new(r.str()?).ok_or(DecodeError("pod uid"))
}

fn dec_strs(r: &mut Reader<'_>) -> Result<Vec<String>, DecodeError> {
    let n = r.len(4)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(r.string()?);
    }
    Ok(v)
}

fn dec_sandbox_spec(r: &mut Reader<'_>) -> Result<SandboxSpec, DecodeError> {
    let pod_uid = dec_pod(r)?;
    let name = r.string()?;
    let namespace = r.string()?;
    let hostname = r.string()?;
    // Formerly a bare `share_pid` bool (0/1): those bytes decode unchanged.
    let flags = r.u8()?;
    if flags & !SANDBOX_FLAG_MASK != 0 {
        return Err(DecodeError("sandbox flags"));
    }
    Ok(SandboxSpec {
        pod_uid,
        name,
        namespace,
        hostname,
        share_pid: flags & SANDBOX_FLAG_SHARE_PID != 0,
        host_network: flags & SANDBOX_FLAG_HOST_NETWORK != 0,
    })
}

/// Decodes a container spec whose encoding ends the enclosing buffer
/// (`ContainerCreated` journal events, `CreateContainer` requests).
///
/// **Backward compatible:** payloads written before the mount table existed
/// end cleanly right after `log_path`; with zero bytes left, `mounts`
/// defaults to empty instead of failing with `truncated`. Any remaining
/// bytes must be a well-formed versioned mount table.
///
/// # Errors
/// Malformed input or an unknown mount-table version.
pub fn dec_container_spec(r: &mut Reader<'_>) -> Result<ContainerSpec, DecodeError> {
    let mut spec = dec_container_spec_base(r)?;
    let tail = dec_spec_tail(r.take_rest())?;
    spec.mounts = tail.mounts;
    spec.stdin = tail.stdin;
    spec.stdin_once = tail.stdin_once;
    spec.tty = tail.tty;
    Ok(spec)
}

/// Decodes the trailing extension of a [`ContainerSpec`] in every layout a
/// released rt ever wrote: empty (`722d2ae`), [`MOUNTS_WIRE_V1`] (`12500f7`+),
/// [`SPEC_TAIL_WIRE_V2`] (stdin flags + mounts), or untagged `127db85` legacy
/// mounts.
///
/// # Errors
/// No layout matches exactly.
pub fn dec_spec_tail(tail: &[u8]) -> Result<SpecTail, DecodeError> {
    if tail.is_empty() {
        return Ok(SpecTail::default());
    }
    match dec_exact(tail, dec_spec_tail_v2) {
        Ok(t) => Ok(t),
        Err(v2_err) => match dec_exact(tail, dec_mounts) {
            Ok(mounts) => Ok(SpecTail {
                mounts,
                ..SpecTail::default()
            }),
            Err(v1_err) => dec_exact(tail, dec_mounts_legacy)
                .map(|mounts| SpecTail {
                    mounts,
                    ..SpecTail::default()
                })
                .map_err(|_| {
                    if tail.first() == Some(&SPEC_TAIL_WIRE_V2) {
                        v2_err
                    } else {
                        v1_err
                    }
                }),
        },
    }
}

/// Decodes a [`SPEC_TAIL_WIRE_V2`] tail (version byte, non-zero stdio flags,
/// mounts).
///
/// # Errors
/// Malformed input, unknown version/flags, or zero flags (canonical V2 is
/// emitted only when [`needs_spec_tail_v2`]).
pub fn dec_spec_tail_v2(r: &mut Reader<'_>) -> Result<SpecTail, DecodeError> {
    if r.u8()? != SPEC_TAIL_WIRE_V2 {
        return Err(DecodeError("spec tail version"));
    }
    let flags = r.u8()?;
    if flags == 0 || (flags & !SPEC_FLAG_MASK) != 0 {
        return Err(DecodeError("spec tail flags"));
    }
    let mounts = dec_mount_entries(r)?;
    Ok(SpecTail {
        mounts,
        stdin: (flags & SPEC_FLAG_STDIN) != 0,
        stdin_once: (flags & SPEC_FLAG_STDIN_ONCE) != 0,
        tty: (flags & SPEC_FLAG_TTY) != 0,
    })
}

/// Runs `f` over `tail` and requires it to consume **every** byte.
fn dec_exact<T>(
    tail: &[u8],
    f: impl FnOnce(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<T, DecodeError> {
    let mut r = Reader::new(tail);
    let v = f(&mut r)?;
    r.finish()?;
    Ok(v)
}

/// Decodes the mount table that ends its enclosing buffer, in every layout
/// any released rt ever wrote (P1-4 upgrade compatibility):
///
/// * **`722d2ae`** (pre-mount): no table at all — `tail` is empty, no mounts.
/// * **`12500f7`+** (current): [`MOUNTS_WIRE_V1`] tag, `u32` count, entries
///   ([`enc_mounts`]).
/// * **`127db85`** (first mount release): an **untagged** `u32` count —
///   written even for zero mounts — then `(host_path, container_path,
///   read_only)` entries ([`dec_mounts_legacy`]).
///
/// The layout is chosen by exact trial decoding (each candidate must consume
/// the whole tail). The two non-empty layouts can never both match: a legacy
/// count byte equal to the tag makes the tagged count read `L << 24` from the
/// first path length (impossible unless the length is a multiple of 256,
/// which then leaves bytes unconsumed), and a tagged table read as legacy
/// yields a count `>= 256` that the remaining bytes cannot hold.
///
/// # Errors
/// No layout matches exactly (the tagged error is reported).
pub fn dec_mounts_tail(tail: &[u8]) -> Result<Vec<MountSpec>, DecodeError> {
    if tail.is_empty() {
        return Ok(Vec::new());
    }
    match dec_exact(tail, dec_mounts) {
        Ok(m) => Ok(m),
        Err(tagged) => dec_exact(tail, dec_mounts_legacy).map_err(|_| tagged),
    }
}

/// Decodes the exact `127db85` mount table: an untagged `u32` count, then per
/// entry `host_path`, `container_path`, `read_only`.
///
/// A legacy entry is a bare **path-only** grant: it becomes a [`MountSpec`]
/// with `source_root = host_path`, an empty `sub_path` and **no**
/// `root_identity`, so the container inventory survives the upgrade while the
/// mount itself can never be launched until the kubelet re-authorizes it
/// with a fresh, identity-pinned spec ([`MountSpec::is_legacy_unpinned`]).
///
/// # Errors
/// Malformed input.
pub fn dec_mounts_legacy(r: &mut Reader<'_>) -> Result<Vec<MountSpec>, DecodeError> {
    // Minimum entry: 2 empty strings (4-byte lengths) + 1 bool.
    let nm = r.len(9)?;
    let mut mounts = Vec::with_capacity(nm);
    for _ in 0..nm {
        mounts.push(MountSpec {
            source_root: r.string()?,
            sub_path: String::new(),
            container_path: r.string()?,
            read_only: r.bool()?,
            subpath_symlinks_beneath: false,
            root_identity: None,
        });
    }
    Ok(mounts)
}

/// Decodes the container spec fields up to `log_path` (`mounts` empty).
///
/// # Errors
/// Malformed input.
pub fn dec_container_spec_base(r: &mut Reader<'_>) -> Result<ContainerSpec, DecodeError> {
    let id = r.opt(dec_id)?;
    let pod_uid = r.opt(dec_pod)?;
    let name = r.string()?;
    let argv = dec_strs(r)?;
    let env = dec_strs(r)?;
    let working_dir = r.string()?;
    let rootfs = r.string()?;
    let readonly_rootfs = r.bool()?;
    let uid = r.u32()?;
    let gid = r.u32()?;
    let n = r.len(4)?;
    let mut groups = Vec::with_capacity(n);
    for _ in 0..n {
        groups.push(r.u32()?);
    }
    Ok(ContainerSpec {
        id,
        pod_uid,
        name,
        argv,
        env,
        working_dir,
        rootfs,
        readonly_rootfs,
        uid,
        gid,
        groups,
        no_new_privs: r.bool()?,
        capabilities: r.u64()?,
        memory_max: r.u64()?,
        pids_max: r.u32()?,
        cpu_quota_us: r.u32()?,
        cpu_period_us: r.u32()?,
        log_path: r.string()?,
        mounts: Vec::new(),
        stdin: false,
        stdin_once: false,
        tty: false,
    })
}

/// Decodes a versioned mount table written by [`enc_mounts`].
///
/// # Errors
/// Malformed input or an unknown version.
pub fn dec_mounts(r: &mut Reader<'_>) -> Result<Vec<MountSpec>, DecodeError> {
    if r.u8()? != MOUNTS_WIRE_V1 {
        return Err(DecodeError("mount table version"));
    }
    dec_mount_entries(r)
}

fn dec_mount_entries(r: &mut Reader<'_>) -> Result<Vec<MountSpec>, DecodeError> {
    // Minimum entry: 3 empty strings (4-byte lengths) + 2 bools + opt tag.
    let nm = r.len(15)?;
    let mut mounts = Vec::with_capacity(nm);
    for _ in 0..nm {
        mounts.push(MountSpec {
            source_root: r.string()?,
            sub_path: r.string()?,
            container_path: r.string()?,
            read_only: r.bool()?,
            subpath_symlinks_beneath: r.bool()?,
            root_identity: r.opt(|r| Ok((r.u64()?, r.u64()?)))?,
        });
    }
    Ok(mounts)
}

/// Decodes exit info.
///
/// # Errors
/// Malformed input.
pub fn dec_exit(r: &mut Reader<'_>) -> Result<ExitInfo, DecodeError> {
    let code = r.i32()?;
    let signal = r.i32()?;
    let reason = match r.u8()? {
        1 => ExitReason::Completed,
        2 => ExitReason::Error,
        3 => ExitReason::OomKilled,
        4 => ExitReason::Unknown,
        _ => return Err(DecodeError("exit reason")),
    };
    let via = match r.u8()? {
        1 => ExitVia::PidfdInfoExit,
        2 => ExitVia::AnchorWaitid,
        3 => ExitVia::Unknown,
        4 => ExitVia::Synthesized,
        _ => return Err(DecodeError("exit via")),
    };
    Ok(ExitInfo {
        code,
        signal,
        reason,
        via,
        oom_kills: r.u64()?,
        finished_ns: r.u64()?,
    })
}

/// Decodes a container status in the exact protocol v1 layout (`logs_drained` is
/// `None` because v1 peers do not report whether output pipes finished draining).
///
/// # Errors
/// Malformed input.
pub fn dec_status(r: &mut Reader<'_>) -> Result<ContainerStatus, DecodeError> {
    let id = dec_id(r)?;
    let pod_uid = dec_pod(r)?;
    let name = r.string()?;
    let state = match r.u8()? {
        1 => ContainerState::Created,
        2 => ContainerState::Running,
        3 => ContainerState::Exited,
        _ => return Err(DecodeError("container state")),
    };
    Ok(ContainerStatus {
        id,
        pod_uid,
        name,
        state,
        pid: r.i32()?,
        created_ns: r.u64()?,
        started_ns: r.u64()?,
        exit: r.opt(dec_exit)?,
        log_path: r.string()?,
        log_incomplete: r.bool()?,
        logs_drained: None,
    })
}

/// Decodes a container status in the protocol v2 layout (includes `logs_drained`).
///
/// # Errors
/// Malformed input.
pub fn dec_status_v2(r: &mut Reader<'_>) -> Result<ContainerStatus, DecodeError> {
    let mut st = dec_status(r)?;
    st.logs_drained = Some(r.bool()?);
    Ok(st)
}

fn dec_sandbox_status(r: &mut Reader<'_>) -> Result<SandboxStatus, DecodeError> {
    let spec = dec_sandbox_spec(r)?;
    let state = match r.u8()? {
        1 => SandboxState::Ready,
        2 => SandboxState::NotReady,
        _ => return Err(DecodeError("sandbox state")),
    };
    Ok(SandboxStatus {
        spec,
        state,
        created_ns: r.u64()?,
    })
}

/// Decodes an event body.
///
/// # Errors
/// Malformed input.
pub fn dec_event(r: &mut Reader<'_>) -> Result<Event, DecodeError> {
    let seq = r.u64()?;
    let ts_ns = r.u64()?;
    let kind = match r.u8()? {
        1 => EventKind::SandboxCreated(Box::new(dec_sandbox_spec(r)?)),
        2 => EventKind::SandboxStopped(dec_pod(r)?),
        3 => EventKind::SandboxRemoved(dec_pod(r)?),
        4 => EventKind::ContainerCreated(Box::new(dec_container_spec(r)?)),
        5 => EventKind::ContainerStarted {
            id: dec_id(r)?,
            pid: r.i32()?,
        },
        6 => EventKind::ContainerExited {
            id: dec_id(r)?,
            exit: dec_exit(r)?,
        },
        7 => EventKind::ContainerRemoved(dec_id(r)?),
        8 => EventKind::ContainerLogIncomplete(dec_id(r)?),
        _ => return Err(DecodeError("event kind")),
    };
    Ok(Event { seq, ts_ns, kind })
}

fn dec_request(r: &mut Reader<'_>) -> Result<Request, DecodeError> {
    Ok(match r.u8()? {
        1 => Request::Version,
        2 => Request::CreateSandbox(Box::new(dec_sandbox_spec(r)?)),
        3 => Request::StopSandbox {
            pod_uid: dec_pod(r)?,
            grace_ms: r.u32()?,
        },
        4 => Request::RemoveSandbox(dec_pod(r)?),
        5 => Request::ListSandboxes,
        6 => Request::CreateContainer(Box::new(dec_container_spec(r)?)),
        7 => Request::StartContainer(dec_id(r)?),
        8 => Request::StopContainer {
            id: dec_id(r)?,
            grace_ms: r.u32()?,
        },
        9 => Request::RemoveContainer(dec_id(r)?),
        10 => Request::ListContainers(r.opt(dec_pod)?),
        11 => Request::ContainerStatus(dec_id(r)?),
        12 => Request::Exec {
            id: dec_id(r)?,
            argv: dec_strs(r)?,
            tty: r.bool()?,
        },
        13 => Request::SubscribeEvents { from_seq: r.u64()? },
        14 => Request::Snapshot,
        15 => Request::Reexec,
        16 => Request::Attach(dec_id(r)?),
        17 => Request::AttachStreams {
            id: dec_id(r)?,
            stdin: r.bool()?,
        },
        18 => Request::ExecOwned {
            id: dec_id(r)?,
            argv: dec_strs(r)?,
            tty: r.bool()?,
        },
        19 => Request::ExecAck {
            exec_req_id: r.u32()?,
        },
        _ => return Err(DecodeError("request op")),
    })
}

fn dec_list<T>(
    r: &mut Reader<'_>,
    f: impl Fn(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let n = r.len(8)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(f(r)?);
    }
    Ok(v)
}

fn dec_response(r: &mut Reader<'_>, version: u8) -> Result<Response, DecodeError> {
    let dec_st = if version >= API_VERSION_V2 {
        dec_status_v2
    } else {
        dec_status
    };
    Ok(match r.u8()? {
        1 => Response::Ok,
        2 => Response::Error {
            code: ErrorCode::from_u8(r.u8()?).ok_or(DecodeError("error code"))?,
            message: r.string()?,
        },
        3 => Response::Version {
            api: r.u8()?,
            anchor_proto: r.u8()?,
            generation: r.u32()?,
            pid: r.i32()?,
            exit_info: r.string()?,
        },
        4 => Response::Sandboxes {
            list: dec_list(r, dec_sandbox_status)?,
            more: r.bool()?,
        },
        5 => Response::Containers {
            list: dec_list(r, dec_st)?,
            more: r.bool()?,
        },
        6 => Response::Status(Box::new(dec_st(r)?)),
        7 => Response::Exec {
            pid: r.i32()?,
            tty: r.bool()?,
        },
        8 => Response::Subscribed {
            from_seq: r.u64()?,
            head_seq: r.u64()?,
        },
        9 => Response::ResyncRequired {
            oldest_seq: r.u64()?,
            head_seq: r.u64()?,
        },
        10 => Response::SnapshotChunk {
            sandboxes: dec_list(r, dec_sandbox_status)?,
            containers: dec_list(r, dec_st)?,
        },
        11 => Response::SnapshotEnd { head_seq: r.u64()? },
        12 => {
            let flags = r.u8()?;
            if flags & !0b11 != 0 {
                return Err(DecodeError("attach flags"));
            }
            Response::Attach {
                has_stdin: flags & 1 != 0,
                tty: flags & 0b10 != 0,
            }
        }
        _ => return Err(DecodeError("response op")),
    })
}

#[cfg(test)]
pub(crate) mod strategies {
    //! proptest strategies shared by the api and journal suites.
    use super::*;
    use proptest::prelude::*;

    pub(crate) fn id() -> impl Strategy<Value = ContainerId> {
        "[A-Za-z0-9_][A-Za-z0-9._-]{0,20}".prop_map(|s| ContainerId::new(&s).unwrap())
    }

    pub(crate) fn pod() -> impl Strategy<Value = PodUid> {
        "[a-z0-9][a-z0-9-]{0,40}".prop_map(|s| PodUid::new(&s).unwrap())
    }

    pub(crate) fn exit() -> impl Strategy<Value = ExitInfo> {
        (
            any::<i32>(),
            0i32..64,
            prop_oneof![
                Just(ExitReason::Completed),
                Just(ExitReason::Error),
                Just(ExitReason::OomKilled),
                Just(ExitReason::Unknown)
            ],
            prop_oneof![
                Just(ExitVia::PidfdInfoExit),
                Just(ExitVia::AnchorWaitid),
                Just(ExitVia::Unknown),
                Just(ExitVia::Synthesized)
            ],
            any::<u64>(),
            any::<u64>(),
        )
            .prop_map(
                |(code, signal, reason, via, oom_kills, finished_ns)| ExitInfo {
                    code,
                    signal,
                    reason,
                    via,
                    oom_kills,
                    finished_ns,
                },
            )
    }

    pub(crate) fn spec() -> impl Strategy<Value = ContainerSpec> {
        (
            proptest::option::of(id()),
            proptest::option::of(pod()),
            ".{0,12}",
            proptest::collection::vec(".{0,8}", 0..4),
            proptest::collection::vec("[A-Z]{1,4}=.{0,6}", 0..4),
            proptest::collection::vec(any::<u32>(), 0..3),
            any::<(bool, bool, u32, u32, u64, u64, u32, u32, u32)>(),
            any::<(bool, bool, bool)>(),
        )
            .prop_map(
                |(id, pod_uid, name, argv, env, groups, t, st)| ContainerSpec {
                    id,
                    pod_uid,
                    name,
                    argv,
                    env,
                    working_dir: "/w".into(),
                    rootfs: String::new(),
                    readonly_rootfs: t.0,
                    uid: t.2,
                    gid: t.3,
                    groups,
                    no_new_privs: t.1,
                    capabilities: t.4,
                    memory_max: t.5,
                    pids_max: t.6,
                    cpu_quota_us: t.7,
                    cpu_period_us: t.8,
                    log_path: "/var/log/pods/x/0.log".into(),
                    mounts: Vec::new(),
                    stdin: st.0,
                    stdin_once: st.1,
                    tty: st.2,
                },
            )
    }

    pub(crate) fn event_kind() -> impl Strategy<Value = EventKind> {
        prop_oneof![
            (pod(), ".{0,8}", any::<bool>(), any::<bool>()).prop_map(|(p, h, s, hn)| {
                EventKind::SandboxCreated(Box::new(SandboxSpec {
                    pod_uid: p,
                    name: "n".into(),
                    namespace: "ns".into(),
                    hostname: h,
                    share_pid: s,
                    host_network: hn,
                }))
            }),
            pod().prop_map(EventKind::SandboxStopped),
            pod().prop_map(EventKind::SandboxRemoved),
            spec().prop_map(|s| EventKind::ContainerCreated(Box::new(s))),
            (id(), any::<i32>()).prop_map(|(id, pid)| EventKind::ContainerStarted { id, pid }),
            (id(), exit()).prop_map(|(id, exit)| EventKind::ContainerExited { id, exit }),
            id().prop_map(EventKind::ContainerRemoved),
            id().prop_map(EventKind::ContainerLogIncomplete),
        ]
    }

    pub(crate) fn event() -> impl Strategy<Value = Event> {
        (any::<u64>(), any::<u64>(), event_kind()).prop_map(|(seq, ts_ns, kind)| Event {
            seq,
            ts_ns,
            kind,
        })
    }

    pub(crate) fn status() -> impl Strategy<Value = ContainerStatus> {
        (
            id(),
            pod(),
            proptest::option::of(exit()),
            any::<(i32, u64, u64, bool, bool)>(),
        )
            .prop_map(|(id, pod_uid, exit, t)| ContainerStatus {
                id,
                pod_uid,
                name: "c".into(),
                state: if exit.is_some() {
                    ContainerState::Exited
                } else {
                    ContainerState::Running
                },
                pid: t.0,
                created_ns: t.1,
                started_ns: t.2,
                exit,
                log_path: "/l".into(),
                log_incomplete: t.3,
                logs_drained: Some(t.4),
            })
    }

    pub(crate) fn request() -> impl Strategy<Value = Request> {
        prop_oneof![
            Just(Request::Version),
            Just(Request::ListSandboxes),
            Just(Request::Snapshot),
            Just(Request::Reexec),
            spec().prop_map(|s| Request::CreateContainer(Box::new(s))),
            id().prop_map(Request::StartContainer),
            (id(), any::<u32>()).prop_map(|(id, grace_ms)| Request::StopContainer { id, grace_ms }),
            id().prop_map(Request::RemoveContainer),
            proptest::option::of(pod()).prop_map(Request::ListContainers),
            id().prop_map(Request::ContainerStatus),
            id().prop_map(Request::Attach),
            (id(), any::<bool>()).prop_map(|(id, stdin)| Request::AttachStreams { id, stdin }),
            (
                id(),
                proptest::collection::vec(".{0,6}", 0..3),
                any::<bool>()
            )
                .prop_map(|(id, argv, tty)| Request::Exec { id, argv, tty }),
            (
                id(),
                proptest::collection::vec(".{0,6}", 0..3),
                any::<bool>()
            )
                .prop_map(|(id, argv, tty)| Request::ExecOwned { id, argv, tty }),
            any::<u32>().prop_map(|exec_req_id| Request::ExecAck { exec_req_id }),
            any::<u64>().prop_map(|from_seq| Request::SubscribeEvents { from_seq }),
            (pod(), any::<u32>())
                .prop_map(|(pod_uid, grace_ms)| Request::StopSandbox { pod_uid, grace_ms }),
            pod().prop_map(Request::RemoveSandbox),
        ]
    }

    pub(crate) fn response() -> impl Strategy<Value = Response> {
        prop_oneof![
            Just(Response::Ok),
            ".{0,10}".prop_map(|m| Response::Error {
                code: ErrorCode::NotFound,
                message: m
            }),
            (proptest::collection::vec(status(), 0..3), any::<bool>())
                .prop_map(|(list, more)| Response::Containers { list, more }),
            status().prop_map(|s| Response::Status(Box::new(s))),
            (any::<i32>(), any::<bool>()).prop_map(|(pid, tty)| Response::Exec { pid, tty }),
            (any::<u64>(), any::<u64>()).prop_map(|(a, b)| Response::Subscribed {
                from_seq: a,
                head_seq: b
            }),
            (any::<u64>(), any::<u64>()).prop_map(|(a, b)| Response::ResyncRequired {
                oldest_seq: a,
                head_seq: b
            }),
            proptest::collection::vec(status(), 0..3).prop_map(|containers| {
                Response::SnapshotChunk {
                    sandboxes: Vec::new(),
                    containers,
                }
            }),
            any::<u64>().prop_map(|head_seq| Response::SnapshotEnd { head_seq }),
            any::<(bool, bool)>().prop_map(|(has_stdin, tty)| Response::Attach { has_stdin, tty }),
        ]
    }
}

/// Exact pre-upgrade byte fixtures produced by base commit `722d2ae` (before
/// the mount table existed), used to prove old journals and requests still
/// decode after the upgrade.
#[cfg(test)]
pub(crate) mod pre_mount_fixtures {
    use super::ContainerSpec;
    use crate::ids::{ContainerId, PodUid};

    /// `encode_record(Record::Event(seq 7, ContainerCreated(spec())))`.
    pub(crate) const EVENT_CREATED: &str = concat!(
        "01070000000000000000002a36fe9c97170401050000006374722d310105000000706f642d310300",
        "000061707003000000080000002f636f7265646e73050000002d636f6e66150000002f6574632f63",
        "6f7265646e732f436f726566696c650100000003000000413d31010000002f140000002f72756e2f",
        "726b2f726f6f7466732f6374722d3101fcff0000fcff000001000000fcff00000100040000000000",
        "000000a00a000000000004000000000000000000001d0000002f7661722f6c6f672f706f64732f70",
        "6f642d312f6374722d312e6c6f67",
    );
    /// `encode_record(Record::Container(Exited, log_incomplete, spec()))`
    /// from a compacted snapshot.
    pub(crate) const SNAPSHOT_CONTAINER: &str = concat!(
        "0309000000000000000b000000000000001600000000000000039210000001000000000f00000001",
        "010000000000000000210000000000000001050000006374722d310105000000706f642d31030000",
        "0061707003000000080000002f636f7265646e73050000002d636f6e66150000002f6574632f636f",
        "7265646e732f436f726566696c650100000003000000413d31010000002f140000002f72756e2f72",
        "6b2f726f6f7466732f6374722d3101fcff0000fcff000001000000fcff0000010004000000000000",
        "0000a00a000000000004000000000000000000001d0000002f7661722f6c6f672f706f64732f706f",
        "642d312f6374722d312e6c6f6701",
    );
    /// `encode_frame(Request { req_id: 5, CreateContainer(spec()) })`.
    pub(crate) const CREATE_REQUEST: &str = concat!(
        "524b520101050000000601050000006374722d310105000000706f642d3103000000617070030000",
        "00080000002f636f7265646e73050000002d636f6e66150000002f6574632f636f7265646e732f43",
        "6f726566696c650100000003000000413d31010000002f140000002f72756e2f726b2f726f6f7466",
        "732f6374722d3101fcff0000fcff000001000000fcff00000100040000000000000000a00a000000",
        "000004000000000000000000001d0000002f7661722f6c6f672f706f64732f706f642d312f637472",
        "2d312e6c6f67",
    );

    // Generated by the `127db85` encoders themselves (a scratch test built
    // against that commit's sources), never hand-assembled.
    /// Exact `127db85` `encode_record(Event(seq 7, ContainerCreated(spec())))`:
    /// untagged `u32` mount count `0` after `log_path`.
    pub(crate) const V127_EVENT_EMPTY: &str = concat!(
        "01070000000000000000002a36fe9c97170401050000006374722d310105000000706f642d310300",
        "000061707003000000080000002f636f7265646e73050000002d636f6e66150000002f6574632f63",
        "6f7265646e732f436f726566696c650100000003000000413d31010000002f140000002f72756e2f",
        "726b2f726f6f7466732f6374722d3101fcff0000fcff000001000000fcff00000100040000000000",
        "000000a00a000000000004000000000000000000001d0000002f7661722f6c6f672f706f64732f70",
        "6f642d312f6374722d312e6c6f6700000000",
    );
    /// Exact `127db85` event with one path-only mount ([`v127_mount`]).
    pub(crate) const V127_EVENT_ONE: &str = concat!(
        "01070000000000000000002a36fe9c97170401050000006374722d310105000000706f642d310300",
        "000061707003000000080000002f636f7265646e73050000002d636f6e66150000002f6574632f63",
        "6f7265646e732f436f726566696c650100000003000000413d31010000002f140000002f72756e2f",
        "726b2f726f6f7466732f6374722d3101fcff0000fcff000001000000fcff00000100040000000000",
        "000000a00a000000000004000000000000000000001d0000002f7661722f6c6f672f706f64732f70",
        "6f642d312f6374722d312e6c6f67010000004c0000002f7661722f6c69622f726b2f6b7562656c65",
        "742f706f64732f706f642d312f766f6c756d65732f6b756265726e657465732e696f7e636f6e6669",
        "676d61702f636f6e6669672d766f6c756d650c0000002f6574632f636f7265646e7301",
    );
    /// Exact `127db85` container snapshot (Exited, `log_incomplete`): the
    /// untagged mount count `0` sits **before** the `log_incomplete` byte.
    pub(crate) const V127_SNAPSHOT_EMPTY: &str = concat!(
        "0309000000000000000b0000000000000016000000000000000392100000018f0000000f00000002",
        "010000000000000000210000000000000001050000006374722d310105000000706f642d31030000",
        "0061707003000000080000002f636f7265646e73050000002d636f6e66150000002f6574632f636f",
        "7265646e732f436f726566696c650100000003000000413d31010000002f140000002f72756e2f72",
        "6b2f726f6f7466732f6374722d3101fcff0000fcff000001000000fcff0000010004000000000000",
        "0000a00a000000000004000000000000000000001d0000002f7661722f6c6f672f706f64732f706f",
        "642d312f6374722d312e6c6f670000000001",
    );
    /// Exact `127db85` container snapshot with one path-only mount.
    pub(crate) const V127_SNAPSHOT_ONE: &str = concat!(
        "0309000000000000000b0000000000000016000000000000000392100000018f0000000f00000002",
        "010000000000000000210000000000000001050000006374722d310105000000706f642d31030000",
        "0061707003000000080000002f636f7265646e73050000002d636f6e66150000002f6574632f636f",
        "7265646e732f436f726566696c650100000003000000413d31010000002f140000002f72756e2f72",
        "6b2f726f6f7466732f6374722d3101fcff0000fcff000001000000fcff0000010004000000000000",
        "0000a00a000000000004000000000000000000001d0000002f7661722f6c6f672f706f64732f706f",
        "642d312f6374722d312e6c6f67010000004c0000002f7661722f6c69622f726b2f6b7562656c6574",
        "2f706f64732f706f642d312f766f6c756d65732f6b756265726e657465732e696f7e636f6e666967",
        "6d61702f636f6e6669672d766f6c756d650c0000002f6574632f636f7265646e730101",
    );
    /// Exact `127db85` `encode_frame(Request { req_id: 5, CreateContainer(spec()) })`.
    pub(crate) const V127_CREATE_EMPTY: &str = concat!(
        "524b520101050000000601050000006374722d310105000000706f642d3103000000617070030000",
        "00080000002f636f7265646e73050000002d636f6e66150000002f6574632f636f7265646e732f43",
        "6f726566696c650100000003000000413d31010000002f140000002f72756e2f726b2f726f6f7466",
        "732f6374722d3101fcff0000fcff000001000000fcff00000100040000000000000000a00a000000",
        "000004000000000000000000001d0000002f7661722f6c6f672f706f64732f706f642d312f637472",
        "2d312e6c6f6700000000",
    );
    /// Exact `127db85` `CreateContainer` request with one path-only mount.
    pub(crate) const V127_CREATE_ONE: &str = concat!(
        "524b520101050000000601050000006374722d310105000000706f642d3103000000617070030000",
        "00080000002f636f7265646e73050000002d636f6e66150000002f6574632f636f7265646e732f43",
        "6f726566696c650100000003000000413d31010000002f140000002f72756e2f726b2f726f6f7466",
        "732f6374722d3101fcff0000fcff000001000000fcff00000100040000000000000000a00a000000",
        "000004000000000000000000001d0000002f7661722f6c6f672f706f64732f706f642d312f637472",
        "2d312e6c6f67010000004c0000002f7661722f6c69622f726b2f6b7562656c65742f706f64732f70",
        "6f642d312f766f6c756d65732f6b756265726e657465732e696f7e636f6e6669676d61702f636f6e",
        "6669672d766f6c756d650c0000002f6574632f636f7265646e7301",
    );

    /// The single mount the `127db85` `*_ONE` fixtures carry, as decoded:
    /// a path-only grant without `root_identity`.
    pub(crate) fn v127_mount() -> super::MountSpec {
        super::MountSpec {
            source_root:
                "/var/lib/rk/kubelet/pods/pod-1/volumes/kubernetes.io~configmap/config-volume"
                    .into(),
            sub_path: String::new(),
            container_path: "/etc/coredns".into(),
            read_only: true,
            subpath_symlinks_beneath: false,
            root_identity: None,
        }
    }

    pub(crate) fn unhex(h: &str) -> Vec<u8> {
        h.as_bytes()
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap_or("zz"), 16).unwrap_or(0))
            .collect()
    }

    /// The spec every fixture encodes.
    pub(crate) fn spec() -> ContainerSpec {
        ContainerSpec {
            id: ContainerId::new("ctr-1"),
            pod_uid: PodUid::new("pod-1"),
            name: "app".into(),
            argv: vec![
                "/coredns".into(),
                "-conf".into(),
                "/etc/coredns/Corefile".into(),
            ],
            env: vec!["A=1".into()],
            working_dir: "/".into(),
            rootfs: "/run/rk/rootfs/ctr-1".into(),
            readonly_rootfs: true,
            uid: 65532,
            gid: 65532,
            groups: vec![65532],
            no_new_privs: true,
            capabilities: 0x400,
            memory_max: 178_257_920,
            pids_max: 1024,
            cpu_quota_us: 0,
            cpu_period_us: 0,
            log_path: "/var/log/pods/pod-1/ctr-1.log".into(),
            mounts: Vec::new(),
            stdin: false,
            stdin_once: false,
            tty: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::strategies::*;
    use super::*;
    use proptest::prelude::*;

    fn rt(frame: &Frame) -> Frame {
        let mut buf = Vec::new();
        encode_frame(&mut buf, frame);
        decode_frame(&buf).unwrap()
    }

    /// B4: `host_network` rides bit 1 of the former `share_pid` bool byte:
    /// legacy `0`/`1` bytes decode unchanged, both flags round-trip, and an
    /// unknown bit is rejected (never guessed).
    #[test]
    fn sandbox_spec_flags_byte_is_backward_compatible() {
        let spec = |share_pid, host_network| SandboxSpec {
            pod_uid: PodUid::new("pod-1").unwrap(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid,
            host_network,
        };
        let enc = |s: &SandboxSpec| {
            let mut b = Vec::new();
            enc_sandbox_spec(&mut Writer::new(&mut b), s);
            b
        };
        let legacy = |share_pid: bool| {
            let mut b = Vec::new();
            let mut w = Writer::new(&mut b);
            w.str("pod-1");
            w.str("n");
            w.str("ns");
            w.str("h");
            w.bool(share_pid);
            b
        };
        for sp in [false, true] {
            // Byte-identical to the pre-B4 layout when `host_network` is unset.
            assert_eq!(enc(&spec(sp, false)), legacy(sp));
            let got = dec_sandbox_spec(&mut Reader::new(&legacy(sp))).unwrap();
            assert_eq!(got, spec(sp, false));
            for hn in [false, true] {
                let s = spec(sp, hn);
                assert_eq!(dec_sandbox_spec(&mut Reader::new(&enc(&s))).unwrap(), s);
            }
        }
        let mut bad = enc(&spec(true, true));
        if let Some(last) = bad.last_mut() {
            *last |= 1 << 2;
        }
        assert!(dec_sandbox_spec(&mut Reader::new(&bad)).is_err());
        let f = Frame::Request {
            req_id: 3,
            req: Request::CreateSandbox(Box::new(spec(false, true))),
        };
        assert_eq!(rt(&f), f);
    }

    #[test]
    fn pre_mount_create_request_decodes_with_empty_mounts() {
        use super::pre_mount_fixtures as fx;
        let buf = fx::unhex(fx::CREATE_REQUEST);
        let Frame::Request { req_id, req } = decode_frame(&buf).unwrap() else {
            panic!("not a request");
        };
        assert_eq!(req_id, 5);
        let Request::CreateContainer(spec) = req else {
            panic!("not CreateContainer");
        };
        assert_eq!(*spec, fx::spec());
        assert!(spec.mounts.is_empty());
        // Truncated *inside* a mount table is still rejected.
        let mut bad = buf.clone();
        bad.push(MOUNTS_WIRE_V1);
        assert!(decode_frame(&bad).is_err());
        // Unknown mount-table versions are rejected, never guessed.
        let mut bad = buf;
        bad.extend_from_slice(&[9, 0, 0, 0, 0]);
        assert!(decode_frame(&bad).is_err());
    }

    /// P1-4: exact `127db85` `CreateContainer` requests (untagged mount
    /// count, even for zero mounts) decode; the path-only mount carries no
    /// identity, so it can never be launched without fresh authorization.
    #[test]
    fn v127_create_requests_decode_with_unpinned_mounts() {
        use super::pre_mount_fixtures as fx;
        for (hex, mounts) in [
            (fx::V127_CREATE_EMPTY, Vec::new()),
            (fx::V127_CREATE_ONE, vec![fx::v127_mount()]),
        ] {
            let Frame::Request { req_id, req } = decode_frame(&fx::unhex(hex)).unwrap() else {
                panic!("not a request");
            };
            assert_eq!(req_id, 5);
            let Request::CreateContainer(spec) = req else {
                panic!("not CreateContainer");
            };
            let mut want = fx::spec();
            want.mounts = mounts;
            assert_eq!(*spec, want);
            assert!(spec.mounts.iter().all(MountSpec::is_legacy_unpinned));
        }
        // A current tagged table is never mistaken for a legacy one (and
        // vice versa): both re-encode losslessly through `enc_mounts`.
        let mut cur = fx::spec();
        cur.mounts = vec![MountSpec {
            root_identity: Some((1, 2)),
            ..fx::v127_mount()
        }];
        let f = Frame::Request {
            req_id: 5,
            req: Request::CreateContainer(Box::new(cur)),
        };
        assert_eq!(rt(&f), f);
        // Truncating a legacy table anywhere is still rejected.
        let full = fx::unhex(fx::V127_CREATE_ONE);
        let base = fx::unhex(fx::CREATE_REQUEST).len();
        for cut in base + 1..full.len() {
            assert!(decode_frame(&full[..cut]).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn mount_table_roundtrips_in_requests_and_events() {
        let mut spec = super::pre_mount_fixtures::spec();
        spec.mounts = vec![
            MountSpec {
                source_root: "/var/lib/rk/kubelet/pods/u/volumes/kubernetes.io~configmap/c".into(),
                sub_path: "Corefile".into(),
                container_path: "/etc/coredns/Corefile".into(),
                read_only: true,
                subpath_symlinks_beneath: true,
                root_identity: Some((0x803, 4242)),
            },
            MountSpec {
                source_root: "/var/lib/rk/kubelet/pods/u/volumes/kubernetes.io~empty-dir/d".into(),
                container_path: "/data".into(),
                ..MountSpec::default()
            },
        ];
        let req = Frame::Request {
            req_id: 9,
            req: Request::CreateContainer(Box::new(spec.clone())),
        };
        assert_eq!(rt(&req), req);
        let ev = Frame::Event(Event {
            seq: 3,
            ts_ns: 4,
            kind: EventKind::ContainerCreated(Box::new(spec)),
        });
        assert_eq!(rt(&ev), ev);
    }

    #[test]
    fn header_rejections() {
        let mut buf = Vec::new();
        encode_frame(
            &mut buf,
            &Frame::Request {
                req_id: 7,
                req: Request::Version,
            },
        );
        assert!(decode_frame(&buf).is_ok());
        let mut bad = buf.clone();
        bad[3] = API_VERSION + 1;
        assert_eq!(decode_frame(&bad), Err(DecodeError("api version")));
        let mut bad = buf.clone();
        bad[0] = b'X';
        assert_eq!(decode_frame(&bad), Err(DecodeError("magic")));
        let mut bad = buf.clone();
        bad.push(0);
        assert_eq!(decode_frame(&bad), Err(DecodeError("trailing bytes")));
        assert!(decode_frame(&buf[..4]).is_err());
        // Events must carry req_id 0.
        let ev = Frame::Event(Event {
            seq: 1,
            ts_ns: 2,
            kind: EventKind::ContainerRemoved(ContainerId::new("c").unwrap()),
        });
        let mut b = Vec::new();
        encode_frame(&mut b, &ev);
        b[5] = 1;
        assert!(decode_frame(&b).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wire_v1_and_v2_status_list_snapshot_fixtures() {
        let exited_draining = ContainerStatus {
            id: ContainerId::new("ctr-1").unwrap(),
            pod_uid: PodUid::new("pod-1").unwrap(),
            name: "app".into(),
            state: ContainerState::Exited,
            pid: 4242,
            created_ns: 100,
            started_ns: 200,
            exit: Some(ExitInfo {
                code: 3,
                signal: 0,
                reason: ExitReason::Error,
                via: ExitVia::AnchorWaitid,
                oom_kills: 0,
                finished_ns: 300,
            }),
            log_path: "/var/log/pods/pod-1/0.log".into(),
            log_incomplete: false,
            logs_drained: Some(false),
        };
        let running = ContainerStatus {
            id: ContainerId::new("ctr-2").unwrap(),
            pod_uid: PodUid::new("pod-1").unwrap(),
            name: "sidecar".into(),
            state: ContainerState::Running,
            pid: 4343,
            created_ns: 101,
            started_ns: 201,
            exit: None,
            log_path: "/var/log/pods/pod-1/1.log".into(),
            log_incomplete: true,
            logs_drained: Some(false),
        };
        let sandbox = SandboxStatus {
            spec: SandboxSpec {
                pod_uid: PodUid::new("pod-1").unwrap(),
                name: "web".into(),
                namespace: "default".into(),
                hostname: "web".into(),
                share_pid: false,
                host_network: false,
            },
            state: SandboxState::Ready,
            created_ns: 99,
        };

        // Helper: build exact pre-R7 v1 status bytes (no trailing `logs_drained` byte).
        let build_v1_status_bytes = |s: &ContainerStatus| -> Vec<u8> {
            let mut b = Vec::new();
            let mut w = Writer::new(&mut b);
            w.str(s.id.as_str());
            w.str(s.pod_uid.as_str());
            w.str(&s.name);
            w.u8(s.state as u8);
            w.i32(s.pid);
            w.u64(s.created_ns);
            w.u64(s.started_ns);
            w.opt(s.exit.as_ref(), enc_exit);
            w.str(&s.log_path);
            w.bool(s.log_incomplete);
            b
        };

        // 1. Standalone Response::Status (v1 <-> v1, v2 <-> v2, and byte-exact v1 wire check).
        let status_frame = Frame::Response {
            req_id: 11,
            resp: Response::Status(Box::new(exited_draining.clone())),
        };
        let mut v1_buf = Vec::new();
        assert!(encode_frame_version(
            &mut v1_buf,
            API_VERSION_V1,
            &status_frame
        ));
        let mut expected_v1 = Vec::new();
        expected_v1.extend_from_slice(&FRAME_MAGIC);
        expected_v1.push(API_VERSION_V1);
        expected_v1.push(FrameKind::Response as u8);
        expected_v1.extend_from_slice(&11u32.to_le_bytes());
        expected_v1.push(6); // Response::Status op
        expected_v1.extend_from_slice(&build_v1_status_bytes(&exited_draining));
        assert_eq!(
            v1_buf, expected_v1,
            "v1 Status frame must match pre-R7 bytes exactly"
        );

        // v1 decode preserves unknown drain state (`logs_drained = None`), NEVER
        // synthesizing `Some(true)` for a v1 `Exited` container.
        let (ver, dec_v1) = decode_frame_version(&v1_buf).unwrap();
        assert_eq!(ver, API_VERSION_V1);
        let mut want_v1 = exited_draining.clone();
        want_v1.logs_drained = None;
        let mut running_v1 = running.clone();
        running_v1.logs_drained = None;
        assert_eq!(
            dec_v1,
            Frame::Response {
                req_id: 11,
                resp: Response::Status(Box::new(want_v1.clone())),
            }
        );

        // v2 frame adds exactly 1 byte (`logs_drained`) and preserves `logs_drained = false`.
        let mut v2_buf = Vec::new();
        assert!(encode_frame_version(
            &mut v2_buf,
            API_VERSION_V2,
            &status_frame
        ));
        assert_eq!(v2_buf.len(), v1_buf.len() + 1);
        assert_eq!(v2_buf[3], API_VERSION_V2);
        let (ver2, dec_v2) = decode_frame_version(&v2_buf).unwrap();
        assert_eq!(ver2, API_VERSION_V2);
        assert_eq!(dec_v2, status_frame);

        // Reject v1 header carrying v2 extra byte (trailing bytes) and v2 header missing byte (truncated).
        let mut bad_v1_with_v2_body = v2_buf.clone();
        bad_v1_with_v2_body[3] = API_VERSION_V1;
        assert_eq!(
            decode_frame_version(&bad_v1_with_v2_body),
            Err(DecodeError("trailing bytes"))
        );
        let mut bad_v2_with_v1_body = v1_buf.clone();
        bad_v2_with_v1_body[3] = API_VERSION_V2;
        assert!(decode_frame_version(&bad_v2_with_v1_body).is_err());

        // 2. Response::Containers list (multiple statuses).
        let list_frame = Frame::Response {
            req_id: 12,
            resp: Response::Containers {
                list: vec![exited_draining.clone(), running.clone()],
                more: true,
            },
        };
        let mut list_v1 = Vec::new();
        let mut list_v2 = Vec::new();
        assert!(encode_frame_version(
            &mut list_v1,
            API_VERSION_V1,
            &list_frame
        ));
        assert!(encode_frame_version(
            &mut list_v2,
            API_VERSION_V2,
            &list_frame
        ));
        assert_eq!(list_v2.len(), list_v1.len() + 2);
        assert_eq!(
            decode_frame_version(&list_v1).unwrap(),
            (
                API_VERSION_V1,
                Frame::Response {
                    req_id: 12,
                    resp: Response::Containers {
                        list: vec![want_v1.clone(), running_v1.clone()],
                        more: true,
                    },
                }
            )
        );
        assert_eq!(
            decode_frame_version(&list_v2).unwrap(),
            (API_VERSION_V2, list_frame)
        );

        // 3. Response::SnapshotChunk (sandboxes + containers).
        let snap_frame = Frame::Response {
            req_id: 13,
            resp: Response::SnapshotChunk {
                sandboxes: vec![sandbox.clone()],
                containers: vec![exited_draining, running.clone()],
            },
        };
        let mut snap_v1 = Vec::new();
        let mut snap_v2 = Vec::new();
        assert!(encode_frame_version(
            &mut snap_v1,
            API_VERSION_V1,
            &snap_frame
        ));
        assert!(encode_frame_version(
            &mut snap_v2,
            API_VERSION_V2,
            &snap_frame
        ));
        assert_eq!(snap_v2.len(), snap_v1.len() + 2);
        assert_eq!(
            decode_frame_version(&snap_v1).unwrap(),
            (
                API_VERSION_V1,
                Frame::Response {
                    req_id: 13,
                    resp: Response::SnapshotChunk {
                        sandboxes: vec![sandbox],
                        containers: vec![want_v1, running_v1],
                    },
                }
            )
        );
        assert_eq!(
            decode_frame_version(&snap_v2).unwrap(),
            (API_VERSION_V2, snap_frame)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn request_roundtrip(req_id in any::<u32>(), req in request()) {
            let f = Frame::Request { req_id, req };
            prop_assert_eq!(rt(&f), f);
        }

        #[test]
        fn response_roundtrip(req_id in any::<u32>(), resp in response()) {
            let f = Frame::Response { req_id, resp };
            prop_assert_eq!(rt(&f), f);
        }

        #[test]
        fn event_roundtrip(ev in event()) {
            let f = Frame::Event(ev);
            prop_assert_eq!(rt(&f), f);
        }

        /// Arbitrary bytes behind a valid header never panic; accepted frames re-encode
        /// canonically at their wire version.
        #[test]
        fn decode_arbitrary_never_panics(
            ver in API_VERSION_V1..=API_VERSION_V2,
            kind in 1u8..=3,
            body in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut buf = Vec::with_capacity(HEADER_LEN + body.len());
            buf.extend_from_slice(&FRAME_MAGIC);
            buf.push(ver);
            buf.push(kind);
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&body);
            if let Ok((dec_ver, f)) = decode_frame_version(&buf) {
                prop_assert_eq!(dec_ver, ver);
                let mut again = Vec::new();
                encode_frame_version(&mut again, ver, &f);
                prop_assert_eq!(again, buf);
            }
        }

        /// Single-byte corruption of a valid frame never panics.
        #[test]
        fn decode_mutated_never_panics(ev in event(), idx in any::<usize>(), val in any::<u8>()) {
            let mut buf = Vec::new();
            encode_frame(&mut buf, &Frame::Event(ev));
            let i = idx % buf.len();
            buf[i] = val;
            let _ = decode_frame(&buf);
        }
    }
}
