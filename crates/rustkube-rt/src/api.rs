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
/// Wire protocol version 3 (supports `SCM_RIGHTS` pinned mount source fds on
/// `CreateContainer` via [`MountSpec::source_fd`] / [`MOUNT_FLAG_SOURCE_FD`]).
pub const API_VERSION_V3: u8 = 3;
/// Highest API version supported by this build.
pub const API_VERSION: u8 = API_VERSION_V3;
/// Max frame size (header + body).
pub const MAX_FRAME: usize = 128 * 1024;
/// Header size.
pub const HEADER_LEN: usize = 9;
/// Max fds attached to one API frame (up to 64 pinned `hostPath` mount source
/// fds on `CreateContainer`, or 4 exec fds on `Exec`; well below Linux's
/// `SCM_MAX_FD` of 253).
pub const MAX_API_FDS: usize = 64;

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

/// One pod's user-namespace ID mapping (`0..length` → `host_start..host_start + length`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct UserNsMapping {
    /// First host UID/GID of the range.
    pub host_start: u32,
    /// Number of mapped IDs (multiple of 65536).
    pub length: u32,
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
    /// `spec.shareProcessNamespace`: every container of the pod joins ONE
    /// pod-scoped PID namespace whose PID 1 is a resident, fully confined
    /// reaper (`rustkube-launch pidns-init`: uid/gid 65535, no capabilities,
    /// non-dumpable, `no_new_privs`, chrooted into an empty read-only tmpfs,
    /// `SIGCHLD` ignored so orphans are auto-reaped). The namespace is pinned
    /// at `<sandbox>/pid` (nsfs) and its procfs at `<sandbox>/proc`; the
    /// reaper runs in the pod cgroup leaf [`crate::ids::pidns_init_leaf`],
    /// which `StopPodSandbox` `cgroup.kill`s. Mutually exclusive with
    /// [`Self::host_pid`] (upstream validation; refused `InvalidArgument`).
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
    /// `spec.hostPID`: every container of the pod stays in the **host** PID
    /// namespace (no `CLONE_NEWPID`); its fresh `/proc` shows host PIDs and
    /// keeps the default masked / read-only paths unless `privileged` or
    /// `procMount: Unmasked`. Refused (`InvalidArgument`) with
    /// [`Self::user_ns`] (KEP-127 / upstream `hostUsers: false` validation)
    /// and with [`Self::share_pid`].
    ///
    /// Wire: bit 2 of the flags byte ([`SANDBOX_FLAG_HOST_PID`]): an older
    /// `rustkube-rt` rejects it as malformed (fail closed) instead of
    /// silently isolating the pod.
    pub host_pid: bool,
    /// `spec.hostIPC`: the sandbox creates **no** IPC namespace (no `ipc`
    /// pin); its containers stay in the host IPC namespace. Refused
    /// (`InvalidArgument`) with [`Self::user_ns`]. Wire: bit 3
    /// ([`SANDBOX_FLAG_HOST_IPC`]).
    pub host_ipc: bool,
    /// `spec.hostUsers: false`: per-pod user namespace ID range (`None` = host userns).
    pub user_ns: Option<UserNsMapping>,
}

/// [`SandboxSpec`] flags byte: `spec.shareProcessNamespace`.
pub const SANDBOX_FLAG_SHARE_PID: u8 = 1 << 0;
/// [`SandboxSpec`] flags byte: `spec.hostNetwork`.
pub const SANDBOX_FLAG_HOST_NETWORK: u8 = 1 << 1;
/// [`SandboxSpec`] flags byte: `spec.hostPID`.
pub const SANDBOX_FLAG_HOST_PID: u8 = 1 << 2;
/// [`SandboxSpec`] flags byte: `spec.hostIPC`.
pub const SANDBOX_FLAG_HOST_IPC: u8 = 1 << 3;
const SANDBOX_FLAG_MASK: u8 = SANDBOX_FLAG_SHARE_PID
    | SANDBOX_FLAG_HOST_NETWORK
    | SANDBOX_FLAG_HOST_PID
    | SANDBOX_FLAG_HOST_IPC;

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
/// 4. The resulting `O_PATH` fd stays open and is cloned **recursively**
///    with `open_tree(OPEN_TREE_CLONE | AT_RECURSIVE)` (`rprivate`, so a
///    filesystem mounted beneath the source — e.g. `/var/log` under a
///    staged `hostPath: /` — stays visible instead of the directory it
///    covers) + `move_mount` onto a destination fd resolved with
///    `RESOLVE_IN_ROOT` under the container rootfs fd; the root and every
///    nested submount are then remounted `nodev,nosuid` (plus `ro`; only
///    `nosuid` for an authorized [`MountSpec::devices`] bind).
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
    /// the pinned mount itself and every nested submount it carries (also
    /// under `/dev` and `/proc`).
    pub read_only: bool,
    /// `sub_path` may traverse symlinks that stay beneath `source_root`
    /// (kubelet-owned atomic-writer volumes only).
    pub subpath_symlinks_beneath: bool,
    /// Expected `(st_dev, st_ino)` of `source_root`. **Required** for every
    /// launch: `None` only survives decoding of `127db85` journal/snapshot
    /// records ([`dec_mounts_legacy`]) and is refused at create and start.
    pub root_identity: Option<(u64, u64)>,
    /// `true` for a kubelet-validated `hostPath` volume. `rustkube-rt` never
    /// opens a `hostPath` by pathname: a `host_path` mount MUST arrive with
    /// [`Self::source_fd`] `= true` and its pinned `O_PATH` fd over
    /// `SCM_RIGHTS` on [`Request::CreateContainer`]; a path-only `host_path`
    /// (`source_fd == false`) is refused (no `--volume-root` exemption).
    pub host_path: bool,
    /// `volumeMounts[].mountPropagation` (flags bits 2-3 of the tagged
    /// mount table, [`mount_flags`]): `None` binds `rprivate`,
    /// `HostToContainer` `rslave` (the source's peer group as master),
    /// `Bidirectional` `rshared` (a peer of the source's peer group).
    /// `Bidirectional` is refused at create unless the container holds every
    /// capability (`privileged`, [`crate::launch::PRIVILEGED_CAPS`]), the
    /// mount is writable and the sandbox has no user namespace; the launcher
    /// re-checks all of it and proves the resulting peer-group relation from
    /// the trusted `mountinfo` before the payload runs.
    pub propagation: rk_mount::MountPropagation,
    /// Keep device nodes usable on this bind: the bind (and every submount
    /// it carries) is remounted `nosuid` but **not** `nodev` (flags bit 4 of
    /// the tagged mount table, [`mount_flags`]). Set by the kubelet adapter
    /// only for a `hostPath` volume outside a user namespace: any of a
    /// `privileged: true` container (e.g. `/dev`, so a CSI node plugin can
    /// open `/dev/fuse` and `/dev/null`), or (F-298(a)) a device `hostPath`
    /// (e.g. `/dev/dri`) of a non-privileged one. rt refuses it at create and
    /// at start in a user-namespaced sandbox and for an explicitly
    /// [`ContainerSpec::privileged`] container missing a capability
    /// ([`crate::launch::PRIVILEGED_CAPS`],
    /// [`crate::launch::check_mount_devices`]). For a non-privileged
    /// container `init` keeps device nodes usable only when the launcher
    /// attached its default-deny device program, which then decides every
    /// open; otherwise the start is refused
    /// ([`crate::devcg::DEVCG_REFUSED`], [`crate::launch::check_launch_devcg`]).
    /// The launcher verifies `ST_NOSUID` on the attached bind. Every other
    /// bind stays `nodev,nosuid`.
    ///
    /// Trust boundary: rt enforces the `privileged` / capability / user
    /// namespace rules above and strict source confinement (`--volume-root`
    /// for path-based mounts, passed `SCM_RIGHTS` fds for `hostPath`), while
    /// trusting its privileged CRI client (`rustkube-kubelet-rt`) to restrict
    /// this bit to kubelet-authorized `hostPath` volumes.
    pub devices: bool,
    /// `true` when the bind source is supplied as a pinned file descriptor
    /// passed via `SCM_RIGHTS` with [`Request::CreateContainer`] (the upstream
    /// runc model: kubelet authorizes and opens the `hostPath`, and
    /// `rustkube-rt` only `open_tree`s the received fd, never opening host
    /// paths outside `--volume-root`).
    ///
    /// Wire: bit 5 ([`MOUNT_FLAG_SOURCE_FD`]) of [`mount_flags`], requiring
    /// [`API_VERSION_V3`] on the control socket. Pre-v3 journal records have
    /// bit 5 clear (`source_fd: false`).
    pub source_fd: bool,
    /// Opt into non-recursive read-only enforcement on this bind mount
    /// (default `false` = recursive read-only across the cloned subtree,
    /// F-287). Wire: bit 6 ([`MOUNT_FLAG_NON_RECURSIVE_READ_ONLY`]). Only
    /// valid when [`Self::read_only`] is `true`.
    pub non_recursive_read_only: bool,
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

/// Container seccomp profile (`securityContext.seccompProfile`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum SeccompProfile {
    /// No seccomp filter (`Unconfined` or unset).
    #[default]
    Unconfined,
    /// Built-in runtime default seccomp BPF filter (`RuntimeDefault`).
    RuntimeDefault,
    /// Node-local seccomp profile path (`Localhost`).
    Localhost(String),
}

impl SeccompProfile {
    /// `true` when no seccomp profile is requested (`Unconfined`).
    #[must_use]
    pub const fn is_unconfined(&self) -> bool {
        matches!(self, Self::Unconfined)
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
    /// Cgroup v1-scale CPU shares (`2..=262144`, `0` = unset), converted to cgroup v2 `cpu.weight`.
    pub cpu_shares: u64,
    /// Target container whose PID namespace this container joins (ephemeral
    /// `targetContainerName`; `None` = fresh PID namespace).
    pub pid_target: Option<ContainerId>,
    /// Effective seccomp profile (container-or-pod-inherited).
    pub seccomp_profile: SeccompProfile,
    /// Explicit `securityContext.privileged: true` authorization from the
    /// kubelet ([`PRIVILEGED_WIRE_TAG`]): never inferred from
    /// [`Self::capabilities`]. Required (together with every capability) for
    /// a `Bidirectional` mount ([`crate::launch::check_mount_propagation`]) and
    /// to disable `/proc` and volume kernel-fs hardening.
    pub privileged: bool,
    /// `securityContext.procMount: Unmasked` ([`UNMASKED_PROC_MOUNT_WIRE_TAG`]):
    /// skips default masked/read-only `/proc` and `/sys` paths for a
    /// non-privileged container (still hardens volume kernel pseudo-fs).
    pub unmasked_proc_mount: bool,
    /// Name of a loaded `AppArmor` profile the payload (and every exec
    /// session) starts in ([`APPARMOR_WIRE_TAG`]; `localhost/<name>` /
    /// `type: Localhost`), or the runtime's default profile
    /// [`crate::apparmor::DEFAULT_PROFILE`] the kubelet sends for
    /// `RuntimeDefault` and an unset profile (F-289, loaded at create on
    /// first use). `None` = no profile is applied (`Unconfined`, privileged,
    /// or a host without `AppArmor` support). Validated at
    /// create ([`apparmor_profile_name_ok`]; the host must have `AppArmor`
    /// enabled and the profile loaded) and applied fail-closed through
    /// `/proc/thread-self/attr/apparmor/exec` before the payload's `execve`.
    pub apparmor_profile: Option<String>,
    /// F-300: device nodes a device plugin allocated to this container
    /// ([`DEVICES_WIRE_TAG`]). Each host node travels as an `O_PATH` fd
    /// (after the mount fds, in this order); rt resolves
    /// [`DeviceSpec::kind`] / `major` / `minor` from that fd alone.
    pub devices: Vec<DeviceSpec>,
    /// Optional non-default graceful stop signal (`1..=64`, excluding default
    /// `SIGTERM = 15`). Carried via [`STOP_SIGNAL_WIRE_TAG`].
    pub stop_signal: Option<i32>,
    /// Optional Linux `oom_score_adj` (`-1000..=1000`).
    pub oom_score_adj: Option<i32>,
}

/// F-300: one device node a device plugin allocated to a container
/// (upstream `DeviceSpec`: `container_path` + `permissions`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceSpec {
    /// Where the node appears in the container (normalized absolute path).
    pub container_path: String,
    /// Non-empty subset of [`DEVICE_ACCESS_READ`] / [`DEVICE_ACCESS_WRITE`] /
    /// [`DEVICE_ACCESS_MKNOD`] (upstream `"rwm"`).
    pub access: u8,
    /// Node type, resolved by rt from the passed fd ([`DeviceKind::Unresolved`]
    /// on a create request: the client never names the node it grants).
    pub kind: DeviceKind,
    /// Device major number (resolved by rt; `0` while unresolved).
    pub major: u32,
    /// Device minor number (resolved by rt; `0` while unresolved).
    pub minor: u32,
}

/// [`DeviceSpec::kind`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum DeviceKind {
    /// Not resolved yet (what a create request carries).
    #[default]
    Unresolved = 0,
    /// Character device (`S_IFCHR`).
    Char = 1,
    /// Block device (`S_IFBLK`).
    Block = 2,
}

impl DeviceKind {
    const fn from_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Unresolved),
            1 => Some(Self::Char),
            2 => Some(Self::Block),
            _ => None,
        }
    }
}

/// [`DeviceSpec::access`] bit: mknod (`m`); the kernel's `BPF_DEVCG_ACC_MKNOD`
/// ([`crate::devcg::ACC_MKNOD`]), so the mask is a device-cgroup rule as is.
pub const DEVICE_ACCESS_MKNOD: u8 = 1;
/// [`DeviceSpec::access`] bit: read (`r`, `BPF_DEVCG_ACC_READ`).
pub const DEVICE_ACCESS_READ: u8 = 2;
/// [`DeviceSpec::access`] bit: write (`w`, `BPF_DEVCG_ACC_WRITE`).
pub const DEVICE_ACCESS_WRITE: u8 = 4;
const _: () = assert!(
    DEVICE_ACCESS_MKNOD == crate::devcg::ACC_MKNOD
        && DEVICE_ACCESS_READ == crate::devcg::ACC_READ
        && DEVICE_ACCESS_WRITE == crate::devcg::ACC_WRITE
);
const DEVICE_ACCESS_MASK: u8 = DEVICE_ACCESS_READ | DEVICE_ACCESS_WRITE | DEVICE_ACCESS_MKNOD;
/// Most device mappings one container may carry.
pub const MAX_DEVICES: usize = 64;

/// The [`DeviceSpec::access`] bits of an upstream permissions string
/// (`"rwm"` subset); `None` for an empty string or any other letter.
#[must_use]
pub fn device_access_of(perms: &str) -> Option<u8> {
    let mut bits = 0u8;
    for c in perms.chars() {
        bits |= match c {
            'r' => DEVICE_ACCESS_READ,
            'w' => DEVICE_ACCESS_WRITE,
            'm' => DEVICE_ACCESS_MKNOD,
            _ => return None,
        };
    }
    (bits != 0).then_some(bits)
}

/// `true` for a profile name the runtime accepts on the wire and writes to
/// `attr/apparmor/exec`: non-empty, at most [`APPARMOR_PROFILE_NAME_MAX`]
/// bytes, no NUL, no line break and no leading/trailing whitespace (the
/// kernel splits the `exec <name>` command at the first space and strips
/// trailing whitespace, so such a name could never name what was asked).
#[must_use]
pub fn apparmor_profile_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= APPARMOR_PROFILE_NAME_MAX
        && name.trim() == name
        && !name.contains(['\0', '\n', '\r'])
}

/// Longest accepted `AppArmor` profile name (bytes).
pub const APPARMOR_PROFILE_NAME_MAX: usize = 4000;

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
    /// F-340: the sandbox's state could not be established (a namespace
    /// pin, its directory, its shared PID namespace or its user namespace
    /// could not be checked: `EMFILE`, `EACCES`, …): neither adopt nor tear
    /// it down; no container is launched into it; ask again. Sent only in
    /// reply to [`Request::ListSandboxesV3`].
    Unknown = 3,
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
    /// [`Request::ExecOwned`] of a `tty: true` session whose pty starts at
    /// the client's terminal size (`rows` x `cols`, both non-zero): rt sets it
    /// on the master BEFORE the session is forked, so the command never runs
    /// on a `0x0` terminal (upstream applies the first channel-4 resize before
    /// the exec'd process starts). Same reply and [`Request::ExecAck`]
    /// contract as `ExecOwned`. An rt that predates it cannot decode it and
    /// drops the connection, so clients probe support first with an empty
    /// `argv` (refused with `InvalidArgument`, nothing runs).
    ExecOwnedTty {
        /// Target container.
        id: ContainerId,
        /// argv.
        argv: Vec<String>,
        /// Initial terminal rows.
        rows: u16,
        /// Initial terminal columns.
        cols: u16,
    },
    /// [`Request::ExecOwned`] (sized like [`Request::ExecOwnedTty`] when
    /// `tty` and both `rows` and `cols` are non-zero; `0` = no initial size)
    /// whose answer, [`Response::ExecWithStatus`], may carry the session's
    /// **exit-status socket** as the last fd: on a host without a trusted
    /// `PIDFD_INFO_EXIT` (`< 6.15`, or rt `--exit-info fallback`) the
    /// session's parent launcher relays its `waitpid` status there as one
    /// `wire` record (`op` = `launch::EXEC_STATUS_RECORD`, `status` = the raw
    /// `wait(2)` status). Same [`Request::ExecAck`] contract as `ExecOwned`.
    /// An rt that predates it cannot decode it and drops the connection, so
    /// clients probe support first with an empty `argv` (refused with
    /// `InvalidArgument`, nothing runs).
    ExecWithStatus {
        /// Target container.
        id: ContainerId,
        /// argv.
        argv: Vec<String>,
        /// Allocate a pty.
        tty: bool,
        /// Initial terminal rows (`tty` only; `0` = unsized).
        rows: u16,
        /// Initial terminal columns (`tty` only; `0` = unsized).
        cols: u16,
    },
    /// F-303: what this rt supports, answered with
    /// [`Response::Capabilities`]. An rt that predates it cannot decode it
    /// and drops the connection (rc11 / rc12): the client then falls back
    /// to probing.
    Capabilities,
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
    /// In-place resize: rewrite `memory.max` / `cpu.max` / `cpu.weight` of a **running**
    /// container's own cgroup leaf without restarting it (`0` = unlimited / unset).
    /// Nothing outside that leaf is touched and `pids.max` is left alone; see
    /// [`crate::cgroup::update_limits`].
    UpdateContainerResources {
        /// Id.
        id: ContainerId,
        /// `memory.max` bytes (0 = unlimited).
        memory_max: u64,
        /// `cpu.max` quota µs (0 = unlimited).
        cpu_quota_us: u32,
        /// `cpu.max` period µs (0 = 100000).
        cpu_period_us: u32,
        /// CPU shares (`2..=262144`, 0 = unset) converted to `cpu.weight`.
        cpu_shares: u64,
    },
    /// In-place resize (or initial setup) of a pod sandbox's parent cgroup (`pod-<uid>`).
    UpdatePodResources {
        /// Owning pod.
        pod_uid: PodUid,
        /// `memory.max` bytes (0 = unlimited).
        memory_max: u64,
        /// `cpu.max` quota µs (0 = unlimited).
        cpu_quota_us: u32,
        /// `cpu.max` period µs (0 = 100000).
        cpu_period_us: u32,
        /// CPU shares (`2..=262144`, 0 = unset) converted to `cpu.weight`.
        cpu_shares: u64,
    },
    /// Extended sandbox list carrying per-sandbox `user_ns` metadata (answered
    /// with [`Response::SandboxesV2`]; v1 [`Self::ListSandboxes`] stays wire-identical
    /// for mixed-version upgrades).
    ListSandboxesV2,
    /// F-340: [`Self::ListSandboxesV2`] in which a sandbox whose state could
    /// not be established is listed [`SandboxState::Unknown`] instead of
    /// failing the whole list (answered with [`Response::SandboxesV2`]).
    /// Sent only to an rt advertising [`CAP_SANDBOX_UNKNOWN`].
    ListSandboxesV3,
    /// Extended snapshot carrying per-sandbox `user_ns` metadata (answered with
    /// [`Response::SnapshotChunkV2`] + [`Response::SnapshotEnd`]; v1
    /// [`Self::Snapshot`] stays wire-identical for mixed-version upgrades).
    SnapshotV2,
    /// Single-sandbox status query by pod UID (answered with
    /// [`Response::SandboxesV2`] containing 0 or 1 item): avoids serializing
    /// every sandbox on the node for per-pod observation.
    SandboxStatus(PodUid),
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
        /// Whether this runtime enforces cgroups and supports in-place resource updates.
        resource_update: bool,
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
    /// [`Request::ExecWithStatus`] started: fds as [`Self::Exec`], followed by
    /// the exit-status socket iff `exit_relay`.
    ExecWithStatus {
        /// pid of the exec'd process.
        pid: i32,
        /// pty mode (`[pidfd, master]`) vs pipes (`[pidfd, stdin, stdout, stderr]`).
        tty: bool,
        /// The last fd is the session's exit-status socket.
        exit_relay: bool,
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
    /// Extended sandbox list chunk carrying per-sandbox `user_ns` metadata
    /// (reply to [`Request::ListSandboxesV2`]).
    SandboxesV2 {
        /// Items.
        list: Vec<SandboxStatus>,
        /// More chunks follow.
        more: bool,
    },
    /// Extended snapshot chunk carrying per-sandbox `user_ns` metadata
    /// (reply to [`Request::SnapshotV2`]).
    SnapshotChunkV2 {
        /// Sandboxes in this chunk.
        sandboxes: Vec<SandboxStatus>,
        /// Containers in this chunk.
        containers: Vec<ContainerStatus>,
    },
    /// Reply to [`Request::Capabilities`]: `CAP_*` bits; unknown bits are
    /// ignored by the client.
    Capabilities {
        /// `CAP_*` bits.
        bits: u64,
    },
}

// [`Response::Capabilities`] bit table: mask values (single-bit powers of
// two, one per feature, never reused); the next free one is 16.
//   1 = CAP_APPARMOR_LOCALHOST (F-303)
//   2 = CAP_DEVICE_CGROUP (F-301)
//   4 = CAP_DEVICE_MAPPINGS (F-300)
//   8 = CAP_SANDBOX_UNKNOWN (F-340)
// A client treats an unknown bit as absent and an rt that predates the
// request (connection dropped) as having none of them.

/// [`Response::Capabilities`] bit: this rt applies a container's
/// `Localhost` `AppArmor` profile to its init and to every exec (F-286).
pub const CAP_APPARMOR_LOCALHOST: u64 = 1;

/// [`Response::Capabilities`] bit: this rt attaches the default-deny device
/// cgroup program to every non-privileged container leaf **right now**
/// (F-301): its start-up probe ([`crate::devcg::probe_attach`]) or its last
/// non-privileged launch attached one. Unlike [`CAP_APPARMOR_LOCALHOST`] it
/// can change while the rt runs (a launch refused by the host clears it, a
/// later one that attaches sets it again). Absent: the host refuses `bpf(2)`
/// (containers run with `nodev` on every mount and no device program, and a
/// `hostPath` device bind is refused, [`crate::devcg::DEVCG_REFUSED`]), the
/// rt runs `--isolation none` (no leaf, so no program), or the rt predates
/// it.
pub const CAP_DEVICE_CGROUP: u64 = 2;

/// [`Response::Capabilities`] bit: this rt creates a container's
/// device-plugin devices ([`ContainerSpec::devices`], passed as fds) and
/// allows them in its device cgroup (F-300). Set only under
/// `--isolation full` where a device program can be queried, so a
/// container allocated devices is never created without them.
pub const CAP_DEVICE_MAPPINGS: u64 = 4;

/// [`Response::Capabilities`] bit: this rt answers
/// [`Request::ListSandboxesV3`] (a per-sandbox [`SandboxState::Unknown`]
/// instead of a failed list) (F-340).
pub const CAP_SANDBOX_UNKNOWN: u64 = 8;

/// Every assigned [`Response::Capabilities`] mask (add new ones here).
const CAP_MASKS: &[u64] = &[
    CAP_APPARMOR_LOCALHOST,
    CAP_DEVICE_CGROUP,
    CAP_DEVICE_MAPPINGS,
    CAP_SANDBOX_UNKNOWN,
];
// BCE: `const` assertion loop bounded by `CAP_MASKS.len()`; OOB is a compile error.
#[allow(clippy::indexing_slicing)]
const _: () = {
    let mut i = 0;
    while i < CAP_MASKS.len() {
        assert!(
            CAP_MASKS[i].is_power_of_two(),
            "capability masks are single bits"
        );
        let mut j = i + 1;
        while j < CAP_MASKS.len() {
            assert!(
                CAP_MASKS[i] != CAP_MASKS[j],
                "capability masks are distinct"
            );
            j += 1;
        }
        i += 1;
    }
};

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
/// ([`API_VERSION_V1`]..=[`API_VERSION_V3`]). Returns `false` if `version` is
/// unsupported, any field was clamped, or the encoded frame exceeds [`MAX_FRAME`].
pub fn encode_frame_version(out: &mut Vec<u8>, version: u8, frame: &Frame) -> bool {
    out.clear();
    if !matches!(version, API_VERSION_V1..=API_VERSION_V3) {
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

/// Encodes `Frame::Event(ev)` by reference without cloning `ev`.
pub(crate) fn encode_event_frame(out: &mut Vec<u8>, version: u8, ev: &Event) -> bool {
    out.clear();
    if !matches!(version, API_VERSION_V1..=API_VERSION_V3) {
        return false;
    }
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(version);
    out.push(FrameKind::Event as u8);
    out.extend_from_slice(&0u32.to_le_bytes());
    let mut w = Writer::new(out);
    enc_event(&mut w, ev);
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

/// Tag for a trailing [`UserNsMapping`] on EOF-delimited [`SandboxSpec`] records
/// (`SandboxCreated` journal events and `CreateSandbox` requests). Absent (`EOF`)
/// means `user_ns: None`, keeping full backward compatibility with pre-userns
/// journals.
pub const SANDBOX_USERNS_TAG_V1: u8 = 1;

fn enc_user_ns(w: &mut Writer<'_>, u: UserNsMapping) {
    w.u32(u.host_start);
    w.u32(u.length);
}

fn enc_sandbox_spec_base(w: &mut Writer<'_>, s: &SandboxSpec) {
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
    if s.host_pid {
        flags |= SANDBOX_FLAG_HOST_PID;
    }
    if s.host_ipc {
        flags |= SANDBOX_FLAG_HOST_IPC;
    }
    w.u8(flags);
}

/// Optional trailing extension tag for `ContainerSpec::cpu_shares`.
pub const CPU_SHARES_WIRE_TAG: u8 = 0xC1;
/// Optional trailing extension tag for `ContainerSpec::seccomp_profile`.
pub const SECCOMP_WIRE_TAG: u8 = 0xC2;
/// Optional trailing extension tag for stdio flags (`stdin`/`stdin_once`/`tty`)
/// when carried on a [`CONTAINER_EXT_WIRE_V2`] tail.
pub const STDIO_FLAGS_WIRE_TAG: u8 = 0xC3;
/// Optional trailing extension tag for [`ContainerSpec::privileged`]
/// (payload `1`; absent = `false`, so every released layout is unchanged
/// and an older rt refuses the tag instead of dropping the authorization).
pub const PRIVILEGED_WIRE_TAG: u8 = 0xC4;
/// Optional trailing extension tag for [`ContainerSpec::unmasked_proc_mount`]
/// (payload `1`; absent = `false`, so every released layout is unchanged
/// and an older rt refuses the tag instead of silently masking `/proc`).
/// Always the last tag (follows [`PRIVILEGED_WIRE_TAG`] when both are set).
pub const UNMASKED_PROC_MOUNT_WIRE_TAG: u8 = 0xC5;
/// Optional trailing extension tag for [`ContainerSpec::apparmor_profile`]
/// (payload: the profile name, [`apparmor_profile_name_ok`]). Absent =
/// `None`, so every released layout is unchanged and an older rt refuses the
/// tag instead of starting the container unconfined. Follows the
/// `cpu_shares` / seccomp / stdio tags and precedes [`PRIVILEGED_WIRE_TAG`].
pub const APPARMOR_WIRE_TAG: u8 = 0xC6;
/// F-300: optional trailing extension tag for [`ContainerSpec::devices`]
/// (payload: `u32` count `1..=`[`MAX_DEVICES`], then per device
/// `container_path`, `access`, `kind`, `major`, `minor`). Absent = no
/// devices, so every released layout is unchanged and an older rt refuses
/// the tag instead of starting the container without its devices. Follows
/// [`APPARMOR_WIRE_TAG`] and precedes [`PRIVILEGED_WIRE_TAG`].
pub const DEVICES_WIRE_TAG: u8 = 0xC7;
/// Optional trailing extension tag for [`ContainerSpec::stop_signal`]
/// (payload: `u8` Linux signal number `1..=64`, excluding default `15 = SIGTERM`).
/// Absent = default `SIGTERM`, so every released layout is unchanged.
/// Follows [`UNMASKED_PROC_MOUNT_WIRE_TAG`].
pub const STOP_SIGNAL_WIRE_TAG: u8 = 0xC8;
/// Optional trailing extension tag for [`ContainerSpec::oom_score_adj`] (`i32` in `-1000..=1000`).
pub const OOM_SCORE_ADJ_WIRE_TAG: u8 = 0xC9;
pub use crate::oom::canonical_oom_score_adj;

/// Returns the canonical non-default stop signal (`1..=64`, excluding `15 = SIGTERM`).
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub const fn canonical_stop_signal(sig: Option<i32>) -> Option<u8> {
    match sig {
        Some(s) if s >= 1 && s <= 64 && s != 15 => Some(s as u8),
        _ => None,
    }
}

fn stdio_flags_of(s: &ContainerSpec) -> u8 {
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
    flags
}

/// Encodes optional trailing container extension tags (`cpu_shares`, `seccomp_profile`).
pub fn enc_container_ext_tags(w: &mut Writer<'_>, cpu_shares: u64, seccomp: &SeccompProfile) {
    enc_container_ext_tags_with_stdio(w, cpu_shares, seccomp, 0);
}

/// `true` when `s` carries any optional extension tag outside a
/// [`CONTAINER_EXT_WIRE_V2`] / [`SPEC_TAIL_WIRE_V2`] tail (`cpu_shares`,
/// a non-`Unconfined` seccomp profile, [`ContainerSpec::privileged`],
/// [`ContainerSpec::unmasked_proc_mount`], [`ContainerSpec::apparmor_profile`]).
#[must_use]
pub fn has_container_ext_tags(s: &ContainerSpec) -> bool {
    s.cpu_shares > 0
        || !s.seccomp_profile.is_unconfined()
        || s.privileged
        || s.unmasked_proc_mount
        || s.apparmor_profile.is_some()
        || !s.devices.is_empty()
        || canonical_stop_signal(s.stop_signal).is_some()
        || canonical_oom_score_adj(s.oom_score_adj).is_some()
}

/// The optional extension tags of `s` (`cpu_shares`, `seccomp_profile`,
/// [`PRIVILEGED_WIRE_TAG`], [`UNMASKED_PROC_MOUNT_WIRE_TAG`]) for a
/// [`MOUNTS_WIRE_V1`] / [`SPEC_TAIL_WIRE_V2`] tail (stdio flags live in the
/// latter's header).
pub fn enc_container_spec_ext_tags(w: &mut Writer<'_>, s: &ContainerSpec) {
    enc_ext_tags(w, s.cpu_shares, &s.seccomp_profile, 0, Some(s));
}

/// Like [`enc_container_ext_tags`], also encoding non-zero stdio flags.
pub fn enc_container_ext_tags_with_stdio(
    w: &mut Writer<'_>,
    cpu_shares: u64,
    seccomp: &SeccompProfile,
    stdio_flags: u8,
) {
    enc_ext_tags(w, cpu_shares, seccomp, stdio_flags, None);
}

/// `security`: the spec whose `AppArmor` / device / privileged / procMount
/// tags follow (`None`: none of them).
fn enc_ext_tags(
    w: &mut Writer<'_>,
    cpu_shares: u64,
    seccomp: &SeccompProfile,
    stdio_flags: u8,
    security: Option<&ContainerSpec>,
) {
    if cpu_shares > 0 {
        w.u8(CPU_SHARES_WIRE_TAG);
        w.u64(cpu_shares);
    }
    match seccomp {
        SeccompProfile::Unconfined => {}
        SeccompProfile::RuntimeDefault => {
            w.u8(SECCOMP_WIRE_TAG);
            w.u8(1);
        }
        SeccompProfile::Localhost(p) => {
            w.u8(SECCOMP_WIRE_TAG);
            w.u8(2);
            w.str(p);
        }
    }
    if stdio_flags != 0 {
        w.u8(STDIO_FLAGS_WIRE_TAG);
        w.u8(stdio_flags);
    }
    let Some(s) = security else {
        return;
    };
    if let Some(name) = s.apparmor_profile.as_deref() {
        w.u8(APPARMOR_WIRE_TAG);
        w.str(name);
    }
    if !s.devices.is_empty() {
        w.u8(DEVICES_WIRE_TAG);
        enc_devices(w, &s.devices);
    }
    if s.privileged {
        w.u8(PRIVILEGED_WIRE_TAG);
        w.u8(1);
    }
    if s.unmasked_proc_mount {
        w.u8(UNMASKED_PROC_MOUNT_WIRE_TAG);
        w.u8(1);
    }
    if let Some(sig) = canonical_stop_signal(s.stop_signal) {
        w.u8(STOP_SIGNAL_WIRE_TAG);
        w.u8(sig);
    }
    if let Some(score) = canonical_oom_score_adj(s.oom_score_adj) {
        w.u8(OOM_SCORE_ADJ_WIRE_TAG);
        w.i32(score);
    }
}

fn enc_devices(w: &mut Writer<'_>, devices: &[DeviceSpec]) {
    let n = w.len(devices.len());
    for d in devices.iter().take(n) {
        w.str(&d.container_path);
        w.u8(d.access);
        w.u8(d.kind as u8);
        w.u32(d.major);
        w.u32(d.minor);
    }
}

/// Decodes a [`DEVICES_WIRE_TAG`] payload: `1..=`[`MAX_DEVICES`] entries,
/// each with a non-empty `rwm` access mask and a known kind; an unresolved
/// entry carries no numbers. Path checks are the create handler's.
fn dec_devices(r: &mut Reader<'_>) -> Result<Vec<DeviceSpec>, DecodeError> {
    // Minimum entry: empty string (4) + access + kind + major + minor.
    let n = r.len(14)?;
    if n == 0 || n > MAX_DEVICES {
        return Err(DecodeError("device count"));
    }
    let mut devices = Vec::with_capacity(n);
    for _ in 0..n {
        let container_path = r.string()?;
        let access = r.u8()?;
        if access == 0 || access & !DEVICE_ACCESS_MASK != 0 {
            return Err(DecodeError("device access"));
        }
        let kind = DeviceKind::from_code(r.u8()?).ok_or(DecodeError("device kind"))?;
        let major = r.u32()?;
        let minor = r.u32()?;
        if kind == DeviceKind::Unresolved && (major != 0 || minor != 0) {
            return Err(DecodeError("unresolved device with numbers"));
        }
        devices.push(DeviceSpec {
            container_path,
            access,
            kind,
            major,
            minor,
        });
    }
    Ok(devices)
}

/// Decodes optional trailing container extension tags (`cpu_shares`, `seccomp_profile`).
///
/// # Errors
/// Malformed or duplicated/out-of-order extension tags.
pub fn dec_container_ext_tags(r: &mut Reader<'_>) -> Result<(u64, SeccompProfile), DecodeError> {
    let t = dec_ext_tags(r, false)?;
    if t.privileged
        || t.unmasked_proc_mount
        || t.apparmor_profile.is_some()
        || !t.devices.is_empty()
        || t.stop_signal.is_some()
        || t.oom_score_adj.is_some()
    {
        return Err(DecodeError("security ext tag in a legacy tail"));
    }
    debug_assert_eq!(t.stdio, 0);
    Ok((t.cpu_shares, t.seccomp))
}

/// Decoded optional container extension tags.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExtTags {
    /// [`CPU_SHARES_WIRE_TAG`].
    pub cpu_shares: u64,
    /// [`SECCOMP_WIRE_TAG`].
    pub seccomp: SeccompProfile,
    /// [`STDIO_FLAGS_WIRE_TAG`] (only on a [`CONTAINER_EXT_WIRE_V2`] tail).
    pub stdio: u8,
    /// [`PRIVILEGED_WIRE_TAG`].
    pub privileged: bool,
    /// [`UNMASKED_PROC_MOUNT_WIRE_TAG`].
    pub unmasked_proc_mount: bool,
    /// [`APPARMOR_WIRE_TAG`].
    pub apparmor_profile: Option<String>,
    /// [`DEVICES_WIRE_TAG`].
    pub devices: Vec<DeviceSpec>,
    /// [`STOP_SIGNAL_WIRE_TAG`].
    pub stop_signal: Option<i32>,
    /// [`OOM_SCORE_ADJ_WIRE_TAG`].
    pub oom_score_adj: Option<i32>,
}

/// Decodes the optional extension tags of a [`MOUNTS_WIRE_V1`] /
/// [`SPEC_TAIL_WIRE_V2`] tail, including [`PRIVILEGED_WIRE_TAG`] and
/// [`UNMASKED_PROC_MOUNT_WIRE_TAG`] (stdio flags are refused there).
///
/// # Errors
/// Malformed or duplicated/out-of-order extension tags.
pub fn dec_container_spec_ext_tags(r: &mut Reader<'_>) -> Result<ExtTags, DecodeError> {
    dec_ext_tags(r, false)
}

fn dec_ext_tags(r: &mut Reader<'_>, allow_stdio: bool) -> Result<ExtTags, DecodeError> {
    let mut shares = 0u64;
    let mut seccomp = SeccompProfile::Unconfined;
    let mut stdio = 0u8;
    let mut privileged = false;
    let mut unmasked_proc_mount = false;
    let mut apparmor: Option<String> = None;
    let mut devices: Vec<DeviceSpec> = Vec::new();
    let mut stop_signal: Option<i32> = None;
    let mut oom_score_adj: Option<i32> = None;
    let mut saw_shares = false;
    let mut saw_seccomp = false;
    let mut saw_stdio = false;
    while r.remaining() > 0 {
        match r.u8()? {
            // Always the last tag; payload `i32` in `-1000..=1000`.
            OOM_SCORE_ADJ_WIRE_TAG if oom_score_adj.is_none() => {
                let score = r.i32()?;
                if !(-1000..=1000).contains(&score) {
                    return Err(DecodeError("oom_score_adj ext"));
                }
                oom_score_adj = Some(score);
            }
            _ if oom_score_adj.is_some() => {
                return Err(DecodeError("container ext tag after oom_score_adj"));
            }
            STOP_SIGNAL_WIRE_TAG if stop_signal.is_none() => {
                let sig = i32::from(r.u8()?);
                if !(1..=64).contains(&sig) || sig == 15 {
                    return Err(DecodeError("stop_signal ext"));
                }
                stop_signal = Some(sig);
            }
            _ if stop_signal.is_some() => {
                return Err(DecodeError("container ext tag after stop_signal"));
            }
            UNMASKED_PROC_MOUNT_WIRE_TAG if !unmasked_proc_mount => {
                if r.u8()? != 1 {
                    return Err(DecodeError("unmasked_proc_mount ext"));
                }
                unmasked_proc_mount = true;
            }
            _ if unmasked_proc_mount => {
                return Err(DecodeError("container ext tag after unmasked_proc_mount"));
            }
            PRIVILEGED_WIRE_TAG if !privileged => {
                if r.u8()? != 1 {
                    return Err(DecodeError("privileged ext"));
                }
                privileged = true;
            }
            _ if privileged => return Err(DecodeError("container ext tag after privileged")),
            DEVICES_WIRE_TAG if devices.is_empty() => devices = dec_devices(r)?,
            _ if !devices.is_empty() => return Err(DecodeError("container ext tag after devices")),
            APPARMOR_WIRE_TAG if apparmor.is_none() => {
                let name = r.string()?;
                if !apparmor_profile_name_ok(&name) {
                    return Err(DecodeError("apparmor profile name"));
                }
                apparmor = Some(name);
            }
            _ if apparmor.is_some() => return Err(DecodeError("container ext tag after apparmor")),
            CPU_SHARES_WIRE_TAG if !saw_shares && !saw_seccomp && !saw_stdio => {
                let s = r.u64()?;
                if s == 0 {
                    return Err(DecodeError("zero cpu_shares ext"));
                }
                shares = s;
                saw_shares = true;
            }
            SECCOMP_WIRE_TAG if !saw_seccomp && !saw_stdio => {
                seccomp = match r.u8()? {
                    1 => SeccompProfile::RuntimeDefault,
                    2 => SeccompProfile::Localhost(r.string()?),
                    _ => return Err(DecodeError("seccomp profile kind")),
                };
                saw_seccomp = true;
            }
            STDIO_FLAGS_WIRE_TAG if allow_stdio && !saw_stdio => {
                let flags = r.u8()?;
                if flags == 0 || (flags & !SPEC_FLAG_MASK) != 0 {
                    return Err(DecodeError("spec tail flags"));
                }
                stdio = flags;
                saw_stdio = true;
            }
            _ => return Err(DecodeError("container ext tag")),
        }
    }
    Ok(ExtTags {
        cpu_shares: shares,
        seccomp,
        stdio,
        privileged,
        unmasked_proc_mount,
        apparmor_profile: apparmor,
        devices,
        stop_signal,
        oom_score_adj,
    })
}

pub(crate) fn enc_sandbox_spec_tail(w: &mut Writer<'_>, s: &SandboxSpec) {
    enc_sandbox_spec_base(w, s);
    if let Some(u) = s.user_ns {
        w.u8(SANDBOX_USERNS_TAG_V1);
        enc_user_ns(w, u);
    }
}

/// Encodes a container spec (also used by the journal): the base fields,
/// then the trailing extension/mount table in its most compact released layout.
pub fn enc_container_spec(w: &mut Writer<'_>, s: &ContainerSpec) {
    enc_container_spec_fields(w, s);
    if s.pid_target.is_some() {
        enc_container_ext_spec(w, s);
    } else if needs_spec_tail_v2(s) {
        enc_spec_tail_v2(w, s);
        enc_container_spec_ext_tags(w, s);
    } else if has_container_ext_tags(s) {
        enc_mounts(w, &s.mounts);
        enc_container_spec_ext_tags(w, s);
    } else {
        enc_mounts_tail(w, &s.mounts);
    }
}

/// P1-5: `true` for a **non-empty** mount table made only of path-only
/// grants exactly as `127db85` encoded them (no `sub_path`, no
/// `subpath_symlinks_beneath`, no `root_identity`, no `host_path`, no
/// `mountPropagation`, no `devices`) — i.e. what
/// [`dec_mounts_legacy`] produces. Such a table is re-encoded in that same
/// compact layout ([`enc_mounts_legacy`]), never grown into the tagged one.
#[must_use]
pub fn is_legacy_mount_table(mounts: &[MountSpec]) -> bool {
    !mounts.is_empty()
        && mounts.iter().all(|m| {
            m.root_identity.is_none()
                && m.sub_path.is_empty()
                && !m.subpath_symlinks_beneath
                && !m.host_path
                && !m.source_fd
                && m.propagation == rk_mount::MountPropagation::None
                && !m.devices
                && !m.non_recursive_read_only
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
/// Version tag of the trailing container extension table (mounts + `pid_target`).
pub const CONTAINER_EXT_WIRE_V2: u8 = 3;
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

/// Decoded container-spec tail fields (mounts + optional stdio / resize / pid_target / seccomp).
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
    /// Ephemeral target container PID namespace.
    pub pid_target: Option<ContainerId>,
    /// Cgroup v1-scale CPU shares.
    pub cpu_shares: u64,
    /// Effective seccomp profile.
    pub seccomp_profile: SeccompProfile,
    /// [`ContainerSpec::privileged`] ([`PRIVILEGED_WIRE_TAG`]).
    pub privileged: bool,
    /// [`ContainerSpec::unmasked_proc_mount`] ([`UNMASKED_PROC_MOUNT_WIRE_TAG`]).
    pub unmasked_proc_mount: bool,
    /// [`ContainerSpec::apparmor_profile`] ([`APPARMOR_WIRE_TAG`]).
    pub apparmor_profile: Option<String>,
    /// [`ContainerSpec::devices`] ([`DEVICES_WIRE_TAG`]).
    pub devices: Vec<DeviceSpec>,
    /// [`ContainerSpec::stop_signal`] ([`STOP_SIGNAL_WIRE_TAG`]).
    pub stop_signal: Option<i32>,
    /// [`ContainerSpec::oom_score_adj`] ([`OOM_SCORE_ADJ_WIRE_TAG`]).
    pub oom_score_adj: Option<i32>,
}

/// Encodes the trailing mounts + optional `pid_target` + optional `cpu_shares`
/// of a container spec. When both extensions are unset, delegates to
/// [`enc_mounts_tail`] so existing wire/journal layouts are byte-for-byte
/// unchanged.
pub fn enc_container_tail(
    w: &mut Writer<'_>,
    mounts: &[MountSpec],
    pid_target: Option<ContainerId>,
    cpu_shares: u64,
) {
    enc_container_tail_full(
        w,
        mounts,
        pid_target,
        cpu_shares,
        &SeccompProfile::Unconfined,
    );
}

/// Like [`enc_container_tail`], also encoding a non-default [`SeccompProfile`].
pub fn enc_container_tail_full(
    w: &mut Writer<'_>,
    mounts: &[MountSpec],
    pid_target: Option<ContainerId>,
    cpu_shares: u64,
    seccomp: &SeccompProfile,
) {
    if let Some(target) = pid_target {
        enc_container_ext_v2_full(w, mounts, Some(target), cpu_shares, seccomp);
    } else if cpu_shares > 0 || !seccomp.is_unconfined() {
        enc_mounts(w, mounts);
        enc_container_ext_tags(w, cpu_shares, seccomp);
    } else {
        enc_mounts_tail(w, mounts);
    }
}

/// Encodes the v2 container extension tail (`CONTAINER_EXT_WIRE_V2`, mounts,
/// optional `pid_target`, plus optional `CPU_SHARES_WIRE_TAG` + `cpu_shares`).
pub fn enc_container_ext_v2(
    w: &mut Writer<'_>,
    mounts: &[MountSpec],
    pid_target: Option<ContainerId>,
    cpu_shares: u64,
) {
    enc_container_ext_v2_full(
        w,
        mounts,
        pid_target,
        cpu_shares,
        &SeccompProfile::Unconfined,
    );
}

/// Like [`enc_container_ext_v2`], also encoding a non-default [`SeccompProfile`].
pub fn enc_container_ext_v2_full(
    w: &mut Writer<'_>,
    mounts: &[MountSpec],
    pid_target: Option<ContainerId>,
    cpu_shares: u64,
    seccomp: &SeccompProfile,
) {
    enc_container_ext_v2_with_stdio(w, mounts, pid_target, cpu_shares, seccomp, 0);
}

/// Like [`enc_container_ext_v2_full`], also encoding non-zero stdio flags.
pub fn enc_container_ext_v2_with_stdio(
    w: &mut Writer<'_>,
    mounts: &[MountSpec],
    pid_target: Option<ContainerId>,
    cpu_shares: u64,
    seccomp: &SeccompProfile,
    stdio_flags: u8,
) {
    w.u8(CONTAINER_EXT_WIRE_V2);
    enc_mounts_body(w, mounts);
    w.opt(pid_target.as_ref(), enc_id);
    enc_container_ext_tags_with_stdio(w, cpu_shares, seccomp, stdio_flags);
}

/// Encodes [`CONTAINER_EXT_WIRE_V2`] directly from a [`ContainerSpec`]
/// (including [`PRIVILEGED_WIRE_TAG`] and [`UNMASKED_PROC_MOUNT_WIRE_TAG`]).
pub fn enc_container_ext_spec(w: &mut Writer<'_>, s: &ContainerSpec) {
    w.u8(CONTAINER_EXT_WIRE_V2);
    enc_mounts_body(w, &s.mounts);
    w.opt(s.pid_target.as_ref(), enc_id);
    enc_ext_tags(
        w,
        s.cpu_shares,
        &s.seccomp_profile,
        stdio_flags_of(s),
        Some(s),
    );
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
    enc_mounts_body(w, mounts);
}

/// Encodes the v2 container-spec tail (`SPEC_TAIL_WIRE_V2`, stdin flags, mounts).
pub fn enc_spec_tail_v2(w: &mut Writer<'_>, s: &ContainerSpec) {
    w.u8(SPEC_TAIL_WIRE_V2);
    w.u8(stdio_flags_of(s));
    enc_mounts_body(w, &s.mounts);
}

fn enc_mounts_body(w: &mut Writer<'_>, mounts: &[MountSpec]) {
    let nm = w.len(mounts.len());
    for m in mounts.iter().take(nm) {
        w.str(&m.source_root);
        w.str(&m.sub_path);
        w.str(&m.container_path);
        w.bool(m.read_only);
        w.u8(mount_flags(m));
        w.opt(m.root_identity.as_ref(), |w, (dev, ino)| {
            w.u64(*dev);
            w.u64(*ino);
        });
    }
}

/// Per-mount flags byte bit 5: [`MountSpec::source_fd`] (pinned bind source
/// passed over `SCM_RIGHTS` with [`Request::CreateContainer`]).
pub const MOUNT_FLAG_SOURCE_FD: u8 = 1 << 5;
/// Per-mount flags byte bit 6: [`MountSpec::non_recursive_read_only`] (only the
/// mount root gets added `MS_RDONLY`; child mounts retain tree-wide hardening).
pub const MOUNT_FLAG_NON_RECURSIVE_READ_ONLY: u8 = 1 << 6;

/// Per-mount flags byte of the tagged mount table: bit 0 =
/// `subpath_symlinks_beneath` (so `0` / `1` stay byte-identical to the
/// released bool), bit 1 = [`MountSpec::host_path`] (a strict-bool decoder
/// of an older runtime refuses it: fail closed), bits 2-3 =
/// [`MountSpec::propagation`] ([`rk_mount::MountPropagation::code`]: `None`
/// keeps every released byte unchanged; an older runtime refuses any other
/// value instead of silently binding it `rprivate`), bit 4 =
/// [`MountSpec::devices`] (`false` keeps every released byte unchanged; an
/// older runtime refuses the bit instead of silently binding `nodev`), bit 5 =
/// [`MountSpec::source_fd`] ([`MOUNT_FLAG_SOURCE_FD`]: an older runtime
/// refuses it instead of opening any host path), bit 6 =
/// [`MountSpec::non_recursive_read_only`] ([`MOUNT_FLAG_NON_RECURSIVE_READ_ONLY`]:
/// `false` keeps released bytes unchanged and older records fail closed to
/// recursive read-only; valid only with `read_only`).
fn mount_flags(m: &MountSpec) -> u8 {
    u8::from(m.subpath_symlinks_beneath)
        | (u8::from(m.host_path) << 1)
        | (m.propagation.code() << 2)
        | (u8::from(m.devices) << 4)
        | (u8::from(m.source_fd) << 5)
        | (u8::from(m.non_recursive_read_only) << 6)
}

/// Mask of every defined [`mount_flags`] bit.
const MOUNT_FLAGS_MASK: u8 = 0b111_1111;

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

/// Pure v1 `SandboxStatus` encoding (no `user_ns` field): preserves wire
/// compatibility with pre-userns kubelets on `ListSandboxes` / `Snapshot`.
fn enc_sandbox_status_v1(w: &mut Writer<'_>, s: &SandboxStatus) {
    enc_sandbox_spec_base(w, &s.spec);
    w.u8(s.state as u8);
    w.u64(s.created_ns);
}

/// Extended v2 `SandboxStatus` encoding (`ListSandboxesV2` / `SnapshotV2`):
/// v1 fields followed by optional `user_ns` mapping.
fn enc_sandbox_status_v2(w: &mut Writer<'_>, s: &SandboxStatus) {
    enc_sandbox_status_v1(w, s);
    w.opt(s.spec.user_ns.as_ref(), |w, u| enc_user_ns(w, *u));
}

/// Encodes an event body (also used by the journal).
pub fn enc_event(w: &mut Writer<'_>, ev: &Event) {
    w.u64(ev.seq);
    w.u64(ev.ts_ns);
    match &ev.kind {
        EventKind::SandboxCreated(s) => {
            w.u8(EV_SANDBOX_CREATED);
            enc_sandbox_spec_tail(w, s);
        }
        EventKind::SandboxStopped(p) => {
            w.u8(EV_SANDBOX_STOPPED);
            enc_pod(w, p);
        }
        EventKind::SandboxRemoved(p) => {
            w.u8(EV_SANDBOX_REMOVED);
            enc_pod(w, p);
        }
        EventKind::ContainerCreated(s) => {
            w.u8(EV_CONTAINER_CREATED);
            enc_container_spec(w, s);
        }
        EventKind::ContainerStarted { id, pid } => {
            w.u8(EV_CONTAINER_STARTED);
            enc_id(w, id);
            w.i32(*pid);
        }
        EventKind::ContainerExited { id, exit } => {
            w.u8(EV_CONTAINER_EXITED);
            enc_id(w, id);
            enc_exit(w, exit);
        }
        EventKind::ContainerRemoved(id) => {
            w.u8(EV_CONTAINER_REMOVED);
            enc_id(w, id);
        }
        EventKind::ContainerLogIncomplete(id) => {
            w.u8(EV_CONTAINER_LOG_INCOMPLETE);
            enc_id(w, id);
        }
    }
}

// One flat arm per request op (the wire table); splitting it would only hide it.
#[allow(clippy::too_many_lines)]
fn enc_request(w: &mut Writer<'_>, r: &Request) {
    match r {
        Request::Version => w.u8(1),
        Request::CreateSandbox(s) => {
            w.u8(2);
            enc_sandbox_spec_tail(w, s);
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
        Request::UpdateContainerResources {
            id,
            memory_max,
            cpu_quota_us,
            cpu_period_us,
            cpu_shares,
        } => {
            w.u8(20);
            enc_id(w, id);
            w.u64(*memory_max);
            w.u32(*cpu_quota_us);
            w.u32(*cpu_period_us);
            w.u64(*cpu_shares);
        }
        Request::UpdatePodResources {
            pod_uid,
            memory_max,
            cpu_quota_us,
            cpu_period_us,
            cpu_shares,
        } => {
            w.u8(21);
            enc_pod(w, pod_uid);
            w.u64(*memory_max);
            w.u32(*cpu_quota_us);
            w.u32(*cpu_period_us);
            w.u64(*cpu_shares);
        }
        Request::ListSandboxesV2 => w.u8(22),
        Request::SnapshotV2 => w.u8(23),
        Request::ExecOwnedTty {
            id,
            argv,
            rows,
            cols,
        } => {
            w.u8(24);
            enc_id(w, id);
            enc_strs(w, argv);
            w.u16(*rows);
            w.u16(*cols);
        }
        Request::ExecWithStatus {
            id,
            argv,
            tty,
            rows,
            cols,
        } => {
            w.u8(25);
            enc_id(w, id);
            enc_strs(w, argv);
            w.bool(*tty);
            w.u16(*rows);
            w.u16(*cols);
        }
        Request::SandboxStatus(pod_uid) => {
            w.u8(26);
            enc_pod(w, pod_uid);
        }
        Request::Capabilities => w.u8(27),
        Request::ListSandboxesV3 => w.u8(28),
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
            resource_update,
        } => {
            w.u8(3);
            w.u8(*api);
            w.u8(*anchor_proto);
            w.u32(*generation);
            w.i32(*pid);
            w.str(exit_info);
            w.bool(*resource_update);
        }
        Response::Sandboxes { list, more } => {
            w.u8(4);
            let n = w.len(list.len());
            for s in list.iter().take(n) {
                enc_sandbox_status_v1(w, s);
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
        Response::ExecWithStatus {
            pid,
            tty,
            exit_relay,
        } => {
            w.u8(15);
            w.i32(*pid);
            w.bool(*tty);
            w.bool(*exit_relay);
        }
        Response::Capabilities { bits } => {
            w.u8(16);
            w.u64(*bits);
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
                enc_sandbox_status_v1(w, s);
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
        Response::SandboxesV2 { list, more } => {
            w.u8(13);
            let n = w.len(list.len());
            for s in list.iter().take(n) {
                enc_sandbox_status_v2(w, s);
            }
            w.bool(*more);
        }
        Response::SnapshotChunkV2 {
            sandboxes,
            containers,
        } => {
            w.u8(14);
            let n = w.len(sandboxes.len());
            for s in sandboxes.iter().take(n) {
                enc_sandbox_status_v2(w, s);
            }
            let n = w.len(containers.len());
            for s in containers.iter().take(n) {
                enc_status_version(w, s, version);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Decodes one frame (accepting [`API_VERSION_V1`]..=[`API_VERSION_V3`]).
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
    if !matches!(ver, API_VERSION_V1..=API_VERSION_V3) {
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

/// F-293: the container id that leads an id-first event payload
/// (`ContainerStarted` / `Exited` / `Removed` / `LogIncomplete`) whose rest
/// did not decode, so the journal can quarantine that container.
pub(crate) fn salvage_container_id(r: &mut Reader<'_>) -> Option<ContainerId> {
    dec_id(r).ok()
}

/// F-293: the pod uid that leads a pod-first payload whose rest did not
/// decode (`SandboxStopped` / `SandboxRemoved`).
pub(crate) fn salvage_pod_uid(r: &mut Reader<'_>) -> Option<PodUid> {
    dec_pod(r).ok()
}

/// F-293: what a journal reader can still learn from a container spec that
/// [`dec_container_spec`] (or a snapshot tail) refused, e.g. one carrying an
/// extension tag a newer rt wrote: the base fields when they decode, else
/// only the id and pod. `None` unless both the id and the pod are known.
/// The tail (mounts, security extensions) is never guessed: a container
/// read this way is quarantined, never started (see
/// [`crate::journal::State::unreadable_containers`]).
pub(crate) fn salvage_container_spec(buf: &[u8]) -> Option<ContainerSpec> {
    if let Ok(spec) = dec_container_spec_base(&mut Reader::new(buf)) {
        return (spec.id.is_some() && spec.pod_uid.is_some()).then_some(spec);
    }
    let mut r = Reader::new(buf);
    let id = r.opt(dec_id).ok()??;
    let pod_uid = r.opt(dec_pod).ok()??;
    Some(ContainerSpec {
        id: Some(id),
        pod_uid: Some(pod_uid),
        ..ContainerSpec::default()
    })
}

/// F-293: what a journal reader can still learn from a sandbox spec that
/// [`dec_sandbox_spec_tail`] refused (an unknown flag bit or extension a
/// newer rt wrote): the pod, and when they decode its names and the KNOWN
/// flag bits. `user_ns` is never guessed. `None` without the pod uid. A
/// sandbox read this way is quarantined: `NotReady`, no new containers
/// (see [`crate::journal::State::unreadable_sandboxes`]).
pub(crate) fn salvage_sandbox_spec(r: &mut Reader<'_>) -> Option<SandboxSpec> {
    let pod_uid = dec_pod(r).ok()?;
    let mut spec = SandboxSpec {
        pod_uid,
        name: String::new(),
        namespace: String::new(),
        hostname: String::new(),
        share_pid: false,
        host_network: false,
        host_pid: false,
        host_ipc: false,
        user_ns: None,
    };
    let (Ok(name), Ok(namespace), Ok(hostname), Ok(flags)) =
        (r.string(), r.string(), r.string(), r.u8())
    else {
        return Some(spec);
    };
    spec.name = name;
    spec.namespace = namespace;
    spec.hostname = hostname;
    spec.share_pid = flags & SANDBOX_FLAG_SHARE_PID != 0;
    spec.host_network = flags & SANDBOX_FLAG_HOST_NETWORK != 0;
    spec.host_pid = flags & SANDBOX_FLAG_HOST_PID != 0;
    spec.host_ipc = flags & SANDBOX_FLAG_HOST_IPC != 0;
    Some(spec)
}

fn dec_strs(r: &mut Reader<'_>) -> Result<Vec<String>, DecodeError> {
    let n = r.len(4)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(r.string()?);
    }
    Ok(v)
}

fn dec_user_ns(r: &mut Reader<'_>) -> Result<UserNsMapping, DecodeError> {
    Ok(UserNsMapping {
        host_start: r.u32()?,
        length: r.u32()?,
    })
}

fn dec_sandbox_spec_base(r: &mut Reader<'_>) -> Result<SandboxSpec, DecodeError> {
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
        host_pid: flags & SANDBOX_FLAG_HOST_PID != 0,
        host_ipc: flags & SANDBOX_FLAG_HOST_IPC != 0,
        user_ns: None,
    })
}

fn dec_sandbox_spec_tail(r: &mut Reader<'_>) -> Result<SandboxSpec, DecodeError> {
    let mut spec = dec_sandbox_spec_base(r)?;
    if r.remaining() > 0 {
        if r.u8()? != SANDBOX_USERNS_TAG_V1 {
            return Err(DecodeError("sandbox user_ns version"));
        }
        spec.user_ns = Some(dec_user_ns(r)?);
    }
    Ok(spec)
}

/// Decodes a container spec whose encoding ends the enclosing buffer
/// (`ContainerCreated` journal events, `CreateContainer` requests).
///
/// **Backward compatible:** payloads written before the mount table existed
/// end cleanly right after `log_path`; with zero bytes left, `mounts`
/// defaults to empty and `pid_target` to `None`.
///
/// # Errors
/// Malformed input or an unknown mount/extension version.
pub fn dec_container_spec(r: &mut Reader<'_>) -> Result<ContainerSpec, DecodeError> {
    let mut spec = dec_container_spec_base(r)?;
    let tail = dec_spec_tail(r.take_rest())?;
    spec.mounts = tail.mounts;
    spec.stdin = tail.stdin;
    spec.stdin_once = tail.stdin_once;
    spec.tty = tail.tty;
    spec.pid_target = tail.pid_target;
    spec.cpu_shares = tail.cpu_shares;
    spec.seccomp_profile = tail.seccomp_profile;
    spec.privileged = tail.privileged;
    spec.unmasked_proc_mount = tail.unmasked_proc_mount;
    spec.apparmor_profile = tail.apparmor_profile;
    spec.devices = tail.devices;
    spec.stop_signal = tail.stop_signal;
    spec.oom_score_adj = tail.oom_score_adj;
    Ok(spec)
}

/// Decodes the trailing extension of a [`ContainerSpec`] in every layout a
/// released rt ever wrote: empty (`722d2ae`), [`MOUNTS_WIRE_V1`] (+ optional
/// `cpu_shares`/`seccomp`), [`SPEC_TAIL_WIRE_V2`] (stdio flags + mounts +
/// optional `cpu_shares`/`seccomp`), [`CONTAINER_EXT_WIRE_V2`] (mounts +
/// `pid_target` + optional `cpu_shares`/`seccomp`/stdio flags), or untagged
/// `127db85` legacy mounts.
///
/// # Errors
/// No layout matches exactly.
pub fn dec_spec_tail(tail: &[u8]) -> Result<SpecTail, DecodeError> {
    if tail.is_empty() {
        return Ok(SpecTail::default());
    }
    if tail.first() == Some(&CONTAINER_EXT_WIRE_V2) {
        if let Ok(t) = dec_exact(tail, dec_container_ext_spec) {
            return Ok(t);
        }
    }
    match dec_exact(tail, dec_spec_tail_v2) {
        Ok(t) => Ok(t),
        Err(v2_err) => {
            let tagged = dec_exact(tail, |r| {
                let mounts = dec_mounts(r)?;
                let t = dec_container_spec_ext_tags(r)?;
                Ok(SpecTail {
                    mounts,
                    cpu_shares: t.cpu_shares,
                    seccomp_profile: t.seccomp,
                    privileged: t.privileged,
                    unmasked_proc_mount: t.unmasked_proc_mount,
                    apparmor_profile: t.apparmor_profile,
                    devices: t.devices,
                    stop_signal: t.stop_signal,
                    oom_score_adj: t.oom_score_adj,
                    ..SpecTail::default()
                })
            });
            match tagged {
                Ok(t) => Ok(t),
                Err(v1_err) => dec_exact(tail, dec_mounts_legacy)
                    .map(|mounts| SpecTail {
                        mounts,
                        ..SpecTail::default()
                    })
                    .map_err(|_err| {
                        if tail.first() == Some(&SPEC_TAIL_WIRE_V2) {
                            v2_err
                        } else {
                            v1_err
                        }
                    }),
            }
        }
    }
}

/// Decodes a [`SPEC_TAIL_WIRE_V2`] tail (version byte, non-zero stdio flags,
/// mounts, plus optional `cpu_shares` / `seccomp_profile` tags).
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
    let mounts = dec_mounts_body(r)?;
    let t = dec_container_spec_ext_tags(r)?;
    Ok(SpecTail {
        mounts,
        stdin: (flags & SPEC_FLAG_STDIN) != 0,
        stdin_once: (flags & SPEC_FLAG_STDIN_ONCE) != 0,
        tty: (flags & SPEC_FLAG_TTY) != 0,
        pid_target: None,
        cpu_shares: t.cpu_shares,
        seccomp_profile: t.seccomp,
        privileged: t.privileged,
        unmasked_proc_mount: t.unmasked_proc_mount,
        apparmor_profile: t.apparmor_profile,
        devices: t.devices,
        stop_signal: t.stop_signal,
        oom_score_adj: t.oom_score_adj,
    })
}

/// Decodes a [`CONTAINER_EXT_WIRE_V2`] tail into a [`SpecTail`].
///
/// # Errors
/// Malformed input or wrong tag.
pub fn dec_container_ext_spec(r: &mut Reader<'_>) -> Result<SpecTail, DecodeError> {
    if r.u8()? != CONTAINER_EXT_WIRE_V2 {
        return Err(DecodeError("container ext version"));
    }
    let mounts = dec_mounts_body(r)?;
    let pid_target = r.opt(dec_id)?;
    if pid_target.is_none() {
        return Err(DecodeError("container ext v2 requires pid_target"));
    }
    let t = dec_ext_tags(r, true)?;
    let flags = t.stdio;
    Ok(SpecTail {
        mounts,
        stdin: (flags & SPEC_FLAG_STDIN) != 0,
        stdin_once: (flags & SPEC_FLAG_STDIN_ONCE) != 0,
        tty: (flags & SPEC_FLAG_TTY) != 0,
        pid_target,
        cpu_shares: t.cpu_shares,
        seccomp_profile: t.seccomp,
        privileged: t.privileged,
        unmasked_proc_mount: t.unmasked_proc_mount,
        apparmor_profile: t.apparmor_profile,
        devices: t.devices,
        stop_signal: t.stop_signal,
        oom_score_adj: t.oom_score_adj,
    })
}

/// Decodes a container spec tail: [`CONTAINER_EXT_WIRE_V2`] (mounts +
/// `pid_target` + optional `cpu_shares`), [`MOUNTS_WIRE_V1`] (+ optional
/// `cpu_shares`), `127db85` legacy mounts, or empty.
///
/// # Errors
/// No layout matches `tail` exactly.
pub fn dec_container_tail(
    tail: &[u8],
) -> Result<(Vec<MountSpec>, Option<ContainerId>, u64), DecodeError> {
    dec_spec_tail(tail).map(|t| (t.mounts, t.pid_target, t.cpu_shares))
}

/// Like [`dec_container_tail`], also returning any trailing [`SeccompProfile`].
///
/// # Errors
/// No layout matches `tail` exactly.
pub fn dec_container_tail_full(
    tail: &[u8],
) -> Result<(Vec<MountSpec>, Option<ContainerId>, u64, SeccompProfile), DecodeError> {
    dec_spec_tail(tail).map(|t| (t.mounts, t.pid_target, t.cpu_shares, t.seccomp_profile))
}

/// Decodes a v2 container extension tail (`CONTAINER_EXT_WIRE_V2`, mounts,
/// `pid_target`, plus optional `CPU_SHARES_WIRE_TAG` + `cpu_shares`).
///
/// # Errors
/// Malformed input or wrong tag.
pub fn dec_container_ext_v2(
    r: &mut Reader<'_>,
) -> Result<(Vec<MountSpec>, Option<ContainerId>, u64), DecodeError> {
    dec_container_ext_spec(r).map(|t| (t.mounts, t.pid_target, t.cpu_shares))
}

/// Like [`dec_container_ext_v2`], also returning any trailing [`SeccompProfile`].
///
/// # Errors
/// Malformed input or wrong tag.
pub fn dec_container_ext_v2_full(
    r: &mut Reader<'_>,
) -> Result<(Vec<MountSpec>, Option<ContainerId>, u64, SeccompProfile), DecodeError> {
    dec_container_ext_spec(r).map(|t| (t.mounts, t.pid_target, t.cpu_shares, t.seccomp_profile))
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

/// Decodes the trailing mount table only (ignoring any optional trailing
/// extensions); see [`dec_container_tail`].
///
/// # Errors
/// No layout matches exactly.
pub fn dec_mounts_tail(tail: &[u8]) -> Result<Vec<MountSpec>, DecodeError> {
    dec_container_tail(tail).map(|(m, _, _)| m)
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
            host_path: false,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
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
        cpu_shares: 0,
        pid_target: None,
        seccomp_profile: SeccompProfile::Unconfined,
        privileged: false,
        unmasked_proc_mount: false,
        apparmor_profile: None,
        devices: Vec::new(),
        stop_signal: None,
        oom_score_adj: None,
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
    dec_mounts_body(r)
}

fn dec_mounts_body(r: &mut Reader<'_>) -> Result<Vec<MountSpec>, DecodeError> {
    // Minimum entry: 3 empty strings (4-byte lengths) + bool + flags + opt tag.
    let nm = r.len(15)?;
    let mut mounts = Vec::with_capacity(nm);
    for _ in 0..nm {
        let source_root = r.string()?;
        let sub_path = r.string()?;
        let container_path = r.string()?;
        let read_only = r.bool()?;
        // See [`mount_flags`].
        let flags = r.u8()?;
        if flags & !MOUNT_FLAGS_MASK != 0 {
            return Err(DecodeError("mount flags"));
        }
        let propagation = rk_mount::MountPropagation::from_code((flags >> 2) & 0b11)
            .ok_or(DecodeError("mount propagation"))?;
        let non_recursive_read_only = (flags & MOUNT_FLAG_NON_RECURSIVE_READ_ONLY) != 0;
        if non_recursive_read_only && !read_only {
            return Err(DecodeError("non-recursive read-only requires read_only"));
        }
        mounts.push(MountSpec {
            source_root,
            sub_path,
            container_path,
            read_only,
            subpath_symlinks_beneath: (flags & 1) != 0,
            root_identity: r.opt(|r| Ok((r.u64()?, r.u64()?)))?,
            host_path: (flags & 2) != 0,
            propagation,
            devices: (flags & 0b1_0000) != 0,
            source_fd: (flags & MOUNT_FLAG_SOURCE_FD) != 0,
            non_recursive_read_only,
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

fn dec_sandbox_status_v1(r: &mut Reader<'_>) -> Result<SandboxStatus, DecodeError> {
    let spec = dec_sandbox_spec_base(r)?;
    let state = match r.u8()? {
        1 => SandboxState::Ready,
        2 => SandboxState::NotReady,
        3 => SandboxState::Unknown,
        _ => return Err(DecodeError("sandbox state")),
    };
    Ok(SandboxStatus {
        spec,
        state,
        created_ns: r.u64()?,
    })
}

fn dec_sandbox_status_v2(r: &mut Reader<'_>) -> Result<SandboxStatus, DecodeError> {
    let mut st = dec_sandbox_status_v1(r)?;
    st.spec.user_ns = r.opt(dec_user_ns)?;
    Ok(st)
}

/// Event kind wire codes ([`enc_event`] / [`dec_event`]; the journal's F-293
/// salvage reads them too). A newer rt only appends to a known kind's
/// payload.
///
/// **Forward contract (F-293):** every rt from F-293 on is the frozen reader
/// of every later journal (a rollback), so a NEW kind must be allocated by
/// scope, letting an older reader that does not know it still quarantine
/// the object it touches instead of dropping the event and running that
/// object with stale settings:
///
/// * [`EV_CONTAINER_SCOPED`] (`9..=63`): the payload starts with the
///   container id (as [`EV_CONTAINER_STARTED`]); unknown ⇒ that container
///   is quarantined (never started or exec'd, killed on recovery);
/// * [`EV_SANDBOX_SCOPED`] (`64..=127`): the payload starts with the pod uid
///   (as [`EV_SANDBOX_STOPPED`]); unknown ⇒ that sandbox is quarantined
///   (`NotReady`, no new containers);
/// * `128..=255`: global, and must never change a container's or sandbox's
///   settings (an older reader skips it).
pub(crate) const EV_SANDBOX_CREATED: u8 = 1;
pub(crate) const EV_SANDBOX_STOPPED: u8 = 2;
pub(crate) const EV_SANDBOX_REMOVED: u8 = 3;
pub(crate) const EV_CONTAINER_CREATED: u8 = 4;
pub(crate) const EV_CONTAINER_STARTED: u8 = 5;
pub(crate) const EV_CONTAINER_EXITED: u8 = 6;
pub(crate) const EV_CONTAINER_REMOVED: u8 = 7;
pub(crate) const EV_CONTAINER_LOG_INCOMPLETE: u8 = 8;
/// F-293: kinds a newer rt may add that touch ONE container (payload starts
/// with its id). See [`EV_SANDBOX_CREATED`].
pub(crate) const EV_CONTAINER_SCOPED: std::ops::RangeInclusive<u8> = 9..=63;
/// F-293: kinds a newer rt may add that touch ONE sandbox (payload starts
/// with its pod uid). See [`EV_SANDBOX_CREATED`].
pub(crate) const EV_SANDBOX_SCOPED: std::ops::RangeInclusive<u8> = 64..=127;
// Every released kind lies below the reserved scopes, and the scopes are
// contiguous: container, sandbox, then global from 128.
const _: () = assert!(
    EV_SANDBOX_CREATED == 1
        && EV_SANDBOX_STOPPED == 2
        && EV_SANDBOX_REMOVED == 3
        && EV_CONTAINER_CREATED == 4
        && EV_CONTAINER_STARTED == 5
        && EV_CONTAINER_EXITED == 6
        && EV_CONTAINER_REMOVED == 7
        && EV_CONTAINER_LOG_INCOMPLETE == 8
        && *EV_CONTAINER_SCOPED.start() == EV_CONTAINER_LOG_INCOMPLETE + 1
        && *EV_SANDBOX_SCOPED.start() == *EV_CONTAINER_SCOPED.end() + 1
        && *EV_SANDBOX_SCOPED.end() == 127
);

/// Decodes an event body.
///
/// # Errors
/// Malformed input.
pub fn dec_event(r: &mut Reader<'_>) -> Result<Event, DecodeError> {
    let seq = r.u64()?;
    let ts_ns = r.u64()?;
    let kind = match r.u8()? {
        EV_SANDBOX_CREATED => EventKind::SandboxCreated(Box::new(dec_sandbox_spec_tail(r)?)),
        EV_SANDBOX_STOPPED => EventKind::SandboxStopped(dec_pod(r)?),
        EV_SANDBOX_REMOVED => EventKind::SandboxRemoved(dec_pod(r)?),
        EV_CONTAINER_CREATED => EventKind::ContainerCreated(Box::new(dec_container_spec(r)?)),
        EV_CONTAINER_STARTED => EventKind::ContainerStarted {
            id: dec_id(r)?,
            pid: r.i32()?,
        },
        EV_CONTAINER_EXITED => EventKind::ContainerExited {
            id: dec_id(r)?,
            exit: dec_exit(r)?,
        },
        EV_CONTAINER_REMOVED => EventKind::ContainerRemoved(dec_id(r)?),
        EV_CONTAINER_LOG_INCOMPLETE => EventKind::ContainerLogIncomplete(dec_id(r)?),
        _ => return Err(DecodeError("event kind")),
    };
    Ok(Event { seq, ts_ns, kind })
}

fn dec_request(r: &mut Reader<'_>) -> Result<Request, DecodeError> {
    Ok(match r.u8()? {
        1 => Request::Version,
        2 => Request::CreateSandbox(Box::new(dec_sandbox_spec_tail(r)?)),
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
        20 => Request::UpdateContainerResources {
            id: dec_id(r)?,
            memory_max: r.u64()?,
            cpu_quota_us: r.u32()?,
            cpu_period_us: r.u32()?,
            cpu_shares: if r.remaining() > 0 { r.u64()? } else { 0 },
        },
        21 => Request::UpdatePodResources {
            pod_uid: dec_pod(r)?,
            memory_max: r.u64()?,
            cpu_quota_us: r.u32()?,
            cpu_period_us: r.u32()?,
            cpu_shares: r.u64()?,
        },
        22 => Request::ListSandboxesV2,
        23 => Request::SnapshotV2,
        24 => Request::ExecOwnedTty {
            id: dec_id(r)?,
            argv: dec_strs(r)?,
            rows: r.u16()?,
            cols: r.u16()?,
        },
        25 => Request::ExecWithStatus {
            id: dec_id(r)?,
            argv: dec_strs(r)?,
            tty: r.bool()?,
            rows: r.u16()?,
            cols: r.u16()?,
        },
        26 => Request::SandboxStatus(dec_pod(r)?),
        27 => Request::Capabilities,
        28 => Request::ListSandboxesV3,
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
            resource_update: if r.remaining() > 0 { r.bool()? } else { false },
        },
        4 => Response::Sandboxes {
            list: dec_list(r, dec_sandbox_status_v1)?,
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
            sandboxes: dec_list(r, dec_sandbox_status_v1)?,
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
        13 => Response::SandboxesV2 {
            list: dec_list(r, dec_sandbox_status_v2)?,
            more: r.bool()?,
        },
        14 => Response::SnapshotChunkV2 {
            sandboxes: dec_list(r, dec_sandbox_status_v2)?,
            containers: dec_list(r, dec_st)?,
        },
        15 => Response::ExecWithStatus {
            pid: r.i32()?,
            tty: r.bool()?,
            exit_relay: r.bool()?,
        },
        16 => Response::Capabilities { bits: r.u64()? },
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
                    cpu_shares: 0,
                    pid_target: None,
                    seccomp_profile: SeccompProfile::Unconfined,
                    privileged: false,
                    unmasked_proc_mount: false,
                    apparmor_profile: None,
                    devices: Vec::new(),
                    stop_signal: None,
                    oom_score_adj: None,
                },
            )
    }

    pub(crate) fn event_kind() -> impl Strategy<Value = EventKind> {
        prop_oneof![
            (
                pod(),
                ".{0,8}",
                any::<bool>(),
                any::<bool>(),
                (any::<bool>(), any::<bool>()),
                proptest::option::of((any::<u32>(), any::<u32>()))
            )
                .prop_map(|(p, h, s, hn, (hp, hi), u)| EventKind::SandboxCreated(
                    Box::new(SandboxSpec {
                        pod_uid: p,
                        name: "n".into(),
                        namespace: "ns".into(),
                        hostname: h,
                        share_pid: s,
                        host_network: hn,
                        host_pid: hp,
                        host_ipc: hi,
                        user_ns: u.map(|(host_start, length)| UserNsMapping { host_start, length }),
                    })
                )),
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
            Just(Request::ListSandboxesV2),
            pod().prop_map(Request::SandboxStatus),
            Just(Request::ListSandboxesV3),
            Just(Request::Snapshot),
            Just(Request::SnapshotV2),
            Just(Request::Reexec),
            Just(Request::Capabilities),
            spec().prop_map(|s| Request::CreateContainer(Box::new(s))),
            id().prop_map(Request::StartContainer),
            (id(), any::<u32>()).prop_map(|(id, grace_ms)| Request::StopContainer { id, grace_ms }),
            id().prop_map(Request::RemoveContainer),
            proptest::option::of(pod()).prop_map(Request::ListContainers),
            id().prop_map(Request::ContainerStatus),
            id().prop_map(Request::Attach),
            (id(), any::<bool>()).prop_map(|(id, stdin)| Request::AttachStreams { id, stdin }),
            (id(), any::<u64>(), any::<u32>(), any::<u32>(), any::<u64>()).prop_map(
                |(id, m, q, p, s)| Request::UpdateContainerResources {
                    id,
                    memory_max: m,
                    cpu_quota_us: q,
                    cpu_period_us: p,
                    cpu_shares: s,
                },
            ),
            (
                pod(),
                any::<u64>(),
                any::<u32>(),
                any::<u32>(),
                any::<u64>()
            )
                .prop_map(|(pod_uid, m, q, p, s)| Request::UpdatePodResources {
                    pod_uid,
                    memory_max: m,
                    cpu_quota_us: q,
                    cpu_period_us: p,
                    cpu_shares: s,
                }),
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
            (
                id(),
                proptest::collection::vec(".{0,6}", 0..3),
                any::<u16>(),
                any::<u16>()
            )
                .prop_map(|(id, argv, rows, cols)| Request::ExecOwnedTty {
                    id,
                    argv,
                    rows,
                    cols
                }),
            (
                id(),
                proptest::collection::vec(".{0,6}", 0..3),
                any::<bool>(),
                any::<u16>(),
                any::<u16>()
            )
                .prop_map(|(id, argv, tty, rows, cols)| Request::ExecWithStatus {
                    id,
                    argv,
                    tty,
                    rows,
                    cols
                }),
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
            any::<u64>().prop_map(|bits| Response::Capabilities { bits }),
            (any::<i32>(), any::<bool>(), any::<bool>()).prop_map(|(pid, tty, exit_relay)| {
                Response::ExecWithStatus {
                    pid,
                    tty,
                    exit_relay,
                }
            }),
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
    use super::{ContainerSpec, SeccompProfile};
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
            host_path: false,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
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
            cpu_shares: 0,
            pid_target: None,
            seccomp_profile: SeccompProfile::Unconfined,
            privileged: false,
            unmasked_proc_mount: false,
            apparmor_profile: None,
            devices: Vec::new(),
            stop_signal: None,
            oom_score_adj: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::strategies::*;
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn sandbox_request_tags_extend_the_unified_runtime() {
        let uid = PodUid::new("one").unwrap();
        for (tag, req) in [
            (26, Request::SandboxStatus(uid)),
            (27, Request::Capabilities),
            (28, Request::ListSandboxesV3),
        ] {
            let frame = Frame::Request { req_id: 17, req };
            let mut buf = Vec::new();
            assert!(encode_frame(&mut buf, &frame));
            assert_eq!(buf.get(HEADER_LEN), Some(&tag));
            assert_eq!(decode_frame(&buf).unwrap(), frame);
        }
    }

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
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        let enc = |s: &SandboxSpec| {
            let mut b = Vec::new();
            enc_sandbox_spec_base(&mut Writer::new(&mut b), s);
            b
        };
        for share_pid in [false, true] {
            let mut legacy = Vec::new();
            {
                let mut w = Writer::new(&mut legacy);
                enc_pod(&mut w, &PodUid::new("pod-1").unwrap());
                w.str("n");
                w.str("ns");
                w.str("h");
                w.bool(share_pid);
            }
            assert_eq!(enc(&spec(share_pid, false)), legacy);
            assert_eq!(
                dec_sandbox_spec_base(&mut Reader::new(&legacy)).unwrap(),
                spec(share_pid, false)
            );
            for host_network in [false, true] {
                let s = spec(share_pid, host_network);
                assert_eq!(
                    dec_sandbox_spec_base(&mut Reader::new(&enc(&s))).unwrap(),
                    s
                );
            }
        }
        let mut bad = enc(&spec(true, true));
        if let Some(last) = bad.last_mut() {
            *last |= 1 << 4;
        }
        assert!(dec_sandbox_spec_base(&mut Reader::new(&bad)).is_err());
        let f = Frame::Request {
            req_id: 3,
            req: Request::CreateSandbox(Box::new(spec(false, true))),
        };
        assert_eq!(rt(&f), f);
    }

    /// `hostPID` / `hostIPC` ride bits 2 / 3 of the sandbox flags byte:
    /// every combination round-trips (request frame and journal tail), the
    /// exact bit values are pinned, an unset pair encodes byte-identical to
    /// the released layout, and bit 4+ stays a decode error.
    #[test]
    fn sandbox_host_pid_host_ipc_wire_roundtrip() {
        assert_eq!(SANDBOX_FLAG_HOST_PID, 0b0100);
        assert_eq!(SANDBOX_FLAG_HOST_IPC, 0b1000);
        let enc = |s: &SandboxSpec| {
            let mut b = Vec::new();
            enc_sandbox_spec_base(&mut Writer::new(&mut b), s);
            b
        };
        for bits in 0u8..16 {
            let s = SandboxSpec {
                pod_uid: PodUid::new("pod-hp").unwrap(),
                name: "n".into(),
                namespace: "ns".into(),
                hostname: "h".into(),
                share_pid: bits & 1 != 0,
                host_network: bits & 2 != 0,
                host_pid: bits & 4 != 0,
                host_ipc: bits & 8 != 0,
                user_ns: None,
            };
            let b = enc(&s);
            assert_eq!(b.last().copied(), Some(bits), "flags byte for {s:?}");
            assert_eq!(dec_sandbox_spec_base(&mut Reader::new(&b)).unwrap(), s);
            let f = Frame::Request {
                req_id: u32::from(bits),
                req: Request::CreateSandbox(Box::new(s.clone())),
            };
            assert_eq!(rt(&f), f);
            let mut tail = Vec::new();
            enc_sandbox_spec_tail(&mut Writer::new(&mut tail), &s);
            assert_eq!(dec_sandbox_spec_tail(&mut Reader::new(&tail)).unwrap(), s);
        }
        for unknown in [1u8 << 4, 1 << 5, 1 << 7] {
            let mut b = enc(&SandboxSpec {
                pod_uid: PodUid::new("pod-hp").unwrap(),
                name: "n".into(),
                namespace: "ns".into(),
                hostname: "h".into(),
                share_pid: false,
                host_network: false,
                host_pid: true,
                host_ipc: true,
                user_ns: None,
            });
            if let Some(last) = b.last_mut() {
                *last |= unknown;
            }
            assert!(dec_sandbox_spec_base(&mut Reader::new(&b)).is_err());
        }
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
                host_path: false,
                propagation: Default::default(),
                devices: false,
                source_fd: false,
                non_recursive_read_only: false,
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
                host_pid: false,
                host_ipc: false,
                user_ns: None,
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
                containers: vec![exited_draining, running],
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

    #[test]
    fn user_ns_and_pid_target_wire_roundtrip_and_compat() {
        let m = UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        };
        let sb = SandboxSpec {
            pod_uid: PodUid::new("pod-userns").unwrap(),
            name: "p".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: Some(m),
        };
        let req = Frame::Request {
            req_id: 1,
            req: Request::CreateSandbox(Box::new(sb.clone())),
        };
        assert_eq!(rt(&req), req);
        let resp_v2 = Frame::Response {
            req_id: 2,
            resp: Response::SandboxesV2 {
                list: vec![SandboxStatus {
                    spec: sb.clone(),
                    state: SandboxState::Ready,
                    created_ns: 99,
                }],
                more: false,
            },
        };
        assert_eq!(rt(&resp_v2), resp_v2);

        let snap_v2 = Frame::Response {
            req_id: 22,
            resp: Response::SnapshotChunkV2 {
                sandboxes: vec![SandboxStatus {
                    spec: sb,
                    state: SandboxState::Ready,
                    created_ns: 99,
                }],
                containers: Vec::new(),
            },
        };
        assert_eq!(rt(&snap_v2), snap_v2);

        let mut ctr = pre_mount_fixtures::spec();
        ctr.pid_target = Some(ContainerId::new("target-0").unwrap());
        let c_req = Frame::Request {
            req_id: 3,
            req: Request::CreateContainer(Box::new(ctr.clone())),
        };
        assert_eq!(rt(&c_req), c_req);
        ctr.mounts.push(MountSpec {
            source_root: "/v/pods/u/volumes/x/y".into(),
            sub_path: "sub".into(),
            container_path: "/data".into(),
            read_only: true,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: false,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        });
        let c_req2 = Frame::Request {
            req_id: 4,
            req: Request::CreateContainer(Box::new(ctr)),
        };
        assert_eq!(rt(&c_req2), c_req2);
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
            ver in API_VERSION_V1..=API_VERSION_V3,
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
            drop(decode_frame(&buf));
        }
    }

    #[test]
    fn container_spec_roundtrips_pid_target_and_cpu_shares_together() {
        let target = ContainerId::new("target-ctr-0").unwrap();
        for with_mount in [false, true] {
            let mut spec = super::pre_mount_fixtures::spec();
            spec.pid_target = Some(target);
            spec.cpu_shares = 512;
            if with_mount {
                spec.mounts = vec![MountSpec {
                    source_root: "/var/lib/kubelet/pods/p1/volumes/v1".into(),
                    sub_path: "sub".into(),
                    container_path: "/data".into(),
                    read_only: false,
                    subpath_symlinks_beneath: false,
                    root_identity: Some((11, 42)),
                    host_path: false,
                    propagation: Default::default(),
                    devices: false,
                    source_fd: false,
                    non_recursive_read_only: false,
                }];
            }
            let frame = Frame::Request {
                req_id: 99,
                req: Request::CreateContainer(Box::new(spec.clone())),
            };
            assert_eq!(rt(&frame), frame);
            let ev = Frame::Event(Event {
                seq: 3,
                ts_ns: 1234,
                kind: EventKind::ContainerCreated(Box::new(spec)),
            });
            assert_eq!(rt(&ev), ev);
        }
    }

    /// Blocker 7 regression: v1 `Response::Sandboxes` and `Response::SnapshotChunk`
    /// preserve the exact pre-userns v1 wire layout (no userns option byte before
    /// `state`) so mixed-version kubelet <-> runtime upgrades work in BOTH
    /// directions (old->new and new->old).
    #[test]
    fn mixed_version_v1_sandbox_list_and_snapshot_wire_compat() {
        let sb_spec = SandboxSpec {
            pod_uid: PodUid::new("pod-v1-compat").unwrap(),
            name: "web".into(),
            namespace: "default".into(),
            hostname: "web-host".into(),
            share_pid: true,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        let sb_status = SandboxStatus {
            spec: sb_spec.clone(),
            state: SandboxState::Ready,
            created_ns: 123_456_789,
        };

        // Hand-construct the EXACT pre-userns v1 wire bytes for Response::Sandboxes
        // (`op=4`, `len=1`, `pod_uid`, `name`, `namespace`, `hostname`, `share_pid`,
        // `state=1 (Ready)`, `created_ns`, `more=false`) — NO user_ns byte!
        let mut old_v1_list = Vec::new();
        old_v1_list.extend_from_slice(&FRAME_MAGIC);
        {
            let mut w = Writer::new(&mut old_v1_list);
            w.u8(API_VERSION);
            w.u8(FrameKind::Response as u8);
            w.u32(7);
            w.u8(4); // Response::Sandboxes
            w.u32(1); // 1 sandbox
            w.str(sb_spec.pod_uid.as_str());
            w.str(&sb_spec.name);
            w.str(&sb_spec.namespace);
            w.str(&sb_spec.hostname);
            w.bool(sb_spec.share_pid);
            w.u8(1); // SandboxState::Ready directly after share_pid (no option tag)
            w.u64(123_456_789);
            w.bool(false); // more = false
        }
        // Old -> New: new decoder accepts exact old v1 Response::Sandboxes bytes.
        let decoded = decode_frame(&old_v1_list).expect("old v1 Sandboxes must decode");
        assert_eq!(
            decoded,
            Frame::Response {
                req_id: 7,
                resp: Response::Sandboxes {
                    list: vec![sb_status.clone()],
                    more: false,
                },
            }
        );
        // New -> Old: new encoder produces byte-for-byte identical v1 bytes
        // even if the in-memory SandboxStatus carries user_ns metadata.
        let mut with_userns = sb_status.clone();
        with_userns.spec.user_ns = Some(UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        });
        let mut new_v1_list = Vec::new();
        assert!(encode_frame(
            &mut new_v1_list,
            &Frame::Response {
                req_id: 7,
                resp: Response::Sandboxes {
                    list: vec![with_userns.clone()],
                    more: false,
                },
            }
        ));
        assert_eq!(
            new_v1_list, old_v1_list,
            "v1 Response::Sandboxes must stay byte-identical"
        );

        // Same bidirectional v1 check for Response::SnapshotChunk (`op=10`).
        let mut old_v1_snap = Vec::new();
        old_v1_snap.extend_from_slice(&FRAME_MAGIC);
        {
            let mut w = Writer::new(&mut old_v1_snap);
            w.u8(API_VERSION);
            w.u8(FrameKind::Response as u8);
            w.u32(8);
            w.u8(10); // Response::SnapshotChunk
            w.u32(1); // 1 sandbox
            w.str(sb_spec.pod_uid.as_str());
            w.str(&sb_spec.name);
            w.str(&sb_spec.namespace);
            w.str(&sb_spec.hostname);
            w.bool(sb_spec.share_pid);
            w.u8(1); // SandboxState::Ready directly after share_pid
            w.u64(123_456_789);
            w.u32(0); // 0 containers
        }
        let decoded_snap = decode_frame(&old_v1_snap).expect("old v1 SnapshotChunk must decode");
        assert_eq!(
            decoded_snap,
            Frame::Response {
                req_id: 8,
                resp: Response::SnapshotChunk {
                    sandboxes: vec![sb_status],
                    containers: Vec::new(),
                },
            }
        );
        let mut new_v1_snap = Vec::new();
        assert!(encode_frame(
            &mut new_v1_snap,
            &Frame::Response {
                req_id: 8,
                resp: Response::SnapshotChunk {
                    sandboxes: vec![with_userns],
                    containers: Vec::new(),
                },
            }
        ));
        assert_eq!(
            new_v1_snap, old_v1_snap,
            "v1 Response::SnapshotChunk must stay byte-identical"
        );
    }

    /// Blocker 4 wire regression: `SeccompProfile` round-trips cleanly across
    /// `CreateContainer` and `ContainerCreated` alongside `pid_target`,
    /// `cpu_shares`, and `mounts`, while `Unconfined` emits zero extra bytes.
    #[test]
    fn container_spec_roundtrips_seccomp_profile_variants() {
        let target = ContainerId::new("target-0").unwrap();
        let profiles = [
            SeccompProfile::Unconfined,
            SeccompProfile::RuntimeDefault,
            SeccompProfile::Localhost("profiles/audit.json".into()),
        ];
        for profile in profiles {
            for with_target in [false, true] {
                for shares in [0u64, 512u64] {
                    let mut spec = super::pre_mount_fixtures::spec();
                    spec.pid_target = with_target.then_some(target);
                    spec.cpu_shares = shares;
                    spec.seccomp_profile = profile.clone();
                    let req = Frame::Request {
                        req_id: 41,
                        req: Request::CreateContainer(Box::new(spec.clone())),
                    };
                    assert_eq!(rt(&req), req);
                    let ev = Frame::Event(Event {
                        seq: 9,
                        ts_ns: 42,
                        kind: EventKind::ContainerCreated(Box::new(spec)),
                    });
                    assert_eq!(rt(&ev), ev);
                }
            }
        }
    }

    #[test]
    fn host_network_and_host_path_mount_wire_roundtrip() {
        let hn = SandboxSpec {
            pod_uid: PodUid::new("pod-hn").unwrap(),
            name: "hn".into(),
            namespace: "default".into(),
            hostname: String::new(),
            share_pid: false,
            user_ns: None,
            host_network: true,
            host_pid: false,
            host_ipc: false,
        };
        let sb = Frame::Request {
            req_id: 1,
            req: Request::CreateSandbox(Box::new(hn.clone())),
        };
        assert_eq!(rt(&sb), sb);

        let mut spec = super::pre_mount_fixtures::spec();
        spec.mounts = vec![
            MountSpec {
                source_root: "/etc/hosts".into(),
                sub_path: String::new(),
                container_path: "/etc/hosts".into(),
                read_only: false,
                subpath_symlinks_beneath: false,
                root_identity: Some((10, 20)),
                host_path: true,
                propagation: Default::default(),
                devices: false,
                source_fd: true,
                non_recursive_read_only: false,
            },
            MountSpec {
                source_root: "/var/lib/rk/kubelet/pods/p/volumes/v".into(),
                sub_path: "sub".into(),
                container_path: "/mnt/v".into(),
                read_only: true,
                subpath_symlinks_beneath: false,
                root_identity: Some((10, 21)),
                host_path: false,
                propagation: Default::default(),
                devices: false,
                source_fd: false,
                non_recursive_read_only: false,
            },
        ];
        let req = Frame::Request {
            req_id: 2,
            req: Request::CreateContainer(Box::new(spec.clone())),
        };
        assert_eq!(rt(&req), req);
        // The flag rides every tail layout (spec tail v2, container ext v2).
        let mut stdio = spec.clone();
        stdio.stdin = true;
        let mut ext = spec;
        ext.pid_target = Some(ContainerId::new("target-0").unwrap());
        for (id, s) in [(3, stdio), (4, ext)] {
            let req = Frame::Request {
                req_id: id,
                req: Request::CreateContainer(Box::new(s)),
            };
            assert_eq!(rt(&req), req);
        }

        // Unset flags keep the released bytes: an older strict-bool decoder
        // reads them, and refuses (fails closed on) a set one.
        let plain = SandboxSpec {
            host_network: false,
            host_pid: false,
            host_ipc: false,
            ..hn.clone()
        };
        let mut old = Vec::new();
        enc_sandbox_spec_base(&mut Writer::new(&mut old), &plain);
        let mut new = Vec::new();
        enc_sandbox_spec_base(&mut Writer::new(&mut new), &hn);
        assert_eq!(old.len(), new.len());
        assert_eq!(old.last(), Some(&0));
        assert_eq!(new.last(), Some(&0b10));
        let last = [*new.last().unwrap()];
        assert!(Reader::new(&last).bool().is_err());
    }

    /// `mountPropagation` rides bits 2-3 of the mount flags byte: `None`
    /// keeps the released bytes, `HostToContainer` / `Bidirectional`
    /// round-trip through every mount-table layout, and the unused code `3`
    /// or any higher bit is rejected (never guessed as `rprivate`).
    #[test]
    fn mount_propagation_wire_roundtrip_and_strict_decode() {
        use rk_mount::MountPropagation as P;
        let mount = |p: P, host_path: bool, source_fd: bool| MountSpec {
            source_root: "/var/lib/rk/kubelet/pods/p/volumes/v".into(),
            sub_path: String::new(),
            container_path: "/plugins".into(),
            read_only: false,
            subpath_symlinks_beneath: true,
            root_identity: Some((10, 21)),
            host_path,
            propagation: p,
            devices: false,
            source_fd,
            non_recursive_read_only: false,
        };
        let mut spec = ContainerSpec {
            id: Some(ContainerId::new("c-prop").unwrap()),
            pod_uid: Some(PodUid::new("p-prop").unwrap()),
            argv: vec!["/bin/true".into()],
            rootfs: "/r".into(),
            mounts: vec![
                mount(P::None, false, false),
                mount(P::HostToContainer, true, true),
                mount(P::Bidirectional, false, false),
                mount(P::Bidirectional, true, true),
            ],
            ..ContainerSpec::default()
        };
        let req = Frame::Request {
            req_id: 7,
            req: Request::CreateContainer(Box::new(spec.clone())),
        };
        assert_eq!(rt(&req), req);
        spec.stdin = true;
        let req = Frame::Request {
            req_id: 8,
            req: Request::CreateContainer(Box::new(spec)),
        };
        assert_eq!(rt(&req), req);

        let flags_of = |p: P, host_path: bool, source_fd: bool| {
            let mut buf = Vec::new();
            enc_mounts(
                &mut Writer::new(&mut buf),
                &[mount(p, host_path, source_fd)],
            );
            dec_mounts(&mut Reader::new(&buf)).unwrap();
            // version, count (u32), 3 length-prefixed strings, read_only,
            // then the flags byte.
            let m = mount(p, host_path, source_fd);
            let at = 1 + 4 + (4 + m.source_root.len()) + 4 + (4 + m.container_path.len()) + 1;
            (buf, at)
        };
        let (none, at) = flags_of(P::None, false, false);
        assert_eq!(none.get(at), Some(&0b01), "None: released byte");
        let (h2c, _) = flags_of(P::HostToContainer, true, false);
        assert_eq!(h2c.get(at), Some(&0b0111));
        let (h2c_fd, _) = flags_of(P::HostToContainer, true, true);
        assert_eq!(h2c_fd.get(at), Some(&0b10_0111));
        let (bidi, _) = flags_of(P::Bidirectional, false, false);
        assert_eq!(bidi.get(at), Some(&0b1001));
        for bad in [0b1101_u8, 0b1111, 0b1_1101, 0b10_1101, 0b100_0000, 0x80] {
            let mut b = bidi.clone();
            if let Some(f) = b.get_mut(at) {
                *f = bad;
            }
            assert!(dec_mounts(&mut Reader::new(&b)).is_err(), "{bad:#b}");
        }
    }

    /// `devices` rides bit 4 of the mount flags byte: `false` keeps every
    /// released byte, `true` round-trips through requests and every
    /// mount-table layout (never collapsed into the legacy `127db85` table),
    /// and a higher bit is still rejected.
    #[test]
    fn mount_devices_wire_roundtrip_and_strict_decode() {
        let mount = |devices: bool, source_fd: bool| MountSpec {
            source_root: "/dev".into(),
            sub_path: String::new(),
            container_path: "/dev".into(),
            read_only: false,
            subpath_symlinks_beneath: false,
            root_identity: Some((5, 6)),
            host_path: source_fd,
            propagation: rk_mount::MountPropagation::None,
            devices,
            source_fd,
            non_recursive_read_only: false,
        };
        let spec = ContainerSpec {
            id: Some(ContainerId::new("c-dev").unwrap()),
            pod_uid: Some(PodUid::new("p-dev").unwrap()),
            argv: vec!["/bin/true".into()],
            rootfs: "/r".into(),
            privileged: true,
            capabilities: crate::launch::PRIVILEGED_CAPS,
            mounts: vec![mount(false, false), mount(true, false), mount(true, true)],
            ..ContainerSpec::default()
        };
        let req = Frame::Request {
            req_id: 9,
            req: Request::CreateContainer(Box::new(spec)),
        };
        assert_eq!(rt(&req), req);
        let byte = |devices: bool, source_fd: bool| {
            let m = mount(devices, source_fd);
            let mut buf = Vec::new();
            enc_mounts(&mut Writer::new(&mut buf), std::slice::from_ref(&m));
            assert_eq!(dec_mounts(&mut Reader::new(&buf)).unwrap(), vec![m.clone()]);
            let at = 1 + 4 + (4 + m.source_root.len()) + 4 + (4 + m.container_path.len()) + 1;
            (buf.get(at).copied(), buf, at)
        };
        assert_eq!(
            byte(false, false).0,
            Some(0),
            "devices=false: released byte"
        );
        let (flag, buf, at) = byte(true, false);
        assert_eq!(flag, Some(0b1_0000));
        assert_eq!(byte(true, true).0, Some(0b11_0010));
        let mut b = buf;
        if let Some(f) = b.get_mut(at) {
            *f = 0b101_0000;
        }
        assert!(dec_mounts(&mut Reader::new(&b)).is_err());
        let legacy = MountSpec {
            root_identity: None,
            ..mount(true, false)
        };
        assert!(!is_legacy_mount_table(std::slice::from_ref(&legacy)));
        assert!(is_legacy_mount_table(&[MountSpec {
            devices: false,
            ..legacy
        }]));
    }

    /// The explicit `privileged` authorization survives every container-spec
    /// tail layout (requests, events, compacted journal snapshots), is
    /// absent from the bytes when `false` (released layouts unchanged), and
    /// decodes strictly: payload exactly `1`, once, last.
    #[test]
    fn privileged_flag_wire_roundtrip_and_strict_decode() {
        let base = ContainerSpec {
            id: Some(ContainerId::new("c-priv").unwrap()),
            pod_uid: Some(PodUid::new("p-priv").unwrap()),
            argv: vec!["/bin/true".into()],
            rootfs: "/r".into(),
            ..ContainerSpec::default()
        };
        let enc = |s: &ContainerSpec| {
            let mut buf = Vec::new();
            enc_container_spec(&mut Writer::new(&mut buf), s);
            buf
        };
        let dec = |b: &[u8]| dec_container_spec(&mut Reader::new(b));
        let variants: [fn(&mut ContainerSpec); 5] = [
            |_| {},
            |s| s.cpu_shares = 512,
            |s| s.seccomp_profile = SeccompProfile::RuntimeDefault,
            |s| s.tty = true,
            |s| s.pid_target = Some(ContainerId::new("target").unwrap()),
        ];
        for tweak in variants {
            let mut off = base.clone();
            tweak(&mut off);
            let mut on = off.clone();
            on.privileged = true;
            let (b_off, b_on) = (enc(&off), enc(&on));
            assert_eq!(dec(&b_off).unwrap(), off);
            assert_eq!(dec(&b_on).unwrap(), on);
            assert!(
                !b_off.ends_with(&[PRIVILEGED_WIRE_TAG, 1]),
                "absent when false"
            );
            assert!(b_on.ends_with(&[PRIVILEGED_WIRE_TAG, 1]), "last tag");
            // Non-canonical payload, duplicate, or a tag after it.
            for bad in [
                [&b_off[..], &[PRIVILEGED_WIRE_TAG, 2][..]].concat(),
                [&b_on[..], &[PRIVILEGED_WIRE_TAG, 1][..]].concat(),
                [
                    &b_on[..],
                    &[CPU_SHARES_WIRE_TAG, 0, 0, 0, 0, 0, 0, 0, 9][..],
                ]
                .concat(),
            ] {
                assert!(dec(&bad).is_err(), "{on:?}");
            }
        }
        // The legacy decoder never silently drops the authorization.
        let mut buf = Vec::new();
        enc_container_spec_ext_tags(
            &mut Writer::new(&mut buf),
            &ContainerSpec {
                privileged: true,
                ..ContainerSpec::default()
            },
        );
        assert!(dec_container_ext_tags(&mut Reader::new(&buf)).is_err());
        let mut r = Reader::new(&buf);
        assert!(dec_container_spec_ext_tags(&mut r).unwrap().privileged);
        // ... and a `CreateContainer` request frame carries it.
        let mut on = base;
        on.privileged = true;
        let req = Frame::Request {
            req_id: 9,
            req: Request::CreateContainer(Box::new(on)),
        };
        assert_eq!(rt(&req), req);
    }

    #[test]
    fn unmasked_proc_mount_flag_wire_roundtrip_and_strict_decode() {
        let base = ContainerSpec {
            id: Some(ContainerId::new("c-unmasked").unwrap()),
            pod_uid: Some(PodUid::new("p-unmasked").unwrap()),
            argv: vec!["/bin/true".into()],
            rootfs: "/r".into(),
            ..ContainerSpec::default()
        };
        let enc = |s: &ContainerSpec| {
            let mut buf = Vec::new();
            enc_container_spec(&mut Writer::new(&mut buf), s);
            buf
        };
        let dec = |b: &[u8]| dec_container_spec(&mut Reader::new(b));
        let variants: [fn(&mut ContainerSpec); 6] = [
            |_| {},
            |s| s.cpu_shares = 512,
            |s| s.seccomp_profile = SeccompProfile::RuntimeDefault,
            |s| s.tty = true,
            |s| s.pid_target = Some(ContainerId::new("target").unwrap()),
            |s| s.privileged = true,
        ];
        for tweak in variants {
            let mut off = base.clone();
            tweak(&mut off);
            let mut on = off.clone();
            on.unmasked_proc_mount = true;
            let (b_off, b_on) = (enc(&off), enc(&on));
            assert_eq!(dec(&b_off).unwrap(), off);
            assert_eq!(dec(&b_on).unwrap(), on);
            assert!(
                !b_off.ends_with(&[UNMASKED_PROC_MOUNT_WIRE_TAG, 1]),
                "absent when false"
            );
            assert!(
                b_on.ends_with(&[UNMASKED_PROC_MOUNT_WIRE_TAG, 1]),
                "last tag"
            );
            for bad in [
                [&b_off[..], &[UNMASKED_PROC_MOUNT_WIRE_TAG, 0][..]].concat(),
                [&b_off[..], &[UNMASKED_PROC_MOUNT_WIRE_TAG, 2][..]].concat(),
                [&b_on[..], &[UNMASKED_PROC_MOUNT_WIRE_TAG, 1][..]].concat(),
                [&b_on[..], &[PRIVILEGED_WIRE_TAG, 1][..]].concat(),
                [
                    &b_on[..],
                    &[CPU_SHARES_WIRE_TAG, 0, 0, 0, 0, 0, 0, 0, 9][..],
                ]
                .concat(),
            ] {
                assert!(dec(&bad).is_err(), "{on:?}");
            }
        }
        let mut buf = Vec::new();
        enc_container_spec_ext_tags(
            &mut Writer::new(&mut buf),
            &ContainerSpec {
                unmasked_proc_mount: true,
                ..ContainerSpec::default()
            },
        );
        assert!(dec_container_ext_tags(&mut Reader::new(&buf)).is_err());
        let mut r = Reader::new(&buf);
        assert!(
            dec_container_spec_ext_tags(&mut r)
                .unwrap()
                .unmasked_proc_mount
        );
    }
    /// F-286: `apparmor_profile` round-trips in every container-spec tail
    /// layout, is absent from the bytes when `None` (released layouts
    /// unchanged), sits after cpu_shares/seccomp/stdio and before the
    /// privileged/unmasked tags, and decodes strictly (once, a valid name, no
    /// earlier tag after it); the legacy decoder refuses it instead of
    /// dropping it, and an older rt's decoder (no `0xC6` arm) refuses it too.
    #[test]
    fn apparmor_profile_wire_roundtrip_and_strict_decode() {
        let base = ContainerSpec {
            id: Some(ContainerId::new("c-aa").unwrap()),
            pod_uid: Some(PodUid::new("p-aa").unwrap()),
            argv: vec!["/bin/true".into()],
            rootfs: "/r".into(),
            ..ContainerSpec::default()
        };
        let enc = |s: &ContainerSpec| {
            let mut buf = Vec::new();
            enc_container_spec(&mut Writer::new(&mut buf), s);
            buf
        };
        let dec = |b: &[u8]| dec_container_spec(&mut Reader::new(b));
        let name = "e2e-node-apparmor-test-deny-write";
        let mut tag = vec![APPARMOR_WIRE_TAG];
        tag.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        tag.extend_from_slice(name.as_bytes());
        let variants: [fn(&mut ContainerSpec); 7] = [
            |_| {},
            |s| s.cpu_shares = 512,
            |s| s.seccomp_profile = SeccompProfile::RuntimeDefault,
            |s| s.tty = true,
            |s| s.pid_target = Some(ContainerId::new("target").unwrap()),
            |s| s.privileged = true,
            |s| s.unmasked_proc_mount = true,
        ];
        for tweak in variants {
            let mut off = base.clone();
            tweak(&mut off);
            let mut on = off.clone();
            on.apparmor_profile = Some(name.into());
            let (b_off, b_on) = (enc(&off), enc(&on));
            assert_eq!(dec(&b_off).unwrap(), off);
            assert_eq!(dec(&b_on).unwrap(), on);
            assert!(!b_off.contains(&APPARMOR_WIRE_TAG), "absent when None");
            let at = b_on
                .windows(tag.len())
                .rposition(|w| w == tag.as_slice())
                .expect("tag present");
            let rest = b_on.get(at + tag.len()..).unwrap();
            let mut after = Vec::new();
            if on.privileged {
                after.extend_from_slice(&[PRIVILEGED_WIRE_TAG, 1]);
            }
            if on.unmasked_proc_mount {
                after.extend_from_slice(&[UNMASKED_PROC_MOUNT_WIRE_TAG, 1]);
            }
            assert_eq!(rest, after.as_slice(), "only privileged/unmasked follow");
            let head = b_on.get(..at).unwrap();
            for bad in [
                // Twice.
                [head, &tag[..], &tag[..], rest].concat(),
                // An earlier tag after it.
                [
                    head,
                    &tag[..],
                    &[CPU_SHARES_WIRE_TAG, 0, 0, 0, 0, 0, 0, 0, 9][..],
                    rest,
                ]
                .concat(),
                [head, &tag[..], &[SECCOMP_WIRE_TAG, 1][..], rest].concat(),
                // An empty or whitespace-padded name.
                [head, &[APPARMOR_WIRE_TAG, 0, 0, 0, 0][..], rest].concat(),
                [head, &[APPARMOR_WIRE_TAG, 2, 0, 0, 0, b' ', b'p'][..], rest].concat(),
                [
                    head,
                    &[APPARMOR_WIRE_TAG, 3, 0, 0, 0, b'p', b'\n', b'q'][..],
                    rest,
                ]
                .concat(),
            ] {
                assert!(dec(&bad).is_err(), "{on:?}");
            }
        }
        // The legacy decoder never silently drops the profile.
        let mut buf = Vec::new();
        enc_container_spec_ext_tags(
            &mut Writer::new(&mut buf),
            &ContainerSpec {
                apparmor_profile: Some(name.into()),
                ..ContainerSpec::default()
            },
        );
        assert_eq!(buf, tag);
        assert!(dec_container_ext_tags(&mut Reader::new(&buf)).is_err());
        let mut r = Reader::new(&buf);
        assert_eq!(
            dec_container_spec_ext_tags(&mut r)
                .unwrap()
                .apparmor_profile
                .as_deref(),
            Some(name)
        );
        // ... and a `CreateContainer` request frame carries it.
        let mut on = base;
        on.apparmor_profile = Some(name.into());
        let req = Frame::Request {
            req_id: 9,
            req: Request::CreateContainer(Box::new(on)),
        };
        assert_eq!(rt(&req), req);
    }

    /// F-300: [`DEVICES_WIRE_TAG`] round-trips in every tail layout, sits
    /// between the `AppArmor` and privileged tags, is absent without devices,
    /// and every malformed payload or ordering fails the decode (an rt that
    /// predates the tag has no arm for it and refuses it the same way).
    #[test]
    fn devices_wire_roundtrip_and_strict_decode() {
        let base = ContainerSpec {
            id: Some(ContainerId::new("c-dev").unwrap()),
            pod_uid: Some(PodUid::new("p-dev").unwrap()),
            argv: vec!["/bin/true".into()],
            rootfs: "/r".into(),
            ..ContainerSpec::default()
        };
        let enc = |s: &ContainerSpec| {
            let mut buf = Vec::new();
            enc_container_spec(&mut Writer::new(&mut buf), s);
            buf
        };
        let dec = |b: &[u8]| dec_container_spec(&mut Reader::new(b));
        let devices = vec![
            DeviceSpec {
                container_path: "/dev/fake0".into(),
                access: DEVICE_ACCESS_READ | DEVICE_ACCESS_WRITE,
                ..DeviceSpec::default()
            },
            DeviceSpec {
                container_path: "/dev/fake1".into(),
                access: DEVICE_ACCESS_READ,
                kind: DeviceKind::Char,
                major: 1,
                minor: 3,
            },
        ];
        let mut payload = Vec::new();
        enc_devices(&mut Writer::new(&mut payload), &devices);
        let tag = [&[DEVICES_WIRE_TAG][..], &payload].concat();
        let variants: [fn(&mut ContainerSpec); 8] = [
            |_| {},
            |s| s.cpu_shares = 512,
            |s| s.seccomp_profile = SeccompProfile::RuntimeDefault,
            |s| s.tty = true,
            |s| s.pid_target = Some(ContainerId::new("target").unwrap()),
            |s| s.apparmor_profile = Some("p".into()),
            |s| s.privileged = true,
            |s| s.unmasked_proc_mount = true,
        ];
        for tweak in variants {
            let mut off = base.clone();
            tweak(&mut off);
            let mut on = off.clone();
            on.devices.clone_from(&devices);
            let (b_off, b_on) = (enc(&off), enc(&on));
            assert_eq!(dec(&b_off).unwrap(), off);
            assert_eq!(dec(&b_on).unwrap(), on);
            assert!(!b_off.contains(&DEVICES_WIRE_TAG), "absent without devices");
            let at = b_on
                .windows(tag.len())
                .rposition(|w| w == tag.as_slice())
                .expect("tag present");
            let rest = b_on.get(at + tag.len()..).unwrap();
            let mut after = Vec::new();
            if on.privileged {
                after.extend_from_slice(&[PRIVILEGED_WIRE_TAG, 1]);
            }
            if on.unmasked_proc_mount {
                after.extend_from_slice(&[UNMASKED_PROC_MOUNT_WIRE_TAG, 1]);
            }
            assert_eq!(rest, after.as_slice(), "only privileged/unmasked follow");
            let head = b_on.get(..at).unwrap();
            let entry = |path: &[u8], access: u8, kind: u8, major: u8| {
                let mut e = vec![DEVICES_WIRE_TAG, 1, 0, 0, 0];
                e.extend_from_slice(&u32::try_from(path.len()).unwrap().to_le_bytes());
                e.extend_from_slice(path);
                e.extend_from_slice(&[access, kind, major, 0, 0, 0, 0, 0, 0, 0]);
                e
            };
            let mut too_many = vec![DEVICES_WIRE_TAG];
            too_many.extend_from_slice(&65u32.to_le_bytes());
            for _ in 0..65 {
                too_many.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            }
            for bad in [
                // Twice.
                [head, &tag[..], &tag[..], rest].concat(),
                // An earlier tag after it.
                [head, &tag[..], &[SECCOMP_WIRE_TAG, 1][..], rest].concat(),
                [
                    head,
                    &tag[..],
                    &[APPARMOR_WIRE_TAG, 1, 0, 0, 0, b'p'][..],
                    rest,
                ]
                .concat(),
                // Empty table, too many, bad access, bad kind, numbers unresolved.
                [head, &[DEVICES_WIRE_TAG, 0, 0, 0, 0][..], rest].concat(),
                [head, &too_many[..], rest].concat(),
                [head, &entry(b"/dev/x", 0, 0, 0)[..], rest].concat(),
                [head, &entry(b"/dev/x", 8, 0, 0)[..], rest].concat(),
                [head, &entry(b"/dev/x", 1, 3, 0)[..], rest].concat(),
                [head, &entry(b"/dev/x", 1, 0, 7)[..], rest].concat(),
                // A tag number no rt knows (fail closed, never skipped).
                [head, &[0xC9, 1][..], rest].concat(),
            ] {
                assert!(dec(&bad).is_err(), "{on:?}");
            }
            assert!(dec(&[head, &entry(b"/dev/x", 7, 2, 9)[..], rest].concat()).is_ok());
        }
        // The legacy decoder never silently drops the devices.
        let mut buf = Vec::new();
        enc_container_spec_ext_tags(
            &mut Writer::new(&mut buf),
            &ContainerSpec {
                devices: devices.clone(),
                ..ContainerSpec::default()
            },
        );
        assert_eq!(buf, tag);
        assert!(dec_container_ext_tags(&mut Reader::new(&buf)).is_err());
        // ... and a `CreateContainer` request frame carries them.
        let mut on = base;
        on.devices = devices;
        let req = Frame::Request {
            req_id: 9,
            req: Request::CreateContainer(Box::new(on)),
        };
        assert_eq!(rt(&req), req);
    }

    #[test]
    fn device_access_strings() {
        assert_eq!(device_access_of("rwm"), Some(7));
        assert_eq!(device_access_of("r"), Some(DEVICE_ACCESS_READ));
        assert_eq!(
            device_access_of("mw"),
            Some(DEVICE_ACCESS_MKNOD | DEVICE_ACCESS_WRITE)
        );
        for bad in ["", "x", "rx", "R"] {
            assert_eq!(device_access_of(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn apparmor_profile_name_rules() {
        for ok in [
            "p",
            "e2e-node-apparmor-test-deny-write",
            "/usr/bin/foo",
            "a b",
        ] {
            assert!(apparmor_profile_name_ok(ok), "{ok:?}");
        }
        let long = "x".repeat(APPARMOR_PROFILE_NAME_MAX + 1);
        for bad in ["", " p", "p ", "p\n", "a\0b", "a\rb", "\t", long.as_str()] {
            assert!(!apparmor_profile_name_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn stop_signal_wire_roundtrip_and_default_omission() {
        let base = ContainerSpec {
            id: ContainerId::new("ctr-1"),
            pod_uid: PodUid::new("pod-1"),
            name: "app".into(),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        };
        let mut base_bytes = Vec::new();
        enc_container_spec(&mut Writer::new(&mut base_bytes), &base);

        // Default SIGTERM (15) omits STOP_SIGNAL_WIRE_TAG for wire compatibility.
        let mut term_spec = base.clone();
        term_spec.stop_signal = Some(15);
        let mut term_bytes = Vec::new();
        enc_container_spec(&mut Writer::new(&mut term_bytes), &term_spec);
        assert_eq!(term_bytes, base_bytes);

        // Non-default stop signal (e.g. SIGQUIT = 3) round-trips cleanly.
        let mut quit_spec = base;
        quit_spec.unmasked_proc_mount = true;
        quit_spec.stop_signal = Some(3);
        let req = Frame::Request {
            req_id: 11,
            req: Request::CreateContainer(Box::new(quit_spec)),
        };
        assert_eq!(rt(&req), req);
    }
}
