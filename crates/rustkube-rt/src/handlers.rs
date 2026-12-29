//! Kubelet API request handlers (sandbox + container lifecycle, queries, streams).
//!
//! Every handler answers exactly once: immediately, or — for `StopContainer` /
//! `StopSandbox` — deferred until the exit is journaled ([`crate::supervise::Waiter`]).
//! Lists and snapshots are split into frames that each fit [`crate::api::MAX_FRAME`].

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::api::{
    self, ContainerSpec, ContainerState, ContainerStatus, ErrorCode, EventKind, Frame, Request,
    Response, SandboxSpec, SandboxState, SandboxStatus,
};
use crate::emit;
use crate::ids::{self, ContainerId, PodUid};
use crate::journal::ContainerRec;
use crate::launch::{self, Isolation, LaunchSpec};
use crate::rt::{PinCheck, Rt};
use crate::supervise::{ApiErr, WaitFor, Waiter, api_err};

/// Items per list frame before size-based splitting.
const LIST_CHUNK: usize = 64;
/// How long `RemoveContainer` drains a still-draining exited container in-line before
/// refusing with a retryable `FailedPrecondition`.
const REMOVE_DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// Bound on awaiting the pod PID-namespace reaper's exit after its leaf's
/// `cgroup.kill` ([`Rt::teardown_pidns_init`]; a `SIGKILL`ed single process
/// exits in well under this).
const REAPER_TEARDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// `CreatePodSandbox` / container start refusal of `shareProcessNamespace`
/// without a pod PID namespace (Astra R1 P1-6).
pub(crate) const SHARE_PID_NEEDS_FULL_ISOLATION: &str =
    "shareProcessNamespace requires --isolation full (never the host PID namespace)";

/// P1-2: the first isolation field of `s` the active mode `iso` cannot
/// enforce, or `None`. `--isolation none` launches plain host processes: it
/// never applies a rootfs (or its read-only remount), bind mounts, a
/// uid/gid/supplementary-group identity or a capability set (`0` is the
/// full-isolation "drop every capability" contract). Such a spec is refused
/// at create **and** re-validated before every launch or exec of a
/// *persisted* container, so a journal written under `--isolation full` and
/// reopened under `--isolation none` never turns a confined container into
/// an unconfined host process. (`none` cannot create a spec carrying any of
/// these fields, so every such persisted spec came from a stricter mode.)
#[must_use]
pub fn isolation_violation(s: &ContainerSpec, iso: Isolation) -> Option<&'static str> {
    if iso == Isolation::Full {
        return None;
    }
    [
        (!s.rootfs.is_empty(), "rootfs"),
        (s.readonly_rootfs, "readOnlyRootFilesystem"),
        (!s.mounts.is_empty(), "mounts"),
        (s.uid != 0, "uid"),
        (s.gid != 0, "gid"),
        (!s.groups.is_empty(), "supplementary groups"),
        (s.capabilities != 0, "capability set"),
        (s.pid_target.is_some(), "pid_target"),
        (!s.seccomp_profile.is_unconfined(), "seccompProfile"),
        (s.privileged, "privileged"),
        (s.unmasked_proc_mount, "procMount"),
        (s.apparmor_profile.is_some(), "appArmorProfile"),
        (!s.devices.is_empty(), "devices"),
    ]
    .into_iter()
    .find_map(|(set, field)| set.then_some(field))
}

/// Validates a container spec against the runtime's isolation mode, including that
/// both its `ContainerCreated` event and its per-container compacted snapshot record
/// fit [`crate::journal::MAX_RECORD`] ([`crate::journal::container_fits`]), so a
/// container that was accepted can always be compacted.
///
/// # Errors
/// `InvalidArgument` with the reason.
pub fn validate_container_spec(s: &ContainerSpec, iso: Isolation) -> Result<(), ApiErr> {
    let bad = |m: &str| Err(api_err(ErrorCode::InvalidArgument, m));
    if s.id.is_none() || s.pod_uid.is_none() {
        return bad("id and pod_uid are required");
    }
    if s.argv.is_empty() || s.argv.iter().any(|a| a.contains('\0')) {
        return bad("argv must be non-empty and NUL-free");
    }
    if s.env
        .iter()
        .any(|e| e.contains('\0') || e.split_once('=').is_none_or(|(k, _)| k.is_empty()))
    {
        return bad("env entries must be KEY=VALUE");
    }
    for (what, p) in [
        ("rootfs", &s.rootfs),
        ("working_dir", &s.working_dir),
        ("log_path", &s.log_path),
    ] {
        if !p.is_empty() && !ids::is_normalized_absolute(Path::new(p)) {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                format!("{what} must be a normalized absolute path"),
            ));
        }
    }
    if let Some(field) = isolation_violation(s, iso) {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            format!(
                "{field} requires --isolation full (rootfs and mounts require --isolation full)"
            ),
        ));
    }
    if s.readonly_rootfs && s.rootfs.is_empty() {
        // Host-binary mode has no root of its own to make read-only: refuse instead of
        // reporting a read-only root that is not.
        return bad("readonly_rootfs requires a rootfs");
    }
    if !s.mounts.is_empty() && s.rootfs.is_empty() {
        return bad("mounts require a rootfs");
    }
    for m in &s.mounts {
        if m.source_root.is_empty()
            || m.source_root.contains('\0')
            || !ids::is_normalized_absolute(Path::new(&m.source_root))
        {
            return bad("mount source_root must be a normalized absolute NUL-free path");
        }
        if !is_strict_relative(&m.sub_path) {
            return bad("mount sub_path must be relative without '.', '..' or empty components");
        }
        if m.container_path.is_empty()
            || m.container_path == "/"
            || m.container_path.contains('\0')
            || !ids::is_normalized_absolute(Path::new(&m.container_path))
        {
            return bad(
                "mount container_path must be a non-root normalized absolute NUL-free path",
            );
        }
        if m.is_legacy_unpinned() {
            // P1-1/P1-4: a mount without a pinned root identity is a path-only
            // (`127db85`) grant; it is never authorized for a launch.
            return bad(LEGACY_MOUNT_NEEDS_AUTHORIZATION);
        }
        if crate::launch::is_proc_destination(Path::new(&m.container_path)) {
            // P1-2: `/proc` is the kernel interface the read-only-root check and
            // the payload rely on; no volume may shadow any part of it.
            return bad("mount container_path must not be /proc or below it");
        }
        if crate::launch::refuses_cgroup_view_path(Path::new(&m.container_path), s.privileged) {
            // The container's read-only `cgroup2` view (`/sys/fs/cgroup`) is
            // only ever replaced by a privileged container's volume (the
            // launcher re-checks after resolution).
            return bad("mount container_path must not cover /sys/fs/cgroup");
        }
        if m.non_recursive_read_only && !m.read_only {
            return bad("mount non_recursive_read_only requires read_only");
        }
        // Any propagating mode (`HostToContainer` or `Bidirectional`, across
        // every volume type: `hostPath`, passed-fd, CSI publish, `emptyDir`,
        // etc.) requires an explicitly privileged container holding every
        // capability (`PRIVILEGED_CAPS`) and a writable mount; the sandbox's
        // user namespace is checked in `create_container` and the launcher
        // re-checks everything.
        if let Err(e) = crate::launch::check_mount_propagation(
            m.propagation,
            s.privileged,
            Some(s.capabilities),
            m.read_only,
            false,
        ) {
            return Err(api_err(ErrorCode::InvalidArgument, e.to_string()));
        }
        // Device nodes (a bind without `nodev`) for an explicitly privileged
        // container holding every capability, or (F-298(a)) a non-privileged
        // one whose `init` then requires the attached device program; the
        // sandbox's user namespace is checked in `create_container`, and
        // start and the launcher re-check everything. Trust boundary: rt itself enforces
        // explicit `privileged`, full `PRIVILEGED_CAPS`, a non-userns sandbox
        // and source confinement (`validate_mount_roots`), but trusts its
        // privileged CRI client (`rustkube-kubelet-rt`) for the volume kind:
        // a staged `hostPath` arrives as `host_path: false` beneath
        // `--volume-root`, so only the client can (and does) restrict
        // `devices` to `hostPath` volumes.
        if let Err(e) =
            crate::launch::check_mount_devices(m.devices, s.privileged, Some(s.capabilities), false)
        {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                format!("mount {}: {e}", m.container_path),
            ));
        }
    }
    let mut dsts: Vec<&str> = s.mounts.iter().map(|m| m.container_path.as_str()).collect();
    dsts.sort_unstable();
    if dsts.windows(2).any(|w| w.first() == w.get(1)) {
        // P1-3: two binds on one destination would leave the first one
        // shadowed (its final-destination mount-id check could never pass).
        return bad("duplicate mount container_path");
    }
    if s.cpu_period_us > 0
        && !(crate::cgroup::MIN_CPU_US..=crate::cgroup::MAX_CPU_PERIOD_US)
            .contains(&s.cpu_period_us)
    {
        return bad("cpu_period_us must be in 1000..=1000000");
    }
    if s.cpu_quota_us > 0 && s.cpu_quota_us < crate::cgroup::MIN_CPU_US {
        return bad("cpu_quota_us must be 0 or >= 1000");
    }
    if s.pid_target.is_some() && s.pid_target == s.id {
        return bad("pid_target cannot reference the container itself");
    }
    if s.apparmor_profile
        .as_deref()
        .is_some_and(|p| !crate::api::apparmor_profile_name_ok(p))
    {
        return bad("invalid apparmor profile name");
    }
    if let crate::api::SeccompProfile::Localhost(ref path) = s.seccomp_profile {
        check_localhost_seccomp(path)?;
    }
    if !crate::journal::container_fits(s) {
        return bad(
            "request too large to journal: event or compacted snapshot record exceeds MAX_RECORD",
        );
    }
    check_devices(s)
}

fn check_localhost_seccomp(path: &str) -> Result<(), ApiErr> {
    crate::seccomp::validate_localhost_path(path)
        .map_err(|e| api_err(ErrorCode::InvalidArgument, e.to_string()))?;
    let root = crate::seccomp::seccomp_root();
    crate::seccomp::load_localhost_profile(&root, path)
        .map(|_| ())
        .map_err(|e| api_err(ErrorCode::InvalidArgument, e.to_string()))
}

/// F-300: the device mappings of `s` ([`ContainerSpec::devices`]): at most
/// [`crate::api::MAX_DEVICES`], each at a non-root normalized absolute
/// NUL-free `container_path` outside `/proc` and the cgroup view, only with
/// a rootfs, and two mappings of one path must be identical.
///
/// # Errors
/// `InvalidArgument` with the reason.
pub fn check_devices(s: &ContainerSpec) -> Result<(), ApiErr> {
    let bad = |m: &str| Err(api_err(ErrorCode::InvalidArgument, m));
    if s.devices.is_empty() {
        return Ok(());
    }
    if s.rootfs.is_empty() {
        return bad("devices require a rootfs");
    }
    if s.devices.len() > crate::api::MAX_DEVICES {
        return bad("too many devices");
    }
    for (i, d) in s.devices.iter().enumerate() {
        let path = Path::new(&d.container_path);
        if d.container_path.is_empty()
            || d.container_path == "/"
            || d.container_path.contains('\0')
            || !ids::is_normalized_absolute(path)
        {
            return bad(
                "device container_path must be a non-root normalized absolute NUL-free path",
            );
        }
        if crate::launch::is_proc_destination(path) || crate::launch::is_cgroup_view_path(path) {
            return bad("device container_path must not be below /proc or cover /sys/fs/cgroup");
        }
        let earlier = s.devices.iter().take(i);
        if earlier
            .filter(|e| e.container_path == d.container_path)
            .any(|e| e != d)
        {
            return bad("two different devices map to one container_path");
        }
    }
    Ok(())
}

/// F-300: a create request names no device node: rt resolves each entry's
/// kind and numbers from its passed fd alone ([`resolve_devices`]).
///
/// # Errors
/// `InvalidArgument` for a pre-resolved device.
pub fn check_device_request(s: &ContainerSpec) -> Result<(), ApiErr> {
    if s.devices
        .iter()
        .any(|d| d.kind != crate::api::DeviceKind::Unresolved)
    {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            "device kind and numbers are resolved by rt from the passed fd",
        ));
    }
    Ok(())
}

/// F-300: takes one passed fd per `spec.devices` entry from `fds` (after the
/// mount source fds) and fills in each entry's kind and numbers from that
/// fd's `fstat` (a character or block node only). Two mappings of one path
/// must still be identical once resolved.
///
/// # Errors
/// `InvalidArgument`: a missing fd, a fd that is not a device node, or one
/// path mapped to two nodes.
pub fn resolve_devices(
    spec: &mut ContainerSpec,
    fds: &mut impl Iterator<Item = OwnedFd>,
) -> Result<Vec<OwnedFd>, ApiErr> {
    use std::os::fd::AsFd as _;
    let mut out = Vec::with_capacity(spec.devices.len());
    for d in &mut spec.devices {
        let fd = fds
            .next()
            .ok_or_else(|| api_err(ErrorCode::InvalidArgument, "missing passed device fd"))?;
        let (block, major, minor) = crate::launch::stat_device_fd(fd.as_fd()).map_err(|e| {
            api_err(
                ErrorCode::InvalidArgument,
                format!("device {}: {e}", d.container_path),
            )
        })?;
        d.kind = if block {
            crate::api::DeviceKind::Block
        } else {
            crate::api::DeviceKind::Char
        };
        d.major = major;
        d.minor = minor;
        out.push(fd);
    }
    check_devices(spec)?;
    Ok(out)
}

/// The passed fds of a create request, in order: one per `source_fd`
/// mount (validated against its `root_identity`), then one per device
/// ([`resolve_devices`]); none may be left over.
///
/// # Errors
/// `InvalidArgument`: a missing, invalid or extra fd.
fn take_passed_fds(
    spec: &mut ContainerSpec,
    fds: Vec<OwnedFd>,
) -> Result<(Vec<Option<OwnedFd>>, Vec<OwnedFd>), ApiErr> {
    use std::os::fd::AsFd as _;
    let mut fd_iter = fds.into_iter();
    let mut mount_fds: Vec<Option<OwnedFd>> = Vec::with_capacity(spec.mounts.len());
    for m in &spec.mounts {
        if m.source_fd {
            let fd = fd_iter.next().ok_or_else(|| {
                api_err(ErrorCode::InvalidArgument, "missing passed mount source fd")
            })?;
            crate::launch::validate_passed_mount_fd(fd.as_fd(), m.root_identity)
                .map_err(|e| api_err(ErrorCode::InvalidArgument, e.to_string()))?;
            mount_fds.push(Some(fd));
        } else {
            mount_fds.push(None);
        }
    }
    let device_fds = resolve_devices(spec, &mut fd_iter)?;
    if fd_iter.next().is_some() {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            "extra passed mount source fds",
        ));
    }
    Ok((mount_fds, device_fds))
}

/// What a container in a user-namespaced (`hostUsers: false`) sandbox may
/// not ask for: ids outside the mapping, propagating or device binds
/// ([`check_userns_propagation`]) and, F-300, device-plugin devices.
///
/// # Errors
/// `InvalidArgument`, or `FailedPrecondition` for devices.
pub fn check_userns_container(
    m: crate::api::UserNsMapping,
    spec: &ContainerSpec,
) -> Result<(), ApiErr> {
    crate::userns::validate_container_ids(m, spec.uid, spec.gid, &spec.groups)
        .map_err(|why| api_err(ErrorCode::InvalidArgument, why))?;
    check_userns_propagation(spec)?;
    if spec.devices.is_empty() {
        Ok(())
    } else {
        Err(api_err(
            ErrorCode::FailedPrecondition,
            "device plugins are not supported with hostUsers: false",
        ))
    }
}

/// A user-namespaced (`hostUsers: false`) sandbox never gets a
/// propagating (`HostToContainer` / `Bidirectional`) bind
/// ([`crate::launch::check_mount_propagation`]) nor a bind with device
/// nodes ([`crate::launch::check_mount_devices`]).
///
/// # Errors
/// `InvalidArgument`.
pub fn check_userns_propagation(s: &ContainerSpec) -> Result<(), ApiErr> {
    for m in &s.mounts {
        crate::launch::check_mount_propagation(
            m.propagation,
            s.privileged,
            Some(s.capabilities),
            m.read_only,
            true,
        )
        .map_err(|e| api_err(ErrorCode::InvalidArgument, e.to_string()))?;
        crate::launch::check_mount_devices(m.devices, s.privileged, Some(s.capabilities), true)
            .map_err(|e| {
                api_err(
                    ErrorCode::InvalidArgument,
                    format!("mount {}: {e}", m.container_path),
                )
            })?;
    }
    Ok(())
}

/// Error text for a mount without a pinned `root_identity` (a path-only
/// grant decoded from a pre-confinement `127db85` record).
pub const LEGACY_MOUNT_NEEDS_AUTHORIZATION: &str = "mount has no pinned root_identity \
     (path-only grant from a pre-upgrade record): fresh kubelet authorization required, \
     recreate the container";

/// `true` for an empty path or a strictly relative one whose components are
/// all normal names (no `.`/`..`/empty components, no leading `/`, no NUL).
#[must_use]
pub fn is_strict_relative(p: &str) -> bool {
    p.is_empty()
        || (p.len() <= 4096
            && !p.contains('\0')
            && p.split('/')
                .all(|c| !c.is_empty() && c != "." && c != ".." && c.len() <= 255))
}

/// Strict `--volume-root` confinement with NO `host_path` exemption:
/// * every path-based mount (`!m.source_fd`) requires rt's `--volume-root`,
///   must NOT have `m.host_path` set (path-based `hostPath` requests are
///   rejected, never exempted), and its `source_root` must lie strictly below
///   `--volume-root` (re-opened from the pinned `--volume-root` fd at every
///   launch);
/// * every fd-passed mount (`m.source_fd == true`) is authorized by the
///   kubelet-supplied `SCM_RIGHTS` file descriptor (never opened by pathname
///   in rt or the launcher); `passed_fds` must match the exact count of
///   `source_fd == true` mounts.
///
/// Checked at create and again at every start (against the current flags and
/// live passed fds).
///
/// This confines **where** a bind comes from, never what kind of volume it
/// is: [`crate::api::MountSpec::devices`] (no `nodev`) is authorized by rt
/// on explicit `privileged`, full [`crate::launch::PRIVILEGED_CAPS`] and a
/// non-user-namespaced sandbox ([`crate::launch::check_mount_devices`]),
/// while rt trusts its privileged CRI client (`rustkube-kubelet-rt`) to set
/// it only for `hostPath` volumes (a staged one is indistinguishable here
/// from any other source below `--volume-root`).
///
/// # Errors
/// `InvalidArgument` with the reason.
pub fn validate_mount_roots(
    s: &ContainerSpec,
    volume_root: Option<&Path>,
    passed_fds: usize,
) -> Result<(), ApiErr> {
    let expected_fds = s.mounts.iter().filter(|m| m.source_fd).count();
    if passed_fds != expected_fds {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            format!(
                "mount source_fd count mismatch: spec requires {expected_fds} passed fd(s), got {passed_fds}"
            ),
        ));
    }
    for m in &s.mounts {
        if m.source_fd {
            continue;
        }
        if m.host_path {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                format!(
                    "hostPath mount source_root {:?} requires a passed source fd (source_fd=true); path-based hostPath mounts are not exempted from --volume-root",
                    m.source_root
                ),
            ));
        }
        let Some(root) = volume_root else {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "mounts require rt --volume-root (none configured: bind mounts disabled)",
            ));
        };
        let src = Path::new(&m.source_root);
        if !ids::is_strictly_below(src, root) {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                format!(
                    "mount source_root {:?} is not strictly below rt --volume-root",
                    m.source_root
                ),
            ));
        }
    }
    Ok(())
}

/// Validates a sandbox spec (hostname: `[A-Za-z0-9.-]{1,64}`, or empty when
/// `host_network` is true to preserve the host's hostname).
///
/// Host-namespace policy (fail closed, mirrors upstream Pod validation /
/// KEP-127): `hostNetwork`, `hostPID` and `hostIPC` are each refused with a
/// pod user namespace (`hostUsers: false`), and `hostPID` is refused with
/// `shareProcessNamespace`.
///
/// # Errors
/// `InvalidArgument`.
pub fn validate_sandbox_spec(s: &SandboxSpec) -> Result<(), ApiErr> {
    if s.user_ns.is_some() {
        // Upstream forbids every host namespace with `hostUsers: false`.
        for (on, msg) in [
            (
                s.host_network,
                "host network sandbox cannot use a pod user namespace",
            ),
            (
                s.host_pid,
                "host pid sandbox cannot use a pod user namespace",
            ),
            (
                s.host_ipc,
                "host ipc sandbox cannot use a pod user namespace",
            ),
        ] {
            if on {
                return Err(api_err(ErrorCode::InvalidArgument, msg));
            }
        }
    }
    if s.host_pid && s.share_pid {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            "shareProcessNamespace and hostPID cannot both be enabled",
        ));
    }
    let h = s.hostname.as_bytes();
    // An empty hostname under `hostNetwork` keeps the host's hostname.
    if (h.is_empty() && !s.host_network)
        || h.len() > 64
        || !h
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'-')
    {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            "hostname must match [A-Za-z0-9.-]{1,64}",
        ));
    }
    if let Some(u) = s.user_ns {
        if let Err(why) = crate::userns::validate_mapping(u) {
            return Err(api_err(ErrorCode::InvalidArgument, why));
        }
    }
    Ok(())
}

/// Splits `items` into encoded frames that each fit `MAX_FRAME` at protocol `version`,
/// reusing `scratch` and calling `emit` with each ready frame. Stops early and returns
/// `false` as soon as `emit` returns `false`.
fn stream_chunk_frames_version<T: Clone>(
    version: u8,
    req_id: u32,
    items: &[T],
    mk: &dyn Fn(Vec<T>, bool) -> Response,
    scratch: &mut Vec<u8>,
    mut emit: impl FnMut(&mut Vec<u8>) -> bool,
) -> bool {
    if items.is_empty() {
        api::encode_frame_version(
            scratch,
            version,
            &Frame::Response {
                req_id,
                resp: mk(Vec::new(), true),
            },
        );
        return emit(scratch);
    }
    let mut rest = items;
    while !rest.is_empty() {
        let mut n = rest.len().min(LIST_CHUNK);
        loop {
            let (head, tail) = rest.split_at(n);
            let resp = mk(head.to_vec(), tail.is_empty());
            api::encode_frame_version(scratch, version, &Frame::Response { req_id, resp });
            if scratch.len() <= api::MAX_FRAME || n == 1 {
                if !emit(scratch) {
                    return false;
                }
                rest = tail;
                break;
            }
            n /= 2;
        }
    }
    true
}

#[derive(Clone, Copy)]
struct SnapshotStream {
    version: u8,
    req_id: u32,
    v2: bool,
    head_seq: u64,
}

/// Streams a complete snapshot (`SnapshotChunk`/`SnapshotChunkV2` + `SnapshotEnd`)
/// into `scratch`, reusing that single buffer across frames and releasing oversized
/// capacity on return. Stops early as soon as `emit` returns `false`.
fn stream_snapshot_frames(
    meta: SnapshotStream,
    sb: &[SandboxStatus],
    cs: &[ContainerStatus],
    scratch: &mut Vec<u8>,
    mut emit: impl FnMut(&[u8]) -> bool,
) -> bool {
    let mk_sb = |sandboxes: Vec<SandboxStatus>, _| {
        if meta.v2 {
            Response::SnapshotChunkV2 {
                sandboxes,
                containers: Vec::new(),
            }
        } else {
            Response::SnapshotChunk {
                sandboxes,
                containers: Vec::new(),
            }
        }
    };
    let mk_cs = |containers: Vec<ContainerStatus>, _| {
        if meta.v2 {
            Response::SnapshotChunkV2 {
                sandboxes: Vec::new(),
                containers,
            }
        } else {
            Response::SnapshotChunk {
                sandboxes: Vec::new(),
                containers,
            }
        }
    };
    let mut ok =
        stream_chunk_frames_version(meta.version, meta.req_id, sb, &mk_sb, scratch, |buf| {
            emit(buf.as_slice())
        });
    if ok && !cs.is_empty() {
        ok = stream_chunk_frames_version(meta.version, meta.req_id, cs, &mk_cs, scratch, |buf| {
            emit(buf.as_slice())
        });
    }
    if ok {
        api::encode_frame_version(
            scratch,
            meta.version,
            &Frame::Response {
                req_id: meta.req_id,
                resp: Response::SnapshotEnd {
                    head_seq: meta.head_seq,
                },
            },
        );
        ok = emit(scratch.as_slice());
    }
    crate::rt::reset_scratch(scratch);
    ok
}

/// Splits `items` into frames that each encode within `MAX_FRAME` at [`api::API_VERSION`];
/// `mk(chunk, last)`.
pub fn chunk_frames<T: Clone>(
    req_id: u32,
    items: &[T],
    mk: &dyn Fn(Vec<T>, bool) -> Response,
    out: &mut Vec<Vec<u8>>,
) {
    chunk_frames_version(api::API_VERSION, req_id, items, mk, out);
}

/// Splits `items` into frames that each encode within `MAX_FRAME` at protocol `version`;
/// `mk(chunk, last)`.
pub fn chunk_frames_version<T: Clone>(
    version: u8,
    req_id: u32,
    items: &[T],
    mk: &dyn Fn(Vec<T>, bool) -> Response,
    out: &mut Vec<Vec<u8>>,
) {
    let mut scratch = Vec::new();
    let _ = stream_chunk_frames_version(version, req_id, items, mk, &mut scratch, |buf| {
        out.push(std::mem::take(buf));
        true
    });
}

/// Maps a refused journal append to the API error (`InvalidInput` = does not fit).
#[cold]
#[inline(never)]
fn journal_err(e: &std::io::Error) -> ApiErr {
    if e.kind() == std::io::ErrorKind::InvalidInput {
        api_err(
            ErrorCode::InvalidArgument,
            format!("request too large to journal: {e}"),
        )
    } else {
        api_err(ErrorCode::Internal, format!("journal: {e}"))
    }
}

fn container_status(
    rec: &ContainerRec,
    id: ContainerId,
    incomplete: bool,
    logs_drained: bool,
) -> Option<ContainerStatus> {
    Some(ContainerStatus {
        id,
        pod_uid: rec.spec.pod_uid.clone()?,
        name: rec.spec.name.clone(),
        state: rec.state,
        pid: rec.pid,
        created_ns: rec.created_ns,
        started_ns: rec.started_ns,
        exit: rec.exit,
        log_path: rec.spec.log_path.clone(),
        log_incomplete: incomplete,
        logs_drained: Some(logs_drained),
    })
}

/// F-340: folds one tri-state check into a sandbox's state: `false` only
/// for a proven failure; an inconclusive one is recorded in `unknown` (the
/// first reason kept) and passes for now.
fn note_check(unknown: &mut Option<String>, c: PinCheck) -> bool {
    match c {
        PinCheck::Live => true,
        PinCheck::Dead(_) => false,
        PinCheck::Inconclusive(why) => {
            unknown.get_or_insert(why);
            true
        }
    }
}

impl Rt {
    fn conn_proto(&self, i: usize) -> u8 {
        self.conns.get(i).map_or(api::API_VERSION_V1, |c| c.proto)
    }

    /// Queues one response (+ fds) on connection `i`.
    pub(crate) fn reply(&mut self, i: usize, req_id: u32, resp: Response, fds: Vec<OwnedFd>) {
        let flow = match self.conns.get_mut(i) {
            Some(c) => c.send(&Frame::Response { req_id, resp }, fds, &mut self.scratch),
            None => return,
        };
        self.after_flow(i, flow);
    }

    /// Queues an exec response (+ fds) on connection `i` with runtime-side kill
    /// ownership: if sending fails or the connection drops before handoff
    /// completes (and, for `owned`, before [`Request::ExecAck`] arrives), the
    /// exec'd process is immediately `SIGKILL`ed via its pidfd.
    fn reply_exec(
        &mut self,
        i: usize,
        req_id: u32,
        resp: Response,
        fds: Vec<OwnedFd>,
        owned: bool,
    ) {
        let guard = match fds.first().map(OwnedFd::try_clone) {
            Some(Ok(pidfd)) => crate::server::ExecGuard::new(pidfd),
            _ => {
                if let Some(pidfd) = fds.first() {
                    let _ignored =
                        rustix::process::pidfd_send_signal(pidfd, rustix::process::Signal::KILL);
                }
                return self.reply_result(
                    i,
                    req_id,
                    Err(api_err(ErrorCode::Internal, "dup exec pidfd failed")),
                );
            }
        };
        let handoff = if owned {
            crate::server::ExecHandoff::UntilAck {
                req_id,
                guard,
                timeout: crate::server::EXEC_ACK_TIMEOUT,
            }
        } else {
            crate::server::ExecHandoff::UntilSent(guard)
        };
        let flow = match self.conns.get_mut(i) {
            Some(c) => c.send_exec(
                &Frame::Response { req_id, resp },
                fds,
                handoff,
                &mut self.scratch,
            ),
            // Connection already closed: dropping `handoff` SIGKILLs the exec process.
            None => return,
        };
        self.after_flow(i, flow);
    }

    fn send_raw_frame(&mut self, i: usize, bytes: &[u8]) -> bool {
        let flow = match self.conns.get_mut(i) {
            Some(c) => c.send_raw_slice(bytes, Vec::new()),
            None => return false,
        };
        self.after_flow(i, flow);
        flow != crate::server::Flow::Drop
    }

    fn reply_raw(&mut self, i: usize, frames: Vec<Vec<u8>>) {
        for f in frames {
            if !self.send_raw_frame(i, &f) {
                return;
            }
        }
    }

    fn reply_result(&mut self, i: usize, req_id: u32, r: Result<Response, ApiErr>) {
        let resp = r.unwrap_or_else(|(code, message)| Response::Error { code, message });
        self.reply(i, req_id, resp, Vec::new());
    }

    /// Dispatches one request (plus any `SCM_RIGHTS` fds attached to it).
    pub(crate) fn handle(&mut self, i: usize, req_id: u32, req: Request, fds: Vec<OwnedFd>) {
        if !matches!(req, Request::CreateContainer(_)) && !fds.is_empty() {
            drop(fds);
            self.reply_result(
                i,
                req_id,
                Err(api_err(
                    ErrorCode::InvalidArgument,
                    "unexpected file descriptors attached to request",
                )),
            );
            return;
        }
        match req {
            Request::Version => {
                let resp = Response::Version {
                    api: api::API_VERSION,
                    anchor_proto: crate::wire::VERSION,
                    generation: self.cfg.generation,
                    pid: rustix::process::getpid().as_raw_nonzero().get(),
                    exit_info: self.support.as_str().to_owned(),
                    resource_update: self.cfg.isolation == Isolation::Full,
                };
                self.reply(i, req_id, resp, Vec::new());
            }
            Request::Capabilities => {
                let resp = Response::Capabilities {
                    bits: self.capability_bits(),
                };
                self.reply(i, req_id, resp, Vec::new());
            }
            Request::CreateSandbox(spec) => {
                let r = self.create_sandbox(&spec).map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::StopSandbox { pod_uid, grace_ms } => {
                self.stop_sandbox(i, req_id, &pod_uid, grace_ms);
            }
            Request::RemoveSandbox(pod) => {
                let r = self.remove_sandbox(&pod).map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::ListSandboxes => {
                self.retry_sandbox_dirs();
                let list = match self.sandbox_statuses(false) {
                    Ok(list) => list,
                    Err(e) => return self.reply_result(i, req_id, Err(e)),
                };
                let ver = self.conn_proto(i);
                let mut frames = Vec::new();
                chunk_frames_version(
                    ver,
                    req_id,
                    &list,
                    &|list, last| Response::Sandboxes { list, more: !last },
                    &mut frames,
                );
                self.reply_raw(i, frames);
            }
            Request::ListSandboxesV2 => self.list_sandboxes_v2(i, req_id, false, None),
            Request::ListSandboxesV3 => self.list_sandboxes_v2(i, req_id, true, None),
            Request::SandboxStatus(pod_uid) => {
                self.list_sandboxes_v2(i, req_id, false, Some(&pod_uid));
            }
            Request::CreateContainer(spec) => {
                let ver = self.conn_proto(i);
                let r = self
                    .create_container(*spec, fds, ver)
                    .map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::StartContainer(id) => {
                let r = self.start_container(id).map(|_| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::StopContainer { id, grace_ms } => self.stop_container(i, req_id, id, grace_ms),
            Request::RemoveContainer(id) => {
                let r = self.remove_container(&id).map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            other => self.handle_query(i, req_id, other),
        }
    }

    fn handle_query(&mut self, i: usize, req_id: u32, req: Request) {
        match req {
            Request::ListContainers(pod) => {
                let list = self.container_statuses(pod.as_ref());
                let ver = self.conn_proto(i);
                let mut frames = Vec::new();
                chunk_frames_version(
                    ver,
                    req_id,
                    &list,
                    &|list, last| Response::Containers { list, more: !last },
                    &mut frames,
                );
                self.reply_raw(i, frames);
            }
            Request::ContainerStatus(id) => {
                let r = self
                    .container_status_of(&id)
                    .map(|s| Response::Status(Box::new(s)))
                    .ok_or_else(|| api_err(ErrorCode::NotFound, "no such container"));
                self.reply_result(i, req_id, r);
            }
            Request::Exec { id, argv, tty } => {
                let r = self.exec(id, argv, tty);
                self.finish_exec(i, req_id, tty, false, r);
            }
            Request::ExecOwned { id, argv, tty } => {
                let r = self.exec(id, argv, tty);
                self.finish_exec(i, req_id, tty, true, r);
            }
            Request::ExecOwnedTty {
                id,
                argv,
                rows,
                cols,
            } => {
                let r = self.exec_sized(id, argv, true, Some((rows, cols)));
                self.finish_exec(i, req_id, true, true, r);
            }
            req @ Request::ExecWithStatus { .. } => self.handle_exec_with_status(i, req_id, req),
            Request::ExecAck { exec_req_id } => self.handle_exec_ack(i, req_id, exec_req_id),
            Request::Attach(id) => match self.attach_legacy(&id) {
                Ok(fd) => self.reply(i, req_id, Response::Ok, vec![fd]),
                Err(e) => self.reply_result(i, req_id, Err(e)),
            },
            Request::AttachStreams { id, stdin } => match self.attach_streams(&id, stdin) {
                Ok((fds, has_stdin, tty)) => {
                    self.reply(i, req_id, Response::Attach { has_stdin, tty }, fds);
                }
                Err(e) => self.reply_result(i, req_id, Err(e)),
            },
            Request::UpdateContainerResources {
                id,
                memory_max,
                cpu_quota_us,
                cpu_period_us,
                cpu_shares,
            } => {
                let limits = crate::cgroup::LeafLimits {
                    memory_max,
                    pids_max: 0,
                    cpu_quota_us,
                    cpu_period_us,
                    cpu_shares,
                };
                let r = self
                    .update_container_resources(&id, &limits)
                    .map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::UpdatePodResources {
                pod_uid,
                memory_max,
                cpu_quota_us,
                cpu_period_us,
                cpu_shares,
            } => {
                let limits = crate::cgroup::LeafLimits {
                    memory_max,
                    pids_max: 0,
                    cpu_quota_us,
                    cpu_period_us,
                    cpu_shares,
                };
                let r = self
                    .update_pod_resources(&pod_uid, &limits)
                    .map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::SubscribeEvents { from_seq } => self.subscribe(i, req_id, from_seq),
            Request::Snapshot => self.snapshot(i, req_id, false),
            Request::SnapshotV2 => self.snapshot(i, req_id, true),
            Request::Reexec => {
                self.reply(i, req_id, Response::Ok, Vec::new());
                if let Some(c) = self.conns.get_mut(i) {
                    let _ = c.flush();
                }
                self.reexec = true;
            }
            _ => self.reply_result(
                i,
                req_id,
                Err(api_err(ErrorCode::Unsupported, "unexpected request")),
            ),
        }
    }

    fn finish_exec(
        &mut self,
        i: usize,
        req_id: u32,
        tty: bool,
        owned: bool,
        res: Result<(i32, Vec<OwnedFd>), ApiErr>,
    ) {
        match res {
            Ok((pid, fds)) => {
                self.reply_exec(i, req_id, Response::Exec { pid, tty }, fds, owned);
            }
            Err(e) => self.reply_result(i, req_id, Err(e)),
        }
    }

    /// [`Request::ExecWithStatus`]: an owned exec (same `ExecAck` contract
    /// as `ExecOwned`) whose reply may carry the exit-status socket last.
    fn handle_exec_with_status(&mut self, i: usize, req_id: u32, req: Request) {
        let Request::ExecWithStatus {
            id,
            argv,
            tty,
            rows,
            cols,
        } = req
        else {
            return;
        };
        let size = (rows > 0 && cols > 0).then_some((rows, cols));
        match self.exec_with_status(id, argv, tty, size) {
            Ok((pid, fds, exit_relay)) => {
                let resp = Response::ExecWithStatus {
                    pid,
                    tty,
                    exit_relay,
                };
                self.reply_exec(i, req_id, resp, fds, true);
            }
            Err(e) => self.reply_result(i, req_id, Err(e)),
        }
    }

    fn handle_exec_ack(&mut self, i: usize, req_id: u32, exec_req_id: u32) {
        // R3 P1-3: `Ok` only when this ack really transferred kill
        // ownership of a live exec. An ack for a token rt no longer
        // holds — unknown, or already expired (`EXEC_ACK_TIMEOUT`
        // dropped the guard and SIGKILLed the process) — is an
        // explicit `NotFound`, so the client never reports a
        // successful handoff of a process rt already killed.
        let acked = self
            .conns
            .get_mut(i)
            .is_some_and(|c| c.ack_exec(exec_req_id));
        let r = if acked {
            Ok(Response::Ok)
        } else {
            Err(api_err(
                ErrorCode::NotFound,
                format!(
                    "exec {exec_req_id} is not awaiting an ack on this connection \
                     (unknown, or its ack deadline passed and the process was killed)"
                ),
            ))
        };
        self.reply_result(i, req_id, r);
    }

    fn subscribe(&mut self, i: usize, req_id: u32, from_seq: u64) {
        let (head, oldest) = (self.journal.head_seq(), self.journal.oldest_seq());
        if !self.journal.can_replay_from(from_seq) || from_seq > head {
            let resp = Response::ResyncRequired {
                oldest_seq: oldest,
                head_seq: head,
            };
            return self.reply(i, req_id, resp, Vec::new());
        }
        self.reply(
            i,
            req_id,
            Response::Subscribed {
                from_seq,
                head_seq: head,
            },
            Vec::new(),
        );
        let flow = match self.conns.get_mut(i) {
            Some(c) => {
                c.next_seq = Some(from_seq + 1);
                c.pump_events(&self.journal, &mut self.scratch)
            }
            None => return,
        };
        self.after_flow(i, flow);
    }

    /// `ListSandboxesV2` (`ListSandboxesV3` with `unknown_ok`,
    /// [`Self::sandbox_statuses`]).
    fn list_sandboxes_v2(
        &mut self,
        i: usize,
        req_id: u32,
        unknown_ok: bool,
        only: Option<&PodUid>,
    ) {
        self.retry_sandbox_dirs();
        let result = match only {
            Some(uid) => self
                .sandbox_for_pod(uid)
                .map(|state| state.into_iter().collect()),
            None => self.sandbox_statuses(unknown_ok),
        };
        let list = match result {
            Ok(list) => list,
            Err(e) => return self.reply_result(i, req_id, Err(e)),
        };
        let mut frames = Vec::new();
        chunk_frames(
            req_id,
            &list,
            &|list, last| Response::SandboxesV2 { list, more: !last },
            &mut frames,
        );
        self.reply_raw(i, frames);
    }

    fn snapshot(&mut self, i: usize, req_id: u32, v2: bool) {
        self.retry_sandbox_dirs();
        let sb = match self.sandbox_statuses(false) {
            Ok(sb) => sb,
            Err(e) => return self.reply_result(i, req_id, Err(e)),
        };
        let cs = self.container_statuses(None);
        let meta = SnapshotStream {
            version: self.conn_proto(i),
            req_id,
            v2,
            head_seq: self.journal.head_seq(),
        };
        let mut scratch = std::mem::take(&mut self.scratch);
        let _ = stream_snapshot_frames(meta, &sb, &cs, &mut scratch, |buf| {
            self.send_raw_frame(i, buf)
        });
        self.scratch = scratch;
    }

    /// Astra R1 P1-2: a journaled-Ready `shareProcessNamespace` sandbox is
    /// reported `Ready` only while its pod PID namespace is provably intact
    /// ([`launch::verify_pod_pid_ns`]: pins, procfs, live reaper alone in its
    /// leaf) — a dead or broken one is `NotReady`, so the kubelet recreates
    /// it instead of adopting it. Astra R5 P1-3: checked through the
    /// RETAINED sandbox directory ([`Rt::retained_sandbox_path`]).
    ///
    /// F-340: a check that could not be made
    /// ([`launch::pid_ns_error_is_dead`]) is [`PinCheck::Inconclusive`].
    fn shared_pid_check(&self, pod: &PodUid) -> PinCheck {
        if self.cfg.isolation != Isolation::Full {
            return PinCheck::Dead("shared pid needs full isolation".to_owned());
        }
        let Ok(leaf) = ids::pidns_init_leaf(&self.cfg.cgroup_parent, pod) else {
            return PinCheck::Dead("no reaper leaf".to_owned());
        };
        // F340-R3-9: a directory still pending is inconclusive, not dead.
        let dir = match self.retained_dir_for_check(pod) {
            Ok(dir) => dir,
            Err(check) => return check,
        };
        match launch::verify_pod_pid_ns(&dir, Some(&leaf)) {
            Ok(()) => PinCheck::Live,
            Err(e) if launch::pid_ns_error_is_dead(&e) => PinCheck::Dead(e.to_string()),
            Err(e) => PinCheck::Inconclusive(e.to_string()),
        }
    }

    /// A lookup is independent of other pods. The single-pod wire
    /// response predates Unknown, so an inconclusive check is retryable.
    fn sandbox_for_pod(&self, uid: &PodUid) -> Result<Option<SandboxStatus>, ApiErr> {
        self.journal
            .state()
            .sandboxes
            .get(uid)
            .map(|s| self.sandbox_status_of(s, false))
            .transpose()
    }

    fn sandbox_status_of(
        &self,
        s: &crate::journal::SandboxRec,
        unknown_ok: bool,
    ) -> Result<SandboxStatus, ApiErr> {
        let pod = &s.spec.pod_uid;
        let mut spec = s.spec.clone();
        let mut unknown: Option<String> = None;
        if self.cfg.isolation == Isolation::Full {
            if let Some(m) = spec.user_ns {
                if !note_check(&mut unknown, self.userns_check(pod, m)) {
                    spec.user_ns = None;
                }
            }
        }
        // Astra R6 P1-1: under `full` every sandbox needs its
        // RETAINED directory (its namespace pins); without it the
        // sandbox is `NotReady`, shared-PID or not — unless opening
        // it is still pending (F-340: unknown, retried).
        let retained = self.cfg.isolation != Isolation::Full
            || self.sandbox_dirs.contains_key(pod)
            || self.sandbox_dirs_pending.get(pod).is_some_and(|why| {
                unknown.get_or_insert_with(|| why.clone());
                true
            });
        // F-293: a sandbox whose journal record this rt could not
        // fully read is `NotReady`: the kubelet stops and re-creates it.
        let ready = !s.stopped
            && self.journal.state().sandbox_unreadable(pod).is_none()
            && retained
            && (!s.spec.share_pid || note_check(&mut unknown, self.shared_pid_check(pod)));
        // F-340: every namespace pin live (a pin whose bind mount is
        // gone — reboot, unmount — makes it `NotReady` so the kubelet
        // re-creates the sandbox).
        let pins_live = !ready || note_check(&mut unknown, self.sandbox_pin_check(&s.spec));
        let state = match unknown {
            _ if !(ready && pins_live) => SandboxState::NotReady,
            None => SandboxState::Ready,
            Some(why) => {
                emit!("RK rt sandbox_state_unverified pod={pod} why=\"{why}\" action=retry");
                if !unknown_ok {
                    return Err(api_err(
                        ErrorCode::Unavailable,
                        format!("sandbox {pod} state could not be verified: {why}; retry"),
                    ));
                }
                SandboxState::Unknown
            }
        };
        Ok(SandboxStatus {
            spec,
            state,
            created_ns: s.created_ns,
        })
    }

    /// F-340: the sandbox's recorded user namespace `m` against its pin and
    /// map ([`crate::userns::check_sandbox_userns_pin`]).
    fn userns_check(&self, pod: &PodUid, m: api::UserNsMapping) -> PinCheck {
        let dir = match self.retained_dir_for_check(pod) {
            Ok(dir) => dir,
            Err(check) => return check,
        };
        match crate::userns::check_sandbox_userns_pin(&dir, m) {
            Ok(true) => PinCheck::Live,
            Ok(false) => PinCheck::Dead("user namespace pin or map mismatch".to_owned()),
            Err(e) => PinCheck::Inconclusive(e.to_string()),
        }
    }

    /// Every journaled sandbox with its state.
    ///
    /// F-340: a sandbox whose state could not be established (its retained
    /// directory not opened yet, a namespace pin, its shared PID namespace
    /// or its user namespace could not be checked:
    /// [`crate::rt::PinCheck::Inconclusive`]) is never reported `NotReady`
    /// (that would get it torn down) nor `Ready`: with `unknown_ok` it is
    /// listed [`SandboxState::Unknown`] (the other sandboxes are
    /// unaffected), else the whole list fails.
    ///
    /// # Errors
    /// Without `unknown_ok`: `Unavailable` (retryable) for a sandbox whose
    /// state could not be established.
    fn sandbox_statuses(&self, unknown_ok: bool) -> Result<Vec<SandboxStatus>, ApiErr> {
        self.journal
            .state()
            .sandboxes
            .values()
            .map(|s| self.sandbox_status_of(s, unknown_ok))
            .collect()
    }

    fn container_statuses(&self, pod: Option<&PodUid>) -> Vec<ContainerStatus> {
        self.journal
            .state()
            .containers
            .iter()
            .filter(|(_, c)| pod.is_none() || c.spec.pod_uid.as_ref() == pod)
            .filter_map(|(id, c)| self.status_of_rec(*id, c))
            .collect()
    }

    /// `ContainerStatus(id)`: the one entry of [`Self::container_statuses`] whose id
    /// is `id`, by a single map lookup instead of building (and cloning the names
    /// and log paths of) every container's status.
    fn container_status_of(&self, id: &ContainerId) -> Option<ContainerStatus> {
        let c = self.journal.state().containers.get(id)?;
        self.status_of_rec(*id, c)
    }

    fn status_of_rec(&self, id: ContainerId, c: &ContainerRec) -> Option<ContainerStatus> {
        let live = self.live(&id);
        let incomplete = c.log_incomplete
            || self.log_incomplete.contains(&id)
            || live.is_some_and(crate::supervise::Live::log_incomplete);
        let logs_drained = c.state == ContainerState::Exited
            && live.is_none_or(crate::supervise::Live::logs_drained);
        container_status(c, id, incomplete, logs_drained)
    }

    fn create_container(
        &mut self,
        spec: ContainerSpec,
        fds: Vec<OwnedFd>,
        proto: u8,
    ) -> Result<(), ApiErr> {
        if (!fds.is_empty() || spec.mounts.iter().any(|m| m.source_fd))
            && proto < api::API_VERSION_V3
        {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "fd-passed mounts require RT API version 3",
            ));
        }
        validate_container_spec(&spec, self.cfg.isolation)?;
        if let Some(name) = spec.apparmor_profile.as_deref() {
            // F-289: the default profile is loaded on first use.
            crate::apparmor::ensure_default_loaded(name)
                .map_err(|m| api_err(ErrorCode::FailedPrecondition, m))?;
            // F-286: containerd's create-time checks and messages (host
            // without AppArmor, profile not loaded); the launcher still
            // fails closed if the profile vanishes before the payload runs.
            crate::apparmor::check_profile(name)
                .map_err(|m| api_err(ErrorCode::FailedPrecondition, m))?;
        }
        let (Some(id), Some(pod)) = (spec.id, spec.pod_uid.clone()) else {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "id and pod_uid are required",
            ));
        };
        if self.journal.state().containers.contains_key(&id) || self.live(&id).is_some() {
            return Err(api_err(ErrorCode::AlreadyExists, "container exists"));
        }
        let Some(sb) = self
            .journal
            .state()
            .sandboxes
            .get(&pod)
            .filter(|s| !s.stopped)
        else {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "sandbox missing or stopped",
            ));
        };
        if let Some(why) = self.journal.state().sandbox_unreadable(&pod) {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                format!(
                    "sandbox journal record is unreadable by this rt ({why}): no new containers"
                ),
            ));
        }
        if let Some(m) = sb.spec.user_ns {
            check_userns_container(m, &spec)?;
        }
        check_device_request(&spec)?;
        let mut spec = spec;
        // Astra R2 P2-1: POD (`share_pid`) / NODE (`host_pid`) PID
        // namespace precedence is applied BEFORE the target lookup — the
        // target is ignored (and not journaled), so an exited target never
        // fails a debug container in a shared / host PID sandbox.
        if sb.spec.share_pid || sb.spec.host_pid {
            spec.pid_target = None;
        } else if let Some(target_id) = spec.pid_target {
            let live_ok = self.live(&target_id).is_some_and(|l| {
                l.phase == crate::supervise::Phase::Running && l.pod.as_ref() == Some(&pod)
            });
            if !live_ok {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    format!("target container {target_id} is not running in pod {pod}"),
                ));
            }
        }
        if spec.log_path.is_empty() {
            spec.log_path = self
                .default_log_path(&pod, &id)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
        }
        validate_mount_roots(
            &spec,
            self.cfg.volume_root.as_deref(),
            fds.len().saturating_sub(spec.devices.len()),
        )?;
        let (mount_fds, device_fds) = take_passed_fds(&mut spec, fds)?;
        if !ids::is_strictly_below(Path::new(&spec.log_path), &self.cfg.log_root) {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "log_path must be strictly below the runtime's --log-root",
            ));
        }
        // The defaulted `log_path` adds bytes: re-check that the event *and* the
        // container's compacted snapshot record still fit (never truncated, and never
        // a container that a later compaction could not snapshot).
        if !crate::journal::container_fits(&spec) {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "request too large to journal: event or compacted snapshot record exceeds MAX_RECORD",
            ));
        }
        // R4 P1-1: the creating isolation mode is durable BEFORE the
        // container is journaled, so no journaled container lacks it; R5
        // P1-5: bound to this instance's `created_ns` (the event timestamp).
        let created_ns = crate::util::now_ns();
        self.iso_ledger
            .record(id, created_ns, self.cfg.isolation)
            .map_err(|e| {
                api_err(
                    ErrorCode::Internal,
                    format!("persist isolation ledger: {e}"),
                )
            })?;
        self.append_at(EventKind::ContainerCreated(Box::new(spec)), created_ns)
            .map_err(|e| journal_err(&e))?;
        if mount_fds.iter().any(Option::is_some) {
            self.pending_mount_fds.insert(id, mount_fds);
        }
        if !device_fds.is_empty() {
            self.pending_device_fds.insert(id, device_fds);
        }
        Ok(())
    }

    fn stop_container(&mut self, i: usize, req_id: u32, id: ContainerId, grace_ms: u32) {
        if !self.journal.state().containers.contains_key(&id) {
            return self.reply_result(
                i,
                req_id,
                Err(api_err(ErrorCode::NotFound, "no such container")),
            );
        }
        // Astra R2 P1-7: an exited container whose own leaf still holds
        // (or failed to kill) workers is not stopped yet — wait for the
        // tick-driven cleanup instead of answering `Ok` now.
        let began = self.begin_stop(&id, grace_ms);
        let unfinished = self
            .live(&id)
            .is_some_and(|l| l.phase != crate::supervise::Phase::Done || l.leaf_cleanup_pending)
            || self.leaf_still_populated(&id);
        if !began && !unfinished {
            self.drop_pending_fds(&id);
            return self.reply(i, req_id, Response::Ok, Vec::new());
        }
        self.waiters.push(Waiter {
            conn: i,
            serial: self.serial(i),
            req_id,
            what: WaitFor::Exit(id),
        });
    }

    /// `UpdateContainerResources`: rewrites the limits of container `id`'s own leaf.
    ///
    /// Only a container that is `Running` **and** supervised by this rt (a live slot
    /// that has not exited) is touched, and only through the leaf rt itself recorded
    /// for that slot — never a path derived from the request. The journalled
    /// [`ContainerSpec`] keeps its creation-time limits: the cgroup files are the
    /// source of truth for a running container, and a restart creates a new record.
    fn update_container_resources(
        &mut self,
        id: &ContainerId,
        limits: &crate::cgroup::LeafLimits,
    ) -> Result<(), ApiErr> {
        let Some(rec) = self.journal.state().containers.get(id) else {
            return Err(api_err(ErrorCode::NotFound, "no such container"));
        };
        let live = self
            .live(id)
            .filter(|l| l.phase != crate::supervise::Phase::Done);
        let (ContainerState::Running, Some(live)) = (rec.state, live) else {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "container is not running",
            ));
        };
        let Some(leaf) = live.leaf.clone() else {
            return Err(api_err(
                ErrorCode::Unsupported,
                "container has no cgroup leaf (isolation none)",
            ));
        };
        // `cpu_shares == 0` (no CPU request) is the container leaf's best-effort
        // `MinShares` floor; any explicit shares fail closed without `+cpu`.
        let unset = crate::cgroup::UnsetShares::BestEffortFloor;
        crate::cgroup::update_limits(&leaf, limits, unset).map_err(|e| {
            let code = match e.kind() {
                std::io::ErrorKind::InvalidInput => ErrorCode::InvalidArgument,
                std::io::ErrorKind::Unsupported => ErrorCode::Unsupported,
                _ => ErrorCode::Internal,
            };
            api_err(code, format!("update container resources: {e}"))
        })?;
        emit!(
            "RK rt resources_updated id={id} memory_max={} cpu_quota_us={} cpu_period_us={} cpu_shares={}",
            limits.memory_max,
            limits.cpu_quota_us,
            limits.cpu_period_us,
            limits.cpu_shares
        );
        Ok(())
    }

    /// `UpdatePodResources`: rewrites the limits of a ready pod sandbox's
    /// parent cgroup (`pod-<uid>`).
    fn update_pod_resources(
        &mut self,
        pod_uid: &PodUid,
        limits: &crate::cgroup::LeafLimits,
    ) -> Result<(), ApiErr> {
        let Some(sb) = self.journal.state().sandboxes.get(pod_uid) else {
            return Err(api_err(ErrorCode::NotFound, "no such sandbox"));
        };
        if sb.stopped {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "sandbox is not ready",
            ));
        }
        if self.cfg.isolation != Isolation::Full {
            return Err(api_err(
                ErrorCode::Unsupported,
                "sandbox has no pod cgroup (isolation none)",
            ));
        }
        let pod_cg = ids::pod_cgroup(&self.cfg.cgroup_parent, pod_uid)
            .map_err(|e| api_err(ErrorCode::InvalidArgument, e))?;
        let unset = crate::cgroup::UnsetShares::Keep;
        crate::cgroup::update_limits(&pod_cg, limits, unset).map_err(|e| {
            let code = match e.kind() {
                std::io::ErrorKind::InvalidInput => ErrorCode::InvalidArgument,
                std::io::ErrorKind::Unsupported => ErrorCode::Unsupported,
                _ => ErrorCode::Internal,
            };
            api_err(code, format!("update pod resources: {e}"))
        })?;
        emit!(
            "RK rt pod_resources_updated pod={pod_uid} memory_max={} cpu_quota_us={} cpu_period_us={} cpu_shares={}",
            limits.memory_max,
            limits.cpu_quota_us,
            limits.cpu_period_us,
            limits.cpu_shares
        );
        Ok(())
    }

    /// Attachment reflects the latest launch or startup probe. Device mappings
    /// separately require full isolation and support for querying the cgroup.
    fn capability_bits(&self) -> u64 {
        let mut bits = api::CAP_APPARMOR_LOCALHOST | api::CAP_SANDBOX_UNKNOWN;
        if self.devcg == crate::devcg::AttachState::Attaches {
            bits |= api::CAP_DEVICE_CGROUP;
        }
        if self.cfg.isolation == Isolation::Full
            && std::fs::File::open("/sys/fs/cgroup")
                .and_then(crate::sys::bpf_query_cgroup_device)
                .is_ok()
        {
            bits |= api::CAP_DEVICE_MAPPINGS;
        }
        bits
    }

    /// Drops any pinned `hostPath` source fds still queued in
    /// [`Self::pending_mount_fds`] for containers belonging to `pod`. Called
    /// before sandbox / pod teardown so no open `O_PATH` fd can pin a host
    /// mount and trigger `EBUSY` on unmount or unstage.
    fn drop_pod_pending_mount_fds(&mut self, pod: &PodUid) {
        let ids: Vec<ContainerId> = self
            .journal
            .state()
            .containers
            .iter()
            .filter(|(_, c)| c.spec.pod_uid.as_ref() == Some(pod))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.drop_pending_fds(&id);
        }
    }

    /// Removes an exited (or never-started) container's record and leaf.
    ///
    /// Refused while the container's slot still drains its pipes: the id stays taken
    /// until the old incarnation released its anchor slot, so a new container reusing
    /// the id can never be torn down by the old one's finalization.
    fn remove_container(&mut self, id: &ContainerId) -> Result<(), ApiErr> {
        let Some(rec) = self.journal.state().containers.get(id) else {
            self.drop_pending_fds(id);
            return Ok(()); // idempotent, like CRI
        };
        let pod = rec.spec.pod_uid.clone();
        if rec.state == ContainerState::Running
            || self
                .live(id)
                .is_some_and(|l| l.phase != crate::supervise::Phase::Done)
        {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "container is running",
            ));
        }
        // Close any pinned `hostPath` source fds before leaf/container teardown
        // (and even if cgroup cleanup returns a retryable `Unavailable`).
        self.drop_pending_fds(id);
        if let Some(i) = self.live_index(id) {
            // Exited, but a leftover process still holds stdout/stderr: kill what is
            // left in its leaf and drain in-line (bounded). Removing the record while
            // the slot drains would let a re-created id race the old incarnation.
            if let Some(leaf) = self.live(id).and_then(|l| l.leaf.clone()) {
                drop(crate::cgroup::kill_all(&leaf));
            }
            if !self.drain_blocking(i, REMOVE_DRAIN_BUDGET) {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    "container output is still draining; retry",
                ));
            }
        }
        // Astra R4 P1-3: the leaf goes BEFORE the record. A leaf still parked
        // (a recovered / lost container's leftovers, or an `rmdir` that hit
        // `EBUSY`) gets one synchronous kill + removal pass; still pending ⇒ a
        // retryable refusal that keeps the id reserved, so a replacement with
        // the same pod + container id can never join the old leaf (and be
        // killed by its background retry).
        if self.leaf_cleanup_parked(id) {
            self.retry_busy_leaf(id);
        } else if let Some(p) = pod.as_ref() {
            let _ = self.reclaim_existing_leaf(p, id);
        }
        if self.leaf_cleanup_parked(id) {
            emit!("RK rt remove_container_leaf_pending id={id}");
            return Err(api_err(
                ErrorCode::Unavailable,
                "container cgroup cleanup still in progress; retry",
            ));
        }
        self.append(EventKind::ContainerRemoved(*id))
            .map_err(|e| journal_err(&e))?;
        self.drop_pending_fds(id);
        self.iso_ledger.forget(id);
        self.log_incomplete.remove(id);
        Ok(())
    }

    fn create_sandbox(&mut self, spec: &SandboxSpec) -> Result<(), ApiErr> {
        validate_sandbox_spec(spec)?;
        if spec.user_ns.is_some() && self.cfg.isolation != Isolation::Full {
            return Err(api_err(
                ErrorCode::Unsupported,
                "user namespaces require --isolation full",
            ));
        }
        // Astra R1 P1-6: fail closed — without `--isolation full` there is no
        // pod PID namespace, and the containers must never silently share the
        // host's instead.
        if spec.share_pid && self.cfg.isolation != Isolation::Full {
            return Err(api_err(
                ErrorCode::Unsupported,
                SHARE_PID_NEEDS_FULL_ISOLATION,
            ));
        }
        let pod = &spec.pod_uid;
        if self.journal.state().sandboxes.contains_key(pod) {
            return Err(api_err(ErrorCode::AlreadyExists, "sandbox exists"));
        }
        // A removed incarnation's pod cgroup still parked in `busy_pods` must never be
        // reused: its queued retry would later clean up (`rmdir` children, or the
        // orphan sweep's `cgroup.kill`) the *new* sandbox's directory. One synchronous
        // cleanup pass; still busy ⇒ a retryable refusal.
        if let Some(path) = self.busy_pods.get(pod).cloned() {
            let r = self.remove_pod_cgroup(pod.clone(), path);
            emit!("RK rt sandbox_create_busy_pod_cleanup pod={pod} result={r}");
            if self.busy_pods.contains_key(pod) {
                return Err(api_err(
                    ErrorCode::Unavailable,
                    "sandbox cgroup cleanup still in progress",
                ));
            }
        }
        let dir = self
            .sandbox_path(pod)
            .ok_or_else(|| api_err(ErrorCode::InvalidArgument, "bad pod uid"))?;
        let pod_cg = if self.cfg.isolation == Isolation::Full {
            Some(
                ids::pod_cgroup(&self.cfg.cgroup_parent, pod)
                    .map_err(|e| api_err(ErrorCode::InvalidArgument, e))?,
            )
        } else {
            None
        };
        let internal = |e: std::io::Error| api_err(ErrorCode::Internal, e.to_string());
        // Astra R4 P1-5: `<run_dir>/sandboxes/<pod>` is created and opened
        // beneath the PINNED run dir, never by walking `cfg.run_dir`; that
        // descriptor is what the launcher pins into, what the rollback below
        // and the stopped-sandbox teardown unpin through
        // ([`Rt::unpin_sandbox_pinned`]).
        let sb_fd = {
            let run = self
                .run_dir_fd
                .as_ref()
                .ok_or_else(|| api_err(ErrorCode::Internal, "run dir is not pinned"))?;
            let sandboxes = crate::journal::prepare_private_dir_at(run, crate::rt::SANDBOXES_DIR)
                .map_err(internal)?;
            crate::journal::prepare_private_dir_at(&sandboxes, pod.as_str()).map_err(internal)?
        };
        self.sandbox_dirs
            .insert(pod.clone(), sb_fd.try_clone().map_err(internal)?);
        // Every failure below undoes what was set up: pins, sandbox dir, pod cgroup.
        let res = (|| -> Result<(), ApiErr> {
            if let Some(cg) = &pod_cg {
                crate::cgroup::prepare_delegating(cg).map_err(internal)?;
                self.pin_namespaces(&sb_fd, spec).map_err(|e| {
                    api_err(ErrorCode::Internal, format!("sandbox namespaces: {e}"))
                })?;
            }
            self.append(EventKind::SandboxCreated(Box::new(spec.clone())))
                .map_err(|e| journal_err(&e))?;
            Ok(())
        })();
        if let Err(e) = res {
            // A reaper the launcher left running (journal append failed after
            // a successful pin) dies first: its PID namespace goes with it.
            let reaper = self.teardown_pidns_init(pod);
            drop(self.unpin_sandbox_pinned(pod, true));
            emit!("RK rt sandbox_create_rollback pod={pod} pidns_init={reaper:?}");
            if let Some(cg) = pod_cg {
                let r = self.remove_pod_cgroup(pod.clone(), cg);
                emit!("RK rt sandbox_create_rolled_back pod={pod} pod_cgroup={r}");
            }
            return Err(e);
        }
        emit!(
            "RK rt sandbox_created pod={pod} dir={} host_network={} host_pid={} host_ipc={} share_pid={}",
            dir.display(),
            spec.host_network,
            spec.host_pid,
            spec.host_ipc,
            spec.share_pid
        );
        Ok(())
    }

    /// Runs `rustkube-launch sandbox` (fresh net/ipc/uts, plus user when
    /// `user_ns` is `Some`, pinned by nsfs bind mounts; `hostNetwork`:
    /// no net, `hostIPC`: no ipc — the pod keeps the host's; and, for
    /// `shareProcessNamespace`, the pod PID namespace + its reaper in
    /// [`ids::pidns_init_leaf`], [`launch::pin_pod_pid_ns`]). `hostPID` needs
    /// nothing at sandbox level: each container launch skips `CLONE_NEWPID`.
    ///
    /// Astra R4 P1-5: the launcher gets the pinned sandbox directory `dir`
    /// itself as its stdin and `--sandbox` [`launch::SANDBOX_STDIN_DIR`], so
    /// every pin (and its own rollback) lands in exactly that directory.
    fn pin_namespaces(&self, dir: &OwnedFd, sb: &SandboxSpec) -> std::io::Result<()> {
        let reaper_leaf = if sb.share_pid {
            Some(
                ids::pidns_init_leaf(&self.cfg.cgroup_parent, &sb.pod_uid)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
            )
        } else {
            None
        };
        let spec = LaunchSpec {
            isolation: Some(self.cfg.isolation),
            sandbox: Some(PathBuf::from(launch::SANDBOX_STDIN_DIR)),
            host_network: sb.host_network,
            host_ipc: sb.host_ipc,
            share_pid: sb.share_pid,
            cgroup: reaper_leaf,
            hostname: (!sb.hostname.is_empty()).then(|| sb.hostname.clone()),
            userns: sb.user_ns,
            ..LaunchSpec::default()
        };
        let mut cmd = std::process::Command::new(&self.cfg.launch_bin);
        // argv[0] picks the launch role when `--launch` is the multicall `rustkube`.
        std::os::unix::process::CommandExt::arg0(&mut cmd, crate::LAUNCH_ARGV0);
        cmd.arg("sandbox")
            .args(spec.to_args())
            .env_clear()
            .stdin(Stdio::from(dir.try_clone()?))
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let out = {
            use std::io::Read as _;
            const SANDBOX_LAUNCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
            let mut child = cmd.spawn()?;
            let stderr_pipe = child.stderr.take();
            let stderr_reader = std::thread::Builder::new()
                .name("sandbox-stderr".to_owned())
                .stack_size(256 * 1024)
                .spawn(move || {
                    let mut buf = Vec::new();
                    if let Some(mut r) = stderr_pipe {
                        drop(r.read_to_end(&mut buf));
                    }
                    buf
                });
            let deadline = std::time::Instant::now() + SANDBOX_LAUNCH_TIMEOUT;
            let mut poll_delay = std::time::Duration::from_millis(1);
            let status = loop {
                match child.try_wait()? {
                    Some(st) => break st,
                    None => {
                        let now = std::time::Instant::now();
                        if now >= deadline {
                            drop(child.kill());
                            drop(child.wait());
                            drop(stderr_reader);
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "sandbox launch timed out after 30s",
                            ));
                        }
                        std::thread::sleep(poll_delay.min(deadline.saturating_duration_since(now)));
                        poll_delay = (poll_delay * 2).min(std::time::Duration::from_millis(25));
                    }
                }
            };
            let stderr = stderr_reader
                .ok()
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            std::process::Output {
                status,
                stdout: Vec::new(),
                stderr,
            }
        };
        if out.status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ))
        }
    }

    fn stop_sandbox(&mut self, i: usize, req_id: u32, pod: &PodUid, grace_ms: u32) {
        if !self.journal.state().sandboxes.contains_key(pod) {
            return self.reply(i, req_id, Response::Ok, Vec::new()); // idempotent
        }
        // Release pinned `hostPath` source fds for any never-started container
        // in `pod` immediately on sandbox stop (before teardown / unmount).
        self.drop_pod_pending_mount_fds(pod);
        let ids: Vec<ContainerId> = self
            .slots
            .iter()
            .flatten()
            .filter(|l| l.pod.as_ref() == Some(pod))
            .map(|l| l.id)
            .collect();
        for id in &ids {
            self.begin_stop(id, grace_ms);
        }
        self.waiters.push(Waiter {
            conn: i,
            serial: self.serial(i),
            req_id,
            what: WaitFor::PodStopped(pod.clone()),
        });
        self.wake_waiters();
    }

    /// All pod containers exited: journal `SandboxStopped`, then tear the
    /// pod PID-namespace reaper down and unpin the namespaces (a failed
    /// append leaves the sandbox Ready *and* pinned: never half-stopped).
    ///
    /// Astra R1 P1-3: the teardown is **not** skipped once `SandboxStopped`
    /// is journaled — a stop that crashed (or whose reaper kill failed) after
    /// the append is completed by the retried `StopPodSandbox` (and by
    /// `RemovePodSandbox`): the reaper is killed again, its exit awaited and
    /// its leaf removed ([`Self::teardown_pidns_init`]) and the pins
    /// detached (idempotent) before success is answered.
    ///
    /// # Errors
    /// The journal append failed, or the reaper is not provably gone.
    pub(crate) fn finish_stop_sandbox(&mut self, pod: &PodUid) -> Result<(), ApiErr> {
        let Some(already) = self.journal.state().sandboxes.get(pod).map(|s| s.stopped) else {
            return Ok(());
        };
        if !already {
            self.append(EventKind::SandboxStopped(pod.clone()))
                .map_err(|e| journal_err(&e))?;
        }
        // Astra R4 P2-1: `SandboxStopped` is durable from here on — an
        // incomplete teardown is queued for the background retry
        // (`retry_busy`), not only at startup recovery.
        let res = self.finish_stopped_teardown(pod, already);
        if res.is_err() {
            self.stop_retry_pods.insert(pod.clone());
        } else {
            self.stop_retry_pods.remove(pod);
        }
        res
    }

    /// The teardown half of [`Self::finish_stop_sandbox`] once `SandboxStopped`
    /// is journaled: release any pending mount source fds, then the reaper,
    /// then every pin.
    fn finish_stopped_teardown(&mut self, pod: &PodUid, already: bool) -> Result<(), ApiErr> {
        self.drop_pod_pending_mount_fds(pod);
        let reaper = self.teardown_pidns_init(pod);
        // Astra R3 P1-5 / P2-1: through the pinned run dir, failures kept.
        let pins = self.unpin_sandbox_pinned(pod, false);
        let unpinned = pins.as_ref().copied().unwrap_or(0);
        if !already || reaper != Ok("absent") || unpinned > 0 || pins.is_err() {
            emit!(
                "RK rt sandbox_stopped pod={pod} ns_unpinned={unpinned} pins={} pidns_init={} retry={}",
                match &pins {
                    Ok(_) => "released".to_owned(),
                    Err(e) => format!("error({e})"),
                },
                match &reaper {
                    Ok(r) => (*r).to_owned(),
                    Err(e) => format!("error({e})"),
                },
                u8::from(already)
            );
        }
        if let Err(why) = reaper {
            return Err(api_err(
                ErrorCode::Unavailable,
                format!("pod PID-namespace reaper teardown incomplete: {why}"),
            ));
        }
        pins.map(drop).map_err(|why| {
            api_err(
                ErrorCode::Unavailable,
                format!("sandbox namespace pins not released: {why}"),
            )
        })
    }

    /// Astra R1 P1-3: idempotent, **verified** teardown of the pod's
    /// PID-namespace reaper leaf ([`ids::pidns_init_leaf`]): pidfds of every
    /// process still in it are taken first (a later pid reuse can never be
    /// waited on), `cgroup.kill`, each exit awaited (bounded by
    /// [`REAPER_TEARDOWN_TIMEOUT`]), then the leaf is removed. `Ok("absent")`
    /// when there is no leaf (not a shared-PID pod, or already torn down);
    /// `Err` unless the leaf is provably gone.
    ///
    /// Astra R2 P1-6: a runtime reopened under a weaker `--isolation` still
    /// tears down (or proves absent) the reaper of a journaled `share_pid`
    /// sandbox — created under `full` — under the configured cgroup parent,
    /// instead of reporting it absent unchecked; only a non-`full` runtime
    /// with no journaled shared-PID sandbox for `pod` (which can never have
    /// spawned a reaper) short-circuits.
    pub(crate) fn teardown_pidns_init(&self, pod: &PodUid) -> Result<&'static str, String> {
        if self.cfg.isolation != Isolation::Full
            && !self
                .journal
                .state()
                .sandboxes
                .get(pod)
                .is_some_and(|s| s.spec.share_pid)
        {
            return Ok("absent");
        }
        // Astra R3 P2-4: a path that cannot be built is an error, never
        // "absent" (`--cgroup-parent` is validated at startup).
        let leaf = ids::pidns_init_leaf(&self.cfg.cgroup_parent, pod)
            .map_err(|e| format!("reaper leaf path: {e}"))?;
        let dir = match crate::cgroup::open_cgroup_dir(&leaf) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok("absent"),
            Err(e) => return Err(format!("open {}: {e}", leaf.display())),
        };
        let pidfds: Vec<std::os::fd::OwnedFd> = crate::cgroup::procs_at(&dir)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|pid| {
                let pid = rustix::process::Pid::from_raw(pid)?;
                rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
            })
            .collect();
        let killed = crate::cgroup::kill_all_at(&dir);
        let deadline = std::time::Instant::now() + REAPER_TEARDOWN_TIMEOUT;
        for fd in &pidfds {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let mut p = [rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN)];
            let ts = crate::util::timespec(left);
            let _ignored = rustix::event::poll(&mut p, Some(&ts));
        }
        // Fd-anchored removal: the leaf must still be the pinned directory
        // beneath a `cgroup2` parent.
        match crate::cgroup::try_remove_pinned(&leaf, &dir) {
            Ok(crate::cgroup::Removal::Removed) => Ok("removed"),
            Ok(crate::cgroup::Removal::Absent) => Ok("absent"),
            Ok(crate::cgroup::Removal::Busy) => Err(format!(
                "reaper leaf {} still populated (cgroup.kill: {killed:?})",
                leaf.display()
            )),
            Err(e) => Err(format!(
                "remove reaper leaf {}: {e} (cgroup.kill: {killed:?})",
                leaf.display()
            )),
        }
    }

    fn remove_sandbox(&mut self, pod: &PodUid) -> Result<(), ApiErr> {
        if !self.journal.state().sandboxes.contains_key(pod) {
            return Ok(());
        }
        if self.pod_has_running(pod) {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "sandbox has running containers; stop it first",
            ));
        }
        self.drop_pod_pending_mount_fds(pod);
        self.finish_stop_sandbox(pod)?;
        let ids: Vec<ContainerId> = self
            .journal
            .state()
            .containers
            .iter()
            .filter(|(_, c)| c.spec.pod_uid.as_ref() == Some(pod))
            .map(|(id, _)| *id)
            .collect();
        for id in &ids {
            self.remove_container(id)?;
        }
        self.append(EventKind::SandboxRemoved(pod.clone()))
            .map_err(|e| journal_err(&e))?;
        // Pins were released (and verified) by `finish_stop_sandbox` above;
        // descriptor-relative removal of the directory (Astra R3 P1-5).
        drop(self.unpin_sandbox_pinned(pod, true));
        let mut pod_cgroup = "none";
        if self.cfg.isolation == Isolation::Full {
            if let Ok(p) = ids::pod_cgroup(&self.cfg.cgroup_parent, pod) {
                // `Busy` (a leaf still draining) is parked and retried by `tick`.
                pod_cgroup = self.remove_pod_cgroup(pod.clone(), p);
            }
        }
        emit!(
            "RK rt sandbox_removed pod={pod} containers_removed={} pod_cgroup={pod_cgroup}",
            ids.len()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R4 P1-1: `CreateContainer` durably records the creating
    /// `--isolation` mode in the ledger next to the journal (before the
    /// container is journaled); `RemoveContainer` forgets it.
    #[test]
    fn create_records_and_remove_forgets_isolation_mode() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("isoledger-create");
        let pod = PodUid::new("p1").unwrap();
        let id = ContainerId::new("c1").unwrap();
        rt.create_sandbox(&crate::api::SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })
        .unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(id),
                pod_uid: Some(pod),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION,
        )
        .unwrap();
        let created_ns = rt.journal.state().containers[&id].created_ns;
        assert_eq!(
            rt.iso_ledger.mode_of(&id, created_ns),
            Some(Isolation::None)
        );
        let ledger = dir.join("journal").join(crate::isoledger::LEDGER_FILE);
        assert_eq!(
            std::fs::read_to_string(&ledger).unwrap(),
            format!("rk-isolation-ledger v2\nc1\t{created_ns}\tnone\n")
        );
        rt.remove_container(&id).unwrap();
        assert_eq!(rt.iso_ledger.mode_of(&id, created_ns), None);
        assert_eq!(
            std::fs::read_to_string(&ledger).unwrap(),
            "rk-isolation-ledger v2\n"
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// `ContainerStatus(id)` answers by one lookup exactly what the former
    /// build-every-status-then-find path answered (present, absent, other pods).
    #[test]
    fn container_status_lookup_matches_list_scan() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("status-lookup");
        let mut ids = Vec::new();
        for (p, n) in [("p1", 3), ("p2", 2)] {
            let pod = PodUid::new(p).unwrap();
            rt.create_sandbox(&crate::api::SandboxSpec {
                pod_uid: pod.clone(),
                name: "n".into(),
                namespace: "ns".into(),
                hostname: "h".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            })
            .unwrap();
            for k in 0..n {
                let id = ContainerId::new(&format!("{p}-c{k}")).unwrap();
                rt.create_container(
                    ContainerSpec {
                        id: Some(id),
                        pod_uid: Some(pod.clone()),
                        name: format!("ctr-{k}"),
                        argv: vec!["/bin/true".into()],
                        ..ContainerSpec::default()
                    },
                    Vec::new(),
                    api::API_VERSION,
                )
                .unwrap();
                ids.push(id);
            }
        }
        let missing = ContainerId::new("missing").unwrap();
        ids.push(missing);
        for id in &ids {
            let scanned = rt
                .container_statuses(None)
                .into_iter()
                .find(|s| s.id == *id);
            assert_eq!(rt.container_status_of(id), scanned, "{id}");
        }
        assert_eq!(rt.container_status_of(&missing), None);
        assert_eq!(rt.container_statuses(None).len(), 5);
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R4: a pod UID whose previous incarnation's cgroup is still parked in
    /// `busy_pods` cannot be recreated (one synchronous cleanup pass, then a retryable
    /// `Unavailable`); and a stale `busy_pods` entry for a *live* sandbox is dropped by
    /// the retry loop without touching its directory.
    #[test]
    fn create_sandbox_vs_busy_pod_cgroup() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("busypod");
        let pod = PodUid::new("p1").unwrap();
        let cg = dir.join("cg").join("pod-p1");
        let leftover = cg.join("ctr-old");
        std::fs::create_dir_all(&leftover).unwrap();
        // Non-empty child ⇒ `rmdir` fails ⇒ the pod cgroup stays `Busy`.
        std::fs::write(leftover.join("cgroup.procs"), "1").unwrap();
        rt.busy_pods.insert(pod.clone(), cg.clone());
        let spec = SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        let (code, msg) = rt.create_sandbox(&spec).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable);
        assert!(
            msg.contains("sandbox cgroup cleanup still in progress"),
            "{msg}"
        );
        assert!(!rt.journal.state().sandboxes.contains_key(&pod));
        assert!(rt.busy_pods.contains_key(&pod) && leftover.exists());
        // Cleanup can finish now: the synchronous pass removes it and the create works.
        std::fs::remove_file(leftover.join("cgroup.procs")).unwrap();
        rt.create_sandbox(&spec).unwrap();
        assert!(!rt.busy_pods.contains_key(&pod) && !cg.exists());
        assert!(rt.journal.state().sandboxes.contains_key(&pod));
        // Suspenders: a stale entry for the recreated (live) sandbox is dropped by the
        // retry loop; its (empty, hence removable) leaf is never touched.
        let live_leaf = cg.join("ctr-new");
        std::fs::create_dir_all(&live_leaf).unwrap();
        rt.busy_pods.insert(pod.clone(), cg);
        rt.last_busy_retry = std::time::Instant::now()
            .checked_sub(crate::rt::BUSY_RETRY)
            .unwrap();
        rt.tick();
        assert!(!rt.busy_pods.contains_key(&pod));
        assert!(
            live_leaf.exists(),
            "retry must never clean up a live sandbox's cgroup"
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R3 P1-3: `ExecAck` answers `Ok` only for an exec still awaiting its
    /// ack on this connection. A late ack (the deadline already expired and
    /// rt killed the process) and an unknown token (incl. the client's `0`
    /// capability probe) get `Error{NotFound}` — never `Ok` for a process rt
    /// already killed.
    #[test]
    fn exec_ack_is_refused_once_expired_or_unknown() {
        use crate::server::{Conn, EXEC_ACK_TIMEOUT, ExecGuard, ExecHandoff};
        use std::os::unix::process::ExitStatusExt as _;

        let (mut rt, _anchor, dir) = crate::rt::testkit::rt("execack");
        let (ours, peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let i = rt.conns.insert(Conn::new(ours, (0, 1))).unwrap();
        let sleeper = || {
            let child = std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .unwrap();
            let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
            let pidfd =
                rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
            (child, pidfd)
        };
        let mut scratch = Vec::new();
        let mut send_exec = |rt: &mut Rt, req_id: u32, timeout: std::time::Duration| {
            let (child, pidfd) = sleeper();
            let frame = Frame::Response {
                req_id,
                resp: Response::Exec {
                    pid: i32::try_from(child.id()).unwrap(),
                    tty: false,
                },
            };
            let flow = rt.conns.get_mut(i).unwrap().send_exec(
                &frame,
                vec![pidfd.try_clone().unwrap()],
                ExecHandoff::UntilAck {
                    req_id,
                    guard: ExecGuard::new(pidfd),
                    timeout,
                },
                &mut scratch,
            );
            assert_eq!(flow, crate::server::Flow::Drained);
            child
        };
        let mut buf = Vec::new();
        let mut answer = |want_req: u32| loop {
            let (n, _fds) = crate::transport::recv_frame(&peer, &mut buf)
                .unwrap()
                .unwrap();
            match api::decode_frame(buf.get(..n).unwrap()).unwrap() {
                Frame::Response { req_id, resp } if req_id == want_req => return resp,
                _ => {}
            }
        };

        // 1. The ack deadline passed: rt killed the exec; the late ack is refused.
        let mut late = send_exec(&mut rt, 5, std::time::Duration::ZERO);
        let expired = rt
            .conns
            .expire_exec_acks(std::time::Instant::now() + std::time::Duration::from_millis(1));
        assert_eq!(expired, 1);
        assert_eq!(late.wait().unwrap().signal(), Some(9));
        rt.handle(i, 6, Request::ExecAck { exec_req_id: 5 }, Vec::new());
        assert!(
            matches!(
                answer(6),
                Response::Error {
                    code: ErrorCode::NotFound,
                    ..
                }
            ),
            "late ExecAck must not be answered Ok"
        );

        // 2. Unknown token (the client's side-effect-free capability probe).
        rt.handle(i, 7, Request::ExecAck { exec_req_id: 0 }, Vec::new());
        assert!(matches!(
            answer(7),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));

        // 3. A timely ack transfers ownership: `Ok`, and the process survives.
        let mut kept = send_exec(&mut rt, 8, EXEC_ACK_TIMEOUT);
        rt.handle(i, 9, Request::ExecAck { exec_req_id: 8 }, Vec::new());
        assert_eq!(answer(9), Response::Ok);
        // A second ack for the same exec is no longer pending.
        rt.handle(i, 10, Request::ExecAck { exec_req_id: 8 }, Vec::new());
        assert!(matches!(
            answer(10),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
        assert!(kept.try_wait().unwrap().is_none());
        drop(kept.kill());
        drop(kept.wait());
        drop(std::fs::remove_dir_all(&dir));
    }

    fn spec() -> ContainerSpec {
        ContainerSpec {
            id: ContainerId::new("c1"),
            pod_uid: PodUid::new("p1"),
            argv: vec!["/bin/true".into()],
            env: vec!["A=b".into()],
            ..ContainerSpec::default()
        }
    }

    #[test]
    fn container_spec_validation() {
        assert!(validate_container_spec(&spec(), Isolation::Full).is_ok());
        let cases: [fn(&mut ContainerSpec); 10] = [
            |s| s.readonly_rootfs = true,
            |s| s.argv.clear(),
            |s| s.env = vec!["=x".into()],
            |s| s.env = vec!["NOEQ".into()],
            |s| s.rootfs = "rel/path".into(),
            |s| s.log_path = "/a/../b".into(),
            |s| s.id = None,
            |s| s.argv = vec!["a\0b".into()],
            |s| s.apparmor_profile = Some(String::new()),
            |s| s.apparmor_profile = Some("p\n".into()),
        ];
        for f in cases {
            let mut s = spec();
            f(&mut s);
            assert_eq!(
                validate_container_spec(&s, Isolation::Full).unwrap_err().0,
                ErrorCode::InvalidArgument,
                "{s:?}"
            );
        }
        let mut s = spec();
        s.rootfs = "/rootfs".into();
        assert!(validate_container_spec(&s, Isolation::Full).is_ok());
        assert!(validate_container_spec(&s, Isolation::None).is_err());
        // P1-2: `none` never accepts an identity/capability contract it
        // cannot apply (so a persisted spec carrying one came from `full`).
        assert!(validate_container_spec(&spec(), Isolation::None).is_ok());
        let identity: [fn(&mut ContainerSpec); 5] = [
            |s| s.uid = 65534,
            |s| s.gid = 65534,
            |s| s.groups = vec![1],
            |s| s.capabilities = 1 << 10,
            // F-286: `none` cannot apply an AppArmor profile either.
            |s| s.apparmor_profile = Some("p".into()),
        ];
        for f in identity {
            let mut s = spec();
            f(&mut s);
            let (code, msg) = validate_container_spec(&s, Isolation::None).unwrap_err();
            assert_eq!(code, ErrorCode::InvalidArgument);
            assert!(msg.contains("requires --isolation full"), "{msg}");
            assert!(validate_container_spec(&s, Isolation::Full).is_ok());
        }
    }

    /// P1-1/P1-2/P1-3/P1-4: every mount must carry a pinned identity (a
    /// legacy path-only grant needs fresh authorization), never target
    /// `/proc`, and never share a destination with another mount.
    #[test]
    fn mount_contract_validation() {
        use crate::api::MountSpec;
        let mount = |dst: &str| MountSpec {
            source_root: "/v/pods/u/volumes/x/y".into(),
            sub_path: String::new(),
            container_path: dst.into(),
            read_only: false,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: false,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        };
        let mut s = spec();
        s.rootfs = "/rootfs".into();
        s.mounts = vec![mount("/a"), mount("/a/b")];
        validate_container_spec(&s, Isolation::Full).unwrap();
        for bad_mounts in [
            vec![MountSpec {
                root_identity: None,
                ..mount("/a")
            }],
            vec![mount("/proc")],
            vec![mount("/proc/self/mountinfo")],
            // The read-only `cgroup2` view and its ancestors (Astra R1 #3).
            vec![mount("/sys")],
            vec![mount("/sys/fs")],
            vec![mount("/sys/fs/cgroup")],
            vec![mount("/sys/fs/cgroup/cpu.max")],
            vec![mount("/a"), mount("/a")],
        ] {
            s.mounts = bad_mounts;
            let e = validate_container_spec(&s, Isolation::Full).unwrap_err();
            assert_eq!(e.0, ErrorCode::InvalidArgument, "{:?}", s.mounts);
        }
        s.mounts = vec![MountSpec {
            root_identity: None,
            ..mount("/a")
        }];
        let e = validate_container_spec(&s, Isolation::Full).unwrap_err();
        assert!(e.1.contains("fresh kubelet authorization"), "{}", e.1);
        // `/procfoo` is not under `/proc`; `/sysfs-x` and `/sys/kernel/x` do
        // not cover `/sys/fs/cgroup`.
        for ok in ["/procfoo", "/sysfs-x", "/sys/kernel/x", "/sys/fs/cgroupx"] {
            s.mounts = vec![mount(ok)];
            validate_container_spec(&s, Isolation::Full).unwrap();
        }
        let e = {
            s.mounts = vec![mount("/sys/fs/cgroup")];
            validate_container_spec(&s, Isolation::Full).unwrap_err()
        };
        assert!(e.1.contains("/sys/fs/cgroup"), "{}", e.1);
        // A privileged container may replace the view as a whole (upstream's
        // AppArmor loader mounts the host's `/sys` at `/sys`).
        let mut p = s.clone();
        p.privileged = true;
        for whole in ["/sys", "/sys/fs", "/sys/fs/cgroup"] {
            p.mounts = vec![mount(whole)];
            validate_container_spec(&p, Isolation::Full).unwrap();
        }
        p.mounts = vec![mount("/sys/fs/cgroup/cpu.max")];
        validate_container_spec(&p, Isolation::Full).unwrap_err();

        // Intel GPU plugin allocation shape: card + render nodes plus colon-bearing
        // `/dev/dri/by-path/...` aliases pass device validation alongside a rootfs.
        s.mounts.clear();
        s.devices = vec![
            crate::api::DeviceSpec {
                container_path: "/dev/dri/card0".into(),
                access: crate::api::DEVICE_ACCESS_READ | crate::api::DEVICE_ACCESS_WRITE,
                ..crate::api::DeviceSpec::default()
            },
            crate::api::DeviceSpec {
                container_path: "/dev/dri/renderD128".into(),
                access: crate::api::DEVICE_ACCESS_READ | crate::api::DEVICE_ACCESS_WRITE,
                ..crate::api::DeviceSpec::default()
            },
            crate::api::DeviceSpec {
                container_path: "/dev/dri/by-path/pci-0000:00:02.0-card".into(),
                access: crate::api::DEVICE_ACCESS_READ,
                ..crate::api::DeviceSpec::default()
            },
            crate::api::DeviceSpec {
                container_path: "/dev/dri/by-path/pci-0000:00:02.0-render".into(),
                access: crate::api::DEVICE_ACCESS_READ,
                ..crate::api::DeviceSpec::default()
            },
        ];
        check_devices(&s).unwrap();
    }

    /// rt refuses an unauthorized propagating bind at create (before
    /// anything is journaled): `Bidirectional` needs the explicit
    /// `privileged` flag **and** every capability; any propagating mode
    /// needs a writable mount and never rides a user-namespaced sandbox;
    /// `None` is accepted for any container.
    #[test]
    fn mount_propagation_is_authorized_at_create() {
        use crate::api::MountSpec;
        use rk_mount::MountPropagation as P;
        let mount = |p: P, ro: bool| MountSpec {
            source_root: "/v/pods/u/volumes/x/y".into(),
            sub_path: String::new(),
            container_path: "/plugins".into(),
            read_only: ro,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: false,
            propagation: p,
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        };
        let mut s = spec();
        s.rootfs = "/rootfs".into();
        for privileged in [false, true] {
            s.privileged = privileged;
            for caps in [0, crate::launch::PRIVILEGED_CAPS] {
                s.capabilities = caps;
                for ro in [false, true] {
                    s.mounts = vec![mount(P::None, ro)];
                    validate_container_spec(&s, Isolation::Full).unwrap();
                    check_userns_propagation(&s).unwrap();
                }
            }
        }
        // Upstream Kubernetes parity: `Bidirectional` requires the explicit
        // `privileged` flag **and** every capability and a writable bind, while
        // `HostToContainer` is permitted for non-privileged and read-only
        // mounts (both remain refused in `hostUsers: false` user namespaces).
        for (host_path, source_fd) in [(false, false), (true, false), (false, true), (true, true)] {
            // HostToContainer: allowed non-privileged and read-only; refused in userns.
            for ro in [false, true] {
                let mut m = mount(P::HostToContainer, ro);
                m.host_path = host_path;
                m.source_fd = source_fd;
                s.mounts = vec![m];
                s.privileged = false;
                s.capabilities = 0;
                validate_container_spec(&s, Isolation::Full).unwrap();
                let (code, msg) = check_userns_propagation(&s).unwrap_err();
                assert_eq!(code, ErrorCode::InvalidArgument);
                assert!(msg.contains("hostUsers: false"), "{msg}");
            }

            // Bidirectional: requires privileged + all caps + writable + host userns.
            let mut m = mount(P::Bidirectional, false);
            m.host_path = host_path;
            m.source_fd = source_fd;
            s.mounts = vec![m];
            for (privileged, caps) in [
                (false, 0),
                (false, crate::launch::PRIVILEGED_CAPS),
                (true, crate::launch::PRIVILEGED_CAPS & !(1 << 21)),
                (true, 0),
            ] {
                s.privileged = privileged;
                s.capabilities = caps;
                let (code, msg) = validate_container_spec(&s, Isolation::Full).unwrap_err();
                assert_eq!(code, ErrorCode::InvalidArgument);
                assert!(
                    msg.contains("privileged"),
                    "Bidirectional hp={host_path} fd={source_fd} {privileged} {caps:x}: {msg}"
                );
            }
            s.privileged = true;
            s.capabilities = crate::launch::PRIVILEGED_CAPS;
            validate_container_spec(&s, Isolation::Full).unwrap();
            let (code, msg) = check_userns_propagation(&s).unwrap_err();
            assert_eq!(code, ErrorCode::InvalidArgument);
            assert!(msg.contains("hostUsers: false"), "{msg}");

            let mut m_ro = mount(P::Bidirectional, true);
            m_ro.host_path = host_path;
            m_ro.source_fd = source_fd;
            s.mounts = vec![m_ro];
            let (code, msg) = validate_container_spec(&s, Isolation::Full).unwrap_err();
            assert_eq!(code, ErrorCode::InvalidArgument);
            assert!(msg.contains("read-only"), "{msg}");
        }
    }

    /// rt refuses a bind with device nodes (`devices`: no `nodev`) at create
    /// for an explicitly `privileged` container missing a capability and in
    /// any user-namespaced sandbox; a privileged one holding every
    /// capability is authorized, and a `privileged: false` one is accepted
    /// here and gated by `init` on its attached device program (F-298(a));
    /// `devices: false` is accepted for any container.
    #[test]
    fn mount_devices_are_authorized_at_create() {
        use crate::api::MountSpec;
        let mount = |devices: bool, ro: bool| MountSpec {
            source_root: "/v/pods/u/volumes/x/y".into(),
            sub_path: String::new(),
            container_path: "/dev".into(),
            read_only: ro,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: false,
            propagation: rk_mount::MountPropagation::None,
            devices,
            source_fd: false,
            non_recursive_read_only: false,
        };
        let all = crate::launch::PRIVILEGED_CAPS;
        let mut s = spec();
        s.rootfs = "/rootfs".into();
        for caps in [0, all] {
            s.privileged = false;
            s.capabilities = caps;
            for ro in [false, true] {
                s.mounts = vec![mount(true, ro)];
                validate_container_spec(&s, Isolation::Full).unwrap();
                let (code, msg) = check_userns_propagation(&s).unwrap_err();
                assert_eq!(code, ErrorCode::InvalidArgument);
                assert!(msg.contains("hostUsers: false"), "{msg}");
            }
        }
        for (privileged, caps) in [(true, 0), (true, all & !(1 << 27))] {
            s.privileged = privileged;
            s.capabilities = caps;
            for ro in [false, true] {
                s.mounts = vec![mount(false, ro)];
                validate_container_spec(&s, Isolation::Full).unwrap();
                check_userns_propagation(&s).unwrap();
                s.mounts = vec![mount(true, ro)];
                let (code, msg) = validate_container_spec(&s, Isolation::Full).unwrap_err();
                assert_eq!(code, ErrorCode::InvalidArgument);
                assert!(msg.contains("privileged") && msg.contains("/dev"), "{msg}");
            }
        }
        s.privileged = true;
        s.capabilities = all;
        for ro in [false, true] {
            s.mounts = vec![
                mount(false, ro),
                MountSpec {
                    container_path: "/host-dev".into(),
                    ..mount(true, ro)
                },
            ];
            validate_container_spec(&s, Isolation::Full).unwrap();
            let (code, msg) = check_userns_propagation(&s).unwrap_err();
            assert_eq!(code, ErrorCode::InvalidArgument);
            assert!(
                msg.contains("hostUsers: false") && msg.contains("/host-dev"),
                "{msg}"
            );
        }
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn sandbox_spec_validation() {
        let mut s = SandboxSpec {
            pod_uid: PodUid::new("p1").unwrap(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "web-0.example".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        assert!(validate_sandbox_spec(&s).is_ok());
        s.hostname = "bad host".into();
        assert!(validate_sandbox_spec(&s).is_err());
        s.hostname = "h".into();
        s.host_network = true;
        assert!(
            validate_sandbox_spec(&s).is_ok(),
            "B4: hostNetwork is served"
        );
        s.user_ns = Some(crate::api::UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        });
        assert_eq!(
            validate_sandbox_spec(&s).unwrap_err().0,
            ErrorCode::InvalidArgument
        );
        s.user_ns = None;
        // `kubectl debug --copy-to` (`--share-processes` defaults to true):
        // a pod-scoped shared PID namespace is served.
        s.share_pid = true;
        assert!(validate_sandbox_spec(&s).is_ok(), "shareProcessNamespace");
        // `hostPID` + `shareProcessNamespace` is refused (upstream).
        s.host_pid = true;
        let e = validate_sandbox_spec(&s).unwrap_err();
        assert_eq!(e.0, ErrorCode::InvalidArgument);
        assert!(e.1.contains("hostPID"), "{}", e.1);
        // `hostPID` / `hostIPC` (`kubectl debug node/…`) are served alone …
        s.share_pid = false;
        assert!(validate_sandbox_spec(&s).is_ok(), "hostPID");
        s.host_ipc = true;
        assert!(validate_sandbox_spec(&s).is_ok(), "hostPID + hostIPC");
        // … but each is refused with a pod user namespace.
        s.host_network = false;
        s.hostname = "h".into();
        for (host_pid, host_ipc) in [(true, false), (false, true), (true, true)] {
            s.host_pid = host_pid;
            s.host_ipc = host_ipc;
            s.user_ns = Some(crate::api::UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            });
            let e = validate_sandbox_spec(&s).unwrap_err();
            assert_eq!(e.0, ErrorCode::InvalidArgument, "{host_pid} {host_ipc}");
            assert!(e.1.contains("user namespace"), "{}", e.1);
            s.user_ns = None;
            assert!(validate_sandbox_spec(&s).is_ok());
        }
        // A shared PID namespace composes with a pod user namespace.
        s.host_pid = false;
        s.host_ipc = false;
        s.share_pid = true;
        s.user_ns = Some(crate::api::UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        });
        assert!(validate_sandbox_spec(&s).is_ok(), "share_pid + userns");
        s.user_ns = None;
        // hostNetwork allows an empty hostname (preserves host hostname).
        s.share_pid = false;
        s.host_network = true;
        s.hostname.clear();
        assert!(validate_sandbox_spec(&s).is_ok());

        // Strict --volume-root confinement with NO host_path exemption:
        // a hostPath mount outside --volume-root is accepted ONLY when
        // `source_fd: true` AND the matching SCM_RIGHTS fd count is present;
        // any path-based hostPath or out-of-root mount is rejected.
        let mut cs = spec();
        cs.rootfs = "/rootfs".into();
        cs.mounts = vec![crate::api::MountSpec {
            source_root: "/etc/hosts".into(),
            sub_path: String::new(),
            container_path: "/etc/hosts".into(),
            read_only: false,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: true,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        }];
        let vr = Some(Path::new("/var/lib/rk/kubelet/pods"));
        // Path-based hostPath without a passed fd is ALWAYS rejected (no exemption).
        for root in [vr, None] {
            let e = validate_mount_roots(&cs, root, 0).unwrap_err();
            assert_eq!(e.0, ErrorCode::InvalidArgument);
            assert!(e.1.contains("passed source fd"), "{}", e.1);
        }
        // Even with `source_fd: true`, failing to pass the fd is rejected.
        cs.mounts[0].source_fd = true;
        let e = validate_mount_roots(&cs, vr, 0).unwrap_err();
        assert_eq!(e.0, ErrorCode::InvalidArgument);
        assert!(e.1.contains("source_fd count mismatch"), "{}", e.1);
        // With `source_fd: true` and matching passed fd count: accepted (even without --volume-root).
        validate_mount_roots(&cs, vr, 1).unwrap();
        validate_mount_roots(&cs, None, 1).unwrap();
        // Extra fds are rejected.
        assert!(validate_mount_roots(&cs, vr, 2).is_err());

        // Path-based non-hostPath mounts strictly require --volume-root.
        cs.mounts[0].host_path = false;
        cs.mounts[0].source_fd = false;
        assert!(validate_mount_roots(&cs, vr, 0).is_err());
        assert!(validate_mount_roots(&cs, None, 0).is_err());
        cs.mounts[0].source_root = "/var/lib/rk/kubelet/pods/p/volumes/v".into();
        validate_mount_roots(&cs, vr, 0).unwrap();
        assert!(validate_mount_roots(&cs, None, 0).is_err());
        assert!(validate_mount_roots(&cs, vr, 1).is_err());
    }

    /// B4: a `hostNetwork` sandbox is created (never `Unsupported`), reported
    /// with `host_network` by `ListSandboxes`, runs the create → stop → remove
    /// lifecycle with a container and leaves no sandbox state behind; its
    /// `host_network` survives a journal reopen (what launches pending across
    /// an rt restart read to keep the container in the host netns).
    #[test]
    fn host_network_sandbox_lifecycle_and_journal() {
        use crate::journal::{Journal, JournalLimits};
        let spec = |pod: &PodUid| SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: true,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("hostnet");
        let pod = PodUid::new("hn").unwrap();
        rt.create_sandbox(&spec(&pod)).unwrap();
        assert!(rt.journal.state().sandboxes[&pod].spec.host_network);
        assert!(
            rt.sandbox_statuses(false)
                .expect("statuses")
                .iter()
                .any(|s| s.spec == spec(&pod) && s.state == SandboxState::Ready)
        );
        let id = ContainerId::new("c1").unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(id),
                pod_uid: Some(pod.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION,
        )
        .unwrap();
        rt.finish_stop_sandbox(&pod).unwrap();
        assert!(
            rt.sandbox_statuses(false)
                .expect("statuses")
                .iter()
                .any(|s| s.spec == spec(&pod) && s.state == SandboxState::NotReady)
        );
        rt.remove_sandbox(&pod).unwrap();
        assert!(!rt.journal.state().sandboxes.contains_key(&pod));
        assert!(!rt.journal.state().containers.contains_key(&id));
        assert!(!rt.sandbox_path(&pod).unwrap().exists());

        let kept = PodUid::new("hn-kept").unwrap();
        rt.create_sandbox(&spec(&kept)).unwrap();
        drop(rt);
        let journal = Journal::open(&dir.join("journal"), JournalLimits::default())
            .unwrap()
            .0;
        assert_eq!(journal.state().sandboxes[&kept].spec, spec(&kept));
        drop(journal);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R1 P1-6: `shareProcessNamespace` is refused (nothing
    /// journaled) without `--isolation full`. P1-2: a journaled-Ready
    /// shared-PID sandbox without provably live pins / reaper is
    /// `NotReady` (a plain sandbox stays `Ready`). P1-3: once
    /// `SandboxStopped` is journaled, every retried stop still verifies the
    /// reaper leaf is gone — a leaf that cannot be proven removed fails the
    /// stop (retryable `Unavailable`) instead of short-circuiting, and the
    /// stop succeeds once it is gone.
    #[test]
    fn shared_pid_readiness_stop_retry_and_isolation() {
        let spec = |pod: &PodUid, share_pid: bool| SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("sharepid");
        let sp = PodUid::new("sp").unwrap();
        let (code, msg) = rt.create_sandbox(&spec(&sp, true)).unwrap_err();
        assert_eq!(code, ErrorCode::Unsupported);
        assert!(msg.contains("--isolation full"), "{msg}");
        assert!(!rt.journal.state().sandboxes.contains_key(&sp));

        // Full isolation, journal-only records (no launcher in unit tests).
        rt.cfg.isolation = Isolation::Full;
        let plain = PodUid::new("plain").unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(spec(&sp, true))))
            .unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(spec(&plain, false))))
            .unwrap();
        // Astra R6 P1-1: a full-isolation sandbox (neither shared-PID nor
        // user-namespaced) whose directory is not retained is `NotReady`,
        // and its containers are refused at start — never launched without
        // `--sandbox` into the host network / IPC namespaces.
        let ready_of = |rt: &Rt, p: &PodUid| {
            rt.sandbox_statuses(false)
                .expect("statuses")
                .iter()
                .find(|s| &s.spec.pod_uid == p)
                .map(|s| s.state)
                .unwrap()
        };
        assert_eq!(ready_of(&rt, &plain), SandboxState::NotReady);
        let early = ContainerId::new("early").unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(early),
                pod_uid: Some(plain.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION_V3,
        )
        .unwrap();
        let (code, msg) = rt.start_container(early).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(msg.contains("sandbox directory"), "{msg}");
        let plain_dir = rt.sandbox_path(&plain).unwrap();
        std::fs::create_dir_all(&plain_dir).unwrap();
        let fd = rustix::fs::open(
            &plain_dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        rt.sandbox_dirs.insert(plain.clone(), fd);
        let st = rt.sandbox_statuses(false).expect("statuses");
        let state = |p: &PodUid| {
            st.iter()
                .find(|s| &s.spec.pod_uid == p)
                .map(|s| s.state)
                .unwrap()
        };
        assert_eq!(
            state(&sp),
            SandboxState::NotReady,
            "dead shared-PID sandbox"
        );
        // F-340: a retained directory without live namespace pins (no
        // launcher in unit tests: nothing is pinned) is still `NotReady`.
        assert_eq!(state(&plain), SandboxState::NotReady);

        // Astra R2 P2-1: POD precedence before the target lookup — a debug
        // container naming a missing / exited target is accepted in the
        // shared-PID sandbox (target dropped), refused in a private one.
        let debug = |id: &str, pod: &PodUid| ContainerSpec {
            id: ContainerId::new(id),
            pod_uid: Some(pod.clone()),
            argv: vec!["/bin/sh".into()],
            pid_target: ContainerId::new("exited-target"),
            ..ContainerSpec::default()
        };
        rt.create_container(debug("dbg-sp", &sp), Vec::new(), api::API_VERSION_V3)
            .unwrap();
        let journaled = &rt.journal.state().containers[&ContainerId::new("dbg-sp").unwrap()];
        assert_eq!(journaled.spec.pid_target, None);
        let (code, msg) = rt
            .create_container(debug("dbg-pl", &plain), Vec::new(), api::API_VERSION_V3)
            .unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(msg.contains("not running"), "{msg}");

        let leaf = ids::pidns_init_leaf(&rt.cfg.cgroup_parent, &sp).unwrap();
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(leaf.join("cgroup.procs"), b"").unwrap();
        rt.append(EventKind::SandboxStopped(sp.clone())).unwrap();
        for _ in 0..2 {
            let (code, msg) = rt.finish_stop_sandbox(&sp).unwrap_err();
            assert_eq!(code, ErrorCode::Unavailable, "{msg}");
            assert!(msg.contains("reaper"), "{msg}");
        }
        // Astra R2 P1-6: reopened under `--isolation none`, the journaled
        // shared-PID sandbox's reaper leaf is still verified, never
        // reported absent unchecked.
        rt.cfg.isolation = Isolation::None;
        let (code, msg) = rt.finish_stop_sandbox(&sp).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable, "{msg}");
        assert!(rt.teardown_pidns_init(&sp).is_err());
        assert_eq!(rt.teardown_pidns_init(&plain), Ok("absent"));
        rt.cfg.isolation = Isolation::Full;
        // Astra R2 P2-2: a recovery-time failure stays queued for the
        // background retry until the teardown completes; entries for a
        // sandbox that is gone (or not stopped) are dropped untouched.
        let gone = PodUid::new("gone").unwrap();
        rt.stop_retry_pods.extend([sp.clone(), gone, plain]);
        rt.retry_stopped_sandboxes();
        assert_eq!(rt.stop_retry_pods.iter().collect::<Vec<_>>(), [&sp]);
        std::fs::remove_file(leaf.join("cgroup.procs")).unwrap();
        std::fs::remove_dir(&leaf).unwrap();
        rt.retry_stopped_sandboxes();
        assert!(rt.stop_retry_pods.is_empty());
        rt.finish_stop_sandbox(&sp).unwrap();
        assert_eq!(rt.teardown_pidns_init(&sp), Ok("absent"));
        rt.cfg.isolation = Isolation::None;
        assert_eq!(
            rt.teardown_pidns_init(&sp),
            Ok("absent"),
            "leaf proven gone"
        );
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R3 P1-5 / P2-1: stopped-sandbox teardown releases pins only
    /// through the pinned run dir and reports a pin it could not remove
    /// (`Unavailable`, retried) instead of discarding the failure; without a
    /// pinned run dir it fails closed.
    #[test]
    fn stopped_sandbox_pins_released_through_pinned_run_dir() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("pinsfd");
        let pod = PodUid::new("pp").unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })))
        .unwrap();
        rt.append(EventKind::SandboxStopped(pod.clone())).unwrap();
        let sb = rt.sandbox_path(&pod).unwrap();
        // A "pin" that cannot be removed (a non-empty directory at `net`).
        std::fs::create_dir_all(sb.join("net").join("stuck")).unwrap();
        std::fs::write(sb.join("uts"), b"").unwrap();
        let (code, msg) = rt.finish_stop_sandbox(&pod).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable, "{msg}");
        assert!(
            msg.contains("pins not released") && msg.contains("net"),
            "{msg}"
        );
        assert!(!sb.join("uts").exists(), "the removable pin went");
        // Astra R4 P2-1: a live failure after `SandboxStopped` is queued for
        // the background retry, and dequeued once the teardown completes.
        assert!(rt.stop_retry_pods.contains(&pod));
        std::fs::remove_dir(sb.join("net").join("stuck")).unwrap();
        std::fs::remove_dir(sb.join("net")).unwrap();
        rt.finish_stop_sandbox(&pod).unwrap();
        assert!(!rt.stop_retry_pods.contains(&pod));
        rt.remove_sandbox(&pod).unwrap();
        assert!(!sb.exists(), "removed through the pinned run dir");
        // No pinned run dir: fail closed.
        rt.run_dir_fd = None;
        assert!(rt.unpin_sandbox_pinned(&pod, false).is_err());
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R4 P1-5: `CreateSandbox` creates its directory beneath the
    /// pinned run dir and keeps that descriptor; teardown and removal go
    /// through it — a directory swapped in at `<run_dir>/sandboxes/<pod>`
    /// afterwards is never unpinned or removed.
    #[test]
    fn sandbox_dir_anchored_to_the_descriptor_created_beneath_the_pinned_run_dir() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("sbanchor");
        let pod = PodUid::new("sa").unwrap();
        let spec = SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        rt.create_sandbox(&spec).unwrap();
        assert!(rt.sandbox_dirs.contains_key(&pod));
        let sb = rt.sandbox_path(&pod).unwrap();
        assert!(sb.is_dir());
        let moved = sb.with_extension("moved");
        std::fs::rename(&sb, &moved).unwrap();
        std::fs::create_dir(&sb).unwrap();
        std::fs::write(sb.join("uts"), b"").unwrap();
        // Astra R5 P1-3: container launches (`--sandbox`) and readiness checks
        // resolve through the retained descriptor — the created directory,
        // not whatever is now at `<run_dir>/sandboxes/<pod>`.
        {
            use std::os::unix::fs::MetadataExt as _;
            // `sandbox_statuses` tests `sandbox_dirs` for exactly this `Some`.
            assert!(rt.sandbox_dirs.contains_key(&pod));
            let retained = rt.retained_sandbox_path(&pod).unwrap();
            assert_eq!(
                std::fs::metadata(&retained).unwrap().ino(),
                std::fs::metadata(&moved).unwrap().ino()
            );
            assert!(!retained.join("uts").exists());
            for (file, src) in [
                ("supervise.rs", include_str!("supervise.rs")),
                ("handlers.rs", include_str!("handlers.rs")),
            ] {
                let src = src.split("#[cfg(test)]").next().unwrap_or_default();
                let uses = src.matches(".sandbox_path(").count();
                let allowed = usize::from(file == "handlers.rs"); // create's log line
                assert_eq!(uses, allowed, "{file}: pathname sandbox lookups");
            }
        }
        rt.remove_sandbox(&pod).unwrap();
        assert!(!rt.sandbox_dirs.contains_key(&pod));
        assert_eq!(rt.retained_sandbox_path(&pod), None);
        assert!(
            sb.join("uts").exists(),
            "the swapped-in directory is untouched"
        );
        assert!(moved.is_dir(), "the created directory is only unpinned");
        // No pinned run dir: creation fails closed.
        rt.run_dir_fd = None;
        let (code, msg) = rt
            .create_sandbox(&SandboxSpec {
                pod_uid: PodUid::new("sb2").unwrap(),
                ..spec
            })
            .unwrap_err();
        assert_eq!(code, ErrorCode::Internal, "{msg}");
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R4 P1-2 / P1-3: a slot-less container record's still-populated
    /// leaf is parked again by restart recovery; `RemoveContainer` refuses
    /// (`Unavailable`) while it is pending — the record, and so the id, stay
    /// reserved — and succeeds once the leaf is gone.
    #[test]
    fn parked_leaf_rebuilt_on_recovery_and_blocks_remove_container() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("parkrm");
        let pod = PodUid::new("pr").unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })))
        .unwrap();
        let id = ContainerId::new("pc").unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(id),
                pod_uid: Some(pod.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION_V3,
        )
        .unwrap();
        let leaf = ids::container_leaf(&rt.cfg.cgroup_parent, &pod, &id).unwrap();
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(leaf.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        std::fs::write(leaf.join("cgroup.kill"), "").unwrap();
        assert!(rt.busy_leaves.is_empty(), "lost with the previous process");
        assert_eq!(
            rt.reclaim_slotless_leaves(&std::collections::BTreeSet::new()),
            1
        );
        assert!(rt.busy_leaves.contains_key(&id) && rt.leaf_still_populated(&id));
        assert!(rt.pod_has_running(&pod));
        let (code, msg) = rt.remove_container(&id).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable, "{msg}");
        assert!(
            rt.journal.state().containers.contains_key(&id),
            "id reserved"
        );
        // Astra R5 P1-1: nor can it be started into the parked leaf.
        let (code, msg) = rt.start_container(id).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable, "{msg}");
        // Drained: the kernel drops the leaf's files with its last process.
        std::fs::remove_file(leaf.join("cgroup.events")).unwrap();
        std::fs::remove_file(leaf.join("cgroup.kill")).unwrap();
        rt.remove_container(&id).unwrap();
        assert!(!rt.journal.state().containers.contains_key(&id));
        assert!(!rt.busy_leaves.contains_key(&id) && !leaf.exists());

        // Astra R5 P1-2: BOTH candidate leaves are cleaned up — an empty
        // `ctr-<id>` going away never clears a still-populated pre-R2 `<id>`.
        let id2 = ContainerId::new("pd").unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(id2),
                pod_uid: Some(pod.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION_V3,
        )
        .unwrap();
        let cur = ids::container_leaf(&rt.cfg.cgroup_parent, &pod, &id2).unwrap();
        let legacy = ids::legacy_container_leaf(&rt.cfg.cgroup_parent, &pod, &id2).unwrap();
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        assert_eq!(
            rt.reclaim_slotless_leaves(&std::collections::BTreeSet::new()),
            1
        );
        assert!(!cur.exists(), "the empty current leaf went");
        assert!(!rt.busy_leaves.contains_key(&id2));
        assert_eq!(rt.busy_leaf_alts.get(&id2), Some(&legacy));
        assert!(rt.leaf_still_populated(&id2) && rt.pod_has_running(&pod));
        let (code, msg) = rt.start_container(id2).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable, "{msg}");
        let (code, msg) = rt.remove_container(&id2).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable, "{msg}");
        std::fs::remove_file(legacy.join("cgroup.events")).unwrap();
        rt.remove_container(&id2).unwrap();
        assert!(!rt.leaf_cleanup_parked(&id2) && !legacy.exists());
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R6 P1-2: an anchor-adopted container (excluded from the
    /// slot-less sweep) with an EMPTY `ctr-<id>` and a POPULATED pre-R2
    /// `<id>` leaf retains both; its exit cleanup stays pending — gating
    /// `StopContainer` and the pod's running view — until the legacy leaf is
    /// empty too.
    #[test]
    fn adopted_container_drains_both_candidate_leaves() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("altadopt");
        let pod = PodUid::new("ap").unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })))
        .unwrap();
        let id = ContainerId::new("ac").unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(id),
                pod_uid: Some(pod.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION_V3,
        )
        .unwrap();
        let cur = ids::container_leaf(&rt.cfg.cgroup_parent, &pod, &id).unwrap();
        let legacy = ids::legacy_container_leaf(&rt.cfg.cgroup_parent, &pod, &id).unwrap();
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        std::fs::write(legacy.join("cgroup.kill"), "").unwrap();
        let (p, _pw) = rustix::pipe::pipe().unwrap();
        let (o, _ow) = rustix::pipe::pipe().unwrap();
        let (e, _ew) = rustix::pipe::pipe().unwrap();
        let i = rt
            .adopt(id, 4242, [p, o, e], None, None, false, true)
            .unwrap();
        let live = rt.live(&id).unwrap();
        assert_eq!(live.leaf.as_deref(), Some(cur.as_path()));
        assert_eq!(live.alt_leaf.as_deref(), Some(legacy.as_path()));
        rt.mark_exit_done(i);
        assert!(
            rt.live(&id).unwrap().leaf_cleanup_pending,
            "the populated legacy leaf keeps the exit cleanup pending"
        );
        assert!(rt.pod_has_running(&pod));
        std::fs::write(legacy.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        rt.retry_leaf_cleanup(i);
        assert!(!rt.live(&id).unwrap().leaf_cleanup_pending);
        assert!(!rt.pod_has_running(&pod));
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn chunking_fits_frames_and_marks_last() {
        let big: Vec<SandboxStatus> = (0..300)
            .map(|i| SandboxStatus {
                spec: SandboxSpec {
                    pod_uid: PodUid::new(&format!("p{i}")).unwrap(),
                    name: "x".repeat(1000),
                    namespace: "ns".into(),
                    hostname: "h".into(),
                    share_pid: false,
                    host_network: false,
                    host_pid: false,
                    host_ipc: false,
                    user_ns: None,
                },
                state: SandboxState::Ready,
                created_ns: i,
            })
            .collect();
        let mut frames = Vec::new();
        let mk = |list: Vec<SandboxStatus>, last: bool| Response::Sandboxes { list, more: !last };
        chunk_frames(7, &big, &mk, &mut frames);
        assert!(frames.len() >= 3);
        assert!(frames.iter().all(|f| f.len() <= api::MAX_FRAME));
        let mut rebuilt = Vec::new();
        for (k, f) in frames.iter().enumerate() {
            let Frame::Response {
                req_id: 7,
                resp: Response::Sandboxes { list, more },
            } = api::decode_frame(f).unwrap()
            else {
                panic!("frame");
            };
            assert_eq!(!more, k + 1 == frames.len());
            rebuilt.extend(list);
        }
        assert_eq!(rebuilt, big);
        frames.clear();
        chunk_frames::<SandboxStatus>(1, &[], &mk, &mut frames);
        assert_eq!(frames.len(), 1);
    }

    /// F-300: device mappings need `--isolation full` and a rootfs, a
    /// non-root normalized path outside `/proc` and the cgroup view, and two
    /// mappings of one path must be identical; a create request never names
    /// the node (rt resolves it), and never in a user namespace.
    #[test]
    fn device_mappings_are_validated() {
        use crate::api::{DEVICE_ACCESS_READ, DEVICE_ACCESS_WRITE, DeviceKind, DeviceSpec};
        fn dev(path: &str) -> DeviceSpec {
            DeviceSpec {
                container_path: path.into(),
                access: DEVICE_ACCESS_READ | DEVICE_ACCESS_WRITE,
                ..DeviceSpec::default()
            }
        }
        let mut s = spec();
        s.rootfs = "/r".into();
        s.devices = vec![dev("/dev/fake0"), dev("/dev/fake1"), dev("/dev/fake0")];
        validate_container_spec(&s, Isolation::Full).unwrap();
        assert_eq!(
            validate_container_spec(&s, Isolation::None).unwrap_err().0,
            ErrorCode::InvalidArgument,
            "devices require --isolation full"
        );
        let cases: [fn(&mut ContainerSpec); 8] = [
            |s| s.rootfs.clear(),
            |s| s.devices = vec![dev("")],
            |s| s.devices = vec![dev("/")],
            |s| s.devices = vec![dev("dev/x")],
            |s| s.devices = vec![dev("/dev/../x")],
            |s| s.devices = vec![dev("/proc/x")],
            |s| s.devices = vec![dev("/sys/fs/cgroup")],
            |s| {
                let mut ro = dev("/dev/fake0");
                ro.access = DEVICE_ACCESS_READ;
                s.devices = vec![dev("/dev/fake0"), ro];
            },
        ];
        for f in cases {
            let mut bad = s.clone();
            f(&mut bad);
            assert_eq!(
                validate_container_spec(&bad, Isolation::Full)
                    .unwrap_err()
                    .0,
                ErrorCode::InvalidArgument,
                "{:?}",
                bad.devices
            );
        }
        let mut many = s.clone();
        many.devices = (0..=crate::api::MAX_DEVICES)
            .map(|i| dev(&format!("/dev/d{i}")))
            .collect();
        assert!(validate_container_spec(&many, Isolation::Full).is_err());

        check_device_request(&spec()).unwrap();
        check_device_request(&s).unwrap();
        // F-300: never in a user-namespaced sandbox.
        let m = crate::api::UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        };
        check_userns_container(m, &spec()).unwrap();
        let (code, msg) = check_userns_container(m, &s).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert_eq!(
            msg,
            "device plugins are not supported with hostUsers: false"
        );
        let mut resolved = s;
        if let Some(d) = resolved.devices.first_mut() {
            d.kind = DeviceKind::Char;
            d.major = 1;
            d.minor = 3;
        }
        assert_eq!(
            check_device_request(&resolved).unwrap_err().0,
            ErrorCode::InvalidArgument,
            "a client never names the node"
        );
    }

    /// F-300: rt resolves each device from its passed fd alone (a regular
    /// file is refused), takes exactly one fd per device after the mount
    /// fds, and refuses one path mapped to two different nodes.
    #[test]
    fn devices_resolve_from_passed_fds_only() {
        use crate::api::{DEVICE_ACCESS_READ, DeviceKind, DeviceSpec};
        fn open(p: &str) -> OwnedFd {
            rustix::fs::open(
                p,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap()
        }
        fn with_devices(paths: [&str; 2]) -> ContainerSpec {
            let mut s = spec();
            s.rootfs = "/r".into();
            s.devices = paths
                .iter()
                .map(|p| DeviceSpec {
                    container_path: (*p).into(),
                    access: DEVICE_ACCESS_READ,
                    ..DeviceSpec::default()
                })
                .collect();
            s
        }
        let mut s = with_devices(["/dev/a", "/dev/b"]);
        let (mounts, devs) =
            take_passed_fds(&mut s, vec![open("/dev/null"), open("/dev/zero")]).unwrap();
        assert!(mounts.is_empty());
        assert_eq!(devs.len(), 2);
        let got: Vec<_> = s
            .devices
            .iter()
            .map(|d| (d.kind, d.major, d.minor))
            .collect();
        assert_eq!(got, [(DeviceKind::Char, 1, 3), (DeviceKind::Char, 1, 5)]);
        for (paths, fds) in [
            // A regular file is not a device node.
            (
                ["/dev/a", "/dev/b"],
                vec![open("/dev/null"), open("/proc/self/stat")],
            ),
            // One fd short, and one extra.
            (["/dev/a", "/dev/b"], vec![open("/dev/null")]),
            (
                ["/dev/a", "/dev/b"],
                vec![open("/dev/null"), open("/dev/zero"), open("/dev/null")],
            ),
            // One path, two different nodes.
            (
                ["/dev/a", "/dev/a"],
                vec![open("/dev/null"), open("/dev/zero")],
            ),
        ] {
            let mut s = with_devices(paths);
            assert_eq!(
                take_passed_fds(&mut s, fds).unwrap_err().0,
                ErrorCode::InvalidArgument
            );
        }
        // One path, the same node twice: identical mappings are fine.
        let mut s = with_devices(["/dev/a", "/dev/a"]);
        take_passed_fds(&mut s, vec![open("/dev/null"), open("/dev/null")]).unwrap();
    }

    #[test]
    fn device_mappings_capability_needs_full_isolation_and_devcg() {
        use crate::devcg::AttachState;
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("devcap");
        rt.cfg.isolation = Isolation::None;
        let base = api::CAP_APPARMOR_LOCALHOST | api::CAP_SANDBOX_UNKNOWN;
        assert_eq!(rt.capability_bits(), base);

        // Use a borrowed handle as the reference for the runtime's owned query.
        let probe = std::fs::File::open("/sys/fs/cgroup");
        let queryable = probe
            .as_ref()
            .is_ok_and(|dir| crate::sys::bpf_query_cgroup_device(dir).is_ok());
        let mut expected = base;
        if queryable {
            expected |= api::CAP_DEVICE_MAPPINGS;
        }
        rt.cfg.isolation = Isolation::Full;
        rt.devcg = AttachState::Attaches;
        assert_eq!(rt.capability_bits(), expected | api::CAP_DEVICE_CGROUP);
        rt.devcg = AttachState::Refused;
        assert_eq!(rt.capability_bits(), expected);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn user_ns_and_pid_target_validation_enforced() {
        let mut sb = SandboxSpec {
            pod_uid: PodUid::new("p1").unwrap(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: Some(crate::api::UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            }),
        };
        assert!(validate_sandbox_spec(&sb).is_ok());
        sb.user_ns = Some(crate::api::UserNsMapping {
            host_start: 0,
            length: 65_536,
        });
        assert_eq!(
            validate_sandbox_spec(&sb).unwrap_err().0,
            ErrorCode::InvalidArgument
        );

        // `pid_target` requires `--isolation full` and cannot target itself.
        let mut s = spec();
        s.pid_target = s.id;
        assert_eq!(
            validate_container_spec(&s, Isolation::Full).unwrap_err().0,
            ErrorCode::InvalidArgument
        );
        s.pid_target = ContainerId::new("other");
        assert!(validate_container_spec(&s, Isolation::Full).is_ok());
        assert_eq!(
            validate_container_spec(&s, Isolation::None).unwrap_err().0,
            ErrorCode::InvalidArgument
        );

        // `--isolation none` refuses user-namespaced sandboxes cleanly.
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("userns-none");
        let sb_valid = SandboxSpec {
            pod_uid: PodUid::new("p-userns").unwrap(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: Some(crate::api::UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            }),
        };
        assert_eq!(
            rt.create_sandbox(&sb_valid).unwrap_err().0,
            ErrorCode::Unsupported
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Seam test (P0 #7, upstream runc model):
    /// * a `hostPath` outside `--volume-root` works ONLY through a passed
    ///   `SCM_RIGHTS` fd (`source_fd: true`, API v3);
    /// * RT rejects path-based out-of-root mounts (`host_path: false`),
    ///   path-based `hostPath` mounts (`host_path: true, source_fd: false` —
    ///   no exemption), fd-less `source_fd: true` requests, and bad fds;
    /// * a `hostPath` traversed through a symlink works with upstream
    ///   semantics (`openat2(O_PATH, RESOLVE_NO_MAGICLINKS)`);
    /// * after an `rt` restart (journal recovered, `pending_mount_fds` empty),
    ///   `StartContainer` fails closed rather than opening by pathname;
    /// * `RemoveContainer` drops `pending_mount_fds` cleanly.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_path_requires_passed_fd_over_uds_and_rejects_path_only_or_missing_fd() {
        use crate::api::{API_VERSION_V2, API_VERSION_V3, MountSpec};
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::MetadataExt as _;

        let (mut rt, _anchor, dir) = crate::rt::testkit::rt("hp-fd-seam");
        let vroot = dir.join("pods");
        let outside = dir.join("outside-host");
        let real_target = dir.join("real-target");
        let sym_link = dir.join("sym-host");
        let rootfs = dir.join("rootfs");
        for d in [&vroot, &outside, &real_target, &rootfs] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(&real_target, &sym_link).unwrap();

        rt.cfg.isolation = Isolation::Full;
        rt.cfg.volume_root = Some(vroot.clone());
        let pod = PodUid::new("p-hp-seam").unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })))
        .unwrap();
        let sb_dir = rt.sandbox_path(&pod).unwrap();
        std::fs::create_dir_all(&sb_dir).unwrap();
        let sb_fd = rustix::fs::open(
            &sb_dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        rt.sandbox_dirs.insert(pod.clone(), sb_fd);

        let open_hp = |p: &Path| {
            rustix::fs::openat2(
                rustix::fs::CWD,
                p,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
                rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )
            .unwrap()
        };
        let stat_id = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.dev(), m.ino())
        };
        let make_spec = |id: &str, m: MountSpec| ContainerSpec {
            id: Some(ContainerId::new(id).unwrap()),
            pod_uid: Some(pod.clone()),
            name: id.into(),
            argv: vec!["/bin/true".into()],
            rootfs: rootfs.to_string_lossy().into_owned(),
            mounts: vec![m],
            ..ContainerSpec::default()
        };

        // 1. Out-of-root path-based mount (host_path: false): rejected.
        let path_out = MountSpec {
            source_root: outside.to_string_lossy().into_owned(),
            container_path: "/mnt".into(),
            root_identity: Some(stat_id(&outside)),
            host_path: false,
            source_fd: false,
            ..MountSpec::default()
        };
        assert_eq!(
            rt.create_container(make_spec("c-out", path_out), Vec::new(), API_VERSION_V3)
                .unwrap_err()
                .0,
            ErrorCode::InvalidArgument
        );

        // 2. Path-based hostPath without passed fd (host_path: true, source_fd: false):
        //    REJECTED, not exempted — even when `RtConfig::parse` accepted the
        //    deprecated `--allow-host-path <outside>` rolling-upgrade flag!
        let parsed_legacy = crate::rt::RtConfig::parse(
            [
                "--anchor",
                "a",
                "--run-dir",
                "/run/rk",
                "--volume-root",
                &vroot.to_string_lossy(),
                "--allow-host-path",
                &outside.to_string_lossy(),
            ]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect(),
            1,
        )
        .unwrap();
        assert_eq!(parsed_legacy.volume_root.as_deref(), Some(vroot.as_path()));
        let path_hp = MountSpec {
            source_root: outside.to_string_lossy().into_owned(),
            container_path: "/mnt".into(),
            root_identity: Some(stat_id(&outside)),
            host_path: true,
            source_fd: false,
            ..MountSpec::default()
        };
        let (code, msg) = rt
            .create_container(make_spec("c-hp-nofd", path_hp), Vec::new(), API_VERSION_V3)
            .unwrap_err();
        assert_eq!(code, ErrorCode::InvalidArgument);
        assert!(msg.contains("passed source fd"), "{msg}");

        // 3. source_fd: true with 0 fds attached: REJECTED.
        let fd_hp = MountSpec {
            source_root: outside.to_string_lossy().into_owned(),
            container_path: "/mnt".into(),
            root_identity: Some(stat_id(&outside)),
            host_path: true,
            source_fd: true,
            ..MountSpec::default()
        };
        assert_eq!(
            rt.create_container(
                make_spec("c-fd-missing", fd_hp.clone()),
                Vec::new(),
                API_VERSION_V3
            )
            .unwrap_err()
            .0,
            ErrorCode::InvalidArgument
        );

        // 4. source_fd: true on pre-v3 connection: REJECTED.
        assert_eq!(
            rt.create_container(
                make_spec("c-fd-v2", fd_hp.clone()),
                vec![open_hp(&outside)],
                API_VERSION_V2
            )
            .unwrap_err()
            .0,
            ErrorCode::InvalidArgument
        );

        // 5. source_fd: true with wrong inode fd: REJECTED.
        assert_eq!(
            rt.create_container(
                make_spec("c-fd-wrong", fd_hp.clone()),
                vec![open_hp(&real_target)],
                API_VERSION_V3
            )
            .unwrap_err()
            .0,
            ErrorCode::InvalidArgument
        );

        // 6. source_fd: true with valid pinned O_PATH fd (outside --volume-root): ACCEPTED.
        let ok_id = ContainerId::new("c-fd-ok").unwrap();
        rt.create_container(
            make_spec("c-fd-ok", fd_hp),
            vec![open_hp(&outside)],
            API_VERSION_V3,
        )
        .unwrap();
        assert!(rt.pending_mount_fds.contains_key(&ok_id));

        // 7. hostPath through a symlink resolved by kubelet: ACCEPTED, identity = target inode.
        let sym_id = ContainerId::new("c-fd-sym").unwrap();
        let sym_fd = open_hp(&sym_link);
        let sym_st = rustix::fs::fstat(sym_fd.as_fd()).unwrap();
        assert_eq!((sym_st.st_dev, sym_st.st_ino), stat_id(&real_target));
        let sym_m = MountSpec {
            source_root: sym_link.to_string_lossy().into_owned(),
            container_path: "/mnt-sym".into(),
            root_identity: Some((sym_st.st_dev, sym_st.st_ino)),
            host_path: true,
            source_fd: true,
            ..MountSpec::default()
        };
        rt.create_container(make_spec("c-fd-sym", sym_m), vec![sym_fd], API_VERSION_V3)
            .unwrap();
        assert!(rt.pending_mount_fds.contains_key(&sym_id));

        // 8. Simulate rt restart losing pending_mount_fds: StartContainer fails closed.
        rt.pending_mount_fds.remove(&ok_id);
        let (code, msg) = rt.start_container(ok_id).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert!(msg.contains("recreate container"), "{msg}");

        // 9. RemoveContainer drops pending_mount_fds cleanly.
        rt.remove_container(&sym_id).unwrap();
        assert!(!rt.pending_mount_fds.contains_key(&sym_id));

        drop(std::fs::remove_dir_all(&dir));
    }

    /// Pod-delete teardown regression: every pinned `hostPath` source fd
    /// handed to `rt` over `SCM_RIGHTS` (`pending_mount_fds`) is closed before
    /// sandbox / pod teardown (`finish_stop_sandbox` and `remove_sandbox`),
    /// leaving zero `/proc/self/fd` references to the `hostPath` mount.
    #[test]
    fn pod_delete_closes_all_pinned_host_path_fds_before_teardown() {
        use crate::api::{API_VERSION_V3, MountSpec};
        use std::os::unix::fs::MetadataExt as _;

        let (mut rt, _peer, dir) = crate::rt::testkit::rt("hp-pod-del-fd");
        let vroot = dir.join("pods");
        let host_vol = dir.join("host-vol");
        let rootfs = dir.join("rootfs");
        for d in [&vroot, &host_vol, &rootfs] {
            std::fs::create_dir_all(d).unwrap();
        }
        let canon_vol = std::fs::canonicalize(&host_vol).unwrap();
        let meta = std::fs::metadata(&canon_vol).unwrap();
        let vol_id = (meta.dev(), meta.ino());
        let open_hp = || {
            rustix::fs::openat2(
                rustix::fs::CWD,
                &canon_vol,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
                rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )
            .unwrap()
        };
        let count_open_to_vol = || -> usize {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| {
                    std::fs::read_link(e.path()).ok().as_deref() == Some(canon_vol.as_path())
                })
                .count()
        };
        let mk_spec = |pod: &PodUid, cid: &str| ContainerSpec {
            id: Some(ContainerId::new(cid).unwrap()),
            pod_uid: Some(pod.clone()),
            name: cid.into(),
            argv: vec!["/bin/true".into()],
            rootfs: rootfs.to_string_lossy().into_owned(),
            mounts: vec![MountSpec {
                source_root: canon_vol.to_string_lossy().into_owned(),
                container_path: "/host".into(),
                root_identity: Some(vol_id),
                host_path: true,
                source_fd: true,
                ..MountSpec::default()
            }],
            ..ContainerSpec::default()
        };

        let add_sb = |rt: &mut crate::rt::Rt, pod: &PodUid| {
            rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
                pod_uid: pod.clone(),
                name: "n".into(),
                namespace: "ns".into(),
                hostname: "h".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            })))
            .unwrap();
        };

        rt.cfg.isolation = Isolation::Full;
        rt.cfg.volume_root = Some(vroot);
        assert_eq!(count_open_to_vol(), 0, "baseline: no open fd to host_vol");

        // 1. StopSandbox (`finish_stop_sandbox`) closes pending hostPath fds
        //    before unpinning / teardown, even for never-started containers.
        let pod1 = PodUid::new("p-del-stop").unwrap();
        add_sb(&mut rt, &pod1);
        rt.create_container(mk_spec(&pod1, "c-stop-1"), vec![open_hp()], API_VERSION_V3)
            .unwrap();
        assert_eq!(rt.pending_mount_fds.len(), 1);
        assert_eq!(count_open_to_vol(), 1, "rt holds pinned hostPath fd");
        rt.finish_stop_sandbox(&pod1).unwrap();
        assert!(rt.pending_mount_fds.is_empty(), "closed on stop_sandbox");
        assert_eq!(count_open_to_vol(), 0, "no pinned fd remains after stop");
        rt.remove_sandbox(&pod1).unwrap();

        // 2. Direct pod delete (`remove_sandbox`) closes pending hostPath fds
        //    for every container in the pod and completes teardown cleanly.
        let pod2 = PodUid::new("p-del-rm").unwrap();
        add_sb(&mut rt, &pod2);
        rt.create_container(mk_spec(&pod2, "c-rm-1"), vec![open_hp()], API_VERSION_V3)
            .unwrap();
        rt.create_container(mk_spec(&pod2, "c-rm-2"), vec![open_hp()], API_VERSION_V3)
            .unwrap();
        assert_eq!(count_open_to_vol(), 2, "two pinned hostPath fds open");
        rt.remove_sandbox(&pod2).unwrap();
        assert!(rt.pending_mount_fds.is_empty(), "all pending fds cleared");
        assert_eq!(count_open_to_vol(), 0, "zero pinned fds after pod delete");

        drop(std::fs::remove_dir_all(&dir));
    }

    /// F-293: a container whose journal record this rt could not fully read
    /// is never started or exec'd; such a sandbox is `NotReady` and takes no
    /// new containers. Readable neighbours are unaffected.
    #[test]
    fn unreadable_journal_objects_are_never_run() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("f293");
        let sandbox = |p: &PodUid| SandboxSpec {
            pod_uid: p.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        let ctr = |id: ContainerId, p: &PodUid| ContainerSpec {
            id: Some(id),
            pod_uid: Some(p.clone()),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        };
        let (bad_pod, ok_pod) = (PodUid::new("bad").unwrap(), PodUid::new("ok").unwrap());
        let (bad, ok) = (
            ContainerId::new("bad").unwrap(),
            ContainerId::new("ok").unwrap(),
        );
        for p in [&bad_pod, &ok_pod] {
            rt.append(EventKind::SandboxCreated(Box::new(sandbox(p))))
                .unwrap();
        }
        rt.append(EventKind::ContainerCreated(Box::new(ctr(bad, &ok_pod))))
            .unwrap();
        let st = rt.journal.state_mut_for_test();
        st.unreadable_containers.insert(bad, "container ext tag");
        st.unreadable_sandboxes
            .insert(bad_pod.clone(), "sandbox flags");

        let (code, msg) = rt.start_container(bad).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(
            msg.contains("unreadable") && msg.contains("container ext tag"),
            "{msg}"
        );
        let (code, msg) = rt.exec(bad, vec!["/bin/true".into()], false).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(msg.contains("unreadable"), "{msg}");

        let state = |rt: &Rt, p: &PodUid| {
            rt.sandbox_statuses(false)
                .expect("statuses")
                .iter()
                .find(|s| &s.spec.pod_uid == p)
                .map(|s| s.state)
                .unwrap()
        };
        assert_eq!(state(&rt, &bad_pod), SandboxState::NotReady);
        assert_eq!(state(&rt, &ok_pod), SandboxState::Ready);
        let (code, msg) = rt
            .create_container(
                ctr(ContainerId::new("new").unwrap(), &bad_pod),
                Vec::new(),
                api::API_VERSION_V3,
            )
            .unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(
            msg.contains("unreadable") && msg.contains("sandbox flags"),
            "{msg}"
        );
        rt.create_container(ctr(ok, &ok_pod), Vec::new(), api::API_VERSION_V3)
            .unwrap();
        assert!(rt.journal.state().containers.contains_key(&ok));
        drop(std::fs::remove_dir_all(&dir));
    }

    use std::os::fd::AsFd as _;

    /// F-340 fixture: a `full`-isolation rt whose journal holds sandbox `pod`
    /// with one Running container (pid long gone) and whose sandbox
    /// directory keeps plain pin FILES — what a persistent run dir looks like
    /// after a reboot (the nsfs bind mounts died with the old boot).
    fn f340_rebooted_rt(tag: &str) -> (Rt, OwnedFd, std::path::PathBuf, PodUid, ContainerId) {
        f340_rebooted_rt_with(tag, false)
    }

    /// [`f340_rebooted_rt`] whose sandbox shares one PID namespace (`share_pid`).
    fn f340_rebooted_rt_with(
        tag: &str,
        share_pid: bool,
    ) -> (Rt, OwnedFd, std::path::PathBuf, PodUid, ContainerId) {
        let (mut rt, peer, dir) = crate::rt::testkit::rt(tag);
        let pod = PodUid::new("rb-pod").unwrap();
        let id = ContainerId::new("rb-c").unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })))
        .unwrap();
        rt.append(EventKind::ContainerCreated(Box::new(ContainerSpec {
            id: Some(id),
            pod_uid: Some(pod.clone()),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        })))
        .unwrap();
        rt.append(EventKind::ContainerStarted { id, pid: 999_999 })
            .unwrap();
        let sb = rt.sandbox_path(&pod).unwrap();
        std::fs::create_dir_all(&sb).unwrap();
        for (ns, _) in launch::SANDBOX_NAMESPACES {
            std::fs::write(sb.join(ns), b"").unwrap();
        }
        rt.cfg.isolation = Isolation::Full;
        (rt, peer, dir, pod, id)
    }

    fn f340_run_fd(dir: &std::path::Path) -> OwnedFd {
        rustix::fs::open(
            dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap()
    }

    fn f340_state(rt: &Rt, pod: &PodUid) -> SandboxState {
        rt.sandbox_statuses(false)
            .expect("statuses")
            .iter()
            .find(|s| &s.spec.pod_uid == pod)
            .map(|s| s.state)
            .unwrap()
    }

    const F340_OLD_BOOT: &str = "11111111-2222-4333-8444-555555555555";
    const F340_NEW_BOOT: &str = "66666666-7777-4888-9999-aaaaaaaaaaaa";

    /// F-340 layer (a), persistent run dir: the journal's boot mark names
    /// the old boot and the fresh anchor replays nothing. Recovery journals
    /// the container lost (137 `ContainerStatusUnknown`) and the sandbox
    /// stopped, releases its stale pin files, reports it `NotReady`, refuses
    /// new starts in it, lets the kubelet remove it (so it re-creates the
    /// pod's sandbox) and records the new boot durably; a second recovery
    /// in the same boot retires nothing.
    #[test]
    fn f340_journal_from_another_boot_retires_sandboxes() {
        use crate::api::{ContainerState as S, ExitReason};
        let (mut rt, peer, dir, pod, id) = f340_rebooted_rt("f340-boot");
        crate::bootmark::record(rt.journal.dir_fd(), F340_OLD_BOOT).unwrap();
        crate::wire::send(&peer, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let run_fd = f340_run_fd(&dir);
        rt.recover_in_boot(run_fd.as_fd(), Ok(F340_NEW_BOOT))
            .unwrap();
        let st = rt.journal.state();
        let c = &st.containers[&id];
        assert_eq!(c.state, S::Exited);
        let exit = c.exit.unwrap();
        assert_eq!((exit.code, exit.reason), (137, ExitReason::Unknown));
        assert!(st.sandboxes[&pod].stopped, "journaled stopped");
        let sb = rt.sandbox_path(&pod).unwrap();
        for (ns, _) in launch::SANDBOX_NAMESPACES {
            assert!(!sb.join(ns).exists(), "stale pin {ns} released");
        }
        assert_eq!(f340_state(&rt, &pod), SandboxState::NotReady);
        let (code, msg) = rt.start_container(id).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        let fresh = ContainerSpec {
            id: ContainerId::new("rb-c2"),
            pod_uid: Some(pod.clone()),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        };
        if rt
            .create_container(fresh, Vec::new(), api::API_VERSION_V3)
            .is_ok()
        {
            let (code, msg) = rt
                .start_container(ContainerId::new("rb-c2").unwrap())
                .unwrap_err();
            assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
            assert!(msg.contains("sandbox missing or stopped"), "{msg}");
        }
        assert_eq!(
            crate::bootmark::check(rt.journal.dir_fd(), Ok(F340_NEW_BOOT)),
            crate::bootmark::BootCheck::Same
        );
        // The kubelet's StopPodSandbox (idempotent) + RemovePodSandbox.
        rt.finish_stop_sandbox(&pod).unwrap();
        rt.remove_sandbox(&pod).unwrap();
        assert!(!rt.journal.state().sandboxes.contains_key(&pod));
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// F-340 layer (b): the same pin files in the SAME boot (no boot rule,
    /// e.g. a pin unmounted by hand, or a journal from a binary older than
    /// the boot mark). The sandbox is not journaled stopped, but it is
    /// `NotReady` and a start in it fails closed naming the dead pin; once
    /// the kubelet stops and removes it, nothing is left.
    #[test]
    fn f340_dead_pins_are_not_ready_within_a_boot() {
        let (mut rt, peer, dir, pod, id) = f340_rebooted_rt("f340-pins");
        crate::bootmark::record(rt.journal.dir_fd(), F340_NEW_BOOT).unwrap();
        crate::wire::send(&peer, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let run_fd = f340_run_fd(&dir);
        rt.recover_in_boot(run_fd.as_fd(), Ok(F340_NEW_BOOT))
            .unwrap();
        assert!(
            !rt.journal.state().sandboxes[&pod].stopped,
            "same boot: not retired"
        );
        assert!(rt.sandbox_dirs.contains_key(&pod), "retained");
        assert_eq!(f340_state(&rt, &pod), SandboxState::NotReady);
        let fresh = ContainerId::new("rb-c2").unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(fresh),
                pod_uid: Some(pod.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION_V3,
        )
        .unwrap();
        // No pod cgroup parent in the fixture: pin the check, not the launch.
        std::fs::create_dir_all(&rt.cfg.cgroup_parent).unwrap();
        let (code, msg) = rt.start_container(fresh).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(
            msg.contains("sandbox namespaces lost") && msg.contains("not a live namespace pin"),
            "{msg}"
        );
        assert!(rt.live(&fresh).is_none(), "nothing launched");
        // Unrecorded mark (older binary's journal): per-pin rule alone.
        std::fs::remove_file(dir.join("journal").join(crate::bootmark::BOOT_FILE)).unwrap();
        assert_eq!(
            crate::bootmark::check(rt.journal.dir_fd(), Ok(F340_NEW_BOOT)),
            crate::bootmark::BootCheck::Unrecorded
        );
        assert_eq!(f340_state(&rt, &pod), SandboxState::NotReady);
        let _ = id;
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// F340-5 (audit2): a pin check that fails for another reason than a
    /// dead pin (here `EACCES`; in the field `EMFILE`, `ENOMEM`, …) proves
    /// nothing about the sandbox: the list is a retryable `Unavailable`
    /// error — never a `NotReady` that would get a possibly healthy sandbox
    /// torn down — the sandbox stays journaled live, and a start in it fails
    /// closed (retryable). Once the check can be made again the definite
    /// verdict returns (plain-file pins: dead, `NotReady`).
    #[test]
    fn f340_inconclusive_pin_check_is_retryable_never_not_ready() {
        use std::os::unix::fs::PermissionsExt as _;
        let (mut rt, peer, dir, pod, _id) = f340_rebooted_rt("f340-eacces");
        crate::bootmark::record(rt.journal.dir_fd(), F340_NEW_BOOT).unwrap();
        crate::wire::send(&peer, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let run_fd = f340_run_fd(&dir);
        rt.recover_in_boot(run_fd.as_fd(), Ok(F340_NEW_BOOT))
            .unwrap();
        let sb = rt.sandbox_path(&pod).unwrap();
        let chmod = |mode: u32| {
            for (ns, _) in launch::SANDBOX_NAMESPACES {
                std::fs::set_permissions(sb.join(ns), std::fs::Permissions::from_mode(mode))
                    .unwrap();
            }
        };
        chmod(0);
        if std::fs::File::open(sb.join("net")).is_ok() {
            eprintln!("skipped: this user reads mode-000 files (root): no EACCES to inject");
            chmod(0o644);
            return;
        }
        let (code, msg) = rt.sandbox_statuses(false).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable, "{msg}");
        assert!(msg.contains("could not be verified"), "{msg}");
        assert!(!rt.journal.state().sandboxes[&pod].stopped, "not retired");
        let fresh = ContainerId::new("rb-c3").unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(fresh),
                pod_uid: Some(pod.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION_V3,
        )
        .unwrap();
        std::fs::create_dir_all(&rt.cfg.cgroup_parent).unwrap();
        let (code, msg) = rt.start_container(fresh).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable, "{msg}");
        assert!(msg.contains("could not be verified"), "{msg}");
        assert!(rt.live(&fresh).is_none(), "nothing launched");
        chmod(0o644);
        assert_eq!(f340_state(&rt, &pod), SandboxState::NotReady);
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Sets the mode of `path` (tests inject `EACCES` with `0`); `false`
    /// when this user reads it anyway (root): nothing to inject.
    fn f340_chmod(path: &std::path::Path, mode: u32) -> bool {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        mode != 0 || std::fs::read_dir(path).is_err()
    }

    fn f340_scoped_state(rt: &Rt, pod: &PodUid) -> Option<SandboxState> {
        rt.sandbox_statuses(true)
            .expect("scoped list")
            .iter()
            .find(|s| &s.spec.pod_uid == pod)
            .map(|s| s.state)
    }

    /// F340-R2-9 (retained directory): a sandbox directory that cannot be
    /// opened at recovery for another reason than its absence (`EACCES`;
    /// in the field `EMFILE`, …) is unknown — a retryable list error, never
    /// a lost (`NotReady`) sandbox — and is reopened once it can be.
    #[test]
    fn f340_r2_9_an_unopenable_sandbox_directory_is_unknown_never_lost() {
        let (mut rt, peer, dir, pod, _id) = f340_rebooted_rt("f340-r29-dir");
        crate::bootmark::record(rt.journal.dir_fd(), F340_NEW_BOOT).unwrap();
        crate::wire::send(&peer, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let sb = rt.sandbox_path(&pod).unwrap();
        if !f340_chmod(&sb, 0o000) {
            eprintln!("skipped: this user reads mode-000 directories (root)");
            f340_chmod(&sb, 0o755);
            return;
        }
        let run_fd = f340_run_fd(&dir);
        rt.recover_in_boot(run_fd.as_fd(), Ok(F340_NEW_BOOT))
            .unwrap();
        let r = rt.sandbox_statuses(false);
        assert!(
            matches!(&r, Err((ErrorCode::Unavailable, m)) if m.contains("could not be verified")),
            "an unopenable sandbox directory was reported {r:?}"
        );
        assert_eq!(f340_scoped_state(&rt, &pod), Some(SandboxState::Unknown));
        assert!(!rt.journal.state().sandboxes[&pod].stopped, "not retired");
        f340_chmod(&sb, 0o755);
        rt.retry_sandbox_dirs();
        assert!(rt.sandbox_dirs.contains_key(&pod), "reopened");
        assert_eq!(
            f340_state(&rt, &pod),
            SandboxState::NotReady,
            "dead pin files"
        );
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// F340-R2-9 (shared PID namespace): a `shareProcessNamespace` sandbox
    /// whose PID namespace cannot be checked (`EACCES` opening its retained
    /// directory) is unknown, never `NotReady`; the definite verdict returns
    /// once it can be checked.
    #[test]
    fn f340_r2_9_an_unverifiable_shared_pid_namespace_is_unknown() {
        let (mut rt, peer, dir, pod, _id) = f340_rebooted_rt_with("f340-r29-pid", true);
        crate::bootmark::record(rt.journal.dir_fd(), F340_NEW_BOOT).unwrap();
        crate::wire::send(&peer, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let run_fd = f340_run_fd(&dir);
        rt.recover_in_boot(run_fd.as_fd(), Ok(F340_NEW_BOOT))
            .unwrap();
        assert!(rt.sandbox_dirs.contains_key(&pod), "retained");
        let sb = rt.sandbox_path(&pod).unwrap();
        if !f340_chmod(&sb, 0o000) {
            eprintln!("skipped: this user reads mode-000 directories (root)");
            f340_chmod(&sb, 0o755);
            return;
        }
        let r = rt.sandbox_statuses(false);
        assert!(
            matches!(&r, Err((ErrorCode::Unavailable, _))),
            "an unverifiable shared PID namespace was reported {r:?}"
        );
        assert_eq!(f340_scoped_state(&rt, &pod), Some(SandboxState::Unknown));
        f340_chmod(&sb, 0o755);
        assert_eq!(f340_state(&rt, &pod), SandboxState::NotReady, "no reaper");
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// F340-R3-9: a `shareProcessNamespace` sandbox whose retained directory
    /// is still pending (it could not be opened at recovery for another
    /// reason than its absence) is unknown: its shared PID namespace check
    /// cannot be made, so it never turns `NotReady` (a teardown of what may
    /// be a healthy sandbox); the definite verdict returns once the
    /// directory is reopened.
    #[test]
    fn f340_r3_9_a_pending_directory_keeps_a_shared_pid_sandbox_unknown() {
        let (mut rt, peer, dir, pod, _id) = f340_rebooted_rt_with("f340-r39", true);
        crate::bootmark::record(rt.journal.dir_fd(), F340_NEW_BOOT).unwrap();
        crate::wire::send(&peer, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let sb = rt.sandbox_path(&pod).unwrap();
        if !f340_chmod(&sb, 0o000) {
            eprintln!("skipped: this user reads mode-000 directories (root)");
            f340_chmod(&sb, 0o755);
            return;
        }
        let run_fd = f340_run_fd(&dir);
        rt.recover_in_boot(run_fd.as_fd(), Ok(F340_NEW_BOOT))
            .unwrap();
        assert!(rt.sandbox_dirs_pending.contains_key(&pod), "pending");
        for _relist in 0..2 {
            let r = rt.sandbox_statuses(false);
            assert!(
                matches!(&r, Err((ErrorCode::Unavailable, m)) if m.contains("could not be verified")),
                "a pending shared-PID sandbox was reported {r:?}"
            );
            assert_eq!(f340_scoped_state(&rt, &pod), Some(SandboxState::Unknown));
        }
        assert!(!rt.journal.state().sandboxes[&pod].stopped, "not retired");
        f340_chmod(&sb, 0o755);
        rt.retry_sandbox_dirs();
        assert!(rt.sandbox_dirs.contains_key(&pod), "reopened");
        assert_eq!(f340_state(&rt, &pod), SandboxState::NotReady, "no reaper");
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// F340-R2-10: one sandbox whose state cannot be established never
    /// fails the scoped list (`ListSandboxesV3`): it is listed `Unknown`
    /// (never omitted) and every other sandbox keeps its own verdict.
    #[test]
    fn f340_r2_10_one_unverifiable_sandbox_never_hides_the_others() {
        let (mut rt, peer, dir, pod, _id) = f340_rebooted_rt("f340-r210");
        let other = PodUid::new("rb-pod-b").unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
            pod_uid: other.clone(),
            name: "b".into(),
            namespace: "ns".into(),
            hostname: "b".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })))
        .unwrap();
        let sb_other = rt.sandbox_path(&other).unwrap();
        std::fs::create_dir_all(&sb_other).unwrap();
        for (ns, _) in launch::SANDBOX_NAMESPACES {
            std::fs::write(sb_other.join(ns), b"").unwrap();
        }
        crate::bootmark::record(rt.journal.dir_fd(), F340_NEW_BOOT).unwrap();
        crate::wire::send(&peer, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let run_fd = f340_run_fd(&dir);
        rt.recover_in_boot(run_fd.as_fd(), Ok(F340_NEW_BOOT))
            .unwrap();
        let sb = rt.sandbox_path(&pod).unwrap();
        if !f340_chmod(&sb, 0o000) {
            eprintln!("skipped: this user reads mode-000 directories (root)");
            f340_chmod(&sb, 0o755);
            return;
        }
        assert_eq!(
            rt.sandbox_for_pod(&pod).unwrap_err().0,
            ErrorCode::Unavailable
        );
        assert_eq!(
            rt.sandbox_for_pod(&other).unwrap().unwrap().state,
            SandboxState::NotReady
        );
        assert!(
            rt.sandbox_for_pod(&PodUid::new("not-recorded").unwrap())
                .unwrap()
                .is_none()
        );
        let list = rt.sandbox_statuses(true);
        assert!(
            list.is_ok(),
            "one unverifiable sandbox failed the whole list: {list:?}"
        );
        assert_eq!(f340_scoped_state(&rt, &pod), Some(SandboxState::Unknown));
        assert_eq!(f340_scoped_state(&rt, &other), Some(SandboxState::NotReady));
        assert!(rt.capability_bits() & api::CAP_SANDBOX_UNKNOWN != 0);
        f340_chmod(&sb, 0o755);
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// F-340, default layout (run dir on tmpfs): after a reboot the run dir
    /// is fresh — an empty journal, no sandboxes, no mark. Recovery records
    /// this boot's mark and reports nothing; the kubelet sees no sandbox for
    /// its pods and creates new ones.
    #[test]
    fn f340_fresh_run_dir_records_the_boot() {
        let (mut rt, peer, dir) = crate::rt::testkit::rt("f340-fresh");
        rt.cfg.isolation = Isolation::Full;
        assert_eq!(
            crate::bootmark::check(rt.journal.dir_fd(), Ok(F340_NEW_BOOT)),
            crate::bootmark::BootCheck::Unrecorded
        );
        crate::wire::send(&peer, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let run_fd = f340_run_fd(&dir);
        rt.recover_in_boot(run_fd.as_fd(), Ok(F340_NEW_BOOT))
            .unwrap();
        assert!(rt.sandbox_statuses(false).expect("statuses").is_empty());
        assert_eq!(
            crate::bootmark::check(rt.journal.dir_fd(), Ok(F340_NEW_BOOT)),
            crate::bootmark::BootCheck::Same
        );
        // An unreadable boot id never records (nor applies) anything.
        let (mut rt2, peer2, dir2) = crate::rt::testkit::rt("f340-noboot");
        crate::wire::send(&peer2, &crate::wire::Msg::bare(crate::wire::Op::End), &[]).unwrap();
        let run_fd2 = f340_run_fd(&dir2);
        rt2.recover_in_boot(run_fd2.as_fd(), Err("unreadable"))
            .unwrap();
        assert_eq!(
            crate::bootmark::check(rt2.journal.dir_fd(), Ok(F340_NEW_BOOT)),
            crate::bootmark::BootCheck::Unrecorded
        );
        drop((rt, rt2));
        drop(std::fs::remove_dir_all(&dir));
        drop(std::fs::remove_dir_all(&dir2));
    }

    fn legacy_snapshot_frames(
        version: u8,
        req_id: u32,
        v2: bool,
        sb: &[SandboxStatus],
        cs: &[ContainerStatus],
        head_seq: u64,
    ) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        if v2 {
            chunk_frames_version(
                version,
                req_id,
                sb,
                &|sandboxes, _| Response::SnapshotChunkV2 {
                    sandboxes,
                    containers: Vec::new(),
                },
                &mut frames,
            );
            if !cs.is_empty() {
                chunk_frames_version(
                    version,
                    req_id,
                    cs,
                    &|containers, _| Response::SnapshotChunkV2 {
                        sandboxes: Vec::new(),
                        containers,
                    },
                    &mut frames,
                );
            }
        } else {
            chunk_frames_version(
                version,
                req_id,
                sb,
                &|sandboxes, _| Response::SnapshotChunk {
                    sandboxes,
                    containers: Vec::new(),
                },
                &mut frames,
            );
            if !cs.is_empty() {
                chunk_frames_version(
                    version,
                    req_id,
                    cs,
                    &|containers, _| Response::SnapshotChunk {
                        sandboxes: Vec::new(),
                        containers,
                    },
                    &mut frames,
                );
            }
        }
        let mut end = Vec::new();
        api::encode_frame_version(
            &mut end,
            version,
            &Frame::Response {
                req_id,
                resp: Response::SnapshotEnd { head_seq },
            },
        );
        frames.push(end);
        frames
    }

    fn test_sandbox_status(i: usize, name_len: usize) -> SandboxStatus {
        SandboxStatus {
            spec: SandboxSpec {
                pod_uid: PodUid::new(&format!("pod-{i}")).unwrap(),
                name: format!("sb-{i}-{}", "s".repeat(name_len)),
                namespace: "default".into(),
                hostname: format!("host-{i}"),
                share_pid: false,
                host_network: i.is_multiple_of(2),
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            },
            state: if i.is_multiple_of(3) {
                SandboxState::NotReady
            } else {
                SandboxState::Ready
            },
            created_ns: u64::try_from(i).unwrap() + 1,
        }
    }

    fn test_container_status(i: usize, name_len: usize, log_len: usize) -> ContainerStatus {
        ContainerStatus {
            id: ContainerId::new(&format!("ctr-{i}")).unwrap(),
            pod_uid: PodUid::new(&format!("pod-{}", i % 16)).unwrap(),
            name: format!("c-{i}-{}", "n".repeat(name_len)),
            state: ContainerState::Running,
            pid: i32::try_from(1000 + i).unwrap(),
            created_ns: u64::try_from(i).unwrap() + 10,
            started_ns: u64::try_from(i).unwrap() + 20,
            exit: None,
            log_path: format!("/var/log/pods/p/{i}/{}", "l".repeat(log_len)),
            log_incomplete: i.is_multiple_of(5),
            logs_drained: Some(false),
        }
    }

    #[test]
    fn snapshot_streaming_matches_legacy_frames() {
        let sb_multi: Vec<SandboxStatus> = (0..150).map(|i| test_sandbox_status(i, 1200)).collect();
        let cs_multi: Vec<ContainerStatus> = (0..150)
            .map(|i| test_container_status(i, 600, 600))
            .collect();
        let sb_large = vec![
            test_sandbox_status(0, 30_000),
            test_sandbox_status(1, 30_000),
            test_sandbox_status(2, 30_000),
            test_sandbox_status(3, 30_000),
            test_sandbox_status(4, 30_000),
        ];
        let cs_large = vec![
            test_container_status(0, 28_000, 28_000),
            test_container_status(1, 28_000, 28_000),
            test_container_status(2, 28_000, 28_000),
        ];

        let cases: [(&str, &[SandboxStatus], &[ContainerStatus]); 5] = [
            ("empty", &[], &[]),
            ("sandboxes-only", &sb_multi[..5], &[]),
            ("containers-only", &[], &cs_multi[..5]),
            ("multi-chunk", &sb_multi, &cs_multi),
            ("large-rows", &sb_large, &cs_large),
        ];

        for version in [
            api::API_VERSION_V1,
            api::API_VERSION_V2,
            api::API_VERSION_V3,
        ] {
            for v2 in [false, true] {
                for (label, sb, cs) in cases {
                    let req_id = 42;
                    let head_seq = 9876;
                    let want = legacy_snapshot_frames(version, req_id, v2, sb, cs, head_seq);
                    let mut got = Vec::new();
                    let mut scratch = Vec::new();
                    let ok = stream_snapshot_frames(
                        SnapshotStream {
                            version,
                            req_id,
                            v2,
                            head_seq,
                        },
                        sb,
                        cs,
                        &mut scratch,
                        |frame| {
                            got.push(frame.to_vec());
                            true
                        },
                    );
                    assert!(ok, "{label} v{version} v2={v2}");
                    assert_eq!(got, want, "{label} v{version} v2={v2}");
                    assert!(
                        got.iter().all(|f| f.len() <= api::MAX_FRAME),
                        "{label} v{version} v2={v2}"
                    );
                    assert!(
                        scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT,
                        "{label} v{version} v2={v2}: oversized scratch capacity not released ({})",
                        scratch.capacity()
                    );
                }
            }
        }
    }

    #[test]
    fn snapshot_streaming_encoder_scratch_stays_bounded() {
        let sb: Vec<SandboxStatus> = (0..320).map(|i| test_sandbox_status(i, 2000)).collect();
        let mut scratch = Vec::new();
        let mut total_bytes = 0usize;
        let mut chunks = 0usize;
        let mut max_cap = 0usize;
        let mk_sb = |sandboxes: Vec<SandboxStatus>, _| Response::SnapshotChunkV2 {
            sandboxes,
            containers: Vec::new(),
        };
        let ok = stream_chunk_frames_version(
            api::API_VERSION_V3,
            11,
            &sb,
            &mk_sb,
            &mut scratch,
            |buf| {
                chunks += 1;
                total_bytes += buf.len();
                max_cap = max_cap.max(buf.capacity());
                true
            },
        );
        assert!(ok);
        assert!(chunks >= 6, "expected multiple chunks, got {chunks}");
        assert!(
            total_bytes > 600 * 1024,
            "expected >600 KiB total encoded snapshot, got {total_bytes}"
        );
        assert!(
            max_cap < total_bytes / 2,
            "encoder scratch grew to {max_cap} B vs {total_bytes} B total"
        );
        crate::rt::reset_scratch(&mut scratch);
        assert!(scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT);
    }

    #[test]
    fn snapshot_streaming_draining_connection_has_bounded_encoder_memory() {
        use crate::server::Conn;
        use std::sync::mpsc;

        let (mut rt, _anchor, dir) = crate::rt::testkit::rt("snap-stream");
        for i in 0..160 {
            let pod = PodUid::new(&format!("p-{i}")).unwrap();
            let sb_spec = SandboxSpec {
                pod_uid: pod.clone(),
                name: format!("sb-{i}-{}", "a".repeat(2000)),
                namespace: "default".into(),
                hostname: format!("h-{i}"),
                share_pid: false,
                host_network: true,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            };
            rt.append(EventKind::SandboxCreated(Box::new(sb_spec)))
                .unwrap();
            let c_spec = ContainerSpec {
                id: Some(ContainerId::new(&format!("c-{i}")).unwrap()),
                pod_uid: Some(pod),
                name: format!("ctr-{i}-{}", "b".repeat(2000)),
                argv: vec!["/bin/true".into()],
                log_path: format!("/var/log/pods/p-{i}/c-{i}/{}", "c".repeat(2000)),
                ..ContainerSpec::default()
            };
            rt.append(EventKind::ContainerCreated(Box::new(c_spec)))
                .unwrap();
        }
        let want_sb = rt.sandbox_statuses(false).unwrap();
        let want_cs = rt.container_statuses(None);
        let head_seq = rt.journal.head_seq();
        let want_frames =
            legacy_snapshot_frames(api::API_VERSION_V3, 77, true, &want_sb, &want_cs, head_seq);
        let total_wire: usize = want_frames.iter().map(Vec::len).sum();
        assert!(
            want_frames.len() >= 10 && total_wire > 900 * 1024,
            "expected multi-chunk snapshot >900 KiB, got {} frames / {} B",
            want_frames.len(),
            total_wire
        );

        let (ours, peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        crate::util::set_nonblocking(&ours).unwrap();
        let mut conn = Conn::new(ours, (0, 1));
        conn.proto = api::API_VERSION_V3;
        let conn_idx = rt.conns.insert(conn).unwrap();

        let (tx, rx) = mpsc::sync_channel(1);
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = Vec::new();
            while let Ok(Some((n, _fds))) = crate::transport::recv_frame(&peer, &mut buf) {
                let raw = buf.get(..n).unwrap_or_default().to_vec();
                let done = matches!(
                    api::decode_frame_version(&raw),
                    Ok((
                        _,
                        Frame::Response {
                            resp: Response::SnapshotEnd { .. },
                            ..
                        }
                    ))
                );
                got.push(raw);
                if done {
                    break;
                }
            }
            drop(tx.send(got));
        });

        rt.snapshot(conn_idx, 77, true);
        assert!(
            rt.scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT,
            "rt.scratch kept oversized capacity: {}",
            rt.scratch.capacity()
        );
        // Drain any frames that briefly hit WouldBlock while the reader thread ran.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while rt.conns.get(conn_idx).is_some_and(|c| c.queued() > 0) {
            assert!(
                std::time::Instant::now() < deadline,
                "draining connection did not flush in time"
            );
            let flow = rt.conns.get_mut(conn_idx).unwrap().flush();
            rt.after_flow(conn_idx, flow);
            std::thread::yield_now();
        }
        assert!(
            rt.conns.get(conn_idx).is_some_and(|c| c.queued() == 0),
            "connection should remain open and drained"
        );
        let got_frames = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("reader did not finish");
        reader.join().unwrap();
        assert_eq!(got_frames, want_frames);

        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn snapshot_streaming_stops_on_disconnect_and_releases_scratch() {
        use crate::server::Conn;

        // 1. Mid-stream disconnect stops encoding immediately without SnapshotEnd.
        let sb: Vec<SandboxStatus> = (0..200).map(|i| test_sandbox_status(i, 1500)).collect();
        let cs: Vec<ContainerStatus> = (0..100)
            .map(|i| test_container_status(i, 1000, 1000))
            .collect();
        let mut scratch = Vec::new();
        let mut emitted = 0usize;
        let ok = stream_snapshot_frames(
            SnapshotStream {
                version: api::API_VERSION_V2,
                req_id: 9,
                v2: true,
                head_seq: 55,
            },
            &sb,
            &cs,
            &mut scratch,
            |_| {
                emitted += 1;
                emitted < 2
            },
        );
        assert!(!ok);
        assert_eq!(emitted, 2, "must stop immediately after emit returns false");
        assert!(
            scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT,
            "oversized scratch must be released on disconnect ({})",
            scratch.capacity()
        );

        // 2. Real `Rt::snapshot` against a closed peer drops the connection and
        //    releases oversized scratch capacity.
        let (mut rt, _anchor, dir) = crate::rt::testkit::rt("snap-disc");
        for i in 0..80 {
            let pod = PodUid::new(&format!("d-{i}")).unwrap();
            let sb_spec = SandboxSpec {
                pod_uid: pod,
                name: format!("sb-{i}-{}", "x".repeat(2000)),
                namespace: "default".into(),
                hostname: format!("h-{i}"),
                share_pid: false,
                host_network: true,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            };
            rt.append(EventKind::SandboxCreated(Box::new(sb_spec)))
                .unwrap();
        }
        let (ours, peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        drop(peer);
        let conn_idx = rt.conns.insert(Conn::new(ours, (0, 1))).unwrap();
        rt.snapshot(conn_idx, 12, false);
        assert!(
            rt.conns.get(conn_idx).is_none(),
            "disconnected connection must be dropped"
        );
        assert!(rt.scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT);

        // 3. Backpressure over-budget (`MAX_OUT_BYTES`) on a stalled peer drops
        //    the connection mid-snapshot and releases oversized scratch.
        for i in 80..420 {
            let pod = PodUid::new(&format!("d-{i}")).unwrap();
            let sb_spec = SandboxSpec {
                pod_uid: pod,
                name: format!("sb-{i}-{}", "y".repeat(28_000)),
                namespace: "default".into(),
                hostname: format!("h-{i}"),
                share_pid: false,
                host_network: true,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            };
            rt.append(EventKind::SandboxCreated(Box::new(sb_spec)))
                .unwrap();
        }
        let (ours2, _stalled_peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let conn_idx2 = rt.conns.insert(Conn::new(ours2, (0, 1))).unwrap();
        rt.snapshot(conn_idx2, 13, true);
        assert!(
            rt.conns.get(conn_idx2).is_none(),
            "stalled connection exceeding MAX_OUT_BYTES must be dropped"
        );
        assert!(rt.scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT);

        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }
}
